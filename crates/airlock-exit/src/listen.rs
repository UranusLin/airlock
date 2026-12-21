//! The three ways box traffic reaches the exit: transparent (firewall
//! redirect, original destination from the socket), HTTP CONNECT and SOCKS5.
//! All three end in [`carry`]: check the destination, take a lease on the
//! tunnel, dial through it, relay, log one line.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::flowlog::{Flow, FlowLog};
use crate::identity::{self, BAD_IDENTITY, IDENTITY_REQUIRED};
use crate::policy::{self, Ipv4Net};
use crate::resolver::Resolver;
use crate::state::{Exit, Lease};
use crate::tunnel::{BoxStream, DialError};

/// Everything a connection handler needs.
pub struct Ctx {
    pub exit: Arc<Exit>,
    pub log: Arc<FlowLog>,
    pub resolver: Arc<dyn Resolver>,
    /// Never carried (the box's own network).
    pub inner_net: Ipv4Net,
    pub connect_timeout: Duration,
    /// Limit for reading a CONNECT head or SOCKS5 negotiation.
    pub handshake_timeout: Duration,
    /// After one side of a relay closes, how long the other may keep sending.
    pub linger: Duration,
    /// A relay with no bytes in either direction for this long is closed.
    pub idle_timeout: Duration,
    /// Open box connections across the three TCP listeners.
    pub limit: ConnLimit,
}

/// A cap on open connections. Beyond it a listener accepts and closes at
/// once, logging `too_many_connections`. The control endpoint is not counted.
pub struct ConnLimit {
    sem: Arc<Semaphore>,
    max: usize,
}

impl ConnLimit {
    pub fn new(max: usize) -> Self {
        ConnLimit {
            sem: Arc::new(Semaphore::new(max.max(1))),
            max: max.max(1),
        }
    }

    fn try_take(&self) -> Option<OwnedSemaphorePermit> {
        self.sem.clone().try_acquire_owned().ok()
    }

    /// Connections open now.
    pub fn open(&self) -> usize {
        self.max - self.sem.available_permits()
    }

    /// Waits until no connection is open, at most `within`. True if none is.
    pub async fn wait_idle(&self, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while self.open() > 0 {
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }
}

/// Graceful shutdown: stops the tunnel so open relays and dials end with
/// reason `shutdown`, waits up to `within` for them to be logged, then waits
/// for the flow log's writer to reach the file.
pub async fn shutdown(ctx: &Ctx, within: Duration) {
    ctx.exit.stop_all("shutdown").await;
    if !ctx.limit.wait_idle(within).await {
        tracing::warn!(
            open = ctx.limit.open(),
            "connections still open at shutdown"
        );
    }
    let log = ctx.log.clone();
    let _ = tokio::task::spawn_blocking(move || log.flush()).await;
}

/// Reads the destination a redirected connection was addressed to.
pub type OrigDst = Arc<dyn Fn(&TcpStream) -> io::Result<SocketAddrV4> + Send + Sync>;

/// What the client asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Dest {
    V4(Ipv4Addr),
    Name(String),
}

/// Accepts connections while the cap allows; beyond it, accepts and closes
/// at once with a `too_many_connections` line (`orig` adds the original
/// destination for the transparent listener).
async fn accept_loop<F, Fut>(
    listener: TcpListener,
    via: &'static str,
    ctx: Arc<Ctx>,
    orig: Option<OrigDst>,
    handle: F,
) where
    F: Fn(TcpStream) -> Fut,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Some(permit) = ctx.limit.try_take() else {
                    let mut flow = ctx.log.begin("tcp", via);
                    if let Some(Ok(dst)) = orig.as_ref().map(|o| o(&stream)) {
                        flow.set_ip(Some(dst.ip().to_string()));
                        flow.set_port(dst.port());
                    }
                    flow.refuse("too_many_connections");
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let fut = handle(stream);
                tokio::spawn(async move {
                    fut.await;
                    drop(permit);
                });
            }
            Err(e) => {
                tracing::warn!(listener = via, error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

pub async fn serve_transparent(listener: TcpListener, ctx: Arc<Ctx>, orig: OrigDst) {
    let c = ctx.clone();
    let o = orig.clone();
    accept_loop(listener, "transparent", c, Some(o), move |stream| {
        let ctx = ctx.clone();
        let orig = orig.clone();
        async move { handle_transparent(stream, ctx, orig).await }
    })
    .await
}

pub async fn serve_connect(listener: TcpListener, ctx: Arc<Ctx>) {
    let c = ctx.clone();
    accept_loop(listener, "connect", c, None, move |stream| {
        let ctx = ctx.clone();
        async move { handle_connect(stream, ctx).await }
    })
    .await
}

pub async fn serve_socks5(listener: TcpListener, ctx: Arc<Ctx>) {
    let c = ctx.clone();
    accept_loop(listener, "socks5", c, None, move |stream| {
        let ctx = ctx.clone();
        async move { handle_socks5(stream, ctx).await }
    })
    .await
}

// ---------------------------------------------------------------- transparent

async fn handle_transparent(client: TcpStream, ctx: Arc<Ctx>, orig: OrigDst) {
    let mut flow = ctx.log.begin("tcp", "transparent");
    let dst = match orig(&client) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "no original destination");
            return flow.refuse("no_original_dst");
        }
    };
    flow.set_ip(Some(dst.ip().to_string()));
    flow.set_port(dst.port());
    flow.set_host(ctx.resolver.name_for(*dst.ip()));
    // A box in identity-required mode has no default route; a redirected
    // connection from it is refused all the same (it names no identity).
    if identity_required(&ctx, &client) {
        return flow.refuse(IDENTITY_REQUIRED);
    }
    match dial(
        &ctx,
        &client,
        &mut flow,
        None,
        Dest::V4(*dst.ip()),
        dst.port(),
    )
    .await
    {
        Ok((up, lease, ms)) => relay(&ctx, client, up, Vec::new(), lease, flow, ms).await,
        Err(reason) => flow.refuse(reason),
    }
}

// ------------------------------------------------------------------- CONNECT

/// Why an IPv6 destination is refused: `destination_not_public` for the
/// IPv4-mapped form of a blocked address, otherwise `ipv6_not_carried`.
pub fn ipv6_refusal(ip: Ipv6Addr) -> &'static str {
    match ip.to_ipv4_mapped() {
        Some(v4) if policy::is_blocked(v4) => policy::NOT_PUBLIC,
        _ => "ipv6_not_carried",
    }
}

/// Parses `host:port` from a CONNECT request line's target.
pub fn parse_authority(target: &str) -> Result<(Dest, u16), &'static str> {
    if let Some(rest) = target.strip_prefix('[') {
        let v6 = rest
            .split_once(']')
            .and_then(|(a, _)| a.parse::<Ipv6Addr>().ok());
        return Err(v6.map_or("ipv6_not_carried", ipv6_refusal));
    }
    let (host, port) = target.rsplit_once(':').ok_or("bad_request")?;
    let port: u16 = port.parse().map_err(|_| "bad_request")?;
    if port == 0 {
        return Err("bad_request");
    }
    Ok((parse_host(host)?, port))
}

/// An IPv4 literal or a DNS name; IPv6 is refused.
pub fn parse_host(host: &str) -> Result<Dest, &'static str> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(Dest::V4(ip));
    }
    if host.contains(':') {
        return Err("ipv6_not_carried");
    }
    let host = host.trim_end_matches('.');
    // A host whose last label is numeric is an address in one of the forms
    // libc's inet_aton accepts (`127.1`, `0x7f.1`, `2130706433`): parsed
    // here and policy-checked, never sent to a resolver.
    if host.rsplit('.').next().is_some_and(looks_numeric) {
        return inet_aton(host).map(Dest::V4).ok_or("bad_request");
    }
    let valid = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if !valid {
        return Err("bad_request");
    }
    Ok(Dest::Name(host.to_ascii_lowercase()))
}

fn looks_numeric(label: &str) -> bool {
    let hex = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"));
    match hex {
        Some(h) => h.bytes().all(|b| b.is_ascii_hexdigit()),
        None => !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()),
    }
}

/// One to four parts, each decimal, octal (leading `0`) or hex (`0x`); the
/// last part fills the remaining bytes, as in libc's `inet_aton`.
fn inet_aton(host: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut nums = Vec::with_capacity(4);
    for p in &parts {
        let n = if let Some(h) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if h.is_empty() {
                return None;
            }
            u64::from_str_radix(h, 16).ok()?
        } else if p.len() > 1 && p.starts_with('0') {
            u64::from_str_radix(&p[1..], 8).ok()?
        } else {
            if p.is_empty() {
                return None;
            }
            p.parse::<u64>().ok()?
        };
        nums.push(n);
    }
    let (head, last) = nums.split_at(nums.len() - 1);
    if head.iter().any(|&n| n > 255) {
        return None;
    }
    let last_bits = 8 * (4 - head.len() as u32);
    if last[0] >= 1u64 << last_bits {
        return None;
    }
    let mut v: u32 = 0;
    for (i, &n) in head.iter().enumerate() {
        v |= (n as u32) << (24 - 8 * i as u32);
    }
    Some(Ipv4Addr::from(v | last[0] as u32))
}

/// Is the client's address in identity-required mode (see
/// [`identity::BoxModes`]). An address that cannot be read counts as
/// required when any address is (fail closed).
fn identity_required(ctx: &Ctx, client: &TcpStream) -> bool {
    let modes = ctx.exit.box_modes();
    match client.peer_addr() {
        Ok(a) => modes.required(a.ip()),
        Err(_) => !modes.list().is_empty(),
    }
}

fn http_status(reason: &str) -> &'static str {
    match reason {
        IDENTITY_REQUIRED => "407 Proxy Authentication Required",
        policy::NOT_PUBLIC | BAD_IDENTITY => "403 Forbidden",
        identity::IDENTITY_CAP => "503 Service Unavailable",
        "tunnel_not_ready" | "tunnel_failed" | "tunnel_stopped" | "flowlog_full"
        | "flowlog_failed" => "503 Service Unavailable",
        "connect_timeout" => "504 Gateway Timeout",
        "bad_request" => "400 Bad Request",
        "handshake_timeout" => "408 Request Timeout",
        "not_connect" => "405 Method Not Allowed",
        _ => "502 Bad Gateway",
    }
}

async fn http_refuse(client: &mut TcpStream, reason: &str) {
    // A client that sends credentials only when challenged retries with
    // its label.
    let challenge = if reason == IDENTITY_REQUIRED {
        "Proxy-Authenticate: Basic realm=\"airlock identity\"\r\n"
    } else {
        ""
    };
    let resp = format!(
        "HTTP/1.1 {}\r\nX-Airlock-Reason: {reason}\r\n{challenge}Content-Length: 0\r\nConnection: close\r\n\r\n",
        http_status(reason)
    );
    let _ = client.write_all(resp.as_bytes()).await;
    let _ = client.shutdown().await;
}

/// Reads up to the end of the request head. Returns the head and any bytes
/// that followed it.
async fn read_http_head(client: &mut TcpStream) -> io::Result<(String, Vec<u8>)> {
    const MAX: usize = 8192;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(end + 4);
            return Ok((String::from_utf8_lossy(&buf).into_owned(), rest));
        }
        if buf.len() > MAX {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "head too long"));
        }
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// What a CONNECT target asked for, for the log line of a refusal:
/// `(host, ip, port)`. An IP literal goes in `ip`, anything else in `host`;
/// the port is 0 if it cannot be read.
pub fn describe_target(target: &str) -> (Option<String>, Option<String>, u16) {
    if let Some(rest) = target.strip_prefix('[') {
        let (addr, tail) = rest.split_once(']').unwrap_or((rest, ""));
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(0);
        return (None, Some(addr.to_string()), port);
    }
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().unwrap_or(0)),
        None => (target, 0),
    };
    if host.is_empty() {
        return (None, None, port);
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        (None, Some(host.to_string()), port)
    } else {
        (Some(host.to_string()), None, port)
    }
}

/// The identity a CONNECT request names: the user of a `Proxy-Authorization:
/// Basic` header (the password is ignored). No header: the default tunnel.
/// A header that is not `Basic` with valid base64, or a user that is not a
/// valid label, is `bad_identity`.
pub fn connect_identity(head: &str) -> Result<Option<String>, &'static str> {
    let Some(value) = head.lines().skip(1).find_map(|l| {
        let (name, value) = l.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("proxy-authorization")
            .then(|| value.trim())
    }) else {
        return Ok(None);
    };
    let (scheme, cred) = value.split_once(' ').ok_or(BAD_IDENTITY)?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(BAD_IDENTITY);
    }
    let raw = base64_decode(cred.trim()).ok_or(BAD_IDENTITY)?;
    let user = match raw.iter().position(|b| *b == b':') {
        Some(i) => &raw[..i],
        None => &raw[..],
    };
    identity::parse_label(user)
}

/// Standard base64 (RFC 4648, padding optional).
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

async fn handle_connect(mut client: TcpStream, ctx: Arc<Ctx>) {
    let mut flow = ctx.log.begin("tcp", "connect");
    let (head, rest) =
        match tokio::time::timeout(ctx.handshake_timeout, read_http_head(&mut client)).await {
            Ok(Ok(h)) => h,
            Ok(Err(_)) => {
                http_refuse(&mut client, "bad_request").await;
                return flow.refuse("bad_request");
            }
            Err(_) => {
                http_refuse(&mut client, "handshake_timeout").await;
                return flow.refuse("handshake_timeout");
            }
        };
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    // Every refusal carries what was asked for.
    let (host, ip, port) = describe_target(target);
    flow.set_host(host);
    flow.set_ip(ip);
    flow.set_port(port);
    if !method.eq_ignore_ascii_case("CONNECT") {
        http_refuse(&mut client, "not_connect").await;
        return flow.refuse("not_connect");
    }
    let identity = match connect_identity(&head) {
        Ok(i) => i,
        Err(reason) => {
            http_refuse(&mut client, reason).await;
            return flow.refuse(reason);
        }
    };
    if identity.is_none() && identity_required(&ctx, &client) {
        http_refuse(&mut client, IDENTITY_REQUIRED).await;
        return flow.refuse(IDENTITY_REQUIRED);
    }
    flow.set_identity(identity.clone());
    let (dest, port) = match parse_authority(target) {
        Ok(d) => d,
        Err(reason) => {
            http_refuse(&mut client, reason).await;
            return flow.refuse(reason);
        }
    };
    flow.set_port(port);
    match dial(&ctx, &client, &mut flow, identity.as_deref(), dest, port).await {
        Ok((up, lease, ms)) => {
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_err()
            {
                return flow.tunnelled(Some("client_gone"), ms, 0, 0);
            }
            relay(&ctx, client, up, rest, lease, flow, ms).await
        }
        Err(reason) => {
            http_refuse(&mut client, reason).await;
            flow.refuse(reason)
        }
    }
}

// -------------------------------------------------------------------- SOCKS5

fn socks_rep(reason: &str) -> u8 {
    match reason {
        policy::NOT_PUBLIC | BAD_IDENTITY | identity::IDENTITY_CAP | IDENTITY_REQUIRED => 0x02,
        "connect_failed" => 0x05,
        "connect_timeout" | "no_resolver" | "resolve_failed" => 0x04,
        "socks_cmd_not_supported" => 0x07,
        "ipv6_not_carried" => 0x08,
        _ => 0x01,
    }
}

async fn socks_reply(client: &mut TcpStream, rep: u8) -> io::Result<()> {
    client.write_all(&[5, rep, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

enum SocksReq {
    Connect(Dest, u16),
    /// Negotiation done; refuse with this reason (a reply is still owed):
    /// the reason, the requested name, the requested address, the port.
    Refuse(&'static str, Option<String>, Option<String>, u16),
}

/// The negotiation's result: the request, and the identity the username
/// named (`Err(bad_identity)` for a username that is not a valid label).
async fn socks_negotiate(
    client: &mut TcpStream,
) -> io::Result<(SocksReq, Result<Option<String>, &'static str>)> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    client.read_exact(&mut methods).await?;
    // Username/password (RFC 1929) when offered: the username names the
    // identity, the password is ignored. Otherwise no authentication: the
    // default tunnel.
    let identity = if methods.contains(&2) {
        client.write_all(&[5, 2]).await?;
        let mut ver = [0u8; 2];
        client.read_exact(&mut ver).await?;
        if ver[0] != 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad auth version",
            ));
        }
        let mut user = vec![0u8; ver[1] as usize];
        client.read_exact(&mut user).await?;
        let mut plen = [0u8; 1];
        client.read_exact(&mut plen).await?;
        let mut pass = vec![0u8; plen[0] as usize];
        client.read_exact(&mut pass).await?;
        drop(pass);
        // Accepted whatever the label: a bad one is refused after the
        // request is read, so its line carries the destination.
        client.write_all(&[1, 0]).await?;
        identity::parse_label(&user)
    } else if methods.contains(&0) {
        client.write_all(&[5, 0]).await?;
        Ok(None)
    } else {
        client.write_all(&[5, 0xff]).await?;
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "no acceptable auth",
        ));
    };
    let req = socks_request(client).await?;
    Ok((req, identity))
}

async fn socks_request(client: &mut TcpStream) -> io::Result<SocksReq> {
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "not SOCKS5"));
    }
    let (dest, name, addr) = match req[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            let ip = Ipv4Addr::from(ip);
            (Ok(Dest::V4(ip)), None, Some(ip.to_string()))
        }
        3 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            client.read_exact(&mut name).await?;
            let name = String::from_utf8_lossy(&name).into_owned();
            (parse_host(&name), Some(name), None)
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            let ip = Ipv6Addr::from(ip);
            (Err(ipv6_refusal(ip)), None, Some(ip.to_string()))
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "bad ATYP")),
    };
    let mut port = [0u8; 2];
    client.read_exact(&mut port).await?;
    let port = u16::from_be_bytes(port);
    if req[1] != 1 {
        return Ok(SocksReq::Refuse(
            "socks_cmd_not_supported",
            name,
            addr,
            port,
        ));
    }
    Ok(match dest {
        Ok(d) => SocksReq::Connect(d, port),
        Err(reason) => SocksReq::Refuse(reason, name, addr, port),
    })
}

async fn handle_socks5(mut client: TcpStream, ctx: Arc<Ctx>) {
    let mut flow = ctx.log.begin("tcp", "socks5");
    let (req, identity) =
        match tokio::time::timeout(ctx.handshake_timeout, socks_negotiate(&mut client)).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => return flow.refuse("bad_request"),
            Err(_) => return flow.refuse("handshake_timeout"),
        };
    let required = identity_required(&ctx, &client);
    let req = match (req, identity) {
        (SocksReq::Connect(d, p), Ok(None)) if required => {
            let (name, addr) = match &d {
                Dest::V4(ip) => (None, Some(ip.to_string())),
                Dest::Name(n) => (Some(n.clone()), None),
            };
            SocksReq::Refuse(IDENTITY_REQUIRED, name, addr, p)
        }
        (SocksReq::Connect(d, p), Err(reason)) => {
            let (name, addr) = match &d {
                Dest::V4(ip) => (None, Some(ip.to_string())),
                Dest::Name(n) => (Some(n.clone()), None),
            };
            SocksReq::Refuse(reason, name, addr, p)
        }
        (req, Err(_)) => req,
        (req, Ok(id)) => {
            flow.set_identity(id);
            req
        }
    };
    let (dest, port) = match req {
        SocksReq::Connect(d, p) => (d, p),
        SocksReq::Refuse(reason, name, addr, port) => {
            flow.set_host(name);
            flow.set_ip(addr);
            flow.set_port(port);
            let _ = socks_reply(&mut client, socks_rep(reason)).await;
            return flow.refuse(reason);
        }
    };
    flow.set_port(port);
    let identity = flow.identity();
    match dial(&ctx, &client, &mut flow, identity.as_deref(), dest, port).await {
        Ok((up, lease, ms)) => {
            if socks_reply(&mut client, 0).await.is_err() {
                return flow.tunnelled(Some("client_gone"), ms, 0, 0);
            }
            relay(&ctx, client, up, Vec::new(), lease, flow, ms).await
        }
        Err(reason) => {
            let _ = socks_reply(&mut client, socks_rep(reason)).await;
            flow.refuse(reason)
        }
    }
}

// ---------------------------------------------------------------- dial/relay

/// Resolves once the client has gone away (end of stream or reset) while it
/// waits for a dial. Bytes the client sends early (a TLS hello) are left in
/// the socket for the relay; once there are some, the client counts as
/// present and this never resolves.
async fn client_gone(client: &TcpStream) {
    let mut b = [0u8; 1];
    match client.peek(&mut b).await {
        Ok(0) | Err(_) => {}
        Ok(_) => std::future::pending().await,
    }
}

/// [`dial_inner`], abandoned (reason `client_gone`) if the client leaves
/// first, so a departed client does not hold a slot for the connect timeout.
async fn dial(
    ctx: &Ctx,
    client: &TcpStream,
    flow: &mut Flow,
    identity: Option<&str>,
    dest: Dest,
    port: u16,
) -> Result<(BoxStream, Lease, u64), &'static str> {
    tokio::select! {
        r = dial_inner(ctx, flow, identity, dest, port) => r,
        _ = client_gone(client) => Err("client_gone"),
    }
}

/// Resolves (through the [`Resolver`] only), checks the destination and opens
/// a connection through the tunnel: the default one, or, for an identity,
/// that identity's own (and its resolver), never another. Records
/// host/ip/port in `flow`.
async fn dial_inner(
    ctx: &Ctx,
    flow: &mut Flow,
    identity: Option<&str>,
    dest: Dest,
    port: u16,
) -> Result<(BoxStream, Lease, u64), &'static str> {
    flow.set_port(port);
    if let Dest::V4(ip) = &dest {
        flow.set_ip(Some(ip.to_string()));
        if !policy::is_public(*ip, &ctx.inner_net) {
            return Err(policy::NOT_PUBLIC);
        }
    }
    if let Dest::Name(name) = &dest {
        flow.set_host(Some(name.clone()));
    }
    // Fail closed: nothing is carried that could not be logged.
    if ctx.log.is_failed() {
        return Err("flowlog_failed");
    }
    if ctx.log.is_full() {
        return Err("flowlog_full");
    }
    let (exit, resolver) = match identity {
        None => (ctx.exit.clone(), ctx.resolver.clone()),
        Some(label) => ctx.exit.identity(label)?,
    };
    let lease = exit.acquire()?;
    let ip = match dest {
        Dest::V4(ip) => ip,
        Dest::Name(name) => {
            // A lookup through the tunnel is an exchange: what follows is
            // not a cheap refusal.
            flow.mark_dialed();
            let addrs = match resolver.resolve(&name).await {
                Ok(a) if !a.is_empty() => a,
                Ok(_) => return Err("no_a_record"),
                Err(reason) => return Err(static_reason(&reason)),
            };
            // The first public address of the answer; if there is none, the
            // first one, which the policy then refuses.
            let ip = addrs
                .iter()
                .copied()
                .find(|ip| policy::is_public(*ip, &ctx.inner_net))
                .unwrap_or(addrs[0]);
            flow.set_ip(Some(ip.to_string()));
            if !policy::is_public(ip, &ctx.inner_net) {
                return Err(policy::NOT_PUBLIC);
            }
            ip
        }
    };
    let addr = SocketAddrV4::new(ip, port);
    flow.mark_dialed();
    let t0 = std::time::Instant::now();
    let attempt = tokio::time::timeout(ctx.connect_timeout, lease.tunnel.tcp_connect(addr));
    let result = tokio::select! {
        r = attempt => r,
        _ = lease.cut.cancelled() => return Err(lease.cut.reason()),
    };
    match result {
        Err(_) => Err("connect_timeout"),
        Ok(Err(DialError::Unreachable(e))) => {
            tracing::debug!(%addr, error = %e, "connect failed");
            Err("connect_failed")
        }
        Ok(Err(DialError::TunnelDown(r))) => {
            // The lease's own tunnel: an identity's dead dial never fails
            // the default tunnel, nor the reverse.
            exit.report_failure(lease.generation, &r).await;
            Err("tunnel_failed")
        }
        Ok(Ok(stream)) => Ok((stream, lease, t0.elapsed().as_millis() as u64)),
    }
}

/// Maps a resolver's reason to the static set used in the log.
fn static_reason(r: &str) -> &'static str {
    match r {
        "no_resolver" => "no_resolver",
        "nxdomain" => "nxdomain",
        "no_a_record" => "no_a_record",
        _ => "resolve_failed",
    }
}

/// How long a pipe waits for its half-close to complete. The Nym tunnel's
/// stream (tokio-smoltcp) sends FIN on the first poll of `shutdown` but stays
/// pending until the socket is fully closed (after TIME_WAIT), so the wait is
/// bounded: the FIN is out, and the direction counts as done.
const HALF_CLOSE_WAIT: Duration = Duration::from_millis(250);

/// Copies `r` to `w` until end of stream, then ends `w`'s sending side (a
/// half-close), so the far side sees the end too. Counts bytes into `count`
/// and stamps `last` (ms since `t0`) on every chunk.
async fn pipe<R, W>(
    mut r: R,
    mut w: W,
    count: &AtomicU64,
    last: &AtomicU64,
    t0: Instant,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            let _ = tokio::time::timeout(HALF_CLOSE_WAIT, w.shutdown()).await;
            return Ok(());
        }
        w.write_all(&buf[..n]).await?;
        count.fetch_add(n as u64, Ordering::Relaxed);
        last.store(t0.elapsed().as_millis() as u64, Ordering::Relaxed);
    }
}

/// Resolves once no bytes have moved for `idle` (by `last`, ms since `t0`).
async fn idle_out(last: &AtomicU64, t0: Instant, idle: Duration) {
    loop {
        let since = Duration::from_millis(last.load(Ordering::Relaxed));
        let deadline = t0 + since + idle;
        if Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline.into()).await;
    }
}

/// Relays until both sides have closed (reason null), the lease is cut (the
/// cut's reason), no byte moved for `ctx.idle_timeout` (`idle`), or, after one
/// side closed, no byte moved for `ctx.linger` (`linger`); then logs the flow
/// at once. When one side ends its stream, the other side's sending half is
/// closed. `early` holds client bytes read past the CONNECT head.
async fn relay(
    ctx: &Ctx,
    client: TcpStream,
    upstream: BoxStream,
    early: Vec<u8>,
    lease: Lease,
    flow: Flow,
    ms_connect: u64,
) {
    let up = AtomicU64::new(0);
    let down = AtomicU64::new(0);
    let last = AtomicU64::new(0);
    let t0 = Instant::now();
    let log_failed = ctx.log.failed_signal();
    let (cr, cw) = tokio::io::split(client);
    let (ur, mut uw) = tokio::io::split(upstream);

    let reason = async {
        if !early.is_empty() {
            if uw.write_all(&early).await.is_err() {
                return Some("relay_error");
            }
            up.fetch_add(early.len() as u64, Ordering::Relaxed);
        }
        let to_up = pipe(cr, uw, &up, &last, t0);
        let to_client = pipe(ur, cw, &down, &last, t0);
        let idle = idle_out(&last, t0, ctx.idle_timeout);
        tokio::pin!(to_up, to_client, idle);
        let (mut up_done, mut down_done) = (false, false);
        let linger = tokio::time::sleep(Duration::MAX / 4);
        tokio::pin!(linger);
        let mut first_close = t0;
        loop {
            tokio::select! {
                r = &mut to_up, if !up_done => {
                    if r.is_err() { return Some("relay_error"); }
                    up_done = true;
                }
                r = &mut to_client, if !down_done => {
                    if r.is_err() { return Some("relay_error"); }
                    down_done = true;
                }
                _ = &mut linger, if up_done || down_done => {
                    // Idle-based: the linger runs from the last byte in
                    // either direction (or the first close, if later).
                    let quiet = t0 + Duration::from_millis(last.load(Ordering::Relaxed));
                    let until = quiet.max(first_close) + ctx.linger;
                    if Instant::now() >= until {
                        return Some("linger");
                    }
                    linger.as_mut().reset(until.into());
                    continue;
                }
                _ = &mut idle => return Some("idle"),
                _ = lease.cut.cancelled() => return Some(lease.cut.reason()),
                // No traffic without a log.
                _ = log_failed.cancelled() => return Some("flowlog_failed"),
            }
            if up_done && down_done {
                return None;
            }
            first_close = Instant::now();
            linger.as_mut().reset((first_close + ctx.linger).into());
        }
    }
    .await;
    // The pipes (and with them both streams) are dropped here, which closes
    // the client's connection and the tunnel's.
    flow.tunnelled(
        reason,
        ms_connect,
        up.load(Ordering::Relaxed),
        down.load(Ordering::Relaxed),
    );
}

// ------------------------------------------------------------ SO_ORIGINAL_DST

/// The destination the box addressed before the firewall redirected the
/// connection to the transparent port.
#[cfg(target_os = "linux")]
pub fn original_dst(stream: &TcpStream) -> io::Result<SocketAddrV4> {
    use std::os::fd::AsRawFd;

    // SAFETY: getsockopt writes at most `len` bytes into `addr`, which is a
    // zeroed sockaddr_in owned by this frame.
    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_IP,
            libc::SO_ORIGINAL_DST,
            (&mut addr as *mut libc::sockaddr_in).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
    Ok(SocketAddrV4::new(ip, u16::from_be(addr.sin_port)))
}

#[cfg(not(target_os = "linux"))]
pub fn original_dst(_stream: &TcpStream) -> io::Result<SocketAddrV4> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "SO_ORIGINAL_DST is Linux-only",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authority_parsing() {
        assert_eq!(
            parse_authority("1.2.3.4:443"),
            Ok((Dest::V4([1, 2, 3, 4].into()), 443))
        );
        assert_eq!(
            parse_authority("API.ipify.org:443"),
            Ok((Dest::Name("api.ipify.org".into()), 443))
        );
        assert_eq!(parse_authority("[::1]:443"), Err("ipv6_not_carried"));
        assert_eq!(parse_authority("host"), Err("bad_request"));
        assert_eq!(parse_authority("host:0"), Err("bad_request"));
        assert_eq!(parse_authority("ho st:80"), Err("bad_request"));
        assert_eq!(parse_authority("a..b:80"), Err("bad_request"));
    }

    #[test]
    fn numeric_hosts_are_addresses_never_names() {
        // inet_aton forms that resolvers and libc accept as addresses.
        for (host, ip) in [
            ("127.1", [127, 0, 0, 1]),
            ("0x7f.1", [127, 0, 0, 1]),
            ("2130706433", [127, 0, 0, 1]),
            ("0177.0.0.1", [127, 0, 0, 1]),
            ("0x7f000001", [127, 0, 0, 1]),
            ("10.77.2", [10, 77, 0, 2]),
            ("127.0.0.1.", [127, 0, 0, 1]),
            ("1.1.1.1", [1, 1, 1, 1]),
            ("16843009", [1, 1, 1, 1]),
        ] {
            assert_eq!(parse_host(host), Ok(Dest::V4(ip.into())), "{host}");
        }
        // Numeric-looking but not a valid address: refused, not resolved.
        for host in [
            "999.1",
            "1.2.3.4.5",
            "0x",
            "4294967296",
            "08.1",
            "1.2.3.256",
        ] {
            assert_eq!(parse_host(host), Err("bad_request"), "{host}");
        }
        // Names with a numeric label that is not the last one stay names.
        assert_eq!(
            parse_host("1.example.com"),
            Ok(Dest::Name("1.example.com".into()))
        );
    }

    #[test]
    fn ipv6_literals() {
        assert_eq!(
            parse_authority("[::ffff:127.0.0.1]:443"),
            Err(policy::NOT_PUBLIC)
        );
        assert_eq!(
            parse_authority("[::ffff:10.77.0.2]:15001"),
            Err(policy::NOT_PUBLIC)
        );
        assert_eq!(
            parse_authority("[2606:4700::1111]:443"),
            Err("ipv6_not_carried")
        );
        assert_eq!(
            parse_authority("[::ffff:1.1.1.1]:443"),
            Err("ipv6_not_carried")
        );
    }
}
