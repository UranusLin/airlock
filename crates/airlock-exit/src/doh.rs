//! DNS over HTTPS (RFC 8484, POST `application/dns-message`) carried inside
//! the tunnel: every connection to an upstream is opened with
//! `Tunnel::tcp_connect`, then TLS (rustls, Mozilla's roots, the upstream's
//! real server name) and HTTP/2. Upstreams are IP literals, so no name is
//! resolved anywhere to reach them.
//!
//! HTTP/2, not HTTP/1.1: Quad9 answers DoH over HTTP/1.1 with
//! `505 HTTP Version Not Supported` (checked 2026-12-21); both default
//! upstreams speak HTTP/2, and one connection carries concurrent queries.
//!
//! A failed attempt, after which the query moves to the next upstream: a
//! connection that cannot be built, an HTTP status other than 200, a 200
//! whose body is not a DNS response (wrong content type, under 12 bytes, QR
//! not set, another ID), or an upstream that answers REFUSED or SERVFAIL (one
//! upstream refused queries arriving from one Nym exit in a live run).
//! NXDOMAIN and FORMERR are answers.
//!
//! Timing. The budget ([`DohOptions::budget`], 12 s) covers the whole
//! exchange. A connection is built in its own task (limited to
//! [`DohOptions::build_limit`]), so a build outlives the attempt that started
//! it:
//! - an attempt that finds a build to its upstream already running (the
//!   warm-up after a rebuild, another query) waits for it, leaving one
//!   attempt's time of the budget for a detour;
//! - an attempt that starts a build waits [`DohOptions::attempt_timeout`]
//!   (5 s) for it before moving on; later attempts join the same build;
//! - a request on an open connection is limited to `attempt_timeout`.
//!
//! The query starts at the preferred upstream (the one that last answered).
//! A success elsewhere changes the preference only if the preferred upstream
//! failed during this exchange; one that was merely still connecting does
//! not lose it (so the first query after a rebuild does not flip it). A build
//! that fails, or runs past its limit, moves the preference on.
//!
//! One connection per upstream is kept, belongs to one tunnel generation and
//! is cut with that generation's relays. It is kept alive with HTTP/2 PINGs
//! ([`DohOptions::keepalive`]); a PING that is not answered drops it and
//! reconnects to the same upstream at once. A request that fails on a
//! connection that was already open reconnects to the same upstream once
//! before the query moves on.
//!
//! [`DohProbe`] is the tunnel probe built on the same exchange: a fresh
//! connection, TLS and one query for a fixed name.

use std::io;
use std::net::SocketAddrV4;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use tokio::sync::watch;
use tokio::task::AbortHandle;

use crate::dns::Upstream;
use crate::dnsmsg::{self, QTYPE_A};
use crate::state::{Exit, Lease, Phase, Prober};
use crate::tunnel::{BoxFuture, BoxStream, DialError, Tunnel};

/// Quad9, then Cloudflare: two independent providers, by IP literal. Quad9's
/// unfiltered service (`9.9.9.10`, `dns10.quad9.net`): its filtered one
/// (`9.9.9.9`) answered NXDOMAIN for `bsc-testnet-rpc.publicnode.com` on
/// 2026-12-21 while the unfiltered one and Cloudflare resolved it.
pub const DEFAULT_SERVERS: &str = "9.9.9.10:443=dns10.quad9.net,1.1.1.1:443=cloudflare-dns.com";

/// The name the tunnel probe asks for (type A).
pub const PROBE_NAME: &str = "example.com";

/// One DoH upstream: where to connect (through the tunnel), the TLS server
/// name and HTTP authority, and the path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DohServer {
    pub addr: SocketAddrV4,
    pub name: String,
    pub path: String,
}

impl FromStr for DohServer {
    type Err = String;
    /// `ip[:port]=name[/path]`, e.g. `9.9.9.9:443=dns.quad9.net` (port 443
    /// and path `/dns-query` by default).
    fn from_str(s: &str) -> Result<Self, String> {
        let (addr, rest) = s
            .trim()
            .split_once('=')
            .ok_or_else(|| format!("{s}: expected ip[:port]=name[/path]"))?;
        let addr: SocketAddrV4 = if addr.contains(':') {
            addr.parse()
        } else {
            format!("{addr}:443").parse()
        }
        .map_err(|_| format!("{s}: the upstream must be an IPv4 literal"))?;
        let (name, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/dns-query"),
        };
        if name.is_empty() || rustls::pki_types::ServerName::try_from(name).is_err() {
            return Err(format!("{s}: bad TLS server name"));
        }
        Ok(DohServer {
            addr,
            name: name.to_string(),
            path: path.to_string(),
        })
    }
}

/// A comma-separated list of [`DohServer`]s.
pub fn parse_servers(s: &str) -> Result<Vec<DohServer>, String> {
    let servers: Vec<DohServer> = s
        .split(',')
        .filter(|p| !p.trim().is_empty())
        .map(str::parse)
        .collect::<Result<_, _>>()?;
    if servers.is_empty() {
        return Err("no DoH upstream".into());
    }
    Ok(servers)
}

#[derive(Clone, Debug)]
pub struct DohOptions {
    /// A request on an open connection; also how long an attempt waits for a
    /// connection build it started itself before moving on.
    pub attempt_timeout: Duration,
    /// All attempts for one query, connection waits included.
    pub budget: Duration,
    /// One connection build (tunnel connect, TLS, HTTP/2 handshake). It runs
    /// on after the attempt that started it has moved on.
    pub build_limit: Duration,
    /// HTTP/2 PING interval on an open connection; `None`: no keep-alive.
    pub keepalive: Option<Duration>,
    /// How long a PING may wait for its answer.
    pub keepalive_timeout: Duration,
}

impl Default for DohOptions {
    fn default() -> Self {
        DohOptions {
            attempt_timeout: Duration::from_secs(5),
            budget: Duration::from_secs(12),
            build_limit: Duration::from_secs(15),
            keepalive: Some(Duration::from_secs(20)),
            keepalive_timeout: Duration::from_secs(10),
        }
    }
}

/// Wraps a tunnel stream for an upstream: TLS in the binary, a pass-through
/// in tests (so a fake HTTP/2 server can answer).
pub trait Wrap: Send + Sync {
    fn wrap<'a>(&'a self, stream: BoxStream, name: &'a str)
    -> BoxFuture<'a, io::Result<BoxStream>>;
}

/// TLS with the aws-lc-rs provider (post-quantum hybrid key exchange first)
/// and Mozilla's root certificates (compiled in; the system store is not
/// read), ALPN `h2` required. Certificate verification is rustls's own.
pub struct TlsWrap {
    connector: tokio_rustls::TlsConnector,
}

impl TlsWrap {
    pub fn new() -> Result<Self, String> {
        Self::with_roots(rustls::RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    }

    /// Only for tests, which trust a test CA; the binary uses [`TlsWrap::new`].
    fn with_roots(roots: rustls::RootCertStore) -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS configuration: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec()];
        Ok(TlsWrap {
            connector: tokio_rustls::TlsConnector::from(Arc::new(cfg)),
        })
    }
}

impl Wrap for TlsWrap {
    fn wrap<'a>(
        &'a self,
        stream: BoxStream,
        name: &'a str,
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move {
            let server = rustls::pki_types::ServerName::try_from(name.to_string())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let tls = self.connector.connect(server, stream).await?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(io::Error::other("upstream did not negotiate HTTP/2"));
            }
            Ok(Box::new(tls) as BoxStream)
        })
    }
}

/// Opens one HTTP/2 connection to `server` through `tunnel`. Returns the
/// request handle, the connection's driver (to be spawned) and its PING
/// handle.
async fn open(
    tunnel: &dyn Tunnel,
    server: &DohServer,
    wrap: &dyn Wrap,
) -> Result<
    (
        SendRequest<Bytes>,
        h2::client::Connection<BoxStream, Bytes>,
        Option<h2::PingPong>,
    ),
    OpenError,
> {
    let stream = match tunnel.tcp_connect(server.addr).await {
        Ok(s) => s,
        Err(DialError::Unreachable(e)) => return Err(OpenError::Other(format!("connect: {e}"))),
        Err(DialError::TunnelDown(r)) => return Err(OpenError::TunnelDown(r)),
    };
    let tls = wrap
        .wrap(stream, &server.name)
        .await
        .map_err(|e| OpenError::Other(format!("tls: {e}")))?;
    let (send, mut connection) = h2::client::handshake(tls)
        .await
        .map_err(|e| OpenError::Other(format!("http/2: {e}")))?;
    let ping = connection.ping_pong();
    Ok((send, connection, ping))
}

enum OpenError {
    TunnelDown(String),
    Other(String),
}

/// One RFC 8484 POST on `send`. A 200 whose body is not a DNS response to
/// this query (content type, length, QR bit, ID) is an error.
async fn post(
    server: &DohServer,
    send: SendRequest<Bytes>,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let mut send = send.ready().await.map_err(|e| format!("http/2: {e}"))?;
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{}{}", server.name, server.path))
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message")
        .header(http::header::CONTENT_LENGTH, query.len())
        .body(())
        .map_err(|e| e.to_string())?;
    let (resp, mut body_tx) = send
        .send_request(req, false)
        .map_err(|e| format!("http/2: {e}"))?;
    body_tx
        .send_data(Bytes::copy_from_slice(query), true)
        .map_err(|e| format!("http/2: {e}"))?;
    let resp = resp.await.map_err(|e| format!("http/2: {e}"))?;
    if resp.status() != http::StatusCode::OK {
        return Err(format!("HTTP status {}", resp.status()));
    }
    let ctype_ok = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/dns-message"));
    if !ctype_ok {
        return Err("answer is not application/dns-message".into());
    }
    let mut body = resp.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(|e| format!("http/2: {e}"))?;
        let _ = body.flow_control().release_capacity(chunk.len());
        out.extend_from_slice(&chunk);
        if out.len() > 65_535 {
            return Err("answer too long".into());
        }
    }
    check_response(query, &out)?;
    Ok(out)
}

/// A DNS response to `query`: a full header, QR set, the same ID.
fn check_response(query: &[u8], resp: &[u8]) -> Result<(), String> {
    if resp.len() < 12 {
        return Err(format!(
            "answer of {} bytes is not a DNS message",
            resp.len()
        ));
    }
    if resp[2] & 0x80 == 0 {
        return Err("answer is not a DNS response (QR not set)".into());
    }
    if resp[..2] != query[..2] {
        return Err("answer has another DNS ID".into());
    }
    Ok(())
}

/// REFUSED or SERVFAIL: the upstream did not answer this query.
fn upstream_declined(resp: &[u8]) -> Option<&'static str> {
    match resp.get(3).map(|b| b & 0x0f) {
        Some(5) => Some("answered REFUSED"),
        Some(2) => Some("answered SERVFAIL"),
        _ => None,
    }
}

struct Conn {
    id: u64,
    generation: u64,
    send: SendRequest<Bytes>,
    /// The connection's driver and keep-alive tasks, stopped when it is
    /// dropped from its slot.
    tasks: Vec<AbortHandle>,
}

enum Slot {
    Empty,
    Building {
        id: u64,
        generation: u64,
        rx: watch::Receiver<Option<Result<(), String>>>,
    },
    Ready(Conn),
}

/// How an attempt got (or is getting) its connection.
enum Obtain {
    Ready(u64, SendRequest<Bytes>),
    /// A build already running when the attempt came.
    Join(watch::Receiver<Option<Result<(), String>>>),
    /// A build this attempt started.
    Started(watch::Receiver<Option<Result<(), String>>>),
}

enum Wait {
    Ready(u64, SendRequest<Bytes>),
    Failed(String),
    TimedOut,
}

pub struct DohClient {
    me: std::sync::Weak<DohClient>,
    exit: Arc<Exit>,
    servers: Vec<DohServer>,
    wrap: Arc<dyn Wrap>,
    opts: DohOptions,
    slots: Vec<Mutex<Slot>>,
    preferred: AtomicUsize,
    next_id: AtomicU64,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn lease_clone(l: &Lease) -> Lease {
    Lease {
        tunnel: l.tunnel.clone(),
        cut: l.cut.clone(),
        generation: l.generation,
    }
}

impl DohClient {
    pub fn new(
        exit: Arc<Exit>,
        servers: Vec<DohServer>,
        wrap: Arc<dyn Wrap>,
        opts: DohOptions,
    ) -> Arc<Self> {
        assert!(!servers.is_empty(), "DohClient needs an upstream");
        let slots = servers.iter().map(|_| Mutex::new(Slot::Empty)).collect();
        Arc::new_cyclic(|me| DohClient {
            me: me.clone(),
            exit,
            servers,
            wrap,
            opts,
            slots,
            preferred: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
        })
    }

    /// The upstream a query starts with.
    pub fn preferred(&self) -> usize {
        self.preferred.load(Ordering::Relaxed)
    }

    /// Opens the connection to the preferred upstream now, if the tunnel is
    /// ready, so the first query does not pay for it. True if it is open.
    pub async fn warm(&self) -> bool {
        let Ok(lease) = self.exit.acquire() else {
            return false;
        };
        let i = self.preferred();
        let rx = match self.obtain(i, &lease) {
            Obtain::Ready(..) => return true,
            Obtain::Join(rx) | Obtain::Started(rx) => rx,
        };
        match self.wait(i, rx, &lease, self.opts.build_limit).await {
            Wait::Ready(..) => {
                tracing::info!(upstream = %self.servers[i].name, "DoH connection warm");
                true
            }
            Wait::Failed(e) => {
                tracing::warn!(upstream = %self.servers[i].name, error = %e, "DoH warm-up failed");
                false
            }
            Wait::TimedOut => {
                tracing::warn!(upstream = %self.servers[i].name, "DoH warm-up timed out");
                false
            }
        }
    }

    /// Warms up every time the tunnel becomes ready (first build, start,
    /// rebuild after the watchdog), retrying up to 6 times while the tunnel
    /// stays ready (a failed build moves the preference to the next
    /// upstream).
    pub async fn keep_warm(self: Arc<Self>) {
        let mut rx = self.exit.subscribe();
        loop {
            let ready = *rx.borrow_and_update() == Phase::Ready;
            if ready {
                for _ in 0..6 {
                    if self.warm().await || self.exit.phase() != Phase::Ready {
                        break;
                    }
                    tokio::time::sleep(self.opts.attempt_timeout).await;
                }
            }
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// The connection to upstream `i` on the lease's tunnel: the open one,
    /// a build already running, or a new build (in its own task).
    fn obtain(&self, i: usize, lease: &Lease) -> Obtain {
        let mut slot = lock(&self.slots[i]);
        match &*slot {
            Slot::Ready(c) if c.generation == lease.generation => {
                return Obtain::Ready(c.id, c.send.clone());
            }
            Slot::Building { generation, rx, .. } if *generation == lease.generation => {
                return Obtain::Join(rx.clone());
            }
            _ => {}
        }
        if let Slot::Ready(old) = std::mem::replace(&mut *slot, Slot::Empty) {
            old.tasks.iter().for_each(AbortHandle::abort);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = watch::channel(None);
        *slot = Slot::Building {
            id,
            generation: lease.generation,
            rx: rx.clone(),
        };
        drop(slot);
        if let Some(me) = self.me.upgrade() {
            let lease = lease_clone(lease);
            tokio::spawn(async move {
                let r = match tokio::time::timeout(me.opts.build_limit, me.build(i, id, &lease))
                    .await
                {
                    Ok(r) => r,
                    Err(_) => Err("connect took too long".into()),
                };
                if r.is_err() {
                    let mut slot = lock(&me.slots[i]);
                    if matches!(&*slot, Slot::Building { id: b, .. } if *b == id) {
                        *slot = Slot::Empty;
                    }
                    drop(slot);
                    // A build that fails, or runs past its limit, moves the
                    // preference on.
                    let n = me.servers.len();
                    let _ = me.preferred.compare_exchange(
                        i,
                        (i + 1) % n,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
                let _ = tx.send(Some(r));
            });
        }
        Obtain::Started(rx)
    }

    /// Builds connection `id` to upstream `i` and installs it in its slot.
    async fn build(&self, i: usize, id: u64, lease: &Lease) -> Result<(), String> {
        let server = &self.servers[i];
        let (send, connection, ping) =
            match open(lease.tunnel.as_ref(), server, self.wrap.as_ref()).await {
                Ok(x) => x,
                Err(OpenError::TunnelDown(r)) => {
                    self.exit.report_failure(lease.generation, &r).await;
                    return Err("tunnel_failed".into());
                }
                Err(OpenError::Other(e)) => return Err(e),
            };
        let mut tasks = Vec::new();
        let cut = lease.cut.clone();
        let me = self.me.clone();
        let driver = tokio::spawn(async move {
            tokio::select! {
                r = connection => {
                    if let Err(e) = r {
                        tracing::debug!(error = %e, "DoH connection ended");
                    }
                }
                _ = cut.cancelled() => {}
            }
            if let Some(me) = me.upgrade() {
                me.forget(i, Some(id));
            }
        });
        tasks.push(driver.abort_handle());
        if let (Some(every), Some(mut ping)) = (self.opts.keepalive, ping) {
            let me = self.me.clone();
            let lease = lease_clone(lease);
            let limit = self.opts.keepalive_timeout;
            let keep = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(every) => {}
                        _ = lease.cut.cancelled() => return,
                    }
                    let pong = tokio::time::timeout(limit, ping.ping(h2::Ping::opaque())).await;
                    if matches!(pong, Ok(Ok(_))) {
                        continue;
                    }
                    let Some(me) = me.upgrade() else { return };
                    tracing::warn!(upstream = %me.servers[i].name, "DoH keep-alive PING unanswered; reconnecting");
                    me.forget(i, Some(id));
                    // Reconnect to the same upstream at once, on the same
                    // tunnel, so the next query finds a connection.
                    if me
                        .exit
                        .acquire()
                        .is_ok_and(|l| l.generation == lease.generation)
                    {
                        let _ = me.obtain(i, &lease);
                    }
                    return;
                }
            });
            tasks.push(keep.abort_handle());
        }
        let mut slot = lock(&self.slots[i]);
        if matches!(&*slot, Slot::Building { id: b, .. } if *b == id) {
            *slot = Slot::Ready(Conn {
                id,
                generation: lease.generation,
                send,
                tasks,
            });
            Ok(())
        } else {
            tasks.iter().for_each(AbortHandle::abort);
            Err("superseded".into())
        }
    }

    /// Waits up to `limit` for a build of upstream `i` to finish.
    async fn wait(
        &self,
        i: usize,
        mut rx: watch::Receiver<Option<Result<(), String>>>,
        lease: &Lease,
        limit: Duration,
    ) -> Wait {
        let done = tokio::time::timeout(limit, rx.wait_for(|r| r.is_some())).await;
        match done {
            Err(_) => Wait::TimedOut,
            Ok(Err(_)) => Wait::Failed("build abandoned".into()),
            Ok(Ok(r)) => match r.clone() {
                Some(Err(e)) => Wait::Failed(e),
                _ => match &*lock(&self.slots[i]) {
                    Slot::Ready(c) if c.generation == lease.generation => {
                        Wait::Ready(c.id, c.send.clone())
                    }
                    _ => Wait::Failed("connection closed".into()),
                },
            },
        }
    }

    /// Drops the connection to upstream `i` (if it is still `id`, or any
    /// with `None`).
    fn forget(&self, i: usize, id: Option<u64>) {
        let mut slot = lock(&self.slots[i]);
        let matches = match &*slot {
            Slot::Ready(c) => id.is_none_or(|id| c.id == id),
            _ => false,
        };
        if matches && let Slot::Ready(c) = std::mem::replace(&mut *slot, Slot::Empty) {
            c.tasks.iter().for_each(AbortHandle::abort);
        }
    }

    /// One query on upstream `i`, within `deadline`. `Ok(Err)`: an answer
    /// that does not count (REFUSED/SERVFAIL). `Err((reason, failed))`:
    /// `failed` says the upstream failed, rather than being still busy
    /// connecting.
    async fn attempt(
        &self,
        i: usize,
        lease: &Lease,
        query: &[u8],
        deadline: Instant,
    ) -> Result<Vec<u8>, (String, bool)> {
        let left = || deadline.saturating_duration_since(Instant::now());
        let step = self.opts.attempt_timeout;
        let mut reconnected = false;
        let mut obtained = self.obtain(i, lease);
        loop {
            let (id, send, fresh) = match obtained {
                Obtain::Ready(id, send) => (id, send, false),
                Obtain::Join(rx) => {
                    // A build already under way: wait for it, keeping one
                    // attempt's time for a detour.
                    let limit = left().saturating_sub(step).max(step).min(left());
                    match self.wait(i, rx, lease, limit).await {
                        Wait::Ready(id, send) => (id, send, true),
                        Wait::Failed(e) => return Err((e, true)),
                        Wait::TimedOut => return Err(("still connecting".into(), false)),
                    }
                }
                Obtain::Started(rx) => match self.wait(i, rx, lease, step.min(left())).await {
                    Wait::Ready(id, send) => (id, send, true),
                    Wait::Failed(e) => return Err((e, true)),
                    Wait::TimedOut => return Err(("still connecting".into(), false)),
                },
            };
            let limit = step.min(left());
            let r = tokio::time::timeout(limit, post(&self.servers[i], send, query)).await;
            let e = match r {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(e)) => e,
                Err(_) => "timeout".into(),
            };
            self.forget(i, Some(id));
            if fresh || reconnected || left().is_zero() {
                return Err((e, true));
            }
            // The connection was open before this query and failed it:
            // reconnect to the same upstream once before moving on.
            tracing::debug!(upstream = %self.servers[i].name, error = %e, "DoH request failed on an open connection; reconnecting");
            reconnected = true;
            obtained = self.obtain(i, lease);
        }
    }

    async fn exchange_inner(&self, lease: &Lease, query: &[u8]) -> Result<Vec<u8>, String> {
        let deadline = Instant::now() + self.opts.budget;
        let n = self.servers.len();
        let start = self.preferred();
        let mut preferred_failed = false;
        let mut last = String::from("no attempt");
        for k in 0..2 * n {
            let i = (start + k) % n;
            if Instant::now() >= deadline {
                break;
            }
            let failure = match self.attempt(i, lease, query, deadline).await {
                Ok(resp) => match upstream_declined(&resp) {
                    Some(why) => (why.to_string(), true),
                    None => {
                        if i == start || preferred_failed {
                            self.preferred.store(i, Ordering::Relaxed);
                        }
                        return Ok(resp);
                    }
                },
                Err(f) => f,
            };
            if failure.1 && i == start {
                preferred_failed = true;
            }
            last = failure.0;
            tracing::warn!(upstream = %self.servers[i].name, attempt = k + 1, error = %last, "DoH attempt failed");
        }
        Err(format!("every DoH upstream failed: {last}"))
    }
}

impl Upstream for DohClient {
    fn exchange<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let lease = self.exit.acquire().map_err(str::to_string)?;
            tokio::select! {
                r = self.exchange_inner(&lease, query) => r,
                _ = lease.cut.cancelled() => Err(lease.cut.reason().to_string()),
            }
        })
    }
}

/// The tunnel probe (readiness and watchdog): one A query for [`PROBE_NAME`]
/// over DNS over HTTPS through the tunnel. Success = a DNS response to it with
/// rcode NOERROR, so data crossed both ways.
///
/// - The readiness probe connects cold (tunnel connect, TLS, HTTP/2). The
///   connection is kept for that tunnel's later probes, which reuse it; if a
///   query on it fails or takes over 10 s, the probe reconnects once (cold,
///   with the rest of its limit) before it fails.
/// - A cold connect tries the upstreams in turn, starting with the one that
///   last answered: an upstream that refuses this exit (REFUSED, SERVFAIL, an
///   HTTP error) is followed by the next, so a live tunnel is not discarded
///   because one resolver will not serve its exit.
/// - Errors name the stage: `tcp`, `tls`, `h2` or `dns`, then the upstream
///   and what happened; [`Prober::stage`] says where a probe that ran out of
///   time was. The time limit is the exit's (`ExitOptions::probe_timeout`,
///   `ready_probe_timeout`).
pub struct DohProbe {
    servers: Vec<DohServer>,
    wrap: Arc<dyn Wrap>,
    next: AtomicUsize,
    query: Vec<u8>,
    warm: Mutex<Option<ProbeConn>>,
    stage: Mutex<Option<String>>,
    /// How long a query on the reused connection may take before the probe
    /// gives up on it and reconnects (the rest of the probe's limit is for
    /// the reconnect).
    reuse_limit: Duration,
}

struct ProbeConn {
    generation: u64,
    upstream: usize,
    send: SendRequest<Bytes>,
    driver: AbortHandle,
}

impl Drop for ProbeConn {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl DohProbe {
    pub fn new(servers: Vec<DohServer>, wrap: Arc<dyn Wrap>) -> Self {
        assert!(!servers.is_empty(), "DohProbe needs an upstream");
        DohProbe {
            servers,
            wrap,
            next: AtomicUsize::new(0),
            query: dnsmsg::build_query_with_id(0x5052, PROBE_NAME, QTYPE_A),
            warm: Mutex::new(None),
            stage: Mutex::new(None),
            reuse_limit: Duration::from_secs(10),
        }
    }

    /// See [`DohProbe`]'s `reuse_limit` (default 10 s of the 20 s probe).
    pub fn with_reuse_limit(mut self, limit: Duration) -> Self {
        self.reuse_limit = limit;
        self
    }

    fn at(&self, stage: &str, i: usize) {
        *lock(&self.stage) = Some(format!("{stage} {}", self.servers[i].name));
    }

    /// The query on an open connection; the error is the `dns` stage's.
    async fn ask(&self, i: usize, send: SendRequest<Bytes>) -> Result<(), String> {
        self.at("dns", i);
        let server = &self.servers[i];
        // HTTP/2 opens lazily: a connection-level error shows up on the
        // first request and belongs to the h2 stage.
        let resp = post(server, send, &self.query).await.map_err(|e| {
            let stage = if e.starts_with("http/2") { "h2" } else { "dns" };
            format!("{stage} {}: {e}", server.name)
        })?;
        let a = dnsmsg::parse_answer(&resp, PROBE_NAME)
            .map_err(|e| format!("dns {}: {e}", server.name))?;
        if a.rcode != dnsmsg::RCODE_NOERROR {
            let what = match a.rcode {
                dnsmsg::RCODE_REFUSED => "answered REFUSED".to_string(),
                dnsmsg::RCODE_SERVFAIL => "answered SERVFAIL".to_string(),
                r => format!("answered rcode {r}"),
            };
            return Err(format!("dns {}: {what}", server.name));
        }
        Ok(())
    }

    /// A cold connection to upstream `i` and one query on it.
    async fn cold(&self, tunnel: &dyn Tunnel, generation: u64, i: usize) -> Result<(), String> {
        let server = &self.servers[i];
        self.at("tcp", i);
        let stream = match tunnel.tcp_connect(server.addr).await {
            Ok(s) => s,
            Err(DialError::Unreachable(e)) => return Err(format!("tcp {}: {e}", server.name)),
            Err(DialError::TunnelDown(r)) => {
                return Err(format!("tcp {}: tunnel down: {r}", server.name));
            }
        };
        self.at("tls", i);
        let tls = self
            .wrap
            .wrap(stream, &server.name)
            .await
            .map_err(|e| format!("tls {}: {e}", server.name))?;
        self.at("h2", i);
        let (send, connection) = h2::client::handshake(tls)
            .await
            .map_err(|e| format!("h2 {}: {e}", server.name))?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        })
        .abort_handle();
        let conn = ProbeConn {
            generation,
            upstream: i,
            send: send.clone(),
            driver,
        };
        self.ask(i, send).await?;
        *lock(&self.warm) = Some(conn);
        Ok(())
    }
}

impl Prober for DohProbe {
    fn probe<'a>(
        &'a self,
        tunnel: &'a dyn Tunnel,
        generation: u64,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            // The tunnel's open probe connection, if any.
            let open = {
                let mut w = lock(&self.warm);
                match w.as_ref() {
                    Some(c) if c.generation == generation => Some((c.upstream, c.send.clone())),
                    _ => {
                        *w = None;
                        None
                    }
                }
            };
            let mut errors = Vec::new();
            if let Some((i, send)) = open {
                let asked = tokio::time::timeout(self.reuse_limit, self.ask(i, send))
                    .await
                    .unwrap_or_else(|_| {
                        Err(format!(
                            "timeout at dns {} after {} ms",
                            self.servers[i].name,
                            self.reuse_limit.as_millis()
                        ))
                    });
                match asked {
                    Ok(()) => return Ok(()),
                    Err(e) => {
                        // Reconnect once (cold) before calling it a failure.
                        *lock(&self.warm) = None;
                        errors.push(format!("{e} (open connection; reconnecting)"));
                    }
                }
            }
            let n = self.servers.len();
            let start = self.next.load(Ordering::Relaxed);
            for k in 0..n {
                let i = (start + k) % n;
                match self.cold(tunnel, generation, i).await {
                    Ok(()) => {
                        self.next.store(i, Ordering::Relaxed);
                        return Ok(());
                    }
                    Err(e) => errors.push(e),
                }
            }
            self.next.store((start + 1) % n, Ordering::Relaxed);
            // The cold attempts' errors come first: they say where the tunnel
            // stands now.
            let first = usize::from(open_failed(&errors));
            errors.rotate_left(first);
            Err(errors.join("; "))
        })
    }

    fn stage(&self) -> Option<String> {
        lock(&self.stage).clone()
    }
}

fn open_failed(errors: &[String]) -> bool {
    errors
        .first()
        .is_some_and(|e| e.ends_with("(open connection; reconnecting)"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_probe_waits_long_enough_on_its_open_connection() {
        // Live (runs/diag-20261221-152824): with gaps skipped, a query on an
        // open connection took up to 9.9 s, and a cold reconnect (TCP, TLS,
        // HTTP/2) up to 14.6 s. A 4 s limit failed probes on working tunnels.
        let p = super::DohProbe::new(
            super::parse_servers(super::DEFAULT_SERVERS).unwrap(),
            std::sync::Arc::new(super::TlsWrap::new().unwrap()),
        );
        assert_eq!(p.reuse_limit, std::time::Duration::from_secs(10));
    }

    use super::*;

    #[test]
    fn parses_upstreams() {
        let s = parse_servers(DEFAULT_SERVERS).unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].addr, "9.9.9.10:443".parse().unwrap());
        assert_eq!(s[0].name, "dns10.quad9.net");
        assert_eq!(s[0].path, "/dns-query");
        assert_eq!(s[1].name, "cloudflare-dns.com");
        let s: DohServer = "149.112.112.112=dns.quad9.net/q".parse().unwrap();
        assert_eq!(s.addr, "149.112.112.112:443".parse().unwrap());
        assert_eq!(s.path, "/q");
        assert!("dns.quad9.net=dns.quad9.net".parse::<DohServer>().is_err());
        assert!("9.9.9.9".parse::<DohServer>().is_err());
        assert!(parse_servers("").is_err());
    }

    #[test]
    fn tls_configuration_builds() {
        assert!(TlsWrap::new().is_ok());
    }

    #[test]
    fn a_response_must_match_the_query() {
        let q = dnsmsg::build_query_with_id(9, "a.test", QTYPE_A);
        let ok = dnsmsg::upstream_response(9, "a.test", 0, &[], 0);
        assert!(check_response(&q, &ok).is_ok());
        assert!(check_response(&q, &ok[..11]).is_err(), "short");
        assert!(check_response(&q, &q).is_err(), "QR not set");
        let other = dnsmsg::upstream_response(10, "a.test", 0, &[], 0);
        assert!(check_response(&q, &other).is_err(), "another ID");
    }

    // TLS against a local server inside an in-memory pipe (no socket): a
    // self-signed certificate fails, a valid chain for another name fails,
    // a valid chain for the right name passes. The test CA is trusted
    // through `TlsWrap::with_roots`; the binary's roots are Mozilla's.
    mod tls {
        use super::*;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        const CA: &[u8] = include_bytes!("../tests/certs/ca.der");
        const LEAF: &[u8] = include_bytes!("../tests/certs/doh-test.der");
        const LEAF_KEY: &[u8] = include_bytes!("../tests/certs/doh-test.key.der");
        const SELF: &[u8] = include_bytes!("../tests/certs/self-signed.der");
        const SELF_KEY: &[u8] = include_bytes!("../tests/certs/self-signed.key.der");

        fn client() -> TlsWrap {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(CertificateDer::from(CA.to_vec())).unwrap();
            TlsWrap::with_roots(roots).unwrap()
        }

        /// Runs a TLS server (ALPN h2) with `chain`/`key` on one end of a
        /// pipe and returns the other end.
        fn server(chain: Vec<&'static [u8]>, key: &'static [u8]) -> BoxStream {
            let (near, far) = tokio::io::duplex(64 * 1024);
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    chain
                        .into_iter()
                        .map(|c| CertificateDer::from(c.to_vec()))
                        .collect(),
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec())),
                )
                .unwrap();
            cfg.alpn_protocols = vec![b"h2".to_vec()];
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
            tokio::spawn(async move {
                if let Ok(mut s) = acceptor.accept(far).await {
                    use tokio::io::AsyncReadExt;
                    let mut b = [0u8; 64];
                    let _ = s.read(&mut b).await;
                }
            });
            Box::new(near)
        }

        #[tokio::test]
        async fn a_valid_chain_for_the_right_name_passes() {
            let s = server(vec![LEAF, CA], LEAF_KEY);
            let r = client().wrap(s, "doh.test").await;
            assert!(r.is_ok(), "{:?}", r.err());
        }

        #[tokio::test]
        async fn a_valid_chain_for_another_name_fails() {
            let s = server(vec![LEAF, CA], LEAF_KEY);
            let e = client()
                .wrap(s, "other.test")
                .await
                .err()
                .expect("must fail");
            assert!(e.to_string().contains("certificate"), "{e}");
        }

        #[tokio::test]
        async fn a_self_signed_certificate_fails() {
            let s = server(vec![SELF], SELF_KEY);
            let e = client().wrap(s, "doh.test").await.err().expect("must fail");
            assert!(e.to_string().contains("certificate"), "{e}");
        }

        #[tokio::test]
        async fn production_roots_do_not_trust_the_test_ca() {
            let s = server(vec![LEAF, CA], LEAF_KEY);
            assert!(TlsWrap::new().unwrap().wrap(s, "doh.test").await.is_err());
        }
    }
}
