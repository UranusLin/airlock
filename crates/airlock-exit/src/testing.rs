//! Fakes for tests: a tunnel that echoes in memory (or answers DNS over
//! HTTP/2), a resolver with a fixed table, a DNS upstream with a fixed table,
//! and a pass-through in place of TLS. None touches the network. Not used by
//! the binary.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::dns::Upstream;
use crate::dnsmsg;
use crate::doh::Wrap;
use crate::resolver::Resolver;
use crate::tunnel::{BoxFuture, BoxStream, DialError, Tunnel, TunnelFactory};

/// How the fake tunnel answers a dial to one destination.
#[derive(Clone, Copy, Debug)]
pub enum Behavior {
    /// Connects; the far end echoes every byte.
    Echo,
    /// The dial never completes.
    Hang,
    /// The far end refuses.
    Refuse,
    /// Connects; the far end reads and discards, never writes and never
    /// closes, not even after the client's end of stream.
    HoldOpen,
    /// Connects; the far end sends these bytes, ends its sending side, then
    /// reads and discards without ever closing.
    SendAndHalfClose(&'static [u8]),
    /// Like `Echo`, but the near end's shutdown behaves like the Nym tunnel's
    /// stream (tokio-smoltcp): it sends the end of stream at once, then stays
    /// pending until the socket is fully closed, which here is never.
    EchoSlowShutdown,
    /// Like `Echo`, but the dial completes only after this long.
    EchoAfter(std::time::Duration),
    /// Connects; the far end is an HTTP/2 DNS-over-HTTPS server (no TLS: use
    /// [`PlainWrap`]). It answers a POST `application/dns-message` with
    /// `200` and the function's message, or `500` if the function returns an
    /// empty message.
    DohH2(fn(&[u8]) -> Vec<u8>),
    /// Like `DohH2`, but the dial completes only after this long.
    DohH2After(std::time::Duration, fn(&[u8]) -> Vec<u8>),
    /// An HTTP/2 server whose reply (status, content type, body) is the
    /// function's, for answers that are not what a DoH client expects.
    DohH2Custom(fn(&[u8]) -> DohReply),
    /// Like `DohH2`, but after its first answer the server stops reading
    /// the connection: later requests and keep-alive PINGs go unanswered,
    /// as on a tunnel that stopped carrying data.
    DohH2Mute(fn(&[u8]) -> Vec<u8>),
    /// Like `DohH2`, but the server closes each connection after this many
    /// answers.
    DohH2Limit(usize, fn(&[u8]) -> Vec<u8>),
}

/// What [`Behavior::DohH2Custom`] answers: HTTP status, content type, body.
pub type DohReply = (u16, &'static str, Vec<u8>);

/// How the fake DoH server treats a connection.
#[derive(Clone, Copy)]
enum DohMode {
    Normal,
    Mute,
    Limit(usize),
}

#[derive(Default)]
struct Shared {
    behavior: Mutex<HashMap<SocketAddrV4, Behavior>>,
    dialed: Mutex<Vec<SocketAddrV4>>,
    doh_requests: AtomicUsize,
}

pub struct FakeTunnel {
    shared: Arc<Shared>,
    dead: watch::Sender<Option<String>>,
    /// Dials report the tunnel down, but [`Tunnel::closed`] does not fire:
    /// only a dial can tell the exit.
    dials_down: Mutex<Option<String>>,
}

impl FakeTunnel {
    /// Simulates the tunnel dying on its own.
    pub fn fail(&self, reason: &str) {
        self.dead.send_replace(Some(reason.to_string()));
    }

    /// Simulates a tunnel whose death only a dial notices (the bridge
    /// channels closed): later dials return `TunnelDown`.
    pub fn fail_dials(&self, reason: &str) {
        *self.dials_down.lock().unwrap() = Some(reason.to_string());
    }

    /// True once [`Tunnel::shutdown`] has been called on this tunnel.
    pub fn is_shut_down(&self) -> bool {
        self.dead.borrow().as_deref() == Some("shut down")
    }
}

impl FakeTunnel {
    fn doh(&self, reply: Reply, mode: DohMode) -> BoxStream {
        let (near, far) = tokio::io::duplex(64 * 1024);
        tokio::spawn(fake_doh_server(far, reply, mode, self.shared.clone()));
        Box::new(near) as BoxStream
    }
}

#[derive(Clone, Copy)]
enum Reply {
    Plain(fn(&[u8]) -> Vec<u8>),
    Custom(fn(&[u8]) -> DohReply),
}

impl Tunnel for FakeTunnel {
    fn ipr(&self) -> Option<String> {
        Some("fake.client@fakegateway".into())
    }

    fn tcp_connect(&self, addr: SocketAddrV4) -> BoxFuture<'_, Result<BoxStream, DialError>> {
        Box::pin(async move {
            if let Some(r) = self.dead.borrow().clone() {
                return Err(DialError::TunnelDown(r));
            }
            if let Some(r) = self.dials_down.lock().unwrap().clone() {
                return Err(DialError::TunnelDown(r));
            }
            self.shared.dialed.lock().unwrap().push(addr);
            let b = self
                .shared
                .behavior
                .lock()
                .unwrap()
                .get(&addr)
                .copied()
                .unwrap_or(Behavior::Echo);
            match b {
                Behavior::Echo => {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(far);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                    Ok(Box::new(near) as BoxStream)
                }
                Behavior::HoldOpen => {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(hold_open(far, None));
                    Ok(Box::new(near) as BoxStream)
                }
                Behavior::SendAndHalfClose(bytes) => {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(hold_open(far, Some(bytes)));
                    Ok(Box::new(near) as BoxStream)
                }
                Behavior::EchoSlowShutdown => {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(far);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                    Ok(Box::new(SlowShutdown {
                        inner: near,
                        sent: false,
                    }) as BoxStream)
                }
                Behavior::EchoAfter(d) => {
                    tokio::time::sleep(d).await;
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(far);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                    Ok(Box::new(near) as BoxStream)
                }
                Behavior::DohH2After(d, handler) => {
                    tokio::time::sleep(d).await;
                    Ok(self.doh(Reply::Plain(handler), DohMode::Normal))
                }
                Behavior::DohH2(handler) => Ok(self.doh(Reply::Plain(handler), DohMode::Normal)),
                Behavior::DohH2Custom(f) => Ok(self.doh(Reply::Custom(f), DohMode::Normal)),
                Behavior::DohH2Mute(handler) => Ok(self.doh(Reply::Plain(handler), DohMode::Mute)),
                Behavior::DohH2Limit(n, handler) => {
                    Ok(self.doh(Reply::Plain(handler), DohMode::Limit(n)))
                }
                Behavior::Hang => std::future::pending().await,
                Behavior::Refuse => Err(DialError::Unreachable(
                    io::ErrorKind::ConnectionRefused.into(),
                )),
            }
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.dead.send_if_modified(|d| {
                if d.is_none() {
                    *d = Some("shut down".into());
                    true
                } else {
                    false
                }
            });
        })
    }

    fn closed(&self) -> BoxFuture<'_, String> {
        let mut rx = self.dead.subscribe();
        Box::pin(async move {
            match rx.wait_for(|d| d.is_some()).await {
                Ok(d) => d.clone().unwrap_or_default(),
                Err(_) => "dropped".into(),
            }
        })
    }
}

/// A stream whose shutdown sends the end of stream, then never completes.
struct SlowShutdown {
    inner: tokio::io::DuplexStream,
    sent: bool,
}

impl tokio::io::AsyncRead for SlowShutdown {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for SlowShutdown {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.sent {
            let _ = std::pin::Pin::new(&mut self.inner).poll_shutdown(cx);
            self.sent = true;
        }
        std::task::Poll::Pending
    }
}

/// Far end that never closes: optionally sends `greeting` and shuts down its
/// sending side, then reads until the near end goes away.
async fn hold_open(far: tokio::io::DuplexStream, greeting: Option<&'static [u8]>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut r, mut w) = tokio::io::split(far);
    if let Some(g) = greeting {
        let _ = w.write_all(g).await;
        let _ = w.shutdown().await;
    }
    let mut buf = [0u8; 1024];
    while let Ok(n) = r.read(&mut buf).await {
        if n == 0 {
            break;
        }
    }
    // End of stream from the near side: keep the write half open regardless.
    std::future::pending::<()>().await;
    drop(w);
}

async fn fake_doh_server(
    io: tokio::io::DuplexStream,
    reply: Reply,
    mode: DohMode,
    shared: Arc<Shared>,
) {
    let Ok(mut conn) = h2::server::handshake(io).await else {
        return;
    };
    let mut served = 0usize;
    while let Some(Ok((req, mut respond))) = conn.accept().await {
        served += 1;
        let shared = shared.clone();
        let task = tokio::spawn(async move {
            shared.doh_requests.fetch_add(1, Ordering::SeqCst);
            let dns_post = req.method() == http::Method::POST
                && req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .is_some_and(|v| v == "application/dns-message");
            let mut body = req.into_body();
            let mut query = Vec::new();
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
                query.extend_from_slice(&chunk);
            }
            let (status, ctype, answer) = match (dns_post, reply) {
                (false, _) => (415, "text/plain", Vec::new()),
                (true, Reply::Custom(f)) => f(&query),
                (true, Reply::Plain(h)) => {
                    let a = h(&query);
                    let status = if a.is_empty() { 500 } else { 200 };
                    (status, "application/dns-message", a)
                }
            };
            let resp = http::Response::builder()
                .status(status)
                .header(http::header::CONTENT_TYPE, ctype)
                .body(())
                .unwrap();
            if let Ok(mut tx) = respond.send_response(resp, answer.is_empty())
                && !answer.is_empty()
            {
                let _ = tx.send_data(bytes::Bytes::from(answer), true);
            }
        });
        match mode {
            DohMode::Normal => {}
            DohMode::Mute => {
                // Let the first answer go out, then stop driving the
                // connection: nothing is read or answered any more.
                let _ = task.await;
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
                let _ = tokio::time::timeout_at(
                    deadline,
                    std::future::poll_fn(|cx| conn.poll_closed(cx)),
                )
                .await;
                std::future::pending::<()>().await;
            }
            DohMode::Limit(n) if served >= n => {
                let _ = task.await;
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(100),
                    std::future::poll_fn(|cx| conn.poll_closed(cx)),
                )
                .await;
                return;
            }
            DohMode::Limit(_) => {}
        }
    }
}

/// Builds [`FakeTunnel`]s. With the gate closed, builds wait until
/// [`FakeFactory::open_gate`].
pub struct FakeFactory {
    shared: Arc<Shared>,
    gate: watch::Sender<bool>,
    attempts: AtomicUsize,
    builds: AtomicUsize,
    current: Mutex<Option<Arc<FakeTunnel>>>,
    all: Mutex<Vec<Arc<FakeTunnel>>>,
    fail: Mutex<Option<String>>,
}

impl FakeFactory {
    pub fn new(gate_open: bool) -> Self {
        FakeFactory {
            shared: Arc::default(),
            gate: watch::channel(gate_open).0,
            attempts: AtomicUsize::new(0),
            builds: AtomicUsize::new(0),
            current: Mutex::new(None),
            all: Mutex::new(Vec::new()),
            fail: Mutex::new(None),
        }
    }

    /// Later builds fail with `reason` (after the gate); `None`: they succeed.
    pub fn fail_builds(&self, reason: Option<&str>) {
        *self.fail.lock().unwrap() = reason.map(str::to_owned);
    }

    pub fn open_gate(&self) {
        self.gate.send_replace(true);
    }

    /// Later builds wait (hang) until [`FakeFactory::open_gate`].
    pub fn close_gate(&self) {
        self.gate.send_replace(false);
    }

    /// Builds started, including those still waiting at the gate.
    pub fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }

    pub fn set_behavior(&self, addr: SocketAddrV4, b: Behavior) {
        self.shared.behavior.lock().unwrap().insert(addr, b);
    }

    /// Every address dialed, across all tunnels built.
    pub fn dialed(&self) -> Vec<SocketAddrV4> {
        self.shared.dialed.lock().unwrap().clone()
    }

    pub fn builds(&self) -> usize {
        self.builds.load(Ordering::SeqCst)
    }

    /// Requests answered by [`Behavior::DohH2`] servers.
    pub fn doh_requests(&self) -> usize {
        self.shared.doh_requests.load(Ordering::SeqCst)
    }

    /// The most recently built tunnel.
    pub fn current(&self) -> Option<Arc<FakeTunnel>> {
        self.current.lock().unwrap().clone()
    }

    /// Every tunnel built, in order.
    pub fn all(&self) -> Vec<Arc<FakeTunnel>> {
        self.all.lock().unwrap().clone()
    }
}

impl TunnelFactory for FakeFactory {
    fn build(&self) -> BoxFuture<'_, Result<Arc<dyn Tunnel>, String>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let mut rx = self.gate.subscribe();
            let _ = rx.wait_for(|open| *open).await;
            if let Some(e) = self.fail.lock().unwrap().clone() {
                return Err(e);
            }
            self.builds.fetch_add(1, Ordering::SeqCst);
            let t = Arc::new(FakeTunnel {
                shared: self.shared.clone(),
                dead: watch::channel(None).0,
                dials_down: Mutex::new(None),
            });
            *self.current.lock().unwrap() = Some(t.clone());
            self.all.lock().unwrap().push(t.clone());
            Ok(t as Arc<dyn Tunnel>)
        })
    }

    fn ipr(&self) -> String {
        "fake".into()
    }
}

/// Resolves names from a fixed table and records every query.
pub struct FakeResolver {
    table: HashMap<String, Ipv4Addr>,
    queries: Mutex<Vec<String>>,
}

impl FakeResolver {
    pub fn new(entries: &[(&str, [u8; 4])]) -> Self {
        FakeResolver {
            table: entries
                .iter()
                .map(|(n, ip)| (n.to_string(), Ipv4Addr::from(*ip)))
                .collect(),
            queries: Mutex::new(Vec::new()),
        }
    }

    pub fn queries(&self) -> Vec<String> {
        self.queries.lock().unwrap().clone()
    }
}

impl Resolver for FakeResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Vec<Ipv4Addr>, String>> {
        Box::pin(async move {
            self.queries.lock().unwrap().push(host.to_string());
            self.table
                .get(host)
                .map(|ip| vec![*ip])
                .ok_or_else(|| "nxdomain".to_string())
        })
    }
}

/// Hands the tunnel stream through unchanged, in place of TLS.
pub struct PlainWrap;

impl Wrap for PlainWrap {
    fn wrap<'a>(
        &'a self,
        stream: BoxStream,
        _name: &'a str,
    ) -> BoxFuture<'a, io::Result<BoxStream>> {
        Box::pin(async move { Ok(stream) })
    }
}

/// A DNS upstream with a fixed table (A records and TTL per name; any other
/// name is NXDOMAIN), or one answer for every name. Counts queries.
pub struct FakeUpstream {
    table: HashMap<String, (Vec<Ipv4Addr>, u32)>,
    negative: HashMap<String, (u8, Option<u32>)>,
    wildcard: Option<(Ipv4Addr, u32)>,
    calls: AtomicUsize,
    names: Mutex<Vec<String>>,
    raw: Mutex<Vec<Vec<u8>>>,
    failing: AtomicBool,
    delay_ms: AtomicU64,
}

impl FakeUpstream {
    pub fn new(entries: &[(&str, &[[u8; 4]], u32)]) -> Self {
        FakeUpstream {
            table: entries
                .iter()
                .map(|(n, ips, ttl)| {
                    (
                        n.to_string(),
                        (ips.iter().map(|ip| Ipv4Addr::from(*ip)).collect(), *ttl),
                    )
                })
                .collect(),
            negative: HashMap::new(),
            wildcard: None,
            calls: AtomicUsize::new(0),
            names: Mutex::new(Vec::new()),
            raw: Mutex::new(Vec::new()),
            failing: AtomicBool::new(false),
            delay_ms: AtomicU64::new(0),
        }
    }

    /// Every name resolves to `ip` with `ttl`.
    pub fn wildcard(ip: [u8; 4], ttl: u32) -> Self {
        FakeUpstream {
            wildcard: Some((ip.into(), ttl)),
            ..Self::new(&[])
        }
    }

    /// `name` gets `rcode` with no answer, and an SOA with `soa_ttl` if given.
    pub fn with_negative(mut self, name: &str, rcode: u8, soa_ttl: Option<u32>) -> Self {
        self.negative.insert(name.to_string(), (rcode, soa_ttl));
        self
    }

    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Every query received, as sent.
    pub fn raw_queries(&self) -> Vec<Vec<u8>> {
        self.raw.lock().unwrap().clone()
    }

    /// Names asked, in order.
    pub fn names(&self) -> Vec<String> {
        self.names.lock().unwrap().clone()
    }

    pub fn set_failing(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    pub fn set_delay(&self, d: std::time::Duration) {
        self.delay_ms.store(d.as_millis() as u64, Ordering::SeqCst);
    }
}

impl Upstream for FakeUpstream {
    fn exchange<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let q = dnsmsg::parse_query(query).map_err(|e| e.to_string())?;
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.names.lock().unwrap().push(q.name.clone());
            self.raw.lock().unwrap().push(query.to_vec());
            let delay = self.delay_ms.load(Ordering::SeqCst);
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            if self.failing.load(Ordering::SeqCst) {
                return Err("upstream down".into());
            }
            if let Some((rcode, soa)) = self.negative.get(&q.name) {
                return Ok(dnsmsg::upstream_negative(q.id, &q.name, *rcode, *soa));
            }
            let hit = self
                .table
                .get(&q.name)
                .cloned()
                .or_else(|| self.wildcard.map(|(ip, ttl)| (vec![ip], ttl)));
            Ok(match hit {
                Some((ips, ttl)) => dnsmsg::upstream_response(q.id, &q.name, 0, &ips, ttl),
                None => dnsmsg::upstream_response(q.id, &q.name, dnsmsg::RCODE_NXDOMAIN, &[], 0),
            })
        })
    }
}
