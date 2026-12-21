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
//! An upstream that answers REFUSED or SERVFAIL counts as a failed attempt
//! (one upstream refused queries arriving from one Nym exit in a live run);
//! NXDOMAIN is an answer.
//!
//! The mixnet drops connections, so a query is tried on the upstream that
//! last answered, then the others, round-robin, each attempt limited to
//! [`DohOptions::attempt_timeout`] and all of them to [`DohOptions::budget`].
//! One warm connection per upstream is kept and reused; it belongs to one
//! tunnel generation and is cut with that generation's relays (stop, watchdog
//! failure), after which the next query reconnects through the new tunnel.

use std::io;
use std::net::SocketAddrV4;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::client::SendRequest;
use tokio::sync::Mutex;

use crate::dns::Upstream;
use crate::state::{Exit, Lease, Phase};
use crate::tunnel::{BoxFuture, BoxStream, DialError};

/// Quad9, then Cloudflare: two independent providers, by IP literal. Quad9's
/// unfiltered service (`9.9.9.10`, `dns10.quad9.net`): its filtered one
/// (`9.9.9.9`) answered NXDOMAIN for `bsc-testnet-rpc.publicnode.com` on
/// 2026-12-21 while the unfiltered one and Cloudflare resolved it.
pub const DEFAULT_SERVERS: &str = "9.9.9.10:443=dns10.quad9.net,1.1.1.1:443=cloudflare-dns.com";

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
    /// One attempt on one upstream: connect (if needed), TLS, HTTP/2, query.
    pub attempt_timeout: Duration,
    /// All attempts for one query.
    pub budget: Duration,
}

impl Default for DohOptions {
    fn default() -> Self {
        DohOptions {
            attempt_timeout: Duration::from_secs(5),
            budget: Duration::from_secs(12),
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
/// and Mozilla's root certificates (compiled in;
/// the system store is not read), ALPN `h2` required.
pub struct TlsWrap {
    connector: tokio_rustls::TlsConnector,
}

impl TlsWrap {
    pub fn new() -> Result<Self, String> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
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

struct Conn {
    id: u64,
    generation: u64,
    created: Instant,
    send: SendRequest<Bytes>,
}

pub struct DohClient {
    me: std::sync::Weak<DohClient>,
    exit: Arc<Exit>,
    servers: Vec<DohServer>,
    wrap: Arc<dyn Wrap>,
    opts: DohOptions,
    conns: Vec<Mutex<Option<Conn>>>,
    preferred: AtomicUsize,
    next_id: AtomicU64,
}

impl DohClient {
    pub fn new(
        exit: Arc<Exit>,
        servers: Vec<DohServer>,
        wrap: Arc<dyn Wrap>,
        opts: DohOptions,
    ) -> Arc<Self> {
        assert!(!servers.is_empty(), "DohClient needs an upstream");
        let conns = servers.iter().map(|_| Mutex::new(None)).collect();
        Arc::new_cyclic(|me| DohClient {
            me: me.clone(),
            exit,
            servers,
            wrap,
            opts,
            conns,
            preferred: AtomicUsize::new(0),
            next_id: AtomicU64::new(1),
        })
    }

    /// Opens the connection to the preferred upstream now, if the tunnel is
    /// ready, so the first query does not pay for it. True if it is open.
    pub async fn warm(&self) -> bool {
        let Ok(lease) = self.exit.acquire() else {
            return false;
        };
        let i = self.preferred.load(Ordering::Relaxed);
        match tokio::time::timeout(self.opts.attempt_timeout, self.conn(i, &lease)).await {
            Ok(Ok(_)) => {
                tracing::info!(upstream = %self.servers[i].name, "DoH connection warm");
                true
            }
            Ok(Err(e)) => {
                tracing::warn!(upstream = %self.servers[i].name, error = %e, "DoH warm-up failed");
                self.preferred
                    .store((i + 1) % self.servers.len(), Ordering::Relaxed);
                false
            }
            Err(_) => {
                tracing::warn!(upstream = %self.servers[i].name, "DoH warm-up timed out");
                self.preferred
                    .store((i + 1) % self.servers.len(), Ordering::Relaxed);
                false
            }
        }
    }

    /// Warms up every time the tunnel becomes ready (first build, start,
    /// rebuild after the watchdog), retrying up to 6 times, alternating
    /// upstreams, while the tunnel stays ready.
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

    /// The connection to upstream `i` on the lease's tunnel: the warm one if
    /// it belongs to this generation, else a new one. A new connection is
    /// built in its own task (limited to three attempt timeouts), so an
    /// attempt that times out does not throw it away: the next attempt on
    /// this upstream waits for it and uses it.
    async fn conn(&self, i: usize, lease: &Lease) -> Result<(u64, SendRequest<Bytes>), String> {
        let Some(me) = self.me.upgrade() else {
            return Err("client dropped".into());
        };
        let lease = Lease {
            tunnel: lease.tunnel.clone(),
            cut: lease.cut.clone(),
            generation: lease.generation,
        };
        let limit = self.opts.attempt_timeout * 3;
        let task = tokio::spawn(async move {
            match tokio::time::timeout(limit, me.connect_slot(i, &lease)).await {
                Ok(r) => r,
                Err(_) => Err("connect took too long".into()),
            }
        });
        task.await.unwrap_or_else(|e| Err(e.to_string()))
    }

    async fn connect_slot(
        &self,
        i: usize,
        lease: &Lease,
    ) -> Result<(u64, SendRequest<Bytes>), String> {
        let mut slot = self.conns[i].lock().await;
        if let Some(c) = slot.as_ref()
            && c.generation == lease.generation
        {
            return Ok((c.id, c.send.clone()));
        }
        *slot = None;
        let server = &self.servers[i];
        let stream = match lease.tunnel.tcp_connect(server.addr).await {
            Ok(s) => s,
            Err(DialError::Unreachable(e)) => return Err(format!("connect: {e}")),
            Err(DialError::TunnelDown(r)) => {
                self.exit.report_failure(lease.generation, &r).await;
                return Err("tunnel_failed".into());
            }
        };
        let tls = self
            .wrap
            .wrap(stream, &server.name)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        let (send, connection) = h2::client::handshake(tls)
            .await
            .map_err(|e| format!("http/2: {e}"))?;
        let cut = lease.cut.clone();
        tokio::spawn(async move {
            tokio::select! {
                r = connection => {
                    if let Err(e) = r {
                        tracing::debug!(error = %e, "DoH connection ended");
                    }
                }
                _ = cut.cancelled() => {}
            }
        });
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        *slot = Some(Conn {
            id,
            generation: lease.generation,
            created: Instant::now(),
            send: send.clone(),
        });
        Ok((id, send))
    }

    /// Drops the warm connection to upstream `i` (if it is still `id`, or any
    /// with `None`).
    async fn forget(&self, i: usize, id: Option<u64>) {
        let mut slot = self.conns[i].lock().await;
        if slot
            .as_ref()
            .is_some_and(|c| id.is_none_or(|id| c.id == id))
        {
            *slot = None;
        }
    }

    async fn request(
        &self,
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
        Ok(out)
    }

    async fn attempt(&self, i: usize, lease: &Lease, query: &[u8]) -> Result<Vec<u8>, String> {
        let (id, send) = self.conn(i, lease).await?;
        let r = self.request(&self.servers[i], send, query).await;
        if r.is_err() {
            self.forget(i, Some(id)).await;
        }
        r
    }
}

impl Upstream for DohClient {
    fn exchange<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>> {
        Box::pin(async move {
            let lease = self.exit.acquire().map_err(str::to_string)?;
            let deadline = Instant::now() + self.opts.budget;
            let n = self.servers.len();
            let start = self.preferred.load(Ordering::Relaxed);
            let mut last = String::from("no attempt");
            for k in 0..2 * n {
                let i = (start + k) % n;
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let limit = self.opts.attempt_timeout.min(left);
                let attempt_started = Instant::now();
                let attempt = tokio::time::timeout(limit, self.attempt(i, &lease, query));
                let result = tokio::select! {
                    r = attempt => r,
                    _ = lease.cut.cancelled() => return Err(lease.cut.reason().to_string()),
                };
                match result {
                    // An upstream that refuses this exit's address (seen
                    // live: REFUSED from one upstream through one Nym exit)
                    // or fails the query: try the next one, keep the
                    // connection.
                    Ok(Ok(resp)) if matches!(resp.get(3).map(|b| b & 0x0f), Some(2 | 5)) => {
                        let rcode = resp[3] & 0x0f;
                        last = if rcode == 5 {
                            "answered REFUSED".into()
                        } else {
                            "answered SERVFAIL".into()
                        };
                    }
                    Ok(Ok(resp)) => {
                        self.preferred.store(i, Ordering::Relaxed);
                        return Ok(resp);
                    }
                    Ok(Err(e)) => last = e,
                    Err(_) => {
                        // A connection that was there before the attempt and
                        // stopped answering is not reused; one still being
                        // built is left to finish.
                        if let Ok(mut slot) = self.conns[i].try_lock()
                            && slot.as_ref().is_some_and(|c| c.created < attempt_started)
                        {
                            *slot = None;
                        }
                        last = "timeout".into();
                    }
                }
                tracing::warn!(upstream = %self.servers[i].name, attempt = k + 1, error = %last, "DoH attempt failed");
            }
            Err(format!("every DoH upstream failed: {last}"))
        })
    }
}

#[cfg(test)]
mod tests {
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
}
