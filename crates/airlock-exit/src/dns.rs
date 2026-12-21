//! Names for the box, resolved through the tunnel.
//!
//! The firewall redirects every port-53 packet from the box (UDP and TCP, to
//! any address) to this module's listeners on the inner address. They answer
//! every query themselves; nothing is forwarded to the query's original
//! destination, and nothing is resolved by the exit container's own resolver
//! or on the host. A queries go to an [`Upstream`] (in the binary: DNS over
//! HTTPS through the tunnel, `doh.rs`); every other type gets an empty
//! NOERROR answer without crossing the mixnet.
//!
//! - Refused at once (SERVFAIL, logged `refused` with the tunnel's refusal
//!   reason) while the tunnel is not ready, even for a cached name, whatever
//!   the query type.
//! - Answers are cached by name with their TTL clamped to
//!   [`ResolverOptions::min_ttl`]..[`ResolverOptions::max_ttl`] (5 s..300 s);
//!   NXDOMAIN and empty answers too (SOA-derived TTL, else the minimum).
//!   Upstream failures are not cached.
//! - Identical lookups in flight share one upstream query.
//! - Every query from the box writes one flow-log line (`proto:"dns"`,
//!   `via:"dns"`, `host` = the name, `port` 53).
//! - The same resolver serves CONNECT/SOCKS5 names ([`Resolver`]) and
//!   remembers which name last resolved to an address, for the transparent
//!   listener's `host`.
//!
//! [`serve_udp_sink`] receives every other UDP datagram from the box (the
//! firewall redirects it to a second port) and logs it `proto:"udp"`,
//! `refused`, `udp_not_carried`. The original destination of a redirected
//! datagram cannot be read without privileges (`SO_ORIGINAL_DST` is TCP-only),
//! so those lines have `ip: null` and `port: 0`.
//!
//! This is the only module that may use `UdpSocket` (`tests/no_direct_dial.rs`
//! enforces it): sockets bound on the inner address that answer the sender and
//! never connect anywhere.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, watch};

use crate::dnsmsg::{self, QCLASS_IN, QTYPE_A};
use crate::flowlog::FlowLog;
use crate::resolver::Resolver;
use crate::state::{Exit, Phase};
use crate::tunnel::BoxFuture;

/// Where A queries are sent: one DNS message in, one DNS message out.
pub trait Upstream: Send + Sync {
    /// Sends `query` (wire format) and returns the response message, or why
    /// none came (a tunnel refusal such as `tunnel_stopped`, or a failure).
    fn exchange<'a>(&'a self, query: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>, String>>;
}

#[derive(Clone, Debug)]
pub struct ResolverOptions {
    /// Names kept in the cache.
    pub cache_entries: usize,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    /// UDP queries answered at the same time; beyond, SERVFAIL at once.
    pub max_queries: usize,
    /// Open DNS-over-TCP connections.
    pub tcp_conns: usize,
    /// A DNS-over-TCP connection with no query for this long is closed.
    pub tcp_idle: Duration,
}

impl Default for ResolverOptions {
    fn default() -> Self {
        ResolverOptions {
            cache_entries: 4096,
            min_ttl: Duration::from_secs(5),
            max_ttl: Duration::from_secs(300),
            max_queries: 256,
            tcp_conns: 64,
            tcp_idle: Duration::from_secs(10),
        }
    }
}

/// A finished lookup: NOERROR (possibly empty) or NXDOMAIN.
#[derive(Clone, Debug)]
struct Resolved {
    rcode: u8,
    addrs: Vec<Ipv4Addr>,
    expires: Instant,
}

impl Resolved {
    fn ttl_left(&self) -> u32 {
        self.expires
            .saturating_duration_since(Instant::now())
            .as_secs()
            .max(1) as u32
    }
}

type Outcome = Result<Resolved, &'static str>;

/// Names learned from answers, newest last, for the transparent listener.
struct Names {
    by_ip: HashMap<Ipv4Addr, String>,
    order: VecDeque<Ipv4Addr>,
    cap: usize,
}

pub struct TunnelResolver {
    me: Weak<TunnelResolver>,
    exit: Arc<Exit>,
    upstream: Arc<dyn Upstream>,
    log: Arc<FlowLog>,
    opts: ResolverOptions,
    cache: Mutex<HashMap<String, Resolved>>,
    inflight: Mutex<HashMap<String, watch::Receiver<Option<Outcome>>>>,
    names: Mutex<Names>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl TunnelResolver {
    pub fn new(
        exit: Arc<Exit>,
        upstream: Arc<dyn Upstream>,
        log: Arc<FlowLog>,
        opts: ResolverOptions,
    ) -> Arc<Self> {
        let cap = opts.cache_entries.max(1);
        Arc::new_cyclic(|me| TunnelResolver {
            me: me.clone(),
            exit,
            upstream,
            log,
            opts,
            cache: Mutex::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            names: Mutex::new(Names {
                by_ip: HashMap::new(),
                order: VecDeque::new(),
                cap,
            }),
        })
    }

    /// Names in the cache now (expired ones included until evicted).
    pub fn cache_len(&self) -> usize {
        lock(&self.cache).len()
    }

    /// Resolves `name` to A records: the tunnel's refusal while it is not
    /// ready, else the cache, else one upstream query shared by every caller
    /// asking for the same name meanwhile. The flag says "from the cache".
    async fn lookup_a(&self, name: &str) -> (Outcome, bool) {
        if self.exit.phase() != Phase::Ready {
            return (Err(self.exit.phase().refusal()), false);
        }
        if let Some(r) = lock(&self.cache).get(name)
            && r.expires > Instant::now()
        {
            return (Ok(r.clone()), true);
        }
        let mut rx = {
            let mut inflight = lock(&self.inflight);
            match inflight.get(name) {
                Some(rx) => rx.clone(),
                None => {
                    let (tx, rx) = watch::channel(None);
                    inflight.insert(name.to_string(), rx.clone());
                    // The query runs in its own task: a caller that goes
                    // away (a CONNECT client leaving) does not cancel it for
                    // the others, and the cache still fills.
                    if let Some(me) = self.me.upgrade() {
                        let name = name.to_string();
                        tokio::spawn(async move {
                            let out = me.fetch(&name).await;
                            if let Ok(r) = &out {
                                me.remember(&name, r);
                            }
                            lock(&me.inflight).remove(&name);
                            let _ = tx.send(Some(out));
                        });
                    }
                    rx
                }
            }
        };
        let out = match rx.wait_for(|o| o.is_some()).await {
            Ok(o) => o.clone().unwrap_or(Err("upstream_failed")),
            Err(_) => Err("upstream_failed"),
        };
        (out, false)
    }

    /// One upstream query for `name`, built by the exit (never the box's
    /// packet).
    async fn fetch(&self, name: &str) -> Outcome {
        let query = dnsmsg::build_query(name, QTYPE_A);
        let resp = match self.upstream.exchange(&query).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(name, error = %e, "DNS upstream failed");
                return Err(match e.as_str() {
                    "tunnel_not_ready" => "tunnel_not_ready",
                    "tunnel_failed" => "tunnel_failed",
                    "tunnel_stopped" => "tunnel_stopped",
                    _ => "upstream_failed",
                });
            }
        };
        let a = match dnsmsg::parse_answer(&resp, name) {
            Ok(a) => a,
            Err(e) => {
                tracing::warn!(name, error = %e, "unreadable DNS upstream answer");
                return Err("upstream_failed");
            }
        };
        if a.rcode != dnsmsg::RCODE_NOERROR && a.rcode != dnsmsg::RCODE_NXDOMAIN {
            tracing::warn!(name, rcode = a.rcode, "DNS upstream answered an error");
            return Err("upstream_failed");
        }
        let ttl = if a.addrs.is_empty() {
            a.negative_ttl
        } else {
            a.ttl
        };
        let ttl = Duration::from_secs(u64::from(ttl.unwrap_or(0)))
            .clamp(self.opts.min_ttl, self.opts.max_ttl);
        Ok(Resolved {
            rcode: a.rcode,
            addrs: a.addrs.iter().map(|(ip, _)| *ip).collect(),
            expires: Instant::now() + ttl,
        })
    }

    /// Caches a result and records its addresses' name.
    fn remember(&self, name: &str, r: &Resolved) {
        {
            let mut cache = lock(&self.cache);
            if cache.len() >= self.opts.cache_entries.max(1) && !cache.contains_key(name) {
                let now = Instant::now();
                cache.retain(|_, v| v.expires > now);
                while cache.len() >= self.opts.cache_entries.max(1) {
                    let Some(oldest) = cache
                        .iter()
                        .min_by_key(|(_, v)| v.expires)
                        .map(|(k, _)| k.clone())
                    else {
                        break;
                    };
                    cache.remove(&oldest);
                }
            }
            cache.insert(name.to_string(), r.clone());
        }
        let mut names = lock(&self.names);
        for ip in &r.addrs {
            if names.by_ip.insert(*ip, name.to_string()).is_none() {
                names.order.push_back(*ip);
            }
            while names.order.len() > names.cap {
                if let Some(old) = names.order.pop_front() {
                    names.by_ip.remove(&old);
                }
            }
        }
    }

    /// Answers one DNS message from the box and logs it. `None`: not even a
    /// header to answer.
    pub async fn answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let t0 = Instant::now();
        let mut flow = self.log.begin("dns", "dns");
        flow.set_port(53);
        let q = match dnsmsg::parse_query(packet) {
            Ok(q) => q,
            Err(_) => {
                flow.set_bytes(packet.len() as u64, 0);
                flow.refuse("bad_query");
                return dnsmsg::message_id(packet)
                    .map(|id| dnsmsg::build_error(id, dnsmsg::RCODE_FORMERR));
            }
        };
        if !q.name.is_empty() {
            flow.set_host(Some(q.name.clone()));
        }
        let refuse = |mut flow: crate::flowlog::Flow, rcode: u8, reason: &str| {
            let resp = dnsmsg::build_response(&q, rcode, &[]);
            flow.set_bytes(packet.len() as u64, resp.len() as u64);
            flow.refuse(reason);
            Some(resp)
        };
        // While the tunnel is not ready every query is SERVFAIL at once,
        // whatever its type.
        if self.exit.phase() != Phase::Ready {
            return refuse(flow, dnsmsg::RCODE_SERVFAIL, self.exit.phase().refusal());
        }
        if q.opcode != 0 {
            return refuse(flow, dnsmsg::RCODE_NOTIMP, "opcode_not_supported");
        }
        if q.qclass != QCLASS_IN {
            return refuse(flow, dnsmsg::RCODE_REFUSED, "class_not_carried");
        }
        if q.qtype != QTYPE_A {
            // AAAA and every other type: an empty NOERROR, nothing crosses.
            return refuse(flow, dnsmsg::RCODE_NOERROR, "type_not_carried");
        }
        let (out, cached) = self.lookup_a(&q.name).await;
        let r = match out {
            Ok(r) => r,
            Err(reason) => return refuse(flow, dnsmsg::RCODE_SERVFAIL, reason),
        };
        let ttl = r.ttl_left();
        let addrs: Vec<(Ipv4Addr, u32)> = r.addrs.iter().map(|ip| (*ip, ttl)).collect();
        let resp = dnsmsg::build_response(&q, r.rcode, &addrs);
        flow.set_ip(r.addrs.first().map(|ip| ip.to_string()));
        let reason = if r.rcode == dnsmsg::RCODE_NXDOMAIN {
            Some("nxdomain")
        } else if r.addrs.is_empty() {
            Some("no_a_record")
        } else if cached {
            Some("cache")
        } else {
            None
        };
        flow.tunnelled(
            reason,
            t0.elapsed().as_millis() as u64,
            packet.len() as u64,
            resp.len() as u64,
        );
        Some(resp)
    }
}

impl Resolver for TunnelResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Ipv4Addr, String>> {
        Box::pin(async move {
            match self.lookup_a(host).await.0 {
                Ok(r) if r.rcode == dnsmsg::RCODE_NXDOMAIN => Err("nxdomain".into()),
                Ok(r) => r.addrs.first().copied().ok_or_else(|| "no_a_record".into()),
                Err(reason) => Err(reason.into()),
            }
        })
    }

    fn name_for(&self, ip: Ipv4Addr) -> Option<String> {
        lock(&self.names).by_ip.get(&ip).cloned()
    }
}

/// Binds a UDP socket for [`serve_udp`] or [`serve_udp_sink`].
pub async fn bind_udp(addr: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind(addr).await
}

/// DNS over UDP: one task per datagram, the answer goes back to the sender.
pub async fn serve_udp(sock: UdpSocket, r: Arc<TunnelResolver>) {
    let sock = Arc::new(sock);
    let limit = Arc::new(Semaphore::new(r.opts.max_queries.max(1)));
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "DNS UDP receive failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let packet = buf[..n].to_vec();
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            let mut flow = r.log.begin("dns", "dns");
            flow.set_port(53);
            if let Ok(q) = dnsmsg::parse_query(&packet) {
                flow.set_host(Some(q.name.clone()));
                let resp = dnsmsg::build_response(&q, dnsmsg::RCODE_SERVFAIL, &[]);
                let _ = sock.send_to(&resp, peer).await;
            }
            flow.refuse("too_many_queries");
            continue;
        };
        let (sock, r) = (sock.clone(), r.clone());
        tokio::spawn(async move {
            if let Some(resp) = r.answer(&packet).await {
                let _ = sock.send_to(&resp, peer).await;
            }
            drop(permit);
        });
    }
}

/// DNS over TCP (two-byte length prefix), several queries per connection,
/// answered in order.
pub async fn serve_tcp(listener: TcpListener, r: Arc<TunnelResolver>) {
    let limit = Arc::new(Semaphore::new(r.opts.tcp_conns.max(1)));
    loop {
        match listener.accept().await {
            Ok((stream, _)) => {
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    let mut flow = r.log.begin("dns", "dns");
                    flow.set_port(53);
                    flow.refuse("too_many_connections");
                    drop(stream);
                    continue;
                };
                let r = r.clone();
                tokio::spawn(async move {
                    handle_tcp(stream, r).await;
                    drop(permit);
                });
            }
            Err(e) => {
                tracing::warn!(error = %e, "DNS TCP accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn handle_tcp(mut s: TcpStream, r: Arc<TunnelResolver>) {
    let idle = r.opts.tcp_idle;
    loop {
        let mut len = [0u8; 2];
        match tokio::time::timeout(idle, s.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let n = u16::from_be_bytes(len) as usize;
        let mut msg = vec![0u8; n];
        match tokio::time::timeout(idle, s.read_exact(&mut msg)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let Some(resp) = r.answer(&msg).await else {
            return;
        };
        let mut out = Vec::with_capacity(resp.len() + 2);
        out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        out.extend_from_slice(&resp);
        if s.write_all(&out).await.is_err() {
            return;
        }
    }
}

/// Lines per second the UDP sink writes; datagrams beyond are counted and
/// reported in the exit's own log, not the flow log.
const SINK_LINES_PER_SEC: u32 = 20;

/// Every non-DNS UDP datagram from the box: dropped (never answered, never
/// sent on) and logged `proto:"udp"`, `refused`, `udp_not_carried`.
pub async fn serve_udp_sink(sock: UdpSocket, log: Arc<FlowLog>) {
    let mut buf = vec![0u8; 2048];
    let mut window = Instant::now();
    let (mut lines, mut suppressed) = (0u32, 0u64);
    loop {
        let n = match sock.recv_from(&mut buf).await {
            Ok((n, _)) => n,
            Err(e) => {
                tracing::warn!(error = %e, "UDP sink receive failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if window.elapsed() >= Duration::from_secs(1) {
            if suppressed > 0 {
                tracing::warn!(
                    suppressed,
                    "UDP datagrams refused without a flow line (rate limit)"
                );
            }
            window = Instant::now();
            lines = 0;
            suppressed = 0;
        }
        if lines >= SINK_LINES_PER_SEC {
            suppressed += 1;
            continue;
        }
        lines += 1;
        let mut flow = log.begin("udp", "transparent");
        flow.set_bytes(n as u64, 0);
        flow.refuse("udp_not_carried");
    }
}
