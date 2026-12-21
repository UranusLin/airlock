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
//!   [`ResolverOptions::min_ttl`]..[`ResolverOptions::max_ttl`] (5 s..300 s).
//!   Negative answers (NXDOMAIN, an empty NOERROR, an upstream FORMERR) are
//!   cached too, with their SOA-derived TTL (else the minimum) clamped to
//!   `min_ttl`..[`ResolverOptions::max_negative_ttl`] (5 s..60 s). Upstream
//!   failures are not cached.
//! - The name goes upstream byte for byte as the box sent it (no text
//!   round trip); names over 255 octets on the wire are FORMERR.
//! - Identical lookups in flight share one upstream query.
//! - Every query from the box writes one flow-log line (`proto:"dns"`,
//!   `via:"dns"`, `host` = the name, `port` 53), except AAAA queries answered
//!   with an empty NOERROR, which are only counted (`aaaa_empty` in `/state`).
//!   Cheap refusals are aggregated by the flow log.
//! - The same resolver serves CONNECT/SOCKS5 names ([`Resolver`]) and
//!   remembers which name last resolved to an address, for the transparent
//!   listener's `host`.
//!
//! The UDP sockets themselves live in `udp.rs`, the only module allowed to
//! use `UdpSocket`.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};

use crate::dnsmsg::{self, QCLASS_IN, QTYPE_A, QTYPE_AAAA};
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
    /// Upper bound for caching a negative answer.
    pub max_negative_ttl: Duration,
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
            max_negative_ttl: Duration::from_secs(60),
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

    /// How long `name` (text form) stays cached from now, if it is.
    pub fn cached_ttl(&self, name: &str) -> Option<Duration> {
        lock(&self.cache)
            .get(name)
            .map(|r| r.expires.saturating_duration_since(Instant::now()))
    }

    /// The flow log this resolver writes to.
    pub fn log(&self) -> &Arc<FlowLog> {
        &self.log
    }

    /// UDP queries answered at the same time.
    pub fn max_queries(&self) -> usize {
        self.opts.max_queries.max(1)
    }

    /// Resolves `name` (text form, the cache key) to A records, sending
    /// `wire` (the same name in wire form) upstream: the tunnel's refusal
    /// while it is not ready, else the cache, else one upstream query shared
    /// by every caller asking for the same name meanwhile. The flag says
    /// "from the cache".
    async fn lookup_a(&self, name: &str, wire: &[u8]) -> (Outcome, bool) {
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
                        let wire = wire.to_vec();
                        tokio::spawn(async move {
                            let out = me.fetch(&name, &wire).await;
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

    /// One upstream query for `name`, built by the exit around the name's
    /// wire form (never the rest of the box's packet).
    async fn fetch(&self, name: &str, wire: &[u8]) -> Outcome {
        let query = dnsmsg::build_query_wire(0, wire, QTYPE_A);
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
        let negative = match a.rcode {
            dnsmsg::RCODE_NOERROR => a.addrs.is_empty(),
            dnsmsg::RCODE_NXDOMAIN | dnsmsg::RCODE_FORMERR => true,
            _ => {
                tracing::warn!(name, rcode = a.rcode, "DNS upstream answered an error");
                return Err("upstream_failed");
            }
        };
        let (ttl, max) = if negative {
            (a.negative_ttl, self.opts.max_negative_ttl)
        } else {
            (a.ttl, self.opts.max_ttl)
        };
        let ttl = Duration::from_secs(u64::from(ttl.unwrap_or(0)))
            .clamp(self.opts.min_ttl, max.max(self.opts.min_ttl));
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
        // Fail closed: nothing crosses while the flow log cannot record it.
        if self.log.is_failed() {
            return refuse(flow, dnsmsg::RCODE_SERVFAIL, "flowlog_failed");
        }
        if self.log.is_full() {
            return refuse(flow, dnsmsg::RCODE_SERVFAIL, "flowlog_full");
        }
        if q.opcode != 0 {
            return refuse(flow, dnsmsg::RCODE_NOTIMP, "opcode_not_supported");
        }
        if q.qclass != QCLASS_IN {
            return refuse(flow, dnsmsg::RCODE_REFUSED, "class_not_carried");
        }
        if q.qtype == QTYPE_AAAA {
            // Every getaddrinfo asks for AAAA next to A. The empty NOERROR
            // costs nothing and carries nothing: counted, not logged.
            flow.discard();
            self.log.bump("aaaa_empty");
            return Some(dnsmsg::build_response(&q, dnsmsg::RCODE_NOERROR, &[]));
        }
        if q.qtype != QTYPE_A {
            // Every other type: an empty NOERROR, nothing crosses.
            return refuse(flow, dnsmsg::RCODE_NOERROR, "type_not_carried");
        }
        let (out, cached) = self.lookup_a(&q.name, &q.wire_name).await;
        let r = match out {
            Ok(r) => r,
            Err(reason) => {
                // Unless the cache answered, the query went upstream: an
                // exchange, so the line is not aggregated.
                if !cached {
                    flow.mark_dialed();
                }
                return refuse(flow, dnsmsg::RCODE_SERVFAIL, reason);
            }
        };
        let ttl = r.ttl_left();
        let addrs: Vec<(Ipv4Addr, u32)> = r.addrs.iter().map(|ip| (*ip, ttl)).collect();
        let resp = dnsmsg::build_response(&q, r.rcode, &addrs);
        flow.set_ip(r.addrs.first().map(|ip| ip.to_string()));
        let reason = if r.rcode == dnsmsg::RCODE_NXDOMAIN {
            Some("nxdomain")
        } else if r.rcode == dnsmsg::RCODE_FORMERR {
            Some("formerr")
        } else if r.addrs.is_empty() {
            Some("no_a_record")
        } else if cached {
            Some("cache")
        } else {
            None
        };
        flow.answered(reason, packet.len() as u64, resp.len() as u64);
        Some(resp)
    }

    /// The answer to a UDP query that arrived while every slot was busy:
    /// SERVFAIL (if it has a question) and a `too_many_queries` line.
    pub fn refuse_busy(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let mut flow = self.log.begin("dns", "dns");
        flow.set_port(53);
        let resp = dnsmsg::parse_query(packet).ok().map(|q| {
            flow.set_host(Some(q.name.clone()));
            dnsmsg::build_response(&q, dnsmsg::RCODE_SERVFAIL, &[])
        });
        flow.set_bytes(
            packet.len() as u64,
            resp.as_ref().map_or(0, |r| r.len()) as u64,
        );
        flow.refuse("too_many_queries");
        resp
    }
}

impl Resolver for TunnelResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Vec<Ipv4Addr>, String>> {
        Box::pin(async move {
            let Some(wire) = dnsmsg::encode_name(host) else {
                return Err("bad_request".into());
            };
            match self.lookup_a(host, &wire).await.0 {
                Ok(r) if r.rcode == dnsmsg::RCODE_NXDOMAIN => Err("nxdomain".into()),
                Ok(r) if r.addrs.is_empty() => Err("no_a_record".into()),
                Ok(r) => Ok(r.addrs),
                Err(reason) => Err(reason.into()),
            }
        })
    }

    fn name_for(&self, ip: Ipv4Addr) -> Option<String> {
        lock(&self.names).by_ip.get(&ip).cloned()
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
