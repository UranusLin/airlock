//! Configuration from the environment.
//!
//! | variable | default |
//! | --- | --- |
//! | `AIRLOCK_LISTEN_ADDR` (must be in `AIRLOCK_INNER_SUBNET`, and equal `AIRLOCK_INNER_ADDR` when that is set) | `AIRLOCK_INNER_ADDR`, else `10.77.0.2` |
//! | `AIRLOCK_TRANSPARENT_PORT` / `AIRLOCK_CONNECT_PORT` / `AIRLOCK_SOCKS_PORT` | `15001` / `15002` / `15003` |
//! | `AIRLOCK_INNER_SUBNET` (never carried) | `10.77.0.0/24` |
//! | `AIRLOCK_CONTROL` (`host:port` on loopback, or `unix:/path`) | `127.0.0.1:15080` |
//! | `AIRLOCK_FLOW_LOG` (empty or `off` for none) | `/var/log/airlock/flows.jsonl` |
//! | `AIRLOCK_FLOW_RING` (lines kept for `GET /flows`) | `100000` |
//! | `AIRLOCK_FLOWLOG_MAX_BYTES` (file cap; nothing is written past it) | `67108864` (64 MiB) |
//! | `AIRLOCK_FLOWLOG_HEADROOM_BYTES` (at `max - headroom` the exit refuses new work; the headroom is for end-lines of flows already open; must be below the cap) | `4194304` (4 MiB), or a quarter of a cap under 8 MiB |
//! | `AIRLOCK_MAX_CONNS` (open box connections across the three TCP listeners) | `256` |
//! | `AIRLOCK_HANDSHAKE_TIMEOUT_MS` (CONNECT head / SOCKS5 negotiation) | `10000` |
//! | `AIRLOCK_IPR` (pin the exit; no fallback) | unset: auto-discover |
//! | `AIRLOCK_CONNECT_TIMEOUT_MS` | `15000` |
//! | `AIRLOCK_PROBE_INTERVAL_MS` (tunnel health probe; `0` disables) | `30000` |
//! | `AIRLOCK_LINGER_MS` (after one side of a relay closes) | `10000` |
//! | `AIRLOCK_IDLE_TIMEOUT_MS` (no bytes either way) | `300000` |
//! | `AIRLOCK_DNS_PORT` (DNS listener, UDP and TCP; the firewall redirects box port 53 here) | `15053` |
//! | `AIRLOCK_UDP_SINK_PORT` (other box UDP is redirected here, refused and logged) | `15054` |
//! | `AIRLOCK_DOH_UPSTREAMS` (`ip[:port]=tls-name[/path]`, comma-separated, public IPv4 literals) | `9.9.9.10:443=dns10.quad9.net,1.1.1.1:443=cloudflare-dns.com` |
//! | `AIRLOCK_DOH_TIMEOUT_MS` (one attempt on one upstream) | `5000` |
//! | `AIRLOCK_DNS_CACHE` (names cached) | `4096` |

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use crate::policy::Ipv4Net;
use crate::state::ExitOptions;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlAddr {
    Tcp(SocketAddr),
    Unix(PathBuf),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub transparent_listen: SocketAddr,
    pub connect_listen: SocketAddr,
    pub socks_listen: SocketAddr,
    pub control: ControlAddr,
    pub flow_log: Option<PathBuf>,
    pub flow_ring: usize,
    pub flowlog_max_bytes: u64,
    /// Full (refusing new work) at `flowlog_max_bytes - flowlog_headroom`.
    pub flowlog_headroom: u64,
    pub max_conns: usize,
    pub handshake_timeout: Duration,
    pub inner_net: Ipv4Net,
    pub ipr: Option<String>,
    pub connect_timeout: Duration,
    /// `None`: probing disabled.
    pub probe_interval: Option<Duration>,
    pub linger: Duration,
    pub idle_timeout: Duration,
    pub dns_listen: SocketAddr,
    pub udp_sink_listen: SocketAddr,
    pub doh_servers: Vec<crate::doh::DohServer>,
    pub doh_timeout: Duration,
    pub dns_cache: usize,
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Builds the configuration from a variable lookup (tests pass a map).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let var = |k: &str| {
            get(k)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let parse_port = |k: &str, d: u16| -> Result<u16, String> {
            var(k).map_or(Ok(d), |v| {
                v.parse().map_err(|_| format!("{k}={v}: not a port"))
            })
        };

        let inner_net: Ipv4Net = var("AIRLOCK_INNER_SUBNET")
            .unwrap_or_else(|| "10.77.0.0/24".into())
            .parse()
            .map_err(|e| format!("AIRLOCK_INNER_SUBNET: {e}"))?;
        let inner_addr = var("AIRLOCK_INNER_ADDR");
        let listen_text = var("AIRLOCK_LISTEN_ADDR")
            .or_else(|| inner_addr.clone())
            .unwrap_or_else(|| "10.77.0.2".into());
        let listen: Ipv4Addr = listen_text
            .parse()
            .map_err(|_| format!("listen address {listen_text}: not an IPv4 address"))?;
        if listen.is_unspecified() {
            return Err(format!(
                "listen address {listen_text}: must be the inner address, not every interface"
            ));
        }
        // The listeners serve the box only: on the inner interface's address.
        if !inner_net.contains(listen) {
            return Err(format!(
                "listen address {listen_text}: not in AIRLOCK_INNER_SUBNET; the listeners must be on the inner interface"
            ));
        }
        if let Some(a) = &inner_addr
            && a.parse::<Ipv4Addr>().ok() != Some(listen)
        {
            return Err(format!(
                "AIRLOCK_LISTEN_ADDR={listen_text} differs from AIRLOCK_INNER_ADDR={a}"
            ));
        }
        let at = |port| SocketAddr::new(IpAddr::V4(listen), port);

        let control = match var("AIRLOCK_CONTROL") {
            None => ControlAddr::Tcp("127.0.0.1:15080".parse().unwrap()),
            Some(v) => match v.strip_prefix("unix:") {
                Some(p) => ControlAddr::Unix(PathBuf::from(p)),
                None => {
                    let a: SocketAddr = v
                        .parse()
                        .map_err(|_| format!("AIRLOCK_CONTROL={v}: not host:port"))?;
                    if !a.ip().is_loopback() {
                        return Err(format!(
                            "AIRLOCK_CONTROL={v}: the control endpoint must be on loopback or a Unix socket"
                        ));
                    }
                    ControlAddr::Tcp(a)
                }
            },
        };

        let flow_log = match get("AIRLOCK_FLOW_LOG") {
            None => Some(PathBuf::from("/var/log/airlock/flows.jsonl")),
            Some(v) if v.trim().is_empty() || v.trim() == "off" => None,
            Some(v) => Some(PathBuf::from(v.trim())),
        };

        let flow_ring = var("AIRLOCK_FLOW_RING").map_or(Ok(100_000), |v| {
            v.parse()
                .map_err(|_| format!("AIRLOCK_FLOW_RING={v}: not a number"))
        })?;

        let ms = |k: &str, d: u64| -> Result<u64, String> {
            var(k).map_or(Ok(d), |v| {
                v.parse().map_err(|_| format!("{k}={v}: not a number"))
            })
        };
        let timeout_ms = ms("AIRLOCK_CONNECT_TIMEOUT_MS", 15_000)?;
        let flowlog_max_bytes = ms(
            "AIRLOCK_FLOWLOG_MAX_BYTES",
            crate::flowlog::DEFAULT_MAX_BYTES,
        )?;
        let default_headroom = if flowlog_max_bytes >= 2 * crate::flowlog::DEFAULT_HEADROOM {
            crate::flowlog::DEFAULT_HEADROOM
        } else {
            flowlog_max_bytes / 4
        };
        let flowlog_headroom = ms("AIRLOCK_FLOWLOG_HEADROOM_BYTES", default_headroom)?;
        if flowlog_headroom >= flowlog_max_bytes {
            return Err(format!(
                "AIRLOCK_FLOWLOG_HEADROOM_BYTES={flowlog_headroom}: must be below AIRLOCK_FLOWLOG_MAX_BYTES ({flowlog_max_bytes})"
            ));
        }
        let max_conns = ms("AIRLOCK_MAX_CONNS", 256)?;
        if max_conns == 0 {
            return Err("AIRLOCK_MAX_CONNS=0: must be at least 1".into());
        }
        let probe_ms = ms("AIRLOCK_PROBE_INTERVAL_MS", 30_000)?;

        let doh_text =
            var("AIRLOCK_DOH_UPSTREAMS").unwrap_or_else(|| crate::doh::DEFAULT_SERVERS.to_string());
        let doh_servers = crate::doh::parse_servers(&doh_text)
            .map_err(|e| format!("AIRLOCK_DOH_UPSTREAMS: {e}"))?;
        if let Some(s) = doh_servers
            .iter()
            .find(|s| !crate::policy::is_public(*s.addr.ip(), &inner_net))
        {
            return Err(format!(
                "AIRLOCK_DOH_UPSTREAMS: {} is not a public address",
                s.addr
            ));
        }
        let dns_cache = ms("AIRLOCK_DNS_CACHE", 4096)?.max(1) as usize;

        Ok(Config {
            dns_listen: at(parse_port("AIRLOCK_DNS_PORT", 15053)?),
            udp_sink_listen: at(parse_port("AIRLOCK_UDP_SINK_PORT", 15054)?),
            doh_servers,
            doh_timeout: Duration::from_millis(ms("AIRLOCK_DOH_TIMEOUT_MS", 5000)?),
            dns_cache,
            transparent_listen: at(parse_port("AIRLOCK_TRANSPARENT_PORT", 15001)?),
            connect_listen: at(parse_port("AIRLOCK_CONNECT_PORT", 15002)?),
            socks_listen: at(parse_port("AIRLOCK_SOCKS_PORT", 15003)?),
            control,
            flow_log,
            flow_ring,
            flowlog_max_bytes,
            flowlog_headroom,
            max_conns: max_conns as usize,
            handshake_timeout: Duration::from_millis(ms("AIRLOCK_HANDSHAKE_TIMEOUT_MS", 10_000)?),
            inner_net,
            ipr: var("AIRLOCK_IPR"),
            connect_timeout: Duration::from_millis(timeout_ms),
            probe_interval: (probe_ms > 0).then(|| Duration::from_millis(probe_ms)),
            linger: Duration::from_millis(ms("AIRLOCK_LINGER_MS", 10_000)?),
            idle_timeout: Duration::from_millis(ms("AIRLOCK_IDLE_TIMEOUT_MS", 300_000)?),
        })
    }

    /// Probe and rebuild settings for [`crate::state::Exit::with_options`].
    pub fn exit_options(&self) -> ExitOptions {
        ExitOptions {
            probe_interval: self.probe_interval,
            ..ExitOptions::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn cfg(pairs: &[(&str, &str)]) -> Result<Config, String> {
        let m: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|k| m.get(k).cloned())
    }

    #[test]
    fn defaults_bind_inner_address_and_loopback_control() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.transparent_listen, "10.77.0.2:15001".parse().unwrap());
        assert_eq!(c.connect_listen, "10.77.0.2:15002".parse().unwrap());
        assert_eq!(c.socks_listen, "10.77.0.2:15003".parse().unwrap());
        assert_eq!(
            c.control,
            ControlAddr::Tcp("127.0.0.1:15080".parse().unwrap())
        );
        assert_eq!(
            c.flow_log,
            Some(PathBuf::from("/var/log/airlock/flows.jsonl"))
        );
        assert_eq!(c.connect_timeout, Duration::from_millis(15_000));
        assert_eq!(c.inner_net, "10.77.0.0/24".parse().unwrap());
        assert_eq!(c.ipr, None);
        assert_eq!(c.probe_interval, Some(Duration::from_secs(30)));
        assert_eq!(c.linger, Duration::from_secs(10));
        assert_eq!(c.idle_timeout, Duration::from_secs(300));
        let o = c.exit_options();
        assert_eq!(o.probe_timeout, Duration::from_secs(20));
        assert_eq!(o.ready_probe_timeout, Duration::from_secs(20));
        assert_eq!(o.probe_target, "9.9.9.9:443".parse().unwrap());
        assert_eq!(o.probe_failures, 2);
        assert_eq!(o.backoff, [5, 15, 60].map(Duration::from_secs).to_vec());
    }

    #[test]
    fn flowlog_cap_and_connection_limits() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.flowlog_max_bytes, 64 * 1024 * 1024);
        assert_eq!(c.flowlog_headroom, 4 * 1024 * 1024);
        assert_eq!(c.max_conns, 256);
        assert_eq!(c.handshake_timeout, Duration::from_secs(10));
        let c = cfg(&[
            ("AIRLOCK_FLOWLOG_MAX_BYTES", "4096"),
            ("AIRLOCK_MAX_CONNS", "8"),
            ("AIRLOCK_HANDSHAKE_TIMEOUT_MS", "250"),
        ])
        .unwrap();
        assert_eq!(c.flowlog_max_bytes, 4096);
        assert_eq!(c.flowlog_headroom, 1024, "a quarter of a small cap");
        assert_eq!(c.max_conns, 8);
        assert_eq!(c.handshake_timeout, Duration::from_millis(250));
        assert!(cfg(&[("AIRLOCK_MAX_CONNS", "0")]).is_err());
        assert!(cfg(&[("AIRLOCK_FLOWLOG_MAX_BYTES", "big")]).is_err());
        assert!(
            cfg(&[
                ("AIRLOCK_FLOWLOG_MAX_BYTES", "4096"),
                ("AIRLOCK_FLOWLOG_HEADROOM_BYTES", "4096")
            ])
            .is_err()
        );
    }

    #[test]
    fn dns_listeners_and_upstreams() {
        let c = cfg(&[]).unwrap();
        assert_eq!(c.dns_listen, "10.77.0.2:15053".parse().unwrap());
        assert_eq!(c.udp_sink_listen, "10.77.0.2:15054".parse().unwrap());
        assert_eq!(c.doh_servers.len(), 2);
        assert_eq!(c.doh_servers[0].name, "dns10.quad9.net");
        assert_eq!(c.doh_servers[1].addr, "1.1.1.1:443".parse().unwrap());
        assert_eq!(c.doh_timeout, Duration::from_secs(5));
        assert_eq!(c.dns_cache, 4096);
        let c = cfg(&[
            ("AIRLOCK_DNS_PORT", "5353"),
            ("AIRLOCK_UDP_SINK_PORT", "5354"),
            ("AIRLOCK_DOH_UPSTREAMS", "149.112.112.112=dns.quad9.net"),
            ("AIRLOCK_DOH_TIMEOUT_MS", "2500"),
            ("AIRLOCK_DNS_CACHE", "10"),
        ])
        .unwrap();
        assert_eq!(c.dns_listen.port(), 5353);
        assert_eq!(c.udp_sink_listen.port(), 5354);
        assert_eq!(c.doh_servers.len(), 1);
        assert_eq!(c.doh_timeout, Duration::from_millis(2500));
        assert_eq!(c.dns_cache, 10);
        // Upstreams are IP literals: a name would need a resolver to reach.
        assert!(cfg(&[("AIRLOCK_DOH_UPSTREAMS", "dns.quad9.net=dns.quad9.net")]).is_err());
        assert!(cfg(&[("AIRLOCK_DOH_UPSTREAMS", "10.0.0.1=internal.test")]).is_err());
    }

    #[test]
    fn listen_address_must_be_the_inner_address() {
        // Inside the inner subnet, and the inner address itself when given.
        assert!(cfg(&[("AIRLOCK_LISTEN_ADDR", "127.0.0.1")]).is_err());
        assert!(cfg(&[("AIRLOCK_LISTEN_ADDR", "192.168.1.5")]).is_err());
        assert!(
            cfg(&[
                ("AIRLOCK_INNER_ADDR", "10.77.0.2"),
                ("AIRLOCK_LISTEN_ADDR", "10.77.0.3")
            ])
            .is_err()
        );
        assert!(cfg(&[("AIRLOCK_LISTEN_ADDR", "10.77.0.2")]).is_ok());
        // A host-only setup names loopback as its inner network.
        let c = cfg(&[
            ("AIRLOCK_INNER_ADDR", "127.0.0.1"),
            ("AIRLOCK_INNER_SUBNET", "127.0.0.0/8"),
        ])
        .unwrap();
        assert_eq!(c.connect_listen, "127.0.0.1:15002".parse().unwrap());
    }

    #[test]
    fn listen_address_must_not_be_unspecified() {
        assert!(cfg(&[("AIRLOCK_LISTEN_ADDR", "0.0.0.0")]).is_err());
        assert!(cfg(&[("AIRLOCK_LISTEN_ADDR", "::")]).is_err());
        assert!(cfg(&[("AIRLOCK_INNER_ADDR", "0.0.0.0")]).is_err());
    }

    #[test]
    fn probe_and_relay_timers() {
        let c = cfg(&[
            ("AIRLOCK_PROBE_INTERVAL_MS", "500"),
            ("AIRLOCK_LINGER_MS", "100"),
            ("AIRLOCK_IDLE_TIMEOUT_MS", "2000"),
        ])
        .unwrap();
        assert_eq!(
            c.exit_options().probe_interval,
            Some(Duration::from_millis(500))
        );
        assert_eq!(c.linger, Duration::from_millis(100));
        assert_eq!(c.idle_timeout, Duration::from_secs(2));
        let c = cfg(&[("AIRLOCK_PROBE_INTERVAL_MS", "0")]).unwrap();
        assert_eq!(c.exit_options().probe_interval, None);
        assert!(cfg(&[("AIRLOCK_IDLE_TIMEOUT_MS", "soon")]).is_err());
    }

    #[test]
    fn overrides() {
        let c = cfg(&[
            ("AIRLOCK_INNER_ADDR", "10.77.0.3"),
            ("AIRLOCK_CONNECT_PORT", "25002"),
            ("AIRLOCK_CONTROL", "unix:/run/airlock/control.sock"),
            ("AIRLOCK_FLOW_LOG", "off"),
            ("AIRLOCK_INNER_SUBNET", "10.77.0.0/16"),
            ("AIRLOCK_CONNECT_TIMEOUT_MS", "500"),
            ("AIRLOCK_IPR", "abc"),
        ])
        .unwrap();
        assert_eq!(c.transparent_listen, "10.77.0.3:15001".parse().unwrap());
        assert_eq!(c.connect_listen, "10.77.0.3:25002".parse().unwrap());
        assert_eq!(
            c.control,
            ControlAddr::Unix("/run/airlock/control.sock".into())
        );
        assert_eq!(c.flow_log, None);
        assert_eq!(c.connect_timeout, Duration::from_millis(500));
        assert_eq!(c.ipr.as_deref(), Some("abc"));
        let c = cfg(&[("AIRLOCK_LISTEN_ADDR", "10.77.0.3")]).unwrap();
        assert_eq!(c.socks_listen, "10.77.0.3:15003".parse().unwrap());
    }

    #[test]
    fn control_must_not_be_reachable_from_the_box() {
        assert!(cfg(&[("AIRLOCK_CONTROL", "10.77.0.2:15080")]).is_err());
        assert!(cfg(&[("AIRLOCK_CONTROL", "0.0.0.0:15080")]).is_err());
        assert!(cfg(&[("AIRLOCK_CONTROL", "127.0.0.1:9")]).is_ok());
    }

    #[test]
    fn rejects_garbage() {
        assert!(cfg(&[("AIRLOCK_SOCKS_PORT", "x")]).is_err());
        assert!(cfg(&[("AIRLOCK_INNER_SUBNET", "10.77.0.0")]).is_err());
        assert!(cfg(&[("AIRLOCK_LISTEN_ADDR", "::1")]).is_err());
    }
}
