//! Shared harness: the whole exit (state, flow log, three listeners, control
//! endpoint) on 127.0.0.1 ephemeral ports, with a fake tunnel and resolver.
#![allow(dead_code)]

use std::net::{SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use airlock_exit::dns::{self, ResolverOptions, TunnelResolver, Upstream};
use airlock_exit::flowlog::FlowLog;
use airlock_exit::identity::{self, Identities, IdentityTunnel};
use airlock_exit::listen::{self, ConnLimit, Ctx, OrigDst};
use airlock_exit::policy::Ipv4Net;
use airlock_exit::resolver::{NoResolver, Resolver};
use airlock_exit::state::{Exit, ExitOptions};
use airlock_exit::testing::{FakeFactory, FakeResolver};
use airlock_exit::{control, udp};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub struct Opts {
    pub gate_open: bool,
    pub connect_timeout: Duration,
    pub resolver: Arc<dyn Resolver>,
    pub linger: Duration,
    pub idle_timeout: Duration,
    pub max_conns: usize,
    pub handshake_timeout: Duration,
    /// With an upstream, the exit resolves through a [`TunnelResolver`] on it
    /// (replacing `resolver`) and runs the DNS listeners and the UDP sink.
    pub dns_upstream: Option<Arc<dyn Upstream>>,
    pub resolver_opts: ResolverOptions,
    /// Probes and automatic rebuild are off unless a test opts in.
    pub exit_opts: ExitOptions,
    /// The flow-log file's cap.
    pub flowlog_max_bytes: u64,
    /// Bytes below the cap kept for the end-lines of flows already open.
    pub flowlog_headroom: u64,
    /// A flow log to use instead of a file in a temp dir (e.g. one whose
    /// sink fails).
    pub log: Option<Arc<FlowLog>>,
    /// Lines kept in memory for `GET /flows`.
    pub flow_ring: usize,
    /// Identity tunnels' fake factories start with the gate open (builds
    /// complete at once) unless this is false.
    pub identity_gate_open: bool,
}

impl Default for Opts {
    fn default() -> Self {
        Opts {
            gate_open: true,
            connect_timeout: Duration::from_secs(5),
            resolver: Arc::new(NoResolver),
            linger: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(300),
            max_conns: 256,
            handshake_timeout: Duration::from_secs(5),
            dns_upstream: None,
            resolver_opts: ResolverOptions::default(),
            exit_opts: ExitOptions::manual(),
            flowlog_max_bytes: airlock_exit::flowlog::DEFAULT_MAX_BYTES,
            flowlog_headroom: airlock_exit::flowlog::DEFAULT_HEADROOM,
            log: None,
            flow_ring: 10_000,
            identity_gate_open: true,
        }
    }
}

pub struct Stack {
    pub exit: Arc<Exit>,
    pub log: Arc<FlowLog>,
    pub ctx: Arc<Ctx>,
    pub factory: Arc<FakeFactory>,
    pub transparent: SocketAddr,
    pub connect: SocketAddr,
    pub socks: SocketAddr,
    pub control: SocketAddr,
    /// What the transparent listener reports as the original destination.
    pub transparent_dst: Arc<Mutex<SocketAddrV4>>,
    pub log_path: PathBuf,
    /// Set when `Opts::dns_upstream` is.
    pub dns: Option<DnsAddrs>,
    /// The identity tunnels (attached to `exit`; each gets its own
    /// [`FakeFactory`] and [`FakeResolver`], see [`Stack::identity`]).
    pub identities: Arc<Identities>,
    pub id_parts: Arc<Mutex<std::collections::BTreeMap<String, IdParts>>>,
    /// Labels whose slot was released (failed before ever ready), in order.
    pub released: Arc<Mutex<Vec<String>>>,
    _dir: tempfile::TempDir,
}

/// One identity's fakes.
#[derive(Clone)]
pub struct IdParts {
    pub factory: Arc<FakeFactory>,
    pub resolver: Arc<FakeResolver>,
    pub exit: Arc<Exit>,
}

/// The name every identity's fake resolver answers (with 93.184.216.34).
pub const ID_NAME: &str = "rpc.example";

pub struct DnsAddrs {
    pub resolver: Arc<TunnelResolver>,
    pub udp: SocketAddr,
    pub tcp: SocketAddr,
    pub udp_sink: SocketAddr,
}

pub async fn start(opts: Opts) -> Stack {
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("flows.jsonl");
    let log = match opts.log {
        Some(l) => l,
        None => FlowLog::open_with(
            Some(&log_path),
            opts.flow_ring,
            opts.flowlog_max_bytes,
            opts.flowlog_headroom,
        )
        .unwrap(),
    };
    let factory = Arc::new(FakeFactory::new(opts.gate_open));
    let exit = Exit::with_options(factory.clone(), opts.exit_opts);
    exit.start();
    if opts.gate_open {
        assert!(
            exit.wait_ready(Duration::from_secs(2)).await,
            "fake tunnel never ready"
        );
    }

    let tunnel_resolver = opts
        .dns_upstream
        .map(|up| TunnelResolver::new(exit.clone(), up, log.clone(), opts.resolver_opts));
    let resolver: Arc<dyn Resolver> = match &tunnel_resolver {
        Some(r) => r.clone(),
        None => opts.resolver,
    };
    let ctx = Arc::new(Ctx {
        exit: exit.clone(),
        log: log.clone(),
        resolver,
        inner_net: "10.77.0.0/24".parse::<Ipv4Net>().unwrap(),
        connect_timeout: opts.connect_timeout,
        handshake_timeout: opts.handshake_timeout,
        linger: opts.linger,
        idle_timeout: opts.idle_timeout,
        limit: ConnLimit::new(opts.max_conns),
    });

    let id_parts: Arc<Mutex<std::collections::BTreeMap<String, IdParts>>> = Arc::default();
    let parts = id_parts.clone();
    let id_exit_opts = ExitOptions::manual();
    let id_gate = opts.identity_gate_open;
    let released: Arc<Mutex<Vec<String>>> = Arc::default();
    let rel = released.clone();
    let identities = Identities::with_release(
        identity::MAX_IDENTITIES,
        Box::new(move |label: &str| {
            let factory = Arc::new(FakeFactory::new(id_gate));
            let resolver = Arc::new(FakeResolver::new(&[(ID_NAME, [93, 184, 216, 34])]));
            let exit = Exit::with_options(factory.clone(), id_exit_opts.clone());
            parts.lock().unwrap().insert(
                label.to_string(),
                IdParts {
                    factory,
                    resolver: resolver.clone(),
                    exit: exit.clone(),
                },
            );
            IdentityTunnel { exit, resolver }
        }),
        Some(Box::new(move |label: &str| {
            rel.lock().unwrap().push(label.to_string())
        })),
    );
    identity::attach(&exit, &identities);

    let transparent_dst = Arc::new(Mutex::new("93.184.216.34:443".parse().unwrap()));
    let dst = transparent_dst.clone();
    let orig: OrigDst = Arc::new(move |_s: &TcpStream| Ok(*dst.lock().unwrap()));

    let t = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let c = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let s = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let k = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (transparent, connect, socks, control_addr) = (
        t.local_addr().unwrap(),
        c.local_addr().unwrap(),
        s.local_addr().unwrap(),
        k.local_addr().unwrap(),
    );
    tokio::spawn(listen::serve_transparent(t, ctx.clone(), orig));
    tokio::spawn(listen::serve_connect(c, ctx.clone()));
    tokio::spawn(listen::serve_socks5(s, ctx.clone()));
    tokio::spawn(control::serve_tcp(k, exit.clone(), log.clone()));

    let dns = match tunnel_resolver {
        None => None,
        Some(r) => {
            let udp = udp::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let sink = udp::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addrs = DnsAddrs {
                resolver: r.clone(),
                udp: udp.local_addr().unwrap(),
                tcp: tcp.local_addr().unwrap(),
                udp_sink: sink.local_addr().unwrap(),
            };
            tokio::spawn(udp::serve_dns(udp, r.clone()));
            tokio::spawn(dns::serve_tcp(tcp, r.clone()));
            tokio::spawn(udp::serve_sink(sink, log.clone()));
            Some(addrs)
        }
    };

    Stack {
        exit,
        log,
        ctx,
        factory,
        transparent,
        connect,
        socks,
        control: control_addr,
        transparent_dst,
        log_path,
        dns,
        identities,
        id_parts,
        released,
        _dir: dir,
    }
}

impl Stack {
    /// The fakes of identity `label`, once its tunnel exists.
    pub fn identity(&self, label: &str) -> Option<IdParts> {
        self.id_parts.lock().unwrap().get(label).cloned()
    }

    /// Makes identity `label`'s tunnel (first use) and waits until it is
    /// ready.
    pub async fn ready_identity(&self, label: &str) -> IdParts {
        let _ = self.identities.get(label);
        let p = self.identity(label).expect("identity made");
        assert!(
            p.exit.wait_ready(Duration::from_secs(2)).await,
            "identity tunnel {label} never ready"
        );
        p
    }
}

/// Runs a SOCKS5 CONNECT with username/password authentication (RFC 1929)
/// and returns the stream and the REP byte.
pub async fn socks5_connect_as(
    proxy: SocketAddr,
    user: &[u8],
    target: SocksTarget<'_>,
    port: u16,
) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 2, 0, 2]).await.unwrap();
    let mut sel = [0u8; 2];
    s.read_exact(&mut sel).await.unwrap();
    assert_eq!(
        sel,
        [5, 2],
        "the exit prefers username/password when offered"
    );
    let mut auth = vec![1, user.len() as u8];
    auth.extend_from_slice(user);
    auth.extend_from_slice(&[6]);
    auth.extend_from_slice(b"secret");
    s.write_all(&auth).await.unwrap();
    let mut ok = [0u8; 2];
    s.read_exact(&mut ok).await.unwrap();
    assert_eq!(ok, [1, 0]);
    let mut req = vec![5, 1, 0];
    match target {
        SocksTarget::V4(ip) => {
            req.push(1);
            req.extend_from_slice(&ip);
        }
        SocksTarget::Name(n) => {
            req.push(3);
            req.push(n.len() as u8);
            req.extend_from_slice(n.as_bytes());
        }
        SocksTarget::V6(ip) => {
            req.push(4);
            req.extend_from_slice(&ip);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], 5);
    (s, rep[1])
}

/// Sends an HTTP CONNECT with extra header lines and returns the stream and
/// the response head.
pub async fn http_connect_with(
    proxy: SocketAddr,
    target: &str,
    headers: &str,
) -> (TcpStream, String) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{headers}\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut s).await;
    (s, head)
}

/// The tunnel's health-probe target (`ExitOptions` default).
pub const PROBE_TARGET: &str = "9.9.9.9:443";

impl Stack {
    /// Every address dialed for box traffic: all dials except health probes.
    pub fn box_dials(&self) -> Vec<SocketAddrV4> {
        let probe: SocketAddrV4 = PROBE_TARGET.parse().unwrap();
        self.factory
            .dialed()
            .into_iter()
            .filter(|a| *a != probe)
            .collect()
    }
}

/// Reads the flow log file as JSON values.
pub fn read_log(path: &Path) -> Vec<Value> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("flow log line is JSON"))
        .collect()
}

/// Waits until the flow log has at least `n` lines.
pub async fn wait_lines(path: &Path, n: usize, within: Duration) -> Vec<Value> {
    let deadline = Instant::now() + within;
    loop {
        let lines = read_log(path);
        if lines.len() >= n || Instant::now() > deadline {
            return lines;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// How many flows a line stands for: a summary line's `count`, else 1.
pub fn weight(l: &Value) -> u64 {
    l["count"].as_u64().unwrap_or(1)
}

/// Waits until the flow log's lines stand for at least `n` flows (summary
/// lines count as their `count`).
pub async fn wait_flows(path: &Path, n: u64, within: Duration) -> Vec<Value> {
    let deadline = Instant::now() + within;
    loop {
        let lines = read_log(path);
        if lines.iter().map(weight).sum::<u64>() >= n || Instant::now() > deadline {
            return lines;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Sends an HTTP CONNECT and returns the stream and the response head.
pub async fn http_connect(proxy: SocketAddr, target: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let head = read_head(&mut s).await;
    (s, head)
}

pub async fn read_head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        match s.read(&mut b).await {
            Ok(0) | Err(_) => break,
            Ok(_) => buf.push(b[0]),
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

pub enum SocksTarget<'a> {
    V4([u8; 4]),
    Name(&'a str),
    V6([u8; 16]),
}

/// Runs a SOCKS5 no-auth CONNECT and returns the stream and the REP byte.
pub async fn socks5_connect(
    proxy: SocketAddr,
    target: SocksTarget<'_>,
    port: u16,
) -> (TcpStream, u8) {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(&[5, 1, 0]).await.unwrap();
    let mut sel = [0u8; 2];
    s.read_exact(&mut sel).await.unwrap();
    assert_eq!(sel, [5, 0]);
    let mut req = vec![5, 1, 0];
    match target {
        SocksTarget::V4(ip) => {
            req.push(1);
            req.extend_from_slice(&ip);
        }
        SocksTarget::Name(n) => {
            req.push(3);
            req.push(n.len() as u8);
            req.extend_from_slice(n.as_bytes());
        }
        SocksTarget::V6(ip) => {
            req.push(4);
            req.extend_from_slice(&ip);
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await.unwrap();
    assert_eq!(rep[0], 5);
    (s, rep[1])
}

/// One HTTP request to the control endpoint; returns (status, body).
pub async fn control(addr: SocketAddr, method: &str, path: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(
        format!("{method} {path} HTTP/1.1\r\nHost: control\r\nContent-Length: 0\r\n\r\n")
            .as_bytes(),
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, body.to_string())
}

/// Reads until EOF or error; returns true if the peer closed within `d`.
pub async fn closed_within(s: &mut TcpStream, d: Duration) -> bool {
    let mut buf = [0u8; 1024];
    let res = tokio::time::timeout(d, async {
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => continue,
            }
        }
    })
    .await;
    res.is_ok()
}
