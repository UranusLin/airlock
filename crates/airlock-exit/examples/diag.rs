//! Tunnel diagnosis harness (not part of the exit). Builds ONE tunnel with
//! the exit's own factory (`NymFactory`) and readiness probe (`DohProbe`),
//! then watches it, printing one JSON object per line on stdout:
//!
//! - `build`: build time, entry gateway (from the Nym client's own address,
//!   `client@gateway`), exit (IPR), error;
//! - `ready`: the exit's readiness probe (DoH through the tunnel, 20 s);
//! - every `--every` seconds for `--observe` seconds:
//!   - `probe`: the exit's watchdog probe (DoH on the kept connection, 12 s);
//!   - `fresh`: a new tunnel TCP connection to a fixed address plus a TLS
//!     handshake, allowed up to `--connect-wait` seconds so late successes
//!     are seen; `connect_ms` and `tls_ms` are measured from the dial;
//!   - `held`: one DoH query on a single HTTP/2 connection opened once after
//!     ready and never replaced (an established stream; 15 s each);
//! - `summary`.
//!
//! Every connection goes through the tunnel; nothing is dialled directly.
//! Same code natively and in a container (`box/Dockerfile.exit`, target
//! `diag`). Log output (stderr) is the Nym client's, for the report.

use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use airlock_exit::dnsmsg;
use airlock_exit::doh::{self, DohProbe, TlsWrap, Wrap};
use airlock_exit::state::Prober;
use airlock_exit::tunnel::{DialError, NymFactory, Tunnel, TunnelFactory};
use bytes::Bytes;
use serde_json::{Value, json};

/// Where fresh connections go: a Cloudflare-fronted public RPC endpoint, by
/// fixed address (no name lookup), with its TLS name.
const FRESH_ADDR: &str = "104.20.24.117:443";
const FRESH_NAME: &str = "bsc-testnet-rpc.publicnode.com";
/// The held connection: Cloudflare's DoH.
const HELD_ADDR: &str = "1.1.1.1:443";
const HELD_NAME: &str = "cloudflare-dns.com";

static GATEWAY: Mutex<Option<String>> = Mutex::new(None);
static T0: Mutex<Option<Instant>> = Mutex::new(None);

fn now_s() -> f64 {
    T0.lock()
        .unwrap()
        .map(|t| t.elapsed().as_secs_f64())
        .unwrap_or(0.0)
}

fn emit(mut v: Value) {
    v["at"] = json!((now_s() * 10.0).round() / 10.0);
    println!("{v}");
}

/// Reads the client's own address (`…@<entry gateway>`) from the Nym
/// client's debug event.
struct GatewayCapture;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for GatewayCapture {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        struct Msg(Option<String>);
        impl tracing::field::Visit for Msg {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                if f.name() == "message" {
                    self.0 = Some(format!("{v:?}"));
                }
            }
        }
        let mut m = Msg(None);
        event.record(&mut m);
        let Some(msg) = m.0 else { return };
        for prefix in [
            "The address of this client is: ",
            "LP client startup finished, the address of this client is: ",
        ] {
            if let Some(addr) = msg.strip_prefix(prefix)
                && let Some((_, gw)) = addr.trim().rsplit_once('@')
            {
                *GATEWAY.lock().unwrap() = Some(gw.to_string());
            }
        }
    }
}

struct Args {
    observe: u64,
    every: u64,
    connect_wait: u64,
    label: String,
}

fn args() -> Args {
    let mut a = Args {
        observe: 120,
        every: 10,
        connect_wait: 60,
        label: "run".into(),
    };
    let v: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < v.len() {
        let val = v.get(i + 1).cloned().unwrap_or_default();
        match v[i].as_str() {
            "--observe" => a.observe = val.parse().expect("--observe"),
            "--every" => a.every = val.parse().expect("--every"),
            "--connect-wait" => a.connect_wait = val.parse().expect("--connect-wait"),
            "--label" => a.label = val,
            other => panic!("unknown argument {other}"),
        }
        i += 2;
    }
    a
}

#[tokio::main]
async fn main() {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .with_filter(filter),
        )
        .with(airlock_exit::tunnel::IprCapture.with_filter(
            tracing_subscriber::filter::Targets::new().with_target("nym_sdk", tracing::Level::INFO),
        ))
        .with(
            GatewayCapture.with_filter(
                tracing_subscriber::filter::Targets::new()
                    .with_target("nym_client_core", tracing::Level::DEBUG),
            ),
        )
        .init();

    let a = args();
    *T0.lock().unwrap() = Some(Instant::now());
    let tls: Arc<TlsWrap> = Arc::new(TlsWrap::new().expect("tls"));
    let servers = doh::parse_servers(doh::DEFAULT_SERVERS).unwrap();
    let prober = Arc::new(DohProbe::new(servers.clone(), tls.clone()));
    let factory = NymFactory::new(std::env::var("AIRLOCK_IPR").ok().as_deref()).unwrap();

    let t = Instant::now();
    let built = tokio::time::timeout(Duration::from_secs(120), factory.build()).await;
    let build_ms = t.elapsed().as_millis() as u64;
    let gateway = GATEWAY.lock().unwrap().clone();
    let tunnel: Arc<dyn Tunnel> = match built {
        Ok(Ok(t)) => t,
        other => {
            let err = match other {
                Ok(Err(e)) => e,
                Err(_) => "build took longer than 120 s".into(),
                Ok(Ok(_)) => unreachable!(),
            };
            emit(
                json!({"ev":"build","label":a.label,"ok":false,"ms":build_ms,"gateway":gateway,"error":err}),
            );
            emit(
                json!({"ev":"summary","label":a.label,"outcome":"build_failed","gateway":gateway}),
            );
            return;
        }
    };
    let ipr = tunnel.ipr();
    emit(json!({"ev":"build","label":a.label,"ok":true,"ms":build_ms,"gateway":gateway,"ipr":ipr}));

    let t = Instant::now();
    let ready =
        tokio::time::timeout(Duration::from_secs(20), prober.probe(tunnel.as_ref(), 1)).await;
    let (ready_ok, ready_err) = match ready {
        Ok(Ok(())) => (true, None),
        Ok(Err(e)) => (false, Some(e)),
        Err(_) => (
            false,
            Some(format!("timeout at {}", prober.stage().unwrap_or_default())),
        ),
    };
    emit(json!({"ev":"ready","ok":ready_ok,"ms":t.elapsed().as_millis() as u64,"error":ready_err}));
    if !ready_ok {
        emit(
            json!({"ev":"summary","label":a.label,"outcome":"not_ready","gateway":gateway,"ipr":ipr,"build_ms":build_ms}),
        );
        let _ = tokio::time::timeout(Duration::from_secs(5), tunnel.shutdown()).await;
        return;
    }
    let ready_at = now_s();

    // The held connection, opened once.
    let held = Arc::new(tokio::sync::Mutex::new(None));
    {
        let t = Instant::now();
        let r = tokio::time::timeout(
            Duration::from_secs(20),
            open_h2(tunnel.clone(), tls.clone(), HELD_ADDR, HELD_NAME),
        )
        .await;
        match r {
            Ok(Ok(s)) => {
                *held.lock().await = Some(s);
                emit(json!({"ev":"held_open","ok":true,"ms":t.elapsed().as_millis() as u64}));
            }
            Ok(Err(e)) => emit(json!({"ev":"held_open","ok":false,"error":e})),
            Err(_) => emit(json!({"ev":"held_open","ok":false,"error":"timeout 20 s"})),
        }
    }

    let results = Arc::new(Mutex::new(Vec::<Value>::new()));
    let mut tasks = Vec::new();
    let ticks = a.observe / a.every;
    let start = tokio::time::Instant::now();
    for k in 1..=ticks {
        tokio::time::sleep_until(start + Duration::from_secs(k * a.every)).await;
        let tick = k * a.every;
        // Watchdog probe (sequential with itself, like the exit).
        {
            let (tunnel, prober, results) = (tunnel.clone(), prober.clone(), results.clone());
            tasks.push(tokio::spawn(async move {
                let t = Instant::now();
                let r =
                    tokio::time::timeout(Duration::from_secs(12), prober.probe(tunnel.as_ref(), 1))
                        .await;
                let (ok, err) = match r {
                    Ok(Ok(())) => (true, None),
                    Ok(Err(e)) => (false, Some(e)),
                    Err(_) => (
                        false,
                        Some(format!("timeout at {}", prober.stage().unwrap_or_default())),
                    ),
                };
                let v = json!({"ev":"probe","tick":tick,"ok":ok,"ms":t.elapsed().as_millis() as u64,"error":err});
                emit(v.clone());
                results.lock().unwrap().push(v);
            }));
        }
        // Fresh connection + TLS, allowed `connect_wait`.
        {
            let (tunnel, tls, results) = (tunnel.clone(), tls.clone(), results.clone());
            let wait = Duration::from_secs(a.connect_wait);
            tasks.push(tokio::spawn(async move {
                let v = fresh(tunnel, tls, wait, tick).await;
                emit(v.clone());
                results.lock().unwrap().push(v);
            }));
        }
        // One query on the held connection.
        {
            let (held, results) = (held.clone(), results.clone());
            tasks.push(tokio::spawn(async move {
                let send = held.lock().await.clone();
                let v = match send {
                    None => json!({"ev":"held","tick":tick,"ok":false,"error":"no held connection"}),
                    Some(send) => {
                        let t = Instant::now();
                        let r = tokio::time::timeout(
                            Duration::from_secs(15),
                            doh_query(send, HELD_NAME),
                        )
                        .await;
                        let (ok, err) = match r {
                            Ok(Ok(())) => (true, None),
                            Ok(Err(e)) => (false, Some(e)),
                            Err(_) => (false, Some("timeout 15 s".to_string())),
                        };
                        json!({"ev":"held","tick":tick,"ok":ok,"ms":t.elapsed().as_millis() as u64,"error":err})
                    }
                };
                emit(v.clone());
                results.lock().unwrap().push(v);
            }));
        }
    }
    for t in tasks {
        let _ = t.await;
    }
    let r = results.lock().unwrap().clone();
    let count =
        |ev: &str, f: &dyn Fn(&Value) -> bool| r.iter().filter(|v| v["ev"] == ev && f(v)).count();
    let probes_ok = count("probe", &|v| v["ok"] == true);
    let held_ok = count("held", &|v| v["ok"] == true);
    let fresh_15 = count("fresh", &|v| {
        v["tls_ms"].as_u64().is_some_and(|m| m <= 15_000)
    });
    let fresh_any = count("fresh", &|v| v["tls_ms"].as_u64().is_some());
    let first_probe_fail = r
        .iter()
        .filter(|v| v["ev"] == "probe" && v["ok"] == false)
        .filter_map(|v| v["tick"].as_u64())
        .min();
    emit(json!({
        "ev":"summary","label":a.label,"outcome":"ready","gateway":gateway,"ipr":ipr,
        "build_ms":build_ms,"ready_at":ready_at,"ticks":ticks,
        "probes_ok":probes_ok,"held_ok":held_ok,"fresh_tls_15s":fresh_15,"fresh_tls_any":fresh_any,
        "first_probe_fail":first_probe_fail
    }));
    let _ = tokio::time::timeout(Duration::from_secs(5), tunnel.shutdown()).await;
}

async fn fresh(tunnel: Arc<dyn Tunnel>, tls: Arc<TlsWrap>, wait: Duration, tick: u64) -> Value {
    let addr: SocketAddrV4 = FRESH_ADDR.parse().unwrap();
    let t = Instant::now();
    let connect_ms = Arc::new(Mutex::new(None::<u64>));
    let cm = connect_ms.clone();
    let work = async move {
        let s = tunnel.tcp_connect(addr).await.map_err(|e| match e {
            DialError::Unreachable(e) => format!("tcp: {e}"),
            DialError::TunnelDown(r) => format!("tcp: tunnel down: {r}"),
        })?;
        *cm.lock().unwrap() = Some(t.elapsed().as_millis() as u64);
        let s = tls
            .wrap(s, FRESH_NAME)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        let tls_ms = t.elapsed().as_millis() as u64;
        drop(s);
        Ok::<u64, String>(tls_ms)
    };
    let r = tokio::time::timeout(wait, work).await;
    let connect_ms = *connect_ms.lock().unwrap();
    let (tls_ms, err) = match r {
        Ok(Ok(ms)) => (Some(ms), None),
        Ok(Err(e)) => (None, Some(e)),
        Err(_) => (
            None,
            Some(if connect_ms.is_some() {
                format!("timeout at tls after {} s", wait.as_secs())
            } else {
                format!("timeout at tcp after {} s", wait.as_secs())
            }),
        ),
    };
    json!({"ev":"fresh","tick":tick,"connect_ms":connect_ms,"tls_ms":tls_ms,"error":err})
}

async fn open_h2(
    tunnel: Arc<dyn Tunnel>,
    tls: Arc<TlsWrap>,
    addr: &str,
    name: &str,
) -> Result<h2::client::SendRequest<Bytes>, String> {
    let s = tunnel
        .tcp_connect(addr.parse().unwrap())
        .await
        .map_err(|e| format!("tcp: {e:?}"))?;
    let s = tls.wrap(s, name).await.map_err(|e| format!("tls: {e}"))?;
    let (send, conn) = h2::client::handshake(s)
        .await
        .map_err(|e| format!("h2: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    doh_query(send.clone(), name).await?;
    Ok(send)
}

async fn doh_query(send: h2::client::SendRequest<Bytes>, name: &str) -> Result<(), String> {
    let q = dnsmsg::build_query_with_id(0x4444, doh::PROBE_NAME, dnsmsg::QTYPE_A);
    let mut send = send.ready().await.map_err(|e| format!("h2: {e}"))?;
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{name}/dns-query"))
        .header(http::header::CONTENT_TYPE, "application/dns-message")
        .header(http::header::ACCEPT, "application/dns-message")
        .header(http::header::CONTENT_LENGTH, q.len())
        .body(())
        .map_err(|e| e.to_string())?;
    let (resp, mut body_tx) = send
        .send_request(req, false)
        .map_err(|e| format!("h2: {e}"))?;
    body_tx
        .send_data(Bytes::from(q), true)
        .map_err(|e| format!("h2: {e}"))?;
    let resp = resp.await.map_err(|e| format!("h2: {e}"))?;
    if resp.status() != http::StatusCode::OK {
        return Err(format!("status {}", resp.status()));
    }
    let mut body = resp.into_body();
    let mut n = 0;
    while let Some(c) = body.data().await {
        let c = c.map_err(|e| format!("h2: {e}"))?;
        let _ = body.flow_control().release_capacity(c.len());
        n += c.len();
    }
    if n < 12 {
        return Err("short answer".into());
    }
    Ok(())
}
