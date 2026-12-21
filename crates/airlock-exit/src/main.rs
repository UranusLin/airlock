//! `airlock-exit` binary. Configuration: see `config.rs`.

use std::sync::Arc;

use airlock_exit::config::{Config, ControlAddr};
use airlock_exit::dns::{self, ResolverOptions, TunnelResolver};
use airlock_exit::doh::{DohClient, DohOptions, DohProbe, TlsWrap};
use airlock_exit::flowlog::FlowLog;
use airlock_exit::identity::{self, Identities, IdentityTunnel};
use airlock_exit::listen::{self, ConnLimit, Ctx, OrigDst};
use airlock_exit::state::Exit;
use airlock_exit::tunnel::{DistinctFactory, NymFactory};
use airlock_exit::{control, tunnel::TunnelFactory, udp};
use tokio::net::TcpListener;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("health") {
        std::process::exit(health());
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
        .block_on(async_main());
}

/// `airlock-exit health`: exit 0 when the tunnel is ready (compose
/// healthcheck). Needs a Unix control socket.
fn health() -> i32 {
    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("health: {e}");
            return 2;
        }
    };
    match &cfg.control {
        #[cfg(unix)]
        ControlAddr::Unix(p) => match control::health_check(p, std::time::Duration::from_secs(4)) {
            Ok(()) => {
                println!("ready");
                0
            }
            Err(e) => {
                println!("not ready: {e}");
                1
            }
        },
        _ => {
            eprintln!("health: needs AIRLOCK_CONTROL=unix:<path>");
            2
        }
    }
}

async fn async_main() {
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
                .with_filter(filter),
        )
        // Reads which exit the Nym SDK connects to, whatever RUST_LOG says.
        .with(airlock_exit::tunnel::IprCapture.with_filter(
            tracing_subscriber::filter::Targets::new().with_target("nym_sdk", tracing::Level::INFO),
        ))
        .init();

    if let Err(e) = run().await {
        tracing::error!("{e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let cfg = Config::from_env()?;
    let factory: Arc<dyn TunnelFactory> = Arc::new(NymFactory::new(cfg.ipr.as_deref())?);
    let log = FlowLog::open_with(
        cfg.flow_log.as_deref(),
        cfg.flow_ring,
        cfg.flowlog_max_bytes,
        cfg.flowlog_headroom,
    )
    .map_err(|e| format!("flow log {:?}: {e}", cfg.flow_log))?;
    // Readiness and watchdog probes exchange data: TLS and one DoH query
    // through the tunnel (a tunnel can pass a TCP handshake and carry
    // nothing).
    let tls: Arc<TlsWrap> = Arc::new(TlsWrap::new()?);
    let prober = Arc::new(DohProbe::new(cfg.doh_servers.clone(), tls.clone()));
    let exit = Exit::with_prober(factory.clone(), cfg.exit_options(), prober);

    let bind = |what: &'static str, addr| async move {
        TcpListener::bind(addr)
            .await
            .map_err(|e| format!("{what} listener on {addr}: {e}"))
    };
    let transparent = bind("transparent", cfg.transparent_listen).await?;
    let connect = bind("connect", cfg.connect_listen).await?;
    let socks = bind("socks5", cfg.socks_listen).await?;
    let dns_tcp = bind("dns", cfg.dns_listen).await?;
    let dns_udp = udp::bind(cfg.dns_listen)
        .await
        .map_err(|e| format!("dns listener on udp {}: {e}", cfg.dns_listen))?;
    let udp_sink = udp::bind(cfg.udp_sink_listen)
        .await
        .map_err(|e| format!("udp sink on {}: {e}", cfg.udp_sink_listen))?;

    // Box names: answered here, by DNS over HTTPS inside the tunnel.
    let doh = DohClient::new(
        exit.clone(),
        cfg.doh_servers.clone(),
        tls.clone(),
        DohOptions {
            attempt_timeout: cfg.doh_timeout,
            ..DohOptions::default()
        },
    );
    let resolver = TunnelResolver::new(
        exit.clone(),
        doh.clone(),
        log.clone(),
        ResolverOptions {
            cache_entries: cfg.dns_cache,
            ..ResolverOptions::default()
        },
    );

    let ctx = Arc::new(Ctx {
        exit: exit.clone(),
        log: log.clone(),
        resolver: resolver.clone(),
        inner_net: cfg.inner_net,
        connect_timeout: cfg.connect_timeout,
        handshake_timeout: cfg.handshake_timeout,
        linger: cfg.linger,
        idle_timeout: cfg.idle_timeout,
        limit: ConnLimit::new(cfg.max_conns),
    });
    let orig: OrigDst = Arc::new(listen::original_dst);

    // Identity tunnels (SOCKS5 username, CONNECT Proxy-Authorization): each
    // its own tunnel to an exit no other tunnel holds, its own watchdog and
    // probe connection, its own resolver through that tunnel. Built on
    // first use, at most identity::MAX_IDENTITIES.
    let book = identity::ExitBook::new();
    let default_weak = Arc::downgrade(&exit);
    let default_exit: Arc<dyn Fn() -> Option<String> + Send + Sync> = Arc::new(move || {
        default_weak
            .upgrade()
            .and_then(|e| e.snapshot().ipr_connected)
    });
    let (exit_opts, servers, doh_timeout, cache) = (
        cfg.exit_options(),
        cfg.doh_servers.clone(),
        cfg.doh_timeout,
        cfg.dns_cache,
    );
    let (id_tls, id_log) = (tls.clone(), log.clone());
    let release_book = book.clone();
    let identities = Identities::with_release(
        identity::MAX_IDENTITIES,
        Box::new(move |label: &str| {
            let factory = Arc::new(DistinctFactory::new(
                label,
                book.clone(),
                default_exit.clone(),
            ));
            let prober = Arc::new(DohProbe::new(servers.clone(), id_tls.clone()));
            let exit = Exit::with_prober(factory, exit_opts.clone(), prober);
            let doh = DohClient::new(
                exit.clone(),
                servers.clone(),
                id_tls.clone(),
                DohOptions {
                    attempt_timeout: doh_timeout,
                    ..DohOptions::default()
                },
            );
            tokio::spawn(doh.clone().keep_warm());
            let resolver = TunnelResolver::new(
                exit.clone(),
                doh,
                id_log.clone(),
                ResolverOptions {
                    cache_entries: cache,
                    ..ResolverOptions::default()
                },
            );
            IdentityTunnel { exit, resolver }
        }),
        // A slot released after a failed first build forgets the exit it
        // had picked, so another build may take it.
        Some(Box::new(move |label: &str| release_book.hold(label, None))),
    );
    identity::attach(&exit, &identities);

    match &cfg.control {
        ControlAddr::Tcp(a) => {
            let l = bind("control", *a).await?;
            tokio::spawn(control::serve_tcp(l, exit.clone(), log.clone()));
        }
        #[cfg(unix)]
        ControlAddr::Unix(p) => {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            // Never take over a socket that a running airlock-exit serves;
            // remove only a stale one.
            if control::socket_in_use(p) {
                return Err(format!(
                    "control socket {} is served by another airlock-exit",
                    p.display()
                ));
            }
            if let Err(e) = std::fs::remove_file(p)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(path = %p.display(), error = %e, "could not remove old control socket");
            }
            let l = tokio::net::UnixListener::bind(p)
                .map_err(|e| format!("control socket {}: {e}", p.display()))?;
            tokio::spawn(control::serve_unix(l, exit.clone(), log.clone()));
        }
        #[cfg(not(unix))]
        ControlAddr::Unix(_) => return Err("Unix control sockets need a Unix platform".into()),
    }

    tracing::info!(
        transparent = %cfg.transparent_listen,
        connect = %cfg.connect_listen,
        socks5 = %cfg.socks_listen,
        dns = %cfg.dns_listen,
        udp_sink = %cfg.udp_sink_listen,
        doh = ?cfg.doh_servers.iter().map(|s| format!("{}={}", s.addr, s.name)).collect::<Vec<_>>(),
        control = ?cfg.control,
        flow_log = ?cfg.flow_log,
        ipr = %factory.ipr(),
        "airlock-exit listening; refusing until the tunnel is ready"
    );
    exit.start();

    tokio::spawn(listen::serve_transparent(transparent, ctx.clone(), orig));
    tokio::spawn(listen::serve_connect(connect, ctx.clone()));
    tokio::spawn(listen::serve_socks5(socks, ctx.clone()));
    tokio::spawn(udp::serve_dns(dns_udp, resolver.clone()));
    tokio::spawn(dns::serve_tcp(dns_tcp, resolver.clone()));
    tokio::spawn(udp::serve_sink(udp_sink, log.clone()));
    tokio::spawn(doh.keep_warm());

    shutdown_signal().await;
    tracing::info!("shutting down: ending relays (up to 5 s)");
    listen::shutdown(&ctx, std::time::Duration::from_secs(5)).await;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
