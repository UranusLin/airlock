//! `airlock-exit` binary. Configuration: see `config.rs`.

use std::sync::Arc;

use airlock_exit::config::{Config, ControlAddr};
use airlock_exit::flowlog::FlowLog;
use airlock_exit::listen::{self, ConnLimit, Ctx, OrigDst};
use airlock_exit::resolver::NoResolver;
use airlock_exit::state::Exit;
use airlock_exit::tunnel::NymFactory;
use airlock_exit::{control, tunnel::TunnelFactory};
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
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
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
    )
    .map_err(|e| format!("flow log {:?}: {e}", cfg.flow_log))?;
    let exit = Exit::with_options(factory.clone(), cfg.exit_options());

    let bind = |what: &'static str, addr| async move {
        TcpListener::bind(addr)
            .await
            .map_err(|e| format!("{what} listener on {addr}: {e}"))
    };
    let transparent = bind("transparent", cfg.transparent_listen).await?;
    let connect = bind("connect", cfg.connect_listen).await?;
    let socks = bind("socks5", cfg.socks_listen).await?;

    let ctx = Arc::new(Ctx {
        exit: exit.clone(),
        log: log.clone(),
        resolver: Arc::new(NoResolver),
        inner_net: cfg.inner_net,
        connect_timeout: cfg.connect_timeout,
        handshake_timeout: cfg.handshake_timeout,
        linger: cfg.linger,
        idle_timeout: cfg.idle_timeout,
        limit: ConnLimit::new(cfg.max_conns),
    });
    let orig: OrigDst = Arc::new(listen::original_dst);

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
        control = ?cfg.control,
        flow_log = ?cfg.flow_log,
        ipr = %factory.ipr(),
        "airlock-exit listening; refusing until the tunnel is ready"
    );
    exit.start();

    tokio::spawn(listen::serve_transparent(transparent, ctx.clone(), orig));
    tokio::spawn(listen::serve_connect(connect, ctx.clone()));
    tokio::spawn(listen::serve_socks5(socks, ctx.clone()));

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
