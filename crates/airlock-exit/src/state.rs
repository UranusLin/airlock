//! Tunnel lifecycle: connecting → ready → failed/stopped, and the leases that
//! connections take on the current tunnel.
//!
//! Every lifecycle change bumps a generation. A relay holds a [`Lease`] whose
//! cancellation token is cut when its generation ends, so open relays close on
//! failure or stop without relying on the tunnel's streams to error. A build
//! that completes after its generation ended is shut down and discarded.

use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::tunnel::{Tunnel, TunnelFactory};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Connecting,
    Ready,
    Failed,
    Stopped,
}

impl Phase {
    /// The reason logged for a connection refused in this phase.
    pub fn refusal(self) -> &'static str {
        match self {
            Phase::Connecting | Phase::Ready => "tunnel_not_ready",
            Phase::Failed => "tunnel_failed",
            Phase::Stopped => "tunnel_stopped",
        }
    }
}

/// `GET /state`, serialised in this field order (see also `docs/exit.md`):
///
/// | field | type | meaning |
/// | --- | --- | --- |
/// | `state` | `"connecting"` \| `"ready"` \| `"failed"` | a stopped tunnel is `"failed"` with `error: "stopped"`; during an automatic rebuild it stays `"failed"` |
/// | `setup_ms` | number | build time of the current tunnel (the build only, never the probe); while no tunnel is ready, time spent in the current attempt's build, or the last build's time while its probe runs |
/// | `first_probe_ms` | number \| null | duration of the probe that let the current tunnel go ready (or of the running attempt's probe once it ended); null before it. The report's tunnel setup time is `setup_ms + first_probe_ms` |
/// | `exit_ip` | null | always null: `nym_smolmix` does not expose the exit's public address (measure it with an echo service through the tunnel) |
/// | `ipr` | string | the pinned IPR (`AIRLOCK_IPR`) or `"auto"` |
/// | `error` | string \| null | why the tunnel is not ready: `"stopped"`, `"probe_failed"`, a dial error, a build error; null when ready |
/// | `probes_ok` | number | successful health probes since start (readiness probes included) |
/// | `probes_failed` | number | failed health probes since start |
/// | `last_probe_ms` | number \| null | duration of the most recent probe (success or failure); null before the first |
/// | `flowlog_errors` | number | flow-log lines that could not be written to the file (filled in by the control endpoint) |
#[derive(Clone, Debug, Serialize)]
pub struct StateView {
    pub state: &'static str,
    pub setup_ms: u64,
    pub first_probe_ms: Option<u64>,
    pub exit_ip: Option<String>,
    pub ipr: String,
    pub error: Option<String>,
    pub probes_ok: u64,
    pub probes_failed: u64,
    pub last_probe_ms: Option<u64>,
    pub flowlog_errors: u64,
}

/// Health probing and automatic recovery.
#[derive(Clone, Debug)]
pub struct ExitOptions {
    /// Time between probes while ready; `None` disables probing.
    pub probe_interval: Option<Duration>,
    /// Limit for one probe connection.
    pub probe_timeout: Duration,
    /// Where a probe connects through the tunnel.
    pub probe_target: SocketAddrV4,
    /// Consecutive failed probes that fail the tunnel.
    pub probe_failures: u32,
    /// Delays before each rebuild attempt after a failure; the last one
    /// repeats. Empty: no automatic rebuild.
    pub backoff: Vec<Duration>,
    /// Limit for one build (first build, `start`, or automatic rebuild); a
    /// build that takes longer is abandoned and the next attempt follows the
    /// backoff.
    pub build_timeout: Duration,
}

impl ExitOptions {
    /// No probes, no automatic rebuild.
    pub fn manual() -> Self {
        ExitOptions {
            probe_interval: None,
            probe_timeout: Duration::from_secs(10),
            probe_target: SocketAddrV4::new([9, 9, 9, 9].into(), 443),
            probe_failures: 2,
            backoff: Vec::new(),
            build_timeout: Duration::from_secs(120),
        }
    }
}

impl Default for ExitOptions {
    /// Probe `9.9.9.9:443` every 30 s with a 10 s limit; two failures fail the
    /// tunnel; rebuild after 5 s, 15 s, 60 s, then every 60 s, each rebuild
    /// limited to 120 s.
    fn default() -> Self {
        ExitOptions {
            probe_interval: Some(Duration::from_secs(30)),
            backoff: [5, 15, 60].map(Duration::from_secs).to_vec(),
            ..ExitOptions::manual()
        }
    }
}

/// How one build attempt ended.
enum Attempt {
    /// Built and probed; not yet installed.
    Ready(Arc<dyn Tunnel>),
    /// Failed while its generation was current (the reason).
    Failed(String),
    /// Its generation ended meanwhile (stop or start); nothing to report.
    Superseded,
}

/// The cut signal shared by every lease of one generation.
#[derive(Clone)]
pub struct Cut {
    token: CancellationToken,
    reason: Arc<OnceLock<&'static str>>,
}

impl Cut {
    fn new() -> Self {
        Cut {
            token: CancellationToken::new(),
            reason: Arc::new(OnceLock::new()),
        }
    }

    fn fire(&self, reason: &'static str) {
        let _ = self.reason.set(reason);
        self.token.cancel();
    }

    pub async fn cancelled(&self) {
        self.token.cancelled().await
    }

    pub fn reason(&self) -> &'static str {
        self.reason.get().copied().unwrap_or("tunnel_failed")
    }
}

/// A connection's hold on the current tunnel.
pub struct Lease {
    pub tunnel: Arc<dyn Tunnel>,
    pub cut: Cut,
    pub generation: u64,
}

struct Inner {
    phase: Phase,
    generation: u64,
    tunnel: Option<Arc<dyn Tunnel>>,
    cut: Cut,
    attempt_started: Instant,
    setup_ms: Option<u64>,
    first_probe_ms: Option<u64>,
    error: Option<String>,
    probes_ok: u64,
    probes_failed: u64,
    last_probe_ms: Option<u64>,
}

pub struct Exit {
    factory: Arc<dyn TunnelFactory>,
    opts: ExitOptions,
    inner: Mutex<Inner>,
    phase_tx: watch::Sender<Phase>,
}

impl Exit {
    /// A new exit in `connecting`, with no build started; call [`Exit::start`].
    /// No probes and no automatic rebuild ([`ExitOptions::manual`]).
    pub fn new(factory: Arc<dyn TunnelFactory>) -> Arc<Self> {
        Self::with_options(factory, ExitOptions::manual())
    }

    pub fn with_options(factory: Arc<dyn TunnelFactory>, opts: ExitOptions) -> Arc<Self> {
        let (phase_tx, _) = watch::channel(Phase::Connecting);
        Arc::new(Exit {
            factory,
            opts,
            inner: Mutex::new(Inner {
                phase: Phase::Connecting,
                generation: 0,
                tunnel: None,
                cut: Cut::new(),
                attempt_started: Instant::now(),
                setup_ms: None,
                first_probe_ms: None,
                error: None,
                probes_ok: 0,
                probes_failed: 0,
                last_probe_ms: None,
            }),
            phase_tx,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn set_phase(&self, inner: &mut Inner, phase: Phase) {
        inner.phase = phase;
        self.phase_tx.send_replace(phase);
    }

    /// Starts building a tunnel unless one is ready or a build is running.
    /// Returns true if a build was started. The tunnel goes ready only after
    /// a probe through it has succeeded.
    pub fn start(self: &Arc<Self>) -> bool {
        let generation = {
            let mut inner = self.lock();
            let building = inner.phase == Phase::Connecting && inner.generation > 0;
            if inner.phase == Phase::Ready || building {
                return false;
            }
            inner.generation += 1;
            inner.attempt_started = Instant::now();
            inner.setup_ms = None;
            inner.first_probe_ms = None;
            inner.error = None;
            self.set_phase(&mut inner, Phase::Connecting);
            inner.generation
        };
        let me = self.clone();
        tokio::spawn(async move { me.first_build(generation).await });
        true
    }

    /// The build started by [`Exit::start`]. If it fails (build error, build
    /// limit, or failed probe), the phase becomes `Failed` and the backoff
    /// takes over.
    async fn first_build(self: Arc<Self>, generation: u64) {
        tracing::info!(generation, ipr = %self.factory.ipr(), "building tunnel");
        match self.attempt(generation).await {
            Attempt::Ready(tunnel) => {
                let stale = {
                    let mut inner = self.lock();
                    if inner.generation == generation && inner.phase == Phase::Connecting {
                        tracing::info!(
                            generation,
                            setup_ms = inner.setup_ms,
                            first_probe_ms = inner.first_probe_ms,
                            "tunnel built and probed: ready"
                        );
                        self.go_ready(&mut inner, generation, tunnel.clone());
                        None
                    } else {
                        Some(tunnel)
                    }
                };
                if let Some(t) = stale {
                    let _ = tokio::time::timeout(Duration::from_secs(5), t.shutdown()).await;
                }
            }
            Attempt::Failed(e) => {
                let mut inner = self.lock();
                if inner.generation != generation {
                    return;
                }
                tracing::error!(generation, error = %e, "tunnel build failed");
                inner.error = Some(e);
                self.set_phase(&mut inner, Phase::Failed);
                self.spawn_recovery(generation);
            }
            Attempt::Superseded => {}
        }
    }

    /// One attempt for `generation`: build (limited to `build_timeout`), then
    /// one probe through the new tunnel. Records `setup_ms` (the build only)
    /// and `first_probe_ms` while the generation is current. A tunnel whose
    /// probe failed, or whose generation ended meanwhile, is shut down.
    async fn attempt(&self, generation: u64) -> Attempt {
        let limit = self.opts.build_timeout;
        let built = tokio::time::timeout(limit, self.factory.build())
            .await
            .unwrap_or_else(|_| Err(format!("build took longer than {} s", limit.as_secs())));
        let tunnel = match built {
            Ok(t) => t,
            Err(e) => {
                return if self.lock().generation == generation {
                    Attempt::Failed(e)
                } else {
                    Attempt::Superseded
                };
            }
        };
        let current = {
            let mut inner = self.lock();
            let current = inner.generation == generation;
            if current {
                inner.setup_ms = Some(inner.attempt_started.elapsed().as_millis() as u64);
            }
            current
        };
        let (ok, took) = if current {
            self.probe(tunnel.as_ref()).await
        } else {
            (false, 0)
        };
        let current = {
            let mut inner = self.lock();
            let current = current && inner.generation == generation;
            if current {
                inner.first_probe_ms = Some(took);
            }
            current
        };
        if current && ok {
            return Attempt::Ready(tunnel);
        }
        let _ = tokio::time::timeout(Duration::from_secs(5), tunnel.shutdown()).await;
        if current {
            tracing::warn!(generation, "probe through the new tunnel failed; discarded");
            Attempt::Failed("probe_failed".into())
        } else {
            Attempt::Superseded
        }
    }

    /// Makes `tunnel` the ready tunnel of `generation` and starts watching it:
    /// its own death and, if enabled, the periodic probe.
    fn go_ready(self: &Arc<Self>, inner: &mut Inner, generation: u64, tunnel: Arc<dyn Tunnel>) {
        inner.tunnel = Some(tunnel.clone());
        inner.cut = Cut::new();
        inner.error = None;
        self.set_phase(inner, Phase::Ready);
        let me = self.clone();
        let watched = tunnel.clone();
        tokio::spawn(async move {
            let reason = watched.closed().await;
            me.report_failure(generation, &reason).await;
        });
        if let Some(every) = self.opts.probe_interval {
            let me = self.clone();
            tokio::spawn(async move { me.probe_loop(generation, tunnel, every).await });
        }
    }

    fn is_ready_at(&self, generation: u64) -> bool {
        let inner = self.lock();
        inner.generation == generation && inner.phase == Phase::Ready
    }

    /// One probe: a connection through `tunnel` to the probe target, closed
    /// at once. Counted in the state; never written to the flow log.
    async fn probe(&self, tunnel: &dyn Tunnel) -> (bool, u64) {
        let t0 = Instant::now();
        let attempt = tokio::time::timeout(
            self.opts.probe_timeout,
            tunnel.tcp_connect(self.opts.probe_target),
        )
        .await;
        let ok = match attempt {
            Ok(Ok(mut stream)) => {
                use tokio::io::AsyncWriteExt;
                let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
                true
            }
            _ => false,
        };
        let took = t0.elapsed().as_millis() as u64;
        let mut inner = self.lock();
        if ok {
            inner.probes_ok += 1;
        } else {
            inner.probes_failed += 1;
        }
        inner.last_probe_ms = Some(took);
        (ok, took)
    }

    /// Probes the ready tunnel of `generation` on a fixed schedule, every
    /// `every` (a slow probe does not push the next one back); after
    /// `probe_failures` consecutive failures, fails it.
    async fn probe_loop(
        self: Arc<Self>,
        generation: u64,
        tunnel: Arc<dyn Tunnel>,
        every: Duration,
    ) {
        let mut failures = 0;
        let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            if !self.is_ready_at(generation) {
                return;
            }
            if self.probe(tunnel.as_ref()).await.0 {
                failures = 0;
                continue;
            }
            failures += 1;
            tracing::warn!(generation, failures, target = %self.opts.probe_target, "tunnel probe failed");
            if failures >= self.opts.probe_failures {
                self.report_failure(generation, "probe_failed").await;
                return;
            }
        }
    }

    fn spawn_recovery(self: &Arc<Self>, generation: u64) {
        if self.opts.backoff.is_empty() {
            return;
        }
        let me = self.clone();
        tokio::spawn(async move { me.recover(generation).await });
    }

    /// After a failure (not a stop): rebuild with backoff, and go ready only
    /// once a probe through the new tunnel succeeds. The phase stays `Failed`
    /// meanwhile, so connections are refused with `tunnel_failed`. Gives up as
    /// soon as anything else (stop, start) changes the generation.
    async fn recover(self: Arc<Self>, failed_generation: u64) {
        let mut generation = failed_generation;
        for attempt in 0usize.. {
            let delay = self.opts.backoff[attempt.min(self.opts.backoff.len() - 1)];
            tokio::time::sleep(delay).await;
            {
                let mut inner = self.lock();
                if inner.generation != generation || inner.phase != Phase::Failed {
                    return;
                }
                inner.generation += 1;
                inner.attempt_started = Instant::now();
                inner.setup_ms = None;
                inner.first_probe_ms = None;
                generation = inner.generation;
            }
            tracing::info!(generation, attempt = attempt + 1, "rebuilding tunnel");
            let tunnel = match self.attempt(generation).await {
                Attempt::Ready(t) => t,
                Attempt::Superseded => return,
                Attempt::Failed(e) => {
                    tracing::error!(generation, error = %e, "tunnel rebuild failed");
                    let mut inner = self.lock();
                    if inner.generation != generation {
                        return;
                    }
                    inner.error = Some(if e == "probe_failed" {
                        "probe_failed after rebuild".into()
                    } else {
                        format!("rebuild failed: {e}")
                    });
                    continue;
                }
            };
            let stale = {
                let mut inner = self.lock();
                if inner.generation == generation && inner.phase == Phase::Failed {
                    tracing::info!(
                        generation,
                        setup_ms = inner.setup_ms,
                        first_probe_ms = inner.first_probe_ms,
                        "tunnel rebuilt and probed: ready"
                    );
                    self.go_ready(&mut inner, generation, tunnel.clone());
                    None
                } else {
                    Some(tunnel)
                }
            };
            if let Some(t) = stale {
                let _ = tokio::time::timeout(Duration::from_secs(5), t.shutdown()).await;
            }
            return;
        }
    }

    /// Marks the tunnel of `generation` as failed: open relays are cut and new
    /// connections are refused with `tunnel_failed` until a rebuild (with
    /// [`ExitOptions::backoff`]) or [`Exit::start`] brings a tunnel back.
    pub async fn report_failure(self: &Arc<Self>, generation: u64, reason: &str) {
        let tunnel = {
            let mut inner = self.lock();
            if inner.generation != generation || inner.phase != Phase::Ready {
                return;
            }
            tracing::error!(generation, reason, "tunnel failed");
            inner.generation += 1;
            inner.error = Some(reason.to_string());
            inner.cut.fire("tunnel_failed");
            self.set_phase(&mut inner, Phase::Failed);
            self.spawn_recovery(inner.generation);
            inner.tunnel.take()
        };
        if let Some(t) = tunnel {
            let _ = tokio::time::timeout(Duration::from_secs(5), t.shutdown()).await;
        }
    }

    /// Stops the tunnel: open relays are cut, new connections are refused with
    /// `tunnel_stopped`, a build in progress is discarded.
    pub async fn stop(&self) {
        self.stop_with("tunnel_stopped").await
    }

    /// Like [`Exit::stop`], but open relays end with `reason` (for example
    /// `"shutdown"`).
    pub async fn stop_with(&self, reason: &'static str) {
        let tunnel = {
            let mut inner = self.lock();
            inner.generation += 1;
            inner.error = Some("stopped".into());
            inner.cut.fire(reason);
            self.set_phase(&mut inner, Phase::Stopped);
            inner.tunnel.take()
        };
        if let Some(t) = tunnel {
            tracing::info!("tunnel stopped");
            let _ = tokio::time::timeout(Duration::from_secs(5), t.shutdown()).await;
        }
    }

    /// A lease on the ready tunnel, or the refusal reason.
    pub fn acquire(&self) -> Result<Lease, &'static str> {
        let inner = self.lock();
        match (&inner.tunnel, inner.phase) {
            (Some(t), Phase::Ready) => Ok(Lease {
                tunnel: t.clone(),
                cut: inner.cut.clone(),
                generation: inner.generation,
            }),
            (_, phase) => Err(phase.refusal()),
        }
    }

    pub fn phase(&self) -> Phase {
        self.lock().phase
    }

    /// Phase changes, for tasks that act when the tunnel becomes ready.
    pub fn subscribe(&self) -> watch::Receiver<Phase> {
        self.phase_tx.subscribe()
    }

    pub fn snapshot(&self) -> StateView {
        let inner = self.lock();
        let state = match inner.phase {
            Phase::Connecting => "connecting",
            Phase::Ready => "ready",
            Phase::Failed | Phase::Stopped => "failed",
        };
        let setup_ms = inner
            .setup_ms
            .unwrap_or_else(|| inner.attempt_started.elapsed().as_millis() as u64);
        StateView {
            state,
            setup_ms,
            first_probe_ms: inner.first_probe_ms,
            exit_ip: None,
            ipr: self.factory.ipr(),
            error: inner.error.clone(),
            probes_ok: inner.probes_ok,
            probes_failed: inner.probes_failed,
            last_probe_ms: inner.last_probe_ms,
            flowlog_errors: 0,
        }
    }

    /// Waits until the tunnel is ready; false on timeout.
    pub async fn wait_ready(&self, within: Duration) -> bool {
        let mut rx = self.phase_tx.subscribe();
        tokio::time::timeout(within, rx.wait_for(|p| *p == Phase::Ready))
            .await
            .is_ok_and(|r| r.is_ok())
    }
}
