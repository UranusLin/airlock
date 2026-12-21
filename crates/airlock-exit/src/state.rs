//! Tunnel lifecycle: connecting → ready → failed/stopped, and the leases that
//! connections take on the current tunnel.
//!
//! Every lifecycle change bumps a generation. A relay holds a [`Lease`] whose
//! cancellation token is cut when its generation ends, so open relays close on
//! failure or stop without relying on the tunnel's streams to error. A build
//! that completes after its generation ended is shut down and discarded.

use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio_util::sync::CancellationToken;

use crate::flowlog::iso8601_now;
use crate::tunnel::{BoxFuture, Tunnel, TunnelFactory};

/// How a tunnel is probed: before it goes `ready`, and by the watchdog.
/// Works on a bare tunnel (the readiness probe runs before the tunnel is
/// installed, so no lease exists yet). `Ok` only if data crossed both ways.
/// The error names the stage that failed (`tcp`, `tls`, `h2`, `dns`) and
/// the target.
pub trait Prober: Send + Sync {
    /// `generation` is the tunnel's: a prober may keep a connection for the
    /// tunnel's later probes.
    fn probe<'a>(
        &'a self,
        tunnel: &'a dyn Tunnel,
        generation: u64,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// The stage the running probe has reached (`tcp <target>` …), to say
    /// where a probe that ran out of time was.
    fn stage(&self) -> Option<String> {
        None
    }
}

/// One probe's result (`POST /probe`).
#[derive(Clone, Debug, Serialize)]
pub struct ProbeOutcome {
    pub ok: bool,
    pub ms: u64,
    pub generation: u64,
    /// `null` on success; else the stage and what happened.
    pub error: Option<String>,
}

/// A TCP handshake to `target` through the tunnel, closed at once. Tests use
/// it; the binary probes with a DNS-over-HTTPS query (`doh::DohProbe`),
/// because a tunnel can pass a handshake while carrying no data.
pub struct TcpProbe(pub SocketAddrV4);

impl Prober for TcpProbe {
    fn probe<'a>(
        &'a self,
        tunnel: &'a dyn Tunnel,
        _generation: u64,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut stream = tunnel
                .tcp_connect(self.0)
                .await
                .map_err(|e| format!("tcp {}: {e:?}", self.0))?;
            use tokio::io::AsyncWriteExt;
            let _ = tokio::time::timeout(Duration::from_secs(1), stream.shutdown()).await;
            Ok(())
        })
    }
}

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
/// | `last_probe_error` | string \| null | why the most recent probe failed: the stage (`tcp`, `tls`, `h2`, `dns`, or `timeout at <stage>`), the upstream and the error; null after a success |
/// | `flowlog_errors` | number | flow-log lines that could not be written to the file (filled in by the control endpoint) |
/// | `generation` | number | bumped by every lifecycle change (build, stop, failure); a new value means a different tunnel |
/// | `flowlog_full` | bool | the flow-log file reached `max - headroom`; new box connections and DNS queries are refused `flowlog_full` (flows already open are still written) |
/// | `flowlog_failed` | bool | a line could not be written (write error, full writer queue): everything is refused `flowlog_failed` and open relays were cut |
/// | `flowlog_dropped` | number | lines not written to the file because it was full |
/// | `suppressed` | object | cheap refusals not written individually, by reason (counted in summary lines) |
/// | `aaaa_empty` | number | AAAA queries answered with an empty NOERROR (no flow line) |
/// | `ipr_connected` | string \| null | the exit (IPR address, `client.key@gateway`) of the current tunnel, or while none is ready of the latest build attempt, as the Nym SDK logged it; null before a build completes or if it was not seen |
/// | `ipr_source` | `"sdk_log"` \| `"unknown"` \| null | where `ipr_connected` came from: the SDK's connect message, or `"unknown"` when a build completed and the message was not seen (a reworded SDK message shows here); null before a build completes |
/// | `ready_at` | string \| null | when `state` last changed to `"ready"` (UTC, ISO 8601, ms, exit's clock); kept while failed; null before the first ready |
/// | `failed_at` | string \| null | when `state` last changed to `"failed"` (a failure or a stop; rebuilds that fail while it stays failed do not move it); kept after the next ready; null before the first failure |
/// | `builds` | number | build attempts started since start (first build, `start`, every rebuild) |
/// | `build_failures` | number | build attempts that did not go ready while current: the build failed, ran out of time, or its first probe failed |
/// | `identities` | object | one [`IdentityView`] per identity tunnel, by label (empty when none was asked for); `builds` and `build_failures` include those of slots released after a failed first build |
/// | `identity_required` | object | box addresses in identity-required mode, with how many runs asked for it (empty when none) |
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
    pub last_probe_error: Option<String>,
    pub flowlog_errors: u64,
    pub generation: u64,
    pub flowlog_full: bool,
    pub flowlog_failed: bool,
    pub flowlog_dropped: u64,
    pub suppressed: BTreeMap<String, u64>,
    pub aaaa_empty: u64,
    pub ipr_connected: Option<String>,
    pub ipr_source: Option<&'static str>,
    pub ready_at: Option<String>,
    pub failed_at: Option<String>,
    pub builds: u64,
    pub build_failures: u64,
    pub identities: BTreeMap<String, IdentityView>,
    pub identity_required: BTreeMap<String, u32>,
}

/// One identity's tunnel in `GET /state` (`identities.<label>`): the same
/// fields as the top level, for that tunnel alone.
#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct IdentityView {
    pub state: &'static str,
    pub setup_ms: u64,
    pub first_probe_ms: Option<u64>,
    pub error: Option<String>,
    pub generation: u64,
    pub builds: u64,
    pub build_failures: u64,
    pub probes_ok: u64,
    pub probes_failed: u64,
    pub last_probe_error: Option<String>,
    pub ipr_connected: Option<String>,
    pub ipr_source: Option<&'static str>,
    pub ready_at: Option<String>,
    pub failed_at: Option<String>,
}

/// The identity tunnels an exit carries besides its own (see
/// [`crate::identity`]); attached to the default [`Exit`] so `/state`, stop
/// and start reach them.
pub trait IdentityTunnels: Send + Sync {
    fn views(&self) -> BTreeMap<String, IdentityView>;
    fn exits(&self) -> Vec<Arc<Exit>>;
    /// Refuses every label from now on (until [`IdentityTunnels::resume`])
    /// and returns the tunnels that exist, in one step: no tunnel can be
    /// made between the two.
    fn halt(&self) -> Vec<Arc<Exit>>;
    /// Serves labels again; returns the tunnels that exist.
    fn resume(&self) -> Vec<Arc<Exit>>;
    /// The tunnel and resolver of `label` (made on first use), or the
    /// refusal reason (`identity_cap`, `tunnel_stopped`).
    fn tunnel(
        &self,
        label: &str,
    ) -> Result<(Arc<Exit>, Arc<dyn crate::resolver::Resolver>), &'static str>;
}

/// Health probing and automatic recovery.
#[derive(Clone, Debug)]
pub struct ExitOptions {
    /// Time between probes while ready; `None` disables probing.
    pub probe_interval: Option<Duration>,
    /// Limit for one watchdog (or on-demand) probe.
    pub probe_timeout: Duration,
    /// Limit for the probe that lets a new tunnel go ready (a cold connect,
    /// TLS and HTTP/2 through a fresh tunnel take several seconds).
    pub ready_probe_timeout: Duration,
    /// Where the default probe ([`TcpProbe`]) connects through the tunnel;
    /// unused when a [`Prober`] is given.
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
            probe_timeout: Duration::from_secs(20),
            ready_probe_timeout: Duration::from_secs(20),
            probe_target: SocketAddrV4::new([9, 9, 9, 9].into(), 443),
            probe_failures: 2,
            backoff: Vec::new(),
            build_timeout: Duration::from_secs(120),
        }
    }
}

impl Default for ExitOptions {
    /// Probe `9.9.9.9:443` every 30 s with a 20 s limit; two failures fail the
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
    last_probe_error: Option<String>,
    /// The build running now (first build or a rebuild loop), aborted by a
    /// new `start` or a `stop`.
    build_task: Option<AbortHandle>,
    /// The exit of the latest build attempt (the ready tunnel's once ready).
    last_ipr: Option<String>,
    /// Where `last_ipr` came from; `None` before a build completes.
    ipr_source: Option<&'static str>,
    /// When the phase last changed to `Ready` (ISO 8601).
    ready_at: Option<String>,
    /// When the phase last changed to `Failed` or `Stopped` (ISO 8601).
    failed_at: Option<String>,
    /// Build attempts started, and those that did not go ready.
    builds: u64,
    build_failures: u64,
}

pub struct Exit {
    factory: Arc<dyn TunnelFactory>,
    opts: ExitOptions,
    prober: Arc<dyn Prober>,
    inner: Mutex<Inner>,
    phase_tx: watch::Sender<Phase>,
    identities: OnceLock<Weak<dyn IdentityTunnels>>,
    modes: crate::identity::BoxModes,
}

impl Exit {
    /// A new exit in `connecting`, with no build started; call [`Exit::start`].
    /// No probes and no automatic rebuild ([`ExitOptions::manual`]).
    pub fn new(factory: Arc<dyn TunnelFactory>) -> Arc<Self> {
        Self::with_options(factory, ExitOptions::manual())
    }

    /// Probes with [`TcpProbe`] to `opts.probe_target`.
    pub fn with_options(factory: Arc<dyn TunnelFactory>, opts: ExitOptions) -> Arc<Self> {
        let prober = Arc::new(TcpProbe(opts.probe_target));
        Self::with_prober(factory, opts, prober)
    }

    pub fn with_prober(
        factory: Arc<dyn TunnelFactory>,
        opts: ExitOptions,
        prober: Arc<dyn Prober>,
    ) -> Arc<Self> {
        let (phase_tx, _) = watch::channel(Phase::Connecting);
        Arc::new(Exit {
            factory,
            opts,
            prober,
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
                last_probe_error: None,
                build_task: None,
                last_ipr: None,
                ipr_source: None,
                ready_at: None,
                failed_at: None,
                builds: 0,
                build_failures: 0,
            }),
            phase_tx,
            identities: OnceLock::new(),
            modes: crate::identity::BoxModes::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Attaches the identity tunnels (once): `/state` lists them, and
    /// [`Exit::stop_all`] / [`Exit::start_all`] reach them. Held weakly.
    pub fn attach_identities(&self, ids: Weak<dyn IdentityTunnels>) {
        let _ = self.identities.set(ids);
    }

    /// The tunnel of identity `label` (see [`crate::identity`]); with no
    /// identity tunnels attached, every label is refused `identity_cap`.
    pub fn identity(
        &self,
        label: &str,
    ) -> Result<(Arc<Exit>, Arc<dyn crate::resolver::Resolver>), &'static str> {
        match self.identities.get().and_then(Weak::upgrade) {
            Some(ids) => ids.tunnel(label),
            None => Err("identity_cap"),
        }
    }

    /// Box addresses in identity-required mode (see
    /// [`crate::identity::BoxModes`]).
    pub fn box_modes(&self) -> &crate::identity::BoxModes {
        &self.modes
    }

    /// Stops this tunnel and every identity tunnel (open relays of each end
    /// with `reason`). From the moment it is called, no identity tunnel is
    /// made or served (new labels included) until [`Exit::start_all`]; a
    /// build in progress is discarded.
    pub async fn stop_all(&self, reason: &'static str) {
        let ids = self
            .identities
            .get()
            .and_then(Weak::upgrade)
            .map(|i| i.halt())
            .unwrap_or_default();
        self.stop_with(reason).await;
        for e in ids {
            e.stop_with(reason).await;
        }
    }

    /// Starts this tunnel and every identity tunnel that is not ready, and
    /// serves identity labels again.
    pub fn start_all(self: &Arc<Self>) -> bool {
        let started = self.start();
        let ids = self
            .identities
            .get()
            .and_then(Weak::upgrade)
            .map(|i| i.resume())
            .unwrap_or_default();
        for e in ids {
            e.start();
        }
        started
    }

    /// The identity part of `/state` (one entry per identity tunnel).
    pub fn view(&self) -> IdentityView {
        let s = self.snapshot();
        IdentityView {
            state: s.state,
            setup_ms: s.setup_ms,
            first_probe_ms: s.first_probe_ms,
            error: s.error,
            generation: s.generation,
            builds: s.builds,
            build_failures: s.build_failures,
            probes_ok: s.probes_ok,
            probes_failed: s.probes_failed,
            last_probe_error: s.last_probe_error,
            ipr_connected: s.ipr_connected,
            ipr_source: s.ipr_source,
            ready_at: s.ready_at,
            failed_at: s.failed_at,
        }
    }

    fn set_phase(&self, inner: &mut Inner, phase: Phase) {
        let down = |p: Phase| matches!(p, Phase::Failed | Phase::Stopped);
        if phase == Phase::Ready && inner.phase != Phase::Ready {
            inner.ready_at = Some(iso8601_now());
        }
        if down(phase) && !down(inner.phase) {
            inner.failed_at = Some(iso8601_now());
        }
        inner.phase = phase;
        self.phase_tx.send_replace(phase);
    }

    /// Starts building a tunnel unless one is ready. A build still running
    /// (a hung first build, or a rebuild loop) is cancelled and replaced.
    /// Returns true if a build was started. The tunnel goes ready only after
    /// a probe through it has succeeded.
    pub fn start(self: &Arc<Self>) -> bool {
        let mut inner = self.lock();
        if inner.phase == Phase::Ready {
            return false;
        }
        if let Some(old) = inner.build_task.take() {
            tracing::info!("a new start cancels the build in progress");
            old.abort();
        }
        inner.generation += 1;
        inner.attempt_started = Instant::now();
        inner.setup_ms = None;
        inner.first_probe_ms = None;
        inner.last_ipr = None;
        inner.ipr_source = None;
        inner.error = None;
        self.set_phase(&mut inner, Phase::Connecting);
        let generation = inner.generation;
        let me = self.clone();
        let task = tokio::spawn(async move { me.first_build(generation).await });
        inner.build_task = Some(task.abort_handle());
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
                self.spawn_recovery_locked(&mut inner, generation);
            }
            Attempt::Superseded => {}
        }
    }

    /// One attempt for `generation`: build (limited to `build_timeout`), then
    /// one probe through the new tunnel. Records `setup_ms` (the build only)
    /// and `first_probe_ms` while the generation is current. A tunnel whose
    /// probe failed, or whose generation ended meanwhile, is shut down.
    async fn attempt(&self, generation: u64) -> Attempt {
        let out = self.attempt_inner(generation).await;
        if let Attempt::Failed(_) = out {
            self.lock().build_failures += 1;
        }
        out
    }

    async fn attempt_inner(&self, generation: u64) -> Attempt {
        {
            let mut inner = self.lock();
            if inner.generation == generation {
                inner.builds += 1;
            }
        }
        let limit = self.opts.build_timeout;
        // The build runs in a task of its own that owns it to the end. If
        // this attempt is abandoned (build limit, a new start, a stop), the
        // receiver is gone when the build finishes, and the task shuts the
        // tunnel down: dropping a build future halfway would leave a
        // half-built Nym client running.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let factory = self.factory.clone();
        tokio::spawn(async move {
            let built = factory.build().await;
            if let Err(Ok(orphan)) = tx.send(built) {
                tracing::info!(
                    "a build finished after its attempt was abandoned; shutting it down"
                );
                let _ = tokio::time::timeout(Duration::from_secs(5), orphan.shutdown()).await;
            }
        });
        let built = match tokio::time::timeout(limit, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("build task ended without a result".to_string()),
            Err(_) => Err(format!("build took longer than {} s", limit.as_secs())),
        };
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
                inner.last_ipr = tunnel.ipr();
                inner.ipr_source = Some(if inner.last_ipr.is_some() {
                    crate::tunnel::IPR_FROM_SDK_LOG
                } else {
                    crate::tunnel::IPR_UNKNOWN
                });
            }
            current
        };
        let (ok, took) = if current {
            self.probe(tunnel.as_ref(), generation, true).await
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

    /// One probe through `tunnel` with the [`Prober`], limited to
    /// `ready_probe_timeout` (`ready`: the probe before ready) or
    /// `probe_timeout`. Counted in the state; never written to the flow log.
    async fn probe(&self, tunnel: &dyn Tunnel, generation: u64, ready: bool) -> (bool, u64) {
        let limit = if ready {
            self.opts.ready_probe_timeout
        } else {
            self.opts.probe_timeout
        };
        let t0 = Instant::now();
        let attempt = tokio::time::timeout(limit, self.prober.probe(tunnel, generation)).await;
        let error = match attempt {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(e),
            Err(_) => Some(format!(
                "timeout at {} after {} ms",
                self.prober.stage().unwrap_or_else(|| "probe".into()),
                limit.as_millis()
            )),
        };
        if let Some(e) = &error {
            tracing::warn!(generation, ready, error = %e, "probe failed");
        }
        let took = t0.elapsed().as_millis() as u64;
        let mut inner = self.lock();
        if error.is_none() {
            inner.probes_ok += 1;
        } else {
            inner.probes_failed += 1;
        }
        inner.last_probe_ms = Some(took);
        let ok = error.is_none();
        inner.last_probe_error = error;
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
            if self.probe(tunnel.as_ref(), generation, false).await.0 {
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

    /// One probe on demand through the ready tunnel (`POST /probe`):
    /// `(ok, ms, generation)`, or `None` when no tunnel is ready. Counted like
    /// any probe; it does not feed the watchdog's count of failures.
    pub async fn probe_now(&self) -> Option<ProbeOutcome> {
        let lease = self.acquire().ok()?;
        let (ok, ms) = self
            .probe(lease.tunnel.as_ref(), lease.generation, false)
            .await;
        let error = if ok {
            None
        } else {
            self.lock().last_probe_error.clone()
        };
        Some(ProbeOutcome {
            ok,
            ms,
            generation: lease.generation,
            error,
        })
    }

    /// Starts the rebuild loop. Called with the lock held (`inner`), so the
    /// loop's abort handle is recorded before anyone can replace it.
    fn spawn_recovery_locked(self: &Arc<Self>, inner: &mut Inner, generation: u64) {
        if self.opts.backoff.is_empty() {
            return;
        }
        let me = self.clone();
        let task = tokio::spawn(async move { me.recover(generation).await });
        inner.build_task = Some(task.abort_handle());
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
                inner.last_ipr = None;
                inner.ipr_source = None;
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
            let g = inner.generation;
            self.spawn_recovery_locked(&mut inner, g);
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
            if let Some(b) = inner.build_task.take() {
                b.abort();
            }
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
            last_probe_error: inner.last_probe_error.clone(),
            flowlog_errors: 0,
            generation: inner.generation,
            flowlog_full: false,
            flowlog_failed: false,
            flowlog_dropped: 0,
            suppressed: BTreeMap::new(),
            aaaa_empty: 0,
            ipr_connected: inner.last_ipr.clone(),
            ipr_source: inner.ipr_source,
            ready_at: inner.ready_at.clone(),
            failed_at: inner.failed_at.clone(),
            builds: inner.builds,
            build_failures: inner.build_failures,
            identities: self
                .identities
                .get()
                .and_then(Weak::upgrade)
                .map(|i| i.views())
                .unwrap_or_default(),
            identity_required: self.modes.list(),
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
