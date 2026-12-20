//! Tunnel lifecycle: connecting → ready → failed/stopped, and the leases that
//! connections take on the current tunnel.
//!
//! Every lifecycle change bumps a generation. A relay holds a [`Lease`] whose
//! cancellation token is cut when its generation ends, so open relays close on
//! failure or stop without relying on the tunnel's streams to error. A build
//! that completes after its generation ended is shut down and discarded.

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

/// `GET /state`. `state` is one of `connecting`, `ready`, `failed` (a stopped
/// tunnel reports `failed` with `error: "stopped"`). `setup_ms` is the build
/// time of the current tunnel when ready, otherwise the time spent in the last
/// or current attempt.
#[derive(Clone, Debug, Serialize)]
pub struct StateView {
    pub state: &'static str,
    pub setup_ms: u64,
    pub exit_ip: Option<String>,
    pub ipr: String,
    pub error: Option<String>,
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
    error: Option<String>,
}

pub struct Exit {
    factory: Arc<dyn TunnelFactory>,
    inner: Mutex<Inner>,
    phase_tx: watch::Sender<Phase>,
}

impl Exit {
    /// A new exit in `connecting`, with no build started; call [`Exit::start`].
    pub fn new(factory: Arc<dyn TunnelFactory>) -> Arc<Self> {
        let (phase_tx, _) = watch::channel(Phase::Connecting);
        Arc::new(Exit {
            factory,
            inner: Mutex::new(Inner {
                phase: Phase::Connecting,
                generation: 0,
                tunnel: None,
                cut: Cut::new(),
                attempt_started: Instant::now(),
                setup_ms: None,
                error: None,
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
    /// Returns true if a build was started.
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
            inner.error = None;
            self.set_phase(&mut inner, Phase::Connecting);
            inner.generation
        };
        let me = self.clone();
        tokio::spawn(async move { me.build(generation).await });
        true
    }

    async fn build(self: Arc<Self>, generation: u64) {
        tracing::info!(generation, ipr = %self.factory.ipr(), "building tunnel");
        let result = self.factory.build().await;
        let stale = self.install(generation, result);
        if let Some(t) = stale {
            // Stopped (or restarted) while building: discard.
            t.shutdown().await;
        }
    }

    /// Installs a finished build if its generation is still current; returns
    /// the tunnel if it must be discarded instead.
    fn install(
        self: &Arc<Self>,
        generation: u64,
        result: Result<Arc<dyn Tunnel>, String>,
    ) -> Option<Arc<dyn Tunnel>> {
        let mut inner = self.lock();
        if inner.generation != generation {
            return result.ok();
        }
        let took = inner.attempt_started.elapsed().as_millis() as u64;
        inner.setup_ms = Some(took);
        match result {
            Ok(tunnel) => {
                inner.tunnel = Some(tunnel.clone());
                inner.cut = Cut::new();
                self.set_phase(&mut inner, Phase::Ready);
                tracing::info!(generation, setup_ms = took, "tunnel ready");
                let me = self.clone();
                tokio::spawn(async move {
                    let reason = tunnel.closed().await;
                    me.report_failure(generation, &reason).await;
                });
            }
            Err(e) => {
                tracing::error!(generation, error = %e, "tunnel build failed");
                inner.error = Some(e);
                self.set_phase(&mut inner, Phase::Failed);
            }
        }
        None
    }

    /// Marks the tunnel of `generation` as failed: open relays are cut and new
    /// connections are refused until [`Exit::start`].
    pub async fn report_failure(&self, generation: u64, reason: &str) {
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
            inner.tunnel.take()
        };
        if let Some(t) = tunnel {
            let _ = tokio::time::timeout(Duration::from_secs(5), t.shutdown()).await;
        }
    }

    /// Stops the tunnel: open relays are cut, new connections are refused with
    /// `tunnel_stopped`, a build in progress is discarded.
    pub async fn stop(&self) {
        let tunnel = {
            let mut inner = self.lock();
            inner.generation += 1;
            inner.error = Some("stopped".into());
            inner.cut.fire("tunnel_stopped");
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
            exit_ip: None,
            ipr: self.factory.ipr(),
            error: inner.error.clone(),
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
