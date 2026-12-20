//! The tunnel: the only way box traffic leaves `exit`.
//!
//! [`Tunnel`] is a trait so tests run against a fake. The production
//! implementation wraps `nym_smolmix::Tunnel`: every TCP connection for the
//! box is opened with `tcp_connect` inside the mixnet, never on the host.

use std::future::Future;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// A bidirectional byte stream opened through the tunnel.
pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

/// Why a connection through the tunnel was not opened.
#[derive(Debug)]
pub enum DialError {
    /// This destination could not be reached (refused, reset, blocked by the
    /// exit policy). The tunnel itself is still usable.
    Unreachable(io::Error),
    /// The tunnel is gone; every later dial fails too.
    TunnelDown(String),
}

pub trait Tunnel: Send + Sync {
    /// Opens a TCP connection to `addr` through the tunnel.
    fn tcp_connect(&self, addr: SocketAddrV4) -> BoxFuture<'_, Result<BoxStream, DialError>>;
    /// Tears the tunnel down.
    fn shutdown(&self) -> BoxFuture<'_, ()>;
    /// Resolves, with a reason, once the tunnel has died on its own.
    fn closed(&self) -> BoxFuture<'_, String>;
}

pub trait TunnelFactory: Send + Sync {
    /// Builds and connects a new tunnel.
    fn build(&self) -> BoxFuture<'_, Result<Arc<dyn Tunnel>, String>>;
    /// The exit (IPR) this factory targets, or `"auto"`.
    fn ipr(&self) -> String;
}

/// Builds `nym_smolmix` tunnels. With a pinned IPR the build fails when that
/// exit is offline; it never falls back to another exit.
pub struct NymFactory {
    ipr: Option<nym_smolmix::Recipient>,
    ipr_text: Option<String>,
}

impl NymFactory {
    pub fn new(ipr: Option<&str>) -> Result<Self, String> {
        let ipr_text = ipr
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let ipr = match &ipr_text {
            Some(s) => Some(
                s.parse::<nym_smolmix::Recipient>()
                    .map_err(|e| format!("AIRLOCK_IPR is not a Nym address: {e}"))?,
            ),
            None => None,
        };
        Ok(NymFactory { ipr, ipr_text })
    }
}

impl TunnelFactory for NymFactory {
    fn build(&self) -> BoxFuture<'_, Result<Arc<dyn Tunnel>, String>> {
        Box::pin(async move {
            let mut builder = nym_smolmix::Tunnel::builder();
            if let Some(ipr) = self.ipr {
                builder = builder.ipr_address(ipr);
            }
            let inner = builder.build().await.map_err(|e| e.to_string())?;
            let (dead, _) = watch::channel(None);
            Ok(Arc::new(NymTunnel { inner, dead }) as Arc<dyn Tunnel>)
        })
    }

    fn ipr(&self) -> String {
        self.ipr_text.clone().unwrap_or_else(|| "auto".into())
    }
}

/// `nym_smolmix::Tunnel` exposes no health signal. A dial that fails because
/// the bridge channels are closed (`ChannelClosed`, `NotConnected`) is taken
/// as the tunnel's death and reported through [`Tunnel::closed`].
struct NymTunnel {
    inner: nym_smolmix::Tunnel,
    dead: watch::Sender<Option<String>>,
}

impl NymTunnel {
    fn mark_dead(&self, reason: String) {
        self.dead.send_if_modified(|d| {
            if d.is_none() {
                *d = Some(reason);
                true
            } else {
                false
            }
        });
    }
}

impl Tunnel for NymTunnel {
    fn tcp_connect(&self, addr: SocketAddrV4) -> BoxFuture<'_, Result<BoxStream, DialError>> {
        Box::pin(async move {
            if let Some(r) = self.dead.borrow().clone() {
                return Err(DialError::TunnelDown(r));
            }
            match self.inner.tcp_connect(SocketAddr::V4(addr)).await {
                Ok(s) => Ok(Box::new(s) as BoxStream),
                Err(
                    e @ (nym_smolmix::SmolmixError::ChannelClosed
                    | nym_smolmix::SmolmixError::NotConnected),
                ) => {
                    let reason = e.to_string();
                    self.mark_dead(reason.clone());
                    Err(DialError::TunnelDown(reason))
                }
                Err(nym_smolmix::SmolmixError::Io(e)) => Err(DialError::Unreachable(e)),
                Err(e) => Err(DialError::Unreachable(io::Error::other(e.to_string()))),
            }
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.mark_dead("shut down".into());
            self.inner.shutdown().await;
        })
    }

    fn closed(&self) -> BoxFuture<'_, String> {
        let mut rx = self.dead.subscribe();
        Box::pin(async move {
            loop {
                if let Some(r) = rx.borrow_and_update().clone() {
                    return r;
                }
                if rx.changed().await.is_err() {
                    return "tunnel dropped".into();
                }
            }
        })
    }
}
