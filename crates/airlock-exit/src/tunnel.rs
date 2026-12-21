//! The tunnel: the only way box traffic leaves `exit`.
//!
//! [`Tunnel`] is a trait so tests run against a fake. The production
//! implementation wraps `nym_smolmix::Tunnel`: every TCP connection for the
//! box is opened with `tcp_connect` inside the mixnet, never on the host.

use std::future::Future;
use std::io;
use std::net::{SocketAddr, SocketAddrV4};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;

// Which exit a build connected to. `nym_smolmix` 4.0.0 exposes no way to ask
// a tunnel which exit (IPR) it uses; the SDK logs it (`Connecting to IP
// packet router at <address>`, at info, for an automatic choice and a pinned
// one alike, inline in the future that `build()` awaits). [`IprCapture`]
// reads that event into the slot of the build whose future emitted it: a
// task-local scope set by [`capture_ipr`], so builds that overlap (one
// abandoned, one current) never see each other's exit.
tokio::task_local! {
    static BUILD_IPR: Arc<Mutex<Option<String>>>;
}

const IPR_PREFIX: &str = "Connecting to IP packet router at ";

/// `/state.ipr_source` once a build has completed: the SDK's connect message
/// was seen, or not (a reworded message in a new SDK release shows here
/// instead of as a silent null).
pub const IPR_FROM_SDK_LOG: &str = "sdk_log";
pub const IPR_UNKNOWN: &str = "unknown";

/// The IPR address in the SDK's connect message, if this is that message.
pub fn ipr_from_message(msg: &str) -> Option<String> {
    msg.strip_prefix(IPR_PREFIX)
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(str::to_owned)
}

/// Runs `fut` (a tunnel build) with its own IPR slot; returns its output and
/// the IPR address the SDK logged while it ran, if any.
pub async fn capture_ipr<F: Future>(fut: F) -> (F::Output, Option<String>) {
    let slot = Arc::new(Mutex::new(None));
    let out = BUILD_IPR.scope(slot.clone(), fut).await;
    let seen = slot.lock().unwrap_or_else(|p| p.into_inner()).clone();
    (out, seen)
}

/// With a pinned exit, the build must have connected to it, and that must
/// be confirmed by the SDK's own message: an unconfirmed pin fails closed.
pub fn confirm_pin(pin: Option<&str>, seen: Option<&str>) -> Result<(), String> {
    match (pin, seen) {
        (None, _) => Ok(()),
        (Some(_), None) => Err(
            "the pinned exit could not be confirmed: the Nym SDK's connect message was not seen (ipr_source unknown)"
                .into(),
        ),
        (Some(p), Some(s)) if p == s => Ok(()),
        (Some(p), Some(s)) => Err(format!("connected to {s}, not the pinned {p}")),
    }
}

/// A `tracing` layer that records the IPR address from the Nym SDK's connect
/// message (whatever the log filter shows) into the current build's slot.
/// Install it in the binary.
pub struct IprCapture;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for IprCapture {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        if !event.metadata().target().starts_with("nym_sdk") {
            return;
        }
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
        if let Some(ipr) = m.0.as_deref().and_then(ipr_from_message) {
            let _ = BUILD_IPR.try_with(|slot| {
                *slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(ipr);
            });
        }
    }
}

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
    /// The exit (IPR address, `client.key@gateway`) this tunnel connected
    /// to, if known.
    fn ipr(&self) -> Option<String> {
        None
    }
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
            let (built, ipr) = capture_ipr(builder.build()).await;
            let inner = built.map_err(|e| e.to_string())?;
            let pin = self.ipr.map(|r| r.to_string());
            if let Err(e) = confirm_pin(pin.as_deref(), ipr.as_deref()) {
                inner.shutdown().await;
                return Err(e);
            }
            let (dead, _) = watch::channel(None);
            Ok(Arc::new(NymTunnel { inner, dead, ipr }) as Arc<dyn Tunnel>)
        })
    }

    fn ipr(&self) -> String {
        self.ipr_text.clone().unwrap_or_else(|| "auto".into())
    }
}

/// The exits the Nym API's directory offers for IP tunnels, with their
/// performance figure: the SDK's own discovery
/// (`nym_sdk::ip_packet_client::discovery`, the list its automatic choice
/// draws from), over the same clearnet Nym API connection.
pub async fn directory_exits() -> Result<Vec<crate::identity::Candidate>, String> {
    let urls = nym_sdk::NymNetworkDetails::new_mainnet().nym_api_urls();
    let client = nym_http_api_client::ClientBuilder::new_with_fronted_urls(urls)
        .and_then(|b| b.build())
        .map_err(|e| format!("Nym API client: {e}"))?;
    let nodes = nym_sdk::ip_packet_client::discovery::retrieve_exit_nodes_with_performance(client)
        .await
        .map_err(|e| format!("Nym API exit directory: {e}"))?;
    Ok(nodes
        .into_iter()
        .map(|n| crate::identity::Candidate {
            address: n.address.to_string(),
            performance: n.performance,
        })
        .collect())
}

/// Builds an identity's tunnels: each build asks the directory for the
/// exits, picks one at random (weighted by performance, as the SDK's
/// automatic choice does) among those whose gateway no other tunnel holds in
/// the [`crate::identity::ExitBook`] (the default tunnel's current exit
/// included), and pins it. The SDK's connect message must confirm the
/// pinned exit (fail closed). No exit left, or the directory unreachable:
/// the build fails; it never falls back to an automatic choice.
pub struct DistinctFactory {
    owner: String,
    book: Arc<crate::identity::ExitBook>,
    /// The default tunnel's exit now (`ipr_connected`), read at each build.
    default_exit: Arc<dyn Fn() -> Option<String> + Send + Sync>,
}

impl DistinctFactory {
    pub fn new(
        owner: &str,
        book: Arc<crate::identity::ExitBook>,
        default_exit: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    ) -> Self {
        DistinctFactory {
            owner: owner.to_owned(),
            book,
            default_exit,
        }
    }
}

impl TunnelFactory for DistinctFactory {
    fn build(&self) -> BoxFuture<'_, Result<Arc<dyn Tunnel>, String>> {
        Box::pin(async move {
            let default = (self.default_exit)();
            self.book.hold(
                "default",
                default.as_deref().and_then(crate::identity::gateway_of),
            );
            let cands = directory_exits().await?;
            let pick = self
                .book
                .pick(&self.owner, &cands, crate::identity::roll())
                .ok_or_else(|| {
                    format!(
                        "no exit left that no other tunnel uses ({} in the directory)",
                        cands.len()
                    )
                })?;
            tracing::info!(identity = %self.owner, exit = %pick.address, "identity tunnel: pinned exit");
            let recipient = pick
                .address
                .parse::<nym_smolmix::Recipient>()
                .map_err(|e| {
                    format!("directory exit {} is not a Nym address: {e}", pick.address)
                })?;
            let (built, ipr) = capture_ipr(
                nym_smolmix::Tunnel::builder()
                    .ipr_address(recipient)
                    .build(),
            )
            .await;
            let inner = built.map_err(|e| e.to_string())?;
            if let Err(e) = confirm_pin(Some(&pick.address), ipr.as_deref()) {
                inner.shutdown().await;
                return Err(e);
            }
            let (dead, _) = watch::channel(None);
            Ok(Arc::new(NymTunnel { inner, dead, ipr }) as Arc<dyn Tunnel>)
        })
    }

    fn ipr(&self) -> String {
        "distinct".into()
    }
}

/// `nym_smolmix::Tunnel` exposes no health signal. A dial that fails because
/// the bridge channels are closed (`ChannelClosed`, `NotConnected`) is taken
/// as the tunnel's death and reported through [`Tunnel::closed`].
struct NymTunnel {
    inner: nym_smolmix::Tunnel,
    dead: watch::Sender<Option<String>>,
    ipr: Option<String>,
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
    fn ipr(&self) -> Option<String> {
        self.ipr.clone()
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ipr_is_read_from_the_sdk_message() {
        assert_eq!(
            ipr_from_message("Connecting to IP packet router at AbC.dEf@GhI"),
            Some("AbC.dEf@GhI".to_string())
        );
        assert_eq!(
            ipr_from_message("Tunnel ready, allocated IP: 10.0.0.1"),
            None
        );
        assert_eq!(ipr_from_message("Connecting to IP packet router at "), None);
    }

    fn subscriber() -> impl tracing::Subscriber {
        use tracing_subscriber::layer::SubscriberExt;
        tracing_subscriber::registry().with(IprCapture)
    }

    #[tokio::test]
    async fn the_layer_fills_the_slot_of_the_build_that_logged() {
        let _g = tracing::subscriber::set_default(subscriber());
        let ((), seen) = capture_ipr(async {
            tracing::info!(
                target: "nym_sdk::ipr_wrapper::ip_mix_stream",
                "Connecting to IP packet router at {}",
                "AbC.dEf@GhI"
            );
        })
        .await;
        assert_eq!(seen.as_deref(), Some("AbC.dEf@GhI"));
        // Another crate's message, or a reworded one, is not taken.
        let ((), seen) = capture_ipr(async {
            tracing::info!(target: "other", "Connecting to IP packet router at X.Y@Z");
            tracing::info!(target: "nym_sdk::x", "Opening IP tunnel via X.Y@Z");
        })
        .await;
        assert_eq!(seen, None);
        // Outside any build nothing is recorded and nothing breaks.
        tracing::info!(target: "nym_sdk::x", "Connecting to IP packet router at A.B@C");
    }

    #[tokio::test]
    async fn overlapping_builds_keep_their_own_exit() {
        let _g = tracing::subscriber::set_default(subscriber());
        let (release_a, wait_a) = tokio::sync::oneshot::channel::<()>();
        let a = capture_ipr(async move {
            tracing::info!(target: "nym_sdk::s", "Connecting to IP packet router at A.a@G1");
            let _ = wait_a.await;
        });
        let b = capture_ipr(async move {
            tracing::info!(target: "nym_sdk::s", "Connecting to IP packet router at B.b@G2");
            let _ = release_a.send(());
        });
        let (((), sa), ((), sb)) = tokio::join!(a, b);
        assert_eq!(sa.as_deref(), Some("A.a@G1"));
        assert_eq!(sb.as_deref(), Some("B.b@G2"));
    }

    #[test]
    fn a_pinned_exit_that_cannot_be_confirmed_fails_closed() {
        assert!(confirm_pin(None, None).is_ok());
        assert!(confirm_pin(None, Some("x@y")).is_ok());
        assert!(confirm_pin(Some("a@b"), Some("a@b")).is_ok());
        let unknown = confirm_pin(Some("a@b"), None).unwrap_err();
        assert!(unknown.contains("ipr_source unknown"), "{unknown}");
        assert!(confirm_pin(Some("a@b"), Some("c@d")).is_err());
    }
}
