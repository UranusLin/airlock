//! Fakes for tests: a tunnel that echoes in memory and a resolver with a fixed
//! table. Neither touches the network. Not used by the binary.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::resolver::Resolver;
use crate::tunnel::{BoxFuture, BoxStream, DialError, Tunnel, TunnelFactory};

/// How the fake tunnel answers a dial to one destination.
#[derive(Clone, Copy, Debug)]
pub enum Behavior {
    /// Connects; the far end echoes every byte.
    Echo,
    /// The dial never completes.
    Hang,
    /// The far end refuses.
    Refuse,
    /// Connects; the far end reads and discards, never writes and never
    /// closes, not even after the client's end of stream.
    HoldOpen,
    /// Connects; the far end sends these bytes, ends its sending side, then
    /// reads and discards without ever closing.
    SendAndHalfClose(&'static [u8]),
    /// Like `Echo`, but the near end's shutdown behaves like the Nym tunnel's
    /// stream (tokio-smoltcp): it sends the end of stream at once, then stays
    /// pending until the socket is fully closed, which here is never.
    EchoSlowShutdown,
    /// Like `Echo`, but the dial completes only after this long.
    EchoAfter(std::time::Duration),
}

#[derive(Default)]
struct Shared {
    behavior: Mutex<HashMap<SocketAddrV4, Behavior>>,
    dialed: Mutex<Vec<SocketAddrV4>>,
}

pub struct FakeTunnel {
    shared: Arc<Shared>,
    dead: watch::Sender<Option<String>>,
}

impl FakeTunnel {
    /// Simulates the tunnel dying on its own.
    pub fn fail(&self, reason: &str) {
        self.dead.send_replace(Some(reason.to_string()));
    }

    /// True once [`Tunnel::shutdown`] has been called on this tunnel.
    pub fn is_shut_down(&self) -> bool {
        self.dead.borrow().as_deref() == Some("shut down")
    }
}

impl Tunnel for FakeTunnel {
    fn tcp_connect(&self, addr: SocketAddrV4) -> BoxFuture<'_, Result<BoxStream, DialError>> {
        Box::pin(async move {
            if let Some(r) = self.dead.borrow().clone() {
                return Err(DialError::TunnelDown(r));
            }
            self.shared.dialed.lock().unwrap().push(addr);
            let b = self
                .shared
                .behavior
                .lock()
                .unwrap()
                .get(&addr)
                .copied()
                .unwrap_or(Behavior::Echo);
            match b {
                Behavior::Echo => {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(far);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                    Ok(Box::new(near) as BoxStream)
                }
                Behavior::HoldOpen => {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(hold_open(far, None));
                    Ok(Box::new(near) as BoxStream)
                }
                Behavior::SendAndHalfClose(bytes) => {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(hold_open(far, Some(bytes)));
                    Ok(Box::new(near) as BoxStream)
                }
                Behavior::EchoSlowShutdown => {
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(far);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                    Ok(Box::new(SlowShutdown {
                        inner: near,
                        sent: false,
                    }) as BoxStream)
                }
                Behavior::EchoAfter(d) => {
                    tokio::time::sleep(d).await;
                    let (near, far) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let (mut r, mut w) = tokio::io::split(far);
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                    Ok(Box::new(near) as BoxStream)
                }
                Behavior::Hang => std::future::pending().await,
                Behavior::Refuse => Err(DialError::Unreachable(
                    io::ErrorKind::ConnectionRefused.into(),
                )),
            }
        })
    }

    fn shutdown(&self) -> BoxFuture<'_, ()> {
        Box::pin(async move {
            self.dead.send_if_modified(|d| {
                if d.is_none() {
                    *d = Some("shut down".into());
                    true
                } else {
                    false
                }
            });
        })
    }

    fn closed(&self) -> BoxFuture<'_, String> {
        let mut rx = self.dead.subscribe();
        Box::pin(async move {
            match rx.wait_for(|d| d.is_some()).await {
                Ok(d) => d.clone().unwrap_or_default(),
                Err(_) => "dropped".into(),
            }
        })
    }
}

/// A stream whose shutdown sends the end of stream, then never completes.
struct SlowShutdown {
    inner: tokio::io::DuplexStream,
    sent: bool,
}

impl tokio::io::AsyncRead for SlowShutdown {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for SlowShutdown {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        if !self.sent {
            let _ = std::pin::Pin::new(&mut self.inner).poll_shutdown(cx);
            self.sent = true;
        }
        std::task::Poll::Pending
    }
}

/// Far end that never closes: optionally sends `greeting` and shuts down its
/// sending side, then reads until the near end goes away.
async fn hold_open(far: tokio::io::DuplexStream, greeting: Option<&'static [u8]>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut r, mut w) = tokio::io::split(far);
    if let Some(g) = greeting {
        let _ = w.write_all(g).await;
        let _ = w.shutdown().await;
    }
    let mut buf = [0u8; 1024];
    while let Ok(n) = r.read(&mut buf).await {
        if n == 0 {
            break;
        }
    }
    // End of stream from the near side: keep the write half open regardless.
    std::future::pending::<()>().await;
    drop(w);
}

/// Builds [`FakeTunnel`]s. With the gate closed, builds wait until
/// [`FakeFactory::open_gate`].
pub struct FakeFactory {
    shared: Arc<Shared>,
    gate: watch::Sender<bool>,
    attempts: AtomicUsize,
    builds: AtomicUsize,
    current: Mutex<Option<Arc<FakeTunnel>>>,
}

impl FakeFactory {
    pub fn new(gate_open: bool) -> Self {
        FakeFactory {
            shared: Arc::default(),
            gate: watch::channel(gate_open).0,
            attempts: AtomicUsize::new(0),
            builds: AtomicUsize::new(0),
            current: Mutex::new(None),
        }
    }

    pub fn open_gate(&self) {
        self.gate.send_replace(true);
    }

    /// Later builds wait (hang) until [`FakeFactory::open_gate`].
    pub fn close_gate(&self) {
        self.gate.send_replace(false);
    }

    /// Builds started, including those still waiting at the gate.
    pub fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }

    pub fn set_behavior(&self, addr: SocketAddrV4, b: Behavior) {
        self.shared.behavior.lock().unwrap().insert(addr, b);
    }

    /// Every address dialed, across all tunnels built.
    pub fn dialed(&self) -> Vec<SocketAddrV4> {
        self.shared.dialed.lock().unwrap().clone()
    }

    pub fn builds(&self) -> usize {
        self.builds.load(Ordering::SeqCst)
    }

    /// The most recently built tunnel.
    pub fn current(&self) -> Option<Arc<FakeTunnel>> {
        self.current.lock().unwrap().clone()
    }
}

impl TunnelFactory for FakeFactory {
    fn build(&self) -> BoxFuture<'_, Result<Arc<dyn Tunnel>, String>> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::SeqCst);
            let mut rx = self.gate.subscribe();
            let _ = rx.wait_for(|open| *open).await;
            self.builds.fetch_add(1, Ordering::SeqCst);
            let t = Arc::new(FakeTunnel {
                shared: self.shared.clone(),
                dead: watch::channel(None).0,
            });
            *self.current.lock().unwrap() = Some(t.clone());
            Ok(t as Arc<dyn Tunnel>)
        })
    }

    fn ipr(&self) -> String {
        "fake".into()
    }
}

/// Resolves names from a fixed table and records every query.
pub struct FakeResolver {
    table: HashMap<String, Ipv4Addr>,
    queries: Mutex<Vec<String>>,
}

impl FakeResolver {
    pub fn new(entries: &[(&str, [u8; 4])]) -> Self {
        FakeResolver {
            table: entries
                .iter()
                .map(|(n, ip)| (n.to_string(), Ipv4Addr::from(*ip)))
                .collect(),
            queries: Mutex::new(Vec::new()),
        }
    }

    pub fn queries(&self) -> Vec<String> {
        self.queries.lock().unwrap().clone()
    }
}

impl Resolver for FakeResolver {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<Ipv4Addr, String>> {
        Box::pin(async move {
            self.queries.lock().unwrap().push(host.to_string());
            self.table
                .get(host)
                .copied()
                .ok_or_else(|| "nxdomain".to_string())
        })
    }
}
