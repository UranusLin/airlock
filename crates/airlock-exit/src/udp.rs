//! The exit's UDP sockets, both bound on the inner address: box DNS over UDP
//! ([`serve_dns`]) and the sink for every other box datagram
//! ([`serve_sink`]).
//!
//! This is the only module that may use `UdpSocket`, and it may only answer:
//! `tests/no_direct_dial.rs` forbids `.connect(` and connected sends here, and
//! requires every `send_to` to go to `peer`, which is only ever bound from a
//! `recv_from` result (the sender of the datagram being answered).
//!
//! The sink logs `proto:"udp"`, `refused`, `udp_not_carried` (aggregated by
//! the flow log like every cheap refusal). The original destination of a
//! redirected datagram cannot be read without privileges (`SO_ORIGINAL_DST` is
//! TCP-only), so those lines have `ip: null` and `port: 0`.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use crate::dns::TunnelResolver;
use crate::flowlog::FlowLog;

/// Binds a UDP socket for [`serve_dns`] or [`serve_sink`].
pub async fn bind(addr: SocketAddr) -> io::Result<UdpSocket> {
    UdpSocket::bind(addr).await
}

/// DNS over UDP: one task per datagram, the answer goes back to the sender.
/// At most [`TunnelResolver::max_queries`] are answered at once; beyond, a
/// query gets SERVFAIL at once, so a flood cannot hold the listener past its
/// own duration.
pub async fn serve_dns(sock: UdpSocket, r: Arc<TunnelResolver>) {
    let sock = Arc::new(sock);
    let limit = Arc::new(Semaphore::new(r.max_queries()));
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, peer) = match sock.recv_from(&mut buf).await {
            Ok(x) => x,
            Err(e) => {
                tracing::warn!(error = %e, "DNS UDP receive failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let packet = buf[..n].to_vec();
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            if let Some(resp) = r.refuse_busy(&packet) {
                let _ = sock.send_to(&resp, peer).await;
            }
            continue;
        };
        let (sock, r) = (sock.clone(), r.clone());
        tokio::spawn(async move {
            if let Some(resp) = r.answer(&packet).await {
                let _ = sock.send_to(&resp, peer).await;
            }
            drop(permit);
        });
    }
}

/// Every non-DNS UDP datagram from the box: dropped (never answered, never
/// sent on) and logged `proto:"udp"`, `refused`, `udp_not_carried`.
pub async fn serve_sink(sock: UdpSocket, log: Arc<FlowLog>) {
    let mut buf = vec![0u8; 2048];
    loop {
        let n = match sock.recv_from(&mut buf).await {
            Ok((n, _)) => n,
            Err(e) => {
                tracing::warn!(error = %e, "UDP sink receive failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let mut flow = log.begin("udp", "transparent");
        flow.set_bytes(n as u64, 0);
        flow.refuse("udp_not_carried");
    }
}
