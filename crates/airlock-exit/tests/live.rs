//! LIVE: needs the internet and the Nym mixnet. Ignored by default.
//! Run with `cargo test -p airlock-exit --test live -- --ignored --nocapture`.

use std::time::{Duration, Instant};

use airlock_exit::tunnel::{NymFactory, TunnelFactory};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
#[ignore = "live: builds a real Nym tunnel (needs network, ~10-20 s)"]
async fn live_nym_tunnel_fetches_through_exit() {
    let factory = NymFactory::new(std::env::var("AIRLOCK_IPR").ok().as_deref()).unwrap();
    let t0 = Instant::now();
    let tunnel = factory.build().await.expect("tunnel build");
    eprintln!("tunnel ready in {} ms", t0.elapsed().as_millis());

    // Cloudflare's trace endpoint over plain HTTP, by IP literal (no resolver).
    let mut s = tokio::time::timeout(
        Duration::from_secs(30),
        tunnel.tcp_connect("1.1.1.1:80".parse().unwrap()),
    )
    .await
    .expect("connect timeout")
    .map_err(|e| format!("{e:?}"))
    .expect("connect");
    s.write_all(
        b"GET /cdn-cgi/trace HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut out))
        .await
        .expect("read timeout")
        .unwrap();
    let text = String::from_utf8_lossy(&out);
    assert!(text.contains("ip="), "no trace in response");
    tunnel.shutdown().await;
}
