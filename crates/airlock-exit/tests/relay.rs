//! Relay lifecycle: half-close, linger after one side closes, idle timeout,
//! and a flow-log line written as soon as the relay ends.

mod common;

use std::time::{Duration, Instant};

use airlock_exit::testing::Behavior;
use common::{Opts, closed_within, http_connect, start, wait_lines};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const ECHO: &str = "93.184.216.34:443";
const HOLD: &str = "1.0.0.1:7000";
const GREET: &str = "1.0.0.2:7000";
const SLOW: &str = "1.0.0.3:7000";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

async fn connected(proxy: std::net::SocketAddr, target: &str) -> TcpStream {
    let (s, head) = http_connect(proxy, target).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    s
}

#[tokio::test]
async fn client_half_close_reaches_upstream_and_reply_still_arrives() {
    let st = start(Opts::default()).await;
    let mut s = connected(st.connect, ECHO).await;
    s.write_all(b"abc").await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    tokio::time::timeout(ms(1000), s.read_to_end(&mut back))
        .await
        .expect("echo end closes after our end of stream")
        .unwrap();
    assert_eq!(back, b"abc");
    let lines = wait_lines(&st.log_path, 1, ms(1000)).await;
    assert_eq!(lines.len(), 1, "line must be written promptly");
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert!(lines[0]["reason"].is_null(), "{}", lines[0]);
    assert_eq!(lines[0]["bytes_up"], 3);
    assert_eq!(lines[0]["bytes_down"], 3);
}

#[tokio::test]
async fn linger_closes_relay_when_upstream_never_closes() {
    let st = start(Opts {
        linger: ms(300),
        ..Opts::default()
    })
    .await;
    st.factory
        .set_behavior(HOLD.parse().unwrap(), Behavior::HoldOpen);
    let mut s = connected(st.connect, HOLD).await;
    s.write_all(b"abc").await.unwrap();
    s.shutdown().await.unwrap();
    let t0 = Instant::now();
    assert!(
        closed_within(&mut s, ms(3000)).await,
        "relay must close after the linger"
    );
    let took = t0.elapsed();
    assert!(took >= ms(250), "closed before the linger: {took:?}");
    let lines = wait_lines(&st.log_path, 1, ms(1000)).await;
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(lines[0]["bytes_up"], 3);
    assert_eq!(lines[0]["reason"], "linger");
    assert!(lines[0]["ms_total"].as_u64().unwrap() < 2000);
}

#[tokio::test]
async fn upstream_half_close_reaches_client_then_linger_ends_relay() {
    let st = start(Opts {
        linger: ms(300),
        ..Opts::default()
    })
    .await;
    st.factory
        .set_behavior(GREET.parse().unwrap(), Behavior::SendAndHalfClose(b"bye"));
    let mut s = connected(st.connect, GREET).await;
    // The client sees the upstream's end of stream right after the bytes...
    let mut got = Vec::new();
    tokio::time::timeout(ms(1000), s.read_to_end(&mut got))
        .await
        .expect("upstream end of stream must reach the client")
        .unwrap();
    assert_eq!(got, b"bye");
    // ...and the client never closes; the linger ends the relay and logs it.
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines.len(), 1, "relay must end after the linger");
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(lines[0]["reason"], "linger");
    assert_eq!(lines[0]["bytes_down"], 3);
}

#[tokio::test]
async fn linger_counts_from_the_last_byte_not_from_the_first_close() {
    let st = start(Opts {
        linger: ms(300),
        ..Opts::default()
    })
    .await;
    st.factory
        .set_behavior(GREET.parse().unwrap(), Behavior::SendAndHalfClose(b"bye"));
    let mut s = connected(st.connect, GREET).await;
    let mut got = [0u8; 3];
    s.read_exact(&mut got).await.unwrap();
    // The upstream has closed its side. The client keeps sending for 1 s,
    // longer than the linger: the relay must stay up while bytes move.
    for _ in 0..10 {
        s.write_all(b"x").await.unwrap();
        tokio::time::sleep(ms(100)).await;
    }
    assert!(
        common::read_log(&st.log_path).is_empty(),
        "relay ended while bytes were still moving"
    );
    let t0 = Instant::now();
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines.len(), 1);
    assert!(t0.elapsed() >= ms(150), "ended early: {:?}", t0.elapsed());
    assert_eq!(lines[0]["reason"], "linger");
    assert_eq!(lines[0]["bytes_up"], 10);
}

#[tokio::test]
async fn idle_relay_is_closed_and_logged() {
    let st = start(Opts {
        idle_timeout: ms(300),
        ..Opts::default()
    })
    .await;
    let mut s = connected(st.connect, ECHO).await;
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
    let t0 = Instant::now();
    assert!(
        closed_within(&mut s, ms(3000)).await,
        "idle relay must be closed"
    );
    assert!(
        t0.elapsed() >= ms(250),
        "closed too early: {:?}",
        t0.elapsed()
    );
    let lines = wait_lines(&st.log_path, 1, ms(1000)).await;
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(lines[0]["reason"], "idle");
}

#[tokio::test]
async fn traffic_keeps_a_relay_from_idling_out() {
    let st = start(Opts {
        idle_timeout: ms(300),
        ..Opts::default()
    })
    .await;
    let mut s = connected(st.connect, ECHO).await;
    let mut b = [0u8; 1];
    for _ in 0..8 {
        s.write_all(b"x").await.unwrap();
        s.read_exact(&mut b).await.unwrap();
        tokio::time::sleep(ms(100)).await;
    }
    assert!(
        common::read_log(&st.log_path).is_empty(),
        "closed while active"
    );
    assert!(closed_within(&mut s, ms(3000)).await);
    let lines = wait_lines(&st.log_path, 1, ms(1000)).await;
    assert_eq!(lines[0]["reason"], "idle");
    assert_eq!(lines[0]["bytes_up"], 8);
}

#[tokio::test]
async fn relay_ends_promptly_when_upstream_shutdown_never_completes() {
    // The Nym stream's shutdown sends FIN but stays pending until the socket
    // is fully closed (TIME_WAIT). Both ends closing must still end the relay
    // at once, not at the linger.
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(SLOW.parse().unwrap(), Behavior::EchoSlowShutdown);
    let mut s = connected(st.connect, SLOW).await;
    s.write_all(b"abc").await.unwrap();
    s.shutdown().await.unwrap();
    let mut back = Vec::new();
    tokio::time::timeout(ms(1000), s.read_to_end(&mut back))
        .await
        .expect("upstream end of stream must reach the client")
        .unwrap();
    assert_eq!(back, b"abc");
    let lines = wait_lines(&st.log_path, 1, ms(1500)).await;
    assert_eq!(lines.len(), 1, "relay must end when both sides closed");
    assert!(lines[0]["reason"].is_null(), "{}", lines[0]);
    assert!(lines[0]["ms_total"].as_u64().unwrap() < 1500);
}
