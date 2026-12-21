//! Connection cap, handshake timeout, dial cancelled when the client leaves,
//! and graceful shutdown.

mod common;

use std::time::{Duration, Instant};

use airlock_exit::testing::Behavior;
use common::{Opts, closed_within, control, http_connect, start, wait_lines};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const HANG: &str = "1.0.0.9:443";
const ECHO: &str = "93.184.216.34:443";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

async fn connect_head_sent(proxy: std::net::SocketAddr, target: &str) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    s.write_all(format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    s
}

#[tokio::test]
async fn connections_beyond_the_cap_are_refused_logged_and_control_still_answers() {
    let st = start(Opts {
        max_conns: 2,
        ..Opts::default()
    })
    .await;
    st.factory
        .set_behavior(HANG.parse().unwrap(), Behavior::Hang);
    let _a = connect_head_sent(st.connect, HANG).await;
    let _b = connect_head_sent(st.connect, HANG).await;
    tokio::time::sleep(ms(100)).await;

    *st.transparent_dst.lock().unwrap() = "1.1.1.1:443".parse().unwrap();
    let mut over = TcpStream::connect(st.transparent).await.unwrap();
    assert!(
        closed_within(&mut over, ms(1000)).await,
        "over-cap connection not closed"
    );
    let mut over2 = TcpStream::connect(st.socks).await.unwrap();
    assert!(closed_within(&mut over2, ms(1000)).await);

    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    for l in &lines {
        assert_eq!(l["verdict"], "refused");
        assert_eq!(l["reason"], "too_many_connections");
    }
    assert_eq!(lines[0]["via"], "transparent");
    assert_eq!(lines[0]["ip"], "1.1.1.1");
    assert_eq!(lines[0]["port"], 443);
    assert_eq!(lines[1]["via"], "socks5");

    // The control endpoint is not behind the cap.
    let (code, body) = control(st.control, "GET", "/state").await;
    assert_eq!(code, 200, "{body}");
}

#[tokio::test]
async fn a_client_that_sends_nothing_hits_the_handshake_timeout() {
    let st = start(Opts {
        handshake_timeout: ms(200),
        ..Opts::default()
    })
    .await;
    let t0 = Instant::now();
    let mut c = TcpStream::connect(st.connect).await.unwrap();
    let mut s = TcpStream::connect(st.socks).await.unwrap();
    assert!(
        closed_within(&mut c, ms(2000)).await,
        "CONNECT client never dropped"
    );
    assert!(
        closed_within(&mut s, ms(2000)).await,
        "SOCKS5 client never dropped"
    );
    assert!(t0.elapsed() >= ms(150), "dropped before the timeout");
    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    assert_eq!(lines.len(), 2);
    for l in &lines {
        assert_eq!(l["verdict"], "refused");
        assert_eq!(l["reason"], "handshake_timeout");
    }
}

#[tokio::test]
async fn a_dial_is_cancelled_when_the_client_goes_away() {
    let st = start(Opts {
        max_conns: 1,
        connect_timeout: Duration::from_secs(10),
        ..Opts::default()
    })
    .await;
    st.factory
        .set_behavior(HANG.parse().unwrap(), Behavior::Hang);
    let c = connect_head_sent(st.connect, HANG).await;
    tokio::time::sleep(ms(100)).await;
    let t0 = Instant::now();
    drop(c);
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines.len(), 1, "dial not cancelled");
    assert!(t0.elapsed() < ms(1500));
    assert_eq!(lines[0]["verdict"], "refused");
    assert_eq!(lines[0]["reason"], "client_gone");

    // Transparent, too; and the slot (cap 1) is free again.
    *st.transparent_dst.lock().unwrap() = HANG.parse().unwrap();
    let t = TcpStream::connect(st.transparent).await.unwrap();
    tokio::time::sleep(ms(100)).await;
    drop(t);
    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1]["reason"], "client_gone");
    let (mut s, head) = http_connect(st.connect, ECHO).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
}

#[tokio::test]
async fn early_data_during_the_dial_is_not_taken_for_a_departure() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior("1.0.0.8:443".parse().unwrap(), Behavior::EchoAfter(ms(200)));
    *st.transparent_dst.lock().unwrap() = "1.0.0.8:443".parse().unwrap();
    let mut t = TcpStream::connect(st.transparent).await.unwrap();
    t.write_all(b"hello").await.unwrap();
    let mut back = [0u8; 5];
    tokio::time::timeout(ms(2000), t.read_exact(&mut back))
        .await
        .expect("early bytes must be relayed after the dial")
        .unwrap();
    assert_eq!(&back, b"hello");
}

#[tokio::test]
async fn graceful_shutdown_ends_relays_with_reason_shutdown() {
    let st = start(Opts::default()).await;
    let (mut s, head) = http_connect(st.connect, ECHO).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    s.read_exact(&mut b).await.unwrap();
    let t0 = Instant::now();
    airlock_exit::listen::shutdown(&st.ctx, Duration::from_secs(5)).await;
    assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
    assert!(closed_within(&mut s, ms(500)).await);
    // shutdown() flushed the writer: the line is already in the file.
    let lines = common::read_log(&st.log_path);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(lines[0]["reason"], "shutdown");
}
