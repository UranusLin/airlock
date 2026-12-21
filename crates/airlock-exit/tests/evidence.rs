//! The flow log as evidence, through the real listeners: a flood cannot use
//! up the space kept for flows already open; distinct refused destinations
//! keep their own lines; a log that cannot be written stops all traffic;
//! refusals of CONNECT and SOCKS5 requests carry what was asked for.

mod common;

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use airlock_exit::dnsmsg::{self, QTYPE_A};
use airlock_exit::flowlog::{FlowLog, Sink};
use airlock_exit::testing::FakeUpstream;
use common::{
    Opts, SocksTarget, closed_within, control, http_connect, read_log, socks5_connect, start,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

const ECHO: &str = "93.184.216.34:443";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

async fn state(st: &common::Stack) -> Value {
    let (_, body) = control(st.control, "GET", "/state").await;
    serde_json::from_str(&body).unwrap()
}

async fn relay_open(st: &common::Stack) -> tokio::net::TcpStream {
    let (mut c, head) = http_connect(st.connect, ECHO).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    c.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    c.read_exact(&mut b).await.unwrap();
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dns_flood_cannot_take_the_room_kept_for_an_open_relay() {
    let up = Arc::new(FakeUpstream::wildcard([1, 2, 3, 4], 300));
    let st = start(Opts {
        dns_upstream: Some(up),
        flowlog_max_bytes: 120_000,
        flowlog_headroom: 20_000,
        ..Opts::default()
    })
    .await;
    let d = st.dns.as_ref().unwrap();
    let relay = relay_open(&st).await;

    // Cached answers (after each name's first) until the log refuses work.
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut buf = [0u8; 512];
    let mut sent = 0u32;
    while state(&st).await["flowlog_full"] == false {
        for _ in 0..20 {
            let q = dnsmsg::build_query_with_id(1, &format!("n{}.test", sent % 200), QTYPE_A);
            s.send_to(&q, d.udp).await.unwrap();
            let _ = tokio::time::timeout(ms(500), s.recv_from(&mut buf)).await;
            sent += 1;
        }
        assert!(sent < 200_000, "the log never filled");
    }
    // Keep flooding for a while after it is full.
    for i in 0..3000 {
        let q = dnsmsg::build_query_with_id(1, &format!("late{i}.test"), QTYPE_A);
        s.send_to(&q, d.udp).await.unwrap();
        let _ = tokio::time::timeout(ms(500), s.recv_from(&mut buf)).await;
    }
    let (_c, head) = http_connect(st.connect, ECHO).await;
    assert!(head.contains("flowlog_full"), "new work refused: {head}");

    drop(relay);
    let deadline = std::time::Instant::now() + ms(3000);
    loop {
        let lines = read_log(&st.log_path);
        if lines
            .iter()
            .any(|l| l["via"] == "connect" && l["verdict"] == "tunnelled")
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the relay's end-line is not in the file"
        );
        tokio::time::sleep(ms(50)).await;
    }
    assert!(std::fs::metadata(&st.log_path).unwrap().len() <= 120_000);
    assert!(
        !read_log(&st.log_path)
            .iter()
            .any(|l| l["host"].as_str().is_some_and(|h| h.starts_with("late"))),
        "nothing begun after full reached the file"
    );
}

#[tokio::test]
async fn three_private_destinations_in_one_second_are_all_in_the_file() {
    let st = start(Opts::default()).await;
    for t in ["10.1.1.1:443", "192.168.7.7:8443", "172.16.0.9:80"] {
        let (_c, head) = http_connect(st.connect, t).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    }
    st.log.flush_windows(true);
    tokio::task::spawn_blocking({
        let l = st.log.clone();
        move || l.flush()
    })
    .await
    .unwrap();
    let lines = read_log(&st.log_path);
    for (ip, port) in [("10.1.1.1", 443), ("192.168.7.7", 8443), ("172.16.0.9", 80)] {
        assert!(
            lines.iter().any(|l| l["ip"] == ip && l["port"] == port),
            "{ip}:{port} missing from {lines:?}"
        );
    }
}

/// Writes nowhere, and fails once `fail` is set.
struct Breakable(Arc<AtomicBool>);
impl Sink for Breakable {
    fn write_line(&mut self, _line: &[u8]) -> io::Result<()> {
        if self.0.load(Ordering::SeqCst) {
            Err(io::Error::other("disk on fire"))
        } else {
            Ok(())
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_error_cuts_open_relays_and_refuses_new_connections() {
    let fail = Arc::new(AtomicBool::new(false));
    let log = FlowLog::with_sink(Box::new(Breakable(fail.clone())), 1000);
    let st = start(Opts {
        log: Some(log.clone()),
        ..Opts::default()
    })
    .await;
    let mut relay = relay_open(&st).await;
    fail.store(true, Ordering::SeqCst);
    // Any line now fails to reach the disk.
    let (_x, head) = http_connect(st.connect, "10.9.9.9:443").await;
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    let deadline = std::time::Instant::now() + ms(2000);
    while !log.is_failed() {
        assert!(
            std::time::Instant::now() < deadline,
            "flowlog_failed never set"
        );
        tokio::time::sleep(ms(20)).await;
    }
    assert!(
        closed_within(&mut relay, ms(2000)).await,
        "the open relay was not cut"
    );
    let dials = st.box_dials().len();
    let (_y, head) = http_connect(st.connect, ECHO).await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert!(head.contains("X-Airlock-Reason: flowlog_failed"), "{head}");
    assert_eq!(st.box_dials().len(), dials, "nothing dialed without a log");
    assert_eq!(state(&st).await["flowlog_failed"], true);
    let (_, body) = control(st.control, "GET", "/flows?since=0").await;
    assert!(body.contains("\"reason\":\"flowlog_failed\""), "{body}");
}

#[tokio::test]
async fn connect_and_socks5_refusals_carry_the_requested_destination() {
    let st = start(Opts::default()).await;
    let (_a, head) = http_connect(st.connect, "[2606:4700::1111]:443").await;
    assert!(!head.starts_with("HTTP/1.1 200"), "{head}");
    let (_b, head) = http_connect(st.connect, "bad!host:8080").await;
    assert!(head.starts_with("HTTP/1.1 400"), "{head}");
    let v6 = "2606:4700:4700::1001"
        .parse::<std::net::Ipv6Addr>()
        .unwrap();
    let (_c, rep) = socks5_connect(st.socks, SocksTarget::V6(v6.octets()), 853).await;
    assert_ne!(rep, 0);
    st.log.flush_windows(true);
    tokio::task::spawn_blocking({
        let l = st.log.clone();
        move || l.flush()
    })
    .await
    .unwrap();
    let lines = read_log(&st.log_path);
    let find = |reason: &str, port: u64| {
        lines
            .iter()
            .find(|l| l["reason"] == reason && l["port"] == port)
            .cloned()
            .unwrap_or_else(|| panic!("no {reason} line on port {port}: {lines:?}"))
    };
    let a = find("ipv6_not_carried", 443);
    assert_eq!(a["ip"], "2606:4700::1111", "{a}");
    let b = find("bad_request", 8080);
    assert_eq!(b["host"], "bad!host", "{b}");
    let c = find("ipv6_not_carried", 853);
    assert_eq!(c["via"], "socks5");
    assert_eq!(c["ip"], "2606:4700:4700::1001", "{c}");
}
