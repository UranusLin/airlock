//! A box that floods the exit with refusals that cost it nothing must not be
//! able to erase earlier evidence: cheap refusals are aggregated, the file
//! keeps its oldest lines when it reaches its cap, and while it is full the
//! exit carries nothing (fail closed).

mod common;

use std::sync::Arc;
use std::time::Duration;

use airlock_exit::dnsmsg::{self, QTYPE_A};
use airlock_exit::testing::{Behavior, FakeUpstream};
use common::{Opts, closed_within, control, http_connect, read_log, start, wait_lines};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const HANG: &str = "1.0.0.9:443";
const ECHO: &str = "93.184.216.34:443";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

async fn state(st: &common::Stack) -> Value {
    let (_, body) = control(st.control, "GET", "/state").await;
    serde_json::from_str(&body).unwrap()
}

async fn flows_since_0(st: &common::Stack) -> Vec<Value> {
    let (code, body) = control(st.control, "GET", "/flows?since=0").await;
    assert_eq!(code, 200);
    body.lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

async fn dns_ok(server: std::net::SocketAddr, name: &str) -> bool {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = dnsmsg::build_query_with_id(0x4242, name, QTYPE_A);
    for _ in 0..3 {
        s.send_to(&q, server).await.unwrap();
        let mut buf = [0u8; 512];
        if let Ok(Ok((n, _))) = tokio::time::timeout(ms(1000), s.recv_from(&mut buf)).await {
            let a = dnsmsg::parse_answer(&buf[..n], name).unwrap();
            return a.rcode == 0 && !a.addrs.is_empty();
        }
    }
    false
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_flood_of_cheap_refusals_cannot_erase_an_early_flow() {
    let up = Arc::new(FakeUpstream::new(&[("legit.test", &[[1, 2, 3, 4]], 60)]));
    let st = start(Opts {
        dns_upstream: Some(up),
        max_conns: 1,
        // A small ring: the early line must survive in /flows even after
        // the ring has moved on.
        flow_ring: 50,
        ..Opts::default()
    })
    .await;
    let d = st.dns.as_ref().unwrap();

    // The early, legitimate flow.
    let (mut c, head) = http_connect(st.connect, ECHO).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    c.write_all(b"evidence").await.unwrap();
    let mut b = [0u8; 8];
    c.read_exact(&mut b).await.unwrap();
    drop(c);
    let early = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(early.len(), 1);
    let early_id = early[0]["id"].as_u64().unwrap();
    assert_eq!(early[0]["verdict"], "tunnelled");

    // Hold the only connection slot, so every other connection is excess.
    st.factory
        .set_behavior(HANG.parse().unwrap(), Behavior::Hang);
    let mut holder = TcpStream::connect(st.connect).await.unwrap();
    holder
        .write_all(format!("CONNECT {HANG} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    tokio::time::sleep(ms(100)).await;

    // 100k malformed datagrams to the DNS listener, from four sockets.
    let flood_udp = {
        let target = d.udp;
        tokio::spawn(async move {
            let mut tasks = Vec::new();
            for k in 0..4u8 {
                tasks.push(tokio::spawn(async move {
                    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                    let junk = [
                        0x42, k, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x3f, b'x',
                    ];
                    for i in 0..25_000u32 {
                        let _ = s.send_to(&junk, target).await;
                        if i % 512 == 0 {
                            tokio::task::yield_now().await;
                        }
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
        })
    };
    // 10k excess connections, in batches, to the transparent listener.
    let flood_tcp = {
        let target = st.transparent;
        tokio::spawn(async move {
            let mut refused = 0;
            for _ in 0..50 {
                let mut batch = Vec::new();
                for _ in 0..200 {
                    batch.push(tokio::spawn(async move {
                        match TcpStream::connect(target).await {
                            Ok(mut s) => closed_within(&mut s, ms(2000)).await,
                            Err(_) => false,
                        }
                    }));
                }
                for t in batch {
                    if t.await.unwrap() {
                        refused += 1;
                    }
                }
            }
            refused
        })
    };
    flood_udp.await.unwrap();
    let refused = flood_tcp.await.unwrap();
    assert!(
        refused >= 9_000,
        "only {refused} excess connections were refused"
    );

    // Legitimate queries work again as soon as the flood ends.
    assert!(
        dns_ok(d.udp, "legit.test").await,
        "DNS starved after the flood"
    );
    drop(holder);

    // Summaries are written within a second of the last refusal.
    tokio::time::sleep(ms(1500)).await;
    let lines = read_log(&st.log_path);
    assert!(
        lines.len() < 200,
        "the flood wrote {} lines; cheap refusals must be aggregated",
        lines.len()
    );
    assert_eq!(lines[0]["id"], early_id, "the early line is still first");
    let counted = |reason: &str| -> u64 {
        lines
            .iter()
            .filter(|l| l["reason"] == reason)
            .map(common::weight)
            .sum()
    };
    assert!(
        counted("bad_query") >= 10_000,
        "bad_query {}",
        counted("bad_query")
    );
    assert!(
        counted("too_many_connections") >= 9_000,
        "too_many_connections {}",
        counted("too_many_connections")
    );

    let flows = flows_since_0(&st).await;
    assert_eq!(
        flows[0]["id"], early_id,
        "the early line is in /flows?since=0"
    );
    assert_eq!(flows.len(), lines.len(), "/flows pages the whole file");

    let v = state(&st).await;
    assert!(
        v["suppressed"]["bad_query"].as_u64().unwrap() >= 10_000,
        "{v}"
    );
    assert!(
        v["suppressed"]["too_many_connections"].as_u64().unwrap() >= 8_000,
        "{v}"
    );
    assert_eq!(v["flowlog_full"], false);
}

#[tokio::test]
async fn a_full_flow_log_keeps_its_first_lines_and_the_exit_fails_closed() {
    let up = Arc::new(FakeUpstream::new(&[("legit.test", &[[1, 2, 3, 4]], 60)]));
    let st = start(Opts {
        dns_upstream: Some(up.clone()),
        flowlog_max_bytes: 2000,
        flowlog_headroom: 0,
        ..Opts::default()
    })
    .await;
    let d = st.dns.as_ref().unwrap();
    // Fill the file with carried flows (not aggregated).
    let mut n = 0;
    while state(&st).await["flowlog_full"] == false {
        let (mut c, head) = http_connect(st.connect, ECHO).await;
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        c.write_all(b"x").await.unwrap();
        let mut b = [0u8; 1];
        c.read_exact(&mut b).await.unwrap();
        drop(c);
        n += 1;
        assert!(n < 50, "the log never filled");
        tokio::time::sleep(ms(30)).await;
    }
    let before = read_log(&st.log_path);
    assert_eq!(before[0]["seq"], 1, "the oldest line is kept");
    assert!(std::fs::metadata(&st.log_path).unwrap().len() <= 2000);

    // Fail closed: no new connection is carried and no name crosses.
    let dials = st.box_dials().len();
    let (_c, head) = http_connect(st.connect, ECHO).await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert!(head.contains("X-Airlock-Reason: flowlog_full"), "{head}");
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(
        &dnsmsg::build_query_with_id(7, "legit.test", QTYPE_A),
        d.udp,
    )
    .await
    .unwrap();
    let mut buf = [0u8; 512];
    let (len, _) = tokio::time::timeout(ms(2000), s.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[3] & 0x0f, dnsmsg::RCODE_SERVFAIL);
    let _ = len;
    assert_eq!(up.calls(), 0, "no name crossed while the log was full");
    assert_eq!(st.box_dials().len(), dials, "nothing dialed while full");

    let v = state(&st).await;
    assert_eq!(v["flowlog_full"], true);
    assert!(v["flowlog_dropped"].as_u64().unwrap() >= 2, "{v}");
    // Nothing was appended or rotated.
    tokio::time::sleep(ms(200)).await;
    assert_eq!(read_log(&st.log_path), before);
    assert!(!st.log_path.with_extension("jsonl.1").exists());
    // The refusals are still visible in memory.
    let (_, body) = control(st.control, "GET", "/flows?since=0").await;
    assert!(body.contains("flowlog_full"), "{body}");
}
