//! Listener + state + flow log behaviour against a fake tunnel.

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use airlock_exit::testing::{Behavior, FakeResolver};
use common::{
    Opts, SocksTarget, closed_within, http_connect, socks5_connect, start, wait_flows, wait_lines,
    weight,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const PUBLIC: &str = "93.184.216.34:443";

#[tokio::test]
async fn refused_before_ready() {
    let st = start(Opts {
        gate_open: false,
        ..Opts::default()
    })
    .await;

    let (mut s, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 503"), "{head}");
    assert!(
        head.contains("X-Airlock-Reason: tunnel_not_ready"),
        "{head}"
    );
    assert!(closed_within(&mut s, Duration::from_secs(1)).await);

    let (_s, rep) = socks5_connect(st.socks, SocksTarget::V4([93, 184, 216, 34]), 443).await;
    assert_ne!(rep, 0);

    let mut t = TcpStream::connect(st.transparent).await.unwrap();
    assert!(closed_within(&mut t, Duration::from_secs(1)).await);

    let lines = wait_lines(&st.log_path, 3, Duration::from_secs(2)).await;
    assert_eq!(lines.len(), 3);
    for l in &lines {
        assert_eq!(l["verdict"], "refused");
        assert_eq!(l["reason"], "tunnel_not_ready");
        assert_eq!(l["ip"], "93.184.216.34");
        assert_eq!(l["port"], 443);
    }
    let vias: HashSet<_> = lines
        .iter()
        .map(|l| l["via"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        vias,
        ["connect", "socks5", "transparent"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    );
    assert!(
        st.box_dials().is_empty(),
        "nothing may be dialed before ready"
    );
}

#[tokio::test]
async fn ready_after_gate_opens() {
    let st = start(Opts {
        gate_open: false,
        ..Opts::default()
    })
    .await;
    st.factory.open_gate();
    assert!(st.exit.wait_ready(Duration::from_secs(2)).await);
    let (_s, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
}

async fn echo_roundtrip(s: &mut TcpStream, msg: &[u8]) {
    s.write_all(msg).await.unwrap();
    let mut back = vec![0u8; msg.len()];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(back, msg);
}

#[tokio::test]
async fn connect_relays_both_ways_and_logs_bytes() {
    let st = start(Opts::default()).await;
    let (mut s, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    echo_roundtrip(&mut s, b"hello airlock").await;
    echo_roundtrip(&mut s, b"again").await;
    drop(s);

    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    assert_eq!(lines.len(), 1);
    let l = &lines[0];
    assert_eq!(l["proto"], "tcp");
    assert_eq!(l["via"], "connect");
    assert_eq!(l["verdict"], "tunnelled");
    assert_eq!(l["reason"], serde_json::Value::Null);
    assert_eq!(l["host"], serde_json::Value::Null);
    assert_eq!(l["ip"], "93.184.216.34");
    assert_eq!(l["port"], 443);
    assert_eq!(l["bytes_up"], 18);
    assert_eq!(l["bytes_down"], 18);
    assert!(l["ms_connect"].is_u64());
    assert!(l["ms_total"].is_u64());
    assert_eq!(st.box_dials(), vec!["93.184.216.34:443".parse().unwrap()]);
}

#[tokio::test]
async fn bytes_sent_with_the_connect_head_are_forwarded() {
    let st = start(Opts::default()).await;
    let mut s = TcpStream::connect(st.connect).await.unwrap();
    s.write_all(format!("CONNECT {PUBLIC} HTTP/1.1\r\n\r\nearly").as_bytes())
        .await
        .unwrap();
    let head = common::read_head(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut back = [0u8; 5];
    s.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"early");
}

#[tokio::test]
async fn transparent_relays_to_original_destination() {
    let st = start(Opts::default()).await;
    *st.transparent_dst.lock().unwrap() = "1.1.1.1:8545".parse().unwrap();
    let mut s = TcpStream::connect(st.transparent).await.unwrap();
    echo_roundtrip(&mut s, b"ping").await;
    drop(s);
    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    assert_eq!(lines[0]["via"], "transparent");
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(lines[0]["ip"], "1.1.1.1");
    assert_eq!(lines[0]["port"], 8545);
    assert_eq!(lines[0]["bytes_up"], 4);
    assert_eq!(lines[0]["bytes_down"], 4);
}

#[tokio::test]
async fn socks5_domain_uses_resolver_not_host() {
    let resolver = Arc::new(FakeResolver::new(&[("rpc.example.test", [8, 8, 4, 4])]));
    let st = start(Opts {
        resolver: resolver.clone(),
        ..Opts::default()
    })
    .await;
    let (mut s, rep) = socks5_connect(st.socks, SocksTarget::Name("rpc.example.test"), 8545).await;
    assert_eq!(rep, 0);
    echo_roundtrip(&mut s, b"eth_chainId").await;
    drop(s);
    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    assert_eq!(lines[0]["via"], "socks5");
    assert_eq!(lines[0]["host"], "rpc.example.test");
    assert_eq!(lines[0]["ip"], "8.8.4.4");
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(resolver.queries(), vec!["rpc.example.test".to_string()]);
    assert_eq!(st.box_dials(), vec!["8.8.4.4:8545".parse().unwrap()]);
}

#[tokio::test]
async fn socks5_ipv4_relays() {
    let st = start(Opts::default()).await;
    let (mut s, rep) = socks5_connect(st.socks, SocksTarget::V4([93, 184, 216, 34]), 443).await;
    assert_eq!(rep, 0);
    echo_roundtrip(&mut s, b"x").await;
}

#[tokio::test]
async fn names_refused_without_resolver() {
    let st = start(Opts::default()).await;
    let (_s, rep) = socks5_connect(st.socks, SocksTarget::Name("api.ipify.org"), 443).await;
    assert_eq!(rep, 4, "host unreachable");
    let (_c, head) = http_connect(st.connect, "api.ipify.org:443").await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert!(head.contains("X-Airlock-Reason: no_resolver"), "{head}");

    let lines = wait_lines(&st.log_path, 2, Duration::from_secs(2)).await;
    assert_eq!(lines.len(), 2);
    for l in &lines {
        assert_eq!(l["verdict"], "refused");
        assert_eq!(l["reason"], "no_resolver");
        assert_eq!(l["host"], "api.ipify.org");
        assert_eq!(l["ip"], serde_json::Value::Null);
    }
    assert!(st.box_dials().is_empty());
}

#[tokio::test]
async fn resolver_answer_is_policy_checked() {
    let resolver = Arc::new(FakeResolver::new(&[("evil.test", [10, 77, 0, 2])]));
    let st = start(Opts {
        resolver,
        ..Opts::default()
    })
    .await;
    let (_s, rep) = socks5_connect(st.socks, SocksTarget::Name("evil.test"), 15001).await;
    assert_eq!(rep, 2, "not allowed by ruleset");
    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    assert_eq!(lines[0]["reason"], "destination_not_public");
    assert!(st.box_dials().is_empty());
}

#[tokio::test]
async fn non_public_destinations_refused() {
    let st = start(Opts::default()).await;
    let targets = [
        "10.77.0.2:15001",
        "10.77.0.10:80",
        "127.0.0.1:80",
        "169.254.169.254:80",
        "192.168.1.1:80",
        "172.16.0.1:80",
        "10.1.2.3:80",
        "0.0.0.0:80",
    ];
    for t in targets {
        let (_s, head) = http_connect(st.connect, t).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{t}: {head}");
    }
    *st.transparent_dst.lock().unwrap() = "10.77.0.2:15002".parse().unwrap();
    let mut s = TcpStream::connect(st.transparent).await.unwrap();
    assert!(closed_within(&mut s, Duration::from_secs(1)).await);

    // Cheap refusals: the first per second and listener is a full line
    // (with its address), the rest are summed in a summary line.
    let n = targets.len() as u64 + 1;
    let lines = wait_flows(&st.log_path, n, Duration::from_secs(3)).await;
    assert_eq!(lines.iter().map(weight).sum::<u64>(), n, "{lines:?}");
    assert!(
        lines
            .iter()
            .all(|l| l["reason"] == "destination_not_public")
    );
    assert_eq!(lines[0]["ip"], "10.77.0.2", "the first line is in full");
    assert!(st.box_dials().is_empty());
}

#[tokio::test]
async fn ipv6_refused_cleanly() {
    let st = start(Opts::default()).await;
    let mut v6 = [0u8; 16];
    v6[0] = 0x26;
    v6[1] = 0x06;
    let (_s, rep) = socks5_connect(st.socks, SocksTarget::V6(v6), 443).await;
    assert_eq!(rep, 8, "address type not supported");
    let (_c, head) = http_connect(st.connect, "[2606:4700::1111]:443").await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    let lines = wait_lines(&st.log_path, 2, Duration::from_secs(2)).await;
    assert!(
        lines.iter().all(|l| l["reason"] == "ipv6_not_carried"),
        "{lines:?}"
    );
}

#[tokio::test]
async fn connect_timeout_is_logged_within_timeout() {
    let st = start(Opts {
        connect_timeout: Duration::from_millis(300),
        ..Opts::default()
    })
    .await;
    st.factory
        .set_behavior("1.0.0.1:8545".parse().unwrap(), Behavior::Hang);
    let t0 = Instant::now();
    let (_s, head) = http_connect(st.connect, "1.0.0.1:8545").await;
    let took = t0.elapsed();
    assert!(head.starts_with("HTTP/1.1 504"), "{head}");
    assert!(took < Duration::from_millis(1500), "took {took:?}");
    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    assert_eq!(lines[0]["verdict"], "refused");
    assert_eq!(lines[0]["reason"], "connect_timeout");
    assert_eq!(lines[0]["ms_connect"], serde_json::Value::Null);
    // A per-destination timeout does not take the tunnel down.
    let (_s2, head2) = http_connect(st.connect, PUBLIC).await;
    assert!(head2.starts_with("HTTP/1.1 200"), "{head2}");
}

#[tokio::test]
async fn connect_refused_by_exit_is_logged() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior("1.0.0.1:25".parse().unwrap(), Behavior::Refuse);
    let (_s, head) = http_connect(st.connect, "1.0.0.1:25").await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    let lines = wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    assert_eq!(lines[0]["reason"], "connect_failed");
    let (_s2, head2) = http_connect(st.connect, PUBLIC).await;
    assert!(head2.starts_with("HTTP/1.1 200"), "{head2}");
}

#[tokio::test]
async fn tunnel_failure_ends_relays_and_refuses_new() {
    let st = start(Opts::default()).await;
    let (mut a, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    echo_roundtrip(&mut a, b"before").await;
    *st.transparent_dst.lock().unwrap() = "1.1.1.1:443".parse().unwrap();
    let mut b = TcpStream::connect(st.transparent).await.unwrap();
    echo_roundtrip(&mut b, b"before").await;

    st.factory.current().unwrap().fail("bridge gone");

    assert!(
        closed_within(&mut a, Duration::from_secs(2)).await,
        "open CONNECT relay must end"
    );
    assert!(
        closed_within(&mut b, Duration::from_secs(2)).await,
        "open transparent relay must end"
    );

    let (_c, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.contains("X-Airlock-Reason: tunnel_failed"), "{head}");

    let lines = wait_lines(&st.log_path, 3, Duration::from_secs(2)).await;
    assert_eq!(lines.len(), 3);
    let cut: Vec<_> = lines
        .iter()
        .filter(|l| l["verdict"] == "tunnelled")
        .collect();
    assert_eq!(cut.len(), 2);
    for l in cut {
        assert_eq!(l["reason"], "tunnel_failed");
        assert_eq!(l["bytes_up"], 6);
    }
    let refused: Vec<_> = lines.iter().filter(|l| l["verdict"] == "refused").collect();
    assert_eq!(refused[0]["reason"], "tunnel_failed");
    assert_eq!(st.box_dials().len(), 2, "no dial after failure");
    assert_eq!(st.exit.snapshot().state, "failed");
}

#[tokio::test]
async fn client_hanging_up_mid_handshake_is_logged_once() {
    let st = start(Opts::default()).await;
    let mut s = TcpStream::connect(st.connect).await.unwrap();
    s.write_all(b"CONNECT 93.184").await.unwrap();
    drop(s);
    let mut s = TcpStream::connect(st.socks).await.unwrap();
    s.write_all(&[5, 1]).await.unwrap();
    drop(s);
    let lines = wait_lines(&st.log_path, 2, Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let lines2 = common::read_log(&st.log_path);
    assert_eq!(lines.len(), 2);
    assert_eq!(lines2.len(), 2);
    assert!(
        lines
            .iter()
            .all(|l| l["verdict"] == "refused" && l["reason"] == "bad_request")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_connections_one_line_each() {
    let st = start(Opts::default()).await;
    let mut tasks = Vec::new();
    for i in 0..50u32 {
        let proxy = st.connect;
        tasks.push(tokio::spawn(async move {
            let (mut s, head) = http_connect(proxy, PUBLIC).await;
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            let msg = format!("conn-{i:03}-").repeat(100);
            echo_roundtrip(&mut s, msg.as_bytes()).await;
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let lines = wait_lines(&st.log_path, 50, Duration::from_secs(5)).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let lines_after = common::read_log(&st.log_path);
    assert_eq!(lines.len(), 50);
    assert_eq!(lines_after.len(), 50);
    let ids: HashSet<u64> = lines.iter().map(|l| l["id"].as_u64().unwrap()).collect();
    assert_eq!(ids.len(), 50, "ids are unique");
    assert!(
        lines
            .iter()
            .all(|l| l["verdict"] == "tunnelled" && l["bytes_up"] == 900 && l["bytes_down"] == 900)
    );
    assert_eq!(st.log.since(0).len(), 50, "ring holds the same lines");
}

#[tokio::test]
async fn flow_line_has_exact_schema() {
    let st = start(Opts::default()).await;
    let (s, _) = http_connect(st.connect, PUBLIC).await;
    drop(s);
    wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;
    let raw = std::fs::read_to_string(&st.log_path).unwrap();
    let line = raw.lines().next().unwrap();
    let v: serde_json::Map<String, serde_json::Value> = serde_json::from_str(line).unwrap();
    let keys: Vec<&str> = v.keys().map(|k| k.as_str()).collect();
    let mut expected = vec![
        "t",
        "id",
        "seq",
        "proto",
        "via",
        "host",
        "ip",
        "port",
        "verdict",
        "reason",
        "bytes_up",
        "bytes_down",
        "ms_connect",
        "ms_total",
    ];
    let mut got = keys.clone();
    got.sort();
    expected.sort();
    assert_eq!(got, expected);
    let t = v["t"].as_str().unwrap();
    assert_eq!(t.len(), "2026-12-21T00:00:00.000Z".len(), "{t}");
    assert!(t.ends_with('Z') && t.as_bytes()[10] == b'T', "{t}");
}

#[tokio::test]
async fn numeric_host_forms_are_policy_checked_and_never_resolved() {
    let resolver = Arc::new(FakeResolver::new(&[]));
    let st = start(Opts {
        resolver: resolver.clone(),
        ..Opts::default()
    })
    .await;
    for host in ["127.1", "0x7f.1", "2130706433", "10.77.2"] {
        let (_c, head) = http_connect(st.connect, &format!("{host}:80")).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{host}: {head}");
        let (_s, rep) = socks5_connect(st.socks, SocksTarget::Name(host), 80).await;
        assert_eq!(rep, 2, "{host}");
    }
    let (_s, rep) = socks5_connect(
        st.socks,
        SocksTarget::V6(
            "::ffff:127.0.0.1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        ),
        80,
    )
    .await;
    assert_eq!(rep, 2, "mapped loopback");
    let lines = wait_flows(&st.log_path, 9, Duration::from_secs(3)).await;
    assert_eq!(lines.iter().map(weight).sum::<u64>(), 9, "{lines:?}");
    for l in &lines {
        assert_eq!(l["verdict"], "refused");
        assert_eq!(l["reason"], "destination_not_public", "{l}");
    }
    assert!(
        resolver.queries().is_empty(),
        "numeric hosts reached the resolver"
    );
    assert!(st.box_dials().is_empty());
}
