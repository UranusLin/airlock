//! The exit's resolver: box DNS (UDP and TCP) answered through an upstream
//! that goes through the tunnel, cached, single-flight, refused while the
//! tunnel is not ready; names for CONNECT/SOCKS5 resolved the same way and
//! policy-checked; non-DNS UDP refused and logged.

mod common;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use airlock_exit::dns::ResolverOptions;
use airlock_exit::dnsmsg::{self, QTYPE_A, QTYPE_AAAA, RCODE_NXDOMAIN, RCODE_SERVFAIL};
use airlock_exit::testing::FakeUpstream;
use common::{Opts, SocksTarget, Stack, control, http_connect, socks5_connect, start, wait_lines};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn upstream() -> Arc<FakeUpstream> {
    Arc::new(FakeUpstream::new(&[
        ("example.test", &[[93, 184, 216, 34]], 60),
        ("many.test", &[[1, 2, 3, 4], [1, 2, 3, 5], [1, 2, 3, 6]], 60),
        ("rpc.example.test", &[[8, 8, 4, 4]], 60),
        ("rebind.example.test", &[[127, 0, 0, 1]], 60),
        ("inner.example.test", &[[10, 77, 0, 2]], 60),
        ("v6only.test", &[], 60),
        ("short.test", &[[1, 1, 1, 1]], 1),
        ("long.test", &[[1, 0, 0, 1]], 100_000),
    ]))
}

async fn dns_stack(up: Arc<FakeUpstream>) -> Stack {
    dns_stack_with(up, Opts::default()).await
}

async fn dns_stack_with(up: Arc<FakeUpstream>, opts: Opts) -> Stack {
    start(Opts {
        dns_upstream: Some(up),
        ..opts
    })
    .await
}

/// One UDP query; returns the raw response.
async fn udp_query(server: SocketAddr, name: &str, qtype: u16) -> Vec<u8> {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = dnsmsg::build_query_with_id(0x4242, name, qtype);
    s.send_to(&q, server).await.unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), s.recv_from(&mut buf))
        .await
        .expect("no DNS answer")
        .unwrap();
    buf[..n].to_vec()
}

fn answer(resp: &[u8], name: &str) -> dnsmsg::Answer {
    let a = dnsmsg::parse_answer(resp, name).expect("parseable response");
    assert_eq!(
        &resp[..2],
        &[0x42, 0x42],
        "response id must echo the query id"
    );
    a
}

fn addrs(a: &dnsmsg::Answer) -> Vec<Ipv4Addr> {
    a.addrs.iter().map(|(ip, _)| *ip).collect()
}

#[tokio::test]
async fn an_a_query_is_answered_through_the_upstream_and_logged() {
    let up = upstream();
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    let a = answer(
        &udp_query(d.udp, "Example.Test", QTYPE_A).await,
        "example.test",
    );
    assert_eq!(a.rcode, 0);
    assert_eq!(addrs(&a), vec![Ipv4Addr::new(93, 184, 216, 34)]);
    assert_eq!(up.calls(), 1);
    assert_eq!(up.names(), vec!["example.test".to_string()]);
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines.len(), 1);
    let l = &lines[0];
    assert_eq!(l["proto"], "dns");
    assert_eq!(l["via"], "dns");
    assert_eq!(l["host"], "example.test");
    assert_eq!(l["ip"], "93.184.216.34");
    assert_eq!(l["port"], 53);
    assert_eq!(l["verdict"], "tunnelled");
    assert!(l["reason"].is_null(), "{l}");
    assert!(l["bytes_up"].as_u64().unwrap() > 0 && l["bytes_down"].as_u64().unwrap() > 0);
}

#[tokio::test]
async fn many_addresses_are_all_answered_as_a_records() {
    let st = dns_stack(upstream()).await;
    let d = st.dns.as_ref().unwrap();
    let a = answer(&udp_query(d.udp, "many.test", QTYPE_A).await, "many.test");
    assert_eq!(addrs(&a).len(), 3);
}

#[tokio::test]
async fn aaaa_and_other_types_get_an_empty_noerror_without_crossing() {
    let up = upstream();
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    for qtype in [QTYPE_AAAA, 65, 15, 16] {
        let a = answer(
            &udp_query(d.udp, "example.test", qtype).await,
            "example.test",
        );
        assert_eq!(a.rcode, 0, "qtype {qtype}");
        assert!(a.addrs.is_empty(), "qtype {qtype}");
    }
    assert_eq!(up.calls(), 0, "non-A queries must not cross the mixnet");
    // AAAA writes no line; it is counted in /state.
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["aaaa_empty"], 1, "{v}");
    // The other three are cheap refusals: one line, then a summary line.
    let lines = wait_lines(&st.log_path, 2, ms(2500)).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["verdict"], "refused");
    assert_eq!(lines[0]["reason"], "type_not_carried");
    assert_eq!(lines[0]["host"], "example.test");
    assert!(lines[0].get("count").is_none());
    assert_eq!(lines[1]["reason"], "type_not_carried");
    assert_eq!(lines[1]["count"], 2);
}

#[tokio::test]
async fn an_ipv6_only_name_gets_a_clean_empty_answer() {
    let st = dns_stack(upstream()).await;
    let d = st.dns.as_ref().unwrap();
    let a = answer(
        &udp_query(d.udp, "v6only.test", QTYPE_A).await,
        "v6only.test",
    );
    assert_eq!(a.rcode, 0);
    assert!(a.addrs.is_empty());
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(lines[0]["reason"], "no_a_record");
}

#[tokio::test]
async fn nxdomain_is_passed_on() {
    let st = dns_stack(upstream()).await;
    let d = st.dns.as_ref().unwrap();
    let a = answer(&udp_query(d.udp, "nope.test", QTYPE_A).await, "nope.test");
    assert_eq!(a.rcode, RCODE_NXDOMAIN);
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(lines[0]["reason"], "nxdomain");
}

#[tokio::test]
async fn upstream_failure_is_servfail_and_logged_refused() {
    let up = upstream();
    up.set_failing(true);
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    let a = answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    assert_eq!(a.rcode, RCODE_SERVFAIL);
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines[0]["verdict"], "refused");
    assert_eq!(lines[0]["reason"], "upstream_failed");
    // A failure is not cached: the next query tries again.
    up.set_failing(false);
    let a = answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    assert_eq!(a.rcode, 0);
}

#[tokio::test]
async fn a_cached_answer_does_not_cross_the_mixnet_again() {
    let up = upstream();
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    let first = answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    let second = answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    assert_eq!(addrs(&first), addrs(&second));
    assert_eq!(up.calls(), 1);
    assert!(
        second.addrs[0].1 <= 60,
        "TTL counts down from the upstream's"
    );
    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    assert_eq!(lines[1]["verdict"], "tunnelled");
    assert_eq!(lines[1]["reason"], "cache");
}

#[tokio::test]
async fn cache_ttl_is_clamped_between_min_and_max() {
    let up = upstream();
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    // TTL 1 s from the upstream: kept for the 5 s minimum.
    answer(&udp_query(d.udp, "short.test", QTYPE_A).await, "short.test");
    tokio::time::sleep(ms(1300)).await;
    answer(&udp_query(d.udp, "short.test", QTYPE_A).await, "short.test");
    assert_eq!(up.calls(), 1, "the 5 s minimum applies");
    // TTL 100000 s: answered and cached with at most 300 s.
    let a = answer(&udp_query(d.udp, "long.test", QTYPE_A).await, "long.test");
    assert!(a.addrs[0].1 <= 300, "ttl {}", a.addrs[0].1);
}

#[tokio::test]
async fn cache_entries_expire() {
    let up = upstream();
    let st = dns_stack_with(
        up.clone(),
        Opts {
            resolver_opts: ResolverOptions {
                min_ttl: Duration::from_secs(1),
                ..ResolverOptions::default()
            },
            ..Opts::default()
        },
    )
    .await;
    let d = st.dns.as_ref().unwrap();
    answer(&udp_query(d.udp, "short.test", QTYPE_A).await, "short.test");
    tokio::time::sleep(ms(1300)).await;
    answer(&udp_query(d.udp, "short.test", QTYPE_A).await, "short.test");
    assert_eq!(up.calls(), 2, "an expired entry is fetched again");
}

#[tokio::test]
async fn the_cache_is_bounded() {
    let up = Arc::new(FakeUpstream::wildcard([5, 5, 5, 5], 300));
    let st = dns_stack_with(
        up.clone(),
        Opts {
            resolver_opts: ResolverOptions {
                cache_entries: 8,
                ..ResolverOptions::default()
            },
            ..Opts::default()
        },
    )
    .await;
    let d = st.dns.as_ref().unwrap();
    for i in 0..20 {
        let name = format!("n{i}.test");
        answer(&udp_query(d.udp, &name, QTYPE_A).await, &name);
    }
    assert!(d.resolver.cache_len() <= 8, "{}", d.resolver.cache_len());
}

#[tokio::test]
async fn not_ready_is_servfail_at_once_even_for_a_cached_name() {
    let up = upstream();
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    let (code, _) = control(st.control, "POST", "/tunnel/stop").await;
    assert_eq!(code, 200);
    let t0 = Instant::now();
    let a = answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    assert!(t0.elapsed() < ms(500), "{:?}", t0.elapsed());
    assert_eq!(a.rcode, RCODE_SERVFAIL);
    let a = answer(&udp_query(d.udp, "other.test", QTYPE_A).await, "other.test");
    assert_eq!(a.rcode, RCODE_SERVFAIL);
    // Every type is SERVFAIL while the tunnel is not ready, AAAA included.
    let a = answer(
        &udp_query(d.udp, "example.test", QTYPE_AAAA).await,
        "example.test",
    );
    assert_eq!(a.rcode, RCODE_SERVFAIL);
    assert_eq!(up.calls(), 1);
    // A by-name CONNECT refused for the same reason still logs the name.
    let (_c, head) = http_connect(st.connect, "example.test:443").await;
    assert!(head.contains("X-Airlock-Reason: tunnel_stopped"), "{head}");
    // The three DNS refusals within a second, aggregated per name: one
    // line per name, then a summary for the name that repeated.
    let lines = wait_lines(&st.log_path, 5, ms(2500)).await;
    assert_eq!(lines.len(), 5, "{lines:?}");
    let refused = |host: &str| -> Vec<&serde_json::Value> {
        lines
            .iter()
            .filter(|l| l["proto"] == "dns" && l["verdict"] == "refused" && l["host"] == host)
            .collect()
    };
    let ex = refused("example.test");
    assert_eq!(ex.len(), 2, "{ex:?}");
    assert_eq!(ex[0]["reason"], "tunnel_stopped");
    assert!(ex[0].get("count").is_none());
    assert_eq!(ex[1]["count"], 1, "{}", ex[1]);
    let other = refused("other.test");
    assert_eq!(other.len(), 1, "{other:?}");
    assert!(other[0].get("count").is_none());
    let tcp: Vec<_> = lines.iter().filter(|l| l["proto"] == "tcp").collect();
    assert_eq!(tcp.len(), 1);
    assert_eq!(tcp[0]["reason"], "tunnel_stopped", "{}", tcp[0]);
    assert_eq!(tcp[0]["host"], "example.test", "{}", tcp[0]);
}

#[tokio::test]
async fn before_the_first_tunnel_queries_are_refused_tunnel_not_ready() {
    let up = upstream();
    let st = dns_stack_with(
        up.clone(),
        Opts {
            gate_open: false,
            ..Opts::default()
        },
    )
    .await;
    let d = st.dns.as_ref().unwrap();
    let a = answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    assert_eq!(a.rcode, RCODE_SERVFAIL);
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines[0]["reason"], "tunnel_not_ready");
    assert_eq!(up.calls(), 0);
}

#[tokio::test]
async fn dns_over_tcp_answers_several_queries_on_one_connection() {
    let st = dns_stack(upstream()).await;
    let d = st.dns.as_ref().unwrap();
    let mut s = TcpStream::connect(d.tcp).await.unwrap();
    for name in ["example.test", "many.test"] {
        let q = dnsmsg::build_query_with_id(0x4242, name, QTYPE_A);
        s.write_all(&(q.len() as u16).to_be_bytes()).await.unwrap();
        s.write_all(&q).await.unwrap();
        let mut len = [0u8; 2];
        s.read_exact(&mut len).await.unwrap();
        let mut resp = vec![0u8; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut resp).await.unwrap();
        let a = answer(&resp, name);
        assert_eq!(a.rcode, 0);
        assert!(!a.addrs.is_empty());
    }
    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    assert_eq!(lines.len(), 2);
    assert!(
        lines
            .iter()
            .all(|l| l["proto"] == "dns" && l["via"] == "dns")
    );
}

#[tokio::test]
async fn identical_queries_in_flight_cross_once() {
    let up = upstream();
    up.set_delay(ms(300));
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    let mut tasks = Vec::new();
    for _ in 0..5 {
        let server = d.udp;
        tasks.push(tokio::spawn(async move {
            udp_query(server, "example.test", QTYPE_A).await
        }));
    }
    for t in tasks {
        let a = answer(&t.await.unwrap(), "example.test");
        assert_eq!(a.rcode, 0);
    }
    assert_eq!(up.calls(), 1);
    let lines = wait_lines(&st.log_path, 5, ms(2000)).await;
    assert_eq!(lines.len(), 5, "every query is logged");
}

#[tokio::test]
async fn a_malformed_query_gets_formerr_and_is_logged() {
    let st = dns_stack(upstream()).await;
    let d = st.dns.as_ref().unwrap();
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    // A header that claims one question, followed by garbage.
    let mut q = vec![0x42, 0x42, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(&[0x3f, b'x']);
    s.send_to(&q, d.udp).await.unwrap();
    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), s.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..2], &[0x42, 0x42]);
    assert_eq!(buf[3] & 0x0f, 1, "FORMERR");
    let _ = n;
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines[0]["verdict"], "refused");
    assert_eq!(lines[0]["reason"], "bad_query");
}

#[tokio::test]
async fn connect_and_socks5_names_resolve_through_the_tunnel_resolver() {
    let up = upstream();
    let st = dns_stack(up.clone()).await;
    let (_c, head) = http_connect(st.connect, "rpc.example.test:8545").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let (_s, rep) = socks5_connect(st.socks, SocksTarget::Name("rpc.example.test"), 8545).await;
    assert_eq!(rep, 0);
    assert_eq!(up.calls(), 1, "the second lookup comes from the cache");
    assert_eq!(
        st.box_dials(),
        vec![
            "8.8.4.4:8545".parse().unwrap(),
            "8.8.4.4:8545".parse().unwrap()
        ]
    );
    drop((_c, _s));
    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    for l in &lines {
        assert_eq!(l["host"], "rpc.example.test");
        assert_eq!(l["ip"], "8.8.4.4");
        assert_eq!(l["verdict"], "tunnelled");
    }
}

#[tokio::test]
async fn a_public_name_resolving_to_a_private_address_is_refused() {
    let st = dns_stack(upstream()).await;
    for name in ["rebind.example.test", "inner.example.test"] {
        let (_c, head) = http_connect(st.connect, &format!("{name}:443")).await;
        assert!(head.starts_with("HTTP/1.1 403"), "{name}: {head}");
        let (_s, rep) = socks5_connect(st.socks, SocksTarget::Name(name), 443).await;
        assert_eq!(rep, 2, "{name}");
    }
    let lines = wait_lines(&st.log_path, 4, ms(2000)).await;
    for l in &lines {
        assert_eq!(l["verdict"], "refused");
        assert_eq!(l["reason"], "destination_not_public");
    }
    assert!(st.box_dials().is_empty());
}

#[tokio::test]
async fn names_fail_cleanly_when_the_upstream_does() {
    let up = upstream();
    up.set_failing(true);
    let st = dns_stack(up).await;
    let (_c, head) = http_connect(st.connect, "example.test:443").await;
    assert!(head.starts_with("HTTP/1.1 502"), "{head}");
    assert!(head.contains("X-Airlock-Reason: resolve_failed"), "{head}");
    let (_c, head) = http_connect(st.connect, "nope.test:443").await;
    assert!(head.contains("X-Airlock-Reason: resolve_failed"), "{head}");
}

#[tokio::test]
async fn the_transparent_line_names_the_host_last_resolved_to_its_address() {
    let st = dns_stack(upstream()).await;
    let d = st.dns.as_ref().unwrap();
    answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    *st.transparent_dst.lock().unwrap() = "93.184.216.34:443".parse().unwrap();
    let mut t = TcpStream::connect(st.transparent).await.unwrap();
    t.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    t.read_exact(&mut b).await.unwrap();
    drop(t);
    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    let tcp: Vec<&Value> = lines.iter().filter(|l| l["proto"] == "tcp").collect();
    assert_eq!(tcp.len(), 1);
    assert_eq!(tcp[0]["host"], "example.test");
    assert_eq!(tcp[0]["ip"], "93.184.216.34");
}

#[tokio::test]
async fn non_dns_udp_is_refused_and_logged_without_a_reply() {
    let st = dns_stack(upstream()).await;
    let d = st.dns.as_ref().unwrap();
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(b"\xc0quic-initial", d.udp_sink).await.unwrap();
    let mut buf = [0u8; 64];
    let reply = tokio::time::timeout(ms(300), s.recv_from(&mut buf)).await;
    assert!(reply.is_err(), "the sink must not answer");
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(lines.len(), 1);
    let l = &lines[0];
    assert_eq!(l["proto"], "udp");
    assert_eq!(l["verdict"], "refused");
    assert_eq!(l["reason"], "udp_not_carried");
    assert_eq!(l["bytes_up"], 13);
}

#[tokio::test]
async fn dns_lines_have_no_connect_time() {
    let st = dns_stack(upstream()).await;
    let d = st.dns.as_ref().unwrap();
    answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    answer(
        &udp_query(d.udp, "example.test", QTYPE_A).await,
        "example.test",
    );
    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    for l in &lines {
        assert!(l["ms_connect"].is_null(), "{l}");
        assert!(l["ms_total"].is_u64(), "{l}");
    }
}

#[tokio::test]
async fn the_name_goes_upstream_byte_for_byte() {
    let up = Arc::new(FakeUpstream::wildcard([5, 5, 5, 5], 60));
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    // One label holding a dot and a space, then mixed case.
    let wire = [4, b'a', b'.', b' ', b'b', 3, b'C', b'o', b'M', 0];
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&dnsmsg::build_query_wire(0x4242, &wire, QTYPE_A), d.udp)
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    tokio::time::timeout(ms(2000), s.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let raw = up.raw_queries();
    assert_eq!(raw.len(), 1);
    assert_eq!(
        &raw[0][12..12 + wire.len()],
        &wire,
        "name rewritten on the way up"
    );
    let lines = wait_lines(&st.log_path, 1, ms(2000)).await;
    assert_eq!(
        lines[0]["host"], "a\\046\\032b.com",
        "escaped for the log only"
    );
}

#[tokio::test]
async fn a_name_over_255_octets_is_formerr() {
    let up = upstream();
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    let mut wire = Vec::new();
    for _ in 0..5 {
        wire.push(60);
        wire.extend_from_slice(&[b'x'; 60]);
    }
    wire.push(0);
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&dnsmsg::build_query_wire(0x4242, &wire, QTYPE_A), d.udp)
        .await
        .unwrap();
    let mut buf = [0u8; 512];
    tokio::time::timeout(ms(2000), s.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[3] & 0x0f, dnsmsg::RCODE_FORMERR);
    assert_eq!(up.calls(), 0);
}

#[tokio::test]
async fn negative_answers_are_cached_for_at_most_a_minute() {
    let up = Arc::new(
        FakeUpstream::new(&[])
            .with_negative("gone.test", RCODE_NXDOMAIN, Some(900))
            .with_negative("odd.test", dnsmsg::RCODE_FORMERR, None),
    );
    let st = dns_stack(up.clone()).await;
    let d = st.dns.as_ref().unwrap();
    for _ in 0..2 {
        let a = answer(&udp_query(d.udp, "gone.test", QTYPE_A).await, "gone.test");
        assert_eq!(a.rcode, RCODE_NXDOMAIN);
        let r = udp_query(d.udp, "odd.test", QTYPE_A).await;
        assert_eq!(r[3] & 0x0f, dnsmsg::RCODE_FORMERR);
    }
    assert_eq!(
        up.calls(),
        2,
        "both negative answers came from the cache the second time"
    );
    let ttl = d.resolver.cached_ttl("gone.test").unwrap();
    assert!(
        ttl <= Duration::from_secs(60) && ttl > Duration::from_secs(50),
        "{ttl:?}"
    );
    let ttl = d.resolver.cached_ttl("odd.test").unwrap();
    assert!(ttl <= Duration::from_secs(5), "{ttl:?}");
    let lines = wait_lines(&st.log_path, 4, ms(2000)).await;
    let odd: Vec<&Value> = lines.iter().filter(|l| l["host"] == "odd.test").collect();
    assert_eq!(odd[0]["verdict"], "tunnelled");
    assert_eq!(odd[0]["reason"], "formerr");
}

#[tokio::test]
async fn connect_takes_the_first_public_address_of_the_answer() {
    let up = Arc::new(FakeUpstream::new(&[(
        "mixed.test",
        &[[127, 0, 0, 1], [10, 77, 0, 2], [8, 8, 4, 4]],
        60,
    )]));
    let st = dns_stack(up).await;
    let (_c, head) = http_connect(st.connect, "mixed.test:443").await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(st.box_dials(), vec!["8.8.4.4:443".parse().unwrap()]);
}
