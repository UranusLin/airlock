//! The DNS-over-HTTPS client: RFC 8484 POST over HTTP/2, on a stream opened
//! with `Tunnel::tcp_connect` (the fake tunnel here, with TLS replaced by a
//! plain pass-through so a fake HTTP/2 server can answer).

mod common;

use std::net::SocketAddrV4;
use std::sync::Arc;
use std::time::Duration;

use airlock_exit::dns::Upstream;
use airlock_exit::dnsmsg::{self, QTYPE_A};
use airlock_exit::doh::{DohClient, DohOptions, DohServer};
use airlock_exit::testing::{Behavior, PlainWrap};
use common::{Opts, Stack, control, start};

const A: &str = "1.0.0.10:443";
const B: &str = "1.0.0.11:443";

/// The fake DoH server's answer: every name resolves to 9.8.7.6, TTL 60.
fn answer_all(query: &[u8]) -> Vec<u8> {
    let q = dnsmsg::parse_query(query).expect("the client sends a valid query");
    assert_eq!(q.qtype, QTYPE_A);
    dnsmsg::upstream_response(q.id, &q.name, 0, &[[9, 8, 7, 6].into()], 60)
}

fn client(st: &Stack, servers: &[&str], opts: DohOptions) -> Arc<DohClient> {
    let servers = servers
        .iter()
        .map(|a| DohServer {
            addr: a.parse::<SocketAddrV4>().unwrap(),
            name: "doh.test".into(),
            path: "/dns-query".into(),
        })
        .collect();
    DohClient::new(st.exit.clone(), servers, Arc::new(PlainWrap), opts)
}

fn quick() -> DohOptions {
    DohOptions {
        attempt_timeout: Duration::from_millis(300),
        budget: Duration::from_secs(2),
    }
}

async fn ask(c: &DohClient, name: &str) -> Result<dnsmsg::Answer, String> {
    let q = dnsmsg::build_query(name, QTYPE_A);
    let resp = c.exchange(&q).await?;
    dnsmsg::parse_answer(&resp, name).map_err(|e| e.to_string())
}

fn dials_to(st: &Stack, addr: &str) -> usize {
    let a: SocketAddrV4 = addr.parse().unwrap();
    st.factory.dialed().iter().filter(|d| **d == a).count()
}

#[tokio::test]
async fn posts_an_rfc8484_query_over_http2_through_the_tunnel() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A], quick());
    let a = ask(&c, "example.test").await.unwrap();
    assert_eq!(a.rcode, 0);
    assert_eq!(a.addrs, vec![([9, 8, 7, 6].into(), 60)]);
    assert_eq!(dials_to(&st, A), 1);
    assert_eq!(st.factory.doh_requests(), 1);
}

#[tokio::test]
async fn the_warm_connection_is_reused() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A], quick());
    for name in ["a.test", "b.test", "c.test"] {
        ask(&c, name).await.unwrap();
    }
    assert_eq!(dials_to(&st, A), 1, "one connection for three queries");
    assert_eq!(st.factory.doh_requests(), 3);
}

#[tokio::test]
async fn warm_up_connects_before_the_first_query() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A], quick());
    c.warm().await;
    assert_eq!(dials_to(&st, A), 1);
    ask(&c, "a.test").await.unwrap();
    assert_eq!(dials_to(&st, A), 1);
}

#[tokio::test]
async fn a_failing_upstream_is_skipped_for_the_next_one() {
    for broken in [Behavior::Refuse, Behavior::Hang] {
        let st = start(Opts::default()).await;
        st.factory.set_behavior(A.parse().unwrap(), broken);
        st.factory
            .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
        let c = client(&st, &[A, B], quick());
        let a = ask(&c, "example.test").await.unwrap();
        assert_eq!(a.rcode, 0, "{broken:?}");
        // The upstream that answered is preferred from now on.
        ask(&c, "second.test").await.unwrap();
        assert_eq!(
            dials_to(&st, A),
            1,
            "{broken:?}: retried the broken upstream"
        );
        assert_eq!(dials_to(&st, B), 1);
    }
}

#[tokio::test]
async fn a_server_that_drops_the_connection_is_reconnected() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::Refuse);
    let c = client(&st, &[A], quick());
    assert!(ask(&c, "a.test").await.is_err());
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2(answer_all));
    ask(&c, "a.test").await.unwrap();
}

#[tokio::test]
async fn every_upstream_failing_is_an_error_within_the_budget() {
    let st = start(Opts::default()).await;
    st.factory.set_behavior(A.parse().unwrap(), Behavior::Hang);
    st.factory.set_behavior(B.parse().unwrap(), Behavior::Hang);
    let c = client(&st, &[A, B], quick());
    let t0 = std::time::Instant::now();
    assert!(ask(&c, "a.test").await.is_err());
    assert!(
        t0.elapsed() < Duration::from_millis(2500),
        "{:?}",
        t0.elapsed()
    );
    assert!(dials_to(&st, A) >= 1 && dials_to(&st, B) >= 1, "both tried");
}

#[tokio::test]
async fn after_the_tunnel_is_replaced_the_client_reconnects() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A], quick());
    ask(&c, "a.test").await.unwrap();
    // The watchdog (or a stop/start) cuts every relay and builds a new tunnel.
    control(st.control, "POST", "/tunnel/stop").await;
    let err = ask(&c, "a.test").await.unwrap_err();
    assert_eq!(err, "tunnel_stopped");
    control(st.control, "POST", "/tunnel/start").await;
    assert!(st.exit.wait_ready(Duration::from_secs(2)).await);
    ask(&c, "a.test").await.unwrap();
    assert_eq!(dials_to(&st, A), 2, "a new connection on the new tunnel");
}

#[tokio::test]
async fn an_http_error_status_counts_as_a_failed_attempt() {
    fn bad(_q: &[u8]) -> Vec<u8> {
        Vec::new() // the fake server answers 500 for an empty body
    }
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2(bad));
    st.factory
        .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A, B], quick());
    let a = ask(&c, "a.test").await.unwrap();
    assert_eq!(a.rcode, 0);
}

#[tokio::test]
async fn a_refused_or_servfail_answer_moves_on_to_the_next_upstream() {
    fn refused(query: &[u8]) -> Vec<u8> {
        let q = dnsmsg::parse_query(query).unwrap();
        dnsmsg::upstream_response(q.id, &q.name, dnsmsg::RCODE_REFUSED, &[], 0)
    }
    fn servfail(query: &[u8]) -> Vec<u8> {
        let q = dnsmsg::parse_query(query).unwrap();
        dnsmsg::upstream_response(q.id, &q.name, dnsmsg::RCODE_SERVFAIL, &[], 0)
    }
    for bad in [refused as fn(&[u8]) -> Vec<u8>, servfail] {
        let st = start(Opts::default()).await;
        st.factory
            .set_behavior(A.parse().unwrap(), Behavior::DohH2(bad));
        st.factory
            .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
        let c = client(&st, &[A, B], quick());
        let a = ask(&c, "a.test").await.unwrap();
        assert_eq!(a.rcode, 0);
        assert_eq!(a.addrs.len(), 1);
        // The upstream that answered properly is preferred afterwards.
        ask(&c, "b.test").await.unwrap();
        assert_eq!(st.factory.doh_requests(), 3, "A once, then B twice");
    }
}

#[tokio::test]
async fn nxdomain_is_an_answer_not_a_failure() {
    fn nx(query: &[u8]) -> Vec<u8> {
        let q = dnsmsg::parse_query(query).unwrap();
        dnsmsg::upstream_response(q.id, &q.name, dnsmsg::RCODE_NXDOMAIN, &[], 0)
    }
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2(nx));
    st.factory
        .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A, B], quick());
    let a = ask(&c, "a.test").await.unwrap();
    assert_eq!(a.rcode, dnsmsg::RCODE_NXDOMAIN);
    assert_eq!(st.factory.doh_requests(), 1);
}

#[tokio::test]
async fn warm_up_is_retried_while_the_tunnel_stays_ready() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::Refuse);
    let c = client(&st, &[A], quick());
    tokio::spawn(c.clone().keep_warm());
    tokio::time::sleep(Duration::from_millis(150)).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2(answer_all));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let dials = dials_to(&st, A);
    assert!(dials >= 2, "warm-up not retried: {dials} dials");
    ask(&c, "a.test").await.unwrap();
    assert_eq!(
        dials_to(&st, A),
        dials,
        "the query used the warm connection"
    );
}

#[tokio::test]
async fn a_slow_connect_outlives_the_attempt_that_started_it() {
    // Connecting takes 500 ms, an attempt only 300 ms: the first attempt
    // times out, but its connection keeps being built and the next attempt
    // uses it instead of starting over.
    let st = start(Opts::default()).await;
    st.factory.set_behavior(
        A.parse().unwrap(),
        Behavior::DohH2After(Duration::from_millis(500), answer_all),
    );
    let c = client(&st, &[A], quick());
    let a = ask(&c, "a.test").await.unwrap();
    assert_eq!(a.rcode, 0);
    assert_eq!(
        dials_to(&st, A),
        1,
        "the half-built connection was thrown away"
    );
}
