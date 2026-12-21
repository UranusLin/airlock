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
use airlock_exit::testing::{Behavior, DohReply, PlainWrap};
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
        build_limit: Duration::from_millis(900),
        keepalive: None,
        keepalive_timeout: Duration::from_millis(200),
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

#[tokio::test]
async fn an_attempt_waits_for_a_build_already_running_instead_of_detouring() {
    // The warm-up has started a 700 ms connect to A; a query arriving now
    // waits for it (attempt limit 300 ms) instead of detouring to B.
    let st = start(Opts::default()).await;
    st.factory.set_behavior(
        A.parse().unwrap(),
        Behavior::DohH2After(Duration::from_millis(700), answer_all),
    );
    st.factory
        .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A, B], quick());
    let w = c.clone();
    tokio::spawn(async move { w.warm().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    ask(&c, "a.test").await.unwrap();
    assert_eq!(dials_to(&st, A), 1);
    assert_eq!(dials_to(&st, B), 0, "detoured while A was still connecting");
    assert_eq!(c.preferred(), 0);
}

#[tokio::test]
async fn the_first_query_after_a_rebuild_keeps_the_preferred_upstream() {
    // Even when the query itself starts the slow connect to A and detours to
    // B, A was only slow, not failed: it stays preferred.
    let st = start(Opts::default()).await;
    st.factory.set_behavior(
        A.parse().unwrap(),
        Behavior::DohH2After(Duration::from_millis(400), answer_all),
    );
    st.factory
        .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A, B], quick());
    ask(&c, "a.test").await.unwrap();
    assert_eq!(
        c.preferred(),
        0,
        "a slow connect must not flip the preference"
    );
    // The next query uses A's connection, built meanwhile.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before_b = dials_to(&st, B);
    ask(&c, "b.test").await.unwrap();
    assert_eq!(dials_to(&st, A), 1);
    assert_eq!(dials_to(&st, B), before_b);
}

#[tokio::test]
async fn a_failed_request_on_an_open_connection_reconnects_to_the_same_upstream_first() {
    // A closes every connection after one answer: the second query fails on
    // the open connection, reconnects to A and is answered there.
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2Limit(1, answer_all));
    st.factory
        .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(&st, &[A, B], quick());
    ask(&c, "a.test").await.unwrap();
    ask(&c, "b.test").await.unwrap();
    assert_eq!(dials_to(&st, A), 2, "reconnected to A");
    assert_eq!(dials_to(&st, B), 0, "moved on to B instead");
    assert_eq!(c.preferred(), 0);
}

#[tokio::test]
async fn an_unanswered_keepalive_ping_reconnects_to_the_same_upstream() {
    let st = start(Opts::default()).await;
    st.factory
        .set_behavior(A.parse().unwrap(), Behavior::DohH2Mute(answer_all));
    st.factory
        .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
    let c = client(
        &st,
        &[A, B],
        DohOptions {
            keepalive: Some(Duration::from_millis(100)),
            ..quick()
        },
    );
    ask(&c, "a.test").await.unwrap();
    // A stops answering; the PING goes unanswered and the client reconnects
    // to A on its own, before any query.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(dials_to(&st, A) >= 2, "no reconnect after a lost PING");
    assert_eq!(dials_to(&st, B), 0);
}

#[tokio::test]
async fn a_200_that_is_not_a_dns_response_fails_over() {
    fn short(_q: &[u8]) -> DohReply {
        (200, "application/dns-message", vec![0; 5])
    }
    fn not_a_response(q: &[u8]) -> DohReply {
        (200, "application/dns-message", q.to_vec())
    }
    fn html(q: &[u8]) -> DohReply {
        let r = dnsmsg::parse_query(q).unwrap();
        let body = dnsmsg::upstream_response(r.id, &r.name, 0, &[[6, 6, 6, 6].into()], 60);
        (200, "text/html", body)
    }
    for bad in [short as fn(&[u8]) -> DohReply, not_a_response, html] {
        let st = start(Opts::default()).await;
        st.factory
            .set_behavior(A.parse().unwrap(), Behavior::DohH2Custom(bad));
        st.factory
            .set_behavior(B.parse().unwrap(), Behavior::DohH2(answer_all));
        let c = client(&st, &[A, B], quick());
        let a = ask(&c, "a.test").await.unwrap();
        assert_eq!(a.addrs, vec![([9, 8, 7, 6].into(), 60)], "answered by B");
        assert_eq!(c.preferred(), 1, "A failed, so B is preferred");
    }
}

mod probe {
    use super::*;
    use airlock_exit::doh::{DohProbe, PROBE_NAME};
    use airlock_exit::state::{Exit, ExitOptions};
    use airlock_exit::testing::FakeFactory;

    fn probe_for(addrs: &[&str]) -> Arc<DohProbe> {
        let servers = addrs
            .iter()
            .map(|a| DohServer {
                addr: a.parse().unwrap(),
                name: "doh.test".into(),
                path: "/dns-query".into(),
            })
            .collect();
        Arc::new(DohProbe::new(servers, Arc::new(PlainWrap)))
    }

    fn opts() -> ExitOptions {
        ExitOptions {
            probe_timeout: Duration::from_millis(500),
            ready_probe_timeout: Duration::from_millis(500),
            ..ExitOptions::manual()
        }
    }

    fn example(query: &[u8]) -> Vec<u8> {
        let q = dnsmsg::parse_query(query).unwrap();
        assert_eq!(q.name, PROBE_NAME);
        dnsmsg::upstream_response(q.id, &q.name, 0, &[[93, 184, 215, 14].into()], 60)
    }

    #[tokio::test]
    async fn the_readiness_probe_is_a_doh_query_through_the_new_tunnel() {
        let f = Arc::new(FakeFactory::new(true));
        f.set_behavior(A.parse().unwrap(), Behavior::DohH2(example));
        let exit = Exit::with_prober(f.clone(), opts(), probe_for(&[A]));
        exit.start();
        assert!(exit.wait_ready(Duration::from_secs(2)).await);
        assert_eq!(f.doh_requests(), 1, "one DoH query crossed");
        assert_eq!(exit.snapshot().probes_ok, 1);
    }

    #[tokio::test]
    async fn a_tunnel_that_connects_but_carries_no_answer_is_not_ready() {
        // A TCP handshake succeeds (Echo), but no DNS answer comes back.
        for broken in [Behavior::Echo, Behavior::Hang, Behavior::Refuse] {
            let f = Arc::new(FakeFactory::new(true));
            f.set_behavior(A.parse().unwrap(), broken);
            let exit = Exit::with_prober(f.clone(), opts(), probe_for(&[A]));
            exit.start();
            assert!(
                !exit.wait_ready(Duration::from_millis(900)).await,
                "{broken:?}"
            );
            let s = exit.snapshot();
            assert_eq!(s.error.as_deref(), Some("probe_failed"), "{broken:?}");
        }
    }

    #[tokio::test]
    async fn the_probe_moves_to_the_next_upstream_when_one_refuses() {
        fn refused(query: &[u8]) -> Vec<u8> {
            let q = dnsmsg::parse_query(query).unwrap();
            dnsmsg::upstream_response(q.id, &q.name, dnsmsg::RCODE_REFUSED, &[], 0)
        }
        let f = Arc::new(FakeFactory::new(true));
        f.set_behavior(A.parse().unwrap(), Behavior::DohH2(refused));
        f.set_behavior(B.parse().unwrap(), Behavior::DohH2(example));
        let exit = Exit::with_prober(f.clone(), opts(), probe_for(&[A, B]));
        exit.start();
        assert!(exit.wait_ready(Duration::from_secs(2)).await);
        // On demand (POST /probe): it starts where the last one succeeded.
        let p = exit.probe_now().await.unwrap();
        assert!(p.ok);
        assert_eq!(f.doh_requests(), 3, "A, B, then B again");
    }

    #[tokio::test]
    async fn periodic_probes_reuse_the_readiness_connection() {
        let f = Arc::new(FakeFactory::new(true));
        f.set_behavior(A.parse().unwrap(), Behavior::DohH2(example));
        let exit = Exit::with_prober(f.clone(), opts(), probe_for(&[A]));
        exit.start();
        assert!(exit.wait_ready(Duration::from_secs(2)).await);
        for _ in 0..2 {
            assert!(exit.probe_now().await.unwrap().ok);
        }
        let a: SocketAddrV4 = A.parse().unwrap();
        assert_eq!(
            f.dialed().iter().filter(|d| **d == a).count(),
            1,
            "one connection"
        );
        assert_eq!(f.doh_requests(), 3);
    }

    #[tokio::test]
    async fn a_probe_fails_only_after_one_reconnect() {
        // The server closes every connection after one answer: the reused
        // connection fails, the probe reconnects and passes.
        let f = Arc::new(FakeFactory::new(true));
        f.set_behavior(A.parse().unwrap(), Behavior::DohH2Limit(1, example));
        let exit = Exit::with_prober(f.clone(), opts(), probe_for(&[A]));
        exit.start();
        assert!(exit.wait_ready(Duration::from_secs(2)).await);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let p = exit.probe_now().await.unwrap();
        assert!(p.ok, "{:?}", p.error);
        let a: SocketAddrV4 = A.parse().unwrap();
        assert_eq!(f.dialed().iter().filter(|d| **d == a).count(), 2);
    }

    #[tokio::test]
    async fn a_hung_open_connection_leaves_time_for_the_reconnect() {
        // The server answers the readiness query, then stops reading: the
        // reused connection hangs, and the probe must still reconnect within
        // its own limit.
        let f = Arc::new(FakeFactory::new(true));
        f.set_behavior(A.parse().unwrap(), Behavior::DohH2Mute(example));
        let o = ExitOptions {
            probe_timeout: Duration::from_millis(600),
            ready_probe_timeout: Duration::from_millis(600),
            ..ExitOptions::manual()
        };
        let probe = Arc::new(
            DohProbe::new(
                vec![DohServer {
                    addr: A.parse().unwrap(),
                    name: "doh.test".into(),
                    path: "/dns-query".into(),
                }],
                Arc::new(PlainWrap),
            )
            .with_reuse_limit(Duration::from_millis(200)),
        );
        let exit = Exit::with_prober(f.clone(), o, probe);
        exit.start();
        assert!(exit.wait_ready(Duration::from_secs(2)).await);
        let p = exit.probe_now().await.unwrap();
        assert!(p.ok, "{:?}", p.error);
        let a: SocketAddrV4 = A.parse().unwrap();
        assert_eq!(f.dialed().iter().filter(|d| **d == a).count(), 2);
    }

    #[tokio::test]
    async fn a_failed_probe_says_at_which_stage() {
        fn refused(query: &[u8]) -> Vec<u8> {
            let q = dnsmsg::parse_query(query).unwrap();
            dnsmsg::upstream_response(q.id, &q.name, dnsmsg::RCODE_REFUSED, &[], 0)
        }
        for (behavior, stage) in [
            (Behavior::Refuse, "tcp"),
            (Behavior::Echo, "h2"),
            (Behavior::DohH2(refused), "dns"),
            (Behavior::Hang, "timeout at tcp"),
        ] {
            let f = Arc::new(FakeFactory::new(true));
            f.set_behavior(A.parse().unwrap(), behavior);
            let exit = Exit::with_prober(f.clone(), opts(), probe_for(&[A]));
            exit.start();
            assert!(!exit.wait_ready(Duration::from_millis(900)).await);
            let e = exit.snapshot().last_probe_error.unwrap_or_default();
            assert!(e.starts_with(stage), "{behavior:?}: {e}");
            assert!(
                e.contains("doh.test"),
                "{behavior:?}: names the upstream: {e}"
            );
        }
    }

    #[tokio::test]
    async fn readiness_has_its_own_longer_limit() {
        // A cold connect of 400 ms passes the 1 s readiness limit although
        // the periodic limit is 200 ms; later probes reuse the connection.
        let f = Arc::new(FakeFactory::new(true));
        f.set_behavior(
            A.parse().unwrap(),
            Behavior::DohH2After(Duration::from_millis(400), example),
        );
        let o = ExitOptions {
            probe_timeout: Duration::from_millis(200),
            ready_probe_timeout: Duration::from_secs(1),
            ..ExitOptions::manual()
        };
        let exit = Exit::with_prober(f.clone(), o, probe_for(&[A]));
        exit.start();
        assert!(exit.wait_ready(Duration::from_secs(2)).await);
        let p = exit.probe_now().await.unwrap();
        assert!(p.ok, "{:?}", p.error);
        assert!(exit.snapshot().last_probe_error.is_none());
    }
}
