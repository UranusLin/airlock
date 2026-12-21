//! Tunnel health probe and automatic rebuild, against the fake tunnel.

mod common;

use std::time::{Duration, Instant};

use airlock_exit::state::ExitOptions;
use airlock_exit::testing::Behavior;
use common::{Opts, closed_within, control, http_connect, start, wait_lines};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PUBLIC: &str = "93.184.216.34:443";
const PROBE: &str = "9.9.9.9:443";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn probing(interval: u64) -> Opts {
    Opts {
        exit_opts: ExitOptions {
            probe_interval: Some(ms(interval)),
            probe_timeout: ms(200),
            ready_probe_timeout: ms(200),
            probe_target: PROBE.parse().unwrap(),
            probe_failures: 2,
            backoff: vec![ms(50), ms(100)],
            build_timeout: ms(200),
        },
        ..Opts::default()
    }
}

/// Polls `cond` on the exit's state until it holds or `within` passes.
async fn until(
    st: &common::Stack,
    within: Duration,
    cond: impl Fn(&airlock_exit::state::StateView) -> bool,
) -> bool {
    let deadline = Instant::now() + within;
    while Instant::now() < deadline {
        if cond(&st.exit.snapshot()) {
            return true;
        }
        tokio::time::sleep(ms(5)).await;
    }
    cond(&st.exit.snapshot())
}

async fn roundtrip(s: &mut tokio::net::TcpStream) {
    s.write_all(b"ping").await.unwrap();
    let mut b = [0u8; 4];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"ping");
}

#[tokio::test]
async fn probes_are_counted_in_state_and_kept_out_of_the_flow_log() {
    let st = start(probing(30)).await;
    assert!(
        until(&st, ms(2000), |s| s.probes_ok >= 3).await,
        "no probes"
    );
    let (code, body) = control(st.control, "GET", "/state").await;
    assert_eq!(code, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "ready");
    assert!(v["probes_ok"].as_u64().unwrap() >= 3);
    assert_eq!(v["probes_failed"], 0);
    assert!(v["last_probe_ms"].is_u64(), "{v}");
    assert!(
        st.factory
            .dialed()
            .iter()
            .all(|a| *a == PROBE.parse().unwrap())
    );
    assert!(
        common::read_log(&st.log_path).is_empty(),
        "probe in flow log"
    );
}

#[tokio::test]
async fn one_failed_probe_is_tolerated() {
    let st = start(probing(150)).await;
    let (mut open, _) = http_connect(st.connect, PUBLIC).await;
    roundtrip(&mut open).await;
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Refuse);
    assert!(until(&st, ms(2000), |s| s.probes_failed == 1).await);
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Echo);
    let ok_before = st.exit.snapshot().probes_ok;
    assert!(until(&st, ms(2000), |s| s.probes_ok > ok_before).await);
    assert_eq!(st.exit.snapshot().state, "ready");
    assert_eq!(st.exit.snapshot().probes_failed, 1);
    roundtrip(&mut open).await;
}

#[tokio::test]
async fn two_failed_probes_fail_the_tunnel_and_drop_open_relays() {
    let st = start(probing(40)).await;
    let (mut open, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    roundtrip(&mut open).await;

    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Hang);
    assert!(
        closed_within(&mut open, ms(3000)).await,
        "open relay must be dropped after two failed probes"
    );
    let s = st.exit.snapshot();
    assert_eq!(s.state, "failed");
    assert!(s.probes_failed >= 2);

    let (_c, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.contains("X-Airlock-Reason: tunnel_failed"), "{head}");

    let lines = wait_lines(&st.log_path, 2, ms(2000)).await;
    assert_eq!(lines.len(), 2, "only the two box connections are logged");
    assert_eq!(lines[0]["verdict"], "tunnelled");
    assert_eq!(lines[0]["reason"], "tunnel_failed");
    assert_eq!(lines[1]["verdict"], "refused");
    assert_eq!(lines[1]["reason"], "tunnel_failed");
}

#[tokio::test]
async fn rebuild_returns_to_ready_only_after_a_successful_probe() {
    let st = start(probing(40)).await;
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Refuse);
    assert!(until(&st, ms(2000), |s| s.state == "failed").await);
    let builds_at_failure = st.factory.builds();

    // Rebuilds happen, but their probes fail: still failed, still refusing.
    tokio::time::sleep(ms(400)).await;
    assert!(
        st.factory.builds() > builds_at_failure,
        "no rebuild attempted"
    );
    assert_eq!(st.exit.snapshot().state, "failed");
    let (_c, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.contains("X-Airlock-Reason: tunnel_failed"), "{head}");

    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Echo);
    assert!(st.exit.wait_ready(ms(2000)).await, "never recovered");
    let (mut s, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    roundtrip(&mut s).await;
}

#[tokio::test]
async fn stop_is_not_followed_by_a_rebuild() {
    let st = start(probing(40)).await;
    let (code, _) = control(st.control, "POST", "/tunnel/stop").await;
    assert_eq!(code, 200);
    tokio::time::sleep(ms(400)).await;
    assert_eq!(st.factory.builds(), 1);
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "failed");
    assert_eq!(v["error"], "stopped");
}

#[tokio::test]
async fn a_rebuild_that_hangs_is_abandoned_and_retried() {
    let st = start(probing(40)).await;
    st.factory.close_gate();
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Refuse);
    assert!(until(&st, ms(2000), |s| s.state == "failed").await);
    let first = st.factory.attempts();
    // Each attempt hangs at the gate; the build limit (200 ms) abandons it and
    // the backoff (100 ms) starts the next one.
    tokio::time::sleep(ms(1000)).await;
    assert!(
        st.factory.attempts() >= first + 2,
        "hung rebuild never abandoned: {} attempts",
        st.factory.attempts()
    );
    assert_eq!(st.exit.snapshot().state, "failed");
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Echo);
    st.factory.open_gate();
    assert!(st.exit.wait_ready(ms(2000)).await, "never recovered");
}

#[tokio::test]
async fn probes_run_on_a_fixed_schedule_not_after_each_timeout() {
    // Interval 300 ms, timeout 250 ms. A dead tunnel from the start: probes at
    // 300 and 600 ms fail at 550 and 850 ms. Sleeping a full interval after
    // each timeout would put the second failure at 1100 ms.
    let mut opts = probing(300);
    opts.exit_opts.probe_timeout = ms(250);
    opts.exit_opts.ready_probe_timeout = ms(250);
    opts.exit_opts.backoff = vec![ms(5000)];
    let st = start(opts).await;
    let t0 = Instant::now();
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Hang);
    assert!(until(&st, ms(2000), |s| s.state == "failed").await);
    let took = t0.elapsed();
    assert!(took < ms(1000), "detection took {took:?}");
}

// ------------------------------------------------- probe before ready (A1)

#[tokio::test]
async fn initial_build_is_probed_before_ready_and_retried_if_the_probe_fails() {
    let mut opts = probing(10_000);
    opts.gate_open = false;
    let st = start(opts).await;
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Refuse);
    st.factory.open_gate();
    // The build succeeds, its probe fails: discarded, never ready.
    assert!(until(&st, ms(2000), |s| s.state == "failed").await);
    assert_eq!(st.exit.snapshot().error.as_deref(), Some("probe_failed"));
    let (_c, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.contains("X-Airlock-Reason: tunnel_failed"), "{head}");
    assert!(
        st.factory.current().unwrap().is_shut_down(),
        "a build whose probe failed must be discarded"
    );
    // The backoff retries; once a probe passes, ready.
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Echo);
    assert!(st.exit.wait_ready(ms(2000)).await, "never retried");
    assert!(st.factory.builds() >= 2);
    let (mut s, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    roundtrip(&mut s).await;
}

#[tokio::test]
async fn manual_start_is_probed_before_ready() {
    let st = start(probing(10_000)).await;
    let (code, _) = control(st.control, "POST", "/tunnel/stop").await;
    assert_eq!(code, 200);
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Refuse);
    let (code, _) = control(st.control, "POST", "/tunnel/start").await;
    assert_eq!(code, 202);
    assert!(until(&st, ms(2000), |s| s.state == "failed").await);
    assert_eq!(st.exit.snapshot().error.as_deref(), Some("probe_failed"));
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Echo);
    assert!(st.exit.wait_ready(ms(2000)).await, "never retried");
}

#[tokio::test]
async fn setup_ms_is_build_time_and_first_probe_ms_is_separate() {
    let mut opts = probing(10_000);
    opts.gate_open = false;
    let st = start(opts).await;
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::EchoAfter(ms(150)));
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert!(v["first_probe_ms"].is_null(), "{v}");
    st.factory.open_gate();
    assert!(st.exit.wait_ready(ms(2000)).await);
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    let setup = v["setup_ms"].as_u64().unwrap();
    let probe = v["first_probe_ms"].as_u64().unwrap();
    assert!(setup < 100, "setup_ms includes the probe: {v}");
    assert!(probe >= 140, "first_probe_ms: {v}");

    // The same after an automatic rebuild.
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Refuse);
    st.factory.current().unwrap().fail("test");
    assert!(until(&st, ms(2000), |s| s.state == "failed").await);
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::EchoAfter(ms(150)));
    assert!(st.exit.wait_ready(ms(3000)).await, "never rebuilt");
    let s = st.exit.snapshot();
    assert!(
        s.setup_ms < 100,
        "rebuild setup_ms includes the probe: {s:?}"
    );
    assert!(s.first_probe_ms.unwrap() >= 140, "{s:?}");
}

#[tokio::test]
async fn initial_build_that_hangs_is_abandoned_and_retried() {
    let mut opts = probing(10_000);
    opts.gate_open = false;
    let st = start(opts).await;
    // build_timeout 200 ms, backoff 50/100 ms.
    tokio::time::sleep(ms(1000)).await;
    assert!(
        st.factory.attempts() >= 3,
        "hung first build never abandoned: {} attempts",
        st.factory.attempts()
    );
    assert_eq!(st.exit.snapshot().state, "failed");
    st.factory.open_gate();
    assert!(st.exit.wait_ready(ms(2000)).await, "never recovered");
}

#[tokio::test]
async fn a_second_start_cancels_a_build_that_hangs() {
    use airlock_exit::state::Exit;
    use airlock_exit::testing::FakeFactory;
    let f = std::sync::Arc::new(FakeFactory::new(false));
    let exit = Exit::new(f.clone());
    assert!(exit.start());
    tokio::time::sleep(ms(50)).await;
    assert_eq!(f.attempts(), 1);
    // The first build hangs at the gate; a new start replaces it.
    assert!(
        exit.start(),
        "start while a build hangs must start a new one"
    );
    tokio::time::sleep(ms(50)).await;
    assert_eq!(f.attempts(), 2);
    f.open_gate();
    assert!(exit.wait_ready(ms(2000)).await);
    tokio::time::sleep(ms(100)).await;
    // The abandoned build runs to its end in its own task and is shut down,
    // so no half-built client is left behind.
    let all = f.all();
    assert_eq!(all.len(), 2, "both builds ran to their end");
    let shut = all.iter().filter(|t| t.is_shut_down()).count();
    assert_eq!(shut, 1, "the abandoned build must be shut down");
    assert_eq!(exit.snapshot().state, "ready");
}

#[tokio::test]
async fn builds_abandoned_at_the_build_limit_are_shut_down_when_they_finish() {
    let mut opts = probing(10_000);
    opts.gate_open = false;
    let st = start(opts).await;
    // build_timeout 200 ms: several attempts are abandoned at the gate.
    tokio::time::sleep(ms(800)).await;
    assert!(st.factory.attempts() >= 3);
    st.factory.open_gate();
    assert!(st.exit.wait_ready(ms(2000)).await, "never recovered");
    tokio::time::sleep(ms(200)).await;
    let all = st.factory.all();
    assert!(
        all.len() >= 3,
        "abandoned builds ran to their end: {}",
        all.len()
    );
    let live: Vec<_> = all.iter().filter(|t| !t.is_shut_down()).collect();
    assert_eq!(live.len(), 1, "only the ready tunnel may be left running");
}

#[tokio::test]
async fn a_first_build_that_keeps_hanging_is_retried_forever_and_never_parks() {
    // The very first build hangs at the gate. Every attempt is abandoned at
    // the build limit (200 ms) and the backoff (50 ms, then 100 ms repeated)
    // starts the next, well past the end of the backoff list.
    let mut opts = probing(40);
    opts.gate_open = false;
    let st = start(opts).await;
    tokio::time::sleep(ms(3000)).await;
    let attempts = st.factory.attempts();
    assert!(
        attempts >= 8,
        "only {attempts} attempts in 3 s: the rebuild loop parked"
    );
    let s = st.exit.snapshot();
    assert_eq!(s.state, "failed");
    assert!(
        s.error
            .as_deref()
            .is_some_and(|e| e.contains("longer than")),
        "{:?}",
        s.error
    );
    // Still retrying: more attempts follow.
    tokio::time::sleep(ms(600)).await;
    assert!(st.factory.attempts() > attempts, "retries stopped");
    st.factory.open_gate();
    assert!(st.exit.wait_ready(ms(2000)).await, "never recovered");
}

#[tokio::test]
async fn state_records_when_the_tunnel_went_ready_and_when_it_failed() {
    use airlock_exit::flowlog::iso8601_now;
    let mut opts = probing(10_000);
    opts.gate_open = false;
    let st = start(opts).await;
    let s = st.exit.snapshot();
    assert!(s.ready_at.is_none() && s.failed_at.is_none(), "{s:?}");

    let before_ready = iso8601_now();
    st.factory.open_gate();
    assert!(st.exit.wait_ready(ms(2000)).await);
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    let ready_at = v["ready_at"]
        .as_str()
        .expect("ready_at is an ISO 8601 string")
        .to_string();
    assert!(v["failed_at"].is_null(), "{v}");
    assert_eq!(
        ready_at.len(),
        "2026-12-21T10:28:10.067Z".len(),
        "{ready_at}"
    );
    assert!(
        ready_at >= before_ready && ready_at <= iso8601_now(),
        "{ready_at}"
    );

    // A failure: failed_at is when the state changed, ready_at is kept.
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Refuse);
    let before_fail = iso8601_now();
    st.factory.current().unwrap().fail("test");
    assert!(until(&st, ms(2000), |s| s.state == "failed").await);
    let s = st.exit.snapshot();
    let failed_at = s.failed_at.clone().unwrap();
    assert!(failed_at >= before_fail && failed_at >= ready_at, "{s:?}");
    assert_eq!(s.ready_at.as_deref(), Some(ready_at.as_str()));

    // Rebuilds that fail keep the state failed: failed_at does not move.
    tokio::time::sleep(ms(400)).await;
    let s = st.exit.snapshot();
    assert_eq!(s.state, "failed");
    assert!(s.probes_failed >= 1, "no rebuild was probed: {s:?}");
    assert_eq!(s.failed_at.as_deref(), Some(failed_at.as_str()));

    // Back to ready: ready_at moves, failed_at is kept (a slow poller can still read it).
    st.factory
        .set_behavior(PROBE.parse().unwrap(), Behavior::Echo);
    assert!(st.exit.wait_ready(ms(3000)).await, "never rebuilt");
    let s = st.exit.snapshot();
    let ready_again = s.ready_at.clone().unwrap();
    assert!(ready_again >= failed_at, "{s:?}");
    assert_eq!(s.failed_at.as_deref(), Some(failed_at.as_str()));

    // A stop is a change to "failed" too.
    let before_stop = iso8601_now();
    let (code, _) = control(st.control, "POST", "/tunnel/stop").await;
    assert_eq!(code, 200);
    let s = st.exit.snapshot();
    assert_eq!(s.state, "failed");
    assert!(s.failed_at.clone().unwrap() >= before_stop, "{s:?}");
}
