//! Control endpoint: state, flows, stop and start.

mod common;

use std::time::Duration;

use common::{Opts, closed_within, control, http_connect, start, wait_lines};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PUBLIC: &str = "93.184.216.34:443";

#[tokio::test]
async fn state_reports_ready_with_schema() {
    let st = start(Opts::default()).await;
    let (code, body) = control(st.control, "GET", "/state").await;
    assert_eq!(code, 200);
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "ready");
    assert!(v["setup_ms"].is_u64());
    assert!(v["exit_ip"].is_null() || v["exit_ip"].is_string());
    assert_eq!(v["ipr"], "fake");
    let keys: Vec<&str> = v.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    let mut want = vec![
        "state",
        "setup_ms",
        "exit_ip",
        "ipr",
        "error",
        "probes_ok",
        "probes_failed",
        "last_probe_ms",
        "first_probe_ms",
        "flowlog_errors",
        "generation",
        "flowlog_full",
        "flowlog_dropped",
        "suppressed",
        "aaaa_empty",
        "ipr_connected",
        "ipr_source",
        "flowlog_failed",
        "last_probe_error",
        "ready_at",
        "failed_at",
        "builds",
        "build_failures",
        "identities",
        "identity_required",
    ];
    want.sort();
    let mut keys = keys;
    keys.sort();
    assert_eq!(keys, want, "documented /state fields");
    assert!(v["exit_ip"].is_null(), "exit_ip is not known to the tunnel");
    assert_eq!(v["flowlog_full"], false);
    assert!(v["suppressed"].is_object());
    assert!(v["generation"].as_u64().unwrap() >= 1);
    assert_eq!(v["ipr_connected"], "fake.client@fakegateway");
    assert_eq!(v["ipr_source"], "sdk_log");
    assert_eq!(v["flowlog_failed"], false);
    assert!(v["ready_at"].is_string(), "{v}");
    assert!(v["failed_at"].is_null(), "{v}");
}

#[tokio::test]
async fn state_reports_connecting_before_ready() {
    let st = start(Opts {
        gate_open: false,
        ..Opts::default()
    })
    .await;
    let (_, body) = control(st.control, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "connecting");
    assert!(v["setup_ms"].is_u64());
}

#[tokio::test]
async fn flows_lists_log_lines_since_id() {
    let st = start(Opts::default()).await;
    for _ in 0..3 {
        let (s, _) = http_connect(st.connect, PUBLIC).await;
        drop(s);
    }
    let lines = wait_lines(&st.log_path, 3, Duration::from_secs(2)).await;
    let first = lines
        .iter()
        .map(|l| l["id"].as_u64().unwrap())
        .min()
        .unwrap();

    let (code, body) = control(st.control, "GET", "/flows").await;
    assert_eq!(code, 200);
    assert_eq!(body.lines().count(), 3);
    for l in body.lines() {
        let _: Value = serde_json::from_str(l).unwrap();
    }
    let (_, body) = control(st.control, "GET", &format!("/flows?since={first}")).await;
    assert_eq!(body.lines().count(), 2);
}

#[tokio::test]
async fn stop_drops_relays_refuses_new_and_start_rebuilds() {
    let st = start(Opts::default()).await;
    let (mut open, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 200"));
    open.write_all(b"hi").await.unwrap();
    let mut b = [0u8; 2];
    open.read_exact(&mut b).await.unwrap();

    let (code, body) = control(st.control, "POST", "/tunnel/stop").await;
    assert_eq!(code, 200, "{body}");
    assert!(
        closed_within(&mut open, Duration::from_secs(2)).await,
        "open relay must end on stop"
    );
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["state"], "failed");

    let (_s, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.contains("X-Airlock-Reason: tunnel_stopped"), "{head}");
    let first_tunnel_dials = st.box_dials().len();
    assert_eq!(first_tunnel_dials, 1);

    let lines = wait_lines(&st.log_path, 2, Duration::from_secs(2)).await;
    assert!(
        lines
            .iter()
            .any(|l| l["verdict"] == "tunnelled" && l["reason"] == "tunnel_stopped")
    );
    assert!(
        lines
            .iter()
            .any(|l| l["verdict"] == "refused" && l["reason"] == "tunnel_stopped")
    );

    let (code, _) = control(st.control, "POST", "/tunnel/start").await;
    assert_eq!(code, 202);
    assert!(st.exit.wait_ready(Duration::from_secs(2)).await);
    assert_eq!(st.factory.builds(), 2, "start builds a new tunnel");
    let (_s, head) = http_connect(st.connect, PUBLIC).await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    // start while ready is a no-op
    let (code, _) = control(st.control, "POST", "/tunnel/start").await;
    assert_eq!(code, 202);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(st.factory.builds(), 2);
}

#[tokio::test]
async fn unknown_routes_and_methods() {
    let st = start(Opts::default()).await;
    assert_eq!(control(st.control, "GET", "/nope").await.0, 404);
    assert_eq!(control(st.control, "POST", "/state").await.0, 405);
    assert_eq!(control(st.control, "GET", "/tunnel/stop").await.0, 405);
    assert_eq!(st.exit.snapshot().state, "ready");
}

#[cfg(unix)]
#[tokio::test]
async fn control_over_unix_socket() {
    use airlock_exit::control;
    use tokio::net::{UnixListener, UnixStream};
    let st = start(Opts::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.sock");
    let l = UnixListener::bind(&path).unwrap();
    tokio::spawn(control::serve_unix(l, st.exit.clone(), st.log.clone()));
    let mut s = UnixStream::connect(&path).await.unwrap();
    s.write_all(b"GET /state HTTP/1.1\r\n\r\n").await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200"), "{out}");
    assert!(out.contains("\"state\":\"ready\""), "{out}");
}

#[cfg(unix)]
#[tokio::test]
async fn health_check_is_ok_only_when_ready() {
    use airlock_exit::control::{self, health_check};
    use tokio::net::UnixListener;
    let st = start(Opts {
        gate_open: false,
        ..Opts::default()
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.sock");
    let l = UnixListener::bind(&path).unwrap();
    tokio::spawn(control::serve_unix(l, st.exit.clone(), st.log.clone()));
    let check = |p: std::path::PathBuf| {
        tokio::task::spawn_blocking(move || health_check(&p, Duration::from_secs(2)))
    };
    let r = check(path.clone()).await.unwrap();
    assert!(r.is_err(), "connecting is not healthy: {r:?}");
    st.factory.open_gate();
    assert!(st.exit.wait_ready(Duration::from_secs(2)).await);
    assert_eq!(check(path.clone()).await.unwrap(), Ok(()));
    let missing = dir.path().join("nope.sock");
    assert!(check(missing).await.unwrap().is_err());
}

#[cfg(unix)]
#[test]
fn a_live_control_socket_is_detected_and_a_stale_one_is_not() {
    use airlock_exit::control::socket_in_use;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("control.sock");
    assert!(!socket_in_use(&path), "missing file");
    let live = std::os::unix::net::UnixListener::bind(&path).unwrap();
    assert!(socket_in_use(&path), "a listener holds it");
    drop(live);
    assert!(path.exists());
    assert!(!socket_in_use(&path), "stale: nobody listens");
}
