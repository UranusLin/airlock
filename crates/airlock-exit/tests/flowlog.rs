//! Flow log: write-order cursor (`seq`), size cap with one rotated file, write
//! failures counted, and file writes that never block a connection.

mod common;

use std::io;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use airlock_exit::flowlog::{FlowLog, Sink};
use common::{Opts, control, http_connect, start, wait_lines};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[test]
fn seq_follows_write_order_not_start_order() {
    let log = FlowLog::open(None, 100).unwrap();
    let long = log.begin("tcp", "transparent");
    let short = log.begin("tcp", "transparent");
    let (long_id, short_id) = (long.id(), short.id());
    short.refuse("x");
    long.refuse("y");
    let recs = log.since(0);
    assert_eq!(recs.len(), 2);
    assert_eq!((recs[0].id, recs[0].seq), (short_id, 1));
    assert_eq!((recs[1].id, recs[1].seq), (long_id, 2));
    // The cursor is seq: after reading seq 1, the long flow (lower id) is
    // still delivered.
    let after = log.since(1);
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].id, long_id);
}

#[test]
fn file_is_capped_with_one_rotated_copy() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flows.jsonl");
    let log = FlowLog::open_with(Some(&path), 100, 1000).unwrap();
    for _ in 0..40 {
        log.begin("tcp", "connect").refuse("bad_request");
    }
    log.flush();
    let main = std::fs::metadata(&path).unwrap().len();
    let rotated = dir.path().join("flows.jsonl.1");
    let old = std::fs::metadata(&rotated).unwrap().len();
    assert!(main <= 1000, "main file {main} B over the cap");
    assert!(old <= 1000 && old > 0, "rotated file {old} B");
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names.len(), 2, "only one rotated file is kept: {names:?}");
    // Both files hold whole JSON lines, the newest in the main file.
    let last_main: Value = serde_json::from_str(
        std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .last()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(last_main["seq"], 40);
    for l in std::fs::read_to_string(&rotated).unwrap().lines() {
        let _: Value = serde_json::from_str(l).unwrap();
    }
    assert_eq!(log.errors(), 0);
}

#[test]
fn a_failed_rotation_is_counted() {
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("log");
    std::fs::create_dir(&sub).unwrap();
    let path = sub.join("flows.jsonl");
    let log = FlowLog::open_with(Some(&path), 100, 300).unwrap();
    log.begin("tcp", "connect").refuse("bad_request");
    log.flush();
    std::fs::remove_dir_all(&sub).unwrap();
    for _ in 0..5 {
        log.begin("tcp", "connect").refuse("bad_request");
    }
    log.flush();
    assert!(
        log.errors() > 0,
        "rotation into a missing directory must count"
    );
    assert_eq!(log.since(0).len(), 6, "the ring keeps every line");
}

struct Failing;
impl Sink for Failing {
    fn write_line(&mut self, _line: &[u8]) -> io::Result<()> {
        Err(io::Error::other("disk on fire"))
    }
}

#[test]
fn write_failures_are_counted() {
    let log = FlowLog::with_sink(Box::new(Failing), 100);
    for _ in 0..3 {
        log.begin("tcp", "connect").refuse("x");
    }
    log.flush();
    assert_eq!(log.errors(), 3);
}

/// A sink that blocks until released, like a stalled disk.
struct Stalled(Arc<Mutex<mpsc::Receiver<()>>>);
impl Sink for Stalled {
    fn write_line(&mut self, _line: &[u8]) -> io::Result<()> {
        let _ = self.0.lock().unwrap().recv();
        Ok(())
    }
}

#[test]
fn a_stalled_disk_does_not_block_the_caller() {
    let (release, rx) = mpsc::channel();
    let log = FlowLog::with_sink(Box::new(Stalled(Arc::new(Mutex::new(rx)))), 100);
    let t0 = Instant::now();
    for _ in 0..100 {
        log.begin("tcp", "connect").refuse("x");
    }
    assert!(
        t0.elapsed() < Duration::from_millis(500),
        "finishing flows waited for the disk: {:?}",
        t0.elapsed()
    );
    assert_eq!(log.since(0).len(), 100);
    for _ in 0..100 {
        release.send(()).unwrap();
    }
    log.flush();
    assert_eq!(log.errors(), 0);
}

#[tokio::test]
async fn flows_cursor_does_not_lose_a_long_flow() {
    let st = start(Opts::default()).await;
    let (mut long, head) = http_connect(st.connect, "93.184.216.34:443").await;
    assert!(head.starts_with("HTTP/1.1 200"));
    long.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    long.read_exact(&mut b).await.unwrap();
    let (short, _) = http_connect(st.connect, "93.184.216.34:443").await;
    drop(short);
    wait_lines(&st.log_path, 1, Duration::from_secs(2)).await;

    let (_, body) = control(st.control, "GET", "/flows?since=0").await;
    let first: Vec<Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(first.len(), 1);
    let cursor = first[0]["seq"].as_u64().unwrap();
    let short_id = first[0]["id"].as_u64().unwrap();

    drop(long);
    wait_lines(&st.log_path, 2, Duration::from_secs(2)).await;
    let (_, body) = control(st.control, "GET", &format!("/flows?since={cursor}")).await;
    let next: Vec<Value> = body
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        next.len(),
        1,
        "the long flow must follow the cursor: {body}"
    );
    assert!(next[0]["id"].as_u64().unwrap() < short_id);
    assert!(next[0]["seq"].as_u64().unwrap() > cursor);
}

#[tokio::test]
async fn flowlog_errors_are_visible_in_state() {
    use airlock_exit::state::Exit;
    use airlock_exit::testing::FakeFactory;
    let log = FlowLog::with_sink(Box::new(Failing), 100);
    let exit = Exit::new(Arc::new(FakeFactory::new(true)));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(airlock_exit::control::serve_tcp(l, exit, log.clone()));
    let (_, body) = control(addr, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["flowlog_errors"], 0);
    log.begin("tcp", "connect").refuse("x");
    tokio::task::spawn_blocking({
        let log = log.clone();
        move || log.flush()
    })
    .await
    .unwrap();
    let (_, body) = control(addr, "GET", "/state").await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["flowlog_errors"], 1, "{v}");
}
