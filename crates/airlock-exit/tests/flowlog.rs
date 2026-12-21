//! Flow log: write-order cursor (`seq`) that continues across restarts, a size
//! cap that keeps the oldest lines, cheap refusals aggregated, write failures
//! counted, file writes that never block a connection, paging from the file.

mod common;

use std::io::{self, Write};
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
fn at_the_cap_the_file_keeps_the_oldest_lines_and_stops() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flows.jsonl");
    let log = FlowLog::open_with(Some(&path), 100, 1000).unwrap();
    for _ in 0..40 {
        log.begin("tcp", "connect").refuse("connect_failed");
    }
    log.flush();
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.len() <= 1000, "file {} B over the cap", text.len());
    let seqs: Vec<u64> = text
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l).unwrap()["seq"]
                .as_u64()
                .unwrap()
        })
        .collect();
    assert_eq!(seqs[0], 1, "the oldest line is kept");
    assert_eq!(seqs, (1..=seqs.len() as u64).collect::<Vec<_>>());
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["flows.jsonl".to_string()], "nothing rotated");
    assert!(log.is_full());
    assert_eq!(log.dropped(), 40 - seqs.len() as u64);
    assert_eq!(log.errors(), 0);
    assert_eq!(log.since(0).len(), 40, "the ring still has every line");
}

#[test]
fn cheap_refusals_are_aggregated_with_a_summary_line() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flows.jsonl");
    let log = FlowLog::open(Some(&path), 100).unwrap();
    for _ in 0..1000 {
        let mut f = log.begin("dns", "dns");
        f.set_bytes(3, 0);
        f.refuse("bad_query");
    }
    // A refusal after a dial is never aggregated.
    for _ in 0..3 {
        log.begin("tcp", "connect").refuse("connect_failed");
    }
    std::thread::sleep(Duration::from_millis(1500));
    log.flush();
    let lines: Vec<Value> = std::fs::read_to_string(&path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let bad: Vec<&Value> = lines
        .iter()
        .filter(|l| l["reason"] == "bad_query")
        .collect();
    assert_eq!(bad.len(), 2, "{bad:?}");
    assert!(
        bad[0].get("count").is_none(),
        "the first is an individual line"
    );
    assert_eq!(bad[1]["count"], 999);
    assert_eq!(bad[1]["bytes_up"], 999 * 3);
    assert_eq!(bad[1]["proto"], "dns");
    assert_eq!(bad[1]["verdict"], "refused");
    assert_eq!(
        lines
            .iter()
            .filter(|l| l["reason"] == "connect_failed")
            .count(),
        3
    );
    assert_eq!(log.suppressed().get("bad_query"), Some(&999));
}

#[test]
fn seq_and_id_continue_after_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flows.jsonl");
    {
        let log = FlowLog::open(Some(&path), 100).unwrap();
        let long = log.begin("tcp", "transparent");
        for _ in 0..3 {
            log.begin("tcp", "connect").refuse("connect_failed");
        }
        long.refuse("connect_failed");
        log.flush();
    }
    // A torn last line (a crash mid-write) does not glue onto the next one.
    std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap()
        .write_all(b"{\"t\":\"torn")
        .unwrap();
    let log = FlowLog::open(Some(&path), 100).unwrap();
    let f = log.begin("tcp", "connect");
    assert_eq!(f.id(), 5, "ids continue after the largest");
    f.refuse("connect_failed");
    log.flush();
    let text = std::fs::read_to_string(&path).unwrap();
    let last: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    assert_eq!(last["seq"], 5);
    assert_eq!(last["id"], 5);
}

#[test]
fn paging_reads_the_file_when_the_ring_has_moved_on() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("flows.jsonl");
    let log = FlowLog::open(Some(&path), 5).unwrap();
    for _ in 0..20 {
        log.begin("tcp", "connect").refuse("connect_failed");
    }
    let all = log.page(0, 100);
    assert_eq!(
        all.iter().map(|r| r.seq).collect::<Vec<_>>(),
        (1..=20).collect::<Vec<_>>()
    );
    let page = log.page(3, 4);
    assert_eq!(
        page.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![4, 5, 6, 7]
    );
    let tail = log.page(18, 100);
    assert_eq!(tail.iter().map(|r| r.seq).collect::<Vec<_>>(), vec![19, 20]);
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
