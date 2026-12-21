//! Flow log: one JSON object per line, written once when a connection ends or
//! is refused, to a file and to an in-memory ring served by `GET /flows`.
//!
//! Each line carries `id` (assigned when the flow starts) and `seq` (assigned
//! when the line is written, strictly increasing in file order). `GET /flows`
//! uses `seq` as its cursor, so a long flow that ends after shorter ones is
//! not skipped. Both continue across restarts: when the file already exists,
//! the next `seq` and `id` follow the largest ones in it.
//!
//! **Noise cannot erase evidence.**
//! - Refusals that cost the box nothing (decided without a dial through the
//!   tunnel, [`CHEAP_REFUSALS`]) are aggregated per `(proto, via, reason)`: at
//!   most one individual line per second, plus one summary line per second
//!   when more occurred (same schema, `host`/`ip` null, `port` 0, `bytes_up`
//!   summed, and `"count": N`, the refusals it stands for). Totals not written
//!   individually are in [`FlowLog::suppressed`] (`suppressed` in `/state`).
//! - The file is capped at `max_bytes`, counted when a line is queued. When
//!   the next line would pass the cap, nothing more is written: the file keeps
//!   the oldest lines, [`FlowLog::is_full`] turns true (`flowlog_full` in
//!   `/state`) and later lines are counted in [`FlowLog::dropped`]
//!   (`flowlog_dropped`). The listeners then refuse new box connections and
//!   DNS queries with `flowlog_full`, so no traffic crosses unlogged. Nothing
//!   is rotated or overwritten.
//!
//! File writes happen on a dedicated thread fed by a bounded channel: a slow
//! or stalled disk never blocks a connection. A line that cannot be written
//! (write error, full channel) is counted in [`FlowLog::errors`]
//! (`flowlog_errors` in `/state`); the ring still has it. `GET /flows` reads
//! from the file when the cursor is older than the ring.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Default cap for the flow-log file (`AIRLOCK_FLOWLOG_MAX_BYTES`): 64 MiB.
pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Lines waiting for the writer thread before new ones are dropped (and
/// counted as errors).
const QUEUE: usize = 65_536;

/// Refusals decided without a dial through the tunnel: a box can produce
/// them as fast as it can send packets, so they are aggregated (at most one
/// individual line per second per `(proto, via, reason)`, plus a summary line
/// with `count`). Refusals after a dial or an upstream exchange
/// (`connect_timeout`, `connect_failed`, `resolve_failed`, `upstream_failed`,
/// `client_gone`, …) are always written individually.
pub const CHEAP_REFUSALS: &[&str] = &[
    "bad_query",
    "too_many_queries",
    "too_many_connections",
    "udp_not_carried",
    "type_not_carried",
    "class_not_carried",
    "opcode_not_supported",
    "bad_request",
    "not_connect",
    "handshake_timeout",
    "socks_cmd_not_supported",
    "no_original_dst",
    "destination_not_public",
    "ipv6_not_carried",
    "tunnel_not_ready",
    "tunnel_failed",
    "tunnel_stopped",
    "flowlog_full",
];

/// The aggregation window.
const WINDOW: Duration = Duration::from_secs(1);

/// One line of `flows.jsonl`. Field order is the schema's order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FlowRecord {
    /// When the connection was accepted (UTC, ISO 8601, milliseconds).
    pub t: String,
    /// Assigned when the flow starts.
    pub id: u64,
    /// Assigned when the line is written: 1, 2, 3… in file order.
    pub seq: u64,
    pub proto: String,
    pub via: String,
    pub host: Option<String>,
    pub ip: Option<String>,
    pub port: u16,
    pub verdict: String,
    pub reason: Option<String>,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub ms_connect: Option<u64>,
    pub ms_total: Option<u64>,
    /// Only on a summary line: how many refusals it stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
}

/// Where flow-log lines go. Runs on the writer thread, never on a connection.
pub trait Sink: Send {
    /// Writes one complete line (with its newline).
    fn write_line(&mut self, line: &[u8]) -> io::Result<()>;
}

/// The flow-log file, appended to.
struct FileSink {
    file: File,
}

impl Sink for FileSink {
    fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        self.file.write_all(line)
    }
}

enum Msg {
    Line(Vec<u8>),
    Flush(mpsc::Sender<()>),
}

/// One aggregation window for one `(proto, via, reason)`.
struct Window {
    started: Instant,
    extra: u64,
    bytes_up: u64,
}

type Key = (String, String, String);

pub struct FlowLog {
    next_id: AtomicU64,
    errors: Arc<AtomicU64>,
    dropped: AtomicU64,
    full: AtomicBool,
    path: Option<PathBuf>,
    /// The ring, the next `seq`, the byte count and the writer queue: `seq`
    /// order, ring order and file order are the same because all of them
    /// change under this lock.
    ring: Mutex<Ring>,
    ring_cap: usize,
    windows: Mutex<HashMap<Key, Window>>,
    suppressed: Mutex<BTreeMap<String, u64>>,
    counters: Mutex<BTreeMap<String, u64>>,
}

struct Ring {
    next_seq: u64,
    recs: VecDeque<FlowRecord>,
    writer: Option<SyncSender<Msg>>,
    /// Bytes in the file plus bytes queued for it.
    bytes: u64,
    max_bytes: u64,
}

/// What an existing file says about where to continue.
struct Resume {
    max_id: u64,
    max_seq: u64,
    bytes: u64,
}

/// Reads every line of an existing log for the largest `id` and `seq`, and
/// ends a torn last line with a newline so the next line stays whole.
fn resume(path: &Path) -> io::Result<Resume> {
    #[derive(Deserialize)]
    struct IdSeq {
        id: u64,
        seq: u64,
    }
    let mut file = match OpenOptions::new().read(true).append(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Resume {
                max_id: 0,
                max_seq: 0,
                bytes: 0,
            });
        }
        Err(e) => return Err(e),
    };
    let mut bytes = file.metadata()?.len();
    if bytes > 0 {
        let mut last = [0u8; 1];
        file.seek(SeekFrom::End(-1))?;
        file.read_exact(&mut last)?;
        if last[0] != b'\n' {
            file.write_all(b"\n")?;
            bytes += 1;
        }
        file.seek(SeekFrom::Start(0))?;
    }
    let (mut max_id, mut max_seq) = (0, 0);
    for line in BufReader::new(&file).lines() {
        let line = line?;
        if let Ok(r) = serde_json::from_str::<IdSeq>(&line) {
            max_id = max_id.max(r.id);
            max_seq = max_seq.max(r.seq);
        }
    }
    Ok(Resume {
        max_id,
        max_seq,
        bytes,
    })
}

impl FlowLog {
    /// Opens (appends to) `path`, creating its directory, capped at
    /// [`DEFAULT_MAX_BYTES`]. `None` keeps the ring only.
    pub fn open(path: Option<&Path>, ring_cap: usize) -> io::Result<Arc<Self>> {
        Self::open_with(path, ring_cap, DEFAULT_MAX_BYTES)
    }

    /// Like [`FlowLog::open`] with a file cap of `max_bytes`.
    pub fn open_with(
        path: Option<&Path>,
        ring_cap: usize,
        max_bytes: u64,
    ) -> io::Result<Arc<Self>> {
        let Some(path) = path else {
            return Ok(Self::build(None, None, ring_cap, max_bytes, None));
        };
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let r = resume(path)?;
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self::build(
            Some(Box::new(FileSink { file })),
            Some(path.to_path_buf()),
            ring_cap,
            max_bytes,
            Some(r),
        ))
    }

    /// A flow log writing to `sink` (tests use this to simulate a failing or
    /// stalled disk). No cap.
    pub fn with_sink(sink: Box<dyn Sink>, ring_cap: usize) -> Arc<Self> {
        Self::build(Some(sink), None, ring_cap, u64::MAX, None)
    }

    fn build(
        sink: Option<Box<dyn Sink>>,
        path: Option<PathBuf>,
        ring_cap: usize,
        max_bytes: u64,
        resume: Option<Resume>,
    ) -> Arc<Self> {
        let errors = Arc::new(AtomicU64::new(0));
        let writer = sink.map(|mut sink| {
            let (tx, rx) = mpsc::sync_channel::<Msg>(QUEUE);
            let errors = errors.clone();
            std::thread::Builder::new()
                .name("airlock-flowlog".into())
                .spawn(move || {
                    for msg in rx {
                        match msg {
                            Msg::Line(line) => {
                                if let Err(e) = sink.write_line(&line) {
                                    errors.fetch_add(1, Ordering::Relaxed);
                                    tracing::error!(error = %e, "flow log write failed");
                                }
                            }
                            Msg::Flush(done) => {
                                let _ = done.send(());
                            }
                        }
                    }
                })
                .expect("flow log writer thread");
            tx
        });
        let (max_id, max_seq, bytes) = resume
            .map(|r| (r.max_id, r.max_seq, r.bytes))
            .unwrap_or((0, 0, 0));
        if max_seq > 0 {
            tracing::info!(
                next_seq = max_seq + 1,
                next_id = max_id + 1,
                "flow log continues an existing file"
            );
        }
        let log = Arc::new(FlowLog {
            next_id: AtomicU64::new(max_id + 1),
            errors,
            dropped: AtomicU64::new(0),
            full: AtomicBool::new(false),
            path,
            ring: Mutex::new(Ring {
                next_seq: max_seq + 1,
                recs: VecDeque::with_capacity(ring_cap.min(4096)),
                writer,
                bytes,
                max_bytes: max_bytes.max(1),
            }),
            ring_cap: ring_cap.max(1),
            windows: Mutex::new(HashMap::new()),
            suppressed: Mutex::new(BTreeMap::new()),
            counters: Mutex::new(BTreeMap::new()),
        });
        // Summary lines are written on a timer, not when the next refusal
        // arrives, so a burst that stops is still summarised.
        let weak: Weak<FlowLog> = Arc::downgrade(&log);
        let _ = std::thread::Builder::new()
            .name("airlock-flowlog-summary".into())
            .spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_millis(200));
                    match weak.upgrade() {
                        Some(log) => log.flush_windows(false),
                        None => return,
                    }
                }
            });
        log
    }

    /// Starts a flow. The returned [`Flow`] writes exactly one line: through
    /// `refuse`/`tunnelled`/`answered`, or, if dropped unfinished, as refused
    /// `aborted` (unless [`Flow::discard`]ed).
    pub fn begin(self: &Arc<Self>, proto: &'static str, via: &'static str) -> Flow {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        Flow {
            log: self.clone(),
            started: Instant::now(),
            rec: Some(FlowRecord {
                t: iso8601_now(),
                id,
                seq: 0,
                proto: proto.into(),
                via: via.into(),
                host: None,
                ip: None,
                port: 0,
                verdict: String::new(),
                reason: None,
                bytes_up: 0,
                bytes_down: 0,
                ms_connect: None,
                ms_total: None,
                count: None,
            }),
        }
    }

    /// Records in the ring with `seq > since`, in write order.
    pub fn since(&self, since: u64) -> Vec<FlowRecord> {
        let ring = self.lock();
        ring.recs
            .iter()
            .filter(|r| r.seq > since)
            .cloned()
            .collect()
    }

    /// Up to `limit` records with `seq > since`, in write order: from the
    /// ring when it reaches back far enough, else from the file (then the
    /// ring for anything the file does not have). Blocks while it waits for
    /// the writer and reads the file: call it from a blocking context.
    pub fn page(&self, since: u64, limit: usize) -> Vec<FlowRecord> {
        let limit = limit.max(1);
        let covered = {
            let ring = self.lock();
            match ring.recs.front() {
                Some(first) => first.seq <= since + 1,
                None => ring.next_seq <= since + 1,
            }
        };
        let mut out = Vec::new();
        if !covered && let Some(path) = &self.path {
            self.flush();
            if let Ok(f) = File::open(path) {
                for line in BufReader::new(f).lines() {
                    let Ok(line) = line else { break };
                    let Ok(rec) = serde_json::from_str::<FlowRecord>(&line) else {
                        continue;
                    };
                    if rec.seq > since {
                        out.push(rec);
                        if out.len() >= limit {
                            return out;
                        }
                    }
                }
            }
        }
        let after = out.last().map_or(since, |r| r.seq);
        let ring = self.lock();
        for r in ring.recs.iter().filter(|r| r.seq > after) {
            if out.len() >= limit {
                break;
            }
            out.push(r.clone());
        }
        out
    }

    /// Lines that could not be written to the file.
    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
    }

    /// True once the file reached its cap; nothing more is written to it.
    pub fn is_full(&self) -> bool {
        self.full.load(Ordering::Relaxed)
    }

    /// Lines not written to the file because it was full.
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Cheap refusals that were not written individually, by reason (each is
    /// counted in a summary line's `count`).
    pub fn suppressed(&self) -> BTreeMap<String, u64> {
        lock(&self.suppressed).clone()
    }

    /// Adds one to a named counter (events that write no line, such as an
    /// AAAA query answered empty).
    pub fn bump(&self, name: &str) {
        *lock(&self.counters).entry(name.to_string()).or_default() += 1;
    }

    /// A named counter's value.
    pub fn counter(&self, name: &str) -> u64 {
        lock(&self.counters).get(name).copied().unwrap_or(0)
    }

    /// Blocks until every line written so far has reached the sink. Call it
    /// from a blocking context (it waits for the writer thread).
    pub fn flush(&self) {
        let (tx, rx) = mpsc::channel();
        let sent = {
            let ring = self.lock();
            match &ring.writer {
                Some(w) => w.send(Msg::Flush(tx)).is_ok(),
                None => false,
            }
        };
        if sent {
            let _ = rx.recv();
        }
    }

    /// Writes the summary line of every window that has ended (all of them
    /// with `all`).
    pub fn flush_windows(&self, all: bool) {
        let ended: Vec<(Key, Window)> = {
            let mut w = lock(&self.windows);
            let keys: Vec<Key> = w
                .iter()
                .filter(|(_, v)| all || v.started.elapsed() >= WINDOW)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| w.remove(&k).map(|v| (k, v)))
                .collect()
        };
        for ((proto, via, reason), win) in ended {
            if win.extra > 0 {
                self.summary(proto, via, reason, win.extra, win.bytes_up);
            }
        }
    }

    fn summary(&self, proto: String, via: String, reason: String, count: u64, bytes_up: u64) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.write_line(FlowRecord {
            t: iso8601_now(),
            id,
            seq: 0,
            proto,
            via,
            host: None,
            ip: None,
            port: 0,
            verdict: "refused".into(),
            reason: Some(reason),
            bytes_up,
            bytes_down: 0,
            ms_connect: None,
            ms_total: None,
            count: Some(count),
        });
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ring> {
        lock(&self.ring)
    }

    /// A finished flow: aggregated if it is a cheap refusal, else written.
    fn write(&self, rec: FlowRecord) {
        let cheap = rec.verdict == "refused"
            && rec
                .reason
                .as_deref()
                .is_some_and(|r| CHEAP_REFUSALS.contains(&r));
        if cheap {
            let key = (
                rec.proto.clone(),
                rec.via.clone(),
                rec.reason.clone().unwrap_or_default(),
            );
            let mut ended = None;
            let fresh = Window {
                started: Instant::now(),
                extra: 0,
                bytes_up: 0,
            };
            let suppress = {
                let mut w = lock(&self.windows);
                match w.get_mut(&key) {
                    Some(win) if win.started.elapsed() < WINDOW => {
                        win.extra += 1;
                        win.bytes_up += rec.bytes_up;
                        true
                    }
                    Some(win) => {
                        // The timer has not summarised this window yet.
                        ended = Some((win.extra, win.bytes_up));
                        *win = fresh;
                        false
                    }
                    None => {
                        w.insert(key.clone(), fresh);
                        false
                    }
                }
            };
            if suppress {
                *lock(&self.suppressed).entry(key.2).or_default() += 1;
                return;
            }
            if let Some((extra, bytes)) = ended
                && extra > 0
            {
                self.summary(key.0, key.1, key.2, extra, bytes);
            }
        }
        self.write_line(rec);
    }

    fn write_line(&self, mut rec: FlowRecord) {
        let mut ring = self.lock();
        rec.seq = ring.next_seq;
        ring.next_seq += 1;
        if ring.writer.is_some() {
            let mut line = serde_json::to_vec(&rec).unwrap_or_default();
            line.push(b'\n');
            let n = line.len() as u64;
            if self.full.load(Ordering::Relaxed) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            } else if ring.bytes.saturating_add(n) > ring.max_bytes {
                self.full.store(true, Ordering::Relaxed);
                self.dropped.fetch_add(1, Ordering::Relaxed);
                tracing::error!(
                    max_bytes = ring.max_bytes,
                    path = ?self.path,
                    "flow log full: nothing more is written; new box connections and DNS queries are refused (flowlog_full) until the file is moved away and airlock-exit restarted"
                );
            } else if let Some(w) = &ring.writer {
                match w.try_send(Msg::Line(line)) {
                    Ok(()) => ring.bytes += n,
                    Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                        self.errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        if ring.recs.len() >= self.ring_cap {
            ring.recs.pop_front();
        }
        ring.recs.push_back(rec);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A connection being logged.
pub struct Flow {
    log: Arc<FlowLog>,
    started: Instant,
    rec: Option<FlowRecord>,
}

impl Flow {
    pub fn id(&self) -> u64 {
        self.rec.as_ref().map(|r| r.id).unwrap_or(0)
    }

    pub fn started(&self) -> Instant {
        self.started
    }

    fn rec(&mut self) -> &mut FlowRecord {
        self.rec.as_mut().expect("flow already finished")
    }

    pub fn set_host(&mut self, host: Option<String>) {
        self.rec().host = host;
    }

    pub fn set_ip(&mut self, ip: Option<String>) {
        self.rec().ip = ip;
    }

    pub fn set_port(&mut self, port: u16) {
        self.rec().port = port;
    }

    /// Byte counts for a line that is not a relay (a DNS query and its
    /// answer, a refused datagram).
    pub fn set_bytes(&mut self, up: u64, down: u64) {
        let r = self.rec();
        r.bytes_up = up;
        r.bytes_down = down;
    }

    pub fn refuse(mut self, reason: &str) {
        let r = self.rec();
        r.verdict = "refused".into();
        r.reason = Some(reason.into());
        self.finish();
    }

    /// The connection was carried by the tunnel. `reason` is set when the
    /// relay was cut (e.g. `tunnel_failed`).
    pub fn tunnelled(
        mut self,
        reason: Option<&str>,
        ms_connect: u64,
        bytes_up: u64,
        bytes_down: u64,
    ) {
        let r = self.rec();
        r.verdict = "tunnelled".into();
        r.reason = reason.map(str::to_owned);
        r.ms_connect = Some(ms_connect);
        r.bytes_up = bytes_up;
        r.bytes_down = bytes_down;
        self.finish();
    }

    /// A DNS query answered (from the upstream through the tunnel, or from
    /// the cache): `tunnelled`, no connect time of its own (`ms_connect`
    /// null; `ms_total` is the time to answer).
    pub fn answered(mut self, reason: Option<&str>, bytes_up: u64, bytes_down: u64) {
        let r = self.rec();
        r.verdict = "tunnelled".into();
        r.reason = reason.map(str::to_owned);
        r.bytes_up = bytes_up;
        r.bytes_down = bytes_down;
        self.finish();
    }

    /// Ends the flow without a line (an event that is only counted).
    pub fn discard(mut self) {
        self.rec = None;
    }

    fn finish(&mut self) {
        if let Some(mut rec) = self.rec.take() {
            rec.ms_total = Some(self.started.elapsed().as_millis() as u64);
            self.log.write(rec);
        }
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        if let Some(r) = self.rec.as_mut() {
            r.verdict = "refused".into();
            r.reason = Some("aborted".into());
            self.finish();
        }
    }
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub fn iso8601_now() -> String {
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    iso8601(d.as_secs() as i64, d.subsec_millis())
}

/// Formats Unix seconds + milliseconds as ISO 8601 UTC.
pub fn iso8601(secs: i64, millis: u32) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        sod / 3600,
        (sod / 60) % 60,
        sod % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso8601_known_dates() {
        assert_eq!(iso8601(0, 0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso8601(951_782_400, 5), "2000-02-29T00:00:00.005Z");
        assert_eq!(iso8601(1_798_761_599, 999), "2026-12-31T23:59:59.999Z");
    }

    #[test]
    fn dropped_flow_logs_once_as_aborted() {
        let log = FlowLog::open(None, 10).unwrap();
        let mut f = log.begin("tcp", "connect");
        f.set_port(443);
        drop(f);
        let recs = log.since(0);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].reason.as_deref(), Some("aborted"));
    }

    #[test]
    fn a_discarded_flow_writes_nothing() {
        let log = FlowLog::open(None, 10).unwrap();
        log.begin("dns", "dns").discard();
        assert!(log.since(0).is_empty());
    }

    #[test]
    fn ring_is_bounded() {
        let log = FlowLog::open(None, 3).unwrap();
        for _ in 0..5 {
            log.begin("tcp", "connect").refuse("x");
        }
        let ids: Vec<u64> = log.since(0).iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![3, 4, 5]);
    }
}
