//! Flow log: one JSON object per line, written once when a connection ends or
//! is refused, to a file and to an in-memory ring served by `GET /flows`.
//!
//! Each line carries `id` (assigned when the flow starts) and `seq` (assigned
//! when the line is written, strictly increasing in file order). `GET /flows`
//! uses `seq` as its cursor, so a long flow that ends after shorter ones is
//! not skipped.
//!
//! File writes happen on a dedicated thread fed by a bounded channel: a slow
//! or stalled disk never blocks a connection. A line that cannot be written
//! (write error, failed rotation, full channel) is counted in
//! [`FlowLog::errors`] (`flowlog_errors` in `/state`); the ring still has it.
//! The file is capped at `max_bytes`: when the next line would pass the cap,
//! the file is renamed to `<name>.1` (replacing an older `.1`) and a new one
//! is started.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Default cap for the flow-log file (`AIRLOCK_FLOWLOG_MAX_BYTES`): 64 MiB.
pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Lines waiting for the writer thread before new ones are dropped (and
/// counted as errors).
const QUEUE: usize = 65_536;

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
}

/// Where flow-log lines go. Runs on the writer thread, never on a connection.
pub trait Sink: Send {
    /// Writes one complete line (with its newline).
    fn write_line(&mut self, line: &[u8]) -> io::Result<()>;
}

/// The flow-log file, capped at `max` bytes with one rotated copy.
struct FileSink {
    path: PathBuf,
    file: File,
    size: u64,
    max: u64,
}

impl FileSink {
    fn open(path: &Path, max: u64) -> io::Result<Self> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(FileSink {
            path: path.to_path_buf(),
            file,
            size,
            max: max.max(1),
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        let mut old = self.path.clone().into_os_string();
        old.push(".1");
        std::fs::rename(&self.path, &old)?;
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.size = 0;
        Ok(())
    }
}

impl Sink for FileSink {
    fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        let n = line.len() as u64;
        let rotated = if self.size > 0 && self.size + n > self.max {
            self.rotate()
        } else {
            Ok(())
        };
        // A failed rotation still writes the line to the current file, so no
        // line is lost; the failure is reported (and counted) all the same.
        self.file.write_all(line)?;
        self.size += n;
        rotated
    }
}

enum Msg {
    Line(Vec<u8>),
    Flush(mpsc::Sender<()>),
}

pub struct FlowLog {
    next_id: AtomicU64,
    errors: Arc<AtomicU64>,
    /// The ring, the next `seq`, and the writer queue: `seq` order, ring order
    /// and file order are the same because all three change under this lock.
    ring: Mutex<Ring>,
    ring_cap: usize,
}

struct Ring {
    next_seq: u64,
    recs: VecDeque<FlowRecord>,
    writer: Option<SyncSender<Msg>>,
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
        let sink = match path {
            Some(p) => Some(Box::new(FileSink::open(p, max_bytes)?) as Box<dyn Sink>),
            None => None,
        };
        Ok(Self::build(sink, ring_cap))
    }

    /// A flow log writing to `sink` (tests use this to simulate a failing or
    /// stalled disk).
    pub fn with_sink(sink: Box<dyn Sink>, ring_cap: usize) -> Arc<Self> {
        Self::build(Some(sink), ring_cap)
    }

    fn build(sink: Option<Box<dyn Sink>>, ring_cap: usize) -> Arc<Self> {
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
        Arc::new(FlowLog {
            next_id: AtomicU64::new(1),
            errors,
            ring: Mutex::new(Ring {
                next_seq: 1,
                recs: VecDeque::with_capacity(ring_cap.min(4096)),
                writer,
            }),
            ring_cap: ring_cap.max(1),
        })
    }

    /// Starts a flow. The returned [`Flow`] writes exactly one line: through
    /// `refuse`/`tunnelled`, or, if dropped unfinished, as refused `aborted`.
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

    /// Lines that could not be written to the file.
    pub fn errors(&self) -> u64 {
        self.errors.load(Ordering::Relaxed)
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

    fn lock(&self) -> std::sync::MutexGuard<'_, Ring> {
        self.ring.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn write(&self, mut rec: FlowRecord) {
        let mut ring = self.lock();
        rec.seq = ring.next_seq;
        ring.next_seq += 1;
        if let Some(w) = &ring.writer {
            let mut line = serde_json::to_vec(&rec).unwrap_or_default();
            line.push(b'\n');
            match w.try_send(Msg::Line(line)) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    self.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        if ring.recs.len() >= self.ring_cap {
            ring.recs.pop_front();
        }
        ring.recs.push_back(rec);
    }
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
    fn ring_is_bounded() {
        let log = FlowLog::open(None, 3).unwrap();
        for _ in 0..5 {
            log.begin("tcp", "connect").refuse("x");
        }
        let ids: Vec<u64> = log.since(0).iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![3, 4, 5]);
    }
}
