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
//! - Refusals that cost the box nothing (decided before any dial through the
//!   tunnel, [`CHEAP_REFUSALS`]), and DNS answers from the cache or negative
//!   ones ([`AGGREGATED_ANSWERS`]), are aggregated per destination: the key
//!   is `(proto, via, verdict, reason, identity, host, ip, port)`. The first line of a
//!   key in a one-second window is written individually; repeats of it are
//!   counted and written as one summary line for that key (its destination,
//!   `"count": N`). At most [`MAX_KEYS`] distinct keys per
//!   `(proto, via, verdict, reason, identity)` get individual lines per window; the
//!   rest go to one overflow summary line with `host`/`ip` null, `port` 0,
//!   `"count"`, `"distinct"` and `"distinct_capped"` (`distinct` counts at
//!   most [`MAX_DISTINCT_TRACKED`] destinations; `true` means it hit that
//!   cap and is a lower bound). A flow marked with [`Flow::mark_dialed`]
//!   (a dial through the tunnel or an upstream exchange started) is never
//!   aggregated. Totals not written individually are in
//!   [`FlowLog::suppressed`] (`suppressed` in `/state`).
//! - The file is capped at `max_bytes`, counted when a line is queued. At
//!   `max_bytes - headroom` the log is *full* ([`FlowLog::is_full`],
//!   `flowlog_full` in `/state`; also computed when an existing file is
//!   opened): the listeners refuse new box connections and DNS queries, and
//!   only flows that were already open when it became full are still
//!   written, into the headroom. Lines of flows begun after that (their
//!   refusals included) stay in the ring and are counted in
//!   [`FlowLog::dropped`]. Nothing is rotated or overwritten.
//! - A line that cannot be written (write error, full writer queue) sets
//!   [`FlowLog::is_failed`] (`flowlog_failed` in `/state`): the listeners
//!   refuse everything with `flowlog_failed` and open relays are cut
//!   ([`FlowLog::failed_signal`]), because nothing could be logged.
//!
//! File writes happen on a dedicated thread fed by a bounded channel: a slow
//! or stalled disk never blocks a connection. Failed writes are counted in
//! [`FlowLog::errors`] (`flowlog_errors`); the ring still has the lines.
//! `GET /flows` reads from the file when the cursor is older than the ring.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

/// Default cap for the flow-log file (`AIRLOCK_FLOWLOG_MAX_BYTES`): 64 MiB.
pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;

/// Default room below the cap kept for the end-lines of flows already open
/// when the log becomes full (`AIRLOCK_FLOWLOG_HEADROOM_BYTES`): 4 MiB.
pub const DEFAULT_HEADROOM: u64 = 4 * 1024 * 1024;

/// Distinct destinations per `(proto, via, verdict, reason)` and window that
/// get an individual line; the rest share one overflow summary line.
pub const MAX_KEYS: usize = 64;

/// At most this many overflowing destinations are remembered per window to
/// count `distinct`; beyond it `distinct` stays at this number and the line
/// says `"distinct_capped": true` (`count` stays exact). Bounds the memory a
/// flood of distinct destinations can take.
pub const MAX_DISTINCT_TRACKED: usize = 4096;

/// DNS answers (verdict `tunnelled`) that are aggregated like cheap
/// refusals: from the cache, or negative.
pub const AGGREGATED_ANSWERS: &[&str] = &["cache", "nxdomain", "no_a_record", "formerr"];

/// Lines waiting for the writer thread before new ones are dropped (and
/// counted as errors).
const QUEUE: usize = 65_536;

/// Refusals decided without a dial through the tunnel: a box can produce
/// them as fast as it can send packets, so they are aggregated per
/// destination (see the module doc). Refusals after a dial or an upstream
/// exchange (`connect_timeout`, `connect_failed`, `resolve_failed`,
/// `upstream_failed`, `client_gone`, and `tunnel_failed`/`tunnel_stopped`
/// on a flow marked [`Flow::mark_dialed`]) are always written individually.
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
    "flowlog_failed",
    "bad_identity",
    "identity_cap",
    "identity_required",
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
    /// The identity (SOCKS5 username, CONNECT `Proxy-Authorization` user)
    /// whose own tunnel carried or refused the flow; absent for the default
    /// tunnel (every flow from the transparent listener and the DNS
    /// listener, and every request without an identity).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    /// Only on a summary line: how many flows it stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub count: Option<u64>,
    /// Only on an overflow summary line: how many distinct destinations
    /// its `count` covers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<u64>,
    /// Only on an overflow summary line: true when more than
    /// [`MAX_DISTINCT_TRACKED`] destinations overflowed, so `distinct` is a
    /// lower bound (`distinct` = the cap).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct_capped: Option<bool>,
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

/// `(proto, via, verdict, reason)`: the group a budget of [`MAX_KEYS`]
/// applies to.
type Group = (String, String, String, String, Option<String>);
/// `(host, ip, port)`: one destination within a group.
type Dest = (Option<String>, Option<String>, u16);

/// One destination's repeats within a window.
#[derive(Default)]
struct Repeats {
    extra: u64,
    bytes_up: u64,
    bytes_down: u64,
}

/// One aggregation window for one group.
struct Window {
    started: Instant,
    keys: HashMap<Dest, Repeats>,
    over_count: u64,
    over_bytes_up: u64,
    over_bytes_down: u64,
    /// Hashes of the destinations that overflowed (their number is
    /// `distinct`), at most [`MAX_DISTINCT_TRACKED`].
    over_distinct: HashSet<u64>,
    /// A destination was not remembered because the set was full.
    over_capped: bool,
}

impl Window {
    fn new() -> Self {
        Window {
            started: Instant::now(),
            keys: HashMap::new(),
            over_count: 0,
            over_bytes_up: 0,
            over_bytes_down: 0,
            over_distinct: HashSet::new(),
            over_capped: false,
        }
    }
}

pub struct FlowLog {
    next_id: AtomicU64,
    errors: Arc<AtomicU64>,
    dropped: AtomicU64,
    full: AtomicBool,
    /// Set by a failed write (writer thread) or a full writer queue.
    failed: Arc<AtomicBool>,
    failed_token: CancellationToken,
    path: Option<PathBuf>,
    /// The ring, the next `seq`, the byte count and the writer queue: `seq`
    /// order, ring order and file order are the same because all of them
    /// change under this lock.
    ring: Mutex<Ring>,
    ring_cap: usize,
    windows: Mutex<HashMap<Group, Window>>,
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
    /// Full at `max_bytes - headroom`.
    headroom: u64,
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
    /// [`DEFAULT_MAX_BYTES`] with [`DEFAULT_HEADROOM`]. `None` keeps the ring
    /// only.
    pub fn open(path: Option<&Path>, ring_cap: usize) -> io::Result<Arc<Self>> {
        Self::open_with(path, ring_cap, DEFAULT_MAX_BYTES, DEFAULT_HEADROOM)
    }

    /// Like [`FlowLog::open`] with a file cap of `max_bytes`, full (refusing
    /// new work) at `max_bytes - headroom`.
    pub fn open_with(
        path: Option<&Path>,
        ring_cap: usize,
        max_bytes: u64,
        headroom: u64,
    ) -> io::Result<Arc<Self>> {
        let Some(path) = path else {
            return Ok(Self::build(None, None, ring_cap, max_bytes, headroom, None));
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
            headroom,
            Some(r),
        ))
    }

    /// A flow log writing to `sink` (tests use this to simulate a failing or
    /// stalled disk). No cap.
    pub fn with_sink(sink: Box<dyn Sink>, ring_cap: usize) -> Arc<Self> {
        Self::build(Some(sink), None, ring_cap, u64::MAX, 0, None)
    }

    fn build(
        sink: Option<Box<dyn Sink>>,
        path: Option<PathBuf>,
        ring_cap: usize,
        max_bytes: u64,
        headroom: u64,
        resume: Option<Resume>,
    ) -> Arc<Self> {
        let errors = Arc::new(AtomicU64::new(0));
        let failed = Arc::new(AtomicBool::new(false));
        let failed_token = CancellationToken::new();
        let writer = sink.map(|mut sink| {
            let (tx, rx) = mpsc::sync_channel::<Msg>(QUEUE);
            let errors = errors.clone();
            let failed = failed.clone();
            let token = failed_token.clone();
            std::thread::Builder::new()
                .name("airlock-flowlog".into())
                .spawn(move || {
                    for msg in rx {
                        match msg {
                            Msg::Line(line) => {
                                if let Err(e) = sink.write_line(&line) {
                                    errors.fetch_add(1, Ordering::Relaxed);
                                    if !failed.swap(true, Ordering::SeqCst) {
                                        tracing::error!(error = %e, "flow log write failed: refusing all box traffic and cutting open relays (flowlog_failed)");
                                    }
                                    token.cancel();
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
        let max_bytes = max_bytes.max(1);
        let full_at = max_bytes.saturating_sub(headroom);
        let full = writer.is_some() && bytes >= full_at;
        if full {
            tracing::error!(
                bytes,
                max_bytes,
                headroom,
                path = ?path,
                "flow log already full when opened: new box connections and DNS queries are refused (flowlog_full) until the file is moved away and airlock-exit restarted"
            );
        }
        let log = Arc::new(FlowLog {
            next_id: AtomicU64::new(max_id + 1),
            errors,
            dropped: AtomicU64::new(0),
            full: AtomicBool::new(full),
            failed,
            failed_token,
            path,
            ring: Mutex::new(Ring {
                next_seq: max_seq + 1,
                recs: VecDeque::with_capacity(ring_cap.min(4096)),
                writer,
                bytes,
                max_bytes,
                headroom,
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
            admitted: !self.is_full(),
            dialed: false,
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
                identity: None,
                count: None,
                distinct: None,
                distinct_capped: None,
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

    /// True once the file reached `max_bytes - headroom` (or was opened
    /// there): new work is refused, and only flows already open are still
    /// written.
    pub fn is_full(&self) -> bool {
        self.full.load(Ordering::Relaxed)
    }

    /// True once a line could not be written (write error or full writer
    /// queue): every box connection and DNS query is refused and open
    /// relays are cut.
    pub fn is_failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    /// Cancelled when the log fails ([`FlowLog::is_failed`]); relays select
    /// on it.
    pub fn failed_signal(&self) -> CancellationToken {
        self.failed_token.clone()
    }

    fn set_failed(&self, why: &str) {
        if !self.failed.swap(true, Ordering::SeqCst) {
            tracing::error!(
                why,
                "flow log failed: refusing all box traffic and cutting open relays (flowlog_failed)"
            );
        }
        self.failed_token.cancel();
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

    /// Writes the summary lines of every window that has ended (all of them
    /// with `all`).
    pub fn flush_windows(&self, all: bool) {
        let ended: Vec<(Group, Window)> = {
            let mut w = lock(&self.windows);
            let keys: Vec<Group> = w
                .iter()
                .filter(|(_, v)| all || v.started.elapsed() >= WINDOW)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| w.remove(&k).map(|v| (k, v)))
                .collect()
        };
        for (group, win) in ended {
            self.summarise(&group, win);
        }
    }

    /// The summary lines of one ended window: one per destination that
    /// repeated, then the overflow line.
    fn summarise(&self, group: &Group, win: Window) {
        let mut dests: Vec<(Dest, Repeats)> =
            win.keys.into_iter().filter(|(_, r)| r.extra > 0).collect();
        dests.sort_by(|a, b| a.0.cmp(&b.0));
        for ((host, ip, port), r) in dests {
            self.summary(
                group,
                (host, ip, port),
                r.extra,
                None,
                (r.bytes_up, r.bytes_down),
            );
        }
        if win.over_count > 0 {
            self.summary(
                group,
                (None, None, 0),
                win.over_count,
                Some((win.over_distinct.len() as u64, win.over_capped)),
                (win.over_bytes_up, win.over_bytes_down),
            );
        }
    }

    fn summary(
        &self,
        (proto, via, verdict, reason, identity): &Group,
        (host, ip, port): Dest,
        count: u64,
        distinct: Option<(u64, bool)>,
        (bytes_up, bytes_down): (u64, u64),
    ) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let admitted = !self.is_full();
        self.write_line(
            FlowRecord {
                t: iso8601_now(),
                id,
                seq: 0,
                proto: proto.clone(),
                via: via.clone(),
                host,
                ip,
                port,
                verdict: verdict.clone(),
                reason: Some(reason.clone()),
                bytes_up,
                bytes_down,
                ms_connect: None,
                ms_total: None,
                identity: identity.clone(),
                count: Some(count),
                distinct: distinct.map(|d| d.0),
                distinct_capped: distinct.map(|d| d.1),
            },
            admitted,
        );
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Ring> {
        lock(&self.ring)
    }

    /// Whether a finished flow is aggregated (see the module doc).
    fn aggregated(rec: &FlowRecord, dialed: bool) -> bool {
        if dialed {
            return false;
        }
        let Some(reason) = rec.reason.as_deref() else {
            return false;
        };
        match rec.verdict.as_str() {
            "refused" => CHEAP_REFUSALS.contains(&reason),
            "tunnelled" => rec.proto == "dns" && AGGREGATED_ANSWERS.contains(&reason),
            _ => false,
        }
    }

    /// A finished flow: aggregated, or written.
    fn write(&self, rec: FlowRecord, admitted: bool, dialed: bool) {
        if Self::aggregated(&rec, dialed) {
            let group: Group = (
                rec.proto.clone(),
                rec.via.clone(),
                rec.verdict.clone(),
                rec.reason.clone().unwrap_or_default(),
                rec.identity.clone(),
            );
            let dest: Dest = (rec.host.clone(), rec.ip.clone(), rec.port);
            let mut ended = None;
            let individual = {
                let mut w = lock(&self.windows);
                let win = w.entry(group.clone()).or_insert_with(Window::new);
                if win.started.elapsed() >= WINDOW {
                    // The timer has not summarised this window yet.
                    ended = Some(std::mem::replace(win, Window::new()));
                }
                if let Some(r) = win.keys.get_mut(&dest) {
                    r.extra += 1;
                    r.bytes_up += rec.bytes_up;
                    r.bytes_down += rec.bytes_down;
                    false
                } else if win.keys.len() < MAX_KEYS {
                    win.keys.insert(dest.clone(), Repeats::default());
                    true
                } else {
                    let mut h = DefaultHasher::new();
                    dest.hash(&mut h);
                    let h = h.finish();
                    if win.over_distinct.len() < MAX_DISTINCT_TRACKED {
                        win.over_distinct.insert(h);
                    } else if !win.over_distinct.contains(&h) {
                        win.over_capped = true;
                    }
                    win.over_count += 1;
                    win.over_bytes_up += rec.bytes_up;
                    win.over_bytes_down += rec.bytes_down;
                    false
                }
            };
            if let Some(old) = ended {
                self.summarise(&group, old);
            }
            if !individual {
                *lock(&self.suppressed).entry(group.3).or_default() += 1;
                return;
            }
        }
        self.write_line(rec, admitted);
    }

    /// Writes one line to the ring, and to the file unless the log is full
    /// and the line is not `admitted` (a flow begun before the log became
    /// full), or the line would pass the cap.
    fn write_line(&self, mut rec: FlowRecord, admitted: bool) {
        let mut ring = self.lock();
        rec.seq = ring.next_seq;
        ring.next_seq += 1;
        if ring.writer.is_some() {
            let mut line = serde_json::to_vec(&rec).unwrap_or_default();
            line.push(b'\n');
            let n = line.len() as u64;
            if self.full.load(Ordering::Relaxed) && !admitted {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            } else if ring.bytes.saturating_add(n) > ring.max_bytes {
                self.mark_full(&ring);
                self.dropped.fetch_add(1, Ordering::Relaxed);
            } else if let Some(w) = &ring.writer {
                match w.try_send(Msg::Line(line)) {
                    Ok(()) => {
                        ring.bytes += n;
                        if ring.bytes >= ring.max_bytes.saturating_sub(ring.headroom) {
                            self.mark_full(&ring);
                        }
                    }
                    Err(TrySendError::Full(_)) => {
                        self.errors.fetch_add(1, Ordering::Relaxed);
                        self.set_failed("writer queue full");
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        self.errors.fetch_add(1, Ordering::Relaxed);
                        self.set_failed("writer thread gone");
                    }
                }
            }
        }
        if ring.recs.len() >= self.ring_cap {
            ring.recs.pop_front();
        }
        ring.recs.push_back(rec);
    }

    fn mark_full(&self, ring: &Ring) {
        if !self.full.swap(true, Ordering::Relaxed) {
            tracing::error!(
                max_bytes = ring.max_bytes,
                headroom = ring.headroom,
                path = ?self.path,
                "flow log full: new box connections and DNS queries are refused (flowlog_full); flows already open are still written into the headroom; move the file away and restart airlock-exit to resume"
            );
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// A connection being logged.
pub struct Flow {
    log: Arc<FlowLog>,
    started: Instant,
    /// Begun while the log was not full: its line may use the headroom.
    admitted: bool,
    /// A dial through the tunnel (or an upstream exchange) started: never
    /// aggregated.
    dialed: bool,
    rec: Option<FlowRecord>,
}

impl Flow {
    pub fn id(&self) -> u64 {
        self.rec.as_ref().map(|r| r.id).unwrap_or(0)
    }

    pub fn started(&self) -> Instant {
        self.started
    }

    /// A dial through the tunnel (or an upstream exchange) has started: the
    /// line is written individually whatever its reason.
    pub fn mark_dialed(&mut self) {
        self.dialed = true;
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

    /// The identity whose tunnel this flow uses (`None`: the default).
    pub fn set_identity(&mut self, identity: Option<String>) {
        self.rec().identity = identity;
    }

    pub fn identity(&self) -> Option<String> {
        self.rec.as_ref().and_then(|r| r.identity.clone())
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
            self.log.write(rec, self.admitted, self.dialed);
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
