//! Flow log: one JSON object per line, written once when a connection ends or
//! is refused, to a file and to an in-memory ring served by `GET /flows`.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// One line of `flows.jsonl`. Field order is the schema's order.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct FlowRecord {
    /// When the connection was accepted (UTC, ISO 8601, milliseconds).
    pub t: String,
    pub id: u64,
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

pub struct FlowLog {
    next_id: AtomicU64,
    file: Mutex<Option<File>>,
    ring: Mutex<VecDeque<FlowRecord>>,
    ring_cap: usize,
}

impl FlowLog {
    /// Opens (appends to) `path`, creating its directory. `None` keeps the
    /// ring only.
    pub fn open(path: Option<&Path>, ring_cap: usize) -> io::Result<Arc<Self>> {
        let file = match path {
            Some(p) => {
                if let Some(dir) = p.parent().filter(|d| !d.as_os_str().is_empty()) {
                    std::fs::create_dir_all(dir)?;
                }
                Some(OpenOptions::new().create(true).append(true).open(p)?)
            }
            None => None,
        };
        Ok(Arc::new(FlowLog {
            next_id: AtomicU64::new(1),
            file: Mutex::new(file),
            ring: Mutex::new(VecDeque::with_capacity(ring_cap.min(4096))),
            ring_cap: ring_cap.max(1),
        }))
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

    /// Records in the ring with `id > since`, oldest first.
    pub fn since(&self, since: u64) -> Vec<FlowRecord> {
        let ring = self.ring.lock().unwrap_or_else(|p| p.into_inner());
        ring.iter().filter(|r| r.id > since).cloned().collect()
    }

    fn write(&self, rec: FlowRecord) {
        let mut line = serde_json::to_string(&rec).unwrap_or_default();
        line.push('\n');
        {
            let mut file = self.file.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(f) = file.as_mut()
                && let Err(e) = f.write_all(line.as_bytes())
            {
                tracing::error!(error = %e, "flow log write failed");
            }
        }
        let mut ring = self.ring.lock().unwrap_or_else(|p| p.into_inner());
        if ring.len() >= self.ring_cap {
            ring.pop_front();
        }
        ring.push_back(rec);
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
