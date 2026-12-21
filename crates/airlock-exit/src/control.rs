//! Control endpoint, bound to loopback or a Unix socket in `exit` (never the
//! inner interface, so nothing in the box can reach it).
//!
//! - `GET /state` → [`crate::state::StateView`] as JSON
//! - `GET /flows[?since=<seq>][&limit=<n>]` → up to `n` (default 10000)
//!   flow-log lines with `seq` above the cursor, in write order, as JSON
//!   lines; from the ring, or from the file when the cursor is older
//! - `POST /tunnel/stop` → stops the tunnel and every identity tunnel (open
//!   relays end), returns state
//! - `POST /tunnel/start` → starts a build of each of them that is not
//!   ready (a build in progress is replaced), 202
//! - `POST /identity/<label>` → makes identity `label`'s tunnel if it has
//!   none (its build starts; this is the identity's first use), 202 + its
//!   `identities.<label>` view; 403 `bad_identity`, 503 `identity_cap`,
//!   409 `tunnel_stopped` while the exit is stopped (nothing is built)
//! - `POST /identity-required/<ipv4>` → puts that box address in
//!   identity-required mode (counted; see [`crate::identity::BoxModes`]),
//!   200 `{"address":…,"count":n}`; `DELETE /identity-required/<ipv4>`
//!   takes one back; 400 for anything that is not an IPv4 address
//! - `POST /probe` → one probe through the ready tunnel now:
//!   `{"ok":bool,"ms":n,"generation":n,"error":string|null}` (the error
//!   names the failed stage), or 409 when no tunnel is ready

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::flowlog::FlowLog;
use crate::state::Exit;

/// Lines per `GET /flows` response unless `limit` says otherwise.
pub const DEFAULT_PAGE: usize = 10_000;

pub async fn serve_tcp(listener: TcpListener, exit: Arc<Exit>, log: Arc<FlowLog>) {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                tokio::spawn(handle(s, exit.clone(), log.clone()));
            }
            Err(e) => {
                tracing::warn!(error = %e, "control accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

#[cfg(unix)]
pub async fn serve_unix(listener: tokio::net::UnixListener, exit: Arc<Exit>, log: Arc<FlowLog>) {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                tokio::spawn(handle(s, exit.clone(), log.clone()));
            }
            Err(e) => {
                tracing::warn!(error = %e, "control accept failed");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 512];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        if buf.len() > 8192 {
            return None;
        }
        let n = s.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

async fn respond<S: AsyncWrite + Unpin>(s: &mut S, status: &str, ctype: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = s.write_all(head.as_bytes()).await;
    let _ = s.write_all(body.as_bytes()).await;
    let _ = s.shutdown().await;
}

async fn handle<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, exit: Arc<Exit>, log: Arc<FlowLog>) {
    let Ok(Some(head)) = tokio::time::timeout(Duration::from_secs(5), read_head(&mut s)).await
    else {
        return;
    };
    let mut parts = head.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    const JSON: &str = "application/json";

    let state_json = |exit: &Exit| {
        let mut view = exit.snapshot();
        view.flowlog_errors = log.errors();
        view.flowlog_full = log.is_full();
        view.flowlog_failed = log.is_failed();
        view.flowlog_dropped = log.dropped();
        view.suppressed = log.suppressed();
        view.aaaa_empty = log.counter("aaaa_empty");
        serde_json::to_string(&view).unwrap_or_default()
    };
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|kv| kv.strip_prefix(name).and_then(|v| v.strip_prefix('=')))
            .and_then(|v| v.parse::<u64>().ok())
    };
    match (method, path) {
        ("GET", "/state") => respond(&mut s, "200 OK", JSON, &state_json(&exit)).await,
        ("GET", "/flows") => {
            let since = param("since").unwrap_or(0);
            let limit = param("limit").unwrap_or(DEFAULT_PAGE as u64) as usize;
            let l = log.clone();
            let recs = tokio::task::spawn_blocking(move || l.page(since, limit))
                .await
                .unwrap_or_default();
            let mut body = String::new();
            for rec in recs {
                body.push_str(&serde_json::to_string(&rec).unwrap_or_default());
                body.push('\n');
            }
            respond(&mut s, "200 OK", "application/x-ndjson", &body).await
        }
        ("POST", "/probe") => match exit.probe_now().await {
            Some(p) => {
                let body = serde_json::to_string(&p).unwrap_or_default();
                respond(&mut s, "200 OK", JSON, &body).await
            }
            None => respond(&mut s, "409 Conflict", JSON, &state_json(&exit)).await,
        },
        ("POST", p) if p.starts_with("/identity/") => {
            let raw = &p["/identity/".len()..];
            let res = match crate::identity::parse_label(raw.as_bytes()) {
                Ok(Some(label)) => exit.identity(&label).map(|(e, _)| e.view()),
                Ok(None) | Err(_) => Err(crate::identity::BAD_IDENTITY),
            };
            match res {
                Ok(view) => {
                    let body = serde_json::to_string(&view).unwrap_or_default();
                    respond(&mut s, "202 Accepted", JSON, &body).await
                }
                Err(reason) => {
                    let status = match reason {
                        crate::identity::IDENTITY_CAP => "503 Service Unavailable",
                        crate::identity::TUNNEL_STOPPED => "409 Conflict",
                        _ => "403 Forbidden",
                    };
                    let body = serde_json::json!({ "error": reason }).to_string();
                    respond(&mut s, status, JSON, &body).await
                }
            }
        }
        (m @ ("POST" | "DELETE"), p) if p.starts_with("/identity-required/") => {
            match p["/identity-required/".len()..].parse::<std::net::Ipv4Addr>() {
                Ok(addr) => {
                    let modes = exit.box_modes();
                    let count = if m == "POST" {
                        modes.require(addr)
                    } else {
                        modes.release(addr)
                    };
                    tracing::info!(%addr, count, "identity-required mode");
                    let body = serde_json::json!({ "address": addr.to_string(), "count": count })
                        .to_string();
                    respond(&mut s, "200 OK", JSON, &body).await
                }
                Err(_) => {
                    let body = serde_json::json!({ "error": "not an IPv4 address" }).to_string();
                    respond(&mut s, "400 Bad Request", JSON, &body).await
                }
            }
        }
        ("POST", "/tunnel/stop") => {
            exit.stop_all("tunnel_stopped").await;
            respond(&mut s, "200 OK", JSON, &state_json(&exit)).await
        }
        ("POST", "/tunnel/start") => {
            exit.start_all();
            respond(&mut s, "202 Accepted", JSON, &state_json(&exit)).await
        }
        (_, "/state" | "/flows" | "/tunnel/stop" | "/tunnel/start" | "/probe") => {
            respond(
                &mut s,
                "405 Method Not Allowed",
                "text/plain",
                "method not allowed\n",
            )
            .await
        }
        _ => respond(&mut s, "404 Not Found", "text/plain", "not found\n").await,
    }
}

/// True if a process accepts connections on the Unix socket at `path` (a
/// stale socket file left by an earlier container is not in use).
#[cfg(unix)]
pub fn socket_in_use(path: &std::path::Path) -> bool {
    std::os::unix::net::UnixStream::connect(path).is_ok()
}

/// `airlock-exit health`: asks the control socket at `path` for `/state`.
/// `Ok` only when the tunnel is `ready` (a compose healthcheck).
#[cfg(unix)]
pub fn health_check(path: &std::path::Path, timeout: Duration) -> Result<(), String> {
    use std::io::{Read, Write};
    let mut s = std::os::unix::net::UnixStream::connect(path)
        .map_err(|e| format!("control socket {}: {e}", path.display()))?;
    s.set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    s.write_all(b"GET /state HTTP/1.1\r\nHost: exit\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut out = String::new();
    s.read_to_string(&mut out).map_err(|e| e.to_string())?;
    let body = out.split_once("\r\n\r\n").map_or("", |(_, b)| b);
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("bad /state: {e}"))?;
    match v["state"].as_str() {
        Some("ready") => Ok(()),
        other => Err(format!(
            "state {} ({})",
            other.unwrap_or("?"),
            v["error"].as_str().unwrap_or("no error")
        )),
    }
}
