//! Control endpoint, bound to loopback or a Unix socket in `exit` (never the
//! inner interface, so nothing in the box can reach it).
//!
//! - `GET /state` → [`crate::state::StateView`] as JSON
//! - `GET /flows[?since=<seq>]` → flow-log lines kept in memory with `seq`
//!   above the cursor, in write order, as JSON lines
//! - `POST /tunnel/stop` → stops the tunnel (open relays end), returns state
//! - `POST /tunnel/start` → starts a build unless one is ready or running, 202

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::flowlog::FlowLog;
use crate::state::Exit;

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
        serde_json::to_string(&view).unwrap_or_default()
    };
    match (method, path) {
        ("GET", "/state") => respond(&mut s, "200 OK", JSON, &state_json(&exit)).await,
        ("GET", "/flows") => {
            let since = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("since="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let mut body = String::new();
            for rec in log.since(since) {
                body.push_str(&serde_json::to_string(&rec).unwrap_or_default());
                body.push('\n');
            }
            respond(&mut s, "200 OK", "application/x-ndjson", &body).await
        }
        ("POST", "/tunnel/stop") => {
            exit.stop().await;
            respond(&mut s, "200 OK", JSON, &state_json(&exit)).await
        }
        ("POST", "/tunnel/start") => {
            exit.start();
            respond(&mut s, "202 Accepted", JSON, &state_json(&exit)).await
        }
        (_, "/state" | "/flows" | "/tunnel/stop" | "/tunnel/start") => {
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
