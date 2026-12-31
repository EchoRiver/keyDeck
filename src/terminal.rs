pub(crate) mod host_trust;
pub(crate) mod identity;
pub(crate) mod services;
use crate::api::{load_server_by_id, AppState};
use crate::audit;
use crate::auth;
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path as AxumPath, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::Response,
    Json,
};
use futures_util::{SinkExt, StreamExt};
pub use identity::handle_askpass;
#[cfg(test)]
mod access_tests;
use portable_pty::{native_pty_system, CommandBuilder, PtySize};
use serde::Deserialize;
use serde_json::json;
use std::io::{Read, Write};
use std::path::PathBuf;
use tokio::sync::mpsc;

#[derive(Deserialize)]
pub struct TerminalWsQuery {
    #[serde(default)]
    pub cols: Option<u16>,
    #[serde(default)]
    pub rows: Option<u16>,
}

#[derive(Deserialize)]
struct ClientMsg {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    cols: Option<u16>,
    #[serde(default)]
    rows: Option<u16>,
}

fn terminal_user(state: &AppState, headers: &HeaderMap) -> Option<auth::AuthUser> {
    let origin = headers.get("origin")?.to_str().ok()?;
    if state.desktop_token.is_some() {
        if !crate::desktop_origins().contains(&origin) {
            return None;
        }
    } else {
        let host = headers.get("host")?.to_str().ok()?;
        if origin != format!("http://{host}") && origin != format!("https://{host}") {
            return None;
        }
    }
    let mut h = headers.clone();
    if let Some(protocols) = headers.get("sec-websocket-protocol") {
        let token = protocols
            .to_str()
            .ok()?
            .split(',')
            .find_map(|p| p.trim().strip_prefix("kd."))?;
        h.insert("authorization", format!("Bearer {token}").parse().ok()?);
    }
    crate::api::require_user(state, &h).ok()
}

pub async fn terminal_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<TerminalWsQuery>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let user = terminal_user(&state, &headers)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, Json(json!({ "error": "未授权" }))))?;

    let server = {
        let conn = state.db.lock().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "无法读取主机配置" })),
            )
        })?;
        load_server_by_id(&conn, &id)?
    };
    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.terminal_ws",
            &server.name,
            "requested",
            json!({ "host": server.host, "port": server.port }),
        );
    }

    let cols = q.cols.unwrap_or(100).clamp(20, 400);
    let rows = q.rows.unwrap_or(30).clamp(8, 200);

    Ok(ws
        .protocols(["keydeck"])
        .on_upgrade(move |mut socket| async move {
            let (tx, reviews) = mpsc::channel(1);
            let (ask_tx, ask_requests) = mpsc::channel(1);
            let login = match identity::Login::for_terminal(&state, &server, tx, ask_tx).await {
                Ok(login) => login,
                Err(message) => {
                    let _ = socket
                        .send(Message::Text(format!(
                            "\r\n\x1b[31m[KeyDeck] {message}\x1b[0m\r\n"
                        )))
                        .await;
                    return;
                }
            };
            let mut cmd = CommandBuilder::new("ssh");
            login.apply_pty(&mut cmd);
            let debug_log = login.debug_log_path();
            handle_pty_socket(socket, cols, rows, cmd, true, Some(reviews), Some(ask_requests), debug_log).await;
        }))
}

#[derive(Deserialize)]
pub struct QuickTarget {
    host: String,
    username: String,
    port: i64,
    cols: Option<u16>,
    rows: Option<u16>,
}

impl QuickTarget {
    fn arguments(&self) -> Result<Vec<String>, String> {
        identity::validate_target(&self.host, &self.username, self.port, None)?;
        Ok(vec![
            "-F".into(),
            "none".into(),
            "-oStrictHostKeyChecking=ask".into(),
            "-oFingerprintHash=sha256".into(),
            "-oUpdateHostKeys=no".into(),
            "-oVerifyHostKeyDNS=no".into(),
            "-oConnectTimeout=8".into(),
            "-oControlPath=none".into(),
            "-p".into(),
            self.port.to_string(),
            "-l".into(),
            self.username.clone(),
            self.host.clone(),
        ])
    }
}

pub async fn quick_terminal_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(target): Query<QuickTarget>,
) -> crate::api::ApiResult<Response> {
    let user = terminal_user(&state, &headers)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, Json(json!({"error":"未授权"}))))?;
    // 临时对话连接同样记录调试日志，用于判断认证是否成功
    let quick_log = tempfile::NamedTempFile::new().ok();
    let quick_log_path = quick_log.as_ref().map(|file| file.path().to_path_buf());
    let mut args = target
        .arguments()
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({"error":e}))))?;
    if let Some(path) = quick_log_path.as_deref().and_then(|p| p.to_str()) {
        args.splice(0..0, ["-v".to_string(), "-E".to_string(), path.to_string()]);
    }
    let mut cmd = CommandBuilder::new("ssh");
    cmd.args(args);
    for key in identity::sensitive_env(&state.config.security.master_key_env) {
        cmd.env_remove(key);
    }
    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.terminal_ws",
            &target.host,
            "requested",
            json!({"port":target.port,"temporary":true}),
        );
    }
    Ok(ws.protocols(["keydeck"]).on_upgrade(move |socket| async move {
        let _quick_log_keepalive = quick_log;
        handle_pty_socket(
            socket,
            target.cols.unwrap_or(100).clamp(20, 400),
            target.rows.unwrap_or(30).clamp(8, 200),
            cmd,
            true,
            None,
            None,
            quick_log_path,
        )
        .await;
    }))
}

pub async fn local_terminal_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<TerminalWsQuery>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let _user = terminal_user(&state, &headers)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, Json(json!({ "error": "未授权" }))))?;
    let cols = q.cols.unwrap_or(100).clamp(20, 400);
    let rows = q.rows.unwrap_or(30).clamp(8, 200);
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = CommandBuilder::new("powershell.exe");
        c.arg("-NoLogo");
        c
    };
    #[cfg(not(target_os = "windows"))]
    let mut cmd = CommandBuilder::new("sh");

    for key in identity::sensitive_env(&state.config.security.master_key_env) {
        cmd.env_remove(key);
    }
    Ok(ws
        .protocols(["keydeck"])
        .on_upgrade(move |socket| handle_pty_socket(socket, cols, rows, cmd, false, None, None, None)))
}

fn monitor_ssh_log(path: PathBuf, tx: mpsc::UnboundedSender<String>) {
    let mut seen = 0usize;
    loop {
        if tx.is_closed() {
            return;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            if bytes.len() > seen {
                let appended = String::from_utf8_lossy(&bytes[seen..]).to_ascii_lowercase();
                seen = bytes.len();
                if appended.contains("permission denied")
                    || appended.contains("too many authentication failures")
                    || appended.contains("no more authentication methods")
                    || appended.contains("authentication failed")
                {
                    let message = host_trust::diagnostic(&String::from_utf8_lossy(&bytes))
                        .unwrap_or("SSH 认证失败，请核对登录账号、密钥、密码和服务器允许的认证方式。");
                    let _ = tx.send(
                        json!({"type":"auth_state","state":"failed","message":message}).to_string(),
                    );
                    return;
                }
                if appended.contains("authentication succeeded")
                    || appended.contains("authenticated to ")
                {
                    let _ = tx.send(
                        json!({"type":"auth_state","state":"authenticated"}).to_string(),
                    );
                    return;
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(120));
    }
}

async fn handle_pty_socket(
    socket: WebSocket,
    cols: u16,
    rows: u16,
    cmd: CommandBuilder,
    ssh: bool,
    reviews: Option<mpsc::Receiver<host_trust::Review>>,
    auth_requests: Option<mpsc::Receiver<identity::AuthPrompt>>,
    debug_log: Option<PathBuf>,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let pty_system = native_pty_system();
    let pair = match pty_system.openpty(PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    }) {
        Ok(p) => p,
        Err(e) => {
            let _ = ws_tx
                .send(Message::Text(format!(
                    "\r\n\x1b[31m[KeyDeck] 无法创建终端 PTY: {e}\x1b[0m\r\n"
                )))
                .await;
            return;
        }
    };

    let mut child = match pair.slave.spawn_command(cmd) {
        Ok(c) => c,
        Err(e) => {
            let _ = ws_tx
                .send(Message::Text(format!(
                    "\r\n\x1b[31m[KeyDeck] 无法启动终端: {e}\x1b[0m\r\n"
                )))
                .await;
            return;
        }
    };
    drop(pair.slave);

    let mut reader = match pair.master.try_clone_reader() {
        Ok(r) => r,
        Err(_) => {
            let _ = child.kill();
            return;
        }
    };
    let mut writer = match pair.master.take_writer() {
        Ok(w) => w,
        Err(_) => {
            let _ = child.kill();
            return;
        }
    };
    let master = pair.master;
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(64);
    let (state_tx, mut state_rx) = mpsc::unbounded_channel::<String>();
    let _state_tx_keepalive = state_tx.clone();
    if let Some(path) = debug_log {
        let tx = state_tx.clone();
        std::thread::spawn(move || monitor_ssh_log(path, tx));
    }
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let mut reviews = reviews.unwrap_or_else(|| mpsc::channel(1).1);
    let mut auth_requests = auth_requests.unwrap_or_else(|| mpsc::channel(1).1);
    let mut pending = None;
    let mut pending_auth: Option<identity::AuthPrompt> = None;
    let mut tail = Vec::new();
    let mut reached_eof = false;
    loop {
        let msg = tokio::select! {
            Some(frame) = state_rx.recv() => {
                if ws_tx.send(Message::Text(frame)).await.is_err() { break; }
                continue;
            }
            Some(review) = reviews.recv() => {
                if pending.is_some() || ws_tx.send(Message::Text(review.message())).await.is_err() { break; }
                pending = Some(review);
                continue;
            }
            Some(prompt) = auth_requests.recv() => {
                if pending_auth.is_some() { continue; }
                if ws_tx.send(Message::Text(prompt.message())).await.is_err() { break; }
                pending_auth = Some(prompt);
                continue;
            }
            next = out_rx.recv() => {
                let Some(chunk) = next else {
                    reached_eof = true;
                    break;
                };
                if ssh {
                    if tail.len() + chunk.len() > 16384 {
                        tail.drain(..8192);
                    }
                    tail.extend_from_slice(&chunk);
                }
                if ws_tx.send(Message::Binary(chunk)).await.is_err() { break; }
                continue;
            }
            next = ws_rx.next() => match next {
                Some(Ok(message)) => message,
                _ => break,
            }
        };
        match msg {
            Message::Text(txt) => {
                if let Ok(parsed) = serde_json::from_str::<ClientMsg>(&txt) {
                    match parsed.kind.as_str() {
                        "host_key_accept" | "host_key_reject" => {
                            if let Some(id) = parsed.data {
                                host_trust::Review::answer(
                                    &mut pending,
                                    &id,
                                    parsed.kind == "host_key_accept",
                                );
                            }
                        }
                        "auth_answer" => {
                            if let Some(value) = parsed.data {
                                if let Some(id) = parsed.id {
                                    identity::AuthPrompt::answer(&mut pending_auth, &id, value);
                                }
                            }
                        }
                        "input" if pending.is_none() && pending_auth.is_none() => {
                            if let Some(d) = parsed.data {
                                if writer.write_all(d.as_bytes()).is_err() {
                                    break;
                                }
                                let _ = writer.flush();
                            }
                        }
                        "resize" => {
                            if let (Some(c), Some(r)) = (parsed.cols, parsed.rows) {
                                let _ = master.resize(PtySize {
                                    rows: r.clamp(8, 200),
                                    cols: c.clamp(20, 400),
                                    pixel_width: 0,
                                    pixel_height: 0,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            Message::Binary(bin) if pending.is_none() && pending_auth.is_none() => {
                if writer.write_all(&bin).is_err() {
                    break;
                }
                let _ = writer.flush();
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    drop(pending);
    drop(writer);
    let ended = tokio::task::spawn_blocking(move || {
        if reached_eof {
            for _ in 0..15 {
                match child.try_wait() {
                    Ok(Some(status)) => return Some(status.exit_code()),
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
                    Err(_) => break,
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        None
    })
    .await
    .unwrap_or(None);
    if ssh && reached_eof {
        if let Some(message) = host_trust::exit_diagnostic(ended, &tail) {
            let frame = json!({"type":"ssh_diagnostic","message":message});
            let _ = ws_tx.send(Message::Text(frame.to_string())).await;
        }
    }
    let _ = ws_tx.close().await;
}
