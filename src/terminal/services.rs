use super::*;
use crate::api::{ApiResult, ServerView};
use anyhow::{anyhow, bail, ensure, Result};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Command,
    time::timeout,
};

mod sftp;

#[derive(Deserialize)]
struct Request {
    host: String,
    username: String,
    port: i64,
    jump: String,
    action: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    size: u64,
    #[serde(default)]
    checkpoint: Option<sftp::Checkpoint>,
    #[serde(default)]
    target: String,
    #[serde(default)]
    overwrite: bool,
    #[serde(default)]
    listen: u16,
    #[serde(default)]
    destination: String,
    #[serde(default)]
    target_port: u16,
    confirmed: bool,
}

impl Request {
    fn check(&self, s: &ServerView) -> Result<()> {
        ensure!(
            self.confirmed
                && self.host == s.host
                && self.username == s.username
                && self.port == s.port
                && self.jump == s.proxy_jump.as_deref().unwrap_or(""),
            "目标已改变，请刷新并重新确认"
        );
        Ok(())
    }

    fn forward(&self) -> Result<(&'static str, String)> {
        ensure!(self.listen > 0, "请填写监听端口");
        let bind = format!("127.0.0.1:{}", self.listen);
        if self.action == "dynamic" {
            return Ok(("-D", bind));
        }
        let flag = match self.action.as_str() {
            "local" => "-L",
            "remote" => "-R",
            _ => anyhow::bail!("转发类型无效"),
        };
        let name = &self.destination;
        let address = if let Ok(ip) = name.parse::<std::net::Ipv6Addr>() {
            format!("[{ip}]")
        } else {
            ensure!(
                !name.is_empty()
                    && name.len() <= 253
                    && name.split('.').all(|label| !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')),
                "请填写目标 IP 或域名，不要包含协议或端口"
            );
            name.to_owned()
        };
        ensure!(self.target_port > 0, "请填写目标端口");
        Ok((flag, format!("{bind}:{address}:{}", self.target_port)))
    }
}

pub(crate) async fn ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((id, kind)): AxumPath<(String, String)>,
) -> ApiResult<Response> {
    let user = terminal_user(&state, &headers)
        .ok_or_else(|| (StatusCode::UNAUTHORIZED, Json(json!({"error":"未授权"}))))?;
    if !matches!(kind.as_str(), "sftp" | "forward") {
        return Err((StatusCode::NOT_FOUND, Json(json!({"error":"服务不存在"}))));
    }
    let server = {
        let conn = state.db.lock().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error":"主机不可用"})),
            )
        })?;
        load_server_by_id(&conn, &id)?
    };
    Ok(ws
        .max_message_size(512 * 1024)
        .protocols(["keydeck"])
        .on_upgrade(move |mut socket| async move {
            if let Err(e) = serve(&mut socket, &state, &server, &kind, user.id).await {
                let _ = event(
                    &mut socket,
                    json!({"type":"error","message":e.to_string(),"transient":is_transient(&e)}),
                )
                .await;
            }
            let _ = socket.close().await;
        }))
}

fn is_transient(err: &anyhow::Error) -> bool {
    if err.is::<tokio::time::error::Elapsed>() {
        return true;
    }
    err.downcast_ref::<std::io::Error>().is_some_and(|e| {
        matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::UnexpectedEof
        )
    })
}

async fn event(ws: &mut WebSocket, value: serde_json::Value) -> Result<()> {
    timeout(
        Duration::from_secs(15),
        ws.send(Message::Text(value.to_string())),
    )
    .await??;
    Ok(())
}

async fn host_key_known(state: &AppState, s: &ServerView) -> bool {
    let name = crate::api::known_hosts::lookup_name(&s.host, s.port);
    matches!(
        timeout(
            Duration::from_secs(4),
            crate::api::known_hosts::search_local(&name, &state.config.security.master_key_env)
        )
        .await,
        Ok(Ok((records, _))) if !records.is_empty()
    )
}

/// 首次操作某台主机时先单独完成主机指纹核对，确认后 OpenSSH 会写入 known_hosts。
async fn approve_host_key(ws: &mut WebSocket, state: &AppState, s: &ServerView) -> Result<()> {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let login = identity::Login::resolve_with_trust(state, s, false, tx)
        .await
        .map_err(anyhow::Error::msg)?;
    let mut cmd = Command::new("ssh");
    login.apply_process(&mut cmd);
    cmd.arg("exit");
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    let mut child = cmd.spawn().map_err(|_| anyhow!("无法启动本机 OpenSSH"))?;
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut pending: Option<host_trust::Review> = None;
    let mut trust_open = true;
    let mut err_tail = String::new();
    let deadline = tokio::time::sleep(Duration::from_secs(100));
    tokio::pin!(deadline);
    let outcome: Result<()> = async {
        loop {
            tokio::select! {
                _ = &mut deadline => bail!("等待主机指纹核对超时，请重试。"),
                review = rx.recv(), if trust_open => {
                    match review {
                        Some(review) => {
                            if pending.is_some() { bail!("主机指纹请求异常，请重试。"); }
                            timeout(Duration::from_secs(15), ws.send(Message::Text(review.message()))).await??;
                            pending = Some(review);
                        }
                        None => { trust_open = false; }
                    }
                }
                msg = ws.recv() => match msg {
                    Some(Ok(Message::Text(text))) => {
                        let mut answered = false;
                        if pending.is_some() {
                            if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
                                let kind = value["type"].as_str().unwrap_or("");
                                if (kind == "host_key_accept" || kind == "host_key_reject")
                                    && value["data"].is_string()
                                {
                                    host_trust::Review::answer(
                                        &mut pending,
                                        value["data"].as_str().unwrap_or(""),
                                        kind == "host_key_accept",
                                    );
                                    answered = true;
                                }
                            }
                        }
                        if !answered { bail!("操作已取消"); }
                    }
                    Some(Ok(Message::Close(_))) | None => bail!("操作已取消"),
                    Some(Ok(_)) => continue,
                    Some(Err(_)) => bail!("连接已中断"),
                },
                line = lines.next_line() => match line {
                    Ok(Some(line)) => {
                        err_tail.push_str(&line);
                        err_tail.push('\n');
                        if err_tail.len() > 16384 {
                            let cut = err_tail.len() - 8192;
                            err_tail.drain(..cut);
                        }
                    }
                    Ok(None) => break,
                    Err(e) => return Err(anyhow::Error::new(e)),
                },
            }
        }
        let status = child.wait().await?;
        if !status.success() {
            // 主机密钥在认证之前就已由 OpenSSH 接受并写入 known_hosts；
            // 受限账号（如仅 SFTP）或预检登录失败不应阻断后续实际 SFTP / 转发操作。
            if host_key_known(state, s).await {
                return Ok(());
            }
            let reason = host_trust::diagnostic(&err_tail)
                .unwrap_or("SSH 连接预检失败，请核对主机凭据、网络与指纹。");
            bail!("{reason}");
        }
        Ok(())
    }
    .await;
    let _ = child.kill().await;
    outcome
}

async fn serve(
    ws: &mut WebSocket,
    state: &AppState,
    s: &ServerView,
    kind: &str,
    user: i64,
) -> Result<()> {
    let Some(Ok(Message::Text(body))) = timeout(Duration::from_secs(10), ws.recv()).await? else {
        anyhow::bail!("请求已取消");
    };
    ensure!(body.len() <= 12288, "请求内容过长");
    let r: Request = serde_json::from_str(&body).map_err(|_| anyhow!("请求格式错误"))?;
    r.check(s)?;
    let _guard = if kind == "sftp" {
        sftp::validate(&r)?;
        sftp::claim(&r)?
    } else {
        None
    };
    let login = identity::Login::resolve(state, s, false)
        .await
        .map_err(anyhow::Error::msg)?;
    // 未知主机：先在当前 SFTP/转发通道内完成指纹核对，再继续原操作
    if !host_key_known(state, s).await {
        approve_host_key(ws, state, s).await?;
    }
    let mut cmd = Command::new("ssh");
    cmd.kill_on_drop(true)
        .args([
            "-T",
            "-oServerAliveInterval=15",
            "-oServerAliveCountMax=3",
            "-oRequestTTY=no",
            "-oPermitLocalCommand=no",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    if kind == "forward" {
        let (flag, route) = r.forward()?;
        cmd.args([
            "-N",
            "-v",
            "-oExitOnForwardFailure=yes",
            "-oGatewayPorts=no",
            "-oControlMaster=no",
            flag,
            &route,
        ]);
        if s.identity_file_path.is_none() && s.key_id.is_none() {
            cmd.args(["-F", "none"]);
        }
    } else {
        cmd.args(["-s", "-oClearAllForwardings=yes"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
    }
    login.apply_process(&mut cmd);
    if kind == "sftp" {
        cmd.arg("sftp");
    }
    let log = |status: &str| {
        if let Ok(db) = state.db.lock() {
            audit::record(
                &db,
                Some(user),
                "127.0.0.1",
                &format!("{kind}.{}", r.action),
                &s.name,
                status,
                json!({"server_id":s.id,"listen":r.listen,"target_port":r.target_port}),
            );
        }
    };
    log("requested");
    let outcome = if kind == "sftp" {
        transfer(ws, cmd, &r).await
    } else {
        forward(ws, cmd, &r).await
    };
    log(if outcome.is_ok() {
        if kind == "sftp" {
            "success"
        } else {
            "stopped"
        }
    } else {
        "error"
    });
    if outcome.is_ok() {
        event(ws, json!({"type":"done"})).await?;
    }
    outcome
}

#[cfg(windows)]
fn own_child(child: &tokio::process::Child) -> Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    let process = child
        .raw_handle()
        .ok_or_else(|| anyhow!("SSH 进程已经结束"))?;
    let raw = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if raw.is_null() {
        anyhow::bail!("无法创建受管 SSH 进程组");
    }
    let owner = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    let configured = unsafe {
        SetInformationJobObject(
            owner.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&info).cast(),
            std::mem::size_of_val(&info) as u32,
        )
    };
    if configured == 0 || unsafe { AssignProcessToJobObject(owner.as_raw_handle(), process) } == 0 {
        anyhow::bail!(
            "无法绑定 SSH 进程生命周期，已停止启动。{}",
            std::io::Error::last_os_error()
        );
    }
    Ok(owner)
}

async fn transfer(ws: &mut WebSocket, mut cmd: Command, r: &Request) -> Result<()> {
    let mut child = cmd.spawn().map_err(|_| anyhow!("无法启动本机 OpenSSH"))?;
    #[cfg(windows)]
    let _owner = own_child(&child)?;
    let stderr = child.stderr.take().unwrap();
    let errors = tokio::spawn(async move {
        let mut buf = Vec::new();
        let _ = stderr.take(32768).read_to_end(&mut buf).await;
        host_trust::diagnostic(&String::from_utf8_lossy(&buf))
    });
    let result = sftp::run(
        ws,
        r,
        child.stdout.take().unwrap(),
        child.stdin.take().unwrap(),
    )
    .await;
    let _ = child.kill().await;
    if let Ok(Ok(Some(hint))) = timeout(Duration::from_millis(500), errors).await {
        if result.is_err() {
            anyhow::bail!("{hint}");
        }
    }
    result
}

fn forward_signal(line: &str, remote: bool) -> Result<bool> {
    let line = line.trim();
    if line.contains("Address already in use") || line.contains("cannot listen to port") {
        anyhow::bail!("监听端口已占用或不可用，请更换端口。");
    }
    if line.contains("remote port forwarding failed") {
        anyhow::bail!("远程监听失败，请检查端口占用和 SSH 服务转发策略。");
    }
    if let Some(reason) = host_trust::diagnostic(line) {
        anyhow::bail!("{reason}");
    }
    Ok(if remote {
        line.starts_with("debug1: remote forward success for: listen ")
            || line.starts_with("debug1: remote forward success for listen ")
    } else {
        line.starts_with("debug1: Entering interactive session")
    })
}

async fn forward(ws: &mut WebSocket, mut cmd: Command, r: &Request) -> Result<()> {
    let mut child = cmd.spawn().map_err(|_| anyhow!("无法启动本机 OpenSSH"))?;
    #[cfg(windows)]
    let _owner = own_child(&child)?;
    let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
    let mut ready = false;
    let deadline = tokio::time::sleep(Duration::from_secs(35));
    tokio::pin!(deadline);
    let result:Result<()>=async{
        loop{
            tokio::select!{
                _=&mut deadline,if !ready=>anyhow::bail!("等待 SSH 转发确认超时，已停止进程。"),
                msg=ws.recv()=>match msg {
                    Some(Ok(Message::Ping(_)|Message::Pong(_)))=>continue,
                    _=>break,
                },
                line=lines.next_line()=>{
                    let Some(line)=line? else {anyhow::bail!(if ready {"SSH 转发已中断，请检查服务器和网络。"}else{"转发未建立，请检查 SSH 认证、监听端口及转发权限。"})};
                    if !ready && forward_signal(&line,r.action=="remote")? {
                        ready=true;
                        event(ws,json!({"type":"listening"})).await?;
                    } else if ready && line.contains("open failed:") {
                        event(ws,json!({"type":"warning","message":"目标连接失败，请检查目标地址、网络或转发权限。"})).await?;
                    }
                }
            }
        }
        Ok(())
    }.await;
    let _ = child.kill().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn routes_keep_the_requested_listener_on_loopback() {
        let mut r:Request=serde_json::from_value(json!({"action":"local","host":"test.invalid","username":"ops","jump":"","port":22,"listen":15432,"destination":"db.invalid","target_port":5432,"confirmed":true})).unwrap();
        assert_eq!(
            r.forward().unwrap(),
            ("-L", "127.0.0.1:15432:db.invalid:5432".to_owned())
        );
        r.action = "remote".into();
        r.destination = "::1".into();
        assert_eq!(
            r.forward().unwrap(),
            ("-R", "127.0.0.1:15432:[::1]:5432".to_owned())
        );
        for name in ["", "-bad", "x:1234", "a/b", "a\nb", "a b"] {
            r.destination = name.into();
            assert!(r.forward().is_err());
        }
        r.action = "dynamic".into();
        assert_eq!(r.forward().unwrap(), ("-D", "127.0.0.1:15432".to_owned()));
        r.listen = 0;
        assert!(r.forward().is_err());
    }
    #[test]
    fn remote_requires_its_own_confirmation() {
        assert!(forward_signal(
            "debug1: remote forward success for: listen 127.0.0.1:15432, connect localhost:5432",
            true
        )
        .unwrap());
        assert!(!forward_signal("debug1: Entering interactive session.", true).unwrap());
        assert!(forward_signal(
            "debug1: remote forward success for listen 127.0.0.1:5432",
            true
        )
        .unwrap());
        assert!(forward_signal("bind: Address already in use", false).is_err());
        assert!(forward_signal("Host key verification failed.", false).is_err());
    }
}
