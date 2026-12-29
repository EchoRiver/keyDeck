#[cfg(test)]
mod tests;

use super::host_trust::{self, HostPrompt, Review, REVIEW_TIMEOUT};
use crate::{
    api::{AppState, ServerView},
    crypto::{random_token, CryptoBox},
};
use chrono::{DateTime, Utc};
use portable_pty::CommandBuilder;
use rusqlite::{params, Connection, OptionalExtension};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use std::{
    ffi::OsString,
    io::{self, IsTerminal, Read, Write},
    net::{Ipv4Addr, SocketAddrV4, TcpStream},
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const ASKPASS_ENV: &str = "KEYDECK_ASKPASS";
const MAX_RESPONSE: usize = 4096;
const LOCAL_TIMEOUT: Duration = Duration::from_secs(4);

/// Entry point used solely by OpenSSH's askpass child, before any store is opened.
pub fn handle_askpass() {
    let Some(spec) = std::env::var_os(ASKPASS_ENV) else {
        return;
    };
    let prompt = std::env::args_os().nth(1).unwrap_or_default();
    let result = answer_prompt(&spec.to_string_lossy(), &prompt.to_string_lossy());
    std::process::exit(if result.is_ok() { 0 } else { 1 });
}

fn answer_prompt(spec: &str, prompt: &str) -> io::Result<()> {
    let trust = HostPrompt::parse(prompt).is_some();
    if io::stdout().is_terminal()
        || prompt.is_empty()
        || std::env::var_os("SSH_ASKPASS_PROMPT").is_some_and(|v| v != "confirm" || !trust)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let (port, nonce) = spec.split_once(':').ok_or(io::ErrorKind::InvalidInput)?;
    let port = port.parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let mut channel = TcpStream::connect_timeout(&addr.into(), LOCAL_TIMEOUT)?;
    channel.set_write_timeout(Some(LOCAL_TIMEOUT))?;
    channel.set_read_timeout(Some(if trust {
        REVIEW_TIMEOUT + LOCAL_TIMEOUT
    } else {
        LOCAL_TIMEOUT
    }))?;
    let request = serde_json::to_vec(&(nonce, prompt))?;
    channel.write_all(&request)?;
    channel.shutdown(std::net::Shutdown::Write)?;
    let mut response = Vec::new();
    channel
        .take((MAX_RESPONSE + 1) as u64)
        .read_to_end(&mut response)?;
    if response.is_empty() || response.len() > MAX_RESPONSE {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut pipe = io::stdout().lock();
    pipe.write_all(&response)?;
    pipe.write_all(b"\n")?;
    pipe.flush()
}

struct Prompts {
    destination: String,
    password: Option<String>,
    key_file: Option<NamedTempFile>,
    key_password: Option<String>,
}

impl Prompts {
    fn authenticated_prompt(nonce: &str, request: &[u8]) -> Option<String> {
        let (token, prompt) = serde_json::from_slice::<(String, String)>(request).ok()?;
        if token != nonce {
            return None;
        }
        Some(prompt)
    }

    fn take(&mut self, prompt: &str) -> Option<String> {
        let prompt = prompt.trim();
        if prompt.strip_suffix("'s password:").is_some_and(|target| {
            let Some((requested_user, requested_host)) = target.rsplit_once('@') else {
                return false;
            };
            let Some((username, host)) = self.destination.rsplit_once('@') else {
                return false;
            };
            requested_user == username && requested_host.eq_ignore_ascii_case(host)
        }) {
            return self.password.take();
        }
        let path = prompt
            .strip_prefix("Enter passphrase for key '")?
            .strip_suffix("':")?;
        let expected = self.key_file.as_ref()?.path().to_str()?;
        let normalized = |value: &str| {
            if cfg!(windows) {
                value
                    .trim_start_matches(r"\\?\")
                    .replace('\\', "/")
                    .to_ascii_lowercase()
            } else {
                value.to_owned()
            }
        };
        if normalized(path) == normalized(expected) {
            return self.key_password.take();
        }
        None
    }

    // Only the OpenSSH child receives the random capability. Terminal text never
    // enters this channel, and a prompt for a jump host cannot claim the password.
    async fn serve(
        mut self,
        listener: tokio::net::TcpListener,
        nonce: String,
        trust: Option<mpsc::Sender<Review>>,
    ) {
        while self.password.is_some() || self.key_password.is_some() {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut request = Vec::new();
            let read = tokio::time::timeout(
                LOCAL_TIMEOUT,
                (&mut socket).take(8192).read_to_end(&mut request),
            )
            .await;
            if !matches!(read, Ok(Ok(_))) || request.len() >= 8192 {
                continue;
            }
            let Some(prompt) = Self::authenticated_prompt(&nonce, &request) else {
                continue;
            };
            let answer = if let Some(key) = HostPrompt::parse(&prompt) {
                let allow = if let Some(tx) = trust.as_ref() {
                    host_trust::confirm(key, tx).await
                } else {
                    false
                };
                if !allow {
                    let _ = socket.write_all(b"no").await;
                    return;
                }
                "yes".to_string()
            } else if let Some(answer) = self.take(&prompt) {
                answer
            } else {
                continue;
            };
            let _ = tokio::time::timeout(LOCAL_TIMEOUT, async {
                socket.write_all(answer.as_bytes()).await?;
                socket.shutdown().await
            })
            .await;
        }
        drop(listener);
        if self.key_file.is_some() {
            std::future::pending::<()>().await;
        }
    }
}

pub(crate) fn validate_target(
    host: &str,
    username: &str,
    port: i64,
    jump: Option<&str>,
) -> Result<(), String> {
    let safe = |v: &str, extra: &str| {
        !v.is_empty()
            && !v.starts_with('-')
            && v.chars()
                .all(|c| c.is_alphanumeric() || ".-_".contains(c) || extra.contains(c))
    };
    if !safe(host, ":%") {
        return Err("主机地址无效，请填写 IP 或域名".into());
    }
    if !safe(username, "\\@+") {
        return Err("登录用户名包含不支持的字符".into());
    }
    if !(1..=65535).contains(&port) {
        return Err("端口号必须在 1–65535 之间".into());
    }
    if jump.is_some_and(|j| j.split(',').any(|hop| !safe(hop, "@:[%]+"))) {
        return Err("跳板机地址无效，请使用 user@host:port 格式".into());
    }
    Ok(())
}

pub(crate) fn validate_secret(password: &str) -> Result<(), String> {
    if password.len() > MAX_RESPONSE || password.contains(['\r', '\n', '\0']) {
        return Err("登录密码不能包含换行符、空字符或超过 4096 字节".into());
    }
    Ok(())
}

pub(crate) fn parse_managed_key(pem: &str) -> Result<PrivateKey, String> {
    let key = PrivateKey::from_openssh(pem).map_err(|_| "私钥不是有效的 OpenSSH 私钥")?;
    if key.algorithm() != Algorithm::Ed25519 || key.is_encrypted() {
        return Err("托管登录仅支持未加密的 Ed25519 私钥，其他私钥请使用本机密钥路径连接".into());
    }
    Ok(key)
}

pub(crate) fn managed_key(
    conn: &Connection,
    crypto: &CryptoBox,
    id: &str,
) -> Result<PrivateKey, String> {
    let (encrypted, fingerprint, expires_at) = conn
        .query_row(
            "SELECT secret_enc, fingerprint, expires_at FROM keys
         WHERE id = ?1 AND key_type = 'ssh_ed25519' AND status = 'active'",
            params![id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .optional()
        .map_err(|_| "读取托管密钥失败")?
        .ok_or("请选择有效且未撤销的托管 SSH 密钥")?;
    if let Some(exp) = expires_at {
        if DateTime::parse_from_rfc3339(&exp).map_err(|_| "密钥有效期无效")? <= Utc::now() {
            return Err("托管密钥已过期，请更换登录密钥".into());
        }
    }
    let pem = crypto
        .decrypt(&encrypted)
        .map_err(|_| "无法解密托管密钥，请检查本机凭据库")?;
    let key = parse_managed_key(&pem)?;
    if key.public_key().fingerprint(HashAlg::Sha256).to_string() != fingerprint {
        return Err("托管私钥与记录的身份不一致，已停止连接".into());
    }
    Ok(key)
}

#[cfg(windows)]
fn restrict_temp_key_permissions(path: &std::path::Path) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let windows = std::env::var_os("SystemRoot").ok_or("无法定位 Windows 系统目录")?;
    let icacls = std::path::PathBuf::from(windows)
        .join("System32")
        .join("icacls.exe");
    let user = std::env::var("USERNAME").map_err(|_| "无法读取当前 Windows 用户名")?;
    let grant = format!("{user}:(F)");
    let status = std::process::Command::new(icacls)
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|_| "无法设置临时密钥文件权限")?;
    if !status.success() {
        return Err("设置临时密钥文件权限失败".into());
    }
    Ok(())
}

#[cfg(unix)]
fn restrict_temp_key_permissions(path: &std::path::Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| "设置临时密钥文件权限失败".into())
}

fn stage_key(key: PrivateKey) -> Result<(NamedTempFile, String), String> {
    let phrase = random_token(32);
    let pem = key
        .encrypt(&mut rand::rngs::OsRng, &phrase)
        .and_then(|k| k.to_openssh(LineEnding::LF))
        .map_err(|_| "无法创建临时加密身份")?;
    let mut file = NamedTempFile::new().map_err(|_| "无法创建临时身份文件")?;
    restrict_temp_key_permissions(file.path())?;
    file.write_all(pem.as_bytes())
        .and_then(|_| file.flush())
        .map_err(|_| "无法写入临时加密身份")?;
    Ok((file, phrase))
}

pub(crate) struct Login {
    args: Vec<String>,
    master_env: String,
    env: Vec<(&'static str, OsString)>,
    responder: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for Login {
    fn drop(&mut self) {
        if let Some(server) = &self.responder {
            server.abort();
        }
    }
}

fn ssh_args(
    server: &ServerView,
    path: Option<&str>,
    batch: bool,
    review: bool,
) -> Result<Vec<String>, String> {
    validate_target(
        &server.host,
        &server.username,
        server.port,
        server.proxy_jump.as_deref(),
    )?;
    let preferred = match server.auth_type.as_str() {
        "key" | "key_only" => "publickey",
        "password" | "password_only" => "password",
        "both" | "key_and_password" => "publickey,password",
        _ => return Err("不支持的 SSH 认证方式，请重新选择".into()),
    };
    let mut args = vec![
        if review {
            "-oStrictHostKeyChecking=ask"
        } else {
            "-oStrictHostKeyChecking=yes"
        }
        .into(),
        "-oFingerprintHash=sha256".into(),
        "-oUpdateHostKeys=no".into(),
        "-oVerifyHostKeyDNS=no".into(),
        "-oConnectTimeout=8".into(),
        "-oNumberOfPasswordPrompts=1".into(),
        format!("-oPreferredAuthentications={preferred}"),
        "-oControlPath=none".into(),
    ];
    if batch {
        args.push("-oBatchMode=yes".into());
    }
    if preferred == "password" {
        args.push("-oPubkeyAuthentication=no".into());
    } else if let Some(p) = path {
        args.extend([
            "-F".into(),
            "none".into(),
            "-oIdentitiesOnly=yes".into(),
            "-oIdentityAgent=none".into(),
            "-oIdentityFile=none".into(),
            "-i".into(),
            p.into(),
        ]);
    }
    if let Some(jump) = &server.proxy_jump {
        args.extend(["-J".into(), jump.clone()]);
    }
    args.extend([
        "-p".into(),
        server.port.to_string(),
        "-l".into(),
        server.username.clone(),
        server.host.clone(),
    ]);
    Ok(args)
}

impl Login {
    pub async fn resolve(
        state: &AppState,
        server: &ServerView,
        interactive: bool,
    ) -> Result<Self, String> {
        Self::prepare(state, server, interactive, None).await
    }

    pub(super) async fn for_terminal(
        state: &AppState,
        server: &ServerView,
        trust: mpsc::Sender<Review>,
    ) -> Result<Self, String> {
        Self::prepare(state, server, true, Some(trust)).await
    }

    async fn prepare(
        state: &AppState,
        server: &ServerView,
        interactive: bool,
        trust: Option<mpsc::Sender<Review>>,
    ) -> Result<Self, String> {
        let by_key = !matches!(server.auth_type.as_str(), "password" | "password_only");
        let by_password = !matches!(server.auth_type.as_str(), "key" | "key_only");
        let (key, password) = {
            let conn = state.db.lock().map_err(|_| "无法读取主机凭据")?;
            let encrypted: Option<String> = conn.query_row(
                "SELECT password_enc FROM servers WHERE id = ?1 AND host = ?2 AND port = ?3
                 AND username = ?4 AND auth_type = ?5 AND key_id IS ?6 AND identity_file_path IS ?7 AND proxy_jump IS ?8",
                params![server.id,server.host,server.port,server.username,server.auth_type,server.key_id,server.identity_file_path,server.proxy_jump],
                |row| row.get(0),
            ).map_err(|_| "主机配置已经变化，请刷新后重试")?;
            let password = encrypted
                .filter(|value| by_password && !value.is_empty())
                .map(|ct| {
                    state
                        .crypto
                        .decrypt(&ct)
                        .map_err(|_| "无法解密登录密码，请重新保存")
                })
                .transpose()?;
            if let Some(pw) = &password {
                validate_secret(pw)?;
            }
            if !interactive && !by_key && password.is_none() {
                return Err("后台操作需保存登录密码或选择可用的 SSH 密钥".into());
            }
            let key = server
                .key_id
                .as_deref()
                .filter(|_| by_key)
                .map(|id| managed_key(&conn, &state.crypto, id))
                .transpose()?;
            (key, password)
        };
        let mut prompts = Prompts {
            destination: format!("{}@{}", server.username, server.host),
            password,
            key_file: None,
            key_password: None,
        };
        if let Some(key) = key {
            if server.identity_file_path.is_some() {
                return Err("请仅选择一种 SSH 私钥来源".into());
            }
            let (file, phrase) = tokio::task::spawn_blocking(move || stage_key(key))
                .await
                .map_err(|_| "临时身份创建任务失败")??;
            prompts.key_file = Some(file);
            prompts.key_password = Some(phrase);
        }
        let path = match prompts.key_file.as_ref() {
            Some(file) => Some(file.path().to_str().ok_or("临时文件路径无效")?),
            None if by_key => server.identity_file_path.as_deref(),
            None => None,
        };
        let ask = prompts.password.is_some() || prompts.key_password.is_some();
        let mut login = Self {
            args: ssh_args(
                server,
                path,
                !interactive && !ask,
                trust.is_some() || (interactive && !ask),
            )?,
            master_env: state.config.security.master_key_env.clone(),
            env: Vec::new(),
            responder: None,
        };
        if ask {
            let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .map_err(|_| "无法启动本地认证通道")?;
            let port = listener
                .local_addr()
                .map_err(|_| "无法获得本地认证端口")?
                .port();
            let nonce = random_token(32);
            let executable = std::env::current_exe().map_err(|_| "无法定位本地认证程序")?;
            login.env = vec![
                ("SSH_ASKPASS", executable.into_os_string()),
                ("SSH_ASKPASS_REQUIRE", "force".into()),
                (ASKPASS_ENV, format!("{port}:{nonce}").into()),
            ];
            login.responder = Some(tokio::spawn(async move {
                let _ = tokio::time::timeout(
                    Duration::from_secs(150),
                    prompts.serve(listener, nonce, trust),
                )
                .await;
            }));
        }
        Ok(login)
    }

    pub fn apply_pty(&self, cmd: &mut CommandBuilder) {
        cmd.args(&self.args);
        for name in sensitive_env(&self.master_env) {
            cmd.env_remove(name);
        }
        for (name, value) in &self.env {
            cmd.env(name, value);
        }
    }

    pub fn apply_process(&self, cmd: &mut tokio::process::Command) {
        cmd.args(&self.args);
        for name in sensitive_env(&self.master_env) {
            cmd.env_remove(name);
        }
        for (name, value) in &self.env {
            cmd.env(name, value);
        }
    }
}

pub(crate) fn sensitive_env(master_env: &str) -> [&str; 7] {
    [
        "KEY_MANAGER_ADMIN_PASSWORD",
        "KEY_MANAGER_MASTER_KEY",
        master_env,
        ASKPASS_ENV,
        "SSH_ASKPASS",
        "SSH_ASKPASS_REQUIRE",
        "SSH_ASKPASS_PROMPT",
    ]
}
