use super::*;
use crate::terminal::identity::{sensitive_env, validate_target};
use std::process::Stdio;
use std::time::Duration;

pub(crate) fn lookup_name(host: &str, port: i64) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    marker: &'static str,
    algorithm: String,
    fingerprint: String,
}

fn record(line: &str) -> Option<Record> {
    let mut words = line.split_whitespace();
    let marker = match words.next()? {
        "@cert-authority" => {
            words.next()?;
            "authority"
        }
        "@revoked" => {
            words.next()?;
            "revoked"
        }
        value if value.starts_with('@') => return None,
        _ => "host",
    };
    let key =
        ssh_key::PublicKey::from_openssh(&format!("{} {}", words.next()?, words.next()?)).ok()?;
    Some(Record {
        marker,
        algorithm: key.algorithm().to_string(),
        fingerprint: key.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
    })
}

fn parse_records(text: &str) -> (Vec<Record>, usize) {
    let mut records = Vec::new();
    let mut omitted = 0;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
    {
        match record(line) {
            Some(item) if records.contains(&item) => (),
            Some(item) if records.len() < 64 => records.push(item),
            _ => omitted += 1,
        }
    }
    (records, omitted)
}

pub(crate) async fn search_local(name: &str, master_env: &str) -> Result<(Vec<Record>, usize), String> {
    let path = crate::config::default_user_ssh_dir().join("known_hosts");
    match tokio::fs::metadata(&path).await {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Ok(info) if info.is_file() => (),
        _ => return Err("无法读取用户目录中的 known_hosts，请检查文件和权限。".into()),
    }
    let mut command = tokio::process::Command::new("ssh-keygen");
    command
        .args(["-F", name, "-f"])
        .arg(path)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in sensitive_env(master_env) {
        command.env_remove(key);
    }
    #[cfg(windows)]
    command.creation_flags(0x08000000);
    let mut child = command
        .spawn()
        .map_err(|_| "无法启动 ssh-keygen，请检查本机 OpenSSH 客户端。")?;
    let output = child.stdout.take().ok_or("无法获取查询结果")?;
    let error = child.stderr.take().ok_or("无法获取查询提示")?;
    let status = async {
        child
            .wait()
            .await
            .map_err(|_| "无法完成本机指纹查询".to_string())
    };
    let (out, err, exit) =
        tokio::try_join!(read_ssh_output(output), read_ssh_output(error), status)?;
    if !exit.success() && !(exit.code() == Some(1) && err.is_empty() && out.is_empty()) {
        return Err("无法查询本机指纹，请检查 known_hosts 格式与文件权限。".into());
    }
    let (records, mut omitted) = parse_records(&String::from_utf8_lossy(&out));
    if !err.is_empty() {
        omitted += 1;
    }
    Ok((records, omitted))
}

pub(super) async fn list(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    require_user(&state, &headers)?;
    let server = {
        let db = state
            .db
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
        load_server_by_id(&db, &id)?
    };
    validate_target(&server.host, &server.username, server.port, None)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let name = lookup_name(&server.host, server.port);
    let (records, omitted) = tokio::time::timeout(
        Duration::from_secs(5),
        search_local(&name, &state.config.security.master_key_env),
    )
    .await
    .map_err(|_| {
        err_resp(
            StatusCode::REQUEST_TIMEOUT,
            "查询本机指纹超时，请稍后重试。",
        )
    })?
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(
        json!({"host":server.host,"port":server.port,"records":records,"incomplete":omitted>0}),
    ))
}

fn remove_from_text(text: &str, lookup: &str, fingerprint: &str) -> (String, usize) {
    let mut output = String::with_capacity(text.len());
    let mut removed = 0usize;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            output.push_str(line);
            output.push('\n');
            continue;
        }
        let mut words = trimmed.split_whitespace();
        let first = words.next().unwrap_or("");
        let (host_field, algorithm, data) = if first.starts_with('@') {
            (
                words.next().unwrap_or(""),
                words.next().unwrap_or(""),
                words.next().unwrap_or(""),
            )
        } else {
            (first, words.next().unwrap_or(""), words.next().unwrap_or(""))
        };
        let host_match = !host_field.starts_with('|')
            && host_field
                .split(',')
                .any(|name| name.eq_ignore_ascii_case(lookup));
        if host_match && !algorithm.is_empty() && !data.is_empty() {
            if let Ok(key) = ssh_key::PublicKey::from_openssh(&format!("{algorithm} {data}")) {
                if key
                    .fingerprint(ssh_key::HashAlg::Sha256)
                    .to_string()
                    .eq_ignore_ascii_case(fingerprint)
                {
                    removed += 1;
                    continue;
                }
            }
        }
        output.push_str(line);
        output.push('\n');
    }
    (output, removed)
}

#[derive(Deserialize)]
pub(super) struct RemoveHostKeyReq {
    fingerprint: String,
}

pub(super) async fn remove(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<RemoveHostKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let server = {
        let db = state
            .db
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
        load_server_by_id(&db, &id)?
    };
    validate_target(&server.host, &server.username, server.port, None)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let fingerprint = req.fingerprint.trim();
    if !fingerprint.starts_with("SHA256:")
        || fingerprint.len() > 120
        || fingerprint.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(err_resp(StatusCode::BAD_REQUEST, "主机指纹格式无效"));
    }
    let lookup = lookup_name(&server.host, server.port);
    let path = crate::config::default_user_ssh_dir().join("known_hosts");
    let original = tokio::fs::read_to_string(&path)
        .await
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "未找到本机 known_hosts 文件"))?;
    let (next, removed) = remove_from_text(&original, &lookup, fingerprint);
    if removed == 0 {
        return Err(err_resp(
            StatusCode::NOT_FOUND,
            "未找到与该主机地址和指纹同时匹配的明文记录；哈希主机名或系统级记录请手动处理",
        ));
    }
    let backup = path.with_file_name("known_hosts.keydeck.bak");
    tokio::fs::write(&backup, original.as_bytes())
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("无法备份 known_hosts：{e}")))?;
    tokio::fs::write(&path, next.as_bytes())
        .await
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("无法写入 known_hosts：{e}")))?;
    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.known_host_remove",
            &server.name,
            "success",
            json!({"fingerprint": fingerprint, "removed": removed}),
        );
    }
    Ok(Json(json!({
        "ok": true,
        "removed": removed,
        "message": format!("已移除 {removed} 条本机主机记录（原文件已备份为 known_hosts.keydeck.bak）")
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_exact_target_and_port() {
        assert_eq!(lookup_name("API.Test.INVALID", 22), "api.test.invalid");
        assert_eq!(lookup_name("2001:db8::1", 2222), "[2001:db8::1]:2222");
    }

    #[test]
    fn remove_only_matching_plain_records_and_keep_others() {
        let (_, key, fp) = generate_secret("ssh_ed25519", None, 32).unwrap();
        let key = key.unwrap();
        let raw = format!("# comment\ntarget.invalid {key}\nother.invalid {key}\ntarget.invalid {key}\n");
        let (next, removed) = remove_from_text(&raw, "target.invalid", &fp);
        assert_eq!(removed, 2);
        assert!(next.contains("# comment"));
        assert!(next.contains("other.invalid"));
        assert!(!next.contains("target.invalid"));
        let (_, removed) = remove_from_text(&raw, "missing.invalid", &fp);
        assert_eq!(removed, 0);
        let (_, removed) = remove_from_text(&raw, "target.invalid", "SHA256:not-the-key");
        assert_eq!(removed, 0);
    }

    #[test]
    fn show_only_fingerprints_and_preserve_revocations() {
        let (_, key, fp) = generate_secret("ssh_ed25519", None, 32).unwrap();
        let key = key.unwrap();
        let raw = format!("# Host example\nexample,private {key}\n|1|fake|hash {key}\n@revoked example {key}\n@cert-authority *.invalid {key}\ninvalid\n");
        let (records, skipped) = parse_records(&raw);
        assert_eq!(records.len(), 3);
        assert_eq!(skipped, 1);
        assert_eq!(records[0].fingerprint, fp);
        assert_eq!(records[1].marker, "revoked");
        assert_eq!(records[2].marker, "authority");
        let output = serde_json::to_string(&records).unwrap();
        assert!(!output.contains("private"));
        assert!(!output.contains("fake"));
        assert!(!output.contains(key.split_whitespace().nth(1).unwrap()));
    }
}
