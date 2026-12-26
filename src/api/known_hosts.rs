use super::*;
use crate::terminal::identity::{sensitive_env, validate_target};
use std::process::Stdio;
use std::time::Duration;

fn lookup_name(host: &str, port: i64) -> String {
    let host = host.to_ascii_lowercase();
    if port == 22 {
        host
    } else {
        format!("[{host}]:{port}")
    }
}

#[derive(Serialize, Debug, PartialEq, Eq)]
struct Record {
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

async fn search_local(name: &str, master_env: &str) -> Result<(Vec<Record>, usize), String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_exact_target_and_port() {
        assert_eq!(lookup_name("API.Test.INVALID", 22), "api.test.invalid");
        assert_eq!(lookup_name("2001:db8::1", 2222), "[2001:db8::1]:2222");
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
