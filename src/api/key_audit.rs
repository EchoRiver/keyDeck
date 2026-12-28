use super::*;
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Default, serde::Serialize)]
struct Usage {
    count: usize,
    last: i64,
    address: String,
    sources: BTreeMap<String, usize>,
}

fn summarize(log: &str, account: &str) -> serde_json::Value {
    use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine as _};
    let mut keys = BTreeMap::<String, Usage>::new();
    let mut unmatched = 0;
    let mut lines = 0;
    for line in log.lines() {
        let Some((header, detail)) = line.split_once(": Accepted publickey for ") else {
            continue;
        };
        lines += 1;
        let mut fields = detail.split_whitespace();
        if fields.next() != Some(account) {
            continue;
        }
        let mut parts = header.split_whitespace();
        let parsed = (|| {
            let seconds = parts.next()?.split('.').next()?.parse::<i64>().ok()?;
            chrono::DateTime::from_timestamp(seconds, 0)?;
            if seconds <= 0 {
                return None;
            }
            parts.next()?;
            let program = parts.next()?;
            if !(program.starts_with("sshd[") || program.starts_with("sshd-session["))
                || parts.next().is_some()
            {
                return None;
            }
            if fields.next()? != "from" {
                return None;
            }
            let ip = fields.next()?.parse::<IpAddr>().ok()?;
            if fields.next()? != "port" {
                return None;
            }
            fields.next()?.parse::<u16>().ok()?;
            if fields.next()? != "ssh2:" {
                return None;
            }
            fields.next()?;
            let fp = fields.next()?;
            let encoded = fp.strip_prefix("SHA256:")?;
            if encoded.len() != 43 || STANDARD_NO_PAD.decode(encoded).ok()?.len() != 32 {
                return None;
            }
            Some((seconds, ip.to_string(), fp))
        })();
        let Some((seconds, ip, fp)) = parsed else {
            unmatched += 1;
            continue;
        };
        let usage = keys.entry(fp.to_owned()).or_default();
        usage.count += 1;
        *usage.sources.entry(ip.clone()).or_default() += 1;
        if seconds >= usage.last {
            usage.last = seconds;
            usage.address = ip;
        }
    }
    json!({"keys":keys,"unmatched":unmatched,"limited":lines>=10000,"lines":lines})
}

#[derive(serde::Deserialize)]
pub(super) struct AuditRequest {
    expected_target: String,
    #[serde(default)]
    days: Option<u16>,
}

pub(super) async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<AuditRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let days = match req.days.unwrap_or(7) {
        7 | 30 | 90 => req.days.unwrap_or(7),
        _ => return Err(err_resp(StatusCode::BAD_REQUEST, "仅支持查询 7、30 或 90 天日志")),
    };
    let server = {
        let conn = state
            .db
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };
    if req.expected_target != format!("{}@{}:{}", server.username, server.host, server.port) {
        return Err(err_resp(
            StatusCode::CONFLICT,
            "主机或账号已变更，请刷新后重新确认",
        ));
    }
    let cmd = format!(
        "LC_ALL=C journalctl --no-pager -o short-unix --since='{days} days ago' -n 10000 --grep='^Accepted publickey for ' _COMM=sshd _COMM=sshd-session"
    );
    let result = run_ssh_with_status_timeout(
        &state,
        &server,
        &cmd,
        None,
        std::time::Duration::from_secs(60),
    )
    .await;
    let response = match result {
        Ok((0, out, err)) if err.trim().is_empty() => Ok(Json(summarize(&out, &server.username))),
        Ok((1, out, err))
            if err.trim().is_empty()
                && (out.trim().is_empty() || out.trim() == "-- No entries --") =>
        {
            Ok(Json(summarize("", &server.username)))
        }
        Ok((127, _, _)) => Err(err_resp(
            StatusCode::BAD_GATEWAY,
            "远端缺少 journalctl，仅支持使用 systemd 日志的 Linux 主机",
        )),
        Ok((255, _, _)) => Err(err_resp(
            StatusCode::BAD_GATEWAY,
            "SSH 连接失败，请检查主机指纹、认证方式和网络",
        )),
        Ok((_, _, err))
            if err.contains("permission")
                || err.contains("Permission")
                || err.contains("not seeing") =>
        {
            Err(err_resp(
                StatusCode::FORBIDDEN,
                "账号无法完整读取系统日志，请联系管理员核对日志权限",
            ))
        }
        Ok(_) => Err(err_resp(
            StatusCode::BAD_GATEWAY,
            "无法确认日志完整性，请检查 journalctl 的 --grep 支持、权限和 SSH 警告",
        )),
        Err(err) if err.contains("超时") => Err(err_resp(
            StatusCode::GATEWAY_TIMEOUT,
            format!("读取最近 {days} 天日志超时（60 秒），服务器日志量较大，请改选更短时间范围（如 7 天）重试"),
        )),
        Err(err) => Err(err_resp(StatusCode::BAD_GATEWAY, err)),
    };
    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.key_audit",
            &server.name,
            if response.is_ok() {
                "success"
            } else {
                "failed"
            },
            json!({"days":days}),
        );
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    const FP: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    #[test]
    fn matches_only_the_selected_account_and_successful_key() {
        let line = |t, user, ip| {
            format!("{t}.000000 node sshd-session[1]: Accepted publickey for {user} from {ip} port 2222 ssh2: RSA {FP}")
        };
        let log = [
            line(40, "ops", "::1"),
            line(50, "root", "::1"),
            line(30, "ops", "192.0.2.1"),
            line(60, "ops", "::1").replace("Accepted", "Failed"),
            line(10, "ops", "::1").replace(FP, "SHA256:bad"),
        ]
        .join("\n");
        let report = summarize(&log, "ops");
        assert_eq!(report["keys"][FP]["count"], 2);
        assert_eq!(report["keys"][FP]["last"], 40);
        assert_eq!(report["keys"][FP]["address"], "::1");
        assert_eq!(report["keys"][FP]["sources"]["192.0.2.1"], 1);
        assert_eq!(report["unmatched"], 1);
    }
    #[test]
    fn missing_logs_do_not_imply_inactivity() {
        let empty = summarize("-- No entries --", "ops");
        assert_eq!(empty["lines"], 0);
        assert_eq!(empty["keys"], json!({}));
        let line = format!(
            "1.0 node sshd[1]: Accepted publickey for ops from ::1 port 1 ssh2: ED25519 {FP}\n"
        );
        assert_eq!(summarize(&line.repeat(10000), "ops")["limited"], true);
    }
}
