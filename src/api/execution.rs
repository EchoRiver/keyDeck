use super::*;

#[derive(Deserialize)]
pub(super) struct RunSnippetReq {
    server_id: String,
    #[serde(default)]
    variables: HashMap<String, String>,
    #[serde(default)]
    confirmed: bool,
    #[serde(default)]
    expected_command: String,
    #[serde(default)]
    expected_target: String,
}

fn expand_command(template: &str, req: &RunSnippetReq) -> ApiResult<String> {
    if !req.confirmed {
        return Err(err_resp(
            StatusCode::PRECONDITION_REQUIRED,
            "请先确认目标主机与待执行命令",
        ));
    }
    if template != req.expected_command {
        return Err(err_resp(
            StatusCode::CONFLICT,
            "命令已变更，请重新打开并确认",
        ));
    }
    let mut rest = template;
    let mut expanded = String::new();
    while let Some((prefix, tail)) = rest.split_once("{{") {
        let (key, suffix) = tail
            .split_once("}}")
            .ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "变量格式不完整"))?;
        if !key.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "变量格式示例为 {{service}}，名称须以英文字母或下划线开头，只允许英文字母、数字和下划线",
            ));
        }
        let Some(value) = req.variables.get(key) else {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                format!("请填写变量 {key}"),
            ));
        };
        if !value.starts_with(|c: char| c.is_ascii_alphanumeric())
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.@/:+%=,-".contains(&b))
        {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                format!(
                    "变量 {key} 需以英文字母或数字开头，只能包含字母、数字或 _ . @ / : + % = , -"
                ),
            ));
        }
        if expanded.len() + prefix.len() + value.len() > 16_384 {
            return Err(err_resp(StatusCode::BAD_REQUEST, "命令长度超过 16 KiB"));
        }
        expanded.push_str(prefix);
        expanded.push_str(value);
        rest = suffix;
    }
    expanded.push_str(rest);
    if expanded.trim().is_empty() || expanded.contains('\0') || expanded.len() > 16_384 {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "命令为空、含无效字符或超过 16 KiB",
        ));
    }
    Ok(expanded)
}

pub(super) async fn run_snippet(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<RunSnippetReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let (server, name, template, risk): (ServerView, String, String, String) = {
        let conn = state
            .db
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
        let server = load_server_by_id(&conn, &req.server_id)?;
        conn.query_row(
            "SELECT name, command, risk_level FROM snippets WHERE id=?1",
            params![id],
            |row| Ok((server, row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "常用命令不存在"))?
    };
    if req.expected_target != format!("{}@{}:{}", server.username, server.host, server.port) {
        return Err(err_resp(
            StatusCode::CONFLICT,
            "主机配置已变更，请重新确认目标地址与账号",
        ));
    }
    let command = expand_command(&template, &req)?;
    let start = Instant::now();
    let result = run_ssh_with_status(&state, &server, &command, None).await;
    let elapsed = start.elapsed().as_millis() as i64;
    let execution = Execution {
        user_id: user.id,
        server: &server,
        id: &id,
        name: &name,
        risk: &risk,
        template: &template,
        command: &command,
    };
    let conn = state.db.lock().ok();
    execution.finish(conn.as_deref(), elapsed, result)
}

struct Execution<'a> {
    user_id: i64,
    server: &'a ServerView,
    id: &'a str,
    name: &'a str,
    risk: &'a str,
    template: &'a str,
    command: &'a str,
}

impl Execution<'_> {
    fn finish(
        &self,
        conn: Option<&Connection>,
        elapsed: i64,
        result: Result<(i32, String, String), String>,
    ) -> ApiResult<Json<serde_json::Value>> {
        let Self {
            user_id,
            server,
            id,
            name,
            risk,
            template,
            command,
        } = *self;
        let target = format!("{} · {}", server.name, name);
        let (code, stdout, stderr) = match result {
            Ok((code, stdout, stderr)) if (0..255).contains(&code) => (code, stdout, stderr),
            other => {
                if let Some(conn) = conn {
                    audit::record(
                        conn,
                        Some(user_id),
                        "127.0.0.1",
                        "snippet.run",
                        &target,
                        "error",
                        json!({
                            "server_id": server.id, "snippet_id": id, "risk": risk, "duration_ms": elapsed, "result": "unknown"
                        }),
                    );
                }
                let detail = match other {
                    Err(message) => message,
                    Ok((_, _, stderr)) => stderr.chars().take(1024).collect(),
                };
                return Err(err_resp(
                    StatusCode::BAD_GATEWAY,
                    format!("无法确认命令执行结果。重试前请先检查服务器状态。{detail}"),
                ));
            }
        };

        let mut history_saved = false;
        if let Some(conn) = conn {
            history_saved = conn.execute(
            "INSERT INTO command_history (server_id, server_name, command, exit_code, duration_ms, output_preview, operator_id, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, '', ?6, ?7)",
            params![server.id, server.name, template, code, elapsed, user_id, Utc::now().to_rfc3339()],
        ).is_ok();
            audit::record(
                conn,
                Some(user_id),
                "127.0.0.1",
                "snippet.run",
                &target,
                if code == 0 { "success" } else { "error" },
                json!({
                    "server_id": server.id, "snippet_id": id, "risk": risk, "duration_ms": elapsed, "exit_code": code, "history_saved": history_saved
                }),
            );
        }
        let text = match (stdout.is_empty(), stderr.is_empty()) {
            (true, _) => stderr,
            (_, true) => stdout,
            _ => format!("{stdout}\n{stderr}"),
        };
        let mut output: String = text.chars().take(128 * 1024).collect();
        if output.len() < text.len() {
            output.push_str("\n[输出过长，已截断]");
        }
        Ok(Json(json!({
            "ok": code == 0, "command": command, "exit_code": code, "duration_ms": elapsed,
            "output": output, "history_saved": history_saved,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_run_an_unconfirmed_or_modified_template() {
        let mut req = RunSnippetReq {
            server_id: String::new(),
            expected_target: String::new(),
            variables: HashMap::new(),
            confirmed: false,
            expected_command: "uptime".into(),
        };
        assert_eq!(
            expand_command("uptime", &req).unwrap_err().0,
            StatusCode::PRECONDITION_REQUIRED
        );
        req.confirmed = true;
        assert_eq!(
            expand_command("date", &req).unwrap_err().0,
            StatusCode::CONFLICT
        );
        assert_eq!(expand_command("uptime", &req).unwrap(), "uptime");
    }

    #[test]
    fn require_all_variables_and_single_word_values() {
        let cmd = "systemctl status {{service}}; echo {{service}}";
        let mut req = RunSnippetReq {
            server_id: String::new(),
            expected_target: String::new(),
            variables: HashMap::new(),
            confirmed: true,
            expected_command: cmd.into(),
        };
        assert!(expand_command(cmd, &req).is_err());
        for bad in ["", "-f", "a;b", "a b", "a\nb", "{{name}}"] {
            req.variables.insert("service".into(), bad.into());
            assert!(expand_command(cmd, &req).is_err());
        }
        req.variables
            .insert("service".into(), "app@2.service".into());
        assert_eq!(
            expand_command(cmd, &req).unwrap(),
            "systemctl status app@2.service; echo app@2.service"
        );
    }

    #[test]
    fn remote_nonzero_and_unknown_outcomes_never_report_success() {
        let conn = crate::db::init_db(":memory:", "isolated-test").unwrap();
        conn.execute("INSERT INTO servers(id, name, host, username, created_at, updated_at) VALUES ('h','demo','offline.invalid','dev','','')", []).unwrap();
        let server = load_server_by_id(&conn, "h").unwrap();
        let record = Execution {
            user_id: 1,
            server: &server,
            id: "s",
            name: "demo",
            risk: "safe",
            template: "echo {{value}}",
            command: "echo private",
        };
        let Json(result) = record
            .finish(Some(&conn), 38, Ok((17, String::new(), "failure".into())))
            .unwrap();
        assert_eq!(result["ok"], false);
        assert_eq!(result["exit_code"], 17);
        assert_eq!(result["duration_ms"], 38);
        assert_eq!(result["output"], "failure");
        assert_eq!(result["history_saved"], true);
        assert!(record
            .finish(Some(&conn), 1000, Err("timeout".into()))
            .is_err());
        assert!(record
            .finish(
                Some(&conn),
                1090,
                Ok((255, String::new(), "transport".into()))
            )
            .is_err());
        let entries: i64 = conn
            .query_row("SELECT COUNT(*) FROM command_history", [], |r| r.get(0))
            .unwrap();
        assert_eq!(entries, 1);
        let stored: (String, i32, String) = conn
            .query_row(
                "SELECT command, exit_code, output_preview FROM command_history",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(stored, (record.template.into(), 17, String::new()));
        let logs = audit::query(&conn, Some("snippet.run"), 10).unwrap();
        assert_eq!(logs.len(), 3);
        assert!(logs
            .iter()
            .all(|item| item.status == "error" && !item.detail.contains("private")));
        let Json(result) = record
            .finish(None, 5, Ok((0, "done".into(), String::new())))
            .unwrap();
        assert_eq!(result["ok"], true);
        assert_eq!(result["history_saved"], false);
    }
}
