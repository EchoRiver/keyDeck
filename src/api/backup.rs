use super::*;

#[derive(Deserialize)]
pub(super) struct BackupExportReq {
    passphrase: String,
    #[serde(default)]
    preferences: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub(super) struct BackupImportReq {
    passphrase: String,
    bundle: String,
    #[serde(default)]
    preview: bool,
}

#[derive(Deserialize)]
struct BackupConfig {
    version: u32,
    servers: Vec<ServerUpsertReq>,
    #[serde(default)]
    snippets: Vec<SnippetUpsertReq>,
    #[serde(default)]
    local_preferences: Option<serde_json::Value>,
}

fn db_error(_: rusqlite::Error) -> (StatusCode, Json<serde_json::Value>) {
    err_resp(
        StatusCode::INTERNAL_SERVER_ERROR,
        "读写主机配置失败，未导入更改。请检查本地存储空间和权限",
    )
}

fn snapshot(conn: &Connection) -> rusqlite::Result<serde_json::Value> {
    let mut hosts = conn.prepare(
        "SELECT id, name, env, host, port, username, auth_type, key_id, identity_file_path, NULL,
          proxy_jump, default_dir, group_name, is_pinned, NULL, note, created_at FROM servers ORDER BY id",
    )?;
    let servers = hosts
        .query_map([], map_server_row)?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut commands = conn.prepare(
        "SELECT name, category, command, risk_level, description FROM snippets ORDER BY name, id",
    )?;
    let snippets = commands
        .query_map([], |row| {
            Ok(json!({
                "name": row.get::<_, String>(0)?,
                "category": row.get::<_, String>(1)?,
                "command": row.get::<_, String>(2)?,
                "risk_level": row.get::<_, String>(3)?,
                "description": row.get::<_, String>(4)?,
            }))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(json!({
        "version": 2,
        "exported_at": Utc::now().to_rfc3339(),
        "servers": servers,
        "snippets": snippets,
    }))
}

pub(super) async fn export_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BackupExportReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    if req.passphrase.trim().chars().count() < 8 {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "请设置至少 8 个字符的备份口令",
        ));
    }
    let mut data = {
        let conn = state
            .db
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
        snapshot(&conn).map_err(|_| {
            err_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                "读取主机或常用命令失败，未生成备份",
            )
        })?
    };
    if let Some(preferences) = req.preferences {
        if !preferences.is_object() || preferences.to_string().len() > 2 * 1024 * 1024 {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                "本地偏好数据格式无效或超过 2 MiB",
            ));
        }
        data["local_preferences"] = preferences;
    }
    let payload = data.to_string();
    if payload.len() > 11 * 1024 * 1024 {
        return Err(err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            "主机和命令配置超出当前备份包容量（11 MiB）",
        ));
    }
    let encrypted =
        tokio::task::spawn_blocking(move || encrypt_with_passphrase(&payload, &req.passphrase))
            .await
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "备份任务中断"))?
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "backup.export",
            "vault",
            "success",
            json!({
                "servers": data["servers"].as_array().map(Vec::len),
                "snippets": data["snippets"].as_array().map(Vec::len),
            }),
        );
    }
    Ok(Json(json!({
        "filename": format!("keydeck-backup-{}.kdbak", Utc::now().format("%Y%m%d-%H%M%S")),
        "bundle": encrypted,
    })))
}

fn restore(conn: &mut Connection, backup: BackupConfig, commit: bool) -> ApiResult<serde_json::Value> {
    if !matches!(backup.version, 1 | 2) {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "无法识别此备份版本，请使用兼容的 KeyDeck 版本",
        ));
    }
    let tx = conn.transaction().map_err(db_error)?;
    let mut imported_servers = 0;
    let mut imported_snippets = 0;
    let mut missing_credentials = 0;
    let now = Utc::now().to_rfc3339();
    for s in &backup.servers {
        let (auth, name, host, username, group) = validate_server_req(s)?;
        let key_id = clean_opt(&s.key_id);
        let path = clean_opt(&s.identity_file_path);
        if !matches!(
            s.auth_type.as_str(),
            "key" | "password" | "key_and_password" | "password_only" | "key_only" | "both"
        ) || (auth == "password" && (key_id.is_some() || path.is_some()))
        {
            return Err(err_resp(
                StatusCode::BAD_REQUEST,
                format!("「{name}」的登录配置无效，未导入任何更改"),
            ));
        }
        let inserted = tx.execute(
            "INSERT INTO servers (id, name, env, host, port, username, auth_type, key_id, identity_file_path,
                                proxy_jump, default_dir, group_name, is_pinned, note, created_at, updated_at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?15
             WHERE NOT EXISTS (SELECT 1 FROM servers WHERE name=?2 AND host=?4 AND port=?5 AND username=?6)",
            params![uuid::Uuid::new_v4().to_string(), name, s.env, host, s.port, username, auth, key_id,
                path, s.proxy_jump, s.default_dir, group, s.is_pinned, s.note, now],
        ).map_err(db_error)?;
        if inserted > 0 {
            imported_servers += inserted;
            let key_missing = if let Some(id) = key_id {
                tx.query_row(
                    "SELECT NOT EXISTS (SELECT 1 FROM keys WHERE id=?1 AND key_type='ssh_ed25519'
                        AND status='active' AND (expires_at IS NULL OR julianday(expires_at) > julianday('now')))",
                    params![id], |row| row.get::<_, bool>(0),
                ).map_err(db_error)?
            } else {
                false
            };
            if key_missing || auth != "key" {
                missing_credentials += 1;
            }
        }
    }
    for sn in &backup.snippets {
        sn.validate()?;
        imported_snippets += tx.execute(
            "INSERT INTO snippets (id, name, category, command, risk_level, description, created_at, updated_at)
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7
             WHERE NOT EXISTS (SELECT 1 FROM snippets WHERE name=?2 AND command=?4)",
            params![uuid::Uuid::new_v4().to_string(), sn.name, sn.category, sn.command, sn.risk_level, sn.description, now],
        ).map_err(db_error)?;
    }
    if commit {
        tx.commit().map_err(db_error)?;
    }
    Ok(json!({
        "ok": true,
        "preview": !commit,
        "imported_servers": imported_servers,
        "skipped_servers": backup.servers.len() - imported_servers,
        "missing_credentials": missing_credentials,
        "imported_snippets": imported_snippets,
        "skipped_snippets": backup.snippets.len() - imported_snippets,
        "local_preferences": backup.local_preferences,
    }))
}

pub(super) async fn import_backup(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BackupImportReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let preview = req.preview;
    let decrypted =
        tokio::task::spawn_blocking(move || decrypt_with_passphrase(&req.bundle, &req.passphrase))
            .await
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "恢复任务中断"))?
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let backup = serde_json::from_str(&decrypted)
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "备份包格式错误，未导入任何更改"))?;
    let mut conn = state
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
    let report = restore(&mut conn, backup, !preview)?;
    if !preview {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "backup.import",
            "vault",
            "success",
            report.clone(),
        );
    }
    Ok(Json(report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_reports_local_preferences_without_touching_hosts() {
        let mut conn = crate::db::init_db(":memory:", "isolated-test-prefs").unwrap();
        let payload = json!({
            "version": 2,
            "servers": [],
            "snippets": [],
            "local_preferences": {
                "forwards": [{"name":"数据库预览","listen":15432}],
                "workspaces": [{"name":"巡检"}],
                "appearance": {"fontSize": 15}
            }
        });
        let report = restore(&mut conn, serde_json::from_value(payload).unwrap(), false).unwrap();
        assert_eq!(report["preview"], true);
        assert_eq!(report["local_preferences"]["appearance"]["fontSize"], 15);
        assert_eq!(report["local_preferences"]["forwards"][0]["listen"], 15432);
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 0);
    }

    #[test]
    fn rollback_invalid_backup_and_restore_v1_v2_without_overwrites() {
        let mut conn = crate::db::init_db(":memory:", "isolated-test").unwrap();
        let host = json!({
            "name":"Web 1", "env":"prod", "host":"unused.invalid", "port":2222, "username":"dev",
            "key_id":"absent", "proxy_jump":"bastion", "default_dir":"/srv/www", "is_pinned":true
        });
        let bad = json!({"version": 1, "servers":[host, {"name":"bad","host":"test","username":"dev","port":0}]});
        assert!(restore(&mut conn, serde_json::from_value(bad).unwrap(), true).is_err());
        let v1 = json!({"version":1, "servers":[host,host], "keys_meta":[]});
        // Preview must compute exact counts without persisting rows
        let dry = restore(&mut conn, serde_json::from_value(v1.clone()).unwrap(), false).unwrap();
        assert_eq!(dry["preview"], true);
        assert_eq!(dry["imported_servers"], 1);
        assert_eq!(dry["skipped_servers"], 1);
        let count_after_preview: i64 = conn.query_row("SELECT COUNT(*) FROM servers", [], |r| r.get(0)).unwrap();
        assert_eq!(count_after_preview, 0);
        let report = restore(&mut conn, serde_json::from_value(v1).unwrap(), true).unwrap();
        assert_eq!(report["imported_servers"], 1);
        assert_eq!(report["skipped_servers"], 1);
        assert_eq!(report["missing_credentials"], 1);
        conn.execute(
            "UPDATE servers SET password_enc='credential-not-for-export'",
            [],
        )
        .unwrap();
        let v2 = snapshot(&conn).unwrap();
        assert!(!v2.to_string().contains("credential-not-for-export"));
        for (key, val) in host.as_object().unwrap() {
            assert_eq!(&v2["servers"][0][key], val);
        }
        let mut dest = crate::db::init_db(":memory:", "isolated-test").unwrap();
        dest.execute("DELETE FROM snippets", []).unwrap();
        let report = restore(&mut dest, serde_json::from_value(v2.clone()).unwrap(), true).unwrap();
        assert_eq!(report["imported_servers"], 1);
        assert_eq!(
            report["imported_snippets"],
            v2["snippets"].as_array().unwrap().len()
        );
        let again = restore(&mut dest, serde_json::from_value(v2).unwrap(), true).unwrap();
        assert_eq!(again["imported_servers"], 0);
        assert_eq!(again["imported_snippets"], 0);
    }
}
