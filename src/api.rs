use crate::audit;
use crate::auth;
use crate::config::AppConfig;
use crate::crypto::{
    decrypt_with_passphrase, encrypt_with_passphrase, generate_secret, generate_ssh_keypair,
    mask_secret, sha256_hex, validate_key_filename, CryptoBox,
};
use crate::files;
use axum::{
    extract::{Path as AxumPath, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
    Json, Router,
};
use chrono::{Duration, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Clone)]
pub struct AppState {
    pub desktop_token: Option<String>,
    pub web_admin_hash: Option<String>,
    pub config: AppConfig,
    pub db: Arc<Mutex<Connection>>,
    pub crypto: CryptoBox,
}

pub(crate) type ApiResult<T> = Result<T, (StatusCode, Json<serde_json::Value>)>;

fn err_resp(status: StatusCode, msg: impl Into<String>) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(json!({ "error": msg.into() })))
}

pub(crate) fn require_user(state: &AppState, headers: &HeaderMap) -> ApiResult<auth::AuthUser> {
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
    let user = if let Some(expected) = &state.desktop_token {
        auth::extract_token(headers).filter(|token| token == expected)
            .and_then(|_| auth::local_default_user(&conn))
    } else {
        auth::verify_session(&conn, headers)
    };
    user.ok_or_else(|| err_resp(StatusCode::UNAUTHORIZED, "登录已失效，请重新登录"))
}

fn require_file_lock(state: &AppState, headers: &HeaderMap, user_id: i64, file_path: &str) -> ApiResult<String> {
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db lock failed"))?;
    auth::validate_edit_lock_for_scope(&conn, headers, user_id, Some(file_path))
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/api/v1/health", get(health))
        // Auth & Edit locks
        .route("/api/v1/auth/login", post(login))
        .route("/api/v1/auth/logout", post(logout))
        .route("/api/v1/auth/me", get(me))
        .route("/api/v1/edit-locks", post(create_edit_lock))
        .route("/api/v1/edit-locks/:token", delete(release_edit_lock))
        // Keys
        .route("/api/v1/keys", get(list_keys).post(create_key))
        .route("/api/v1/keys/import", post(import_pasted_key))
        .route("/api/v1/keys/:id", get(get_key).patch(update_key).delete(delete_key))
        .route("/api/v1/keys/:id/reveal", post(reveal_key))
        .route("/api/v1/keys/:id/extend", post(extend_key))
        .route("/api/v1/keys/:id/revoke", post(revoke_key))
        .route("/api/v1/keys/:id/cleanup-temp", post(cleanup_key_temp))
        .route("/api/v1/keys/:id/download", get(download_key))
        // Local keys (strictly scoped to config.local_keys_dir)
        .route("/api/v1/local-keys", get(list_local_keys).delete(delete_local_key))
        .route("/api/v1/local-keys/generate", post(generate_local_key))
        .route("/api/v1/local-keys/import", post(import_local_key))
        .route("/api/v1/local-keys/comment", patch(update_local_key_comment))
        // Local filesystem read-only browser (for SFTP left pane)
        .route("/api/v1/local-fs/list", get(local_fs_list))
        .route("/api/v1/local-fs/read", get(local_fs_read))
        // Files
        .route("/api/v1/files/roots", get(file_roots))
        .route("/api/v1/files/tree", get(file_tree))
        .route("/api/v1/files/content", get(get_file_content).put(save_file_content))
        .route("/api/v1/files/diff", post(diff_file_content))
        .route("/api/v1/files/backups", get(file_backups))
        .route("/api/v1/files/rollback", post(rollback_file))
        // Servers
        .route("/api/v1/servers", get(list_servers).post(create_server))
        .route("/api/v1/groups/rename", put(rename_group))
        .route("/api/v1/servers/import-ssh-config", post(import_ssh_config))
        .route("/api/v1/servers/:id", put(update_server).delete(delete_server))
        .route("/api/v1/servers/:id/pin", patch(pin_server))
        .route("/api/v1/servers/:id/copy", get(copy_server_info))
        .route("/api/v1/servers/:id/host-keys", get(known_hosts::list))
        .route("/api/v1/servers/:id/host-keys/remove", post(known_hosts::remove))
        .route("/api/v1/servers/:id/test", post(test_server_connection))
        .route("/api/v1/servers/:id/session-auth", post(set_session_auth).delete(clear_session_auth))
        .route("/api/v1/servers/batch/update", patch(batch_update_servers))
        .route("/api/v1/servers/:id/open-terminal", post(open_terminal))
        .route("/api/v1/servers/:id/terminal/ws", get(crate::terminal::terminal_ws))
        .route("/api/v1/services/:id/:kind/ws", get(crate::terminal::services::ws))
        .route("/api/v1/quick-terminal/ws", get(crate::terminal::quick_terminal_ws))
        .route("/api/v1/local-terminal/ws", get(crate::terminal::local_terminal_ws))
        .route("/api/v1/servers/:id/keys", get(scan_remote_keys))
        .route("/api/v1/servers/:id/key-audit", post(key_audit::read))
        .route("/api/v1/servers/:id/keys/generate", post(generate_remote_key))
        .route("/api/v1/servers/:id/deploy-key", post(deploy_key_to_server))
        .route("/api/v1/servers/:id/revoke-key", post(revoke_key_from_server))
        .route("/api/v1/servers/:id/update-key-comment", post(update_remote_key_comment))
        .route("/api/v1/servers/:id/accounts", get(list_remote_accounts))
        .route("/api/v1/servers/:id/accounts/:account/generate-key", post(generate_account_key))
        .route("/api/v1/servers/:id/remote-files", get(list_remote_files))
        .route("/api/v1/servers/:id/remote-file-preview", get(preview_remote_file))
        .route("/api/v1/servers/:id/remote-file-download", get(download_remote_file))
        .route(
            "/api/v1/servers/:id/remote-upload",
            post(upload_remote_file).layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024)),
        )
        .route("/api/v1/servers/:id/remote-uploads", get(list_remote_uploads))
        .route("/api/v1/servers/:id/ssh-config", get(get_ssh_policy).put(update_ssh_policy))
        .route("/api/v1/servers/:id/ssh-config/preview", post(preview_ssh_policy))
        .route("/api/v1/servers/:id/ssh-config/confirm", post(confirm_ssh_policy))
        .route("/api/v1/servers/:id/ssh-config/rollback", post(rollback_ssh_policy))
        // Snippets & Command History
        .route("/api/v1/snippets", get(list_snippets).post(create_snippet))
        .route("/api/v1/snippets/:id", put(update_snippet).delete(delete_snippet))
        .route("/api/v1/snippets/:id/run", post(run_snippet))
        .route("/api/v1/command-history", get(list_command_history))
        .route("/api/v1/command-history/suggest", get(suggest_commands))
        // Audit & Backup
        .route("/api/v1/audit-logs", get(list_audit_logs))
        .route("/api/v1/backup/export", post(export_backup))
        .route("/api/v1/backup/import", post(import_backup).layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024)))
        .with_state(state)
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "service": "keydeck" }))
}

// ---------------------------------------------------------------------------
// Auth & Edit Locks
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

async fn login(State(state): State<AppState>, Json(req): Json<LoginReq>) -> ApiResult<Response> {
    if state.desktop_token.is_some() {
        return Err(err_resp(StatusCode::FORBIDDEN, "桌面应用仅支持本机授权"));
    }
    if req.password == "admin123" || req.password.trim().is_empty() {
        return Err(err_resp(StatusCode::UNAUTHORIZED, "请使用非默认的管理员密码"));
    }
    let user = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        let login = auth::authenticate_login(
            &conn, &req.username, &req.password, state.config.server.session_ttl_hours,
            state.web_admin_hash.as_deref(),
        );
        match login {
            Ok(u) => {
                audit::record(&conn, Some(u.id), "127.0.0.1", "auth.login", &u.username, "success", json!({}));
                u
            }
            Err(e) => {
                audit::record(&conn, None, "127.0.0.1", "auth.login", &req.username, "denied", json!({}));
                return Err(err_resp(StatusCode::UNAUTHORIZED, e.to_string()));
            }
        }
    };

    let resp = Json(json!({
        "user": { "id": user.id, "username": user.username },
        "token": user.token,
        "default_read_only": state.config.security.default_read_only,
        "edit_lock_ttl_seconds": state.config.security.edit_lock_ttl_seconds,
    }))
    .into_response();
    Ok(resp)
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let user = require_user(&state, &headers)?;
    {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        auth::revoke_session(&conn, &user.token, user.id);
        audit::record(&conn, Some(user.id), "127.0.0.1", "auth.logout", &user.username, "success", json!({}));
    }
    let mut resp = Json(json!({ "ok": true })).into_response();
    resp.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_static("kd_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"),
    );
    Ok(resp)
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    Ok(Json(json!({
        "user": { "id": user.id, "username": user.username },
        "default_read_only": state.config.security.default_read_only,
        "edit_lock_ttl_seconds": state.config.security.edit_lock_ttl_seconds,
        "verify_window_seconds": state.config.security.verify_window_seconds,
        "local_keys_dir": state.config.storage.local_keys_dir,
    })))
}

#[derive(Deserialize)]
struct EditLockReq {
    #[serde(default = "default_scope")]
    scope: String,
    ttl_seconds: Option<i64>,
}
fn default_scope() -> String { "global".into() }

async fn create_edit_lock(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<EditLockReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let maximum = state.config.security.edit_lock_ttl_seconds.max(1);
    let ttl = req.ttl_seconds.unwrap_or(maximum).clamp(1, maximum);
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let (token, expires_at) = auth::create_edit_lock(&conn, user.id, &req.scope, ttl)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "file.unlock", &req.scope, "success", json!({ "ttl_seconds": ttl }));
    Ok(Json(json!({ "token": token, "scope": req.scope, "expires_at": expires_at })))
}

async fn release_edit_lock(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(token): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    auth::release_edit_lock(&conn, &token, user.id);
    audit::record(&conn, Some(user.id), "127.0.0.1", "file.lock", "global", "success", json!({}));
    Ok(Json(json!({ "ok": true })))
}

// ---------------------------------------------------------------------------
// Managed Keys
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct KeyView {
    id: String,
    name: String,
    key_type: String,
    is_temporary: bool,
    public_content: Option<String>,
    masked_preview: String,
    fingerprint: String,
    status: String,
    expires_at: Option<String>,
    tags: Vec<String>,
    note: String,
    created_at: String,
    revoked_at: Option<String>,
}

fn map_key_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<KeyView> {
    let tags_raw: String = r.get(9)?;
    let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
    Ok(KeyView {
        id: r.get(0)?,
        name: r.get(1)?,
        key_type: r.get(2)?,
        is_temporary: r.get::<_, i64>(3)? != 0,
        public_content: r.get(4)?,
        masked_preview: r.get(5)?,
        fingerprint: r.get(6)?,
        status: r.get(7)?,
        expires_at: r.get(8)?,
        tags,
        note: r.get(10)?,
        created_at: r.get(11)?,
        revoked_at: r.get(12)?,
    })
}

async fn list_keys(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Vec<KeyView>>> {
    require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    sync_legacy_key_comments(&conn);
    let mut stmt = conn
        .prepare(
            "SELECT id, name, key_type, is_temporary, public_content, masked_preview, fingerprint, status, expires_at, tags, note, created_at, revoked_at
             FROM keys ORDER BY created_at DESC",
        )
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows = stmt
        .query_map([], map_key_row)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct CreateKeyReq {
    name: String,
    #[serde(default = "default_key_type")]
    key_type: String,
    #[serde(default)]
    is_temporary: bool,
    expires_in_hours: Option<i64>,
    prefix: Option<String>,
    length: Option<usize>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    note: String,
}
fn default_key_type() -> String { "api_key".into() }

fn sanitize_ssh_comment(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn build_ssh_pub_comment(name: &str, note: &str) -> String {
    let n = sanitize_ssh_comment(name);
    let m = sanitize_ssh_comment(note);
    match (n.is_empty(), m.is_empty()) {
        (false, false) => format!("{n} - {m}"),
        (false, true) => n,
        (true, false) => m,
        (true, true) => "keydeck".to_string(),
    }
}

fn rewrite_openssh_pub_comment(pub_line: &str, comment: &str) -> String {
    let mut parts = pub_line.split_whitespace();
    let Some(algo) = parts.next() else {
        return pub_line.trim().to_string();
    };
    let Some(b64) = parts.next() else {
        return pub_line.trim().to_string();
    };
    let c = sanitize_ssh_comment(comment);
    if c.is_empty() {
        format!("{algo} {b64}")
    } else {
        format!("{algo} {b64} {c}")
    }
}

fn extract_openssh_pubkey_body(pub_line: &str) -> Option<(String, String)> {
    let mut parts = pub_line.split_whitespace();
    let algo = parts.next()?;
    let b64 = parts.next()?;
    Some((algo.to_string(), b64.to_string()))
}

fn openssh_pub_comment_is_missing_or_default(pub_line: &str) -> bool {
    let mut parts = pub_line.split_whitespace();
    if parts.next().is_none() || parts.next().is_none() {
        return false;
    }
    let comment = parts.collect::<Vec<_>>().join(" ");
    comment.is_empty() || comment.eq_ignore_ascii_case("keydeck")
}

fn sync_legacy_key_comments(conn: &rusqlite::Connection) {
    let rows: Vec<(String, String, String, String)> = match conn.prepare(
        "SELECT id, name, note, public_content FROM keys WHERE public_content IS NOT NULL AND TRIM(public_content) != ''",
    ) {
        Ok(mut stmt) => stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .ok()
            .map(|it| it.filter_map(Result::ok).collect())
            .unwrap_or_default(),
        Err(_) => return,
    };
    for (id, name, note, pub_content) in rows {
        if !openssh_pub_comment_is_missing_or_default(&pub_content) {
            continue;
        }
        let target_comment = build_ssh_pub_comment(&name, &note);
        if target_comment.eq_ignore_ascii_case("keydeck") {
            continue;
        }
        let rewritten = rewrite_openssh_pub_comment(&pub_content, &target_comment);
        if rewritten != pub_content.trim() {
            let _ = conn.execute(
                "UPDATE keys SET public_content = ?1 WHERE id = ?2",
                params![rewritten, id],
            );
        }
    }
}

async fn create_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let name = req.name.trim();
    if name.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "密钥名称不能为空"));
    }
    let note = req.note.trim();
    if note.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写备注（用途说明）"));
    }

    let (secret_plain, pub_opt, fp) = if req.key_type == "ssh_ed25519" {
        let comment = build_ssh_pub_comment(name, note);
        let kp = generate_ssh_keypair("ed25519", &comment, None)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("凭据生成失败：{e}")))?;
        (kp.private_pem, Some(kp.public_openssh), kp.fingerprint)
    } else {
        generate_secret(&req.key_type, req.prefix.as_deref(), req.length.unwrap_or(32))
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("凭据生成失败：{e}")))?
    };
    let secret_enc = state.crypto.encrypt(&secret_plain)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let masked = mask_secret(&secret_plain);
    let now = Utc::now();
    let expires_at = req.expires_in_hours.filter(|&h| h > 0).map(|h| (now + Duration::hours(h)).to_rfc3339());
    let is_temp = req.is_temporary || expires_at.is_some();
    let id = uuid::Uuid::new_v4().to_string();
    let tags_json = serde_json::to_string(&req.tags).unwrap_or_else(|_| "[]".into());

    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    conn.execute(
        "INSERT INTO keys (id, name, key_type, is_temporary, secret_enc, public_content, masked_preview, fingerprint, status, expires_at, tags, note, created_by, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', ?9, ?10, ?11, ?12, ?13, ?13)",
        params![id, name, req.key_type, is_temp as i64, secret_enc, pub_opt, masked, fp, expires_at, tags_json, req.note, user.id, now.to_rfc3339()],
    ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "key.create", name, "success", json!({ "key_type": req.key_type, "fingerprint": fp }));

    Ok(Json(json!({
        "id": id,
        "name": name,
        "key_type": req.key_type,
        "is_temporary": is_temp,
        "masked_preview": masked,
        "fingerprint": fp,
        "public_content": pub_opt,
        "expires_at": expires_at,
        "status": "active",
    })))
}

async fn get_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<KeyView>> {
    require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let view = conn
        .query_row(
            "SELECT id, name, key_type, is_temporary, public_content, masked_preview, fingerprint, status, expires_at, tags, note, created_at, revoked_at
             FROM keys WHERE id = ?1",
            params![id],
            map_key_row,
        )
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "密钥不存在"))?;
    Ok(Json(view))
}

fn ai_temp_key_filename(key_name: &str) -> String {
    let mut safe: String = key_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() {
        safe = "ai".to_string();
    }
    format!("keydeck_temp_{safe}.key")
}

fn cleanup_ai_temp_key_file(key_name: &str) -> bool {
    let path = std::env::temp_dir().join(ai_temp_key_filename(key_name));
    let Ok(meta) = std::fs::symlink_metadata(&path) else {
        return false;
    };
    if !meta.file_type().is_file() || meta.len() > 64 * 1024 {
        return false;
    }
    // Best-effort zero-overwrite before unlinking (clear readonly attribute if set by icacls/chmod)
    if let Ok(mut perms) = std::fs::metadata(&path).map(|m| m.permissions()) {
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(&path, perms);
        }
    }
    if meta.len() > 0 {
        let _ = std::fs::write(&path, vec![0u8; meta.len() as usize]);
    }
    std::fs::remove_file(&path).is_ok()
}

async fn cleanup_key_temp(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let name: String = conn
        .query_row("SELECT name FROM keys WHERE id = ?1", params![id], |r| r.get(0))
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "密钥不存在"))?;
    let cleaned = cleanup_ai_temp_key_file(&name);
    let fname = ai_temp_key_filename(&name);
    audit::record(
        &conn,
        Some(user.id),
        "127.0.0.1",
        "key.cleanup_temp",
        &name,
        "success",
        json!({ "cleaned": cleaned, "file": fname }),
    );
    let msg = if cleaned {
        format!("已擦除并删除本机临时私钥文件：{fname}")
    } else {
        format!("本机临时目录未发现残留文件：{fname}")
    };
    Ok(Json(json!({ "ok": true, "cleaned": cleaned, "message": msg })))
}

#[derive(Deserialize)]
struct UpdateKeyReq {
    name: String,
    #[serde(default)]
    note: Option<String>,
}

async fn update_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<UpdateKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(err_resp(StatusCode::BAD_REQUEST, "密钥名称长度需在 1 到 64 个字符之间"));
    }
    let note = req.note.unwrap_or_default().trim().to_string();
    if note.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写备注（用途说明）"));
    }
    let now = Utc::now().to_rfc3339();
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let (old_name, old_pub): (String, Option<String>) = conn
        .query_row(
            "SELECT name, public_content FROM keys WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "密钥不存在"))?;
    let next_pub = old_pub.map(|p| {
        let comment = build_ssh_pub_comment(name, &note);
        rewrite_openssh_pub_comment(&p, &comment)
    });
    conn.execute(
        "UPDATE keys SET name = ?1, note = ?2, public_content = ?3, updated_at = ?4 WHERE id = ?5",
        params![name, note, next_pub, now, id],
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(
        &conn,
        Some(user.id),
        "127.0.0.1",
        "key.update",
        name,
        "success",
        json!({ "key_id": id, "old_name": old_name }),
    );
    Ok(Json(json!({ "ok": true, "id": id, "name": name, "note": note })))
}

async fn delete_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let name: String = conn
        .query_row("SELECT name FROM keys WHERE id = ?1", params![id], |r| r.get(0))
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "密钥不存在"))?;
    let used: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM servers WHERE key_id = ?1)", params![id], |r| r.get(0))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if used {
        return Err(err_resp(StatusCode::CONFLICT, "该密钥仍被主机引用，请先修改对应主机的登录密钥"));
    }
    conn.execute("DELETE FROM keys WHERE id = ?1", params![id])
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let cleaned = cleanup_ai_temp_key_file(&name);
    audit::record(&conn, Some(user.id), "127.0.0.1", "key.delete", &name, "success", json!({ "key_id": id, "cleaned_temp_file": cleaned }));
    let msg = if cleaned {
        format!("已删除托管密钥「{name}」，并已自动擦除本机临时私钥文件")
    } else {
        format!("已删除托管密钥「{name}」")
    };
    Ok(Json(json!({ "ok": true, "cleaned_temp_file": cleaned, "message": msg })))
}

async fn reveal_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let (name, secret_enc, fp): (String, String, String) = conn
        .query_row("SELECT name, secret_enc, fingerprint FROM keys WHERE id = ?1 AND status = 'active' AND (expires_at IS NULL OR julianday(expires_at) > julianday('now'))", params![id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "密钥不存在、已过期或已撤销"))?;
    let plain = state.crypto.decrypt(&secret_enc)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "key.reveal", &name, "success", json!({ "fingerprint": fp }));
    Ok(Json(json!({ "id": id, "name": name, "secret": plain })))
}

#[derive(Deserialize)]
struct ExtendKeyReq {
    hours: i64,
}

async fn extend_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ExtendKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let hours = req.hours.clamp(1, 24 * 365);
    let new_exp = (Utc::now() + Duration::hours(hours)).to_rfc3339();
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let updated = conn
        .execute(
            "UPDATE keys SET expires_at = ?1, status = 'active', updated_at = ?2 WHERE id = ?3 AND status != 'revoked'",
            params![new_exp, Utc::now().to_rfc3339(), id],
        )
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if updated == 0 {
        return Err(err_resp(StatusCode::BAD_REQUEST, "密钥不存在或已吊销"));
    }
    audit::record(&conn, Some(user.id), "127.0.0.1", "key.extend", &id, "success", json!({ "hours": hours }));
    Ok(Json(json!({ "id": id, "expires_at": new_exp, "status": "active" })))
}

async fn revoke_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let now = Utc::now().to_rfc3339();
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let updated = conn
        .execute("UPDATE keys SET status = 'revoked', revoked_at = ?1, updated_at = ?1 WHERE id = ?2", params![now, id])
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if updated == 0 {
        return Err(err_resp(StatusCode::NOT_FOUND, "密钥不存在"));
    }
    audit::record(&conn, Some(user.id), "127.0.0.1", "key.revoke", &id, "success", json!({}));
    Ok(Json(json!({ "id": id, "status": "revoked", "revoked_at": now })))
}

async fn download_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Response> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let (name, secret_enc): (String, String) = conn
        .query_row("SELECT name, secret_enc FROM keys WHERE id = ?1 AND status = 'active' AND (expires_at IS NULL OR julianday(expires_at) > julianday('now'))", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "密钥不存在、已过期或已撤销"))?;
    let plain = state.crypto.decrypt(&secret_enc)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "key.download", &name, "success", json!({}));
    let safe_name = name.replace(['"', '\r', '\n', '/', '\\'], "_");
    let mut resp = plain.into_response();
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    if let Ok(hv) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}.txt\"")) {
        resp.headers_mut().insert(header::CONTENT_DISPOSITION, hv);
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Local Keys (strictly inside configured local_keys_dir)
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct LocalKeyEntry {
    name: String,
    has_private: bool,
    has_public: bool,
    public_content: Option<String>,
    fingerprint: Option<String>,
    comment: Option<String>,
    modified_at: String,
}

async fn list_local_keys(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    let dir = state.config.local_keys_path();
    let mut map: HashMap<String, LocalKeyEntry> = HashMap::new();

    if dir.exists() {
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let fname = entry.file_name().to_string_lossy().to_string();
                if matches!(fname.as_str(), "config" | "known_hosts" | "known_hosts.old" | "authorized_keys")
                    || fname.ends_with(".bak")
                    || fname.ends_with(".old")
                    || fname.ends_with(".tmp")
                {
                    continue;
                }
                let meta = match entry.metadata() {
                    Ok(m) if m.is_file() => m,
                    _ => continue,
                };
                let modified_at = meta.modified().ok().map(|t| chrono::DateTime::<Utc>::from(t).to_rfc3339()).unwrap_or_default();

                if let Some(base) = fname.strip_suffix(".pub") {
                    let pub_text = std::fs::read_to_string(entry.path()).ok();
                    let (fp, comment) = pub_text.as_deref().map(parse_pub_meta).unwrap_or((None, None));
                    let item = map.entry(base.to_string()).or_insert_with(|| LocalKeyEntry {
                        name: base.to_string(),
                        has_private: false,
                        has_public: false,
                        public_content: None,
                        fingerprint: None,
                        comment: None,
                        modified_at: modified_at.clone(),
                    });
                    item.has_public = true;
                    item.public_content = pub_text;
                    item.fingerprint = fp;
                    item.comment = comment;
                } else {
                    let item = map.entry(fname.clone()).or_insert_with(|| LocalKeyEntry {
                        name: fname,
                        has_private: false,
                        has_public: false,
                        public_content: None,
                        fingerprint: None,
                        comment: None,
                        modified_at: modified_at.clone(),
                    });
                    item.has_private = true;
                }
            }
        }
    }

    let mut list: Vec<LocalKeyEntry> = map.into_values().collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Json(json!({
        "directory": dir.to_string_lossy(),
        "keys": list,
    })))
}

fn parse_pub_meta(pub_text: &str) -> (Option<String>, Option<String>) {
    let line = pub_text.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let parsed = ssh_key::PublicKey::from_openssh(line);
    if let Ok(pk) = parsed {
        let fp = pk.fingerprint(ssh_key::HashAlg::Sha256).to_string();
        let comment = if pk.comment().is_empty() { None } else { Some(pk.comment().to_string()) };
        (Some(fp), comment)
    } else {
        (Some(format!("SHA256:{}", &sha256_hex(line.as_bytes())[..16])), None)
    }
}

#[derive(Deserialize)]
struct GenerateLocalKeyReq {
    name: String,
    #[serde(default = "default_ed25519")]
    algorithm: String,
    #[serde(default)]
    comment: String,
    passphrase: Option<String>,
}
fn default_ed25519() -> String { "ed25519".into() }

async fn generate_local_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<GenerateLocalKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let safe_name = validate_key_filename(&req.name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;

    let dir = state.config.local_keys_path();
    std::fs::create_dir_all(&dir).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let priv_path = dir.join(&safe_name);
    let pub_path = dir.join(format!("{safe_name}.pub"));

    if priv_path.exists() || pub_path.exists() {
        return Err(err_resp(StatusCode::CONFLICT, format!("同名密钥 {safe_name} 已存在，默认禁止覆盖")));
    }

    let comment = sanitize_ssh_comment(&req.comment);
    if comment.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写公钥注释 / 备注"));
    }
    let kp = generate_ssh_keypair(&req.algorithm, &comment, req.passphrase.as_deref())
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;

    std::fs::write(&priv_path, &kp.private_pem)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    std::fs::write(&pub_path, format!("{}\n", kp.public_openssh))
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "local_key.generate", &safe_name, "success", json!({ "algorithm": kp.algorithm, "fingerprint": kp.fingerprint }));

    Ok(Json(json!({
        "name": safe_name,
        "algorithm": kp.algorithm,
        "fingerprint": kp.fingerprint,
        "public_content": kp.public_openssh,
        "private_path": priv_path.to_string_lossy(),
        "public_path": pub_path.to_string_lossy(),
    })))
}

#[derive(Deserialize)]
struct LocalKeyNameReq {
    name: String,
}

#[derive(Deserialize)]
struct ImportLocalKeyReq {
    name: String,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
struct UpdateLocalKeyCommentReq {
    name: String,
    comment: String,
}

fn rewrite_local_pub_file_comment(
    pub_path: &std::path::Path,
    new_comment: &str,
) -> Result<(String, String, Option<String>, String), (StatusCode, String)> {
    let clean_comment = sanitize_ssh_comment(new_comment);
    if clean_comment.is_empty() || clean_comment.chars().count() > 128 {
        return Err((StatusCode::BAD_REQUEST, "备注长度需在 1 到 128 个字符之间".into()));
    }
    if !pub_path.is_file() {
        return Err((StatusCode::NOT_FOUND, "未找到对应的本机公钥文件（.pub）".into()));
    }
    let raw = std::fs::read_to_string(pub_path)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("读取本机公钥失败：{e}")))?;
    let non_empty_lines: Vec<&str> = raw.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if non_empty_lines.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "本机公钥文件为空".into()));
    }
    if non_empty_lines.len() > 1 {
        return Err((StatusCode::BAD_REQUEST, "本机 .pub 文件包含多行内容，为避免误删已中止修改".into()));
    }
    let line = non_empty_lines[0];
    let pk = ssh_key::PublicKey::from_openssh(line)
        .map_err(|_| (StatusCode::BAD_REQUEST, "无法解析本机 .pub 公钥格式".to_string()))?;
    let orig_fp = pk.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    let old_comment = if pk.comment().is_empty() {
        None
    } else {
        Some(pk.comment().to_string())
    };
    let rewritten = rewrite_openssh_pub_comment(line, &clean_comment);
    let verified = ssh_key::PublicKey::from_openssh(&rewritten)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "重写后的公钥校验失败".to_string()))?;
    let verified_fp = verified.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    if verified_fp != orig_fp || verified.comment() != clean_comment {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, "重写后的公钥指纹校验不一致，已中止写入".into()));
    }
    let tmp_path = pub_path.with_extension("pub.keydeck.tmp");
    let content = format!("{rewritten}\n");
    std::fs::write(&tmp_path, &content)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("写入临时公钥文件失败：{e}")))?;
    if let Err(rename_err) = std::fs::rename(&tmp_path, pub_path) {
        let write_res = std::fs::write(pub_path, &content);
        let _ = std::fs::remove_file(&tmp_path);
        write_res.map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("更新本机公钥文件失败：{rename_err}; {e}"),
            )
        })?;
    }
    Ok((rewritten, orig_fp, old_comment, clean_comment))
}

async fn update_local_key_comment(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<UpdateLocalKeyCommentReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let safe_name = validate_key_filename(&req.name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let pub_path = state.config.local_keys_path().join(format!("{safe_name}.pub"));
    let (rewritten, fp, old_comment, clean_comment) =
        rewrite_local_pub_file_comment(&pub_path, &req.comment)
            .map_err(|(code, msg)| err_resp(code, msg))?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    audit::record(
        &conn,
        Some(user.id),
        "127.0.0.1",
        "local_key.update_comment",
        &safe_name,
        "success",
        json!({
            "fingerprint": fp,
            "old_comment": old_comment,
            "new_comment": clean_comment,
        }),
    );
    Ok(Json(json!({
        "ok": true,
        "name": safe_name,
        "comment": clean_comment,
        "public_content": rewritten,
        "fingerprint": fp,
        "message": format!("已同步更新本机 {safe_name}.pub 公钥备注（私钥文件未改动）"),
    })))
}

#[derive(Deserialize)]
struct ImportPastedKeyReq {
    name: String,
    private_key: String,
    #[serde(default)]
    expires_in_hours: Option<i64>,
    #[serde(default)]
    note: Option<String>,
}

fn normalize_pasted_openssh_pem(input: &str) -> String {
    const HEADER: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const FOOTER: &str = "-----END OPENSSH PRIVATE KEY-----";
    let unix = input.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = unix.trim();
    if let (Some(h_idx), Some(f_idx)) = (trimmed.find(HEADER), trimmed.rfind(FOOTER)) {
        if f_idx > h_idx {
            let body_raw = &trimmed[h_idx + HEADER.len()..f_idx];
            let compact: String = body_raw.chars().filter(|c| !c.is_whitespace()).collect();
            if !compact.is_empty() {
                let mut out = String::with_capacity(compact.len() + 128);
                out.push_str(HEADER);
                out.push('\n');
                for chunk in compact.as_bytes().chunks(70) {
                    if let Ok(s) = std::str::from_utf8(chunk) {
                        out.push_str(s);
                        out.push('\n');
                    }
                }
                out.push_str(FOOTER);
                out.push('\n');
                return out;
            }
        }
    }
    let cleaned: Vec<&str> = trimmed.lines().map(|l| l.trim()).collect();
    format!("{}\n", cleaned.join("\n"))
}

async fn import_pasted_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ImportPastedKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let name = req.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return Err(err_resp(StatusCode::BAD_REQUEST, "密钥名称长度需在 1 到 64 个字符之间"));
    }
    let raw = req.private_key.trim();
    if raw.is_empty() || raw.len() > 32 * 1024 {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请粘贴有效的 OpenSSH 私钥内容"));
    }
    let note = req.note.unwrap_or_default().trim().to_string();
    if note.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写备注（用途说明）"));
    }
    let normalized = normalize_pasted_openssh_pem(raw);
    let key = crate::terminal::identity::parse_managed_key(&normalized)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let existing_comment = key.comment().trim();
    let pub_raw = key
        .public_key()
        .to_openssh()
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "无法从私钥生成对应公钥"))?;
    let pub_text = if existing_comment.is_empty() || existing_comment.eq_ignore_ascii_case("keydeck") {
        rewrite_openssh_pub_comment(&pub_raw, &build_ssh_pub_comment(name, &note))
    } else {
        pub_raw
    };
    let fp = key.public_key().fingerprint(ssh_key::HashAlg::Sha256).to_string();
    let secret_enc = state
        .crypto
        .encrypt(&normalized)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now();
    let hours = req.expires_in_hours.unwrap_or(0);
    let is_temp = hours > 0;
    let expires_at = if is_temp {
        Some((now + Duration::hours(hours.clamp(1, 24 * 365))).to_rfc3339())
    } else {
        None
    };
    let now_s = now.to_rfc3339();
    let masked = mask_secret(&normalized);
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    conn.execute(
        "INSERT INTO keys (id, name, key_type, is_temporary, secret_enc, public_content, masked_preview, fingerprint, status, expires_at, tags, note, created_by, created_at, updated_at)
         VALUES (?1, ?2, 'ssh_ed25519', ?3, ?4, ?5, ?6, ?7, 'active', ?8, '[\"imported\"]', ?9, ?10, ?11, ?11)",
        params![id, name, if is_temp { 1 } else { 0 }, secret_enc, pub_text, masked, fp, expires_at, note, user.id, now_s],
    )
    .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "key.import", name, "success", json!({ "fingerprint": fp }));
    Ok(Json(json!({ "id": id, "name": name, "fingerprint": fp })))
}

async fn import_local_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ImportLocalKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let safe_name = validate_key_filename(&req.name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let note = req.note.trim();
    if note.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写备注（用途说明）"));
    }
    let dir = state.config.local_keys_path();
    let priv_path = dir.join(&safe_name);
    if !priv_path.exists() {
        return Err(err_resp(StatusCode::NOT_FOUND, "本地私钥文件不存在"));
    }
    let priv_text = std::fs::read_to_string(&priv_path)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let key = crate::terminal::identity::parse_managed_key(&priv_text)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    let pub_raw = key.public_key().to_openssh()
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "无法从私钥生成对应公钥"))?;
    let pub_text = rewrite_openssh_pub_comment(&pub_raw, &build_ssh_pub_comment(&safe_name, note));
    let fp = key.public_key().fingerprint(ssh_key::HashAlg::Sha256).to_string();
    let secret_enc = state.crypto.encrypt(&priv_text)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let masked = mask_secret(&priv_text);
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    conn.execute(
        "INSERT INTO keys (id, name, key_type, is_temporary, secret_enc, public_content, masked_preview, fingerprint, status, tags, note, created_by, created_at, updated_at)
         VALUES (?1, ?2, 'ssh_ed25519', 0, ?3, ?4, ?5, ?6, 'active', '[\"imported\"]', ?7, ?8, ?9, ?9)",
        params![id, safe_name, secret_enc, pub_text, masked, fp, note, user.id, now],
    ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "local_key.import", &safe_name, "success", json!({ "fingerprint": fp }));
    Ok(Json(json!({ "id": id, "name": safe_name, "fingerprint": fp })))
}

async fn delete_local_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(req): Query<LocalKeyNameReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let safe_name = validate_key_filename(&req.name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let dir = state.config.local_keys_path();
    let trash = state.config.trash_path();
    std::fs::create_dir_all(&trash).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let ts = Utc::now().format("%Y%m%d%H%M%S");
    let mut moved = Vec::new();
    for fname in [safe_name.clone(), format!("{safe_name}.pub")] {
        let p = dir.join(&fname);
        if p.exists() {
            let dest = trash.join(format!("{ts}_{fname}"));
            std::fs::rename(&p, &dest).or_else(|_| {
                std::fs::copy(&p, &dest).and_then(|_| std::fs::remove_file(&p))
            }).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            moved.push(fname);
        }
    }
    if moved.is_empty() {
        return Err(err_resp(StatusCode::NOT_FOUND, "未找到该本地密钥"));
    }
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "local_key.delete", &safe_name, "success", json!({ "moved_to_trash": moved }));
    Ok(Json(json!({ "ok": true, "moved_to_trash": moved })))
}

// ---------------------------------------------------------------------------
// Local Filesystem Explorer (Read-Only, for SFTP Dual-Pane File Manager)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LocalFsQuery {
    #[serde(default)]
    path: String,
}

fn user_home_dir() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("USERPROFILE") {
        let pb = std::path::PathBuf::from(p);
        if pb.is_dir() {
            return pb;
        }
    }
    if let Ok(p) = std::env::var("HOME") {
        let pb = std::path::PathBuf::from(p);
        if pb.is_dir() {
            return pb;
        }
    }
    if cfg!(windows) {
        std::path::PathBuf::from("C:\\")
    } else {
        std::path::PathBuf::from("/")
    }
}

fn normalize_local_fs_path(raw: &str) -> Result<std::path::PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(user_home_dir());
    }
    if trimmed.starts_with("\\\\") || trimmed.starts_with("//") {
        return Err("不支持网络 UNC 路径，请输入本机磁盘目录".into());
    }
    if trimmed == "~" {
        return Ok(user_home_dir());
    }
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        return Ok(user_home_dir().join(rest));
    }
    #[cfg(windows)]
    {
        let bytes = trimmed.as_bytes();
        if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Ok(std::path::PathBuf::from(format!("{}:\\", (bytes[0] as char).to_ascii_uppercase())));
        }
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes.get(2).copied() != Some(b'\\') && bytes.get(2).copied() != Some(b'/') {
            return Err("请输入完整的绝对路径（例如 C:\\Users）".into());
        }
    }
    let pb = std::path::PathBuf::from(trimmed);
    if !pb.is_absolute() {
        return Err("请输入完整的本机绝对路径".into());
    }
    Ok(pb)
}

fn canonicalize_local_path(p: &std::path::Path) -> Result<std::path::PathBuf, String> {
    let resolved = match std::fs::canonicalize(p) {
        Ok(c) => c,
        Err(_) => p.to_path_buf(),
    };
    let s = resolved.to_string_lossy();
    #[cfg(windows)]
    {
        if s.starts_with(r"\\?\UNC\") || s.starts_with(r"\\?\unc\") {
            return Err("不支持指向网络共享的符号链接".into());
        }
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return Ok(std::path::PathBuf::from(stripped));
        }
    }
    if s.starts_with("\\\\") || s.starts_with("//") {
        return Err("不支持网络 UNC 路径".into());
    }
    Ok(resolved)
}

fn list_local_drives() -> Vec<String> {
    #[cfg(windows)]
    {
        (b'C'..=b'Z')
            .filter_map(|c| {
                let d = format!("{}:\\", c as char);
                std::path::Path::new(&d).exists().then_some(d)
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        vec!["/".to_string()]
    }
}

fn list_quick_places(home: &std::path::Path) -> Vec<serde_json::Value> {
    let candidates = [
        ("主目录", home.to_path_buf()),
        ("桌面", home.join("Desktop")),
        ("下载", home.join("Downloads")),
        ("文档", home.join("Documents")),
    ];
    candidates
        .into_iter()
        .filter(|(_, p)| p.is_dir())
        .map(|(name, p)| json!({ "name": name, "path": p.to_string_lossy() }))
        .collect()
}

async fn local_fs_list(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LocalFsQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    let target = normalize_local_fs_path(&q.path)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;

    let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, (StatusCode, String)> {
        if !target.exists() {
            return Err((StatusCode::NOT_FOUND, format!("目录不存在：{}", target.display())));
        }
        let target = canonicalize_local_path(&target).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        if !target.is_dir() {
            return Err((StatusCode::BAD_REQUEST, "目标路径不是文件夹".into()));
        }
        let read = std::fs::read_dir(&target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                (StatusCode::FORBIDDEN, "无权访问该目录".into())
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, format!("读取目录失败：{e}"))
            }
        })?;

        const MAX_ENTRIES: usize = 5000;
        let mut entries: Vec<serde_json::Value> = Vec::new();
        let mut omitted: usize = 0;

        for item in read.flatten() {
            if entries.len() >= MAX_ENTRIES {
                omitted += 1;
                continue;
            }
            let name = item.file_name().to_string_lossy().to_string();
            let item_path = item.path();
            let meta = item.metadata().or_else(|_| std::fs::symlink_metadata(&item_path)).ok();
            let ft = item.file_type().ok();
            let is_dir = meta.as_ref().map(|m| m.is_dir()).or_else(|| ft.map(|t| t.is_dir())).unwrap_or(false);
            let is_file = meta.as_ref().map(|m| m.is_file()).or_else(|| ft.map(|t| t.is_file())).unwrap_or(false);
            let is_link = ft.map(|t| t.is_symlink()).unwrap_or(false);
            let kind = if is_dir {
                "dir"
            } else if is_file {
                "file"
            } else if is_link {
                "link"
            } else {
                "other"
            };
            let size = if is_file { meta.as_ref().map(|m| m.len()) } else { None };
            let modified = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64);

            entries.push(json!({
                "name": name,
                "path": item_path.to_string_lossy(),
                "kind": kind,
                "size": size,
                "modified": modified,
            }));
        }

        entries.sort_by(|a, b| {
            let ad = a["kind"] == "dir";
            let bd = b["kind"] == "dir";
            bd.cmp(&ad).then_with(|| {
                let an = a["name"].as_str().unwrap_or("").to_lowercase();
                let bn = b["name"].as_str().unwrap_or("").to_lowercase();
                an.cmp(&bn)
            })
        });

        let cur_str = target.to_string_lossy().to_string();
        let parent_str = target
            .parent()
            .map(|p| p.to_string_lossy().to_string())
            .filter(|p| !p.is_empty() && p != &cur_str);
        let home = user_home_dir();

        Ok(json!({
            "path": cur_str,
            "parent": parent_str,
            "drives": list_local_drives(),
            "quick_places": list_quick_places(&home),
            "entries": entries,
            "omitted": omitted,
        }))
    })
    .await
    .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "读取本机目录任务中断"))?
    .map_err(|(code, msg)| err_resp(code, msg))?;

    Ok(Json(result))
}

async fn local_fs_read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<LocalFsQuery>,
) -> Result<Response, (StatusCode, Json<serde_json::Value>)> {
    let _user = require_user(&state, &headers)?;
    if q.path.trim().is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请提供本机文件路径"));
    }
    let target = normalize_local_fs_path(&q.path)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;

    const MAX_LOCAL_READ: u64 = 200 * 1024 * 1024;
    let bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, (StatusCode, String)> {
        let target = canonicalize_local_path(&target).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        let meta = std::fs::metadata(&target).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                (StatusCode::NOT_FOUND, "本机文件不存在".into())
            } else if e.kind() == std::io::ErrorKind::PermissionDenied {
                (StatusCode::FORBIDDEN, "无权读取该文件".into())
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, format!("无法读取文件信息：{e}"))
            }
        })?;
        if !meta.is_file() {
            return Err((StatusCode::BAD_REQUEST, "目标路径不是普通文件".into()));
        }
        if meta.len() > MAX_LOCAL_READ {
            return Err((
                StatusCode::PAYLOAD_TOO_LARGE,
                "文件超过 200 MB，请点击「选择文件」或直接拖入右侧上传大文件".into(),
            ));
        }
        std::fs::read(&target).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("读取文件失败：{e}")))
    })
    .await
    .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "读取本机文件任务中断"))?
    .map_err(|(code, msg)| err_resp(code, msg))?;

    let mut resp = Response::new(axum::body::Body::from(bytes));
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Files (Read-Only by default + Edit Lock + Atomic Write + Backup/Rollback)
// ---------------------------------------------------------------------------

async fn file_roots(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    Ok(Json(json!({ "roots": state.config.files.allowed_roots })))
}

#[derive(Deserialize)]
struct PathQuery {
    path: String,
}

async fn file_tree(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let (resolved, root) = match files::resolve_allowed_path(&q.path, &state.config.files.allowed_roots) {
        Ok(r) => r,
        Err(e) => {
            if let Ok(conn) = state.db.lock() {
                audit::record(&conn, Some(user.id), "127.0.0.1", "file.tree", &q.path, "denied", json!({ "reason": e.to_string() }));
            }
            return Err(err_resp(StatusCode::FORBIDDEN, e.to_string()));
        }
    };
    let entries = files::list_directory(&resolved)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!({ "path": q.path, "root_read_only": root.read_only, "entries": entries })))
}

async fn get_file_content(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> ApiResult<Json<files::FileContentResponse>> {
    let user = require_user(&state, &headers)?;
    let (resolved, root) = match files::resolve_allowed_path(&q.path, &state.config.files.allowed_roots) {
        Ok(r) => r,
        Err(e) => {
            if let Ok(conn) = state.db.lock() {
                audit::record(&conn, Some(user.id), "127.0.0.1", "file.read", &q.path, "denied", json!({ "reason": e.to_string() }));
            }
            return Err(err_resp(StatusCode::FORBIDDEN, e.to_string()));
        }
    };
    let resp = files::read_file_content(&resolved, root.read_only, state.config.security.max_edit_file_bytes)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(resp))
}

#[derive(Deserialize)]
struct DiffReq {
    path: String,
    content: String,
}

async fn diff_file_content(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<DiffReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    let (resolved, _) = files::resolve_allowed_path(&req.path, &state.config.files.allowed_roots)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    let current = std::fs::read_to_string(&resolved)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let label = resolved.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| req.path.clone());
    let diff = files::unified_diff(&current, &req.content, &label);
    Ok(Json(json!({ "diff": diff, "has_changes": current != req.content })))
}

#[derive(Deserialize)]
struct SaveFileReq {
    path: String,
    content: String,
    #[serde(default)]
    expected_sha256: String,
    #[serde(default = "default_reason")]
    reason: String,
}
fn default_reason() -> String { "manual_edit".into() }

async fn save_file_content(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SaveFileReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let _lock = require_file_lock(&state, &headers, user.id, &req.path)?;
    let (resolved, root) = files::resolve_allowed_path(&req.path, &state.config.files.allowed_roots)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if root.read_only {
        return Err(err_resp(StatusCode::FORBIDDEN, "该白名单目录配置为强制只读"));
    }

    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let (backup_id, new_sha) = files::atomic_write_with_backup(
        &conn,
        &resolved,
        &req.content,
        &req.expected_sha256,
        &state.config.backup_path(),
        user.id,
        &req.reason,
        state.config.storage.max_backups_per_file,
    ).map_err(|e| {
        let msg = e.to_string();
        let code = if msg.contains("SHA-256") { StatusCode::CONFLICT } else { StatusCode::BAD_REQUEST };
        err_resp(code, msg)
    })?;
    auth::release_edit_lock(&conn, &_lock, user.id);
    audit::record(&conn, Some(user.id), "127.0.0.1", "file.save", &req.path, "success", json!({ "backup_id": backup_id, "sha256_after": new_sha }));
    Ok(Json(json!({ "ok": true, "backup_id": backup_id, "sha256": new_sha })))
}

async fn file_backups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<PathQuery>,
) -> ApiResult<Json<Vec<files::FileBackupEntry>>> {
    let _user = require_user(&state, &headers)?;
    let (resolved, _) = files::resolve_allowed_path(&q.path, &state.config.files.allowed_roots)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    let clean = resolved.to_string_lossy().strip_prefix(r"\\?\").unwrap_or(&resolved.to_string_lossy()).to_string();
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let rows = files::list_backups(&conn, &clean)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct RollbackReq {
    backup_id: String,
    expected_sha256: String,
}

async fn rollback_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RollbackReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let (file_path, backup_path): (String, String) = conn
        .query_row(
            "SELECT file_path, backup_path FROM file_backups WHERE id = ?1",
            params![req.backup_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "备份记录不存在"))?;
    let token = auth::validate_edit_lock_for_scope(&conn, &headers, user.id, Some(&file_path))
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    let (resolved, root) = files::resolve_allowed_path(&file_path, &state.config.files.allowed_roots)
        .map_err(|e| err_resp(StatusCode::FORBIDDEN, e.to_string()))?;
    if root.read_only {
        return Err(err_resp(StatusCode::FORBIDDEN, "该白名单目录配置为强制只读"));
    }
    let old_content = std::fs::read_to_string(&backup_path)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, format!("无法读取备份文件: {e}")))?;
    let (new_backup_id, new_sha) = files::atomic_write_with_backup(
        &conn,
        &resolved,
        &old_content,
        &req.expected_sha256,
        &state.config.backup_path(),
        user.id,
        "rollback",
        state.config.storage.max_backups_per_file,
    ).map_err(|e| {
        let message = e.to_string();
        let code = if message.contains("SHA-256") { StatusCode::CONFLICT } else { StatusCode::BAD_REQUEST };
        err_resp(code, message)
    })?;
    auth::release_edit_lock(&conn, &token, user.id);
    audit::record(&conn, Some(user.id), "127.0.0.1", "file.rollback", &file_path, "success", json!({ "restored_from": req.backup_id, "safety_backup": new_backup_id }));
    Ok(Json(json!({ "ok": true, "sha256": new_sha, "safety_backup_id": new_backup_id })))
}

// ---------------------------------------------------------------------------
// Servers (Multi-auth, Pin/Group, One-Click Copy, SSH Policy Options)
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, Clone)]
struct SshPolicyOptions {
    auth_mode: String, // "key_only" | "both" | "password_only"
    permit_root_login: String, // "prohibit-password" | "no" | "yes"
    port: i64,
    kbd_interactive: bool,
}

impl Default for SshPolicyOptions {
    fn default() -> Self {
        Self {
            auth_mode: "key_only".into(),
            permit_root_login: "prohibit-password".into(),
            port: 22,
            kbd_interactive: false,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct ServerView {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) env: String,
    pub(crate) host: String,
    pub(crate) port: i64,
    pub(crate) username: String,
    pub(crate) auth_type: String,
    pub(crate) key_id: Option<String>,
    pub(crate) identity_file_path: Option<String>,
    pub(crate) has_password: bool,
    pub(crate) proxy_jump: Option<String>,
    pub(crate) default_dir: Option<String>,
    pub(crate) group_name: String,
    pub(crate) is_pinned: bool,
    pub(crate) ssh_policy_verify_until: Option<String>,
    pub(crate) note: String,
    pub(crate) created_at: String,
}

fn map_server_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ServerView> {
    let pw_enc: Option<String> = r.get(9)?;
    Ok(ServerView {
        id: r.get(0)?,
        name: r.get(1)?,
        env: r.get(2)?,
        host: r.get(3)?,
        port: r.get(4)?,
        username: r.get(5)?,
        auth_type: r.get(6)?,
        key_id: r.get(7)?,
        identity_file_path: r.get(8)?,
        has_password: pw_enc.as_ref().map(|s| !s.is_empty()).unwrap_or(false),
        proxy_jump: r.get(10)?,
        default_dir: r.get(11)?,
        group_name: r.get(12)?,
        is_pinned: r.get::<_, i64>(13)? != 0,
        ssh_policy_verify_until: r.get(14)?,
        note: r.get(15)?,
        created_at: r.get(16)?,
    })
}

async fn list_servers(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Vec<ServerView>>> {
    require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let mut stmt = conn
        .prepare(
            "SELECT id, name, env, host, port, username, auth_type, key_id, identity_file_path, password_enc,
                    proxy_jump, default_dir, group_name, is_pinned, ssh_policy_verify_until, note, created_at
             FROM servers ORDER BY is_pinned DESC, group_name ASC, name ASC",
        )
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows = stmt
        .query_map([], map_server_row)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct ServerUpsertReq {
    name: String,
    #[serde(default = "default_env")]
    env: String,
    host: String,
    #[serde(default = "default_port")]
    port: i64,
    username: String,
    #[serde(default = "default_auth_type")]
    auth_type: String,
    key_id: Option<String>,
    identity_file_path: Option<String>,
    password: Option<String>,
    #[serde(default)]
    clear_password: bool,
    proxy_jump: Option<String>,
    default_dir: Option<String>,
    #[serde(default = "default_group")]
    group_name: String,
    #[serde(default)]
    is_pinned: bool,
    #[serde(default)]
    note: String,
}
fn default_env() -> String { "dev".into() }
fn default_port() -> i64 { 22 }
fn default_auth_type() -> String { "key".into() }
fn default_group() -> String { "默认分组".into() }

fn normalize_auth_type(raw: &str) -> &'static str {
    match raw.trim() {
        "password" | "password_only" => "password",
        "key_and_password" | "both" => "key_and_password",
        _ => "key",
    }
}

fn auth_type_label(raw: &str) -> &'static str {
    match normalize_auth_type(raw) {
        "password" => "仅密码登录",
        "key_and_password" => "密钥优先，密码备用",
        _ => "仅密钥登录",
    }
}

fn clean_opt(v: &Option<String>) -> Option<String> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn validate_server_req(req: &ServerUpsertReq) -> ApiResult<(&'static str, String, String, String, String)> {
    let name = req.name.trim().to_string();
    let host = req.host.trim().to_string();
    let username = req.username.trim().to_string();
    let group_name = {
        let g = req.group_name.trim();
        if g.is_empty() { "默认分组".to_string() } else { g.to_string() }
    };
    if name.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写服务器别名"));
    }
    if host.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写服务器 IP 或域名"));
    }
    if username.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写登录用户名"));
    }
    if !(1..=65535).contains(&req.port) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "端口号必须在 1–65535 之间"));
    }
    crate::terminal::identity::validate_target(&host, &username, req.port, clean_opt(&req.proxy_jump).as_deref())
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    if let Some(password) = &req.password {
        crate::terminal::identity::validate_secret(password)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    }
    if clean_opt(&req.key_id).is_some() && clean_opt(&req.identity_file_path).is_some() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请仅选择一种 SSH 私钥来源"));
    }
    Ok((normalize_auth_type(&req.auth_type), name, host, username, group_name))
}

#[derive(Deserialize)]
struct RenameGroupReq {
    old_name: String,
    new_name: String,
}

async fn rename_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RenameGroupReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let old_name = req.old_name.trim();
    let new_name = req.new_name.trim();
    if old_name.is_empty() || new_name.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "分组名不能为空"));
    }
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let updated = conn
        .execute(
            "UPDATE servers SET group_name = ?1, updated_at = ?2 WHERE group_name = ?3",
            params![new_name, Utc::now().to_rfc3339(), old_name],
        )
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(
        &conn,
        Some(user.id),
        "127.0.0.1",
        "group.rename",
        old_name,
        "success",
        json!({ "new_name": new_name, "updated": updated }),
    );
    Ok(Json(json!({ "ok": true, "updated": updated, "group_name": new_name })))
}

async fn create_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ServerUpsertReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let (auth_type, name, host, username, group_name) = validate_server_req(&req)?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let uses_key = auth_type != "password";
    let uses_pw = auth_type != "key";
    let key_id = if uses_key { clean_opt(&req.key_id) } else { None };
    let identity_file_path = if uses_key { clean_opt(&req.identity_file_path) } else { None };
    let proxy_jump = clean_opt(&req.proxy_jump);
    let default_dir = clean_opt(&req.default_dir);
    let pw_enc = if uses_pw {
        match req.password.as_deref().filter(|s| !s.is_empty()) {
            Some(pw) => Some(state.crypto.encrypt(pw).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?),
            None => None,
        }
    } else {
        None
    };
    let policy_mode = match auth_type {
        "password" => "password_only",
        "key_and_password" => "both",
        _ => "key_only",
    };
    let policy = SshPolicyOptions {
        auth_mode: policy_mode.into(),
        port: req.port,
        ..SshPolicyOptions::default()
    };
    let policy_json = serde_json::to_string(&policy).unwrap_or_default();

    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    if let Some(id) = &key_id {
        crate::terminal::identity::managed_key(&conn, &state.crypto, id)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    }
    conn.execute(
        "INSERT INTO servers (id, name, env, host, port, username, auth_type, key_id, identity_file_path, password_enc, proxy_jump, default_dir, group_name, is_pinned, ssh_policy_json, note, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?17)",
        params![id, name, req.env, host, req.port, username, auth_type, key_id, identity_file_path, pw_enc, proxy_jump, default_dir, group_name, req.is_pinned as i64, policy_json, req.note.trim(), now],
    ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.create", &name, "success", json!({ "host": host, "auth_type": auth_type }));
    Ok(Json(json!({ "id": id, "name": name })))
}

async fn update_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<ServerUpsertReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let (auth_type, name, host, username, group_name) = validate_server_req(&req)?;
    let uses_key = auth_type != "password";
    let uses_pw = auth_type != "key";
    let key_id = if uses_key { clean_opt(&req.key_id) } else { None };
    let identity_file_path = if uses_key { clean_opt(&req.identity_file_path) } else { None };
    let proxy_jump = clean_opt(&req.proxy_jump);
    let default_dir = clean_opt(&req.default_dir);

    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    if let Some(id) = &key_id {
        crate::terminal::identity::managed_key(&conn, &state.crypto, id)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    }
    let pw_enc = if !uses_pw || req.clear_password {
        None
    } else {
        match req.password.as_deref().filter(|s| !s.is_empty()) {
            Some(pw) => Some(state.crypto.encrypt(pw).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?),
            None => conn.query_row(
                "SELECT CASE WHEN host = ?2 AND port = ?3 AND username = ?4 AND proxy_jump IS ?5
                    THEN password_enc ELSE NULL END FROM servers WHERE id = ?1",
                params![id, host, req.port, username, proxy_jump], |r| r.get(0),
            ).map_err(|_| err_resp(StatusCode::BAD_REQUEST, "无法读取原登录凭据"))?,
        }
    };
    let updated = conn.execute(
        "UPDATE servers SET name=?1, env=?2, host=?3, port=?4, username=?5, auth_type=?6, key_id=?7, identity_file_path=?8, password_enc=?9, proxy_jump=?10, default_dir=?11, group_name=?12, is_pinned=?13, note=?14, updated_at=?15 WHERE id=?16",
        params![name, req.env, host, req.port, username, auth_type, key_id, identity_file_path, pw_enc, proxy_jump, default_dir, group_name, req.is_pinned as i64, req.note.trim(), Utc::now().to_rfc3339(), id],
    ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if updated == 0 {
        return Err(err_resp(StatusCode::NOT_FOUND, "服务器不存在"));
    }
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.update", &name, "success", json!({ "auth_type": auth_type }));
    Ok(Json(json!({ "ok": true })))
}

async fn delete_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    conn.execute("DELETE FROM servers WHERE id = ?1", params![id])
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::terminal::identity::clear_session_password(&id);
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.delete", &id, "success", json!({}));
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct PinReq {
    is_pinned: bool,
    group_name: Option<String>,
}

async fn pin_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<PinReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    if let Some(group) = req.group_name.filter(|s| !s.trim().is_empty()) {
        conn.execute(
            "UPDATE servers SET is_pinned = ?1, group_name = ?2, updated_at = ?3 WHERE id = ?4",
            params![req.is_pinned as i64, group.trim(), Utc::now().to_rfc3339(), id],
        ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    } else {
        conn.execute(
            "UPDATE servers SET is_pinned = ?1, updated_at = ?2 WHERE id = ?3",
            params![req.is_pinned as i64, Utc::now().to_rfc3339(), id],
        ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.pin", &id, "success", json!({ "is_pinned": req.is_pinned }));
    Ok(Json(json!({ "ok": true, "is_pinned": req.is_pinned })))
}

#[derive(Deserialize)]
struct CopyQuery {
    #[serde(default = "default_copy_fmt")]
    format: String,
}
fn default_copy_fmt() -> String { "ssh".into() }

async fn copy_server_info(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<CopyQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let s = conn.query_row(
        "SELECT id, name, env, host, port, username, auth_type, key_id, identity_file_path, password_enc,
                proxy_jump, default_dir, group_name, is_pinned, ssh_policy_verify_until, note, created_at
         FROM servers WHERE id = ?1",
        params![id],
        map_server_row,
    ).map_err(|_| err_resp(StatusCode::NOT_FOUND, "服务器不存在"))?;

    if s.key_id.is_some() && q.format != "summary" {
        return Err(err_resp(StatusCode::BAD_REQUEST, "托管私钥仅在 KeyDeck 连接时可用，无法复制为外部命令"));
    }
    let id_flag = s.identity_file_path.as_deref().filter(|p| !p.is_empty()).map(|p| format!("-i \"{p}\" ")).unwrap_or_default();
    let jump_flag = s.proxy_jump.as_deref().filter(|p| !p.is_empty()).map(|p| format!("-J {p} ")).unwrap_or_default();

    let text = match q.format.as_str() {
        "config" => {
            let mut out = format!("Host {}\n    HostName {}\n    User {}\n    Port {}", s.name, s.host, s.username, s.port);
            if let Some(p) = s.identity_file_path.as_deref().filter(|x| !x.is_empty()) {
                out.push_str(&format!("\n    IdentityFile {p}"));
            }
            if let Some(j) = s.proxy_jump.as_deref().filter(|x| !x.is_empty()) {
                out.push_str(&format!("\n    ProxyJump {j}"));
            }
            out
        }
        "scp" => format!("scp -P {} {}{}<local_file> {}@{}:~/", s.port, id_flag, jump_flag, s.username, s.host),
        "summary" => format!(
            "服务器：{}\n环境/分组：{} / {}\n地址：{}:{}\n用户：{}\n认证方式：{}\n私钥路径：{}\n备注：{}",
            s.name,
            s.env,
            s.group_name,
            s.host,
            s.port,
            s.username,
            auth_type_label(&s.auth_type),
            if s.key_id.is_some() { "托管私钥" } else { s.identity_file_path.as_deref().unwrap_or("未指定") },
            s.note
        ),
        _ => format!("ssh {}{}-p {} {}@{}", id_flag, jump_flag, s.port, s.username, s.host),
    };

    Ok(Json(json!({ "format": q.format, "text": text })))
}

async fn test_server_connection(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let (name, host, port, auth_type): (String, String, i64, String) = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        conn.query_row("SELECT name, host, port, auth_type FROM servers WHERE id = ?1", params![id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        }).map_err(|_| err_resp(StatusCode::NOT_FOUND, "服务器不存在"))?
    };

    let addr = format!("{host}:{port}");
    let start = Instant::now();
    let res = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    ).await;
    let latency_ms = start.elapsed().as_millis() as i64;

    let (ok, message) = match res {
        Ok(Ok(_)) => (true, format!("TCP 端口可达（{latency_ms}ms），预设认证方式：{}", auth_type_label(&auth_type))),
        Ok(Err(e)) => (false, format!("连接被拒绝或不可达：{e}")),
        Err(_) => (false, "连接超时（请检查防火墙、安全组或端口）".into()),
    };

    if let Ok(conn) = state.db.lock() {
        audit::record(&conn, Some(user.id), "127.0.0.1", "server.test", &name, if ok { "success" } else { "error" }, json!({ "latency_ms": latency_ms }));
    }
    Ok(Json(json!({ "ok": ok, "latency_ms": latency_ms, "auth_type": auth_type, "message": message })))
}

async fn open_terminal(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    #[cfg(target_os = "windows")]
    let launched = {
        use crate::terminal::identity::Login;
        let login = Login::resolve(&state, &server, true).await
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
        let mut cmd = tokio::process::Command::new("ssh");
        login.apply_process(&mut cmd);
        const CREATE_NEW_CONSOLE: u32 = 0x10;
        let mut child = cmd.creation_flags(CREATE_NEW_CONSOLE).spawn()
            .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, format!("无法启动外部 SSH 终端：{e}")))?;
        tokio::spawn(async move {
            let _ = child.wait().await;
            drop(login);
        });
        true
    };
    #[cfg(not(target_os = "windows"))]
    let launched = false;
    let ssh_cmd = if launched { String::new() } else {
        let info = copy_server_info(State(state.clone()), headers, AxumPath(id), Query(CopyQuery {format: "ssh".into()})).await?;
        info.0["text"].as_str().unwrap_or_default().to_owned()
    };

    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.open_terminal",
            &server.name,
            if launched { "requested" } else { "fallback" },
            json!({}),
        );
    }

    Ok(Json(json!({
        "ok": true,
        "launched": launched,
        "command": ssh_cmd,
        "message": if launched {
            format!("已为「{}」启动外部 SSH 终端", server.name)
        } else {
            "已生成终端启动命令（请复制后在终端执行）".to_string()
        },
    })))
}

async fn import_ssh_config(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let cfg_path = state.config.local_keys_path().join("config");
    if !cfg_path.exists() {
        return Ok(Json(json!({ "imported": 0, "message": "未找到 ssh/config 文件" })));
    }
    let raw_text = std::fs::read_to_string(&cfg_path)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let text = raw_text.strip_prefix('\u{FEFF}').unwrap_or(&raw_text);

    let mut parsed: Vec<(String, String, String, i64, Option<String>)> = Vec::new();
    let mut cur: Option<(String, String, String, i64, Option<String>)> = None;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let mut parts = line.split_whitespace();
        let Some(k) = parts.next() else { continue; };
        let val = parts.collect::<Vec<_>>().join(" ");
        match k.to_lowercase().as_str() {
            "host" => {
                if let Some(item) = cur.take() {
                    if !item.0.contains('*') && !item.1.is_empty() { parsed.push(item); }
                }
                cur = Some((val, String::new(), "root".into(), 22, None));
            }
            "hostname" => if let Some(c) = cur.as_mut() { c.1 = val; },
            "user" => if let Some(c) = cur.as_mut() { c.2 = val; },
            "port" => if let Some(c) = cur.as_mut() { if let Ok(p) = val.parse() { c.3 = p; } },
            "identityfile" => if let Some(c) = cur.as_mut() { c.4 = Some(val); },
            _ => {}
        }
    }
    if let Some(item) = cur {
        if !item.0.contains('*') && !item.1.is_empty() { parsed.push(item); }
    }

    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let mut count = 0;
    let now = Utc::now().to_rfc3339();
    for (alias, host, username, port, id_file) in parsed {
        let exists: i64 = conn.query_row("SELECT COUNT(*) FROM servers WHERE name = ?1 AND host = ?2", params![alias, host], |r| r.get(0)).unwrap_or(0);
        if exists > 0 { continue; }
        let id = uuid::Uuid::new_v4().to_string();
        let _ = conn.execute(
            "INSERT INTO servers (id, name, env, host, port, username, auth_type, identity_file_path, group_name, is_pinned, note, created_at, updated_at)
             VALUES (?1, ?2, 'dev', ?3, ?4, ?5, 'key', ?6, '导入分组', 0, 'from ssh/config', ?7, ?7)",
            params![id, alias, host, port, username, id_file, now],
        );
        count += 1;
    }
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.import_ssh_config", "ssh/config", "success", json!({ "imported": count }));
    Ok(Json(json!({ "imported": count })))
}

pub(crate) fn load_server_by_id(conn: &Connection, id: &str) -> ApiResult<ServerView> {
    conn.query_row(
        "SELECT id, name, env, host, port, username, auth_type, key_id, identity_file_path, password_enc,
                proxy_jump, default_dir, group_name, is_pinned, ssh_policy_verify_until, note, created_at
         FROM servers WHERE id = ?1",
        params![id],
        map_server_row,
    )
    .map_err(|_| err_resp(StatusCode::NOT_FOUND, "服务器不存在"))
}

fn validate_openssh_pubkey(raw: &str) -> ApiResult<(String, String, String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请提供有效的公钥内容"));
    }
    if trimmed.to_ascii_uppercase().contains("PRIVATE KEY") {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "检测到私钥内容，请只粘贴公钥（.pub）",
        ));
    }
    let line = trimmed
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("")
        .trim();
    if trimmed.lines().filter(|l| !l.trim().is_empty()).count() > 1 {
        return Err(err_resp(StatusCode::BAD_REQUEST, "一次只能部署一条单行公钥"));
    }
    let pk = ssh_key::PublicKey::from_openssh(line)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, format!("公钥格式无效：{e}")))?;
    let fp = pk.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    let algo = pk.algorithm().to_string();
    let comment = if pk.comment().is_empty() {
        None
    } else {
        Some(pk.comment().to_string())
    };
    Ok((line.to_string(), fp, algo, comment))
}

async fn run_ssh_command_with_pw(
    state: &AppState,
    server: &ServerView,
    remote_cmd: &str,
    stdin_bytes: Option<&[u8]>,
) -> Result<(bool, String, String), String> {
    let (code, stdout, stderr) = run_ssh_with_status(state, server, remote_cmd, stdin_bytes).await?;
    Ok((code == 0, stdout, stderr))
}

async fn read_ssh_output(stream: impl tokio::io::AsyncRead + Unpin) -> Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt;
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut data = Vec::new();
    stream.take(LIMIT + 1).read_to_end(&mut data).await
        .map_err(|e| format!("读取 SSH 输出失败：{e}"))?;
    if data.len() > LIMIT as usize {
        return Err("单路 SSH 输出超过 16 MiB，已终止本次连接，请缩小输出范围并核实远端状态".into());
    }
    Ok(data)
}

pub(crate) async fn run_ssh_with_status(
    state: &AppState,
    server: &ServerView,
    remote_cmd: &str,
    stdin_bytes: Option<&[u8]>,
) -> Result<(i32, String, String), String> {
    run_ssh_with_status_timeout(
        state,
        server,
        remote_cmd,
        stdin_bytes,
        std::time::Duration::from_secs(30),
    )
    .await
}

pub(crate) async fn run_ssh_with_status_timeout(
    state: &AppState,
    server: &ServerView,
    remote_cmd: &str,
    stdin_bytes: Option<&[u8]>,
    timeout: std::time::Duration,
) -> Result<(i32, String, String), String> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let login = crate::terminal::identity::Login::resolve(state, server, false).await?;
    let mut cmd = tokio::process::Command::new("ssh");
    cmd.arg("-T");
    login.apply_process(&mut cmd);
    #[cfg(windows)]
    cmd.creation_flags(0x08000000); // CREATE_NO_WINDOW
    let mut child = cmd.arg(remote_cmd)
        .kill_on_drop(true)
        .stdin(if stdin_bytes.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("无法启动本机 SSH 客户端：{e}"))?;
    let input = child.stdin.take();
    let output = child.stdout.take().ok_or("无法读取 SSH 标准输出")?;
    let error = child.stderr.take().ok_or("无法读取 SSH 错误输出")?;

    let secs = timeout.as_secs();
    // Drain both pipes while writing. Never retry a command based on terminal text.
    tokio::time::timeout(timeout, async {
        let send = async {
            let result = match (input, stdin_bytes) {
                (Some(mut pipe), Some(bytes)) => pipe.write_all(bytes).await,
                _ => Ok(()),
            };
            Ok::<_, String>(result)
        };
        let wait = async { child.wait().await.map_err(|e| format!("等待 SSH 退出失败：{e}")) };
        let (sent, stdout, stderr, status) = tokio::try_join!(
            send, read_ssh_output(output), read_ssh_output(error), wait
        )?;
        if status.success() {
            sent.map_err(|e| format!("SSH 输入未完整发送：{e}，请核实远端状态"))?;
        }
        let code = status.code().ok_or("SSH 客户端异常退出，请核实远端状态")?;
        let mut detail = String::from_utf8_lossy(&stderr).into_owned();
        if code == 255 {
            if let Some(hint) = crate::terminal::host_trust::diagnostic(&detail) {
                detail = format!("{hint}\n{detail}");
            }
        }
        Ok((code, String::from_utf8_lossy(&stdout).into_owned(), detail))
    }).await.map_err(|_| format!("SSH 执行超时（{secs} 秒），请核实远端状态后再决定是否重试"))?
}

#[derive(Deserialize)]
struct ScanKeysQuery {
    #[serde(default)]
    live: Option<String>,
}

mod key_audit;

async fn scan_remote_keys(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<ScanKeysQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    let (server, managed) = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        let srv = load_server_by_id(&conn, &id)?;
        let mut stmt = conn
            .prepare("SELECT name, fingerprint, status, expires_at FROM keys WHERE public_content IS NOT NULL AND public_content != ''")
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let m: Vec<serde_json::Value> = stmt
            .query_map([], |r| {
                Ok(json!({
                    "name": r.get::<_, String>(0)?,
                    "fingerprint": r.get::<_, String>(1)?,
                    "status": r.get::<_, String>(2)?,
                    "expires_at": r.get::<_, Option<String>>(3)?,
                }))
            })
            .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .filter_map(|r| r.ok())
            .collect();
        (srv, m)
    };

    let want_live = matches!(q.live.as_deref(), Some("1") | Some("true"));
    if !want_live {
        return Ok(Json(json!({
            "server": server.name,
            "host": server.host,
            "read_only_scan": true,
            "live": false,
            "authorized_keys": [],
            "managed_keys": managed,
            "note": "点击「实时扫描服务器」读取 ~/.ssh/authorized_keys",
        })));
    }

    let (ok, stdout, stderr) = run_ssh_command_with_pw(
        &state,
        &server,
        "test -f ~/.ssh/authorized_keys && base64 < ~/.ssh/authorized_keys | tr -d '\\r\\n' || true",
        None,
    )
    .await
    .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;

    if !ok {
        let err_msg = stderr.trim();
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            if err_msg.is_empty() {
                "SSH 连接失败".to_string()
            } else {
                format!("SSH 扫描失败：{err_msg}")
            },
        ));
    }

    let decoded_ak = {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let compact: String = stdout.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.is_empty() {
            String::new()
        } else {
            B64.decode(&compact)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_else(|| stdout.clone())
        }
    };

    let mut entries = Vec::new();
    for raw_line in decoded_ak.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (fp, comment, algo, is_valid_key) = match parse_authorized_key_pubkey(line) {
            Some(pk) => (
                pk.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
                if pk.comment().is_empty() { None } else { Some(pk.comment().to_string()) },
                pk.algorithm().to_string(),
                true,
            ),
            None => (
                format!("SHA256:{}", &sha256_hex(line.as_bytes())[..16]),
                None,
                "非标准行".to_string(),
                false,
            ),
        };
        let preview = if line.len() > 48 {
            let suffix = line.char_indices().rev().nth(15).map_or(0, |(i,_)| i);
            format!("{}...{}", line.chars().take(28).collect::<String>(), &line[suffix..])
        } else {
            line.to_string()
        };
        entries.push(json!({
            "name": comment.clone().unwrap_or_else(|| if is_valid_key { algo.clone() } else { preview.clone() }),
            "comment": comment,
            "algorithm": algo,
            "fingerprint": fp,
            "preview": preview,
            "raw_line": line,
            "status": if is_valid_key { "active" } else { "invalid" },
        }));
    }

    let mut remote_dir_keys = Vec::new();
    if let Ok((true, ls_out, _)) = run_ssh_command_with_pw(
        &state,
        &server,
        "test -d ~/.ssh && (for f in ~/.ssh/*; do [ -f \"$f\" ] || continue; b=$(basename \"$f\"); case \"$b\" in config|known_hosts|known_hosts.old|authorized_keys|*.bak) continue;; esac; printf '%s\\n' \"$b\"; done) || true",
        None,
    )
    .await
    {
        let mut names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut priv_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        let mut pub_set: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for raw in ls_out.lines() {
            let fname = raw.trim();
            if fname.is_empty() { continue; }
            if let Some(base) = fname.strip_suffix(".pub") {
                names.insert(base.to_string());
                pub_set.insert(base.to_string());
            } else {
                names.insert(fname.to_string());
                priv_set.insert(fname.to_string());
            }
        }
        for n in names {
            remote_dir_keys.push(json!({
                "name": n,
                "has_private": priv_set.contains(&n),
                "has_public": pub_set.contains(&n),
            }));
        }
    }

    Ok(Json(json!({
        "server": server.name,
        "host": server.host,
        "read_only_scan": true,
        "live": true,
        "authorized_keys": entries,
        "remote_dir_keys": remote_dir_keys,
        "managed_keys": managed,
        "note": format!("共 {} 条公钥 · {} 组密钥文件", entries.len(), remote_dir_keys.len()),
    })))
}

#[derive(Deserialize)]
struct GenerateRemoteKeyReq {
    name: String,
    #[serde(default = "default_ed25519")]
    algorithm: String,
    #[serde(default)]
    comment: String,
    #[serde(default)]
    append_authorized_keys: bool,
}

async fn generate_remote_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<GenerateRemoteKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let safe_name = validate_key_filename(&req.name)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let clean_comment = sanitize_ssh_comment(&req.comment);
    let comment = if clean_comment.is_empty() {
        sanitize_ssh_comment(&safe_name)
    } else {
        clean_comment
    };
    let kp = generate_ssh_keypair(&req.algorithm, &comment, None)
        .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.key_generate", &format!("{id}:{safe_name}"), "success", json!({ "algorithm": kp.algorithm, "append_authorized_keys": req.append_authorized_keys }));
    Ok(Json(json!({
        "server_id": id,
        "name": safe_name,
        "algorithm": kp.algorithm,
        "fingerprint": kp.fingerprint,
        "public_content": kp.public_openssh,
        "append_authorized_keys": req.append_authorized_keys,
    })))
}

#[derive(Deserialize)]
struct DeployKeyReq {
    expected_target: String,
    expected_jump: String,
    expected_public_key: String,
    key_id: Option<String>,
    local_key_name: Option<String>,
    public_key: Option<String>,
}

async fn deploy_key_to_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<DeployKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let (server, raw_pub, source_label) = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        let srv = load_server_by_id(&conn, &id)?;
        if let Some(pk_text) = req.public_key.as_deref().filter(|s| !s.trim().is_empty()) {
            (srv, pk_text.to_string(), "manual".to_string())
        } else if let Some(kid) = req.key_id.as_deref().filter(|s| !s.trim().is_empty()) {
            let (kname, pub_opt): (String, Option<String>) = conn
                .query_row("SELECT name, public_content FROM keys WHERE id = ?1 AND status = 'active' AND (expires_at IS NULL OR julianday(expires_at) > julianday('now'))", params![kid], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|_| err_resp(StatusCode::NOT_FOUND, "未找到指定的托管密钥"))?;
            let pub_text = pub_opt
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| err_resp(StatusCode::BAD_REQUEST, "该托管密钥不是 SSH 密钥（没有公钥内容）"))?;
            (srv, pub_text, format!("managed:{kname}"))
        } else if let Some(lk_name) = req.local_key_name.as_deref().filter(|s| !s.trim().is_empty()) {
            let safe_name = validate_key_filename(lk_name)
                .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e.to_string()))?;
            let pub_path = state.config.local_keys_path().join(format!("{safe_name}.pub"));
            let pub_text = std::fs::read_to_string(&pub_path)
                .map_err(|_| err_resp(StatusCode::NOT_FOUND, format!("未找到本机公钥文件：{safe_name}.pub")))?;
            (srv, pub_text, format!("local:{safe_name}"))
        } else {
            return Err(err_resp(StatusCode::BAD_REQUEST, "请选择托管/本机公钥，或粘贴公钥内容"));
        }
    };

    if req.expected_target != format!("{}@{}:{}", server.username, server.host, server.port)
        || req.expected_jump != server.proxy_jump.as_deref().unwrap_or_default()
        || req.expected_public_key.trim() != raw_pub.trim()
    {
        return Err(err_resp(StatusCode::CONFLICT, "主机、跳板机或公钥已变更，请刷新后重新确认授权"));
    }
    let (pub_line, fingerprint, algorithm, comment) = validate_openssh_pubkey(&raw_pub)?;
    if source_label == "manual" && comment.as_deref().map(str::trim).unwrap_or("").is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "手动部署的公钥缺少注释（备注），请补充用途或归属人后再部署",
        ));
    }
    let key_body = extract_openssh_pubkey_body(&pub_line)
        .map(|(a, b)| format!("{a} {b}"))
        .unwrap_or_else(|| pub_line.clone());
    let fallback_cmd = {
        let escaped = pub_line.replace('\'', "'\\''");
        let escaped_body = key_body.replace('\'', "'\\''");
        let id_flag = server.identity_file_path.as_deref().filter(|p| !p.trim().is_empty()).map(|p| format!("-i \"{p}\" ")).unwrap_or_default();
        let jump_flag = server.proxy_jump.as_deref().filter(|p| !p.trim().is_empty()).map(|p| format!("-J {p} ")).unwrap_or_default();
        format!(
            "ssh {id_flag}{jump_flag}-p {} {}@{} \"mkdir -p ~/.ssh && chmod 700 ~/.ssh && touch ~/.ssh/authorized_keys && chmod 600 ~/.ssh/authorized_keys && (grep -Fq '{}' ~/.ssh/authorized_keys || printf '%s\\n' '{}' >> ~/.ssh/authorized_keys)\"",
            server.port, server.username, server.host, escaped_body, escaped
        )
    };

    let remote_script = "set -ef; KEY=$(cat); [ -n \"$KEY\" ] || exit 1; set -- $KEY; KEY_ALGO=$1; KEY_DATA=$2; [ -n \"$KEY_ALGO\" ] && [ -n \"$KEY_DATA\" ] || exit 1; mkdir -p ~/.ssh && chmod 700 ~/.ssh && AK=~/.ssh/authorized_keys && touch \"$AK\" && chmod 600 \"$AK\"; if awk -v algo=\"$KEY_ALGO\" -v data=\"$KEY_DATA\" '/^[[:space:]]*#/||/^[[:space:]]*$/{next}{for(i=1;i<NF;i++)if($i==algo&&$(i+1)==data){f=1;exit 0}}END{exit(f?0:1)}' \"$AK\"; then echo KEYDECK_ALREADY_EXISTS; else [ ! -s \"$AK\" ] || [ -z \"$(tail -c1 \"$AK\")\" ] || printf '\\n' >> \"$AK\"; printf '%s\\n' \"$KEY\" >> \"$AK\" && chmod 600 \"$AK\" && echo KEYDECK_ADDED; fi";
    let res = run_ssh_command_with_pw(&state, &server, remote_script, Some(format!("{pub_line}\n").as_bytes())).await;

    match res {
        Ok((true, stdout, _)) => {
            let already_exists = stdout.contains("KEYDECK_ALREADY_EXISTS");
            if let Ok(conn) = state.db.lock() {
                audit::record(
                    &conn,
                    Some(user.id),
                    "127.0.0.1",
                    "server.deploy_key",
                    &server.name,
                    "success",
                    json!({ "source": source_label, "fingerprint": fingerprint, "already_exists": already_exists }),
                );
            }
            Ok(Json(json!({
                "ok": true,
                "already_exists": already_exists,
                "fingerprint": fingerprint,
                "algorithm": algorithm,
                "comment": comment,
                "message": if already_exists {
                    "公钥已存在，已跳过"
                } else {
                    "已成功将公钥写入服务器 ~/.ssh/authorized_keys（已设置 700/600 权限）"
                },
            })))
        }
        Ok((false, _, stderr)) => {
            let msg = format!(
                "写入失败：{}",
                if stderr.trim().is_empty() { "连接被拒绝或认证未通过" } else { stderr.trim() }
            );
            Ok(Json(json!({
                "ok": false,
                "error": msg,
                "fingerprint": fingerprint,
                "fallback_command": fallback_cmd,
            })))
        }
        Err(e) => Ok(Json(json!({
            "ok": false,
            "error": e,
            "fingerprint": fingerprint,
            "fallback_command": fallback_cmd,
        }))),
    }
}

#[derive(Deserialize)]
struct RevokeServerKeyReq {
    raw_line: String,
    fingerprint: Option<String>,
}

async fn revoke_key_from_server(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<RevokeServerKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let target_line = req.raw_line.trim().to_string();
    if target_line.is_empty() || target_line.contains('\n') || target_line.contains('\r') {
        return Err(err_resp(StatusCode::BAD_REQUEST, "无效的目标公钥行"));
    }
    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    let remote_script = "set -e; TARGET=$(cat); [ -n \"$TARGET\" ] || exit 1; AK=~/.ssh/authorized_keys; [ -f \"$AK\" ] || { echo KEYDECK_NOT_FOUND; exit 0; }; cp \"$AK\" \"$AK.keydeck.bak\" && chmod 600 \"$AK.keydeck.bak\"; TMP=$(mktemp \"$AK.tmp.XXXXXX\"); trap 'rm -f \"$TMP\"' EXIT; FOUND=0; while IFS= read -r line || [ -n \"$line\" ]; do clean=$(printf '%s' \"$line\" | tr -d '\\r'); trimmed=$(printf '%s' \"$clean\" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'); if [ \"$trimmed\" = \"$TARGET\" ]; then FOUND=1; else printf '%s\\n' \"$clean\" >> \"$TMP\"; fi; done < \"$AK\"; if [ \"$FOUND\" -eq 1 ]; then chmod 600 \"$TMP\" && mv \"$TMP\" \"$AK\" && echo KEYDECK_REMOVED; else echo KEYDECK_NOT_FOUND; fi";
    let (ok, stdout, stderr) = run_ssh_command_with_pw(&state, &server, remote_script, Some(format!("{target_line}\n").as_bytes()))
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;

    if !ok {
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            format!("SSH 撤销失败：{}", if stderr.trim().is_empty() { "认证未通过或无写入权限" } else { stderr.trim() }),
        ));
    }

    let removed = stdout.contains("KEYDECK_REMOVED");
    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.revoke_key",
            &server.name,
            if removed { "success" } else { "noop" },
            json!({ "fingerprint": req.fingerprint }),
        );
    }

    Ok(Json(json!({
        "ok": true,
        "removed": removed,
        "message": if removed {
            "已从服务器 authorized_keys 移除该公钥（已在服务器保留 .keydeck.bak 备份）"
        } else {
            "服务器 authorized_keys 中未找到完全匹配的公钥行"
        },
    })))
}

fn parse_authorized_key_pubkey(line: &str) -> Option<ssh_key::PublicKey> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    if let Some(Ok(entry)) = ssh_key::AuthorizedKeys::new(line).next() {
        return Some(entry.public_key().clone());
    }
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' && in_quotes {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quotes = !in_quotes;
            i += 1;
            continue;
        }
        if !in_quotes && b.is_ascii_whitespace() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() {
                if let Ok(pk) = ssh_key::PublicKey::from_openssh(&line[i..]) {
                    return Some(pk);
                }
            }
            break;
        }
        i += 1;
    }
    None
}

fn rewrite_authorized_keys_line_comment(
    raw_line: &str,
    new_comment: &str,
) -> Result<(String, String, Option<String>, String), String> {
    let target = raw_line.trim();
    if target.is_empty() || target.contains('\n') || target.contains('\r') {
        return Err("无效的目标公钥行".into());
    }
    let clean_comment = sanitize_ssh_comment(new_comment);
    if clean_comment.is_empty() || clean_comment.chars().count() > 128 {
        return Err("备注长度需在 1 到 128 个字符之间".into());
    }
    let pk = parse_authorized_key_pubkey(target)
        .ok_or_else(|| "无法解析该公钥行（非标准 OpenSSH 公钥不支持修改备注）".to_string())?;
    let orig_fp = pk.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    let old_comment = if pk.comment().is_empty() {
        None
    } else {
        Some(pk.comment().to_string())
    };
    let pk_openssh = pk
        .to_openssh()
        .map_err(|_| "无法序列化公钥主体".to_string())?;
    let (_, b64) = extract_openssh_pubkey_body(&pk_openssh)
        .ok_or_else(|| "无法定位公钥主体内容".to_string())?;
    let b64_pos = target
        .find(&b64)
        .ok_or_else(|| "无法在原始公钥行中定位密钥主体".to_string())?;
    let prefix = &target[..b64_pos + b64.len()];
    let rewritten = format!("{prefix} {clean_comment}");

    // Safety verification: rewritten line must parse to the exact same key fingerprint and expected comment
    let verified = parse_authorized_key_pubkey(&rewritten)
        .ok_or_else(|| "重写后的公钥行校验失败".to_string())?;
    let verified_fp = verified.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    if verified_fp != orig_fp || verified.comment() != clean_comment {
        return Err("重写后的公钥指纹校验不一致，已中止修改".into());
    }
    Ok((rewritten, orig_fp, old_comment, clean_comment))
}

#[derive(Deserialize)]
struct UpdateServerKeyCommentReq {
    raw_line: String,
    comment: String,
    fingerprint: Option<String>,
}

async fn update_remote_key_comment(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<UpdateServerKeyCommentReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let target_line = req.raw_line.trim().to_string();
    let (new_line, fp, old_comment, clean_comment) =
        rewrite_authorized_keys_line_comment(&target_line, &req.comment)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    if let Some(expected_fp) = req.fingerprint.as_deref().filter(|s| !s.trim().is_empty()) {
        if expected_fp.trim() != fp {
            return Err(err_resp(StatusCode::CONFLICT, "公钥指纹与原记录不匹配，请重新扫描后再试"));
        }
    }
    if new_line == target_line {
        return Ok(Json(json!({
            "ok": true,
            "updated": false,
            "comment": clean_comment,
            "message": "公钥备注未变化",
        })));
    }

    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    let remote_script = "set -e; IFS= read -r TARGET || exit 1; IFS= read -r REPL || exit 1; [ -n \"$TARGET\" ] && [ -n \"$REPL\" ] || exit 1; AK=~/.ssh/authorized_keys; [ -f \"$AK\" ] || { echo KEYDECK_NOT_FOUND; exit 0; }; cp \"$AK\" \"$AK.keydeck.bak\" && chmod 600 \"$AK.keydeck.bak\"; TMP=$(mktemp \"$AK.tmp.XXXXXX\"); trap 'rm -f \"$TMP\"' EXIT; FOUND=0; while IFS= read -r line || [ -n \"$line\" ]; do clean=$(printf '%s' \"$line\" | tr -d '\\r'); trimmed=$(printf '%s' \"$clean\" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'); if [ \"$FOUND\" -eq 0 ] && [ \"$trimmed\" = \"$TARGET\" ]; then printf '%s\\n' \"$REPL\" >> \"$TMP\"; FOUND=1; else printf '%s\\n' \"$clean\" >> \"$TMP\"; fi; done < \"$AK\"; if [ \"$FOUND\" -eq 1 ]; then chmod 600 \"$TMP\" && mv \"$TMP\" \"$AK\" && echo KEYDECK_UPDATED; else echo KEYDECK_NOT_FOUND; fi";
    let stdin_payload = format!("{target_line}\n{new_line}\n");
    let (ok, stdout, stderr) = run_ssh_command_with_pw(&state, &server, remote_script, Some(stdin_payload.as_bytes()))
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;

    if !ok {
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            format!("SSH 修改备注失败：{}", if stderr.trim().is_empty() { "认证未通过或无写入权限" } else { stderr.trim() }),
        ));
    }

    let updated = stdout.contains("KEYDECK_UPDATED");
    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.update_key_comment",
            &server.name,
            if updated { "success" } else { "noop" },
            json!({
                "fingerprint": fp,
                "old_comment": old_comment,
                "new_comment": clean_comment,
            }),
        );
    }

    Ok(Json(json!({
        "ok": true,
        "updated": updated,
        "comment": clean_comment,
        "fingerprint": fp,
        "message": if updated {
            "已更新服务器 authorized_keys 公钥备注（已自动备份 .keydeck.bak）"
        } else {
            "服务器 authorized_keys 中未找到完全匹配的公钥行，请刷新扫描后重试"
        },
    })))
}

// ---------------------------------------------------------------------------
// Remote SSH Accounts Scan & Per-Account Key Generation
// ---------------------------------------------------------------------------

fn validate_linux_username(raw: &str) -> ApiResult<String> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 32
        || name.starts_with('-')
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
    {
        return Err(err_resp(StatusCode::BAD_REQUEST, "无效的 Linux 账号名"));
    }
    Ok(name.to_string())
}

async fn list_remote_accounts(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    let (ok, stdout, stderr) = run_ssh_command_with_pw(&state, &server, "cat /etc/passwd", None)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;

    if !ok {
        let msg = stderr.trim();
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            if msg.is_empty() {
                "读取账号失败".to_string()
            } else {
                format!("读取服务器账号失败：{msg}")
            },
        ));
    }

    let mut accounts = Vec::new();
    for raw in stdout.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split(':').collect();
        if cols.len() < 7 {
            continue;
        }
        let username = cols[0];
        let uid = cols[2].parse::<u32>().unwrap_or(99999);
        let gid = cols[3].parse::<u32>().unwrap_or(99999);
        let home = cols[5];
        let shell = cols[6];
        // Filter to login-capable accounts: root (0) or normal users (>= 1000), excluding nobody/nologin
        if username == "nobody" || uid == 65534 {
            continue;
        }
        if uid != 0 && uid < 1000 {
            continue;
        }
        if shell.ends_with("/nologin") || shell.ends_with("/false") {
            continue;
        }
        accounts.push(json!({
            "username": username,
            "uid": uid,
            "gid": gid,
            "home": home,
            "shell": shell,
            "is_root": uid == 0,
        }));
    }

    accounts.sort_by(|a, b| {
        let ar = a.get("is_root").and_then(|v| v.as_bool()).unwrap_or(false);
        let br = b.get("is_root").and_then(|v| v.as_bool()).unwrap_or(false);
        br.cmp(&ar).then_with(|| {
            let an = a.get("username").and_then(|v| v.as_str()).unwrap_or("");
            let bn = b.get("username").and_then(|v| v.as_str()).unwrap_or("");
            an.cmp(bn)
        })
    });

    Ok(Json(json!({
        "server_id": server.id,
        "server_name": server.name,
        "accounts": accounts,
    })))
}

#[derive(Deserialize)]
struct GenerateAccountKeyReq {
    #[serde(default)]
    expires_in_hours: Option<i64>,
    #[serde(default)]
    note: String,
    #[serde(default = "default_true_flag")]
    deploy_now: bool,
}
fn default_true_flag() -> bool { true }

async fn generate_account_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath((id, account_raw)): AxumPath<(String, String)>,
    Json(req): Json<GenerateAccountKeyReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let account = validate_linux_username(&account_raw)?;
    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    let note = req.note.trim().to_string();
    if note.is_empty() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请填写备注（用途说明）"));
    }
    let comment = build_ssh_pub_comment(&format!("{account}@{}", server.name), &note);
    let kp = generate_ssh_keypair("ed25519", &comment, None)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let key_name = format!("{}_{}_{}", server.name, account, Utc::now().format("%m%d%H%M"));
    let now = Utc::now();
    let expires_at = req
        .expires_in_hours
        .filter(|&h| h > 0)
        .map(|h| (now + Duration::hours(h)).to_rfc3339());
    let is_temp = expires_at.is_some();
    let secret_enc = state
        .crypto
        .encrypt(&kp.private_pem)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let masked = mask_secret(&kp.private_pem);
    let key_id = uuid::Uuid::new_v4().to_string();
    let tags_json = serde_json::to_string(&vec![format!("account:{account}"), format!("server:{}", server.name)])
        .unwrap_or_else(|_| "[]".into());

    {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        conn.execute(
            "INSERT INTO keys (id, name, key_type, is_temporary, secret_enc, public_content, masked_preview, fingerprint, status, expires_at, tags, note, created_by, created_at, updated_at)
             VALUES (?1, ?2, 'ssh_ed25519', ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?9, ?10, ?11, ?12, ?12)",
            params![key_id, key_name, is_temp as i64, secret_enc, kp.public_openssh, masked, kp.fingerprint, expires_at, tags_json, note, user.id, now.to_rfc3339()],
        )
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.account_key_generate",
            &format!("{}:{account}", server.name),
            "success",
            json!({ "key_id": key_id, "fingerprint": kp.fingerprint, "expires_at": expires_at }),
        );
    }

    let escaped_pub = kp.public_openssh.replace('\'', "'\\''");
    let key_body = extract_openssh_pubkey_body(&kp.public_openssh)
        .map(|(a, b)| format!("{a} {b}"))
        .unwrap_or_else(|| kp.public_openssh.clone());
    let escaped_body = key_body.replace('\'', "'\\''");
    let home_expr = if account == "root" {
        "/root".to_string()
    } else {
        format!("/home/{account}")
    };
    let fallback_cmd = format!(
        "mkdir -p {home_expr}/.ssh && chmod 700 {home_expr}/.ssh && AK={home_expr}/.ssh/authorized_keys && touch \"$AK\" && chmod 600 \"$AK\" && (grep -Fq '{escaped_body}' \"$AK\" || printf '%s\\n' '{escaped_pub}' >> \"$AK\") && chown -R {account}:{account} {home_expr}/.ssh"
    );

    let mut deployed = false;
    let mut deploy_msg = String::from("已生成并加密保存在 Keychain（未写入服务器）");

    if req.deploy_now {
        let q_acc = posix_shell_quote(&account);
        let remote_script = format!(
            "set -ef; KEY=$(cat); [ -n \"$KEY\" ] || exit 1; \
             set -- $KEY; KEY_ALGO=$1; KEY_DATA=$2; [ -n \"$KEY_ALGO\" ] && [ -n \"$KEY_DATA\" ] || exit 1; \
             TARGET_HOME=$(getent passwd {q_acc} | cut -d: -f6); \
             [ -n \"$TARGET_HOME\" ] || {{ echo KEYDECK_NO_HOME; exit 1; }}; \
             SSH_DIR=\"$TARGET_HOME/.ssh\"; AK=\"$SSH_DIR/authorized_keys\"; \
             mkdir -p -- \"$SSH_DIR\" && chmod 700 \"$SSH_DIR\" && touch \"$AK\" && chmod 600 \"$AK\"; \
             if ! awk -v algo=\"$KEY_ALGO\" -v data=\"$KEY_DATA\" '/^[[:space:]]*#/||/^[[:space:]]*$/{{next}}{{for(i=1;i<NF;i++)if($i==algo&&$(i+1)==data){{f=1;exit 0}}}}END{{exit(f?0:1)}}' \"$AK\"; then \
               [ ! -s \"$AK\" ] || [ -z \"$(tail -c1 \"$AK\")\" ] || printf '\\n' >> \"$AK\"; \
               printf '%s\\n' \"$KEY\" >> \"$AK\"; \
             fi; \
             chmod 600 \"$AK\"; \
             if [ \"$(id -u)\" -eq 0 ]; then chown -R {q_acc}:{q_acc} \"$SSH_DIR\" 2>/dev/null || chown -R {q_acc} \"$SSH_DIR\" 2>/dev/null || true; fi; \
             echo KEYDECK_DEPLOYED"
        );
        match run_ssh_command_with_pw(&state, &server, &remote_script, Some(format!("{}\n", kp.public_openssh).as_bytes())).await {
            Ok((true, stdout, _)) if stdout.contains("KEYDECK_DEPLOYED") => {
                deployed = true;
                deploy_msg = format!("已生成并自动将公钥写入 {account} 的 authorized_keys（私钥仅保存在 Keychain）");
            }
            Ok((_, _, stderr)) => {
                let err = stderr.trim();
                deploy_msg = format!(
                    "密钥已生成并保存在 Keychain，但自动写入服务器失败{}（请复制下方命令在服务器执行）",
                    if err.is_empty() { String::new() } else { format!("：{err}") }
                );
            }
            Err(e) => {
                deploy_msg = format!("密钥已生成并保存在 Keychain，但自动写入失败：{e}（请复制下方命令在服务器执行）");
            }
        }
    }

    Ok(Json(json!({
        "ok": true,
        "key_id": key_id,
        "name": key_name,
        "account": account,
        "fingerprint": kp.fingerprint,
        "public_content": kp.public_openssh,
        "expires_at": expires_at,
        "deployed": deployed,
        "message": deploy_msg,
        "fallback_command": if deployed { None } else { Some(fallback_cmd) },
    })))
}

// ---------------------------------------------------------------------------
// Remote SSH File Browser (default read-only) & Local Upload + Upload Records
// ---------------------------------------------------------------------------

fn posix_shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn posix_path_expr(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed == "~" {
        "\"$HOME\"".to_string()
    } else if let Some(rest) = trimmed.strip_prefix("~/") {
        format!("\"$HOME\"/{}", posix_shell_quote(rest))
    } else {
        posix_shell_quote(trimmed)
    }
}

fn validate_upload_filename(raw: &str) -> ApiResult<String> {
    let name = raw.trim();
    if raw != name || name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') || name.chars().any(char::is_control) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "上传文件名非法"));
    }
    Ok(name.to_string())
}

#[derive(Deserialize)]
struct RemoteFilesQuery {
    #[serde(default)]
    path: Option<String>,
}

fn directory_script(target_dir: &str) -> String {
    format!(
        r#"set -eu
export LC_ALL=C
cd -- {}
printf '__KD_PWD__%s\0' "$PWD"
if find . -maxdepth 0 -printf '' >/dev/null 2>&1; then
  printf 'find\0'
  find . -mindepth 1 -maxdepth 1 -printf '%M\t%s\t%TY-%Tm-%Td %TH:%TM\t%f\0'
else
  printf 'ls\0'
  ls -lan
fi"#,
        posix_path_expr(target_dir)
    )
}

fn parse_directory(raw: &str) -> ApiResult<(String, Vec<serde_json::Value>)> {
    let invalid = || err_resp(StatusCode::BAD_GATEWAY, "服务器目录响应格式无效，请重新读取目录");
    let (current, body) = raw.split_once("__KD_PWD__").and_then(|(_, s)| s.split_once('\0')).ok_or_else(invalid)?;
    if !current.starts_with('/') || current.chars().any(char::is_control) || current.trim() != current {
        return Err(invalid());
    }
    let (format, rows) = body.split_once('\0').ok_or_else(invalid)?;
    let mut entries = Vec::new();
    let mut push_entry = |mode: &str, size: u64, modified: &str, name: &str| {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.chars().any(char::is_control) {
            return;
        }
        entries.push(json!({
            "name": name, "path": format!("{}/{}", current.trim_end_matches('/'), name),
            "is_dir": mode.starts_with('d'), "is_symlink": mode.starts_with('l'),
            "size": size, "mode": mode, "modified_at": modified,
        }));
    };
    match format {
        "find" => {
            for row in rows.split_terminator('\0') {
                let mut fields = row.splitn(4, '\t');
                let mode = fields.next().ok_or_else(invalid)?;
                let size = fields.next().and_then(|s| s.parse::<u64>().ok()).ok_or_else(invalid)?;
                let modified = fields.next().ok_or_else(invalid)?;
                let name = fields.next().ok_or_else(invalid)?;
                push_entry(mode, size, modified, name);
            }
        }
        "ls" => {
            for line in rows.lines() {
                let fields: Vec<_> = line.split_whitespace().take(8).collect();
                if fields.len() < 8 || line.starts_with("total ") { continue; }
                let mode = fields[0];
                let Some(size) = fields[4].parse::<u64>().ok() else { continue };
                let modified = fields[5..8].join(" ");
                let mut name = line;
                for field in fields {
                    name = &name.trim_start()[field.len()..];
                }
                let mut name = name.strip_prefix(' ').unwrap_or(name);
                if mode.starts_with('l') {
                    name = name.split_once(" -> ").map_or(name, |pair| pair.0);
                }
                push_entry(mode, size, &modified, name);
            }
        }
        _ => return Err(invalid()),
    }
    Ok((current.to_owned(), entries))
}

async fn list_remote_files(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<RemoteFilesQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    let target_dir = q
        .path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| server.default_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("~");

    let remote_cmd = directory_script(target_dir);
    let (ok, stdout, stderr) = run_ssh_command_with_pw(&state, &server, &remote_cmd, None)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;

    if !ok {
        let msg = stderr.trim();
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            if msg.is_empty() {
                "SSH 读取目录失败，请检查免密登录或目录权限".to_string()
            } else {
                format!("读取远程目录失败：{msg}")
            },
        ));
    }

    let (current_path, mut entries) = parse_directory(&stdout)?;

    entries.sort_by(|a, b| {
        let ad = a.get("is_dir").and_then(|v| v.as_bool()).unwrap_or(false);
        let bd = b.get("is_dir").and_then(|v| v.as_bool()).unwrap_or(false);
        bd.cmp(&ad).then_with(|| {
            let an = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let bn = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
            an.to_lowercase().cmp(&bn.to_lowercase())
        })
    });

    let parent_path = if current_path == "/" {
        None
    } else {
        let trimmed = current_path.trim_end_matches('/');
        match trimmed.rfind('/') {
            Some(0) => Some("/".to_string()),
            Some(idx) => Some(trimmed[..idx].to_string()),
            None => Some("/".to_string()),
        }
    };

    Ok(Json(json!({
        "server_id": server.id,
        "server_name": server.name,
        "current_path": current_path,
        "parent_path": parent_path,
        "read_only": true,
        "entries": entries,
    })))
}

#[derive(Deserialize)]
struct RemoteUploadReq {
    remote_dir: String,
    filename: String,
    content_base64: String,
}

#[derive(Deserialize)]
struct RemoteFilePreviewQuery {
    path: String,
    #[serde(default = "default_tail_lines")]
    lines: u32,
}
fn default_tail_lines() -> u32 { 200 }

fn parse_file_data(stdout: &str) -> ApiResult<(u64, String)> {
    let (size, encoded) = stdout.split_once("__KD_SZ__")
        .and_then(|(_, data)| data.split_once('\n'))
        .ok_or_else(|| err_resp(StatusCode::BAD_GATEWAY, "服务器未返回完整的文件信息"))?;
    let size = size.trim().parse::<u64>()
        .map_err(|_| err_resp(StatusCode::BAD_GATEWAY, "服务器返回的文件大小无效"))?;
    let data = encoded.split_whitespace().collect::<String>();
    if size > 0 && data.is_empty() {
        return Err(err_resp(StatusCode::BAD_GATEWAY, "未能读取文件内容，请检查服务器权限和 base64 支持"));
    }
    Ok((size, data))
}

async fn preview_remote_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<RemoteFilePreviewQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    let _user = require_user(&state, &headers)?;
    let path = q.path.trim();
    if path.is_empty() || path != q.path || path.chars().any(char::is_control) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "文件路径无效"));
    }
    let tail_n = q.lines.clamp(20, 2000);
    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    let p_expr = posix_path_expr(path);
    let remote_cmd = format!(
        "set -e; P={p_expr}; [ -f \"$P\" ] || {{ echo __KD_NO_FILE__; exit 1; }}; SZ=$(wc -c < \"$P\" | tr -d ' '); printf '__KD_SZ__%s\\n' \"$SZ\"; tail -n {tail_n} < \"$P\" | base64"
    );
    let (ok, stdout, stderr) = run_ssh_command_with_pw(&state, &server, &remote_cmd, None)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;

    if !ok || stdout.contains("__KD_NO_FILE__") {
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            if stdout.contains("__KD_NO_FILE__") {
                "目标不是普通文件或不存在".to_string()
            } else {
                format!("读取文件失败：{}", stderr.trim())
            },
        ));
    }

    let (size_bytes, compact) = parse_file_data(&stdout)?;
    let content = if compact.is_empty() {
        String::new()
    } else {
        let raw = B64
            .decode(&compact)
            .map_err(|_| err_resp(StatusCode::BAD_GATEWAY, "文件内容解码失败"))?;
        String::from_utf8_lossy(&raw).to_string()
    };

    Ok(Json(json!({
        "path": path,
        "size_bytes": size_bytes,
        "tail_lines": tail_n,
        "content": content,
    })))
}

#[derive(Deserialize)]
struct RemoteFileDownloadQuery {
    path: String,
}

async fn download_remote_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<RemoteFileDownloadQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    let _user = require_user(&state, &headers)?;
    let path = q.path.trim();
    if path.is_empty() || path != q.path || path.chars().any(char::is_control) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "文件路径无效"));
    }
    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    let p_expr = posix_path_expr(path);
    let max_bytes: u64 = 10 * 1024 * 1024;
    let remote_cmd = format!(
        "set -e; P={p_expr}; [ -f \"$P\" ] || {{ echo __KD_NO_FILE__; exit 1; }}; SZ=$(wc -c < \"$P\" | tr -d ' '); if [ \"$SZ\" -gt {max_bytes} ]; then echo __KD_TOO_LARGE__; exit 1; fi; printf '__KD_SZ__%s\\n' \"$SZ\"; base64 < \"$P\""
    );
    let (ok, stdout, stderr) = run_ssh_command_with_pw(&state, &server, &remote_cmd, None)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;

    if !ok || stdout.contains("__KD_NO_FILE__") || stdout.contains("__KD_TOO_LARGE__") {
        let msg = if stdout.contains("__KD_TOO_LARGE__") {
            "单次下载文件上限为 10 MB".to_string()
        } else if stdout.contains("__KD_NO_FILE__") {
            "目标不是普通文件或不存在".to_string()
        } else {
            format!("下载失败：{}", stderr.trim())
        };
        return Err(err_resp(StatusCode::BAD_GATEWAY, msg));
    }

    let (size_bytes, compact) = parse_file_data(&stdout)?;
    let decoded = B64
        .decode(&compact)
        .map_err(|_| err_resp(StatusCode::BAD_GATEWAY, "文件内容解码失败"))?;
    if decoded.len() as u64 != size_bytes {
        return Err(err_resp(StatusCode::BAD_GATEWAY, "下载长度与服务器文件大小不一致，文件可能已变化，请重新下载"));
    }
    let filename = path.rsplit('/').next().filter(|s| !s.is_empty()).unwrap_or("download.bin");

    Ok(Json(json!({
        "path": path,
        "filename": filename,
        "size_bytes": size_bytes,
        "content_base64": compact,
    })))
}

fn upload_script(dir: &str, filename: &str, digest: &str) -> String {
    format!(
        r#"set -eu
umask 077
cd -- {}
dest=./{}
conflict() {{ printf '%s\n' KEYDECK_FILE_EXISTS; exit 1; }}
if [ -e "$dest" ] || [ -L "$dest" ]; then conflict; fi
tmp=$(mktemp ./.keydeck-upload.XXXXXXXX)
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$tmp"
actual=$(sha256sum < "$tmp")
if [ "${{actual%% *}}" != {} ]; then printf '%s\n' KEYDECK_CHECKSUM_FAILED; exit 1; fi
if ! ln -T -- "$tmp" "$dest"; then
  if [ -e "$dest" ] || [ -L "$dest" ]; then conflict; fi
  exit 1
fi
printf '%s\n' KEYDECK_UPLOAD_COMPLETE"#,
        posix_path_expr(dir),
        posix_shell_quote(filename),
        posix_shell_quote(digest)
    )
}

async fn upload_remote_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<RemoteUploadReq>,
) -> ApiResult<Json<serde_json::Value>> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

    let user = require_user(&state, &headers)?;
    let filename = validate_upload_filename(&req.filename)?;
    let remote_dir = req.remote_dir.trim();
    if !remote_dir.starts_with('/') || remote_dir.chars().any(char::is_control) || remote_dir != req.remote_dir {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请先打开要上传的服务器目录"));
    }

    if req.content_base64.len() > 15 * 1024 * 1024 {
        return Err(err_resp(StatusCode::PAYLOAD_TOO_LARGE, "单次上传文件大小上限为 10 MB"));
    }
    let bytes = B64
        .decode(req.content_base64.trim())
        .map_err(|_| err_resp(StatusCode::BAD_REQUEST, "文件内容编码无效"))?;
    if bytes.len() > 10 * 1024 * 1024 {
        return Err(err_resp(StatusCode::PAYLOAD_TOO_LARGE, "单次上传文件大小上限为 10 MB"));
    }

    let server = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        load_server_by_id(&conn, &id)?
    };

    let remote_path = if remote_dir == "/" {
        format!("/{filename}")
    } else {
        format!("{}/{}", remote_dir.trim_end_matches('/'), filename)
    };
    let digest = sha256_hex(&bytes);
    let size_bytes = bytes.len() as i64;
    let rec_id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();

    let remote_cmd = upload_script(remote_dir, &filename, &digest);
    let res = run_ssh_command_with_pw(&state, &server, &remote_cmd, Some(&bytes)).await;

    let (status, err_msg) = match res {
        Ok((true, out, _)) if out.lines().last() == Some("KEYDECK_UPLOAD_COMPLETE") => (StatusCode::OK, String::new()),
        Ok((false, out, _)) if out.lines().last() == Some("KEYDECK_FILE_EXISTS") => (
            StatusCode::CONFLICT, format!("目标目录已有「{filename}」，未覆盖。请重命名后再上传")
        ),
        Ok((false, out, _)) if out.lines().last() == Some("KEYDECK_CHECKSUM_FAILED") => (
            StatusCode::BAD_GATEWAY, "文件传输校验失败，未发布文件，请重试".to_string()
        ),
        Ok((_, _, stderr)) => (
            StatusCode::BAD_GATEWAY,
            format!("未能确认写入。请检查目录权限与服务器的 mktemp、sha256sum、ln -T 支持。{}", stderr.trim()),
        ),
        Err(e) => (StatusCode::BAD_GATEWAY, e),
    };
    let ok = status.is_success();

    if let Ok(conn) = state.db.lock() {
        let _ = conn.execute(
            "INSERT INTO remote_uploads (id, server_id, server_name, remote_dir, filename, remote_path, size_bytes, sha256, status, error, created_by, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                rec_id,
                server.id,
                server.name,
                remote_dir,
                filename,
                remote_path,
                size_bytes,
                digest,
                if ok { "success" } else { "error" },
                err_msg,
                user.id,
                now
            ],
        );
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.remote_upload",
            &format!("{}:{remote_path}", server.name),
            if ok { "success" } else { "error" },
            json!({ "size_bytes": size_bytes, "sha256": &digest[..12.min(digest.len())] }),
        );
    }

    if !ok {
        return Err(err_resp(status, err_msg));
    }

    Ok(Json(json!({
        "ok": true,
        "id": rec_id,
        "remote_path": remote_path,
        "size_bytes": size_bytes,
        "sha256": digest,
        "message": format!("已上传 {filename} 到 {remote_path}"),
    })))
}

async fn list_remote_uploads(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<Vec<serde_json::Value>>> {
    let _user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let mut stmt = conn
        .prepare(
            "SELECT id, server_id, server_name, remote_dir, filename, remote_path, size_bytes, sha256, status, error, created_at
             FROM remote_uploads WHERE server_id = ?1 ORDER BY created_at DESC LIMIT 50",
        )
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows = stmt
        .query_map(params![id], |r| {
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "server_id": r.get::<_, String>(1)?,
                "server_name": r.get::<_, String>(2)?,
                "remote_dir": r.get::<_, String>(3)?,
                "filename": r.get::<_, String>(4)?,
                "remote_path": r.get::<_, String>(5)?,
                "size_bytes": r.get::<_, i64>(6)?,
                "sha256": r.get::<_, String>(7)?,
                "status": r.get::<_, String>(8)?,
                "error": r.get::<_, String>(9)?,
                "created_at": r.get::<_, String>(10)?,
            }))
        })
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

// Option-based SSH Policy (NO raw code editor) — reads & writes REAL live sshd config safely
#[derive(Deserialize)]
struct PolicyQuery {
    #[serde(default)]
    live: Option<String>,
}

fn parse_sshd_t_policy(stdout: &str, fallback_port: i64) -> Option<SshPolicyOptions> {
    let mut port: Option<i64> = None;
    let mut permit_root: Option<String> = None;
    let mut pw_auth: Option<bool> = None;
    let mut pubkey_auth: Option<bool> = None;
    let mut kbd_auth: Option<bool> = None;

    for raw in stdout.lines() {
        let line = raw.trim().to_ascii_lowercase();
        let mut parts = line.split_whitespace();
        let (Some(k), Some(v)) = (parts.next(), parts.next()) else { continue; };
        match k {
            "port" => port = v.parse::<i64>().ok(),
            "permitrootlogin" => {
                permit_root = Some(if v == "without-password" {
                    "prohibit-password".to_string()
                } else {
                    v.to_string()
                });
            }
            "passwordauthentication" => pw_auth = Some(v == "yes"),
            "pubkeyauthentication" => pubkey_auth = Some(v == "yes"),
            "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
                kbd_auth = Some(v == "yes");
            }
            _ => {}
        }
    }

    if port.is_none() && permit_root.is_none() && pw_auth.is_none() && pubkey_auth.is_none() {
        return None;
    }

    let auth_mode = match (pubkey_auth?, pw_auth?) {
        (true, false) => "key_only",
        (false, true) => "password_only",
        (true, true) => "both",
        (false, false) => return None,
    };

    Some(SshPolicyOptions {
        auth_mode: auth_mode.to_string(),
        permit_root_login: permit_root.unwrap_or_else(|| "prohibit-password".to_string()),
        port: port.unwrap_or(fallback_port),
        kbd_interactive: kbd_auth.unwrap_or(false),
    })
}

async fn get_ssh_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(q): Query<PolicyQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    let (server, cached_policy, verify_until) = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        let srv = load_server_by_id(&conn, &id)?;
        let (policy_json, vu): (Option<String>, Option<String>) = conn
            .query_row("SELECT ssh_policy_json, ssh_policy_verify_until FROM servers WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(|_| err_resp(StatusCode::NOT_FOUND, "服务器不存在"))?;
        let p: SshPolicyOptions = policy_json.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
        (srv, p, vu)
    };

    let want_live = matches!(q.live.as_deref(), Some("1") | Some("true"));
    if !want_live {
        return Ok(Json(json!({ "policy": cached_policy, "verify_until": verify_until, "live": false })));
    }

    let (ok, stdout, stderr) = run_ssh_command_with_pw(
        &state,
        &server,
        "{ sshd -T 2>/dev/null || /usr/sbin/sshd -T 2>/dev/null || sudo -n sshd -T 2>/dev/null; } | grep -iE '^(port|permitrootlogin|pubkeyauthentication|passwordauthentication|kbdinteractiveauthentication|challengeresponseauthentication) '; printf '\\n__KD_RAW__\\n'; { cat /etc/ssh/sshd_config 2>/dev/null || sudo -n cat /etc/ssh/sshd_config 2>/dev/null; } | base64; true",
        None,
    )
    .await
    .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;

    if !ok {
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            format!("读取线上 sshd 配置失败：{}", stderr.trim()),
        ));
    }

    let (t_part, raw_part) = match stdout.split_once("__KD_RAW__") {
        Some((a, b)) => (a, b),
        None => (stdout.as_str(), ""),
    };

    let raw_file_text = {
        use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
        let compact: String = raw_part
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '+' || *c == '/' || *c == '=')
            .collect();
        if compact.is_empty() {
            String::new()
        } else {
            B64.decode(&compact)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default()
        }
    };

    let Some(live_policy) = parse_sshd_t_policy(t_part, server.port) else {
        return Err(err_resp(
            StatusCode::BAD_GATEWAY,
            "未能从服务器读取到 sshd 配置（可能需要 root 或 sudo 权限）",
        ));
    };

    if let Ok(conn) = state.db.lock() {
        let pjson = serde_json::to_string(&live_policy).unwrap_or_default();
        let _ = conn.execute(
            "UPDATE servers SET ssh_policy_json = ?1, updated_at = ?2 WHERE id = ?3",
            params![pjson, Utc::now().to_rfc3339(), id],
        );
    }

    Ok(Json(json!({
        "policy": live_policy,
        "verify_until": verify_until,
        "live": true,
        "raw_config": if raw_file_text.is_empty() {
            "# 未能读取 /etc/ssh/sshd_config 原文件（权限不足或文件不存在）".to_string()
        } else {
            raw_file_text
        },
        "message": "已读取服务器 SSH 登录策略",
    })))
}

async fn preview_ssh_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(next): Json<SshPolicyOptions>,
) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    if !(1..=65535).contains(&next.port) {
        return Err(err_resp(StatusCode::BAD_REQUEST, "SSH 端口号必须在 1–65535 之间"));
    }
    if !matches!(next.auth_mode.as_str(), "key_only" | "both" | "password_only") {
        return Err(err_resp(StatusCode::BAD_REQUEST, "不支持的登录方式选项"));
    }
    if !matches!(next.permit_root_login.as_str(), "yes" | "no" | "prohibit-password") {
        return Err(err_resp(StatusCode::BAD_REQUEST, "不支持的 Root 登录策略选项"));
    }
    if next.auth_mode == "password_only" && next.permit_root_login == "prohibit-password" {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "危险组合已拦截：「仅密码登录」与「Root 仅密钥 (prohibit-password)」同时开启会导致 root 既不能用密码也不能用密钥登录（锁死）！请选择「密钥 + 密码」或将 Root 策略改为 yes / no。",
        ));
    }

    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let cur_json: Option<String> = conn
        .query_row("SELECT ssh_policy_json FROM servers WHERE id = ?1", params![id], |r| r.get(0))
        .map_err(|_| err_resp(StatusCode::NOT_FOUND, "服务器不存在"))?;
    let cur: SshPolicyOptions = cur_json.and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default();
    let mut changes = Vec::new();
    if cur.auth_mode != next.auth_mode {
        changes.push(format!("登录方式：{} → {}", cur.auth_mode, next.auth_mode));
    }
    if cur.permit_root_login != next.permit_root_login {
        changes.push(format!("Root 登录策略：{} → {}", cur.permit_root_login, next.permit_root_login));
    }
    if cur.port != next.port {
        changes.push(format!("SSH 端口：{} → {}", cur.port, next.port));
    }
    if cur.kbd_interactive != next.kbd_interactive {
        changes.push(format!("交互认证：{} → {}", cur.kbd_interactive, next.kbd_interactive));
    }
    Ok(Json(json!({ "changes": changes, "has_changes": !changes.is_empty() })))
}

async fn update_ssh_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
    let server = load_server_by_id(&conn, &id)?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.ssh_policy_update", &server.name, "denied", json!({"reason": "preview_only"}));
    Err(err_resp(StatusCode::FORBIDDEN, "当前仅支持预览 SSH 登录策略。尚未启用独立连接验证和失联自动恢复，已阻止远程写入。"))
}

async fn confirm_ssh_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let updated = conn.execute("UPDATE servers SET ssh_policy_verify_until = NULL, ssh_policy_backup_json = NULL, updated_at = ?1 WHERE id = ?2 AND ssh_policy_verify_until IS NOT NULL", params![Utc::now().to_rfc3339(), id])
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if updated == 0 {
        return Err(err_resp(StatusCode::CONFLICT, "没有待确认的 SSH 策略变更"));
    }
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.ssh_policy_confirm", &id, "success", json!({}));
    Ok(Json(json!({ "ok": true })))
}

async fn rollback_ssh_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let (server, bak_json) = {
        let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
        let srv = load_server_by_id(&conn, &id)?;
        let backup: Option<String> = conn
            .query_row("SELECT ssh_policy_backup_json FROM servers WHERE id = ?1", params![id], |r| r.get(0))
            .map_err(|_| err_resp(StatusCode::NOT_FOUND, "服务器不存在"))?;
        let Some(b) = backup else {
            return Err(err_resp(StatusCode::BAD_REQUEST, "当前没有可回滚的配置备份"));
        };
        (srv, b)
    };

    let restored: SshPolicyOptions = serde_json::from_str(&bak_json)
        .map_err(|_| err_resp(StatusCode::CONFLICT, "上次策略备份不完整，无法恢复"))?;
    let rollback_script = r#"set -eu
cd /etc/ssh/sshd_config.d
cfg=99-keydeck.conf
bak=$cfg.bak
if [ ! -f "$cfg" ] || [ -L "$cfg" ] || [ ! -f "$bak" ] || [ -L "$bak" ]; then
  printf '%s\n' '没有可安全恢复的服务器配置备份，请使用服务器控制台检查。' >&2
  exit 1
fi
check_config() { sshd -t || /usr/sbin/sshd -t; }
reload_service() { systemctl reload sshd || systemctl reload ssh || service sshd reload || service ssh reload; }
old=$(mktemp .keydeck-original.XXXXXXXX)
new=$(mktemp .keydeck-restore.XXXXXXXX)
cp -p "$cfg" "$old"
cp -p "$bak" "$new"
mv -f "$new" "$cfg"
if ! check_config || ! reload_service; then
  mv -f "$old" "$cfg"
  check_config && reload_service
  exit 1
fi
rm -f "$old"
printf '%s\n' KEYDECK_ROLLED_BACK"#;
    let (ok, stdout, stderr) = run_ssh_command_with_pw(&state, &server, rollback_script, None)
        .await
        .map_err(|e| err_resp(StatusCode::BAD_GATEWAY, e))?;
    if !ok || stdout.lines().last() != Some("KEYDECK_ROLLED_BACK") {
        return Err(err_resp(StatusCode::BAD_GATEWAY, format!("未能确认服务器策略已恢复，请通过控制台检查 SSH 服务。{}", stderr.trim())));
    }

    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    conn.execute(
        "UPDATE servers SET ssh_policy_json = ?1, port = ?2, ssh_policy_verify_until = NULL, ssh_policy_backup_json = NULL, updated_at = ?3 WHERE id = ?4",
        params![bak_json, restored.port, Utc::now().to_rfc3339(), id],
    ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "server.ssh_policy_rollback", &server.name, "success", json!({ "restored_auth_mode": restored.auth_mode }));
    Ok(Json(json!({ "ok": true, "policy": restored, "message": "已恢复服务器备份并重载 SSH 服务。请在独立终端验证连接。" })))
}

// ---------------------------------------------------------------------------
// Snippets & Command History / Autocomplete
// ---------------------------------------------------------------------------

#[derive(Serialize)]
struct SnippetView {
    id: String,
    name: String,
    category: String,
    command: String,
    risk_level: String,
    description: String,
    created_at: String,
}

async fn list_snippets(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Vec<SnippetView>>> {
    let _user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let mut stmt = conn.prepare("SELECT id, name, category, command, risk_level, description, created_at FROM snippets ORDER BY category ASC, name ASC")
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows = stmt.query_map([], |r| {
        Ok(SnippetView {
            id: r.get(0)?,
            name: r.get(1)?,
            category: r.get(2)?,
            command: r.get(3)?,
            risk_level: r.get(4)?,
            description: r.get(5)?,
            created_at: r.get(6)?,
        })
    }).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
      .collect::<rusqlite::Result<Vec<_>>>()
      .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct SnippetUpsertReq {
    name: String,
    #[serde(default = "default_cat")]
    category: String,
    command: String,
    #[serde(default = "default_risk")]
    risk_level: String,
    #[serde(default)]
    description: String,
}
fn default_cat() -> String { "常用".into() }
fn default_risk() -> String { "safe".into() }

impl SnippetUpsertReq {
    fn validate(&self) -> ApiResult<()> {
        if self.name.trim().is_empty() || self.command.trim().is_empty() || self.command.contains('\0') {
            return Err(err_resp(StatusCode::BAD_REQUEST, "请填写有效的名称和命令内容"));
        }
        if !matches!(self.risk_level.as_str(), "safe" | "danger") {
            return Err(err_resp(StatusCode::BAD_REQUEST, "无效的命令风险等级"));
        }
        Ok(())
    }
}

async fn create_snippet(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SnippetUpsertReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    req.validate()?;
    let id = uuid::Uuid::new_v4().to_string();
    let now = Utc::now().to_rfc3339();
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    conn.execute(
        "INSERT INTO snippets (id, name, category, command, risk_level, description, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        params![id, req.name.trim(), req.category, req.command, req.risk_level, req.description, now],
    ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    audit::record(&conn, Some(user.id), "127.0.0.1", "snippet.create", req.name.trim(), "success", json!({ "risk_level": req.risk_level }));
    Ok(Json(json!({ "id": id })))
}

async fn update_snippet(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<SnippetUpsertReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    req.validate()?;
    let changed = conn.execute(
        "UPDATE snippets SET name=?1, category=?2, command=?3, risk_level=?4, description=?5, updated_at=?6 WHERE id=?7",
        params![req.name.trim(), req.category, req.command, req.risk_level, req.description, Utc::now().to_rfc3339(), id],
    ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if changed != 1 {
        return Err(err_resp(StatusCode::NOT_FOUND, "常用命令不存在"));
    }
    audit::record(&conn, Some(user.id), "127.0.0.1", "snippet.update", req.name.trim(), "success", json!({ "risk_level": req.risk_level }));
    Ok(Json(json!({ "ok": true })))
}

async fn delete_snippet(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let changed = conn.execute("DELETE FROM snippets WHERE id = ?1", params![id])
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if changed != 1 {
        return Err(err_resp(StatusCode::NOT_FOUND, "常用命令不存在"));
    }
    audit::record(&conn, Some(user.id), "127.0.0.1", "snippet.delete", &id, "success", json!({}));
    Ok(Json(json!({ "ok": true })))
}

mod execution;
pub(crate) mod known_hosts;
use execution::run_snippet;

async fn list_command_history(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Vec<serde_json::Value>>> {
    let _user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let mut stmt = conn.prepare(
        "SELECT id, server_id, server_name, command, exit_code, duration_ms, output_preview, created_at
         FROM command_history WHERE output_preview NOT LIKE '已记录执行计划：%' ORDER BY id DESC LIMIT 100",
    ).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let rows = stmt.query_map([], |r| {
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "server_id": r.get::<_, Option<String>>(1)?,
            "server_name": r.get::<_, Option<String>>(2)?,
            "command": r.get::<_, String>(3)?,
            "exit_code": r.get::<_, i64>(4)?,
            "duration_ms": r.get::<_, i64>(5)?,
            "output_preview": r.get::<_, String>(6)?,
            "created_at": r.get::<_, String>(7)?,
        }))
    }).map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
      .collect::<rusqlite::Result<Vec<_>>>()
      .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct SuggestQuery {
    #[serde(default)]
    q: String,
}

async fn suggest_commands(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SuggestQuery>,
) -> ApiResult<Json<Vec<String>>> {
    let _user = require_user(&state, &headers)?;
    let needle = q.q.trim().to_lowercase();
    let mut items = vec![
        "systemctl status {{service}} --no-pager".to_string(),
        "tail -n 50 /var/log/nginx/error.log".to_string(),
        "journalctl -u {{service}} -n 50 --no-pager".to_string(),
        "ss -tlnp".to_string(),
        "df -h / /var/log".to_string(),
    ];
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    if let Ok(mut stmt) = conn.prepare("SELECT command FROM command_history WHERE output_preview NOT LIKE '已记录执行计划：%' ORDER BY id DESC LIMIT 30") {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for cmd in rows.flatten() {
                if !items.contains(&cmd) { items.push(cmd); }
            }
        }
    }
    if let Ok(mut stmt) = conn.prepare("SELECT command FROM snippets ORDER BY name ASC") {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for cmd in rows.flatten() {
                if !items.contains(&cmd) { items.push(cmd); }
            }
        }
    }
    if !needle.is_empty() {
        items.retain(|s| s.to_lowercase().contains(&needle));
    }
    items.truncate(12);
    Ok(Json(items))
}

// ---------------------------------------------------------------------------
// Audit Logs & Encrypted Backup Export/Import
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct AuditQuery {
    action: Option<String>,
    #[serde(default = "default_limit")]
    limit: i64,
}
fn default_limit() -> i64 { 100 }

async fn list_audit_logs(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Vec<audit::AuditLogEntry>>> {
    let _user = require_user(&state, &headers)?;
    let conn = state.db.lock().map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "db error"))?;
    let rows = audit::query(&conn, q.action.as_deref(), q.limit)
        .map_err(|e| err_resp(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rows))
}

#[derive(Deserialize)]
struct BatchUpdateServersReq {
    ids: Vec<String>,
    #[serde(default)]
    group_name: Option<String>,
    #[serde(default)]
    env: Option<String>,
}

async fn batch_update_servers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BatchUpdateServersReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let mut ids: Vec<String> = req
        .ids
        .into_iter()
        .map(|id| id.trim().to_owned())
        .filter(|id| !id.is_empty())
        .collect();
    ids.sort();
    ids.dedup();
    if ids.is_empty() || ids.len() > 500 {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请选择 1–500 台主机"));
    }
    let group = req
        .group_name
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(group) = &group {
        if group.chars().count() > 64 || group.chars().any(char::is_control) {
            return Err(err_resp(StatusCode::BAD_REQUEST, "分组名称过长或包含控制字符"));
        }
    }
    let env = req
        .env
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty());
    if let Some(env) = &env {
        if env.chars().count() > 32 || env.chars().any(char::is_control) {
            return Err(err_resp(StatusCode::BAD_REQUEST, "环境名称无效"));
        }
    }
    if group.is_none() && env.is_none() {
        return Err(err_resp(StatusCode::BAD_REQUEST, "请指定要修改的分组或环境"));
    }
    let now = Utc::now().to_rfc3339();
    let conn = state
        .db
        .lock()
        .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
    let mut updated = 0usize;
    for id in &ids {
        let changed = conn
            .execute(
                "UPDATE servers SET group_name=COALESCE(?1, group_name), env=COALESCE(?2, env), updated_at=?3 WHERE id=?4",
                params![group.as_deref(), env.as_deref(), &now, id],
            )
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "批量更新主机失败，请检查本地存储"))?;
        updated += changed;
    }
    audit::record(
        &conn,
        Some(user.id),
        "127.0.0.1",
        "server.batch_update",
        "servers",
        "success",
        json!({"requested": ids.len(), "updated": updated, "group_name": group, "env": env}),
    );
    Ok(Json(json!({"updated": updated, "requested": ids.len()})))
}

#[derive(Deserialize)]
struct SessionAuthReq {
    password: String,
}

/// 仅保存在本机内存中的临时登录密码，用于本次运行期间的后台操作（SFTP / 转发 / 命令执行等）
async fn set_session_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<SessionAuthReq>,
) -> ApiResult<Json<serde_json::Value>> {
    let user = require_user(&state, &headers)?;
    let server = {
        let conn = state
            .db
            .lock()
            .map_err(|_| err_resp(StatusCode::INTERNAL_SERVER_ERROR, "本地数据库暂时不可用"))?;
        load_server_by_id(&conn, &id)?
    };
    let expires_at =
        crate::terminal::identity::set_session_password(&state, &server, &req.password)
            .map_err(|e| err_resp(StatusCode::BAD_REQUEST, e))?;
    if let Ok(conn) = state.db.lock() {
        audit::record(
            &conn,
            Some(user.id),
            "127.0.0.1",
            "server.session_auth",
            &server.name,
            "success",
            json!({"expires_at": expires_at, "storage": "memory"}),
        );
    }
    Ok(Json(json!({"ok": true, "expires_at": expires_at})))
}

async fn clear_session_auth(
    State(state): State<AppState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> ApiResult<Json<serde_json::Value>> {
    let _user = require_user(&state, &headers)?;
    crate::terminal::identity::clear_session_password(&id);
    Ok(Json(json!({"ok": true})))
}

mod backup;
use backup::{export_backup, import_backup};

#[cfg(test)]
mod operations_tests;
