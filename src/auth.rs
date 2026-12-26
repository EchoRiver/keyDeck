use crate::crypto::{random_token, verify_password};
use anyhow::{anyhow, Result};
use axum::http::HeaderMap;
use chrono::{Duration, Utc};
use rusqlite::{params, Connection};

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub id: i64,
    pub username: String,
    pub token: String,
}

pub fn authenticate_password(
    conn: &Connection,
    username: &str,
    password: &str,
    ttl_hours: i64,
) -> Result<AuthUser> {
    authenticate_login(conn, username, password, ttl_hours, None)
}

pub(crate) fn authenticate_login(
    conn: &Connection,
    username: &str,
    password: &str,
    ttl_hours: i64,
    web_admin_hash: Option<&str>,
) -> Result<AuthUser> {
    let row: Option<(i64, String, String)> = conn
        .query_row(
            "SELECT id, username, password_hash FROM users WHERE username = ?1",
            params![username.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    let Some((id, uname, hash)) = row else {
        return Err(anyhow!("用户名或密码错误"));
    };
    let expected = if uname == "admin" { web_admin_hash.unwrap_or(&hash) } else { &hash };
    if !verify_password(password, expected) {
        return Err(anyhow!("用户名或密码错误"));
    }
    let token = create_session(conn, id, ttl_hours)?;
    Ok(AuthUser { id, username: uname, token })
}

pub fn create_session(conn: &Connection, user_id: i64, ttl_hours: i64) -> Result<String> {
    let token = random_token(32);
    let now = Utc::now();
    let expires = now + Duration::hours(ttl_hours.clamp(1, 720));
    conn.execute(
        "INSERT INTO sessions (token, user_id, expires_at, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![token, user_id, expires.to_rfc3339(), now.to_rfc3339()],
    )?;
    Ok(token)
}

pub fn revoke_session(conn: &Connection, token: &str, user_id: i64) {
    let _ = conn.execute("DELETE FROM sessions WHERE token = ?1", params![token]);
    let _ = conn.execute("DELETE FROM edit_locks WHERE user_id = ?1", params![user_id]);
}

pub fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(bearer) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer ")) {
            let t = bearer.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

pub fn local_default_user(conn: &Connection) -> Option<AuthUser> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT id, username FROM users WHERE username = 'admin'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .ok();
    let (id, username) = row?;
    Some(AuthUser {
        id,
        username,
        token: "local-desktop".into(),
    })
}

pub fn verify_session(conn: &Connection, headers: &HeaderMap) -> Option<AuthUser> {
    let token = extract_token(headers)?;
    let row: Option<(i64, String, String)> = conn
        .query_row(
            "SELECT u.id, u.username, s.expires_at
             FROM sessions s JOIN users u ON s.user_id = u.id
             WHERE s.token = ?1",
            params![token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    let (id, username, expires_at) = row?;
    let Ok(exp) = chrono::DateTime::parse_from_rfc3339(&expires_at) else {
        return None;
    };
    if exp.with_timezone(&Utc) < Utc::now() {
        let _ = conn.execute("DELETE FROM sessions WHERE token = ?1", params![token]);
        return None;
    }
    Some(AuthUser { id, username, token })
}

pub fn create_edit_lock(
    conn: &Connection,
    user_id: i64,
    scope: &str,
    ttl_seconds: i64,
) -> Result<(String, String)> {
    let token = random_token(24);
    let now = Utc::now();
    let expires = now + Duration::seconds(ttl_seconds.clamp(30, 3600));
    let exp_str = expires.to_rfc3339();
    conn.execute(
        "INSERT INTO edit_locks (token, user_id, scope, expires_at, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
        params![token, user_id, scope, exp_str, now.to_rfc3339()],
    )?;
    Ok((token, exp_str))
}

pub fn validate_edit_lock_for_scope(
    conn: &Connection,
    headers: &HeaderMap,
    user_id: i64,
    target_scope: Option<&str>,
) -> Result<String> {
    let token = headers
        .get("x-edit-lock-token")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("当前文件处于只读锁定模式，请先在文件工具栏点击「解锁编辑」"))?;

    let row: Option<(i64, String, String)> = conn
        .query_row(
            "SELECT user_id, scope, expires_at FROM edit_locks WHERE token = ?1",
            params![token],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    let Some((owner_id, lock_scope, expires_at)) = row else {
        return Err(anyhow!("文件编辑锁无效或已释放，请重新解锁编辑"));
    };
    if owner_id != user_id {
        return Err(anyhow!("编辑锁不属于当前用户"));
    }
    if let Some(expected) = target_scope {
        if lock_scope != "global" && lock_scope != expected {
            return Err(anyhow!("当前编辑锁仅适用于其他文件，请重新解锁当前文件"));
        }
    }
    let exp = chrono::DateTime::parse_from_rfc3339(&expires_at)
        .map_err(|_| anyhow!("编辑锁状态异常"))?;
    if exp.with_timezone(&Utc) < Utc::now() {
        let _ = conn.execute("DELETE FROM edit_locks WHERE token = ?1", params![token]);
        return Err(anyhow!("文件编辑锁已超时自动回锁，请重新解锁编辑"));
    }
    Ok(token.to_string())
}

pub fn validate_edit_lock(conn: &Connection, headers: &HeaderMap, user_id: i64) -> Result<String> {
    validate_edit_lock_for_scope(conn, headers, user_id, None)
}

pub fn release_edit_lock(conn: &Connection, token: &str, user_id: i64) {
    let _ = conn.execute(
        "DELETE FROM edit_locks WHERE token = ?1 AND user_id = ?2",
        params![token, user_id],
    );
}
