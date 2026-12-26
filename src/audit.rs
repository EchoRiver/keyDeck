use rusqlite::{params, Connection};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub user_id: Option<i64>,
    pub ip: String,
    pub action: String,
    pub target: String,
    pub status: String,
    pub detail: String,
    pub created_at: String,
}

pub fn record(
    conn: &Connection,
    user_id: Option<i64>,
    ip: &str,
    action: &str,
    target: &str,
    status: &str,
    detail: serde_json::Value,
) {
    let now = chrono::Utc::now().to_rfc3339();
    let detail_str = serde_json::to_string(&detail).unwrap_or_else(|_| "{}".into());
    let _ = conn.execute(
        "INSERT INTO audit_logs (user_id, ip, action, target, status, detail, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![user_id, ip, action, target, status, detail_str, now],
    );
}

pub fn query(
    conn: &Connection,
    action_filter: Option<&str>,
    limit: i64,
) -> rusqlite::Result<Vec<AuditLogEntry>> {
    let lim = limit.clamp(1, 500);
    if let Some(act) = action_filter.filter(|s| !s.trim().is_empty()) {
        let mut stmt = conn.prepare(
            "SELECT id, user_id, ip, action, target, status, detail, created_at
             FROM audit_logs WHERE action LIKE ?1 ORDER BY id DESC LIMIT ?2",
        )?;
        let pattern = format!("%{}%", act.trim());
        let rows = stmt.query_map(params![pattern, lim], map_row)?;
        rows.collect()
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, user_id, ip, action, target, status, detail, created_at
             FROM audit_logs ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], map_row)?;
        rows.collect()
    }
}

fn map_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLogEntry> {
    Ok(AuditLogEntry {
        id: row.get(0)?,
        user_id: row.get(1)?,
        ip: row.get(2)?,
        action: row.get(3)?,
        target: row.get(4)?,
        status: row.get(5)?,
        detail: row.get(6)?,
        created_at: row.get(7)?,
    })
}
