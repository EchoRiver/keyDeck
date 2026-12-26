use anyhow::Result;
use rusqlite::{params, Connection};
use std::path::Path;

pub fn init_db(db_path: &str, default_admin_password: &str) -> Result<Connection> {
    if let Some(parent) = Path::new(db_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let conn = Connection::open(db_path)?;
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            api_token_hash TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS edit_locks (
            token TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            scope TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS keys (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            key_type TEXT NOT NULL,
            is_temporary INTEGER NOT NULL DEFAULT 0,
            secret_enc TEXT NOT NULL,
            public_content TEXT,
            masked_preview TEXT NOT NULL,
            fingerprint TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            expires_at TEXT,
            tags TEXT NOT NULL DEFAULT '[]',
            note TEXT NOT NULL DEFAULT '',
            created_by INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            revoked_at TEXT
        );

        CREATE TABLE IF NOT EXISTS file_backups (
            id TEXT PRIMARY KEY,
            file_path TEXT NOT NULL,
            backup_path TEXT NOT NULL,
            sha256_before TEXT NOT NULL,
            sha256_after TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            operator_id INTEGER NOT NULL,
            reason TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS servers (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            env TEXT NOT NULL DEFAULT 'dev',
            host TEXT NOT NULL,
            port INTEGER NOT NULL DEFAULT 22,
            username TEXT NOT NULL,
            auth_type TEXT NOT NULL DEFAULT 'key',
            key_id TEXT,
            identity_file_path TEXT,
            password_enc TEXT,
            proxy_jump TEXT,
            default_dir TEXT,
            group_name TEXT NOT NULL DEFAULT '默认分组',
            is_pinned INTEGER NOT NULL DEFAULT 0,
            ssh_policy_json TEXT,
            ssh_policy_backup_json TEXT,
            ssh_policy_verify_until TEXT,
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS snippets (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT '常用',
            command TEXT NOT NULL,
            risk_level TEXT NOT NULL DEFAULT 'safe',
            description TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS command_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            server_id TEXT,
            server_name TEXT,
            command TEXT NOT NULL,
            exit_code INTEGER NOT NULL DEFAULT 0,
            duration_ms INTEGER NOT NULL DEFAULT 0,
            output_preview TEXT NOT NULL DEFAULT '',
            operator_id INTEGER,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS remote_uploads (
            id TEXT PRIMARY KEY,
            server_id TEXT NOT NULL,
            server_name TEXT NOT NULL,
            remote_dir TEXT NOT NULL,
            filename TEXT NOT NULL,
            remote_path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            sha256 TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL,
            error TEXT NOT NULL DEFAULT '',
            created_by INTEGER,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            ip TEXT NOT NULL,
            action TEXT NOT NULL,
            target TEXT NOT NULL,
            status TEXT NOT NULL,
            detail TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        ",
    )?;

    // Ensure default admin account exists
    let user_count: i64 = conn.query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))?;
    if user_count == 0 {
        let pw_hash = crate::crypto::hash_password(default_admin_password)?;
        let now = chrono::Utc::now().to_rfc3339();
        conn.execute(
            "INSERT INTO users (username, password_hash, created_at) VALUES (?1, ?2, ?3)",
            params!["admin", pw_hash, now],
        )?;
    }

    // Seed useful starter snippets once if empty
    let snippet_count: i64 = conn.query_row("SELECT COUNT(*) FROM snippets", [], |r| r.get(0))?;
    if snippet_count == 0 {
        let now = chrono::Utc::now().to_rfc3339();
        let defaults = [
            ("查看 Nginx 错误日志", "日志", "tail -n 50 /var/log/nginx/error.log", "safe", "只读查看最近 50 行错误日志"),
            ("检查监听端口与进程", "巡检", "ss -tlnp", "safe", "只读检查当前 TCP 监听端口"),
            ("检查磁盘使用率", "巡检", "df -h / /var/log", "safe", "只读查看根分区与日志目录空间"),
            ("查看服务状态", "巡检", "systemctl status {{service}} --no-pager", "safe", "使用 {{service}} 变量查询指定服务"),
            ("平滑重载 Nginx", "变更", "nginx -t && systemctl reload nginx", "danger", "先校验配置再平滑重载（需解锁确认）"),
        ];
        for (name, cat, cmd, risk, desc) in defaults {
            let id = uuid::Uuid::new_v4().to_string();
            conn.execute(
                "INSERT INTO snippets (id, name, category, command, risk_level, description, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![id, name, cat, cmd, risk, desc, now, now],
            )?;
        }
    }

    Ok(conn)
}
