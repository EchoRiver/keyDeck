use crate::config::AllowedRoot;
use crate::crypto::sha256_hex;
use anyhow::{anyhow, Result};
use rusqlite::{params, Connection};
use serde::Serialize;
use similar::TextDiff;
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use tempfile::NamedTempFile;

#[derive(Debug, Serialize)]
pub struct FileTreeNode {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub modified_at: String,
}

#[derive(Debug, Serialize)]
pub struct FileContentResponse {
    pub path: String,
    pub name: String,
    pub content: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub modified_at: String,
    pub root_read_only: bool,
    pub is_binary: bool,
}

#[derive(Debug, Serialize)]
pub struct FileBackupEntry {
    pub id: String,
    pub file_path: String,
    pub sha256_before: String,
    pub sha256_after: String,
    pub size_bytes: i64,
    pub operator_id: i64,
    pub reason: String,
    pub created_at: String,
}

/// Strip Windows extended-length prefix `\\?\` so prefixes compare consistently.
pub fn normalize_for_compare(p: &Path) -> String {
    let raw = p.to_string_lossy().to_string();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if cfg!(windows) {
        stripped.replace('/', "\\").to_lowercase()
    } else {
        stripped.to_string()
    }
}

pub fn resolve_allowed_path(
    target_raw: &str,
    roots: &[AllowedRoot],
) -> Result<(PathBuf, AllowedRoot)> {
    let target_input = PathBuf::from(target_raw.trim());
    // Reject explicit parent traversal components early
    if target_input.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(anyhow!("禁止使用 .. 越权访问路径"));
    }

    let canonical_target = std::fs::canonicalize(&target_input)
        .map_err(|e| anyhow!("无法访问目标路径: {e}"))?;
    let target_cmp = normalize_for_compare(&canonical_target);

    for root in roots {
        let root_path = PathBuf::from(&root.path);
        if let Ok(canonical_root) = std::fs::canonicalize(&root_path) {
            let root_cmp = normalize_for_compare(&canonical_root);
            let root_prefix = if root_cmp.ends_with('\\') || root_cmp.ends_with('/') {
                root_cmp.clone()
            } else if cfg!(windows) {
                format!("{root_cmp}\\")
            } else {
                format!("{root_cmp}/")
            };
            if target_cmp == root_cmp || target_cmp.starts_with(&root_prefix) {
                return Ok((canonical_target, root.clone()));
            }
        }
    }

    Err(anyhow!("路径不在允许的白名单目录内"))
}

pub fn list_directory(path: &Path) -> Result<Vec<FileTreeNode>> {
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(path)? {
        let Ok(entry) = entry else { continue };
        let p = entry.path();
        let Ok(meta) = entry.metadata() else { continue };
        let modified_at = meta
            .modified()
            .ok()
            .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
            .unwrap_or_default();
        let clean_path = p
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .unwrap_or(&p.to_string_lossy())
            .to_string();
        entries.push(FileTreeNode {
            name: entry.file_name().to_string_lossy().to_string(),
            path: clean_path,
            is_dir: meta.is_dir(),
            size_bytes: meta.len(),
            modified_at,
        });
    }
    entries.sort_by(|a, b| match (a.is_dir, b.is_dir) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
    });
    Ok(entries)
}

pub fn read_file_content(
    path: &Path,
    root_read_only: bool,
    max_bytes: u64,
) -> Result<FileContentResponse> {
    let meta = std::fs::metadata(path)?;
    if meta.is_dir() {
        return Err(anyhow!("目标是一个目录，不是文件"));
    }
    if meta.len() > max_bytes {
        return Err(anyhow!("文件超过在线编辑上限 ({} 字节)", max_bytes));
    }
    let bytes = std::fs::read(path)?;
    let is_binary = bytes.iter().take(8192).any(|&b| b == 0);
    let sha = sha256_hex(&bytes);
    let content = if is_binary {
        String::new()
    } else {
        String::from_utf8_lossy(&bytes).to_string()
    };
    let modified_at = meta
        .modified()
        .ok()
        .map(|t| chrono::DateTime::<chrono::Utc>::from(t).to_rfc3339())
        .unwrap_or_default();
    let clean_path = path
        .to_string_lossy()
        .strip_prefix(r"\\?\")
        .unwrap_or(&path.to_string_lossy())
        .to_string();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();

    Ok(FileContentResponse {
        path: clean_path,
        name,
        content,
        size_bytes: meta.len(),
        sha256: sha,
        modified_at,
        root_read_only,
        is_binary,
    })
}

pub fn unified_diff(before: &str, after: &str, label: &str) -> String {
    TextDiff::from_lines(before, after)
        .unified_diff()
        .header(&format!("a/{label}"), &format!("b/{label}"))
        .to_string()
}

pub fn atomic_write_with_backup(
    conn: &Connection,
    path: &Path,
    new_content: &str,
    expected_sha256: &str,
    backup_dir: &Path,
    operator_id: i64,
    reason: &str,
    max_backups: usize,
) -> Result<(String, String)> {
    let old_bytes = std::fs::read(path)?;
    let old_sha = sha256_hex(&old_bytes);
    if old_sha != expected_sha256.trim() {
        return Err(anyhow!("检测到文件已被外部修改（SHA-256 冲突），请刷新后重试"));
    }

    std::fs::create_dir_all(backup_dir)?;
    let backup_id = uuid::Uuid::new_v4().to_string();
    let backup_file = backup_dir.join(format!("{backup_id}.bak"));
    std::fs::write(&backup_file, &old_bytes)?;

    let parent = path.parent().ok_or_else(|| anyhow!("无效的文件父目录"))?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(new_content.as_bytes())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| anyhow!("原子写入失败: {}", e.error))?;

    let new_sha = sha256_hex(new_content.as_bytes());
    let clean_path = path
        .to_string_lossy()
        .strip_prefix(r"\\?\")
        .unwrap_or(&path.to_string_lossy())
        .to_string();
    let now = chrono::Utc::now().to_rfc3339();

    conn.execute(
        "INSERT INTO file_backups (id, file_path, backup_path, sha256_before, sha256_after, size_bytes, operator_id, reason, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            backup_id,
            clean_path,
            backup_file.to_string_lossy().to_string(),
            old_sha,
            new_sha,
            old_bytes.len() as i64,
            operator_id,
            reason,
            now
        ],
    )?;

    prune_backups(conn, &clean_path, max_backups);
    Ok((backup_id, new_sha))
}

fn prune_backups(conn: &Connection, file_path: &str, max_backups: usize) {
    if max_backups == 0 {
        return;
    }
    let Ok(mut stmt) = conn.prepare(
        "SELECT id, backup_path FROM file_backups WHERE file_path = ?1 ORDER BY created_at DESC",
    ) else {
        return;
    };
    let rows: Vec<(String, String)> = stmt
        .query_map(params![file_path], |r| Ok((r.get(0)?, r.get(1)?)))
        .ok()
        .map(|it| it.filter_map(|r| r.ok()).collect())
        .unwrap_or_default();

    for (id, bp) in rows.into_iter().skip(max_backups) {
        let _ = std::fs::remove_file(&bp);
        let _ = conn.execute("DELETE FROM file_backups WHERE id = ?1", params![id]);
    }
}

pub fn list_backups(conn: &Connection, file_path: &str) -> rusqlite::Result<Vec<FileBackupEntry>> {
    let mut stmt = conn.prepare(
        "SELECT id, file_path, sha256_before, sha256_after, size_bytes, operator_id, reason, created_at
         FROM file_backups WHERE file_path = ?1 ORDER BY created_at DESC LIMIT 50",
    )?;
    let rows = stmt.query_map(params![file_path], |r| {
        Ok(FileBackupEntry {
            id: r.get(0)?,
            file_path: r.get(1)?,
            sha256_before: r.get(2)?,
            sha256_after: r.get(3)?,
            size_bytes: r.get(4)?,
            operator_id: r.get(5)?,
            reason: r.get(6)?,
            created_at: r.get(7)?,
        })
    })?;
    rows.collect()
}
