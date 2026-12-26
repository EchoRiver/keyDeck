use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub storage: StorageConfig,
    #[serde(default)]
    pub files: FilesConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    #[serde(default = "default_session_ttl")]
    pub session_ttl_hours: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default = "default_master_key_env")]
    pub master_key_env: String,
    #[serde(default = "default_true")]
    pub default_read_only: bool,
    #[serde(default = "default_edit_lock_ttl")]
    pub edit_lock_ttl_seconds: i64,
    #[serde(default = "default_verify_window")]
    pub verify_window_seconds: i64,
    #[serde(default = "default_true")]
    pub require_confirm_on_unlock: bool,
    #[serde(default = "default_max_edit_bytes")]
    pub max_edit_file_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_db_path")]
    pub db_path: String,
    #[serde(default = "default_backup_dir")]
    pub backup_dir: String,
    #[serde(default = "default_trash_dir")]
    pub trash_dir: String,
    #[serde(default)]
    pub local_keys_dir: String,
    #[serde(default = "default_max_backups")]
    pub max_backups_per_file: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FilesConfig {
    #[serde(default)]
    pub allowed_roots: Vec<AllowedRoot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowedRoot {
    pub name: String,
    pub path: String,
    #[serde(default)]
    pub read_only: bool,
}

fn default_listen() -> String { "127.0.0.1:8080".into() }
fn default_session_ttl() -> i64 { 12 }
fn default_master_key_env() -> String { "KEY_MANAGER_MASTER_KEY".into() }
fn default_true() -> bool { true }
fn default_edit_lock_ttl() -> i64 { 300 }
fn default_verify_window() -> i64 { 120 }
fn default_max_edit_bytes() -> u64 { 2 * 1024 * 1024 }
fn default_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("KeyDeck");
        }
    }
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("keydeck");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return PathBuf::from(home).join(".local").join("share").join("keydeck");
        }
    }
    PathBuf::from("./data")
}

fn default_db_path() -> String { default_data_dir().join("key_manager.db").to_string_lossy().to_string() }
fn default_backup_dir() -> String { default_data_dir().join("backups").to_string_lossy().to_string() }
fn default_trash_dir() -> String { default_data_dir().join("trash").to_string_lossy().to_string() }
fn default_max_backups() -> usize { 30 }

impl Default for ServerConfig {
    fn default() -> Self {
        Self { listen: default_listen(), session_ttl_hours: default_session_ttl() }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            master_key_env: default_master_key_env(),
            default_read_only: true,
            edit_lock_ttl_seconds: default_edit_lock_ttl(),
            verify_window_seconds: default_verify_window(),
            require_confirm_on_unlock: true,
            max_edit_file_bytes: default_max_edit_bytes(),
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: default_db_path(),
            backup_dir: default_backup_dir(),
            trash_dir: default_trash_dir(),
            local_keys_dir: String::new(),
            max_backups_per_file: default_max_backups(),
        }
    }
}

impl Default for FilesConfig {
    fn default() -> Self {
        Self { allowed_roots: vec![] }
    }
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig::default(),
            security: SecurityConfig::default(),
            storage: StorageConfig::default(),
            files: FilesConfig::default(),
        }
    }
}

impl AppConfig {
    pub fn load() -> Self {
        let path = std::env::var("KEY_MANAGER_CONFIG").unwrap_or_else(|_| "config.yaml".into());
        let mut cfg = if let Ok(text) = std::fs::read_to_string(&path) {
            let clean = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
            match serde_yaml::from_str::<AppConfig>(clean) {
                Ok(parsed) => parsed,
                Err(e) => {
                    eprintln!("[KeyDeck] WARNING: failed to parse config '{path}': {e}; using defaults");
                    AppConfig::default()
                }
            }
        } else {
            AppConfig::default()
        };

        if let Ok(listen) = std::env::var("KEY_MANAGER_LISTEN") {
            if !listen.trim().is_empty() {
                cfg.server.listen = listen;
            }
        }
        if let Ok(db) = std::env::var("KEY_MANAGER_DB_PATH") {
            if !db.trim().is_empty() {
                cfg.storage.db_path = db;
            }
        }
        if let Ok(backups) = std::env::var("KEY_MANAGER_BACKUP_DIR") {
            if !backups.trim().is_empty() {
                cfg.storage.backup_dir = backups;
            }
        }
        if let Ok(trash) = std::env::var("KEY_MANAGER_TRASH_DIR") {
            if !trash.trim().is_empty() {
                cfg.storage.trash_dir = trash;
            }
        }
        if let Ok(dir) = std::env::var("KEY_MANAGER_LOCAL_KEYS_DIR") {
            if !dir.trim().is_empty() {
                cfg.storage.local_keys_dir = dir;
            }
        }
        if cfg.storage.local_keys_dir.trim().is_empty() {
            cfg.storage.local_keys_dir = default_user_ssh_dir()
                .to_string_lossy()
                .to_string();
        }
        cfg
    }

    pub fn local_keys_path(&self) -> PathBuf {
        PathBuf::from(&self.storage.local_keys_dir)
    }

    pub fn backup_path(&self) -> PathBuf {
        PathBuf::from(&self.storage.backup_dir)
    }

    pub fn trash_path(&self) -> PathBuf {
        PathBuf::from(&self.storage.trash_dir)
    }
}

pub fn default_user_ssh_dir() -> PathBuf {
    if let Ok(profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(profile).join(".ssh");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".ssh");
    }
    PathBuf::from(".ssh")
}
