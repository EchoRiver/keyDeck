pub mod api;
pub mod audit;
pub mod auth;
pub mod config;
pub mod crypto;
pub mod db;
pub mod dpapi;
pub mod files;
pub mod terminal;

use crate::api::AppState;
use crate::config::AppConfig;
use crate::crypto::CryptoBox;
use chrono::Utc;
use rusqlite::params;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tower_http::cors::CorsLayer;
use tower_http::services::{ServeDir, ServeFile};

fn db_parent_dir(cfg: &AppConfig) -> PathBuf {
    PathBuf::from(&cfg.storage.db_path)
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./data"))
}

pub fn load_or_create_master_key(cfg: &AppConfig) -> CryptoBox {
    // 1. Explicit environment variable takes highest priority (never written to disk)
    if let Ok(raw) = std::env::var(&cfg.security.master_key_env) {
        if !raw.trim().is_empty() {
            return CryptoBox::from_env(&cfg.security.master_key_env);
        }
    }

    let dir = db_parent_dir(cfg);
    let legacy_file = dir.join(".master_key");

    // 2. Windows DPAPI-protected master key (CurrentUser scope, no plaintext on disk)
    #[cfg(target_os = "windows")]
    {
        let dpapi_file = dir.join(".master_key.dpapi");
        if dpapi_file.exists() {
            match std::fs::read(&dpapi_file).map_err(|e| anyhow::anyhow!(e)).and_then(|b| dpapi::unprotect(&b)) {
                Ok(plain) if plain.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&plain);
                    return CryptoBox::from_bytes(arr);
                }
                Ok(plain) => {
                    panic!(
                        "[KeyDeck] FATAL: decrypted '{}' has invalid length {} (expected 32)",
                        dpapi_file.display(),
                        plain.len()
                    );
                }
                Err(e) => {
                    panic!(
                        "[KeyDeck] FATAL: failed to decrypt '{}' with Windows DPAPI: {e}",
                        dpapi_file.display()
                    );
                }
            }
        }

        // 3. Seamless one-time migration from legacy plaintext .master_key
        if let Ok(hex_str) = std::fs::read_to_string(&legacy_file) {
            if let Ok(bytes) = hex::decode(hex_str.trim()) {
                if bytes.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    let _ = std::fs::create_dir_all(&dir);
                    if let Ok(protected) = dpapi::protect(&arr) {
                        let tmp = dir.join(".master_key.dpapi.tmp");
                        if std::fs::write(&tmp, &protected).is_ok()
                            && std::fs::rename(&tmp, &dpapi_file).is_ok()
                        {
                            // Verify round-trip before wiping legacy plaintext file
                            if let Ok(saved) = std::fs::read(&dpapi_file) {
                                if let Ok(check) = dpapi::unprotect(&saved) {
                                    if check.as_slice() == arr.as_slice() {
                                        let zeros = vec![0u8; hex_str.len().max(64)];
                                        let _ = std::fs::write(&legacy_file, &zeros);
                                        let _ = std::fs::remove_file(&legacy_file);
                                        eprintln!(
                                            "[KeyDeck] Migrated plaintext .master_key to Windows DPAPI ({})",
                                            dpapi_file.display()
                                        );
                                    }
                                }
                            }
                        } else {
                            let _ = std::fs::remove_file(&tmp);
                        }
                    }
                    return CryptoBox::from_bytes(arr);
                }
            }
        }

        // 4. Fresh install: generate random master key and store ONLY DPAPI-protected blob
        let mut key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
        let _ = std::fs::create_dir_all(&dir);
        let protected = dpapi::protect(&key)
            .expect("[KeyDeck] FATAL: Windows DPAPI CryptProtectData failed while initializing master key");
        std::fs::write(&dpapi_file, protected)
            .expect("[KeyDeck] FATAL: failed to write DPAPI-protected master key file");
        return CryptoBox::from_bytes(key);
    }

    // Non-Windows fallback
    #[cfg(not(target_os = "windows"))]
    {
        if let Ok(hex_str) = std::fs::read_to_string(&legacy_file) {
            if let Ok(bytes) = hex::decode(hex_str.trim()) {
                if bytes.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    return CryptoBox::from_bytes(arr);
                }
            }
        }
        let mut key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(&legacy_file, hex::encode(key));
        CryptoBox::from_bytes(key)
    }
}

pub fn build_app(cfg: AppConfig) -> anyhow::Result<axum::Router> {
    build_app_for(cfg, None)
}

fn build_app_for(cfg: AppConfig, desktop_token: Option<String>) -> anyhow::Result<axum::Router> {
    let conn = db::init_db(&cfg.storage.db_path, &crypto::random_token(32))?;
    let web_admin_hash = if desktop_token.is_none() {
        std::env::var("KEY_MANAGER_ADMIN_PASSWORD").ok().map(|password| {
            anyhow::ensure!(!password.trim().is_empty() && password != "admin123",
                "请使用非默认且非空的管理员密码");
            crypto::hash_password(&password)
        }).transpose()?
    } else { None };
    let crypto = load_or_create_master_key(&cfg);
    let db_arc = Arc::new(Mutex::new(conn));

    // Background temporary key expiry scanner
    let scanner_db = Arc::clone(&db_arc);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(30));
        loop {
            ticker.tick().await;
            let now = Utc::now().to_rfc3339();
            if let Ok(conn) = scanner_db.lock() {
                let _ = conn.execute(
                    "UPDATE keys SET status = 'expired', updated_at = ?1 WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?1",
                    params![now],
                );
            }
        }
    });

    let embedded = desktop_token.is_some();
    let state = AppState {
        desktop_token,
        web_admin_hash,
        config: cfg,
        db: db_arc,
        crypto,
    };

    let mut app = api::build_router(state);
    if embedded {
        use axum::http::{header, Method};
        let origins = desktop_origins().iter().map(|o| header::HeaderValue::from_static(o)).collect::<Vec<_>>();
        return Ok(app.layer(CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE, header::HeaderName::from_static("x-edit-lock-token")])));
    }
    let dist_dir = PathBuf::from("web/dist");
    if dist_dir.exists() {
        let serve = ServeDir::new(&dist_dir).fallback(ServeFile::new(dist_dir.join("index.html")));
        app = app.fallback_service(serve);
    }
    Ok(app)
}

/// Starts the backend on an ephemeral localhost port (e.g. `127.0.0.1:0`) and returns the bound base URL.
pub(crate) fn desktop_origins() -> &'static [&'static str] {
    if cfg!(debug_assertions) {
        &["http://tauri.localhost", "https://tauri.localhost", "tauri://localhost", "http://127.0.0.1:5174"]
    } else {
        &["http://tauri.localhost", "https://tauri.localhost", "tauri://localhost"]
    }
}

pub async fn start_embedded_server() -> anyhow::Result<(String, String)> {
    let cfg = AppConfig::load();
    let token = crypto::random_token(32);
    let app = build_app_for(cfg, Some(token.clone()))?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let url = format!("http://{addr}");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((url, token))
}
