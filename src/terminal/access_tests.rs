use super::*;
use crate::{api::require_user, config::AppConfig, crypto::CryptoBox, db};
use std::sync::{Arc, Mutex};

fn fixture() -> AppState {
    AppState {
        config: AppConfig::default(),
        desktop_token: None,
        web_admin_hash: None,
        db: Arc::new(Mutex::new(db::init_db(":memory:", "test-pass").unwrap())),
        crypto: CryptoBox::from_bytes([1; 32]),
    }
}

#[test]
fn desktop_requires_current_launch_token_and_origin() {
    let mut state = fixture();
    state.desktop_token = Some("testing".into());
    let mut h = HeaderMap::new();
    assert!(require_user(&state, &h).is_err());
    h.insert("authorization", "Bearer expired".parse().unwrap());
    assert!(require_user(&state, &h).is_err());
    h.insert("authorization", "Bearer testing".parse().unwrap());
    assert!(require_user(&state, &h).is_ok());
    h.remove("authorization");
    h.insert("sec-websocket-protocol", "keydeck, kd.testing".parse().unwrap());
    assert!(terminal_user(&state, &h).is_none());
    h.insert("origin", "https://invalid.example".parse().unwrap());
    assert!(terminal_user(&state, &h).is_none());
    h.insert("origin", "http://tauri.localhost".parse().unwrap());
    assert!(terminal_user(&state, &h).is_some());
    state.desktop_token = Some("new-launch".into());
    assert!(terminal_user(&state, &h).is_none());
}

#[test]
fn standalone_login_origin_and_logout_are_enforced() {
    let state = fixture();
    let override_hash = crate::crypto::hash_password("override-pass").unwrap();
    let user = {
        let conn = state.db.lock().unwrap();
        assert!(auth::authenticate_login(&conn, "admin", "test-pass", 1, Some(&override_hash)).is_err());
        auth::authenticate_login(&conn, "admin", "override-pass", 1, Some(&override_hash)).unwrap()
    };
    let mut h = HeaderMap::new();
    assert!(require_user(&state, &h).is_err());
    h.insert("host", "localhost:8080".parse().unwrap());
    h.insert("origin", "http://localhost:8090".parse().unwrap());
    h.insert("sec-websocket-protocol", format!("keydeck, kd.{}", user.token).parse().unwrap());
    assert!(terminal_user(&state, &h).is_none());
    h.insert("origin", "http://localhost:8080".parse().unwrap());
    assert!(terminal_user(&state, &h).is_some());
    auth::revoke_session(&state.db.lock().unwrap(), &user.token, user.id);
    assert!(terminal_user(&state, &h).is_none());
}

#[test]
fn temporary_targets_only_accept_an_address_account_and_port() {
    let mut target = QuickTarget {
        host: "192.0.2.7".into(), username: "test".into(), port: 2222,
        rows: None, cols: None,
    };
    let args = target.arguments().unwrap();
    assert!(args.contains(&"-oStrictHostKeyChecking=ask".to_string()));
    assert!(args.ends_with(&["-p".into(), "2222".into(), "-l".into(), "test".into(), "192.0.2.7".into()]));
    target.host = "bad name".into();
    assert!(target.arguments().is_err());
    target.host = "host.example".into();
    target.port = 0;
    assert!(target.arguments().is_err());
}
