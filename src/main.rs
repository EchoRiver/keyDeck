use keydeck::config::AppConfig;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    keydeck::terminal::handle_askpass();
    let cfg = AppConfig::load();
    let app = keydeck::build_app(cfg.clone())?;
    let listener = tokio::net::TcpListener::bind(&cfg.server.listen).await?;
    println!("KeyDeck listening on http://{}", cfg.server.listen);
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use keydeck::{auth, config::AllowedRoot, crypto, db, files};
    use tempfile::tempdir;

    #[test]
    fn validates_custom_key_filenames() {
        assert!(crypto::validate_key_filename("prod-deploy-2026").is_ok());
        assert!(crypto::validate_key_filename("my_key.v1").is_ok());
        assert!(crypto::validate_key_filename("../evil").is_err());
        assert!(crypto::validate_key_filename("a/b").is_err());
        assert!(crypto::validate_key_filename("a\\b").is_err());
        assert!(crypto::validate_key_filename("").is_err());
    }

    #[test]
    fn generates_ed25519_keypair_and_roundtrips_crypto() {
        let kp = crypto::generate_ssh_keypair("ed25519", "test-comment", None).unwrap();
        assert_eq!(kp.algorithm, "ed25519");
        assert!(kp.public_openssh.starts_with("ssh-ed25519 "));
        assert!(kp.private_pem.contains("OPENSSH PRIVATE KEY"));
        assert!(kp.fingerprint.starts_with("SHA256:"));

        let box_c = crypto::CryptoBox::from_env("UNSET_TEST_KEY_999");
        let ct = box_c.encrypt("top-secret-value").unwrap();
        assert_ne!(ct, "top-secret-value");
        assert_eq!(box_c.decrypt(&ct).unwrap(), "top-secret-value");

        let bak = crypto::encrypt_with_passphrase("backup-json", "my-pass-123").unwrap();
        assert_eq!(crypto::decrypt_with_passphrase(&bak, "my-pass-123").unwrap(), "backup-json");
        assert!(crypto::decrypt_with_passphrase(&bak, "wrong-pass").is_err());
    }

    #[test]
    fn enforces_path_sandbox_and_atomic_backup_in_tempdir() {
        let dir = tempdir().unwrap();
        let root_dir = dir.path().join("allowed");
        let backup_dir = dir.path().join("backups");
        let outside_dir = dir.path().join("outside");
        std::fs::create_dir_all(&root_dir).unwrap();
        std::fs::create_dir_all(&outside_dir).unwrap();

        let target = root_dir.join("app.env");
        let outside = outside_dir.join("secret.txt");
        std::fs::write(&target, "MODE=old\n").unwrap();
        std::fs::write(&outside, "NOPE\n").unwrap();

        let roots = vec![AllowedRoot {
            name: "sandbox".into(),
            path: root_dir.to_string_lossy().to_string(),
            read_only: false,
        }];

        let (resolved, _) = files::resolve_allowed_path(&target.to_string_lossy(), &roots).unwrap();
        assert!(files::resolve_allowed_path(&outside.to_string_lossy(), &roots).is_err());
        assert!(files::resolve_allowed_path(
            &format!("{}\\..\\outside\\secret.txt", root_dir.to_string_lossy()),
            &roots
        ).is_err());

        let db_path = dir.path().join("test.db");
        let conn = db::init_db(&db_path.to_string_lossy(), "pw123").unwrap();

        let initial = files::read_file_content(&resolved, false, 1024 * 1024).unwrap();
        assert!(files::atomic_write_with_backup(
            &conn, &resolved, "MODE=bad\n", "deadbeef", &backup_dir, 1, "test", 10
        ).is_err());

        let (bak_id, new_sha) = files::atomic_write_with_backup(
            &conn, &resolved, "MODE=new\n", &initial.sha256, &backup_dir, 1, "test", 10
        ).unwrap();
        assert_ne!(initial.sha256, new_sha);
        assert_eq!(std::fs::read_to_string(&resolved).unwrap(), "MODE=new\n");
        let backups = files::list_backups(
            &conn,
            resolved.to_string_lossy().strip_prefix(r"\\?\").unwrap_or(&resolved.to_string_lossy()),
        ).unwrap();
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].id, bak_id);
    }

    #[test]
    fn enforces_edit_lock_and_auth() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("auth.db");
        let conn = db::init_db(&db_path.to_string_lossy(), "admin-test-pw").unwrap();
        let user = auth::authenticate_password(&conn, "admin", "admin-test-pw", 1).unwrap();
        assert!(auth::authenticate_password(&conn, "admin", "wrong", 1).is_err());

        let empty_headers = axum::http::HeaderMap::new();
        assert!(auth::validate_edit_lock(&conn, &empty_headers, user.id).is_err());

        let (lock_tok, _) = auth::create_edit_lock(&conn, user.id, "global", 60).unwrap();
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-edit-lock-token", lock_tok.parse().unwrap());
        assert!(auth::validate_edit_lock(&conn, &h, user.id).is_ok());

        auth::release_edit_lock(&conn, &lock_tok, user.id);
        assert!(auth::validate_edit_lock(&conn, &h, user.id).is_err());
    }
}
