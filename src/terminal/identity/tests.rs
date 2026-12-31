use super::*;
use crate::crypto::generate_secret;

#[cfg(windows)]
#[test]
fn ssh_debug_log_allows_exclusive_reopen_and_cleans_up() {
    use std::os::windows::fs::OpenOptionsExt;

    let log = ssh_debug_log().expect("create SSH debug log");
    let path = log.to_path_buf();
    let writer = std::fs::OpenOptions::new()
        .append(true)
        .share_mode(0)
        .open(&path)
        .expect("the parent must not hold the log open when OpenSSH starts");
    drop(writer);
    assert!(path.exists());
    drop(log);
    assert!(!path.exists());
}

fn host(auth: &str) -> ServerView {
    ServerView {
        id: "test".into(),
        name: "offline".into(),
        env: "dev".into(),
        host: "test.invalid".into(),
        port: 2222,
        username: "deploy".into(),
        auth_type: auth.into(),
        key_id: None,
        identity_file_path: None,
        has_password: false,
        proxy_jump: Some("ops@jump.invalid:22".into()),
        default_dir: None,
        group_name: String::new(),
        is_pinned: false,
        ssh_policy_verify_until: None,
        note: String::new(),
        created_at: String::new(),
    }
}

#[test]
fn ssh_options_follow_identity_and_auth_mode() {
    let args = ssh_args(&host("key"), Some("temporary key"), true, false, None).unwrap();
    assert!(args.windows(2).any(|pair| pair == ["-i", "temporary key"]));
    assert!(args
        .windows(2)
        .any(|pair| pair == ["-J", "ops@jump.invalid:22"]));
    for required in [
        "-oIdentitiesOnly=yes",
        "-oIdentityAgent=none",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oPreferredAuthentications=publickey",
    ] {
        assert!(args.iter().any(|arg| arg == required));
    }
    let args = ssh_args(&host("password"), Some("never use"), false, false, None).unwrap();
    assert!(args.iter().any(|a| a == "-oStrictHostKeyChecking=yes"));
    assert!(!args.iter().any(|a| a == "-i" || a == "never use"));
    assert!(args.iter().any(|a| a == "-oPubkeyAuthentication=no"));
    assert!(args
        .iter()
        .any(|a| a == "-oPreferredAuthentications=password,keyboard-interactive"));
    let args = ssh_args(&host("key_and_password"), None, false, true, None).unwrap();
    assert!(args.iter().any(|a| a == "-oStrictHostKeyChecking=ask"));
    assert!(args
        .iter()
        .any(|a| a == "-oPreferredAuthentications=publickey,password,keyboard-interactive"));
    assert!(ssh_args(&host("unknown"), None, false, false, None).is_err());
}

#[test]
fn prompts_are_one_shot_and_bound_to_the_destination() {
    let mut prompts = Prompts {
        destination: "deploy@test.invalid".into(),
        password: Some("offline-only".into()),
        key_file: None,
        key_password: None,
    };
    for wrong in [
        "ops@jump.invalid's password:",
        "admin@test.invalid's password:",
        "Enter passphrase for key 'not-a-managed-key':",
        "Verification code:",
    ] {
        assert_eq!(prompts.take(wrong), None);
    }
    let prompt = "deploy@test.invalid's password: ";
    let request = serde_json::to_vec(&("valid", prompt)).unwrap();
    assert!(Prompts::authenticated_prompt("invalid", &request).is_none());
    assert!(Prompts::authenticated_prompt("valid", b"invalid").is_none());
    assert_eq!(
        Prompts::authenticated_prompt("valid", &request)
            .and_then(|p| prompts.take(&p))
            .as_deref(),
        Some("offline-only")
    );
    assert_eq!(prompts.take(prompt), None);
}

#[test]
fn managed_ssh_credential_must_be_active_and_match_its_fingerprint() {
    let db = Connection::open_in_memory().unwrap();
    db.execute_batch("CREATE TABLE keys(id TEXT,key_type TEXT,status TEXT,expires_at TEXT,secret_enc TEXT,fingerprint TEXT);").unwrap();
    let crypto = CryptoBox::from_bytes([7; 32]);
    let (pem, _, fp) = generate_secret("ssh_ed25519", None, 32).unwrap();
    let ciphertext = crypto.encrypt(&pem).unwrap();
    db.execute(
        "INSERT INTO keys VALUES('id','ssh_ed25519','active',NULL,?1,?2)",
        params![ciphertext, fp],
    )
    .unwrap();
    assert!(managed_key(&db, &crypto, "id").is_ok());
    assert!(managed_key(&db, &crypto, "missing").is_err());
    for change in [
        "status='revoked'",
        "status='active',expires_at='2020-01-01T00:00:00Z'",
        "expires_at='malformed'",
        "expires_at=NULL,key_type='api_key'",
        "key_type='ssh_ed25519',fingerprint='different'",
    ] {
        db.execute(&format!("UPDATE keys SET {change}"), [])
            .unwrap();
        assert!(managed_key(&db, &crypto, "id").is_err());
    }
    assert!(generate_secret("unknown", None, 32).is_err());
}

#[test]
fn managed_file_is_encrypted_bound_to_its_prompt_and_removed() {
    let (pem, _, fp) = generate_secret("ssh_ed25519", None, 32).unwrap();
    let key = parse_managed_key(&pem).unwrap();
    assert!(parse_managed_key("not a private key").is_err());
    assert!(parse_managed_key(&key.public_key().to_openssh().unwrap()).is_err());
    let (file, phrase) = stage_key(key).unwrap();
    let path = file.path().to_owned();
    let encrypted = std::fs::read_to_string(&path).unwrap();
    assert!(parse_managed_key(&encrypted).is_err());
    let staged = PrivateKey::from_openssh(&encrypted).unwrap();
    assert!(staged.is_encrypted());
    let mut prompts = Prompts {
        destination: "deploy@test.invalid".into(),
        password: None,
        key_file: Some(file),
        key_password: Some(phrase),
    };
    let prompt = format!("Enter passphrase for key '{}': ", path.display());
    assert!(prompts.take("Enter passphrase for key 'other':").is_none());
    let answer = prompts.take(&prompt).unwrap();
    assert!(prompts.take(&prompt).is_none());
    let decrypted = staged.decrypt(&answer).unwrap();
    assert_eq!(
        decrypted
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string(),
        fp
    );
    drop(prompts);
    assert!(!path.exists());
}

#[test]
fn invalid_target_or_multiline_secret_is_rejected() {
    assert!(validate_target(
        "test.invalid",
        "user",
        22,
        Some("ops@jump.invalid:22,db@jump2.invalid:2222")
    )
    .is_ok());
    assert!(validate_target("-bad", "user", 22, None).is_err());
    assert!(validate_target("test.invalid", "user", 0, None).is_err());
    assert!(validate_target("test.invalid", "user", 22, Some("bad hop")).is_err());
    assert!(validate_secret("first\nsecond").is_err());
}

#[test]
fn keyboard_interactive_password_prompts_use_stored_password_only_when_safe() {
    let mut prompts = Prompts {
        destination: "deploy@test.invalid".into(),
        password: Some("offline-only".into()),
        key_file: None,
        key_password: None,
    };
    assert_eq!(prompts.take("Password:").as_deref(), Some("offline-only"));
    let mut prompts = Prompts {
        destination: "deploy@test.invalid".into(),
        password: Some("offline-only".into()),
        key_file: None,
        key_password: None,
    };
    assert_eq!(prompts.take("Verification code:"), None);
    assert_eq!(prompts.take("New password:"), None);
    assert_eq!(prompts.take("One-time password:"), None);
}

#[test]
fn auth_prompt_answer_is_single_use_and_id_bound() {
    let (tx, mut rx) = tokio::sync::oneshot::channel();
    let mut pending = Some(AuthPrompt {
        id: "ask-1".into(),
        prompt: "Verification code:".into(),
        answer: tx,
    });
    AuthPrompt::answer(&mut pending, "wrong-id", "000000".into());
    assert!(pending.is_some());
    AuthPrompt::answer(&mut pending, "ask-1", "123456".into());
    assert!(pending.is_none());
    assert_eq!(rx.try_recv().unwrap(), "123456");
}

#[test]
fn session_binding_tracks_target_and_jump_host() {
    let mut server = host("password");
    let original = session_binding(&server);
    server.username = "other".into();
    assert_ne!(original, session_binding(&server));
    server.username = "deploy".into();
    assert_eq!(original, session_binding(&server));
    server.port = 22;
    assert_ne!(original, session_binding(&server));
    server.port = 2222;
    server.proxy_jump = None;
    assert_ne!(original, session_binding(&server));
}
