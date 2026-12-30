use super::*;
use std::{
    io::Write,
    process::{Command, Stdio},
};

#[test]
fn upload_filename_rejects_ambiguous_or_non_leaf_names() {
    for raw in [
        "",
        ".",
        "..",
        "/etc",
        "file\nname",
        " name",
        "file ",
        "a\\b",
    ] {
        assert!(validate_upload_filename(raw).is_err());
    }
    assert_eq!(
        validate_upload_filename("daily's report").unwrap(),
        "daily's report"
    );
}

#[test]
fn directory_responses_preserve_spaces_and_reject_bad_framing() {
    let (_, rows) =
        parse_directory("__KD_PWD__/\0find\0-rw-------\t24\t2026-01-01 00:00\t2026  notes.txt\0")
            .unwrap();
    assert_eq!(rows[0]["path"], "/2026  notes.txt");
    let (_, rows) = parse_directory(
        "__KD_PWD__/home\0ls\0-rw------- 1 12 22 24 Jan  1 01:02 2026  notes.txt\n",
    )
    .unwrap();
    assert_eq!(rows[0]["path"], "/home/2026  notes.txt");
    assert!(parse_directory("").is_err());
    assert!(parse_directory("__KD_PWD__/\0find\0invalid").is_err());
    assert_eq!(
        parse_file_data("hello\n__KD_SZ__2\nYWI=\n").unwrap(),
        (2, "YWI=".into())
    );
    assert_eq!(parse_file_data("__KD_SZ__0\n").unwrap(), (0, String::new()));
    assert!(parse_file_data("__KD_SZ__10\n").is_err());
    assert!(parse_file_data("").is_err());
}

#[test]
fn upload_in_tempdir_rejects_partial_and_existing_files() {
    #[cfg(windows)]
    let shell = r"C:\Program Files\Git\bin\sh.exe";
    #[cfg(not(windows))]
    let shell = "/bin/sh";
    if !std::path::Path::new(shell).exists() {
        eprintln!("No local sh available, skipping upload script test");
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    let name = "test report's data.bin";
    let path = directory.path().join(name);
    let bytes: &[u8] = b"a\nb\x00c";
    let run = |payload: &[u8]| {
        let mut child = Command::new(shell)
            .arg("-c")
            .arg(upload_script(".", name, &sha256_hex(bytes)))
            .current_dir(directory.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = child.stdin.take().unwrap().write_all(payload);
        let result = child.wait_with_output().unwrap();
        (
            result.status.success(),
            String::from_utf8(result.stdout).unwrap().trim().to_string(),
            String::from_utf8_lossy(&result.stderr).into_owned(),
        )
    };
    assert_eq!(
        run(b"a"),
        (false, "KEYDECK_CHECKSUM_FAILED".into(), String::new())
    );
    assert!(!path.exists());
    assert_eq!(
        run(bytes),
        (true, "KEYDECK_UPLOAD_COMPLETE".into(), String::new())
    );
    assert_eq!(
        run(b"different"),
        (false, "KEYDECK_FILE_EXISTS".into(), String::new())
    );
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    let listing = Command::new(shell)
        .arg("-c")
        .arg(directory_script("."))
        .current_dir(directory.path())
        .output()
        .unwrap();
    assert!(listing.status.success(), "{:?}", listing.stderr);
    let (_, rows) = parse_directory(&String::from_utf8(listing.stdout).unwrap()).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["name"], name);
    assert_eq!(rows[0]["size"], bytes.len());
}

#[tokio::test]
async fn policy_preview_is_local_and_changes_cannot_be_applied() {
    let db = crate::db::init_db(":memory:", "test-user").unwrap();
    db.execute("INSERT INTO servers(id,name,host,username,created_at,updated_at) VALUES('h','test','offline.invalid','dev','','')", []).unwrap();
    let token = auth::create_session(&db, 1, 1).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    let state = AppState {
        desktop_token: None,
        web_admin_hash: None,
        config: AppConfig::default(),
        db: Arc::new(Mutex::new(db)),
        crypto: CryptoBox::from_bytes([0; 32]),
    };
    let policy = SshPolicyOptions {
        port: 2222,
        ..Default::default()
    };
    let Json(result) = preview_ssh_policy(
        State(state.clone()),
        headers.clone(),
        AxumPath("h".into()),
        Json(policy),
    )
    .await
    .unwrap();
    assert_eq!(result["has_changes"], true);
    assert_eq!(
        update_ssh_policy(State(state.clone()), headers.clone(), AxumPath("h".into()))
            .await
            .unwrap_err()
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        confirm_ssh_policy(State(state.clone()), headers, AxumPath("h".into()))
            .await
            .unwrap_err()
            .0,
        StatusCode::CONFLICT
    );
    let db = state.db.lock().unwrap();
    let server = load_server_by_id(&db, "h").unwrap();
    assert_eq!(server.port, 22);
    assert!(server.ssh_policy_verify_until.is_none());
}

#[test]
fn ssh_comment_helpers_and_legacy_key_sync() {
    assert_eq!(sanitize_ssh_comment("  prod\nweb\t\x07 key  "), "prod web key");
    assert_eq!(build_ssh_pub_comment("AI", "临时排查 Nginx"), "AI - 临时排查 Nginx");
    assert_eq!(build_ssh_pub_comment("AI", ""), "AI");
    assert!(openssh_pub_comment_is_missing_or_default("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest"));
    assert!(openssh_pub_comment_is_missing_or_default("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest keydeck"));
    assert!(!openssh_pub_comment_is_missing_or_default("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest AI - 排查"));
    assert_eq!(
        extract_openssh_pubkey_body("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest old comment"),
        Some(("ssh-ed25519".to_string(), "AAAAC3NzaC1lZDI1NTE5AAAAITest".to_string()))
    );
    assert_eq!(
        rewrite_openssh_pub_comment("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest keydeck", "AI - 排查"),
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest AI - 排查"
    );

    let db = crate::db::init_db(":memory:", "test-user").unwrap();
    db.execute(
        "INSERT INTO keys (id, name, key_type, is_temporary, secret_enc, public_content, masked_preview, fingerprint, status, tags, note, created_by, created_at, updated_at)
         VALUES ('k1', '公司VPS', 'ssh_ed25519', 0, 'enc', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest keydeck', 'm', 'fp1', 'active', '[]', '生产机登录', 1, '', ''),
                ('k2', '已有备注', 'ssh_ed25519', 0, 'enc', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther custom-owner', 'm', 'fp2', 'active', '[]', '保留原注释', 1, '', '')",
        [],
    )
    .unwrap();
    sync_legacy_key_comments(&db);
    let p1: String = db
        .query_row("SELECT public_content FROM keys WHERE id = 'k1'", [], |r| r.get(0))
        .unwrap();
    let p2: String = db
        .query_row("SELECT public_content FROM keys WHERE id = 'k2'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(p1, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest 公司VPS - 生产机登录");
    assert_eq!(p2, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther custom-owner");
}

#[test]
fn authorized_keys_dedup_matches_key_body_across_comments_and_options() {
    #[cfg(windows)]
    let shell = r"C:\Program Files\Git\bin\sh.exe";
    #[cfg(not(windows))]
    let shell = "/bin/sh";
    if !std::path::Path::new(shell).exists() {
        eprintln!("No local sh available, skipping authorized_keys dedup test");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ak = dir.path().join("authorized_keys");
    let script = format!(
        "set -ef; KEY=$(cat); [ -n \"$KEY\" ] || exit 1; set -- $KEY; KEY_ALGO=$1; KEY_DATA=$2; \
         AK={}; touch \"$AK\"; \
         if awk -v algo=\"$KEY_ALGO\" -v data=\"$KEY_DATA\" '/^[[:space:]]*#/||/^[[:space:]]*$/{{next}}{{for(i=1;i<NF;i++)if($i==algo&&$(i+1)==data){{f=1;exit 0}}}}END{{exit(f?0:1)}}' \"$AK\"; then \
           echo KEYDECK_ALREADY_EXISTS; \
         else \
           [ ! -s \"$AK\" ] || [ -z \"$(tail -c1 \"$AK\")\" ] || printf '\\n' >> \"$AK\"; \
           printf '%s\\n' \"$KEY\" >> \"$AK\" && echo KEYDECK_ADDED; \
         fi",
        posix_shell_quote(&ak.to_string_lossy())
    );
    let run = |line: &str| {
        let mut child = Command::new(shell)
            .arg("-c")
            .arg(&script)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(format!("{line}\n").as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };

    // Commented-out line must not block adding the active key
    std::fs::write(&ak, "# ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyBody disabled\n").unwrap();
    assert_eq!(run("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyBody keydeck"), "KEYDECK_ADDED");
    // Same key body with updated comment must be recognized as already existing (no duplicate)
    assert_eq!(run("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyBody AI - 排查线上"), "KEYDECK_ALREADY_EXISTS");
    // Option-prefixed existing key must also be deduplicated
    std::fs::write(&ak, "restrict,from=\"10.0.0.1\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOptBody old\n").unwrap();
    assert_eq!(run("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOptBody new-comment"), "KEYDECK_ALREADY_EXISTS");
}

#[test]
fn rewrite_authorized_keys_line_preserves_options_and_fingerprint() {
    let kp = generate_ssh_keypair("ed25519", "keydeck", None).unwrap();
    let (rewritten, fp, old_comment, clean) =
        rewrite_authorized_keys_line_comment(&kp.public_openssh, "  张三\n生产运维  ").unwrap();
    assert_eq!(fp, kp.fingerprint);
    assert_eq!(old_comment.as_deref(), Some("keydeck"));
    assert_eq!(clean, "张三 生产运维");
    assert!(rewritten.ends_with(" 张三 生产运维"));

    // Key with SSH options prefix and no comment
    let (algo, b64) = extract_openssh_pubkey_body(&kp.public_openssh).unwrap();
    let with_opts = format!("command=\"/usr/bin/rrsync /srv\",restrict {algo} {b64}");
    let (rewritten_opts, fp2, old2, clean2) =
        rewrite_authorized_keys_line_comment(&with_opts, "备份专用").unwrap();
    assert_eq!(fp2, kp.fingerprint);
    assert_eq!(old2, None);
    assert_eq!(clean2, "备份专用");
    assert_eq!(rewritten_opts, format!("{with_opts} 备份专用"));

    // Reject empty comment, commented-out line, and non-standard line
    assert!(rewrite_authorized_keys_line_comment(&kp.public_openssh, "   ").is_err());
    assert!(rewrite_authorized_keys_line_comment(&format!("# {}", kp.public_openssh), "备注").is_err());
    assert!(rewrite_authorized_keys_line_comment("not-a-valid-key-line", "备注").is_err());

    #[cfg(windows)]
    let shell = r"C:\Program Files\Git\bin\sh.exe";
    #[cfg(not(windows))]
    let shell = "/bin/sh";
    if !std::path::Path::new(shell).exists() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let ak = dir.path().join("authorized_keys");
    let bak = dir.path().join("authorized_keys.keydeck.bak");
    let other = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOtherLine keep-me";
    // Include trailing spaces on the target line to verify trimmed matching
    std::fs::write(&ak, format!("# header\n{}   \n{other}\n", kp.public_openssh)).unwrap();

    let script = format!(
        "set -e; IFS= read -r TARGET || exit 1; IFS= read -r REPL || exit 1; \
         AK={}; cp \"$AK\" \"$AK.keydeck.bak\"; TMP=$(mktemp \"$AK.tmp.XXXXXX\"); trap 'rm -f \"$TMP\"' EXIT; FOUND=0; \
         while IFS= read -r line || [ -n \"$line\" ]; do \
           clean=$(printf '%s' \"$line\" | tr -d '\\r'); \
           trimmed=$(printf '%s' \"$clean\" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'); \
           if [ \"$FOUND\" -eq 0 ] && [ \"$trimmed\" = \"$TARGET\" ]; then \
             printf '%s\\n' \"$REPL\" >> \"$TMP\"; FOUND=1; \
           else \
             printf '%s\\n' \"$clean\" >> \"$TMP\"; \
           fi; \
         done < \"$AK\"; \
         if [ \"$FOUND\" -eq 1 ]; then chmod 600 \"$TMP\" && mv \"$TMP\" \"$AK\" && echo KEYDECK_UPDATED; else echo KEYDECK_NOT_FOUND; fi",
        posix_shell_quote(&ak.to_string_lossy())
    );
    let mut child = Command::new(shell)
        .arg("-c")
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{}\n{}\n", kp.public_openssh, rewritten).as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), "KEYDECK_UPDATED");
    assert!(bak.exists());
    let updated_content = std::fs::read_to_string(&ak).unwrap();
    assert_eq!(updated_content, format!("# header\n{rewritten}\n{other}\n"));
}

#[test]
fn normalize_local_fs_path_blocks_unc_and_expands_drives() {
    assert!(normalize_local_fs_path(r"\\evil.host\share").is_err());
    assert!(normalize_local_fs_path("//evil.host/share").is_err());
    assert!(normalize_local_fs_path("relative/path").is_err());
    assert!(normalize_local_fs_path("").unwrap().is_dir());
    assert!(normalize_local_fs_path("~").unwrap().is_dir());
    #[cfg(windows)]
    {
        assert!(normalize_local_fs_path("C:relative").is_err());
        assert_eq!(
            normalize_local_fs_path("d:").unwrap(),
            std::path::PathBuf::from("D:\\")
        );
        let dir = tempfile::tempdir().unwrap();
        let clean = canonicalize_local_path(&dir.path().join(".")).unwrap();
        assert!(!clean.to_string_lossy().starts_with(r"\\?\"));
        assert!(clean.is_dir());
    }
}

#[test]
fn rewrite_local_pub_file_updates_comment_without_changing_fingerprint() {
    let dir = tempfile::tempdir().unwrap();
    let kp = generate_ssh_keypair("ed25519", "old-comment", None).unwrap();
    let priv_path = dir.path().join("id_ed25519_demo");
    let pub_path = dir.path().join("id_ed25519_demo.pub");
    std::fs::write(&priv_path, &kp.private_pem).unwrap();
    std::fs::write(&pub_path, format!("{}\n", kp.public_openssh)).unwrap();

    let (rewritten, fp, old_c, new_c) =
        rewrite_local_pub_file_comment(&pub_path, "  公司生产机\n登录专用  ").unwrap();
    assert_eq!(fp, kp.fingerprint);
    assert_eq!(old_c.as_deref(), Some("old-comment"));
    assert_eq!(new_c, "公司生产机 登录专用");
    assert!(rewritten.ends_with(" 公司生产机 登录专用"));
    assert_eq!(std::fs::read_to_string(&pub_path).unwrap(), format!("{rewritten}\n"));
    // Private key file must remain byte-for-byte untouched
    assert_eq!(std::fs::read_to_string(&priv_path).unwrap(), kp.private_pem);
    assert!(!pub_path.with_extension("pub.keydeck.tmp").exists());
    // Reject empty comment
    assert!(rewrite_local_pub_file_comment(&pub_path, "   ").is_err());
}
