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
