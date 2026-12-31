use super::*;
fn packet(kind: u8, id: u32, bytes: &[u8]) -> Vec<u8> {
    let mut b = ((bytes.len() + 5) as u32).to_be_bytes().to_vec();
    b.push(kind);
    b.extend_from_slice(&id.to_be_bytes());
    b.extend_from_slice(bytes);
    b
}

#[tokio::test]
async fn list_from_memory_only() {
    let mut entries = 2u32.to_be_bytes().to_vec();
    for name in ["日志 1.txt", "../bad"] {
        entries.extend(string(name));
        entries.extend(string("ignored"));
        entries.extend(5u32.to_be_bytes());
        entries.extend(12u64.to_be_bytes());
        entries.extend(0o100644u32.to_be_bytes());
    }
    let stream = [
        packet(VERSION, 3, &[]),
        packet(
            NAME,
            2,
            &[1u32.to_be_bytes().to_vec(), string("/tmp")].concat(),
        ),
        packet(HANDLE, 3, &string("directory")),
        packet(NAME, 4, &entries),
        packet(STATUS, 5, &1u32.to_be_bytes()),
        packet(STATUS, 6, &0u32.to_be_bytes()),
    ]
    .concat();
    let mut c = Client {
        reader: stream.as_slice(),
        writer: Vec::new(),
        id: 0,
    };
    c.query(INIT, &[]).await.unwrap();
    let result = c.list(".").await.unwrap();
    assert_eq!(result["path"], "/tmp");
    assert_eq!(result["entries"][0]["name"], "日志 1.txt");
    assert_eq!(result["entries"][0]["size"], 12);
    assert_eq!(result["entries"][0]["kind"], "file");
    assert_eq!(result["omitted"], 1);
    assert_eq!(&c.writer[0..9], &[0, 0, 0, 5, 1, 0, 0, 0, 3]);
}

#[tokio::test]
async fn refuse_wrong_id_oversized_or_truncated_response() {
    for bytes in [
        packet(STATUS, 7, &[0; 4]),
        vec![255; 4],
        vec![0, 0, 0, 9, 101],
    ] {
        let mut c = Client {
            reader: bytes.as_slice(),
            writer: Vec::new(),
            id: 0,
        };
        assert!(c.query(OPEN, &[]).await.is_err());
    }
}
#[tokio::test]
async fn never_overwrite_existing_or_inaccessible_files() {
    for (kind, status, allowed) in [
        (ATTRS, 0, false),
        (STATUS, 2, true),
        (STATUS, 3, false),
        (STATUS, 4, false),
    ] {
        let stream = packet(kind, 1, &[0, 0, 0, status]);
        let mut c = Client {
            reader: stream.as_slice(),
            writer: Vec::new(),
            id: 0,
        };
        assert_eq!(c.absent("/tmp/file").await.is_ok(), allowed);
    }
    let stream = packet(HANDLE, 1, &string("file"));
    let mut c = Client {
        reader: stream.as_slice(),
        writer: Vec::new(),
        id: 0,
    };
    c.open("/file", true).await.unwrap();
    assert!(c.writer.ends_with(&[0, 0, 0, 42, 0, 0, 0, 4, 0, 0, 1, 128]));
}

struct Simulated {
    commands: std::collections::VecDeque<Message>,
    responses: Vec<Message>,
}
impl Channel for Simulated {
    async fn post(&mut self, msg: Message) -> Result<()> {
        self.responses.push(msg);
        Ok(())
    }
    async fn pull(&mut self) -> Result<Message> {
        self.commands.pop_front().context("client disconnected")
    }
}
fn job(action: &str, size: usize) -> Request {
    serde_json::from_value(json!({"host":"offline.invalid","username":"tester","port":22,"jump":"","confirmed":true,"path":"/tmp/a","size":size,"action":action})).unwrap()
}
fn attrs(id: u32, size: usize) -> Vec<u8> {
    packet(
        ATTRS,
        id,
        &[
            5u32.to_be_bytes().to_vec(),
            (size as u64).to_be_bytes().to_vec(),
            0o100644u32.to_be_bytes().to_vec(),
        ]
        .concat(),
    )
}
fn status(id: u32, code: u32) -> Vec<u8> {
    packet(STATUS, id, &code.to_be_bytes())
}
fn kinds(mut packets: &[u8]) -> Vec<u8> {
    let mut result = Vec::new();
    while !packets.is_empty() {
        let size = u32::from_be_bytes(packets[0..4].try_into().unwrap()) as usize;
        result.push(packets[4]);
        packets = &packets[4 + size..];
    }
    result
}

#[tokio::test]
async fn downloads_preserve_binary_and_reorder_blocks() {
    let mut data = vec![255; BLOCK];
    data.extend_from_slice(&[0, 5, 42]);
    let stream = [
        packet(VERSION, 3, &[]),
        attrs(2, data.len()),
        packet(HANDLE, 3, &string("fd")),
        attrs(4, data.len()),
        packet(DATA, 6, &string(&data[BLOCK..])),
        packet(DATA, 5, &string(&data[..BLOCK])),
        attrs(7, data.len()),
        status(8, 0),
    ]
    .concat();
    let mut ws = Simulated {
        commands: [Message::Text("next".into())].into(),
        responses: vec![],
    };
    let mut writer = Vec::new();
    run(
        &mut ws,
        &job("download", data.len()),
        stream.as_slice(),
        &mut writer,
    )
    .await
    .unwrap();
    assert!(matches!(&ws.responses[1],Message::Binary(got) if *got==data));
    assert_eq!(
        kinds(&writer),
        [INIT, LSTAT, OPEN, FSTAT, READ, READ, FSTAT, CLOSE]
    );
}

#[tokio::test]
async fn commit_only_after_write_ack_size_and_no_collision() {
    let size = BLOCK + 1;
    for success in [true, false] {
        let stream = [
            packet(VERSION, 3, &[]),
            status(2, 2),
            packet(HANDLE, 3, &string("fd")),
            status(5, 0),
            status(4, 0),
            attrs(6, size),
            status(7, 0),
            status(8, if success { 2 } else { 3 }),
            status(9, 0),
        ]
        .concat();
        let mut ws = Simulated {
            commands: [
                Message::Binary(vec![1; size]),
                Message::Text("commit".into()),
            ]
            .into(),
            responses: vec![],
        };
        let mut written = Vec::new();
        assert_eq!(
            run(
                &mut ws,
                &job("upload", size),
                stream.as_slice(),
                &mut written
            )
            .await
            .is_ok(),
            success
        );
        assert_eq!(
            kinds(&written),
            [
                INIT,
                LSTAT,
                OPEN,
                WRITE,
                WRITE,
                FSTAT,
                CLOSE,
                LSTAT,
                if success { RENAME } else { REMOVE }
            ]
        );
    }
}
#[tokio::test]
async fn cancel_or_truncation_removes_staged_upload() {
    for data in [vec![], vec![8; 3]] {
        let stream = [
            packet(VERSION, 3, &[]),
            status(2, 2),
            packet(HANDLE, 3, &string("fd")),
            status(4, 0),
            status(5, 0),
        ]
        .concat();
        let mut ws = Simulated {
            commands: [Message::Binary(data)].into(),
            responses: vec![],
        };
        let mut writer = Vec::new();
        assert!(
            run(&mut ws, &job("upload", 2), stream.as_slice(), &mut writer)
                .await
                .is_err()
        );
        assert_eq!(kinds(&writer), [INIT, LSTAT, OPEN, CLOSE, REMOVE]);
    }
}

fn resumed(action: &str, size: usize, offset: usize, byte: u8) -> Request {
    let mut r = job(action, size);
    let hash = crate::crypto::sha256_hex(&[vec![0; 32], vec![byte; offset]].concat());
    r.checkpoint = Some(
        serde_json::from_value(json!({
            "id":"cf012345678901234567890123456789","offset":offset,"resume":true,"digest":hash
        }))
        .unwrap(),
    );
    r
}
fn blocks(first_id: u32, b: u8) -> Vec<u8> {
    (first_id..first_id + 8)
        .flat_map(|id| packet(DATA, id, &string(vec![b; BLOCK])))
        .collect()
}
fn writes(buf: &[u8]) -> Vec<u64> {
    let mut packets = buf;
    let mut result = vec![];
    while !packets.is_empty() {
        let size = u32::from_be_bytes(packets[..4].try_into().unwrap()) as usize;
        if packets[4] == WRITE {
            let field = 13 + u32::from_be_bytes(packets[9..13].try_into().unwrap()) as usize;
            result.push(u64::from_be_bytes(
                packets[field..field + 8].try_into().unwrap(),
            ));
        }
        packets = &packets[4 + size..];
    }
    result
}

#[tokio::test]
async fn resumed_upload_never_writes_confirmed_bytes_and_rejects_changed_prefix() {
    let n = WINDOW + 2;
    for prefix in [13, 99] {
        let r = resumed("upload", n, WINDOW, 13);
        let stream = [
            packet(VERSION, 3, &[]),
            status(2, 2),
            attrs(3, WINDOW + 1),
            packet(HANDLE, 4, &string("fd")),
            attrs(5, WINDOW + 1),
            blocks(6, prefix),
            attrs(14, WINDOW + 1),
            status(15, 0),
            attrs(16, n),
            status(17, 0),
            status(18, 2),
            status(19, 0),
        ]
        .concat();
        let mut socket = Simulated {
            commands: [Message::Binary(vec![31; 2]), Message::Text("commit".into())].into(),
            responses: vec![],
        };
        let mut writer = vec![];
        let outcome = run(&mut socket, &r, stream.as_slice(), &mut writer).await;
        if prefix == 13 {
            outcome.unwrap();
            assert_eq!(writes(&writer), [WINDOW as u64]);
            assert_eq!(kinds(&writer).last(), Some(&RENAME));
        } else {
            assert!(outcome.unwrap_err().to_string().contains("校验失败"));
            assert!(writes(&writer).is_empty());
            assert!(!kinds(&writer).contains(&REMOVE));
        }
    }
}
#[tokio::test]
async fn lost_commit_reply_is_verified_without_a_second_rename() {
    let r = resumed("upload", 9, 9, 32);
    for data in [32, 33] {
        let stream = [
            packet(VERSION, 3, &[]),
            attrs(2, 9),
            status(3, 2),
            packet(HANDLE, 4, &string("fd")),
            packet(DATA, 5, &string(vec![data; 9])),
            attrs(6, 9),
            status(7, 0),
        ]
        .concat();
        let mut ws = Simulated {
            commands: Default::default(),
            responses: vec![],
        };
        let mut writer = vec![];
        assert_eq!(
            run(&mut ws, &r, stream.as_slice(), &mut writer)
                .await
                .is_ok(),
            data == 32
        );
        assert!(!kinds(&writer)
            .iter()
            .any(|k| matches!(*k, WRITE | REMOVE | RENAME)));
    }
}
#[tokio::test]
async fn resumed_download_only_returns_missing_tail_and_detects_corruption() {
    let r = resumed("download", WINDOW + 3, WINDOW, 87);
    for byte in [87, 88] {
        let stream = [
            packet(VERSION, 3, &[]),
            attrs(2, WINDOW + 3),
            packet(HANDLE, 3, &string("fd")),
            attrs(4, WINDOW + 3),
            blocks(5, byte),
            packet(DATA, 13, &string([23, 0, 255])),
            attrs(14, WINDOW + 3),
            status(15, 0),
        ]
        .concat();
        let mut socket = Simulated {
            commands: [Message::Text("next".into())].into(),
            responses: vec![],
        };
        let mut writer = vec![];
        let result = run(&mut socket, &r, stream.as_slice(), &mut writer).await;
        if byte == 87 {
            result.unwrap();
            assert!(matches!(&socket.responses[1],Message::Binary(data)if data==&[23,0,255]));
        } else {
            assert!(result.is_err() && socket.responses.is_empty());
        }
    }
}
#[tokio::test]
async fn lost_transport_retains_staged_file_while_explicit_cancel_removes_it() {
    let r = resumed("upload", 6, 0, 0);
    for cancel in [false, true] {
        let stream = [
            packet(VERSION, 3, &[]),
            status(2, 2),
            status(3, 2),
            packet(HANDLE, 4, &string("fd")),
            status(5, 0),
            status(6, 0),
        ]
        .concat();
        let mut ws = Simulated {
            commands: Default::default(),
            responses: vec![],
        };
        if cancel {
            ws.commands.push_back(Message::Text("cancel".into()));
        }
        let mut writer = vec![];
        assert!(run(&mut ws, &r, stream.as_slice(), &mut writer)
            .await
            .is_err());
        assert_eq!(kinds(&writer).contains(&REMOVE), cancel);
    }
}
#[test]
fn scoped_claim_blocks_concurrent_resume_and_invalid_offsets() {
    let mut r = resumed("upload", WINDOW, WINDOW, 42);
    let first = claim(&r).unwrap();
    assert!(claim(&r).is_err());
    let original = r.checkpoint.as_ref().unwrap().stage(&r);
    r.path = "/another/a".into();
    assert_ne!(original, r.checkpoint.as_ref().unwrap().stage(&r));
    r.path = "/tmp/a".into();
    drop(first);
    assert!(claim(&r).is_ok());
    r.checkpoint.as_mut().unwrap().offset = 1;
    assert!(claim(&r).is_err());
    r.checkpoint.as_mut().unwrap().offset = WINDOW as u64 + 1;
    assert!(claim(&r).is_err());
}

#[test]
fn file_management_actions_only_accept_safe_sibling_paths() {
    let check = |action: &str, path: &str, target: &str| {
        validate(&serde_json::from_value::<Request>(json!({
            "host":"offline.invalid","username":"tester","port":22,"jump":"","confirmed":true,
            "action":action,"path":path,"target":target
        })).unwrap())
        .is_ok()
    };
    assert!(check("mkdir", "/tmp/new", ""));
    assert!(!check("mkdir", "/", ""));
    assert!(!check("mkdir", "/tmp/a/../b", ""));
    assert!(!check("mkdir", "/tmp/bad\\name", ""));
    assert!(check("rename", "/tmp/a", "/tmp/b"));
    assert!(!check("rename", "/tmp/a", "/var/b"));
    assert!(!check("rename", "/tmp/a", "/tmp/a"));
    assert!(!check("rename", "/tmp/a", "/tmp/nested/b"));
    assert!(!check("rename", "/tmp/a", "/tmp/.."));
    assert!(check("remove", "/tmp/a", ""));
    assert!(!check("remove", "/", ""));
    assert!(!check("drop", "/tmp/a", ""));
}

#[test]
fn overwrite_only_accepts_regular_files() {
    let attr = |mode: Option<u32>| Attr { mode, ..Default::default() };
    let check = |a: &Attr| {
        Client::<tokio::io::Empty, tokio::io::Sink>::overwrite_target_ok(a).is_ok()
    };
    assert!(check(&attr(Some(0o100644))));
    assert!(!check(&attr(Some(0o040755))));
    assert!(!check(&attr(Some(0o120777))));
    assert!(!check(&attr(None)));
}
