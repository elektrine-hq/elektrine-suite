use elektrined::crypto::b64::*;
use elektrined::imap::run_imap_server;
use elektrined::vault::VaultStore;
use std::collections::HashSet;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

async fn setup_imap_server() -> (std::net::SocketAddr, Arc<RwLock<VaultStore>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));

    {
        let mut v = vault.write().await;
        let mut flags = HashSet::new();
        flags.insert("\\Seen".to_string());
        v.store_mail(
            "INBOX",
            "sender@elektrine.com".to_string(),
            "receiver@elektrine.com".to_string(),
            "Welcome to IMAP".to_string(),
            "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            "Reconstructed RFC822 message body from encrypted blobs.".to_string(),
            Vec::new(),
            flags,
        )
        .unwrap();
    }

    let v = vault.clone();
    tokio::spawn(async move {
        let _ = run_imap_server(listener, v).await;
    });

    (addr, vault)
}

async fn send_cmd(
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut tokio::net::tcp::OwnedWriteHalf,
    tag: &str,
    cmd: &str,
) -> Vec<String> {
    writer
        .write_all(format!("{tag} {cmd}\r\n").as_bytes())
        .await
        .unwrap();
    writer.flush().await.unwrap();

    let mut lines = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap();
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        lines.push(trimmed.clone());
        if trimmed.starts_with(tag) {
            break;
        }
    }
    lines
}

#[tokio::test]
async fn state_machine_and_mailbox_commands() {
    let (addr, vault) = setup_imap_server().await;
    let bridge_pw = vault.read().await.bridge_password().to_string();

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();
    assert!(banner.starts_with("* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN"));
    assert!(banner.contains("] elektrined ready"));

    let lines = send_cmd(&mut reader, &mut write_half, "a1", "CAPABILITY").await;
    assert!(lines.iter().any(|l| l.contains("* CAPABILITY IMAP4rev1")));
    assert_eq!(lines.last().unwrap(), "a1 OK CAPABILITY completed");

    let lines = send_cmd(&mut reader, &mut write_half, "a2", "NOOP").await;
    assert_eq!(lines.last().unwrap(), "a2 OK NOOP completed");

    let lines = send_cmd(
        &mut reader,
        &mut write_half,
        "a3",
        &format!("LOGIN user {bridge_pw}"),
    )
    .await;
    assert!(lines.last().unwrap().starts_with("a3 OK"));

    let lines = send_cmd(&mut reader, &mut write_half, "a4", "LIST \"\" \"*\"").await;
    assert!(
        lines
            .iter()
            .any(|l| l.contains("* LIST (\\HasNoChildren) \"/\" \"INBOX\""))
    );
    assert_eq!(lines.last().unwrap(), "a4 OK LIST completed");

    let lines = send_cmd(&mut reader, &mut write_half, "a5", "LSUB \"\" \"*\"").await;
    assert!(
        lines
            .iter()
            .any(|l| l.contains("* LSUB (\\HasNoChildren) \"/\" \"INBOX\""))
    );
    assert_eq!(lines.last().unwrap(), "a5 OK LSUB completed");

    let lines = send_cmd(
        &mut reader,
        &mut write_half,
        "a6",
        "STATUS \"INBOX\" (MESSAGES UNSEEN)",
    )
    .await;
    assert!(
        lines
            .iter()
            .any(|l| l.contains("* STATUS \"INBOX\" (MESSAGES 1 UNSEEN 0"))
    );
    assert_eq!(lines.last().unwrap(), "a6 OK STATUS completed");

    let lines = send_cmd(&mut reader, &mut write_half, "a7", "SELECT \"INBOX\"").await;
    assert!(lines.iter().any(|l| l == "* 1 EXISTS"));
    assert!(lines.iter().any(|l| l.contains("* FLAGS")));
    assert!(
        lines
            .last()
            .unwrap()
            .starts_with("a7 OK [READ-WRITE] SELECT completed")
    );

    let lines = send_cmd(&mut reader, &mut write_half, "a8", "FETCH 1 (FLAGS RFC822)").await;
    assert!(
        lines
            .iter()
            .any(|l| l.contains("* 1 FETCH (UID 1 FLAGS (\\Seen)"))
    );
    assert!(lines.iter().any(|l| l.contains("Subject: Welcome to IMAP")));
    assert!(
        lines
            .iter()
            .any(|l| l.contains("Reconstructed RFC822 message body from encrypted blobs."))
    );
    assert_eq!(lines.last().unwrap(), "a8 OK FETCH completed");

    let lines = send_cmd(
        &mut reader,
        &mut write_half,
        "a9",
        "STORE 1 +FLAGS (\\Flagged)",
    )
    .await;
    assert!(
        lines
            .iter()
            .any(|l| l.contains("* 1 FETCH (FLAGS") && l.contains("\\Flagged"))
    );
    assert_eq!(lines.last().unwrap(), "a9 OK STORE completed");

    let lines = send_cmd(
        &mut reader,
        &mut write_half,
        "a9b",
        "STORE 1:3 +FLAGS (\\Answered)",
    )
    .await;
    assert!(
        lines
            .iter()
            .any(|l| l.contains("* 1 FETCH (FLAGS") && l.contains("\\Answered"))
    );

    let lines = send_cmd(&mut reader, &mut write_half, "a9c", "FETCH 5:1 (FLAGS)").await;
    assert!(lines.iter().any(|l| l.contains("* 1 FETCH (UID 1 FLAGS")));

    let lines = send_cmd(
        &mut reader,
        &mut write_half,
        "a10",
        "CREATE \"Archive2026\"",
    )
    .await;
    assert_eq!(lines.last().unwrap(), "a10 OK CREATE completed");

    let lines = send_cmd(
        &mut reader,
        &mut write_half,
        "a11",
        "RENAME \"Archive2026\" \"Archive\"",
    )
    .await;
    assert_eq!(lines.last().unwrap(), "a11 OK RENAME completed");

    let lines = send_cmd(&mut reader, &mut write_half, "a12", "DELETE \"Archive\"").await;
    assert_eq!(lines.last().unwrap(), "a12 OK DELETE completed");

    let lines = send_cmd(&mut reader, &mut write_half, "a13", "EXPUNGE").await;
    assert_eq!(lines.last().unwrap(), "a13 OK EXPUNGE completed");

    let lines = send_cmd(&mut reader, &mut write_half, "a14", "CLOSE").await;
    assert_eq!(lines.last().unwrap(), "a14 OK CLOSE completed");

    let lines = send_cmd(&mut reader, &mut write_half, "a15", "LOGOUT").await;
    assert!(
        lines
            .iter()
            .any(|l| l == "* BYE IMAP4rev1 Server logging out")
    );
    assert_eq!(lines.last().unwrap(), "a15 OK LOGOUT completed");
}

#[tokio::test]
async fn authentication_and_locked_vault_handling() {
    let (addr, vault) = setup_imap_server().await;
    let bridge_pw = vault.read().await.bridge_password().to_string();

    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut reader = BufReader::new(rh);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        let unauth = send_cmd(&mut reader, &mut wh, "u1", "SELECT INBOX").await;
        assert!(unauth.last().unwrap().contains("u1 NO"));

        let wrong_login = send_cmd(&mut reader, &mut wh, "u2", "LOGIN alice wrong-password").await;
        assert!(
            wrong_login
                .last()
                .unwrap()
                .contains("NO [AUTHENTICATIONFAILED]")
        );

        let bad_sasl = BASE64_STANDARD.encode("\0alice\0wrong-password");
        let wrong_sasl = send_cmd(
            &mut reader,
            &mut wh,
            "u3",
            &format!("AUTHENTICATE PLAIN {bad_sasl}"),
        )
        .await;
        assert!(
            wrong_sasl
                .last()
                .unwrap()
                .contains("NO [AUTHENTICATIONFAILED]")
        );

        wh.write_all(b"u4 AUTHENTICATE PLAIN\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with('+'));

        let good_sasl = BASE64_STANDARD.encode(format!("\0alice\0{bridge_pw}"));
        wh.write_all(format!("{good_sasl}\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("u4 OK"));
    }

    {
        let mut v = vault.write().await;
        v.lock();
    }

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    let pass_attempt = send_cmd(
        &mut reader,
        &mut write_half,
        "l1",
        "LOGIN user local_vault_passphrase",
    )
    .await;
    assert!(
        pass_attempt
            .iter()
            .any(|l| l.contains("NO [AUTHENTICATIONFAILED]"))
    );
    assert!(!vault.read().await.is_unlocked());

    let locked_bridge = send_cmd(
        &mut reader,
        &mut write_half,
        "l2",
        &format!("LOGIN user {bridge_pw}"),
    )
    .await;
    assert!(
        locked_bridge
            .iter()
            .any(|l| l.contains("NO [LOCKED] Vault is locked"))
    );
    assert!(!vault.read().await.is_unlocked());

    for attempt in 2..=5 {
        let tag = format!("f{attempt}");
        write_half
            .write_all(format!("{tag} LOGIN user wrongpass\r\n").as_bytes())
            .await
            .unwrap();
        write_half.flush().await.unwrap();
        let mut resp_lines = Vec::new();
        loop {
            let mut l = String::new();
            let n = reader.read_line(&mut l).await.unwrap();
            if n == 0 {
                break;
            }
            let done = l.starts_with(&format!("{tag} "));
            resp_lines.push(l);
            if done && attempt < 5 {
                break;
            }
        }
        assert!(
            resp_lines
                .iter()
                .any(|l| l.contains("NO [AUTHENTICATIONFAILED]"))
        );
        if attempt == 5 {
            assert!(resp_lines.iter().any(|l| l.contains("* BYE")));
        }
    }

    vault
        .write()
        .await
        .unlock_with_passphrase("local_vault_passphrase")
        .unwrap();
    let stream2 = TcpStream::connect(addr).await.unwrap();
    let (rh2, mut wh2) = stream2.into_split();
    let mut rdr2 = BufReader::new(rh2);
    banner.clear();
    rdr2.read_line(&mut banner).await.unwrap();
    let ok_login = send_cmd(
        &mut rdr2,
        &mut wh2,
        "l3",
        &format!("LOGIN user {bridge_pw}"),
    )
    .await;
    assert!(
        ok_login
            .iter()
            .any(|l| l.contains("OK") && l.contains("LOGIN completed"))
    );
}

#[tokio::test]
async fn sequence_sets_and_body_peek() {
    let (addr, vault) = setup_imap_server().await;

    {
        let mut v = vault.write().await;
        for i in 2..=3 {
            v.store_mail(
                "INBOX",
                format!("sender{i}@elektrine.com"),
                "receiver@elektrine.com".into(),
                format!("Message {i}"),
                "Sun, 15 Nov 2026 12:00:00 GMT".into(),
                format!("Body {i}"),
                Vec::new(),
                HashSet::new(),
            )
            .unwrap();
        }
    }

    let bridge_pw = vault.read().await.bridge_password().to_string();
    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    let _ = send_cmd(
        &mut reader,
        &mut write_half,
        "a1",
        &format!("LOGIN user {bridge_pw}"),
    )
    .await;
    let _ = send_cmd(&mut reader, &mut write_half, "a2", "SELECT INBOX").await;

    let lines = send_cmd(&mut reader, &mut write_half, "a3", "FETCH 1,2 (FLAGS)").await;
    let fetch_count = lines
        .iter()
        .filter(|l| l.starts_with("* ") && l.contains("FETCH"))
        .count();
    assert_eq!(fetch_count, 2);

    let lines_peek = send_cmd(&mut reader, &mut write_half, "b3", "FETCH 1 (BODY.PEEK[])").await;
    assert!(lines_peek.join("\n").contains("Welcome to IMAP"));

    let lines_header = send_cmd(
        &mut reader,
        &mut write_half,
        "b4",
        "FETCH 1 (BODY.PEEK[HEADER])",
    )
    .await;
    assert!(lines_header.join("\n").contains("Subject: Welcome to IMAP"));
}

#[tokio::test]
async fn thunderbird_partial_fetch_internaldate_append_idle_and_uid_expunge() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));
    let bridge_pw = vault.read().await.bridge_password().to_string();

    {
        let mut v = vault.write().await;
        let mut flags = HashSet::new();
        flags.insert("\\Seen".to_string());
        v.store_mail(
            "INBOX",
            "Encrypted sender".to_string(),
            "Encrypted recipients".to_string(),
            "Thunderbird Chunked Fetch".to_string(),
            "2026-11-16T17:42:34.123456Z".to_string(),
            "0123456789ABCDEF-body-tail".to_string(),
            Vec::new(),
            flags,
        )
        .unwrap();
    }

    let v_srv = vault.clone();
    tokio::spawn(async move {
        let _ = run_imap_server(listener, v_srv).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    let cap_lines = send_cmd(&mut reader, &mut write_half, "t1", "CAPABILITY").await;
    assert!(
        cap_lines
            .iter()
            .any(|l| l.contains("IDLE") && l.contains("UIDPLUS"))
    );

    let _ = send_cmd(
        &mut reader,
        &mut write_half,
        "t2",
        &format!("LOGIN user {bridge_pw}"),
    )
    .await;
    let _ = send_cmd(&mut reader, &mut write_half, "t3", "SELECT \"INBOX\"").await;

    let chunk_lines = send_cmd(
        &mut reader,
        &mut write_half,
        "t4",
        "UID FETCH 1 (UID RFC822.SIZE FLAGS INTERNALDATE ENVELOPE BODY.PEEK[]<0.65536>)",
    )
    .await;
    let joined = chunk_lines.join("\n");
    assert!(
        joined.contains("INTERNALDATE \"16-Nov-2026 17:42:34 +0000\""),
        "expected RFC 3501 INTERNALDATE, got:\n{joined}"
    );
    assert!(
        joined.contains("BODY[]<0> {"),
        "expected RFC 3501 <0> origin marker on partial fetch, got:\n{joined}"
    );
    assert!(joined.contains("Date: Mon, 16 Nov 2026 17:42:34 +0000"));
    assert!(joined.contains("From: \"Encrypted sender\" <encrypted@elektrine.internal>"));
    assert!(joined.contains("To: \"Encrypted recipients\" <encrypted@elektrine.internal>"));
    assert!(joined.contains("(\"Encrypted sender\" NIL \"encrypted\" \"elektrine.internal\")"));

    let slice_lines = send_cmd(
        &mut reader,
        &mut write_half,
        "t5",
        "UID FETCH 1 (UID BODY.PEEK[HEADER.FIELDS (From Subject Date Message-ID)] BODY.PEEK[1]<4.12>)",
    )
    .await;
    let slice_joined = slice_lines.join("\n");
    assert!(slice_joined.contains("BODY[HEADER.FIELDS (From Subject Date Message-ID)] {"));
    assert!(slice_joined.contains("Subject: Thunderbird Chunked Fetch"));
    assert!(!slice_joined.contains("Content-Transfer-Encoding:"));
    assert!(
        slice_joined.contains("BODY[1]<4> {12}"),
        "expected exact 12-byte partial slice on BODY[1]<4>, got:\n{slice_joined}"
    );
    assert!(slice_joined.contains("456789ABCDEF"));

    let draft_rfc822 = "From: Alice <alice@elektrine.com>\r\n\
                        To: Bob <bob@elektrine.com>\r\n\
                        Subject: Appended Sent Copy\r\n\
                        Date: Mon, 16 Nov 2026 18:00:00 +0000\r\n\
                        \r\n\
                        Appended via IMAP APPEND.\r\n";
    write_half
        .write_all(
            format!(
                "t6 APPEND \"Sent\" (\\Seen) \"16-Nov-2026 18:00:00 +0000\" {{{}}}\r\n",
                draft_rfc822.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    write_half.flush().await.unwrap();

    let mut plus_line = String::new();
    reader.read_line(&mut plus_line).await.unwrap();
    assert!(
        plus_line.starts_with('+'),
        "expected + continuation: {plus_line}"
    );

    write_half
        .write_all(format!("{draft_rfc822}\r\n").as_bytes())
        .await
        .unwrap();
    write_half.flush().await.unwrap();

    let mut append_done = String::new();
    reader.read_line(&mut append_done).await.unwrap();
    assert!(
        append_done.contains("t6 OK [APPENDUID 1 1] APPEND completed"),
        "unexpected APPEND response: {append_done}"
    );

    for idx in 2..=3 {
        let msg_raw = format!(
            "From: test{idx}@elektrine.com\r\nTo: me@elektrine.com\r\nSubject: Msg {idx}\r\n\r\nHello {idx}\r\n"
        );
        write_half
            .write_all(
                format!(
                    "t6_{idx} APPEND \"INBOX\" (\\Deleted) {{{}+}}\r\n{msg_raw}\r\n",
                    msg_raw.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        write_half.flush().await.unwrap();
        loop {
            let mut l = String::new();
            reader.read_line(&mut l).await.unwrap();
            if l.starts_with(&format!("t6_{idx} ")) {
                assert!(l.contains("OK [APPENDUID 1"));
                break;
            }
        }
    }

    let exp_lines = send_cmd(&mut reader, &mut write_half, "t7", "UID EXPUNGE 2").await;
    assert!(exp_lines.iter().any(|l| l == "* 2 EXPUNGE"));
    assert_eq!(exp_lines.last().unwrap(), "t7 OK EXPUNGE completed");
    assert_eq!(vault.read().await.list_mail("INBOX").len(), 2);
    assert!(
        vault
            .read()
            .await
            .list_mail("INBOX")
            .iter()
            .any(|m| m.uid == 3)
    );

    write_half.write_all(b"t8 IDLE\r\n").await.unwrap();
    write_half.flush().await.unwrap();
    let mut idle_cont = String::new();
    reader.read_line(&mut idle_cont).await.unwrap();
    assert_eq!(idle_cont.trim_end_matches(['\r', '\n']), "+ idling");

    write_half.write_all(b"DONE\r\n").await.unwrap();
    write_half.flush().await.unwrap();
    let mut idle_ok = String::new();
    reader.read_line(&mut idle_ok).await.unwrap();
    assert_eq!(
        idle_ok.trim_end_matches(['\r', '\n']),
        "t8 OK IDLE terminated"
    );
}

#[tokio::test]
async fn thunderbird_verify_logon_authenticate_plain_space_id_namespace_and_list_extended() {
    use elektrined::crypto::b64::*;

    let (addr, vault) = setup_imap_server().await;
    let bridge_pw = vault.read().await.bridge_password().to_string();

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();
    assert!(banner.contains("ID"));
    assert!(banner.contains("NAMESPACE"));

    write_half
        .write_all(b"1 authenticate PLAIN\r\n")
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut cont = String::new();
    reader.read_line(&mut cont).await.unwrap();
    assert_eq!(cont, "+ \r\n");

    let sasl = BASE64_STANDARD.encode(format!("\0user\0{bridge_pw}"));
    write_half
        .write_all(format!("{sasl}\r\n").as_bytes())
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut auth_done = String::new();
    reader.read_line(&mut auth_done).await.unwrap();
    assert!(auth_done.starts_with("1 OK [CAPABILITY IMAP4rev1"));

    let id_lines = send_cmd(
        &mut reader,
        &mut write_half,
        "2",
        "ID (\"name\" \"Thunderbird\" \"version\" \"128.0\")",
    )
    .await;
    assert!(id_lines.iter().any(|l| l.starts_with("* ID (")));
    assert_eq!(id_lines.last().unwrap(), "2 OK ID completed");

    let ns_lines = send_cmd(&mut reader, &mut write_half, "3", "NAMESPACE").await;
    assert!(
        ns_lines
            .iter()
            .any(|l| l == "* NAMESPACE ((\"\" \"/\")) NIL NIL")
    );
    assert_eq!(ns_lines.last().unwrap(), "3 OK NAMESPACE completed");

    let list_ext = send_cmd(
        &mut reader,
        &mut write_half,
        "4",
        "LIST (SUBSCRIBED) \"\" \"*\" RETURN (SPECIAL-USE)",
    )
    .await;
    assert!(list_ext.iter().any(|l| l.contains("\"INBOX\"")));
    assert_eq!(list_ext.last().unwrap(), "4 OK LIST completed");
}

#[tokio::test]
async fn html_only_and_multipart_alternative_with_attachments_bodystructure_and_sections() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));
    let bridge_pw = vault.read().await.bridge_password().to_string();

    let html_fragment = "<table role=\"presentation\" cellpadding=\"0\" cellspacing=\"0\" border=\"0\" width=\"100%\">\
        <tbody><tr><td><p>Hi Alice,</p>\
        <p>Just a reminder that the required Michigan Annual Statement for ELEKTRINE LLC is due by <strong>02/15/2027</strong>.&nbsp;</p>\
        <p><strong>Put Your Filings on Auto-Pilot</strong></p>\
        <ul><li><p>Let us handle the deadlines and paperwork.</p></li></ul>\
        </td></tr></tbody></table>\
        <img width=\"1\" height=\"1\" alt=\"\" src=\"https://example.com/pixel.gif\">";

    {
        let mut v = vault.write().await;
        v.store_mail_with_html(
            "INBOX",
            "support@northwestregisteredagent.com".to_string(),
            "alice@elektrine.com".to_string(),
            "Annual Statement Reminder".to_string(),
            "Mon, 16 Nov 2026 20:00:00 +0000".to_string(),
            String::new(),
            Some(html_fragment.to_string()),
            Vec::new(),
            HashSet::new(),
        )
        .unwrap();

        v.store_mail_with_html(
            "INBOX",
            "billing@elektrine.com".to_string(),
            "alice@elektrine.com".to_string(),
            "Invoice Enclosed".to_string(),
            "Mon, 16 Nov 2026 20:05:00 +0000".to_string(),
            "Plain invoice summary.".to_string(),
            Some("<p>Rich <strong>HTML</strong> invoice summary.</p>".to_string()),
            vec![elektrined::vault::Attachment {
                filename: "invoice.pdf".to_string(),
                content_type: "application/pdf".to_string(),
                data: b"%PDF-1.7-test".to_vec(),
            }],
            HashSet::new(),
        )
        .unwrap();
    }

    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = run_imap_server(listener, v_clone).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    send_cmd(
        &mut reader,
        &mut write_half,
        "h1",
        &format!("LOGIN alice {bridge_pw}"),
    )
    .await;
    send_cmd(&mut reader, &mut write_half, "h2", "SELECT INBOX").await;

    let bs1 = send_cmd(
        &mut reader,
        &mut write_half,
        "h3",
        "FETCH 1 (BODYSTRUCTURE)",
    )
    .await
    .join("\n");
    assert!(
        bs1.contains("\"TEXT\" \"PLAIN\"")
            && bs1.contains("\"TEXT\" \"HTML\"")
            && bs1.contains("\"ALTERNATIVE\""),
        "expected multipart/alternative BODYSTRUCTURE for HTML email, got:\n{bs1}"
    );

    let plain_part = send_cmd(&mut reader, &mut write_half, "h4", "FETCH 1 (BODY.PEEK[1])")
        .await
        .join("\n");
    assert!(plain_part.contains("Hi Alice,"));
    assert!(plain_part.contains("Put Your Filings on Auto-Pilot"));
    assert!(plain_part.contains("- Let us handle the deadlines and paperwork."));
    assert!(
        !plain_part.contains("<table"),
        "plain part must not leak raw HTML tags:\n{plain_part}"
    );

    let html_part = send_cmd(
        &mut reader,
        &mut write_half,
        "h5",
        "FETCH 1 (BODY.PEEK[2.MIME] BODY.PEEK[2])",
    )
    .await
    .join("\n");
    assert!(html_part.contains("Content-Type: text/html; charset=utf-8"));
    assert!(html_part.contains("<table role=\"presentation\""));

    let bs2 = send_cmd(
        &mut reader,
        &mut write_half,
        "h6",
        "FETCH 2 (BODYSTRUCTURE BODY.PEEK[1.2] BODY.PEEK[2.MIME])",
    )
    .await
    .join("\n");
    assert!(
        bs2.contains("\"MIXED\"") && bs2.contains("\"ALTERNATIVE\"") && bs2.contains("\"PDF\""),
        "expected multipart/mixed + alternative + pdf attachment in BODYSTRUCTURE:\n{bs2}"
    );
    assert!(bs2.contains("<p>Rich <strong>HTML</strong> invoice summary.</p>"));
    assert!(bs2.contains("filename=\"invoice.pdf\""));
}

#[tokio::test]
async fn imap_wire_compliance_login_caps_non_peek_seen_search_criteria_and_append_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut initial = VaultStore::new_locked();
    initial
        .initialize_or_unlock("ImapCompliancePassphrase2026!")
        .unwrap();
    let bridge_pw = initial.bridge_password().to_string();
    let vault = Arc::new(RwLock::new(initial));

    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = run_imap_server(listener, v_clone).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    let login_lines = send_cmd(
        &mut reader,
        &mut write_half,
        "c1",
        &format!("LOGIN alice {bridge_pw}"),
    )
    .await;
    let login_joined = login_lines.join("\n");
    assert!(
        login_joined.contains("CAPABILITY")
            && login_joined.contains("LOGIN")
            && login_joined.contains("ID")
            && login_joined.contains("NAMESPACE"),
        "expected LOGIN, ID, and NAMESPACE in post-LOGIN capability response:\n{login_joined}"
    );

    let msg1_raw = "From: Alice <alice@elektrine.com>\r\n\
                    To: Bob <bob@elektrine.com>\r\n\
                    Cc: Carol <carol@elektrine.com>, Dave <dave@elektrine.com>\r\n\
                    Subject: Quarterly Review Thread\r\n\
                    Date: Tue, 17 Nov 2026 09:00:00 +0000\r\n\
                    Message-ID: <orig-msg-9001@client.elektrine.test>\r\n\
                    In-Reply-To: <parent-9000@client.elektrine.test>\r\n\
                    References: <root-8999@client.elektrine.test> <parent-9000@client.elektrine.test>\r\n\
                    \r\n\
                    Body of message one.\r\n";
    write_half
        .write_all(
            format!(
                "c2 APPEND \"INBOX\" () {{{}+}}\r\n{msg1_raw}\r\n",
                msg1_raw.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    loop {
        let mut l = String::new();
        reader.read_line(&mut l).await.unwrap();
        if l.starts_with("c2 ") {
            assert!(
                l.contains("OK [APPENDUID ") && l.contains(" 1] APPEND completed"),
                "got: {l}"
            );
            break;
        }
    }

    let msg2_raw = "From: trash@elektrine.com\r\nTo: bob@elektrine.com\r\nSubject: Trashed Draft\r\nMessage-ID: <trashed-9002@client.elektrine.test>\r\n\r\nDeleted body.\r\n";
    write_half
        .write_all(
            format!(
                "c3 APPEND \"INBOX\" (\\Deleted \\Seen) {{{}+}}\r\n{msg2_raw}\r\n",
                msg2_raw.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    loop {
        let mut l = String::new();
        reader.read_line(&mut l).await.unwrap();
        if l.starts_with("c3 ") {
            assert!(
                l.contains("OK [APPENDUID ") && l.contains(" 2] APPEND completed"),
                "got: {l}"
            );
            break;
        }
    }

    let msg3_raw = "From: ops@elektrine.com\r\nTo: team@elektrine.com\r\nSubject: Urgent Alert\r\nMessage-ID: <alert-9003@client.elektrine.test>\r\n\r\nAlert body.\r\n";
    write_half
        .write_all(
            format!(
                "c4 APPEND \"INBOX\" (\\Flagged) {{{}+}}\r\n{msg3_raw}\r\n",
                msg3_raw.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    loop {
        let mut l = String::new();
        reader.read_line(&mut l).await.unwrap();
        if l.starts_with("c4 ") {
            assert!(
                l.contains("OK [APPENDUID ") && l.contains(" 3] APPEND completed"),
                "got: {l}"
            );
            break;
        }
    }

    send_cmd(&mut reader, &mut write_half, "c5", "EXAMINE INBOX").await;
    send_cmd(
        &mut reader,
        &mut write_half,
        "c6",
        "UID FETCH 1 (BODY[] FLAGS)",
    )
    .await;
    assert!(
        !vault.read().await.list_mail("INBOX")[0]
            .flags
            .contains("\\Seen"),
        "EXAMINE (read-only) must never mutate \\Seen on BODY[]"
    );

    send_cmd(&mut reader, &mut write_half, "c7", "SELECT INBOX").await;
    let peek_resp = send_cmd(
        &mut reader,
        &mut write_half,
        "c8",
        "UID FETCH 1 (FLAGS ENVELOPE BODY.PEEK[HEADER.FIELDS (FROM TO CC SUBJECT MESSAGE-ID IN-REPLY-TO)])",
    )
    .await
    .join("\n");
    assert!(
        peek_resp.contains("Message-ID: <orig-msg-9001@client.elektrine.test>"),
        "HEADER.FIELDS must preserve original Message-ID, got:\n{peek_resp}"
    );
    assert!(
        peek_resp.contains("Cc: Carol <carol@elektrine.com>, Dave <dave@elektrine.com>"),
        "HEADER.FIELDS must preserve original Cc header, got:\n{peek_resp}"
    );
    assert!(
        peek_resp.contains("In-Reply-To: <parent-9000@client.elektrine.test>"),
        "HEADER.FIELDS must preserve In-Reply-To, got:\n{peek_resp}"
    );
    assert!(
        peek_resp.contains("\"<orig-msg-9001@client.elektrine.test>\"")
            && peek_resp.contains("\"carol\" \"elektrine.com\""),
        "ENVELOPE must include original Message-ID and Cc address list, got:\n{peek_resp}"
    );
    assert!(
        !vault.read().await.list_mail("INBOX")[0]
            .flags
            .contains("\\Seen"),
        "BODY.PEEK must not set \\Seen"
    );

    let non_peek_resp = send_cmd(
        &mut reader,
        &mut write_half,
        "c9",
        "UID FETCH 1 (FLAGS BODY[])",
    )
    .await
    .join("\n");
    assert!(
        non_peek_resp.contains("FLAGS (\\Seen)"),
        "non-PEEK BODY[] must include \\Seen in returned FLAGS, got:\n{non_peek_resp}"
    );
    assert!(
        vault.read().await.list_mail("INBOX")[0]
            .flags
            .contains("\\Seen"),
        "non-PEEK BODY[] must persist \\Seen in VaultStore"
    );

    {
        let mut v = vault.write().await;
        v.lock();
        assert!(!v.is_unlocked());
        v.unlock_with_passphrase("ImapCompliancePassphrase2026!")
            .unwrap();
    }
    let after_relock = send_cmd(
        &mut reader,
        &mut write_half,
        "c9b",
        "UID FETCH 1 (BODY.PEEK[HEADER.FIELDS (MESSAGE-ID CC)])",
    )
    .await
    .join("\n");
    assert!(after_relock.contains("Message-ID: <orig-msg-9001@client.elektrine.test>"));
    assert!(after_relock.contains("Cc: Carol <carol@elektrine.com>, Dave <dave@elektrine.com>"));

    let undel = send_cmd(&mut reader, &mut write_half, "s1", "UID SEARCH UNDELETED").await;
    assert!(
        undel.iter().any(|l| l == "* SEARCH 1 3"),
        "UID SEARCH UNDELETED must exclude \\Deleted UID 2, got: {undel:?}"
    );

    let del_only = send_cmd(&mut reader, &mut write_half, "s2", "UID SEARCH DELETED").await;
    assert!(
        del_only.iter().any(|l| l == "* SEARCH 2"),
        "UID SEARCH DELETED must return UID 2, got: {del_only:?}"
    );

    let by_msgid = send_cmd(
        &mut reader,
        &mut write_half,
        "s3",
        "UID SEARCH HEADER Message-ID \"<orig-msg-9001@client.elektrine.test>\"",
    )
    .await;
    assert!(
        by_msgid.iter().any(|l| l == "* SEARCH 1"),
        "UID SEARCH HEADER Message-ID must match UID 1, got: {by_msgid:?}"
    );

    let unseen_undel = send_cmd(
        &mut reader,
        &mut write_half,
        "s4",
        "UID SEARCH UNDELETED NOT SEEN",
    )
    .await;
    assert!(
        unseen_undel.iter().any(|l| l == "* SEARCH 3"),
        "UID SEARCH UNDELETED NOT SEEN must return only UID 3, got: {unseen_undel:?}"
    );

    let by_subj_uid = send_cmd(
        &mut reader,
        &mut write_half,
        "s5",
        "UID SEARCH UID 1:3 UNDELETED SUBJECT \"Quarterly\"",
    )
    .await;
    assert!(
        by_subj_uid.iter().any(|l| l == "* SEARCH 1"),
        "UID SEARCH UID 1:3 UNDELETED SUBJECT must return UID 1, got: {by_subj_uid:?}"
    );
}

#[tokio::test]
async fn test_thunderbird_multipart_append_and_legacy_unwrap() {
    use elektrined::vault::unwrap_legacy_multipart_body;

    let legacy_raw = concat!(
        "This is a multi-part message in MIME format.\r\n",
        "--------------tMDbcxZuo2PLFOddg8dvkMIS\r\n",
        "Content-Type: text/plain; charset=UTF-8; format=flowed\r\n",
        "Content-Transfer-Encoding: 7bit\r\n",
        "\r\n",
        "test\r\n",
        "\r\n",
        "--------------tMDbcxZuo2PLFOddg8dvkMIS\r\n",
        "Content-Type: image/jpeg;\r\n",
        " name=\"grok-image-547ea9c7-8f58-44a3-9e9e-bc044edbe481.jpg\"\r\n",
        "Content-Disposition: attachment;\r\n",
        " filename=\"grok-image-547ea9c7-8f58-44a3-9e9e-bc044edbe481.jpg\"\r\n",
        "Content-Transfer-Encoding: base64\r\n",
        "\r\n",
        "ZmFrZS1qcGVnLWJ5dGVz\r\n",
        "--------------tMDbcxZuo2PLFOddg8dvkMIS--\r\n"
    );
    let (plain, html, atts) = unwrap_legacy_multipart_body(legacy_raw).expect("should unwrap");
    assert_eq!(plain.trim(), "test");
    assert!(html.is_none());
    assert_eq!(atts.len(), 1);
    assert_eq!(
        atts[0].filename,
        "grok-image-547ea9c7-8f58-44a3-9e9e-bc044edbe481.jpg"
    );
    assert_eq!(atts[0].content_type, "image/jpeg");
    assert_eq!(atts[0].data, b"fake-jpeg-bytes");

    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("TbMultipartPass2026!")
        .unwrap();
    let bridge_pw = store.bridge_password().to_string();
    let vault = Arc::new(RwLock::new(store));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = run_imap_server(listener, v_clone).await;
    });

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();

    send_cmd(
        &mut reader,
        &mut write_half,
        "a1",
        &format!("LOGIN alice {bridge_pw}"),
    )
    .await;

    let tb_msg = format!(
        "Message-ID: <tb-sent-777@elektrine.com>\r\n\
         Date: Tue, 17 Nov 2026 09:42:00 -0500\r\n\
         MIME-Version: 1.0\r\n\
         From: Max <max@elektrine.com>\r\n\
         To: bob@elektrine.com\r\n\
         Subject: Photo Test\r\n\
         Content-Type: multipart/mixed;\r\n boundary=\"------------tMDbcxZuo2PLFOddg8dvkMIS\"\r\n\
         \r\n\
         {legacy_raw}"
    );

    for tag in ["a2", "a2_dup"] {
        write_half
            .write_all(
                format!(
                    "{tag} APPEND \"Sent\" (\\Seen) {{{}+}}\r\n{tb_msg}\r\n",
                    tb_msg.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        write_half.flush().await.unwrap();
        loop {
            let mut l = String::new();
            reader.read_line(&mut l).await.unwrap();
            if l.starts_with(&format!("{tag} ")) {
                assert!(l.contains("OK [APPENDUID ") && l.contains(" 1] APPEND completed"));
                break;
            }
        }
    }
    assert_eq!(
        vault.read().await.list_mail("Sent").len(),
        1,
        "duplicate Sent APPEND with identical Message-ID must reuse UID 1"
    );

    send_cmd(&mut reader, &mut write_half, "a3", "SELECT \"Sent\"").await;
    let bs_lines = send_cmd(
        &mut reader,
        &mut write_half,
        "a4",
        "UID FETCH 1 (BODYSTRUCTURE BODY.PEEK[1] BODY.PEEK[TEXT])",
    )
    .await
    .join("\n");
    assert!(
        bs_lines.contains("(\"BOUNDARY\" \"----=_Part_"),
        "expected canonical boundary in BODYSTRUCTURE:\n{bs_lines}"
    );
    assert!(
        bs_lines.contains("------=_Part_"),
        "BODY[TEXT] must use the exact same boundary advertised in BODYSTRUCTURE:\n{bs_lines}"
    );
    assert!(
        !bs_lines.contains("tMDbcxZuo2PLFOddg8dvkMIS"),
        "mismatched client boundary must not leak into BODY[TEXT]:\n{bs_lines}"
    );
}

#[tokio::test]
async fn eld11_imap_oversized_line_deep_search_cap_and_folder_quote_escaping() {
    let (addr, vault) = setup_imap_server().await;
    let bridge_pw = vault.read().await.bridge_password().to_string();

    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut banner = String::new();
        reader.read_line(&mut banner).await.unwrap();

        let huge = format!("e2 NOOP {}\r\n", "A".repeat(40_000));
        write_half.write_all(huge.as_bytes()).await.unwrap();
        write_half.flush().await.unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        assert!(
            line.contains("BAD Command line exceeds maximum length"),
            "expected oversized line rejection, got: {line}"
        );
    }

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();
    send_cmd(
        &mut reader,
        &mut write_half,
        "e1",
        &format!("LOGIN alice {bridge_pw}"),
    )
    .await;

    send_cmd(&mut reader, &mut write_half, "e3", "SELECT \"INBOX\"").await;
    let mut nested = String::from("ALL");
    for _ in 0..40 {
        nested = format!("(NOT {nested})");
    }
    let search_lines = send_cmd(
        &mut reader,
        &mut write_half,
        "e4",
        &format!("SEARCH {nested}"),
    )
    .await;
    assert!(
        search_lines.last().unwrap().starts_with("e4 BAD"),
        "expected deep SEARCH rejection, got: {search_lines:?}"
    );

    {
        let mut v = vault.write().await;
        assert!(v.create_folder("Quote\"Slash\\Dir"));
    }
    let list_out = send_cmd(&mut reader, &mut write_half, "e5", "LIST \"\" \"*\"")
        .await
        .join("\n");
    assert!(
        list_out.contains("\"Quote\\\"Slash\\\\Dir\""),
        "expected escaped folder name in LIST, got:\n{list_out}"
    );

    let status_out = send_cmd(
        &mut reader,
        &mut write_half,
        "e6",
        "STATUS \"Quote\\\"Slash\\\\Dir\" (MESSAGES UNSEEN)",
    )
    .await
    .join("\n");
    assert!(
        status_out.contains("* STATUS \"Quote\\\"Slash\\\\Dir\" (MESSAGES 0 UNSEEN 0)"),
        "expected escaped folder name in STATUS, got:\n{status_out}"
    );
}
