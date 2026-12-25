use super::*;

fn imap_test_mutex() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[test]
fn decode_sasl_plain_password_handles_formats() {
    let three_part = BASE64_STANDARD.encode(b"\0alice@elektrine.com\0my-secret-pw");
    assert_eq!(
        decode_sasl_plain_password(&three_part).as_deref(),
        Some("my-secret-pw")
    );

    let two_part = BASE64_STANDARD.encode(b"alice\0two-part-pw");
    assert_eq!(
        decode_sasl_plain_password(&two_part).as_deref(),
        Some("two-part-pw")
    );

    let invalid = BASE64_STANDARD.encode(b"no-nul-separator");
    assert_eq!(decode_sasl_plain_password(&invalid), None);
    assert_eq!(decode_sasl_plain_password("not-valid-base64!"), None);
}

#[tokio::test]
async fn login_locked_with_valid_bridge_password_resets_failure_counters() {
    let _test_guard = imap_test_mutex().lock().await;
    reset_imap_auth_failures();

    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("LockedResetPass2026!")
        .unwrap();
    let bridge_pw = store.bridge_password().to_string();
    store.lock();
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

    for idx in 1..MAX_IMAP_AUTH_FAILURES {
        let tag = format!("f{idx}");
        write_half
            .write_all(format!("{tag} LOGIN alice wrong-pass-{idx}\r\n").as_bytes())
            .await
            .unwrap();
        write_half.flush().await.unwrap();
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        assert!(
            resp.contains("NO [AUTHENTICATIONFAILED]"),
            "expected AUTHENTICATIONFAILED on attempt {idx}, got: {resp}"
        );
    }
    {
        let guard = imap_auth_failure_tracker().lock().unwrap();
        let entry = guard.get("127.0.0.1").copied().unwrap_or((0, None));
        assert_eq!(entry.0, MAX_IMAP_AUTH_FAILURES - 1);
    }

    write_half
        .write_all(format!("l1 LOGIN alice {bridge_pw}\r\n").as_bytes())
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut locked_resp = String::new();
    reader.read_line(&mut locked_resp).await.unwrap();
    assert!(
        locked_resp.contains("NO [LOCKED]"),
        "expected NO [LOCKED], got: {locked_resp}"
    );
    {
        let guard = imap_auth_failure_tracker().lock().unwrap();
        assert!(
            !guard.contains_key("127.0.0.1"),
            "valid bridge password while [LOCKED] must reset client failure counter"
        );
    }

    write_half
        .write_all(b"f_after LOGIN alice wrong-again\r\n")
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut after_resp = String::new();
    reader.read_line(&mut after_resp).await.unwrap();
    assert!(after_resp.contains("NO [AUTHENTICATIONFAILED]"));
    assert!(
        !after_resp.contains("* BYE"),
        "per-connection failure counter was not reset on [LOCKED]"
    );

    vault
        .write()
        .await
        .unlock_with_passphrase("LockedResetPass2026!")
        .unwrap();
    write_half
        .write_all(format!("ok1 LOGIN alice {bridge_pw}\r\n").as_bytes())
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut ok_resp = String::new();
    reader.read_line(&mut ok_resp).await.unwrap();
    assert!(
        ok_resp.starts_with("ok1 OK "),
        "expected LOGIN to succeed after unlock, got: {ok_resp}"
    );

    reset_imap_auth_failures();
}

#[tokio::test]
async fn w4_07_rejected_non_sync_literal_closes_imap_connection_with_bye() {
    let _test_guard = imap_test_mutex().lock().await;
    reset_imap_auth_failures();
    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("ImapW407Pass2026!")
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
    write_half
        .write_all(format!("a0 LOGIN alice {bridge_pw}\r\n").as_bytes())
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut login_resp = String::new();
    reader.read_line(&mut login_resp).await.unwrap();
    assert!(login_resp.starts_with("a0 OK "));

    write_half
        .write_all(b"a1 APPEND INBOX {999999999+}\r\nINJECTED NOOP\r\na2 LIST \"\" \"*\"\r\n")
        .await
        .unwrap();
    write_half.flush().await.unwrap();

    let mut buf = String::new();
    let _ = tokio::time::timeout(
        Duration::from_millis(500),
        tokio::io::AsyncReadExt::read_to_string(&mut reader, &mut buf),
    )
    .await;
    assert!(
        buf.contains("* BYE"),
        "expected * BYE closing connection, got: {buf:?}"
    );
    assert!(
        !buf.contains("a2 OK"),
        "smuggled trailing command executed after rejected {{N+}} literal: {buf:?}"
    );
}

#[test]
fn p11_metadata_fetch_skips_unseal_while_full_rfc822_builds_once() {
    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("ImapP11FetchPass2026!")
        .unwrap();
    let mut flags = std::collections::HashSet::new();
    flags.insert("\\Seen".to_string());
    let stored = store
        .store_mail_with_headers(
            "INBOX",
            "alice@example.com".to_string(),
            "bob@example.com".to_string(),
            "P11 Subject".to_string(),
            "2026-11-30T12:00:00Z".to_string(),
            "secret_decrypted_body".to_string(),
            None,
            Vec::new(),
            flags,
            crate::vault::ExtraMailHeaders::default(),
        )
        .unwrap();

    let mut probe = stored.clone();
    probe.body_plaintext = "stale_placeholder".to_string();

    let meta_atoms = vec![
        "UID".to_string(),
        "FLAGS".to_string(),
        "INTERNALDATE".to_string(),
        "ENVELOPE".to_string(),
    ];
    let meta_resp = String::from_utf8(build_fetch_response_parsed(
        &probe,
        &meta_atoms,
        &[],
        &store,
    ))
    .unwrap();
    assert!(meta_resp.contains(&format!("UID {}", stored.uid)));
    assert!(meta_resp.contains("FLAGS (\\Seen)"));
    assert!(meta_resp.contains("ENVELOPE ("));
    assert!(meta_resp.contains("P11 Subject"));
    assert!(!meta_resp.contains("secret_decrypted_body"));

    let content_atoms = vec![
        "RFC822.SIZE".to_string(),
        "RFC822".to_string(),
        "RFC822.HEADER".to_string(),
        "RFC822.TEXT".to_string(),
    ];
    let content_specs = vec![
        BodySectionSpec {
            raw_inner: "HEADER".to_string(),
            partial: None,
            peek: true,
        },
        BodySectionSpec {
            raw_inner: "TEXT".to_string(),
            partial: None,
            peek: true,
        },
    ];
    let content_resp = String::from_utf8(build_fetch_response_parsed(
        &probe,
        &content_atoms,
        &content_specs,
        &store,
    ))
    .unwrap();
    assert!(stored.body_plaintext.is_empty());
    let mut expected_msg = stored.clone();
    expected_msg.body_plaintext = "secret_decrypted_body".to_string();
    let expected_full = expected_msg.to_rfc822();
    let expected_hdr = expected_msg.rfc822_headers();
    let expected_body = expected_msg.rfc822_body_section();
    assert!(content_resp.contains(&format!("RFC822.SIZE {}", expected_full.len())));
    assert!(content_resp.contains(&format!("RFC822.HEADER {{{}}}", expected_hdr.len())));
    assert!(content_resp.contains(&format!("RFC822.TEXT {{{}}}", expected_body.len())));
    assert!(content_resp.contains(&format!("BODY[HEADER] {{{}}}", expected_hdr.len())));
    assert!(content_resp.contains(&format!("BODY[TEXT] {{{}}}", expected_body.len())));
    assert!(content_resp.contains("secret_decrypted_body"));
    assert!(!content_resp.contains("stale_placeholder"));
}

#[tokio::test]
async fn imap_auth_lockout_cannot_be_bypassed_by_rotating_usernames() {
    let _test_guard = imap_test_mutex().lock().await;
    reset_imap_auth_failures();

    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("ImapRotateLockoutPass2026!")
        .unwrap();
    let bridge_pw = store.bridge_password().to_string();
    let vault = Arc::new(RwLock::new(store));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = run_imap_server(listener, v_clone).await;
    });

    let threshold = MAX_IMAP_AUTH_FAILURES.saturating_mul(2);
    for idx in 0..threshold {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);
        let mut greeting = String::new();
        reader.read_line(&mut greeting).await.unwrap();
        write_half
            .write_all(format!("a{idx} LOGIN rotated_user_{idx} wrong-pw\r\n").as_bytes())
            .await
            .unwrap();
        write_half.flush().await.unwrap();
        let mut resp = String::new();
        reader.read_line(&mut resp).await.unwrap();
        assert!(resp.contains("NO [AUTHENTICATIONFAILED]"));
    }

    // Even with a brand-new username AND the correct password, the IP must now be locked out.
    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    write_half
        .write_all(format!("z1 LOGIN brand_new_user {bridge_pw}\r\n").as_bytes())
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut locked_resp = String::new();
    reader.read_line(&mut locked_resp).await.unwrap();
    assert!(
        locked_resp.contains("Too many failed authentication attempts"),
        "expected IP-scoped lockout after rotating usernames, got: {locked_resp:?}"
    );

    reset_imap_auth_failures();
}
