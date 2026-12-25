use super::*;
use crate::crypto::kdf::derive_feature_subkey;
use crate::vault::VaultStore;

#[test]
fn engram_envelope_v3_roundtrip_and_tamper_rejection() {
    let mdk = [0x42u8; 32];
    let engram_key = derive_feature_subkey(&mdk, "engram");
    let tags = vec!["rust".to_string(), "zk".to_string()];

    let sealed = engram_seal_note_envelope(
        &engram_key,
        "Local WebDAV Note",
        "# Heading\n\n- [ ] Task item",
        &tags,
    )
    .expect("seal should succeed");

    assert_eq!(sealed.get("version").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(sealed.get("label").and_then(|v| v.as_str()), Some("engram"));

    let (title, body, dec_tags) =
        engram_open_note_envelope(&engram_key, &sealed, Some(7), Some("101"))
            .expect("decrypt should succeed");
    assert_eq!(title, "Local WebDAV Note");
    assert_eq!(body, "# Heading\n\n- [ ] Task item");
    assert_eq!(dec_tags, tags);

    let wrong_key = derive_feature_subkey(&[0x99u8; 32], "engram");
    assert!(engram_open_note_envelope(&wrong_key, &sealed, Some(7), Some("101")).is_none());
}

#[test]
fn engram_markdown_frontmatter_roundtrip() {
    let md = engram_format_md_with_frontmatter(
        "Architecture Plan",
        &["design".to_string(), "engram".to_string()],
        "Body line 1\n\n[[Linked Note]]",
    );
    let (title, tags, body) = engram_parse_md_frontmatter(&md, "fallback");
    assert_eq!(title, "Architecture Plan");
    assert_eq!(tags, vec!["design".to_string(), "engram".to_string()]);
    assert!(body.contains("[[Linked Note]]"));
}

#[test]
fn engram_open_project_name_decrypts_phoenix_string_id_aad() {
    let mdk = [0x33u8; 32];
    let engram_key = derive_feature_subkey(&mdk, "engram");
    let hex_pub_id = uuid::Uuid::new_v4().simple().to_string();
    assert_eq!(hex_pub_id.len(), 32);

    let plain = serde_json::to_vec(&serde_json::json!({ "name": "Research Vault" })).unwrap();
    let aad = serde_json::json!({
        "field": "project",
        "purpose": "engram",
        "rid": hex_pub_id,
        "uid": 99,
        "v": 3
    });
    let env = envelope_v3_encrypt(&engram_key, &plain, &aad, Some(512)).unwrap();
    let proj_json = serde_json::json!({
        "id": hex_pub_id,
        "name": "Encrypted project",
        "encrypted_envelope": env
    });
    assert_eq!(
        engram_open_project_name(&engram_key, &proj_json, Some(99)),
        Some("Research Vault".to_string())
    );
}

#[test]
fn caldav_attendees_and_alarms_parse_seal_and_roundtrip() {
    let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n\
        UID:att-alarm-1\r\nDTSTART:20260701T140000Z\r\nDTEND:20260701T150000Z\r\n\
        SUMMARY:Design Review\r\n\
        ATTENDEE;CN=\"Alice Smith\";PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:alice@elektrine.com\r\n\
        BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Heads up\r\nEND:VALARM\r\n\
        END:VEVENT\r\nEND:VCALENDAR\r\n";

    let parsed = parse_ical_vevent(ics, "fallback");
    assert_eq!(parsed.attendees.len(), 1);
    assert_eq!(parsed.attendees[0]["email"], "alice@elektrine.com");
    assert_eq!(parsed.attendees[0]["cn"], "Alice Smith");
    assert_eq!(parsed.attendees[0]["partstat"], "ACCEPTED");
    assert_eq!(parsed.attendees[0]["rsvp"], true);
    assert_eq!(parsed.alarms.len(), 1);
    assert_eq!(parsed.alarms[0]["action"], "DISPLAY");
    assert_eq!(parsed.alarms[0]["trigger"], "-PT15M");
    assert_eq!(parsed.alarms[0]["description"], "Heads up");

    let mdk = [0x44u8; 32];
    let cal_key = derive_feature_subkey(&mdk, "calendar");
    let sealed = seal_zk_calendar_event(&cal_key, 7, &parsed, ics, "srv-uid-1").unwrap();
    let env = parse_envelope_v3_value(&sealed["encrypted_envelope"]).unwrap();
    let plain_str = decrypt_calendar_envelope(&cal_key, &env, 7, &["srv-uid-1"]).unwrap();
    let plain_val: serde_json::Value = serde_json::from_str(&plain_str).unwrap();
    assert_eq!(plain_val["attendees"][0]["email"], "alice@elektrine.com");
    assert_eq!(plain_val["alarms"][0]["trigger"], "-PT15M");

    let rebuilt = json_event_to_ical(&plain_val, "att-alarm-1");
    assert!(rebuilt.contains("ATTENDEE;CN=\"Alice Smith\";PARTSTAT=ACCEPTED;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:alice@elektrine.com"));
    assert!(rebuilt.contains(
        "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:Heads up\r\nEND:VALARM"
    ));
}

#[test]
fn soma_chunked_roundtrip_and_browser_meta_aad_compat() {
    let mdk = [0x55u8; 32];
    let subkeys = crate::vault::FeatureSubkeys::from_mdk(&mdk);
    let file_id = uuid::Uuid::new_v4().to_string();
    let plain: Vec<u8> = (0..150_000u32).map(|i| (i % 251) as u8).collect();
    let chunk_size = 64 * 1024;
    let total_chunks = plain.len().div_ceil(chunk_size);

    let mut assembled = Vec::new();
    for idx in 0..total_chunks {
        let start = idx * chunk_size;
        let end = plain.len().min(start + chunk_size);
        let frame = seal_soma_chunk_frame(
            &subkeys.soma_key,
            &file_id,
            idx,
            total_chunks,
            &plain[start..end],
        )
        .unwrap();
        assembled.extend_from_slice(&frame);
    }

    let meta_plain = serde_json::to_vec(&serde_json::json!({
        "filename": "archive.bin",
        "content_type": "application/octet-stream",
        "file_id": file_id,
        "chunked": true,
        "chunk_size": chunk_size,
        "chunk_count": total_chunks,
        "total_size": plain.len(),
    }))
    .unwrap();
    let browser_aad = serde_json::json!({
        "kind": "file",
        "purpose": "elektrine-soma-meta",
        "uid": "42",
        "v": 3,
    });
    let meta_env = envelope_v3_encrypt(&subkeys.soma_key, &meta_plain, &browser_aad, None).unwrap();
    let meta_val = serde_json::to_value(&meta_env).unwrap();

    let (name, ct, opened) = decrypt_zk_soma_download(
        &assembled,
        Some(&meta_val),
        Some(&subkeys),
        Some(42),
        "enc-fallback.bin",
    )
    .expect("chunked Soma blob must decrypt cleanly");
    assert_eq!(name, "archive.bin");
    assert_eq!(ct, "application/octet-stream");
    assert_eq!(opened, plain);

    let mut tampered = assembled.clone();
    let mid = tampered.len() / 2;
    tampered[mid] ^= 0xFF;
    assert!(
        decrypt_zk_soma_download(
            &tampered,
            Some(&meta_val),
            Some(&subkeys),
            Some(42),
            "enc-fallback.bin",
        )
        .is_err()
    );
}

#[test]
fn w4_14_corrupt_recipient_pins_surfaces_error_instead_of_silent_default() {
    let dir = std::env::temp_dir().join(format!("elektrine-w414-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("recipient_pins.json"), b"{corrupt json").unwrap();

    let cfg = Config {
        vault_path: dir.clone(),
        ..Config::default()
    };
    let state = DaemonSyncState::new(&cfg);
    let err = state
        .last_sync_error
        .as_deref()
        .expect("corrupt recipient_pins.json must surface error in DaemonSyncState");
    assert!(err.contains("recipient"), "unexpected error message: {err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn w4_14_engram_write_failure_preserves_old_path_and_cursor() {
    let mut store = VaultStore::new_locked();
    store.initialize_with_passphrase("EngramW414Pass!").unwrap();
    let old_path = "/engram/Inbox/old.md".to_string();
    store
        .store_webdav_item(WebDavItem {
            path: old_path.clone(),
            content_type: "text/markdown; charset=utf-8".to_string(),
            etag: "\"e1\"".to_string(),
            modified_at: "2026-01-01".to_string(),
            data: b"old note".to_vec(),
            body_blob: None,
        })
        .unwrap();
    store.lock();
    let vault = Arc::new(RwLock::new(store));
    let state = Arc::new(RwLock::new(DaemonSyncState::default()));
    {
        let mut st = state.write().await;
        st.synced_engram_revisions
            .insert("10".to_string(), ("v1".to_string(), old_path.clone()));
        st.engram_path_to_source_id
            .insert(old_path.clone(), "10".to_string());
    }

    let res = persist_engram_note_atomically(
        &vault,
        &state,
        "10",
        "v2",
        "/engram/Inbox/renamed.md",
        Some(&old_path),
        WebDavItem {
            path: "/engram/Inbox/renamed.md".to_string(),
            content_type: "text/markdown; charset=utf-8".to_string(),
            etag: "\"e2\"".to_string(),
            modified_at: "2026-01-02".to_string(),
            data: b"new note".to_vec(),
            body_blob: None,
        },
    )
    .await;
    assert!(res.is_err(), "locked vault write must propagate Err");
    assert!(
        vault.read().await.webdav_items.contains_key(&old_path),
        "old_p must NOT be deleted when store_webdav_item fails"
    );
    let st = state.read().await;
    assert_eq!(
        st.synced_engram_revisions.get("10"),
        Some(&("v1".to_string(), old_path)),
        "sync revision cursor must NOT advance on write failure"
    );
}

#[test]
fn sec58_split_eksoma01_container_handles_u32_max_without_overflow() {
    for meta_len in [u32::MAX, u32::MAX - 12, u32::MAX - 24] {
        let mut buf = Vec::from(&b"EKSOMA01"[..]);
        buf.extend_from_slice(&meta_len.to_be_bytes());
        buf.extend_from_slice(b"{}extra-bytes-here");
        assert!(split_eksoma01_container(&buf).is_none());
    }
}

async fn spawn_mock_api_server(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://127.0.0.1:{}", addr.port())
}

#[tokio::test]
async fn r3_w1_08_engram_same_day_quantized_edit_updates_vault() {
    use axum::{Json, Router, extract::State, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mdk = [0x42u8; 32];
    let subkeys = crate::vault::FeatureSubkeys::from_mdk(&mdk);
    let sealed_v1 = engram_seal_note_envelope(
        &subkeys.engram_key,
        "EncNote",
        "secret v1",
        &["enc".to_string()],
    )
    .unwrap();
    let sealed_v2 = engram_seal_note_envelope(
        &subkeys.engram_key,
        "EncNote",
        "secret v2",
        &["enc".to_string()],
    )
    .unwrap();

    let step = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route(
            "/api/engram/projects",
            get(|| async { Json(serde_json::json!({ "projects": [] })) }),
        )
        .route(
            "/api/engram/sources",
            get({
                let sealed_v1 = sealed_v1.clone();
                let sealed_v2 = sealed_v2.clone();
                move |State(st): State<Arc<AtomicUsize>>| {
                    let v = st.load(Ordering::SeqCst);
                    let (plain_body, enc_env) = if v == 0 {
                        ("draft v1", sealed_v1.clone())
                    } else {
                        ("draft v2", sealed_v2.clone())
                    };
                    async move {
                        Json(serde_json::json!({
                            "sources": [
                                {
                                    "id": 42,
                                    "source_type": "markdown",
                                    "encrypted": false,
                                    "title": "Note",
                                    "content": plain_body,
                                    "tags": ["a"],
                                    "updated_at": "2026-01-01T00:00:00Z"
                                },
                                {
                                    "id": 43,
                                    "source_type": "markdown",
                                    "encrypted": true,
                                    "encrypted_content": enc_env,
                                    "updated_at": "2026-01-01T00:00:00Z"
                                }
                            ]
                        }))
                    }
                }
            }),
        )
        .with_state(step.clone());

    let base_url = spawn_mock_api_server(app).await;
    let api_client = ElektrineApiClient::new(&base_url);

    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("EngramMonarchPass!")
        .unwrap();
    let vault = Arc::new(RwLock::new(store));
    let state = Arc::new(RwLock::new(DaemonSyncState::default()));
    let empty = HashSet::new();

    let ctx_zk = InboundSyncContext {
        api_client: &api_client,
        vault: &vault,
        state: &state,
        token: "tok",
        username: "alice",
        subkeys: Some(&subkeys),
        user_id: Some(7),
        now_date: "2026-01-01",
    };
    let ctx_plain = InboundSyncContext {
        api_client: &api_client,
        vault: &vault,
        state: &state,
        token: "tok",
        username: "alice",
        subkeys: None,
        user_id: Some(7),
        now_date: "2026-01-01",
    };

    assert!(sync_engram_via_api(&ctx_zk, &empty).await);
    assert!(sync_engram_via_api(&ctx_plain, &empty).await);
    {
        let v = vault.read().await;
        assert!(v.webdav_items["/engram/Inbox/Note.md"].data.is_empty());
        assert!(v.webdav_items["/engram/Inbox/EncNote.md"].data.is_empty());
        let plain_md =
            String::from_utf8(v.unseal_webdav_payload("/engram/Inbox/Note.md").unwrap()).unwrap();
        let enc_md =
            String::from_utf8(v.unseal_webdav_payload("/engram/Inbox/EncNote.md").unwrap())
                .unwrap();
        assert!(plain_md.contains("draft v1"));
        assert!(enc_md.contains("secret v1"));
    }

    step.store(1, Ordering::SeqCst);
    assert!(sync_engram_via_api(&ctx_zk, &empty).await);
    assert!(sync_engram_via_api(&ctx_plain, &empty).await);
    {
        let v = vault.read().await;
        assert!(v.webdav_items["/engram/Inbox/Note.md"].data.is_empty());
        assert!(v.webdav_items["/engram/Inbox/EncNote.md"].data.is_empty());
        let plain_md =
            String::from_utf8(v.unseal_webdav_payload("/engram/Inbox/Note.md").unwrap()).unwrap();
        let enc_md =
            String::from_utf8(v.unseal_webdav_payload("/engram/Inbox/EncNote.md").unwrap())
                .unwrap();
        assert!(
            plain_md.contains("draft v2"),
            "expected same-day plaintext Engram edit to update vault, got: {plain_md}"
        );
        assert!(
            enc_md.contains("secret v2"),
            "expected same-day encrypted Engram edit to update vault, got: {enc_md}"
        );
    }
}

#[tokio::test]
async fn r3_w1_08_draft_email_same_day_quantized_edit_updates_vault() {
    use axum::{Json, Router, extract::State, http::Uri, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let step = Arc::new(AtomicUsize::new(0));
    let make_draft = |ver: usize| {
        let body = if ver == 0 {
            "draft body v1"
        } else {
            "draft body v2"
        };
        serde_json::json!({
            "id": "draft-1",
            "from": "alice@elektrine.test",
            "to": "bob@example.com",
            "subject": if ver == 0 { "Draft Subj v1" } else { "Draft Subj v2" },
            "text_body": body,
            "status": "draft",
            "read": true,
            "updated_at": "2026-01-01T00:00:00Z"
        })
    };

    let app = Router::new()
        .route(
            "/api/mailbox",
            get(|| async {
                Json(serde_json::json!({"keys": [], "primary_domain": "elektrine.test"}))
            }),
        )
        .route(
            "/api/auth/me",
            get(|| async {
                Json(serde_json::json!({"username": "alice", "primary_domain": "elektrine.test"}))
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async { Json(serde_json::json!({"version": 1})) }),
        )
        .route(
            "/api/email-folders",
            get(|| async { Json(serde_json::json!({"folders": [], "categories": []})) }),
        )
        .route(
            "/api/emails",
            get(move |State(st): State<Arc<AtomicUsize>>, uri: Uri| {
                let ver = st.load(Ordering::SeqCst);
                let folder = uri
                    .query()
                    .unwrap_or("")
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("folder="))
                    .unwrap_or("")
                    .to_string();
                let emails = if folder == "drafts" {
                    vec![make_draft(ver)]
                } else {
                    vec![]
                };
                async move {
                    Json(serde_json::json!({
                        "emails": emails,
                        "page": 1,
                        "limit": 100,
                        "total_count": emails.len(),
                        "total_pages": 1,
                        "has_next": false,
                        "has_prev": false,
                        "folder": folder
                    }))
                }
            }),
        )
        .route(
            "/api/emails/{id}",
            get({
                move |State(st): State<Arc<AtomicUsize>>| {
                    let ver = st.load(Ordering::SeqCst);
                    let draft = make_draft(ver);
                    async move { Json(serde_json::json!({ "email": draft })) }
                }
            }),
        )
        .with_state(step.clone());

    let base_url = spawn_mock_api_server(app).await;
    let dir = std::env::temp_dir().join(format!("elektrine-r3w108-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();

    let cfg = Config {
        server_url: base_url,
        tor_enabled: false,
        trusted_kt_pubkey_b64: None,
        trusted_kt_witnesses: Vec::new(),
        kt_witness_quorum: 0,
        vault_path: dir.clone(),
        ..Config::default()
    };
    let config = Arc::new(RwLock::new(cfg.clone()));

    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("DraftMonarchPass!")
        .unwrap();
    let vault = Arc::new(RwLock::new(store));

    let mut daemon_state = DaemonSyncState::new(&cfg);
    daemon_state.auth_token = Some("tok".to_string());
    daemon_state.authenticated_user = Some("alice".to_string());
    daemon_state.authenticated_user_id = Some(7);
    let state = Arc::new(RwLock::new(daemon_state));

    sync_daemon_once(&vault, &config, &state).await.unwrap();
    {
        let v = vault.read().await;
        let mail = v
            .get_mail("Drafts", "draft-1")
            .expect("initial draft synced");
        assert_eq!(mail.subject, "Draft Subj v1");
        assert!(mail.body_plaintext.is_empty());
        let (body_v1, _, _) = v.unseal_mail_content(&mail).unwrap();
        assert!(body_v1.contains("draft body v1"));
    }

    step.store(1, Ordering::SeqCst);
    sync_daemon_once(&vault, &config, &state).await.unwrap();
    {
        let v = vault.read().await;
        let mail = v
            .get_mail("Drafts", "draft-1")
            .expect("updated draft still in Drafts");
        assert_eq!(
            mail.subject, "Draft Subj v2",
            "expected draft subject update under quantized timestamp"
        );
        assert!(mail.body_plaintext.is_empty());
        let (body_v2, _, _) = v.unseal_mail_content(&mail).unwrap();
        assert!(
            body_v2.contains("draft body v2"),
            "expected draft body update under quantized timestamp, got: {body_v2}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn r3_w3_08_sovereign_zk_engram_rejects_plaintext_notes_and_unauthenticated_projects() {
    use axum::{Json, Router, routing::get};

    let mdk = [0x51u8; 32];
    let subkeys = crate::vault::FeatureSubkeys::from_mdk(&mdk);
    let sealed_note = engram_seal_note_envelope(
        &subkeys.engram_key,
        "SealedNote",
        "trusted secret body",
        &[],
    )
    .unwrap();

    let proj_aad = serde_json::json!({
        "field": "project",
        "purpose": "engram",
        "rid": "proj-1",
        "uid": 7,
        "v": 3
    });
    let proj_plain = serde_json::to_vec(&serde_json::json!({ "name": "RealProj" })).unwrap();
    let proj_env = crate::crypto::envelope::envelope_v3_encrypt(
        &subkeys.engram_key,
        &proj_plain,
        &proj_aad,
        Some(512),
    )
    .unwrap();

    let app = Router::new()
        .route(
            "/api/engram/projects",
            get({
                let proj_env = proj_env.clone();
                move || async move {
                    Json(serde_json::json!({
                        "projects": [
                            {
                                "id": 10,
                                "public_id": "proj-1",
                                "encrypted_envelope": proj_env
                            },
                            {
                                "id": 11,
                                "public_id": "proj-evil",
                                "name": "InjectedPlainProj"
                            }
                        ]
                    }))
                }
            }),
        )
        .route(
            "/api/engram/sources",
            get({
                let sealed_note = sealed_note.clone();
                move || async move {
                    Json(serde_json::json!({
                        "sources": [
                            {
                                "id": 100,
                                "source_type": "markdown",
                                "encrypted": false,
                                "title": "InjectedPlainNote",
                                "content": "server injected",
                                "project_id": 11,
                                "updated_at": "2026-01-01T00:00:00Z"
                            },
                            {
                                "id": 101,
                                "source_type": "markdown",
                                "encrypted": true,
                                "encrypted_content": sealed_note,
                                "project_id": 10,
                                "updated_at": "2026-01-01T00:00:00Z"
                            }
                        ]
                    }))
                }
            }),
        );

    let base_url = spawn_mock_api_server(app).await;
    let api_client = ElektrineApiClient::new(&base_url);
    let mut store = VaultStore::new_locked();
    store.initialize_with_passphrase("ZkEngramPass!").unwrap();
    let vault = Arc::new(RwLock::new(store));
    let state = Arc::new(RwLock::new(DaemonSyncState::default()));
    let empty = HashSet::new();

    let ctx = InboundSyncContext {
        api_client: &api_client,
        vault: &vault,
        state: &state,
        token: "tok",
        username: "alice",
        subkeys: Some(&subkeys),
        user_id: Some(7),
        now_date: "2026-01-01",
    };

    assert!(sync_engram_via_api(&ctx, &empty).await);
    let v = vault.read().await;
    assert!(
        !v.webdav_items.keys().any(|k| k.contains("InjectedPlain")),
        "Sovereign ZK mode must reject plaintext Engram notes and unauthenticated project names: {:?}",
        v.webdav_items.keys().collect::<Vec<_>>()
    );
    assert!(
        !v.webdav_collections
            .iter()
            .any(|c| c.contains("InjectedPlainProj")),
        "Sovereign ZK mode must not register unauthenticated project collections"
    );
    assert!(
        v.webdav_items
            .contains_key("/engram/RealProj/SealedNote.md")
    );
}

#[tokio::test]
async fn r3_w3_08_kt_witness_quorum_fails_closed_without_trusted_kt_pubkey() {
    let dir = std::env::temp_dir().join(format!("elektrine-r3w308-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = Config {
        server_url: "http://127.0.0.1:9".to_string(),
        tor_enabled: false,
        trusted_kt_pubkey_b64: None,
        kt_witness_quorum: 1,
        vault_path: dir.clone(),
        ..Config::default()
    };
    let config = Arc::new(RwLock::new(cfg.clone()));

    let mut store = VaultStore::new_locked();
    store.initialize_with_passphrase("KtQuorumPass!").unwrap();
    let vault = Arc::new(RwLock::new(store));

    let mut daemon_state = DaemonSyncState::new(&cfg);
    daemon_state.auth_token = Some("tok".to_string());
    daemon_state.authenticated_user = Some("alice".to_string());
    daemon_state.authenticated_user_id = Some(7);
    let state = Arc::new(RwLock::new(daemon_state));

    let err = sync_daemon_once(&vault, &config, &state)
        .await
        .expect_err("kt_witness_quorum > 0 without trusted_kt_pubkey_b64 must fail closed");
    assert!(
        err.contains("kt_witness_quorum_requires_trusted_kt_pubkey"),
        "unexpected error: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn high13_cross_context_aead_substitution_blocked_across_engram_soma_dav_mail() {
    use crate::crypto::envelope::{EnvelopeV3, envelope_v3_encrypt};
    use crate::sync::caldav::{decrypt_calendar_envelope, json_event_to_ical};
    use crate::sync::carddav::decrypt_contact_envelope;
    use crate::sync::engram::engram_seal_note_envelope_with_context;
    use crate::sync::loop_sync::try_decrypt_remote_mail_envelope;
    use crate::sync::outbound_mail::strip_bcc_headers_from_raw_rfc822;
    use crate::sync::soma::{
        decrypt_soma_meta_envelope, decrypt_soma_packed_bytes, seal_soma_meta_envelope,
    };

    let key = [0x5Au8; 32];

    let sealed_title = engram_seal_note_envelope_with_context(
        &key,
        "Secret Title",
        "",
        &[],
        Some(42),
        Some("101"),
        "title",
    )
    .unwrap();
    assert!(
        engram_open_note_envelope(&key, &sealed_title, Some(42), Some("101")).is_none(),
        "Engram title ciphertext must not decrypt as content"
    );
    let sealed_content = engram_seal_note_envelope_with_context(
        &key,
        "Note",
        "Body",
        &[],
        Some(42),
        Some("101"),
        "content",
    )
    .unwrap();
    assert!(engram_open_note_envelope(&key, &sealed_content, Some(42), Some("101")).is_some());
    assert!(
        engram_open_note_envelope(&key, &sealed_content, Some(42), Some("102")).is_none(),
        "Row-bound Engram note must not decrypt under a different source_id"
    );

    let folder_meta = seal_soma_meta_envelope(
        &key,
        &serde_json::json!({"filename": "PrivateFolder"}),
        Some(42),
        "folder",
    )
    .unwrap();
    assert!(decrypt_soma_meta_envelope(&key, &folder_meta, Some(42), "folder").is_some());
    assert!(
        decrypt_soma_meta_envelope(&key, &folder_meta, Some(42), "file").is_none(),
        "Soma folder metadata must never decrypt when file metadata is expected"
    );

    let file_meta = seal_soma_meta_envelope(
        &key,
        &serde_json::json!({"filename": "secret.pdf", "file_id": "fid-1"}),
        Some(42),
        "file",
    )
    .unwrap();
    // Verify seal_soma_meta_envelope binds canonical browser AAD with "v": 3.
    let file_env_v3: EnvelopeV3 = serde_json::from_value(file_meta.clone()).unwrap();
    let canonical_browser_aad = serde_json::json!({
        "kind": "file",
        "purpose": "elektrine-soma-meta",
        "uid": "42",
        "v": 3
    });
    assert!(
        crate::crypto::envelope::envelope_v3_decrypt(&key, &file_env_v3, &canonical_browser_aad)
            .is_ok(),
        "seal_soma_meta_envelope must bind canonical browser AAD including v: 3"
    );
    assert!(decrypt_soma_meta_envelope(&key, &file_meta, Some(42), "file").is_some());
    assert!(
        decrypt_soma_meta_envelope(&key, &file_meta, Some(42), "folder").is_none(),
        "Soma file metadata must never decrypt when folder metadata is expected"
    );

    {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        use aes_gcm::{Aes256Gcm, Nonce};
        let iv = [0x11u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let ct = cipher
            .encrypt(
                &Nonce::from(iv),
                Payload {
                    msg: b"unbound-file-payload",
                    aad: b"{\"purpose\":\"elektrine-soma-file\"}",
                },
            )
            .unwrap();
        let mut packed = iv.to_vec();
        packed.extend_from_slice(&ct);
        assert!(
            decrypt_soma_packed_bytes(&key, &packed, Some("fid-1")).is_none(),
            "Unbound file ciphertext must not decrypt when file_id is known"
        );
    }

    let unbound_cal_env = envelope_v3_encrypt(
        &key,
        b"BEGIN:VCALENDAR\r\nEND:VCALENDAR",
        &serde_json::json!({"purpose": "calendar-event", "uid": 42, "v": 3}),
        None,
    )
    .unwrap();
    assert!(
        decrypt_calendar_envelope(&key, &unbound_cal_env, 42, &["evt-1"]).is_none(),
        "Rid-less calendar envelope must not decrypt for a specific rid"
    );
    let unbound_card_env = envelope_v3_encrypt(
        &key,
        b"BEGIN:VCARD\r\nEND:VCARD",
        &serde_json::json!({"purpose": "contacts", "uid": 42, "v": 3}),
        None,
    )
    .unwrap();
    assert!(
        decrypt_contact_envelope(&key, &unbound_card_env, 42, &["cnt-1"]).is_none(),
        "Rid-less contact envelope must not decrypt for a specific rid"
    );

    let mut store = VaultStore::new_locked();
    store
        .unlock_with_mdk(
            [0x77u8; 32],
            crate::vault::CustodyMode::SovereignZeroKnowledge,
        )
        .unwrap();
    let subkeys = store.subkeys().unwrap().clone();
    let vault = Arc::new(RwLock::new(store));
    let mail_env: EnvelopeV3 = envelope_v3_encrypt(
        &subkeys.email_key,
        br#"{"subject":"Hi"}"#,
        &serde_json::json!({"purpose": "email-headers", "rid": "msg-1", "uid": 42, "v": 3}),
        None,
    )
    .unwrap();
    let mail_env_val = serde_json::to_value(&mail_env).unwrap();
    assert!(
        try_decrypt_remote_mail_envelope(
            &vault,
            Some(&subkeys),
            Some(42),
            "msg-1",
            &mail_env_val,
            "message"
        )
        .await
        .is_some()
    );
    assert!(
        try_decrypt_remote_mail_envelope(
            &vault,
            Some(&subkeys),
            None,
            "msg-1",
            &mail_env_val,
            "message"
        )
        .await
        .is_none(),
        "Missing user_id must not default to uid=1"
    );
    assert!(
        try_decrypt_remote_mail_envelope(
            &vault,
            Some(&subkeys),
            Some(42),
            "msg-1",
            &mail_env_val,
            "attachment"
        )
        .await
        .is_none(),
        "email-headers ciphertext must not decrypt as attachment"
    );
    assert!(
        try_decrypt_remote_mail_envelope(
            &vault,
            Some(&subkeys),
            Some(42),
            "msg-1",
            &mail_env_val,
            "preview"
        )
        .await
        .is_none(),
        "email-headers ciphertext must not decrypt as preview"
    );

    let raw_with_bcc = concat!(
        "From: alice@elektrine.com\r\n",
        "To: external@example.net\r\n",
        "Bcc: secret1@example.net,\r\n",
        " secret2@example.net\r\n",
        "Subject: Hello\r\n",
        "\r\n",
        "Body mentions Bcc: should remain intact.\r\n"
    );
    let scrubbed =
        String::from_utf8(strip_bcc_headers_from_raw_rfc822(raw_with_bcc.as_bytes())).unwrap();
    assert!(!scrubbed.contains("secret1@example.net"));
    assert!(!scrubbed.contains("secret2@example.net"));
    assert!(scrubbed.contains("From: alice@elektrine.com\r\n"));
    assert!(scrubbed.contains("Body mentions Bcc: should remain intact."));

    let evil_ical = json_event_to_ical(
        &serde_json::json!({
            "uid": "evt-99",
            "summary": "Standup",
            "attendees": [{
                "email": "bob@example.com",
                "partstat": "ACCEPTED\r\nSUMMARY:INJECTED",
                "role": "CHAIR;X-EVIL=1\r\nLOCATION:HACKED"
            }]
        }),
        "evt-99",
    );
    assert!(!evil_ical.contains("INJECTED"));
    assert!(!evil_ical.contains("HACKED"));
    assert!(!evil_ical.contains("X-EVIL"));
    assert!(evil_ical.contains("PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT"));
}

#[test]
fn med22_soma_chunked_download_clamps_huge_total_size_without_oom() {
    use crate::sync::soma::decrypt_soma_chunked_bytes;

    let key = [0x22u8; 32];
    let tiny_packed = [0u8; 64];
    assert!(
        decrypt_soma_chunked_bytes(&key, &tiny_packed, "fid-oom", 1, Some(usize::MAX / 2))
            .is_none()
    );
    assert!(
        decrypt_soma_chunked_bytes(&key, &tiny_packed, "fid-chunks", 1_000_000, Some(64)).is_none()
    );
}

#[tokio::test]
async fn continuity_manifest_pinned_on_sync_startup_and_fails_over_on_primary_outage() {
    use crate::crypto::continuity::{
        CONTINUITY_MANIFEST_VERSION, CONTINUITY_WELL_KNOWN_PATH, canonical_payload_from_value,
        load_pinned_continuity_state,
    };
    use axum::{Json, Router, routing::get};
    use ed25519_dalek::{Signer, SigningKey};

    let ed_sk = SigningKey::from_bytes(&[0x5au8; 32]);
    let ed_pk_b64 = BASE64_STANDARD.encode(ed_sk.verifying_key().to_bytes());

    let mut manifest = serde_json::json!({
        "version": CONTINUITY_MANIFEST_VERSION,
        "sequence": 7,
        "issued_at": "2025-01-01T00:00:00Z",
        "expires_at": "2099-01-01T00:00:00Z",
        "primary_domain": "localhost",
        "backup_domains": ["backup1.elektrine.org", "backup2.elektrine.net"],
        "onion_hosts": [],
        "i2p_hosts": [],
        "pinned_edge_ips": [],
        "dnssec_ds_pins": [],
        "mirrors": {},
        "signed_by": ed_pk_b64,
        "ed25519_sig": ""
    });
    let payload = canonical_payload_from_value(&manifest).expect("canonical payload");
    let sig = ed_sk.sign(&payload);
    manifest["ed25519_sig"] = serde_json::Value::String(BASE64_STANDARD.encode(sig.to_bytes()));

    let served_manifest = manifest.clone();
    let kt_sk = ed_sk.clone();
    let app = Router::new()
        .route(
            CONTINUITY_WELL_KNOWN_PATH,
            get(move || {
                let body = served_manifest.clone();
                async move { Json(body) }
            }),
        )
        .route(
            "/api/kt/checkpoint",
            get(move || {
                let sk = kt_sk.clone();
                async move {
                    let origin = crate::config::DEFAULT_KT_ORIGIN;
                    let body = format!("{origin}\n1\n{}\n", BASE64_STANDARD.encode([0x11u8; 32]));
                    let kid = crate::crypto::kt::c2sp_cosig_key_id(
                        origin,
                        &sk.verifying_key().to_bytes(),
                    );
                    let sig = sk.sign(body.as_bytes());
                    let mut blob = Vec::with_capacity(68);
                    blob.extend_from_slice(&kid);
                    blob.extend_from_slice(&sig.to_bytes());
                    format!("{body}\n\u{2014} {origin} {}\n", BASE64_STANDARD.encode(&blob))
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async { Json(serde_json::json!({ "latest_version": 1, "changes": [] })) }),
        )
        .route(
            "/api/emails/folders",
            get(|| async { Json(serde_json::json!({ "folders": [], "categories": [] })) }),
        )
        .route(
            "/api/emails",
            get(|| async { Json(serde_json::json!({ "emails": [], "has_next": false })) }),
        )
        .route(
            "/api/auth/me",
            get(|| async { Json(serde_json::json!({ "user": { "username": "alice" } })) }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let primary_url = format!("http://{addr}");
    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dir = std::env::temp_dir().join(format!(
        "elektrined-sync-continuity-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("ContinuitySyncTestPass!")
        .unwrap();
    let vault = Arc::new(RwLock::new(store));

    let cfg = Config {
        server_url: primary_url.clone(),
        vault_path: dir.clone(),
        trusted_kt_pubkey_b64: Some(ed_pk_b64.clone()),
        trusted_kt_witnesses: Vec::new(),
        kt_witness_quorum: 0,
        ..Config::default()
    };
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("test-session-token".to_string());
        st.authenticated_user = Some("alice".to_string());
    }
    let config = Arc::new(RwLock::new(cfg));

    // 1. Initial sync startup fetches and pins the continuity manifest into vault_path.
    sync_daemon_once(&vault, &config, &state)
        .await
        .expect("initial sync should succeed");
    let pinned = load_pinned_continuity_state(&dir)
        .expect("load pinned manifest")
        .expect("continuity manifest must be pinned on sync startup");
    assert_eq!(pinned.sequence, 7);
    assert_eq!(
        pinned.manifest.backup_domains,
        vec![
            "backup1.elektrine.org".to_string(),
            "backup2.elektrine.net".to_string()
        ]
    );

    // 2. Shut down the primary server to simulate a primary outage/seizure.
    server_task.abort();
    let _ = server_task.await;

    let dead_client = ElektrineApiClient::new(&primary_url).with_trust_state_dir(&dir);

    // 2a. When all failover candidates are unreachable (offline), server_url stays unchanged.
    let offline = try_continuity_failover_with_probe(&dead_client, &config, &state, |_, _| async {
        false
    })
    .await;
    assert!(offline.is_none());
    assert_eq!(config.read().await.server_url, primary_url);

    // 2b. When backup2 responds & verifies, failover switches config.server_url and clears cache.
    let mut probed = Vec::new();
    let switched = try_continuity_failover_with_probe(&dead_client, &config, &state, |ep, _| {
        probed.push(ep.url.clone());
        let ok = ep.url == "https://backup2.elektrine.net";
        async move { ok }
    })
    .await;
    assert_eq!(switched.as_deref(), Some("https://backup2.elektrine.net"));
    assert_eq!(
        probed,
        vec![
            "https://backup1.elektrine.org".to_string(),
            "https://backup2.elektrine.net".to_string()
        ]
    );
    assert_eq!(config.read().await.server_url, "https://backup2.elektrine.net");
    assert!(
        state
            .read()
            .await
            .last_sync_status
            .contains("https://backup2.elektrine.net")
    );

    let _ = std::fs::remove_dir_all(&dir);
}
