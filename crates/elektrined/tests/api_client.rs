use axum::{
    Json, Router,
    extract::Path,
    http::{HeaderMap, StatusCode, Uri, header},
    response::IntoResponse,
    routing::{get, post},
};
use ed25519_dalek::{Signer, SigningKey};
use elektrined::client::{ElektrineApiClient, SrpAuthOptions};
use elektrined::crypto::b64::*;
use elektrined::crypto::envelope::{canonical_aad, envelope_v3_encrypt};
use elektrined::crypto::kdf::{derive_account_key, derive_srp_secret, derive_vault_kek};
use elektrined::crypto::kt::{
    c2sp_key_id, rfc6962_leaf_hash, rfc6962_node_hash, rfc6962_root_from_leaf_hashes,
};
use elektrined::crypto::srp::{
    G, get_rfc_n, i2osp, srp_k, srp_m1, srp_m2, srp_u, srp_verifier, srp_x,
};
use elektrined::crypto::vault::WrappedDek;
use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::RwLock;

struct MockServerState {
    username: String,
    salt: [u8; 16],
    verifier: BigUint,
    b_secret: BigUint,
    challenge_id: String,
    session_token: String,
    kt_signing_key: SigningKey,
    origin: String,
    emails: Vec<serde_json::Value>,
    cal_events: HashMap<String, String>,
    card_contacts: HashMap<String, String>,
    soma_files: HashMap<String, Vec<u8>>,
}

#[tokio::test]
async fn upstream_api_client_lifecycle() {
    let username = "alex_desktop";
    let password = "SecretPassword2026!";
    let origin = "elektrine.com/kt/v1";

    let mut salt = [0u8; 16];
    elektrined::crypto::b64::fill_csprng(&mut salt);

    let n = get_rfc_n();
    let account_key = derive_account_key(password, &salt).unwrap();
    let srp_secret = derive_srp_secret(&account_key);
    let x = srp_x(username, &srp_secret, &salt);
    let verifier = srp_verifier(&x, &n);

    let mut b_bytes = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut b_bytes);
    let b_secret = BigUint::from_bytes_be(&b_bytes);

    let mut kt_seed = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut kt_seed);
    let kt_signing_key = SigningKey::from_bytes(&kt_seed);
    let kt_pub_b64 = BASE64_STANDARD.encode(kt_signing_key.verifying_key().to_bytes());

    let challenge_id = "mock-challenge-uuid-1234".to_string();
    let session_token = "elektrine_api_session_token_xyz987".to_string();

    let state = Arc::new(RwLock::new(MockServerState {
        username: username.to_string(),
        salt,
        verifier,
        b_secret,
        challenge_id,
        session_token: session_token.clone(),
        kt_signing_key,
        origin: origin.to_string(),
        emails: vec![json!({
            "id": "email-hash-1",
            "message_id": "<m1@elektrine.test>",
            "from": "alice@elektrine.test",
            "to": "alex@elektrine.test",
            "subject": "API Test Message",
            "status": "received"
        })],
        cal_events: HashMap::new(),
        card_contacts: HashMap::new(),
        soma_files: HashMap::new(),
    }));

    let app = Router::new()
        .route(
            "/api/auth/srp/challenge",
            post({
                let st = Arc::clone(&state);
                move |Json(payload): Json<serde_json::Value>| {
                    let st = Arc::clone(&st);
                    async move {
                        let lock = st.read().await;
                        if payload["username"].as_str() != Some(lock.username.as_str()) {
                            return (
                                StatusCode::NOT_FOUND,
                                Json(json!({"error": "user not found"})),
                            )
                                .into_response();
                        }
                        let k = srp_k(&get_rfc_n());
                        let gb = BigUint::from(G).modpow(&lock.b_secret, &get_rfc_n());
                        let b_pub = (&k * &lock.verifier + gb) % &get_rfc_n();
                        let b_hex: String = b_pub
                            .to_bytes_be()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();

                        (
                            StatusCode::OK,
                            Json(json!({
                                "challenge_id": lock.challenge_id,
                                "salt": BASE64_STANDARD.encode(lock.salt),
                                "B": b_hex,
                                "identity": lock.username,
                                "version": 3
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/auth/srp/verify",
            post({
                let st = Arc::clone(&state);
                move |Json(payload): Json<serde_json::Value>| {
                    let st = Arc::clone(&st);
                    async move {
                        let lock = st.read().await;
                        if payload["challenge_id"].as_str() != Some(lock.challenge_id.as_str()) {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": "invalid challenge"})),
                            )
                                .into_response();
                        }
                        let a_hex = payload["A"].as_str().unwrap_or("");
                        let a_bytes: Vec<u8> = (0..a_hex.len())
                            .step_by(2)
                            .filter_map(|i| u8::from_str_radix(&a_hex[i..i + 2], 16).ok())
                            .collect();
                        let a_pub = BigUint::from_bytes_be(&a_bytes);
                        let n_ref = get_rfc_n();
                        let k = srp_k(&n_ref);
                        let gb = BigUint::from(G).modpow(&lock.b_secret, &n_ref);
                        let b_pub = (&k * &lock.verifier + gb) % &n_ref;
                        let u = srp_u(&a_pub, &b_pub);
                        let vu = lock.verifier.modpow(&u, &n_ref);
                        let s_val = ((&a_pub * vu) % &n_ref).modpow(&lock.b_secret, &n_ref);
                        let k_digest = Sha256::digest(i2osp(&s_val, 512));
                        let mut k_sess = [0u8; 32];
                        k_sess.copy_from_slice(&k_digest);
                        let expected_m1 =
                            srp_m1(&lock.username, &lock.salt, &a_pub, &b_pub, &k_sess, &n_ref);
                        let m2_bytes = srp_m2(&a_pub, &expected_m1, &k_sess);
                        let m2_hex: String = m2_bytes.iter().map(|b| format!("{b:02x}")).collect();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "token": lock.session_token,
                                "token_type": "api",
                                "M2": m2_hex,
                                "user": { "username": lock.username }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/kt/checkpoint",
            get({
                let st = Arc::clone(&state);
                move || {
                    let st = Arc::clone(&st);
                    async move {
                        let lock = st.read().await;
                        let body = format!(
                            "{}\n150\n{}\n",
                            lock.origin,
                            BASE64_STANDARD.encode([1u8; 32])
                        );
                        let kid = c2sp_key_id(
                            &lock.origin,
                            &lock.kt_signing_key.verifying_key().to_bytes(),
                        );
                        let sig = lock.kt_signing_key.sign(body.as_bytes());
                        let mut sig_blob = Vec::new();
                        sig_blob.extend_from_slice(&kid);
                        sig_blob.extend_from_slice(&sig.to_bytes());
                        let note_text = format!(
                            "{body}\n\u{2014} {} {}\n",
                            lock.origin,
                            BASE64_STANDARD.encode(&sig_blob)
                        );
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                            note_text,
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails",
            get({
                let st = Arc::clone(&state);
                move |headers: HeaderMap, uri: Uri| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        let lock = st.read().await;
                        if !auth.ends_with(&lock.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let folder = if uri.query().unwrap_or("").contains("folder=feed") {
                            "feed"
                        } else {
                            "inbox"
                        };
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": lock.emails,
                                "page": 1,
                                "limit": 20,
                                "total_count": lock.emails.len(),
                                "total_pages": 1,
                                "has_next": false,
                                "has_prev": false,
                                "folder": folder
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails/send",
            post({
                let st = Arc::clone(&state);
                move |headers: HeaderMap, Json(payload): Json<serde_json::Value>| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&st.read().await.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({"status": "queued", "id": "sent-msg-uuid-1", "received": payload})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/jmap/",
            post({
                let st = Arc::clone(&state);
                move |headers: HeaderMap, Json(_payload): Json<serde_json::Value>| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&st.read().await.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "sessionState": "state-v1",
                                "methodResponses": [["Email/get", { "accountId": "acc-1", "list": [] }, "call-1"]]
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/calendars/{user}/{calendar_id}/{event_uid}",
            get({
                let st = Arc::clone(&state);
                move |headers: HeaderMap, Path((_user, _cal, uid)): Path<(String, String, String)>| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        let lock = st.read().await;
                        if !auth.ends_with(&lock.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        if let Some(event) = lock.cal_events.get(&uid) {
                            (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "text/calendar; charset=utf-8")],
                                event.clone(),
                            )
                                .into_response()
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                }
            })
            .put({
                let st = Arc::clone(&state);
                move |headers: HeaderMap,
                      Path((_user, _cal, uid)): Path<(String, String, String)>,
                      body: String| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        let mut lock = st.write().await;
                        if !auth.ends_with(&lock.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        lock.cal_events.insert(uid, body);
                        StatusCode::CREATED.into_response()
                    }
                }
            }),
        )
        .route(
            "/addressbooks/{user}/contacts/{contact_uid}",
            get({
                let st = Arc::clone(&state);
                move |headers: HeaderMap, Path((_user, uid)): Path<(String, String)>| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        let lock = st.read().await;
                        if !auth.ends_with(&lock.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        if let Some(c) = lock.card_contacts.get(&uid) {
                            (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "text/vcard; charset=utf-8")],
                                c.clone(),
                            )
                                .into_response()
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                }
            })
            .put({
                let st = Arc::clone(&state);
                move |headers: HeaderMap, Path((_user, uid)): Path<(String, String)>, body: String| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        let mut lock = st.write().await;
                        if !auth.ends_with(&lock.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        lock.card_contacts.insert(uid, body);
                        StatusCode::CREATED.into_response()
                    }
                }
            }),
        )
        .route(
            "/soma-dav/{user}/{*path}",
            get({
                let st = Arc::clone(&state);
                move |headers: HeaderMap, Path((_user, path)): Path<(String, String)>| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        let lock = st.read().await;
                        if !auth.ends_with(&lock.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        if let Some(data) = lock.soma_files.get(&path) {
                            (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/octet-stream")],
                                data.clone(),
                            )
                                .into_response()
                        } else {
                            StatusCode::NOT_FOUND.into_response()
                        }
                    }
                }
            })
            .put({
                let st = Arc::clone(&state);
                move |headers: HeaderMap,
                      Path((_user, path)): Path<(String, String)>,
                      body: axum::body::Bytes| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        let mut lock = st.write().await;
                        if !auth.ends_with(&lock.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        lock.soma_files.insert(path, body.to_vec());
                        StatusCode::CREATED.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get({
                let st = Arc::clone(&state);
                move |headers: HeaderMap, uri: Uri| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&st.read().await.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let since = uri.query().unwrap_or("since=0").to_string();
                        (
                            StatusCode::OK,
                            Json(json!({"changes": [], "latest_version": 100, "since": since})),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/vault/search-snapshot",
            get({
                let st = Arc::clone(&state);
                move |headers: HeaderMap| {
                    let st = Arc::clone(&st);
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|h| h.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&st.read().await.session_token) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({"snapshot_version": 42, "data": "base64-index"})),
                        )
                            .into_response()
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = ElektrineApiClient::new(&base_url);

    let mut mdk = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);

    let kek = derive_vault_kek(&account_key);
    let aad = json!({
        "purpose": "account-key",
        "salt": BASE64_STANDARD.encode(salt),
        "v": 3
    });
    let aad_bytes = canonical_aad(aad.as_object().unwrap());
    let enc = envelope_v3_encrypt(
        &kek,
        &mdk,
        &serde_json::from_slice::<serde_json::Value>(&aad_bytes).unwrap(),
        Some(512),
    )
    .unwrap();

    let wrapped_dek = WrappedDek {
        version: 3,
        algorithm: "AES-GCM".to_string(),
        kdf: "account-key".to_string(),
        salt: BASE64_STANDARD.encode(salt),
        opaque_version: None,
        iv: enc.iv,
        ciphertext: enc.ciphertext,
    };

    let (token, keys) = client
        .authenticate_and_unlock(username, password, &wrapped_dek, Some(&kt_pub_b64), origin)
        .await
        .unwrap();

    assert_eq!(token, session_token);
    assert_eq!(keys.mdk, mdk);
    assert_ne!(keys.email_key, keys.cal_key);
    assert_ne!(keys.cal_key, keys.soma_key);

    let email_list = client
        .fetch_remote_emails(&token, "inbox", Some(1), Some(10))
        .await
        .unwrap();
    assert_eq!(email_list.emails.len(), 1);
    assert_eq!(email_list.emails[0].subject, "API Test Message");

    let send_resp = client
        .send_remote_email(
            &token,
            &json!({"to": "bob@elektrine.test", "subject": "Hello"}),
        )
        .await
        .unwrap();
    assert_eq!(send_resp["status"], "queued");

    let jmap_resp = client
        .jmap_call(&token, &json!({"using": ["urn:ietf:params:jmap:core"]}))
        .await
        .unwrap();
    assert_eq!(jmap_resp["sessionState"], "state-v1");

    let ical = "BEGIN:VCALENDAR\r\nSUMMARY:Event\r\nEND:VCALENDAR";
    client
        .put_caldav_event(&token, username, "default", "evt-1", ical)
        .await
        .unwrap();
    assert_eq!(
        client
            .get_caldav_event(&token, username, "default", "evt-1")
            .await
            .unwrap(),
        ical
    );

    let vcard = "BEGIN:VCARD\r\nFN:Alice Smith\r\nEND:VCARD";
    client
        .put_carddav_contact(&token, username, "contact-1", vcard)
        .await
        .unwrap();
    assert_eq!(
        client
            .get_carddav_contact(&token, username, "contact-1")
            .await
            .unwrap(),
        vcard
    );

    let file_bytes = b"encrypted-soma-chunk-bytes";
    client
        .put_soma_file(&token, username, "docs/report.pdf", file_bytes)
        .await
        .unwrap();
    assert_eq!(
        client
            .get_soma_file(&token, username, "docs/report.pdf")
            .await
            .unwrap(),
        file_bytes
    );

    let changes = client.get_sync_changes(&token, 10).await.unwrap();
    assert_eq!(changes["latest_version"], 100);

    let snapshot = client.get_vault_search_snapshot(&token).await.unwrap();
    assert_eq!(snapshot["snapshot_version"], 42);
}

#[tokio::test]
async fn api_client_enforces_kt_witness_quorum_over_http() {
    use elektrined::config::TrustedWitnessConfig;
    use elektrined::crypto::kt::{c2sp_cosig_key_id, cosignature_v1_signed_message};
    use std::time::{SystemTime, UNIX_EPOCH};

    let origin = "elektrine.com/kt/v1";
    let log_sk = SigningKey::from_bytes(&[0x31u8; 32]);
    let log_pub_b64 = BASE64_STANDARD.encode(log_sk.verifying_key().to_bytes());

    let w1_sk = SigningKey::from_bytes(&[0x41u8; 32]);
    let w1_pk = w1_sk.verifying_key().to_bytes();
    let w1_pub_b64 = BASE64_STANDARD.encode(w1_pk);

    let w2_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let w2_pk = w2_sk.verifying_key().to_bytes();
    let w2_pub_b64 = BASE64_STANDARD.encode(w2_pk);

    let app = Router::new().route(
        "/api/kt/checkpoint",
        get(move || {
            let log_sk = log_sk.clone();
            let w1_sk = w1_sk.clone();
            async move {
                let body = format!("{origin}\n512\n{}\n", BASE64_STANDARD.encode([0x55u8; 32]));
                let log_kid = c2sp_cosig_key_id(origin, &log_sk.verifying_key().to_bytes());
                let log_sig = log_sk.sign(body.as_bytes());
                let mut log_blob = Vec::with_capacity(68);
                log_blob.extend_from_slice(&log_kid);
                log_blob.extend_from_slice(&log_sig.to_bytes());

                let now_ts = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                let w1_kid = c2sp_cosig_key_id("witness.one", &w1_sk.verifying_key().to_bytes());
                let w1_sig = w1_sk.sign(&cosignature_v1_signed_message(&body, now_ts));
                let mut w1_blob = Vec::with_capacity(76);
                w1_blob.extend_from_slice(&w1_kid);
                w1_blob.extend_from_slice(&now_ts.to_be_bytes());
                w1_blob.extend_from_slice(&w1_sig.to_bytes());

                let note = format!(
                    "{body}\n\u{2014} {origin} {}\n\u{2014} witness.one {}\n",
                    BASE64_STANDARD.encode(&log_blob),
                    BASE64_STANDARD.encode(&w1_blob),
                );
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                    note,
                )
                    .into_response()
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let witness_cfgs = vec![
        TrustedWitnessConfig {
            name: "witness.one".to_string(),
            pubkey_b64: w1_pub_b64,
        },
        TrustedWitnessConfig {
            name: "witness.two".to_string(),
            pubkey_b64: w2_pub_b64,
        },
    ];

    let client_q1 = ElektrineApiClient::new(&base_url)
        .with_kt_witness_configs(&witness_cfgs, 1)
        .unwrap();
    let cp = client_q1
        .fetch_and_verify_kt_checkpoint(origin, &log_pub_b64)
        .await
        .unwrap();
    assert_eq!(cp.tree_size, 512);
    assert_eq!(cp.verified_witnesses, vec!["witness.one".to_string()]);

    let client_q2 = ElektrineApiClient::new(&base_url)
        .with_kt_witness_configs(&witness_cfgs, 2)
        .unwrap();
    let err = client_q2
        .fetch_and_verify_kt_checkpoint(origin, &log_pub_b64)
        .await
        .unwrap_err();
    assert!(
        err.contains("insufficient_witness_quorum"),
        "expected quorum error, got: {err}"
    );
}

#[tokio::test]
async fn srp_mandatory_m2_legacy_opt_in_downgrade_block_and_kt_consistency() {
    let username = "legacy_user";
    let password = "LegacyPassword2026!";
    let origin = "elektrine.com/kt/v1";

    let salt = [0x22u8; 16];
    let n = get_rfc_n();
    let account_key = derive_account_key(password, &salt).unwrap();
    let srp_secret = derive_srp_secret(&account_key);
    let x = srp_x(username, &srp_secret, &salt);
    let verifier = srp_verifier(&x, &n);
    let b_secret = BigUint::from_bytes_be(&[0x33u8; 32]);

    let kt_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let kt_pub_b64 = BASE64_STANDARD.encode(kt_sk.verifying_key().to_bytes());

    let l0 = b"leaf-0".to_vec();
    let l1 = b"leaf-1".to_vec();
    let l2 = b"leaf-2".to_vec();
    let h0 = rfc6962_leaf_hash(&l0);
    let h1 = rfc6962_leaf_hash(&l1);
    let h2 = rfc6962_leaf_hash(&l2);
    let root_2_bytes = rfc6962_root_from_leaf_hashes(&[h0, h1]);
    let root_3_bytes = rfc6962_root_from_leaf_hashes(&[h0, h1, h2]);
    let root_2_b64 = BASE64_STANDARD.encode(root_2_bytes);
    let root_3_b64 = BASE64_STANDARD.encode(root_3_bytes);
    let valid_proof_2_to_3 = vec![BASE64_STANDARD.encode(h2)];
    let _ = rfc6962_node_hash(&root_2_bytes, &h2);

    #[derive(Clone)]
    struct Cfg {
        srp_version: u8,
        include_m2: bool,
        tree_size: u64,
        root_b64: String,
        proof: Vec<String>,
    }

    let dyn_cfg = Arc::new(RwLock::new(Cfg {
        srp_version: 2,
        include_m2: false,
        tree_size: 2,
        root_b64: root_2_b64.clone(),
        proof: valid_proof_2_to_3.clone(),
    }));

    let app = Router::new()
        .route(
            "/api/auth/srp/challenge",
            post({
                let dyn_cfg = dyn_cfg.clone();
                let v_clone = verifier.clone();
                let b_sec = b_secret.clone();
                move |Json(_payload): Json<serde_json::Value>| {
                    let dyn_cfg = dyn_cfg.clone();
                    let v_clone = v_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
                        let ver = dyn_cfg.read().await.srp_version;
                        let n_ref = get_rfc_n();
                        let k = srp_k(&n_ref);
                        let gb = BigUint::from(G).modpow(&b_sec, &n_ref);
                        let b_pub = (&k * &v_clone + gb) % &n_ref;
                        let b_hex: String = b_pub
                            .to_bytes_be()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "challenge_id": "cid-dyn",
                                "salt": BASE64_STANDARD.encode(salt),
                                "B": b_hex,
                                "identity": username,
                                "version": ver,
                                "group": "rfc5054-4096"
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/auth/srp/verify",
            post({
                let dyn_cfg = dyn_cfg.clone();
                let v_clone = verifier.clone();
                let b_sec = b_secret.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let dyn_cfg = dyn_cfg.clone();
                    let v_clone = v_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
                        let inc_m2 = dyn_cfg.read().await.include_m2;
                        let a_hex = payload["A"].as_str().unwrap_or("");
                        let a_bytes: Vec<u8> = (0..a_hex.len())
                            .step_by(2)
                            .filter_map(|i| u8::from_str_radix(&a_hex[i..i + 2], 16).ok())
                            .collect();
                        let a_pub = BigUint::from_bytes_be(&a_bytes);
                        let n_ref = get_rfc_n();
                        let k = srp_k(&n_ref);
                        let gb = BigUint::from(G).modpow(&b_sec, &n_ref);
                        let b_pub = (&k * &v_clone + gb) % &n_ref;
                        let u = srp_u(&a_pub, &b_pub);
                        let vu = v_clone.modpow(&u, &n_ref);
                        let s_val = ((&a_pub * vu) % &n_ref).modpow(&b_sec, &n_ref);
                        let k_digest = Sha256::digest(i2osp(&s_val, 512));
                        let mut k_sess = [0u8; 32];
                        k_sess.copy_from_slice(&k_digest);
                        let expected_m1 = srp_m1(username, &salt, &a_pub, &b_pub, &k_sess, &n_ref);
                        let m2_bytes = srp_m2(&a_pub, &expected_m1, &k_sess);
                        let m2_hex: String = m2_bytes.iter().map(|b| format!("{b:02x}")).collect();
                        let mut resp = json!({
                            "token": "tok-dyn",
                            "user": { "id": 9, "username": username }
                        });
                        if inc_m2 {
                            resp["M2"] = json!(m2_hex);
                        }
                        (StatusCode::OK, Json(resp)).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/kt/checkpoint",
            get({
                let dyn_cfg = dyn_cfg.clone();
                let kt_sk = kt_sk.clone();
                move || {
                    let dyn_cfg = dyn_cfg.clone();
                    let kt_sk = kt_sk.clone();
                    async move {
                        let g = dyn_cfg.read().await.clone();
                        let body = format!("{origin}\n{}\n{}\n", g.tree_size, g.root_b64);
                        let kid = c2sp_key_id(origin, &kt_sk.verifying_key().to_bytes());
                        let sig = kt_sk.sign(body.as_bytes());
                        let mut sig_blob = Vec::with_capacity(68);
                        sig_blob.extend_from_slice(&kid);
                        sig_blob.extend_from_slice(&sig.to_bytes());
                        let note = format!(
                            "{body}\n\u{2014} {origin} {}\n",
                            BASE64_STANDARD.encode(&sig_blob)
                        );
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                            note,
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/kt/consistency",
            get({
                let dyn_cfg = dyn_cfg.clone();
                move || {
                    let dyn_cfg = dyn_cfg.clone();
                    async move {
                        let p = dyn_cfg.read().await.proof.clone();
                        (StatusCode::OK, Json(json!({ "proof": p }))).into_response()
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = ElektrineApiClient::new(&base_url);

    let err_no_opt = client
        .authenticate_srp(username, password, Some(&kt_pub_b64), origin)
        .await
        .unwrap_err();
    assert!(
        err_no_opt.contains("srp_legacy_version_requires_opt_in"),
        "got: {err_no_opt}"
    );

    let err_no_m2 = client
        .authenticate_srp_with_options(
            username,
            password,
            SrpAuthOptions {
                expected_kt_origin: origin,
                trusted_kt_pubkey_b64: Some(&kt_pub_b64),
                allow_legacy_srp_upgrade: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        err_no_m2.contains("srp_missing_server_m2_proof"),
        "got: {err_no_m2}"
    );

    dyn_cfg.write().await.include_m2 = true;
    let ok_v2 = client
        .authenticate_srp_with_options(
            username,
            password,
            SrpAuthOptions {
                expected_kt_origin: origin,
                trusted_kt_pubkey_b64: Some(&kt_pub_b64),
                allow_legacy_srp_upgrade: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok_v2.srp_version, 2);
    assert_eq!(ok_v2.kt_tree_size, Some(2));

    let err_downgrade = client
        .authenticate_srp_with_options(
            username,
            password,
            SrpAuthOptions {
                expected_kt_origin: origin,
                trusted_kt_pubkey_b64: Some(&kt_pub_b64),
                min_srp_version: 3,
                allow_legacy_srp_upgrade: true,
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        err_downgrade.contains("srp_version_downgrade_blocked"),
        "got: {err_downgrade}"
    );

    {
        let mut g = dyn_cfg.write().await;
        g.srp_version = 3;
        g.tree_size = 1;
    }
    let err_rollback = client
        .authenticate_srp_with_options(
            username,
            password,
            SrpAuthOptions {
                expected_kt_origin: origin,
                trusted_kt_pubkey_b64: Some(&kt_pub_b64),
                prev_kt_checkpoint: Some((2, &root_2_b64)),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(err_rollback.contains("kt_checkpoint_rollback_detected"));

    {
        let mut g = dyn_cfg.write().await;
        g.tree_size = 3;
        g.root_b64 = root_3_b64.clone();
        g.proof = valid_proof_2_to_3;
    }
    let ok_kt_advance = client
        .authenticate_srp_with_options(
            username,
            password,
            SrpAuthOptions {
                expected_kt_origin: origin,
                trusted_kt_pubkey_b64: Some(&kt_pub_b64),
                prev_kt_checkpoint: Some((2, &root_2_b64)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ok_kt_advance.kt_tree_size, Some(3));
    assert_eq!(
        ok_kt_advance.kt_root_hash.as_deref(),
        Some(root_3_b64.as_str())
    );

    dyn_cfg.write().await.proof = vec![BASE64_STANDARD.encode([0xFFu8; 32])];
    let err_bad_proof = client
        .authenticate_srp_with_options(
            username,
            password,
            SrpAuthOptions {
                expected_kt_origin: origin,
                trusted_kt_pubkey_b64: Some(&kt_pub_b64),
                prev_kt_checkpoint: Some((2, &root_2_b64)),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(err_bad_proof.contains("kt_consistency_proof_invalid"));
}

#[tokio::test]
async fn eld06_and_eld07_recipient_kt_inclusion_proof_and_srp_kdf_bounds_over_http() {
    use elektrined::crypto::kt::{
        KT_KIND_PQKEM, build_kt_leaf, compute_pqkem_kt_fingerprint,
        rfc6962_audit_path_from_leaf_hashes, rfc6962_leaf_hash, rfc6962_root_from_leaf_hashes,
    };

    let origin = "elektrine.com/kt/v1";
    let kt_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    let kt_pub_b64 = BASE64_STANDARD.encode(kt_sk.verifying_key().to_bytes());

    let genuine_pq = json!({
        "format": "elektrine-pqkem-pubkey-v1",
        "epoch": 1,
        "x25519_pub": BASE64_STANDARD.encode([0x41u8; 32]),
        "mlkem_ek": BASE64_STANDARD.encode([0x42u8; 1184]),
    })
    .to_string();
    let swapped_pq = json!({
        "format": "elektrine-pqkem-pubkey-v1",
        "epoch": 1,
        "x25519_pub": BASE64_STANDARD.encode([0x99u8; 32]),
        "mlkem_ek": BASE64_STANDARD.encode([0x42u8; 1184]),
    })
    .to_string();

    let (genuine_fp, _fp_str) = compute_pqkem_kt_fingerprint(&[0x41u8; 32], &[0x42u8; 1184]);
    let other_fp = [0xAAu8; 32];
    let leaf0 = build_kt_leaf(
        "other@elektrine.com",
        KT_KIND_PQKEM,
        &other_fp,
        1_763_200_000_000,
    );
    let leaf1 = build_kt_leaf(
        "bob@elektrine.com",
        KT_KIND_PQKEM,
        &genuine_fp,
        1_763_200_001_000,
    );
    let leaf2 = build_kt_leaf(
        "carol@elektrine.com",
        KT_KIND_PQKEM,
        &[0xBBu8; 32],
        1_763_200_002_000,
    );
    let leaf_hashes = vec![
        rfc6962_leaf_hash(&leaf0),
        rfc6962_leaf_hash(&leaf1),
        rfc6962_leaf_hash(&leaf2),
    ];
    let root_3 = rfc6962_root_from_leaf_hashes(&leaf_hashes);
    let root_3_b64 = BASE64_STANDARD.encode(root_3);
    let valid_path_b64: Vec<String> = rfc6962_audit_path_from_leaf_hashes(&leaf_hashes, 1)
        .into_iter()
        .map(|h| BASE64_STANDARD.encode(h))
        .collect();
    let leaf1_b64 = BASE64_STANDARD.encode(&leaf1);

    #[derive(Clone)]
    struct MockKtMode {
        served_pq: String,
        served_path: Vec<String>,
        srp_kdf_m: u32,
    }
    let mode = Arc::new(RwLock::new(MockKtMode {
        served_pq: genuine_pq.clone(),
        served_path: valid_path_b64.clone(),
        srp_kdf_m: 1_024,
    }));

    let app = Router::new()
        .route(
            "/api/emails/recipient-keys",
            post({
                let m = mode.clone();
                move |Json(_body): Json<serde_json::Value>| {
                    let m = m.clone();
                    async move {
                        let pq = m.read().await.served_pq.clone();
                        Json(json!({
                            "keys": {
                                "bob@elektrine.com": {
                                    "pqkem_public_key": pq
                                }
                            }
                        }))
                    }
                }
            }),
        )
        .route(
            "/api/kt/proof",
            get({
                let m = mode.clone();
                let lf = leaf1_b64.clone();
                move || {
                    let m = m.clone();
                    let lf = lf.clone();
                    async move {
                        let path = m.read().await.served_path.clone();
                        Json(json!({
                            "leaf": lf,
                            "position": 1,
                            "size": 3,
                            "path": path
                        }))
                    }
                }
            }),
        )
        .route(
            "/api/auth/srp/challenge",
            post({
                let m = mode.clone();
                move |Json(_body): Json<serde_json::Value>| {
                    let m = m.clone();
                    async move {
                        let kdf_m = m.read().await.srp_kdf_m;
                        Json(json!({
                            "challenge_id": "cid-kdf",
                            "salt": BASE64_STANDARD.encode([0x31u8; 16]),
                            "B": "02",
                            "identity": "alice",
                            "version": 3,
                            "group": "rfc5054-4096",
                            "kdf": {
                                "algorithm": "argon2id",
                                "m": kdf_m,
                                "t": 3,
                                "p": 1
                            }
                        }))
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = ElektrineApiClient::new(&base_url).with_kt_trust(
        Some(kt_pub_b64),
        origin.to_string(),
        Some((3, root_3_b64)),
    );

    let res_ok = client
        .lookup_recipient_public_keys("tok", &["bob@elektrine.com".to_string()])
        .await
        .unwrap();
    assert!(res_ok["keys"]["bob@elektrine.com"].is_object());

    mode.write().await.served_pq = swapped_pq;
    let err_swap = client
        .lookup_recipient_public_keys("tok", &["bob@elektrine.com".to_string()])
        .await
        .unwrap_err();
    assert!(
        err_swap.contains("kt_recipient_key_verification_failed"),
        "expected swapped recipient key rejection, got: {err_swap}"
    );

    {
        let mut g = mode.write().await;
        g.served_pq = genuine_pq;
        g.served_path = vec![
            BASE64_STANDARD.encode([0xEEu8; 32]),
            valid_path_b64[1].clone(),
        ];
    }
    let err_path = client
        .lookup_recipient_public_keys("tok", &["bob@elektrine.com".to_string()])
        .await
        .unwrap_err();
    assert!(
        err_path.contains("kt_recipient_key_verification_failed"),
        "expected tampered Merkle path rejection, got: {err_path}"
    );

    let err_floor = client
        .authenticate_srp("alice", "Passphrase2026!", None, origin)
        .await
        .unwrap_err();
    assert!(err_floor.contains("kdf_error:"), "got: {err_floor}");

    mode.write().await.srp_kdf_m = 1_048_576;
    let err_ceil = client
        .authenticate_srp("alice", "Passphrase2026!", None, origin)
        .await
        .unwrap_err();
    assert!(err_ceil.contains("kdf_error:"), "got: {err_ceil}");
}

#[tokio::test]
async fn fetch_remote_emails_retries_without_inline_payloads_on_oversized_response() {
    use elektrined::client::MAX_API_JSON_BODY_BYTES;

    let seen_include_payload = Arc::new(RwLock::new(Vec::<bool>::new()));
    let seen_clone = Arc::clone(&seen_include_payload);

    let app = Router::new()
        .route(
            "/api/emails",
            get(move |uri: Uri| {
                let seen_clone = Arc::clone(&seen_clone);
                async move {
                    let include_payload = uri
                        .query()
                        .unwrap_or("")
                        .split('&')
                        .any(|pair| pair == "include_payload=1");
                    seen_clone.write().await.push(include_payload);

                    if include_payload {
                        let oversized = vec![b'x'; MAX_API_JSON_BODY_BYTES + 1024];
                        (StatusCode::OK, oversized).into_response()
                    } else {
                        Json(json!({
                            "emails": [{
                                "id": "msg-large-1",
                                "subject": "Encrypted message",
                                "from": "Encrypted sender",
                                "to": "Encrypted recipients",
                                "client_encrypted_preview": {"v": 4, "ct": "preview"}
                            }],
                            "folder": "inbox",
                            "page": 1,
                            "limit": 100,
                            "total_pages": 1,
                            "total_count": 1,
                            "has_next": false,
                            "has_prev": false
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails/{id}",
            get(|Path(id): Path<String>| async move {
                let padding = "p".repeat(MAX_API_JSON_BODY_BYTES + 2048);
                Json(json!({
                    "email": {
                        "id": id,
                        "subject": "Encrypted message",
                        "client_encrypted_payload": {"v": 4, "ct": padding}
                    }
                }))
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = ElektrineApiClient::new(&base_url);
    let list = client
        .fetch_remote_emails("tok", "inbox", Some(1), Some(100))
        .await
        .unwrap();

    assert_eq!(list.emails.len(), 1);
    assert_eq!(list.emails[0].id, "msg-large-1");
    assert_eq!(*seen_include_payload.read().await, vec![true, false]);

    let detail = client.get_remote_email("tok", "msg-large-1").await.unwrap();
    assert_eq!(detail["email"]["id"], "msg-large-1");
}

#[tokio::test]
async fn monarch_blind_login_never_sends_plaintext_username_and_refuses_srp_downgrade() {
    use elektrine_core::{
        MLKEM768_EK_LEN, R255_ELEMENT_LEN, RistrettoOracleNodeKey, XWING_PUBLIC_KEY_LEN,
        r255_hash_to_point,
    };

    let oracle = Arc::new(RistrettoOracleNodeKey::from_secret_seed(
        b"elektrined-blind-login-test-seed",
        1,
    ));
    let expected_point = r255_hash_to_point("username", b"secretmonarch")
        .compress()
        .to_bytes();
    let expected_token_b64 = BASE64_STANDARD.encode(oracle.evaluate(&expected_point).unwrap());
    // Valid ML-KEM-768 EK (all 12-bit coeffs < 3329) + Curve25519 basepoint X25519 pubkey.
    let mut xwing_pk = [0u8; XWING_PUBLIC_KEY_LEN];
    xwing_pk[..MLKEM768_EK_LEN].fill(0x01);
    xwing_pk[MLKEM768_EK_LEN] = 0x09;
    let xwing_pk_b64 = BASE64_STANDARD.encode(xwing_pk);

    let password = "MonarchBlindPassword2026!";
    let mut salt = [0u8; 16];
    elektrined::crypto::b64::fill_csprng(&mut salt);

    let captured_bodies = Arc::new(RwLock::new(Vec::<String>::new()));
    let srp_verify_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let captured_for_blind = Arc::clone(&captured_bodies);
    let captured_for_challenge = Arc::clone(&captured_bodies);
    let srp_verify_hits_srv = Arc::clone(&srp_verify_hits);
    let oracle_for_blind = Arc::clone(&oracle);
    let expected_tok_for_challenge = expected_token_b64.clone();

    let app = Router::new()
        .route(
            "/api/auth/opaque/params",
            get(move || {
                let pk_b64 = xwing_pk_b64.clone();
                async move {
                    Json(json!({
                        "version": 2,
                        "pq_ake": "xwing",
                        "require_pq": true,
                        "server_xwing_pk": pk_b64,
                        "monarch_email_domain": "murderkube.com",
                        "blind_login": true
                    }))
                }
            }),
        )
        .route(
            "/api/auth/monarch/blind",
            post(move |Json(payload): Json<serde_json::Value>| {
                let captured = Arc::clone(&captured_for_blind);
                let oracle = Arc::clone(&oracle_for_blind);
                async move {
                    captured.write().await.push(payload.to_string());
                    let b_b64 = payload["blinded_point"].as_str().unwrap();
                    let b_bytes: [u8; R255_ELEMENT_LEN] = BASE64_STANDARD
                        .decode(b_b64)
                        .unwrap()
                        .try_into()
                        .unwrap();
                    let eval = oracle.evaluate(&b_bytes).unwrap();
                    Json(json!({
                        "evaluated_point": BASE64_STANDARD.encode(eval)
                    }))
                }
            }),
        )
        .route(
            "/api/auth/opaque/challenge",
            post(move |Json(payload): Json<serde_json::Value>| {
                let captured = Arc::clone(&captured_for_challenge);
                let expected_tok = expected_tok_for_challenge.clone();
                async move {
                    captured.write().await.push(payload.to_string());
                    assert!(
                        payload.get("username").is_none(),
                        "blind challenge must not include plaintext username"
                    );
                    assert_eq!(
                        payload["identity_token"].as_str(),
                        Some(expected_tok.as_str()),
                        "unblinded identity_token must match oracle evaluation of canonical username"
                    );
                    assert!(payload["ke1"].as_str().is_some_and(|s| !s.is_empty()));
                    assert!(payload["pq_ct"].as_str().is_some_and(|s| !s.is_empty()));

                    // Malicious/downgraded server attempts to fall back to classical SRP-6a.
                    Json(json!({
                        "mode": "srp",
                        "challenge_id": "blind-chall-1",
                        "salt": BASE64_STANDARD.encode(salt),
                        "B": "01",
                        "identity": "monarch",
                        "version": 3
                    }))
                }
            }),
        )
        .route(
            "/api/auth/srp/verify",
            post(move || {
                let hits = Arc::clone(&srp_verify_hits_srv);
                async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    StatusCode::INTERNAL_SERVER_ERROR
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = ElektrineApiClient::new(&base_url);
    let err = client
        .authenticate_srp(
            "SecretMonarch@MurderKube.com",
            password,
            None,
            "elektrine.com/kt/v1",
        )
        .await
        .unwrap_err();
    assert!(
        err.contains("opaque_downgrade_blocked"),
        "blind Monarch login must refuse SRP fallback, got: {err}"
    );
    assert_eq!(
        srp_verify_hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "client must never invoke /api/auth/srp/verify after opaque downgrade refusal"
    );

    let bodies = captured_bodies.read().await;
    assert_eq!(bodies.len(), 2, "expected blind + challenge calls only");
    for body in bodies.iter() {
        assert!(
            !body.to_ascii_lowercase().contains("secretmonarch"),
            "plaintext Monarch username leaked over HTTP: {body}"
        );
    }
}

#[tokio::test]
async fn med09_enforces_pinned_pq_opaque_for_require_opaque_opaque_export_dek_and_persisted_pin() {
    use elektrine_core::{MLKEM768_EK_LEN, XWING_PUBLIC_KEY_LEN};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut xwing_pk = [0u8; XWING_PUBLIC_KEY_LEN];
    xwing_pk[..MLKEM768_EK_LEN].fill(0x01);
    xwing_pk[MLKEM768_EK_LEN] = 0x09;
    let xwing_pk_b64 = BASE64_STANDARD.encode(xwing_pk);

    let mode = Arc::new(RwLock::new("srp".to_string()));
    let srp_verify_hits = Arc::new(AtomicUsize::new(0));

    let app = Router::new()
        .route(
            "/api/auth/opaque/params",
            get({
                let pk_b64 = xwing_pk_b64.clone();
                move || {
                    let pk_b64 = pk_b64.clone();
                    async move {
                        Json(json!({
                            "version": 2,
                            "pq_ake": "xwing",
                            "server_xwing_pk": pk_b64
                        }))
                    }
                }
            }),
        )
        .route(
            "/api/auth/srp/challenge",
            post({
                let mode = Arc::clone(&mode);
                move || {
                    let mode = Arc::clone(&mode);
                    async move {
                        let m = mode.read().await.clone();
                        if m == "opaque_classical_downgrade" {
                            Json(json!({
                                "mode": "opaque",
                                "pq_ake": false,
                                "challenge_id": "ch-pq-down",
                                "ke2": BASE64_STANDARD.encode([0u8; 32])
                            }))
                        } else {
                            Json(json!({
                                "mode": "srp",
                                "challenge_id": "ch-srp-1",
                                "salt": BASE64_STANDARD.encode([0x11u8; 16]),
                                "B": "01",
                                "identity": "alice",
                                "version": 3
                            }))
                        }
                    }
                }
            }),
        )
        .route(
            "/api/auth/srp/verify",
            post({
                let hits = Arc::clone(&srp_verify_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::INTERNAL_SERVER_ERROR
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let tmp_dir = std::env::temp_dir().join(format!("elektrined-med09-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Explicit require_opaque = true fails closed on SRP challenge.
    let client_no_pin = ElektrineApiClient::new(&base_url).with_trust_state_dir(&tmp_dir);
    let err_explicit = client_no_pin
        .authenticate_srp_with_options(
            "alice",
            "Password123!",
            SrpAuthOptions {
                require_opaque: true,
                expected_kt_origin: "elektrine.com/kt/v1",
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        err_explicit.contains("opaque_downgrade_blocked"),
        "got: {err_explicit}"
    );

    // 2. Now that server_xwing_pk pin has been persisted in tmp_dir, EVEN require_opaque = false
    //    must fail closed on SRP challenge!
    let err_pinned = client_no_pin
        .authenticate_srp_with_options(
            "alice",
            "Password123!",
            SrpAuthOptions {
                require_opaque: false,
                expected_kt_origin: "elektrine.com/kt/v1",
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        err_pinned.contains("opaque_downgrade_blocked"),
        "persisted server_xwing_pk pin must enforce OPAQUE, got: {err_pinned}"
    );

    // 3. authenticate_and_unlock with opaque-export wrapped DEK fails closed on SRP challenge
    //    even with a fresh pin directory.
    let fresh_dir =
        std::env::temp_dir().join(format!("elektrined-med09-dek-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&fresh_dir).unwrap();
    let client_dek = ElektrineApiClient::new(&base_url).with_trust_state_dir(&fresh_dir);
    let opaque_wdek = WrappedDek {
        version: 3,
        algorithm: "AES-256-GCM".to_string(),
        kdf: "opaque-export".to_string(),
        salt: String::new(),
        iv: BASE64_STANDARD.encode([0x22u8; 12]),
        ciphertext: BASE64_STANDARD.encode([0x33u8; 48]),
        opaque_version: Some(2),
    };
    let err_dek = client_dek
        .authenticate_and_unlock("alice", "Password123!", &opaque_wdek, None, "elektrine.com/kt/v1")
        .await
        .err()
        .expect("opaque-export DEK must fail closed on SRP challenge");
    assert!(
        err_dek.contains("opaque_downgrade_blocked"),
        "opaque-export DEK must enforce OPAQUE, got: {err_dek}"
    );

    // 4. PQ-OPAQUE downgrade to classical 3DH (pq_ake: false) is also blocked!
    *mode.write().await = "opaque_classical_downgrade".to_string();
    let err_pq = client_no_pin
        .authenticate_srp_with_options(
            "alice",
            "Password123!",
            SrpAuthOptions {
                require_opaque: true,
                expected_kt_origin: "elektrine.com/kt/v1",
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
    assert!(
        err_pq.contains("pq_opaque_downgrade_blocked"),
        "got: {err_pq}"
    );

    assert_eq!(srp_verify_hits.load(Ordering::SeqCst), 0);
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _ = std::fs::remove_dir_all(&fresh_dir);
}

#[tokio::test]
async fn dpop_bound_api_token_sends_rfc9449_dpop_headers_and_nonce() {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let dpop_key = elektrined::crypto::dpop::DpopKey::generate();
    let expected_jkt = dpop_key.jwk_thumbprint().to_string();
    let payload_str =
        format!("1:1735516800:1738108800:0:0:nonce123:dpop={expected_jkt}:abcdef0123456789");
    let bound_token = BASE64_URL_SAFE_NO_PAD.encode(payload_str.as_bytes());
    let expected_ath = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(bound_token.as_bytes()));

    let seen_nonces: Arc<RwLock<Vec<Option<String>>>> = Arc::new(RwLock::new(Vec::new()));
    let seen_nonces_srv = Arc::clone(&seen_nonces);
    let expected_tok_srv = bound_token.clone();
    let expected_ath_srv = expected_ath.clone();

    let app = Router::new().route(
        "/api/sync/changes",
        get(move |headers: HeaderMap| {
            let seen_nonces = Arc::clone(&seen_nonces_srv);
            let expected_tok = expected_tok_srv.clone();
            let expected_ath = expected_ath_srv.clone();
            async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                assert_eq!(auth, format!("DPoP {expected_tok}"));

                let dpop = headers
                    .get("dpop")
                    .and_then(|v| v.to_str().ok())
                    .expect("DPoP header required");
                let parts: Vec<&str> = dpop.split('.').collect();
                assert_eq!(parts.len(), 3, "DPoP proof must be compact JWS");

                let hdr_json: serde_json::Value = serde_json::from_slice(
                    &BASE64_URL_SAFE_NO_PAD.decode(parts[0]).unwrap(),
                )
                .unwrap();
                assert_eq!(hdr_json["typ"], "dpop+jwt");
                assert_eq!(hdr_json["alg"], "EdDSA");
                assert_eq!(hdr_json["jwk"]["kty"], "OKP");
                assert_eq!(hdr_json["jwk"]["crv"], "Ed25519");

                let pk_bytes: [u8; 32] = BASE64_URL_SAFE_NO_PAD
                    .decode(hdr_json["jwk"]["x"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let vk = VerifyingKey::from_bytes(&pk_bytes).unwrap();
                let sig_bytes: [u8; 64] = BASE64_URL_SAFE_NO_PAD
                    .decode(parts[2])
                    .unwrap()
                    .try_into()
                    .unwrap();
                let sig = Signature::from_bytes(&sig_bytes);
                let signing_input = format!("{}.{}", parts[0], parts[1]);
                vk.verify(signing_input.as_bytes(), &sig)
                    .expect("EdDSA DPoP signature must verify");

                let claims: serde_json::Value = serde_json::from_slice(
                    &BASE64_URL_SAFE_NO_PAD.decode(parts[1]).unwrap(),
                )
                .unwrap();
                assert_eq!(claims["htm"], "GET");
                assert!(
                    claims["htu"]
                        .as_str()
                        .unwrap()
                        .ends_with("/api/sync/changes"),
                    "htu must strip query string, got {:?}",
                    claims["htu"]
                );
                assert!(!claims["htu"].as_str().unwrap().contains('?'));
                assert_eq!(claims["ath"], expected_ath);

                seen_nonces
                    .write()
                    .await
                    .push(claims.get("nonce").and_then(|v| v.as_str()).map(String::from));

                (
                    StatusCode::OK,
                    [("DPoP-Nonce", "server-nonce-abc123")],
                    Json(json!({"changes": [], "latest_version": 7})),
                )
                    .into_response()
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = ElektrineApiClient::new(&base_url).with_dpop_key(dpop_key);
    assert_eq!(client.dpop_jkt(), expected_jkt);

    let first = client.get_sync_changes(&bound_token, 5).await.unwrap();
    assert_eq!(first["latest_version"], 7);

    let second = client.get_sync_changes(&bound_token, 7).await.unwrap();
    assert_eq!(second["latest_version"], 7);

    let nonces = seen_nonces.read().await;
    assert_eq!(nonces.len(), 2);
    assert_eq!(nonces[0], None);
    assert_eq!(nonces[1].as_deref(), Some("server-nonce-abc123"));
}

#[tokio::test]
async fn high07_outbound_seal_keys_omits_recipients_query_and_parses_hosted_domains_and_attestation() {
    let seen_query = Arc::new(RwLock::new(None::<String>));
    let seen_clone = seen_query.clone();
    let xwing_bytes = [0x42u8; elektrine_core::XWING_PUBLIC_KEY_LEN];
    let xwing_sha = data_encoding::HEXLOWER.encode(&Sha256::digest(xwing_bytes));
    let xwing_sha_srv = xwing_sha.clone();

    let app = Router::new()
        .route(
            "/api/emails/recipient-keys",
            post(|| async {
                Json(json!({
                    "keys": {},
                    "local_recipients": ["localuser@elektrine.com"]
                }))
            }),
        )
        .route(
            "/api/emails/outbound-seal-keys",
            get(move |uri: axum::http::Uri| {
                let seen_clone = seen_clone.clone();
                let xwing_sha_srv = xwing_sha_srv.clone();
                async move {
                    *seen_clone.write().await = uri.query().map(str::to_string);
                    Json(json!({
                        "keys": [{
                            "key_id": "mta-k1",
                            "xwing_public_key": BASE64_STANDARD.encode(xwing_bytes),
                            "seal_key_sha256": xwing_sha_srv,
                            "attestation": {
                                "version": "mta-outbound-attest-v1",
                                "hostname": "mx.elektrine.com",
                                "role": "primary",
                                "boot_id": "boot-1",
                                "seal_key_sha256": xwing_sha_srv
                            }
                        }],
                        "hosted_domains": ["Elektrine.com", "customhosted.example."],
                        "has_local_recipient": true
                    }))
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = ElektrineApiClient::new(&base_url);
    let rcpts = vec!["localuser@elektrine.com".to_string()];

    let rk = client
        .lookup_recipient_public_keys("tok", &rcpts)
        .await
        .unwrap();
    assert_eq!(rk["local_recipients"], json!(["localuser@elektrine.com"]));

    let resp = client
        .fetch_outbound_seal_keys("tok", Some("elektrine.com"))
        .await
        .unwrap();
    assert_eq!(seen_query.read().await.as_deref(), Some("domain=elektrine.com"));
    assert!(
        !seen_query
            .read()
            .await
            .as_deref()
            .unwrap_or("")
            .contains("recipients"),
        "GET /api/emails/outbound-seal-keys must never include plaintext recipients in query string"
    );
    // Unauthenticated has_local_recipient: true must NOT drop keys!
    assert_eq!(resp.keys.len(), 1);
    assert_eq!(resp.keys[0].key_id, "mta-k1");
    assert_eq!(resp.keys[0].seal_key_sha256.as_deref(), Some(xwing_sha.as_str()));
    assert!(resp.keys[0].attestation.is_some());
    assert_eq!(
        resp.hosted_domains,
        vec!["elektrine.com".to_string(), "customhosted.example".to_string()]
    );
}
