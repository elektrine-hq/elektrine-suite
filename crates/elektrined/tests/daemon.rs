use axum::{
    Json, Router,
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use ed25519_dalek::{Signer, SigningKey};
use elektrined::config::Config;
use elektrined::crypto::b64::*;
use elektrined::crypto::envelope::{canonical_aad, envelope_v3_encrypt};
use elektrined::crypto::kdf::{
    derive_account_key, derive_feature_subkey, derive_srp_secret, derive_vault_kek,
};
use elektrined::crypto::kt::c2sp_key_id;
use elektrined::crypto::srp::{
    G, get_rfc_n, i2osp, srp_k, srp_m1, srp_m2, srp_u, srp_verifier, srp_x,
};
use elektrined::crypto::vault::WrappedDek;
use elektrined::keychain::{
    SavedDaemonSession, clear_daemon_session, has_saved_session, load_daemon_session,
    save_daemon_session,
};
use elektrined::smtp::run_smtp_server;
use elektrined::ui::{
    DaemonSyncState, run_ui_server_with_state, sync_daemon_once, try_restore_saved_session,
};
use elektrined::vault::{CustodyMode, VaultStore};
use num_bigint::BigUint;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

fn unique_test_vault_path(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("elektrined-test-{tag}-{}", uuid::Uuid::new_v4()))
}

fn url_encode_form_val(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

async fn send_raw_http(addr: std::net::SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        response.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&response).to_string()
}

async fn send_auth_http(addr: std::net::SocketAddr, bridge_pw: &str, req: &str) -> String {
    let basic = BASE64_STANDARD.encode(format!("elektrine:{bridge_pw}"));
    let authed = if let Some((first_line, rest)) = req.split_once("\r\n") {
        let needs_origin = first_line.starts_with("POST ")
            && !rest.to_ascii_lowercase().contains("origin:")
            && !rest.to_ascii_lowercase().contains("referer:");
        if needs_origin {
            format!(
                "{first_line}\r\nOrigin: http://{addr}\r\nAuthorization: Basic {basic}\r\n{rest}"
            )
        } else {
            format!("{first_line}\r\nAuthorization: Basic {basic}\r\n{rest}")
        }
    } else {
        req.to_string()
    };
    send_raw_http(addr, &authed).await
}

fn compute_mock_srp_m2(
    username: &str,
    salt: &[u8],
    verifier: &BigUint,
    b_secret: &BigUint,
    a_hex: &str,
) -> String {
    let a_bytes: Vec<u8> = (0..a_hex.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&a_hex[i..i + 2], 16).ok())
        .collect();
    let a_pub = BigUint::from_bytes_be(&a_bytes);
    let n_ref = get_rfc_n();
    let k = srp_k(&n_ref);
    let gb = BigUint::from(G).modpow(b_secret, &n_ref);
    let b_pub = (&k * verifier + gb) % &n_ref;
    let u = srp_u(&a_pub, &b_pub);
    let vu = verifier.modpow(&u, &n_ref);
    let s_val = ((&a_pub * vu) % &n_ref).modpow(b_secret, &n_ref);
    let k_digest = Sha256::digest(i2osp(&s_val, 512));
    let mut k_sess = [0u8; 32];
    k_sess.copy_from_slice(&k_digest);
    let expected_m1 = srp_m1(username, salt, &a_pub, &b_pub, &k_sess, &n_ref);
    let m2_bytes = srp_m2(&a_pub, &expected_m1, &k_sess);
    m2_bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[tokio::test]
async fn srp_login_kt_unlock_sync_and_smtp_outbound_relay() {
    let username = "daemon_bridge_user";
    let password = "MasterVaultPassword2026!";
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

    let mut mdk = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);
    let email_key = derive_feature_subkey(&mdk, "email");

    let kek = derive_vault_kek(&account_key);
    let wrap_aad = json!({
        "purpose": "account-key",
        "salt": BASE64_STANDARD.encode(salt),
        "v": 3
    });
    let wrap_aad_bytes = canonical_aad(wrap_aad.as_object().unwrap());
    let wrapped_env = envelope_v3_encrypt(
        &kek,
        &mdk,
        &serde_json::from_slice::<serde_json::Value>(&wrap_aad_bytes).unwrap(),
        Some(512),
    )
    .unwrap();
    let wrapped_dek = WrappedDek {
        version: 3,
        algorithm: "AES-GCM".to_string(),
        kdf: "account-key".to_string(),
        salt: BASE64_STANDARD.encode(salt),
        opaque_version: None,
        iv: wrapped_env.iv,
        ciphertext: wrapped_env.ciphertext,
    };
    let wrapped_dek_json = serde_json::to_string(&wrapped_dek).unwrap();

    let msg_id = "remote-enc-email-1";
    let email_aad = json!({
        "purpose": "email-headers",
        "rid": msg_id,
        "uid": 1,
        "v": 3
    });
    let plain_msg = serde_json::to_vec(&json!({
        "subject": "Zero-Knowledge Synced Subject",
        "body": "Decrypted locally inside elektrined VaultStore!"
    }))
    .unwrap();
    let encrypted_email_env =
        envelope_v3_encrypt(&email_key, &plain_msg, &email_aad, Some(512)).unwrap();

    let cal_key = derive_feature_subkey(&mdk, "calendar");
    let cal_aad = json!({
        "field": "event",
        "purpose": "calendar",
        "rid": "evt-sync-1",
        "uid": 1,
        "v": 3
    });
    let plain_cal = serde_json::to_vec(&json!({
        "uid": "evt-sync-1",
        "summary": "Synced Encrypted Meeting",
        "icalendar_data": "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:evt-sync-1\r\nSUMMARY:Synced Encrypted Meeting\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    }))
    .unwrap();
    let encrypted_cal_env = envelope_v3_encrypt(&cal_key, &plain_cal, &cal_aad, Some(512)).unwrap();

    let session_token = "daemon_srp_bearer_token_999".to_string();
    let challenge_id = "srp-challenge-daemon-1".to_string();
    let relayed_outbound = Arc::new(RwLock::new(Vec::<serde_json::Value>::new()));

    // Build a genuine KT-verified PQ-KEM key for recipient@elektrine.com in a 256-leaf tree.
    let rcpt_mvk = elektrine_core::MasterVaultKey::generate().unwrap();
    let (rcpt_pk, _rcpt_sk) = rcpt_mvk
        .derive_epoch_kem_keypair(elektrine_core::KeyEpoch::new(1).unwrap())
        .unwrap();
    let rcpt_x25519_pk = rcpt_pk.x25519_pk;
    let rcpt_mlkem_ek = rcpt_pk.mlkem768_ek;
    let rcpt_pq_json = json!({
        "format": "elektrine-pqkem-pubkey-v1",
        "epoch": 1,
        "x25519_pub": BASE64_STANDARD.encode(rcpt_x25519_pk),
        "mlkem_ek": BASE64_STANDARD.encode(rcpt_mlkem_ek),
    })
    .to_string();
    let (rcpt_fp_digest, _rcpt_fp_str) =
        elektrined::crypto::kt::compute_pqkem_kt_fingerprint(&rcpt_x25519_pk, &rcpt_mlkem_ek);
    let rcpt_kt_leaf = elektrined::crypto::kt::build_kt_leaf(
        "recipient@elektrine.com",
        elektrined::crypto::kt::KT_KIND_PQKEM,
        &rcpt_fp_digest,
        1_735_689_600_000,
    );
    let mut kt_leaf_hashes = Vec::with_capacity(256);
    kt_leaf_hashes.push(elektrined::crypto::kt::rfc6962_leaf_hash(&rcpt_kt_leaf));
    for idx in 1u64..256 {
        let mut dummy = [0u8; 32];
        dummy[..8].copy_from_slice(&idx.to_be_bytes());
        kt_leaf_hashes.push(dummy);
    }
    let kt_root_bytes = elektrined::crypto::kt::rfc6962_root_from_leaf_hashes(&kt_leaf_hashes);
    let kt_root_b64 = BASE64_STANDARD.encode(kt_root_bytes);
    let rcpt_kt_path_b64: Vec<String> =
        elektrined::crypto::kt::rfc6962_audit_path_from_leaf_hashes(&kt_leaf_hashes, 0)
            .into_iter()
            .map(|h| BASE64_STANDARD.encode(h))
            .collect();
    let rcpt_kt_leaf_b64 = BASE64_STANDARD.encode(&rcpt_kt_leaf);

    let app = Router::new()
        .route(
            "/api/auth/srp/challenge",
            post({
                let user_expected = username.to_string();
                let cid = challenge_id.clone();
                let verifier_clone = verifier.clone();
                let b_sec = b_secret.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let user_expected = user_expected.clone();
                    let cid = cid.clone();
                    let verifier_clone = verifier_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
                        if payload["username"].as_str() != Some(user_expected.as_str()) {
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        let k = srp_k(&get_rfc_n());
                        let gb = BigUint::from(G).modpow(&b_sec, &get_rfc_n());
                        let b_pub = (&k * &verifier_clone + gb) % &get_rfc_n();
                        let b_hex: String = b_pub
                            .to_bytes_be()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "challenge_id": cid,
                                "salt": BASE64_STANDARD.encode(salt),
                                "B": b_hex,
                                "identity": user_expected,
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
                let cid = challenge_id.clone();
                let tok = session_token.clone();
                let user_expected = username.to_string();
                let v_clone = verifier.clone();
                let b_sec = b_secret.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let cid = cid.clone();
                    let tok = tok.clone();
                    let user_expected = user_expected.clone();
                    let v_clone = v_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
                        if payload["challenge_id"].as_str() != Some(cid.as_str())
                            || payload["A"].as_str().unwrap_or("").is_empty()
                            || payload["M1"].as_str().unwrap_or("").is_empty()
                        {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let m2_hex = compute_mock_srp_m2(
                            &user_expected,
                            &salt,
                            &v_clone,
                            &b_sec,
                            payload["A"].as_str().unwrap_or(""),
                        );
                        (
                            StatusCode::OK,
                            Json(json!({
                                "token": tok,
                                "token_type": "api",
                                "M2": m2_hex,
                                "user": { "id": 1, "username": user_expected }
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
                let sk = kt_signing_key.clone();
                let orig = origin.to_string();
                let root_b64 = kt_root_b64.clone();
                move || {
                    let sk = sk.clone();
                    let orig = orig.clone();
                    let root_b64 = root_b64.clone();
                    async move {
                        let body = format!("{orig}\n256\n{root_b64}\n");
                        let kid = c2sp_key_id(&orig, &sk.verifying_key().to_bytes());
                        let sig = sk.sign(body.as_bytes());
                        let mut sig_blob = Vec::with_capacity(68);
                        sig_blob.extend_from_slice(&kid);
                        sig_blob.extend_from_slice(&sig.to_bytes());
                        let note = format!(
                            "{body}\n\u{2014} {orig} {}\n",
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
            "/api/kt/proof",
            get({
                let leaf_b64 = rcpt_kt_leaf_b64.clone();
                let path_b64 = rcpt_kt_path_b64.clone();
                move || {
                    let leaf_b64 = leaf_b64.clone();
                    let path_b64 = path_b64.clone();
                    async move {
                        Json(json!({
                            "leaf": leaf_b64,
                            "position": 0,
                            "size": 256,
                            "path": path_b64
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get({
                let tok = session_token.clone();
                let cal_env = encrypted_cal_env.clone();
                move |headers: HeaderMap| {
                    let tok = tok.clone();
                    let cal_env = cal_env.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "latest_version": 77,
                                "changes": [
                                    {
                                        "domain": "calendar",
                                        "calendar_id": "default",
                                        "uid": "evt-sync-1",
                                        "encrypted_envelope": cal_env
                                    }
                                ]
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/calendars/{user}/{cal}/{uid}",
            get({
                let tok = session_token.clone();
                move |headers: HeaderMap, Path((_u, _c, uid)): Path<(String, String, String)>| {
                    let tok = tok.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&tok) || uid != "evt-sync-1" {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/calendar; charset=utf-8")],
                            "BEGIN:VCALENDAR\r\nSUMMARY:Synced Encrypted Meeting\r\nEND:VCALENDAR",
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails",
            get({
                let tok = session_token.clone();
                let enc_env = encrypted_email_env.clone();
                move |headers: HeaderMap| {
                    let tok = tok.clone();
                    let enc_env = enc_env.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [{
                                    "id": msg_id,
                                    "from": "sender@elektrine.com",
                                    "to": "daemon_bridge_user@elektrine.com",
                                    "subject": "[Encrypted]",
                                    "client_encrypted_payload": enc_env
                                }],
                                "page": 1,
                                "limit": 50,
                                "total_count": 1,
                                "total_pages": 1,
                                "has_next": false,
                                "has_prev": false
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        )
        .route(
            "/api/emails/recipient-keys",
            post({
                let rcpt_pq = rcpt_pq_json.clone();
                move || {
                    let rcpt_pq = rcpt_pq.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "keys": {
                                    "recipient@elektrine.com": {
                                        "pqkem_public_key": rcpt_pq
                                    }
                                }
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
                let tok = session_token.clone();
                let relayed = relayed_outbound.clone();
                move |headers: HeaderMap, Json(payload): Json<serde_json::Value>| {
                    let tok = tok.clone();
                    let relayed = relayed.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        relayed.write().await.push(payload);
                        (StatusCode::OK, Json(json!({ "status": "sent" }))).into_response()
                    }
                }
            }),
        );

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_listener, app).await.unwrap();
    });

    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let smtp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_listener.local_addr().unwrap();

    let args = vec![
        "--server-url".to_string(),
        mock_url.clone(),
        "--no-tor".to_string(),
    ];
    let mut cfg = Config::from_env_and_args(&args).unwrap();
    cfg.ui_bind = ui_addr;
    cfg.smtp_bind = smtp_addr;
    cfg.vault_path =
        std::env::temp_dir().join(format!("elektrined-daemon-srp-{}", uuid::Uuid::new_v4()));
    cfg.trusted_kt_origin = origin.to_string();
    let bridge_pw = cfg.bridge_password.clone();
    let ui_token = elektrined::ui::ensure_ui_auth_token_file(&cfg.vault_path).unwrap();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut initial_vault = VaultStore::new_locked();
    initial_vault.set_bridge_password(bridge_pw.clone());
    let vault = Arc::new(RwLock::new(initial_vault));
    let daemon_state = DaemonSyncState::new_shared(&cfg);
    let csrf = daemon_state.read().await.csrf_token.clone();

    tokio::spawn(run_ui_server_with_state(
        ui_listener,
        vault.clone(),
        cfg_arc.clone(),
        daemon_state.clone(),
    ));
    tokio::spawn(run_smtp_server(smtp_listener, vault.clone()));

    let get_login_resp = send_auth_http(
        ui_addr,
        &ui_token,
        &format!("GET /login HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(get_login_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(get_login_resp.contains(&mock_url));

    let mut bad_kt_bytes = [9u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut bad_kt_bytes);
    let bad_kt_b64 = BASE64_STANDARD.encode(bad_kt_bytes);
    let bad_body = format!(
        "username={}&password={}&kt_public_key={}&wrapped_dek={}",
        url_encode_form_val(username),
        url_encode_form_val(password),
        url_encode_form_val(&bad_kt_b64),
        url_encode_form_val(&wrapped_dek_json)
    );
    let bad_resp = send_auth_http(
        ui_addr,
        &ui_token,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_body}",
            bad_body.len()
        ),
    )
    .await;
    assert!(bad_resp.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(!vault.read().await.is_unlocked());

    let login_body = format!(
        "username={}&password={}&kt_public_key={}&wrapped_dek={}",
        url_encode_form_val(username),
        url_encode_form_val(password),
        url_encode_form_val(&kt_pub_b64),
        url_encode_form_val(&wrapped_dek_json)
    );
    let login_resp = send_auth_http(
        ui_addr,
        &ui_token,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
            login_body.len()
        ),
    )
    .await;
    assert!(login_resp.starts_with("HTTP/1.1 303 See Other"));

    {
        let st = daemon_state.read().await;
        assert_eq!(st.auth_token.as_deref(), Some(session_token.as_str()));
        assert!(st.kt_verified);
        assert_eq!(st.kt_tree_size, Some(256));
        assert_eq!(st.last_sync_version, 77);
    }
    {
        let v = vault.read().await;
        assert!(v.is_unlocked());
        assert_eq!(v.subkeys().unwrap().email_key, email_key);
        let inbox = v.list_mail("INBOX");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].subject, "Zero-Knowledge Synced Subject");
        let (_hdr, unsealed_body) = v.unseal_mail_payload(&inbox[0]).unwrap();
        assert_eq!(
            unsealed_body,
            "Decrypted locally inside elektrined VaultStore!"
        );
        assert!(
            v.webdav_items
                .contains_key("/calendars/default/evt-sync-1.ics")
        );
    }

    {
        let smtp_stream = TcpStream::connect(smtp_addr).await.unwrap();
        let (rh, mut wh) = smtp_stream.into_split();
        let mut reader = BufReader::new(rh);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        let sasl = BASE64_STANDARD.encode(format!("\0{username}\0{}", *bridge_pw));
        wh.write_all(format!("AUTH PLAIN {sasl}\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("235 "));

        wh.write_all(b"MAIL FROM:<daemon_bridge_user@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();

        wh.write_all(b"RCPT TO:<recipient@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();

        wh.write_all(b"DATA\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();

        wh.write_all(
            b"From: daemon_bridge_user@elektrine.com\r\nTo: recipient@elektrine.com\r\nSubject: Relayed Over Sync\r\n\r\nOutbound body.\r\n.\r\n",
        )
        .await
        .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 2.0.0"));
    }

    sync_daemon_once(&vault, &cfg_arc, &daemon_state)
        .await
        .unwrap();
    {
        let sent_reqs = relayed_outbound.read().await;
        assert_eq!(sent_reqs.len(), 1);
        assert_eq!(sent_reqs[0]["subject"], "Encrypted message");
        assert!(sent_reqs[0].get("client_encrypted_payload").is_some());
        assert!(
            sent_reqs[0]
                .pointer("/recipient_envelopes/recipient@elektrine.com")
                .is_some()
        );
    }

    let lock_resp = send_auth_http(
        ui_addr,
        &ui_token,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(lock_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(daemon_state.read().await.auth_token.is_none());
    assert!(vault.read().await.subkeys().is_none());

    let unlock_body = format!(
        "username={}&passphrase={}&kt_public_key={}",
        url_encode_form_val(username),
        url_encode_form_val(password),
        url_encode_form_val(&kt_pub_b64)
    );
    let unlock_resp = send_auth_http(
        ui_addr,
        &ui_token,
        &format!(
            "POST /unlock HTTP/1.1\r\nHost: {ui_addr}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{unlock_body}",
            unlock_body.len()
        ),
    )
    .await;
    assert!(unlock_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(vault.read().await.is_unlocked());
    assert_eq!(
        daemon_state.read().await.auth_token.as_deref(),
        Some(session_token.as_str())
    );

    let status_resp = send_auth_http(
        ui_addr,
        &ui_token,
        &format!("GET /status.json HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(status_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(status_resp.contains("\"unlocked\":true"));
    assert!(status_resp.contains(username));

    let apple_resp = send_auth_http(
        ui_addr,
        &ui_token,
        &format!(
            "GET /autoconfig/apple.mobileconfig HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(apple_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(apple_resp.contains("com.apple.mail.managed"));
    assert!(apple_resp.contains("com.apple.caldav.account"));
    assert!(apple_resp.contains("com.apple.carddav.account"));
    assert!(apple_resp.contains(&*bridge_pw));
    assert!(!apple_resp.contains("elektrined-local"));

    let tb_resp = send_auth_http(
        ui_addr,
        &ui_token,
        &format!(
            "GET /autoconfig/thunderbird.xml HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(tb_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(tb_resp.contains("<clientConfig version=\"1.1\">"));
    let _ = std::fs::remove_dir_all(&cfg.vault_path);
}

#[tokio::test]
async fn keychain_session_persistence_reboot_unlock_and_tamper_rejection() {
    // SAFETY: Test-only process environment mutation for enabling the file keystore backend.
    unsafe {
        std::env::set_var("ELEKTRINED_INSECURE_FILE_KEYSTORE", "1");
    }

    let tmp_vault_dir =
        std::env::temp_dir().join(format!("elektrined-reboot-test-{}", uuid::Uuid::new_v4()));

    let username = "reboot_survivor";
    let password = "RebootProofPassword2026!";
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

    let mut mdk = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);
    let mdk_b64_expected = BASE64_STANDARD.encode(mdk);
    let email_key = derive_feature_subkey(&mdk, "email");

    let kek = derive_vault_kek(&account_key);
    let wrap_aad = json!({
        "purpose": "account-key",
        "salt": BASE64_STANDARD.encode(salt),
        "v": 3
    });
    let wrap_aad_bytes = canonical_aad(wrap_aad.as_object().unwrap());
    let wrapped_env = envelope_v3_encrypt(
        &kek,
        &mdk,
        &serde_json::from_slice::<serde_json::Value>(&wrap_aad_bytes).unwrap(),
        Some(512),
    )
    .unwrap();
    let wrapped_dek = WrappedDek {
        version: 3,
        algorithm: "AES-GCM".to_string(),
        kdf: "account-key".to_string(),
        salt: BASE64_STANDARD.encode(salt),
        opaque_version: None,
        iv: wrapped_env.iv,
        ciphertext: wrapped_env.ciphertext,
    };

    let msg_id = "reboot-enc-email-1";
    let email_aad = json!({
        "purpose": "email-headers",
        "rid": msg_id,
        "uid": 1,
        "v": 3
    });
    let plain_msg = serde_json::to_vec(&json!({
        "subject": "Reboot-Proof Subject",
        "body": "Unlocked automatically from OS keychain!"
    }))
    .unwrap();
    let encrypted_email_env =
        envelope_v3_encrypt(&email_key, &plain_msg, &email_aad, Some(512)).unwrap();

    let session_token = "persistent_api_token_after_reboot_42".to_string();
    let challenge_id = "srp-challenge-reboot-1".to_string();

    let app = Router::new()
        .route(
            "/api/auth/srp/challenge",
            post({
                let user_expected = username.to_string();
                let cid = challenge_id.clone();
                let verifier_clone = verifier.clone();
                let b_sec = b_secret.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let user_expected = user_expected.clone();
                    let cid = cid.clone();
                    let verifier_clone = verifier_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
                        if payload["username"].as_str() != Some(user_expected.as_str()) {
                            return StatusCode::NOT_FOUND.into_response();
                        }
                        let k = srp_k(&get_rfc_n());
                        let gb = BigUint::from(G).modpow(&b_sec, &get_rfc_n());
                        let b_pub = (&k * &verifier_clone + gb) % &get_rfc_n();
                        let b_hex: String = b_pub
                            .to_bytes_be()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "challenge_id": cid,
                                "salt": BASE64_STANDARD.encode(salt),
                                "B": b_hex,
                                "identity": user_expected,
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
                let cid = challenge_id.clone();
                let tok = session_token.clone();
                let user_expected = username.to_string();
                let wdek_for_resp = wrapped_dek.clone();
                let v_clone = verifier.clone();
                let b_sec = b_secret.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let cid = cid.clone();
                    let tok = tok.clone();
                    let user_expected = user_expected.clone();
                    let wdek_for_resp = wdek_for_resp.clone();
                    let v_clone = v_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
                        if payload["challenge_id"].as_str() != Some(cid.as_str()) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        let m2_hex = compute_mock_srp_m2(
                            &user_expected,
                            &salt,
                            &v_clone,
                            &b_sec,
                            payload["A"].as_str().unwrap_or(""),
                        );
                        (
                            StatusCode::OK,
                            Json(json!({
                                "token": tok,
                                "token_type": "api",
                                "M2": m2_hex,
                                "user": { "id": 1, "username": user_expected },
                                "vault": { "wrapped_dek": wdek_for_resp }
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
                let sk = kt_signing_key.clone();
                let orig = origin.to_string();
                move || {
                    let sk = sk.clone();
                    let orig = orig.clone();
                    async move {
                        let body = format!("{orig}\n512\n{}\n", BASE64_STANDARD.encode([5u8; 32]));
                        let kid = c2sp_key_id(&orig, &sk.verifying_key().to_bytes());
                        let sig = sk.sign(body.as_bytes());
                        let mut sig_blob = Vec::with_capacity(68);
                        sig_blob.extend_from_slice(&kid);
                        sig_blob.extend_from_slice(&sig.to_bytes());
                        let note = format!(
                            "{body}\n\u{2014} {orig} {}\n",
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
            "/api/sync/changes",
            get({
                let tok = session_token.clone();
                move |headers: HeaderMap| {
                    let tok = tok.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "latest_version": 88, "changes": [] })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails",
            get({
                let tok = session_token.clone();
                let enc_env = encrypted_email_env.clone();
                move |headers: HeaderMap| {
                    let tok = tok.clone();
                    let enc_env = enc_env.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [{
                                    "id": msg_id,
                                    "from": "alice@elektrine.com",
                                    "to": "reboot_survivor@elektrine.com",
                                    "subject": "[Encrypted]",
                                    "client_encrypted_payload": enc_env
                                }]
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        );

    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_listener, app).await.unwrap();
    });

    let ui_listener_1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr_1 = ui_listener_1.local_addr().unwrap();

    let cfg_1 = Config {
        ui_bind: ui_addr_1,
        tor_enabled: false,
        server_url: mock_url.clone(),
        vault_path: tmp_vault_dir.clone(),
        trusted_kt_origin: origin.to_string(),
        ..Default::default()
    };

    let ui_tok_1 = elektrined::ui::ensure_ui_auth_token_file(&cfg_1.vault_path).unwrap();
    let cfg_arc_1 = Arc::new(RwLock::new(cfg_1.clone()));
    let vault_1 = Arc::new(RwLock::new(VaultStore::new_locked()));
    let state_1 = DaemonSyncState::new_shared(&cfg_1);
    let csrf_1 = state_1.read().await.csrf_token.clone();

    let server_1 = tokio::spawn({
        let v = vault_1.clone();
        let c = cfg_arc_1.clone();
        let st = state_1.clone();
        async move {
            let _ = run_ui_server_with_state(ui_listener_1, v, c, st).await;
        }
    });

    let login_body = format!(
        "username={}&password={}&kt_public_key={}&remember=1",
        url_encode_form_val(username),
        url_encode_form_val(password),
        url_encode_form_val(&kt_pub_b64)
    );
    let login_resp = send_auth_http(
        ui_addr_1,
        &ui_tok_1,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr_1}\r\nX-CSRF-Token: {csrf_1}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{login_body}",
            login_body.len()
        ),
    )
    .await;
    assert!(login_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(has_saved_session(&tmp_vault_dir));

    let enc_file = tmp_vault_dir.join("session.enc");
    let raw_enc_str = std::fs::read_to_string(&enc_file).unwrap();
    assert!(!raw_enc_str.contains(username));
    assert!(!raw_enc_str.contains(&session_token));
    assert!(!raw_enc_str.contains(&mdk_b64_expected));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&enc_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    server_1.abort();
    drop(vault_1);
    drop(state_1);

    let ui_listener_2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr_2 = ui_listener_2.local_addr().unwrap();

    let cfg_2 = Config {
        ui_bind: ui_addr_2,
        tor_enabled: false,
        vault_path: tmp_vault_dir.clone(),
        ..Default::default()
    };
    let ui_tok_2 = elektrined::ui::ensure_ui_auth_token_file(&cfg_2.vault_path).unwrap();
    let cfg_arc_2 = Arc::new(RwLock::new(cfg_2.clone()));
    let vault_2 = Arc::new(RwLock::new(VaultStore::new_locked()));
    let state_2 = DaemonSyncState::new_shared(&cfg_2);
    let csrf_2 = state_2.read().await.csrf_token.clone();

    assert!(try_restore_saved_session(&cfg_arc_2, &vault_2, &state_2).await);
    assert!(vault_2.read().await.is_unlocked());
    assert_eq!(cfg_arc_2.read().await.server_url, mock_url);
    assert_eq!(vault_2.read().await.subkeys().unwrap().email_key, email_key);

    let synced_ver = sync_daemon_once(&vault_2, &cfg_arc_2, &state_2)
        .await
        .unwrap();
    assert_eq!(synced_ver, 88);

    {
        let v = vault_2.read().await;
        let inbox = v.list_mail("INBOX");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].subject, "Reboot-Proof Subject");
        let (_hdr, body) = v.unseal_mail_payload(&inbox[0]).unwrap();
        assert_eq!(body, "Unlocked automatically from OS keychain!");
    }

    let server_2 = tokio::spawn({
        let v = vault_2.clone();
        let c = cfg_arc_2.clone();
        let st = state_2.clone();
        async move {
            let _ = run_ui_server_with_state(ui_listener_2, v, c, st).await;
        }
    });

    let lock_resp = send_auth_http(
        ui_addr_2,
        &ui_tok_2,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr_2}\r\nX-CSRF-Token: {csrf_2}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(lock_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(!vault_2.read().await.is_unlocked());
    assert!(state_2.read().await.explicitly_locked);
    assert!(has_saved_session(&tmp_vault_dir));

    let keychain_unlock_resp = send_auth_http(
        ui_addr_2,
        &ui_tok_2,
        &format!(
            "POST /vault/unlock-keychain HTTP/1.1\r\nHost: {ui_addr_2}\r\nX-CSRF-Token: {csrf_2}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(keychain_unlock_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(vault_2.read().await.is_unlocked());

    let logout_resp = send_auth_http(
        ui_addr_2,
        &ui_tok_2,
        &format!(
            "POST /logout HTTP/1.1\r\nHost: {ui_addr_2}\r\nX-CSRF-Token: {csrf_2}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(logout_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(logout_resp.contains("Location: /login"));
    assert!(!vault_2.read().await.is_unlocked());
    assert!(!has_saved_session(&tmp_vault_dir));
    assert!(!try_restore_saved_session(&cfg_arc_2, &vault_2, &state_2).await);

    server_2.abort();

    let dummy = SavedDaemonSession {
        version: 1,
        server_url: "https://elektrine.com".to_string(),
        username: "tamper_test".to_string(),
        user_id: None,
        primary_domain: None,
        auth_token: "tok".to_string(),
        mdk_b64: BASE64_STANDARD.encode([3u8; 32]),
        kt_public_key: None,
        kt_origin: origin.to_string(),
        kt_verified: false,
        kt_tree_size: None,
        kt_root_hash: None,
        min_srp_version: 3,
        tor_enabled: false,
        tor_proxy: None,
        theme: None,
    };
    save_daemon_session(&tmp_vault_dir, &dummy).unwrap();
    let mut env_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(tmp_vault_dir.join("session.enc")).unwrap()).unwrap();
    let mut ct_bytes = BASE64_STANDARD
        .decode(env_json["ciphertext"].as_str().unwrap())
        .unwrap();
    ct_bytes[0] ^= 0xFF;
    env_json["ciphertext"] = serde_json::Value::String(BASE64_STANDARD.encode(&ct_bytes));
    std::fs::write(
        tmp_vault_dir.join("session.enc"),
        serde_json::to_vec(&env_json).unwrap(),
    )
    .unwrap();
    assert!(load_daemon_session(&tmp_vault_dir).is_err());

    let _ = clear_daemon_session(&tmp_vault_dir);
    let _ = std::fs::remove_dir_all(&tmp_vault_dir);
}

#[tokio::test]
async fn srp_mutual_m2_verification_and_uid_aad_binding() {
    let username = "srp_m2_user";
    let password = "MutualAuthPassword2026!";
    let user_id: u64 = 42;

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

    let mut mdk = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);
    let email_key = derive_feature_subkey(&mdk, "email");

    let msg_id = "uid-42-bound-email";
    let aad_42 = json!({
        "purpose": "email-headers",
        "rid": msg_id,
        "uid": user_id,
        "v": 3
    });
    let plain_42 = serde_json::to_vec(&json!({
        "subject": "Bound to UID 42",
        "body": "Verified with user_id=42 in AAD!"
    }))
    .unwrap();
    let env_42 = envelope_v3_encrypt(&email_key, &plain_42, &aad_42, Some(512)).unwrap();

    let tamper_m2 = Arc::new(RwLock::new(true));

    let app = Router::new()
        .route(
            "/api/auth/srp/challenge",
            post({
                let v_clone = verifier.clone();
                let b_sec = b_secret.clone();
                move |Json(_p): Json<serde_json::Value>| {
                    let v_clone = v_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
                        let k = srp_k(&get_rfc_n());
                        let gb = BigUint::from(G).modpow(&b_sec, &get_rfc_n());
                        let b_pub = (&k * &v_clone + gb) % &get_rfc_n();
                        let b_hex: String = b_pub
                            .to_bytes_be()
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "challenge_id": "cid-m2",
                                "salt": BASE64_STANDARD.encode(salt),
                                "B": b_hex,
                                "identity": username,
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
                let v_clone = verifier.clone();
                let b_sec = b_secret.clone();
                let tamper_flag = tamper_m2.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let v_clone = v_clone.clone();
                    let b_sec = b_sec.clone();
                    let tamper_flag = tamper_flag.clone();
                    async move {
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
                        let valid_m2 = srp_m2(&a_pub, &expected_m1, &k_sess);
                        let valid_m2_hex: String =
                            valid_m2.iter().map(|b| format!("{b:02x}")).collect();
                        let m2_out = if *tamper_flag.read().await {
                            "00".repeat(32)
                        } else {
                            valid_m2_hex
                        };

                        (
                            StatusCode::OK,
                            Json(json!({
                                "token": "m2-verified-token",
                                "M2": m2_out,
                                "user": { "id": user_id, "username": username }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/kt/checkpoint",
            get(|| async { StatusCode::NOT_FOUND }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 5, "changes": [] })),
                )
            }),
        )
        .route(
            "/api/emails",
            get({
                let env_clone = env_42.clone();
                move || {
                    let env_clone = env_clone.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [{
                                    "id": msg_id,
                                    "from": "sender@elektrine.com",
                                    "to": "srp_m2_user@elektrine.com",
                                    "subject": "[Encrypted]",
                                    "client_encrypted_payload": env_clone
                                }]
                            })),
                        )
                    }
                }
            }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let cfg = Config {
        ui_bind: ui_addr,
        tor_enabled: false,
        vault_path: std::env::temp_dir()
            .join(format!("elektrined-daemon-m2-{}", uuid::Uuid::new_v4())),
        server_url: mock_url,
        ..Default::default()
    };
    let ui_tok = elektrined::ui::ensure_ui_auth_token_file(&cfg.vault_path).unwrap();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_init = VaultStore::new_locked();
    v_init
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let kek = derive_vault_kek(&account_key);
    let wrap_aad = json!({
        "purpose": "account-key",
        "salt": BASE64_STANDARD.encode(salt),
        "v": 3
    });
    let wrap_env = envelope_v3_encrypt(&kek, &mdk, &wrap_aad, Some(512)).unwrap();
    let wdek_json = serde_json::to_string(&WrappedDek {
        version: 3,
        algorithm: "AES-GCM".to_string(),
        kdf: "account-key".to_string(),
        salt: BASE64_STANDARD.encode(salt),
        opaque_version: None,
        iv: wrap_env.iv,
        ciphertext: wrap_env.ciphertext,
    })
    .unwrap();
    v_init.lock();

    let vault = Arc::new(RwLock::new(v_init));
    let state = DaemonSyncState::new_shared(&cfg);
    let csrf = state.read().await.csrf_token.clone();

    tokio::spawn(run_ui_server_with_state(
        ui_l,
        vault.clone(),
        cfg_arc,
        state.clone(),
    ));

    let body_json = serde_json::to_string(&json!({
        "username": username,
        "password": password,
        "wrapped_dek": wdek_json
    }))
    .unwrap();

    let bad_m2_resp = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
            body_json.len()
        ),
    )
    .await;
    assert!(bad_m2_resp.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(!vault.read().await.is_unlocked());

    *tamper_m2.write().await = false;
    let ok_m2_resp = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
            body_json.len()
        ),
    )
    .await;
    assert!(ok_m2_resp.starts_with("HTTP/1.1 303 See Other"));
    assert_eq!(state.read().await.authenticated_user_id, Some(42));

    let v = vault.read().await;
    let inbox = v.list_mail("INBOX");
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].subject, "Bound to UID 42");
    let (_, body_plain) = v.unseal_mail_payload(&inbox[0]).unwrap();
    assert_eq!(body_plain, "Verified with user_id=42 in AAD!");
    let _ = std::fs::remove_dir_all(&cfg.vault_path);
}

#[tokio::test]
async fn browser_passkey_pairing_unseals_mdk_unlocks_vault_and_syncs_mail() {
    use elektrined::crypto::pairing::{
        compute_code_commit, compute_secret_hash, seal_pairing_payload_for_daemon,
    };

    let username = "passkey_user";
    let user_id: u64 = 77;
    let mut mdk = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);
    let email_key = derive_feature_subkey(&mdk, "email");

    let msg_id = "paired-enc-email-1";
    let email_aad = json!({
        "purpose": "email-headers",
        "rid": msg_id,
        "uid": user_id,
        "v": 3
    });
    let plain_msg = serde_json::to_vec(&json!({
        "subject": "Passkey Paired Zero-Knowledge Mail",
        "body": "Unsealed via P-256 ECDH without typing a password!"
    }))
    .unwrap();
    let encrypted_email_env =
        envelope_v3_encrypt(&email_key, &plain_msg, &email_aad, Some(512)).unwrap();

    #[derive(Clone)]
    struct MockPairRecord {
        secret_hash: String,
        public_key: String,
        code_commit: String,
        approved_sealed: Option<elektrined::crypto::pairing::SealedBrowserPayload>,
    }

    let pair_store: Arc<RwLock<std::collections::HashMap<String, MockPairRecord>>> =
        Arc::new(RwLock::new(std::collections::HashMap::new()));
    let issued_token = "paired_api_token_passkey_777".to_string();

    let app = Router::new()
        .route(
            "/api/auth/elektrined/pair",
            post({
                let store = pair_store.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let store = store.clone();
                    async move {
                        let id = payload["pairing_id"].as_str().unwrap_or("").to_string();
                        let secret_hash = payload["secret_hash"].as_str().unwrap_or("").to_string();
                        let public_key = payload["public_key"].as_str().unwrap_or("").to_string();
                        let code_commit = payload["code_commit"].as_str().unwrap_or("").to_string();
                        if id.len() != 32 || secret_hash.len() != 64 || code_commit.len() != 32 {
                            return StatusCode::BAD_REQUEST.into_response();
                        }
                        store.write().await.insert(
                            id,
                            MockPairRecord {
                                secret_hash,
                                public_key,
                                code_commit,
                                approved_sealed: None,
                            },
                        );
                        (StatusCode::CREATED, Json(json!({ "status": "pending" }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/auth/elektrined/pair/{id}",
            get({
                let store = pair_store.clone();
                let tok = issued_token.clone();
                let uname = username.to_string();
                move |Path(id): Path<String>, headers: HeaderMap| {
                    let store = store.clone();
                    let tok = tok.clone();
                    let uname = uname.clone();
                    async move {
                        let secret = headers
                            .get("x-pairing-secret")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let mut guard = store.write().await;
                        let Some(rec) = guard.get(&id).cloned() else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        if compute_secret_hash(secret) != rec.secret_hash {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        if let Some(sealed) = rec.approved_sealed {
                            guard.remove(&id);
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "status": "approved",
                                    "token": tok,
                                    "user": { "id": user_id, "username": uname },
                                    "sealed": sealed
                                })),
                            )
                                .into_response();
                        }
                        (StatusCode::ACCEPTED, Json(json!({ "status": "pending" }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get({
                let tok = issued_token.clone();
                move |headers: HeaderMap| {
                    let tok = tok.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "latest_version": 1,
                                "changes": []
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails",
            get({
                let tok = issued_token.clone();
                let env_val = serde_json::to_value(&encrypted_email_env).unwrap();
                move |headers: HeaderMap| {
                    let tok = tok.clone();
                    let env_val = env_val.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.ends_with(&tok) {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [{
                                    "id": msg_id,
                                    "from": "alice@elektrine.com",
                                    "to": "passkey_user@elektrine.com",
                                    "subject": "[Encrypted]",
                                    "client_encrypted_payload": env_val
                                }],
                                "page": 1,
                                "limit": 50,
                                "total_count": 1,
                                "total_pages": 1,
                                "has_next": false,
                                "has_prev": false
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_l.local_addr().unwrap();
    let mock_url = format!("http://{mock_addr}");
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let cfg = Config {
        ui_bind: ui_addr,
        tor_enabled: false,
        open_browser: false,
        vault_path: std::env::temp_dir()
            .join(format!("elektrined-daemon-pair-{}", uuid::Uuid::new_v4())),
        server_url: "https://invalid.local".to_string(),
        ..Default::default()
    };
    let ui_tok = elektrined::ui::ensure_ui_auth_token_file(&cfg.vault_path).unwrap();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let vault = Arc::new(RwLock::new(VaultStore::new_locked()));
    let state = DaemonSyncState::new_shared(&cfg);
    let csrf = state.read().await.csrf_token.clone();

    tokio::spawn(run_ui_server_with_state(
        ui_l,
        vault.clone(),
        cfg_arc.clone(),
        state.clone(),
    ));

    let form_body = format!(
        "csrf_token={}&server_url={}",
        url_encode_form_val(&csrf),
        url_encode_form_val(&mock_url)
    );
    let start_resp = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!(
            "POST /login/browser/start HTTP/1.1\r\nHost: {ui_addr}\r\nCookie: elektrined_csrf={csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_body}",
            form_body.len()
        ),
    )
    .await;
    assert!(start_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(start_resp.contains("Location: /login/browser"));

    let pending_page = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!("GET /login/browser HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(pending_page.starts_with("HTTP/1.1 200 OK"));
    assert!(
        pending_page.contains("<noscript><meta http-equiv=\"refresh\" content=\"4\"></noscript>")
    );
    assert!(pending_page.contains("<script src=\"/assets/pairing.js\" defer></script>"));
    assert!(pending_page.contains("/account/elektrined/connect?id="));

    let status_pending = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!(
            "GET /login/browser/status HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(status_pending.starts_with("HTTP/1.1 200 OK"));
    assert!(status_pending.contains("\"state\":\"pending\""));

    let marker = "<div class=\"pairing-code-val\">";
    let code_start = pending_page.find(marker).unwrap() + marker.len();
    let formatted_code = &pending_page[code_start..code_start + 7];
    let code_digits = formatted_code.replace('-', "");
    assert_eq!(code_digits.len(), 6);

    {
        let mut guard = pair_store.write().await;
        assert_eq!(guard.len(), 1);
        let (pairing_id, rec) = guard.iter_mut().next().unwrap();
        assert_eq!(
            rec.code_commit,
            compute_code_commit(pairing_id, &rec.public_key, &code_digits)
        );
        let sealed =
            seal_pairing_payload_for_daemon(pairing_id, &rec.public_key, &code_digits, Some(&mdk))
                .unwrap();
        rec.approved_sealed = Some(sealed);
    }

    let done_resp = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!(
            "GET /login/browser?check=1 HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(done_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(
        done_resp.contains("Location: /?paired=1") || done_resp.contains("Location: /\r\n"),
        "unexpected redirect: {done_resp}"
    );

    let status_completed = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!(
            "GET /login/browser/status HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(status_completed.starts_with("HTTP/1.1 200 OK"));
    assert!(status_completed.contains("\"state\":\"completed\""));
    let _ = std::fs::remove_dir_all(&cfg.vault_path);

    assert_eq!(vault.read().await.custody_info(), (true, "Sovereign"));
    assert_eq!(
        state.read().await.authenticated_user.as_deref(),
        Some(username)
    );
    assert_eq!(state.read().await.authenticated_user_id, Some(user_id));
    assert_eq!(cfg_arc.read().await.server_url, mock_url);

    for _ in 0..100 {
        if vault.read().await.list_mail("INBOX").len() == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let v = vault.read().await;
    let inbox = v.list_mail("INBOX");
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].subject, "Passkey Paired Zero-Knowledge Mail");
    let (_, body_plain) = v.unseal_mail_payload(&inbox[0]).unwrap();
    assert_eq!(
        body_plain,
        "Unsealed via P-256 ECDH without typing a password!"
    );
}

#[tokio::test]
async fn outbound_and_inbound_hybrid_pqkem_sealing_and_legacy_srp_ui_guard() {
    use elektrine_core::{
        BODY_BLOB_LEN, HybridSecretKeyBundle, KeyEpoch, MasterVaultKey, seal_mailbox_hybrid_v4,
        unseal_mailbox_hybrid_v4_with_raw_keys,
    };
    use elektrined::crypto::envelope::{EnvelopeV3, envelope_v3_decrypt};
    use elektrined::vault::OutboundSubmission;

    let rcpt_mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (rcpt_pk, rcpt_sk) = rcpt_mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let rcpt_dk_2400 = rcpt_sk.export_mlkem768_dk_bytes().unwrap();

    let own_x25519_sk = [0x4Bu8; 32];
    let own_hybrid_bundle =
        HybridSecretKeyBundle::from_raw_keys(epoch, &own_x25519_sk, &rcpt_dk_2400).unwrap();

    let inbound_secret_json = serde_json::to_vec(&json!({
        "elektrine": { "purpose": "elektrine-private-mailbox", "version": 4, "kind": "message" },
        "from": "whistleblower@elektrine.com",
        "to": "zk_user@elektrine.com",
        "subject": "PQ-KEM Sealed Inbound Subject",
        "text_body": "Decrypted locally via imported private_storage ML-KEM-768 + X25519 key!"
    }))
    .unwrap();
    let inbound_sealed = seal_mailbox_hybrid_v4(
        epoch,
        own_hybrid_bundle.x25519_public_key(),
        own_hybrid_bundle.mlkem768_encapsulation_key(),
        &inbound_secret_json,
        "message",
        BODY_BLOB_LEN,
    )
    .unwrap();

    let captured_sends: Arc<RwLock<Vec<serde_json::Value>>> = Arc::new(RwLock::new(Vec::new()));
    let rcpt_pq_json = json!({
        "format": "elektrine-pqkem-pubkey-v1",
        "epoch": 1,
        "x25519_pub": BASE64_STANDARD.encode(rcpt_pk.x25519_pk),
        "mlkem_ek": BASE64_STANDARD.encode(rcpt_pk.mlkem768_ek),
    });

    let legacy_user = "legacy_v2_account";
    let legacy_pass = "LegacyUpgradePass2026!";
    let legacy_salt = [0x5Au8; 16];
    let legacy_ak = derive_account_key(legacy_pass, &legacy_salt).unwrap();
    let legacy_srp_sec = derive_srp_secret(&legacy_ak);
    let legacy_x = srp_x(legacy_user, &legacy_srp_sec, &legacy_salt);
    let legacy_verifier = srp_verifier(&legacy_x, &get_rfc_n());
    let legacy_b_sec = BigUint::from_bytes_be(&[0x6Bu8; 32]);

    let inbound_blob_b64 = BASE64_STANDARD.encode(&inbound_sealed.blob);
    let app = Router::new()
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        )
        .route(
            "/api/emails/recipient-keys",
            post({
                let rcpt_pq = rcpt_pq_json.clone();
                move |Json(_body): Json<serde_json::Value>| {
                    let rcpt_pq = rcpt_pq.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "keys": {
                                    "bob@elektrine.com": {
                                        "pqkem_public_key": rcpt_pq.to_string()
                                    }
                                }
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
                let cap = captured_sends.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let cap = cap.clone();
                    async move {
                        cap.write().await.push(body);
                        (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 9, "changes": [] })),
                )
            }),
        )
        .route(
            "/api/emails",
            get({
                let blob_b64 = inbound_blob_b64.clone();
                move |uri: axum::http::Uri| {
                    let blob_b64 = blob_b64.clone();
                    async move {
                        if uri.query().unwrap_or("").contains("folder=sent") {
                            return (StatusCode::OK, Json(json!({ "emails": [] }))).into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [{
                                    "id": "pq-inbound-1",
                                    "from": "Encrypted sender",
                                    "to": "Encrypted recipients",
                                    "subject": "Encrypted message",
                                    "client_encrypted_payload": {
                                        "version": 4,
                                        "format": "hybrid_x25519_mlkem768_xchacha20",
                                        "blob": blob_b64
                                    }
                                }]
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/auth/srp/challenge",
            post({
                let v_clone = legacy_verifier.clone();
                let b_sec = legacy_b_sec.clone();
                move |Json(_body): Json<serde_json::Value>| {
                    let v_clone = v_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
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
                                "challenge_id": "legacy-cid",
                                "salt": BASE64_STANDARD.encode(legacy_salt),
                                "B": b_hex,
                                "identity": legacy_user,
                                "version": 2,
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
                let v_clone = legacy_verifier.clone();
                let b_sec = legacy_b_sec.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let v_clone = v_clone.clone();
                    let b_sec = b_sec.clone();
                    async move {
                        let m2_hex = compute_mock_srp_m2(
                            legacy_user,
                            &legacy_salt,
                            &v_clone,
                            &b_sec,
                            payload["A"].as_str().unwrap_or(""),
                        );
                        (
                            StatusCode::OK,
                            Json(json!({
                                "token": "legacy-tok-2",
                                "M2": m2_hex,
                                "user": { "id": 12, "username": legacy_user }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url.clone(),
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mdk = [0x99u8; 32];
    let mut v_store = VaultStore::new_locked();
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    v_store
        .import_private_hybrid_key(1, &own_x25519_sk, &rcpt_dk_2400)
        .unwrap();
    let email_key = v_store.subkeys().unwrap().email_key;
    v_store.queue_outbound(OutboundSubmission {
        from: "zk_user@elektrine.com".to_string(),
        recipients: vec!["bob@elektrine.com".to_string()],
        subject: "ULTRA-CONFIDENTIAL-SUBJECT".to_string(),
        body: "ULTRA-CONFIDENTIAL-BODY".to_string(),
        raw_rfc822: b"Subject: ULTRA-CONFIDENTIAL-SUBJECT\r\n\r\nULTRA-CONFIDENTIAL-BODY\r\n"
            .to_vec(),
    });
    let vault = Arc::new(RwLock::new(v_store));

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("zk-tok".to_string());
        st.authenticated_user = Some("zk_user".to_string());
        st.authenticated_user_id = Some(55);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();

    {
        let sends = captured_sends.read().await;
        assert_eq!(sends.len(), 1);
        let raw_wire = serde_json::to_string(&sends[0]).unwrap();
        assert!(!raw_wire.contains("ULTRA-CONFIDENTIAL-SUBJECT"));
        assert!(!raw_wire.contains("ULTRA-CONFIDENTIAL-BODY"));
        assert_eq!(sends[0]["subject"], json!("Encrypted message"));
        assert_eq!(sends[0]["body"], json!(""));
        assert!(sends[0].get("raw_rfc822").is_none());

        let sender_env: EnvelopeV3 =
            serde_json::from_value(sends[0]["client_encrypted_payload"].clone()).unwrap();
        let sender_aad = json!({ "purpose": "email-headers", "uid": 55, "v": 3 });
        let sender_plain = envelope_v3_decrypt(&email_key, &sender_env, &sender_aad).unwrap();
        let sender_json: serde_json::Value = serde_json::from_slice(&sender_plain).unwrap();
        assert_eq!(sender_json["subject"], json!("ULTRA-CONFIDENTIAL-SUBJECT"));
        assert_eq!(sender_json["body"], json!("ULTRA-CONFIDENTIAL-BODY"));

        let rcpt_blob_b64 = sends[0]["recipient_envelopes"]["bob@elektrine.com"]["blob"]
            .as_str()
            .unwrap();
        let rcpt_blob = BASE64_STANDARD.decode(rcpt_blob_b64).unwrap();
        let rcpt_x_sk_unused = rcpt_sk;
        let rcpt_plain =
            elektrine_core::unseal_mailbox_hybrid_v4(&rcpt_x_sk_unused, &rcpt_blob, "message")
                .unwrap();
        let rcpt_inner: serde_json::Value = serde_json::from_slice(&rcpt_plain).unwrap();
        assert_eq!(rcpt_inner["subject"], json!("ULTRA-CONFIDENTIAL-SUBJECT"));
        assert_eq!(rcpt_inner["text_body"], json!("ULTRA-CONFIDENTIAL-BODY"));
        let _ = unseal_mailbox_hybrid_v4_with_raw_keys;
    }

    {
        let v = vault.read().await;
        let inbox = v.list_mail("INBOX");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].subject, "PQ-KEM Sealed Inbound Subject");
        assert_eq!(inbox[0].from, "whistleblower@elektrine.com");
        let (_, body_plain) = v.unseal_mail_payload(&inbox[0]).unwrap();
        assert_eq!(
            body_plain,
            "Decrypted locally via imported private_storage ML-KEM-768 + X25519 key!"
        );
    }

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let mut ui_cfg = cfg.clone();
    ui_cfg.ui_bind = ui_addr;
    ui_cfg.vault_path =
        std::env::temp_dir().join(format!("elektrined-daemon-pq-{}", uuid::Uuid::new_v4()));
    let ui_tok = elektrined::ui::ensure_ui_auth_token_file(&ui_cfg.vault_path).unwrap();
    let ui_cfg_arc = Arc::new(RwLock::new(ui_cfg.clone()));

    let mut legacy_vault = VaultStore::new_locked();
    legacy_vault
        .initialize_with_passphrase(legacy_pass)
        .unwrap();
    legacy_vault.lock();
    let ui_vault = Arc::new(RwLock::new(legacy_vault));
    let ui_state = DaemonSyncState::new_shared(&ui_cfg);
    let ui_csrf = ui_state.read().await.csrf_token.clone();

    tokio::spawn(run_ui_server_with_state(
        ui_l,
        ui_vault.clone(),
        ui_cfg_arc,
        ui_state.clone(),
    ));

    let no_opt_json = serde_json::to_string(&json!({
        "username": legacy_user,
        "password": legacy_pass
    }))
    .unwrap();
    let reject_resp = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nX-CSRF-Token: {ui_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{no_opt_json}",
            no_opt_json.len()
        ),
    )
    .await;
    assert!(reject_resp.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(reject_resp.contains("srp_legacy_version_requires_opt_in"));

    let opt_in_json = serde_json::to_string(&json!({
        "username": legacy_user,
        "password": legacy_pass,
        "allow_legacy_srp_upgrade": true
    }))
    .unwrap();
    let accept_resp = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nX-CSRF-Token: {ui_csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{opt_in_json}",
            opt_in_json.len()
        ),
    )
    .await;
    assert!(accept_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(ui_vault.read().await.is_unlocked());
    let _ = std::fs::remove_dir_all(&ui_cfg.vault_path);
}

#[tokio::test]
async fn private_mailbox_master_unwrap_openpgp_v3_hybrid_v4_rsa_v2_and_placeholder_refresh() {
    use elektrine_core::{
        BODY_BLOB_LEN, HEADER_BLOB_LEN, KeyEpoch, MasterVaultKey, generate_rsa_2048_spki_keypair,
        parse_rsa_public_key_pem, seal_mailbox_hybrid_v4, seal_mailbox_rsa_v2,
    };
    use elektrined::crypto::openpgp_v3::{
        OpenPgpCurve25519SecretKey, build_openpgp_cv25519_secret_key_packet,
        encrypt_openpgp_v3_message,
    };
    use elektrined::crypto::vault::wrap_bytes_with_master_email_key;
    use rsa::pkcs8::EncodePrivateKey;

    let mdk = [0x42u8; 32];
    let mut v_store = VaultStore::new_locked();
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let email_key = v_store.subkeys().unwrap().email_key;

    let pq_mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pq_pub, pq_sec) = pq_mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pq_dk_2400 = pq_sec.export_mlkem768_dk_bytes().unwrap();

    let browser_x_priv = [0x77u8; 32];
    let browser_bundle =
        elektrine_core::HybridSecretKeyBundle::from_raw_keys(epoch, &browser_x_priv, &pq_dk_2400)
            .unwrap();
    let browser_x_pub = *browser_bundle.x25519_public_key();
    let browser_mlkem_ek = *browser_bundle.mlkem768_encapsulation_key();
    let _ = pq_pub;

    let (rsa_sk, rsa_spki_pem) = generate_rsa_2048_spki_keypair().unwrap();
    let rsa_pk = parse_rsa_public_key_pem(&rsa_spki_pem).unwrap();
    let rsa_pkcs8_der = rsa_sk.to_pkcs8_der().unwrap();

    let privkey_json_bytes = serde_json::to_vec(&json!({
        "format": "elektrine-pqkem-privkey-v1",
        "epoch": 1,
        "x25519_priv": BASE64_STANDARD.encode(browser_x_priv),
        "x25519_pub": BASE64_STANDARD.encode(browser_x_pub),
        "mlkem_dk": BASE64_STANDARD.encode(&*pq_dk_2400),
        "mlkem_ek": BASE64_STANDARD.encode(browser_mlkem_ek),
        "legacy_rsa_pkcs8": BASE64_STANDARD.encode(rsa_pkcs8_der.as_bytes()),
    }))
    .unwrap();
    let wrapped_private_key =
        wrap_bytes_with_master_email_key(&email_key, &privkey_json_bytes, "private_key").unwrap();

    let pgp_seed = [0x33u8; 32];
    let (pgp_sec_pkt_be, pgp_fp, pgp_pub_u) =
        build_openpgp_cv25519_secret_key_packet(&pgp_seed, 1_763_300_000, true);
    let (pgp_sec_pkt_le, _, _) =
        build_openpgp_cv25519_secret_key_packet(&pgp_seed, 1_763_300_000, false);
    assert!(OpenPgpCurve25519SecretKey::from_bytes(&pgp_sec_pkt_be).is_ok());
    assert!(OpenPgpCurve25519SecretKey::from_bytes(&pgp_sec_pkt_le).is_ok());

    let pgp_wrapped_private_key =
        wrap_bytes_with_master_email_key(&email_key, &pgp_sec_pkt_be, "pgp_private_key").unwrap();

    let pgp_inner = serde_json::to_vec(&json!({
        "elektrine": {
            "purpose": "elektrine-private-mailbox",
            "version": 3,
            "kind": "message",
            "pad": "                "
        },
        "from": "pgp_sender@elektrine.com",
        "to": "me@elektrine.com",
        "subject": "OpenPGP v3 Curve25519 Decrypted",
        "text_body": "Sealed by Elektrine.Email.OpenPGP ECDH + RFC3394 + SEIPD v1!"
    }))
    .unwrap();
    let pgp_binary_msg = encrypt_openpgp_v3_message(&pgp_fp, &pgp_pub_u, &pgp_inner).unwrap();

    let mut tampered = pgp_binary_msg.clone();
    let last_idx = tampered.len() - 1;
    tampered[last_idx] ^= 0x01;
    let parsed_pgp_sk = OpenPgpCurve25519SecretKey::from_bytes(&pgp_sec_pkt_be).unwrap();
    assert!(
        parsed_pgp_sk
            .decrypt_mailbox_envelope(&tampered, "message")
            .is_err()
    );
    assert!(
        parsed_pgp_sk
            .decrypt_mailbox_envelope(&pgp_binary_msg, "preview")
            .is_err()
    );

    let v4_inner = serde_json::to_vec(&json!({
        "elektrine": {
            "purpose": "elektrine-private-mailbox",
            "version": 4,
            "kind": "message"
        },
        "from": "pq_split@elektrine.com",
        "to": "me@elektrine.com",
        "subject": "Hybrid v4 Split Envelope",
        "text_body": "Decrypted from split epk_x25519 + ct_mlkem768 + nonce + ciphertext + tag!"
    }))
    .unwrap();
    let v4_sealed = seal_mailbox_hybrid_v4(
        epoch,
        &browser_x_pub,
        &browser_mlkem_ek,
        &v4_inner,
        "message",
        BODY_BLOB_LEN,
    )
    .unwrap();

    let v2_aad_ctx = json!({
        "content_algorithm": "AES-256-GCM",
        "key_algorithm": "RSA-OAEP-SHA256",
        "kind": "message",
        "purpose": "elektrine-private-mailbox",
        "version": 2
    });
    let v2_aad_bytes = br#"{"content_algorithm":"AES-256-GCM","key_algorithm":"RSA-OAEP-SHA256","kind":"message","purpose":"elektrine-private-mailbox","version":2}"#;
    let v2_inner = serde_json::to_vec(&json!({
        "elektrine": {
            "purpose": "elektrine-private-mailbox",
            "version": 2,
            "kind": "message"
        },
        "from": "legacy_rsa@elektrine.com",
        "to": "me@elektrine.com",
        "subject": "Legacy RSA v2 Envelope",
        "text_body": "Opened via legacy_rsa_pkcs8 inside master-wrapped key!"
    }))
    .unwrap();
    let v2_sealed = seal_mailbox_rsa_v2(&rsa_pk, &v2_inner, v2_aad_bytes).unwrap();

    let prev_inner = serde_json::to_vec(&json!({
        "elektrine": {
            "purpose": "elektrine-private-mailbox",
            "version": 4,
            "kind": "preview"
        },
        "from": "preview_only@elektrine.com",
        "to": "me@elektrine.com",
        "subject": "Preview Fallback Subject",
        "snippet": "Snippet fallback when full payload is absent"
    }))
    .unwrap();
    let prev_sealed = seal_mailbox_hybrid_v4(
        epoch,
        &browser_x_pub,
        &browser_mlkem_ek,
        &prev_inner,
        "preview",
        HEADER_BLOB_LEN,
    )
    .unwrap();

    let keys_enabled = Arc::new(RwLock::new(false));
    let keys_flag = keys_enabled.clone();

    let pgp_b64 = BASE64_STANDARD.encode(&pgp_binary_msg);
    let prev_b64 = BASE64_STANDARD.encode(&prev_sealed.blob);

    let app = Router::new()
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 12, "changes": [] })),
                )
            }),
        )
        .route(
            "/api/mailbox",
            get(move || {
                let keys_flag = keys_flag.clone();
                let w_priv = wrapped_private_key.clone();
                let w_pgp = pgp_wrapped_private_key.clone();
                async move {
                    if !*keys_flag.read().await {
                        return (
                            StatusCode::OK,
                            Json(json!({ "mailbox": { "email": "me@elektrine.com" } })),
                        )
                            .into_response();
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "mailbox": {
                                "email": "me@elektrine.com",
                                "private_storage": {
                                    "enabled": true,
                                    "unlock_mode": "master",
                                    "wrapped_private_key": w_priv,
                                    "pgp_wrapped_private_key": w_pgp,
                                }
                            }
                        })),
                    )
                        .into_response()
                }
            }),
        )
        .route(
            "/api/emails",
            get({
                let pgp_b64 = pgp_b64.clone();
                let v4_sealed = v4_sealed.clone();
                let v2_sealed_ek = BASE64_STANDARD.encode(&v2_sealed.encrypted_key);
                let v2_sealed_iv = BASE64_STANDARD.encode(v2_sealed.iv);
                let v2_sealed_ct = BASE64_STANDARD.encode(&v2_sealed.ciphertext);
                let v2_sealed_tag = BASE64_STANDARD.encode(v2_sealed.tag);
                let v2_ctx = v2_aad_ctx.clone();
                let prev_b64 = prev_b64.clone();
                move |uri: axum::http::Uri| {
                    let pgp_b64 = pgp_b64.clone();
                    let v4_sealed = v4_sealed.clone();
                    let v2_ek = v2_sealed_ek.clone();
                    let v2_iv = v2_sealed_iv.clone();
                    let v2_ct = v2_sealed_ct.clone();
                    let v2_tag = v2_sealed_tag.clone();
                    let v2_ctx = v2_ctx.clone();
                    let prev_b64 = prev_b64.clone();
                    async move {
                        if uri.query().unwrap_or("").contains("folder=sent") {
                            return (StatusCode::OK, Json(json!({ "emails": [] }))).into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [
                                    {
                                        "id": "msg-pgp-v3",
                                        "from": "Encrypted sender",
                                        "to": "Encrypted recipients",
                                        "subject": "Encrypted message",
                                        "inserted_at": "2026-11-16T17:42:34Z",
                                        "client_encrypted_payload": {
                                            "version": 3,
                                            "format": "openpgp",
                                            "kind": "message",
                                            "message": pgp_b64,
                                        }
                                    },
                                    {
                                        "id": "msg-pq-v4-split",
                                        "from": "Encrypted sender",
                                        "to": "Encrypted recipients",
                                        "subject": "Encrypted message",
                                        "inserted_at": "2026-11-16T17:43:00Z",
                                        "client_encrypted_payload": {
                                            "version": 4,
                                            "format": "hybrid_x25519_mlkem768_xchacha20",
                                            "kind": "message",
                                            "epk_x25519": BASE64_STANDARD.encode(v4_sealed.epk_x25519),
                                            "ct_mlkem768": BASE64_STANDARD.encode(v4_sealed.ct_mlkem768),
                                            "nonce": BASE64_STANDARD.encode(v4_sealed.nonce),
                                            "ciphertext": BASE64_STANDARD.encode(&v4_sealed.ciphertext),
                                            "tag": BASE64_STANDARD.encode(v4_sealed.tag),
                                        }
                                    },
                                    {
                                        "id": "msg-rsa-v2",
                                        "from": "Encrypted sender",
                                        "to": "Encrypted recipients",
                                        "subject": "Encrypted message",
                                        "inserted_at": "2026-11-16T17:44:00Z",
                                        "client_encrypted_payload": {
                                            "version": 2,
                                            "key_algorithm": "RSA-OAEP-SHA256",
                                            "content_algorithm": "AES-256-GCM",
                                            "aad_context": v2_ctx,
                                            "encrypted_key": v2_ek,
                                            "iv": v2_iv,
                                            "ciphertext": v2_ct,
                                            "tag": v2_tag,
                                        }
                                    },
                                    {
                                        "id": "msg-null-preview",
                                        "from": null,
                                        "to": null,
                                        "subject": null,
                                        "inserted_at": "2026-11-16T17:45:00Z",
                                        "client_encrypted_preview": {
                                            "version": 4,
                                            "format": "hybrid_x25519_mlkem768_xchacha20",
                                            "kind": "preview",
                                            "blob": prev_b64,
                                        }
                                    }
                                ]
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let vault = Arc::new(RwLock::new(v_store));
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("mb-tok".to_string());
        st.authenticated_user = Some("me".to_string());
        st.authenticated_user_id = Some(9);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let v = vault.read().await;
        let pgp_msg = v.get_mail("INBOX", "msg-pgp-v3").unwrap();
        assert_eq!(pgp_msg.subject, "Encrypted message");
        assert_eq!(pgp_msg.uid, 1);
    }

    *keys_enabled.write().await = true;
    vault.write().await.delete_mail("INBOX", "msg-null-preview");
    state
        .write()
        .await
        .synced_email_ids
        .remove("msg-null-preview");

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();

    let v = vault.read().await;
    let pgp_msg = v.get_mail("INBOX", "msg-pgp-v3").unwrap();
    assert_eq!(pgp_msg.uid, 1, "in-place update must preserve IMAP UID");
    assert_eq!(pgp_msg.from, "pgp_sender@elektrine.com");
    assert_eq!(pgp_msg.subject, "OpenPGP v3 Curve25519 Decrypted");
    let (_, pgp_body) = v.unseal_mail_payload(&pgp_msg).unwrap();
    assert_eq!(
        pgp_body,
        "Sealed by Elektrine.Email.OpenPGP ECDH + RFC3394 + SEIPD v1!"
    );

    let pq_msg = v.get_mail("INBOX", "msg-pq-v4-split").unwrap();
    assert_eq!(pq_msg.from, "pq_split@elektrine.com");
    assert_eq!(pq_msg.subject, "Hybrid v4 Split Envelope");
    let (_, pq_body) = v.unseal_mail_payload(&pq_msg).unwrap();
    assert_eq!(
        pq_body,
        "Decrypted from split epk_x25519 + ct_mlkem768 + nonce + ciphertext + tag!"
    );

    let rsa_msg = v.get_mail("INBOX", "msg-rsa-v2").unwrap();
    assert_eq!(rsa_msg.from, "legacy_rsa@elektrine.com");
    assert_eq!(rsa_msg.subject, "Legacy RSA v2 Envelope");
    let (_, rsa_body) = v.unseal_mail_payload(&rsa_msg).unwrap();
    assert_eq!(
        rsa_body,
        "Opened via legacy_rsa_pkcs8 inside master-wrapped key!"
    );

    let prev_msg = v.get_mail("INBOX", "msg-null-preview").unwrap();
    assert_eq!(prev_msg.from, "preview_only@elektrine.com");
    assert_eq!(prev_msg.subject, "Preview Fallback Subject");
    let (_, prev_body) = v.unseal_mail_payload(&prev_msg).unwrap();
    assert_eq!(prev_body, "Snippet fallback when full payload is absent");
}

#[tokio::test]
async fn smtp_multipart_attachment_submission_seals_sender_and_recipient_hybrid_v4_envelopes() {
    use elektrine_core::{
        HybridSecretKeyBundle, KeyEpoch, MasterVaultKey, unseal_mailbox_hybrid_v4,
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    let epoch = KeyEpoch::new(1).unwrap();
    let sender_mvk = MasterVaultKey::generate().unwrap();
    let (_tmp_s_pk, tmp_s_sk) = sender_mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let sender_pq_dk = tmp_s_sk.export_mlkem768_dk_bytes().unwrap();
    let sender_x_priv = [0x66u8; 32];
    let sender_sk =
        HybridSecretKeyBundle::from_raw_keys(epoch, &sender_x_priv, &sender_pq_dk).unwrap();
    let sender_x_pub = *sender_sk.x25519_public_key();
    let sender_mlkem_ek = *sender_sk.mlkem768_encapsulation_key();

    let rcpt_mvk = MasterVaultKey::generate().unwrap();
    let (_tmp_pk, tmp_sk) = rcpt_mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let rcpt_pq_dk = tmp_sk.export_mlkem768_dk_bytes().unwrap();
    let rcpt_x_priv = [0x89u8; 32];
    let rcpt_sk = HybridSecretKeyBundle::from_raw_keys(epoch, &rcpt_x_priv, &rcpt_pq_dk).unwrap();
    let rcpt_x_pub = *rcpt_sk.x25519_public_key();
    let rcpt_mlkem_ek = *rcpt_sk.mlkem768_encapsulation_key();

    let sender_pub_json = json!({
        "format": "elektrine-pqkem-pubkey-v1",
        "epoch": 1,
        "x25519_pub": BASE64_STANDARD.encode(sender_x_pub),
        "mlkem_ek": BASE64_STANDARD.encode(sender_mlkem_ek),
    });
    let sender_email_key = elektrined::crypto::kdf::derive_feature_subkey(&[0x77u8; 32], "email");
    let sender_privkey_bytes = serde_json::to_vec(&json!({
        "format": "elektrine-pqkem-privkey-v1",
        "epoch": 1,
        "x25519_priv": BASE64_STANDARD.encode(sender_x_priv),
        "x25519_pub": BASE64_STANDARD.encode(sender_x_pub),
        "mlkem_dk": BASE64_STANDARD.encode(&*sender_pq_dk),
        "mlkem_ek": BASE64_STANDARD.encode(sender_mlkem_ek),
    }))
    .unwrap();
    let sender_wrapped_priv = elektrined::crypto::vault::wrap_bytes_with_master_email_key(
        &sender_email_key,
        &sender_privkey_bytes,
        "private_key",
    )
    .unwrap();
    let rcpt_pub_json = json!({
        "format": "elektrine-pqkem-pubkey-v1",
        "epoch": 1,
        "x25519_pub": BASE64_STANDARD.encode(rcpt_x_pub),
        "mlkem_ek": BASE64_STANDARD.encode(rcpt_mlkem_ek),
    });

    let captured_sends: Arc<RwLock<Vec<serde_json::Value>>> = Arc::new(RwLock::new(Vec::new()));
    let app = Router::new()
        .route(
            "/api/mailbox",
            get({
                let sender_pub = sender_pub_json.to_string();
                let wrapped_priv = sender_wrapped_priv.clone();
                move || {
                    let sender_pub = sender_pub.clone();
                    let wrapped_priv = wrapped_priv.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "mailbox": {
                                    "private_storage": {
                                        "enabled": true,
                                        "configured": true,
                                        "public_key": sender_pub,
                                        "wrapped_private_key": wrapped_priv
                                    }
                                }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails/recipient-keys",
            post({
                let rcpt_pub = rcpt_pub_json.to_string();
                move |Json(_body): Json<serde_json::Value>| {
                    let rcpt_pub = rcpt_pub.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "keys": {
                                    "bob@elektrine.com": {
                                        "public_key": rcpt_pub
                                    }
                                }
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
                let cap = captured_sends.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let cap = cap.clone();
                    async move {
                        cap.write().await.push(body);
                        (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 1, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    v_store
        .unlock_with_mdk([0x77u8; 32], CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let bridge_pw = v_store.bridge_password().to_string();
    let vault = Arc::new(RwLock::new(v_store));

    let smtp_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let smtp_addr = smtp_l.local_addr().unwrap();
    let smtp_vault = vault.clone();
    tokio::spawn(async move {
        let _ = elektrined::smtp::run_smtp_server(smtp_l, smtp_vault).await;
    });

    let stream = TcpStream::connect(smtp_addr).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();

    let plain_token = BASE64_STANDARD.encode(format!("\0alice@elektrine.com\0{bridge_pw}"));
    w.write_all(format!("AUTH PLAIN {plain_token}\r\n").as_bytes())
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("235"));

    w.write_all(b"MAIL FROM:<alice@elektrine.com>\r\nRCPT TO:<bob@elektrine.com>\r\nDATA\r\n")
        .await
        .unwrap();
    for _ in 0..3 {
        line.clear();
        reader.read_line(&mut line).await.unwrap();
    }

    let pdf_bytes = b"%PDF-1.7-secret-attachment";
    let pdf_b64 = BASE64_STANDARD.encode(pdf_bytes);
    let mime_data = format!(
        "From: Alice <alice@elektrine.com>\r\n\
         To: bob@elektrine.com\r\n\
         Subject: Bridge Multipart Attachment\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=\"mixbound\"\r\n\r\n\
         --mixbound\r\n\
         Content-Type: multipart/alternative; boundary=\"altbound\"\r\n\r\n\
         --altbound\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\r\n\
         Plain body from Thunderbird\r\n\
         --altbound\r\n\
         Content-Type: text/html; charset=utf-8\r\n\r\n\
         <p>HTML body from <b>Thunderbird</b></p>\r\n\
         --altbound--\r\n\
         --mixbound\r\n\
         Content-Type: application/pdf; name=\"contract.pdf\"\r\n\
         Content-Disposition: attachment; filename=\"contract.pdf\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n\
         {pdf_b64}\r\n\
         --mixbound--\r\n.\r\n"
    );
    w.write_all(mime_data.as_bytes()).await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("250"));

    {
        let v = vault.read().await;
        let sent = v.list_mail("Sent");
        assert_eq!(sent.len(), 1);
        let (plain, html, atts) = v.unseal_mail_content(&sent[0]).unwrap();
        assert_eq!(plain.trim(), "Plain body from Thunderbird");
        assert!(html.unwrap().contains("<b>Thunderbird</b>"));
        assert_eq!(atts.len(), 1);
        assert_eq!(atts[0].filename, "contract.pdf");
        assert_eq!(atts[0].data, pdf_bytes);
    }

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("zk-tok".to_string());
        st.authenticated_user = Some("alice".to_string());
        st.authenticated_user_id = Some(99);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();

    let sends = captured_sends.read().await;
    assert_eq!(sends.len(), 1);
    let wire = &sends[0];
    let wire_str = serde_json::to_string(wire).unwrap();
    assert!(!wire_str.contains("Bridge Multipart Attachment"));
    assert!(!wire_str.contains("Plain body from Thunderbird"));
    assert!(!wire_str.contains("contract.pdf"));

    assert_eq!(wire["client_encrypted_payload"]["version"], json!(4));
    assert_eq!(wire["client_encrypted_payload"]["kind"], json!("message"));
    assert_eq!(
        wire["client_encrypted_payload"]["aad_context"]["kind"],
        json!("message")
    );
    let sender_msg_blob = BASE64_STANDARD
        .decode(wire["client_encrypted_payload"]["blob"].as_str().unwrap())
        .unwrap();
    let sender_msg_plain: serde_json::Value = serde_json::from_slice(
        &unseal_mailbox_hybrid_v4(&sender_sk, &sender_msg_blob, "message").unwrap(),
    )
    .unwrap();
    assert_eq!(
        sender_msg_plain["subject"],
        json!("Bridge Multipart Attachment")
    );
    assert_eq!(
        sender_msg_plain["text_body"].as_str().unwrap().trim(),
        "Plain body from Thunderbird"
    );
    assert!(
        sender_msg_plain["html_body"]
            .as_str()
            .unwrap()
            .contains("<b>Thunderbird</b>")
    );
    assert_eq!(
        sender_msg_plain["attachments"][0]["filename"],
        json!("contract.pdf")
    );

    let sender_att_env = &wire["client_encrypted_attachments"][0]["private_encrypted_payload"];
    assert_eq!(sender_att_env["kind"], json!("attachment"));
    let sender_att_blob = BASE64_STANDARD
        .decode(sender_att_env["blob"].as_str().unwrap())
        .unwrap();
    let sender_att_plain: serde_json::Value = serde_json::from_slice(
        &unseal_mailbox_hybrid_v4(&sender_sk, &sender_att_blob, "attachment").unwrap(),
    )
    .unwrap();
    assert_eq!(sender_att_plain["filename"], json!("contract.pdf"));
    assert_eq!(
        BASE64_STANDARD
            .decode(sender_att_plain["data"].as_str().unwrap())
            .unwrap(),
        pdf_bytes
    );

    let rcpt_msg_env = wire["recipient_envelopes"]["bob@elektrine.com"].clone();
    let rcpt_att_env =
        wire["recipient_attachments"]["bob@elektrine.com"][0]["private_encrypted_payload"].clone();
    assert_eq!(rcpt_att_env["kind"], json!("attachment"));
    let rcpt_att_blob = BASE64_STANDARD
        .decode(rcpt_att_env["blob"].as_str().unwrap())
        .unwrap();
    let rcpt_att_plain: serde_json::Value = serde_json::from_slice(
        &unseal_mailbox_hybrid_v4(&rcpt_sk, &rcpt_att_blob, "attachment").unwrap(),
    )
    .unwrap();
    assert_eq!(rcpt_att_plain["filename"], json!("contract.pdf"));

    let bob_mdk = [0x88u8; 32];
    let mut bob_v_store = VaultStore::new_locked();
    bob_v_store
        .unlock_with_mdk(bob_mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let bob_email_key = bob_v_store.subkeys().unwrap().email_key;
    let bob_privkey_bytes = serde_json::to_vec(&json!({
        "format": "elektrine-pqkem-privkey-v1",
        "epoch": 1,
        "x25519_priv": BASE64_STANDARD.encode(rcpt_x_priv),
        "x25519_pub": BASE64_STANDARD.encode(rcpt_x_pub),
        "mlkem_dk": BASE64_STANDARD.encode(&*rcpt_pq_dk),
        "mlkem_ek": BASE64_STANDARD.encode(rcpt_mlkem_ek),
    }))
    .unwrap();
    let bob_wrapped_priv = elektrined::crypto::vault::wrap_bytes_with_master_email_key(
        &bob_email_key,
        &bob_privkey_bytes,
        "private_key",
    )
    .unwrap();

    let detail_fetches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let bob_app = Router::new()
        .route(
            "/api/mailbox",
            get({
                let rcpt_pub = rcpt_pub_json.to_string();
                let wrapped_val = bob_wrapped_priv.clone();
                move || {
                    let rcpt_pub = rcpt_pub.clone();
                    let wrapped_val = wrapped_val.clone();
                    async move {
                        (
                            StatusCode::OK,
                            Json(json!({
                                "mailbox": {
                                    "email": "bob@elektrine.com",
                                    "private_storage": {
                                        "enabled": true,
                                        "configured": true,
                                        "unlock_mode": "master",
                                        "public_key": rcpt_pub,
                                        "wrapped_private_key": wrapped_val
                                    }
                                }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 2, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get({
                let env_copy = rcpt_msg_env.clone();
                move |uri: axum::http::Uri| {
                    let env_copy = env_copy.clone();
                    async move {
                        if uri.query().unwrap_or("").contains("folder=sent") {
                            return (StatusCode::OK, Json(json!({ "emails": [] }))).into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [{
                                    "id": "msg-4242",
                                    "subject": "Encrypted message",
                                    "from": "Encrypted sender",
                                    "to": "Encrypted recipients",
                                    "has_attachments": true,
                                    "private_encrypted": true,
                                    "client_encrypted_payload": env_copy
                                }]
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails/{id}",
            get({
                let env_copy = rcpt_msg_env.clone();
                let att_copy = rcpt_att_env.clone();
                let counter = detail_fetches.clone();
                move |Path(id): Path<String>| {
                    let env_copy = env_copy.clone();
                    let att_copy = att_copy.clone();
                    let counter = counter.clone();
                    async move {
                        assert_eq!(id, "msg-4242");
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            Json(json!({
                                "email": {
                                    "id": "msg-4242",
                                    "subject": "Encrypted message",
                                    "from": "Encrypted sender",
                                    "to": "Encrypted recipients",
                                    "has_attachments": true,
                                    "private_encrypted": true,
                                    "client_encrypted_payload": env_copy,
                                    "attachments": [{
                                        "id": "0",
                                        "filename": "encrypted-attachment.bin",
                                        "content_type": "application/octet-stream",
                                        "size": 65536,
                                        "private_encrypted": true,
                                        "private_encrypted_payload": att_copy
                                    }]
                                }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        );

    let bob_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bob_url = format!("http://{}", bob_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(bob_l, bob_app).await.unwrap();
    });

    let bob_cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("bob"),
        server_url: bob_url,
        ..Default::default()
    };
    let bob_cfg_arc = Arc::new(RwLock::new(bob_cfg.clone()));
    let bob_vault = Arc::new(RwLock::new(bob_v_store));
    let bob_state = DaemonSyncState::new_shared(&bob_cfg);
    {
        let mut st = bob_state.write().await;
        st.auth_token = Some("bob-tok".to_string());
        st.authenticated_user = Some("bob".to_string());
        st.authenticated_user_id = Some(108);
    }

    sync_daemon_once(&bob_vault, &bob_cfg_arc, &bob_state)
        .await
        .unwrap();
    assert_eq!(
        detail_fetches.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "sync_daemon_once must fetch GET /api/emails/:id when has_attachments=true on sealed mail"
    );

    let bv = bob_vault.read().await;
    let inbox = bv.list_mail("INBOX");
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].subject, "Bridge Multipart Attachment");
    let (plain, html, atts) = bv.unseal_mail_content(&inbox[0]).unwrap();
    assert_eq!(plain.trim(), "Plain body from Thunderbird");
    assert!(html.unwrap().contains("<b>Thunderbird</b>"));
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0].filename, "contract.pdf");
    assert_eq!(atts[0].content_type, "application/pdf");
    assert_eq!(atts[0].data, pdf_bytes);
}

#[tokio::test]
async fn sync_changes_cursor_feature_candidate_maps_and_bidirectional_local_dav_sync() {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};
    use axum::routing::put;
    use elektrined::crypto::envelope::padme_padded_length;
    use elektrined::webdav::run_webdav_server;

    let mut mdk = [0x42u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);
    let cal_key = derive_feature_subkey(&mdk, "calendar");
    let contacts_key = derive_feature_subkey(&mdk, "contacts");
    let soma_key = derive_feature_subkey(&mdk, "soma");

    let user_id: u64 = 77;
    let username = "dav_sync_user";
    let session_tok = "dav-bearer-tok-2026";

    let zk_event_json = serde_json::to_vec(&json!({
        "uid": "evt-zk-45",
        "summary": "Encrypted Board Sync",
        "location": "Signal Room",
        "dtstart": "20261118T150000Z",
        "dtend": "20261118T160000Z"
    }))
    .unwrap();
    let cal_aad = json!({
        "field": "event",
        "purpose": "calendar",
        "rid": "evt-zk-45",
        "uid": user_id,
        "v": 3
    });
    let zk_cal_env = envelope_v3_encrypt(&cal_key, &zk_event_json, &cal_aad, None).unwrap();

    let zk_contact_json = serde_json::to_vec(&json!({
        "uid": "cnt-zk-67",
        "name": "Dana Scully",
        "email": "scully@elektrine.com",
        "organization": "Bureau"
    }))
    .unwrap();
    let contact_aad = json!({
        "purpose": "contacts",
        "rid": "cnt-zk-67",
        "uid": user_id,
        "v": 3
    });
    let zk_contact_env =
        envelope_v3_encrypt(&contacts_key, &zk_contact_json, &contact_aad, None).unwrap();

    let folder_meta_plain = serde_json::to_vec(&json!({ "name": "finance" })).unwrap();
    let soma_meta_aad = json!({ "purpose": "elektrine-soma-meta", "v": 3 });
    let folder_meta_env =
        envelope_v3_encrypt(&soma_key, &folder_meta_plain, &soma_meta_aad, None).unwrap();

    let file_id = "soma-fid-123";
    let soma_plain_csv = b"quarter,revenue\nQ4,125000\n";
    let file_meta_plain = serde_json::to_vec(&json!({
        "filename": "q4-budget.csv",
        "content_type": "text/csv",
        "file_id": file_id
    }))
    .unwrap();
    let file_meta_env =
        envelope_v3_encrypt(&soma_key, &file_meta_plain, &soma_meta_aad, None).unwrap();
    let file_meta_bytes = serde_json::to_vec(&file_meta_env).unwrap();

    let padded_len = padme_padded_length(8 + soma_plain_csv.len()).max(512);
    let mut framed = vec![0u8; padded_len];
    framed[0..4].copy_from_slice(b"EPAD");
    framed[4..8].copy_from_slice(&(soma_plain_csv.len() as u32).to_be_bytes());
    framed[8..8 + soma_plain_csv.len()].copy_from_slice(soma_plain_csv);
    let iv = [7u8; 12];
    let cipher = Aes256Gcm::new_from_slice(&soma_key).unwrap();
    let soma_file_aad =
        format!("{{\"file_id\":\"{file_id}\",\"purpose\":\"elektrine-soma-file\"}}");
    let ct = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: &framed,
                aad: soma_file_aad.as_bytes(),
            },
        )
        .unwrap();
    let mut eksoma_container = Vec::new();
    eksoma_container.extend_from_slice(b"EKSOMA01");
    eksoma_container.extend_from_slice(&(file_meta_bytes.len() as u32).to_be_bytes());
    eksoma_container.extend_from_slice(&file_meta_bytes);
    eksoma_container.extend_from_slice(&iv);
    eksoma_container.extend_from_slice(&ct);

    let upstream_ops = Arc::new(RwLock::new(Vec::<String>::new()));

    let mock_app = Router::new()
        .route(
            "/api/sync/changes",
            get({
                let cal_env = zk_cal_env.clone();
                let cnt_env = zk_contact_env.clone();
                let f_meta = folder_meta_env.clone();
                let fi_meta = file_meta_env.clone();
                move |uri: axum::http::Uri, headers: HeaderMap| {
                    let cal_env = cal_env.clone();
                    let cnt_env = cnt_env.clone();
                    let f_meta = f_meta.clone();
                    let fi_meta = fi_meta.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        if uri.query().unwrap_or("").contains("cursor=1731850042") {
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "cursor": "1731850099",
                                    "latest_version": 1731850099u64,
                                    "changes": []
                                })),
                            )
                                .into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "cursor": "1731850042",
                                "changes": [
                                    { "feature": "calendar", "kind": "event", "id": "event:45", "updated_at": "2026-11-17T12:00:00Z" },
                                    { "feature": "contacts", "kind": "contact", "id": "contact:67", "updated_at": "2026-11-17T12:00:00Z" },
                                    { "feature": "soma", "kind": "folder", "id": "folder:10", "updated_at": "2026-11-17T12:00:00Z" },
                                    { "feature": "soma", "kind": "file", "id": "file:123", "updated_at": "2026-11-17T12:00:00Z" },
                                    { "feature": "chat", "kind": "message", "id": "chat:999", "updated_at": "2026-11-17T12:00:00Z" }
                                ],
                                "calendar": {
                                    "events": [{
                                        "id": 45,
                                        "uid": "evt-zk-45",
                                        "calendar_id": 1,
                                        "user_id": user_id,
                                        "encrypted_envelope": cal_env
                                    }]
                                },
                                "contacts": {
                                    "contacts": [{
                                        "id": 67,
                                        "uid": "cnt-zk-67",
                                        "user_id": user_id,
                                        "encrypted_envelope": cnt_env
                                    }]
                                },
                                "soma": {
                                    "folders": [{
                                        "id": "folder:10",
                                        "kind": "folder",
                                        "path": "enc-folder",
                                        "meta": f_meta
                                    }],
                                    "files": [{
                                        "id": "file:123",
                                        "kind": "file",
                                        "public_id": "pub_soma_123",
                                        "folder_id": "10",
                                        "path": "enc-transport.bin",
                                        "meta": fi_meta
                                    }]
                                }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/{pub_id}/download",
            get({
                let blob = eksoma_container.clone();
                move |Path(pub_id): Path<String>, headers: HeaderMap| {
                    let blob = blob.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        assert_eq!(pub_id, "pub_soma_123");
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/octet-stream")],
                            blob,
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        )
        .route(
            "/api/calendars/1/events",
            post({
                let ops = upstream_ops.clone();
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        let uid = body.get("uid").and_then(|v| v.as_str()).unwrap_or("");
                        assert!(
                            uid != "local-1" && !uid.is_empty(),
                            "ZK calendar upload must blind client UID"
                        );
                        assert!(body.get("encrypted_envelope").is_some());
                        ops.write()
                            .await
                            .push(format!("POST /api/calendars/1/events:{uid}"));
                        (
                            StatusCode::CREATED,
                            Json(json!({ "event": { "id": 99, "uid": uid } })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/events/{ev_id}",
            axum::routing::delete({
                let ops = upstream_ops.clone();
                move |Path(ev_id): Path<String>, headers: HeaderMap| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        ops.write()
                            .await
                            .push(format!("DELETE /api/events/{ev_id}"));
                        StatusCode::NO_CONTENT.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/contacts",
            post({
                let ops = upstream_ops.clone();
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        let c_obj = body.get("contact").unwrap_or(&body);
                        let uid = c_obj.get("uid").and_then(|v| v.as_str()).unwrap_or("");
                        assert!(
                            uid != "local-c1" && !uid.is_empty(),
                            "ZK contact upload must blind client UID"
                        );
                        assert!(c_obj.get("encrypted_envelope").is_some());
                        ops.write()
                            .await
                            .push(format!("POST /api/contacts:{uid}"));
                        (
                            StatusCode::CREATED,
                            Json(json!({ "contact": { "id": 108, "uid": uid } })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/folders",
            post({
                let ops = upstream_ops.clone();
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        let req_path = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        assert!(
                            req_path.starts_with("enc-") && !req_path.contains("notes"),
                            "ZK Soma folder path must be opaque, got: {req_path}"
                        );
                        assert!(body.get("encrypted_meta").is_some());
                        ops.write()
                            .await
                            .push(format!("POST /api/soma/folders:{req_path}"));
                        (
                            StatusCode::CREATED,
                            Json(json!({ "folder": { "path": req_path, "encrypted": true } })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/upload",
            post({
                let ops = upstream_ops.clone();
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        let folder = body.get("folder").and_then(|v| v.as_str()).unwrap_or("");
                        let raw_b64 = body.get("data").and_then(|v| v.as_str()).unwrap_or("");
                        let raw_bytes = BASE64_STANDARD.decode(raw_b64).unwrap();
                        assert!(
                            raw_bytes.starts_with(b"EKSOMA01"),
                            "ZK Soma upload must be EKSOMA01 container"
                        );
                        ops.write()
                            .await
                            .push(format!("POST /api/soma/upload:{folder}"));
                        (
                            StatusCode::CREATED,
                            Json(json!({ "file": { "public_id": "pub_soma_uploaded_2" } })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/calendars/{user}/{cal}/{uid}",
            put({
                let ops = upstream_ops.clone();
                move |Path((u, c, uid)): Path<(String, String, String)>,
                      headers: HeaderMap,
                      body: String| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        ops.write()
                            .await
                            .push(format!("PUT /calendars/{u}/{c}/{uid}: {}", body.trim()));
                        StatusCode::CREATED.into_response()
                    }
                }
            })
            .delete({
                let ops = upstream_ops.clone();
                move |Path((u, c, uid)): Path<(String, String, String)>, headers: HeaderMap| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        ops.write()
                            .await
                            .push(format!("DELETE /calendars/{u}/{c}/{uid}"));
                        StatusCode::NO_CONTENT.into_response()
                    }
                }
            }),
        )
        .route(
            "/addressbooks/{user}/contacts/{uid}",
            put({
                let ops = upstream_ops.clone();
                move |Path((u, uid)): Path<(String, String)>, headers: HeaderMap, body: String| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        ops.write().await.push(format!(
                            "PUT /addressbooks/{u}/contacts/{uid}: {}",
                            body.trim()
                        ));
                        StatusCode::CREATED.into_response()
                    }
                }
            }),
        )
        .route(
            "/soma-dav/{user}/{*path}",
            put({
                let ops = upstream_ops.clone();
                move |Path((u, path)): Path<(String, String)>,
                      headers: HeaderMap,
                      body: axum::body::Bytes| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        ops.write().await.push(format!(
                            "PUT /soma-dav/{u}/{path}: {}",
                            String::from_utf8_lossy(&body)
                        ));
                        StatusCode::CREATED.into_response()
                    }
                }
            })
            .delete({
                let ops = upstream_ops.clone();
                move |Path((u, path)): Path<(String, String)>, headers: HeaderMap| {
                    let ops = ops.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        ops.write()
                            .await
                            .push(format!("DELETE /soma-dav/{u}/{path}"));
                        StatusCode::NO_CONTENT.into_response()
                    }
                }
            }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, mock_app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let bridge_pw = cfg.bridge_password.clone();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    v_store.set_bridge_password(bridge_pw.clone());
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let vault = Arc::new(RwLock::new(v_store));

    let dav_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_l.local_addr().unwrap();
    let v_for_dav = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(dav_l, v_for_dav).await;
    });

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some(session_tok.to_string());
        st.authenticated_user = Some(username.to_string());
        st.authenticated_user_id = Some(user_id);
    }

    let ver1 = sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(ver1, 1731850042);
    assert_eq!(state.read().await.last_sync_version, 1731850042);

    {
        let v = vault.read().await;
        let cal_bytes = v
            .unseal_webdav_payload("/calendars/default/evt-zk-45.ics")
            .expect("expected decrypted ZK calendar event in local WebDAV");
        let cal_str = String::from_utf8(cal_bytes).unwrap();
        assert!(cal_str.contains("BEGIN:VCALENDAR"));
        assert!(cal_str.contains("SUMMARY:Encrypted Board Sync"));

        let cnt_bytes = v
            .unseal_webdav_payload("/contacts/default/cnt-zk-67.vcf")
            .expect("expected decrypted ZK contact in local WebDAV");
        let cnt_str = String::from_utf8(cnt_bytes).unwrap();
        assert!(cnt_str.contains("BEGIN:VCARD"));
        assert!(cnt_str.contains("FN:Dana Scully"));
        assert!(cnt_str.contains("EMAIL:scully@elektrine.com"));

        assert!(v.webdav_collections.contains("/files/finance/"));
        let soma_bytes = v
            .unseal_webdav_payload("/files/finance/q4-budget.csv")
            .expect("expected decrypted EKSOMA01 Soma file under decrypted folder");
        assert_eq!(soma_bytes, soma_plain_csv);
    }

    let new_ical =
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nUID:local-1\r\nSUMMARY:Local Edit\r\nEND:VCALENDAR\r\n";
    let put_cal = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "PUT /calendars/default/local-1.ics HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{new_ical}",
            new_ical.len()
        ),
    )
    .await;
    assert!(put_cal.starts_with("HTTP/1.1 201 Created"));

    let new_vcard = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:local-c1\r\nFN:Fox Mulder\r\nEND:VCARD\r\n";
    let put_card = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "PUT /contacts/default/local-c1.vcf HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Type: text/vcard\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{new_vcard}",
            new_vcard.len()
        ),
    )
    .await;
    assert!(put_card.starts_with("HTTP/1.1 201 Created"));

    let note_body = "Local Soma WebDAV note synced upstream";
    let put_soma = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "PUT /files/notes/todo.txt HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{note_body}",
            note_body.len()
        ),
    )
    .await;
    assert!(put_soma.starts_with("HTTP/1.1 201 Created"));

    let del_cal = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "DELETE /calendars/default/evt-zk-45.ics HTTP/1.1\r\nHost: {dav_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        del_cal.starts_with("HTTP/1.1 200 OK") || del_cal.starts_with("HTTP/1.1 204 No Content"),
        "unexpected DELETE response: {del_cal}"
    );

    let ver2 = sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(ver2, 1731850099);

    let recorded = upstream_ops.read().await.clone();
    assert!(
        recorded
            .iter()
            .any(|op| op.starts_with("POST /api/calendars/1/events:")),
        "expected encrypted ZK calendar event upload, got: {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|op| op.starts_with("POST /api/contacts:")),
        "expected encrypted ZK contact upload, got: {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|op| op.starts_with("POST /api/soma/folders:enc-")),
        "expected opaque ZK Soma folder creation, got: {recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|op| op.starts_with("POST /api/soma/upload:enc-")),
        "expected EKSOMA01 ZK Soma file upload, got: {recorded:?}"
    );
    assert!(
        recorded.iter().any(|op| op == "DELETE /api/events/45"),
        "expected ZK calendar API DELETE, got: {recorded:?}"
    );
    assert!(
        !recorded
            .iter()
            .any(|op| op.contains("/calendars/dav_sync_user")
                || op.contains("/addressbooks/dav_sync_user")
                || op.contains("/soma-dav/dav_sync_user")),
        "ZK vault must never hit legacy plaintext DAV endpoints: {recorded:?}"
    );
}

#[tokio::test]
async fn outbound_smtp_permanent_4xx_drops_without_infinite_requeue_while_5xx_retries() {
    use elektrined::vault::OutboundSubmission;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let send_calls = Arc::new(AtomicUsize::new(0));
    let next_status = Arc::new(RwLock::new((
        StatusCode::UNPROCESSABLE_ENTITY,
        json!({ "error": "Recipient domain rejected by policy" }),
    )));

    let mock_app = Router::new()
        .route(
            "/api/emails/send",
            post({
                let calls = send_calls.clone();
                let status_cfg = next_status.clone();
                move || {
                    let calls = calls.clone();
                    let status_cfg = status_cfg.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        let (code, body) = status_cfg.read().await.clone();
                        (code, Json(body)).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "cursor": "10", "latest_version": 10, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, mock_app).await.unwrap();
    });

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let cfg = Config {
        ui_bind: ui_addr,
        tor_enabled: false,
        vault_path: std::env::temp_dir()
            .join(format!("elektrined-daemon-4xx-{}", uuid::Uuid::new_v4())),
        server_url: mock_url,
        ..Default::default()
    };
    let bridge_pw = cfg.bridge_password.clone();
    let ui_tok = elektrined::ui::ensure_ui_auth_token_file(&cfg.vault_path).unwrap();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_unlocked_default();
    v_store.set_bridge_password(bridge_pw.clone());
    v_store.queue_outbound(OutboundSubmission {
        from: "alice@elektrine.com".to_string(),
        recipients: vec!["bad@elektrine.com".to_string()],
        subject: "Bad Permanent Send".to_string(),
        body: "Will fail with 422.".to_string(),
        raw_rfc822: b"From: alice@elektrine.com\r\nTo: bad@elektrine.com\r\nSubject: Bad Permanent Send\r\n\r\nWill fail with 422.\r\n".to_vec(),
    });
    let vault = Arc::new(RwLock::new(v_store));
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("smtp-err-tok".to_string());
        st.authenticated_user = Some("alice".to_string());
        st.authenticated_user_id = Some(1);
    }

    tokio::spawn(run_ui_server_with_state(
        ui_l,
        vault.clone(),
        cfg_arc.clone(),
        state.clone(),
    ));

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(send_calls.load(Ordering::SeqCst), 1);
    assert_eq!(vault.read().await.pending_outbound_len(), 0);
    assert_eq!(vault.read().await.failed_outbound_len(), 1);
    {
        let st = state.read().await;
        let err = st
            .last_sync_error
            .as_deref()
            .expect("expected last_sync_error on permanent 422 send failure");
        assert!(err.contains("422"));
        assert!(err.contains("Recipient domain rejected by policy"));
    }

    let status_json = send_auth_http(
        ui_addr,
        &ui_tok,
        &format!("GET /status.json HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(status_json.contains("\"failed_outbound\":1"));
    assert!(status_json.contains("Recipient domain rejected by policy"));
    let _ = std::fs::remove_dir_all(&cfg.vault_path);

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(
        send_calls.load(Ordering::SeqCst),
        1,
        "permanently rejected 422 email must never infinitely retry on subsequent sync ticks"
    );
    assert!(state.read().await.last_sync_error.is_some());

    *next_status.write().await = (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({ "error": "Upstream MTA busy" }),
    );
    vault.write().await.queue_outbound(OutboundSubmission {
        from: "alice@elektrine.com".to_string(),
        recipients: vec!["bob@elektrine.com".to_string()],
        subject: "Transient Retry Send".to_string(),
        body: "Will succeed on retry.".to_string(),
        raw_rfc822: b"From: alice@elektrine.com\r\nTo: bob@elektrine.com\r\nSubject: Transient Retry Send\r\n\r\nWill succeed on retry.\r\n".to_vec(),
    });

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(send_calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        vault.read().await.pending_outbound_len(),
        1,
        "transient 503 failure must requeue outbound message for retry"
    );
    assert!(
        state
            .read()
            .await
            .last_sync_error
            .as_deref()
            .unwrap_or("")
            .contains("503")
    );

    *next_status.write().await = (StatusCode::OK, json!({ "status": "sent" }));
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(send_calls.load(Ordering::SeqCst), 3);
    assert_eq!(vault.read().await.pending_outbound_len(), 0);
    assert_eq!(state.read().await.last_sync_error, None);
}

#[tokio::test]
async fn soma_api_tree_syncs_plaintext_and_nested_encrypted_files_reconciles_deletes_and_seals_browser_compatible_aad()
 {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit, Payload},
    };
    use axum::{
        http::Uri,
        routing::{delete, put},
    };
    use elektrined::crypto::envelope::{EnvelopeV3, envelope_v3_decrypt, padme_padded_length};
    use elektrined::webdav::run_webdav_server;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let session_tok = "soma-tree-tok";
    let username = "soma_user";
    let user_id: u64 = 77;
    let mdk = [0x61u8; 32];
    let soma_key = derive_feature_subkey(&mdk, "soma");

    let browser_meta_aad = json!({ "purpose": "elektrine-soma-meta" });
    let top_folder_meta = envelope_v3_encrypt(
        &soma_key,
        br#"{"filename":"Projects"}"#,
        &browser_meta_aad,
        None,
    )
    .unwrap();
    let sub_folder_meta = envelope_v3_encrypt(
        &soma_key,
        br#"{"filename":"2026"}"#,
        &browser_meta_aad,
        None,
    )
    .unwrap();

    let file_id = "fid-roadmap-99";
    let roadmap_plain = b"# 2026 Roadmap\nShip Soma drive sync.\n";
    let roadmap_meta_env = envelope_v3_encrypt(
        &soma_key,
        serde_json::to_vec(&json!({
            "filename": "roadmap.md",
            "content_type": "text/markdown",
            "file_id": file_id
        }))
        .unwrap()
        .as_slice(),
        &browser_meta_aad,
        None,
    )
    .unwrap();
    let roadmap_meta_json = serde_json::to_vec(&json!({
        "version": roadmap_meta_env.version,
        "algorithm": roadmap_meta_env.algorithm,
        "iv": roadmap_meta_env.iv,
        "ciphertext": roadmap_meta_env.ciphertext,
        "label": "soma"
    }))
    .unwrap();

    let padded_len = padme_padded_length(8 + roadmap_plain.len()).max(512);
    let mut framed = vec![0u8; padded_len];
    framed[0..4].copy_from_slice(b"EPAD");
    framed[4..8].copy_from_slice(&(roadmap_plain.len() as u32).to_be_bytes());
    framed[8..8 + roadmap_plain.len()].copy_from_slice(roadmap_plain);

    let iv = [0x33u8; 12];
    let cipher = Aes256Gcm::new_from_slice(&soma_key).unwrap();
    let file_aad = format!("{{\"file_id\":\"{file_id}\",\"purpose\":\"elektrine-soma-file\"}}");
    let ct = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: &framed,
                aad: file_aad.as_bytes(),
            },
        )
        .unwrap();
    let mut roadmap_container = Vec::new();
    roadmap_container.extend_from_slice(b"EKSOMA01");
    roadmap_container.extend_from_slice(&(roadmap_meta_json.len() as u32).to_be_bytes());
    roadmap_container.extend_from_slice(&roadmap_meta_json);
    roadmap_container.extend_from_slice(&iv);
    roadmap_container.extend_from_slice(&ct);
    let roadmap_container_len = roadmap_container.len();

    let readme_plain = b"Plaintext Soma README content.\n";
    let readme_present = Arc::new(RwLock::new(true));
    let download_calls = Arc::new(AtomicUsize::new(0));
    let uploaded_payloads: Arc<RwLock<Vec<serde_json::Value>>> = Arc::new(RwLock::new(Vec::new()));
    let deleted_ids: Arc<RwLock<Vec<String>>> = Arc::new(RwLock::new(Vec::new()));

    let mock_app = Router::new()
        .route(
            "/api/soma",
            get({
                let top_meta = top_folder_meta.clone();
                let sub_meta = sub_folder_meta.clone();
                let r_meta = roadmap_meta_env.clone();
                let readme_flag = readme_present.clone();
                move |uri: Uri| {
                    let top_meta = top_meta.clone();
                    let sub_meta = sub_meta.clone();
                    let r_meta = r_meta.clone();
                    let readme_flag = readme_flag.clone();
                    async move {
                        let folder = uri
                            .query()
                            .and_then(|qs| {
                                qs.split('&').find_map(|kv| {
                                    let (k, v) = kv.split_once('=')?;
                                    (k == "folder").then(|| v.replace("%2F", "/"))
                                })
                            })
                            .unwrap_or_default();
                        let body = match folder.as_str() {
                            "" => json!({
                                "current_folder": "",
                                "folders": [
                                    {
                                        "name": "Docs",
                                        "path": "Docs",
                                        "encrypted": false,
                                        "encrypted_meta": null,
                                        "file_count": 1,
                                        "updated_at": "2026-11-17T10:00:00Z"
                                    },
                                    {
                                        "name": "Encrypted folder",
                                        "path": "enc-top",
                                        "encrypted": true,
                                        "encrypted_meta": top_meta,
                                        "file_count": 1,
                                        "updated_at": "2026-11-17T10:00:00Z"
                                    }
                                ],
                                "files": []
                            }),
                            "Docs" => {
                                let files = if *readme_flag.read().await {
                                    json!([{
                                        "id": 1,
                                        "public_id": "pub_plain_readme",
                                        "path": "Docs/readme.txt",
                                        "original_filename": "readme.txt",
                                        "content_type": "text/plain",
                                        "size": readme_plain.len(),
                                        "encrypted": false,
                                        "encrypted_meta": null,
                                        "updated_at": "2026-11-17T10:00:00Z"
                                    }])
                                } else {
                                    json!([])
                                };
                                json!({
                                    "current_folder": "Docs",
                                    "folders": [],
                                    "files": files
                                })
                            }
                            "enc-top" => json!({
                                "current_folder": "enc-top",
                                "folders": [{
                                    "name": "Encrypted folder",
                                    "path": "enc-top/enc-sub",
                                    "encrypted": true,
                                    "encrypted_meta": sub_meta,
                                    "file_count": 1,
                                    "updated_at": "2026-11-17T10:00:00Z"
                                }],
                                "files": []
                            }),
                            "enc-top/enc-sub" => json!({
                                "current_folder": "enc-top/enc-sub",
                                "folders": [],
                                "files": [{
                                    "id": 2,
                                    "public_id": "pub_enc_roadmap",
                                    "path": "enc-top/enc-sub/enc-99999999.bin",
                                    "original_filename": "Encrypted file",
                                    "content_type": "application/octet-stream",
                                    "size": roadmap_container_len,
                                    "encrypted": true,
                                    "encrypted_meta": r_meta,
                                    "updated_at": "2026-11-17T10:00:00Z"
                                }]
                            }),
                            _ => json!({ "current_folder": folder, "folders": [], "files": [] }),
                        };
                        (StatusCode::OK, Json(body)).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/{pub_id}/download",
            get({
                let enc_blob = roadmap_container.clone();
                let dl_cnt = download_calls.clone();
                let r_meta = roadmap_meta_env.clone();
                move |Path(pub_id): Path<String>| {
                    let enc_blob = enc_blob.clone();
                    let dl_cnt = dl_cnt.clone();
                    let r_meta = r_meta.clone();
                    async move {
                        dl_cnt.fetch_add(1, Ordering::SeqCst);
                        match pub_id.as_str() {
                            "pub_plain_readme" => (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "text/plain; charset=utf-8")],
                                readme_plain.to_vec(),
                            )
                                .into_response(),
                            "pub_enc_roadmap" => {
                                let meta_b64 =
                                    BASE64_STANDARD.encode(serde_json::to_vec(&r_meta).unwrap());
                                (
                                    StatusCode::OK,
                                    [
                                        (
                                            header::CONTENT_TYPE,
                                            "application/octet-stream".to_string(),
                                        ),
                                        (
                                            header::HeaderName::from_static(
                                                "x-elektrine-soma-encrypted",
                                            ),
                                            "1".to_string(),
                                        ),
                                        (
                                            header::HeaderName::from_static(
                                                "x-elektrine-soma-meta",
                                            ),
                                            meta_b64,
                                        ),
                                    ],
                                    enc_blob,
                                )
                                    .into_response()
                            }
                            _ => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                }
            }),
        )
        .route(
            "/api/soma/upload",
            post({
                let uploads = uploaded_payloads.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let uploads = uploads.clone();
                    async move {
                        uploads.write().await.push(body);
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "ok": true,
                                "file": { "public_id": "pub_uploaded_budget" }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/{pub_id}",
            delete({
                let dels = deleted_ids.clone();
                move |Path(pub_id): Path<String>| {
                    let dels = dels.clone();
                    async move {
                        dels.write().await.push(pub_id);
                        (StatusCode::OK, Json(json!({ "ok": true }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/soma-dav/{user}/{*path}",
            put(|| async { StatusCode::FORBIDDEN.into_response() }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "cursor": "100", "changes": [], "soma": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, mock_app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let bridge_pw = cfg.bridge_password.clone();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    v_store.set_bridge_password(bridge_pw.clone());
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let vault = Arc::new(RwLock::new(v_store));

    let dav_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_l.local_addr().unwrap();
    tokio::spawn(run_webdav_server(dav_l, vault.clone()));

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some(session_tok.to_string());
        st.authenticated_user = Some(username.to_string());
        st.authenticated_user_id = Some(user_id);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(download_calls.load(Ordering::SeqCst), 2);
    {
        let v = vault.read().await;
        assert!(v.webdav_collections.contains("/files/Docs/"));
        assert!(v.webdav_collections.contains("/files/Projects/"));
        assert!(v.webdav_collections.contains("/files/Projects/2026/"));

        assert!(
            v.get_webdav_item("/files/Docs/readme.txt").is_none(),
            "Sovereign ZK session must refuse unencrypted Soma file downgrade"
        );

        let roadmap = v
            .unseal_webdav_payload("/files/Projects/2026/roadmap.md")
            .expect("nested encrypted Soma file must appear under decrypted folder path");
        assert_eq!(roadmap, roadmap_plain);
    }

    let calls_before_tick2 = download_calls.load(Ordering::SeqCst);
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert!(download_calls.load(Ordering::SeqCst) <= calls_before_tick2 + 1);

    let mut v_kms_store = VaultStore::new_locked();
    v_kms_store.set_bridge_password(bridge_pw.clone());
    v_kms_store
        .unlock_with_mdk(mdk, CustodyMode::StandardKms)
        .unwrap();
    let vault_kms = Arc::new(RwLock::new(v_kms_store));
    let state_kms = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state_kms.write().await;
        st.auth_token = Some(session_tok.to_string());
        st.authenticated_user = Some(username.to_string());
        st.authenticated_user_id = Some(user_id);
    }
    sync_daemon_once(&vault_kms, &cfg_arc, &state_kms)
        .await
        .unwrap();
    {
        let v = vault_kms.read().await;
        let readme = v
            .unseal_webdav_payload("/files/Docs/readme.txt")
            .expect("plaintext Soma file must appear in WebDAV for StandardKms");
        assert_eq!(readme, readme_plain);
    }
    *readme_present.write().await = false;
    sync_daemon_once(&vault_kms, &cfg_arc, &state_kms)
        .await
        .unwrap();
    assert!(
        vault_kms
            .read()
            .await
            .get_webdav_item("/files/Docs/readme.txt")
            .is_none(),
        "deleted remote Soma file must be removed from local WebDAV"
    );
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert!(
        vault
            .read()
            .await
            .get_webdav_item("/files/Projects/2026/roadmap.md")
            .is_some()
    );

    let budget_body = "Q1=50000\n";
    let put_resp = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "PUT /files/Projects/2026/budget.txt HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{budget_body}",
            budget_body.len()
        ),
    )
    .await;
    assert!(put_resp.starts_with("HTTP/1.1 201 Created"));

    let del_resp = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "DELETE /files/Projects/2026/roadmap.md HTTP/1.1\r\nHost: {dav_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(del_resp.starts_with("HTTP/1.1 200 OK"));

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();

    {
        let uploads = uploaded_payloads.read().await;
        assert_eq!(uploads.len(), 1);
        assert_eq!(uploads[0]["folder"].as_str(), Some("enc-top/enc-sub"));
        let raw_container = BASE64_STANDARD
            .decode(uploads[0]["data"].as_str().unwrap())
            .unwrap();
        assert_eq!(&raw_container[0..8], b"EKSOMA01");
        let meta_len = u32::from_be_bytes([
            raw_container[8],
            raw_container[9],
            raw_container[10],
            raw_container[11],
        ]) as usize;
        let uploaded_env: EnvelopeV3 =
            serde_json::from_slice(&raw_container[12..12 + meta_len]).unwrap();
        let bound_file_aad = json!({
            "kind": "file",
            "purpose": "elektrine-soma-meta",
            "uid": user_id.to_string(),
            "v": 3,
        });
        let opened_meta = envelope_v3_decrypt(&soma_key, &uploaded_env, &bound_file_aad)
            .expect("uploaded EKSOMA01 metadata must decrypt with uid+kind-bound browser AAD");
        let wrong_kind_aad = json!({
            "kind": "folder",
            "purpose": "elektrine-soma-meta",
            "uid": user_id.to_string(),
            "v": 3,
        });
        assert!(
            envelope_v3_decrypt(&soma_key, &uploaded_env, &wrong_kind_aad).is_err(),
            "file metadata must not decrypt under folder kind AAD"
        );
        assert!(
            envelope_v3_decrypt(&soma_key, &uploaded_env, &browser_meta_aad).is_err(),
            "uid+kind-bound file metadata must not decrypt under unbound legacy AAD"
        );
        let opened_json: serde_json::Value = serde_json::from_slice(&opened_meta).unwrap();
        assert_eq!(opened_json["filename"].as_str(), Some("budget.txt"));
    }

    assert_eq!(
        deleted_ids.read().await.as_slice(),
        &["pub_enc_roadmap".to_string()],
        "local WebDAV DELETE of synced ZK file must call DELETE /api/soma/:public_id"
    );
}

#[tokio::test]
async fn outbound_smtp_partitions_to_cc_bcc_and_isolates_bcc_envelopes() {
    use elektrine_core::{KeyEpoch, MasterVaultKey, unseal_mailbox_hybrid_v4};
    use elektrined::client::ElektrineApiClient;
    use elektrined::sync::build_outbound_email_payload_with_mailbox_key;

    let epoch = KeyEpoch::new(1).unwrap();
    let make_kp = || {
        let mvk = MasterVaultKey::generate().unwrap();
        let (pk, sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
        let pk_json = json!({
            "format": "elektrine-pqkem-pubkey-v1",
            "epoch": 1,
            "x25519_pub": BASE64_STANDARD.encode(pk.x25519_pk),
            "mlkem_ek": BASE64_STANDARD.encode(pk.mlkem768_ek),
        });
        (pk_json, sk)
    };

    let (sender_pub, sender_sk) = make_kp();
    let (to_pub, to_sk) = make_kp();
    let (cc_pub, cc_sk) = make_kp();
    let (bcc_pub, bcc_sk) = make_kp();

    let to_pub_val = to_pub.clone();
    let cc_pub_val = cc_pub.clone();
    let bcc_pub_val = bcc_pub.clone();

    let app = Router::new().route(
        "/api/emails/recipient-keys",
        post(move |Json(_body): Json<serde_json::Value>| {
            let t_pk = to_pub_val.clone();
            let c_pk = cc_pub_val.clone();
            let b_pk = bcc_pub_val.clone();
            async move {
                Json(json!({
                    "keys": {
                        "antifield@elektrine.com": { "pqkem_public_key": t_pk.to_string() },
                        "cc@elektrine.com": { "pqkem_public_key": c_pk.to_string() },
                        "secret@elektrine.com": { "pqkem_public_key": b_pk.to_string() }
                    }
                }))
            }
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let api_client = ElektrineApiClient::new(&format!("http://{addr}"));
    let raw_rfc822 = concat!(
        "From: alice@elektrine.com\r\n",
        "To: antifield@elektrine.com\r\n",
        "Cc: cc@elektrine.com\r\n",
        "Subject: Mixed CC and BCC\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Body for mixed recipients\r\n"
    );

    let recipients = vec![
        "antifield@elektrine.com".to_string(),
        "cc@elektrine.com".to_string(),
        "secret@elektrine.com".to_string(),
    ];

    let payload = build_outbound_email_payload_with_mailbox_key(
        &api_client,
        "test-token",
        None,
        Some(&sender_pub),
        Some(42),
        "alice@elektrine.com",
        &recipients,
        "Mixed CC and BCC",
        "Body for mixed recipients",
        Some(raw_rfc822.as_bytes()),
    )
    .await
    .unwrap();

    assert_eq!(payload["to"], json!(["antifield@elektrine.com"]));
    assert_eq!(payload["cc"], json!(["cc@elektrine.com"]));
    assert_eq!(payload["bcc"], json!(["secret@elektrine.com"]));
    assert_eq!(payload["subject"], json!("Encrypted message"));
    assert_eq!(payload["body"], json!(""));

    let unseal_env = |env: &serde_json::Value, sk: &elektrine_core::HybridSecretKeyBundle| {
        let blob = BASE64_STANDARD
            .decode(env["blob"].as_str().unwrap())
            .unwrap();
        let plain = unseal_mailbox_hybrid_v4(sk, &blob, "message").unwrap();
        serde_json::from_slice::<serde_json::Value>(&plain).unwrap()
    };

    let sender_msg = unseal_env(&payload["client_encrypted_payload"], &sender_sk);
    assert_eq!(sender_msg["to"], json!("antifield@elektrine.com"));
    assert_eq!(sender_msg["cc"], json!("cc@elektrine.com"));
    assert_eq!(sender_msg["bcc"], json!("secret@elektrine.com"));
    let wire_mid = payload["message_id"]
        .as_str()
        .expect("wire message_id must always be set");
    assert!(wire_mid.starts_with('<') && wire_mid.ends_with("@elektrine.com>"));
    let inner_mid = sender_msg["message_id"]
        .as_str()
        .expect("inner message_id must always be set");
    assert!(inner_mid.starts_with('<') && inner_mid.ends_with("@elektrine.com>"));

    let to_msg = unseal_env(
        &payload["recipient_envelopes"]["antifield@elektrine.com"],
        &to_sk,
    );
    assert_eq!(to_msg["to"], json!("antifield@elektrine.com"));
    assert_eq!(to_msg["cc"], json!("cc@elektrine.com"));
    assert_eq!(to_msg["message_id"].as_str(), Some(inner_mid));
    assert!(
        to_msg.get("bcc").is_none(),
        "To recipient envelope must never leak BCC addresses"
    );

    let cc_msg = unseal_env(
        &payload["recipient_envelopes"]["cc@elektrine.com"],
        &cc_sk,
    );
    assert_eq!(cc_msg["to"], json!("antifield@elektrine.com"));
    assert_eq!(cc_msg["cc"], json!("cc@elektrine.com"));
    assert_eq!(cc_msg["message_id"].as_str(), Some(inner_mid));
    assert!(
        cc_msg.get("bcc").is_none(),
        "Cc recipient envelope must never leak BCC addresses"
    );

    let bcc_msg = unseal_env(
        &payload["recipient_envelopes"]["secret@elektrine.com"],
        &bcc_sk,
    );
    assert_eq!(bcc_msg["to"], json!("antifield@elektrine.com"));
    assert_eq!(bcc_msg["cc"], json!("cc@elektrine.com"));
    assert_eq!(bcc_msg["bcc"], json!("secret@elektrine.com"));
    assert_eq!(bcc_msg["message_id"].as_str(), Some(inner_mid));

    // H04: Mixed internal E2EE + unsealed external recipient MUST fail closed when
    // mta-outbound seal keys are unavailable instead of downgrading to plaintext.
    let mixed_external_raw = concat!(
        "From: alice@elektrine.com\r\n",
        "To: antifield@elektrine.com\r\n",
        "Cc: alice@example.net\r\n",
        "Subject: Mixed External\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Body for mixed external\r\n"
    );
    let mixed_external_rcpts = vec![
        "antifield@elektrine.com".to_string(),
        "alice@example.net".to_string(),
        "secret@elektrine.com".to_string(),
    ];
    let err = build_outbound_email_payload_with_mailbox_key(
        &api_client,
        "test-token",
        None,
        Some(&sender_pub),
        Some(42),
        "alice@elektrine.com",
        &mixed_external_rcpts,
        "Mixed External",
        "Body for mixed external",
        Some(mixed_external_raw.as_bytes()),
    )
    .await
    .unwrap_err();
    assert!(
        err.contains("outbound_seal_keys_unavailable"),
        "expected fail-closed outbound seal error, got: {err}"
    );
}

#[tokio::test]
async fn sync_and_imap_strip_placeholder_cc_and_bcc_while_keeping_real_decrypted_recipients() {
    use elektrine_core::{KeyEpoch, MasterVaultKey, seal_mailbox_hybrid_v4};

    let epoch = KeyEpoch::new(1).unwrap();
    let mdk = [0x61u8; 32];
    let mut mvk_seed = mdk;
    let mvk = MasterVaultKey::from_raw_zeroizing(&mut mvk_seed);
    let (pk, _sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();

    let seal_msg = |inner: serde_json::Value| {
        let bytes = serde_json::to_vec(&inner).unwrap();
        let sealed = seal_mailbox_hybrid_v4(
            epoch,
            &pk.x25519_pk,
            &pk.mlkem768_ek,
            &bytes,
            "message",
            512,
        )
        .unwrap();
        json!({
            "version": 4,
            "format": "hybrid_x25519_mlkem768_xchacha20",
            "kind": "message",
            "epoch": sealed.epoch,
            "aad_context": {
                "kind": "message",
                "purpose": "elektrine-private-mailbox",
                "suite": "hybrid_x25519_mlkem768_xchacha20",
                "version": 4
            },
            "blob": BASE64_STANDARD.encode(sealed.blob)
        })
    };

    let env_no_cc = seal_msg(json!({
        "context": { "kind": "message", "version": 4 },
        "from": "alice@elektrine.com",
        "to": "alice@elektrine.com",
        "subject": "Direct only",
        "text_body": "No CC or BCC on this message"
    }));
    let env_with_cc_bcc = seal_msg(json!({
        "context": { "kind": "message", "version": 4 },
        "from": "alice@elektrine.com",
        "to": "antifield@elektrine.com",
        "cc": "alice@example.net",
        "bcc": "secret@elektrine.com",
        "subject": "Real CC and BCC",
        "text_body": "Sent message with real CC and BCC"
    }));

    let app = Router::new()
        .route(
            "/api/mailbox",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "mailbox": {
                            "email": "alice@elektrine.com",
                            "private_storage": { "enabled": true, "configured": true }
                        }
                    })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 1, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|uri: axum::http::Uri| async move {
                let q = uri.query().unwrap_or("");
                if q.contains("folder=sent") {
                    return (
                        StatusCode::OK,
                        Json(json!({
                            "emails": [{
                                "id": "sent-cc-bcc",
                                "subject": "Encrypted message",
                                "from": "Encrypted sender",
                                "to": "Encrypted recipients",
                                "cc": "Encrypted recipients",
                                "bcc": "Encrypted recipients",
                                "private_encrypted": true
                            }]
                        })),
                    )
                        .into_response();
                }
                if q.contains("folder=") && !q.contains("folder=inbox") {
                    return (StatusCode::OK, Json(json!({ "emails": [] }))).into_response();
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "emails": [{
                            "id": "inbox-no-cc",
                            "subject": "Encrypted message",
                            "from": "Encrypted sender",
                            "to": "Encrypted recipients",
                            "cc": "Encrypted recipients",
                            "private_encrypted": true
                        }]
                    })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails/{id}",
            get({
                let env1 = env_no_cc.clone();
                let env2 = env_with_cc_bcc.clone();
                move |Path(id): Path<String>| {
                    let env1 = env1.clone();
                    let env2 = env2.clone();
                    async move {
                        let email_json = if id == "inbox-no-cc" {
                            json!({
                                "id": "inbox-no-cc",
                                "subject": "Encrypted message",
                                "from": "Encrypted sender",
                                "to": "Encrypted recipients",
                                "cc": "Encrypted recipients",
                                "bcc": "Encrypted recipients",
                                "private_encrypted": true,
                                "client_encrypted_payload": env1
                            })
                        } else {
                            json!({
                                "id": "sent-cc-bcc",
                                "subject": "Encrypted message",
                                "from": "Encrypted sender",
                                "to": "Encrypted recipients",
                                "cc": "Encrypted recipients",
                                "bcc": "Encrypted recipients",
                                "private_encrypted": true,
                                "client_encrypted_payload": env2
                            })
                        };
                        (StatusCode::OK, Json(json!({ "email": email_json }))).into_response()
                    }
                }
            }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_l.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_l, app).await;
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: format!("http://{mock_addr}"),
        ..Default::default()
    };
    let bridge_pw = cfg.bridge_password.clone();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    v_store.set_bridge_password(bridge_pw.clone());
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let vault = Arc::new(RwLock::new(v_store));

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("tok-cc-test".to_string());
        st.authenticated_user = Some("alice".to_string());
        st.authenticated_user_id = Some(77);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();

    {
        let v = vault.read().await;
        let inbox = v.list_mail("INBOX");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].cc, None);
        assert_eq!(inbox[0].bcc, None);
        let inbox_rfc = String::from_utf8(inbox[0].to_rfc822()).unwrap();
        assert!(!inbox_rfc.contains("Encrypted recipients"));
        assert!(!inbox_rfc.contains("\r\nCc:"));
        assert!(!inbox_rfc.contains("\r\nBcc:"));

        let sent = v.list_mail("Sent");
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].cc.as_deref(), Some("alice@example.net"));
        assert_eq!(sent[0].bcc.as_deref(), Some("secret@elektrine.com"));
        let sent_rfc = String::from_utf8(sent[0].to_rfc822()).unwrap();
        assert!(!sent_rfc.contains("Encrypted recipients"));
        assert!(sent_rfc.contains("Cc: alice@example.net\r\n"));
        assert!(sent_rfc.contains("Bcc: secret@elektrine.com\r\n"));
    }

    let imap_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_addr = imap_l.local_addr().unwrap();
    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = elektrined::imap::run_imap_server(imap_l, v_clone).await;
    });

    let stream = TcpStream::connect(imap_addr).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();

    let run_imap_cmd = |cmd: String| async move { cmd };
    let _ = run_imap_cmd;

    w.write_all(format!("a1 LOGIN alice {}\r\na2 SELECT INBOX\r\na3 FETCH 1 (ENVELOPE)\r\na4 SELECT Sent\r\na5 FETCH 1 (ENVELOPE)\r\na6 LOGOUT\r\n", *bridge_pw).as_bytes())
        .await
        .unwrap();
    w.flush().await.unwrap();

    let mut transcript = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.unwrap();
        if n == 0 {
            break;
        }
        transcript.push_str(&line);
        if line.starts_with("a6 OK") {
            break;
        }
    }

    assert!(
        !transcript.contains("Encrypted recipients"),
        "IMAP ENVELOPE must never expose 'Encrypted recipients': {transcript}"
    );
    assert!(transcript.contains("\"Direct only\""));
    assert!(transcript.contains("\"alice\" \"example.net\""));
    assert!(transcript.contains("\"secret\" \"elektrine.com\""));
}

#[tokio::test]
async fn syncs_drafts_trash_archive_spam_and_custom_folders_bidirectionally_over_imap() {
    let mut mdk = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);

    #[derive(Default)]
    struct ServerMock {
        moved_to_trash: bool,
        inbox_flagged: bool,
        saved_drafts: Vec<serde_json::Value>,
        deleted_ids: Vec<String>,
        created_folders: Vec<String>,
    }

    let server_state = Arc::new(std::sync::Mutex::new(ServerMock::default()));
    let srv_for_list = server_state.clone();
    let srv_for_folders_get = server_state.clone();
    let srv_for_folders_post = server_state.clone();
    let srv_for_draft = server_state.clone();
    let srv_for_update = server_state.clone();
    let srv_for_delete = server_state.clone();

    let app = Router::new()
        .route(
            "/api/email-folders",
            get(move || {
                let st = srv_for_folders_get.lock().unwrap();
                let mut folders = vec![json!({ "id": 42, "name": "Tax Lawyer" })];
                for (idx, name) in st.created_folders.iter().enumerate() {
                    folders.push(json!({ "id": 100 + idx as u64, "name": name }));
                }
                async move {
                    (
                        StatusCode::OK,
                        Json(json!({ "folders": folders, "categories": ["feed"] })),
                    )
                }
            })
            .post(move |Json(body): Json<serde_json::Value>| {
                let name = body
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let mut st = srv_for_folders_post.lock().unwrap();
                st.created_folders.push(name.clone());
                let id = 100 + st.created_folders.len() as u64 - 1;
                async move {
                    (
                        StatusCode::CREATED,
                        Json(json!({ "folder": { "id": id, "name": name } })),
                    )
                }
            }),
        )
        .route(
            "/api/emails",
            get(move |uri: axum::http::Uri| {
                let query = uri.query().unwrap_or("").to_string();
                let folder = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("folder="))
                    .unwrap_or("inbox")
                    .replace("%3A", ":");
                let st = srv_for_list.lock().unwrap();
                let moved_to_trash = st.moved_to_trash;
                let inbox_flagged = st.inbox_flagged;
                let has_client_draft = !st.saved_drafts.is_empty()
                    && !st.deleted_ids.iter().any(|d| d == "srv-draft-new");
                drop(st);

                async move {
                    let emails = match folder.as_str() {
                        "inbox" => {
                            if moved_to_trash {
                                vec![]
                            } else {
                                vec![json!({
                                    "id": "msg-inbox-1",
                                    "from": "alice@elektrine.com",
                                    "to": "alice@elektrine.com",
                                    "subject": "Inbox item",
                                    "text_body": "Hello inbox",
                                    "read": false,
                                    "flagged": inbox_flagged,
                                    "status": "received"
                                })]
                            }
                        }
                        "drafts" => {
                            let mut v = vec![json!({
                                "id": "msg-draft-1",
                                "from": "alice@elektrine.com",
                                "to": "counsel@firm.example",
                                "subject": "Server Draft",
                                "text_body": "Work in progress",
                                "status": "draft",
                                "read": true
                            })];
                            if has_client_draft {
                                v.push(json!({
                                    "id": "srv-draft-new",
                                    "from": "alice@elektrine.com",
                                    "to": "bob@elektrine.com",
                                    "subject": "Encrypted message",
                                    "status": "draft",
                                    "read": true
                                }));
                            }
                            v
                        }
                        "trash" => {
                            let mut v = vec![json!({
                                "id": "msg-trash-1",
                                "from": "old@example.com",
                                "to": "alice@elektrine.com",
                                "subject": "Trashed note",
                                "text_body": "In trash",
                                "deleted": true,
                                "read": true
                            })];
                            if moved_to_trash {
                                v.push(json!({
                                    "id": "msg-inbox-1",
                                    "from": "alice@elektrine.com",
                                    "to": "alice@elektrine.com",
                                    "subject": "Inbox item",
                                    "text_body": "Hello inbox",
                                    "deleted": true,
                                    "read": true
                                }));
                            }
                            v
                        }
                        "archived" => vec![json!({
                            "id": "msg-arch-1",
                            "from": "bank@example.com",
                            "to": "alice@elektrine.com",
                            "subject": "Archived statement",
                            "text_body": "Archived body",
                            "archived": true,
                            "read": true
                        })],
                        "spam" => vec![json!({
                            "id": "msg-spam-1",
                            "from": "promo@spam.example",
                            "to": "alice@elektrine.com",
                            "subject": "Spam offer",
                            "text_body": "Spam body",
                            "spam": true,
                            "read": false
                        })],
                        "feed" => vec![json!({
                            "id": "msg-feed-1",
                            "from": "news@digest.example",
                            "to": "alice@elektrine.com",
                            "subject": "Weekly Digest",
                            "text_body": "Digest body",
                            "category": "feed",
                            "read": false
                        })],
                        "folder:42" => vec![json!({
                            "id": "msg-tax-1",
                            "from": "cpa@firm.example",
                            "to": "alice@elektrine.com",
                            "subject": "2026 Return",
                            "text_body": "Tax documents",
                            "folder_id": 42,
                            "read": true
                        })],
                        _ => vec![],
                    };
                    (
                        StatusCode::OK,
                        Json(json!({
                            "emails": emails,
                            "folder": folder,
                            "page": 1,
                            "limit": 50,
                            "total_count": emails.len(),
                            "total_pages": 1,
                            "has_next": false,
                            "has_prev": false
                        })),
                    )
                }
            }),
        )
        .route(
            "/api/mailbox",
            get(|| async { Json(json!({ "mailbox": {} })) }),
        )
        .route(
            "/api/emails/drafts",
            post(move |Json(body): Json<serde_json::Value>| {
                let email_obj = body.get("email").cloned().unwrap_or(json!({}));
                srv_for_draft.lock().unwrap().saved_drafts.push(email_obj);
                async move {
                    (
                        StatusCode::OK,
                        Json(json!({
                            "email": {
                                "id": "srv-draft-new",
                                "status": "draft"
                            }
                        })),
                    )
                }
            }),
        )
        .route(
            "/api/emails/{id}",
            axum::routing::put(
                move |Path(id): Path<String>, Json(patch): Json<serde_json::Value>| {
                    let mut st = srv_for_update.lock().unwrap();
                    if id == "msg-inbox-1" {
                        if patch.get("folder").and_then(|v| v.as_str()) == Some("trash") {
                            st.moved_to_trash = true;
                        }
                        if let Some(f) = patch.get("flagged").and_then(|v| v.as_bool()) {
                            st.inbox_flagged = f;
                        }
                    }
                    async move { (StatusCode::OK, Json(json!({ "email": { "id": id } }))) }
                },
            )
            .delete(move |Path(id): Path<String>| {
                srv_for_delete.lock().unwrap().deleted_ids.push(id);
                async move { (StatusCode::OK, Json(json!({ "ok": true }))) }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async { (StatusCode::OK, Json(json!({ "version": 1, "changes": [] }))) }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let cfg = Config {
        server_url: format!("http://{mock_addr}"),
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        trusted_kt_pubkey_b64: None,
        trusted_kt_witnesses: Vec::new(),
        kt_witness_quorum: 0,
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    let bridge_pw = "folder-sync-pw".to_string();
    v_store.set_bridge_password(bridge_pw.clone());
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let vault = Arc::new(RwLock::new(v_store));

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("tok-folders".to_string());
        st.authenticated_user = Some("alice".to_string());
        st.authenticated_user_id = Some(88);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let v = vault.read().await;
        assert_eq!(v.list_mail("INBOX").len(), 1);
        assert_eq!(v.list_mail("Drafts").len(), 1);
        assert!(v.list_mail("Drafts")[0].flags.contains("\\Draft"));
        assert_eq!(v.list_mail("Trash").len(), 1);
        assert_eq!(v.list_mail("Archive").len(), 1);
        assert_eq!(v.list_mail("Spam").len(), 1);
        assert_eq!(v.list_mail("Feed").len(), 1);
        assert_eq!(v.list_mail("Tax Lawyer").len(), 1);
        assert_eq!(v.list_mail("Tax Lawyer")[0].subject, "2026 Return");
    }

    let imap_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_addr = imap_l.local_addr().unwrap();
    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = elektrined::imap::run_imap_server(imap_l, v_clone).await;
    });

    let stream = TcpStream::connect(imap_addr).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();
    assert!(banner.contains("MOVE") && banner.contains("SPECIAL-USE"));

    let raw_draft = "From: alice@elektrine.com\r\nTo: bob@elektrine.com\r\nSubject: Local IMAP Draft\r\n\r\nDraft body from Apple Mail\r\n";
    let cmds = format!(
        "b1 LOGIN alice {bridge_pw}\r\n\
         b2 LIST \"\" \"*\"\r\n\
         b3 CREATE \"Medical\"\r\n\
         b4 APPEND \"Drafts\" (\\Seen \\Draft) {{{}+}}\r\n{raw_draft}\r\n\
         b5 SELECT \"INBOX\"\r\n\
         b6 UID STORE 1 +FLAGS (\\Flagged)\r\n\
         b7 UID MOVE 1 \"Trash\"\r\n\
         b8 LOGOUT\r\n",
        raw_draft.len()
    );
    w.write_all(cmds.as_bytes()).await.unwrap();
    w.flush().await.unwrap();

    let mut imap_out = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap() == 0 {
            break;
        }
        imap_out.push_str(&line);
        if line.starts_with("b8 OK") {
            break;
        }
    }
    assert!(imap_out.contains("(\\HasNoChildren \\Drafts) \"/\" \"Drafts\""));
    assert!(imap_out.contains("(\\HasNoChildren \\Trash) \"/\" \"Trash\""));
    assert!(imap_out.contains("(\\HasNoChildren \\Junk) \"/\" \"Spam\""));
    assert!(imap_out.contains("b7 OK MOVE completed"));

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let st = server_state.lock().unwrap();
        assert!(st.moved_to_trash, "IMAP MOVE to Trash must sync to server");
        assert!(
            st.inbox_flagged,
            "IMAP +FLAGS (\\Flagged) must sync to server"
        );
        assert_eq!(st.created_folders, vec!["Medical".to_string()]);
        assert_eq!(
            st.saved_drafts.len(),
            1,
            "IMAP APPEND Drafts must sync to server"
        );
        assert!(
            st.saved_drafts[0].get("client_encrypted_payload").is_some(),
            "Synced draft must be client-side E2EE sealed"
        );
        assert_eq!(
            st.saved_drafts[0].get("subject").and_then(|v| v.as_str()),
            Some("Encrypted message")
        );
    }

    {
        let v = vault.read().await;
        assert_eq!(v.list_mail("INBOX").len(), 0);
        assert_eq!(v.list_mail("Trash").len(), 2);
        let drafts = v.list_mail("Drafts");
        assert_eq!(drafts.len(), 2);
        assert!(
            drafts
                .iter()
                .any(|d| d.id == "srv-draft-new" && d.subject == "Local IMAP Draft"),
            "Local draft must be rekeyed to server ID while keeping decrypted local subject"
        );
    }
}

#[tokio::test]
async fn calendar_api_tree_syncs_zk_events_reconciles_deletes_and_seals_caldav_puts_with_browser_aad()
 {
    use axum::routing::put;
    use elektrined::webdav::run_webdav_server;

    let mdk = [0x6Bu8; 32];
    let cal_key = derive_feature_subkey(&mdk, "calendar");
    let user_id = 314u64;
    let session_tok = "zk_cal_api_tok";
    let username = "cal_zk_user";

    let cal_rid = "cal-rid-primary";
    let cal_meta_env = envelope_v3_encrypt(
        &cal_key,
        serde_json::to_vec(&json!({
            "name": "Default",
            "description": null,
            "timezone": "UTC",
            "color": "#1f5f99"
        }))
        .unwrap()
        .as_slice(),
        &json!({
            "field": "calendar",
            "purpose": "calendar",
            "rid": cal_rid,
            "uid": user_id,
            "v": 3
        }),
        Some(512),
    )
    .unwrap();

    let web_timed_uid = "web-evt-timed-1";
    let web_timed_env = envelope_v3_encrypt(
        &cal_key,
        serde_json::to_vec(&json!({
            "uid": web_timed_uid,
            "summary": "Encrypted Architecture Review",
            "description": "Zero-knowledge sync test",
            "location": "Signal Room",
            "dtstart": "2026-11-20T15:00:00Z",
            "dtend": "2026-11-20T16:00:00Z",
            "all_day": false,
            "timezone": "UTC",
            "duration": null,
            "rrule": "FREQ=WEEKLY;BYDAY=FR",
            "attendees": [],
            "alarms": []
        }))
        .unwrap()
        .as_slice(),
        &json!({
            "field": "event",
            "purpose": "calendar",
            "rid": web_timed_uid,
            "uid": user_id,
            "v": 3
        }),
        Some(512),
    )
    .unwrap();

    let web_allday_uid = "web-evt-allday-2";
    let web_allday_env = envelope_v3_encrypt(
        &cal_key,
        serde_json::to_vec(&json!({
            "uid": web_allday_uid,
            "summary": "Founder Retreat",
            "description": null,
            "location": null,
            "dtstart": "2026-11-26T00:00:00Z",
            "dtend": "2026-11-27T00:00:00Z",
            "all_day": true,
            "timezone": "UTC",
            "duration": null,
            "rrule": null,
            "attendees": [],
            "alarms": []
        }))
        .unwrap()
        .as_slice(),
        &json!({
            "field": "event",
            "purpose": "calendar",
            "rid": web_allday_uid,
            "uid": user_id,
            "v": 3
        }),
        Some(512),
    )
    .unwrap();

    struct MockCalServer {
        events: Vec<serde_json::Value>,
        created_payloads: Vec<serde_json::Value>,
        updated_payloads: Vec<(String, serde_json::Value)>,
        deleted_ids: Vec<String>,
        plaintext_caldav_hits: usize,
    }

    let cal_srv = Arc::new(std::sync::Mutex::new(MockCalServer {
        events: vec![
            json!({
                "id": "pub_ev_timed_1",
                "calendar_id": "pub_cal_default",
                "uid": web_timed_uid,
                "etag": "etag-1",
                "summary": "Encrypted event",
                "dtstart": "1970-01-01T00:00:00Z",
                "encrypted_envelope": {
                    "version": web_timed_env.version,
                    "algorithm": web_timed_env.algorithm,
                    "iv": web_timed_env.iv,
                    "ciphertext": web_timed_env.ciphertext,
                    "rid": web_timed_uid,
                }
            }),
            json!({
                "id": "pub_ev_allday_2",
                "calendar_id": "pub_cal_default",
                "uid": web_allday_uid,
                "etag": "etag-2",
                "summary": "Encrypted event",
                "dtstart": "1970-01-01T00:00:00Z",
                "encrypted_envelope": {
                    "version": web_allday_env.version,
                    "algorithm": web_allday_env.algorithm,
                    "iv": web_allday_env.iv,
                    "ciphertext": web_allday_env.ciphertext,
                    "rid": web_allday_uid,
                }
            }),
        ],
        created_payloads: Vec::new(),
        updated_payloads: Vec::new(),
        deleted_ids: Vec::new(),
        plaintext_caldav_hits: 0,
    }));

    let mock_app = Router::new()
        .route(
            "/api/calendars",
            get({
                let cal_meta = cal_meta_env.clone();
                move |headers: HeaderMap| {
                    let cal_meta = cal_meta.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        (
                            StatusCode::OK,
                            Json(json!({
                                "data": {
                                    "calendars": [{
                                        "id": "pub_cal_default",
                                        "name": "Encrypted calendar",
                                        "is_default": true,
                                        "color": "#1f5f99",
                                        "encrypted_envelope": {
                                            "version": cal_meta.version,
                                            "algorithm": cal_meta.algorithm,
                                            "iv": cal_meta.iv,
                                            "ciphertext": cal_meta.ciphertext,
                                            "rid": cal_rid,
                                        }
                                    }]
                                }
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/calendars/{cal_id}/events",
            get({
                let srv = cal_srv.clone();
                move |Path(cal_id): Path<String>, headers: HeaderMap| {
                    let srv = srv.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        assert_eq!(cal_id, "pub_cal_default");
                        let evs = srv.lock().unwrap().events.clone();
                        (
                            StatusCode::OK,
                            Json(json!({
                                "data": {
                                    "events": evs
                                }
                            })),
                        )
                            .into_response()
                    }
                }
            })
            .post({
                let srv = cal_srv.clone();
                move |Path(cal_id): Path<String>,
                      headers: HeaderMap,
                      Json(body): Json<serde_json::Value>| {
                    let srv = srv.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        assert_eq!(cal_id, "pub_cal_default");
                        let uid = body
                            .get("uid")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let new_ev = json!({
                            "id": "pub_ev_desktop_created",
                            "calendar_id": "pub_cal_default",
                            "uid": uid,
                            "etag": "etag-created",
                            "summary": "Encrypted event",
                            "dtstart": "1970-01-01T00:00:00Z",
                            "encrypted_envelope": body.get("encrypted_envelope").cloned().unwrap_or(json!(null))
                        });
                        {
                            let mut g = srv.lock().unwrap();
                            g.created_payloads.push(body);
                            g.events.push(new_ev.clone());
                        }
                        (StatusCode::CREATED, Json(json!({ "data": { "event": new_ev } })))
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/events/{ev_id}",
            put({
                let srv = cal_srv.clone();
                move |Path(ev_id): Path<String>,
                      headers: HeaderMap,
                      Json(body): Json<serde_json::Value>| {
                    let srv = srv.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        let mut updated_out = json!(null);
                        {
                            let mut g = srv.lock().unwrap();
                            g.updated_payloads.push((ev_id.clone(), body.clone()));
                            for ev in &mut g.events {
                                if ev.get("id").and_then(|v| v.as_str()) == Some(ev_id.as_str()) {
                                    ev["etag"] = json!("etag-updated");
                                    ev["encrypted_envelope"] =
                                        body.get("encrypted_envelope").cloned().unwrap_or(json!(null));
                                    updated_out = ev.clone();
                                }
                            }
                        }
                        (StatusCode::OK, Json(json!({ "data": { "event": updated_out } })))
                            .into_response()
                    }
                }
            })
            .delete({
                let srv = cal_srv.clone();
                move |Path(ev_id): Path<String>, headers: HeaderMap| {
                    let srv = srv.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        {
                            let mut g = srv.lock().unwrap();
                            g.deleted_ids.push(ev_id.clone());
                            g.events
                                .retain(|ev| ev.get("id").and_then(|v| v.as_str()) != Some(&ev_id));
                        }
                        (StatusCode::OK, Json(json!({ "data": { "message": "Event deleted" } })))
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/calendars/{user}/{cal}/{uid}",
            put({
                let srv = cal_srv.clone();
                move || {
                    let srv = srv.clone();
                    async move {
                        srv.lock().unwrap().plaintext_caldav_hits += 1;
                        StatusCode::FORBIDDEN.into_response()
                    }
                }
            })
            .delete({
                let srv = cal_srv.clone();
                move || {
                    let srv = srv.clone();
                    async move {
                        srv.lock().unwrap().plaintext_caldav_hits += 1;
                        StatusCode::FORBIDDEN.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 10, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, mock_app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let bridge_pw = cfg.bridge_password.clone();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    v_store.set_bridge_password(bridge_pw.clone());
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let vault = Arc::new(RwLock::new(v_store));

    let dav_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_l.local_addr().unwrap();
    let v_for_dav = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(dav_l, v_for_dav).await;
    });

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some(session_tok.to_string());
        st.authenticated_user = Some(username.to_string());
        st.authenticated_user_id = Some(user_id);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let v = vault.read().await;
        let timed_ics = String::from_utf8(
            v.unseal_webdav_payload(&format!("/calendars/default/{web_timed_uid}.ics"))
                .expect("expected timed ZK event in /calendars/default/"),
        )
        .unwrap();
        assert!(timed_ics.contains("SUMMARY:Encrypted Architecture Review"));
        assert!(timed_ics.contains("RRULE:FREQ=WEEKLY;BYDAY=FR"));

        let allday_ics = String::from_utf8(
            v.unseal_webdav_payload(&format!("/calendars/default/{web_allday_uid}.ics"))
                .expect("expected all-day ZK event in /calendars/default/"),
        )
        .unwrap();
        assert!(allday_ics.contains("SUMMARY:Founder Retreat"));
        assert!(allday_ics.contains("DTSTART;VALUE=DATE:20261126"));
        assert!(allday_ics.contains("DTEND;VALUE=DATE:20261127"));
    }

    let tb_ical = concat!(
        "BEGIN:VCALENDAR\r\n",
        "VERSION:2.0\r\n",
        "BEGIN:VTIMEZONE\r\n",
        "TZID:America/New_York\r\n",
        "BEGIN:STANDARD\r\n",
        "TZOFFSETTO:-0500\r\n",
        "RRULE:FREQ=YEARLY;BYMONTH=11;BYDAY=1SU\r\n",
        "END:STANDARD\r\n",
        "BEGIN:DAYLIGHT\r\n",
        "TZOFFSETTO:-0400\r\n",
        "RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=2SU\r\n",
        "END:DAYLIGHT\r\n",
        "END:VTIMEZONE\r\n",
        "BEGIN:VEVENT\r\n",
        "UID:tb-ny-event-1\r\n",
        "DTSTART;TZID=America/New_York:20261123T093000\r\n",
        "DTEND;TZID=America/New_York:20261123T103000\r\n",
        "SUMMARY:Thunderbird Planning\r\n",
        "DESCRIPTION:Real event body\\nSecond line\r\n",
        "LOCATION:NYC Office\r\n",
        "BEGIN:VALARM\r\n",
        "ACTION:DISPLAY\r\n",
        "DESCRIPTION:Reminder alarm text must not clobber event description\r\n",
        "TRIGGER:-PT15M\r\n",
        "END:VALARM\r\n",
        "END:VEVENT\r\n",
        "END:VCALENDAR\r\n"
    );
    let put_resp = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "PUT /calendars/default/tb-ny-event-1.ics HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tb_ical}",
            tb_ical.len()
        ),
    )
    .await;
    assert!(put_resp.starts_with("HTTP/1.1 201 Created"));

    let del_resp = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "DELETE /calendars/default/{web_allday_uid}.ics HTTP/1.1\r\nHost: {dav_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(del_resp.starts_with("HTTP/1.1 200 OK"));

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let g = cal_srv.lock().unwrap();
        assert_eq!(
            g.plaintext_caldav_hits, 0,
            "ZK calendar sync must never send plaintext CalDAV requests when /api/calendars is active"
        );
        assert_eq!(g.deleted_ids, vec!["pub_ev_allday_2".to_string()]);
        assert_eq!(g.created_payloads.len(), 1);

        let expected_opaque_ev_uid =
            elektrined::sync::derive_opaque_zk_uid(&cal_key, "tb-ny-event-1");
        assert_ne!(expected_opaque_ev_uid, "tb-ny-event-1");
        let created = &g.created_payloads[0];
        assert!(created.get("summary").is_none());
        assert_eq!(
            created.get("uid").and_then(|v| v.as_str()),
            Some(expected_opaque_ev_uid.as_str())
        );
        let env_val = created
            .get("encrypted_envelope")
            .expect("expected encrypted_envelope");
        assert_eq!(
            env_val.get("rid").and_then(|v| v.as_str()),
            Some(expected_opaque_ev_uid.as_str())
        );
        let env: elektrined::crypto::envelope::EnvelopeV3 =
            serde_json::from_value(env_val.clone()).unwrap();
        let dec_bytes = elektrined::crypto::envelope::envelope_v3_decrypt(
            &cal_key,
            &env,
            &json!({
                "field": "event",
                "purpose": "calendar",
                "rid": expected_opaque_ev_uid,
                "uid": user_id,
                "v": 3
            }),
        )
        .expect("browser eventAad must open daemon-sealed event");
        let dec_json: serde_json::Value = serde_json::from_slice(&dec_bytes).unwrap();
        assert_eq!(dec_json["uid"], "tb-ny-event-1");
        assert_eq!(dec_json["summary"], "Thunderbird Planning");
        assert_eq!(dec_json["description"], "Real event body\nSecond line");
        assert_eq!(dec_json["location"], "NYC Office");
        assert_eq!(dec_json["timezone"], "America/New_York");
        assert_eq!(dec_json["dtstart"], "2026-11-23T14:30:00Z");
        assert_eq!(dec_json["dtend"], "2026-11-23T15:30:00Z");
    }

    let updated_tb_ical = tb_ical.replace("Thunderbird Planning", "Thunderbird Planning Updated");
    let put_upd_resp = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "PUT /calendars/default/tb-ny-event-1.ics HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{updated_tb_ical}",
            updated_tb_ical.len()
        ),
    )
    .await;
    assert!(put_upd_resp.starts_with("HTTP/1.1 204 No Content"));

    {
        let mut g = cal_srv.lock().unwrap();
        g.events
            .retain(|ev| ev.get("id").and_then(|v| v.as_str()) != Some("pub_ev_timed_1"));
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let g = cal_srv.lock().unwrap();
        assert_eq!(g.updated_payloads.len(), 1);
        assert_eq!(g.updated_payloads[0].0, "pub_ev_desktop_created");
    }
    {
        let v = vault.read().await;
        assert!(
            v.get_webdav_item(&format!("/calendars/default/{web_timed_uid}.ics"))
                .is_none(),
            "Server-deleted event must be removed from local CalDAV collection"
        );
        let kept_ics = String::from_utf8(
            v.unseal_webdav_payload("/calendars/default/tb-ny-event-1.ics")
                .unwrap(),
        )
        .unwrap();
        assert!(kept_ics.contains("Thunderbird Planning Updated"));
        assert!(kept_ics.contains("BEGIN:VALARM"));
    }
}

#[tokio::test]
async fn contacts_api_tree_syncs_zk_contacts_reconciles_deletes_and_seals_carddav_puts_with_browser_aad()
 {
    use axum::routing::put;
    use elektrined::webdav::run_webdav_server;

    let mdk = [0x7Cu8; 32];
    let contacts_key = derive_feature_subkey(&mdk, "contacts");
    let user_id = 404u64;
    let session_tok = "zk_contacts_api_tok";
    let username = "contacts_zk_user";

    let web_uid_1 = "web-contact-1";
    let web_env_1 = envelope_v3_encrypt(
        &contacts_key,
        serde_json::to_vec(&json!({
            "uid": web_uid_1,
            "name": "Ada Lovelace",
            "first_name": "Ada",
            "last_name": "Lovelace",
            "email": "ada@elektrine.com",
            "emails": [{"email": "ada@elektrine.com", "type": "work"}],
            "phone": "+1-555-0101",
            "phones": [{"number": "+1-555-0101", "type": "cell"}],
            "organization": "Analytical Engine Labs",
            "vcard_data": "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:web-contact-1\r\nFN:Ada Lovelace\r\nN:Lovelace;Ada;;;\r\nEMAIL;TYPE=WORK:ada@elektrine.com\r\nTEL;TYPE=CELL:+1-555-0101\r\nEND:VCARD\r\n"
        }))
        .unwrap()
        .as_slice(),
        &json!({
            "purpose": "contacts",
            "rid": web_uid_1,
            "uid": user_id,
            "v": 3
        }),
        Some(512),
    )
    .unwrap();

    let web_uid_2 = "web-contact-2";
    let web_env_2 = envelope_v3_encrypt(
        &contacts_key,
        serde_json::to_vec(&json!({
            "uid": web_uid_2,
            "name": "Grace Hopper",
            "first_name": "Grace",
            "last_name": "Hopper",
            "email": "grace@elektrine.com",
            "emails": [{"email": "grace@elektrine.com", "type": "work"}],
            "vcard_data": "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:web-contact-2\r\nFN:Grace Hopper\r\nN:Hopper;Grace;;;\r\nEMAIL:grace@elektrine.com\r\nEND:VCARD\r\n"
        }))
        .unwrap()
        .as_slice(),
        &json!({
            "purpose": "contacts",
            "rid": web_uid_2,
            "uid": user_id,
            "v": 3
        }),
        Some(512),
    )
    .unwrap();

    struct MockContactsServer {
        contacts: Vec<serde_json::Value>,
        created_payloads: Vec<serde_json::Value>,
        updated_payloads: Vec<(String, serde_json::Value)>,
        deleted_ids: Vec<String>,
        plaintext_carddav_hits: usize,
    }

    let cnt_srv = Arc::new(std::sync::Mutex::new(MockContactsServer {
        contacts: vec![
            json!({
                "id": 101,
                "uid": web_uid_1,
                "name": "Encrypted contact",
                "email": null,
                "encrypted_envelope": {
                    "version": web_env_1.version,
                    "algorithm": web_env_1.algorithm,
                    "iv": web_env_1.iv,
                    "ciphertext": web_env_1.ciphertext,
                    "rid": web_uid_1,
                }
            }),
            json!({
                "id": 102,
                "uid": web_uid_2,
                "name": "Encrypted contact",
                "email": null,
                "encrypted_envelope": {
                    "version": web_env_2.version,
                    "algorithm": web_env_2.algorithm,
                    "iv": web_env_2.iv,
                    "ciphertext": web_env_2.ciphertext,
                    "rid": web_uid_2,
                }
            }),
        ],
        created_payloads: Vec::new(),
        updated_payloads: Vec::new(),
        deleted_ids: Vec::new(),
        plaintext_carddav_hits: 0,
    }));

    let mock_app = Router::new()
        .route(
            "/api/contacts",
            get({
                let srv = cnt_srv.clone();
                move |headers: HeaderMap| {
                    let srv = srv.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        let list = srv.lock().unwrap().contacts.clone();
                        (
                            StatusCode::OK,
                            Json(json!({ "data": { "contacts": list } })),
                        )
                            .into_response()
                    }
                }
            })
            .post({
                let srv = cnt_srv.clone();
                move |headers: HeaderMap, Json(body): Json<serde_json::Value>| {
                    let srv = srv.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        let uid = body
                            .get("uid")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let created_obj = json!({
                            "id": 205,
                            "uid": uid,
                            "name": "Encrypted contact",
                            "email": null,
                            "encrypted_envelope": body.get("encrypted_envelope").cloned().unwrap_or(json!(null))
                        });
                        {
                            let mut g = srv.lock().unwrap();
                            g.created_payloads.push(body);
                            g.contacts.push(created_obj.clone());
                        }
                        (
                            StatusCode::CREATED,
                            Json(json!({ "data": { "contact": created_obj } })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/contacts/{cnt_id}",
            put({
                let srv = cnt_srv.clone();
                move |Path(cnt_id): Path<String>,
                      headers: HeaderMap,
                      Json(body): Json<serde_json::Value>| {
                    let srv = srv.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        let mut updated_out = json!(null);
                        {
                            let mut g = srv.lock().unwrap();
                            g.updated_payloads.push((cnt_id.clone(), body.clone()));
                            for cnt in &mut g.contacts {
                                if cnt.get("id").and_then(|v| v.as_i64()).map(|n| n.to_string())
                                    == Some(cnt_id.clone())
                                {
                                    cnt["encrypted_envelope"] =
                                        body.get("encrypted_envelope").cloned().unwrap_or(json!(null));
                                    updated_out = cnt.clone();
                                }
                            }
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "data": { "contact": updated_out } })),
                        )
                            .into_response()
                    }
                }
            })
            .delete({
                let srv = cnt_srv.clone();
                move |Path(cnt_id): Path<String>, headers: HeaderMap| {
                    let srv = srv.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        assert_eq!(auth, format!("Bearer {session_tok}"));
                        {
                            let mut g = srv.lock().unwrap();
                            g.deleted_ids.push(cnt_id.clone());
                            g.contacts.retain(|c| {
                                c.get("id").and_then(|v| v.as_i64()).map(|n| n.to_string())
                                    != Some(cnt_id.clone())
                            });
                        }
                        (
                            StatusCode::OK,
                            Json(json!({ "data": { "message": "Contact deleted" } })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/addressbooks/{user}/contacts/{uid}",
            put({
                let srv = cnt_srv.clone();
                move || {
                    let srv = srv.clone();
                    async move {
                        srv.lock().unwrap().plaintext_carddav_hits += 1;
                        StatusCode::FORBIDDEN.into_response()
                    }
                }
            })
            .delete({
                let srv = cnt_srv.clone();
                move || {
                    let srv = srv.clone();
                    async move {
                        srv.lock().unwrap().plaintext_carddav_hits += 1;
                        StatusCode::FORBIDDEN.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 20, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, mock_app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let bridge_pw = cfg.bridge_password.clone();
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    v_store.set_bridge_password(bridge_pw.clone());
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let vault = Arc::new(RwLock::new(v_store));

    let dav_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_l.local_addr().unwrap();
    let v_for_dav = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(dav_l, v_for_dav).await;
    });

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some(session_tok.to_string());
        st.authenticated_user = Some(username.to_string());
        st.authenticated_user_id = Some(user_id);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let v = vault.read().await;
        let ada_vcf = String::from_utf8(
            v.unseal_webdav_payload(&format!("/contacts/default/{web_uid_1}.vcf"))
                .expect("expected Ada vCard in /contacts/default/"),
        )
        .unwrap();
        assert!(ada_vcf.contains("FN:Ada Lovelace"));
        assert!(ada_vcf.contains("ada@elektrine.com"));

        let grace_vcf = String::from_utf8(
            v.unseal_webdav_payload(&format!("/contacts/default/{web_uid_2}.vcf"))
                .expect("expected Grace vCard in /contacts/default/"),
        )
        .unwrap();
        assert!(grace_vcf.contains("FN:Grace Hopper"));
    }

    let apple_vcard = concat!(
        "BEGIN:VCARD\r\n",
        "VERSION:3.0\r\n",
        "UID:apple-card-99\r\n",
        "N:Turing;Alan;;;\r\n",
        "FN:Alan Turing\r\n",
        "ORG:Bletchley Park;Hut 8\r\n",
        "TITLE:Cryptanalyst\r\n",
        "item1.EMAIL;type=INTERNET;type=WORK;type=pref:alan@elektrine.com\r\n",
        "TEL;TYPE=CELL:+44-20-7946-0999\r\n",
        "item2.ADR;type=HOME:;;12 Enigma Way;Bletchley;MK;MK3 6EB;UK\r\n",
        "BDAY:19120623\r\n",
        "NOTE:Enigma notes\\nLine two\r\n",
        "END:VCARD\r\n"
    );
    let put_card = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "PUT /contacts/default/apple-card-99.vcf HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Type: text/vcard\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{apple_vcard}",
            apple_vcard.len()
        ),
    )
    .await;
    assert!(put_card.starts_with("HTTP/1.1 201 Created"));

    let del_card = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "DELETE /contacts/default/{web_uid_2}.vcf HTTP/1.1\r\nHost: {dav_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(del_card.starts_with("HTTP/1.1 200 OK"));

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let g = cnt_srv.lock().unwrap();
        assert_eq!(
            g.plaintext_carddav_hits, 0,
            "ZK contacts sync must never send plaintext CardDAV requests when /api/contacts is active"
        );
        assert_eq!(g.deleted_ids, vec!["102".to_string()]);
        assert_eq!(g.created_payloads.len(), 1);

        let expected_opaque_cnt_uid =
            elektrined::sync::derive_opaque_zk_uid(&contacts_key, "apple-card-99");
        assert_ne!(expected_opaque_cnt_uid, "apple-card-99");
        let created = &g.created_payloads[0];
        assert!(created.get("name").is_none());
        assert!(created.get("email").is_none());
        assert_eq!(
            created.get("uid").and_then(|v| v.as_str()),
            Some(expected_opaque_cnt_uid.as_str())
        );
        let env_val = created
            .get("encrypted_envelope")
            .expect("expected encrypted_envelope");
        assert_eq!(
            env_val.get("rid").and_then(|v| v.as_str()),
            Some(expected_opaque_cnt_uid.as_str())
        );
        let env: elektrined::crypto::envelope::EnvelopeV3 =
            serde_json::from_value(env_val.clone()).unwrap();
        let dec_bytes = elektrined::crypto::envelope::envelope_v3_decrypt(
            &contacts_key,
            &env,
            &json!({
                "purpose": "contacts",
                "rid": expected_opaque_cnt_uid,
                "uid": user_id,
                "v": 3
            }),
        )
        .expect("browser contactAad must open daemon-sealed contact");
        let dec_json: serde_json::Value = serde_json::from_slice(&dec_bytes).unwrap();
        assert_eq!(dec_json["uid"], "apple-card-99");
        assert_eq!(dec_json["name"], "Alan Turing");
        assert_eq!(dec_json["first_name"], "Alan");
        assert_eq!(dec_json["last_name"], "Turing");
        assert_eq!(dec_json["email"], "alan@elektrine.com");
        assert_eq!(dec_json["phone"], "+44-20-7946-0999");
        assert_eq!(dec_json["organization"], "Bletchley Park - Hut 8");
        assert_eq!(dec_json["title"], "Cryptanalyst");
        assert_eq!(dec_json["birthday"], "1912-06-23");
        assert_eq!(dec_json["notes"], "Enigma notes\nLine two");
        assert_eq!(dec_json["addresses"][0]["city"], "Bletchley");
    }

    let updated_vcard = apple_vcard.replace("Cryptanalyst", "Chief Cryptanalyst");
    let put_upd = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "PUT /contacts/default/apple-card-99.vcf HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Type: text/vcard\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{updated_vcard}",
            updated_vcard.len()
        ),
    )
    .await;
    assert!(put_upd.starts_with("HTTP/1.1 204 No Content"));

    {
        let mut g = cnt_srv.lock().unwrap();
        g.contacts
            .retain(|c| c.get("id").and_then(|v| v.as_i64()) != Some(101));
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let g = cnt_srv.lock().unwrap();
        assert_eq!(g.updated_payloads.len(), 1);
        assert_eq!(g.updated_payloads[0].0, "205");
    }
    {
        let v = vault.read().await;
        assert!(
            v.get_webdav_item(&format!("/contacts/default/{web_uid_1}.vcf"))
                .is_none(),
            "Server-deleted contact must be removed from local CardDAV collection"
        );
        let kept_vcf = String::from_utf8(
            v.unseal_webdav_payload("/contacts/default/apple-card-99.vcf")
                .unwrap(),
        )
        .unwrap();
        assert!(kept_vcf.contains("Chief Cryptanalyst"));
    }
}

#[tokio::test]
async fn draft_server_edits_mail_import_pagination_and_empty_soma_folders_sync_bidirectionally() {
    use elektrined::webdav::run_webdav_server;

    let mdk = [0x93u8; 32];
    let soma_key = derive_feature_subkey(&mdk, "soma");
    let session_tok = "tok-full-bidir";

    #[derive(Default)]
    struct MockBidirState {
        draft_version: usize,
        imported_emails: Vec<serde_json::Value>,
        created_soma_folders: Vec<serde_json::Value>,
        deleted_soma_folders: Vec<String>,
        server_soma_folders: Vec<serde_json::Value>,
    }

    let web_folder_meta = {
        let plain = serde_json::to_vec(&json!({ "filename": "ServerEmpty" })).unwrap();
        let env = envelope_v3_encrypt(
            &soma_key,
            &plain,
            &json!({ "purpose": "elektrine-soma-meta" }),
            None,
        )
        .unwrap();
        json!({
            "version": env.version,
            "algorithm": env.algorithm,
            "iv": env.iv,
            "ciphertext": env.ciphertext,
            "label": "soma"
        })
    };

    let email_key = derive_feature_subkey(&mdk, "email");
    let draft_aad = json!({
        "purpose": "email-headers",
        "rid": "draft-web-1",
        "uid": 99,
        "v": 3
    });
    let draft_v1_env = envelope_v3_encrypt(
        &email_key,
        serde_json::to_vec(&json!({
            "from": "me@elektrine.com",
            "to": "peer@elektrine.com",
            "subject": "Draft v1",
            "text_body": "Initial web draft"
        }))
        .unwrap()
        .as_slice(),
        &draft_aad,
        Some(512),
    )
    .unwrap();
    let draft_v2_env = envelope_v3_encrypt(
        &email_key,
        serde_json::to_vec(&json!({
            "from": "me@elektrine.com",
            "to": "peer@elektrine.com",
            "subject": "Draft v2 Edited",
            "text_body": "Edited on Webmail"
        }))
        .unwrap()
        .as_slice(),
        &draft_aad,
        Some(512),
    )
    .unwrap();

    let srv = Arc::new(std::sync::Mutex::new(MockBidirState {
        draft_version: 1,
        server_soma_folders: vec![json!({
            "path": "enc-dir-server-1",
            "name": "enc-dir-server-1",
            "encrypted": true,
            "encrypted_meta": web_folder_meta,
        })],
        ..Default::default()
    }));

    let app = Router::new()
        .route(
            "/api/email-folders",
            get(|| async { Json(json!({ "folders": [], "categories": [] })) }),
        )
        .route(
            "/api/emails",
            get({
                let st = srv.clone();
                let dv1 = draft_v1_env.clone();
                let dv2 = draft_v2_env.clone();
                move |uri: axum::http::Uri| {
                    let st = st.clone();
                    let dv1 = dv1.clone();
                    let dv2 = dv2.clone();
                    async move {
                        let qs = uri.query().unwrap_or("");
                        let folder = qs
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("folder="))
                            .unwrap_or("inbox");
                        let page: u32 = qs
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("page="))
                            .and_then(|p| p.parse().ok())
                            .unwrap_or(1);
                        let (emails, has_next) = match (folder, page) {
                            ("inbox", 1) => (
                                vec![json!({
                                    "id": "msg-p1",
                                    "from": "a@example.com",
                                    "to": "me@elektrine.com",
                                    "subject": "Page One",
                                    "text_body": "Body 1",
                                    "read": false,
                                    "updated_at": "2026-11-17T10:00:00Z"
                                })],
                                true,
                            ),
                            ("inbox", 2) => (
                                vec![json!({
                                    "id": "msg-p2",
                                    "from": "b@example.com",
                                    "to": "me@elektrine.com",
                                    "subject": "Page Two",
                                    "text_body": "Body 2",
                                    "read": true,
                                    "updated_at": "2026-11-17T10:01:00Z"
                                })],
                                false,
                            ),
                            ("drafts", _) => {
                                let ver = st.lock().unwrap().draft_version;
                                let (env, ts) = if ver == 1 {
                                    (&dv1, "2026-11-17T11:00:00Z")
                                } else {
                                    (&dv2, "2026-11-17T11:05:00Z")
                                };
                                (
                                    vec![json!({
                                        "id": "draft-web-1",
                                        "from": "Encrypted sender",
                                        "to": "Encrypted recipients",
                                        "subject": "Encrypted message",
                                        "client_encrypted_payload": env,
                                        "status": "draft",
                                        "read": true,
                                        "updated_at": ts
                                    })],
                                    false,
                                )
                            }
                            _ => (vec![], false),
                        };
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": emails,
                                "folder": folder,
                                "page": page,
                                "limit": 50,
                                "has_next": has_next,
                                "has_prev": page > 1
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/api/emails/draft-web-1",
            get({
                let st = srv.clone();
                let dv1 = draft_v1_env.clone();
                let dv2 = draft_v2_env.clone();
                move || {
                    let st = st.clone();
                    let dv1 = dv1.clone();
                    let dv2 = dv2.clone();
                    async move {
                        let ver = st.lock().unwrap().draft_version;
                        let (env, ts) = if ver == 1 {
                            (&dv1, "2026-11-17T11:00:00Z")
                        } else {
                            (&dv2, "2026-11-17T11:05:00Z")
                        };
                        Json(json!({
                            "email": {
                                "id": "draft-web-1",
                                "from": "Encrypted sender",
                                "to": "Encrypted recipients",
                                "subject": "Encrypted message",
                                "client_encrypted_payload": env,
                                "status": "draft",
                                "read": true,
                                "updated_at": ts
                            }
                        }))
                    }
                }
            }),
        )
        .route(
            "/api/mailbox",
            get(|| async { Json(json!({ "mailbox": {} })) }),
        )
        .route(
            "/api/emails/import",
            post({
                let st = srv.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let email = body.get("email").cloned().unwrap_or_default();
                        st.lock().unwrap().imported_emails.push(email);
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "email": {
                                    "id": "srv-imported-arch-1",
                                    "updated_at": "2026-11-17T12:00:00Z"
                                }
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/api/soma",
            get({
                let st = srv.clone();
                move |uri: axum::http::Uri| {
                    let st = st.clone();
                    async move {
                        let qs = uri.query().unwrap_or("");
                        let folder = qs
                            .split('&')
                            .find_map(|kv| kv.strip_prefix("folder="))
                            .unwrap_or("");
                        let folders = if folder.is_empty() {
                            st.lock().unwrap().server_soma_folders.clone()
                        } else {
                            vec![]
                        };
                        Json(json!({
                            "current_folder": folder,
                            "folders": folders,
                            "files": []
                        }))
                    }
                }
            }),
        )
        .route(
            "/api/soma/folders",
            post({
                let st = srv.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let mut g = st.lock().unwrap();
                        g.created_soma_folders.push(body.clone());
                        let created_srv_path = format!("enc-dir-client-{}", g.created_soma_folders.len());
                        g.server_soma_folders.push(json!({
                            "path": created_srv_path,
                            "name": created_srv_path,
                            "encrypted": true,
                            "encrypted_meta": body.get("encrypted_meta").cloned().unwrap_or(json!(null))
                        }));
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "folder": {
                                    "path": created_srv_path,
                                    "encrypted": true
                                }
                            })),
                        )
                    }
                }
            })
            .delete({
                let st = srv.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let st = st.clone();
                    async move {
                        let p = body
                            .get("path")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        let mut g = st.lock().unwrap();
                        g.deleted_soma_folders.push(p.clone());
                        g.server_soma_folders
                            .retain(|f| f.get("path").and_then(|v| v.as_str()) != Some(p.as_str()));
                        Json(json!({ "ok": true }))
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async { Json(json!({ "cursor": 1, "latest_version": 1, "changes": [] })) }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let cfg = Config {
        server_url: format!("http://{mock_addr}"),
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        trusted_kt_pubkey_b64: None,
        trusted_kt_witnesses: Vec::new(),
        kt_witness_quorum: 0,
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    let bridge_pw = "bidir-all-pw".to_string();
    v_store.set_bridge_password(bridge_pw.clone());
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let vault = Arc::new(RwLock::new(v_store));

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some(session_tok.to_string());
        st.authenticated_user = Some("alice".to_string());
        st.authenticated_user_id = Some(99);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    let initial_draft_uid = {
        let v = vault.read().await;
        assert_eq!(
            v.list_mail("INBOX").len(),
            2,
            "Pagination must sync both page 1 and page 2 of INBOX"
        );
        let drafts = v.list_mail("Drafts");
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].subject, "Draft v1");
        assert!(v.webdav_collections.contains("/files/ServerEmpty/"));
        drafts[0].uid
    };

    let imap_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_addr = imap_l.local_addr().unwrap();
    let v_imap = vault.clone();
    tokio::spawn(async move {
        let _ = elektrined::imap::run_imap_server(imap_l, v_imap).await;
    });

    let dav_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_l.local_addr().unwrap();
    let v_dav = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(dav_l, v_dav).await;
    });

    let stream = TcpStream::connect(imap_addr).await.unwrap();
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();

    let raw_archive_eml = "From: ext@sender.org\r\nTo: me@elektrine.com\r\nMessage-ID: <arch-imp-1@sender.org>\r\nSubject: Imported Archive EML\r\n\r\nDragged into Archive\r\n";
    let cmd = format!(
        "c1 LOGIN alice {bridge_pw}\r\n\
         c2 APPEND \"Archive\" (\\Seen \\Flagged) {{{}+}}\r\n{raw_archive_eml}\r\n\
         c3 LOGOUT\r\n",
        raw_archive_eml.len()
    );
    w.write_all(cmd.as_bytes()).await.unwrap();
    w.flush().await.unwrap();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await.unwrap() == 0 || line.starts_with("c3 OK") {
            break;
        }
    }

    let mkcol_resp = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "MKCOL /files/FinderFolder HTTP/1.1\r\nHost: {dav_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(mkcol_resp.starts_with("HTTP/1.1 201 Created"));

    {
        let mut g = srv.lock().unwrap();
        g.draft_version = 2;
        g.server_soma_folders.clear();
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let g = srv.lock().unwrap();
        assert_eq!(g.imported_emails.len(), 1);
        assert_eq!(
            g.imported_emails[0].get("folder").and_then(|v| v.as_str()),
            Some("archive")
        );
        assert_eq!(
            g.imported_emails[0]
                .get("flagged")
                .and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(
            g.imported_emails[0]
                .get("client_encrypted_payload")
                .is_some()
        );
        assert_eq!(g.created_soma_folders.len(), 1);
        assert!(g.created_soma_folders[0].get("encrypted_meta").is_some());
    }
    {
        let v = vault.read().await;
        let drafts = v.list_mail("Drafts");
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].subject, "Draft v2 Edited");
        assert!(drafts[0].body_plaintext.is_empty());
        let (draft_body, _, _) = v.unseal_mail_content(&drafts[0]).unwrap();
        assert_eq!(draft_body, "Edited on Webmail");
        assert!(
            drafts[0].uid > initial_draft_uid,
            "Server-edited draft must receive a fresh IMAP UID so mail clients fetch updated content"
        );
        assert!(
            !v.webdav_collections.contains("/files/ServerEmpty/"),
            "Server-deleted empty Soma folder must be pruned locally"
        );
        assert!(v.webdav_collections.contains("/files/FinderFolder/"));
    }

    let del_col_resp = send_auth_http(
        dav_addr,
        &bridge_pw,
        &format!(
            "DELETE /files/FinderFolder/ HTTP/1.1\r\nHost: {dav_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(del_col_resp.starts_with("HTTP/1.1 200 OK"));

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let g = srv.lock().unwrap();
        assert_eq!(g.deleted_soma_folders, vec!["enc-dir-client-1".to_string()]);
    }
}

#[tokio::test]
async fn eld01_eld09_eld10_zk_dav_strict_non_downgradable_root_upload_predelete_discovery_opaque_uid_and_kms_fallback()
 {
    use aes_gcm::KeyInit;
    use elektrined::crypto::envelope::EnvelopeV3;
    use elektrined::sync::derive_opaque_zk_uid;
    use elektrined::vault::{OutboundDavOp, WebDavItem};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let mdk = [0x61u8; 32];
    let cal_key = derive_feature_subkey(&mdk, "calendar");
    let contacts_key = derive_feature_subkey(&mdk, "contacts");
    let soma_key = derive_feature_subkey(&mdk, "soma");

    let folder_iv = [0x12u8; 12];
    let folder_cipher = aes_gcm::Aes256Gcm::new_from_slice(&soma_key).unwrap();
    let folder_plain = serde_json::to_vec(&json!({ "name": "SecretPreDir" })).unwrap();
    let folder_ct = aes_gcm::aead::Aead::encrypt(
        &folder_cipher,
        &aes_gcm::Nonce::from(folder_iv),
        aes_gcm::aead::Payload {
            msg: &folder_plain,
            aad: b"elektrine:soma:v2:meta",
        },
    )
    .unwrap();
    let pre_folder_meta = json!({
        "iv": BASE64_STANDARD.encode(folder_iv),
        "ciphertext": BASE64_STANDARD.encode(folder_ct),
    });

    let file_iv = [0x13u8; 12];
    let file_meta_plain =
        serde_json::to_vec(&json!({ "filename": "pre-root.txt", "content_type": "text/plain" }))
            .unwrap();
    let file_meta_ct = aes_gcm::aead::Aead::encrypt(
        &folder_cipher,
        &aes_gcm::Nonce::from(file_iv),
        aes_gcm::aead::Payload {
            msg: &file_meta_plain,
            aad: b"elektrine:soma:v2:meta",
        },
    )
    .unwrap();
    let pre_file_meta = json!({
        "iv": BASE64_STANDARD.encode(file_iv),
        "ciphertext": BASE64_STANDARD.encode(file_meta_ct),
    });

    let fail_api_500 = Arc::new(AtomicBool::new(false));
    let legacy_dav_hits = Arc::new(AtomicUsize::new(0));
    let api_ops = Arc::new(RwLock::new(Vec::<String>::new()));
    let stored_events = Arc::new(RwLock::new(Vec::<serde_json::Value>::new()));
    let stored_contacts = Arc::new(RwLock::new(Vec::<serde_json::Value>::new()));

    let pre_ev_uid = derive_opaque_zk_uid(&cal_key, "pre-ev-del");
    let pre_ev_env = envelope_v3_encrypt(
        &cal_key,
        serde_json::to_vec(&json!({
            "uid": "pre-ev-del",
            "summary": "To Delete",
            "icalendar_data": "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:pre-ev-del\r\nSUMMARY:To Delete\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
        }))
        .unwrap()
        .as_slice(),
        &json!({ "field": "event", "purpose": "calendar", "rid": pre_ev_uid, "uid": 7, "v": 3 }),
        Some(512),
    )
    .unwrap();
    stored_events.write().await.push(json!({
        "id": "ev-pre-77",
        "uid": pre_ev_uid,
        "user_id": 7,
        "encrypted_envelope": pre_ev_env,
    }));

    let pre_cnt_uid = derive_opaque_zk_uid(&contacts_key, "pre-cnt-del");
    let pre_cnt_env = envelope_v3_encrypt(
        &contacts_key,
        serde_json::to_vec(&json!({
            "uid": "pre-cnt-del",
            "name": "Delete Me",
            "vcard_data": "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:pre-cnt-del\r\nFN:Delete Me\r\nEND:VCARD\r\n"
        }))
        .unwrap()
        .as_slice(),
        &json!({ "field": "contact", "purpose": "contacts", "rid": pre_cnt_uid, "uid": 7, "v": 3 }),
        Some(512),
    )
    .unwrap();
    stored_contacts.write().await.push(json!({
        "id": "cnt-pre-88",
        "uid": pre_cnt_uid,
        "user_id": 7,
        "encrypted_envelope": pre_cnt_env,
    }));

    let crlf_file_id = "fid-crlf-mime-1";
    let crlf_meta_aad = json!({
        "purpose": "elektrine-soma-meta"
    });
    let crlf_meta_env = envelope_v3_encrypt(
        &soma_key,
        serde_json::to_vec(&json!({
            "filename": "badmime.txt",
            "content_type": "application/octet-stream",
            "file_id": crlf_file_id
        }))
        .unwrap()
        .as_slice(),
        &crlf_meta_aad,
        None,
    )
    .unwrap();
    let crlf_file_meta = json!({
        "version": crlf_meta_env.version,
        "algorithm": crlf_meta_env.algorithm,
        "iv": crlf_meta_env.iv,
        "ciphertext": crlf_meta_env.ciphertext,
        "label": "soma"
    });
    let crlf_meta_json = serde_json::to_vec(&crlf_file_meta).unwrap();
    let crlf_plain = b"plain-body";
    let crlf_padded_len = 512usize;
    let mut crlf_framed = vec![0u8; crlf_padded_len];
    crlf_framed[0..4].copy_from_slice(b"EPAD");
    crlf_framed[4..8].copy_from_slice(&(crlf_plain.len() as u32).to_be_bytes());
    crlf_framed[8..8 + crlf_plain.len()].copy_from_slice(crlf_plain);
    let crlf_body_iv = [0x45u8; 12];
    let crlf_file_aad =
        format!("{{\"file_id\":\"{crlf_file_id}\",\"purpose\":\"elektrine-soma-file\"}}");
    let crlf_body_ct = aes_gcm::aead::Aead::encrypt(
        &folder_cipher,
        &aes_gcm::Nonce::from(crlf_body_iv),
        aes_gcm::aead::Payload {
            msg: &crlf_framed,
            aad: crlf_file_aad.as_bytes(),
        },
    )
    .unwrap();
    let mut crlf_blob = Vec::new();
    crlf_blob.extend_from_slice(b"EKSOMA01");
    crlf_blob.extend_from_slice(&(crlf_meta_json.len() as u32).to_be_bytes());
    crlf_blob.extend_from_slice(&crlf_meta_json);
    crlf_blob.extend_from_slice(&crlf_body_iv);
    crlf_blob.extend_from_slice(&crlf_body_ct);

    let app = Router::new()
        .route(
            "/api/mailbox",
            get(|| async { Json(json!({ "mailbox": {} })) }),
        )
        .route(
            "/api/emails",
            get(|| async { Json(json!({ "emails": [] })) }),
        )
        .route(
            "/api/sync/changes",
            get(|| async { Json(json!({ "cursor": 5, "latest_version": 5, "changes": [] })) }),
        )
        .route(
            "/api/soma",
            get({
                let f_meta = pre_folder_meta.clone();
                let fi_meta = pre_file_meta.clone();
                let crlf_meta = crlf_file_meta.clone();
                move |uri: axum::http::Uri| {
                    let f_meta = f_meta.clone();
                    let fi_meta = fi_meta.clone();
                    let crlf_meta = crlf_meta.clone();
                    async move {
                        if uri.query().unwrap_or("").contains("folder=") {
                            return Json(json!({ "folders": [], "files": [] }));
                        }
                        Json(json!({
                            "folders": [{
                                "path": "enc-preexisting-dir",
                                "encrypted": true,
                                "encrypted_meta": f_meta,
                            }],
                            "files": [
                                {
                                    "public_id": "pub-pre-del",
                                    "path": "enc-pre.bin",
                                    "encrypted": true,
                                    "encrypted_meta": fi_meta,
                                },
                                {
                                    "public_id": "pub-crlf-mime",
                                    "path": "enc-badmime.bin",
                                    "original_filename": "Encrypted file",
                                    "encrypted": true,
                                    "encrypted_meta": crlf_meta,
                                    "content_type": "text/html\r\nX-Evil: 1; charset=utf-8",
                                }
                            ]
                        }))
                    }
                }
            }),
        )
        .route(
            "/api/soma/{pub_id}/download",
            get({
                let crlf_blob = crlf_blob.clone();
                move |Path(pub_id): Path<String>| {
                    let crlf_blob = crlf_blob.clone();
                    async move {
                        if pub_id == "pub-crlf-mime" {
                            (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/octet-stream")],
                                crlf_blob,
                            )
                                .into_response()
                        } else {
                            (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/octet-stream")],
                                b"dummy".to_vec(),
                            )
                                .into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/api/soma/upload",
            post({
                let fail = fail_api_500.clone();
                let ops = api_ops.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let fail = fail.clone();
                    let ops = ops.clone();
                    async move {
                        if fail.load(Ordering::SeqCst) {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        }
                        let folder = body.get("folder").and_then(|v| v.as_str()).unwrap_or("");
                        let raw = BASE64_STANDARD
                            .decode(body.get("data").and_then(|v| v.as_str()).unwrap_or(""))
                            .unwrap();
                        assert!(
                            raw.starts_with(b"EKSOMA01"),
                            "root Soma upload must still seal with EKSOMA01"
                        );
                        ops.write()
                            .await
                            .push(format!("UPLOAD_SOMA:{folder}"));
                        (
                            StatusCode::CREATED,
                            Json(json!({ "file": { "public_id": "pub-root-secret" } })),
                        )
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/{pub_id}",
            axum::routing::delete({
                let ops = api_ops.clone();
                move |Path(pub_id): Path<String>| {
                    let ops = ops.clone();
                    async move {
                        ops.write().await.push(format!("DEL_SOMA_FILE:{pub_id}"));
                        StatusCode::NO_CONTENT.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/folders",
            axum::routing::delete({
                let ops = api_ops.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let ops = ops.clone();
                    async move {
                        let p = body.get("path").and_then(|v| v.as_str()).unwrap_or("");
                        ops.write().await.push(format!("DEL_SOMA_DIR:{p}"));
                        Json(json!({ "ok": true }))
                    }
                }
            }),
        )
        .route(
            "/api/calendars",
            get(|| async { Json(json!({ "calendars": [{ "id": "cal-1", "is_default": true }] })) }),
        )
        .route(
            "/api/calendars/cal-1/events",
            get({
                let evs = stored_events.clone();
                move || {
                    let evs = evs.clone();
                    async move { Json(json!({ "events": evs.read().await.clone() })) }
                }
            })
            .post({
                let fail = fail_api_500.clone();
                let evs = stored_events.clone();
                let ops = api_ops.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let fail = fail.clone();
                    let evs = evs.clone();
                    let ops = ops.clone();
                    async move {
                        if fail.load(Ordering::SeqCst) {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        }
                        let uid = body.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        ops.write().await.push(format!("POST_CAL_EV:{uid}"));
                        let created = json!({
                            "id": "ev-rt-1",
                            "uid": uid,
                            "user_id": 7,
                            "encrypted_envelope": body.get("encrypted_envelope").cloned().unwrap_or(json!(null))
                        });
                        evs.write().await.push(created.clone());
                        (StatusCode::CREATED, Json(json!({ "event": created }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/events/{ev_id}",
            axum::routing::delete({
                let ops = api_ops.clone();
                let evs = stored_events.clone();
                move |Path(ev_id): Path<String>| {
                    let ops = ops.clone();
                    let evs = evs.clone();
                    async move {
                        evs.write()
                            .await
                            .retain(|e| e.get("id").and_then(|v| v.as_str()) != Some(ev_id.as_str()));
                        ops.write().await.push(format!("DEL_CAL_EV:{ev_id}"));
                        StatusCode::NO_CONTENT.into_response()
                    }
                }
            }),
        )
        .route(
            "/api/contacts",
            get({
                let cnts = stored_contacts.clone();
                move || {
                    let cnts = cnts.clone();
                    async move { Json(json!({ "contacts": cnts.read().await.clone() })) }
                }
            })
            .post({
                let fail = fail_api_500.clone();
                let cnts = stored_contacts.clone();
                let ops = api_ops.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let fail = fail.clone();
                    let cnts = cnts.clone();
                    let ops = ops.clone();
                    async move {
                        if fail.load(Ordering::SeqCst) {
                            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                        }
                        let c_obj = body.get("contact").unwrap_or(&body);
                        let uid = c_obj.get("uid").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        ops.write().await.push(format!("POST_CONTACT:{uid}"));
                        let created = json!({
                            "id": "cnt-rt-1",
                            "uid": uid,
                            "user_id": 7,
                            "encrypted_envelope": c_obj.get("encrypted_envelope").cloned().unwrap_or(json!(null))
                        });
                        cnts.write().await.push(created.clone());
                        (StatusCode::CREATED, Json(json!({ "contact": created }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/contacts/{cnt_id}",
            axum::routing::delete({
                let ops = api_ops.clone();
                let cnts = stored_contacts.clone();
                move |Path(cnt_id): Path<String>| {
                    let ops = ops.clone();
                    let cnts = cnts.clone();
                    async move {
                        cnts.write()
                            .await
                            .retain(|c| c.get("id").and_then(|v| v.as_str()) != Some(cnt_id.as_str()));
                        ops.write().await.push(format!("DEL_CONTACT:{cnt_id}"));
                        StatusCode::NO_CONTENT.into_response()
                    }
                }
            }),
        )
        .route(
            "/soma-dav/{user}/{*path}",
            axum::routing::put({
                let hits = legacy_dav_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::CREATED
                    }
                }
            })
            .delete({
                let hits = legacy_dav_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        )
        .route(
            "/calendars/{user}/{cal}/{uid}",
            axum::routing::put({
                let hits = legacy_dav_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::CREATED
                    }
                }
            })
            .delete({
                let hits = legacy_dav_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        )
        .route(
            "/addressbooks/{user}/contacts/{uid}",
            axum::routing::put({
                let hits = legacy_dav_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::CREATED
                    }
                }
            })
            .delete({
                let hits = legacy_dav_hits.clone();
                move || {
                    let hits = hits.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        StatusCode::NO_CONTENT
                    }
                }
            }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url.clone(),
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_zk = VaultStore::new_locked();
    v_zk.unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();

    v_zk.requeue_dav_ops(vec![
        OutboundDavOp::Put {
            path: "/files/secret.pdf".to_string(),
            content_type: "application/pdf".to_string(),
            data: b"%PDF-1.7 top-secret-root-doc".to_vec(),
        },
        OutboundDavOp::Put {
            path: "/calendars/default/client-orig-ev-1.ics".to_string(),
            content_type: "text/calendar".to_string(),
            data: b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:client-orig-ev-1\r\nSUMMARY:ZK Roundtrip\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".to_vec(),
        },
        OutboundDavOp::Put {
            path: "/contacts/default/client-orig-cnt-1.vcf".to_string(),
            content_type: "text/vcard".to_string(),
            data: b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:client-orig-cnt-1\r\nFN:ZK Contact\r\nEND:VCARD\r\n".to_vec(),
        },
        OutboundDavOp::Delete {
            path: "/files/pre-root.txt".to_string(),
        },
        OutboundDavOp::DeleteCol {
            path: "/files/SecretPreDir/".to_string(),
        },
        OutboundDavOp::Delete {
            path: "/calendars/default/pre-ev-del.ics".to_string(),
        },
        OutboundDavOp::Delete {
            path: "/contacts/default/pre-cnt-del.vcf".to_string(),
        },
    ]);
    let _ = v_zk.store_webdav_item(WebDavItem {
        path: "/calendars/default/client-orig-ev-1.ics".to_string(),
        content_type: "text/calendar".to_string(),
        etag: "\"1\"".to_string(),
        modified_at: "now".to_string(),
        data: b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:client-orig-ev-1\r\nSUMMARY:ZK Roundtrip\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".to_vec(),
        body_blob: None,
    });
    let _ = v_zk.store_webdav_item(WebDavItem {
        path: "/contacts/default/client-orig-cnt-1.vcf".to_string(),
        content_type: "text/vcard".to_string(),
        etag: "\"1\"".to_string(),
        modified_at: "now".to_string(),
        data:
            b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:client-orig-cnt-1\r\nFN:ZK Contact\r\nEND:VCARD\r\n"
                .to_vec(),
        body_blob: None,
    });

    let vault_zk = Arc::new(RwLock::new(v_zk));
    let state_zk = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state_zk.write().await;
        st.auth_token = Some("zk-dav-tok".to_string());
        st.authenticated_user = Some("zk_dav_user".to_string());
        st.authenticated_user_id = Some(7);
    }

    fail_api_500.store(true, Ordering::SeqCst);
    let _ = sync_daemon_once(&vault_zk, &cfg_arc, &state_zk).await;
    assert_eq!(
        legacy_dav_hits.load(Ordering::SeqCst),
        0,
        "ZK vault must NEVER downgrade to legacy plaintext DAV even when API returns 500"
    );

    fail_api_500.store(false, Ordering::SeqCst);
    sync_daemon_once(&vault_zk, &cfg_arc, &state_zk)
        .await
        .unwrap();
    assert_eq!(legacy_dav_hits.load(Ordering::SeqCst), 0);

    let expected_ev_srv_uid = derive_opaque_zk_uid(&cal_key, "client-orig-ev-1");
    let expected_cnt_srv_uid = derive_opaque_zk_uid(&contacts_key, "client-orig-cnt-1");
    let ops = api_ops.read().await.clone();
    assert!(ops.contains(&"UPLOAD_SOMA:".to_string()), "got: {ops:?}");
    assert!(
        ops.contains(&format!("POST_CAL_EV:{expected_ev_srv_uid}")),
        "got: {ops:?}"
    );
    assert!(
        ops.contains(&format!("POST_CONTACT:{expected_cnt_srv_uid}")),
        "got: {ops:?}"
    );
    assert!(
        ops.contains(&"DEL_SOMA_FILE:pub-pre-del".to_string()),
        "got: {ops:?}"
    );
    assert!(
        ops.contains(&"DEL_SOMA_DIR:enc-preexisting-dir".to_string()),
        "got: {ops:?}"
    );
    assert!(
        ops.contains(&"DEL_CAL_EV:ev-pre-77".to_string()),
        "got: {ops:?}"
    );
    assert!(
        ops.contains(&"DEL_CONTACT:cnt-pre-88".to_string()),
        "got: {ops:?}"
    );

    state_zk.write().await.synced_calendar_revisions.clear();
    state_zk.write().await.synced_contact_revisions.clear();
    sync_daemon_once(&vault_zk, &cfg_arc, &state_zk)
        .await
        .unwrap();
    {
        let v = vault_zk.read().await;
        assert!(
            v.webdav_items
                .contains_key("/calendars/default/client-orig-ev-1.ics")
        );
        assert!(
            !v.webdav_items
                .contains_key(&format!("/calendars/default/{expected_ev_srv_uid}.ics")),
            "opaque server UID must map back to client UID without creating duplicate .ics"
        );
        assert!(
            v.webdav_items
                .contains_key("/contacts/default/client-orig-cnt-1.vcf")
        );
        assert!(
            !v.webdav_items
                .contains_key(&format!("/contacts/default/{expected_cnt_srv_uid}.vcf")),
            "opaque server UID must map back to client UID without creating duplicate .vcf"
        );
        let mime_item = v.get_webdav_item("/files/badmime.txt").unwrap();
        assert_eq!(mime_item.content_type, "text/html");
    }

    let mut v_kms = VaultStore::new_locked();
    v_kms
        .unlock_with_mdk([0x72u8; 32], CustodyMode::StandardKms)
        .unwrap();
    assert!(v_kms.remote_subkeys().is_none());
    v_kms.requeue_dav_ops(vec![OutboundDavOp::Put {
        path: "/files/legacy-plain.txt".to_string(),
        content_type: "text/plain".to_string(),
        data: b"kms-plain".to_vec(),
    }]);
    let vault_kms = Arc::new(RwLock::new(v_kms));
    let state_kms = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state_kms.write().await;
        st.auth_token = Some("kms-tok".to_string());
        st.authenticated_user = Some("kms_user".to_string());
        st.authenticated_user_id = Some(8);
    }
    let _ = EnvelopeV3 {
        version: 3,
        algorithm: "AES-GCM".to_string(),
        iv: String::new(),
        ciphertext: String::new(),
        ctx_tag: None,
    };
    sync_daemon_once(&vault_kms, &cfg_arc, &state_kms)
        .await
        .unwrap();
    assert_eq!(
        legacy_dav_hits.load(Ordering::SeqCst),
        1,
        "StandardKms account with subkeys.is_none() must keep legacy WebDAV PUT working"
    );
}

#[tokio::test]
async fn eld02_and_eld10_fail_closed_outbound_mail_drafts_imports_symmetric_attachments_and_metadata_blinding()
 {
    use elektrine_core::{KeyEpoch, MasterVaultKey};
    use elektrined::crypto::envelope::{EnvelopeV3, envelope_v3_decrypt};
    use elektrined::vault::{OutboundMailOp, OutboundSubmission};
    use std::sync::atomic::{AtomicU16, Ordering};

    let mdk = [0x84u8; 32];
    let email_key = derive_feature_subkey(&mdk, "email");
    let rcpt_mvk = MasterVaultKey::generate().unwrap();
    let (rcpt_pk, _rcpt_sk) = rcpt_mvk
        .derive_epoch_kem_keypair(KeyEpoch::new(1).unwrap())
        .unwrap();
    let rcpt_pq_str = json!({
        "format": "elektrine-pqkem-pubkey-v1",
        "epoch": 1,
        "x25519_pub": BASE64_STANDARD.encode(rcpt_pk.x25519_pk),
        "mlkem_ek": BASE64_STANDARD.encode(rcpt_pk.mlkem768_ek),
    })
    .to_string();

    let mb_status = Arc::new(AtomicU16::new(500));
    let rk_status = Arc::new(AtomicU16::new(200));
    let sends = Arc::new(RwLock::new(Vec::<serde_json::Value>::new()));
    let drafts = Arc::new(RwLock::new(Vec::<serde_json::Value>::new()));
    let imports = Arc::new(RwLock::new(Vec::<serde_json::Value>::new()));

    let app = Router::new()
        .route(
            "/api/mailbox",
            get({
                let st = mb_status.clone();
                move || {
                    let st = st.clone();
                    async move {
                        let code = StatusCode::from_u16(st.load(Ordering::SeqCst)).unwrap();
                        if code != StatusCode::OK {
                            return code.into_response();
                        }
                        Json(json!({ "mailbox": {} })).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails/recipient-keys",
            post({
                let st = rk_status.clone();
                let pq = rcpt_pq_str.clone();
                move || {
                    let st = st.clone();
                    let pq = pq.clone();
                    async move {
                        let code = StatusCode::from_u16(st.load(Ordering::SeqCst)).unwrap();
                        if code != StatusCode::OK {
                            return code.into_response();
                        }
                        Json(json!({
                            "keys": {
                                "bob@elektrine.com": { "pqkem_public_key": pq }
                            }
                        }))
                        .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/emails/send",
            post({
                let s = sends.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let s = s.clone();
                    async move {
                        s.write().await.push(body);
                        Json(json!({ "ok": true }))
                    }
                }
            }),
        )
        .route(
            "/api/emails/drafts",
            post({
                let d = drafts.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let d = d.clone();
                    async move {
                        d.write()
                            .await
                            .push(body.get("email").cloned().unwrap_or_default());
                        Json(json!({ "email": { "id": "draft-1", "status": "draft" } }))
                    }
                }
            }),
        )
        .route(
            "/api/emails/import",
            post({
                let im = imports.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let im = im.clone();
                    async move {
                        im.write()
                            .await
                            .push(body.get("email").cloned().unwrap_or_default());
                        (
                            StatusCode::CREATED,
                            Json(json!({ "email": { "id": "imp-1" } })),
                        )
                    }
                }
            }),
        )
        .route(
            "/api/emails",
            get(|| async { Json(json!({ "emails": [] })) }),
        )
        .route(
            "/api/sync/changes",
            get(|| async { Json(json!({ "cursor": 1, "latest_version": 1, "changes": [] })) }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let raw_mime_with_att = concat!(
        "From: alice@elektrine.com\r\n",
        "To: bob@elektrine.com\r\n",
        "Subject: Confidential Thread\r\n",
        "Message-ID: <real-client-id-99@laptop.local>\r\n",
        "In-Reply-To: <parent-secret@elektrine.com>\r\n",
        "References: <root-secret@elektrine.com> <parent-secret@elektrine.com>\r\n",
        "MIME-Version: 1.0\r\n",
        "Content-Type: multipart/mixed; boundary=\"BOUND1\"\r\n\r\n",
        "--BOUND1\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n",
        "Hello with attachment\r\n",
        "--BOUND1\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Disposition: attachment; filename=\"evidence.bin\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\n",
        "U0VDUkVULUFUVEFDSE1FTlQtQllURVM=\r\n",
        "--BOUND1--\r\n"
    );

    let mut v = VaultStore::new_locked();
    v.unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    v.queue_outbound(OutboundSubmission {
        from: "alice@elektrine.com".to_string(),
        recipients: vec!["bob@elektrine.com".to_string()],
        subject: "Confidential Thread".to_string(),
        body: "Hello with attachment".to_string(),
        raw_rfc822: raw_mime_with_att.as_bytes().to_vec(),
    });
    v.queue_mail_op(OutboundMailOp::SaveDraft {
        local_id: "loc-d1".to_string(),
        existing_remote_id: None,
        from: "alice@elektrine.com".to_string(),
        to: "bob@elektrine.com".to_string(),
        cc: None,
        bcc: None,
        subject: "Draft With Attachment".to_string(),
        body: "Draft body".to_string(),
        html_body: None,
        raw_rfc822: Some(raw_mime_with_att.as_bytes().to_vec()),
    });
    v.queue_mail_op(OutboundMailOp::ImportMessage {
        local_id: "loc-i1".to_string(),
        target_folder: "Archive".to_string(),
        from: "alice@elektrine.com".to_string(),
        to: "bob@elektrine.com".to_string(),
        cc: None,
        bcc: None,
        subject: "Imported Thread".to_string(),
        body: "Imported body".to_string(),
        html_body: None,
        read: true,
        flagged: false,
        answered: false,
        raw_rfc822: Some(raw_mime_with_att.as_bytes().to_vec()),
    });

    let vault = Arc::new(RwLock::new(v));
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("tok-eld02".to_string());
        st.authenticated_user = Some("alice".to_string());
        st.authenticated_user_id = Some(42);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert!(state.read().await.last_sync_error.is_some());
    assert_eq!(sends.read().await.len(), 0);
    assert_eq!(drafts.read().await.len(), 0);
    assert_eq!(imports.read().await.len(), 0);

    mb_status.store(200, Ordering::SeqCst);
    rk_status.store(500, Ordering::SeqCst);
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert!(state.read().await.last_sync_error.is_some());
    assert_eq!(
        sends.read().await.len(),
        0,
        "recipient-keys HTTP 500 must requeue outbound send instead of sending plaintext"
    );
    assert_eq!(drafts.read().await.len(), 1);
    assert_eq!(imports.read().await.len(), 1);

    {
        let d0 = &drafts.read().await[0];
        let env: EnvelopeV3 =
            serde_json::from_value(d0["client_encrypted_payload"].clone()).unwrap();
        let plain = envelope_v3_decrypt(
            &email_key,
            &env,
            &json!({ "purpose": "email-headers", "uid": 42, "v": 3 }),
        )
        .unwrap();
        let inner: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(inner["attachments"][0]["filename"], json!("evidence.bin"));
        assert_eq!(
            BASE64_STANDARD
                .decode(inner["attachments"][0]["data"].as_str().unwrap())
                .unwrap(),
            b"SECRET-ATTACHMENT-BYTES"
        );
    }

    {
        let im0 = &imports.read().await[0];
        assert!(im0.get("in_reply_to").is_none());
        assert!(im0.get("references").is_none());
        let wire_mid = im0["message_id"].as_str().unwrap();
        assert!(
            wire_mid.starts_with("<msg-") && !wire_mid.contains("laptop.local"),
            "expected opaque Message-ID on ZK import, got: {wire_mid}"
        );
    }

    rk_status.store(200, Ordering::SeqCst);
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let s = sends.read().await;
        assert_eq!(s.len(), 1);
        assert!(s[0].get("in_reply_to").is_none());
        assert!(s[0].get("references").is_none());
        let wire_mid = s[0]["message_id"].as_str().unwrap();
        assert!(
            wire_mid.starts_with("<msg-") && !wire_mid.contains("laptop.local"),
            "expected opaque Message-ID on E2EE send, got: {wire_mid}"
        );

        let sender_env: EnvelopeV3 =
            serde_json::from_value(s[0]["client_encrypted_payload"].clone()).unwrap();
        let sender_plain = envelope_v3_decrypt(
            &email_key,
            &sender_env,
            &json!({ "purpose": "email-headers", "uid": 42, "v": 3 }),
        )
        .unwrap();
        let sender_inner: serde_json::Value = serde_json::from_slice(&sender_plain).unwrap();
        assert_eq!(
            sender_inner["in_reply_to"],
            json!("<parent-secret@elektrine.com>")
        );
        assert_eq!(
            BASE64_STANDARD
                .decode(sender_inner["attachments"][0]["data"].as_str().unwrap())
                .unwrap(),
            b"SECRET-ATTACHMENT-BYTES"
        );
    }
}

#[tokio::test]
async fn eld04_keychain_restore_applies_saved_tor_settings_before_sync() {
    use elektrined::sync::try_restore_saved_session_with_opts;

    // SAFETY: Test-only process environment mutation for enabling the file keystore backend.
    unsafe {
        std::env::set_var("ELEKTRINED_INSECURE_FILE_KEYSTORE", "1");
    }

    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-eld04-restore-{}", uuid::Uuid::new_v4()));
    let closed_socks: std::net::SocketAddr = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };

    let saved = SavedDaemonSession {
        version: 1,
        server_url: "https://elektrine.com".to_string(),
        username: "tor_restored_user".to_string(),
        user_id: Some(77),
        primary_domain: Some("murderkube.com".to_string()),
        auth_token: "saved-tor-tok".to_string(),
        mdk_b64: BASE64_STANDARD.encode([0xABu8; 32]),
        kt_public_key: None,
        kt_origin: "elektrine.com/kt/v1".to_string(),
        kt_verified: false,
        kt_tree_size: None,
        kt_root_hash: None,
        min_srp_version: 3,
        tor_enabled: true,
        tor_proxy: Some(closed_socks),
        theme: None,
    };
    save_daemon_session(&tmp_vault, &saved).unwrap();

    let loaded = load_daemon_session(&tmp_vault).unwrap().unwrap();
    assert!(loaded.tor_enabled);
    assert_eq!(loaded.tor_proxy, Some(closed_socks));
    assert_eq!(loaded.primary_domain.as_deref(), Some("murderkube.com"));

    let cfg = Config {
        vault_path: tmp_vault.clone(),
        tor_enabled: false,
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let vault = Arc::new(RwLock::new(VaultStore::new_locked()));
    let state = DaemonSyncState::new_shared(&cfg);

    let restored = try_restore_saved_session_with_opts(&cfg_arc, &vault, &state, false).await;
    assert!(restored);
    {
        let c = cfg_arc.read().await;
        assert!(c.tor_enabled);
        assert_eq!(c.tor_proxy, closed_socks);
    }
    {
        let st = state.read().await;
        assert_eq!(st.primary_domain.as_deref(), Some("murderkube.com"));
    }

    let _ = clear_daemon_session(&tmp_vault);
    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn autosync_loop_wakes_on_local_ops_and_recovers_after_rate_limit_cooldown() {
    use elektrined::sync::run_autosync_loop;
    use elektrined::vault::{CustodyMode, OutboundMailOp};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    let rate_limit_inbox = Arc::new(AtomicBool::new(true));
    let created_folders = Arc::new(AtomicUsize::new(0));

    let app = Router::new()
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 12, "changes": [] })),
                )
            }),
        )
        .route(
            "/api/email-folders",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "folders": [], "categories": [] })),
                )
            })
            .post({
                let created = Arc::clone(&created_folders);
                move |Json(body): Json<serde_json::Value>| {
                    let created = Arc::clone(&created);
                    async move {
                        let id = created.fetch_add(1, Ordering::SeqCst) + 1;
                        let name = body
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or("Folder");
                        (
                            StatusCode::CREATED,
                            Json(json!({ "folder": { "id": id, "name": name } })),
                        )
                    }
                }
            }),
        )
        .route(
            "/api/emails",
            get({
                let rl = Arc::clone(&rate_limit_inbox);
                move || {
                    let rl = Arc::clone(&rl);
                    async move {
                        if rl.swap(false, Ordering::SeqCst) {
                            return (
                                StatusCode::TOO_MANY_REQUESTS,
                                [(header::RETRY_AFTER, "1")],
                                Json(json!({ "errors": { "detail": "Too Many Requests" } })),
                            )
                                .into_response();
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [],
                                "folder": "inbox",
                                "page": 1,
                                "limit": 100,
                                "total_pages": 1,
                                "total_count": 0,
                                "has_next": false,
                                "has_prev": false
                            })),
                        )
                            .into_response()
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = Config {
        vault_path: unique_test_vault_path("daemon"),
        server_url: format!("http://{srv_addr}"),
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let vault = Arc::new(RwLock::new(VaultStore::new_locked()));
    vault
        .write()
        .await
        .unlock_with_mdk([0x42u8; 32], CustodyMode::SovereignZeroKnowledge)
        .unwrap();

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("autosync-test-token".to_string());
        st.authenticated_user = Some("autosync_user".to_string());
    }

    vault.read().await.notify_sync();
    let loop_handle = tokio::spawn(run_autosync_loop(
        Arc::clone(&vault),
        Arc::clone(&cfg_arc),
        Arc::clone(&state),
        60,
    ));

    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let (ver, status, err, rl_until) = {
                let st = state.read().await;
                (
                    st.last_sync_version,
                    st.last_sync_status.clone(),
                    st.last_sync_error.clone(),
                    st.rate_limited_until,
                )
            };
            if ver == 12 && status.starts_with("Synced (") && rl_until.is_none() {
                assert!(err.is_none(), "expected no sticky sync error, got {err:?}");
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("autosync loop must automatically recover right after rate-limit cooldown expires");

    vault
        .write()
        .await
        .queue_mail_op(OutboundMailOp::CreateFolder {
            name: "AutosyncImmediate".to_string(),
        });

    tokio::time::timeout(Duration::from_secs(2), async {
        while created_folders.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("local mail op must trigger immediate debounced autosync");

    loop_handle.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn monarch_browser_pairing_resolves_sealed_username_and_encrypted_identity_fallback() {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit, Payload},
    };
    use elektrined::crypto::b64::BASE64_STANDARD;
    use elektrined::crypto::pairing::{
        SealedBrowserPayload, compute_secret_hash, seal_pairing_bundle_for_daemon,
    };
    use elektrined::sync::{
        BrowserPairingStartRequest, PairingCompletionOutcome,
        poll_and_complete_browser_pairing_opts, start_browser_pairing,
    };

    #[derive(Clone)]
    struct MockMonarchPair {
        secret_hash: String,
        public_key: String,
        approved_sealed: Option<SealedBrowserPayload>,
        user_json: serde_json::Value,
    }

    let pair_store: Arc<RwLock<std::collections::HashMap<String, MockMonarchPair>>> =
        Arc::new(RwLock::new(std::collections::HashMap::new()));

    let app = Router::new()
        .route(
            "/api/auth/elektrined/pair",
            post({
                let store = pair_store.clone();
                move |Json(payload): Json<serde_json::Value>| {
                    let store = store.clone();
                    async move {
                        let id = payload["pairing_id"].as_str().unwrap_or("").to_string();
                        let secret_hash = payload["secret_hash"].as_str().unwrap_or("").to_string();
                        let public_key = payload["public_key"].as_str().unwrap_or("").to_string();
                        store.write().await.insert(
                            id,
                            MockMonarchPair {
                                secret_hash,
                                public_key,
                                approved_sealed: None,
                                user_json: json!({
                                    "id": 88,
                                    "username": "a0123456789abcd",
                                    "monarch_mode": true,
                                    "primary_domain": "elektrine.com"
                                }),
                            },
                        );
                        (StatusCode::CREATED, Json(json!({ "status": "pending" }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/auth/elektrined/pair/{id}",
            get({
                let store = pair_store.clone();
                move |Path(id): Path<String>, headers: HeaderMap| {
                    let store = store.clone();
                    async move {
                        let secret = headers
                            .get("x-pairing-secret")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        let mut guard = store.write().await;
                        let Some(rec) = guard.get(&id).cloned() else {
                            return StatusCode::NOT_FOUND.into_response();
                        };
                        if compute_secret_hash(secret) != rec.secret_hash {
                            return StatusCode::UNAUTHORIZED.into_response();
                        }
                        if let Some(sealed) = rec.approved_sealed {
                            guard.remove(&id);
                            return (
                                StatusCode::OK,
                                Json(json!({
                                    "status": "approved",
                                    "token": "monarch-pair-tok",
                                    "user": rec.user_json,
                                    "sealed": sealed
                                })),
                            )
                                .into_response();
                        }
                        (StatusCode::ACCEPTED, Json(json!({ "status": "pending" }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 1, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    let srv_handle = tokio::spawn(async move {
        axum::serve(mock_l, app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url.clone(),
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let vault = Arc::new(RwLock::new(VaultStore::new_locked()));
    let state = DaemonSyncState::new_shared(&cfg);

    let started1 = start_browser_pairing(
        &cfg_arc,
        &vault,
        &state,
        BrowserPairingStartRequest::default(),
    )
    .await
    .unwrap();
    let code1 = started1.display_code.replace('-', "");
    let mdk = [0x71u8; 32];
    {
        let mut guard = pair_store.write().await;
        let rec = guard.get_mut(&started1.pairing_id).unwrap();
        rec.approved_sealed = Some(
            seal_pairing_bundle_for_daemon(
                &started1.pairing_id,
                &rec.public_key,
                &code1,
                Some(&mdk),
                Some("chosen_monarch"),
            )
            .unwrap(),
        );
    }
    let outcome1 = poll_and_complete_browser_pairing_opts(&cfg_arc, &vault, &state, true)
        .await
        .unwrap();
    assert_eq!(
        outcome1,
        PairingCompletionOutcome::Completed("chosen_monarch".to_string())
    );
    assert_eq!(
        state.read().await.authenticated_user.as_deref(),
        Some("chosen_monarch")
    );
    assert_eq!(
        cfg_arc.read().await.username.as_deref(),
        Some("chosen_monarch")
    );

    let started2 = start_browser_pairing(
        &cfg_arc,
        &vault,
        &state,
        BrowserPairingStartRequest::default(),
    )
    .await
    .unwrap();
    let code2 = started2.display_code.replace('-', "");
    let id_subkey = derive_feature_subkey(&mdk, "monarch_identity");
    let cipher = Aes256Gcm::new_from_slice(&id_subkey).unwrap();
    let iv = [0x22u8; 12];
    let aad =
        b"{\"algorithm\":\"AES-GCM\",\"kdf\":\"master\",\"purpose\":\"elektrine-monarch-identity-v1\",\"version\":1}";
    let ct = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: br#"{"username":"Fallback_Monarch","domains":["sovereign.example"]}"#
                    .as_slice(),
                aad: aad.as_slice(),
            },
        )
        .unwrap();
    let enc_identity = json!({
        "version": 1,
        "algorithm": "AES-GCM",
        "kdf": "master",
        "iv": BASE64_STANDARD.encode(iv),
        "ciphertext": BASE64_STANDARD.encode(ct),
    });
    {
        let mut guard = pair_store.write().await;
        let rec = guard.get_mut(&started2.pairing_id).unwrap();
        rec.user_json = json!({
            "id": 89,
            "username": "monarch",
            "monarch_mode": true,
            "primary_domain": "sovereign.example",
            "encrypted_identity": enc_identity,
        });
        rec.approved_sealed = Some(
            seal_pairing_bundle_for_daemon(
                &started2.pairing_id,
                &rec.public_key,
                &code2,
                Some(&mdk),
                None,
            )
            .unwrap(),
        );
    }
    let outcome2 = poll_and_complete_browser_pairing_opts(&cfg_arc, &vault, &state, true)
        .await
        .unwrap();
    assert_eq!(
        outcome2,
        PairingCompletionOutcome::Completed("fallback_monarch".to_string())
    );
    assert_eq!(
        state.read().await.authenticated_user.as_deref(),
        Some("fallback_monarch")
    );
    assert_eq!(
        state.read().await.primary_domain.as_deref(),
        Some("sovereign.example")
    );
    assert_eq!(
        cfg_arc.read().await.username.as_deref(),
        Some("fallback_monarch")
    );

    srv_handle.abort();
}

#[tokio::test]
async fn outbound_mail_http_402_insufficient_credits_is_transient_and_not_permanently_dropped() {
    use elektrined::sync::is_permanent_mail_send_error;
    use elektrined::vault::OutboundSubmission;
    use std::sync::atomic::{AtomicUsize, Ordering};

    assert!(!is_permanent_mail_send_error(
        "mail_send_http_402: insufficient_email_credits"
    ));
    assert!(!is_permanent_mail_send_error("mail_send_http_402"));
    assert!(is_permanent_mail_send_error(
        "mail_send_http_422: unauthorized_from_address"
    ));

    let send_calls = Arc::new(AtomicUsize::new(0));
    let credits_available = Arc::new(RwLock::new(false));

    let mock_app = Router::new()
        .route(
            "/api/emails/send",
            post({
                let calls = send_calls.clone();
                let ok_flag = credits_available.clone();
                move || {
                    let calls = calls.clone();
                    let ok_flag = ok_flag.clone();
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if *ok_flag.read().await {
                            (StatusCode::OK, Json(json!({ "id": "sent-after-topup" })))
                                .into_response()
                        } else {
                            (
                                StatusCode::PAYMENT_REQUIRED,
                                Json(json!({ "error": "insufficient_email_credits" })),
                            )
                                .into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 1, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    let srv_handle = tokio::spawn(async move {
        axum::serve(mock_l, mock_app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let mut v_store = VaultStore::new_unlocked_default();
    v_store.queue_outbound(OutboundSubmission {
        from: "alice@elektrine.com".to_string(),
        recipients: vec!["bob@elektrine.com".to_string()],
        subject: "Queued Until Credits Topped Up".to_string(),
        body: "Do not drop me on HTTP 402!".to_string(),
        raw_rfc822: b"From: alice@elektrine.com\r\nTo: bob@elektrine.com\r\nSubject: Queued Until Credits Topped Up\r\n\r\nDo not drop me on HTTP 402!\r\n".to_vec(),
    });
    let vault = Arc::new(RwLock::new(v_store));
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("credits-tok".to_string());
        st.authenticated_user = Some("alice".to_string());
        st.authenticated_user_id = Some(42);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(send_calls.load(Ordering::SeqCst), 1);
    assert_eq!(vault.read().await.pending_outbound_len(), 1);
    assert_eq!(vault.read().await.failed_outbound_len(), 0);
    {
        let st = state.read().await;
        let err = st
            .last_sync_error
            .as_deref()
            .expect("expected sync error banner on HTTP 402");
        assert!(err.contains("insufficient email credits"));
        assert!(err.contains("402"));
    }

    *credits_available.write().await = true;
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(send_calls.load(Ordering::SeqCst), 2);
    assert_eq!(vault.read().await.pending_outbound_len(), 0);
    assert_eq!(vault.read().await.failed_outbound_len(), 0);
    assert!(state.read().await.last_sync_error.is_none());

    srv_handle.abort();
}

#[tokio::test]
async fn engram_cold_restart_startup_delete_discovery_deletes_note_and_project() {
    use axum::routing::delete;
    use elektrined::sync::engram_seal_note_envelope;

    let mdk = [0x5Au8; 32];
    let engram_key = derive_feature_subkey(&mdk, "engram");
    let user_id: u64 = 42;
    let project_id: u64 = 77;
    let project_pub_id = "proj-cold-77";
    let source_id: u64 = 501;

    let proj_plain = serde_json::to_vec(&json!({ "name": "MyProject" })).unwrap();
    let proj_aad = json!({
        "field": "project",
        "purpose": "engram",
        "rid": project_pub_id,
        "uid": user_id,
        "v": 3
    });
    let proj_env = envelope_v3_encrypt(&engram_key, &proj_plain, &proj_aad, Some(512)).unwrap();
    let note_env = engram_seal_note_envelope(&engram_key, "note", "Secret body", &[]).unwrap();

    let remote_projects = Arc::new(RwLock::new(vec![json!({
        "id": project_id,
        "public_id": project_pub_id,
        "name": "Encrypted project",
        "encrypted_envelope": proj_env
    })]));
    let remote_sources = Arc::new(RwLock::new(vec![json!({
        "id": source_id,
        "project_id": project_id,
        "source_type": "markdown",
        "encrypted": true,
        "encrypted_content": note_env,
        "updated_at": "2026-11-24T00:00:00Z"
    })]));
    let deleted_sources = Arc::new(RwLock::new(Vec::<String>::new()));
    let deleted_projects = Arc::new(RwLock::new(Vec::<String>::new()));

    let mock_app = Router::new()
        .route(
            "/api/engram/projects",
            get({
                let rp = remote_projects.clone();
                move || {
                    let rp = rp.clone();
                    async move {
                        let list = rp.read().await.clone();
                        (StatusCode::OK, Json(json!({ "projects": list }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/engram/projects/{id}",
            delete({
                let rp = remote_projects.clone();
                let dp = deleted_projects.clone();
                move |Path(id): Path<String>| {
                    let rp = rp.clone();
                    let dp = dp.clone();
                    async move {
                        dp.write().await.push(id.clone());
                        rp.write().await.retain(|p| {
                            p.get("id").and_then(|v| v.as_u64()).map(|n| n.to_string())
                                != Some(id.clone())
                        });
                        (StatusCode::OK, Json(json!({ "deleted": true }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/engram/sources",
            get({
                let rs = remote_sources.clone();
                move || {
                    let rs = rs.clone();
                    async move {
                        let list = rs.read().await.clone();
                        (StatusCode::OK, Json(json!({ "sources": list }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/engram/sources/{id}",
            delete({
                let rs = remote_sources.clone();
                let ds = deleted_sources.clone();
                move |Path(id): Path<String>| {
                    let rs = rs.clone();
                    let ds = ds.clone();
                    async move {
                        ds.write().await.push(id.clone());
                        rs.write().await.retain(|s| {
                            s.get("id").and_then(|v| v.as_u64()).map(|n| n.to_string())
                                != Some(id.clone())
                        });
                        (StatusCode::OK, Json(json!({ "deleted": true }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/sync/changes",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({ "latest_version": 1, "changes": [] })),
                )
                    .into_response()
            }),
        )
        .route(
            "/api/emails",
            get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))).into_response() }),
        )
        .route(
            "/api/mailbox",
            get(|| async { (StatusCode::OK, Json(json!({ "mailbox": {} }))).into_response() }),
        )
        .route(
            "/api/calendars",
            get(|| async { (StatusCode::OK, Json(json!({ "calendars": [] }))).into_response() }),
        )
        .route(
            "/api/contacts",
            get(|| async { (StatusCode::OK, Json(json!({ "contacts": [] }))).into_response() }),
        )
        .route(
            "/api/soma/view",
            get(|| async {
                (StatusCode::OK, Json(json!({ "folders": [], "files": [] }))).into_response()
            }),
        );

    let mock_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", mock_l.local_addr().unwrap());
    let srv_handle = tokio::spawn(async move {
        axum::serve(mock_l, mock_app).await.unwrap();
    });

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("daemon"),
        server_url: mock_url,
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));

    let mut v_store = VaultStore::new_locked();
    v_store
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    v_store.queue_dav_delete("/engram/MyProject/note.md".to_string());
    v_store.queue_dav_delete_col("/engram/MyProject/".to_string());
    let vault = Arc::new(RwLock::new(v_store));

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("engram-cold-tok".to_string());
        st.authenticated_user = Some("alice".to_string());
        st.authenticated_user_id = Some(user_id);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();

    assert_eq!(
        deleted_sources.read().await.as_slice(),
        &[source_id.to_string()],
        "startup discovery must resolve and delete remote Engram source"
    );
    assert_eq!(
        deleted_projects.read().await.as_slice(),
        &[project_id.to_string()],
        "startup discovery must resolve and delete remote Engram project"
    );
    {
        let v = vault.read().await;
        assert!(
            !v.webdav_collections.contains("/engram/MyProject/"),
            "deleted Engram project collection must not be re-registered"
        );
        assert!(
            !v.webdav_items.contains_key("/engram/MyProject/note.md"),
            "deleted Engram note must not be re-stored"
        );
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let v = vault.read().await;
        assert!(!v.webdav_collections.contains("/engram/MyProject/"));
        assert!(!v.webdav_items.contains_key("/engram/MyProject/note.md"));
    }

    srv_handle.abort();
}

#[tokio::test]
async fn background_tick_skips_unchanged_services_via_state_tokens_and_adopts_refreshed_token() {
    use elektrined::sync::sync_daemon_background_tick;
    use elektrined::vault::CustodyMode;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let sync_changes_hits = Arc::new(AtomicUsize::new(0));
    let folders_hits = Arc::new(AtomicUsize::new(0));
    let emails_hits = Arc::new(AtomicUsize::new(0));
    let dav_hits = Arc::new(AtomicUsize::new(0));
    let mail_token = Arc::new(RwLock::new("mail-tok-v1".to_string()));
    let send_refreshed_header = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen_auth_headers = Arc::new(RwLock::new(Vec::<String>::new()));

    let app = Router::new()
        .route(
            "/api/sync/changes",
            get({
                let hits = Arc::clone(&sync_changes_hits);
                let mail_tok = Arc::clone(&mail_token);
                let send_refresh = Arc::clone(&send_refreshed_header);
                let auth_log = Arc::clone(&seen_auth_headers);
                move |headers: axum::http::HeaderMap| {
                    let hits = Arc::clone(&hits);
                    let mail_tok = Arc::clone(&mail_tok);
                    let send_refresh = Arc::clone(&send_refresh);
                    let auth_log = Arc::clone(&auth_log);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(auth) = headers
                            .get(header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                        {
                            auth_log.write().await.push(auth.to_string());
                        }
                        let mt = mail_tok.read().await.clone();
                        let body = Json(json!({
                            "latest_version": 42,
                            "changes": [],
                            "state_tokens": {
                                "mail": mt,
                                "soma": "soma-v1",
                                "calendar": "cal-v1",
                                "contacts": "cnt-v1",
                                "engram": "eng-v1"
                            }
                        }));
                        if send_refresh.swap(false, Ordering::SeqCst) {
                            (
                                StatusCode::OK,
                                [(
                                    header::HeaderName::from_static("x-refreshed-token"),
                                    "rotated-bearer-token-2",
                                )],
                                body,
                            )
                                .into_response()
                        } else {
                            (StatusCode::OK, body).into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/api/email-folders",
            get({
                let hits = Arc::clone(&folders_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            Json(json!({ "folders": [], "categories": [] })),
                        )
                    }
                }
            }),
        )
        .route(
            "/api/emails",
            get({
                let hits = Arc::clone(&emails_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (
                            StatusCode::OK,
                            Json(json!({
                                "emails": [],
                                "folder": "inbox",
                                "page": 1,
                                "limit": 100,
                                "total_pages": 1,
                                "total_count": 0,
                                "has_next": false,
                                "has_prev": false
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/api/soma",
            get({
                let hits = Arc::clone(&dav_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "folders": [], "files": [] })))
                    }
                }
            }),
        )
        .route(
            "/api/calendars",
            get({
                let hits = Arc::clone(&dav_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "calendars": [] })))
                    }
                }
            }),
        )
        .route(
            "/api/contacts",
            get({
                let hits = Arc::clone(&dav_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "contacts": [] })))
                    }
                }
            }),
        )
        .route(
            "/api/engram/projects",
            get({
                let hits = Arc::clone(&dav_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "projects": [] })))
                    }
                }
            }),
        )
        .route(
            "/api/engram/sources",
            get({
                let hits = Arc::clone(&dav_hits);
                move || {
                    let hits = Arc::clone(&hits);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        (StatusCode::OK, Json(json!({ "sources": [] })))
                    }
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = Config {
        vault_path: unique_test_vault_path("daemon"),
        server_url: format!("http://{srv_addr}"),
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let vault = Arc::new(RwLock::new(VaultStore::new_locked()));
    vault
        .write()
        .await
        .unlock_with_mdk([0x51u8; 32], CustodyMode::StandardKms)
        .unwrap();

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("initial-bearer-token-1".to_string());
        st.authenticated_user = Some("efficient_user".to_string());
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(sync_changes_hits.load(Ordering::SeqCst), 1);
    assert!(folders_hits.load(Ordering::SeqCst) > 0);
    assert!(emails_hits.load(Ordering::SeqCst) > 0);
    assert!(dav_hits.load(Ordering::SeqCst) > 0);

    folders_hits.store(0, Ordering::SeqCst);
    emails_hits.store(0, Ordering::SeqCst);
    dav_hits.store(0, Ordering::SeqCst);
    sync_daemon_background_tick(&vault, &cfg_arc, &state)
        .await
        .unwrap();
    assert_eq!(sync_changes_hits.load(Ordering::SeqCst), 2);
    assert_eq!(
        folders_hits.load(Ordering::SeqCst),
        0,
        "idle tick must skip /api/email-folders when mail state_token is unchanged"
    );
    assert_eq!(
        emails_hits.load(Ordering::SeqCst),
        0,
        "idle tick must skip /api/emails when mail state_token is unchanged"
    );
    assert_eq!(
        dav_hits.load(Ordering::SeqCst),
        0,
        "idle tick must skip all DAV sweeps when DAV state_tokens are unchanged"
    );

    *mail_token.write().await = "mail-tok-v2".to_string();
    send_refreshed_header.store(true, Ordering::SeqCst);
    sync_daemon_background_tick(&vault, &cfg_arc, &state)
        .await
        .unwrap();
    assert_eq!(folders_hits.load(Ordering::SeqCst), 1);
    assert!(emails_hits.load(Ordering::SeqCst) > 0);
    assert_eq!(
        dav_hits.load(Ordering::SeqCst),
        0,
        "mail-only state_token bump must not trigger DAV sweeps"
    );
    assert_eq!(
        state.read().await.auth_token.as_deref(),
        Some("rotated-bearer-token-2")
    );

    sync_daemon_background_tick(&vault, &cfg_arc, &state)
        .await
        .unwrap();
    let auths = seen_auth_headers.read().await;
    assert_eq!(
        auths.last().map(String::as_str),
        Some("Bearer rotated-bearer-token-2")
    );

    srv_handle.abort();
}

#[tokio::test]
async fn get_sync_changes_429_and_401_abort_tick_without_hammering_dav_or_mail() {
    use elektrined::sync::sync_daemon_background_tick;
    use elektrined::vault::CustodyMode;
    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};

    let sync_status = Arc::new(AtomicU16::new(429));
    let followup_hits = Arc::new(AtomicUsize::new(0));

    let bump = {
        let hits = Arc::clone(&followup_hits);
        move || {
            let hits = Arc::clone(&hits);
            async move {
                hits.fetch_add(1, Ordering::SeqCst);
                (StatusCode::OK, Json(json!({})))
            }
        }
    };

    let app = Router::new()
        .route(
            "/api/sync/changes",
            get({
                let status = Arc::clone(&sync_status);
                move || {
                    let status = Arc::clone(&status);
                    async move {
                        match status.load(Ordering::SeqCst) {
                            429 => (
                                StatusCode::TOO_MANY_REQUESTS,
                                [(header::RETRY_AFTER, "5")],
                                Json(json!({ "errors": { "detail": "Too Many Requests" } })),
                            )
                                .into_response(),
                            401 => (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({ "error": "The access token is invalid" })),
                            )
                                .into_response(),
                            _ => (
                                StatusCode::OK,
                                Json(json!({ "latest_version": 1, "changes": [] })),
                            )
                                .into_response(),
                        }
                    }
                }
            }),
        )
        .route("/api/email-folders", get(bump.clone()))
        .route("/api/emails", get(bump.clone()))
        .route("/api/soma", get(bump.clone()))
        .route("/api/calendars", get(bump.clone()))
        .route("/api/contacts", get(bump.clone()))
        .route("/api/engram/projects", get(bump));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = Config {
        vault_path: unique_test_vault_path("daemon"),
        server_url: format!("http://{srv_addr}"),
        ..Default::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let vault = Arc::new(RwLock::new(VaultStore::new_locked()));
    vault
        .write()
        .await
        .unlock_with_mdk([0x52u8; 32], CustodyMode::StandardKms)
        .unwrap();

    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("rate-limit-test-tok".to_string());
        st.authenticated_user = Some("rl_user".to_string());
    }

    sync_daemon_background_tick(&vault, &cfg_arc, &state)
        .await
        .unwrap();
    assert_eq!(
        followup_hits.load(Ordering::SeqCst),
        0,
        "429 from /api/sync/changes must abort tick immediately without hammering DAV or mail"
    );
    assert!(state.read().await.rate_limited_until.is_some());

    {
        let mut st = state.write().await;
        st.rate_limited_until = None;
    }
    sync_status.store(401, Ordering::SeqCst);
    let err = sync_daemon_background_tick(&vault, &cfg_arc, &state)
        .await
        .expect_err("401 from /api/sync/changes must return error");
    assert!(err.contains("401"));
    assert_eq!(
        followup_hits.load(Ordering::SeqCst),
        0,
        "401 from /api/sync/changes must abort tick immediately without hammering DAV or mail"
    );
    {
        let st = state.read().await;
        assert!(st.auth_expired);
        assert!(
            st.last_sync_status.contains("Session expired"),
            "unexpected status: {}",
            st.last_sync_status
        );
    }

    {
        let mut st = state.write().await;
        for _ in 0..5 {
            st.record_preview_retry("stuck-msg-1");
        }
        assert!(
            st.next_preview_retry_delay(std::time::Instant::now())
                .is_some()
        );
        st.record_preview_retry("stuck-msg-1");
        assert!(
            st.next_preview_retry_delay(std::time::Instant::now())
                .is_none(),
            "exhausted preview retry must stop fast autosync wakeups"
        );
    }

    srv_handle.abort();
}

#[tokio::test]
async fn engram_string_public_id_projects_and_large_chunked_soma_upload_roundtrip() {
    use axum::body::Bytes;
    use axum::routing::{delete, put};
    use elektrined::sync::engram_seal_note_envelope;

    let mdk = [0x61u8; 32];
    let engram_key = derive_feature_subkey(&mdk, "engram");
    let user_id: u64 = 88;
    let existing_proj_hex_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
    let existing_src_hex_id = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();

    let existing_proj_plain = serde_json::to_vec(&json!({ "name": "AlphaProj" })).unwrap();
    let existing_proj_aad = json!({
        "field": "project",
        "purpose": "engram",
        "rid": existing_proj_hex_id,
        "uid": user_id,
        "v": 3
    });
    let existing_proj_env = envelope_v3_encrypt(
        &engram_key,
        &existing_proj_plain,
        &existing_proj_aad,
        Some(512),
    )
    .unwrap();
    let existing_note_env =
        engram_seal_note_envelope(&engram_key, "Overview", "Hello from AlphaProj", &[]).unwrap();

    let remote_projects = Arc::new(RwLock::new(vec![json!({
        "id": existing_proj_hex_id,
        "name": "Encrypted project",
        "encrypted_envelope": existing_proj_env
    })]));
    let remote_sources = Arc::new(RwLock::new(vec![json!({
        "id": existing_src_hex_id,
        "project_id": existing_proj_hex_id,
        "source_type": "markdown",
        "encrypted": true,
        "encrypted_content": existing_note_env,
        "updated_at": "2026-11-26T00:00:00Z"
    })]));
    let created_project_pub_ids = Arc::new(RwLock::new(Vec::<String>::new()));
    let deleted_project_ids = Arc::new(RwLock::new(Vec::<String>::new()));

    type ChunkSessionMap =
        std::collections::HashMap<String, (serde_json::Value, Vec<Option<Vec<u8>>>)>;
    type StoredSomaFile = (String, serde_json::Value, Vec<u8>);

    let chunk_sessions: Arc<RwLock<ChunkSessionMap>> =
        Arc::new(RwLock::new(std::collections::HashMap::new()));
    let stored_soma_files: Arc<RwLock<Vec<StoredSomaFile>>> = Arc::new(RwLock::new(Vec::new()));

    let mock_app = Router::new()
        .route(
            "/api/engram/projects",
            get({
                let rp = remote_projects.clone();
                move || {
                    let rp = rp.clone();
                    async move {
                        (StatusCode::OK, Json(json!({ "data": { "projects": rp.read().await.clone() } })))
                            .into_response()
                    }
                }
            })
            .post({
                let rp = remote_projects.clone();
                let cp = created_project_pub_ids.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let rp = rp.clone();
                    let cp = cp.clone();
                    async move {
                        let proj = body.get("project").unwrap_or(&body);
                        let pub_id = proj
                            .get("public_id")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        assert_eq!(pub_id.len(), 32, "public_id must be valid 32-hex Elektrine.PublicId: {pub_id}");
                        assert!(pub_id.chars().all(|c| c.is_ascii_hexdigit()), "public_id must be hex: {pub_id}");
                        cp.write().await.push(pub_id.clone());
                        let created = json!({
                            "id": pub_id,
                            "name": proj.get("name").cloned().unwrap_or(json!("Encrypted project")),
                            "encrypted_envelope": proj.get("encrypted_envelope").cloned().unwrap_or(serde_json::Value::Null)
                        });
                        rp.write().await.push(created.clone());
                        (StatusCode::CREATED, Json(json!({ "data": { "project": created } })))
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/engram/projects/{id}",
            delete({
                let rp = remote_projects.clone();
                let dp = deleted_project_ids.clone();
                move |Path(id): Path<String>| {
                    let rp = rp.clone();
                    let dp = dp.clone();
                    async move {
                        dp.write().await.push(id.clone());
                        rp.write()
                            .await
                            .retain(|p| p.get("id").and_then(|v| v.as_str()) != Some(id.as_str()));
                        (StatusCode::OK, Json(json!({ "deleted": true }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/engram/sources",
            get({
                let rs = remote_sources.clone();
                move || {
                    let rs = rs.clone();
                    async move {
                        (StatusCode::OK, Json(json!({ "data": { "sources": rs.read().await.clone() } })))
                            .into_response()
                    }
                }
            })
            .post({
                let rs = remote_sources.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let rs = rs.clone();
                    async move {
                        let src = body.get("source").unwrap_or(&body);
                        let new_id = uuid::Uuid::new_v4().simple().to_string();
                        let created = json!({
                            "id": new_id,
                            "project_id": src.get("project_id").cloned().unwrap_or(serde_json::Value::Null),
                            "source_type": "markdown",
                            "encrypted": true,
                            "encrypted_content": src.get("encrypted_content").cloned().unwrap_or(serde_json::Value::Null),
                            "updated_at": "2026-11-26T00:01:00Z"
                        });
                        rs.write().await.push(created.clone());
                        (StatusCode::CREATED, Json(json!({ "data": { "source": created } })))
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma",
            get({
                let sf = stored_soma_files.clone();
                move || {
                    let sf = sf.clone();
                    async move {
                        let files: Vec<serde_json::Value> = sf
                            .read()
                            .await
                            .iter()
                            .map(|(pid, meta, bytes)| {
                                json!({
                                    "public_id": pid,
                                    "path": format!("enc-{pid}.bin"),
                                    "original_filename": format!("enc-{pid}.bin"),
                                    "content_type": "application/octet-stream",
                                    "size": bytes.len(),
                                    "encrypted": true,
                                    "encrypted_meta": meta,
                                    "updated_at": "2026-11-26T00:02:00Z"
                                })
                            })
                            .collect();
                        (StatusCode::OK, Json(json!({ "current_folder": "", "folders": [], "files": files })))
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/uploads",
            post({
                let cs = chunk_sessions.clone();
                move |Json(body): Json<serde_json::Value>| {
                    let cs = cs.clone();
                    async move {
                        let total_chunks = body["total_chunks"].as_u64().unwrap() as usize;
                        assert!(total_chunks >= 4, "13 MiB payload must use >= 4 chunks");
                        assert_eq!(body["encrypted"], json!(true));
                        let sid = uuid::Uuid::new_v4().to_string();
                        cs.write().await.insert(
                            sid.clone(),
                            (body["encrypted_meta"].clone(), vec![None; total_chunks]),
                        );
                        (StatusCode::OK, Json(json!({ "ok": true, "session_id": sid })))
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/uploads/{sid}/chunks/{idx}",
            put({
                let cs = chunk_sessions.clone();
                move |Path((sid, idx)): Path<(String, usize)>, body: Bytes| {
                    let cs = cs.clone();
                    async move {
                        let mut map = cs.write().await;
                        let entry = map.get_mut(&sid).expect("session exists");
                        entry.1[idx] = Some(body.to_vec());
                        (StatusCode::OK, Json(json!({ "ok": true, "index": idx }))).into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/uploads/{sid}/complete",
            post({
                let cs = chunk_sessions.clone();
                let sf = stored_soma_files.clone();
                move |Path(sid): Path<String>| {
                    let cs = cs.clone();
                    let sf = sf.clone();
                    async move {
                        let (meta, chunks) = cs.write().await.remove(&sid).expect("session exists");
                        let mut assembled = Vec::new();
                        for ch in chunks {
                            assembled.extend_from_slice(&ch.expect("all chunks uploaded"));
                        }
                        let pub_id = uuid::Uuid::new_v4().simple().to_string();
                        let sz = assembled.len();
                        sf.write().await.push((pub_id.clone(), meta, assembled));
                        (StatusCode::OK, Json(json!({ "ok": true, "id": 1, "public_id": pub_id, "size": sz })))
                            .into_response()
                    }
                }
            }),
        )
        .route(
            "/api/soma/{id}/download",
            get({
                let sf = stored_soma_files.clone();
                move |Path(id): Path<String>| {
                    let sf = sf.clone();
                    async move {
                        let files = sf.read().await;
                        if let Some((_, meta, bytes)) = files.iter().find(|(pid, _, _)| pid == &id) {
                            let meta_b64 = BASE64_STANDARD.encode(serde_json::to_vec(meta).unwrap());
                            return (
                                StatusCode::OK,
                                [
                                    ("content-type", "application/octet-stream"),
                                    ("x-elektrine-soma-encrypted", "1"),
                                    ("x-elektrine-soma-meta", meta_b64.as_str()),
                                ],
                                bytes.clone(),
                            )
                                .into_response();
                        }
                        StatusCode::NOT_FOUND.into_response()
                    }
                }
            }),
        )
        .route("/api/calendars", get(|| async { (StatusCode::OK, Json(json!({ "calendars": [] }))) }))
        .route("/api/contacts", get(|| async { (StatusCode::OK, Json(json!({ "contacts": [] }))) }))
        .route("/api/emails", get(|| async { (StatusCode::OK, Json(json!({ "emails": [] }))) }))
        .route(
            "/api/sync/changes",
            get(|| async { (StatusCode::OK, Json(json!({ "latest_version": 1, "changes": [] }))) }),
        )
        .layer(axum::extract::DefaultBodyLimit::max(16 * 1024 * 1024));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let vault = Arc::new(RwLock::new(VaultStore::new_locked()));
    vault
        .write()
        .await
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();

    let cfg = Config {
        tor_enabled: false,
        vault_path: unique_test_vault_path("engram-soma"),
        server_url: format!("http://{srv_addr}"),
        username: Some("engram_soma_user".to_string()),
        ..Config::default()
    };
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("tok-engram-soma".to_string());
        st.authenticated_user = Some("engram_soma_user".to_string());
        st.authenticated_user_id = Some(user_id);
    }

    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let v = vault.read().await;
        assert!(
            v.get_webdav_item("/engram/AlphaProj/Overview.md").is_some(),
            "32-hex Engram project note must land in /engram/AlphaProj/Overview.md"
        );
    }

    let big_bytes: Vec<u8> = (0..(13 * 1024 * 1024))
        .map(|i| ((i * 7) % 251) as u8)
        .collect();
    {
        let mut v = vault.write().await;
        v.queue_dav_mkcol("/engram/BetaProj/".to_string());
        v.queue_dav_put(
            "/engram/BetaProj/Plan.md".to_string(),
            "text/markdown; charset=utf-8".to_string(),
            b"# Plan\n\nChunked test".to_vec(),
        );
        v.queue_dav_put(
            "/files/big-archive.bin".to_string(),
            "application/octet-stream".to_string(),
            big_bytes.clone(),
        );
    }
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();

    let created_pids = created_project_pub_ids.read().await.clone();
    assert_eq!(created_pids.len(), 1);
    let beta_pid = &created_pids[0];
    assert!(
        remote_sources
            .read()
            .await
            .iter()
            .any(|s| s.get("project_id").and_then(|v| v.as_str()) == Some(beta_pid.as_str())),
        "BetaProj note must reference BetaProj's 32-hex project_id"
    );

    assert_eq!(stored_soma_files.read().await.len(), 1);
    {
        let mut v = vault.write().await;
        v.remove_webdav_item("/files/big-archive.bin");
        let mut st = state.write().await;
        st.synced_soma_revisions.clear();
        st.last_full_dav_sweep_at = None;
    }
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    {
        let v = vault.read().await;
        let downloaded = v
            .unseal_webdav_payload("/files/big-archive.bin")
            .expect("chunked Soma file must download & decrypt back into /files/big-archive.bin");
        assert_eq!(downloaded.len(), big_bytes.len());
        assert_eq!(downloaded, big_bytes);
    }

    {
        let mut v = vault.write().await;
        v.queue_dav_delete_col("/engram/AlphaProj/".to_string());
    }
    sync_daemon_once(&vault, &cfg_arc, &state).await.unwrap();
    assert_eq!(
        deleted_project_ids.read().await.as_slice(),
        &[existing_proj_hex_id]
    );

    srv_handle.abort();
}
