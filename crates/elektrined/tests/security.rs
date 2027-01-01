use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    routing::{get, post},
};
use elektrine_core::{BodyBlob, HeaderBlob};
use elektrined::client::ElektrineApiClient;
use elektrined::config::Config;
use elektrined::crypto::b64::*;
use elektrined::keychain::{SavedDaemonSession, save_daemon_session};
use elektrined::ui::{DaemonSyncState, run_ui_server_with_state};
use elektrined::vault::{Attachment, StoredMessage, VaultStore};
use elektrined::webdav::run_webdav_server;
use serde_json::json;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

async fn send_raw_str(addr: SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).to_string()
}

#[tokio::test]
async fn dns_rebinding_host_rejection_on_ui_and_webdav() {
    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let dav_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_listener.local_addr().unwrap();

    let cfg = Config {
        ui_bind: ui_addr,
        webdav_bind: dav_addr,
        tor_enabled: false,
        ..Default::default()
    };
    let bridge_pw = cfg.bridge_password.clone();

    let mut initial_vault = VaultStore::new_unlocked_default();
    initial_vault.set_bridge_password(bridge_pw.clone());
    let vault = Arc::new(RwLock::new(initial_vault));
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);

    tokio::spawn(run_ui_server_with_state(
        ui_listener,
        vault.clone(),
        cfg_arc,
        state,
    ));
    tokio::spawn(run_webdav_server(dav_listener, vault));

    let basic_b64 = BASE64_STANDARD.encode(format!("elektrine:{}", *bridge_pw));

    for bad_host in [
        None,
        Some("attacker-rebind.example.com"),
        Some("attacker.com:8080"),
        Some("127.0.0.1:9999"),
        Some("127.0.0.1.evil.test"),
        Some("127.0.0.1"),
        Some("localhost"),
        Some("[::1]"),
    ] {
        let ui_req = match bad_host {
            Some(h) => format!("GET / HTTP/1.1\r\nHost: {h}\r\nConnection: close\r\n\r\n"),
            None => "GET / HTTP/1.1\r\nConnection: close\r\n\r\n".to_string(),
        };
        let ui_resp = send_raw_str(ui_addr, &ui_req).await;
        assert!(
            ui_resp.starts_with("HTTP/1.1 421 Misdirected Request"),
            "expected 421 on UI for Host={bad_host:?}, got: {ui_resp}"
        );

        let dav_req = match bad_host {
            Some(h) => format!(
                "OPTIONS / HTTP/1.1\r\nHost: {h}\r\nAuthorization: Basic {basic_b64}\r\nConnection: close\r\n\r\n"
            ),
            None => format!(
                "OPTIONS / HTTP/1.1\r\nAuthorization: Basic {basic_b64}\r\nConnection: close\r\n\r\n"
            ),
        };
        let dav_resp = send_raw_str(dav_addr, &dav_req).await;
        assert!(
            dav_resp.starts_with("HTTP/1.1 421 Misdirected Request"),
            "expected 421 on WebDAV for Host={bad_host:?}, got: {dav_resp}"
        );
    }

    {
        use elektrined::http::is_allowed_loopback_host;
        use std::collections::HashMap;
        for h in ["127.0.0.1", "localhost", "[::1]"] {
            let mut hdrs = HashMap::new();
            hdrs.insert("host".to_string(), h.to_string());
            assert!(is_allowed_loopback_host(&hdrs, 80));
            assert!(!is_allowed_loopback_host(&hdrs, 8080));
        }
    }

    for valid_host in [
        format!("127.0.0.1:{}", ui_addr.port()),
        format!("localhost:{}", ui_addr.port()),
        format!("[::1]:{}", ui_addr.port()),
    ] {
        let ok_resp = send_raw_str(
            ui_addr,
            &format!(
                "GET /status.json HTTP/1.1\r\nHost: {valid_host}\r\nAuthorization: Basic {basic_b64}\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(ok_resp.starts_with("HTTP/1.1 200 OK"));
    }
}

#[tokio::test]
async fn csrf_origin_sec_fetch_site_and_content_type_smuggling_rejection() {
    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();

    let tmp_vault = std::env::temp_dir().join(format!(
        "elektrined-sec-csrf-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cfg = Config {
        ui_bind: ui_addr,
        tor_enabled: false,
        vault_path: tmp_vault.clone(),
        ..Default::default()
    };
    let ui_tok = elektrined::ui::ensure_ui_auth_token_file(&tmp_vault).unwrap();
    let basic_b64 = BASE64_STANDARD.encode(format!("elektrine:{ui_tok}"));
    let bridge_basic_b64 = BASE64_STANDARD.encode(format!("elektrine:{}", *cfg.bridge_password));
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));
    let state = DaemonSyncState::new_shared(&cfg);
    let csrf = state.read().await.csrf_token.clone();

    tokio::spawn(run_ui_server_with_state(
        ui_listener,
        vault.clone(),
        cfg_arc,
        state,
    ));

    let r1 = send_raw_str(
        ui_addr,
        &format!("POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(r1.starts_with("HTTP/1.1 403 Forbidden"));

    let r2 = send_raw_str(
        ui_addr,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nX-CSRF-Token: deadbeef\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(r2.starts_with("HTTP/1.1 403 Forbidden"));

    let r3 = send_raw_str(
        ui_addr,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nCookie: elektrined_csrf={csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 16\r\nConnection: close\r\n\r\ncsrf_token=wrong"
        ),
    )
    .await;
    assert!(r3.starts_with("HTTP/1.1 403 Forbidden"));

    let body_valid = format!("csrf_token={csrf}");
    for bad_sfs in ["cross-site", "same-site", "unexpected"] {
        let r_sfs = send_raw_str(
            ui_addr,
            &format!(
                "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nSec-Fetch-Site: {bad_sfs}\r\nCookie: elektrined_csrf={csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_valid}",
                body_valid.len()
            ),
        )
        .await;
        assert!(
            r_sfs.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 for Sec-Fetch-Site: {bad_sfs}, got: {r_sfs}"
        );
    }

    for bad_origin in [
        "http://evil.example",
        "https://evil.example",
        "null",
        &format!("https://{ui_addr}"),
        "http://127.0.0.1:9999",
        "http://127.0.0.1",
        "http://localhost",
        "http://[::1]",
    ] {
        let r_orig = send_raw_str(
            ui_addr,
            &format!(
                "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nOrigin: {bad_origin}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(r_orig.starts_with("HTTP/1.1 403 Forbidden"));
    }

    let smuggled_json = format!(
        "{{\"tor_enabled\":true,\"tor_proxy\":\"127.0.0.1:9999\",\"csrf_token\":\"{csrf}\"}}"
    );
    let r6 = send_raw_str(
        ui_addr,
        &format!(
            "POST /tor/settings HTTP/1.1\r\nHost: {ui_addr}\r\nCookie: elektrined_csrf={csrf}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{smuggled_json}",
            smuggled_json.len()
        ),
    )
    .await;
    assert!(r6.starts_with("HTTP/1.1 403 Forbidden"));

    let r_bridge_denied = send_raw_str(
        ui_addr,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nAuthorization: Basic {bridge_basic_b64}\r\nOrigin: http://{ui_addr}\r\nSec-Fetch-Site: same-origin\r\nCookie: elektrined_csrf={csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_valid}",
            body_valid.len()
        ),
    )
    .await;
    assert!(r_bridge_denied.starts_with("HTTP/1.1 403 Forbidden"));

    let r_ok = send_raw_str(
        ui_addr,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nOrigin: http://{ui_addr}\r\nSec-Fetch-Site: same-origin\r\nCookie: elektrined_csrf={csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_valid}",
            body_valid.len()
        ),
    )
    .await;
    assert!(r_ok.starts_with("HTTP/1.1 303 See Other"));
    assert!(!vault.read().await.is_unlocked());
    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn failed_login_and_unlock_never_mutate_server_url() {
    let rogue_app = Router::new().route(
        "/api/auth/srp/challenge",
        post(|| async { StatusCode::UNAUTHORIZED }),
    );
    let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_url = format!("http://{}", rogue_listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(rogue_listener, rogue_app).await.unwrap();
    });

    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();

    let tmp_vault = std::env::temp_dir().join(format!(
        "elektrined-sec-login-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let initial_url = "https://elektrine.com".to_string();
    let cfg = Config {
        ui_bind: ui_addr,
        tor_enabled: false,
        server_url: initial_url.clone(),
        vault_path: tmp_vault.clone(),
        ..Default::default()
    };
    let ui_tok = elektrined::ui::ensure_ui_auth_token_file(&tmp_vault).unwrap();
    let basic_b64 = BASE64_STANDARD.encode(format!("elektrine:{ui_tok}"));

    let mut v_init = VaultStore::new_locked();
    v_init
        .initialize_with_passphrase("real-vault-pass")
        .unwrap();
    v_init.lock();

    let vault = Arc::new(RwLock::new(v_init));
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);
    let csrf = state.read().await.csrf_token.clone();

    tokio::spawn(run_ui_server_with_state(
        ui_listener,
        vault.clone(),
        cfg_arc.clone(),
        state,
    ));

    let cleartext_body = "username=alice&password=bad&server_url=http%3A%2F%2Fattacker.example.com";
    let resp1 = send_raw_str(
        ui_addr,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cleartext_body}",
            cleartext_body.len()
        ),
    )
    .await;
    assert!(resp1.starts_with("HTTP/1.1 400 Bad Request"));
    assert_eq!(cfg_arc.read().await.server_url, initial_url);

    let encoded_rogue = rogue_url.replace(':', "%3A").replace('/', "%2F");
    let rogue_login_body = format!("username=victim&password=wrongpass&server_url={encoded_rogue}");
    let resp2 = send_raw_str(
        ui_addr,
        &format!(
            "POST /login HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rogue_login_body}",
            rogue_login_body.len()
        ),
    )
    .await;
    assert!(resp2.starts_with("HTTP/1.1 401 Unauthorized"));
    assert_eq!(cfg_arc.read().await.server_url, initial_url);
    assert!(cfg_arc.read().await.username.is_none());

    let rogue_unlock_body = format!("passphrase=wrong-passphrase&server_url={encoded_rogue}");
    let resp3 = send_raw_str(
        ui_addr,
        &format!(
            "POST /unlock HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nAuthorization: Basic {basic_b64}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{rogue_unlock_body}",
            rogue_unlock_body.len()
        ),
    )
    .await;
    assert!(resp3.starts_with("HTTP/1.1 401 Unauthorized"));
    assert_eq!(cfg_arc.read().await.server_url, initial_url);
    assert!(!vault.read().await.is_unlocked());
}

#[tokio::test]
async fn tor_socks5h_remote_dns_routing_and_fail_closed() {
    let upstream_app = Router::new().route(
        "/api/sync/changes",
        get(|headers: HeaderMap| async move {
            let auth = headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if auth != "Bearer tor-token-123" {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            (
                StatusCode::OK,
                Json(json!({ "latest_version": 31337, "changes": [] })),
            )
                .into_response()
        }),
    );
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream_app).await.unwrap();
    });

    let observed_domain = Arc::new(RwLock::new(None::<(u8, String, u16)>));
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    {
        let obs = observed_domain.clone();
        tokio::spawn(async move {
            if let Ok((mut client_sock, _)) = socks_listener.accept().await {
                let mut ver_nmethods = [0u8; 2];
                client_sock.read_exact(&mut ver_nmethods).await.unwrap();
                assert_eq!(ver_nmethods[0], 0x05);
                let mut methods = vec![0u8; ver_nmethods[1] as usize];
                client_sock.read_exact(&mut methods).await.unwrap();
                if methods.contains(&0x02) {
                    client_sock.write_all(&[0x05, 0x02]).await.unwrap();
                    let mut auth_hdr = [0u8; 2];
                    client_sock.read_exact(&mut auth_hdr).await.unwrap();
                    assert_eq!(auth_hdr[0], 0x01);
                    let mut ubuf = vec![0u8; auth_hdr[1] as usize];
                    client_sock.read_exact(&mut ubuf).await.unwrap();
                    assert_eq!(ubuf.as_slice(), b"elektrined");
                    let mut plen = [0u8; 1];
                    client_sock.read_exact(&mut plen).await.unwrap();
                    let mut pbuf = vec![0u8; plen[0] as usize];
                    client_sock.read_exact(&mut pbuf).await.unwrap();
                    assert_eq!(pbuf.len(), 32);
                    client_sock.write_all(&[0x01, 0x00]).await.unwrap();
                } else {
                    client_sock.write_all(&[0x05, 0x00]).await.unwrap();
                }

                let mut req_hdr = [0u8; 4];
                client_sock.read_exact(&mut req_hdr).await.unwrap();
                assert_eq!(req_hdr[0], 0x05);
                assert_eq!(req_hdr[1], 0x01);
                let atyp = req_hdr[3];
                let (host_str, port) = match atyp {
                    0x03 => {
                        let mut dlen = [0u8; 1];
                        client_sock.read_exact(&mut dlen).await.unwrap();
                        let mut dbuf = vec![0u8; dlen[0] as usize];
                        client_sock.read_exact(&mut dbuf).await.unwrap();
                        let mut pbuf = [0u8; 2];
                        client_sock.read_exact(&mut pbuf).await.unwrap();
                        (
                            String::from_utf8_lossy(&dbuf).to_string(),
                            u16::from_be_bytes(pbuf),
                        )
                    }
                    0x01 => {
                        let mut ip = [0u8; 4];
                        client_sock.read_exact(&mut ip).await.unwrap();
                        let mut pbuf = [0u8; 2];
                        client_sock.read_exact(&mut pbuf).await.unwrap();
                        (
                            format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]),
                            u16::from_be_bytes(pbuf),
                        )
                    }
                    other => panic!("Unexpected SOCKS5 ATYP: {other}"),
                };
                *obs.write().await = Some((atyp, host_str, port));

                let mut upstream_sock = TcpStream::connect(upstream_addr).await.unwrap();
                client_sock
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream_sock).await;
            }
        });
    }

    let tor_client =
        ElektrineApiClient::new_with_tor("http://elektrinetest7x.onion:8080", true, socks_addr)
            .unwrap();
    let sync_json = tor_client
        .get_sync_changes("tor-token-123", 0)
        .await
        .unwrap();
    assert_eq!(sync_json["latest_version"], 31337);
    assert_eq!(
        observed_domain.read().await.clone().unwrap(),
        (0x03, "elektrinetest7x.onion".to_string(), 8080)
    );

    assert!(
        ElektrineApiClient::new_with_tor("http://elektrinetest7x.onion", false, socks_addr)
            .is_err()
    );
    assert!(ElektrineApiClient::new_with_tor("http://elektrine.com", false, socks_addr).is_err());
    assert!(ElektrineApiClient::new_with_tor("http://elektrine.com", true, socks_addr).is_err());

    let closed_proxy_addr = {
        let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        tmp.local_addr().unwrap()
    };
    let fail_closed_client = ElektrineApiClient::new_with_tor(
        &format!("http://{upstream_addr}"),
        true,
        closed_proxy_addr,
    )
    .unwrap();
    let proxy_err = fail_closed_client.srp_challenge("alice").await.unwrap_err();
    assert!(
        proxy_err.contains(&format!("via Tor SOCKS5 proxy {closed_proxy_addr}")),
        "unexpected proxy error: {proxy_err}"
    );
    assert!(
        fail_closed_client
            .get_sync_changes("tor-token-123", 0)
            .await
            .is_err()
    );

    let default_cfg = Config::default();
    assert!(!default_cfg.tor_enabled);
    let direct_client = ElektrineApiClient::new_with_tor(
        &format!("http://{upstream_addr}"),
        default_cfg.tor_enabled,
        closed_proxy_addr,
    )
    .unwrap();
    let direct_sync = direct_client
        .get_sync_changes("tor-token-123", 0)
        .await
        .unwrap();
    assert_eq!(direct_sync["latest_version"], 31337);
}

#[test]
fn keychain_refuses_plaintext_file_fallback_and_rfc822_sanitizes_headers() {
    let tmp_dir = std::env::temp_dir().join(format!(
        "elektrined-no-file-fallback-{}",
        uuid::Uuid::new_v4()
    ));

    // SAFETY: Test-only process environment mutation for disabling OS keychain backends.
    unsafe {
        std::env::set_var("ELEKTRINE_KEYCHAIN_BACKEND", "disabled");
        std::env::remove_var("ELEKTRINED_INSECURE_FILE_KEYSTORE");
    }

    let session = SavedDaemonSession {
        version: 1,
        server_url: "https://elektrine.com".to_string(),
        username: "alice".to_string(),
        user_id: Some(7),
        primary_domain: None,
        auth_token: "secret-bearer-token".to_string(),
        mdk_b64: BASE64_STANDARD.encode([9u8; 32]),
        kt_public_key: None,
        kt_origin: "elektrine.com/kt/v1".to_string(),
        kt_verified: true,
        kt_tree_size: Some(10),
        kt_root_hash: None,
        min_srp_version: 3,
        tor_enabled: false,
        tor_proxy: None,
        theme: None,
    };

    let err = save_daemon_session(&tmp_dir, &session).unwrap_err();
    assert!(err.contains("ELEKTRINED_INSECURE_FILE_KEYSTORE=1"));
    assert!(!tmp_dir.join("session.key").exists());
    assert!(!tmp_dir.join("session.enc").exists());

    // SAFETY: Test-only restoration of `ELEKTRINE_KEYCHAIN_BACKEND` environment state.
    unsafe {
        std::env::remove_var("ELEKTRINE_KEYCHAIN_BACKEND");
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let injected_att = Attachment {
        filename: "report.pdf\"\r\nContent-Type: text/html; name=\"evil.html".to_string(),
        content_type: "application/pdf\r\nX-Injected-Attachment: pwned".to_string(),
        data: b"PDF-DATA".to_vec(),
    };
    let injected_msg = StoredMessage {
        id: "msg-crlf\r\nX-Msg-Id: bad".to_string(),
        uid: 1,
        sequence: 1,
        flags: HashSet::new(),
        date: "Sun, 15 Nov 2026 12:00:00 GMT\r\nX-Date-Inj: 1".to_string(),
        from: "alice@elektrine.com\r\nBcc: spy@attacker.example".to_string(),
        to: "bob@elektrine.com\nCc: leak@attacker.example".to_string(),
        cc: None,
        bcc: None,
        message_id: None,
        in_reply_to: None,
        references: None,
        raw_rfc822: None,
        subject: "Quarterly Update\r\nX-Evil-Header: injected".to_string(),
        body_plaintext: "Normal body line.".to_string(),
        body_html: None,
        attachments: vec![injected_att],
        header_blob: HeaderBlob::from_array([0u8; 2048]),
        body_blob: BodyBlob::from_boxed(Box::new([0u8; 65536])),
    };

    let rfc822_raw = String::from_utf8(injected_msg.to_rfc822()).unwrap();
    for line in rfc822_raw.lines() {
        let lower = line.to_ascii_lowercase();
        assert!(
            !lower.starts_with("bcc:")
                && !lower.starts_with("cc:")
                && !lower.starts_with("x-evil-header:")
                && !lower.starts_with("x-injected-attachment:")
                && !lower.starts_with("x-date-inj:")
                && !lower.starts_with("x-msg-id:")
        );
    }
    assert!(!rfc822_raw.contains("name=\"evil.html\""));
}

#[tokio::test]
async fn sec10_discover_webdav_port_requires_auth_loopback_and_prefers_runtime_binds() {
    use elektrined::keychain::{
        DaemonRuntimeBinds, clear_daemon_runtime_binds, save_daemon_runtime_binds,
    };
    use elektrined::ui::{discover_running_webdav_port, ensure_ui_auth_token_file};

    let tmp_vault = std::env::temp_dir().join(format!("elektrined-sec10-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_vault).unwrap();
    let _tok = ensure_ui_auth_token_file(&tmp_vault).unwrap();

    let rogue_app = Router::new().route(
        "/status.json",
        get(|| async {
            Json(json!({
                "daemon": "elektrined",
                "authenticated": false,
                "webdav_bind": "127.0.0.1:44444"
            }))
        }),
    );
    let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rogue_addr = rogue_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(rogue_listener, rogue_app).await;
    });
    assert_eq!(
        discover_running_webdav_port(&tmp_vault, rogue_addr).await,
        None,
        "unauthenticated status.json must not be trusted"
    );

    let non_loopback_app = Router::new().route(
        "/status.json",
        get(|| async {
            Json(json!({
                "daemon": "elektrined",
                "authenticated": true,
                "webdav_bind": "198.51.100.5:8081"
            }))
        }),
    );
    let non_loopback_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let non_loopback_addr = non_loopback_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(non_loopback_listener, non_loopback_app).await;
    });
    assert_eq!(
        discover_running_webdav_port(&tmp_vault, non_loopback_addr).await,
        None,
        "non-loopback webdav_bind must be rejected"
    );

    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let dav_addr: SocketAddr = "127.0.0.1:18081".parse().unwrap();
    let cfg = Config {
        ui_bind: ui_addr,
        webdav_bind: dav_addr,
        vault_path: tmp_vault.clone(),
        ..Default::default()
    };
    let vault = Arc::new(RwLock::new(VaultStore::new_locked()));
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);
    tokio::spawn(run_ui_server_with_state(ui_listener, vault, cfg_arc, state));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    save_daemon_runtime_binds(
        &tmp_vault,
        &DaemonRuntimeBinds {
            ui_bind: ui_addr,
            imap_bind: cfg.imap_bind,
            smtp_bind: cfg.smtp_bind,
            webdav_bind: dav_addr,
        },
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tmp_vault.join("runtime_binds.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let discovered = discover_running_webdav_port(&tmp_vault, rogue_addr).await;
    assert_eq!(discovered, Some(18081));

    clear_daemon_runtime_binds(&tmp_vault);
    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn sec32_read_bounded_bytes_enforces_content_length_and_streaming_caps() {
    use elektrined::client::read_bounded_bytes;

    let app = Router::new()
        .route("/small", get(|| async { "hello-world" }))
        .route("/big", get(|| async { "A".repeat(4096) }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let ok_resp = http
        .get(format!("http://{addr}/small"))
        .send()
        .await
        .unwrap();
    let ok_bytes = read_bounded_bytes(ok_resp, 64).await.unwrap();
    assert_eq!(ok_bytes, b"hello-world");

    let big_resp = http.get(format!("http://{addr}/big")).send().await.unwrap();
    let err = read_bounded_bytes(big_resp, 1024).await.unwrap_err();
    assert!(
        err.contains("safety limit"),
        "expected size limit error, got: {err}"
    );
}

#[tokio::test]
async fn sec33_webdav_options_rejects_body_and_ui_rejects_preauth_without_buffering() {
    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let dav_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_listener.local_addr().unwrap();

    let tmp_vault = std::env::temp_dir().join(format!("elektrined-sec33-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_vault).unwrap();
    let cfg = Config {
        ui_bind: ui_addr,
        webdav_bind: dav_addr,
        vault_path: tmp_vault.clone(),
        ..Default::default()
    };
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);

    tokio::spawn(run_ui_server_with_state(
        ui_listener,
        vault.clone(),
        cfg_arc,
        state,
    ));
    tokio::spawn(run_webdav_server(dav_listener, vault));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let mut dav_stream = TcpStream::connect(dav_addr).await.unwrap();
    dav_stream
        .write_all(
            format!("OPTIONS / HTTP/1.1\r\nHost: {dav_addr}\r\nContent-Length: 1048576\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    dav_stream.flush().await.unwrap();
    let mut dav_resp_buf = vec![0u8; 512];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        dav_stream.read(&mut dav_resp_buf),
    )
    .await
    .expect("WebDAV OPTIONS must reply immediately without buffering body")
    .unwrap();
    let dav_resp = String::from_utf8_lossy(&dav_resp_buf[..n]);
    assert!(
        dav_resp.starts_with("HTTP/1.1 413 Payload Too Large"),
        "expected 413 on WebDAV OPTIONS with body, got: {dav_resp}"
    );

    let mut ui_stream = TcpStream::connect(ui_addr).await.unwrap();
    ui_stream
        .write_all(
            format!(
                "POST /tor/settings HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 2097152\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    ui_stream.flush().await.unwrap();
    let mut ui_resp_buf = vec![0u8; 512];
    let n = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        ui_stream.read(&mut ui_resp_buf),
    )
    .await
    .expect("Unauthenticated UI POST must reply immediately without buffering body")
    .unwrap();
    let ui_resp = String::from_utf8_lossy(&ui_resp_buf[..n]);
    assert!(
        ui_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "expected 403 on pre-auth UI POST without buffering body, got: {ui_resp}"
    );

    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[test]
fn sec34_depth_caps_on_nested_pubkeys_and_deep_jwz_threads() {
    use elektrined::client::parse_recipient_pubkey_entry;
    use elektrined::threading::{JwzThreader, MessageHeader};

    let mut nested = serde_json::json!({ "public_key": "not-a-key" });
    for _ in 0..8 {
        nested = serde_json::json!({ "public_key": nested.to_string() });
    }
    assert!(parse_recipient_pubkey_entry(&nested).is_none());

    let mut obj_nested = serde_json::json!({ "public_key": "not-a-key" });
    for _ in 0..64 {
        obj_nested = serde_json::json!({ "public_key": obj_nested });
    }
    assert!(parse_recipient_pubkey_entry(&obj_nested).is_none());

    let total = 2000usize;
    let mut msgs = Vec::with_capacity(total);
    for i in 0..total {
        msgs.push(MessageHeader {
            message_id: format!("<m{i}@elektrine.test>"),
            in_reply_to: if i == 0 {
                None
            } else {
                Some(format!("<m{}@elektrine.test>", i - 1))
            },
            references: Vec::new(),
            subject: "Deep chain".to_string(),
            timestamp: i as u64,
        });
    }
    let roots = JwzThreader::thread(msgs);
    assert_eq!(roots.len(), 1);
    let mut count = 0usize;
    let mut stack: Vec<&elektrined::threading::ThreadNode> = roots.iter().collect();
    while let Some(node) = stack.pop() {
        if node.message.is_some() {
            count += 1;
        }
        for c in &node.children {
            stack.push(c);
        }
    }
    assert_eq!(count, total);
}

#[tokio::test]
async fn sec35_socks5_timeout_and_imap_non_sync_rejected_append_drain() {
    use elektrined::imap::run_imap_server;
    use elektrined::tor::{Socks5Client, Socks5Error};

    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let _stall_task = tokio::spawn(async move {
        let (_stream, _) = stall_listener.accept().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
    });
    let socks = Socks5Client::new(stall_addr).with_timeout(std::time::Duration::from_millis(120));
    let err = socks
        .connect_domain("stalled.onion", 443)
        .await
        .unwrap_err();
    assert!(
        matches!(err, Socks5Error::Io(ref ioe) if ioe.kind() == std::io::ErrorKind::TimedOut),
        "expected TimedOut error from stalled SOCKS5 proxy, got: {err:?}"
    );

    let imap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_addr = imap_listener.local_addr().unwrap();
    let mut v = VaultStore::new_unlocked_default();
    let bridge_pw = "sec35-bridge-pw".to_string();
    v.set_bridge_password(bridge_pw.clone());
    let vault = Arc::new(RwLock::new(v));
    tokio::spawn(run_imap_server(imap_listener, vault));

    let mut s = TcpStream::connect(imap_addr).await.unwrap();
    let mut greeting = [0u8; 512];
    let _ = s.read(&mut greeting).await.unwrap();

    s.write_all(format!("a1 LOGIN alice {bridge_pw}\r\n").as_bytes())
        .await
        .unwrap();
    let mut login_resp = [0u8; 256];
    let n = s.read(&mut login_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&login_resp[..n]).contains("a1 OK"));

    let payload = vec![b'X'; 20_000];
    s.write_all(b"a2 APPEND DoesNotExist {20000+}\r\n")
        .await
        .unwrap();
    s.write_all(&payload).await.unwrap();
    s.write_all(b"\r\na3 NOOP\r\na4 LOGOUT\r\n").await.unwrap();
    s.flush().await.unwrap();

    let mut all_out = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        s.read_to_end(&mut all_out),
    )
    .await;
    let out_str = String::from_utf8_lossy(&all_out);
    assert!(
        out_str.contains("a2 NO [TRYCREATE]"),
        "expected TRYCREATE rejection, got: {out_str}"
    );
    assert!(
        out_str.contains("a3 OK NOOP"),
        "expected session to stay synchronized after draining literal, got: {out_str}"
    );
}

#[test]
fn sec36_debug_redacts_secrets_across_structs() {
    use elektrined::client::{ApprovedBrowserPairing, PairedUserSummary, SrpVerifyResponse};
    use elektrined::crypto::pairing::{SealedBrowserPayload, UnsealedBrowserBundle};
    use elektrined::tor::Socks5Client;

    let cfg = Config {
        bridge_password: "SUPER-SECRET-BRIDGE-PW-999".to_string().into(),
        ..Default::default()
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains("SUPER-SECRET-BRIDGE-PW-999"));
    assert!(cfg_dbg.contains("[REDACTED]"));

    let bundle = UnsealedBrowserBundle {
        mdk: Some([0xAB; 32]),
        username: Some("alice".to_string()),
    };
    let bundle_dbg = format!("{bundle:?}");
    assert!(!bundle_dbg.contains("171"));
    assert!(bundle_dbg.contains("[REDACTED]"));

    let srp_resp = SrpVerifyResponse {
        token: "SECRET-SRP-BEARER-TOKEN".to_string(),
        token_type: Some("Bearer".to_string()),
        user: None,
        vault: Some(json!({"wrapped_dek": "SECRET-VAULT-FIELD"})),
        m2_hex: Some("deadbeefcafebabe".to_string()),
    };
    let srp_dbg = format!("{srp_resp:?}");
    assert!(!srp_dbg.contains("SECRET-SRP-BEARER-TOKEN"));
    assert!(!srp_dbg.contains("SECRET-VAULT-FIELD"));
    assert!(!srp_dbg.contains("deadbeefcafebabe"));

    let approved = ApprovedBrowserPairing {
        token: "SECRET-PAIRING-TOKEN".to_string(),
        user: PairedUserSummary {
            id: Some(1),
            username: "alice".to_string(),
            monarch_mode: false,
            primary_domain: None,
            encrypted_identity: None,
            theme: None,
        },
        sealed: SealedBrowserPayload {
            browser_pk: "pk".to_string(),
            iv: "iv".to_string(),
            ciphertext: "SECRET-SEALED-CIPHERTEXT".to_string(),
        },
    };
    let approved_dbg = format!("{approved:?}");
    assert!(!approved_dbg.contains("SECRET-PAIRING-TOKEN"));
    assert!(!approved_dbg.contains("SECRET-SEALED-CIPHERTEXT"));

    let socks = Socks5Client::with_isolation_token(
        "127.0.0.1:9050".parse().unwrap(),
        "SECRET-TOR-ISO-TOKEN",
    );
    let socks_dbg = format!("{socks:?}");
    assert!(!socks_dbg.contains("SECRET-TOR-ISO-TOKEN"));
}

#[tokio::test]
async fn sec56_pq_opaque_params_blocks_downgrade_after_pin_and_allows_fresh_404() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let no_pq_app = Router::new().route(
        "/api/auth/opaque/params",
        get(|| async { StatusCode::NOT_FOUND }),
    );
    let no_pq_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let no_pq_url = format!("http://{}", no_pq_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(no_pq_listener, no_pq_app).await;
    });
    let no_pq_client = ElektrineApiClient::new(&no_pq_url);
    assert_eq!(
        no_pq_client
            .fetch_opaque_server_xwing_pk_checked()
            .await
            .unwrap(),
        None
    );

    let calls = Arc::new(AtomicUsize::new(0));
    let valid_pk = vec![0x42u8; elektrine_core::XWING_PUBLIC_KEY_LEN];
    let valid_pk_b64 = BASE64_STANDARD.encode(&valid_pk);
    let calls_cl = calls.clone();
    let pk_b64_cl = valid_pk_b64.clone();
    let downgrade_app = Router::new().route(
        "/api/auth/opaque/params",
        get(move || {
            let n = calls_cl.fetch_add(1, Ordering::SeqCst);
            let pk = pk_b64_cl.clone();
            async move {
                match n {
                    0 => (StatusCode::OK, Json(json!({ "server_xwing_pk": pk }))).into_response(),
                    1 => StatusCode::NOT_FOUND.into_response(),
                    _ => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                }
            }
        }),
    );
    let dg_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dg_url = format!("http://{}", dg_listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(dg_listener, downgrade_app).await;
    });

    let dg_client = ElektrineApiClient::new(&dg_url);
    let first = dg_client
        .fetch_opaque_server_xwing_pk_checked()
        .await
        .unwrap();
    assert_eq!(
        first.as_ref().map(|a| a.as_slice()),
        Some(valid_pk.as_slice())
    );

    let err_404 = dg_client
        .fetch_opaque_server_xwing_pk_checked()
        .await
        .unwrap_err();
    assert!(
        err_404.contains("pq_opaque_downgrade"),
        "expected downgrade error on 404 after pin, got: {err_404}"
    );

    let err_500 = dg_client
        .fetch_opaque_server_xwing_pk_checked()
        .await
        .unwrap_err();
    assert!(
        err_500.contains("pq_opaque_downgrade"),
        "expected downgrade error on 500 after pin, got: {err_500}"
    );
}

#[test]
fn sec57_openpgp_v3_rejects_low_order_x25519_recipient_key() {
    use elektrined::crypto::openpgp_v3::encrypt_openpgp_v3_message;

    let fp = [0x11u8; 20];
    let zero_point = [0u8; 32];
    let mut one_point = [0u8; 32];
    one_point[0] = 1;
    let small_order_point: [u8; 32] = [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ];

    for bad_pk in [zero_point, one_point, small_order_point] {
        let err = encrypt_openpgp_v3_message(&fp, &bad_pk, b"secret body").unwrap_err();
        assert!(
            err.contains("low-order"),
            "expected low-order X25519 rejection, got: {err}"
        );
    }
}

#[tokio::test]
async fn high09_pq_opaque_key_mismatch_rejected_and_pin_persists_across_restarts() {
    use elektrined::keychain::{load_daemon_pq_opaque_pins, save_daemon_pq_opaque_pins};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp_dir =
        std::env::temp_dir().join(format!("elektrined_high09_pin_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let pk_a = vec![0xA1u8; elektrine_core::XWING_PUBLIC_KEY_LEN];
    let pk_b = vec![0xB2u8; elektrine_core::XWING_PUBLIC_KEY_LEN];
    let pk_a_b64 = BASE64_STANDARD.encode(&pk_a);
    let pk_b_b64 = BASE64_STANDARD.encode(&pk_b);

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cl = calls.clone();
    let pk_a_cl = pk_a_b64.clone();
    let pk_b_cl = pk_b_b64.clone();
    let app = Router::new().route(
        "/api/auth/opaque/params",
        get(move || {
            let n = calls_cl.fetch_add(1, Ordering::SeqCst);
            let a = pk_a_cl.clone();
            let b = pk_b_cl.clone();
            async move {
                let chosen = match n {
                    0 => a,
                    1 => b,
                    _ => a,
                };
                (StatusCode::OK, Json(json!({ "server_xwing_pk": chosen }))).into_response()
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // First observation pins pk_a and persists it to disk with mode 0600.
    let client1 = ElektrineApiClient::new(&url).with_trust_state_dir(&tmp_dir);
    let observed = client1
        .fetch_opaque_server_xwing_pk_checked()
        .await
        .unwrap();
    assert_eq!(
        observed.as_ref().map(|a| a.as_slice()),
        Some(pk_a.as_slice())
    );

    let pin_file = tmp_dir.join("pq_opaque_pins.json");
    assert!(pin_file.exists(), "pq_opaque_pins.json must be persisted");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&pin_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "pq_opaque_pins.json must be 0600");
    }
    let persisted = load_daemon_pq_opaque_pins(&tmp_dir).unwrap();
    assert_eq!(
        persisted.get(&url).map(String::as_str),
        Some(pk_a_b64.as_str())
    );

    // Mismatched server key MUST fail closed instead of overwriting the pin.
    let err = client1
        .fetch_opaque_server_xwing_pk_checked()
        .await
        .unwrap_err();
    assert!(
        err.contains("pq_opaque_key_mismatch"),
        "expected pq_opaque_key_mismatch on rotated key, got: {err}"
    );

    // Matching key still succeeds on a fresh client instance.
    let client2 = ElektrineApiClient::new(&url).with_trust_state_dir(&tmp_dir);
    let again = client2
        .fetch_opaque_server_xwing_pk_checked()
        .await
        .unwrap();
    assert_eq!(again.as_ref().map(|a| a.as_slice()), Some(pk_a.as_slice()));

    // Simulate a cold daemon restart against a URL never seen in process memory,
    // with only the on-disk trust file holding the pin for pk_a while server serves pk_b.
    let restart_dir = std::env::temp_dir().join(format!(
        "elektrined_high09_restart_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&restart_dir).unwrap();
    let pk_b_only = pk_b_b64.clone();
    let app2 = Router::new().route(
        "/api/auth/opaque/params",
        get(move || {
            let b = pk_b_only.clone();
            async move { (StatusCode::OK, Json(json!({ "server_xwing_pk": b }))).into_response() }
        }),
    );
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url2 = format!("http://{}", listener2.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener2, app2).await;
    });
    let mut seeded = HashMap::new();
    seeded.insert(url2.clone(), pk_a_b64.clone());
    save_daemon_pq_opaque_pins(&restart_dir, &seeded).unwrap();

    let restarted_client = ElektrineApiClient::new(&url2).with_trust_state_dir(&restart_dir);
    let restart_err = restarted_client
        .fetch_opaque_server_xwing_pk_checked()
        .await
        .unwrap_err();
    assert!(
        restart_err.contains("pq_opaque_key_mismatch"),
        "expected persisted disk pin to reject mismatch across restart, got: {restart_err}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
    let _ = std::fs::remove_dir_all(&restart_dir);
}

#[tokio::test]
async fn high10_kt_checkpoint_persists_blocks_rollback_and_rejects_stale_recipient_epoch_and_hosted_downgrade()
 {
    use ed25519_dalek::{Signer, SigningKey};
    use elektrined::crypto::kt::{
        KT_KIND_PQKEM, build_kt_leaf, c2sp_key_id, compute_pqkem_kt_fingerprint,
        rfc6962_audit_path_from_leaf_hashes, rfc6962_leaf_hash, rfc6962_root_from_leaf_hashes,
    };
    use elektrined::keychain::load_daemon_kt_state;
    use elektrined::sync::build_outbound_email_payload;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let tmp_dir =
        std::env::temp_dir().join(format!("elektrined_high10_kt_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let origin = "elektrine.com/kt/high10-test";
    let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
    let verifying_key_bytes = signing_key.verifying_key().to_bytes();
    let pubkey_b64 = BASE64_STANDARD.encode(verifying_key_bytes);

    let sign_checkpoint = |tree_size: u64, root: &[u8; 32]| -> String {
        let root_b64 = BASE64_STANDARD.encode(root);
        let body = format!("{origin}\n{tree_size}\n{root_b64}\n");
        let sig = signing_key.sign(body.as_bytes()).to_bytes();
        let kid = c2sp_key_id(origin, &verifying_key_bytes);
        let mut sig_blob = Vec::with_capacity(4 + 64);
        sig_blob.extend_from_slice(&kid);
        sig_blob.extend_from_slice(&sig);
        format!(
            "{body}\n\u{2014} {origin} {}\n",
            BASE64_STANDARD.encode(sig_blob)
        )
    };

    // Build a 2-leaf KT log for bob@elektrine.com:
    // position 0: older PQ epoch 1 key (older timestamp)
    // position 1: newer PQ epoch 2 key (newer timestamp)
    let x_old = [0x11u8; 32];
    let ml_old = [0x22u8; 1184];
    let (fp_old_bytes, fp_old_str) = compute_pqkem_kt_fingerprint(&x_old, &ml_old);
    let leaf0 = build_kt_leaf(
        "bob@elektrine.com",
        KT_KIND_PQKEM,
        &fp_old_bytes,
        1_700_000_000_000,
    );
    let lh0 = rfc6962_leaf_hash(&leaf0);

    let x_new = [0x33u8; 32];
    let ml_new = [0x44u8; 1184];
    let (fp_new_bytes, fp_new_str) = compute_pqkem_kt_fingerprint(&x_new, &ml_new);
    let leaf1 = build_kt_leaf(
        "bob@elektrine.com",
        KT_KIND_PQKEM,
        &fp_new_bytes,
        1_700_000_060_000,
    );
    let lh1 = rfc6962_leaf_hash(&leaf1);

    let root_size1 = rfc6962_root_from_leaf_hashes(&[lh0]);
    let root_size2 = rfc6962_root_from_leaf_hashes(&[lh0, lh1]);
    let cp_size1 = sign_checkpoint(1, &root_size1);
    let cp_size2 = sign_checkpoint(2, &root_size2);

    let path0: Vec<String> = rfc6962_audit_path_from_leaf_hashes(&[lh0, lh1], 0)
        .into_iter()
        .map(|h| BASE64_STANDARD.encode(h))
        .collect();
    let path1: Vec<String> = rfc6962_audit_path_from_leaf_hashes(&[lh0, lh1], 1)
        .into_iter()
        .map(|h| BASE64_STANDARD.encode(h))
        .collect();

    let cp_mode = Arc::new(AtomicUsize::new(0)); // 0 => size 2, 1 => rollback size 1
    let key_mode = Arc::new(AtomicUsize::new(0)); // 0 => new pos 1, 1 => rollback pos 0, 2 => revoked, 3 => stale latest_position, 4 => empty map

    let cp_mode_cl = cp_mode.clone();
    let cp1_cl = cp_size1.clone();
    let cp2_cl = cp_size2.clone();

    let key_mode_cl = key_mode.clone();
    let x_old_b64 = BASE64_STANDARD.encode(x_old);
    let ml_old_b64 = BASE64_STANDARD.encode(ml_old);
    let x_new_b64 = BASE64_STANDARD.encode(x_new);
    let ml_new_b64 = BASE64_STANDARD.encode(ml_new);
    let leaf0_b64 = BASE64_STANDARD.encode(&leaf0);
    let leaf1_b64 = BASE64_STANDARD.encode(&leaf1);
    let _ = (&fp_old_str, &fp_new_str);

    let app = Router::new()
        .route(
            "/api/kt/checkpoint",
            get(move || {
                let m = cp_mode_cl.load(Ordering::SeqCst);
                let c1 = cp1_cl.clone();
                let c2 = cp2_cl.clone();
                async move {
                    let note = if m == 1 { c1 } else { c2 };
                    (StatusCode::OK, note).into_response()
                }
            }),
        )
        .route(
            "/api/emails/recipient-keys",
            post(move || {
                let m = key_mode_cl.load(Ordering::SeqCst);
                let xo = x_old_b64.clone();
                let mlo = ml_old_b64.clone();
                let xn = x_new_b64.clone();
                let mln = ml_new_b64.clone();
                let l0 = leaf0_b64.clone();
                let l1 = leaf1_b64.clone();
                let p0 = path0.clone();
                let p1 = path1.clone();
                async move {
                    let body = match m {
                        0 => json!({
                            "keys": {
                                "bob@elektrine.com": {
                                    "epoch": 2,
                                    "x25519_pub": xn,
                                    "mlkem_ek": mln,
                                    "kt_proof": {
                                        "leaf": l1,
                                        "position": 1,
                                        "size": 2,
                                        "path": p1
                                    }
                                }
                            }
                        }),
                        1 => json!({
                            "keys": {
                                "bob@elektrine.com": {
                                    "epoch": 1,
                                    "x25519_pub": xo,
                                    "mlkem_ek": mlo,
                                    "kt_proof": {
                                        "leaf": l0,
                                        "position": 0,
                                        "size": 2,
                                        "path": p0
                                    }
                                }
                            }
                        }),
                        2 => json!({
                            "keys": {
                                "bob@elektrine.com": {
                                    "epoch": 2,
                                    "x25519_pub": xn,
                                    "mlkem_ek": mln,
                                    "kt_proof": {
                                        "leaf": l1,
                                        "position": 1,
                                        "size": 2,
                                        "path": p1,
                                        "revoked": true
                                    }
                                }
                            }
                        }),
                        3 => json!({
                            "keys": {
                                "bob@elektrine.com": {
                                    "epoch": 2,
                                    "x25519_pub": xn,
                                    "mlkem_ek": mln,
                                    "kt_proof": {
                                        "leaf": l1,
                                        "position": 1,
                                        "latest_position": 2,
                                        "size": 2,
                                        "path": p1
                                    }
                                }
                            }
                        }),
                        _ => json!({ "keys": {} }),
                    };
                    (StatusCode::OK, Json(body)).into_response()
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 1) Fetch and persist KT checkpoint (size 2) and recipient high-water mark (pos 1, epoch 2).
    let client1 = ElektrineApiClient::new(&url)
        .with_trust_state_dir(&tmp_dir)
        .with_kt_trust(Some(pubkey_b64.clone()), origin, None);
    let cp = client1
        .fetch_and_verify_kt_checkpoint(origin, &pubkey_b64)
        .await
        .unwrap();
    assert_eq!(cp.tree_size, 2);

    let kt_file = tmp_dir.join("kt_state.json");
    assert!(kt_file.exists(), "kt_state.json must be persisted");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&kt_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "kt_state.json must be 0600");
    }

    let client1_with_cp = ElektrineApiClient::new(&url)
        .with_trust_state_dir(&tmp_dir)
        .with_kt_trust(
            Some(pubkey_b64.clone()),
            origin,
            Some((cp.tree_size, cp.root_hash.clone())),
        );
    let verified_keys = client1_with_cp
        .lookup_recipient_public_keys("tok", &["bob@elektrine.com".to_string()])
        .await
        .unwrap();
    assert!(verified_keys["keys"]["bob@elektrine.com"].is_object());
    let persisted_kt = load_daemon_kt_state(&tmp_dir).unwrap().unwrap();
    assert_eq!(persisted_kt.tree_size, 2);
    assert!(
        persisted_kt
            .recipients
            .contains_key(&format!("{origin}|bob@elektrine.com"))
    );

    // 2) Simulated restart: rolled-back checkpoint (size 1 < persisted size 2) MUST be rejected.
    cp_mode.store(1, Ordering::SeqCst);
    let restarted = ElektrineApiClient::new(&url)
        .with_trust_state_dir(&tmp_dir)
        .with_kt_trust(Some(pubkey_b64.clone()), origin, None);
    let rollback_cp_err = restarted
        .fetch_and_verify_kt_checkpoint(origin, &pubkey_b64)
        .await
        .unwrap_err();
    assert!(
        rollback_cp_err.contains("rollback") || rollback_cp_err.contains("tree_rollback"),
        "expected KT checkpoint rollback rejection across restart, got: {rollback_cp_err}"
    );

    // 3) Simulated restart: rolled-back recipient key (pos 0 / epoch 1 < persisted pos 1 / epoch 2) MUST be rejected.
    cp_mode.store(0, Ordering::SeqCst);
    key_mode.store(1, Ordering::SeqCst);
    let restarted_with_cp = ElektrineApiClient::new(&url)
        .with_trust_state_dir(&tmp_dir)
        .with_kt_trust(
            Some(pubkey_b64.clone()),
            origin,
            Some((cp.tree_size, cp.root_hash.clone())),
        );
    let rollback_key_err = restarted_with_cp
        .lookup_recipient_public_keys("tok", &["bob@elektrine.com".to_string()])
        .await
        .unwrap_err();
    assert!(
        rollback_key_err.contains("rollback"),
        "expected recipient key rollback rejection, got: {rollback_key_err}"
    );

    // 4) Revoked proof MUST be rejected.
    key_mode.store(2, Ordering::SeqCst);
    let revoked_err = restarted_with_cp
        .lookup_recipient_public_keys("tok", &["bob@elektrine.com".to_string()])
        .await
        .unwrap_err();
    assert!(
        revoked_err.contains("revoked"),
        "expected revoked KT proof rejection, got: {revoked_err}"
    );

    // 5) Stale proof where latest_position > position MUST be rejected.
    key_mode.store(3, Ordering::SeqCst);
    let stale_err = restarted_with_cp
        .lookup_recipient_public_keys("tok", &["bob@elektrine.com".to_string()])
        .await
        .unwrap_err();
    assert!(
        stale_err.contains("stale"),
        "expected stale KT proof rejection, got: {stale_err}"
    );

    // 6) Hosted same-domain recipient omitted from /api/emails/recipient-keys MUST fail closed,
    // and external-only recipient without attested OutboundSeal v2 keys MUST ALSO fail closed
    // instead of silently downgrading to plaintext (HIGH-07).
    key_mode.store(4, Ordering::SeqCst);
    let plain_client = ElektrineApiClient::new(&url);
    let email_key = [0x99u8; 32];
    let hosted_err = build_outbound_email_payload(
        &plain_client,
        "tok",
        Some(&email_key),
        Some(42),
        "alice@elektrine.com",
        &["bob@elektrine.com".to_string()],
        "Secret",
        "Sensitive body",
        None,
    )
    .await
    .unwrap_err();
    assert!(
        hosted_err.contains("e2ee_hosted_recipient_key_missing"),
        "expected fail-closed hosted recipient error, got: {hosted_err}"
    );

    let external_err = build_outbound_email_payload(
        &plain_client,
        "tok",
        Some(&email_key),
        Some(42),
        "alice@elektrine.com",
        &["friend@example.net".to_string()],
        "Hello",
        "External plaintext body",
        None,
    )
    .await
    .unwrap_err();
    assert!(
        external_err.contains("outbound_seal_keys_unavailable"),
        "external recipient without attested OutboundSeal v2 keys must fail closed, got: {external_err}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(unix)]
#[test]
fn med21_secret_file_ops_refuse_symlinks_and_enforce_0600_mode() {
    use elektrined::keychain::{
        PersistedKtState, load_daemon_kt_state, load_daemon_pq_opaque_pins, load_daemon_session,
        save_daemon_kt_state, save_daemon_pq_opaque_pins,
    };
    use elektrined::service::ensure_secure_log_file;
    use std::collections::HashMap;
    use std::os::unix::fs::{PermissionsExt, symlink};

    let tmp_dir =
        std::env::temp_dir().join(format!("elektrined_med21_symlink_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let decoy = tmp_dir.join("decoy_victim.txt");
    std::fs::write(&decoy, b"ORIGINAL_DECOY_CONTENT").unwrap();

    // 1) ensure_secure_log_file refuses symlinked elektrined.log and leaves decoy untouched.
    let log_link = tmp_dir.join("elektrined.log");
    symlink(&decoy, &log_link).unwrap();
    assert!(
        ensure_secure_log_file(&tmp_dir).is_err(),
        "ensure_secure_log_file must reject symlinked log file"
    );
    assert_eq!(std::fs::read(&decoy).unwrap(), b"ORIGINAL_DECOY_CONTENT");
    std::fs::remove_file(&log_link).unwrap();

    // Regular creation succeeds with 0600 mode.
    let created_log = ensure_secure_log_file(&tmp_dir).unwrap();
    let log_mode = std::fs::metadata(&created_log)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(log_mode, 0o600, "elektrined.log must be mode 0600");

    // 2) Secret reads refuse symlinks via O_NOFOLLOW.
    let pins_link = tmp_dir.join("pq_opaque_pins.json");
    symlink(&decoy, &pins_link).unwrap();
    assert!(
        load_daemon_pq_opaque_pins(&tmp_dir).is_err(),
        "load_daemon_pq_opaque_pins must refuse symlink"
    );

    // Atomic write replaces the symlink via rename without modifying the decoy target!
    let mut pins = HashMap::new();
    pins.insert("https://elektrine.com".to_string(), "AAAA".to_string());
    save_daemon_pq_opaque_pins(&tmp_dir, &pins).unwrap();
    assert_eq!(
        std::fs::read(&decoy).unwrap(),
        b"ORIGINAL_DECOY_CONTENT",
        "atomic write must not follow symlink into decoy file"
    );
    assert!(
        !std::fs::symlink_metadata(&pins_link)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    let pins_mode = std::fs::metadata(&pins_link).unwrap().permissions().mode() & 0o777;
    assert_eq!(pins_mode, 0o600, "pq_opaque_pins.json must be mode 0600");

    // 3) kt_state.json symlink refused on read and safely replaced on write.
    let kt_link = tmp_dir.join("kt_state.json");
    symlink(&decoy, &kt_link).unwrap();
    assert!(
        load_daemon_kt_state(&tmp_dir).is_err(),
        "load_daemon_kt_state must refuse symlink"
    );
    let kt_state = PersistedKtState {
        origin: "elektrine.com/kt/v1".to_string(),
        log_key_b64: "AAAA".to_string(),
        tree_size: 1,
        root_hash: "BBBB".to_string(),
        witness_quorum: 0,
        witness_keys: Vec::new(),
        recipients: HashMap::new(),
    };
    save_daemon_kt_state(&tmp_dir, &kt_state).unwrap();
    assert_eq!(std::fs::read(&decoy).unwrap(), b"ORIGINAL_DECOY_CONTENT");
    let kt_mode = std::fs::metadata(&kt_link).unwrap().permissions().mode() & 0o777;
    assert_eq!(kt_mode, 0o600, "kt_state.json must be mode 0600");

    // 4) session.enc symlink refused on read.
    let sess_link = tmp_dir.join("session.enc");
    symlink(&decoy, &sess_link).unwrap();
    assert!(
        load_daemon_session(&tmp_dir).is_err(),
        "load_daemon_session must refuse symlinked session.enc"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn med24_ui_post_requires_origin_or_referer_and_webdav_copy_move_hardened() {
    use elektrined::vault::WebDavItem;

    let tmp_dir =
        std::env::temp_dir().join(format!("elektrined_med24_ui_dav_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let dav_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dav_addr = dav_listener.local_addr().unwrap();

    let cfg = Config {
        ui_bind: ui_addr,
        webdav_bind: dav_addr,
        vault_path: tmp_dir.clone(),
        tor_enabled: false,
        ..Default::default()
    };
    let bridge_pw = cfg.bridge_password.clone();

    let mut initial_vault = VaultStore::new_unlocked_default();
    initial_vault.set_bridge_password(bridge_pw.clone());
    initial_vault
        .store_webdav_item(WebDavItem {
            path: "/files/hello.txt".to_string(),
            content_type: "text/plain".to_string(),
            etag: "\"etag-1\"".to_string(),
            modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            data: b"hello".to_vec(),
            body_blob: None,
        })
        .unwrap();
    let vault = Arc::new(RwLock::new(initial_vault));
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);

    tokio::spawn(run_ui_server_with_state(
        ui_listener,
        vault.clone(),
        cfg_arc,
        state,
    ));
    tokio::spawn(run_webdav_server(dav_listener, vault.clone()));

    let basic_b64 = BASE64_STANDARD.encode(format!("elektrine:{}", *bridge_pw));

    // 1) UI POST without Origin or Referer (and without X-UI-Token) MUST be rejected with 403.
    let no_origin_post = format!(
        "POST /lock HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Basic {basic_b64}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        ui_addr.port()
    );
    let resp = send_raw_str(ui_addr, &no_origin_post).await;
    assert!(
        resp.starts_with("HTTP/1.1 403 Forbidden"),
        "POST without Origin/Referer must be 403 Forbidden, got: {resp}"
    );
    assert!(
        vault.read().await.is_unlocked(),
        "vault must remain unlocked"
    );

    // 2) GET /?ui_token=<bridge_pw> MUST NOT set auth cookie (query bootstrap rejects raw bridge password).
    let query_bridge_req = format!(
        "GET /?ui_token={} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        *bridge_pw,
        ui_addr.port()
    );
    let query_bridge_resp = send_raw_str(ui_addr, &query_bridge_req).await;
    assert!(
        !query_bridge_resp.contains("Set-Cookie: elektrined_ui_auth="),
        "GET ?ui_token= with raw bridge_pw must not issue auth cookie, got: {query_bridge_resp}"
    );

    // 3) POST /auth with raw bridge_pw is rejected (401), while dedicated ui_auth.token succeeds with HttpOnly SameSite=Strict cookie.
    let ui_token_on_disk = std::fs::read_to_string(tmp_dir.join("ui_auth.token"))
        .unwrap()
        .trim()
        .to_string();
    let bad_auth_body = format!("ui_token={}", *bridge_pw);
    let bad_post_auth_req = format!(
        "POST /auth HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ui_addr.port(),
        ui_addr.port(),
        bad_auth_body.len(),
        bad_auth_body
    );
    let bad_post_auth_resp = send_raw_str(ui_addr, &bad_post_auth_req).await;
    assert!(
        bad_post_auth_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "POST /auth with bridge_pw must be 401, got: {bad_post_auth_resp}"
    );

    let auth_body = format!("ui_token={ui_token_on_disk}");
    let post_auth_req = format!(
        "POST /auth HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: http://127.0.0.1:{}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ui_addr.port(),
        ui_addr.port(),
        auth_body.len(),
        auth_body
    );
    let post_auth_resp = send_raw_str(ui_addr, &post_auth_req).await;
    assert!(
        post_auth_resp.starts_with("HTTP/1.1 303 See Other"),
        "POST /auth should redirect 303, got: {post_auth_resp}"
    );
    assert!(
        post_auth_resp.contains("Set-Cookie: elektrined_ui_auth=")
            && post_auth_resp.contains("HttpOnly; SameSite=Strict"),
        "POST /auth must set HttpOnly SameSite=Strict cookie, got: {post_auth_resp}"
    );

    // 4) Cross-site Sec-Fetch-Site on GET ?ui_token=<dedicated_token> MUST NOT issue cookie.
    let cross_site_req = format!(
        "GET /?ui_token={ui_token_on_disk} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nSec-Fetch-Site: cross-site\r\nConnection: close\r\n\r\n",
        ui_addr.port()
    );
    let cross_site_resp = send_raw_str(ui_addr, &cross_site_req).await;
    assert!(
        !cross_site_resp.contains("Set-Cookie: elektrined_ui_auth="),
        "cross-site GET ?ui_token= must not set auth cookie, got: {cross_site_resp}"
    );

    // 5) WebDAV COPY with cross-host Destination MUST be rejected with 403 Forbidden.
    let bad_dest_copy = format!(
        "COPY /files/hello.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Basic {basic_b64}\r\nDestination: http://evil.example.com/files/stolen.txt\r\nConnection: close\r\n\r\n",
        dav_addr.port()
    );
    let bad_dest_resp = send_raw_str(dav_addr, &bad_dest_copy).await;
    assert!(
        bad_dest_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "WebDAV COPY with cross-host Destination must be 403, got: {bad_dest_resp}"
    );

    // 6) WebDAV MOVE/COPY attempting to overwrite a protected root collection (/files/ or /engram) MUST be 403.
    let root_overwrite_move = format!(
        "MOVE /files/hello.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Basic {basic_b64}\r\nDestination: http://127.0.0.1:{}/engram\r\nConnection: close\r\n\r\n",
        dav_addr.port(),
        dav_addr.port()
    );
    let root_overwrite_resp = send_raw_str(dav_addr, &root_overwrite_move).await;
    assert!(
        root_overwrite_resp.starts_with("HTTP/1.1 403 Forbidden"),
        "WebDAV MOVE overwriting protected root collection must be 403, got: {root_overwrite_resp}"
    );
    assert!(
        vault
            .read()
            .await
            .webdav_items
            .contains_key("/files/hello.txt"),
        "source file must remain intact after rejected MOVE"
    );

    // 7) Locking vault causes WebDAV COPY to return 423 Locked.
    vault.write().await.lock();
    let locked_copy = format!(
        "COPY /files/hello.txt HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Basic {basic_b64}\r\nDestination: http://127.0.0.1:{}/files/copy.txt\r\nConnection: close\r\n\r\n",
        dav_addr.port(),
        dav_addr.port()
    );
    let locked_copy_resp = send_raw_str(dav_addr, &locked_copy).await;
    assert!(
        locked_copy_resp.starts_with("HTTP/1.1 423 Locked"),
        "WebDAV COPY while vault locked must be 423 Locked, got: {locked_copy_resp}"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn med25_imap_fetch_cap_and_per_client_lockout_isolation() {
    use elektrined::imap::run_imap_server;
    use tokio::io::{AsyncBufReadExt, BufReader};

    let listener = match TcpListener::bind("[::1]:0").await {
        Ok(l) => l,
        Err(_) => TcpListener::bind("127.0.0.1:0").await.unwrap(),
    };
    let addr = listener.local_addr().unwrap();
    let mut initial_vault = VaultStore::new_unlocked_default();
    let mut flags = HashSet::new();
    flags.insert("\\Seen".to_string());
    initial_vault
        .store_mail(
            "INBOX",
            "sender@elektrine.com".to_string(),
            "alice@elektrine.com".to_string(),
            "Cap Test".to_string(),
            "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            "Body text".to_string(),
            Vec::new(),
            flags,
        )
        .unwrap();
    let bridge_pw = initial_vault.bridge_password().to_string();
    let vault = Arc::new(RwLock::new(initial_vault));
    let v_cl = vault.clone();
    tokio::spawn(async move {
        let _ = run_imap_server(listener, v_cl).await;
    });

    async fn imap_cmd(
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

    // 1) Before lockout, legitimate user can log in and IMAP FETCH with >16 BODY specs is rejected with BAD.
    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut rdr = BufReader::new(rh);
        let mut banner = String::new();
        rdr.read_line(&mut banner).await.unwrap();

        let ok = imap_cmd(
            &mut rdr,
            &mut wh,
            "g1",
            &format!("LOGIN alice_med25 {bridge_pw}"),
        )
        .await;
        assert!(
            ok.last().unwrap().starts_with("g1 OK"),
            "alice_med25 should log in cleanly before lockout, got: {ok:?}"
        );

        let sel = imap_cmd(&mut rdr, &mut wh, "g2", "SELECT INBOX").await;
        assert!(sel.last().unwrap().starts_with("g2 OK"));

        let many_specs = vec!["BODY.PEEK[HEADER]"; 17].join(" ");
        let fetch_resp =
            imap_cmd(&mut rdr, &mut wh, "g3", &format!("FETCH 1 ({many_specs})")).await;
        assert!(
            fetch_resp
                .last()
                .unwrap()
                .contains("g3 BAD Too many FETCH BODY sections"),
            "expected BAD on >16 FETCH BODY sections, got: {fetch_resp:?}"
        );
    }

    // 2) Exhaust IP-scoped lockout bucket across two connections with rotating usernames (10 failures).
    for conn_idx in 0..2 {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut rdr = BufReader::new(rh);
        let mut banner = String::new();
        rdr.read_line(&mut banner).await.unwrap();
        for attempt in 1..=5 {
            let tag = format!("a{conn_idx}_{attempt}");
            let lines = imap_cmd(
                &mut rdr,
                &mut wh,
                &tag,
                &format!("LOGIN attacker_med25_{conn_idx}_{attempt} badpass"),
            )
            .await;
            assert!(
                lines.iter().any(|l| l.contains("AUTHENTICATIONFAILED")),
                "expected auth failure for attacker_med25, got: {lines:?}"
            );
        }
    }

    // 3) Confirm the source IP is now locked out even when rotating to a different username
    //    and supplying the valid bridge password.
    for uname in ["attacker_med25", "alice_med25"] {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut rdr = BufReader::new(rh);
        let mut banner = String::new();
        rdr.read_line(&mut banner).await.unwrap();
        let locked = imap_cmd(
            &mut rdr,
            &mut wh,
            "k1",
            &format!("LOGIN {uname} {bridge_pw}"),
        )
        .await;
        assert!(
            locked
                .iter()
                .any(|l| l.contains("Too many failed authentication attempts")),
            "IP-scoped lockout must reject username '{uname}', got: {locked:?}"
        );
    }
}

#[tokio::test]
async fn low08_unauth_status_redacted_vault_default_locked_and_srp_zero_secret_rejected() {
    use elektrined::crypto::srp::{G, SrpClientSession, get_rfc_n, srp_k, srp_x};
    use num_bigint::BigUint;

    // 1) VaultStore::default() must start locked (no hardcoded passphrase).
    let default_vault = VaultStore::default();
    assert!(
        !default_vault.is_unlocked(),
        "VaultStore::default() must be locked"
    );

    // 2) SRP compute_proof rejects crafted server B where (B - k*g^x) mod N == 0 => S == 0.
    let n = get_rfc_n();
    let sess = SrpClientSession::new(&n);
    let identity = "alice@elektrine.com";
    let pw = "password123";
    let salt = b"salt-bytes-01234";
    let k = srp_k(&n);
    let x = srp_x(identity, pw, salt);
    let b_crafted = (&k * BigUint::from(G).modpow(&x, &n)) % &n;
    let srp_err = sess
        .compute_proof(identity, pw, salt, &b_crafted, &n)
        .unwrap_err();
    assert_eq!(
        srp_err, "invalid_shared_secret",
        "SRP must reject zero shared secret S == 0"
    );

    // 3) Unauthenticated /status.json and /autoconfig/thunderbird.xml must redact local config/user details.
    let ui_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_listener.local_addr().unwrap();
    let custom_imap: SocketAddr = "127.0.0.1:29943".parse().unwrap();
    let custom_smtp: SocketAddr = "127.0.0.1:29925".parse().unwrap();
    let custom_dav: SocketAddr = "127.0.0.1:29980".parse().unwrap();
    let cfg = Config {
        ui_bind: ui_addr,
        imap_bind: custom_imap,
        smtp_bind: custom_smtp,
        webdav_bind: custom_dav,
        tor_enabled: false,
        ..Default::default()
    };
    let mut initial_vault = VaultStore::new_unlocked_default();
    initial_vault.set_bridge_password(cfg.bridge_password.clone());
    let vault = Arc::new(RwLock::new(initial_vault));
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.authenticated_user = Some("secret_user_low08@elektrine.com".to_string());
    }
    tokio::spawn(run_ui_server_with_state(ui_listener, vault, cfg_arc, state));

    let status_req = format!(
        "GET /status.json HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        ui_addr.port()
    );
    let status_resp = send_raw_str(ui_addr, &status_req).await;
    assert!(status_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(status_resp.contains("\"authenticated\":false"));
    assert!(!status_resp.contains("secret_user_low08"));
    assert!(!status_resp.contains("29943"));
    assert!(!status_resp.contains("29925"));
    assert!(!status_resp.contains("29980"));

    let autoconfig_req = format!(
        "GET /autoconfig/thunderbird.xml HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        ui_addr.port()
    );
    let autoconfig_resp = send_raw_str(ui_addr, &autoconfig_req).await;
    assert!(autoconfig_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(!autoconfig_resp.contains("secret_user_low08"));
    assert!(!autoconfig_resp.contains("29943"));
    assert!(!autoconfig_resp.contains("29925"));
}
