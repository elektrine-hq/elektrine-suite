use super::*;
use crate::config::Config;
use crate::vault::VaultStore;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::RwLock;

async fn send_raw_ui_req(addr: std::net::SocketAddr, req: &str) -> String {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn h07_locked_vault_redacts_secrets_and_gates_privileged_ui_posts_and_non_loopback_tor() {
    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-h07-test-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_vault).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = listener.local_addr().unwrap();

    let vault_inner = VaultStore::new_locked();
    let mut cfg = Config {
        ui_bind: ui_addr,
        vault_path: tmp_vault.clone(),
        bridge_password: vault_inner.bridge_password().to_string().into(),
        ..Config::default()
    };
    cfg.open_browser = false;
    let secret_pw = cfg.bridge_password.clone();
    let cap_token = derive_webdav_capability_token(&secret_pw);

    let vault: SharedVault = Arc::new(RwLock::new(vault_inner));
    let shared_cfg: SharedConfig = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);
    let csrf = state.read().await.csrf_token.clone();

    tokio::spawn(run_ui_server_with_state(
        listener,
        vault.clone(),
        shared_cfg.clone(),
        state.clone(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let ui_token = ensure_ui_auth_token_file(&tmp_vault).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(tmp_vault.join("ui_auth.token"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let dash = send_raw_ui_req(
        ui_addr,
        &format!("GET / HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(dash.starts_with("HTTP/1.1 200 OK"));
    assert!(!dash.contains(&*secret_pw));
    assert!(dash.contains("[Locked - unlock vault to view]"));

    let dav = send_raw_ui_req(
        ui_addr,
        &format!("GET /dav HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(dav.starts_with("HTTP/1.1 200 OK"));
    assert!(!dav.contains(&*secret_pw));
    assert!(!dav.contains(&cap_token));

    let apple_unauth = send_raw_ui_req(
        ui_addr,
        &format!(
            "GET /autoconfig/apple.mobileconfig HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(apple_unauth.starts_with("HTTP/1.1 403 Forbidden"));

    for (path, form_body) in [
        ("/vault/unlock-keychain", ""),
        (
            "/tor/settings",
            "tor_enabled=true&tor_proxy=127.0.0.1%3A9150",
        ),
        ("/kt/settings", "kt_public_key="),
    ] {
        let resp = send_raw_ui_req(
            ui_addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_body}",
                form_body.len()
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 on unauthenticated {path} while locked, got: {resp}"
        );
    }

    let bad_tor_body = "tor_enabled=true&tor_proxy=198.51.100.9%3A9050";
    let bad_tor_resp = send_raw_ui_req(
        ui_addr,
        &format!(
            "POST /tor/settings HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nX-CSRF-Token: {csrf}\r\nX-UI-Token: {ui_token}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_tor_body}",
            bad_tor_body.len()
        ),
    )
    .await;
    assert!(
        bad_tor_resp.starts_with("HTTP/1.1 400 Bad Request"),
        "non-loopback tor_proxy must be rejected with 400, got: {bad_tor_resp}"
    );
    assert!(shared_cfg.read().await.tor_proxy.ip().is_loopback());

    let ok_tor_body = "tor_enabled=true&tor_proxy=127.0.0.1%3A9150";
    let ok_tor_resp = send_raw_ui_req(
        ui_addr,
        &format!(
            "POST /tor/settings HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nX-CSRF-Token: {csrf}\r\nX-UI-Token: {ui_token}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ok_tor_body}",
            ok_tor_body.len()
        ),
    )
    .await;
    assert!(ok_tor_resp.starts_with("HTTP/1.1 303 See Other"));
    assert_eq!(shared_cfg.read().await.tor_proxy.port(), 9150);

    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn mutual_hmac_ui_auth_prevents_loopback_squatter_token_theft_and_validates_nonce() {
    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-mutual-ui-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_vault).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = listener.local_addr().unwrap();
    let dav_addr: std::net::SocketAddr = "127.0.0.1:18089".parse().unwrap();

    let vault_inner = VaultStore::new_locked();
    let mut cfg = Config {
        ui_bind: ui_addr,
        webdav_bind: dav_addr,
        vault_path: tmp_vault.clone(),
        bridge_password: vault_inner.bridge_password().to_string().into(),
        ..Config::default()
    };
    cfg.open_browser = false;

    let vault: SharedVault = Arc::new(RwLock::new(vault_inner));
    let shared_cfg: SharedConfig = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);

    tokio::spawn(run_ui_server_with_state(
        listener,
        vault.clone(),
        shared_cfg.clone(),
        state.clone(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let ui_token = ensure_ui_auth_token_file(&tmp_vault).unwrap();

    // 1. Legitimate mutual challenge-response succeeds for /ui-nonce and /status.json.
    let nonce = request_ui_bootstrap_nonce(ui_addr, &ui_token)
        .await
        .expect("mutual HMAC auth must mint a valid bootstrap nonce");
    assert!(is_valid_hex_token(&nonce));

    let discovered = discover_running_webdav_port(&tmp_vault, ui_addr).await;
    assert_eq!(discovered, Some(dav_addr.port()));

    // 2. Single-use challenge proof cannot be replayed or reused across endpoints.
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let proof_for_status =
        request_mutual_ui_challenge_proof(&http, ui_addr, &ui_token, "GET", "/status.json")
            .await
            .expect("challenge proof");
    // Cross-endpoint misuse (proof bound to GET /status.json presented to POST /ui-nonce) must fail.
    let wrong_endpoint_resp = send_raw_ui_req(
        ui_addr,
        &format!(
            "POST /ui-nonce HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Challenge-Proof: {proof_for_status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        wrong_endpoint_resp.starts_with("HTTP/1.1 401 Unauthorized"),
        "proof bound to /status.json must be rejected on /ui-nonce: {wrong_endpoint_resp}"
    );
    // Replaying the now-consumed nonce even on the original endpoint must also fail.
    let replay_resp = send_raw_ui_req(
        ui_addr,
        &format!(
            "GET /status.json HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Challenge-Proof: {proof_for_status}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        replay_resp.contains("\"authenticated\":false"),
        "replayed single-use challenge proof must not authenticate: {replay_resp}"
    );

    // 3. Port-8080 loopback squatter cannot steal ui_auth.token and fails mutual auth.
    let squatter_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let squatter_addr = squatter_listener.local_addr().unwrap();
    let captured = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let captured_bg = captured.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = squatter_listener.accept().await {
            let cap = captured_bg.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if let Ok(n) = s.read(&mut buf).await {
                    let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                    cap.lock().await.push(raw);
                }
                let body = format!(
                    "{{\"server_nonce\":\"{}\",\"server_proof\":\"{}\"}}",
                    "a".repeat(64),
                    "0".repeat(64)
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    assert_eq!(
        request_ui_bootstrap_nonce(squatter_addr, &ui_token).await,
        None,
        "squatter with forged server_proof must be rejected"
    );
    assert_eq!(
        discover_running_webdav_port(&tmp_vault, squatter_addr).await,
        None,
        "squatter must not be trusted for WebDAV port discovery"
    );
    let seen = captured.lock().await;
    assert!(!seen.is_empty());
    for req_dump in seen.iter() {
        assert!(
            !req_dump.contains(&ui_token),
            "raw ui_auth.token leaked to loopback squatter: {req_dump}"
        );
        assert!(
            !req_dump.to_ascii_lowercase().contains("x-ui-token"),
            "X-UI-Token header sent to loopback squatter: {req_dump}"
        );
    }

    // 4. Non-hex ui_nonce returned even after valid server proof must be rejected.
    let bad_nonce_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_nonce_addr = bad_nonce_listener.local_addr().unwrap();
    let tok_for_srv = ui_token.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = bad_nonce_listener.accept().await {
            let tok = tok_for_srv.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = s.read(&mut buf).await else {
                    return;
                };
                let raw = String::from_utf8_lossy(&buf[..n]);
                let first_line = raw.lines().next().unwrap_or("");
                if first_line.starts_with("GET /ui-challenge?client_nonce=") {
                    let cn = first_line
                        .split("client_nonce=")
                        .nth(1)
                        .and_then(|s| s.split_whitespace().next())
                        .unwrap_or("");
                    let sn = "b".repeat(64);
                    let sp = compute_ui_server_proof(&tok, cn, &sn);
                    let body = format!("{{\"server_nonce\":\"{sn}\",\"server_proof\":\"{sp}\"}}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                } else if first_line.starts_with("POST /ui-nonce") {
                    let body = "{\"ui_nonce\":\"evil&redirect=https://phish.example\"}";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                }
            });
        }
    });
    assert_eq!(
        request_ui_bootstrap_nonce(bad_nonce_addr, &ui_token).await,
        None,
        "non-hex ui_nonce must be rejected before URL interpolation"
    );

    let _ = std::fs::remove_dir_all(&tmp_vault);
}
