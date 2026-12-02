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
