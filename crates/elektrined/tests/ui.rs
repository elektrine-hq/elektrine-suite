use elektrined::config::Config;
use elektrined::ui::{ensure_ui_auth_token_file, run_ui_server};
use elektrined::vault::{VaultStore, WebDavItem};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

async fn setup_ui_server() -> (
    std::net::SocketAddr,
    Arc<RwLock<VaultStore>>,
    Arc<RwLock<Config>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let temp_vault =
        std::env::temp_dir().join(format!("elektrined-ui-test-{}", uuid::Uuid::new_v4()));
    let config = Config {
        ui_bind: addr,
        vault_path: temp_vault,
        ..Config::default()
    };
    let bridge_pw = config.bridge_password.clone();
    let config_arc = Arc::new(RwLock::new(config));
    let mut v_store = VaultStore::new_unlocked_default();
    v_store.set_bridge_password(bridge_pw);
    let vault = Arc::new(RwLock::new(v_store));

    let v = vault.clone();
    let c = config_arc.clone();
    tokio::spawn(async move {
        let _ = run_ui_server(listener, v, c).await;
    });

    (addr, vault, config_arc)
}

async fn send_http_request(addr: std::net::SocketAddr, req: &str) -> String {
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

fn extract_csrf_token(resp: &str) -> String {
    for line in resp.lines() {
        if line.to_ascii_lowercase().starts_with("set-cookie:")
            && let Some(idx) = line.find("elektrined_csrf=")
        {
            let rest = &line[idx + "elektrined_csrf=".len()..];
            let tok = rest.split(';').next().unwrap_or("").trim();
            if !tok.is_empty() {
                return tok.to_string();
            }
        }
    }
    panic!("Expected Set-Cookie: elektrined_csrf=... in GET HTML response");
}

#[tokio::test]
async fn dashboard_dav_and_tor_settings() {
    let (addr, _, config_arc) = setup_ui_server().await;
    let ui_token = ensure_ui_auth_token_file(&config_arc.read().await.vault_path).unwrap();

    let dash = send_http_request(
        addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(dash.starts_with("HTTP/1.1 200 OK"));
    assert!(dash.contains("<title>Overview · elektrined</title>"));
    assert!(dash.contains("--color-base-100: #0c0f14"));
    assert!(dash.contains("--color-base-100: #f5f7fa"));
    assert!(dash.contains("--base-100: #0c0f14"));
    assert!(dash.contains("@font-face"));
    assert!(dash.contains("/assets/fonts/GeistPixel-latin.woff2"));
    assert!(dash.contains("<meta name=\"theme-color\" content=\"#0c0f14\">"));
    assert!(dash.contains("<link rel=\"icon\" type=\"image/svg+xml\" href=\"/favicon.svg\">"));
    assert!(dash.contains("<script src=\"/assets/theme.js\"></script>"));
    assert!(dash.contains("data-theme-toggle"));
    assert!(dash.contains("data-copy-target=\"setup_bridge_pw\""));
    assert!(dash.contains("--theme-grid-x-tile:"));
    assert!(dash.contains("id=\"cursor-glow-overlay\""));
    assert!(dash.contains("border-radius: 0;"));
    assert!(dash.contains("viewBox=\"0 0 72 66\""));
    assert!(dash.contains("<a href=\"/\" class=\"active\">Overview</a>"));
    assert!(dash.contains("<h1>Status</h1>"));
    assert!(dash.contains("Web UI"));
    assert!(dash.contains("IMAP"));
    assert!(dash.contains("Tor"));
    assert!(dash.contains("Unlocked"));
    assert!(!dash.contains("href=\"/mail\""));

    let theme_js = send_http_request(
        addr,
        &format!("GET /assets/theme.js HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(theme_js.starts_with("HTTP/1.1 200 OK"));
    assert!(theme_js.contains("elektrine:theme"));
    assert!(theme_js.contains("data-theme-toggle"));

    for fav_route in ["/favicon.svg", "/favicon.ico"] {
        let fav = send_http_request(
            addr,
            &format!("GET {fav_route} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(fav.starts_with("HTTP/1.1 200 OK"));
        assert!(fav.contains("Content-Type: image/svg+xml"));
        assert!(fav.contains("#0c0f14"));
    }

    for font_route in [
        "/assets/fonts/Geist-latin.woff2",
        "/assets/fonts/GeistMono-latin.woff2",
        "/assets/fonts/GeistPixel-latin.woff2",
    ] {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {font_route} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let hdrs = String::from_utf8_lossy(&raw[..hdr_end]);
        assert!(hdrs.starts_with("HTTP/1.1 200 OK"));
        assert!(hdrs.contains("Content-Type: font/woff2"));
        assert!(hdrs.contains("Cache-Control: public, max-age=31536000, immutable"));
        assert_eq!(&raw[hdr_end + 4..hdr_end + 8], b"wOF2");
    }

    let grid_js = send_http_request(
        addr,
        &format!("GET /assets/grid.js HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(grid_js.starts_with("HTTP/1.1 200 OK"));
    assert!(grid_js.contains("cursor-glow-overlay"));
    assert!(grid_js.contains("data-copy-target"));
    assert!(grid_js.contains("copy-flash"));

    let dav = send_http_request(
        addr,
        &format!("GET /dav HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(dav.starts_with("HTTP/1.1 200 OK"));
    assert!(dav.contains("WebDAV / CalDAV / CardDAV"));
    assert!(dav.contains("/calendars/default/"));
    assert!(dav.contains("/contacts/default/"));

    let tor_page_unauth = send_http_request(
        addr,
        &format!("GET /tor HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(tor_page_unauth.starts_with("HTTP/1.1 200 OK"));
    assert!(!tor_page_unauth.contains("elektrined_csrf="));

    let tor_page = send_http_request(
        addr,
        &format!(
            "GET /tor HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(tor_page.starts_with("HTTP/1.1 200 OK"));
    assert!(tor_page.contains("<h1>Tor</h1>"));
    let csrf = extract_csrf_token(&tor_page);

    let body = format!("tor_proxy=127.0.0.1%3A9150&tor_enabled=true&csrf_token={csrf}");
    let post_resp = send_http_request(
        addr,
        &format!(
            "POST /tor/settings HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nCookie: elektrined_csrf={csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(post_resp.starts_with("HTTP/1.1 303 See Other"));
    assert_eq!(config_arc.read().await.tor_proxy.port(), 9150);
}

#[tokio::test]
async fn webmail_preview_routes_are_disabled() {
    let (addr, _, _) = setup_ui_server().await;

    for removed_route in ["/mail", "/mail/view", "/mail/compose"] {
        let resp = send_http_request(
            addr,
            &format!("GET {removed_route} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 404 Not Found"),
            "expected {removed_route} to return 404 Not Found, got: {resp}"
        );
    }
}

#[tokio::test]
async fn xss_escaping_csp_and_vault_lock_unlock() {
    let (addr, vault, config_arc) = setup_ui_server().await;
    let xss_vault = std::env::temp_dir().join(format!(
        "elektrined-xss-<script>alert('xss')</script>-{}",
        uuid::Uuid::new_v4()
    ));
    let ui_token = ensure_ui_auth_token_file(&xss_vault).unwrap();

    config_arc.write().await.vault_path = xss_vault.clone();
    let dash = send_http_request(
        addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        dash.contains("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'")
    );
    assert!(dash.contains("&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;"));
    assert!(!dash.contains(&format!("<code>{}</code>", xss_vault.display())));

    {
        let mut v = vault.write().await;
        v.store_webdav_item(WebDavItem {
            path: "/files/<img src=x onerror=\"alert('xss')\">.txt".to_string(),
            content_type: "text/plain".to_string(),
            etag: "\"etag-xss\"".to_string(),
            modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            data: b"safe".to_vec(),
            body_blob: None,
        })
        .unwrap();
    }

    let dav_resp = send_http_request(
        addr,
        &format!(
            "GET /dav HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(dav_resp.contains("&lt;img src=x onerror=&quot;alert(&#39;xss&#39;)&quot;&gt;"));
    assert!(!dav_resp.contains("<img src=x onerror=\"alert('xss')\">"));

    let vault_page = send_http_request(
        addr,
        &format!(
            "GET /vault HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(!vault_page.contains("<a href=\"/\" class=\"active\">Overview</a>"));
    assert!(vault_page.contains("font-src 'self'"));
    assert!(vault_page.contains("img-src 'self' data:"));
    let csrf = extract_csrf_token(&vault_page);

    let lock_resp = send_http_request(
        addr,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(lock_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(!vault.read().await.is_unlocked());

    let unlock_body = "passphrase=local_vault_passphrase";
    let unlock_resp = send_http_request(
        addr,
        &format!(
            "POST /vault/unlock HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{unlock_body}",
            unlock_body.len()
        ),
    )
    .await;
    assert!(unlock_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(vault.read().await.is_unlocked());
    let _ = std::fs::remove_dir_all(&xss_vault);
}

#[tokio::test]
async fn loopback_ui_serves_setup_routes_without_basic_auth_popup() {
    let (addr, _, config_arc) = setup_ui_server().await;
    let pw = config_arc.read().await.bridge_password.clone();
    let ui_token = ensure_ui_auth_token_file(&config_arc.read().await.vault_path).unwrap();

    for open_route in [
        "/",
        "/status.json",
        "/dav",
        "/autoconfig/thunderbird.xml",
        "/login",
        "/vault",
    ] {
        let resp = send_http_request(
            addr,
            &format!("GET {open_route} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200 OK"),
            "route {open_route} should not prompt for Basic Auth on loopback: {resp}"
        );
        assert!(
            !resp.contains("WWW-Authenticate"),
            "route {open_route} unexpectedly included WWW-Authenticate"
        );
    }

    let apple_unauth = send_http_request(
        addr,
        &format!(
            "GET /autoconfig/apple.mobileconfig HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(apple_unauth.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(!apple_unauth.contains("WWW-Authenticate"));
    assert!(!apple_unauth.contains(&*pw));

    let apple_auth = send_http_request(
        addr,
        &format!(
            "GET /autoconfig/apple.mobileconfig HTTP/1.1\r\nHost: {addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(apple_auth.starts_with("HTTP/1.1 200 OK"));
    assert!(apple_auth.contains(&*pw));

    let health = send_http_request(
        addr,
        &format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(health.starts_with("HTTP/1.1 200 OK"));
    assert!(health.contains("\"ok\":true"));
    assert!(!health.contains(&*pw));
    assert!(!health.contains("unlocked"));
    assert!(!health.contains("authenticated_user"));

    let login_html = send_http_request(
        addr,
        &format!("GET /login HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(login_html.starts_with("HTTP/1.1 200 OK"));
    assert!(!login_html.contains("<a href=\"/\" class=\"active\">Overview</a>"));
    assert!(login_html.contains("allow_legacy_srp_upgrade"));
    assert!(login_html.contains("Legacy account upgrade (do not enable on encrypted accounts)"));

    let status_resp = send_http_request(
        addr,
        &format!("GET /login/browser/status HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(status_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(status_resp.contains("\"state\":\"idle\""));

    let login_js_resp = send_http_request(
        addr,
        &format!("GET /assets/login.js HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(login_js_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(login_js_resp.contains("Content-Type: application/javascript"));
    assert!(login_js_resp.contains("/login/browser/start"));
    assert!(login_html.contains("/assets/login.js"));

    let js_resp = send_http_request(
        addr,
        &format!("GET /assets/pairing.js HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(js_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(js_resp.contains("Content-Type: application/javascript"));
    assert!(js_resp.contains("/login/browser/status"));
    assert!(js_resp.contains("/?paired=1"));
}

#[tokio::test]
async fn fresh_uninitialized_vault_unlock_post_initializes_offline_passphrase() {
    use elektrined::crypto::b64::*;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let temp_vault =
        std::env::temp_dir().join(format!("elektrined-ui-test-{}", uuid::Uuid::new_v4()));
    let config = Config {
        ui_bind: addr,
        vault_path: temp_vault,
        ..Config::default()
    };
    let bridge_pw = config.bridge_password.clone();
    let ui_token = ensure_ui_auth_token_file(&config.vault_path).unwrap();
    let config_arc = Arc::new(RwLock::new(config));

    let mut fresh_vault = VaultStore::new_locked();
    fresh_vault.set_bridge_password(bridge_pw.clone());
    assert!(!fresh_vault.is_unlocked());
    let vault = Arc::new(RwLock::new(fresh_vault));

    let v_clone = vault.clone();
    let c_clone = config_arc.clone();
    tokio::spawn(async move {
        let _ = run_ui_server(listener, v_clone, c_clone).await;
    });

    let basic = BASE64_STANDARD.encode(format!("elektrine:{ui_token}"));
    let get_vault = send_http_request(
        addr,
        &format!(
            "GET /vault HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {basic}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(get_vault.starts_with("HTTP/1.1 200 OK"));
    let csrf = extract_csrf_token(&get_vault);

    let short_body = "passphrase=short";
    let short_resp = send_http_request(
        addr,
        &format!(
            "POST /vault/unlock HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Basic {basic}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{short_body}",
            short_body.len()
        ),
    )
    .await;
    assert!(short_resp.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(!vault.read().await.is_unlocked());

    let valid_body = "passphrase=OfflineSovereignPass2026!";
    let ok_resp = send_http_request(
        addr,
        &format!(
            "POST /vault/unlock HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Basic {basic}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{valid_body}",
            valid_body.len()
        ),
    )
    .await;
    assert!(
        ok_resp.starts_with("HTTP/1.1 303 See Other"),
        "expected 303 redirect on fresh offline unlock, got:\n{ok_resp}"
    );
    assert!(vault.read().await.is_unlocked());

    let lock_resp = send_http_request(
        addr,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Basic {basic}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(lock_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(!vault.read().await.is_unlocked());

    let wrong_body = "passphrase=WrongOfflinePassphrase999!";
    let wrong_resp = send_http_request(
        addr,
        &format!(
            "POST /vault/unlock HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Basic {basic}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{wrong_body}",
            wrong_body.len()
        ),
    )
    .await;
    assert!(wrong_resp.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(!vault.read().await.is_unlocked());

    let relock_ok = send_http_request(
        addr,
        &format!(
            "POST /vault/unlock HTTP/1.1\r\nHost: {addr}\r\nOrigin: http://{addr}\r\nAuthorization: Basic {basic}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{valid_body}",
            valid_body.len()
        ),
    )
    .await;
    assert!(relock_ok.starts_with("HTTP/1.1 303 See Other"));
    assert!(vault.read().await.is_unlocked());
}

#[tokio::test]
async fn eld04_06_08_10_13_tor_copy_only_pairing_remember_default_kt_unconfigured_and_isolation_rotation()
 {
    use axum::{Json, Router, routing::post};
    use elektrined::keychain::load_daemon_network_settings;
    use elektrined::sync::DaemonSyncState;
    use elektrined::ui::run_ui_server_with_state;
    use serde_json::json;

    let upstream_app = Router::new()
        .route(
            "/api/auth/elektrined/pair",
            post(|| async {
                Json(json!({
                    "pairing_id": "pair-onion-1",
                    "connect_url": "http://elektrinetest7x.onion/account/elektrined/connect?id=pair-onion-1&pk=abc"
                }))
            }),
        )
        .route(
            "/api/auth/elektrined/pair/{id}",
            axum::routing::get(|| async { Json(json!({ "status": "pending" })) }),
        );
    let upstream_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_l.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(upstream_l, upstream_app).await.unwrap();
    });

    let socks_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut c_sock, _)) = socks_l.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 2];
                if c_sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                let _ = c_sock.read_exact(&mut methods).await;
                if methods.contains(&0x02) {
                    let _ = c_sock.write_all(&[0x05, 0x02]).await;
                    let mut sh = [0u8; 2];
                    let _ = c_sock.read_exact(&mut sh).await;
                    let mut u = vec![0u8; sh[1] as usize];
                    let _ = c_sock.read_exact(&mut u).await;
                    let mut pl = [0u8; 1];
                    let _ = c_sock.read_exact(&mut pl).await;
                    let mut p = vec![0u8; pl[0] as usize];
                    let _ = c_sock.read_exact(&mut p).await;
                    let _ = c_sock.write_all(&[0x01, 0x00]).await;
                } else {
                    let _ = c_sock.write_all(&[0x05, 0x00]).await;
                }
                let mut req = [0u8; 4];
                let _ = c_sock.read_exact(&mut req).await;
                if req[3] == 0x03 {
                    let mut dl = [0u8; 1];
                    let _ = c_sock.read_exact(&mut dl).await;
                    let mut dp = vec![0u8; dl[0] as usize + 2];
                    let _ = c_sock.read_exact(&mut dp).await;
                }
                if let Ok(mut up) = tokio::net::TcpStream::connect(upstream_addr).await {
                    let _ = c_sock
                        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                        .await;
                    let _ = tokio::io::copy_bidirectional(&mut c_sock, &mut up).await;
                }
            });
        }
    });

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-ui-eld-{}", uuid::Uuid::new_v4()));
    let cfg = Config {
        ui_bind: ui_addr,
        vault_path: tmp_vault.clone(),
        server_url: "http://elektrinetest7x.onion".to_string(),
        tor_enabled: false,
        tor_proxy: socks_addr,
        trusted_kt_pubkey_b64: None,
        trusted_kt_witnesses: Vec::new(),
        kt_witness_quorum: 0,
        ..Config::default()
    };
    let state = DaemonSyncState::new_shared(&cfg);
    let initial_iso_tok = state.read().await.tor_isolation_token.clone();
    let csrf = state.read().await.csrf_token.clone();
    let ui_token = ensure_ui_auth_token_file(&cfg.vault_path).unwrap();
    let cfg_arc = Arc::new(RwLock::new(cfg));
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));

    tokio::spawn(run_ui_server_with_state(
        ui_l,
        vault.clone(),
        cfg_arc.clone(),
        state.clone(),
    ));

    let dash = send_http_request(
        ui_addr,
        &format!("GET / HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(dash.contains("Not configured (set --kt-public-key)"));

    let kt_page = send_http_request(
        ui_addr,
        &format!("GET /kt HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(kt_page.starts_with("HTTP/1.1 200 OK"));
    assert!(kt_page.contains("<h1>Key Transparency</h1>"));
    assert!(kt_page.contains("action=\"/kt/settings\""));
    assert!(kt_page.contains("action=\"/kt/pin-server\""));

    let tor_form = format!(
        "tor_enabled=true&tor_proxy=127.0.0.1%3A{}&csrf_token={csrf}",
        socks_addr.port()
    );
    let tor_resp = send_http_request(
        ui_addr,
        &format!(
            "POST /tor/settings HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tor_form}",
            tor_form.len()
        ),
    )
    .await;
    assert!(tor_resp.starts_with("HTTP/1.1 303 See Other"));
    let persisted = load_daemon_network_settings(&tmp_vault).unwrap();
    assert!(persisted.tor_enabled);
    assert_eq!(persisted.tor_proxy, socks_addr);
    let rotated_iso_tok = state.read().await.tor_isolation_token.clone();
    assert_ne!(initial_iso_tok, rotated_iso_tok);

    let login_page = send_http_request(
        ui_addr,
        &format!("GET /login HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(login_page.contains("data-privacy-mode=\"1\""));
    assert!(
        !login_page.contains("name=\"remember\" value=\"1\" checked"),
        "remember checkbox must default to unchecked in Tor/.onion mode"
    );

    let login_js = send_http_request(
        ui_addr,
        &format!("GET /assets/login.js HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(login_js.contains("data-privacy-mode"));
    assert!(login_js.contains("copy_only"));

    let pair_body = format!(
        "csrf_token={csrf}&server_url={}",
        "http%3A%2F%2Felektrinetest7x.onion"
    );
    let pair_json_resp = send_http_request(
        ui_addr,
        &format!(
            "POST /login/browser/start HTTP/1.1\r\nHost: {ui_addr}\r\nAccept: application/json\r\nX-UI-Token: {ui_token}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{pair_body}",
            pair_body.len()
        ),
    )
    .await;
    assert!(pair_json_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(pair_json_resp.contains("\"copy_only\":true"));

    let pair_html = send_http_request(
        ui_addr,
        &format!(
            "GET /login/browser HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(pair_html.contains("Tor Browser"));
    assert!(pair_html.contains("id=\"pairing_connect_url\""));
    assert!(
        !pair_html.contains("target=\"_blank\""),
        "Tor/.onion pairing page must never render a clearnet auto-open/blank link"
    );

    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn onion_and_loopback_hosts_fall_back_to_elektrine_com_and_monarch_unlock_shows_username() {
    use elektrined::sync::DaemonSyncState;
    use elektrined::ui::autoconfig::{build_apple_mobileconfig, build_thunderbird_autoconfig_xml};
    use elektrined::ui::run_ui_server_with_state;

    let onion_cfg = Config {
        server_url: "http://elektrinetest7x2345678901234567890123456789012345678901234.onion"
            .to_string(),
        username: Some("alice".to_string()),
        ..Config::default()
    };
    let apple_onion = build_apple_mobileconfig(&onion_cfg, Some("alice"));
    assert!(apple_onion.contains("<string>alice@elektrine.com</string>"));
    assert!(!apple_onion.contains(".onion"));

    let i2p_cfg = Config {
        server_url: "http://elektrine.b32.i2p".to_string(),
        username: Some("alice".to_string()),
        ..Config::default()
    };
    let apple_i2p = build_apple_mobileconfig(&i2p_cfg, Some("alice"));
    assert!(apple_i2p.contains("<string>alice@elektrine.com</string>"));
    assert!(!apple_i2p.contains(".i2p"));

    let apple_placeholder = build_apple_mobileconfig(&onion_cfg, Some("a0123456789abcd"));
    assert!(apple_placeholder.contains("<string>elektrine@elektrine.com</string>"));
    assert!(!apple_placeholder.contains("a0123456789abcd"));

    let tb_placeholder = build_thunderbird_autoconfig_xml(&onion_cfg, Some("monarch"));
    assert!(tb_placeholder.contains("<username>elektrine</username>"));
    assert!(!tb_placeholder.contains("<username>monarch</username>"));

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-ui-monarch-{}", uuid::Uuid::new_v4()));
    let cfg = Config {
        ui_bind: ui_addr,
        vault_path: tmp_vault.clone(),
        server_url: "http://elektrinetest7x.onion".to_string(),
        tor_enabled: true,
        ..Config::default()
    };
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("tok-onion".to_string());
        st.authenticated_user = Some("alice".to_string());
    }
    let ui_token = ensure_ui_auth_token_file(&cfg.vault_path).unwrap();
    let cfg_arc = Arc::new(RwLock::new(cfg));
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));
    tokio::spawn(run_ui_server_with_state(
        ui_l,
        vault.clone(),
        cfg_arc.clone(),
        state.clone(),
    ));

    let dash = send_http_request(
        ui_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(dash.contains("alice@elektrine.com"));
    assert!(!dash.contains("alice@elektrinetest7x.onion"));

    let dav = send_http_request(
        ui_addr,
        &format!(
            "GET /dav HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(dav.contains("alice@elektrine.com"));
    assert!(!dav.contains("alice@elektrinetest7x.onion"));

    vault.write().await.lock();
    state.write().await.authenticated_user = Some("monarch".to_string());

    let vault_html = send_http_request(
        ui_addr,
        &format!(
            "GET /vault HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(vault_html.starts_with("HTTP/1.1 200 OK"));
    assert!(vault_html.contains("name=\"username\""));
    let csrf = extract_csrf_token(&vault_html);

    let blank_user_body = "passphrase=SomePassword123!";
    let unlock_resp = send_http_request(
        ui_addr,
        &format!(
            "POST /vault/unlock HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{blank_user_body}",
            blank_user_body.len()
        ),
    )
    .await;
    assert!(
        unlock_resp.starts_with("HTTP/1.1 400 Bad Request"),
        "expected 400 Bad Request when unlocking Monarch placeholder session without username, got:\n{unlock_resp}"
    );
    assert!(!vault.read().await.is_unlocked());

    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn high12_unlocked_vault_never_authorizes_unauthenticated_ui_secrets_or_posts_and_bootstrap_cookie_works()
 {
    use elektrined::http::derive_webdav_capability_token;
    use elektrined::sync::DaemonSyncState;
    use elektrined::ui::{ensure_ui_auth_token_file, run_ui_server_with_state};

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-high12-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_vault).unwrap();

    let cfg = Config {
        ui_bind: ui_addr,
        vault_path: tmp_vault.clone(),
        open_browser: false,
        ..Config::default()
    };
    let secret_pw = cfg.bridge_password.clone();
    let cap_token = derive_webdav_capability_token(&secret_pw);
    let mut v_store = VaultStore::new_unlocked_default();
    v_store.set_bridge_password(secret_pw.clone());
    assert!(v_store.is_unlocked());

    let vault = Arc::new(RwLock::new(v_store));
    let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
    let state = DaemonSyncState::new_shared(&cfg);
    let csrf = state.read().await.csrf_token.clone();

    tokio::spawn(run_ui_server_with_state(
        ui_l,
        vault.clone(),
        cfg_arc.clone(),
        state.clone(),
    ));
    tokio::time::sleep(std::time::Duration::from_millis(30)).await;

    let ui_token = ensure_ui_auth_token_file(&tmp_vault).unwrap();

    let dash_unauth = send_http_request(
        ui_addr,
        &format!("GET / HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(dash_unauth.starts_with("HTTP/1.1 200 OK"));
    assert!(!dash_unauth.contains(&*secret_pw));
    assert!(!dash_unauth.contains(&cap_token));

    let dav_unauth = send_http_request(
        ui_addr,
        &format!("GET /dav HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(dav_unauth.starts_with("HTTP/1.1 200 OK"));
    assert!(!dav_unauth.contains(&*secret_pw));
    assert!(!dav_unauth.contains(&cap_token));

    let apple_unauth = send_http_request(
        ui_addr,
        &format!(
            "GET /autoconfig/apple.mobileconfig HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(apple_unauth.starts_with("HTTP/1.1 403 Forbidden"));
    assert!(!apple_unauth.contains(&*secret_pw));

    for (path, body) in [
        ("/logout", ""),
        ("/vault/lock", ""),
        (
            "/login/browser/start",
            "server_url=https%3A%2F%2Felektrine.com",
        ),
        ("/sync/now", ""),
        ("/kt/settings", "kt_public_key="),
        (
            "/tor/settings",
            "tor_enabled=true&tor_proxy=127.0.0.1%3A9150",
        ),
    ] {
        let resp = send_http_request(
            ui_addr,
            &format!(
                "POST {path} HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nSec-Fetch-Site: same-origin\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403 Forbidden"),
            "expected 403 on unauthenticated POST {path} while vault unlocked, got: {resp}"
        );
    }
    assert!(vault.read().await.is_unlocked());

    let boot_resp = send_http_request(
        ui_addr,
        &format!(
            "GET /?ui_token={ui_token} HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(boot_resp.starts_with("HTTP/1.1 303 See Other"));
    assert!(boot_resp.contains("Location: /\r\n"));
    assert!(boot_resp.contains(&format!(
        "Set-Cookie: elektrined_ui_auth={ui_token}; Path=/; HttpOnly; SameSite=Strict\r\n"
    )));
    assert!(boot_resp.contains("Referrer-Policy: no-referrer\r\n"));

    let dash_authed = send_http_request(
        ui_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {ui_addr}\r\nCookie: elektrined_ui_auth={ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(dash_authed.starts_with("HTTP/1.1 200 OK"));
    assert!(dash_authed.contains(&*secret_pw));

    let apple_authed = send_http_request(
        ui_addr,
        &format!(
            "GET /autoconfig/apple.mobileconfig HTTP/1.1\r\nHost: {ui_addr}\r\nCookie: elektrined_ui_auth={ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(apple_authed.starts_with("HTTP/1.1 200 OK"));
    assert!(apple_authed.contains(&*secret_pw));
    assert!(apple_authed.contains(&cap_token));

    let lock_authed = send_http_request(
        ui_addr,
        &format!(
            "POST /vault/lock HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nSec-Fetch-Site: same-origin\r\nCookie: elektrined_ui_auth={ui_token}; elektrined_csrf={csrf}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(lock_authed.starts_with("HTTP/1.1 303 See Other"));
    assert!(!vault.read().await.is_unlocked());

    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn update_check_fetches_version_metadata_renders_banner_and_respects_auth_and_toggle() {
    let mock_app = axum::Router::new().route(
        "/elektrined/version.json",
        axum::routing::get(|| async {
            axum::Json(serde_json::json!({
                "version": "9.9.9",
                "build": "feedfacecafe-112233445566",
                "platforms": ["macos-arm64", "linux-x86_64"]
            }))
        }),
    );
    let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(mock_listener, mock_app).await;
    });

    let tmp_vault = std::env::temp_dir().join(format!(
        "elektrined-ui-updates-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let cfg = Config {
        vault_path: tmp_vault.clone(),
        server_url: format!("http://{mock_addr}"),
        tor_enabled: false,
        ..Default::default()
    };
    let ui_token = elektrined::ui::ensure_ui_auth_token_file(&tmp_vault).unwrap();

    let mut v_store = VaultStore::new_unlocked_default();
    v_store.set_bridge_password(cfg.bridge_password.clone());
    let vault = Arc::new(RwLock::new(v_store));
    let state = elektrined::sync::DaemonSyncState::new_shared(&cfg);
    let csrf = state.read().await.csrf_token.clone();
    let config = Arc::new(RwLock::new(cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = listener.local_addr().unwrap();
    tokio::spawn(elektrined::ui::run_ui_server_with_state(
        listener,
        vault.clone(),
        config.clone(),
        state.clone(),
    ));

    let unauth_check = send_http_request(
        ui_addr,
        &format!(
            "POST /updates/check HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nSec-Fetch-Site: same-origin\r\nCookie: elektrined_csrf={csrf}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(unauth_check.starts_with("HTTP/1.1 403 Forbidden"));

    let authed_check = send_http_request(
        ui_addr,
        &format!(
            "POST /updates/check HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nSec-Fetch-Site: same-origin\r\nCookie: elektrined_ui_auth={ui_token}; elektrined_csrf={csrf}\r\nX-CSRF-Token: {csrf}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(authed_check.starts_with("HTTP/1.1 303 See Other"));
    assert!(authed_check.contains("Location: /?update_checked=1\r\n"));

    let dash = send_http_request(
        ui_addr,
        &format!(
            "GET /?update_checked=1 HTTP/1.1\r\nHost: {ui_addr}\r\nCookie: elektrined_ui_auth={ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(dash.starts_with("HTTP/1.1 200 OK"));
    assert!(dash.contains("id=\"update-banner\""));
    assert!(dash.contains("Update available: elektrined v9.9.9 (feedface)"));
    assert!(dash.contains("data-copy-target=\"update-install-cmd\""));

    let status_authed = send_http_request(
        ui_addr,
        &format!(
            "GET /status.json HTTP/1.1\r\nHost: {ui_addr}\r\nCookie: elektrined_ui_auth={ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(status_authed.contains("\"state\":\"update_available\""));
    assert!(status_authed.contains("\"remote_version\":\"9.9.9\""));

    let status_unauth = send_http_request(
        ui_addr,
        &format!("GET /status.json HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(!status_unauth.contains("update_available"));

    let disable_auto = send_http_request(
        ui_addr,
        &format!(
            "POST /updates/settings HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nSec-Fetch-Site: same-origin\r\nCookie: elektrined_ui_auth={ui_token}; elektrined_csrf={csrf}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(disable_auto.starts_with("HTTP/1.1 303 See Other"));
    assert!(!config.read().await.check_updates);
    let persisted = elektrined::keychain::load_daemon_update_settings(&tmp_vault).unwrap();
    assert!(!persisted.check_updates);

    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn dav_cached_items_table_wraps_long_paths_and_monarch_mode_emits_theme_meta() {
    use elektrined::sync::DaemonSyncState;
    use elektrined::ui::run_ui_server_with_state;

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-ui-design-{}", uuid::Uuid::new_v4()));
    let cfg = Config {
        ui_bind: ui_addr,
        vault_path: tmp_vault.clone(),
        ..Config::default()
    };
    let ui_token = ensure_ui_auth_token_file(&cfg.vault_path).unwrap();
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.auth_token = Some("tok-monarch".to_string());
        st.authenticated_user = Some("ghost".to_string());
        st.primary_domain = Some("murderkube.com".to_string());
    }
    let mut v_store = VaultStore::new_unlocked_default();
    v_store
        .store_webdav_item(WebDavItem {
            path: "/files/google.com!elektrine.com!1794787200!1794873599!001.json.gz".to_string(),
            content_type: "application/tlsrpt+gzip".to_string(),
            etag: "\"e937ed0c3ac60db5\"".to_string(),
            modified_at: "Mon, 23 Nov 2026 12:00:00 GMT".to_string(),
            data: vec![0u8; 307],
            body_blob: None,
        })
        .unwrap();
    v_store
        .store_webdav_item(WebDavItem {
            path: "/files/14e.gif".to_string(),
            content_type: "image/gif".to_string(),
            etag: "\"29cd4a5f59e9b53c\"".to_string(),
            modified_at: "Mon, 23 Nov 2026 12:00:00 GMT".to_string(),
            data: vec![0u8; 7_345_291],
            body_blob: None,
        })
        .unwrap();
    let vault = Arc::new(RwLock::new(v_store));
    let cfg_arc = Arc::new(RwLock::new(cfg));

    tokio::spawn(run_ui_server_with_state(
        ui_l,
        vault.clone(),
        cfg_arc.clone(),
        state.clone(),
    ));

    let dav_html = send_http_request(
        ui_addr,
        &format!(
            "GET /dav HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(dav_html.starts_with("HTTP/1.1 200 OK"));
    assert!(dav_html.contains("<div class=\"table-wrap\">"));
    assert!(dav_html.contains("<table class=\"dav-table\">"));
    assert!(dav_html.contains("table-layout: fixed;"));
    assert!(dav_html.contains("overflow-wrap: anywhere;"));
    assert!(dav_html.contains("Cached items (2)"));
    assert!(dav_html.contains("307 B"));
    assert!(dav_html.contains("7.0 MB"));
    assert!(dav_html.contains("title=\"7345291 B\""));
    assert!(dav_html.contains("&quot;e937ed0c3ac60db5&quot;"));
    assert!(dav_html.contains("<meta name=\"elektrine-monarch-mode\" content=\"true\">"));
    assert!(dav_html.contains("--color-primary: #ff4757;"));
    assert!(dav_html.contains("font-family: inherit;"));
    assert!(dav_html.contains("<a href=\"/kt\">Key Transparency</a>"));

    let dav_unauth = send_http_request(
        ui_addr,
        &format!("GET /dav HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(dav_unauth.starts_with("HTTP/1.1 200 OK"));
    assert!(!dav_unauth.contains("<meta name=\"elektrine-monarch-mode\" content=\"true\">"));

    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn ui_server_creates_auth_token_on_fresh_nonexistent_vault_path_for_no_open() {
    use elektrined::sync::DaemonSyncState;
    use elektrined::ui::run_ui_server_with_state;

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-ui-noopen-{}", uuid::Uuid::new_v4()));
    assert!(
        !tmp_vault.exists(),
        "fresh vault_path must not exist before UI server starts"
    );

    let cfg = Config {
        ui_bind: ui_addr,
        vault_path: tmp_vault.clone(),
        ..Config::default()
    };
    let state = DaemonSyncState::new_shared(&cfg);
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));
    let cfg_arc = Arc::new(RwLock::new(cfg));

    let srv_handle = tokio::spawn(run_ui_server_with_state(ui_l, vault, cfg_arc, state));

    let unauth_dash = send_http_request(
        ui_addr,
        &format!("GET / HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(unauth_dash.starts_with("HTTP/1.1 200 OK"), "{unauth_dash}");

    let token_path = tmp_vault.join("ui_auth.token");
    assert!(
        tmp_vault.is_dir(),
        "vault_path directory must be created on startup"
    );
    assert!(
        token_path.is_file(),
        "ui_auth.token must be created on startup"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&tmp_vault).unwrap().permissions().mode() & 0o777;
        let tok_mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700, "vault_path should be 0700");
        assert_eq!(tok_mode, 0o600, "ui_auth.token should be 0600");
    }

    let ui_token = std::fs::read_to_string(&token_path)
        .unwrap()
        .trim()
        .to_string();
    assert!(ui_token.len() >= 32);

    let vp_a = tmp_vault.clone();
    let vp_b = tmp_vault.clone();
    let (tok_a, tok_b) = tokio::join!(
        tokio::task::spawn_blocking(move || ensure_ui_auth_token_file(&vp_a).unwrap()),
        tokio::task::spawn_blocking(move || ensure_ui_auth_token_file(&vp_b).unwrap()),
    );
    assert_eq!(tok_a.unwrap(), ui_token);
    assert_eq!(tok_b.unwrap(), ui_token);

    let authed_dash = send_http_request(
        ui_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(authed_dash.starts_with("HTTP/1.1 200 OK"), "{authed_dash}");
    let csrf = extract_csrf_token(&authed_dash);

    let post_resp = send_http_request(
        ui_addr,
        &format!(
            "POST /updates/settings HTTP/1.1\r\nHost: {ui_addr}\r\nOrigin: http://{ui_addr}\r\nSec-Fetch-Site: same-origin\r\nX-UI-Token: {ui_token}\r\nCookie: elektrined_csrf={csrf}\r\nX-CSRF-Token: {csrf}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        post_resp.starts_with("HTTP/1.1 303 See Other") || post_resp.starts_with("HTTP/1.1 200 OK"),
        "POST with auto-created ui_auth.token must succeed, got: {post_resp}"
    );

    srv_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp_vault);
}

#[tokio::test]
async fn account_theme_sync_renders_custom_stock_and_isolates_unauth() {
    use elektrined::client::AccountTheme;
    use elektrined::sync::DaemonSyncState;
    use elektrined::ui::run_ui_server_with_state;

    let raw = serde_json::json!({
        "user": {
            "theme": {
                "mode": "CUSTOM",
                "overrides": {
                    "color_primary": "#12ABcd",
                    "color_base_100": "#0b0d11",
                    "color_accent": "red; background:url(https://evil)",
                    "unknown_key": "#ffffff"
                },
                "values": {
                    "color_primary": "#5ec8ff",
                    "color_base_100": "#0c0f14",
                    "color_base_200": "#131820",
                    "color_accent": "#ff6a24"
                }
            }
        }
    });
    let parsed = AccountTheme::from_json_value(&raw).expect("theme should parse");
    assert_eq!(parsed.mode, "custom");
    assert_eq!(
        parsed.overrides.get("color_primary").map(String::as_str),
        Some("#12abcd")
    );
    assert!(!parsed.overrides.contains_key("color_accent"));
    assert!(!parsed.overrides.contains_key("unknown_key"));
    let eff = parsed.effective_custom_values();
    assert_eq!(
        eff.get("color_primary").map(String::as_str),
        Some("#12abcd")
    );
    assert_eq!(eff.get("color_accent").map(String::as_str), Some("#ff6a24"));

    let ui_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ui_addr = ui_l.local_addr().unwrap();
    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-ui-theme-{}", uuid::Uuid::new_v4()));
    let cfg = Config {
        ui_bind: ui_addr,
        vault_path: tmp_vault.clone(),
        ..Config::default()
    };
    let ui_token = ensure_ui_auth_token_file(&cfg.vault_path).unwrap();
    let state = DaemonSyncState::new_shared(&cfg);
    {
        let mut st = state.write().await;
        st.account_theme = Some(parsed);
        st.primary_domain = Some("murderkube.com".to_string());
    }
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));
    let cfg_arc = Arc::new(RwLock::new(cfg));

    let srv_handle = tokio::spawn(run_ui_server_with_state(
        ui_l,
        vault,
        cfg_arc,
        state.clone(),
    ));

    let unauth = send_http_request(
        ui_addr,
        &format!("GET / HTTP/1.1\r\nHost: {ui_addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(unauth.starts_with("HTTP/1.1 200 OK"), "{unauth}");
    assert!(unauth.contains("<html lang=\"en\">"));
    assert!(!unauth.contains("#12abcd"));

    let authed_custom = send_http_request(
        ui_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(authed_custom.starts_with("HTTP/1.1 200 OK"));
    assert!(
        authed_custom.contains("<html lang=\"en\" data-theme-mode=\"custom\" data-theme=\"dark\"")
    );
    assert!(authed_custom.contains("--color-primary: #12abcd"));
    assert!(authed_custom.contains("--color-base-100: #0b0d11"));
    assert!(authed_custom.contains("--base-100: #0b0d11"));
    assert!(authed_custom.contains("--color-primary-content: #ffffff"));
    assert!(authed_custom.contains("<meta name=\"theme-color\" content=\"#0b0d11\">"));
    assert!(authed_custom.contains("--color-accent: #ff6a24;"));
    assert!(authed_custom.contains("--color-accent: #b83d0a;"));
    assert!(
        authed_custom
            .contains("color-mix(in srgb, var(--color-primary) 88%, var(--color-base-100))")
    );
    assert!(authed_custom.contains("html[data-theme=\"dark\"]:not([data-theme-mode=\"custom\"])"));

    {
        let mut st = state.write().await;
        st.account_theme = Some(
            AccountTheme::from_json_value(&serde_json::json!({
                "mode": "custom",
                "values": {
                    "color_base_100": "#f5f7fa",
                    "color_primary": "#e2e8f0"
                }
            }))
            .unwrap(),
        );
    }
    let authed_light_custom = send_http_request(
        ui_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(authed_light_custom.contains("data-theme-mode=\"custom\" data-theme=\"light\""));
    assert!(authed_light_custom.contains("--color-primary-content: #101317"));
    assert!(authed_light_custom.contains("<meta name=\"theme-color\" content=\"#f5f7fa\">"));

    {
        let mut st = state.write().await;
        st.account_theme =
            Some(AccountTheme::from_json_value(&serde_json::json!({"mode": "light"})).unwrap());
    }
    let authed_light = send_http_request(
        ui_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        authed_light.contains("<html lang=\"en\" data-theme-mode=\"light\" data-theme=\"light\">")
    );
    assert!(authed_light.contains("<meta name=\"theme-color\" content=\"#f5f7fa\">"));

    {
        let mut st = state.write().await;
        st.account_theme =
            Some(AccountTheme::from_json_value(&serde_json::json!({"mode": "system"})).unwrap());
    }
    let authed_system = send_http_request(
        ui_addr,
        &format!(
            "GET / HTTP/1.1\r\nHost: {ui_addr}\r\nX-UI-Token: {ui_token}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(authed_system.contains("<html lang=\"en\" data-theme-mode=\"system\">"));

    srv_handle.abort();
    let _ = std::fs::remove_dir_all(&tmp_vault);
}
