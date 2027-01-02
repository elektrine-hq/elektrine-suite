pub mod autoconfig;
pub mod pages;

pub use crate::sync::{
    BrowserPairingStartRequest, DaemonSyncState, PairingCompletionOutcome, SharedConfig,
    SharedDaemonState, SrpLoginRequest, authenticate_remote_srp_bundle,
    build_outbound_email_payload, cancel_browser_pairing, poll_and_complete_browser_pairing,
    poll_and_complete_browser_pairing_opts, start_browser_pairing, sync_daemon_once,
    try_restore_saved_session,
};

use crate::client::validate_server_url;
use crate::crypto::vault::WrappedDek;
use crate::http::{
    derive_webdav_capability_token, read_http_body_buffered, read_http_head_buffered,
    write_http_response,
};
use crate::imap::SharedVault;
use crate::keychain::{clear_daemon_session, has_saved_session};
use crate::service::{mount_windows_webdav_drive, open_browser_url, unmount_windows_webdav_drive};
use crate::ui::autoconfig::{
    build_apple_mobileconfig_with_domain, build_thunderbird_autoconfig_xml_with_domain,
};
use crate::ui::pages::{
    render_browser_pairing_page, render_dashboard_with_auth, render_dav_status_with_auth,
    render_kt_page, render_layout, render_login_page, render_tor_status, render_vault_page,
};
use std::collections::HashMap;
use subtle::ConstantTimeEq;
use tokio::net::{TcpListener, TcpStream};
use zeroize::{Zeroize, Zeroizing};

const MAX_UI_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_UI_CONNECTIONS: usize = 64;
const UI_READ_TIMEOUT_SECS: u64 = 30;
const CSP_HEADER: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

mod assets;
mod auth;
#[cfg(test)]
mod tests;

use assets::*;
use auth::*;
pub use auth::{
    discover_running_webdav_port, ensure_ui_auth_token_file, is_valid_hex_token,
    load_existing_ui_auth_token, parse_form_urlencoded, request_mutual_ui_challenge_proof,
    request_ui_bootstrap_nonce, url_encode,
};

pub async fn run_ui_server(
    listener: TcpListener,
    vault: SharedVault,
    config: SharedConfig,
) -> std::io::Result<()> {
    let state = {
        let cfg = config.read().await;
        DaemonSyncState::new_shared(&cfg)
    };
    run_ui_server_with_state(listener, vault, config, state).await
}

pub async fn run_ui_server_with_state(
    listener: TcpListener,
    vault: SharedVault,
    config: SharedConfig,
    state: SharedDaemonState,
) -> std::io::Result<()> {
    let local_addr = listener.local_addr()?;
    let expected_port = local_addr.port();
    let local_ip = local_addr.ip();
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_UI_CONNECTIONS));
    {
        let vp = config.read().await.vault_path.clone();
        let _ = ensure_ui_auth_token_file(&vp);
    }
    loop {
        let (mut socket, peer_addr) = match listener.accept().await {
            Ok(pair) => pair,
            Err(_) => {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            drop(socket);
            continue;
        };
        let (allow_remote, wireguard_bind_only) = {
            let c = config.read().await;
            (c.allow_non_loopback_ui, c.wireguard_bind_only)
        };
        let peer_allowed = allow_remote
            || crate::bridge_lease::is_peer_allowed_for_listener(
                local_ip,
                peer_addr.ip(),
                wireguard_bind_only,
            );
        if !peer_allowed {
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    write_http_response(
                        &mut socket,
                        "403 Forbidden",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Loopback connection required for local UI.\n",
                    ),
                )
                .await;
            });
            continue;
        }
        let v = vault.clone();
        let c = config.clone();
        let st = state.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_ui_connection(socket, v, c, st, expected_port, local_ip).await;
        });
    }
}

async fn handle_ui_connection(
    mut socket: TcpStream,
    vault: SharedVault,
    config: SharedConfig,
    state: SharedDaemonState,
    expected_port: u16,
    local_ip: std::net::IpAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (allow_remote, wireguard_bind_only) = {
        let c = config.read().await;
        (c.allow_non_loopback_ui, c.wireguard_bind_only)
    };
    let wireguard_bind_ip = if wireguard_bind_only && !local_ip.is_loopback() {
        Some(local_ip)
    } else {
        None
    };
    let peer_allowed = allow_remote
        || socket
            .peer_addr()
            .map(|a| {
                crate::bridge_lease::is_peer_allowed_for_listener(
                    local_ip,
                    a.ip(),
                    wireguard_bind_only,
                )
            })
            .unwrap_or(false);
    if !peer_allowed {
        write_http_response(
            &mut socket,
            "403 Forbidden",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"Loopback connection required for local UI.\n",
        )
        .await?;
        return Ok(());
    }

    let mut read_buf = Vec::with_capacity(4096);
    let head_res = tokio::time::timeout(
        std::time::Duration::from_secs(UI_READ_TIMEOUT_SECS),
        read_http_head_buffered(&mut socket, &mut read_buf, MAX_UI_BODY_BYTES),
    )
    .await;
    let Some(head) = (match head_res {
        Ok(Ok(opt)) => opt,
        Ok(Err(e)) => {
            let _ = write_http_response(
                &mut socket,
                "400 Bad Request",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"Malformed HTTP request.\n",
            )
            .await;
            return Err(e.into());
        }
        Err(_) => return Ok(()),
    }) else {
        return Ok(());
    };

    if !crate::bridge_lease::is_allowed_host_for_listener(
        &head.headers,
        expected_port,
        wireguard_bind_ip,
    ) {
        write_http_response(
            &mut socket,
            "421 Misdirected Request",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"Invalid Host header for local UI.\n",
        )
        .await?;
        return Ok(());
    }

    let (route_path, query_str) = match head.path.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (head.path.clone(), String::new()),
    };
    let route_path = route_path.as_str();

    if head.method == "GET" && route_path == "/healthz" {
        write_http_response(
            &mut socket,
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("Cache-Control", "no-store"),
            ],
            b"{\"ok\":true,\"daemon\":\"elektrined\"}",
        )
        .await?;
        return Ok(());
    }

    let query = parse_form_urlencoded(&query_str);
    let expected_csrf = state.read().await.csrf_token.clone();

    let (bridge_pw_snapshot, vault_path_snapshot, wg_setup_tok_snapshot) = {
        let c = config.read().await;
        (
            c.bridge_password.clone(),
            c.vault_path.clone(),
            c.bridge_ui_setup_token.clone(),
        )
    };
    let wg_setup_tok_ref = wg_setup_tok_snapshot.as_deref().map(String::as_str);

    if head.method == "GET" && route_path == "/ui-challenge" {
        let Some(client_nonce) = query
            .get("client_nonce")
            .map(|s| s.trim())
            .filter(|s| is_valid_hex_token(s))
        else {
            write_http_response(
                &mut socket,
                "400 Bad Request",
                &[
                    ("Content-Type", "application/json"),
                    ("Cache-Control", "no-store"),
                ],
                b"{\"error\":\"invalid_client_nonce\"}",
            )
            .await?;
            return Ok(());
        };
        let Some(ui_tok) = load_existing_ui_auth_token(&vault_path_snapshot).map(Zeroizing::new)
        else {
            write_http_response(
                &mut socket,
                "503 Service Unavailable",
                &[
                    ("Content-Type", "application/json"),
                    ("Cache-Control", "no-store"),
                ],
                b"{\"error\":\"ui_auth_unavailable\"}",
            )
            .await?;
            return Ok(());
        };
        let server_nonce = state.write().await.mint_ui_auth_challenge();
        let server_proof = compute_ui_server_proof(&ui_tok, client_nonce, &server_nonce);
        let body = serde_json::to_vec(&serde_json::json!({
            "server_nonce": server_nonce,
            "server_proof": server_proof,
        }))?;
        write_http_response(
            &mut socket,
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("Cache-Control", "no-store"),
            ],
            &body,
        )
        .await?;
        return Ok(());
    }

    let bootstrap_sec_fetch_ok = head.headers.get("sec-fetch-site").is_none_or(|sfs| {
        let lower = sfs.trim().to_ascii_lowercase();
        lower == "none" || lower == "same-origin"
    });

    if head.method == "GET"
        && bootstrap_sec_fetch_ok
        && let Some(nonce) = query.get("ui_nonce")
        && state.write().await.consume_ui_bootstrap_nonce(nonce)
        && let Ok(auth_tok) = ensure_ui_auth_token_file(&vault_path_snapshot)
    {
        let clean_target = if route_path == "/auth"
            || !route_path.starts_with('/')
            || route_path.starts_with("//")
            || route_path.starts_with("/\\")
        {
            "/"
        } else {
            route_path
        };
        let auth_cookie = format!(
            "elektrined_ui_auth={}; Path=/; HttpOnly; SameSite=Strict",
            auth_tok.trim()
        );
        let csrf_cookie =
            format!("elektrined_csrf={expected_csrf}; Path=/; HttpOnly; SameSite=Strict");
        write_http_response(
            &mut socket,
            "303 See Other",
            &[
                ("Location", clean_target),
                ("Set-Cookie", &auth_cookie),
                ("Set-Cookie", &csrf_cookie),
                ("Cache-Control", "no-store"),
                ("Referrer-Policy", "no-referrer"),
            ],
            b"",
        )
        .await?;
        return Ok(());
    }

    if head.method == "POST" && route_path == "/auth" {
        if !is_same_origin_post(&head.headers, expected_port, wireguard_bind_ip) {
            write_http_response(
                &mut socket,
                "403 Forbidden",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"Cross-origin POST forbidden.\n",
            )
            .await?;
            return Ok(());
        }
        let body_res = tokio::time::timeout(
            std::time::Duration::from_secs(UI_READ_TIMEOUT_SECS),
            read_http_body_buffered(&mut socket, &mut read_buf, head.clone(), MAX_UI_BODY_BYTES),
        )
        .await;
        let full_req = match body_res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(()),
        };
        let body = Zeroizing::new(full_req.body);
        let body_str = Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
        let mut form = parse_form_urlencoded(&body_str);
        let candidate = head
            .headers
            .get("x-ui-token")
            .cloned()
            .or_else(|| form.remove("ui_token"))
            .or_else(|| form.remove("token"))
            .map(Zeroizing::new);
        for v in form.values_mut() {
            v.zeroize();
        }
        if let Some(tok) = candidate
            && matches_ui_secret(
                tok.trim(),
                &bridge_pw_snapshot,
                &vault_path_snapshot,
                wg_setup_tok_ref,
            )
            && let Ok(auth_tok) = ensure_ui_auth_token_file(&vault_path_snapshot)
        {
            let auth_cookie = format!(
                "elektrined_ui_auth={}; Path=/; HttpOnly; SameSite=Strict",
                auth_tok.trim()
            );
            let csrf_cookie =
                format!("elektrined_csrf={expected_csrf}; Path=/; HttpOnly; SameSite=Strict");
            write_http_response(
                &mut socket,
                "303 See Other",
                &[
                    ("Location", "/"),
                    ("Set-Cookie", &auth_cookie),
                    ("Set-Cookie", &csrf_cookie),
                    ("Cache-Control", "no-store"),
                    ("Referrer-Policy", "no-referrer"),
                ],
                b"",
            )
            .await?;
            return Ok(());
        }
        write_http_response(
            &mut socket,
            "401 Unauthorized",
            &[
                ("Content-Type", "text/plain; charset=utf-8"),
                ("Cache-Control", "no-store"),
            ],
            b"Invalid UI authentication token.\n",
        )
        .await?;
        return Ok(());
    }

    if head.method == "GET"
        && bootstrap_sec_fetch_ok
        && let Some(bootstrap_tok) = query.get("ui_token").or_else(|| {
            (route_path == "/auth")
                .then(|| query.get("token"))
                .flatten()
        })
        && matches_ui_secret(
            bootstrap_tok.trim(),
            &bridge_pw_snapshot,
            &vault_path_snapshot,
            wg_setup_tok_ref,
        )
        && let Ok(auth_tok) = ensure_ui_auth_token_file(&vault_path_snapshot)
    {
        let clean_target = if route_path == "/auth"
            || !route_path.starts_with('/')
            || route_path.starts_with("//")
            || route_path.starts_with("/\\")
        {
            "/"
        } else {
            route_path
        };
        let auth_cookie = format!(
            "elektrined_ui_auth={}; Path=/; HttpOnly; SameSite=Strict",
            auth_tok.trim()
        );
        let csrf_cookie =
            format!("elektrined_csrf={expected_csrf}; Path=/; HttpOnly; SameSite=Strict");
        write_http_response(
            &mut socket,
            "303 See Other",
            &[
                ("Location", clean_target),
                ("Set-Cookie", &auth_cookie),
                ("Set-Cookie", &csrf_cookie),
                ("Cache-Control", "no-store"),
                ("Referrer-Policy", "no-referrer"),
            ],
            b"",
        )
        .await?;
        return Ok(());
    }

    let challenge_proof_ok = verify_ui_challenge_proof(
        &head.headers,
        &head.method,
        route_path,
        &vault_path_snapshot,
        &state,
    )
    .await;

    let ui_authorized = challenge_proof_ok
        || has_valid_ui_credentials(
            &head.headers,
            &bridge_pw_snapshot,
            &vault_path_snapshot,
            wg_setup_tok_ref,
        );

    if head.method == "POST" && route_path == "/ui-nonce" {
        let header_token_ok = challenge_proof_ok
            || has_valid_ui_header_token(
                &head.headers,
                &bridge_pw_snapshot,
                &vault_path_snapshot,
                wg_setup_tok_ref,
            );
        if !header_token_ok {
            write_http_response(
                &mut socket,
                "401 Unauthorized",
                &[
                    ("Content-Type", "application/json"),
                    ("Cache-Control", "no-store"),
                ],
                b"{\"error\":\"unauthorized\"}",
            )
            .await?;
            return Ok(());
        }
        let nonce = state.write().await.mint_ui_bootstrap_nonce();
        let body = format!("{{\"ui_nonce\":\"{nonce}\"}}");
        write_http_response(
            &mut socket,
            "200 OK",
            &[
                ("Content-Type", "application/json"),
                ("Cache-Control", "no-store"),
            ],
            body.as_bytes(),
        )
        .await?;
        return Ok(());
    }

    let req_body = if head.method == "POST" {
        if !is_same_origin_post(&head.headers, expected_port, wireguard_bind_ip) {
            write_http_response(
                &mut socket,
                "403 Forbidden",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"Cross-origin POST forbidden.\n",
            )
            .await?;
            return Ok(());
        }

        if !ui_authorized {
            write_http_response(
                &mut socket,
                "403 Forbidden",
                &[
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("Cache-Control", "no-store"),
                ],
                b"Local UI authentication required.\n",
            )
            .await?;
            return Ok(());
        }

        let eligible_post_route = matches!(
            route_path,
            "/login"
                | "/login/browser/start"
                | "/login/browser/cancel"
                | "/logout"
                | "/sync/now"
                | "/sync"
                | "/updates/check"
                | "/updates/settings"
                | "/dav/mount"
                | "/dav/unmount"
                | "/tor/settings"
                | "/kt/settings"
                | "/kt/pin-server"
                | "/vault/lock"
                | "/vault/unlock-keychain"
                | "/vault/unlock"
                | "/unlock"
        );
        if !eligible_post_route {
            let not_found = render_layout(
                "Page Not Found",
                "",
                "<div class=\"page-head\"><h1>Page Not Found</h1></div><div class=\"section\"><p style=\"margin:0;\"><a href=\"/\">Return to Status</a></p></div>",
            );
            write_html_response(&mut socket, "404 Not Found", &not_found, None).await?;
            return Ok(());
        }

        let is_json_ct = has_json_content_type(&head.headers);
        if is_json_ct {
            if !verify_csrf_token(&head.headers, &HashMap::new(), &expected_csrf) {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Invalid or missing CSRF token.\n",
                )
                .await?;
                return Ok(());
            }
        } else if !head.headers.contains_key("x-csrf-token")
            && extract_csrf_cookie(&head.headers).is_none()
        {
            write_http_response(
                &mut socket,
                "403 Forbidden",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"Invalid or missing CSRF token.\n",
            )
            .await?;
            return Ok(());
        }

        let body_res = tokio::time::timeout(
            std::time::Duration::from_secs(UI_READ_TIMEOUT_SECS),
            read_http_body_buffered(&mut socket, &mut read_buf, head.clone(), MAX_UI_BODY_BYTES),
        )
        .await;
        let full_req = match body_res {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => return Ok(()),
        };
        let body = Zeroizing::new(full_req.body);

        if !is_json_ct {
            let body_lossy = Zeroizing::new(String::from_utf8_lossy(&body).into_owned());
            let mut form_for_csrf = parse_form_urlencoded(&body_lossy);
            let csrf_ok = verify_csrf_token(&head.headers, &form_for_csrf, &expected_csrf);
            for v in form_for_csrf.values_mut() {
                v.zeroize();
            }
            if !csrf_ok {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Invalid or missing CSRF token.\n",
                )
                .await?;
                return Ok(());
            }
        }

        body
    } else {
        Zeroizing::new(Vec::new())
    };
    read_buf.zeroize();

    struct UiRequestView<'a> {
        method: &'a str,
        headers: &'a HashMap<String, String>,
        body: &'a [u8],
    }
    let req = UiRequestView {
        method: head.method.as_str(),
        headers: &head.headers,
        body: req_body.as_slice(),
    };

    match (req.method, route_path) {
        ("GET", "/") => {
            let html =
                render_dashboard_with_auth(&vault, &config, &state, &query, ui_authorized).await;
            let csrf_opt = if ui_authorized {
                Some(expected_csrf.as_str())
            } else {
                None
            };
            write_html_response(&mut socket, "200 OK", &html, csrf_opt).await?;
        }
        ("GET", "/status.json") => {
            let (unlocked, custody_str, pending_outbound, failed_outbound, inbox_count, dav_count) = {
                let v = vault.read().await;
                let (u, cs) = v.custody_info();
                let ic = v.folders.get("INBOX").map(|l| l.len()).unwrap_or(0);
                let dc = v.webdav_items.len();
                (
                    u,
                    cs,
                    v.pending_outbound_len(),
                    v.failed_outbound_len(),
                    ic,
                    dc,
                )
            };
            let c = config.read().await.clone();
            let body = if ui_authorized {
                let st = state.read().await;
                let rate_limit_remaining_secs = st.rate_limited_until.and_then(|until| {
                    let now = std::time::Instant::now();
                    if until > now {
                        Some((until - now).as_secs().max(1))
                    } else {
                        None
                    }
                });
                serde_json::to_vec(&serde_json::json!({
                    "daemon": "elektrined",
                    "authenticated": true,
                    "version": env!("CARGO_PKG_VERSION"),
                    "unlocked": unlocked,
                    "custody": custody_str,
                    "authenticated_user": st.authenticated_user,
                    "server_url": c.server_url,
                    "kt_configured": c.trusted_kt_pubkey_b64.as_deref().is_some_and(|s| !s.trim().is_empty()),
                    "kt_verified": st.kt_verified,
                    "kt_tree_size": st.kt_tree_size,
                    "last_sync_version": st.last_sync_version,
                    "last_sync_status": st.last_sync_status,
                    "last_sync_error": st.last_sync_error,
                    "sync_in_progress": st.sync_in_progress,
                    "rate_limit_remaining_secs": rate_limit_remaining_secs,
                    "inbox_count": inbox_count,
                    "dav_count": dav_count,
                    "pending_outbound": pending_outbound,
                    "failed_outbound": failed_outbound,
                    "ui_bind": c.ui_bind.to_string(),
                    "imap_bind": c.imap_bind.to_string(),
                    "smtp_bind": c.smtp_bind.to_string(),
                    "webdav_bind": c.webdav_bind.to_string(),
                    "tor_enabled": c.tor_enabled,
                    "check_updates": c.check_updates,
                    "update": st.update_status.to_json(),
                }))?
            } else {
                serde_json::to_vec(&serde_json::json!({
                    "daemon": "elektrined",
                    "authenticated": false,
                }))?
            };
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "application/json"),
                    ("Cache-Control", "no-store"),
                ],
                &body,
            )
            .await?;
        }
        ("GET", "/autoconfig/apple.mobileconfig") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[
                        ("Content-Type", "text/plain; charset=utf-8"),
                        ("Cache-Control", "no-store"),
                    ],
                    b"Vault is locked; unlock vault or provide local UI token to download Apple profile.\n",
                )
                .await?;
                return Ok(());
            }
            let c = config.read().await.clone();
            let (user, primary_domain) = {
                let st = state.read().await;
                (st.authenticated_user.clone(), st.primary_domain.clone())
            };
            let xml = build_apple_mobileconfig_with_domain(
                &c,
                user.as_deref(),
                primary_domain.as_deref(),
            );
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    (
                        "Content-Type",
                        "application/x-apple-aspen-config; charset=utf-8",
                    ),
                    (
                        "Content-Disposition",
                        "attachment; filename=\"elektrine-bridge.mobileconfig\"",
                    ),
                    ("Cache-Control", "no-store"),
                ],
                xml.as_bytes(),
            )
            .await?;
        }
        ("GET", "/autoconfig/thunderbird.xml") => {
            let mut c = if ui_authorized {
                config.read().await.clone()
            } else {
                crate::config::Config::default()
            };
            let (user, primary_domain) = if ui_authorized {
                let st = state.read().await;
                (st.authenticated_user.clone(), st.primary_domain.clone())
            } else {
                c.username = None;
                (None, None)
            };
            let xml = build_thunderbird_autoconfig_xml_with_domain(
                &c,
                user.as_deref(),
                primary_domain.as_deref(),
            );
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "application/xml; charset=utf-8"),
                    (
                        "Content-Disposition",
                        "attachment; filename=\"elektrine-thunderbird-autoconfig.xml\"",
                    ),
                    ("Cache-Control", "no-store"),
                ],
                xml.as_bytes(),
            )
            .await?;
        }
        ("GET", "/login") => {
            let html = render_login_page(&config, &state, &query, ui_authorized).await;
            let csrf_cookie = if ui_authorized {
                Some(expected_csrf.as_str())
            } else {
                None
            };
            write_html_response(&mut socket, "200 OK", &html, csrf_cookie).await?;
        }
        ("POST", "/login") => {
            handle_login_post(&mut socket, req.headers, req.body, &vault, &config, &state).await?;
        }
        ("POST", "/login/browser/start") => {
            let wants_json = req
                .headers
                .get("accept")
                .map(|v| v.to_ascii_lowercase().contains("application/json"))
                .unwrap_or(false);
            let form = parse_form_urlencoded(&String::from_utf8_lossy(req.body));
            let srv = form
                .get("server_url")
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty());
            let kt_pub = form
                .get("kt_public_key")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let kt_orig = form
                .get("kt_origin")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let remember = form
                .get("remember")
                .map(|v| v == "1" || v == "true" || v == "on")
                .unwrap_or(false);

            match start_browser_pairing(
                &config,
                &vault,
                &state,
                BrowserPairingStartRequest {
                    server_url_override: srv.as_deref(),
                    kt_origin_override: kt_orig.as_deref(),
                    kt_pubkey_override: kt_pub,
                    persist_to_keychain: remember,
                },
            )
            .await
            {
                Ok(started) => {
                    let (privacy_mode, open_browser) = {
                        let c = config.read().await;
                        let eff_srv = srv.as_deref().unwrap_or(&c.server_url);
                        let is_priv = c.tor_enabled
                            || crate::config::url_uses_privacy_host(eff_srv)
                            || crate::config::url_uses_privacy_host(&started.connect_url);
                        (is_priv, c.open_browser)
                    };
                    if wants_json {
                        let body = serde_json::to_vec(&serde_json::json!({
                            "ok": true,
                            "connect_url": started.connect_url,
                            "copy_only": privacy_mode,
                            "redirect": "/login/browser",
                        }))?;
                        write_http_response(
                            &mut socket,
                            "200 OK",
                            &[
                                ("Content-Type", "application/json"),
                                ("Cache-Control", "no-store"),
                            ],
                            &body,
                        )
                        .await?;
                    } else {
                        if !privacy_mode && open_browser {
                            open_browser_url(&started.connect_url);
                        }
                        write_redirect(&mut socket, "/login/browser").await?;
                    }
                }
                Err(err) => {
                    let status = if err.starts_with("invalid_server_url:") {
                        "400 Bad Request"
                    } else {
                        "502 Bad Gateway"
                    };
                    if wants_json {
                        let body = serde_json::to_vec(&serde_json::json!({
                            "ok": false,
                            "error": err,
                        }))?;
                        write_http_response(
                            &mut socket,
                            status,
                            &[
                                ("Content-Type", "application/json"),
                                ("Cache-Control", "no-store"),
                            ],
                            &body,
                        )
                        .await?;
                    } else {
                        let mut err_query = HashMap::new();
                        err_query.insert("error".to_string(), err);
                        let html =
                            render_login_page(&config, &state, &err_query, ui_authorized).await;
                        let csrf_cookie = if ui_authorized {
                            Some(expected_csrf.as_str())
                        } else {
                            None
                        };
                        write_html_response(&mut socket, status, &html, csrf_cookie).await?;
                    }
                }
            }
        }
        ("GET", "/login/browser") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[
                        ("Content-Type", "text/plain; charset=utf-8"),
                        ("Cache-Control", "no-store"),
                    ],
                    b"Local UI authentication required.\n",
                )
                .await?;
                return Ok(());
            }
            let force_check = query.get("check").map(|v| v == "1").unwrap_or(false);
            match poll_and_complete_browser_pairing_opts(&config, &vault, &state, force_check).await
            {
                Ok(PairingCompletionOutcome::Completed(_)) => {
                    consume_bridge_ui_setup_token(&config).await;
                    write_redirect(&mut socket, "/?paired=1").await?;
                }
                Ok(PairingCompletionOutcome::NoPendingPairing) => {
                    if state.read().await.authenticated_user.is_some() {
                        write_redirect(&mut socket, "/").await?;
                    } else {
                        write_redirect(&mut socket, "/login").await?;
                    }
                }
                Ok(PairingCompletionOutcome::StillPending) => {
                    if force_check {
                        write_redirect(&mut socket, "/login/browser").await?;
                    } else {
                        let html = render_browser_pairing_page(&config, &state).await;
                        write_html_response(&mut socket, "200 OK", &html, Some(&expected_csrf))
                            .await?;
                    }
                }
                Err(err) => {
                    if state.read().await.pending_pairing.is_some() {
                        if force_check {
                            write_redirect(&mut socket, "/login/browser").await?;
                        } else {
                            let html = render_browser_pairing_page(&config, &state).await;
                            write_html_response(&mut socket, "200 OK", &html, Some(&expected_csrf))
                                .await?;
                        }
                    } else {
                        write_redirect(&mut socket, &format!("/login?error={}", url_encode(&err)))
                            .await?;
                    }
                }
            }
        }
        ("GET", "/login/browser/status") => {
            let payload = if !ui_authorized {
                serde_json::json!({
                    "state": "idle",
                    "seconds_left": 0,
                    "error": serde_json::Value::Null,
                })
            } else {
                let outcome =
                    poll_and_complete_browser_pairing_opts(&config, &vault, &state, false).await;
                match outcome {
                    Ok(PairingCompletionOutcome::Completed(_)) => {
                        consume_bridge_ui_setup_token(&config).await;
                        serde_json::json!({
                            "state": "completed",
                            "seconds_left": 0,
                            "error": serde_json::Value::Null,
                        })
                    }
                    Ok(PairingCompletionOutcome::NoPendingPairing) => {
                        let signed_in = state.read().await.authenticated_user.is_some();
                        serde_json::json!({
                            "state": if signed_in { "completed" } else { "idle" },
                            "seconds_left": 0,
                            "error": serde_json::Value::Null,
                        })
                    }
                    Ok(PairingCompletionOutcome::StillPending) => {
                        let st = state.read().await;
                        if let Some(p) = st.pending_pairing.as_ref() {
                            let rem = p
                                .expires_at
                                .saturating_duration_since(std::time::Instant::now())
                                .as_secs();
                            serde_json::json!({
                                "state": "pending",
                                "seconds_left": rem,
                                "error": p.last_error,
                            })
                        } else {
                            let signed_in = st.authenticated_user.is_some();
                            serde_json::json!({
                                "state": if signed_in { "completed" } else { "idle" },
                                "seconds_left": 0,
                                "error": serde_json::Value::Null,
                            })
                        }
                    }
                    Err(err) => {
                        let st = state.read().await;
                        if let Some(p) = st.pending_pairing.as_ref() {
                            let rem = p
                                .expires_at
                                .saturating_duration_since(std::time::Instant::now())
                                .as_secs();
                            serde_json::json!({
                                "state": "pending",
                                "seconds_left": rem,
                                "error": p.last_error.clone().unwrap_or(err),
                            })
                        } else {
                            serde_json::json!({
                                "state": "expired",
                                "seconds_left": 0,
                                "error": err,
                            })
                        }
                    }
                }
            };
            let body = serde_json::to_vec(&payload)?;
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "application/json"),
                    ("Cache-Control", "no-store"),
                ],
                &body,
            )
            .await?;
        }
        ("GET", "/favicon.svg") | ("GET", "/favicon.ico") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "image/svg+xml"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "public, max-age=86400"),
                ],
                FAVICON_SVG.as_bytes(),
            )
            .await?;
        }
        ("GET", "/assets/fonts/Geist-latin.woff2") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "font/woff2"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "public, max-age=31536000, immutable"),
                ],
                GEIST_LATIN_WOFF2,
            )
            .await?;
        }
        ("GET", "/assets/fonts/GeistMono-latin.woff2") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "font/woff2"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "public, max-age=31536000, immutable"),
                ],
                GEIST_MONO_LATIN_WOFF2,
            )
            .await?;
        }
        ("GET", "/assets/fonts/GeistPixel-latin.woff2") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "font/woff2"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "public, max-age=31536000, immutable"),
                ],
                GEIST_PIXEL_LATIN_WOFF2,
            )
            .await?;
        }
        ("GET", "/assets/theme.js") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "application/javascript; charset=utf-8"),
                    ("Content-Security-Policy", CSP_HEADER),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "no-store"),
                ],
                THEME_JS.as_bytes(),
            )
            .await?;
        }
        ("GET", "/assets/grid.js") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "application/javascript; charset=utf-8"),
                    ("Content-Security-Policy", CSP_HEADER),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "no-store"),
                ],
                GRID_JS.as_bytes(),
            )
            .await?;
        }
        ("GET", "/assets/login.js") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "application/javascript; charset=utf-8"),
                    ("Content-Security-Policy", CSP_HEADER),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "no-store"),
                ],
                LOGIN_JS.as_bytes(),
            )
            .await?;
        }
        ("GET", "/assets/pairing.js") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "application/javascript; charset=utf-8"),
                    ("Content-Security-Policy", CSP_HEADER),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "no-store"),
                ],
                PAIRING_JS.as_bytes(),
            )
            .await?;
        }
        ("GET", "/assets/status.js") => {
            write_http_response(
                &mut socket,
                "200 OK",
                &[
                    ("Content-Type", "application/javascript; charset=utf-8"),
                    ("Content-Security-Policy", CSP_HEADER),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Cache-Control", "no-store"),
                ],
                STATUS_JS.as_bytes(),
            )
            .await?;
        }
        ("POST", "/login/browser/cancel") => {
            cancel_browser_pairing(&state).await;
            write_redirect(&mut socket, "/login").await?;
        }
        ("POST", "/logout") => {
            let vault_path = {
                let mut cfg = config.write().await;
                cfg.username = None;
                cfg.vault_path.clone()
            };
            let _ = clear_daemon_session(&vault_path);
            vault.write().await.clear_all();
            {
                let mut st = state.write().await;
                if let Some(mut tok) = st.auth_token.take() {
                    tok.zeroize();
                }
                st.authenticated_user = None;
                st.authenticated_user_id = None;
                st.primary_domain = None;
                st.account_theme = None;
                st.last_theme_refresh_at = None;
                st.kt_verified = false;
                st.kt_tree_size = None;
                st.last_sync_version = 0;
                st.explicitly_locked = true;
                st.synced_email_ids.clear();
                st.preview_only_ids.clear();
                st.clear_soma_sync_state();
                st.wrapped_dek = None;
                st.pending_pairing = None;
                st.rate_limited_until = None;
                st.rotate_tor_isolation_token();
                st.last_sync_status = "Signed out".to_string();
                st.last_sync_error = None;
                st.last_permanent_outbound_error = None;
            }
            write_redirect(&mut socket, "/login").await?;
        }
        ("POST", "/sync/now") | ("POST", "/sync") => {
            match sync_daemon_once(&vault, &config, &state).await {
                Ok(_) => write_redirect(&mut socket, "/?synced=1").await?,
                Err(e) if e.contains("rate limit") => {
                    write_redirect(&mut socket, "/?cooldown=1").await?
                }
                Err(e) => {
                    write_redirect(&mut socket, &format!("/?error={}", url_encode(&e))).await?
                }
            }
        }
        ("POST", "/updates/check") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Vault is locked; local UI authentication required.\n",
                )
                .await?;
                return Ok(());
            }
            match crate::update::check_for_updates(&config, &state).await {
                Ok(_) => write_redirect(&mut socket, "/?update_checked=1").await?,
                Err(e) => {
                    write_redirect(&mut socket, &format!("/?error={}", url_encode(&e))).await?
                }
            }
        }
        ("POST", "/updates/settings") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Vault is locked; local UI authentication required.\n",
                )
                .await?;
                return Ok(());
            }
            let form = parse_form_urlencoded(&String::from_utf8_lossy(req.body));
            let enabled = form
                .get("check_updates")
                .map(|v| v == "true" || v == "1" || v == "on")
                .unwrap_or(false);
            let vault_dir = {
                let mut c = config.write().await;
                c.check_updates = enabled;
                c.check_updates_explicit = true;
                c.vault_path.clone()
            };
            let _ = crate::keychain::save_daemon_update_settings(
                &vault_dir,
                &crate::keychain::DaemonUpdateSettings {
                    check_updates: enabled,
                },
            );
            write_redirect(&mut socket, "/?update_settings=1").await?;
        }
        ("GET", "/dav") => {
            let html =
                render_dav_status_with_auth(&vault, &config, &state, &query, ui_authorized).await;
            let csrf_cookie = if ui_authorized {
                Some(expected_csrf.as_str())
            } else {
                None
            };
            write_html_response(&mut socket, "200 OK", &html, csrf_cookie).await?;
        }
        ("POST", "/dav/mount") => {
            let (is_unlocked, bridge_pw) = {
                let v = vault.read().await;
                (
                    v.is_unlocked(),
                    Zeroizing::new(v.bridge_password().to_string()),
                )
            };
            if !is_unlocked {
                let msg = "Unlock or sign in to elektrined first before mounting Drive.";
                write_redirect(&mut socket, &format!("/dav?error={}", url_encode(msg))).await?;
            } else {
                let port = config.read().await.webdav_bind.port();
                let cap_token = derive_webdav_capability_token(&bridge_pw);
                let mount_res = tokio::task::spawn_blocking(move || {
                    mount_windows_webdav_drive(port, &cap_token)
                })
                .await
                .map_err(|e| format!("Mount task failed: {e}"))
                .and_then(|r| r);
                match mount_res {
                    Ok(msg) => {
                        write_redirect(&mut socket, &format!("/dav?mounted={}", url_encode(&msg)))
                            .await?;
                    }
                    Err(err) => {
                        write_redirect(&mut socket, &format!("/dav?error={}", url_encode(&err)))
                            .await?;
                    }
                }
            }
        }
        ("POST", "/dav/unmount") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Vault is locked; local UI authentication required.\n",
                )
                .await?;
                return Ok(());
            }
            let bridge_pw = Zeroizing::new(vault.read().await.bridge_password().to_string());
            let port = config.read().await.webdav_bind.port();
            let cap_token = derive_webdav_capability_token(&bridge_pw);
            let unmount_res =
                tokio::task::spawn_blocking(move || unmount_windows_webdav_drive(port, &cap_token))
                    .await
                    .map_err(|e| format!("Unmount task failed: {e}"))
                    .and_then(|r| r);
            match unmount_res {
                Ok(msg) => {
                    write_redirect(&mut socket, &format!("/dav?mounted={}", url_encode(&msg)))
                        .await?;
                }
                Err(err) => {
                    write_redirect(&mut socket, &format!("/dav?error={}", url_encode(&err)))
                        .await?;
                }
            }
        }
        ("GET", "/tor") => {
            let html = render_tor_status(&config, &state, ui_authorized).await;
            let csrf_cookie = if ui_authorized {
                Some(expected_csrf.as_str())
            } else {
                None
            };
            write_html_response(&mut socket, "200 OK", &html, csrf_cookie).await?;
        }
        ("POST", "/tor/settings") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Vault is locked; local UI authentication required.\n",
                )
                .await?;
                return Ok(());
            }
            let form = parse_form_urlencoded(&String::from_utf8_lossy(req.body));
            let proxy_str = form.get("tor_proxy").cloned().unwrap_or_default();
            let enabled = form
                .get("tor_enabled")
                .map(|v| v == "true")
                .unwrap_or(false);

            let Ok(parsed_addr) = proxy_str.trim().parse::<std::net::SocketAddr>() else {
                write_http_response(
                    &mut socket,
                    "400 Bad Request",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Invalid tor_proxy SocketAddr.\n",
                )
                .await?;
                return Ok(());
            };
            if !is_loopback_ip(parsed_addr.ip()) {
                write_http_response(
                    &mut socket,
                    "400 Bad Request",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"tor_proxy must use a loopback IP address (127.0.0.1 or ::1).\n",
                )
                .await?;
                return Ok(());
            }

            {
                let mut c = config.write().await;
                c.tor_proxy = parsed_addr;
                c.tor_enabled = enabled;
                let _ = crate::keychain::save_daemon_network_settings(
                    &c.vault_path,
                    &crate::keychain::DaemonNetworkSettings {
                        tor_enabled: c.tor_enabled,
                        tor_proxy: c.tor_proxy,
                    },
                );
            }
            state.write().await.rotate_tor_isolation_token();
            write_redirect(&mut socket, "/tor").await?;
        }
        ("GET", "/kt") => {
            let html = render_kt_page(&config, &state, &query, ui_authorized).await;
            let csrf_cookie = if ui_authorized {
                Some(expected_csrf.as_str())
            } else {
                None
            };
            write_html_response(&mut socket, "200 OK", &html, csrf_cookie).await?;
        }
        ("POST", "/kt/settings") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Vault is locked; local UI authentication required.\n",
                )
                .await?;
                return Ok(());
            }
            let form = parse_form_urlencoded(&String::from_utf8_lossy(req.body));
            let pk_raw = form
                .get("kt_public_key")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let orig_raw = form
                .get("kt_origin")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| crate::config::DEFAULT_KT_ORIGIN.to_string());

            if pk_raw.is_empty() {
                {
                    let mut c = config.write().await;
                    c.trusted_kt_pubkey_b64 = None;
                    c.trusted_kt_origin = orig_raw.clone();
                    let _ = crate::keychain::save_daemon_kt_settings(
                        &c.vault_path,
                        &crate::keychain::DaemonKtSettings {
                            kt_public_key: None,
                            kt_origin: Some(orig_raw),
                        },
                    );
                }
                {
                    let mut st = state.write().await;
                    st.kt_verified = false;
                    st.kt_tree_size = None;
                    st.kt_root_hash = None;
                }
                write_redirect(&mut socket, "/kt?cleared=1").await?;
            } else {
                match crate::crypto::release_verify::parse_ed25519_release_pubkey(&pk_raw) {
                    Err(e) => {
                        write_redirect(
                            &mut socket,
                            &format!("/kt?error={}", url_encode(&e.to_string())),
                        )
                        .await?;
                    }
                    Ok(pk32) => {
                        let normalized_pk = crate::crypto::b64::BASE64_STANDARD.encode(pk32);
                        let (server_url, tor_enabled, tor_proxy, witnesses, quorum, iso_tok) = {
                            let c = config.read().await;
                            let st = state.read().await;
                            let (_, _, eff_witnesses, eff_quorum) =
                                c.effective_kt_settings_for_url(&c.server_url);
                            (
                                c.server_url.clone(),
                                c.tor_enabled
                                    || crate::config::url_uses_privacy_host(&c.server_url),
                                c.tor_proxy,
                                eff_witnesses,
                                eff_quorum,
                                st.tor_isolation_token.clone(),
                            )
                        };
                        let verify_res = crate::client::ElektrineApiClient::new_with_tor_isolated(
                            &server_url,
                            tor_enabled,
                            tor_proxy,
                            Some(&iso_tok),
                        )
                        .and_then(|cl| cl.with_kt_witness_configs(&witnesses, quorum));

                        let cp_res = match verify_res {
                            Ok(cl) => {
                                cl.fetch_and_verify_kt_checkpoint(&orig_raw, &normalized_pk)
                                    .await
                            }
                            Err(e) => Err(e),
                        };

                        match cp_res {
                            Ok(cp) => {
                                {
                                    let mut c = config.write().await;
                                    c.trusted_kt_pubkey_b64 = Some(normalized_pk.clone());
                                    c.trusted_kt_origin = orig_raw.clone();
                                    let _ = crate::keychain::save_daemon_kt_settings(
                                        &c.vault_path,
                                        &crate::keychain::DaemonKtSettings {
                                            kt_public_key: Some(normalized_pk),
                                            kt_origin: Some(orig_raw),
                                        },
                                    );
                                }
                                {
                                    let mut st = state.write().await;
                                    st.kt_verified = true;
                                    st.kt_tree_size = Some(cp.tree_size);
                                    st.kt_root_hash = Some(cp.root_hash);
                                }
                                vault.read().await.notify_sync();
                                write_redirect(&mut socket, "/kt?saved=1").await?;
                            }
                            Err(e) => {
                                write_redirect(
                                    &mut socket,
                                    &format!("/kt?error={}", url_encode(&e)),
                                )
                                .await?;
                            }
                        }
                    }
                }
            }
        }
        ("POST", "/kt/pin-server") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Vault is locked; local UI authentication required.\n",
                )
                .await?;
                return Ok(());
            }
            let (server_url, tor_enabled, tor_proxy, witnesses, quorum, iso_tok) = {
                let c = config.read().await;
                let st = state.read().await;
                let (_, _, eff_witnesses, eff_quorum) =
                    c.effective_kt_settings_for_url(&c.server_url);
                (
                    c.server_url.clone(),
                    c.tor_enabled || crate::config::url_uses_privacy_host(&c.server_url),
                    c.tor_proxy,
                    eff_witnesses,
                    eff_quorum,
                    st.tor_isolation_token.clone(),
                )
            };
            let client_res = crate::client::ElektrineApiClient::new_with_tor_isolated(
                &server_url,
                tor_enabled,
                tor_proxy,
                Some(&iso_tok),
            )
            .and_then(|cl| cl.with_kt_witness_configs(&witnesses, quorum));

            let pin_res = match client_res {
                Ok(cl) => cl.fetch_and_pin_kt_head(None).await,
                Err(e) => Err(e),
            };

            match pin_res {
                Ok((pubkey_b64, origin, cp)) => {
                    {
                        let mut c = config.write().await;
                        c.trusted_kt_pubkey_b64 = Some(pubkey_b64.clone());
                        c.trusted_kt_origin = origin.clone();
                        let _ = crate::keychain::save_daemon_kt_settings(
                            &c.vault_path,
                            &crate::keychain::DaemonKtSettings {
                                kt_public_key: Some(pubkey_b64),
                                kt_origin: Some(origin),
                            },
                        );
                    }
                    {
                        let mut st = state.write().await;
                        st.kt_verified = true;
                        st.kt_tree_size = Some(cp.tree_size);
                        st.kt_root_hash = Some(cp.root_hash);
                    }
                    vault.read().await.notify_sync();
                    write_redirect(&mut socket, "/kt?pinned=1").await?;
                }
                Err(e) => {
                    write_redirect(&mut socket, &format!("/kt?error={}", url_encode(&e))).await?;
                }
            }
        }
        ("GET", "/vault") => {
            let html = render_vault_page(&vault, &config, &state, &query, ui_authorized).await;
            let csrf_cookie = if ui_authorized {
                Some(expected_csrf.as_str())
            } else {
                None
            };
            write_html_response(&mut socket, "200 OK", &html, csrf_cookie).await?;
        }
        ("POST", "/vault/lock") => {
            {
                let mut v = vault.write().await;
                v.lock();
            }
            {
                let mut st = state.write().await;
                if let Some(mut tok) = st.auth_token.take() {
                    tok.zeroize();
                }
                st.rotate_tor_isolation_token();
                st.explicitly_locked = true;
                st.last_sync_status = "Locked".to_string();
            }
            write_redirect(&mut socket, "/vault").await?;
        }
        ("POST", "/vault/unlock-keychain") => {
            if !ui_authorized {
                write_http_response(
                    &mut socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Vault is locked; local UI authentication required.\n",
                )
                .await?;
                return Ok(());
            }
            if try_restore_saved_session(&config, &vault, &state).await {
                consume_bridge_ui_setup_token(&config).await;
                let _ = sync_daemon_once(&vault, &config, &state).await;
                write_redirect(&mut socket, "/").await?;
            } else {
                write_redirect(&mut socket, "/vault?error=keychain").await?;
            }
        }
        ("POST", "/vault/unlock") | ("POST", "/unlock") => {
            handle_unlock_post(
                &mut socket,
                route_path,
                req.headers,
                req.body,
                &vault,
                &config,
                &state,
            )
            .await?;
        }
        _ => {
            let not_found = render_layout(
                "Page Not Found",
                "",
                "<div class=\"page-head\"><h1>Page Not Found</h1></div><div class=\"section\"><p style=\"margin:0;\"><a href=\"/\">Return to Status</a></p></div>",
            );
            write_html_response(&mut socket, "404 Not Found", &not_found, None).await?;
        }
    }

    Ok(())
}
