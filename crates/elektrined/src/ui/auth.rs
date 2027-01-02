use super::*;

pub(super) async fn handle_login_post(
    socket: &mut TcpStream,
    headers: &HashMap<String, String>,
    body: &[u8],
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
) -> Result<(), String> {
    let is_json = has_json_content_type(headers);
    let body_str = Zeroizing::new(String::from_utf8_lossy(body).into_owned());

    let (
        username,
        password,
        two_factor_opt,
        server_url_opt,
        kt_pub_opt,
        kt_orig_opt,
        wdek_opt,
        remember,
        allow_legacy_srp_upgrade,
    ) = if is_json {
        let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(body) else {
            return write_http_response(
                socket,
                "400 Bad Request",
                &[("Content-Type", "application/json")],
                b"{\"ok\":false,\"error\":\"invalid JSON login payload\"}",
            )
            .await;
        };
        let u = json_val["username"]
            .as_str()
            .unwrap_or("")
            .trim()
            .to_string();
        let p = Zeroizing::new(
            json_val["password"]
                .as_str()
                .or_else(|| json_val["passphrase"].as_str())
                .unwrap_or("")
                .to_string(),
        );
        let tfa = json_val["two_factor_code"]
            .as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let srv = json_val["server_url"]
            .as_str()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let kt_pub = json_val["kt_public_key"]
            .as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let kt_orig = json_val["kt_origin"]
            .as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let wdek = json_val.get("wrapped_dek").and_then(|v| {
            serde_json::from_value::<WrappedDek>(v.clone())
                .ok()
                .or_else(|| v.as_str().and_then(|s| serde_json::from_str(s).ok()))
        });
        let rem = json_val
            .get("remember")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let legacy_opt_in = json_val
            .get("allow_legacy_srp_upgrade")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        (u, p, tfa, srv, kt_pub, kt_orig, wdek, rem, legacy_opt_in)
    } else {
        let mut form = parse_form_urlencoded(&body_str);
        let u = form
            .get("username")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let p = Zeroizing::new(
            form.remove("password")
                .or_else(|| form.remove("passphrase"))
                .unwrap_or_default(),
        );
        let tfa = form
            .get("two_factor_code")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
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
        let wdek = form
            .get("wrapped_dek")
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| serde_json::from_str::<WrappedDek>(s).ok());
        let rem = form
            .get("remember")
            .map(|v| v == "1" || v == "true" || v == "on")
            .unwrap_or(false);
        let legacy_opt_in = form
            .get("allow_legacy_srp_upgrade")
            .map(|v| v == "1" || v == "true" || v == "on")
            .unwrap_or(false);
        for v in form.values_mut() {
            v.zeroize();
        }
        (u, p, tfa, srv, kt_pub, kt_orig, wdek, rem, legacy_opt_in)
    };

    let auth_res = authenticate_remote_srp_bundle(
        config,
        vault,
        state,
        SrpLoginRequest {
            username: &username,
            password: &password,
            two_factor_code: two_factor_opt.as_deref(),
            server_url_override: server_url_opt.as_deref(),
            kt_origin_override: kt_orig_opt.as_deref(),
            kt_pubkey_override: kt_pub_opt,
            wrapped_dek_override: wdek_opt,
            persist_to_keychain: remember,
            allow_legacy_srp_upgrade,
        },
    )
    .await;
    drop(password);

    match auth_res {
        Ok(()) => {
            consume_bridge_ui_setup_token(config).await;
            let _ = sync_daemon_once(vault, config, state).await;
            write_redirect(socket, "/").await
        }
        Err(err) => {
            let status = if err.starts_with("invalid_server_url:") {
                "400 Bad Request"
            } else {
                "401 Unauthorized"
            };
            if is_json {
                let err_json = serde_json::to_vec(&serde_json::json!({
                    "ok": false,
                    "error": err
                }))
                .unwrap_or_default();
                write_http_response(
                    socket,
                    status,
                    &[("Content-Type", "application/json")],
                    &err_json,
                )
                .await
            } else {
                let mut err_query = HashMap::new();
                err_query.insert("error".to_string(), err);
                let html = render_login_page(config, state, &err_query, false).await;
                write_html_response(socket, status, &html, None).await
            }
        }
    }
}

pub(super) async fn handle_unlock_post(
    socket: &mut TcpStream,
    route_path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
) -> Result<(), String> {
    let is_json = has_json_content_type(headers);
    let body_str = Zeroizing::new(String::from_utf8_lossy(body).into_owned());

    let (username_opt, mut pass, server_url_opt, wdek_opt, kt_pub_opt) = if is_json {
        let Ok(json_val) = serde_json::from_slice::<serde_json::Value>(body) else {
            return write_http_response(
                socket,
                "400 Bad Request",
                &[("Content-Type", "application/json")],
                b"{\"ok\":false,\"error\":\"invalid JSON unlock payload\"}",
            )
            .await;
        };
        let u = json_val["username"]
            .as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let p = Zeroizing::new(
            json_val["passphrase"]
                .as_str()
                .or_else(|| json_val["password"].as_str())
                .unwrap_or("")
                .to_string(),
        );
        let srv = json_val["server_url"]
            .as_str()
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let wdek = json_val.get("wrapped_dek").and_then(|v| {
            serde_json::from_value::<WrappedDek>(v.clone())
                .ok()
                .or_else(|| v.as_str().and_then(|s| serde_json::from_str(s).ok()))
        });
        let kt_pub = json_val["kt_public_key"]
            .as_str()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        (u, p, srv, wdek, kt_pub)
    } else {
        let mut form = parse_form_urlencoded(&body_str);
        let u = form
            .get("username")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let p = Zeroizing::new(
            form.remove("passphrase")
                .or_else(|| form.remove("password"))
                .unwrap_or_default(),
        );
        let srv = form
            .get("server_url")
            .map(|s| s.trim().trim_end_matches('/').to_string())
            .filter(|s| !s.is_empty());
        let wdek = form
            .get("wrapped_dek")
            .filter(|s| !s.trim().is_empty())
            .and_then(|s| serde_json::from_str::<WrappedDek>(s).ok());
        let kt_pub = form
            .get("kt_public_key")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        for v in form.values_mut() {
            v.zeroize();
        }
        (u, p, srv, wdek, kt_pub)
    };

    let validated_server_override = if let Some(ref srv) = server_url_opt {
        let tor_enabled = config.read().await.tor_enabled;
        match validate_server_url(srv, tor_enabled) {
            Ok(parsed) => Some(parsed.as_str().trim_end_matches('/').to_string()),
            Err(err) => {
                pass.zeroize();
                if is_json {
                    let err_json = serde_json::to_vec(&serde_json::json!({
                        "ok": false,
                        "error": err
                    }))
                    .unwrap_or_default();
                    return write_http_response(
                        socket,
                        "400 Bad Request",
                        &[("Content-Type", "application/json")],
                        &err_json,
                    )
                    .await;
                }
                let mut err_query = HashMap::new();
                err_query.insert("error".to_string(), "1".to_string());
                let html = render_vault_page(vault, config, state, &err_query, false).await;
                return write_html_response(socket, "400 Bad Request", &html, None).await;
            }
        }
    } else {
        None
    };

    let (existing_auth_user, has_remote_session) = {
        let st = state.read().await;
        (
            st.authenticated_user.clone(),
            st.auth_token.is_some() || st.wrapped_dek.is_some(),
        )
    };
    let cfg_user = config.read().await.username.clone();
    let stored_is_placeholder = existing_auth_user
        .as_deref()
        .or(cfg_user.as_deref())
        .is_some_and(crate::sync::is_placeholder_monarch_username);

    let resolved_user = if username_opt.is_some() {
        username_opt
    } else {
        existing_auth_user
            .filter(|u| !crate::sync::is_placeholder_monarch_username(u))
            .or_else(|| cfg_user.filter(|u| !crate::sync::is_placeholder_monarch_username(u)))
    };

    if resolved_user.is_none() && (stored_is_placeholder || has_remote_session) {
        pass.zeroize();
        if is_json {
            return write_http_response(
                socket,
                "400 Bad Request",
                &[("Content-Type", "application/json")],
                b"{\"ok\":false,\"error\":\"username_required_for_unlock\"}",
            )
            .await;
        }
        let mut err_query = HashMap::new();
        err_query.insert("error".to_string(), "1".to_string());
        let html = render_vault_page(vault, config, state, &err_query, false).await;
        return write_html_response(socket, "400 Bad Request", &html, None).await;
    }

    if let Some(username) = resolved_user {
        let vault_path = config.read().await.vault_path.clone();
        let refresh_saved = has_saved_session(&vault_path);
        let res = authenticate_remote_srp_bundle(
            config,
            vault,
            state,
            SrpLoginRequest {
                username: &username,
                password: &pass,
                server_url_override: validated_server_override.as_deref(),
                kt_pubkey_override: kt_pub_opt,
                wrapped_dek_override: wdek_opt,
                persist_to_keychain: refresh_saved,
                ..Default::default()
            },
        )
        .await;
        pass.zeroize();

        match res {
            Ok(()) => {
                consume_bridge_ui_setup_token(config).await;
                let _ = sync_daemon_once(vault, config, state).await;
                return write_redirect(socket, "/").await;
            }
            Err(err) => {
                if is_json {
                    let err_json = serde_json::to_vec(&serde_json::json!({
                        "ok": false,
                        "error": err
                    }))
                    .unwrap_or_default();
                    return write_http_response(
                        socket,
                        "401 Unauthorized",
                        &[("Content-Type", "application/json")],
                        &err_json,
                    )
                    .await;
                }
                let mut err_query = HashMap::new();
                err_query.insert("error".to_string(), "1".to_string());
                let html = render_vault_page(vault, config, state, &err_query, false).await;
                return write_html_response(socket, "401 Unauthorized", &html, None).await;
            }
        }
    }

    let unlock_res = {
        let mut v = vault.write().await;
        v.initialize_or_unlock(&pass)
    };
    pass.zeroize();

    match unlock_res {
        Ok(()) => {
            consume_bridge_ui_setup_token(config).await;
            if let Some(srv) = validated_server_override {
                config.write().await.server_url = srv;
            }
            let has_token = {
                let mut st = state.write().await;
                st.explicitly_locked = false;
                if st.auth_token.is_none() {
                    st.last_sync_status = "Local vault unlocked".to_string();
                }
                st.auth_token.is_some()
            };
            if has_token {
                vault.read().await.notify_sync();
            }
            let target = if route_path == "/unlock" {
                "/"
            } else {
                "/vault"
            };
            write_redirect(socket, target).await
        }
        Err(err) => {
            if is_json {
                let err_json = serde_json::to_vec(&serde_json::json!({
                    "ok": false,
                    "error": err
                }))
                .unwrap_or_default();
                write_http_response(
                    socket,
                    "401 Unauthorized",
                    &[("Content-Type", "application/json")],
                    &err_json,
                )
                .await
            } else {
                let mut err_query = HashMap::new();
                err_query.insert("error".to_string(), "1".to_string());
                let html = render_vault_page(vault, config, state, &err_query, false).await;
                write_html_response(socket, "401 Unauthorized", &html, None).await
            }
        }
    }
}

pub(super) fn has_json_content_type(headers: &HashMap<String, String>) -> bool {
    let Some(ct) = headers.get("content-type") else {
        return false;
    };
    let media_type = ct.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

fn origin_authority_matches_listener(
    raw_url: &str,
    expected_port: u16,
    wireguard_bind_ip: Option<std::net::IpAddr>,
) -> bool {
    let trimmed = raw_url.trim();
    if trimmed.eq_ignore_ascii_case("null") {
        return false;
    }
    let Some(after_scheme) = trimmed.strip_prefix("http://") else {
        return false;
    };
    let host_authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let mut fake_headers = HashMap::new();
    fake_headers.insert("host".to_string(), host_authority.to_string());
    crate::bridge_lease::is_allowed_host_for_listener(&fake_headers, expected_port, wireguard_bind_ip)
}

pub(super) fn is_same_origin_post(
    headers: &HashMap<String, String>,
    expected_port: u16,
    wireguard_bind_ip: Option<std::net::IpAddr>,
) -> bool {
    if let Some(sfs) = headers.get("sec-fetch-site") {
        let lower = sfs.trim().to_ascii_lowercase();
        if lower != "same-origin" && lower != "none" {
            return false;
        }
    }

    if let Some(origin) = headers.get("origin") {
        return origin_authority_matches_listener(origin, expected_port, wireguard_bind_ip);
    }

    if let Some(referer) = headers.get("referer") {
        return origin_authority_matches_listener(referer, expected_port, wireguard_bind_ip);
    }

    // Mutating POST requests without Origin or Referer are rejected for browser sessions;
    // only explicit non-browser local clients carrying the custom X-UI-Token or
    // X-UI-Challenge-Proof header are allowed.
    headers.contains_key("x-ui-token") || headers.contains_key("x-ui-challenge-proof")
}

pub(super) fn extract_csrf_cookie(headers: &HashMap<String, String>) -> Option<String> {
    let raw_cookies = headers.get("cookie")?;
    for part in raw_cookies.split(';') {
        if let Some((name, val)) = part.trim().split_once('=')
            && name.trim() == "elektrined_csrf"
        {
            return Some(val.trim().to_string());
        }
    }
    None
}

pub(super) fn verify_csrf_token(
    headers: &HashMap<String, String>,
    form: &HashMap<String, String>,
    expected_csrf: &str,
) -> bool {
    if expected_csrf.is_empty() {
        return false;
    }

    if let Some(hdr_tok) = headers.get("x-csrf-token") {
        return bool::from(hdr_tok.trim().as_bytes().ct_eq(expected_csrf.as_bytes()));
    }

    let Some(cookie_tok) = extract_csrf_cookie(headers) else {
        return false;
    };
    let Some(form_tok) = form.get("csrf_token") else {
        return false;
    };

    let cookie_ok = bool::from(cookie_tok.as_bytes().ct_eq(expected_csrf.as_bytes()));
    let form_ok = bool::from(form_tok.as_bytes().ct_eq(expected_csrf.as_bytes()));
    cookie_ok && form_ok
}

pub fn parse_form_urlencoded(input: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in input.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(url_decode(k), url_decode(v));
    }
    map
}

pub(super) fn url_decode(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len());
    let raw = s.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'+' {
            bytes.push(b' ');
            i += 1;
        } else if raw[i] == b'%' && i + 2 < raw.len() {
            if let (Some(h), Some(l)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2])) {
                bytes.push((h << 4) | l);
                i += 3;
                continue;
            }
            bytes.push(raw[i]);
            i += 1;
        } else {
            bytes.push(raw[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&bytes).to_string()
}

pub(super) fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

pub(super) async fn write_html_response(
    stream: &mut TcpStream,
    status: &str,
    html: &str,
    csrf_cookie: Option<&str>,
) -> Result<(), String> {
    let cookie_val =
        csrf_cookie.map(|tok| format!("elektrined_csrf={tok}; Path=/; HttpOnly; SameSite=Strict"));
    let mut headers = vec![
        ("Content-Type", "text/html; charset=utf-8"),
        ("Content-Security-Policy", CSP_HEADER),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Cache-Control", "no-store"),
    ];
    if let Some(ref c) = cookie_val {
        headers.push(("Set-Cookie", c.as_str()));
    }
    write_http_response(stream, status, &headers, html.as_bytes()).await
}

pub(super) async fn write_redirect(stream: &mut TcpStream, location: &str) -> Result<(), String> {
    write_http_response(
        stream,
        "303 See Other",
        &[("Location", location), ("Cache-Control", "no-store")],
        b"",
    )
    .await
}

pub(super) fn is_loopback_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => v4.is_loopback(),
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

pub fn ensure_ui_auth_token_file(vault_path: &std::path::Path) -> std::io::Result<String> {
    static TOKEN_INIT_LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
    let _guard = TOKEN_INIT_LOCK
        .get_or_init(|| std::sync::Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    crate::keychain::ensure_secure_dir(vault_path).map_err(std::io::Error::other)?;

    let token_path = vault_path.join("ui_auth.token");
    match crate::keychain::read_owner_file(&token_path) {
        Ok(raw_bytes) => {
            let existing = Zeroizing::new(String::from_utf8_lossy(&raw_bytes).into_owned());
            let trimmed = existing.trim().to_string();
            if trimmed.len() >= 32 {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600))?;
                }
                return Ok(trimmed);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let mut rand_bytes = [0u8; 32];
    crate::crypto::b64::fill_csprng(&mut rand_bytes);
    let token = data_encoding::HEXLOWER.encode(&rand_bytes);
    rand_bytes.zeroize();

    let payload = Zeroizing::new(format!("{token}\n"));
    crate::keychain::write_owner_only_file(&token_path, payload.as_bytes())
        .map_err(std::io::Error::other)?;

    Ok(token)
}

pub fn load_existing_ui_auth_token(vault_path: &std::path::Path) -> Option<String> {
    let token_path = vault_path.join("ui_auth.token");
    let raw_bytes = crate::keychain::read_owner_file(&token_path).ok()?;
    let raw = Zeroizing::new(String::from_utf8(raw_bytes).ok()?);
    let trimmed = raw.trim().to_string();
    if trimmed.len() >= 32 {
        Some(trimmed)
    } else {
        None
    }
}

pub fn is_valid_hex_token(s: &str) -> bool {
    (32..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn compute_ui_server_proof(
    ui_token: &str,
    client_nonce: &str,
    server_nonce: &str,
) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, ui_token.trim().as_bytes());
    let msg = format!("elektrined-server-auth:v1|{client_nonce}|{server_nonce}");
    let tag = ring::hmac::sign(&key, msg.as_bytes());
    data_encoding::HEXLOWER.encode(tag.as_ref())
}

pub(super) fn verify_ui_server_proof(
    ui_token: &str,
    client_nonce: &str,
    server_nonce: &str,
    proof_hex: &str,
) -> bool {
    let Ok(proof_bytes) = data_encoding::HEXLOWER_PERMISSIVE.decode(proof_hex.trim().as_bytes())
    else {
        return false;
    };
    if proof_bytes.len() != 32 {
        return false;
    }
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, ui_token.trim().as_bytes());
    let msg = format!("elektrined-server-auth:v1|{client_nonce}|{server_nonce}");
    ring::hmac::verify(&key, msg.as_bytes(), &proof_bytes).is_ok()
}

pub(super) fn compute_ui_client_proof(
    ui_token: &str,
    method: &str,
    route_path: &str,
    server_nonce: &str,
) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, ui_token.trim().as_bytes());
    let msg = format!("elektrined-client-auth:v1|{method}|{route_path}|{server_nonce}");
    let tag = ring::hmac::sign(&key, msg.as_bytes());
    data_encoding::HEXLOWER.encode(tag.as_ref())
}

pub(super) async fn verify_ui_challenge_proof(
    headers: &HashMap<String, String>,
    method: &str,
    route_path: &str,
    vault_path: &std::path::Path,
    state: &SharedDaemonState,
) -> bool {
    let Some(hdr) = headers.get("x-ui-challenge-proof") else {
        return false;
    };
    let Some((server_nonce_raw, proof_hex_raw)) = hdr.trim().split_once(':') else {
        return false;
    };
    let server_nonce = server_nonce_raw.trim();
    let proof_hex = proof_hex_raw.trim();
    if !is_valid_hex_token(server_nonce) {
        return false;
    }
    let Ok(proof_bytes) = data_encoding::HEXLOWER_PERMISSIVE.decode(proof_hex.as_bytes()) else {
        return false;
    };
    if proof_bytes.len() != 32 {
        return false;
    }
    let Some(ui_tok) = load_existing_ui_auth_token(vault_path).map(Zeroizing::new) else {
        return false;
    };
    if !state.write().await.consume_ui_auth_challenge(server_nonce) {
        return false;
    }
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, ui_tok.trim().as_bytes());
    let msg = format!("elektrined-client-auth:v1|{method}|{route_path}|{server_nonce}");
    ring::hmac::verify(&key, msg.as_bytes(), &proof_bytes).is_ok()
}

/// Performs mutual HMAC-SHA256 challenge-response authentication against a local
/// loopback `elektrined` UI listener without ever transmitting `ui_auth.token`.
///
/// Returns `Some("<server_nonce>:<client_proof_hex>")` only after the peer
/// cryptographically proves possession of `ui_token`.
pub async fn request_mutual_ui_challenge_proof(
    client: &reqwest::Client,
    ui_bind: std::net::SocketAddr,
    ui_token: &str,
    method: &str,
    route_path: &str,
) -> Option<String> {
    if !ui_bind.ip().is_loopback() || ui_token.trim().is_empty() {
        return None;
    }
    let mut nonce_bytes = [0u8; 32];
    crate::crypto::b64::fill_csprng(&mut nonce_bytes);
    let client_nonce = data_encoding::HEXLOWER.encode(&nonce_bytes);
    nonce_bytes.zeroize();

    let chal_url = format!("http://{ui_bind}/ui-challenge?client_nonce={client_nonce}");
    let resp = client.get(&chal_url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = crate::client::read_bounded_bytes(resp, 4096).await.ok()?;
    let json = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    let server_nonce = json["server_nonce"].as_str()?.trim();
    let server_proof = json["server_proof"].as_str()?.trim();
    if !is_valid_hex_token(server_nonce) {
        return None;
    }
    if !verify_ui_server_proof(ui_token, &client_nonce, server_nonce, server_proof) {
        return None;
    }
    let client_proof = compute_ui_client_proof(ui_token, method, route_path, server_nonce);
    Some(format!("{server_nonce}:{client_proof}"))
}

pub async fn request_ui_bootstrap_nonce(
    ui_bind: std::net::SocketAddr,
    ui_token: &str,
) -> Option<String> {
    if !ui_bind.ip().is_loopback() {
        return None;
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_millis(500))
        .build()
        .ok()?;
    let proof =
        request_mutual_ui_challenge_proof(&client, ui_bind, ui_token, "POST", "/ui-nonce").await?;
    let url = format!("http://{ui_bind}/ui-nonce");
    let resp = client
        .post(&url)
        .header("X-UI-Challenge-Proof", proof)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = crate::client::read_bounded_bytes(resp, 4096).await.ok()?;
    let json = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    let nonce = json["ui_nonce"].as_str()?.trim();
    if !is_valid_hex_token(nonce) {
        return None;
    }
    Some(nonce.to_string())
}

pub async fn discover_running_webdav_port(
    vault_path: &std::path::Path,
    fallback_ui_bind: std::net::SocketAddr,
) -> Option<u16> {
    let ui_token = load_existing_ui_auth_token(vault_path).map(Zeroizing::new)?;
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_millis(500))
        .build()
        .ok()?;

    if let Some(binds) = crate::keychain::load_daemon_runtime_binds(vault_path)
        && binds.ui_bind.ip().is_loopback()
        && binds.webdav_bind.ip().is_loopback()
        && let Some(proof) = request_mutual_ui_challenge_proof(
            &client,
            binds.ui_bind,
            ui_token.as_str(),
            "GET",
            "/status.json",
        )
        .await
    {
        let url = format!("http://{}/status.json", binds.ui_bind);
        if let Ok(resp) = client
            .get(&url)
            .header("X-UI-Challenge-Proof", proof)
            .send()
            .await
            && resp.status().is_success()
            && let Ok(bytes) = crate::client::read_bounded_bytes(resp, 64 * 1024).await
            && let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && json["daemon"].as_str() == Some("elektrined")
            && json["authenticated"].as_bool() == Some(true)
            && let Some(dav_str) = json["webdav_bind"].as_str()
            && let Ok(dav_sock) = dav_str.parse::<std::net::SocketAddr>()
            && dav_sock.ip().is_loopback()
            && dav_sock == binds.webdav_bind
        {
            return Some(dav_sock.port());
        }
    }

    if !fallback_ui_bind.ip().is_loopback() {
        return None;
    }
    let proof = request_mutual_ui_challenge_proof(
        &client,
        fallback_ui_bind,
        ui_token.as_str(),
        "GET",
        "/status.json",
    )
    .await?;
    let url = format!("http://{fallback_ui_bind}/status.json");
    let resp = client
        .get(&url)
        .header("X-UI-Challenge-Proof", proof)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = crate::client::read_bounded_bytes(resp, 64 * 1024)
        .await
        .ok()?;
    let json = serde_json::from_slice::<serde_json::Value>(&bytes).ok()?;
    if json["daemon"].as_str() != Some("elektrined")
        || json["authenticated"].as_bool() != Some(true)
    {
        return None;
    }
    let dav_sock = json["webdav_bind"]
        .as_str()?
        .parse::<std::net::SocketAddr>()
        .ok()?;
    if !dav_sock.ip().is_loopback() {
        return None;
    }
    Some(dav_sock.port())
}

pub(super) fn ct_str_eq(a: &str, b: &str) -> bool {
    !b.is_empty() && a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

pub(super) fn extract_named_cookie(
    headers: &HashMap<String, String>,
    cookie_name: &str,
) -> Option<String> {
    let raw_cookies = headers.get("cookie")?;
    for part in raw_cookies.split(';') {
        if let Some((name, val)) = part.trim().split_once('=')
            && name.trim() == cookie_name
        {
            return Some(val.trim().to_string());
        }
    }
    None
}

pub(super) fn matches_ui_secret(
    cand: &str,
    _bridge_password: &str,
    vault_path: &std::path::Path,
    wireguard_setup_token: Option<&str>,
) -> bool {
    let trimmed = cand.trim();
    if trimmed.is_empty() {
        return false;
    }
    let ui_file_tok = load_existing_ui_auth_token(vault_path);
    ui_file_tok
        .as_deref()
        .is_some_and(|tok| ct_str_eq(trimmed, tok))
        || wireguard_setup_token.is_some_and(|tok| ct_str_eq(trimmed, tok.trim()))
}

pub(super) fn has_valid_ui_header_token(
    headers: &HashMap<String, String>,
    _bridge_password: &str,
    vault_path: &std::path::Path,
    wireguard_setup_token: Option<&str>,
) -> bool {
    let ui_file_tok = load_existing_ui_auth_token(vault_path);
    let matches_secret = |cand: &str| -> bool {
        let trimmed = cand.trim();
        if trimmed.is_empty() {
            return false;
        }
        ui_file_tok
            .as_deref()
            .is_some_and(|tok| ct_str_eq(trimmed, tok))
            || wireguard_setup_token.is_some_and(|tok| ct_str_eq(trimmed, tok.trim()))
    };

    if let Some(hdr_tok) = headers
        .get("x-ui-token")
        .or_else(|| headers.get("x-elektrined-token"))
        && matches_secret(hdr_tok)
    {
        return true;
    }
    false
}

pub(super) fn has_valid_ui_credentials(
    headers: &HashMap<String, String>,
    _bridge_password: &str,
    vault_path: &std::path::Path,
    wireguard_setup_token: Option<&str>,
) -> bool {
    let ui_file_tok = load_existing_ui_auth_token(vault_path);
    let matches_secret = |cand: &str| -> bool {
        let trimmed = cand.trim();
        if trimmed.is_empty() {
            return false;
        }
        ui_file_tok
            .as_deref()
            .is_some_and(|tok| ct_str_eq(trimmed, tok))
            || wireguard_setup_token.is_some_and(|tok| ct_str_eq(trimmed, tok.trim()))
    };

    if let Some(hdr_tok) = headers.get("x-ui-token")
        && matches_secret(hdr_tok)
    {
        return true;
    }

    if let Some(cookie_tok) = extract_named_cookie(headers, "elektrined_ui_auth")
        && matches_secret(&cookie_tok)
    {
        return true;
    }

    if let Some(auth_hdr) = headers.get("authorization") {
        let trimmed = auth_hdr.trim();
        if let Some(bearer) = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
            && matches_secret(bearer)
        {
            return true;
        }
        if let Some(basic_b64) = trimmed
            .strip_prefix("Basic ")
            .or_else(|| trimmed.strip_prefix("basic "))
            && let Ok(decoded_bytes) = crate::crypto::b64::BASE64_STANDARD
                .decode(basic_b64.trim().as_bytes())
                .map(Zeroizing::new)
        {
            let decoded = Zeroizing::new(String::from_utf8_lossy(&decoded_bytes).into_owned());
            let ok = if let Some((_, pw)) = decoded.split_once(':') {
                matches_secret(pw)
            } else {
                false
            };
            if ok {
                return true;
            }
        }
    }

    false
}

/// Invalidates and zeroizes the single-use WireGuard bridge setup token once
/// initial onboarding (remote SRP login, browser/passkey pairing, or vault unlock) succeeds.
pub(super) async fn consume_bridge_ui_setup_token(config: &SharedConfig) {
    let mut cfg_guard = config.write().await;
    if let Some(mut tok) = cfg_guard.bridge_ui_setup_token.take() {
        tok.zeroize();
    }
}

#[cfg(test)]
mod bridge_setup_token_tests {
    use super::*;

    #[tokio::test]
    async fn consume_bridge_ui_setup_token_invalidates_and_zeroizes_after_onboarding() {
        let cfg = crate::config::Config {
            bridge_ui_setup_token: Some(Zeroizing::new("0123456789abcdef0123456789abcdef".into())),
            ..crate::config::Config::default()
        };
        let shared = std::sync::Arc::new(tokio::sync::RwLock::new(cfg));

        let temp_vault = std::env::temp_dir().join(format!(
            "elektrined-auth-setup-tok-{}",
            uuid::Uuid::new_v4()
        ));
        let before = shared.read().await.bridge_ui_setup_token.clone();
        assert!(matches_ui_secret(
            "0123456789abcdef0123456789abcdef",
            "unused",
            &temp_vault,
            before.as_deref().map(String::as_str),
        ));

        consume_bridge_ui_setup_token(&shared).await;

        let after = shared.read().await.bridge_ui_setup_token.clone();
        assert!(after.is_none());
        assert!(!matches_ui_secret(
            "0123456789abcdef0123456789abcdef",
            "unused",
            &temp_vault,
            after.as_deref().map(String::as_str),
        ));
    }
}
