use super::*;

pub async fn render_login_page(
    config: &SharedConfig,
    state: &SharedDaemonState,
    query: &HashMap<String, String>,
    ui_authorized: bool,
) -> String {
    let c = config.read().await.clone();
    let (csrf, auth_user, primary_domain, _kt_verified, _kt_tree_size, account_theme) = {
        let st = state.read().await;
        (
            if ui_authorized {
                st.csrf_token.clone()
            } else {
                String::new()
            },
            if ui_authorized {
                st.authenticated_user.clone()
            } else {
                None
            },
            if ui_authorized {
                st.primary_domain.clone()
            } else {
                None
            },
            st.kt_verified,
            st.kt_tree_size,
            if ui_authorized {
                st.account_theme.clone()
            } else {
                None
            },
        )
    };
    let esc_csrf = html_escape(&csrf);
    let monarch_meta = monarch_meta_head(
        ui_authorized
            && is_monarch_mode(
                primary_domain.as_deref(),
                auth_user.as_deref(),
                c.username.as_deref(),
            ),
    );

    let err_banner = if let Some(err) = query.get("error") {
        format!(
            "<div class=\"notice notice-err\">Sign-in failed: {}</div>",
            html_escape(err)
        )
    } else {
        String::new()
    };

    let current_status = if let Some(u) = auth_user {
        format!(
            "<div class=\"notice notice-ok\">Signed in as <strong>{}</strong>. <a href=\"/\">Overview</a></div>",
            html_escape(&u),
        )
    } else {
        String::new()
    };

    let esc_server = if ui_authorized {
        html_escape(&c.server_url)
    } else {
        html_escape("https://elektrine.com")
    };
    let prefill_user = if ui_authorized {
        c.username
            .as_deref()
            .filter(|u| !crate::sync::is_placeholder_monarch_username(u))
            .unwrap_or("")
    } else {
        ""
    };
    let esc_user = html_escape(prefill_user);
    let esc_kt_pub = if ui_authorized {
        html_escape(c.trusted_kt_pubkey_b64.as_deref().unwrap_or(""))
    } else {
        String::new()
    };
    let esc_kt_orig = if ui_authorized {
        html_escape(&c.trusted_kt_origin)
    } else {
        String::new()
    };

    let privacy_mode = if ui_authorized {
        c.tor_enabled || crate::config::url_uses_privacy_host(&c.server_url)
    } else {
        true
    };
    let cards = render_sign_in_cards(
        &esc_csrf,
        &esc_server,
        &esc_user,
        &esc_kt_pub,
        &esc_kt_orig,
        true,
        privacy_mode,
    );

    let body = format!(
        "<div class=\"page-head\">\n\
           <h1>Sign in</h1>\n\
           <p class=\"page-desc\">Connect this local bridge to your Elektrine account.</p>\n\
         </div>\n\
         {err_banner}\n\
         {current_status}\n\
         {cards}"
    );

    let extra_head = format!("{monarch_meta}<script src=\"/assets/login.js\" defer></script>\n");
    render_layout_with_theme(
        "Sign in",
        "login",
        &extra_head,
        account_theme.as_ref(),
        &body,
    )
}

pub async fn render_browser_pairing_page(
    config: &SharedConfig,
    state: &SharedDaemonState,
) -> String {
    let c = config.read().await.clone();
    let (csrf, connect_url, display_code, pk_sas, secs_left, last_err, account_theme, monarch_meta) = {
        let st = state.read().await;
        let csrf = st.csrf_token.clone();
        let account_theme = st.account_theme.clone();
        let monarch_meta = monarch_meta_head(is_monarch_mode(
            st.primary_domain.as_deref(),
            st.authenticated_user.as_deref(),
            c.username.as_deref(),
        ));
        if let Some(p) = st.pending_pairing.as_ref() {
            let rem = p
                .expires_at
                .saturating_duration_since(std::time::Instant::now())
                .as_secs();
            let sas = crate::crypto::pairing::compute_pk_sas(
                &p.material.pairing_id,
                &p.material.public_key_b64,
            );
            (
                csrf,
                p.connect_url.clone(),
                p.display_code.clone(),
                sas,
                rem,
                p.last_error.clone(),
                account_theme,
                monarch_meta,
            )
        } else {
            return render_layout_with_theme(
                "Browser sign-in",
                "login",
                monarch_meta,
                account_theme.as_ref(),
                "<div class=\"page-head\"><h1>Browser sign-in</h1></div><div class=\"section\"><p style=\"margin:0;\">No active request. <a href=\"/\">Overview</a></p></div>",
            );
        }
    };

    let privacy_mode = c.tor_enabled
        || crate::config::url_uses_privacy_host(&c.server_url)
        || crate::config::url_uses_privacy_host(&connect_url);
    let esc_csrf = html_escape(&csrf);
    let esc_url = html_escape(&connect_url);
    let esc_code = html_escape(&display_code);
    let esc_pk_sas = html_escape(&pk_sas);
    let err_html = if let Some(err) = last_err {
        if err.contains("automatically retrying") {
            format!(
                "<div class=\"notice notice-warn\">{}</div>",
                html_escape(&err)
            )
        } else {
            format!(
                "<div class=\"notice notice-err\">Connection issue: {}</div>",
                html_escape(&err)
            )
        }
    } else {
        String::new()
    };

    let (copy_block, open_btn_html) = if privacy_mode {
        let copy_input = render_copy_input("pairing_connect_url", &esc_url);
        (
            format!(
                "<div class=\"notice notice-warn\">Tor / .onion mode is active: copy the pairing URL below and open it manually inside Tor Browser so your clearnet browser IP is never linked to this session.</div>\n\
                 <div class=\"field\">\n\
                   <label for=\"pairing_connect_url\">Pairing URL (open in Tor Browser)</label>\n\
                   {copy_input}\n\
                 </div>\n"
            ),
            String::new(),
        )
    } else {
        (
            String::new(),
            format!(
                "<a class=\"btn\" href=\"{esc_url}\" target=\"_blank\" rel=\"noopener noreferrer\">Open Browser</a>\n              "
            ),
        )
    };

    let body = format!(
        "<div class=\"page-head\">\n\
           <h1>Browser sign-in</h1>\n\
           <p class=\"page-desc\">Approve this device in your signed-in browser tab.</p>\n\
         </div>\n\
         <div id=\"pairing-error-box\">{err_html}</div>\n\
         <div class=\"section section-primary\">\n\
           {copy_block}\
           <p class=\"muted\">Enter this code in the browser tab:</p>\n\
           <div class=\"pairing-code-box\">\n\
             <div class=\"pairing-code-val\">{esc_code}</div>\n\
             <div class=\"pairing-meta\">Key check: <code class=\"pairing-sas\">{esc_pk_sas}</code></div>\n\
             <div class=\"pairing-meta\">Expires in <span id=\"pairing-seconds-left\">{secs_left}</span>s</div>\n\
           </div>\n\
           <div class=\"actions\">\n\
             {open_btn_html}<a class=\"btn btn-secondary\" href=\"/login/browser?check=1\">Check</a>\n\
             <form action=\"/login/browser/cancel\" method=\"POST\" class=\"inline-form\">\n\
               <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
               <button class=\"btn btn-secondary\" type=\"submit\">Cancel</button>\n\
             </form>\n\
           </div>\n\
         </div>"
    );

    let extra_head = format!(
        "{monarch_meta}<noscript><meta http-equiv=\"refresh\" content=\"4\"></noscript>\n<script src=\"/assets/pairing.js\" defer></script>\n"
    );
    render_layout_with_theme(
        "Browser sign-in",
        "login",
        &extra_head,
        account_theme.as_ref(),
        &body,
    )
}

pub async fn render_dav_status_with_auth(
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
    query: &HashMap<String, String>,
    reveal_secrets: bool,
) -> String {
    let c = config.read().await.clone();
    let (csrf, auth_user, primary_domain, account_theme) = {
        let st = state.read().await;
        (
            if reveal_secrets {
                st.csrf_token.clone()
            } else {
                String::new()
            },
            if reveal_secrets {
                st.authenticated_user.clone()
            } else {
                None
            },
            if reveal_secrets {
                st.primary_domain.clone()
            } else {
                None
            },
            if reveal_secrets {
                st.account_theme.clone()
            } else {
                None
            },
        )
    };
    let esc_csrf = html_escape(&csrf);
    let v = vault.read().await;
    let item_count = if reveal_secrets {
        v.webdav_items.len()
    } else {
        0
    };
    let bridge_pw = zeroize::Zeroizing::new(v.bridge_password().to_string());
    let cap_token = crate::http::derive_webdav_capability_token(&bridge_pw);
    let dav_port = c.webdav_bind.port();
    let email_addr = if reveal_secrets {
        format_user_address_with_domain(
            auth_user.as_deref().or(c.username.as_deref()),
            &c.server_url,
            primary_domain.as_deref(),
        )
    } else {
        "[Locked - unlock vault to view]".to_string()
    };

    let mut banner = String::new();
    if let Some(msg) = query.get("mounted").filter(|s| !s.is_empty()) {
        banner.push_str(&format!(
            "<div class=\"notice notice-ok\">{}</div>",
            html_escape(msg)
        ));
    }
    if let Some(err) = query.get("error").filter(|s| !s.is_empty()) {
        banner.push_str(&format!(
            "<div class=\"notice notice-err\">{}</div>",
            html_escape(err)
        ));
    }

    let mut rows = String::new();
    if !reveal_secrets {
        rows.push_str(
            "<tr><td colspan=\"4\" class=\"muted\">Unlock vault to view cached items.</td></tr>",
        );
    } else if v.webdav_items.is_empty() {
        rows.push_str("<tr><td colspan=\"4\" class=\"muted\">No items cached yet.</td></tr>");
    } else {
        for (path, item) in &v.webdav_items {
            let esc_path = html_escape(path);
            let esc_type = html_escape(&item.content_type);
            let esc_etag = html_escape(&item.etag);
            let raw_len = v.webdav_payload_len(path).unwrap_or(item.data.len());
            let human_size = format_bytes(raw_len);
            rows.push_str(&format!(
                "<tr>\n\
                   <td class=\"cell-path\" title=\"{esc_path}\"><code>{esc_path}</code></td>\n\
                   <td class=\"cell-type\" title=\"{esc_type}\">{esc_type}</td>\n\
                   <td class=\"cell-size\" title=\"{raw_len} B\">{human_size}</td>\n\
                   <td class=\"cell-etag\" title=\"{esc_etag}\"><code>{esc_etag}</code></td>\n\
                 </tr>\n",
            ));
        }
    }

    let win_mount_controls = if cfg!(target_os = "windows") && reveal_secrets {
        format!(
            "<div class=\"actions mt-md\">\n\
               <form method=\"POST\" action=\"/dav/mount\" class=\"inline-form\">\n\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
                 <button class=\"btn btn-sm\" type=\"submit\">Mount Drive</button>\n\
               </form>\n\
               <form method=\"POST\" action=\"/dav/unmount\" class=\"inline-form\">\n\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
                 <button class=\"btn btn-secondary btn-sm\" type=\"submit\">Disconnect</button>\n\
               </form>\n\
             </div>"
        )
    } else {
        String::new()
    };

    let esc_email = html_escape(&email_addr);
    let redacted_label = "[Locked - unlock vault to view]";
    let (copy_files_url, copy_unc_path, copy_dav_pw) = if reveal_secrets {
        let esc_cap = html_escape(&cap_token);
        let esc_bridge_pw = html_escape(&bridge_pw);
        (
            render_copy_input(
                "dav_files_url",
                &format!("http://localhost:{dav_port}/dav-{esc_cap}/files/"),
            ),
            render_copy_input(
                "dav_unc_path",
                &format!("\\\\localhost@{dav_port}\\DavWWWRoot\\dav-{esc_cap}\\files"),
            ),
            render_copy_input("dav_pw", &esc_bridge_pw),
        )
    } else {
        (
            render_copy_input("dav_files_url", redacted_label),
            render_copy_input("dav_unc_path", redacted_label),
            render_copy_input("dav_pw", redacted_label),
        )
    };
    let copy_cal_url = render_copy_input(
        "dav_cal_url",
        &format!("http://{}/calendars/default/", c.webdav_bind),
    );
    let copy_card_url = render_copy_input(
        "dav_card_url",
        &format!("http://{}/contacts/default/", c.webdav_bind),
    );
    let copy_dav_user = render_copy_input("dav_user", &esc_email);

    let body = format!(
        "{banner}\
         <div class=\"page-head\">\n\
           <h1>Files &amp; DAV</h1>\n\
           <p class=\"page-desc\">WebDAV / CalDAV / CardDAV</p>\n\
         </div>\n\
         <div class=\"section\">\n\
           <div class=\"card-head\">\n\
             <h2>Network Drive</h2>\n\
           </div>\n\
           <div class=\"grid-2\">\n\
             <div class=\"field\">\n\
               <label for=\"dav_files_url\">Drive URL (macOS Finder Cmd+K / WebDAV)</label>\n\
               {copy_files_url}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"dav_unc_path\">Windows File Explorer path</label>\n\
               {copy_unc_path}\n\
             </div>\n\
           </div>\n\
           {win_mount_controls}\n\
         </div>\n\
         <div class=\"section\">\n\
           <div class=\"card-head\">\n\
             <h2>Calendar &amp; Contacts</h2>\n\
           </div>\n\
           <div class=\"grid-2\">\n\
             <div class=\"field\">\n\
               <label for=\"dav_cal_url\">CalDAV URL</label>\n\
               {copy_cal_url}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"dav_card_url\">CardDAV URL</label>\n\
               {copy_card_url}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"dav_user\">Username</label>\n\
               {copy_dav_user}\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"dav_pw\">Bridge password</label>\n\
               {copy_dav_pw}\n\
             </div>\n\
           </div>\n\
         </div>\n\
         <details class=\"standalone\">\n\
           <summary>Cached items ({item_count})</summary>\n\
           <div class=\"details-body\">\n\
             <div class=\"table-wrap\">\n\
               <table class=\"dav-table\">\n\
                 <colgroup>\n\
                   <col class=\"col-path\">\n\
                   <col class=\"col-type\">\n\
                   <col class=\"col-size\">\n\
                   <col class=\"col-etag\">\n\
                 </colgroup>\n\
                 <thead><tr><th>Path</th><th>Type</th><th class=\"col-num\">Size</th><th>ETag</th></tr></thead>\n\
                 <tbody>{rows}</tbody>\n\
               </table>\n\
             </div>\n\
           </div>\n\
         </details>"
    );

    let monarch_meta = monarch_meta_head(
        reveal_secrets
            && is_monarch_mode(
                primary_domain.as_deref(),
                auth_user.as_deref(),
                c.username.as_deref(),
            ),
    );
    render_layout_with_theme(
        "Files & DAV",
        "dav",
        monarch_meta,
        account_theme.as_ref(),
        &body,
    )
}

pub async fn render_tor_status(
    config: &SharedConfig,
    state: &SharedDaemonState,
    ui_authorized: bool,
) -> String {
    let c = config.read().await.clone();
    let (csrf, auth_user, primary_domain, account_theme) = if ui_authorized {
        let st = state.read().await;
        (
            st.csrf_token.clone(),
            st.authenticated_user.clone(),
            st.primary_domain.clone(),
            st.account_theme.clone(),
        )
    } else {
        (String::new(), None, None, None)
    };
    let esc_csrf = html_escape(&csrf);
    let client = Socks5Client::new(c.tor_proxy);

    let probe_ok = if ui_authorized && c.tor_enabled {
        tokio::time::timeout(
            Duration::from_millis(250),
            TcpStream::connect(client.proxy_addr()),
        )
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
    } else {
        false
    };

    let status_badge = if !ui_authorized {
        "<span class=\"badge\">Locked</span>"
    } else if !c.tor_enabled {
        "<span class=\"badge\">Off &middot; Direct HTTPS</span>"
    } else if probe_ok {
        "<span class=\"badge badge-ok\">Active</span>"
    } else {
        "<span class=\"badge badge-warn\">Proxy unreachable</span>"
    };

    let checked_attr = if ui_authorized && c.tor_enabled {
        "checked"
    } else {
        ""
    };
    let displayed_tor_proxy = if ui_authorized {
        c.tor_proxy.to_string()
    } else {
        "127.0.0.1:9050".to_string()
    };

    let body = format!(
        "<div class=\"page-head\">\n\
           <h1>Tor</h1>\n\
           <p class=\"page-desc\">Route upstream sync and pairing traffic through a local SOCKS5 proxy.</p>\n\
         </div>\n\
         <div class=\"section\">\n\
           <div class=\"card-head\">\n\
             <h2>SOCKS5 routing</h2>\n\
             {status_badge}\n\
           </div>\n\
           <form action=\"/tor/settings\" method=\"POST\">\n\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
             <label class=\"check\">\n\
               <input type=\"checkbox\" name=\"tor_enabled\" value=\"true\" {checked_attr}>\n\
               Route traffic through Tor\n\
             </label>\n\
             <div class=\"field\">\n\
               <label for=\"tor_proxy\">SOCKS5 proxy</label>\n\
               <input id=\"tor_proxy\" name=\"tor_proxy\" type=\"text\" value=\"{}\" required>\n\
               <div class=\"hint\"><code>127.0.0.1:9050</code> (tor daemon) or <code>127.0.0.1:9150</code> (Tor Browser)</div>\n\
             </div>\n\
             <button class=\"btn\" type=\"submit\">Save</button>\n\
           </form>\n\
         </div>",
        html_escape(&displayed_tor_proxy),
    );

    let monarch_meta = monarch_meta_head(
        ui_authorized
            && is_monarch_mode(
                primary_domain.as_deref(),
                auth_user.as_deref(),
                c.username.as_deref(),
            ),
    );
    render_layout_with_theme("Tor", "tor", monarch_meta, account_theme.as_ref(), &body)
}

pub async fn render_kt_page(
    config: &SharedConfig,
    state: &SharedDaemonState,
    query: &HashMap<String, String>,
    ui_authorized: bool,
) -> String {
    let c = config.read().await.clone();
    let (csrf, auth_user, primary_domain, kt_verified, kt_tree_size, kt_root_hash, account_theme) = {
        let st = state.read().await;
        (
            if ui_authorized {
                st.csrf_token.clone()
            } else {
                String::new()
            },
            if ui_authorized {
                st.authenticated_user.clone()
            } else {
                None
            },
            if ui_authorized {
                st.primary_domain.clone()
            } else {
                None
            },
            st.kt_verified,
            if ui_authorized { st.kt_tree_size } else { None },
            if ui_authorized {
                st.kt_root_hash.clone()
            } else {
                None
            },
            if ui_authorized {
                st.account_theme.clone()
            } else {
                None
            },
        )
    };
    let esc_csrf = html_escape(&csrf);
    let kt_pub = if ui_authorized {
        c.trusted_kt_pubkey_b64.clone().unwrap_or_default()
    } else {
        String::new()
    };
    let kt_origin = if ui_authorized {
        c.trusted_kt_origin.clone()
    } else {
        String::new()
    };
    let kt_server_label = if ui_authorized {
        c.server_url.clone()
    } else {
        "server".to_string()
    };
    let kt_configured = ui_authorized && !kt_pub.trim().is_empty();

    let status_badge = if !ui_authorized {
        "<span class=\"badge\">Locked</span>".to_string()
    } else if !kt_configured {
        "<span class=\"badge\">Not configured</span>".to_string()
    } else if kt_verified {
        format!(
            "<span class=\"badge badge-ok\">Verified (size {})</span>",
            kt_tree_size.unwrap_or(0)
        )
    } else {
        "<span class=\"badge badge-warn\">Pending checkpoint verification</span>".to_string()
    };

    let notice = if query.get("saved").map(String::as_str) == Some("1") {
        "<div class=\"notice notice-ok\">Key Transparency public key saved and verified.</div>"
            .to_string()
    } else if query.get("pinned").map(String::as_str) == Some("1") {
        "<div class=\"notice notice-ok\">Pinned and verified server Key Transparency log key.</div>"
            .to_string()
    } else if query.get("cleared").map(String::as_str) == Some("1") {
        "<div class=\"notice notice-warn\">Cleared pinned Key Transparency public key.</div>"
            .to_string()
    } else if let Some(err) = query.get("error") {
        format!(
            "<div class=\"notice notice-err\">Error: {}</div>",
            html_escape(err)
        )
    } else {
        String::new()
    };

    let root_row = match kt_root_hash {
        Some(root) if !root.is_empty() => format!(
            "<p class=\"muted\">Verified Merkle root: <code>{}</code></p>",
            html_escape(&root)
        ),
        _ => String::new(),
    };

    let body = format!(
        "<div class=\"page-head\">\n\
           <h1>Key Transparency</h1>\n\
           <p class=\"page-desc\">Pin and verify signed Merkle checkpoints for recipient public keys.</p>\n\
         </div>\n\
         {notice}\n\
         <div class=\"section\">\n\
           <div class=\"card-head\">\n\
             <h2>Checkpoint verification</h2>\n\
             {status_badge}\n\
           </div>\n\
           {root_row}\n\
           <form action=\"/kt/settings\" method=\"POST\">\n\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
             <div class=\"field\">\n\
               <label for=\"kt_public_key\">Log public key (<code>--kt-public-key</code>)</label>\n\
               <input id=\"kt_public_key\" name=\"kt_public_key\" type=\"text\" value=\"{}\" placeholder=\"Base64 Ed25519 public key from Account Security Settings\">\n\
               <div class=\"hint\">Copy from <code>/account/security</code> on your Elektrine server, or leave empty to clear.</div>\n\
             </div>\n\
             <div class=\"field\">\n\
               <label for=\"kt_origin\">Checkpoint origin (<code>--kt-origin</code>)</label>\n\
               <input id=\"kt_origin\" name=\"kt_origin\" type=\"text\" value=\"{}\" required>\n\
             </div>\n\
             <div class=\"actions\">\n\
               <button class=\"btn\" type=\"submit\">Save &amp; Verify</button>\n\
             </div>\n\
           </form>\n\
           <hr class=\"divider\">\n\
           <form action=\"/kt/pin-server\" method=\"POST\" class=\"inline-form\">\n\
             <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
             <button class=\"btn btn-secondary\" type=\"submit\">Pin key from {} (TOFU)</button>\n\
           </form>\n\
         </div>",
        html_escape(&kt_pub),
        html_escape(&kt_origin),
        html_escape(&kt_server_label),
    );

    let monarch_meta = monarch_meta_head(
        ui_authorized
            && is_monarch_mode(
                primary_domain.as_deref(),
                auth_user.as_deref(),
                c.username.as_deref(),
            ),
    );
    render_layout_with_theme(
        "Key Transparency",
        "kt",
        monarch_meta,
        account_theme.as_ref(),
        &body,
    )
}

pub async fn render_vault_page(
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
    query: &HashMap<String, String>,
    ui_authorized: bool,
) -> String {
    let (csrf, auth_user, primary_domain, has_remote_session, account_theme) = {
        let st = state.read().await;
        (
            if ui_authorized {
                st.csrf_token.clone()
            } else {
                String::new()
            },
            if ui_authorized {
                st.authenticated_user.clone()
            } else {
                None
            },
            if ui_authorized {
                st.primary_domain.clone()
            } else {
                None
            },
            if ui_authorized {
                st.auth_token.is_some() || st.wrapped_dek.is_some()
            } else {
                false
            },
            if ui_authorized {
                st.account_theme.clone()
            } else {
                None
            },
        )
    };
    let esc_csrf = html_escape(&csrf);
    let (unlocked, mode_str) = if ui_authorized {
        let v = vault.read().await;
        v.custody_info()
    } else {
        (false, "Locked")
    };
    let (vault_path, cfg_user) = if ui_authorized {
        let c = config.read().await;
        (c.vault_path.clone(), c.username.clone())
    } else {
        (std::path::PathBuf::new(), None)
    };
    let saved_in_keychain = if ui_authorized {
        has_saved_session(&vault_path)
    } else {
        false
    };
    let stored_user = auth_user.as_deref().or(cfg_user.as_deref());
    let needs_username_input = if ui_authorized {
        match stored_user {
            Some(u) => crate::sync::is_placeholder_monarch_username(u),
            None => has_remote_session || saved_in_keychain,
        }
    } else {
        false
    };

    let err_banner = if query.get("error").is_some() {
        "<div class=\"notice notice-err\">Unlock failed.</div>"
    } else {
        ""
    };

    let action_card = if unlocked {
        format!(
            "<div class=\"section\">\n\
               <div class=\"card-head\">\n\
                 <h2>Local vault</h2>\n\
                 <span class=\"badge badge-ok\">Unlocked</span>\n\
               </div>\n\
               <p class=\"muted\">Key custody: {}</p>\n\
               <form action=\"/vault/lock\" method=\"POST\" class=\"inline-form\">\n\
                 <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
                 <button class=\"btn btn-danger\" type=\"submit\">Lock</button>\n\
               </form>\n\
             </div>",
            html_escape(mode_str),
        )
    } else {
        let primary_action = if saved_in_keychain {
            format!(
                "<form action=\"/vault/unlock-keychain\" method=\"POST\" class=\"mb-0\">\n\
                   <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
                   <button class=\"btn\" type=\"submit\">Unlock</button>\n\
                 </form>"
            )
        } else {
            "<p class=\"mb-0\"><a class=\"btn\" href=\"/\">Sign in</a></p>".to_string()
        };

        let username_field = if needs_username_input {
            "<div class=\"field\">\n\
               <label for=\"username\">Username or account number</label>\n\
               <input id=\"username\" name=\"username\" type=\"text\" autocomplete=\"username\" required>\n\
             </div>\n"
        } else {
            ""
        };

        format!(
            "<div class=\"section\">\n\
               <div class=\"card-head\">\n\
                 <h2>Local vault</h2>\n\
                 <span class=\"badge badge-err\">Locked</span>\n\
               </div>\n\
               {primary_action}\n\
               <details>\n\
                 <summary>Passphrase unlock</summary>\n\
                 <form action=\"/vault/unlock\" method=\"POST\">\n\
                   <input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\">\n\
                   {username_field}\
                   <div class=\"field\">\n\
                     <label for=\"passphrase\">Passphrase</label>\n\
                     <input id=\"passphrase\" name=\"passphrase\" type=\"password\" required>\n\
                   </div>\n\
                   <button class=\"btn btn-secondary\" type=\"submit\">Unlock</button>\n\
                 </form>\n\
               </details>\n\
             </div>"
        )
    };

    let body = format!(
        "<div class=\"page-head\">\n\
           <h1>Session</h1>\n\
           <p class=\"page-desc\">Lock or unlock the encrypted local vault in memory.</p>\n\
         </div>\n\
         {err_banner}\n\
         {action_card}"
    );
    let monarch_meta = monarch_meta_head(
        ui_authorized
            && is_monarch_mode(
                primary_domain.as_deref(),
                auth_user.as_deref(),
                cfg_user.as_deref(),
            ),
    );
    render_layout_with_theme(
        "Session",
        "vault",
        monarch_meta,
        account_theme.as_ref(),
        &body,
    )
}
