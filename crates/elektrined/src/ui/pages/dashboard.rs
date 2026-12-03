use super::*;

pub async fn render_dashboard_with_auth(
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
    query: &HashMap<String, String>,
    reveal_secrets: bool,
) -> String {
    let (unlocked, custody_str, inbox_count, dav_count) = {
        let v = vault.read().await;
        let (u, m) = v.custody_info();
        let ic = if reveal_secrets {
            v.folders.get("INBOX").map(|l| l.len()).unwrap_or(0)
        } else {
            0
        };
        let dc = if reveal_secrets {
            v.webdav_items.len()
        } else {
            0
        };
        (
            if reveal_secrets { u } else { false },
            if reveal_secrets { m } else { "Locked" },
            ic,
            dc,
        )
    };
    let c = config.read().await.clone();
    let (
        csrf,
        auth_user,
        primary_domain,
        has_token,
        kt_verified,
        kt_tree_size,
        sync_ver,
        sync_status,
        sync_err,
        cooldown_secs,
        sync_in_progress,
        update_status,
        account_theme,
    ) = {
        let st = state.read().await;
        let cd = if reveal_secrets {
            st.rate_limited_until.and_then(|until| {
                let now = std::time::Instant::now();
                if until > now {
                    Some((until - now).as_secs().max(1))
                } else {
                    None
                }
            })
        } else {
            None
        };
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
                st.auth_token.is_some()
            } else {
                false
            },
            if reveal_secrets {
                st.kt_verified
            } else {
                false
            },
            if reveal_secrets {
                st.kt_tree_size
            } else {
                None
            },
            if reveal_secrets {
                st.last_sync_version
            } else {
                0
            },
            if reveal_secrets {
                st.last_sync_status.clone()
            } else {
                "Locked".to_string()
            },
            if reveal_secrets {
                st.last_sync_error.clone()
            } else {
                None
            },
            cd,
            if reveal_secrets {
                st.sync_in_progress
            } else {
                false
            },
            if reveal_secrets {
                st.update_status.clone()
            } else {
                crate::update::UpdateStatus::Unchecked
            },
            if reveal_secrets {
                st.account_theme.clone()
            } else {
                None
            },
        )
    };
    let esc_csrf = html_escape(&csrf);

    let tor_reachable = if reveal_secrets && c.tor_enabled {
        tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(c.tor_proxy))
            .await
            .map(|r| r.is_ok())
            .unwrap_or(false)
    } else {
        false
    };

    let vault_badge = if unlocked {
        "<span class=\"badge badge-ok\">Unlocked</span>".to_string()
    } else {
        "<span class=\"badge badge-err\">Locked</span>".to_string()
    };

    let tor_badge = if !reveal_secrets {
        "<span class=\"badge\">Locked</span>"
    } else if !c.tor_enabled {
        "<span class=\"badge\">Direct HTTPS</span>"
    } else if tor_reachable {
        "<span class=\"badge badge-ok\">Tor Connected</span>"
    } else {
        "<span class=\"badge badge-warn\">Tor Unreachable</span>"
    };

    let kt_configured = c
        .trusted_kt_pubkey_b64
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let kt_str = if !kt_configured {
        "Not configured (set --kt-public-key)".to_string()
    } else if !reveal_secrets {
        "Configured (unlock to view)".to_string()
    } else if kt_verified {
        format!("Verified (size {})", kt_tree_size.unwrap_or(0))
    } else {
        "Pending checkpoint verification".to_string()
    };
    let kt_badge = if !kt_configured {
        "<a id=\"kt-status-badge\" class=\"badge\" href=\"/kt\">KT Unpinned</a>".to_string()
    } else if !reveal_secrets {
        "<a id=\"kt-status-badge\" class=\"badge\" href=\"/kt\">KT Locked</a>".to_string()
    } else if kt_verified {
        format!(
            "<a id=\"kt-status-badge\" class=\"badge badge-ok\" href=\"/kt\">KT Verified ({})</a>",
            kt_tree_size.unwrap_or(0)
        )
    } else {
        "<a id=\"kt-status-badge\" class=\"badge badge-warn\" href=\"/kt\">KT Pending</a>"
            .to_string()
    };

    let banner_inner = if query.get("synced").map(|s| s.as_str()) == Some("1") {
        format!("<div class=\"notice notice-ok\">Synced (v{sync_ver}).</div>")
    } else if query.get("paired").map(|s| s.as_str()) == Some("1") {
        "<div class=\"notice notice-ok\">Connected.</div>".to_string()
    } else if query.get("update_checked").map(|s| s.as_str()) == Some("1") {
        match &update_status {
            crate::update::UpdateStatus::UpdateAvailable { .. } => String::new(),
            crate::update::UpdateStatus::UpToDate { remote_version, .. } => format!(
                "<div class=\"notice notice-ok\">elektrined is up to date (v{}).</div>",
                html_escape(remote_version)
            ),
            crate::update::UpdateStatus::DevBuild {
                remote_version,
                remote_build,
                ..
            } => {
                let build_suffix = remote_build
                    .as_deref()
                    .map(|b| {
                        format!(
                            " &middot; {}",
                            html_escape(crate::update::short_build_id(b))
                        )
                    })
                    .unwrap_or_default();
                format!(
                    "<div class=\"notice notice-ok\">Running a local dev build (latest published: v{}{build_suffix}).</div>",
                    html_escape(remote_version)
                )
            }
            crate::update::UpdateStatus::Error { message, .. } => format!(
                "<div class=\"notice notice-err\">Update check failed: {}</div>",
                html_escape(message)
            ),
            crate::update::UpdateStatus::Unchecked => String::new(),
        }
    } else if query.get("update_settings").map(|s| s.as_str()) == Some("1") {
        if c.check_updates {
            "<div class=\"notice notice-ok\">Automatic update checks enabled.</div>".to_string()
        } else {
            "<div class=\"notice notice-ok\">Automatic update checks disabled.</div>".to_string()
        }
    } else if let Some(secs) = cooldown_secs {
        format!(
            "<div class=\"notice notice-warn\">Paused for server rate limit - automatic sync will resume in {secs}s.</div>"
        )
    } else if query.get("cooldown").map(|s| s.as_str()) == Some("1") {
        "<div class=\"notice notice-warn\">Server rate limit cooldown finished - syncing automatically.</div>".to_string()
    } else if let Some(err) = query.get("error") {
        format!(
            "<div class=\"notice notice-err\">Error: {}</div>",
            html_escape(err)
        )
    } else if let Some(err) = &sync_err {
        format!(
            "<div class=\"notice notice-err\">Sync error: {}</div>",
            html_escape(err)
        )
    } else {
        String::new()
    };
    let banner = format!("<div id=\"sync-banner\">{banner_inner}</div>");

    let saved_session = if reveal_secrets {
        has_saved_session(&c.vault_path)
    } else {
        false
    };
    let esc_server = if reveal_secrets {
        html_escape(&c.server_url)
    } else {
        html_escape("https://elektrine.com")
    };
    let prefill_user = if reveal_secrets {
        c.username
            .as_deref()
            .filter(|u| !crate::sync::is_placeholder_monarch_username(u))
            .unwrap_or("")
    } else {
        ""
    };
    let esc_user = html_escape(prefill_user);
    let esc_kt_pub = if reveal_secrets {
        html_escape(c.trusted_kt_pubkey_b64.as_deref().unwrap_or(""))
    } else {
        String::new()
    };
    let esc_kt_orig = if reveal_secrets {
        html_escape(&c.trusted_kt_origin)
    } else {
        String::new()
    };

    let main_cards = if let Some(user) = &auth_user {
        let session_badge = if saved_session {
            "<span class=\"badge badge-ok\">Saved</span>"
        } else {
            "<span class=\"badge\">Session only</span>"
        };
        let lock_or_unlock_btn = if unlocked {
            format!(
                "<form action=\"/vault/lock\" method=\"POST\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\"><button class=\"btn btn-secondary btn-sm\" type=\"submit\">Lock</button></form>"
            )
        } else if saved_session {
            format!(
                "<form action=\"/vault/unlock-keychain\" method=\"POST\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\"><button class=\"btn btn-sm\" type=\"submit\">Unlock</button></form>"
            )
        } else {
            "<a class=\"btn btn-sm\" href=\"/login\">Unlock</a>".to_string()
        };

        let setup_card = if reveal_secrets {
            let email_addr = format_user_address_with_domain(
                Some(user.as_str()),
                &c.server_url,
                primary_domain.as_deref(),
            );
            let imap_ip = c.imap_bind.ip().to_string();
            let smtp_ip = c.smtp_bind.ip().to_string();
            render_app_setup_section(
                &email_addr,
                &imap_ip,
                c.imap_bind.port(),
                &smtp_ip,
                c.smtp_bind.port(),
                c.webdav_bind,
                &c.bridge_password,
            )
        } else {
            String::new()
        };

        let display_sync_status = if sync_in_progress {
            "Syncing...".to_string()
        } else if let Some(secs) = cooldown_secs {
            format!("Paused for server rate limit (auto-syncing in {secs}s)")
        } else {
            sync_status.clone()
        };

        format!(
            "<div class=\"section\">\n\
               <div class=\"row\">\n\
                 <div>\n\
                   <h2>{}</h2>\n\
                   <div class=\"pills\">{vault_badge} {tor_badge} {kt_badge} {session_badge}</div>\n\
                 </div>\n\
                 <div class=\"actions\">\n\
                   <form action=\"/sync/now\" method=\"POST\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\"><button class=\"btn btn-secondary btn-sm\" type=\"submit\">Sync</button></form>\n\
                   {lock_or_unlock_btn}\n\
                   <form action=\"/logout\" method=\"POST\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\"><button class=\"btn btn-danger btn-sm\" type=\"submit\">Sign out</button></form>\n\
                 </div>\n\
               </div>\n\
               <p id=\"sync-summary-line\" class=\"card-foot mb-0\">Last sync: {} &middot; {inbox_count} messages &middot; {dav_count} items</p>\n\
             </div>\n\
             {setup_card}",
            html_escape(user),
            html_escape(&display_sync_status),
        )
    } else if !unlocked && saved_session {
        format!(
            "<div class=\"section section-primary\">\n\
               <h2>Locked</h2>\n\
               <div class=\"actions\">\n\
                 <form action=\"/vault/unlock-keychain\" method=\"POST\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\"><button class=\"btn btn-lg\" type=\"submit\">Unlock</button></form>\n\
                 <a class=\"btn btn-secondary\" href=\"/login\">Switch account</a>\n\
                 <form action=\"/logout\" method=\"POST\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\"><button class=\"btn btn-danger\" type=\"submit\">Remove session</button></form>\n\
               </div>\n\
             </div>"
        )
    } else if !has_token {
        let privacy_mode = if reveal_secrets {
            c.tor_enabled || crate::config::url_uses_privacy_host(&c.server_url)
        } else {
            true
        };
        let sign_in = render_sign_in_cards(
            &esc_csrf,
            &esc_server,
            &esc_user,
            &esc_kt_pub,
            &esc_kt_orig,
            false,
            privacy_mode,
        );
        let preview_setup = if unlocked && reveal_secrets {
            let email_addr = format_user_address_with_domain(
                c.username.as_deref(),
                &c.server_url,
                primary_domain.as_deref(),
            );
            let imap_ip = c.imap_bind.ip().to_string();
            let smtp_ip = c.smtp_bind.ip().to_string();
            render_app_setup_section(
                &email_addr,
                &imap_ip,
                c.imap_bind.port(),
                &smtp_ip,
                c.smtp_bind.port(),
                c.webdav_bind,
                &c.bridge_password,
            )
        } else {
            String::new()
        };
        format!("{sign_in}{preview_setup}")
    } else {
        String::new()
    };

    let svc = if reveal_secrets {
        service_status()
    } else {
        String::new()
    };
    let displayed_bridge_pw = if reveal_secrets {
        c.bridge_password.as_str()
    } else {
        "[Locked - unlock vault to view]"
    };

    let displayed_vault_path = if reveal_secrets {
        c.vault_path.to_string_lossy().to_string()
    } else {
        "[Locked - unlock vault to view]".to_string()
    };

    let update_banner = if reveal_secrets {
        if let crate::update::UpdateStatus::UpdateAvailable {
            remote_version,
            remote_build,
            ..
        } = &update_status
        {
            let build_label = remote_build
                .as_deref()
                .map(|b| format!(" ({})", crate::update::short_build_id(b)))
                .unwrap_or_default();
            let (copy_html, dl_link_html) = match crate::update::format_install_command(
                &c.server_url,
                c.tor_enabled,
                c.tor_proxy,
            ) {
                Ok(install_cmd) => {
                    let allow_privacy =
                        c.tor_enabled || crate::config::url_uses_privacy_host(&c.server_url);
                    let dl_html = crate::client::validate_server_url(&c.server_url, allow_privacy)
                        .ok()
                        .map(|u| {
                            let dl_url = format!("{}/elektrined", u.as_str().trim_end_matches('/'));
                            format!(
                                " <a href=\"{}\" target=\"_blank\" rel=\"noopener noreferrer\">Download page</a>",
                                html_escape(&dl_url)
                            )
                        })
                        .unwrap_or_default();
                    (
                        render_copy_input("update-install-cmd", &html_escape(&install_cmd)),
                        dl_html,
                    )
                }
                Err(err) => (
                    format!(
                        "<p class=\"muted mt-sm\">Update command unavailable: {}</p>",
                        html_escape(&err)
                    ),
                    String::new(),
                ),
            };
            format!(
                "<div id=\"update-banner\" class=\"section section-warn\">\n\
                   <div class=\"row\">\n\
                     <div>\n\
                       <strong class=\"section-warn-title\">Update available: elektrined v{}{}</strong>\n\
                       <p class=\"muted mt-sm\">Re-run the installer to update manually (elektrined never auto-executes downloads).{dl_link_html}</p>\n\
                     </div>\n\
                   </div>\n\
                   {copy_html}\n\
                 </div>",
                html_escape(remote_version),
                html_escape(&build_label),
            )
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    let update_detail_html = if reveal_secrets {
        let status_summary = match &update_status {
            crate::update::UpdateStatus::Unchecked => "Not checked yet".to_string(),
            crate::update::UpdateStatus::UpToDate { checked_at, .. } => {
                format!("Up to date (checked {})", html_escape(checked_at))
            }
            crate::update::UpdateStatus::UpdateAvailable {
                remote_version,
                remote_build,
                ..
            } => {
                let build_label = remote_build
                    .as_deref()
                    .map(|b| format!(" ({})", html_escape(crate::update::short_build_id(b))))
                    .unwrap_or_default();
                format!(
                    "<span class=\"badge badge-warn\">Update available: v{}{build_label}</span>",
                    html_escape(remote_version)
                )
            }
            crate::update::UpdateStatus::DevBuild { remote_version, .. } => format!(
                "Dev build (latest published: v{})",
                html_escape(remote_version)
            ),
            crate::update::UpdateStatus::Error { message, .. } => {
                format!("Check failed: {}", html_escape(message))
            }
        };
        let auto_checked = if c.check_updates { "checked" } else { "" };
        format!(
            "<code>v{}</code> &middot; <span id=\"update-status-text\">{status_summary}</span>\
             <div class=\"actions mt-sm\">\
               <form action=\"/updates/check\" method=\"POST\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\"><button class=\"btn btn-secondary btn-sm\" type=\"submit\">Check for updates</button></form>\
               <form action=\"/updates/settings\" method=\"POST\" class=\"inline-form\"><input type=\"hidden\" name=\"csrf_token\" value=\"{esc_csrf}\"><label class=\"check\"><input type=\"checkbox\" name=\"check_updates\" value=\"true\" {auto_checked}> Automatic checks</label><button class=\"btn btn-secondary btn-sm\" type=\"submit\">Save</button></form>\
             </div>",
            html_escape(&crate::update::formatted_current_version()),
        )
    } else {
        format!(
            "<code>v{}</code>",
            html_escape(&crate::update::formatted_current_version())
        )
    };

    let system_details_html = if reveal_secrets {
        format!(
            "<details class=\"standalone\">\n\
               <summary>System details</summary>\n\
               <div class=\"details-body\">\n\
                 <dl class=\"kv\">\n\
                   <dt>Version</dt><dd>{update_detail_html}</dd>\n\
                   <dt>Web UI</dt><dd><code>http://{}</code></dd>\n\
                   <dt>IMAP</dt><dd><code>{}</code></dd>\n\
                   <dt>SMTP</dt><dd><code>{}</code></dd>\n\
                   <dt>DAV</dt><dd><code>http://{}</code></dd>\n\
                   <dt>Status</dt><dd>{vault_badge} <span class=\"muted\">({})</span></dd>\n\
                   <dt>Network</dt><dd>{tor_badge} &middot; <a href=\"/tor\">Tor</a></dd>\n\
                   <dt>Key check</dt><dd><span id=\"kt-detail-text\">{}</span> &middot; <a href=\"/kt\">Key Transparency</a></dd>\n\
                   <dt>Bridge password</dt><dd><code>{}</code></dd>\n\
                   <dt>Data path</dt><dd><code>{}</code></dd>\n\
                   <dt>Service</dt><dd>{}</dd>\n\
                 </dl>\n\
               </div>\n\
             </details>",
            c.ui_bind,
            c.imap_bind,
            c.smtp_bind,
            c.webdav_bind,
            html_escape(custody_str),
            html_escape(&kt_str),
            html_escape(displayed_bridge_pw),
            html_escape(&displayed_vault_path),
            html_escape(&svc),
        )
    } else {
        format!(
            "<details class=\"standalone\">\n\
               <summary>System details</summary>\n\
               <div class=\"details-body\">\n\
                 <dl class=\"kv\">\n\
                   <dt>Bridge password</dt><dd><code>{}</code></dd>\n\
                   <dt>Data path</dt><dd><code>{}</code></dd>\n\
                 </dl>\n\
               </div>\n\
             </details>",
            html_escape(displayed_bridge_pw),
            html_escape(&displayed_vault_path),
        )
    };

    let body = format!(
        "<div class=\"page-head\">\n\
           <h1>Status</h1>\n\
           <p class=\"page-desc\">Local mail, calendar, contacts, and encrypted drive bridge.</p>\n\
         </div>\n\
         {banner}\n\
         {update_banner}\n\
         {main_cards}\n\
         {system_details_html}"
    );

    let monarch_meta = monarch_meta_head(
        reveal_secrets
            && is_monarch_mode(
                primary_domain.as_deref(),
                auth_user.as_deref(),
                c.username.as_deref(),
            ),
    );
    let script_tag = if !has_token {
        "<script src=\"/assets/login.js\" defer></script>\n"
    } else {
        "<script src=\"/assets/status.js\" defer></script>\n"
    };
    let extra_head = format!("{monarch_meta}{script_tag}");
    render_layout_with_theme(
        "Overview",
        "status",
        &extra_head,
        account_theme.as_ref(),
        &body,
    )
}
