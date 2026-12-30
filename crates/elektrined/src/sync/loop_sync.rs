use super::*;

pub async fn sync_daemon_once(
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
) -> Result<u64, String> {
    sync_daemon_with_options(vault, config, state, true).await
}

pub async fn sync_daemon_background_tick(
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
) -> Result<u64, String> {
    sync_daemon_with_options(vault, config, state, false).await
}

pub async fn run_autosync_loop(
    vault: SharedVault,
    config: SharedConfig,
    state: SharedDaemonState,
    sync_interval_secs: u64,
) {
    let sync_notify = vault.read().await.sync_notifier();
    let interval_dur = Duration::from_secs(sync_interval_secs.max(1));
    let mut ticker = tokio::time::interval(interval_dur);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    loop {
        let (cooldown_sleep_dur, backoff_sleep_dur, preview_retry_dur) = {
            let st = state.read().await;
            let now = Instant::now();
            let cd = st.rate_limited_until.and_then(|until| {
                if until > now {
                    Some((until - now) + Duration::from_millis(150))
                } else {
                    None
                }
            });
            let bo = st.retry_backoff_until.and_then(|until| {
                if until > now {
                    Some((until - now) + Duration::from_millis(150))
                } else {
                    None
                }
            });
            let preview_dur = if st.auth_token.is_some() && !st.auth_expired {
                st.next_preview_retry_delay(now)
            } else {
                None
            };
            (cd, bo, preview_dur)
        };

        let mut woke_by_event = false;
        tokio::select! {
            _ = ticker.tick() => {}
            _ = sync_notify.notified() => {
                woke_by_event = true;
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            _ = async {
                if let Some(dur) = cooldown_sleep_dur {
                    tokio::time::sleep(dur).await;
                } else if let Some(dur) = backoff_sleep_dur {
                    tokio::time::sleep(dur).await;
                } else if let Some(dur) = preview_retry_dur {
                    tokio::time::sleep(dur).await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }

        let (has_token, auth_expired, in_cooldown, in_backoff) = {
            let st = state.read().await;
            let now = Instant::now();
            let cd = st.rate_limited_until.is_some_and(|until| now < until);
            let bo = st.retry_backoff_until.is_some_and(|until| now < until);
            (st.auth_token.is_some(), st.auth_expired, cd, bo)
        };
        if !has_token || in_cooldown {
            continue;
        }
        if auth_expired && !woke_by_event {
            continue;
        }

        let (is_unlocked, has_pending_ops) = {
            let v = vault.read().await;
            (v.is_unlocked(), v.has_pending_sync_ops())
        };
        if !is_unlocked {
            continue;
        }

        if in_backoff && !woke_by_event && !has_pending_ops {
            continue;
        }

        if woke_by_event || has_pending_ops {
            {
                let mut st = state.write().await;
                st.retry_backoff_until = None;
            }
            let _ = sync_daemon_once(&vault, &config, &state).await;
        } else {
            let _ = sync_daemon_background_tick(&vault, &config, &state).await;
        }
        crate::update::maybe_check_for_updates_background(&config, &state).await;
        ticker.reset();
    }
}

pub(super) async fn sync_daemon_with_options(
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
    full_sweep: bool,
) -> Result<u64, String> {
    let sync_lock = state.read().await.sync_lock.clone();
    let _sync_guard = sync_lock.lock().await;
    state.write().await.sync_in_progress = true;
    let progress_guard = SyncInProgressGuard::new(Arc::clone(state));
    let res = sync_daemon_locked(vault, config, state, full_sweep).await;
    progress_guard.clear().await;
    res
}

pub(super) async fn adopt_refreshed_token(
    api_client: &ElektrineApiClient,
    config: &SharedConfig,
    state: &SharedDaemonState,
) {
    let Some(new_token) = api_client.take_refreshed_token() else {
        return;
    };
    {
        let mut st = state.write().await;
        if st.auth_token.as_deref() == Some(new_token.as_str()) {
            return;
        }
        st.auth_token = Some(new_token.clone());
        st.auth_expired = false;
    }
    let vault_path = config.read().await.vault_path.clone();
    if let Ok(Some(mut saved)) = load_daemon_session(&vault_path) {
        saved.auth_token = new_token;
        let _ = save_daemon_session(&vault_path, &saved);
    }
}

pub(super) async fn record_sync_transport_or_transient_error(
    state: &SharedDaemonState,
    err: &str,
    invalidate_client: bool,
) {
    let mut st = state.write().await;
    if invalidate_client {
        st.invalidate_cached_api_client();
    }
    st.consecutive_sync_failures = st.consecutive_sync_failures.saturating_add(1);
    let backoff_secs = sync_failure_backoff_secs(st.consecutive_sync_failures);
    st.retry_backoff_until = Some(Instant::now() + Duration::from_secs(backoff_secs));
    st.last_sync_error = Some(err.to_string());
    st.last_sync_status = format!("Sync error (retrying in {backoff_secs}s)");
}

pub(super) async fn record_sync_auth_expired(state: &SharedDaemonState) {
    let mut st = state.write().await;
    st.auth_expired = true;
    st.retry_backoff_until = None;
    st.rate_limited_until = None;
    st.invalidate_cached_api_client();
    st.last_sync_status = "Session expired - sign in again to resume syncing".to_string();
    st.last_sync_error = Some(
        "Session expired or revoked (HTTP 401). Sign in again in elektrined to resume syncing."
            .to_string(),
    );
}

fn build_continuity_policy_for_sync(
    api_client: &ElektrineApiClient,
    vault_path: &std::path::Path,
    kt_pub_opt: Option<&str>,
) -> crate::crypto::continuity::ContinuityTrustPolicy {
    let mut policy = api_client.default_continuity_policy();
    if let Some(kt_pub) = kt_pub_opt.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(updated) = policy.clone().with_extra_ed25519_b64(kt_pub)
    {
        policy = updated;
    }
    if (policy.trusted_ed25519_pubkeys.is_empty() || policy.trusted_pq_pubkeys.is_empty())
        && let Ok(Some(pinned)) = crate::crypto::continuity::load_pinned_continuity_state(vault_path)
    {
        if policy.trusted_ed25519_pubkeys.is_empty()
            && let Ok(updated) = policy.clone().with_extra_ed25519_b64(&pinned.signed_by)
        {
            policy = updated;
        }
        if policy.trusted_pq_pubkeys.is_empty()
            && let Some(ref pq_pub) = pinned.pq_signed_by
            && let Ok(updated) = policy.clone().with_extra_pq_b64(pq_pub)
        {
            policy = updated;
        }
    }
    policy
}

async fn apply_continuity_failover_switch(
    config: &SharedConfig,
    state: &SharedDaemonState,
    new_url: &str,
    edge_ip_pin: Option<crate::client::EdgeIpTlsPin>,
) {
    let vault_path = {
        let mut c = config.write().await;
        c.server_url = new_url.to_string();
        if crate::config::url_uses_privacy_host(new_url) {
            c.tor_enabled = true;
        }
        c.vault_path.clone()
    };
    {
        let mut st = state.write().await;
        st.active_edge_ip_pin = edge_ip_pin;
        st.invalidate_cached_api_client();
        st.consecutive_sync_failures = 0;
        st.retry_backoff_until = None;
        st.last_sync_error = None;
        st.last_sync_status = format!("Switched to continuity failover ({new_url})");
    }
    if let Ok(Some(mut saved)) = load_daemon_session(&vault_path) {
        saved.server_url = new_url.to_string();
        if crate::config::url_uses_privacy_host(new_url) {
            saved.tor_enabled = true;
        }
        let _ = save_daemon_session(&vault_path, &saved);
    }
}

fn pinned_primary_sni_host(vault_path: &std::path::Path) -> String {
    crate::crypto::continuity::load_pinned_continuity_state(vault_path)
        .ok()
        .flatten()
        .map(|p| {
            p.manifest
                .primary_domain
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "elektrine.com".to_string())
}

pub(super) async fn try_continuity_failover_with_probe<F, Fut>(
    api_client: &ElektrineApiClient,
    config: &SharedConfig,
    state: &SharedDaemonState,
    mut probe_endpoint: F,
) -> Option<String>
where
    F: FnMut(
        crate::crypto::continuity::FailoverEndpoint,
        crate::crypto::continuity::ContinuityTrustPolicy,
    ) -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let has_pinned_failovers = api_client
        .resolve_failover_urls()
        .map(|v| !v.is_empty())
        .unwrap_or(false);
    if !has_pinned_failovers {
        return None;
    }

    let (current_url, kt_pub, vault_path) = {
        let c = config.read().await;
        let (eff_kt_pub, _, _, _) = c.effective_kt_settings_for_url(&c.server_url);
        (c.server_url.clone(), eff_kt_pub, c.vault_path.clone())
    };
    let policy = build_continuity_policy_for_sync(api_client, &vault_path, kt_pub.as_deref());
    let primary_sni_host = pinned_primary_sni_host(&vault_path);

    let failovers = match tokio::time::timeout(
        Duration::from_secs(8),
        api_client.refresh_continuity_or_failover(&policy),
    )
    .await
    {
        Ok(Ok(Ok(_verified))) => return None,
        Ok(Ok(Err(endpoints))) => endpoints,
        Ok(Err(_)) => return None,
        Err(_) => match api_client.resolve_failover_urls() {
            Ok(endpoints) if !endpoints.is_empty() => endpoints,
            _ => return None,
        },
    };

    for ep in failovers {
        let (target_url, edge_ip_pin) =
            if ep.kind == crate::crypto::continuity::FailoverEndpointKind::EdgeIp {
                let Some(spki_hex) = ep.tls_spki_sha256.as_deref() else {
                    continue;
                };
                let Ok(expected_spki_sha256) = crate::client::parse_spki_sha256_hex(spki_hex)
                else {
                    continue;
                };
                let Ok(ip) = ep.host.parse::<std::net::IpAddr>() else {
                    continue;
                };
                let pin = crate::client::EdgeIpTlsPin {
                    sni_host: primary_sni_host.clone(),
                    ip,
                    expected_spki_sha256,
                };
                (format!("https://{primary_sni_host}"), Some(pin))
            } else {
                if auth::same_server_url(&ep.url, &current_url) {
                    continue;
                }
                (ep.url.clone(), None)
            };

        if probe_endpoint(ep, policy.clone()).await {
            apply_continuity_failover_switch(config, state, &target_url, edge_ip_pin).await;
            return Some(target_url);
        }
    }

    None
}

pub(super) async fn try_continuity_failover(
    api_client: &ElektrineApiClient,
    config: &SharedConfig,
    state: &SharedDaemonState,
) -> Option<String> {
    let (tor_enabled, tor_proxy, vault_path) = {
        let c = config.read().await;
        (c.tor_enabled, c.tor_proxy, c.vault_path.clone())
    };
    let tor_iso_token = state.read().await.tor_isolation_token.clone();
    let primary_sni_host = pinned_primary_sni_host(&vault_path);

    try_continuity_failover_with_probe(api_client, config, state, |ep, policy| {
        let config = config.clone();
        let vault_path = vault_path.clone();
        let tor_iso_token = tor_iso_token.clone();
        let primary_sni_host = primary_sni_host.clone();
        async move {
            let effective_url = if ep.kind == crate::crypto::continuity::FailoverEndpointKind::EdgeIp
            {
                format!("https://{primary_sni_host}")
            } else {
                ep.url.clone()
            };
            let (kt_pub, kt_origin, kt_witnesses, kt_quorum) = {
                let c = config.read().await;
                c.effective_kt_settings_for_url(&effective_url)
            };

            let cand_tor = tor_enabled || crate::config::url_uses_privacy_host(&effective_url);
            let client_result =
                if ep.kind == crate::crypto::continuity::FailoverEndpointKind::EdgeIp {
                    let Some(spki_hex) = ep.tls_spki_sha256.as_deref() else {
                        return false;
                    };
                    let Ok(ip) = ep.host.parse::<std::net::IpAddr>() else {
                        return false;
                    };
                    ElektrineApiClient::new_with_edge_ip_pin(
                        &primary_sni_host,
                        ip,
                        spki_hex,
                        cand_tor,
                        Some(tor_proxy),
                        Some(&tor_iso_token),
                    )
                } else {
                    ElektrineApiClient::new_with_tor_isolated(
                        &ep.url,
                        cand_tor,
                        tor_proxy,
                        Some(&tor_iso_token),
                    )
                };

            let Ok(cand_client) = client_result
                .map(|c| {
                    c.with_trust_state_dir(&vault_path)
                        .with_kt_trust(kt_pub, kt_origin, None)
                })
                .and_then(|c| c.with_kt_witness_configs(&kt_witnesses, kt_quorum))
            else {
                return false;
            };

            tokio::time::timeout(
                Duration::from_secs(10),
                cand_client.fetch_and_pin_continuity_manifest_with_policy(&policy),
            )
            .await
            .is_ok_and(|res| res.is_ok())
        }
    })
    .await
}

pub(super) async fn sync_daemon_locked(
    vault: &SharedVault,
    config: &SharedConfig,
    state: &SharedDaemonState,
    full_sweep: bool,
) -> Result<u64, String> {
    let (
        token,
        username,
        user_id,
        since_version,
        prev_kt_size,
        prev_kt_root,
        last_kt_verified_at,
        cooldown_secs,
    ) = {
        let st = state.read().await;
        let Some(tok) = st.auth_token.clone() else {
            return Err("Not signed in to remote server".to_string());
        };
        let cooldown = st.rate_limited_until.and_then(|until| {
            let now = Instant::now();
            if now < until {
                Some((until - now).as_secs().max(1))
            } else {
                None
            }
        });
        (
            tok,
            st.authenticated_user
                .clone()
                .unwrap_or_else(|| "default".to_string()),
            st.authenticated_user_id,
            st.last_sync_version,
            st.kt_tree_size,
            st.kt_root_hash.clone(),
            st.last_kt_verified_at,
            cooldown,
        )
    };

    if let Some(remaining) = cooldown_secs {
        let msg = format!("Server rate limit cooldown ({remaining}s remaining)");
        {
            let mut st = state.write().await;
            st.last_sync_status =
                format!("Paused for server rate limit (auto-syncing in {remaining}s)");
        }
        vault.read().await.notify_sync();
        return Err(msg);
    }

    let (is_unlocked, subkeys, mut outbound_batch, mut dav_ops_batch, mut mail_ops_batch) = {
        let mut v = vault.write().await;
        (
            v.is_unlocked(),
            v.remote_subkeys().cloned(),
            v.drain_outbound(),
            v.drain_dav_ops(),
            v.drain_mail_ops(),
        )
    };
    if !is_unlocked {
        if !outbound_batch.is_empty() || !dav_ops_batch.is_empty() || !mail_ops_batch.is_empty() {
            let mut v = vault.write().await;
            v.requeue_outbound(outbound_batch);
            v.requeue_dav_ops(dav_ops_batch);
            v.requeue_mail_ops(mail_ops_batch);
        }
        return Err("Vault is locked".to_string());
    }

    let had_outbound_or_mail_ops = !outbound_batch.is_empty() || !mail_ops_batch.is_empty();

    let (
        server_url,
        tor_enabled,
        tor_proxy,
        kt_pub_opt,
        kt_origin,
        kt_witnesses,
        kt_quorum,
        vault_path,
    ) = {
        let c = config.read().await;
        let (eff_pub, eff_origin, eff_witnesses, eff_quorum) =
            c.effective_kt_settings_for_url(&c.server_url);
        (
            c.server_url.clone(),
            c.tor_enabled,
            c.tor_proxy,
            eff_pub,
            eff_origin,
            eff_witnesses,
            eff_quorum,
            c.vault_path.clone(),
        )
    };
    let (tor_iso_token, active_edge_ip_pin) = {
        let st = state.read().await;
        (st.tor_isolation_token.clone(), st.active_edge_ip_pin.clone())
    };
    let effective_tor = tor_enabled || crate::config::url_uses_privacy_host(&server_url);
    let applicable_edge_pin = active_edge_ip_pin.filter(|pin| {
        auth::same_server_url(&server_url, &format!("https://{}", pin.sni_host))
    });

    let client_key = CachedApiClientKey {
        server_url: server_url.clone(),
        tor_enabled: effective_tor,
        tor_proxy,
        tor_isolation_token: tor_iso_token.clone(),
        kt_witnesses_key: kt_witnesses
            .iter()
            .map(|w| (w.name.clone(), w.pubkey_b64.clone()))
            .collect(),
        kt_quorum,
        edge_ip_pin: applicable_edge_pin.clone(),
    };

    let cached_client = {
        let st = state.read().await;
        st.cached_api_client
            .as_ref()
            .filter(|(k, _)| k == &client_key)
            .map(|(_, c)| c.clone())
    };

    let mut newly_created_client = false;
    let mut api_client = match cached_client {
        Some(client) => client,
        None => match (match applicable_edge_pin {
            Some(ref pin) => {
                let spki_hex = data_encoding::HEXLOWER.encode(&pin.expected_spki_sha256);
                ElektrineApiClient::new_with_edge_ip_pin(
                    &pin.sni_host,
                    pin.ip,
                    &spki_hex,
                    effective_tor,
                    Some(tor_proxy),
                    Some(&tor_iso_token),
                )
            }
            None => ElektrineApiClient::new_with_tor_isolated(
                &server_url,
                effective_tor,
                tor_proxy,
                Some(&tor_iso_token),
            ),
        })
        .map(|c| {
            c.with_trust_state_dir(&vault_path).with_kt_trust(
                kt_pub_opt.clone(),
                kt_origin.clone(),
                prev_kt_size.zip(prev_kt_root.clone()),
            )
        })
        .and_then(|c| c.with_kt_witness_configs(&kt_witnesses, kt_quorum))
        {
            Ok(client) => {
                newly_created_client = true;
                state.write().await.cached_api_client = Some((client_key, client.clone()));
                client
            }
            Err(err) => {
                if !outbound_batch.is_empty()
                    || !dav_ops_batch.is_empty()
                    || !mail_ops_batch.is_empty()
                {
                    let mut v = vault.write().await;
                    v.requeue_outbound(outbound_batch);
                    v.requeue_dav_ops(dav_ops_batch);
                    v.requeue_mail_ops(mail_ops_batch);
                }
                return Err(err);
            }
        },
    };

    if let Err(err) = ensure_kt_quorum_has_pubkey(kt_quorum, kt_pub_opt.as_deref()) {
        if !outbound_batch.is_empty() || !dav_ops_batch.is_empty() || !mail_ops_batch.is_empty() {
            let mut v = vault.write().await;
            v.requeue_outbound(outbound_batch);
            v.requeue_dav_ops(dav_ops_batch);
            v.requeue_mail_ops(mail_ops_batch);
        }
        let mut st = state.write().await;
        st.last_sync_error = Some(err.clone());
        st.last_sync_status = "Sync error".to_string();
        return Err(err);
    }

    if let Some(kt_pub) = kt_pub_opt.as_deref().filter(|s| !s.trim().is_empty()) {
        let should_fetch_kt = full_sweep
            || !outbound_batch.is_empty()
            || prev_kt_size.is_none()
            || prev_kt_root.is_none()
            || last_kt_verified_at.is_none_or(|t| t.elapsed() >= KT_CHECKPOINT_REFRESH_INTERVAL);

        if should_fetch_kt {
            let cp = match api_client
                .fetch_and_verify_kt_checkpoint(&kt_origin, kt_pub)
                .await
            {
                Ok(c) => c,
                Err(err) => {
                    if !outbound_batch.is_empty()
                        || !dav_ops_batch.is_empty()
                        || !mail_ops_batch.is_empty()
                    {
                        let mut v = vault.write().await;
                        v.requeue_outbound(outbound_batch);
                        v.requeue_dav_ops(dav_ops_batch);
                        v.requeue_mail_ops(mail_ops_batch);
                    }
                    if let Some(retry_secs) = parse_rate_limit_error(&err) {
                        let mut st = state.write().await;
                        st.rate_limited_until =
                            Some(Instant::now() + Duration::from_secs(retry_secs));
                        st.last_sync_status =
                            format!("Paused for server rate limit (auto-syncing in {retry_secs}s)");
                        st.last_sync_error = None;
                        drop(st);
                        vault.read().await.notify_sync();
                        return Ok(since_version);
                    }
                    if is_transport_error(&err)
                        && let Some(failover_url) =
                            try_continuity_failover(&api_client, config, state).await
                    {
                        vault.read().await.notify_sync();
                        return Err(format!(
                            "Primary server unreachable; switched to continuity failover ({failover_url}): {err}"
                        ));
                    }
                    record_sync_transport_or_transient_error(state, &err, is_transport_error(&err))
                        .await;
                    return Err(err);
                }
            };
            if let Some((prev_sz, ref prev_rt)) = prev_kt_size.zip(prev_kt_root)
                && let Err(err) = api_client
                    .verify_kt_checkpoint_advance(prev_sz, prev_rt, &cp)
                    .await
            {
                if !outbound_batch.is_empty()
                    || !dav_ops_batch.is_empty()
                    || !mail_ops_batch.is_empty()
                {
                    let mut v = vault.write().await;
                    v.requeue_outbound(outbound_batch);
                    v.requeue_dav_ops(dav_ops_batch);
                    v.requeue_mail_ops(mail_ops_batch);
                }
                let mut st = state.write().await;
                st.last_sync_error = Some(err.clone());
                st.last_sync_status = "Sync error".to_string();
                return Err(err);
            }
            let verified_size = cp.tree_size;
            let verified_root = cp.root_hash.clone();
            {
                let mut st = state.write().await;
                st.kt_verified = true;
                st.kt_tree_size = Some(verified_size);
                st.kt_root_hash = Some(cp.root_hash);
                st.last_kt_verified_at = Some(Instant::now());
            }
            api_client = api_client.with_kt_trust(
                Some(kt_pub.to_string()),
                kt_origin.clone(),
                Some((verified_size, verified_root)),
            );
        } else {
            api_client = api_client.with_kt_trust(
                Some(kt_pub.to_string()),
                kt_origin.clone(),
                prev_kt_size.zip(prev_kt_root),
            );
        }
    }

    let mut tick_errors: Vec<String> = Vec::new();
    let mut tick_rate_limit_secs: Option<u64> = None;

    let mail_ops_need_sealing = mail_ops_batch.iter().any(|op| {
        matches!(
            op,
            OutboundMailOp::SaveDraft { .. } | OutboundMailOp::ImportMessage { .. }
        )
    });
    let already_checked_mailbox = state.read().await.mailbox_keys_checked;
    let needs_mailbox_keys = {
        let v = vault.read().await;
        (!v.has_private_mailbox_keys() && (full_sweep || !already_checked_mailbox))
            || ((!outbound_batch.is_empty() || mail_ops_need_sealing)
                && v.mailbox_public_key().is_none())
    };
    if subkeys.is_some() && needs_mailbox_keys {
        match api_client.get_remote_mailbox(&token).await {
            Ok(mb_json) => {
                if let Some(ref sk) = subkeys {
                    if let Some(real_username) = try_decrypt_identity_with_subkey_from_json(
                        &sk.monarch_identity_key,
                        &mb_json,
                    ) {
                        let should_heal = state
                            .read()
                            .await
                            .authenticated_user
                            .as_deref()
                            .is_none_or(is_placeholder_monarch_username);
                        if should_heal {
                            config.write().await.username = Some(real_username.clone());
                            state.write().await.authenticated_user = Some(real_username);
                        }
                    }
                    if let Some(dom) = extract_primary_domain_from_json(&mb_json) {
                        state.write().await.primary_domain = Some(dom);
                    }
                }
                if let Some(theme) = crate::client::AccountTheme::from_json_value(&mb_json) {
                    let mut st = state.write().await;
                    st.account_theme = Some(theme);
                    st.last_theme_refresh_at = Some(Instant::now());
                }
                let omr_enabled = mb_json
                    .get("mailbox")
                    .and_then(|m| m.get("private_storage"))
                    .and_then(|p| p.get("omr_ghost_pool_enabled"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                state.write().await.omr_ghost_pool_enabled = omr_enabled;
                let import_res = {
                    let mut v = vault.write().await;
                    v.import_wrapped_mailbox_keys(&mb_json)
                };
                if let Err(err) = import_res {
                    tick_errors.push(format!("Mailbox key verification failed: {err}"));
                    if !outbound_batch.is_empty() || mail_ops_need_sealing {
                        let out_requeue = std::mem::take(&mut outbound_batch);
                        let (sealing_ops, non_sealing_ops): (Vec<_>, Vec<_>) =
                            mail_ops_batch.into_iter().partition(|op| {
                                matches!(
                                    op,
                                    OutboundMailOp::SaveDraft { .. }
                                        | OutboundMailOp::ImportMessage { .. }
                                )
                            });
                        mail_ops_batch = non_sealing_ops;
                        let mut v = vault.write().await;
                        v.requeue_outbound(out_requeue);
                        v.requeue_mail_ops(sealing_ops);
                    }
                } else {
                    state.write().await.mailbox_keys_checked = true;
                }
            }
            Err(err) => {
                if let Some(retry_secs) = parse_rate_limit_error(&err) {
                    tick_rate_limit_secs = Some(retry_secs);
                }
                if !outbound_batch.is_empty() || mail_ops_need_sealing {
                    tick_errors.push(format!(
                        "Mailbox key fetch failed before outbound mail sync (will retry): {err}"
                    ));
                    let out_requeue = std::mem::take(&mut outbound_batch);
                    let (sealing_ops, non_sealing_ops): (Vec<_>, Vec<_>) =
                        mail_ops_batch.into_iter().partition(|op| {
                            matches!(
                                op,
                                OutboundMailOp::SaveDraft { .. }
                                    | OutboundMailOp::ImportMessage { .. }
                            )
                        });
                    mail_ops_batch = non_sealing_ops;
                    let mut v = vault.write().await;
                    v.requeue_outbound(out_requeue);
                    v.requeue_mail_ops(sealing_ops);
                }
            }
        }
    }

    let should_refresh_theme = {
        let st = state.read().await;
        full_sweep
            || st
                .last_theme_refresh_at
                .is_none_or(|t| t.elapsed() >= THEME_REFRESH_INTERVAL)
    };
    if should_refresh_theme {
        let now = Instant::now();
        if let Ok(me_json) = api_client.get_remote_me(&token).await {
            let fetched_theme = crate::client::AccountTheme::from_json_value(&me_json);
            let fetched_domain = extract_primary_domain_from_json(&me_json);
            let mut st = state.write().await;
            if let Some(theme) = fetched_theme {
                st.account_theme = Some(theme);
            }
            if let Some(dom) = fetched_domain {
                st.primary_domain = Some(dom);
            }
            st.last_theme_refresh_at = Some(now);
        } else {
            state.write().await.last_theme_refresh_at = Some(now);
        }
    }

    if !outbound_batch.is_empty() {
        let own_mailbox_pubkey = {
            let v = vault.read().await;
            v.mailbox_public_key().cloned()
        };
        let email_key_ref = subkeys.as_ref().map(|s| &s.email_key);
        let mut transient_failed = Vec::new();
        let mut permanent_failed = Vec::new();
        let mut last_perm_summary: Option<String> = None;
        let mut any_sent = false;
        let mut recipient_pins = {
            let st = state.read().await;
            st.pinned_e2ee_recipients.clone()
        };
        let initial_pins = recipient_pins.clone();
        for msg in outbound_batch {
            let payload = match build_outbound_email_payload_with_pins(
                &api_client,
                &token,
                email_key_ref,
                own_mailbox_pubkey.as_ref(),
                user_id,
                &msg.from,
                &msg.recipients,
                &msg.subject,
                &msg.body,
                Some(&msg.raw_rfc822),
                Some(&mut recipient_pins),
            )
            .await
            {
                Ok(p) => p,
                Err(err) => {
                    tick_errors.push(format!(
                        "Outbound email sealing/key lookup failed (will retry): {err}"
                    ));
                    transient_failed.push(msg);
                    continue;
                }
            };

            match api_client.send_remote_email(&token, &payload).await {
                Ok(_) => {
                    any_sent = true;
                }
                Err(err) => {
                    if let Some(secs) = parse_mail_send_rate_limit(&err) {
                        tick_rate_limit_secs =
                            Some(tick_rate_limit_secs.map_or(secs, |prev| prev.max(secs)));
                        tick_errors.push(format!("Outbound email rate limited: {err}"));
                        transient_failed.push(msg);
                    } else if is_permanent_mail_send_error(&err) {
                        let summary = format!(
                            "Outbound email permanently rejected (dropped from retry queue): {err}"
                        );
                        last_perm_summary = Some(summary.clone());
                        tick_errors.push(summary);
                        permanent_failed.push((msg, err));
                    } else if extract_http_status_after_prefix(&err, "mail_send_http_") == Some(402)
                    {
                        tick_errors.push(format!(
                            "Outbound email paused due to insufficient email credits (queued for retry): {err}"
                        ));
                        transient_failed.push(msg);
                    } else {
                        tick_errors.push(format!("Outbound email send failed (will retry): {err}"));
                        transient_failed.push(msg);
                    }
                }
            }
        }
        if !transient_failed.is_empty() || !permanent_failed.is_empty() {
            let mut v = vault.write().await;
            if !transient_failed.is_empty() {
                v.requeue_outbound(transient_failed);
            }
            for (msg, err) in permanent_failed {
                v.record_failed_outbound(msg, err);
            }
        }
        if recipient_pins != initial_pins {
            let vault_path = config.read().await.vault_path.clone();
            let _ = crate::keychain::save_daemon_recipient_pins(&vault_path, &recipient_pins);
            let mut st = state.write().await;
            st.pinned_e2ee_recipients = recipient_pins;
        }
        {
            let mut st = state.write().await;
            if let Some(perm_msg) = last_perm_summary {
                st.last_permanent_outbound_error = Some(perm_msg);
            } else if any_sent && tick_errors.is_empty() {
                st.last_permanent_outbound_error = None;
            }
        }
    }

    let mut just_uploaded_soma_pub_ids: HashSet<String> = HashSet::new();
    let mut just_uploaded_calendar_event_ids: HashSet<String> = HashSet::new();
    let mut just_uploaded_contact_ids: HashSet<String> = HashSet::new();
    let mut just_uploaded_engram_ids: HashSet<String> = HashSet::new();
    let now_date = utc_http_date();

    if !dav_ops_batch.is_empty() {
        let (need_soma_disc, need_cal_disc, need_cnt_disc, need_engram_disc) = {
            let st = state.read().await;
            let mut need_soma = false;
            let mut need_cal = false;
            let mut need_cnt = false;
            let mut need_engram = false;
            for op in &dav_ops_batch {
                match op {
                    OutboundDavOp::Delete { path } => {
                        if subkeys.is_some()
                            && path.starts_with("/files/")
                            && !st.soma_path_to_public_id.contains_key(path)
                        {
                            need_soma = true;
                        } else if subkeys.is_some()
                            && path.starts_with("/calendars/")
                            && !st.calendar_path_to_event_id.contains_key(path)
                        {
                            need_cal = true;
                        } else if subkeys.is_some()
                            && (path.starts_with("/contacts/")
                                || path.starts_with("/addressbooks/"))
                            && !st.contact_path_to_id.contains_key(path)
                        {
                            need_cnt = true;
                        } else if path.starts_with("/engram/")
                            && !st.engram_path_to_source_id.contains_key(path)
                        {
                            need_engram = true;
                        }
                    }
                    OutboundDavOp::DeleteCol { path } => {
                        if subkeys.is_some()
                            && let Some(rel) = path.strip_prefix("/files/")
                        {
                            let clean_rel = rel.trim_matches('/');
                            if !clean_rel.is_empty()
                                && !st.soma_local_to_server_folder.contains_key(clean_rel)
                            {
                                need_soma = true;
                            }
                        } else if let Some(rel) = path.strip_prefix("/engram/") {
                            let clean_rel = rel.trim_matches('/');
                            if !clean_rel.is_empty()
                                && !clean_rel.contains('/')
                                && !clean_rel.eq_ignore_ascii_case("inbox")
                                && !st
                                    .engram_project_name_to_id
                                    .contains_key(&clean_rel.to_lowercase())
                            {
                                need_engram = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            (need_soma, need_cal, need_cnt, need_engram)
        };

        if need_soma_disc || need_cal_disc || need_cnt_disc || need_engram_disc {
            vault.write().await.requeue_dav_ops(dav_ops_batch);
            let pre_ctx = InboundSyncContext {
                api_client: &api_client,
                vault,
                state,
                token: &token,
                username: &username,
                subkeys: subkeys.as_ref(),
                user_id,
                now_date: &now_date,
            };
            if need_soma_disc {
                let mut pre_soma_folders = std::collections::HashMap::new();
                let _ = sync_soma_library_via_api(
                    &pre_ctx,
                    &mut pre_soma_folders,
                    &just_uploaded_soma_pub_ids,
                )
                .await;
            }
            if need_cal_disc {
                let _ = sync_calendars_via_api(&pre_ctx, &just_uploaded_calendar_event_ids).await;
            }
            if need_cnt_disc {
                let _ = sync_contacts_via_api(&pre_ctx, &just_uploaded_contact_ids).await;
            }
            if need_engram_disc {
                let _ = sync_engram_via_api(&pre_ctx, &just_uploaded_engram_ids).await;
            }
            dav_ops_batch = vault.write().await.drain_dav_ops();
        }
    }

    if !dav_ops_batch.is_empty() {
        let mut retry_dav_ops = Vec::new();
        for op in dav_ops_batch {
            match flush_outbound_dav_op(
                &api_client,
                vault,
                state,
                &token,
                &username,
                user_id,
                subkeys.as_ref(),
                &op,
            )
            .await
            {
                Ok(OutboundDavUploaded::SomaFile(uploaded_pub_id)) => {
                    just_uploaded_soma_pub_ids.insert(uploaded_pub_id.clone());
                    state
                        .write()
                        .await
                        .synced_soma_public_ids
                        .insert(uploaded_pub_id);
                }
                Ok(OutboundDavUploaded::CalendarEvent(uploaded_ev_id)) => {
                    just_uploaded_calendar_event_ids.insert(uploaded_ev_id.clone());
                    state
                        .write()
                        .await
                        .synced_calendar_event_ids
                        .insert(uploaded_ev_id);
                }
                Ok(OutboundDavUploaded::Contact(uploaded_cnt_id)) => {
                    just_uploaded_contact_ids.insert(uploaded_cnt_id.clone());
                    state
                        .write()
                        .await
                        .synced_contact_ids
                        .insert(uploaded_cnt_id);
                }
                Ok(OutboundDavUploaded::EngramNote(uploaded_engram_id)) => {
                    just_uploaded_engram_ids.insert(uploaded_engram_id.clone());
                    state
                        .write()
                        .await
                        .synced_engram_source_ids
                        .insert(uploaded_engram_id);
                }
                Ok(OutboundDavUploaded::None) => {}
                Err(err) => {
                    if is_transient_dav_sync_error(&err) {
                        tick_errors.push(format!("DAV sync failed (will retry): {err}"));
                        retry_dav_ops.push(op);
                    } else {
                        tick_errors.push(format!("DAV sync rejected: {err}"));
                    }
                }
            }
        }
        if !retry_dav_ops.is_empty() {
            vault.write().await.requeue_dav_ops(retry_dav_ops);
        }
    }

    if !mail_ops_batch.is_empty() {
        let own_mailbox_pubkey = {
            let v = vault.read().await;
            v.mailbox_public_key().cloned()
        };
        let email_key_ref = subkeys.as_ref().map(|s| &s.email_key);
        let mut id_remap: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut retry_mail_ops = Vec::new();

        let mail_flush_ctx = OutboundMailFlushCtx {
            api_client: &api_client,
            vault,
            state,
            token: &token,
            email_key: email_key_ref,
            own_mailbox_pubkey: own_mailbox_pubkey.as_ref(),
            user_id,
        };
        for op in mail_ops_batch {
            match flush_outbound_mail_op(&mail_flush_ctx, &mut id_remap, &op).await {
                Ok(()) => {}
                Err(err) => {
                    if is_transient_mail_op_error(&err) {
                        tick_errors.push(format!("Mail state sync failed (will retry): {err}"));
                        retry_mail_ops.push(op);
                    } else {
                        tick_errors.push(format!("Mail state sync rejected: {err}"));
                    }
                }
            }
        }
        if !retry_mail_ops.is_empty() {
            vault.write().await.requeue_mail_ops(retry_mail_ops);
        }
    }

    let mut latest_version = since_version;

    let inbound_ctx = InboundSyncContext {
        api_client: &api_client,
        vault,
        state,
        token: &token,
        username: &username,
        subkeys: subkeys.as_ref(),
        user_id,
        now_date: &now_date,
    };

    let changes_opt = match api_client.get_sync_changes(&token, since_version).await {
        Ok(cj) => {
            if let Some(ver) = extract_sync_cursor_version(&cj) {
                latest_version = ver;
            }
            Some(cj)
        }
        Err(err) => {
            if let Some(retry_secs) = parse_rate_limit_error(&err) {
                adopt_refreshed_token(&api_client, config, state).await;
                let mut st = state.write().await;
                st.rate_limited_until = Some(Instant::now() + Duration::from_secs(retry_secs));
                st.last_sync_status =
                    format!("Paused for server rate limit (auto-syncing in {retry_secs}s)");
                st.last_sync_error = None;
                drop(st);
                vault.read().await.notify_sync();
                return Ok(latest_version);
            }
            if is_auth_unauthorized_error(&err) {
                record_sync_auth_expired(state).await;
                return Err(err);
            }
            if is_endpoint_unavailable_error(&err) {
                None
            } else {
                if is_transport_error(&err)
                    && let Some(failover_url) =
                        try_continuity_failover(&api_client, config, state).await
                {
                    vault.read().await.notify_sync();
                    return Err(format!(
                        "Primary server unreachable; switched to continuity failover ({failover_url}): {err}"
                    ));
                }
                record_sync_transport_or_transient_error(state, &err, is_transport_error(&err))
                    .await;
                return Err(err);
            }
        }
    };

    if newly_created_client
        && let Err(err) = api_client.fetch_and_pin_continuity_manifest().await
        && err.contains("continuity_manifest_verification_failed")
    {
        eprintln!("elektrined warning: {err}");
        if try_continuity_failover(&api_client, config, state)
            .await
            .is_some()
        {
            vault.read().await.notify_sync();
        }
    }

    let server_mail_token = changes_opt
        .as_ref()
        .and_then(|cj| extract_state_token(cj, "mail"));
    let server_soma_token = changes_opt
        .as_ref()
        .and_then(|cj| extract_state_token(cj, "soma"));
    let server_calendar_token = changes_opt
        .as_ref()
        .and_then(|cj| extract_state_token(cj, "calendar"));
    let server_contacts_token = changes_opt
        .as_ref()
        .and_then(|cj| extract_state_token(cj, "contacts"));
    let server_engram_token = changes_opt
        .as_ref()
        .and_then(|cj| extract_state_token(cj, "engram"));

    let has_server_dav_tokens = server_soma_token.is_some()
        || server_calendar_token.is_some()
        || server_contacts_token.is_some()
        || server_engram_token.is_some();

    let had_dav_uploads = !just_uploaded_soma_pub_ids.is_empty()
        || !just_uploaded_calendar_event_ids.is_empty()
        || !just_uploaded_contact_ids.is_empty()
        || !just_uploaded_engram_ids.is_empty();

    let changes_indicate_dav_activity = match changes_opt.as_ref() {
        None => true,
        Some(cj) => {
            cj.get("calendar")
                .is_some_and(|v| !extract_candidate_items(v, &["events", "items"]).is_empty())
                || cj
                    .get("contacts")
                    .is_some_and(|v| !extract_candidate_items(v, &["contacts", "items"]).is_empty())
                || cj.get("soma").or_else(|| cj.get("drive")).is_some_and(|v| {
                    let (f, fi) = extract_soma_candidates(v);
                    !f.is_empty() || !fi.is_empty()
                })
                || cj["changes"].as_array().is_some_and(|arr| {
                    arr.iter().any(|ch| {
                        matches!(
                            classify_sync_change(ch),
                            Some(
                                SyncChangeCategory::Calendar
                                    | SyncChangeCategory::Contacts
                                    | SyncChangeCategory::SomaFolder
                                    | SyncChangeCategory::SomaFile
                            )
                        )
                    })
                })
        }
    };

    let (run_soma_sweep, run_calendar_sweep, run_contacts_sweep, run_engram_sweep) = {
        let st = state.read().await;
        if has_server_dav_tokens {
            let periodic_reconcile = st
                .last_full_dav_sweep_at
                .is_none_or(|t| t.elapsed() >= DAV_STATE_RECONCILE_INTERVAL);
            let run_soma = full_sweep
                || !just_uploaded_soma_pub_ids.is_empty()
                || periodic_reconcile
                || server_soma_token
                    .as_deref()
                    .is_none_or(|tok| st.last_soma_state_token.as_deref() != Some(tok));
            let run_cal = full_sweep
                || !just_uploaded_calendar_event_ids.is_empty()
                || periodic_reconcile
                || server_calendar_token
                    .as_deref()
                    .is_none_or(|tok| st.last_calendar_state_token.as_deref() != Some(tok));
            let run_cnt = full_sweep
                || !just_uploaded_contact_ids.is_empty()
                || periodic_reconcile
                || server_contacts_token
                    .as_deref()
                    .is_none_or(|tok| st.last_contacts_state_token.as_deref() != Some(tok));
            let run_engram = full_sweep
                || !just_uploaded_engram_ids.is_empty()
                || periodic_reconcile
                || server_engram_token
                    .as_deref()
                    .is_none_or(|tok| st.last_engram_state_token.as_deref() != Some(tok));
            (run_soma, run_cal, run_cnt, run_engram)
        } else {
            let run_all = full_sweep
                || since_version == 0
                || had_dav_uploads
                || changes_indicate_dav_activity
                || st
                    .last_full_dav_sweep_at
                    .is_none_or(|t| t.elapsed() >= DAV_FALLBACK_SWEEP_INTERVAL);
            (run_all, run_all, run_all, run_all)
        }
    };

    let mut soma_folder_paths: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let soma_api_authoritative = if run_soma_sweep {
        let ok = sync_soma_library_via_api(
            &inbound_ctx,
            &mut soma_folder_paths,
            &just_uploaded_soma_pub_ids,
        )
        .await;
        if ok && let Some(ref tok) = server_soma_token {
            state.write().await.last_soma_state_token = Some(tok.clone());
        }
        ok
    } else {
        true
    };
    let calendar_api_authoritative = if run_calendar_sweep {
        let ok = sync_calendars_via_api(&inbound_ctx, &just_uploaded_calendar_event_ids).await;
        if ok && let Some(ref tok) = server_calendar_token {
            state.write().await.last_calendar_state_token = Some(tok.clone());
        }
        ok
    } else {
        state.read().await.calendar_api_available
    };
    let contacts_api_authoritative = if run_contacts_sweep {
        let ok = sync_contacts_via_api(&inbound_ctx, &just_uploaded_contact_ids).await;
        if ok && let Some(ref tok) = server_contacts_token {
            state.write().await.last_contacts_state_token = Some(tok.clone());
        }
        ok
    } else {
        state.read().await.contacts_api_available
    };
    if run_engram_sweep {
        let ok = sync_engram_via_api(&inbound_ctx, &just_uploaded_engram_ids).await;
        if ok && let Some(ref tok) = server_engram_token {
            state.write().await.last_engram_state_token = Some(tok.clone());
        }
    }
    if run_soma_sweep && run_calendar_sweep && run_contacts_sweep && run_engram_sweep {
        state.write().await.last_full_dav_sweep_at = Some(Instant::now());
    }

    if let Some(changes_json) = changes_opt {
        let mut handled_change_keys: HashSet<String> = HashSet::new();

        if !calendar_api_authoritative && let Some(cal_section) = changes_json.get("calendar") {
            for item in extract_candidate_items(cal_section, &["events", "items"]) {
                sync_inbound_calendar_item(&inbound_ctx, item, &mut handled_change_keys).await;
            }
        }

        if !contacts_api_authoritative && let Some(contacts_section) = changes_json.get("contacts")
        {
            for item in extract_candidate_items(contacts_section, &["contacts", "items"]) {
                sync_inbound_contact_item(&inbound_ctx, item, &mut handled_change_keys).await;
            }
        }

        if !soma_api_authoritative
            && let Some(soma_section) = changes_json
                .get("soma")
                .or_else(|| changes_json.get("drive"))
        {
            let (folders, files) = extract_soma_candidates(soma_section);
            for folder_item in folders {
                sync_inbound_soma_folder(
                    &inbound_ctx,
                    folder_item,
                    &mut soma_folder_paths,
                    &mut handled_change_keys,
                )
                .await;
            }
            for file_item in files {
                sync_inbound_soma_file(
                    &inbound_ctx,
                    file_item,
                    &soma_folder_paths,
                    &mut handled_change_keys,
                )
                .await;
            }
        }

        if let Some(changes_arr) = changes_json["changes"].as_array() {
            for change in changes_arr {
                if change_already_handled(change, &handled_change_keys) {
                    continue;
                }
                match classify_sync_change(change) {
                    Some(SyncChangeCategory::Calendar) if !calendar_api_authoritative => {
                        sync_inbound_calendar_item(&inbound_ctx, change, &mut handled_change_keys)
                            .await;
                    }
                    Some(SyncChangeCategory::Calendar) => {}
                    Some(SyncChangeCategory::Contacts) if !contacts_api_authoritative => {
                        sync_inbound_contact_item(&inbound_ctx, change, &mut handled_change_keys)
                            .await;
                    }
                    Some(SyncChangeCategory::Contacts) => {}
                    Some(SyncChangeCategory::SomaFolder) if !soma_api_authoritative => {
                        sync_inbound_soma_folder(
                            &inbound_ctx,
                            change,
                            &mut soma_folder_paths,
                            &mut handled_change_keys,
                        )
                        .await;
                    }
                    Some(SyncChangeCategory::SomaFile) if !soma_api_authoritative => {
                        sync_inbound_soma_file(
                            &inbound_ctx,
                            change,
                            &soma_folder_paths,
                            &mut handled_change_keys,
                        )
                        .await;
                    }
                    _ => {}
                }
            }
        }
    }

    let run_mail_sweep = {
        let st = state.read().await;
        let now = Instant::now();
        if full_sweep || had_outbound_or_mail_ops || st.has_due_preview_retries(now) {
            true
        } else if let Some(ref srv_tok) = server_mail_token {
            let token_unchanged = st.last_mail_state_token.as_deref() == Some(srv_tok.as_str());
            let recently_reconciled = st
                .last_mail_reconcile_at
                .is_some_and(|t| t.elapsed() < MAIL_STATE_RECONCILE_INTERVAL);
            !(token_unchanged && recently_reconciled)
        } else {
            true
        }
    };

    if full_sweep {
        state.write().await.preview_retry_schedule.clear();
    }

    let mut detail_fetches_remaining: usize = 25;

    let mut folders_to_sync: Vec<(String, String, bool)> = vec![
        ("inbox".to_string(), "INBOX".to_string(), true),
        ("sent".to_string(), "Sent".to_string(), true),
        ("drafts".to_string(), "Drafts".to_string(), true),
        ("trash".to_string(), "Trash".to_string(), true),
        ("archived".to_string(), "Archive".to_string(), true),
        ("spam".to_string(), "Spam".to_string(), true),
        ("feed".to_string(), "Feed".to_string(), false),
        ("ledger".to_string(), "Ledger".to_string(), false),
        ("stack".to_string(), "Stack".to_string(), false),
    ];

    let mut folder_meta_authoritative = false;
    let mut mail_sweep_clean = false;
    if run_mail_sweep {
        match api_client.list_remote_email_folders(&token).await {
            Ok(folder_meta) => {
                folder_meta_authoritative = true;
                let mut new_custom_map = std::collections::HashMap::new();
                for cf in &folder_meta.folders {
                    let clean_name = cf.name.trim();
                    if !clean_name.is_empty() {
                        new_custom_map.insert(clean_name.to_ascii_lowercase(), cf.id);
                        folders_to_sync.push((
                            format!("folder:{}", cf.id),
                            clean_name.to_string(),
                            true,
                        ));
                    }
                }
                for cat in &folder_meta.categories {
                    for (rf, _, always) in &mut folders_to_sync {
                        if rf.eq_ignore_ascii_case(cat) {
                            *always = true;
                        }
                    }
                }
                let stale_custom_names: Vec<String> = {
                    let mut st = state.write().await;
                    let prev_keys: Vec<String> =
                        st.remote_custom_folder_ids.keys().cloned().collect();
                    st.remote_custom_folder_ids = new_custom_map.clone();
                    prev_keys
                        .into_iter()
                        .filter(|k| !new_custom_map.contains_key(k))
                        .collect()
                };
                {
                    let mut v = vault.write().await;
                    for cf in &folder_meta.folders {
                        let clean_name = cf.name.trim();
                        if !clean_name.is_empty() {
                            v.create_folder(clean_name);
                        }
                    }
                    for stale_low in stale_custom_names {
                        let matching_local: Vec<String> = v
                            .folders
                            .keys()
                            .filter(|k| k.to_ascii_lowercase() == stale_low)
                            .cloned()
                            .collect();
                        for name in matching_local {
                            let _ = v.delete_folder(&name);
                        }
                    }
                }
            }
            Err(err) => {
                if let Some(retry_secs) = parse_rate_limit_error(&err) {
                    tick_rate_limit_secs = Some(retry_secs);
                } else if is_auth_unauthorized_error(&err) {
                    record_sync_auth_expired(state).await;
                    return Err(err);
                }
            }
        }
    }

    let mut placed_in_tick: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut complete_folder_snapshots: Vec<(String, HashSet<String>)> = Vec::new();
    let mut mail_folder_fetch_had_error = false;

    if run_mail_sweep && tick_rate_limit_secs.is_none() {
        for (remote_folder_str, local_folder_str, always_present) in &folders_to_sync {
            let remote_folder = remote_folder_str.as_str();
            let local_folder = local_folder_str.as_str();
            if folder_meta_authoritative && !*always_present {
                let exists_locally = {
                    let v = vault.read().await;
                    let resolved = v.resolve_folder_name(local_folder);
                    v.folders.contains_key(&resolved)
                };
                if !exists_locally {
                    continue;
                }
            }
            let list_res = api_client
                .fetch_remote_emails(&token, remote_folder, Some(1), Some(100))
                .await;

            let mut list = match list_res {
                Ok(l) => l,
                Err(e) => {
                    if let Some(retry_secs) = parse_rate_limit_error(&e) {
                        tick_rate_limit_secs = Some(retry_secs);
                        mail_folder_fetch_had_error = true;
                        break;
                    }
                    if is_auth_unauthorized_error(&e) {
                        record_sync_auth_expired(state).await;
                        return Err(e);
                    }
                    if is_transport_error(&e) {
                        if let Some(failover_url) =
                            try_continuity_failover(&api_client, config, state).await
                        {
                            vault.read().await.notify_sync();
                            return Err(format!(
                                "Primary server unreachable; switched to continuity failover ({failover_url}): {e}"
                            ));
                        }
                        record_sync_transport_or_transient_error(state, &e, true).await;
                        return Err(e);
                    }
                    if remote_folder == "inbox" {
                        record_sync_transport_or_transient_error(state, &e, false).await;
                        return Err(e);
                    }
                    mail_folder_fetch_had_error = true;
                    continue;
                }
            };

            let server_echoed_folder = list
                .folder
                .as_deref()
                .is_some_and(|f| f.eq_ignore_ascii_case(remote_folder));

            let mut current_page: u32 = 1;
            while list.has_next && current_page < 10 {
                current_page += 1;
                match api_client
                    .fetch_remote_emails(&token, remote_folder, Some(current_page), Some(100))
                    .await
                {
                    Ok(next_page) => {
                        list.has_next = next_page.has_next;
                        if next_page.emails.is_empty() {
                            list.has_next = false;
                            break;
                        }
                        list.emails.extend(next_page.emails);
                    }
                    Err(e) => {
                        if let Some(retry_secs) = parse_rate_limit_error(&e) {
                            tick_rate_limit_secs = Some(retry_secs);
                        }
                        break;
                    }
                }
            }

            if !*always_present && list.emails.is_empty() {
                let exists_locally = {
                    let v = vault.read().await;
                    let resolved = v.resolve_folder_name(local_folder);
                    v.folders.contains_key(&resolved)
                };
                if !exists_locally {
                    continue;
                }
            }

            {
                let mut v = vault.write().await;
                let resolved = v.resolve_folder_name(local_folder);
                if !v.folders.contains_key(&resolved) {
                    v.create_folder(local_folder);
                }
            }

            let mut folder_remote_ids: HashSet<String> = HashSet::new();

            for summary in list.emails {
                if !server_echoed_folder
                    && remote_folder != "inbox"
                    && placed_in_tick.contains_key(&summary.id)
                    && !summary_matches_non_inbox_folder(&summary, remote_folder)
                {
                    continue;
                }
                placed_in_tick.insert(summary.id.clone(), local_folder.to_string());
                folder_remote_ids.insert(summary.id.clone());

                let desired_flags = desired_imap_flags_from_summary(&summary, local_folder);

                let (
                    existing_placeholder,
                    existing_is_encrypted_envelope_placeholder,
                    existing_is_inline_pgp_placeholder,
                    mut already_stored,
                    existing_elsewhere,
                    has_pending_op,
                    has_decrypt_keys,
                ) = {
                    let v = vault.read().await;
                    let existing = v.get_mail_ref(local_folder, &summary.id);
                    let elsewhere = if existing.is_none() {
                        v.find_mail_anywhere_ref(&summary.id).map(|(_, m)| m)
                    } else {
                        None
                    };
                    let check_ref = existing.or(elsewhere);
                    let is_encrypted_envelope_placeholder = check_ref.is_some_and(|m| {
                        m.subject == "Encrypted message"
                            || m.from == "Encrypted sender"
                            || m.to == "Encrypted recipients"
                    });
                    let (is_inline_pgp_placeholder, missing_expected_attachments) = match check_ref
                    {
                        Some(m) => match v.unseal_mail_content(m) {
                            Ok((mut plain, mut html, mut atts)) => {
                                let pgp = plain.contains("-----BEGIN PGP MESSAGE-----");
                                let missing_atts =
                                    summary.has_attachments == Some(true) && atts.is_empty();
                                zeroize::Zeroize::zeroize(&mut plain);
                                if let Some(ref mut h) = html {
                                    zeroize::Zeroize::zeroize(h);
                                }
                                for att in &mut atts {
                                    zeroize::Zeroize::zeroize(&mut att.filename);
                                    zeroize::Zeroize::zeroize(&mut att.content_type);
                                    zeroize::Zeroize::zeroize(&mut att.data);
                                }
                                (pgp, missing_atts)
                            }
                            Err(_) => (false, false),
                        },
                        None => (false, false),
                    };
                    let is_content_placeholder = is_encrypted_envelope_placeholder
                        || is_inline_pgp_placeholder
                        || check_ref.is_some_and(|m| {
                            (m.subject.contains("=?") && m.subject.contains("?="))
                                || (m.from.contains("=?") && m.from.contains("?="))
                                || (m.to.contains("=?") && m.to.contains("?="))
                        });
                    let is_placeholder = is_content_placeholder || missing_expected_attachments;
                    let has_keys = v.has_private_mailbox_keys() || subkeys.is_some();
                    (
                        is_placeholder,
                        is_encrypted_envelope_placeholder,
                        is_inline_pgp_placeholder,
                        existing.is_some(),
                        elsewhere.is_some(),
                        v.has_pending_mail_op_for_id(&summary.id),
                        has_keys,
                    )
                };
                let revision_marker = email_revision_marker(local_folder, &summary);
                let (was_preview_only, draft_updated_on_server) = {
                    let st = state.read().await;
                    let preview = st.preview_only_ids.contains(&summary.id);
                    let draft_changed = local_folder == "Drafts"
                        && !has_pending_op
                        && revision_marker.as_deref().is_some_and(|new_rev| {
                            st.synced_email_updated_at
                                .get(&summary.id)
                                .is_some_and(|prev_rev| prev_rev != new_rev)
                        });
                    (preview, draft_changed)
                };

                if existing_elsewhere && !has_pending_op {
                    let mut v = vault.write().await;
                    v.relocate_mail_to_folder(&summary.id, local_folder, desired_flags.clone());
                    if v.has_mail_id(local_folder, &summary.id) {
                        already_stored = true;
                    }
                } else if already_stored && !has_pending_op {
                    let mut v = vault.write().await;
                    let updated_flags =
                        v.get_mail_ref(local_folder, &summary.id).and_then(|curr| {
                            let mut merged = curr.flags.clone();
                            for sys in ["\\Seen", "\\Flagged", "\\Answered", "\\Draft"] {
                                if desired_flags.contains(sys) {
                                    merged.insert(sys.to_string());
                                } else {
                                    merged.remove(sys);
                                }
                            }
                            if merged != curr.flags {
                                Some(merged)
                            } else {
                                None
                            }
                        });
                    if let Some(merged) = updated_flags {
                        v.set_mail_flags_in_folder(local_folder, &summary.id, merged);
                    }
                }

                let already_in_place = (already_stored || (existing_elsewhere && !has_pending_op))
                    && local_folder != "Drafts";
                let needs_redecrypt = (existing_placeholder && has_decrypt_keys)
                    || was_preview_only
                    || draft_updated_on_server;
                if (already_in_place
                    || (already_stored && local_folder == "Drafts" && has_pending_op))
                    && !needs_redecrypt
                {
                    let mut st = state.write().await;
                    if let Some(ref rev) = revision_marker {
                        st.synced_email_updated_at
                            .entry(summary.id.clone())
                            .or_insert_with(|| rev.clone());
                    }
                    st.synced_email_ids.insert(summary.id);
                    continue;
                }
                if already_stored && local_folder == "Drafts" && !needs_redecrypt {
                    let mut st = state.write().await;
                    if let Some(ref rev) = revision_marker {
                        st.synced_email_updated_at
                            .entry(summary.id.clone())
                            .or_insert_with(|| rev.clone());
                    }
                    st.synced_email_ids.insert(summary.id);
                    continue;
                }

                let is_encrypted_row = summary.client_encrypted_payload.is_some()
                    || summary.client_encrypted_preview.is_some()
                    || summary.subject == "Encrypted message";
                let summary_has_full_body = if is_encrypted_row {
                    summary.client_encrypted_payload.is_some()
                } else {
                    summary.text_body.is_some()
                        || summary.html_body.is_some()
                        || summary.body.is_some()
                };
                let needs_attachment_detail = summary.has_attachments == Some(true);

                let detail_opt = if (!summary_has_full_body
                    || needs_attachment_detail
                    || draft_updated_on_server)
                    && detail_fetches_remaining > 0
                {
                    detail_fetches_remaining -= 1;
                    match api_client.get_remote_email(&token, &summary.id).await {
                        Ok(val) => Some(val),
                        Err(err) => {
                            if let Some(retry_secs) = parse_rate_limit_error(&err) {
                                detail_fetches_remaining = 0;
                                tick_rate_limit_secs = Some(retry_secs);
                                let mut st = state.write().await;
                                st.rate_limited_until =
                                    Some(Instant::now() + Duration::from_secs(retry_secs));
                            }
                            None
                        }
                    }
                } else {
                    None
                };
                let detail_root = detail_opt.as_ref().and_then(|d| d.get("email").or(Some(d)));

                let enc_payload_val = detail_root
                    .and_then(|d| d.get("client_encrypted_payload"))
                    .filter(|v| !v.is_null())
                    .or(summary.client_encrypted_payload.as_ref());

                let enc_preview_val = detail_root
                    .and_then(|d| d.get("client_encrypted_preview"))
                    .filter(|v| !v.is_null())
                    .or(summary.client_encrypted_preview.as_ref());

                let is_encrypted_row = is_encrypted_row
                    || enc_payload_val.is_some()
                    || enc_preview_val.is_some()
                    || detail_root
                        .and_then(|d| d.get("subject"))
                        .and_then(|v| v.as_str())
                        == Some("Encrypted message");
                let strict_encrypted = is_encrypted_row && subkeys.is_some();

                let (
                    mut from_addr,
                    mut to_addr,
                    mut subject,
                    mut body_plaintext,
                    mut body_html,
                    mut extra_headers,
                ) = if strict_encrypted {
                    (
                        "Encrypted sender".to_string(),
                        "Encrypted recipients".to_string(),
                        "Encrypted message".to_string(),
                        String::new(),
                        None,
                        ExtraMailHeaders::default(),
                    )
                } else {
                    let summary_plain = summary
                        .text_body
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .or_else(|| summary.body.as_deref().filter(|s| !s.is_empty()));
                    let summary_html = summary.html_body.as_deref().filter(|s| !s.is_empty());
                    let plain = detail_root
                        .and_then(|d| {
                            d.get("text_body")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .or_else(|| {
                                    d.get("body")
                                        .and_then(|v| v.as_str())
                                        .filter(|s| !s.is_empty())
                                })
                        })
                        .or(summary_plain)
                        .unwrap_or("")
                        .to_string();
                    let html = detail_root
                        .and_then(|d| {
                            d.get("html_body")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                        })
                        .or(summary_html)
                        .map(str::to_string);
                    let headers = ExtraMailHeaders {
                        cc: crate::vault::strip_placeholder_recipients(
                            detail_root
                                .and_then(|d| d.get("cc"))
                                .and_then(|v| v.as_str())
                                .map(str::to_string),
                        ),
                        bcc: crate::vault::strip_placeholder_recipients(
                            detail_root
                                .and_then(|d| d.get("bcc"))
                                .and_then(|v| v.as_str())
                                .map(str::to_string),
                        ),
                        message_id: detail_root
                            .and_then(|d| d.get("message_id"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                        in_reply_to: detail_root
                            .and_then(|d| d.get("in_reply_to"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                        references: detail_root
                            .and_then(|d| d.get("references"))
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string),
                        raw_rfc822: None,
                    };
                    (
                        summary.from.clone(),
                        summary.to.clone(),
                        summary.subject.clone(),
                        plain,
                        html,
                        headers,
                    )
                };
                let mut date = summary
                    .inserted_at
                    .clone()
                    .unwrap_or_else(|| now_date.clone());
                let mut attachments = Vec::new();
                let mut decrypted_bytes_opt: Option<Vec<u8>> = None;
                let mut decrypted_full_payload = false;

                if let Some(enc_val) = enc_payload_val {
                    decrypted_bytes_opt = try_decrypt_remote_mail_envelope(
                        vault,
                        subkeys.as_ref(),
                        user_id,
                        &summary.id,
                        enc_val,
                        "message",
                    )
                    .await;
                    decrypted_full_payload = decrypted_bytes_opt.is_some();
                }

                if decrypted_bytes_opt.is_none()
                    && let Some(prev_val) = enc_preview_val
                {
                    decrypted_bytes_opt = try_decrypt_remote_mail_envelope(
                        vault,
                        subkeys.as_ref(),
                        user_id,
                        &summary.id,
                        prev_val,
                        "preview",
                    )
                    .await;
                }

                let decrypted_primary_envelope = decrypted_bytes_opt.is_some();
                let mut did_decrypt = decrypted_primary_envelope;
                let failed_zk_decrypt = strict_encrypted && !did_decrypt;
                if failed_zk_decrypt {
                    if already_stored {
                        if was_preview_only {
                            state.write().await.record_preview_retry(&summary.id);
                        }
                        continue;
                    }
                    from_addr = "Encrypted sender".to_string();
                    to_addr = "Encrypted recipients".to_string();
                    subject = "Encrypted message".to_string();
                    body_plaintext = "[Encrypted message - decryption unavailable]".to_string();
                    body_html = None;
                    attachments.clear();
                    extra_headers = ExtraMailHeaders::default();
                }
                if let Some(plain_bytes) = decrypted_bytes_opt {
                    from_addr = "Encrypted sender".to_string();
                    to_addr = "Encrypted recipients".to_string();
                    subject = "Encrypted message".to_string();
                    body_plaintext.clear();
                    body_html = None;
                    extra_headers = ExtraMailHeaders::default();

                    if let Ok(dec_mail) =
                        serde_json::from_slice::<DecryptedMailEnvelope>(&plain_bytes)
                    {
                        if let Some(f) = dec_mail.from.filter(|s| {
                            !s.trim().is_empty() && !crate::vault::is_placeholder_sender(s)
                        }) {
                            from_addr = f;
                        }
                        if let Some(t) = crate::vault::strip_placeholder_recipients(dec_mail.to) {
                            to_addr = t;
                        }
                        extra_headers.cc = crate::vault::strip_placeholder_recipients(dec_mail.cc);
                        extra_headers.bcc =
                            crate::vault::strip_placeholder_recipients(dec_mail.bcc);
                        if let Some(mid) = dec_mail.message_id.filter(|s| !s.is_empty()) {
                            extra_headers.message_id = Some(mid);
                        }
                        if let Some(irt) = dec_mail.in_reply_to.filter(|s| !s.is_empty()) {
                            extra_headers.in_reply_to = Some(irt);
                        }
                        if let Some(refs) = dec_mail.references.filter(|s| !s.is_empty()) {
                            extra_headers.references = Some(refs);
                        }
                        if let Some(s) = dec_mail.subject.filter(|s| !s.is_empty()) {
                            subject = s;
                        }
                        if let Some(dt) = dec_mail.date.filter(|s| !s.is_empty()) {
                            date = dt;
                        }
                        if decrypted_full_payload {
                            if let Some(h) = dec_mail.html_body.filter(|s| !s.is_empty()) {
                                body_html = Some(h);
                            }
                            let dec_plain = dec_mail
                                .text_body
                                .filter(|s| !s.is_empty())
                                .or_else(|| dec_mail.body.filter(|s| !s.is_empty()));
                            if let Some(b) = dec_plain {
                                body_plaintext = b;
                            } else if body_html.is_some() {
                                body_plaintext.clear();
                            } else if let Some(snip) = dec_mail.snippet.filter(|s| !s.is_empty()) {
                                body_plaintext = snip;
                            }
                            for att in dec_mail.attachments {
                                if let Some(data_b64) = att.data
                                    && let Ok(bytes) = BASE64_STANDARD.decode(data_b64.trim())
                                {
                                    attachments.push(Attachment {
                                        filename: att
                                            .filename
                                            .unwrap_or_else(|| "attachment.bin".to_string()),
                                        content_type: att.content_type.unwrap_or_else(|| {
                                            "application/octet-stream".to_string()
                                        }),
                                        data: bytes,
                                    });
                                }
                            }
                        } else {
                            body_html = None;
                            body_plaintext = dec_mail
                                .snippet
                                .filter(|s| !s.is_empty())
                                .unwrap_or_else(|| {
                                    "[Encrypted message - preview only]".to_string()
                                });
                        }
                    } else if let Ok(raw_text) = String::from_utf8(plain_bytes) {
                        body_plaintext = raw_text;
                    }
                }

                if body_plaintext.contains("-----BEGIN PGP MESSAGE-----") {
                    let opened_pgp = {
                        let v = vault.read().await;
                        v.try_decrypt_inline_openpgp(&body_plaintext)
                    };
                    if let Some((pgp_subject, pgp_body, pgp_html, pgp_attachments)) = opened_pgp {
                        did_decrypt = true;
                        body_plaintext = pgp_body;
                        body_html = pgp_html;
                        attachments = pgp_attachments;
                        if (subject.is_empty()
                            || subject == "Encrypted message"
                            || subject == "..."
                            || subject == "(No Subject)")
                            && let Some(inner_subj) = pgp_subject
                        {
                            subject = inner_subj;
                        }
                    }
                }

                if body_html.is_none()
                    && let Some((unwrapped_plain, unwrapped_html, unwrapped_atts)) =
                        crate::vault::unwrap_legacy_multipart_body(&body_plaintext)
                {
                    body_plaintext = unwrapped_plain;
                    body_html = unwrapped_html;
                    if attachments.is_empty() {
                        attachments = unwrapped_atts;
                    }
                }

                let has_remote_attachments = summary.has_attachments == Some(true)
                    || detail_root
                        .and_then(|d| d.get("has_attachments"))
                        .and_then(|v| v.as_bool())
                        == Some(true);

                let allow_plaintext_attachments = !(is_encrypted_row || did_decrypt);

                if !failed_zk_decrypt
                    && attachments.is_empty()
                    && let Some(raw_atts) = detail_root.and_then(|d| d.get("attachments"))
                {
                    let att_entries: Vec<&serde_json::Value> = match raw_atts {
                        serde_json::Value::Array(items) => items.iter().collect(),
                        serde_json::Value::Object(map) => {
                            let mut keyed: Vec<(&String, &serde_json::Value)> =
                                map.iter().collect();
                            keyed.sort_by(|(a, _), (b, _)| {
                                match (a.parse::<usize>(), b.parse::<usize>()) {
                                    (Ok(ia), Ok(ib)) => ia.cmp(&ib),
                                    (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                                    (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                                    (Err(_), Err(_)) => a.cmp(b),
                                }
                            });
                            keyed.into_iter().map(|(_, v)| v).collect()
                        }
                        _ => Vec::new(),
                    };

                    for att_val in att_entries {
                        if let Some(enc_att_payload) = att_val
                            .get("private_encrypted_payload")
                            .filter(|v| !v.is_null())
                        {
                            if let Some(dec_att_bytes) = try_decrypt_remote_mail_envelope(
                                vault,
                                subkeys.as_ref(),
                                user_id,
                                &summary.id,
                                enc_att_payload,
                                "attachment",
                            )
                            .await
                                && let Ok(dec_att) = serde_json::from_slice::<DecryptedMailAttachment>(
                                    &dec_att_bytes,
                                )
                                && let Some(data_b64) = dec_att.data
                                && let Ok(bytes) = BASE64_STANDARD.decode(data_b64.trim())
                            {
                                attachments.push(Attachment {
                                    filename: dec_att
                                        .filename
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| "attachment.bin".to_string()),
                                    content_type: dec_att
                                        .content_type
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                                    data: bytes,
                                });
                            }
                        } else if allow_plaintext_attachments
                            && let Some(data_b64) = att_val.get("data").and_then(|v| v.as_str())
                            && let Ok(bytes) = BASE64_STANDARD.decode(data_b64.trim())
                        {
                            let filename = att_val
                                .get("filename")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("attachment")
                                .to_string();
                            let content_type = att_val
                                .get("content_type")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("application/octet-stream")
                                .to_string();
                            attachments.push(Attachment {
                                filename,
                                content_type,
                                data: bytes,
                            });
                        }
                    }
                }

                if !failed_zk_decrypt
                    && has_remote_attachments
                    && attachments.is_empty()
                    && tick_rate_limit_secs.is_none()
                    && let Ok(remote_atts) = api_client
                        .get_remote_email_attachments(&token, &summary.id)
                        .await
                {
                    for item in remote_atts {
                        let is_private_enc = item
                            .get("private_encrypted")
                            .and_then(|v| v.as_bool())
                            .unwrap_or(false);
                        if is_private_enc {
                            if let Some(att_env) = item.get("private_encrypted_payload")
                                && let Some(att_plain) = try_decrypt_remote_mail_envelope(
                                    vault,
                                    subkeys.as_ref(),
                                    user_id,
                                    &summary.id,
                                    att_env,
                                    "attachment",
                                )
                                .await
                                && let Ok(dec_att) =
                                    serde_json::from_slice::<DecryptedMailAttachment>(&att_plain)
                                && let Some(data_b64) = dec_att.data
                                && let Ok(bytes) = BASE64_STANDARD.decode(data_b64.trim())
                            {
                                attachments.push(Attachment {
                                    filename: dec_att
                                        .filename
                                        .unwrap_or_else(|| "attachment.bin".to_string()),
                                    content_type: dec_att
                                        .content_type
                                        .unwrap_or_else(|| "application/octet-stream".to_string()),
                                    data: bytes,
                                });
                            }
                        } else if allow_plaintext_attachments
                            && let Some(att_id) = item.get("id").and_then(|v| v.as_str())
                            && let Ok(bytes) = api_client
                                .download_remote_email_attachment(&token, &summary.id, att_id)
                                .await
                        {
                            let filename = item
                                .get("filename")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("attachment.bin")
                                .to_string();
                            let content_type = item
                                .get("content_type")
                                .and_then(|v| v.as_str())
                                .filter(|s| !s.is_empty())
                                .unwrap_or("application/octet-stream")
                                .to_string();
                            attachments.push(Attachment {
                                filename,
                                content_type,
                                data: bytes,
                            });
                        }
                    }
                }

                if subject.is_empty() {
                    subject = "(No Subject)".to_string();
                }

                let exists_locally = already_stored || existing_elsewhere;
                let allow_local_inline_pgp_refresh = already_stored
                    && !draft_updated_on_server
                    && !existing_is_encrypted_envelope_placeholder
                    && existing_is_inline_pgp_placeholder;
                if subkeys.is_some()
                    && exists_locally
                    && !decrypted_primary_envelope
                    && !allow_local_inline_pgp_refresh
                {
                    if was_preview_only {
                        state.write().await.record_preview_retry(&summary.id);
                    }
                    continue;
                }

                let transient_preview_only = (is_encrypted_row
                    && enc_payload_val.is_none()
                    && enc_preview_val.is_some()
                    && detail_opt.is_none())
                    || (needs_attachment_detail && detail_opt.is_none());

                if already_stored && !draft_updated_on_server {
                    let mut write_failed = false;
                    if decrypted_primary_envelope || (detail_opt.is_some() && subkeys.is_none()) {
                        let mut v = vault.write().await;
                        if v.update_or_rekey_mail_with_headers(
                            local_folder,
                            &summary.id,
                            &summary.id,
                            from_addr,
                            to_addr,
                            subject,
                            date,
                            body_plaintext,
                            body_html,
                            attachments,
                            extra_headers,
                        )
                        .is_err()
                        {
                            write_failed = true;
                        }
                    } else if allow_local_inline_pgp_refresh {
                        let mut v = vault.write().await;
                        if let Some(existing) = v.get_mail(local_folder, &summary.id)
                            && let Ok((mut existing_plain, mut existing_html, mut existing_atts, existing_raw)) =
                                v.unseal_mail_full(&existing)
                        {
                            let dec_opt = v.try_decrypt_inline_openpgp(&existing_plain);
                            zeroize::Zeroize::zeroize(&mut existing_plain);
                            if let Some(ref mut h) = existing_html {
                                zeroize::Zeroize::zeroize(h);
                            }
                            for att in &mut existing_atts {
                                zeroize::Zeroize::zeroize(&mut att.filename);
                                zeroize::Zeroize::zeroize(&mut att.content_type);
                                zeroize::Zeroize::zeroize(&mut att.data);
                            }
                            if let Some((_pgp_subj, pgp_body, pgp_html, pgp_atts)) = dec_opt {
                                let preserved_from = existing.from.clone();
                                let preserved_to = existing.to.clone();
                                let preserved_subject = existing.subject.clone();
                                let preserved_date = existing.date.clone();
                                let preserved_extra = ExtraMailHeaders {
                                    cc: existing.cc.clone(),
                                    bcc: existing.bcc.clone(),
                                    message_id: existing.message_id.clone(),
                                    in_reply_to: existing.in_reply_to.clone(),
                                    references: existing.references.clone(),
                                    raw_rfc822: existing_raw,
                                };
                                if v.update_or_rekey_mail_with_headers(
                                    local_folder,
                                    &summary.id,
                                    &summary.id,
                                    preserved_from,
                                    preserved_to,
                                    preserved_subject,
                                    preserved_date,
                                    pgp_body,
                                    pgp_html,
                                    pgp_atts,
                                    preserved_extra,
                                )
                                .is_err()
                                {
                                    write_failed = true;
                                }
                            } else if let Some(mut raw) = existing_raw {
                                zeroize::Zeroize::zeroize(&mut raw);
                            }
                        }
                    }
                    if !write_failed {
                        let mut st = state.write().await;
                        if transient_preview_only {
                            st.record_preview_retry(&summary.id);
                        } else {
                            st.clear_preview_retry(&summary.id);
                            if let Some(ref rev) = revision_marker {
                                st.synced_email_updated_at
                                    .insert(summary.id.clone(), rev.clone());
                            }
                            st.synced_email_ids.insert(summary.id);
                        }
                    }
                    continue;
                }

                if local_folder == "Sent"
                    && let Some(ref mid) = extra_headers.message_id
                {
                    let local_dup_id = {
                        let v = vault.read().await;
                        v.find_mail_by_message_id(local_folder, mid)
                            .map(|m| m.id.clone())
                    };
                    if let Some(existing_id) = local_dup_id {
                        if subkeys.is_some() && !decrypted_primary_envelope {
                            continue;
                        }
                        let rekeyed = {
                            let mut v = vault.write().await;
                            v.update_or_rekey_mail_with_headers(
                                local_folder,
                                &existing_id,
                                &summary.id,
                                from_addr.clone(),
                                to_addr.clone(),
                                subject.clone(),
                                date.clone(),
                                body_plaintext.clone(),
                                body_html.clone(),
                                attachments.clone(),
                                extra_headers.clone(),
                            )
                            .unwrap_or(false)
                        };
                        if rekeyed {
                            let mut st = state.write().await;
                            if transient_preview_only {
                                st.record_preview_retry(&summary.id);
                            } else {
                                st.clear_preview_retry(&summary.id);
                                if let Some(ref rev) = revision_marker {
                                    st.synced_email_updated_at
                                        .insert(summary.id.clone(), rev.clone());
                                }
                                st.synced_email_ids.insert(summary.id);
                            }
                            continue;
                        }
                    }
                }

                let flags = desired_flags;

                let stored_ok = {
                    let mut v = vault.write().await;
                    if draft_updated_on_server {
                        v.delete_mail(local_folder, &summary.id);
                    }
                    for other_key in v.folders.keys().cloned().collect::<Vec<_>>() {
                        if !other_key.eq_ignore_ascii_case(local_folder) {
                            v.delete_mail(&other_key, &summary.id);
                        }
                    }
                    v.store_mail_with_id_html_and_headers(
                        local_folder,
                        summary.id.clone(),
                        from_addr,
                        to_addr,
                        subject,
                        date,
                        body_plaintext,
                        body_html,
                        attachments,
                        flags,
                        extra_headers,
                    )
                    .is_ok()
                };

                if stored_ok {
                    let mut st = state.write().await;
                    if transient_preview_only {
                        st.record_preview_retry(&summary.id);
                    } else {
                        st.clear_preview_retry(&summary.id);
                        if let Some(ref rev) = revision_marker {
                            st.synced_email_updated_at
                                .insert(summary.id.clone(), rev.clone());
                        }
                        st.synced_email_ids.insert(summary.id);
                    }
                }
            }

            if server_echoed_folder && !list.has_next {
                complete_folder_snapshots.push((local_folder.to_string(), folder_remote_ids));
            }
        }
        mail_sweep_clean = tick_rate_limit_secs.is_none() && !mail_folder_fetch_had_error;
        let _ = super::omr_sync::maybe_scan_omr_ghost_pool(
            &api_client,
            vault,
            state,
            subkeys.as_ref(),
            user_id,
            full_sweep,
        )
        .await;
    }

    if !complete_folder_snapshots.is_empty() {
        let known_synced_ids = {
            let st = state.read().await;
            st.synced_email_ids.clone()
        };
        let mut removed_everywhere = Vec::new();
        {
            let mut v = vault.write().await;
            for (folder_name, remote_ids) in &complete_folder_snapshots {
                let stale_ids: Vec<String> = v
                    .list_mail_ref(folder_name)
                    .iter()
                    .map(|m| &m.id)
                    .filter(|id| {
                        known_synced_ids.contains(*id)
                            && !remote_ids.contains(*id)
                            && !v.has_pending_mail_op_for_id(id)
                    })
                    .cloned()
                    .collect();
                for stale_id in stale_ids {
                    v.delete_mail(folder_name, &stale_id);
                    if !v.has_mail_id_anywhere(&stale_id) {
                        removed_everywhere.push(stale_id);
                    }
                }
            }
        }
        if !removed_everywhere.is_empty() {
            let mut st = state.write().await;
            for gone_id in removed_everywhere {
                st.synced_email_ids.remove(&gone_id);
                st.synced_email_updated_at.remove(&gone_id);
                st.clear_preview_retry(&gone_id);
            }
        }
    }

    adopt_refreshed_token(&api_client, config, state).await;

    {
        let mut st = state.write().await;
        st.auth_expired = false;
        st.consecutive_sync_failures = 0;
        st.retry_backoff_until = None;
        if mail_sweep_clean {
            if let Some(ref tok) = server_mail_token {
                st.last_mail_state_token = Some(tok.clone());
            }
            st.last_mail_reconcile_at = Some(Instant::now());
        }
        if let Some(secs) = tick_rate_limit_secs {
            st.rate_limited_until = Some(Instant::now() + Duration::from_secs(secs));
        } else {
            st.rate_limited_until = None;
        }
        st.last_sync_version = latest_version;
        if !tick_errors.is_empty() {
            let joined = tick_errors.join("; ");
            st.last_sync_status = format!("Synced with errors (version {latest_version})");
            st.last_sync_error = Some(joined);
        } else if let Some(perm_err) = st.last_permanent_outbound_error.clone() {
            st.last_sync_status = format!("Synced with outbound error (version {latest_version})");
            st.last_sync_error = Some(perm_err);
        } else if let Some(secs) = tick_rate_limit_secs {
            st.last_sync_status = format!("Paused for server rate limit (auto-syncing in {secs}s)");
            st.last_sync_error = None;
        } else {
            st.last_sync_status = format!("Synced (version {latest_version})");
            st.last_sync_error = None;
        }
    }

    if tick_rate_limit_secs.is_some() {
        vault.read().await.notify_sync();
    }

    Ok(latest_version)
}

pub(super) fn extract_state_token(
    changes_json: &serde_json::Value,
    service: &str,
) -> Option<String> {
    changes_json
        .get("state_tokens")
        .and_then(|v| v.get(service))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(super) fn is_auth_unauthorized_error(err: &str) -> bool {
    err.contains("_http_401")
}

pub(super) fn is_endpoint_unavailable_error(err: &str) -> bool {
    err.contains("_http_404") || err.contains("_http_405") || err.contains("_http_501")
}

pub(super) fn is_transport_error(err: &str) -> bool {
    err.contains("_network_error") || err.contains("timed out")
}

pub(super) fn parse_rate_limit_error(err: &str) -> Option<u64> {
    err.strip_prefix("rate_limited:")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| secs.clamp(1, 900))
}

pub(super) fn desired_imap_flags_from_summary(
    summary: &crate::client::RemoteEmailSummary,
    local_folder: &str,
) -> HashSet<String> {
    let mut flags = HashSet::new();
    if local_folder.eq_ignore_ascii_case("Sent")
        || summary.read == Some(true)
        || summary.status.as_deref() == Some("read")
    {
        flags.insert("\\Seen".to_string());
    }
    if summary.flagged == Some(true) {
        flags.insert("\\Flagged".to_string());
    }
    if summary.answered == Some(true) {
        flags.insert("\\Answered".to_string());
    }
    if local_folder.eq_ignore_ascii_case("Drafts") || summary.status.as_deref() == Some("draft") {
        flags.insert("\\Draft".to_string());
    }
    flags
}

pub(super) fn summary_matches_non_inbox_folder(
    summary: &crate::client::RemoteEmailSummary,
    remote_folder: &str,
) -> bool {
    match remote_folder {
        "sent" => summary.status.as_deref() == Some("sent"),
        "drafts" => summary.status.as_deref() == Some("draft"),
        "trash" => summary.deleted == Some(true),
        "archived" | "archive" => summary.archived == Some(true),
        "spam" => summary.spam == Some(true),
        "feed" | "ledger" | "stack" => summary
            .category
            .as_deref()
            .is_some_and(|c| c.eq_ignore_ascii_case(remote_folder)),
        other => {
            if let Some(fid_str) = other.strip_prefix("folder:")
                && let Ok(fid) = fid_str.parse::<u64>()
            {
                return summary.folder_id == Some(fid);
            }
            false
        }
    }
}

pub(super) fn is_transient_mail_op_error(err: &str) -> bool {
    if err.contains("_network_error") || err.starts_with("rate_limited:") {
        return true;
    }
    for prefix in [
        "mail_draft_http_",
        "mail_import_http_",
        "mail_update_http_",
        "mail_delete_http_",
        "email_folder_create_http_",
        "email_folder_rename_http_",
        "email_folder_delete_http_",
    ] {
        if let Some(code) = extract_http_status_after_prefix(err, prefix) {
            return code >= 500 || matches!(code, 401 | 408 | 429);
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_mail_send_rate_limit(err: &str) -> Option<u64> {
    err.strip_prefix("mail_send_http_429:")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|secs| secs.clamp(1, 900))
}

pub(super) fn extract_http_status_after_prefix(err: &str, prefix: &str) -> Option<u16> {
    let rest = err.strip_prefix(prefix)?;
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u16>().ok()
}

pub fn is_placeholder_monarch_username(username: &str) -> bool {
    let trimmed = username.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("monarch") {
        return true;
    }
    let bytes = trimmed.as_bytes();
    bytes.len() == 15
        && (bytes[0] == b'a' || bytes[0] == b'A')
        && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn try_decrypt_identity_from_json(
    mdk: &[u8; 32],
    val: &serde_json::Value,
) -> Option<String> {
    let mut subkey = crate::crypto::kdf::derive_feature_subkey(mdk, "monarch_identity");
    let res = try_decrypt_identity_with_subkey_from_json(&subkey, val);
    subkey.zeroize();
    res
}

pub(super) fn try_decrypt_identity_with_subkey_from_json(
    subkey: &[u8; 32],
    val: &serde_json::Value,
) -> Option<String> {
    [
        "/vault/encrypted_identity",
        "/user/encrypted_identity",
        "/mailbox/encrypted_identity",
        "/encrypted_identity",
    ]
    .into_iter()
    .filter_map(|ptr| val.pointer(ptr).filter(|v| !v.is_null()))
    .find_map(|enc| decrypt_monarch_identity_username_with_subkey(subkey, enc))
}

pub(super) fn extract_primary_domain_from_json(val: &serde_json::Value) -> Option<String> {
    [
        "/user/primary_domain",
        "/vault/primary_domain",
        "/mailbox/primary_domain",
        "/primary_domain",
    ]
    .into_iter()
    .find_map(|ptr| {
        val.pointer(ptr)
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
    })
}

pub fn is_permanent_mail_send_error(err: &str) -> bool {
    if let Some(code) = extract_http_status_after_prefix(err, "mail_send_http_") {
        return matches!(code, 400 | 403 | 404 | 405 | 409 | 410 | 413 | 415 | 422);
    }
    false
}

pub(super) fn is_transient_dav_sync_error(err: &str) -> bool {
    if err.contains("_network_error") {
        return true;
    }
    for prefix in [
        "caldav_put_http_",
        "caldav_delete_http_",
        "calendar_api_list_http_",
        "calendar_api_create_http_",
        "calendar_api_events_http_",
        "calendar_api_event_create_http_",
        "calendar_api_event_update_http_",
        "calendar_api_event_delete_http_",
        "contacts_api_list_http_",
        "contacts_api_create_http_",
        "contacts_api_update_http_",
        "contacts_api_delete_http_",
        "carddav_put_http_",
        "carddav_delete_http_",
        "soma_put_http_",
        "soma_delete_http_",
        "zk_soma_upload_http_",
        "soma_chunk_init_http_",
        "soma_chunk_put_http_",
        "soma_chunk_complete_http_",
        "soma_folder_http_",
        "soma_folder_delete_http_",
        "zk_soma_delete_http_",
        "engram_api_create_project_http_",
        "engram_api_delete_project_http_",
        "engram_api_create_http_",
        "engram_api_update_http_",
        "engram_api_delete_http_",
    ] {
        if let Some(code) = extract_http_status_after_prefix(err, prefix) {
            return code >= 500 || matches!(code, 401 | 408 | 429);
        }
    }
    false
}
pub(super) struct InboundSyncContext<'a> {
    pub(super) api_client: &'a ElektrineApiClient,
    pub(super) vault: &'a SharedVault,
    pub(super) state: &'a SharedDaemonState,
    pub(super) token: &'a str,
    pub(super) username: &'a str,
    pub(super) subkeys: Option<&'a crate::vault::FeatureSubkeys>,
    pub(super) user_id: Option<u64>,
    pub(super) now_date: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SyncChangeCategory {
    Calendar,
    Contacts,
    SomaFolder,
    SomaFile,
}

pub(super) fn extract_sync_cursor_version(changes_json: &serde_json::Value) -> Option<u64> {
    if let Some(v) = changes_json.get("latest_version").and_then(|v| v.as_u64()) {
        return Some(v);
    }
    if let Some(s) = changes_json.get("latest_version").and_then(|v| v.as_str())
        && let Some(v) = parse_cursor_u64(s)
    {
        return Some(v);
    }
    if let Some(v) = changes_json.get("cursor").and_then(|v| v.as_u64()) {
        return Some(v);
    }
    if let Some(s) = changes_json.get("cursor").and_then(|v| v.as_str())
        && let Some(v) = parse_cursor_u64(s)
    {
        return Some(v);
    }
    None
}

pub(super) fn parse_cursor_u64(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Ok(v) = trimmed.parse::<u64>() {
        return Some(v);
    }
    trimmed
        .split(|c: char| !c.is_ascii_digit())
        .rfind(|seg| !seg.is_empty())
        .and_then(|seg| seg.parse::<u64>().ok())
}

pub(super) fn extract_candidate_items<'a>(
    section: &'a serde_json::Value,
    nested_keys: &[&str],
) -> Vec<&'a serde_json::Value> {
    if let Some(arr) = section.as_array() {
        return arr.iter().collect();
    }
    if let Some(obj) = section.as_object() {
        for key in nested_keys {
            if let Some(arr) = obj.get(*key).and_then(|v| v.as_array()) {
                return arr.iter().collect();
            }
        }
    }
    Vec::new()
}

pub(super) fn extract_soma_candidates(
    section: &serde_json::Value,
) -> (Vec<&serde_json::Value>, Vec<&serde_json::Value>) {
    let mut folders = Vec::new();
    let mut files = Vec::new();
    if let Some(arr) = section.as_array() {
        for item in arr {
            if item.get("kind").and_then(|v| v.as_str()) == Some("folder") {
                folders.push(item);
            } else {
                files.push(item);
            }
        }
    } else if let Some(obj) = section.as_object() {
        if let Some(f_arr) = obj.get("folders").and_then(|v| v.as_array()) {
            folders.extend(f_arr.iter());
        }
        if let Some(fi_arr) = obj.get("files").and_then(|v| v.as_array()) {
            files.extend(fi_arr.iter());
        } else if let Some(it_arr) = obj.get("items").and_then(|v| v.as_array()) {
            for item in it_arr {
                if item.get("kind").and_then(|v| v.as_str()) == Some("folder") {
                    folders.push(item);
                } else {
                    files.push(item);
                }
            }
        }
    }
    folders.sort_by_key(|item| {
        item.get("path")
            .or_else(|| item.get("name"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim_matches('/').matches('/').count())
            .unwrap_or(0)
    });
    (folders, files)
}

pub(super) fn classify_sync_change(change: &serde_json::Value) -> Option<SyncChangeCategory> {
    let feature = change
        .get("feature")
        .and_then(|v| v.as_str())
        .or_else(|| change.get("domain").and_then(|v| v.as_str()))
        .or_else(|| change.get("resource_type").and_then(|v| v.as_str()))
        .or_else(|| change.get("type").and_then(|v| v.as_str()))
        .unwrap_or("");
    let kind = change
        .get("kind")
        .and_then(|v| v.as_str())
        .or_else(|| change.get("type").and_then(|v| v.as_str()))
        .unwrap_or("");

    if matches!(
        feature,
        "email" | "chat" | "nerve" | "engram" | "kairo" | "social"
    ) {
        return None;
    }

    if matches!(feature, "calendar" | "caldav" | "event")
        || matches!(kind, "calendar" | "caldav" | "event")
    {
        return Some(SyncChangeCategory::Calendar);
    }
    if matches!(feature, "contacts" | "contact" | "carddav" | "addressbook")
        || matches!(kind, "contacts" | "contact" | "carddav")
    {
        return Some(SyncChangeCategory::Contacts);
    }
    if matches!(feature, "soma" | "drive" | "file" | "files" | "folder")
        || matches!(kind, "soma" | "drive" | "file" | "folder")
    {
        if kind == "folder" || feature == "folder" {
            return Some(SyncChangeCategory::SomaFolder);
        }
        return Some(SyncChangeCategory::SomaFile);
    }
    None
}

pub(super) fn json_val_to_string(val: Option<&serde_json::Value>) -> String {
    match val {
        Some(serde_json::Value::String(s)) => s.trim().to_string(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub(super) fn strip_typed_id_prefix(raw: &str) -> &str {
    for prefix in [
        "event:",
        "calendar:",
        "contact:",
        "contacts:",
        "file:",
        "folder:",
        "soma:",
        "drive:",
    ] {
        if let Some(stripped) = raw.strip_prefix(prefix) {
            return stripped;
        }
    }
    raw
}

pub(super) fn is_change_deleted(item: &serde_json::Value) -> bool {
    if item.get("deleted").and_then(|v| v.as_bool()) == Some(true) {
        return true;
    }
    if let Some(act) = item
        .get("action")
        .or_else(|| item.get("op"))
        .or_else(|| item.get("status"))
        .and_then(|v| v.as_str())
        && matches!(act, "deleted" | "delete" | "removed" | "tombstone")
    {
        return true;
    }
    if let Some(del_at) = item.get("deleted_at")
        && !del_at.is_null()
        && del_at.as_str() != Some("")
    {
        return true;
    }
    false
}

pub(super) fn record_handled_keys(handled: &mut HashSet<String>, prefix: &str, keys: &[&str]) {
    for k in keys {
        let trimmed = k.trim();
        if !trimmed.is_empty() {
            handled.insert(trimmed.to_string());
            let bare = strip_typed_id_prefix(trimmed);
            handled.insert(bare.to_string());
            handled.insert(format!("{prefix}:{bare}"));
        }
    }
}

pub(super) fn change_already_handled(
    change: &serde_json::Value,
    handled: &HashSet<String>,
) -> bool {
    if handled.is_empty() {
        return false;
    }
    let raw_id = json_val_to_string(change.get("id"));
    let uid = json_val_to_string(change.get("uid"));
    let pub_id = json_val_to_string(change.get("public_id"));
    let path = json_val_to_string(change.get("path"));

    let cat_prefix = match classify_sync_change(change) {
        Some(SyncChangeCategory::Calendar) => "event",
        Some(SyncChangeCategory::Contacts) => "contact",
        Some(SyncChangeCategory::SomaFolder) => "folder",
        Some(SyncChangeCategory::SomaFile) => "file",
        None => return false,
    };

    for candidate in [&raw_id, &uid, &pub_id, &path] {
        let t = candidate.trim();
        if t.is_empty() {
            continue;
        }
        let bare = strip_typed_id_prefix(t);
        if handled.contains(&format!("{cat_prefix}:{bare}")) || handled.contains(t) {
            return true;
        }
    }
    false
}

pub(super) fn parse_envelope_v3_value(val: &serde_json::Value) -> Option<EnvelopeV3> {
    if val.is_object() {
        serde_json::from_value::<EnvelopeV3>(val.clone()).ok()
    } else if let Some(s) = val.as_str() {
        serde_json::from_str::<EnvelopeV3>(s.trim()).ok()
    } else {
        None
    }
}

pub(super) async fn try_decrypt_remote_mail_envelope(
    vault: &SharedVault,
    subkeys: Option<&crate::vault::FeatureSubkeys>,
    user_id: Option<u64>,
    email_id: &str,
    enc_val: &serde_json::Value,
    kind: &str,
) -> Option<Vec<u8>> {
    {
        let v_guard = vault.read().await;
        if let Ok(plain) = v_guard.unseal_private_mailbox_envelope(enc_val, kind) {
            return Some(plain);
        }
    }

    if let Some(sk) = subkeys {
        let env_parsed: Option<EnvelopeV3> =
            serde_json::from_value(enc_val.clone()).ok().or_else(|| {
                enc_val
                    .as_str()
                    .and_then(|s| serde_json::from_str::<EnvelopeV3>(s).ok())
            });
        if let Some(env) = env_parsed {
            let uid_for_aad = user_id?;
            let sym_purpose = match kind {
                "preview" => "email-preview",
                "message" => "email-headers",
                "attachment" => "email-attachment",
                _ => return None,
            };

            let envelope_rid = enc_val
                .get("rid")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let aad_ctx_rid = enc_val
                .pointer("/aad_context/rid")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let expected_rid = if email_id.trim().is_empty() {
                None
            } else {
                Some(email_id.trim())
            };
            if let (Some(exp), Some(er)) = (expected_rid, envelope_rid)
                && exp != er
            {
                return None;
            }
            if let (Some(exp), Some(ar)) = (expected_rid, aad_ctx_rid)
                && exp != ar
            {
                return None;
            }
            if let (Some(er), Some(ar)) = (envelope_rid, aad_ctx_rid)
                && er != ar
            {
                return None;
            }
            let effective_rid = expected_rid.or(envelope_rid).or(aad_ctx_rid);
            let has_explicit_rid = envelope_rid.is_some() || aad_ctx_rid.is_some();

            if let Some(rid) = effective_rid {
                let aad_with_rid = serde_json::json!({
                    "purpose": sym_purpose,
                    "rid": rid,
                    "uid": uid_for_aad,
                    "v": 3
                });
                if let Ok(plain) = envelope_v3_decrypt(&sk.email_key, &env, &aad_with_rid) {
                    return Some(plain);
                }
            }
            if !has_explicit_rid {
                let aad_sender = serde_json::json!({
                    "purpose": sym_purpose,
                    "uid": uid_for_aad,
                    "v": 3
                });
                if let Ok(plain) = envelope_v3_decrypt(&sk.email_key, &env, &aad_sender) {
                    return Some(plain);
                }
            }
        }
    }

    None
}

pub(super) fn email_draft_revision_fingerprint(
    summary: &crate::client::RemoteEmailSummary,
) -> String {
    let updated_at = summary.updated_at.as_deref().unwrap_or("");
    let mut hasher = Hasher::new();
    hash_len_prefixed_str(&mut hasher, updated_at);
    hash_len_prefixed_str(&mut hasher, &summary.from);
    hash_len_prefixed_str(&mut hasher, &summary.to);
    hash_opt_str(&mut hasher, summary.cc.as_deref());
    hash_len_prefixed_str(&mut hasher, &summary.subject);
    hash_opt_str(&mut hasher, summary.text_body.as_deref());
    hash_opt_str(&mut hasher, summary.html_body.as_deref());
    hash_opt_str(&mut hasher, summary.body.as_deref());
    hasher.update(&[u8::from(summary.has_attachments.unwrap_or(false))]);
    hash_opt_json(&mut hasher, summary.client_encrypted_payload.as_ref());
    hash_opt_json(&mut hasher, summary.client_encrypted_preview.as_ref());
    format!("{updated_at}:{}", hasher.finalize().to_hex())
}

pub(super) fn email_revision_marker(
    local_folder: &str,
    summary: &crate::client::RemoteEmailSummary,
) -> Option<String> {
    if local_folder == "Drafts" {
        Some(email_draft_revision_fingerprint(summary))
    } else {
        summary.updated_at.clone()
    }
}

#[cfg(test)]
mod m7_tests {
    use super::*;
    use crate::crypto::continuity::{
        CONTINUITY_MANIFEST_VERSION, ContinuityManifest, ContinuityMirrors,
        PersistedContinuityState, save_pinned_continuity_state,
    };
    use ml_dsa::{B32, ExpandedSigningKey, MlDsa65};

    #[test]
    fn m7_populates_trusted_pq_pubkeys_independently_when_ed25519_already_present() {
        let mut rnd = [0u8; 8];
        crate::crypto::b64::fill_csprng(&mut rnd);
        let dir = std::env::temp_dir().join(format!(
            "elektrined-m7-loop-sync-{}",
            data_encoding::HEXLOWER.encode(&rnd)
        ));
        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x77u8; 32]);
        let ed_pub_b64 = BASE64_STANDARD.encode(ed_sk.verifying_key().as_bytes());
        let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x88u8; 32]));
        let pq_pub_bytes = pq_sk.verifying_key().encode();
        let pq_pub_b64 = BASE64_STANDARD.encode(pq_pub_bytes.as_slice());

        let pinned = PersistedContinuityState {
            manifest: ContinuityManifest {
                version: CONTINUITY_MANIFEST_VERSION.to_string(),
                sequence: 1,
                issued_at: "2026-12-08T03:00:00Z".to_string(),
                expires_at: "2027-01-07T03:00:00Z".to_string(),
                primary_domain: "selfhosted.example".to_string(),
                backup_domains: Vec::new(),
                onion_hosts: Vec::new(),
                i2p_hosts: Vec::new(),
                pinned_edge_ips: Vec::new(),
                dnssec_ds_pins: Vec::new(),
                mirrors: ContinuityMirrors::default(),
                signed_by: ed_pub_b64.clone(),
                ed25519_sig: "AAAA".to_string(),
                pq_signed_by: Some(pq_pub_b64.clone()),
                mldsa65_sig: Some("BBBB".to_string()),
            },
            sequence: 1,
            signed_by: ed_pub_b64.clone(),
            pq_verified: true,
            pq_signed_by: Some(pq_pub_b64),
            payload_sha256: "a".repeat(64),
            pinned_at_unix: 1_796_700_000,
            verified_at_unix: 1_796_700_000,
        };
        save_pinned_continuity_state(&dir, &pinned).unwrap();

        let client = ElektrineApiClient::new("http://127.0.0.1:4000");
        // kt_pub_opt populates trusted_ed25519_pubkeys, so trusted_ed25519_pubkeys is non-empty,
        // while trusted_pq_pubkeys starts empty for non-official hosts.
        let policy = build_continuity_policy_for_sync(&client, &dir, Some(&ed_pub_b64));
        assert!(!policy.trusted_ed25519_pubkeys.is_empty());
        assert_eq!(policy.trusted_pq_pubkeys, vec![pq_pub_bytes.as_slice().to_vec()]);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
