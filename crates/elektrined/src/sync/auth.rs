use super::*;

#[derive(Default)]
pub struct SrpLoginRequest<'a> {
    pub username: &'a str,
    pub password: &'a str,
    pub two_factor_code: Option<&'a str>,
    pub server_url_override: Option<&'a str>,
    pub kt_origin_override: Option<&'a str>,
    pub kt_pubkey_override: Option<String>,
    pub wrapped_dek_override: Option<WrappedDek>,
    pub persist_to_keychain: bool,
    pub allow_legacy_srp_upgrade: bool,
}

pub async fn authenticate_remote_srp_bundle(
    config: &SharedConfig,
    vault: &SharedVault,
    state: &SharedDaemonState,
    req: SrpLoginRequest<'_>,
) -> Result<(), String> {
    let (
        cfg_server_url,
        tor_enabled,
        tor_proxy,
        vault_path,
    ) = {
        let c = config.read().await;
        (
            c.server_url.clone(),
            c.tor_enabled,
            c.tor_proxy,
            c.vault_path.clone(),
        )
    };

    let server_url = match req
        .server_url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(override_url) => validate_server_url(override_url, tor_enabled)
            .map_err(|e| format!("invalid_server_url: {e}"))?
            .as_str()
            .trim_end_matches('/')
            .to_string(),
        None => cfg_server_url,
    };

    let (cfg_kt_pub, cfg_kt_origin, cfg_kt_witnesses, cfg_kt_quorum) = {
        let c = config.read().await;
        c.effective_kt_settings_for_url(&server_url)
    };

    let kt_origin = req
        .kt_origin_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(cfg_kt_origin);

    let login_iso_token = {
        let mut st = state.write().await;
        st.rotate_tor_isolation_token();
        st.tor_isolation_token.clone()
    };
    let effective_tor = tor_enabled || crate::config::url_uses_privacy_host(&server_url);
    let api_client = ElektrineApiClient::new_with_tor_isolated(
        &server_url,
        effective_tor,
        tor_proxy,
        Some(&login_iso_token),
    )?
    .with_trust_state_dir(&vault_path)
    .with_kt_witness_configs(&cfg_kt_witnesses, cfg_kt_quorum)?;
    let effective_kt_pub = req
        .kt_pubkey_override
        .filter(|s| !s.trim().is_empty())
        .or(cfg_kt_pub);
    ensure_kt_quorum_has_pubkey(cfg_kt_quorum, effective_kt_pub.as_deref())?;

    let (prev_min_srp, prev_require_opaque, cached_wdek, prev_kt_size, prev_kt_root) = {
        let st = state.read().await;
        let same_user = st
            .authenticated_user
            .as_deref()
            .map(|u| u.eq_ignore_ascii_case(req.username) || is_placeholder_monarch_username(u))
            .unwrap_or(true);
        (
            if same_user { st.min_srp_version } else { 0 },
            if same_user { st.require_opaque } else { false },
            if same_user {
                st.wrapped_dek.clone()
            } else {
                None
            },
            st.kt_tree_size,
            st.kt_root_hash.clone(),
        )
    };
    let effective_wdek = req.wrapped_dek_override.as_ref().or(cached_wdek.as_ref());
    let has_opaque_export_dek = effective_wdek
        .map(|w| w.kdf.eq_ignore_ascii_case("opaque-export"))
        .unwrap_or(false);
    let has_account_key_dek = effective_wdek
        .map(|w| {
            w.kdf.eq_ignore_ascii_case("account-key") || w.kdf.eq_ignore_ascii_case("opaque-export")
        })
        .unwrap_or(false);
    let has_persisted_opaque_pin = crate::keychain::load_daemon_pq_opaque_pins(&vault_path)
        .map_err(|e| format!("pq_opaque_pin_store_error: {e}"))?
        .contains_key(&server_url);
    let require_opaque = prev_require_opaque || has_opaque_export_dek || has_persisted_opaque_pin;
    let prev_kt_ref = prev_kt_size.zip(prev_kt_root.as_deref());

    let auth = api_client
        .authenticate_srp_with_options(
            req.username,
            req.password,
            SrpAuthOptions {
                two_factor_code: req.two_factor_code,
                trusted_kt_pubkey_b64: effective_kt_pub.as_deref(),
                expected_kt_origin: &kt_origin,
                min_srp_version: prev_min_srp,
                has_account_key_dek,
                require_opaque,
                allow_legacy_srp_upgrade: req.allow_legacy_srp_upgrade,
                prev_kt_checkpoint: prev_kt_ref,
            },
        )
        .await?;

    let resolved_wrapped_dek = req
        .wrapped_dek_override
        .or_else(|| parse_wrapped_dek_from_value(&auth.verify_json, &auth.salt_b64))
        .or(cached_wdek);

    let mut effective_username = req.username.to_string();
    let resolved_primary_domain = extract_primary_domain_from_json(&auth.verify_json);
    let resolved_theme = crate::client::AccountTheme::from_json_value(&auth.verify_json);
    let mut persisted_mdk_opt: Option<[u8; 32]> = None;
    let mut committed_wrapped_dek: Option<WrappedDek> = None;

    if let Some(wdek) = resolved_wrapped_dek {
        if wdek.kdf.eq_ignore_ascii_case("account-key") && auth.srp_version < 3 {
            return Err(
                "srp_version_downgrade_blocked: account-key wrapped_dek requires SRP v3+"
                    .to_string(),
            );
        }
        let mdk_res = if wdek.kdf.eq_ignore_ascii_case("opaque-export") {
            match auth.opaque_kek.as_ref() {
                Some(kek) => unwrap_mdk(kek, &wdek),
                None => Err("missing_opaque_kek_for_opaque_export_dek"),
            }
        } else if wdek.kdf.eq_ignore_ascii_case("PBKDF2-SHA256") {
            let iters = auth
                .verify_json
                .pointer("/vault/wrapped_dek/iterations")
                .and_then(|v| v.as_u64())
                .map(|n| n as u32);
            unwrap_mdk_with_pbkdf2(req.password, &wdek, iters)
        } else {
            let kek = Zeroizing::new(derive_vault_kek(&auth.account_key));
            unwrap_mdk(&kek, &wdek)
        };

        let mdk = Zeroizing::new(mdk_res.map_err(|e| format!("vault_unwrap_failed: {e}"))?);
        if let Some(real_username) = try_decrypt_identity_from_json(&mdk, &auth.verify_json) {
            effective_username = real_username;
        }
        let mut v = vault.write().await;
        v.unlock_with_mdk(*mdk, CustodyMode::SovereignZeroKnowledge)?;
        persisted_mdk_opt = Some(*mdk);
        committed_wrapped_dek = Some(wdek);
    } else {
        let is_srp_or_vault_account = auth.srp_version >= 3
            || prev_min_srp >= 3
            || auth
                .verify_json
                .pointer("/user/srp_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            || auth
                .verify_json
                .pointer("/vault/enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
        if is_srp_or_vault_account {
            return Err(
                "missing_wrapped_dek_for_vault_account: refusing fallback to local passphrase unlock"
                    .to_string(),
            );
        }
        let mut v = vault.write().await;
        v.unlock_with_passphrase(req.password)?;
    }

    let new_min_srp = prev_min_srp.max(auth.srp_version).max(
        if committed_wrapped_dek
            .as_ref()
            .map(|w| w.kdf.eq_ignore_ascii_case("account-key"))
            .unwrap_or(false)
        {
            3
        } else {
            0
        },
    );

    if req.persist_to_keychain
        && let Some(mdk_for_save) = persisted_mdk_opt.take().map(Zeroizing::new)
    {
        let mdk_b64 = Zeroizing::new(BASE64_STANDARD.encode(*mdk_for_save));
        let saved = SavedDaemonSession {
            version: 1,
            server_url: server_url.clone(),
            username: effective_username.clone(),
            user_id: auth.user_id,
            primary_domain: resolved_primary_domain.clone(),
            auth_token: auth.token.clone(),
            mdk_b64: mdk_b64.to_string(),
            kt_public_key: effective_kt_pub.clone(),
            kt_origin: kt_origin.clone(),
            kt_verified: auth.kt_verified,
            kt_tree_size: auth.kt_tree_size,
            kt_root_hash: auth.kt_root_hash.clone(),
            min_srp_version: new_min_srp,
            tor_enabled: effective_tor,
            tor_proxy: Some(tor_proxy),
            theme: resolved_theme.clone(),
        };
        let _ = save_daemon_session(&vault_path, &saved);
    } else if let Some(mut unused_mdk) = persisted_mdk_opt.take() {
        unused_mdk.zeroize();
    }

    {
        let mut c = config.write().await;
        c.server_url = server_url;
        c.trusted_kt_origin = kt_origin;
        c.username = Some(effective_username.clone());
        if effective_kt_pub.is_some() {
            c.trusted_kt_pubkey_b64 = effective_kt_pub;
        }
        if let Some(mut tok) = c.bridge_ui_setup_token.take() {
            tok.zeroize();
        }
    }

    {
        let mut st = state.write().await;
        st.rotate_tor_isolation_token();
        st.auth_token = Some(auth.token.clone());
        st.authenticated_user = Some(effective_username);
        st.authenticated_user_id = auth.user_id;
        st.primary_domain = resolved_primary_domain;
        st.account_theme = resolved_theme;
        st.last_theme_refresh_at = if st.account_theme.is_some() {
            Some(Instant::now())
        } else {
            None
        };
        st.kt_verified = auth.kt_verified;
        st.kt_tree_size = auth.kt_tree_size;
        if auth.kt_root_hash.is_some() {
            st.kt_root_hash = auth.kt_root_hash.clone();
        }
        st.min_srp_version = new_min_srp;
        st.require_opaque = prev_require_opaque
            || auth.opaque_kek.is_some()
            || committed_wrapped_dek
                .as_ref()
                .is_some_and(|w| w.kdf.eq_ignore_ascii_case("opaque-export"));
        st.explicitly_locked = false;
        if committed_wrapped_dek.is_some() {
            st.wrapped_dek = committed_wrapped_dek;
        }
        st.reset_sync_tracking();
        st.mailbox_keys_checked = false;
        st.last_sync_status = if auth.opaque_kek.is_some() {
            "Authenticated via PQ-OPAQUE".to_string()
        } else {
            "Authenticated via SRP-6a".to_string()
        };
        st.last_sync_error = None;
    }

    vault.read().await.notify_sync();
    Ok(())
}

#[derive(Default)]
pub struct BrowserPairingStartRequest<'a> {
    pub server_url_override: Option<&'a str>,
    pub kt_origin_override: Option<&'a str>,
    pub kt_pubkey_override: Option<String>,
    pub persist_to_keychain: bool,
}

#[derive(Debug, Clone)]
pub struct StartedBrowserPairing {
    pub pairing_id: String,
    pub connect_url: String,
    pub display_code: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PairingCompletionOutcome {
    NoPendingPairing,
    StillPending,
    Completed(String),
}

pub async fn start_browser_pairing(
    config: &SharedConfig,
    vault: &SharedVault,
    state: &SharedDaemonState,
    req: BrowserPairingStartRequest<'_>,
) -> Result<StartedBrowserPairing, String> {
    let (
        cfg_server_url,
        tor_enabled,
        tor_proxy,
        vault_path,
    ) = {
        let c = config.read().await;
        (
            c.server_url.clone(),
            c.tor_enabled,
            c.tor_proxy,
            c.vault_path.clone(),
        )
    };

    let server_url = match req
        .server_url_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(override_url) => validate_server_url(override_url, tor_enabled)
            .map_err(|e| format!("invalid_server_url: {e}"))?
            .as_str()
            .trim_end_matches('/')
            .to_string(),
        None => cfg_server_url,
    };

    let (cfg_kt_pub, cfg_kt_origin, cfg_kt_witnesses, cfg_kt_quorum) = {
        let c = config.read().await;
        c.effective_kt_settings_for_url(&server_url)
    };

    let kt_origin = req
        .kt_origin_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or(cfg_kt_origin);

    let effective_kt_pub = req
        .kt_pubkey_override
        .filter(|s| !s.trim().is_empty())
        .or(cfg_kt_pub);
    ensure_kt_quorum_has_pubkey(cfg_kt_quorum, effective_kt_pub.as_deref())?;

    let login_iso_token = {
        let mut st = state.write().await;
        st.rotate_tor_isolation_token();
        st.tor_isolation_token.clone()
    };
    let effective_tor = tor_enabled || crate::config::url_uses_privacy_host(&server_url);
    let api_client = ElektrineApiClient::new_with_tor_isolated(
        &server_url,
        effective_tor,
        tor_proxy,
        Some(&login_iso_token),
    )?
    .with_trust_state_dir(&vault_path)
    .with_kt_witness_configs(&cfg_kt_witnesses, cfg_kt_quorum)?;

    let material = BrowserPairingMaterial::generate()?;
    api_client
        .create_browser_pairing(
            &material.pairing_id,
            &material.secret_hash,
            &material.public_key_b64,
            &material.code_commit,
        )
        .await?;

    let pairing_id = material.pairing_id.clone();
    let display_code = format_verification_code(&material.code_digits);
    let connect_url = format!(
        "{server_url}/account/elektrined/connect?id={}#pk={}",
        material.pairing_id, material.public_key_b64
    );

    let now = Instant::now();
    let pending = PendingBrowserPairing {
        material,
        server_url,
        connect_url: connect_url.clone(),
        display_code: display_code.clone(),
        kt_origin,
        kt_pubkey: effective_kt_pub,
        persist_to_keychain: req.persist_to_keychain,
        expires_at: now + Duration::from_secs(300),
        next_poll_at: now,
        rate_limited_until: None,
        poll_count: 0,
        in_flight: false,
        last_error: None,
    };

    {
        let mut st = state.write().await;
        st.pending_pairing = Some(pending);
    }

    let c_bg = config.clone();
    let v_bg = vault.clone();
    let st_bg = state.clone();
    let expected_id = pairing_id.clone();
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(3));
        ticker.tick().await;
        for _ in 0..105 {
            ticker.tick().await;
            let still_matching = {
                let st = st_bg.read().await;
                st.pending_pairing
                    .as_ref()
                    .map(|p| p.material.pairing_id == expected_id && Instant::now() < p.expires_at)
                    .unwrap_or(false)
            };
            if !still_matching {
                break;
            }
            match poll_and_complete_browser_pairing(&c_bg, &v_bg, &st_bg).await {
                Ok(PairingCompletionOutcome::Completed(_))
                | Ok(PairingCompletionOutcome::NoPendingPairing) => break,
                Ok(PairingCompletionOutcome::StillPending) | Err(_) => continue,
            }
        }
    });

    Ok(StartedBrowserPairing {
        pairing_id,
        connect_url,
        display_code,
    })
}

pub async fn cancel_browser_pairing(state: &SharedDaemonState) {
    let mut st = state.write().await;
    st.pending_pairing = None;
}

pub async fn poll_and_complete_browser_pairing(
    config: &SharedConfig,
    vault: &SharedVault,
    state: &SharedDaemonState,
) -> Result<PairingCompletionOutcome, String> {
    poll_and_complete_browser_pairing_opts(config, vault, state, false).await
}

pub async fn poll_and_complete_browser_pairing_opts(
    config: &SharedConfig,
    vault: &SharedVault,
    state: &SharedDaemonState,
    force_check: bool,
) -> Result<PairingCompletionOutcome, String> {
    let (pairing_id, mut pairing_secret, server_url, kt_origin, kt_pubkey, persist_to_keychain) = {
        let mut st = state.write().await;
        let Some(p) = st.pending_pairing.as_mut() else {
            return Ok(PairingCompletionOutcome::NoPendingPairing);
        };
        let now = Instant::now();
        if now >= p.expires_at {
            st.pending_pairing = None;
            return Err("Browser pairing expired. Start a new pairing session.".to_string());
        }
        if p.in_flight {
            return Ok(PairingCompletionOutcome::StillPending);
        }
        if let Some(until) = p.rate_limited_until {
            if !force_check && now < until {
                let wait_secs = until.saturating_duration_since(now).as_secs().max(1);
                p.last_error = Some(format!(
                    "Server rate limit reached - automatically retrying in {wait_secs}s. Keep this page open."
                ));
                return Ok(PairingCompletionOutcome::StillPending);
            }
            p.rate_limited_until = None;
        } else if !force_check && p.poll_count >= 2 && now < p.next_poll_at {
            return Ok(PairingCompletionOutcome::StillPending);
        }

        p.in_flight = true;
        p.poll_count = p.poll_count.saturating_add(1);
        p.next_poll_at = now + Duration::from_millis(1800);
        (
            p.material.pairing_id.clone(),
            p.material.pairing_secret.clone(),
            p.server_url.clone(),
            p.kt_origin.clone(),
            p.kt_pubkey.clone(),
            p.persist_to_keychain,
        )
    };

    let (tor_enabled, tor_proxy, cfg_kt_witnesses, cfg_kt_quorum, vault_path) = {
        let c = config.read().await;
        let (_, _, eff_witnesses, eff_quorum) = c.effective_kt_settings_for_url(&server_url);
        (
            c.tor_enabled,
            c.tor_proxy,
            eff_witnesses,
            eff_quorum,
            c.vault_path.clone(),
        )
    };

    let poll_iso_token = state.read().await.tor_isolation_token.clone();
    let effective_tor = tor_enabled || crate::config::url_uses_privacy_host(&server_url);
    let client_res = ElektrineApiClient::new_with_tor_isolated(
        &server_url,
        effective_tor,
        tor_proxy,
        Some(&poll_iso_token),
    )
    .map(|c| c.with_trust_state_dir(&vault_path))
    .and_then(|c| c.with_kt_witness_configs(&cfg_kt_witnesses, cfg_kt_quorum));
    let api_client = match client_res {
        Ok(c) => c,
        Err(err) => {
            pairing_secret.zeroize();
            let mut st = state.write().await;
            if let Some(p) = st.pending_pairing.as_mut()
                && p.material.pairing_id == pairing_id
            {
                p.in_flight = false;
                p.last_error = Some(err.clone());
            }
            return Err(err);
        }
    };

    let poll_res = api_client
        .poll_browser_pairing(&pairing_id, &pairing_secret)
        .await;
    pairing_secret.zeroize();

    let approved = match poll_res {
        Ok(BrowserPairingStatus::Pending) => {
            let mut st = state.write().await;
            if let Some(p) = st.pending_pairing.as_mut()
                && p.material.pairing_id == pairing_id
            {
                p.in_flight = false;
                p.last_error = None;
                p.rate_limited_until = None;
            }
            return Ok(PairingCompletionOutcome::StillPending);
        }
        Ok(BrowserPairingStatus::RateLimited { retry_after_secs }) => {
            let mut st = state.write().await;
            if let Some(p) = st.pending_pairing.as_mut()
                && p.material.pairing_id == pairing_id
            {
                p.in_flight = false;
                p.rate_limited_until = Some(Instant::now() + Duration::from_secs(retry_after_secs));
                p.last_error = Some(format!(
                    "Server rate limit reached - automatically retrying in {retry_after_secs}s. Keep this page open."
                ));
            }
            return Ok(PairingCompletionOutcome::StillPending);
        }
        Ok(BrowserPairingStatus::Approved(app)) => *app,
        Err(err) => {
            let mut st = state.write().await;
            if let Some(p) = st.pending_pairing.as_mut()
                && p.material.pairing_id == pairing_id
            {
                p.in_flight = false;
                p.last_error = Some(err.clone());
            }
            if err.contains("404") || err.contains("410") || err.contains("400") {
                st.pending_pairing = None;
            }
            return Err(err);
        }
    };

    if let Err(err) = ensure_kt_quorum_has_pubkey(cfg_kt_quorum, kt_pubkey.as_deref()) {
        let mut st = state.write().await;
        if st
            .pending_pairing
            .as_ref()
            .map(|p| p.material.pairing_id == pairing_id)
            .unwrap_or(false)
        {
            st.pending_pairing = None;
        }
        return Err(err);
    }

    let mut kt_verified = false;
    let mut kt_tree_size = None;
    let mut kt_root_hash = None;
    if let Some(ref kt_pub) = kt_pubkey {
        let cp = match api_client
            .fetch_and_verify_kt_checkpoint(&kt_origin, kt_pub)
            .await
        {
            Ok(cp) => cp,
            Err(err) => {
                let mut st = state.write().await;
                if st
                    .pending_pairing
                    .as_ref()
                    .map(|p| p.material.pairing_id == pairing_id)
                    .unwrap_or(false)
                {
                    st.pending_pairing = None;
                }
                return Err(err);
            }
        };
        let prev_kt = {
            let st = state.read().await;
            st.kt_tree_size.zip(st.kt_root_hash.clone())
        };
        if let Some((prev_size, ref prev_root)) = prev_kt
            && let Err(err) = api_client
                .verify_kt_checkpoint_advance(prev_size, prev_root, &cp)
                .await
        {
            let mut st = state.write().await;
            if st
                .pending_pairing
                .as_ref()
                .map(|p| p.material.pairing_id == pairing_id)
                .unwrap_or(false)
            {
                st.pending_pairing = None;
            }
            return Err(err);
        }
        kt_verified = true;
        kt_tree_size = Some(cp.tree_size);
        kt_root_hash = Some(cp.root_hash);
    }

    let mut unsealed_bundle = {
        let mut st = state.write().await;
        let Some(mut pending) = st.pending_pairing.take() else {
            return Err("pairing_session_already_completed".to_string());
        };
        if pending.material.pairing_id != pairing_id {
            return Err("pairing_session_replaced".to_string());
        }
        pending.material.unseal_bundle(&approved.sealed)?
    };
    let unsealed_opt = unsealed_bundle.mdk.take();
    let unsealed_username = unsealed_bundle
        .username
        .take()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let has_remote_mdk = unsealed_opt.is_some();
    if !has_remote_mdk {
        let existing_zk_in_mem = {
            let v = vault.read().await;
            v.remote_subkeys().is_some()
        };
        let existing_zk_in_state = {
            let st = state.read().await;
            st.min_srp_version >= 3 || st.wrapped_dek.is_some()
        };
        let existing_zk_on_disk = match crate::keychain::load_daemon_session(&vault_path) {
            Ok(Some(saved)) => saved.min_srp_version >= 3 || !saved.mdk_b64.starts_with("local:"),
            Ok(None) => false,
            Err(_) => crate::keychain::has_saved_session(&vault_path),
        };
        if existing_zk_in_mem
            || existing_zk_in_state
            || existing_zk_on_disk
            || approved.user.encrypted_identity.is_some()
            || is_placeholder_monarch_username(&approved.user.username)
        {
            return Err(
                "vault_mdk_required: refusing downgrade from zero-knowledge account to StandardKms"
                    .to_string(),
            );
        }

        let mb_json = api_client
            .get_remote_mailbox(&approved.token)
            .await
            .map_err(|e| {
                format!("vault_mdk_verification_failed: could not verify mailbox custody mode: {e}")
            })?;
        let mb_root = mb_json.get("mailbox").unwrap_or(&mb_json);
        let priv_root = mb_root.get("private_storage").unwrap_or(mb_root);
        let zk_enabled = priv_root
            .get("enabled")
            .or_else(|| mb_root.get("private_storage_enabled"))
            .or_else(|| mb_root.get("vault_configured"))
            .or_else(|| mb_root.get("master_key_configured"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
            || priv_root
                .get("wrapped_private_key")
                .or_else(|| priv_root.get("private_storage_wrapped_private_key"))
                .is_some_and(|v| !v.is_null());
        if zk_enabled {
            return Err(
                "vault_mdk_required: unlock your encrypted vault in the browser before connecting elektrined"
                    .to_string(),
            );
        }
    }

    let username = unsealed_username
        .or_else(|| {
            let mdk = unsealed_opt.as_ref()?;
            let enc = approved.user.encrypted_identity.as_ref()?;
            decrypt_monarch_identity_username(mdk, enc)
        })
        .unwrap_or_else(|| approved.user.username.clone());
    let paired_primary_domain = approved
        .user
        .primary_domain
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let paired_theme = approved.user.theme.as_ref().map(|t| t.sanitized());

    let committed_mdk = Zeroizing::new(match unsealed_opt {
        Some(mdk) => {
            let mdk = Zeroizing::new(mdk);
            let mut v = vault.write().await;
            v.unlock_with_mdk(*mdk, CustodyMode::SovereignZeroKnowledge)?;
            *mdk
        }
        None => {
            let mut local_mdk = Zeroizing::new([0u8; 32]);
            crate::crypto::b64::fill_csprng(&mut *local_mdk);
            let mut v = vault.write().await;
            v.unlock_with_mdk(*local_mdk, CustodyMode::StandardKms)?;
            *local_mdk
        }
    });

    let paired_min_srp = if has_remote_mdk { 3 } else { 0 };
    if persist_to_keychain {
        let raw_mdk_b64 = Zeroizing::new(BASE64_STANDARD.encode(*committed_mdk));
        let mdk_b64 = Zeroizing::new(if has_remote_mdk {
            raw_mdk_b64.to_string()
        } else {
            format!("local:{}", raw_mdk_b64.as_str())
        });
        let saved = SavedDaemonSession {
            version: 1,
            server_url: server_url.clone(),
            username: username.clone(),
            user_id: approved.user.id,
            primary_domain: paired_primary_domain.clone(),
            auth_token: approved.token.clone(),
            mdk_b64: mdk_b64.to_string(),
            kt_public_key: kt_pubkey.clone(),
            kt_origin: kt_origin.clone(),
            kt_verified,
            kt_tree_size,
            kt_root_hash: kt_root_hash.clone(),
            min_srp_version: paired_min_srp,
            tor_enabled: effective_tor,
            tor_proxy: Some(tor_proxy),
            theme: paired_theme.clone(),
        };
        let _ = save_daemon_session(&vault_path, &saved);
    }

    {
        let mut c = config.write().await;
        c.server_url = server_url;
        c.trusted_kt_origin = kt_origin;
        c.username = Some(username.clone());
        if kt_pubkey.is_some() {
            c.trusted_kt_pubkey_b64 = kt_pubkey;
        }
        if let Some(mut tok) = c.bridge_ui_setup_token.take() {
            tok.zeroize();
        }
    }

    {
        let mut st = state.write().await;
        st.rotate_tor_isolation_token();
        st.auth_token = Some(approved.token);
        st.authenticated_user = Some(username.clone());
        st.authenticated_user_id = approved.user.id;
        st.primary_domain = paired_primary_domain;
        st.account_theme = paired_theme;
        st.last_theme_refresh_at = if st.account_theme.is_some() {
            Some(Instant::now())
        } else {
            None
        };
        st.kt_verified = kt_verified;
        st.kt_tree_size = kt_tree_size;
        if kt_root_hash.is_some() {
            st.kt_root_hash = kt_root_hash;
        }
        st.min_srp_version = st.min_srp_version.max(paired_min_srp);
        st.explicitly_locked = false;
        st.reset_sync_tracking();
        st.mailbox_keys_checked = false;
        st.last_sync_status = "Authenticated via Browser / Passkey".to_string();
        st.last_sync_error = None;
    }

    vault.read().await.notify_sync();
    let v_bg_sync = vault.clone();
    let c_bg_sync = config.clone();
    let st_bg_sync = state.clone();
    tokio::spawn(async move {
        let _ = sync_daemon_once(&v_bg_sync, &c_bg_sync, &st_bg_sync).await;
    });
    Ok(PairingCompletionOutcome::Completed(username))
}

pub(super) fn same_server_url(a: &str, b: &str) -> bool {
    a.trim()
        .trim_end_matches('/')
        .eq_ignore_ascii_case(b.trim().trim_end_matches('/'))
}

pub async fn try_restore_saved_session(
    config: &SharedConfig,
    vault: &SharedVault,
    state: &SharedDaemonState,
) -> bool {
    try_restore_saved_session_with_opts(config, vault, state, false).await
}

pub async fn try_restore_saved_session_with_opts(
    config: &SharedConfig,
    vault: &SharedVault,
    state: &SharedDaemonState,
    server_url_explicit: bool,
) -> bool {
    let (vault_path, configured_server_url) = {
        let c = config.read().await;
        (c.vault_path.clone(), c.server_url.clone())
    };
    let Ok(Some(saved)) = load_daemon_session(&vault_path) else {
        return false;
    };

    if server_url_explicit
        && !saved.server_url.trim().is_empty()
        && !same_server_url(&configured_server_url, &saved.server_url)
    {
        return false;
    }

    let (raw_mdk_str, restore_custody) = match saved.mdk_b64.trim().strip_prefix("local:") {
        Some(rest) => (rest.trim(), CustodyMode::StandardKms),
        None => (saved.mdk_b64.trim(), CustodyMode::SovereignZeroKnowledge),
    };

    let Ok(mdk_vec) = BASE64_STANDARD.decode(raw_mdk_str).map(Zeroizing::new) else {
        return false;
    };
    if mdk_vec.len() != 32 {
        return false;
    }
    let mut mdk = Zeroizing::new([0u8; 32]);
    mdk.copy_from_slice(&mdk_vec);

    {
        let mut v = vault.write().await;
        if v.unlock_with_mdk(*mdk, restore_custody).is_err() {
            return false;
        }
    }

    {
        let mut c = config.write().await;
        if !saved.server_url.is_empty() {
            c.server_url = saved.server_url.clone();
        }
        if let Some(proxy) = saved.tor_proxy
            && !c.tor_proxy_explicit
        {
            c.tor_proxy = proxy;
        }
        if !c.tor_explicit {
            let eff_url = c.server_url.clone();
            if saved.tor_enabled || crate::config::url_uses_privacy_host(&eff_url) {
                c.tor_enabled = true;
            }
        }
        c.username = Some(saved.username.clone());
        if saved.kt_public_key.is_some() && !c.kt_pubkey_explicit {
            c.trusted_kt_pubkey_b64 = saved.kt_public_key.clone();
        }
        if !saved.kt_origin.is_empty() && !c.kt_origin_explicit {
            c.trusted_kt_origin = saved.kt_origin.clone();
        }
        if let Some(kt) = crate::keychain::load_daemon_kt_settings(&c.vault_path) {
            if !c.kt_pubkey_explicit
                && let Some(pk) = kt.kt_public_key.filter(|s| !s.trim().is_empty())
            {
                c.trusted_kt_pubkey_b64 = Some(pk);
            }
            if !c.kt_origin_explicit
                && let Some(orig) = kt.kt_origin.filter(|s| !s.trim().is_empty())
            {
                c.trusted_kt_origin = orig;
            }
        }
        if let Some(mut tok) = c.bridge_ui_setup_token.take() {
            tok.zeroize();
        }
    }

    {
        let mut st = state.write().await;
        st.rotate_tor_isolation_token();
        st.auth_token = Some(saved.auth_token.clone());
        st.authenticated_user = Some(saved.username.clone());
        st.authenticated_user_id = saved.user_id;
        st.primary_domain = saved.primary_domain.clone();
        st.account_theme = saved.theme.as_ref().map(|t| t.sanitized());
        st.last_theme_refresh_at = None;
        st.kt_verified = saved.kt_verified;
        let persisted_kt = {
            let c = config.read().await;
            crate::keychain::load_daemon_kt_state(&c.vault_path)
                .ok()
                .flatten()
                .filter(|kt| {
                    kt.origin == c.trusted_kt_origin
                        && c.trusted_kt_pubkey_b64
                            .as_deref()
                            .is_some_and(|pk| pk.trim() == kt.log_key_b64.trim())
                })
        };
        match (
            persisted_kt,
            saved.kt_tree_size,
            saved.kt_root_hash.as_ref(),
        ) {
            (Some(p), Some(s_sz), _) if p.tree_size >= s_sz => {
                st.kt_tree_size = Some(p.tree_size);
                st.kt_root_hash = Some(p.root_hash);
            }
            (Some(p), None, _) => {
                st.kt_tree_size = Some(p.tree_size);
                st.kt_root_hash = Some(p.root_hash);
            }
            (_, s_sz, s_root) => {
                st.kt_tree_size = s_sz;
                st.kt_root_hash = s_root.cloned();
            }
        }
        st.min_srp_version = if restore_custody == CustodyMode::SovereignZeroKnowledge {
            saved.min_srp_version.max(3)
        } else {
            saved.min_srp_version
        };
        st.explicitly_locked = false;
        st.reset_sync_tracking();
        st.mailbox_keys_checked = false;
        st.last_sync_status = "Session restored from OS keychain".to_string();
        st.last_sync_error = None;
    }

    vault.read().await.notify_sync();
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::{get, post}};
    use elektrine_core::{MLKEM768_EK_LEN, XWING_PUBLIC_KEY_LEN};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn med09_sync_auth_enforces_require_opaque_on_opaque_export_dek_pin_and_account_flag() {
        let mut xwing_pk = [0u8; XWING_PUBLIC_KEY_LEN];
        xwing_pk[..MLKEM768_EK_LEN].fill(0x01);
        xwing_pk[MLKEM768_EK_LEN] = 0x09;
        let xwing_pk_b64 = BASE64_STANDARD.encode(xwing_pk);

        let app = Router::new()
            .route(
                "/api/auth/opaque/params",
                get({
                    let pk = xwing_pk_b64.clone();
                    move || {
                        let pk = pk.clone();
                        async move {
                            Json(serde_json::json!({
                                "version": 2,
                                "pq_ake": "xwing",
                                "server_xwing_pk": pk
                            }))
                        }
                    }
                }),
            )
            .route(
                "/api/auth/srp/challenge",
                post(|| async {
                    Json(serde_json::json!({
                        "mode": "srp",
                        "challenge_id": "downgraded-srp-1",
                        "salt": BASE64_STANDARD.encode([0x11u8; 16]),
                        "B": "01",
                        "identity": "alice",
                        "version": 3
                    }))
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir1 = std::env::temp_dir().join(format!("elektrined-sync-med09-1-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir1).unwrap();
        let cfg1 = Config {
            server_url: base_url.clone(),
            tor_enabled: false,
            vault_path: dir1.clone(),
            trusted_kt_pubkey_b64: None,
            trusted_kt_witnesses: Vec::new(),
            kt_witness_quorum: 0,
            ..Config::default()
        };
        let cfg1_arc = Arc::new(RwLock::new(cfg1.clone()));
        let vault1 = Arc::new(RwLock::new(crate::vault::VaultStore::new_locked()));
        let state1 = DaemonSyncState::new_shared(&cfg1);

        // 1. wrapped_dek.kdf == "opaque-export" must fail closed on SRP challenge.
        let err_dek = authenticate_remote_srp_bundle(
            &cfg1_arc,
            &vault1,
            &state1,
            SrpLoginRequest {
                username: "alice",
                password: "Password123!",
                wrapped_dek_override: Some(WrappedDek {
                    version: 3,
                    algorithm: "AES-256-GCM".to_string(),
                    kdf: "opaque-export".to_string(),
                    salt: String::new(),
                    iv: BASE64_STANDARD.encode([0x22u8; 12]),
                    ciphertext: BASE64_STANDARD.encode([0x33u8; 48]),
                    opaque_version: Some(2),
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            err_dek.contains("opaque_downgrade_blocked"),
            "opaque-export DEK must refuse SRP fallback, got: {err_dek}"
        );

        // 2. Persisted PQ-OPAQUE pin on disk must fail closed even without wrapped_dek_override.
        let dir2 = std::env::temp_dir().join(format!("elektrined-sync-med09-2-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir2).unwrap();
        let mut pins = std::collections::HashMap::new();
        pins.insert(base_url.clone(), xwing_pk_b64);
        crate::keychain::save_daemon_pq_opaque_pins(&dir2, &pins).unwrap();

        let cfg2 = Config {
            server_url: base_url.clone(),
            tor_enabled: false,
            vault_path: dir2.clone(),
            trusted_kt_pubkey_b64: None,
            trusted_kt_witnesses: Vec::new(),
            kt_witness_quorum: 0,
            ..Config::default()
        };
        let cfg2_arc = Arc::new(RwLock::new(cfg2.clone()));
        let vault2 = Arc::new(RwLock::new(crate::vault::VaultStore::new_locked()));
        let state2 = DaemonSyncState::new_shared(&cfg2);

        let err_pin = authenticate_remote_srp_bundle(
            &cfg2_arc,
            &vault2,
            &state2,
            SrpLoginRequest {
                username: "alice",
                password: "Password123!",
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            err_pin.contains("opaque_downgrade_blocked"),
            "persisted server_xwing_pk pin must refuse SRP fallback, got: {err_pin}"
        );

        // 3. Account OPAQUE flag in DaemonSyncState must also fail closed on SRP fallback.
        let dir3 = std::env::temp_dir().join(format!("elektrined-sync-med09-3-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir3).unwrap();
        let cfg3 = Config {
            server_url: base_url.clone(),
            tor_enabled: false,
            vault_path: dir3.clone(),
            trusted_kt_pubkey_b64: None,
            trusted_kt_witnesses: Vec::new(),
            kt_witness_quorum: 0,
            ..Config::default()
        };
        let cfg3_arc = Arc::new(RwLock::new(cfg3.clone()));
        let vault3 = Arc::new(RwLock::new(crate::vault::VaultStore::new_locked()));
        let state3 = DaemonSyncState::new_shared(&cfg3);
        {
            let mut st = state3.write().await;
            st.authenticated_user = Some("alice".to_string());
            st.require_opaque = true;
        }
        let err_flag = authenticate_remote_srp_bundle(
            &cfg3_arc,
            &vault3,
            &state3,
            SrpLoginRequest {
                username: "alice",
                password: "Password123!",
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            err_flag.contains("opaque_downgrade_blocked"),
            "account require_opaque flag must refuse SRP fallback, got: {err_flag}"
        );

        let _ = std::fs::remove_dir_all(&dir1);
        let _ = std::fs::remove_dir_all(&dir2);
        let _ = std::fs::remove_dir_all(&dir3);
        srv.abort();
    }

    #[tokio::test]
    async fn m01_browser_pairing_completion_consumes_and_zeroizes_bridge_ui_setup_token() {
        let material = BrowserPairingMaterial::generate().expect("pairing material");
        let pairing_id = material.pairing_id.clone();
        let mdk = [0x42u8; 32];
        let sealed = crate::crypto::pairing::seal_pairing_bundle_for_daemon(
            &material.pairing_id,
            &material.public_key_b64,
            &material.code_digits,
            Some(&mdk),
            Some("alice"),
        )
        .expect("seal browser pairing bundle");

        let route_path = format!("/api/auth/elektrined/pair/{pairing_id}");
        let approved_json = serde_json::json!({
            "token": "tok_paired_m01",
            "user": {
                "id": 42,
                "username": "alice",
                "primary_domain": "elektrine.com"
            },
            "sealed": {
                "browser_pk": sealed.browser_pk,
                "iv": sealed.iv,
                "ciphertext": sealed.ciphertext
            }
        });

        let app = Router::new().route(
            &route_path,
            get({
                let payload = approved_json.clone();
                move || {
                    let payload = payload.clone();
                    async move { Json(payload) }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir =
            std::env::temp_dir().join(format!("elektrined-sync-m01-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let cfg = Config {
            server_url: base_url.clone(),
            tor_enabled: false,
            vault_path: dir.clone(),
            trusted_kt_pubkey_b64: None,
            trusted_kt_witnesses: Vec::new(),
            kt_witness_quorum: 0,
            bridge_ui_setup_token: Some(Zeroizing::new(
                "0123456789abcdef0123456789abcdef".to_string(),
            )),
            ..Config::default()
        };
        let cfg_arc = Arc::new(RwLock::new(cfg.clone()));
        let vault = Arc::new(RwLock::new(crate::vault::VaultStore::new_locked()));
        let state = DaemonSyncState::new_shared(&cfg);

        {
            let now = Instant::now();
            let mut st = state.write().await;
            st.pending_pairing = Some(PendingBrowserPairing {
                material,
                server_url: base_url.clone(),
                connect_url: format!("{base_url}/account/elektrined/connect?id={pairing_id}"),
                display_code: "123-456".to_string(),
                kt_origin: "elektrine.com/kt/v1".to_string(),
                kt_pubkey: None,
                persist_to_keychain: false,
                expires_at: now + Duration::from_secs(300),
                next_poll_at: now,
                rate_limited_until: None,
                poll_count: 0,
                in_flight: false,
                last_error: None,
            });
        }

        assert!(cfg_arc.read().await.bridge_ui_setup_token.is_some());

        let outcome = poll_and_complete_browser_pairing_opts(&cfg_arc, &vault, &state, true)
            .await
            .expect("browser pairing completion should succeed");
        assert_eq!(
            outcome,
            PairingCompletionOutcome::Completed("alice".to_string())
        );
        assert!(
            cfg_arc.read().await.bridge_ui_setup_token.is_none(),
            "bridge_ui_setup_token must be cleared and zeroized once browser pairing completes"
        );

        let _ = std::fs::remove_dir_all(&dir);
        srv.abort();
    }
}
