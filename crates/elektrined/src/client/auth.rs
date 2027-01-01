use super::*;

impl ElektrineApiClient {
    pub async fn fetch_elektrined_version(
        &self,
    ) -> Result<crate::update::RemoteReleaseInfo, String> {
        let url = format!("{}/elektrined/version.json", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format_transport_error("Update check failed", &e, self.tor_proxy))?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Err("Server does not publish elektrined release metadata yet".to_string());
        }
        if !status.is_success() {
            return Err(format!("Update check returned HTTP {}", status.as_u16()));
        }

        let buf = read_bounded_bytes(resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("Update metadata response error: {e}"))?;

        let info: crate::update::RemoteReleaseInfo = serde_json::from_slice(&buf)
            .map_err(|e| format!("Invalid update metadata JSON: {e}"))?;
        if info.version.trim().is_empty() {
            return Err("Update metadata missing version".to_string());
        }
        Ok(info)
    }

    fn load_pinned_pq_opaque_pk(&self) -> Result<Option<[u8; XWING_PUBLIC_KEY_LEN]>, String> {
        if let Some(ref dir) = self.trust_state_dir {
            let persisted = crate::keychain::load_daemon_pq_opaque_pins(dir).map_err(|e| {
                format!("pq_opaque_pin_store_error: failed to load persisted PQ-OPAQUE pins: {e}")
            })?;
            if let Some(pk_b64) = persisted.get(&self.base_url) {
                let raw = BASE64_STANDARD.decode(pk_b64.trim()).map_err(|e| {
                    format!(
                        "pq_opaque_pin_store_error: corrupted pin base64 for {}: {e}",
                        self.base_url
                    )
                })?;
                let arr: [u8; XWING_PUBLIC_KEY_LEN] = raw.try_into().map_err(|_| {
                    format!(
                        "pq_opaque_pin_store_error: corrupted pin length for {}",
                        self.base_url
                    )
                })?;
                return Ok(Some(arr));
            }
            return Ok(None);
        }

        let pinned = observed_pq_opaque_pks()
            .lock()
            .ok()
            .and_then(|map| map.get(&self.base_url).copied());
        Ok(pinned)
    }

    fn store_pinned_pq_opaque_pk(&self, pk: &[u8; XWING_PUBLIC_KEY_LEN]) -> Result<(), String> {
        let encoded = BASE64_STANDARD.encode(pk);
        if let Some(ref dir) = self.trust_state_dir {
            let mut persisted = crate::keychain::load_daemon_pq_opaque_pins(dir)?;
            persisted.insert(self.base_url.clone(), encoded);
            crate::keychain::save_daemon_pq_opaque_pins(dir, &persisted)?;
            return Ok(());
        }

        if let Ok(mut map) = observed_pq_opaque_pks().lock() {
            map.insert(self.base_url.clone(), *pk);
        }
        let daemon_dir = default_pq_opaque_pins_dir()
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(dir) = daemon_dir {
            let mut persisted = crate::keychain::load_daemon_pq_opaque_pins(&dir)?;
            persisted.insert(self.base_url.clone(), encoded);
            crate::keychain::save_daemon_pq_opaque_pins(&dir, &persisted)?;
        }
        Ok(())
    }

    pub async fn fetch_opaque_server_xwing_pk_checked(
        &self,
    ) -> Result<Option<[u8; XWING_PUBLIC_KEY_LEN]>, String> {
        Ok(self.fetch_opaque_params_checked().await?.server_xwing_pk)
    }

    async fn fetch_opaque_params_checked(&self) -> Result<OpaqueServerParams, String> {
        let url = format!("{}/api/auth/opaque/params", self.base_url);
        let pinned_pk = self.load_pinned_pq_opaque_pk()?;

        let resp = match self.http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                eprintln!("elektrined warning: failed to fetch PQ-OPAQUE params from {url}: {e}");
                if pinned_pk.is_some() {
                    return Err(format!(
                        "pq_opaque_downgrade_blocked: network error fetching {url} after PQ key was previously observed: {e}"
                    ));
                }
                return Ok(OpaqueServerParams::default());
            }
        };

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            if pinned_pk.is_some() {
                eprintln!(
                    "elektrined warning: {url} returned HTTP 404 after PQ-OPAQUE key was previously observed for {}",
                    self.base_url
                );
                return Err(
                    "pq_opaque_downgrade_detected: /api/auth/opaque/params disappeared (HTTP 404) after PQ key was previously observed"
                        .to_string(),
                );
            }
            return Ok(OpaqueServerParams::default());
        }

        if !status.is_success() {
            eprintln!(
                "elektrined warning: unexpected HTTP {} from {url} while fetching PQ-OPAQUE params",
                status.as_u16()
            );
            if pinned_pk.is_some() {
                return Err(format!(
                    "pq_opaque_downgrade_blocked: /api/auth/opaque/params returned HTTP {} after PQ key was previously observed",
                    status.as_u16()
                ));
            }
            return Ok(OpaqueServerParams::default());
        }

        let val = match read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
            .await
        {
            Ok(v) => v,
            Err(e) => {
                eprintln!("elektrined warning: invalid PQ-OPAQUE params JSON from {url}: {e}");
                if pinned_pk.is_some() {
                    return Err(format!(
                        "pq_opaque_downgrade_blocked: invalid PQ-OPAQUE params JSON after PQ key was previously observed: {e}"
                    ));
                }
                return Ok(OpaqueServerParams::default());
            }
        };

        let monarch_email_domain = val
            .get("monarch_email_domain")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let blind_login = val
            .get("blind_login")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let Some(pk_b64) = val
            .get("server_xwing_pk")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            if pinned_pk.is_some() {
                eprintln!(
                    "elektrined warning: {url} omitted server_xwing_pk after PQ key was previously observed"
                );
                return Err(
                    "pq_opaque_downgrade_detected: server_xwing_pk omitted after PQ key was previously observed"
                        .to_string(),
                );
            }
            return Ok(OpaqueServerParams {
                server_xwing_pk: None,
                monarch_email_domain,
                blind_login,
            });
        };

        let raw = match BASE64_STANDARD.decode(pk_b64) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("elektrined warning: invalid server_xwing_pk base64 from {url}: {e}");
                if pinned_pk.is_some() {
                    return Err(
                        "pq_opaque_downgrade_blocked: invalid server_xwing_pk base64 after PQ key was previously observed"
                            .to_string(),
                    );
                }
                return Ok(OpaqueServerParams {
                    server_xwing_pk: None,
                    monarch_email_domain,
                    blind_login,
                });
            }
        };

        let pk: [u8; XWING_PUBLIC_KEY_LEN] = match raw.try_into() {
            Ok(arr) => arr,
            Err(_) => {
                eprintln!(
                    "elektrined warning: server_xwing_pk from {url} has unexpected length (expected {XWING_PUBLIC_KEY_LEN} bytes)"
                );
                if pinned_pk.is_some() {
                    return Err(
                        "pq_opaque_downgrade_blocked: invalid server_xwing_pk length after PQ key was previously observed"
                            .to_string(),
                    );
                }
                return Ok(OpaqueServerParams {
                    server_xwing_pk: None,
                    monarch_email_domain,
                    blind_login,
                });
            }
        };

        if let Some(expected) = pinned_pk {
            if !bool::from(expected.ct_eq(&pk)) {
                eprintln!(
                    "elektrined security error: PQ-OPAQUE server X-Wing public key mismatch for {}",
                    self.base_url
                );
                return Err(format!(
                    "pq_opaque_key_mismatch: server X-Wing public key for {} changed from previously pinned key",
                    self.base_url
                ));
            }
            return Ok(OpaqueServerParams {
                server_xwing_pk: Some(pk),
                monarch_email_domain,
                blind_login,
            });
        }

        self.store_pinned_pq_opaque_pk(&pk).map_err(|e| {
            format!("pq_opaque_pin_persist_failed: failed to persist observed PQ-OPAQUE key: {e}")
        })?;
        Ok(OpaqueServerParams {
            server_xwing_pk: Some(pk),
            monarch_email_domain,
            blind_login,
        })
    }

    async fn monarch_blind_lookup(
        &self,
        local_username: &str,
    ) -> Result<(String, Option<String>), String> {
        let (blinded_pt, blind_le) = r255_client_blind_input("username", local_username.as_bytes())
            .map_err(|e| format!("monarch_blind_failed: {e}"))?;
        let url = format!("{}/api/auth/monarch/blind", self.base_url);
        let body = serde_json::json!({
            "blinded_point": BASE64_STANDARD.encode(blinded_pt)
        });
        let resp = self
            .apply_dpop_issuance(self.http.post(&url), "POST", &url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format_transport_error("network_error", &e, self.tor_proxy))?;

        self.capture_dpop_nonce(resp.headers());

        let status = resp.status();
        if !status.is_success() {
            let err_body =
                read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
                    .await
                    .ok();
            return Err(format_srp_http_error(
                "monarch_blind",
                status,
                err_body.as_ref(),
            ));
        }

        let val = read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_monarch_blind_json: {e}"))?;

        let eval_b64 = val
            .get("evaluated_point")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "missing_evaluated_point".to_string())?;
        let eval_bytes: [u8; R255_ELEMENT_LEN] = BASE64_STANDARD
            .decode(eval_b64)
            .map_err(|_| "invalid_evaluated_point_base64".to_string())?
            .try_into()
            .map_err(|_| "invalid_evaluated_point_length".to_string())?;
        let unblinded = r255_client_unblind_point(&eval_bytes, &blind_le)
            .map_err(|e| format!("monarch_unblind_failed: {e}"))?;
        let token_b64 = BASE64_STANDARD.encode(unblinded);

        let prev_token_b64 = match val
            .get("previous_evaluated_point")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(prev_b64) => {
                let prev_bytes: [u8; R255_ELEMENT_LEN] = BASE64_STANDARD
                    .decode(prev_b64)
                    .map_err(|_| "invalid_previous_evaluated_point_base64".to_string())?
                    .try_into()
                    .map_err(|_| "invalid_previous_evaluated_point_length".to_string())?;
                let prev_unblinded = r255_client_unblind_point(&prev_bytes, &blind_le)
                    .map_err(|e| format!("monarch_unblind_prev_failed: {e}"))?;
                Some(BASE64_STANDARD.encode(prev_unblinded))
            }
            None => None,
        };

        Ok((token_b64, prev_token_b64))
    }

    async fn opaque_blind_challenge_raw(
        &self,
        identity_token_b64: &str,
        prev_identity_token_b64: Option<&str>,
        ke1_b64: &str,
        pq_ct_b64: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/auth/opaque/challenge", self.base_url);
        let mut body = serde_json::json!({
            "identity_token": identity_token_b64,
            "ke1": ke1_b64
        });
        if let Some(prev) = prev_identity_token_b64 {
            body["previous_identity_token"] = serde_json::Value::String(prev.to_string());
        }
        if let Some(pq_ct) = pq_ct_b64 {
            body["pq_ct"] = serde_json::Value::String(pq_ct.to_string());
        }
        let resp = self
            .apply_dpop_issuance(self.http.post(&url), "POST", &url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format_transport_error("network_error", &e, self.tor_proxy))?;

        self.capture_dpop_nonce(resp.headers());

        let status = resp.status();
        if !status.is_success() {
            let err_body =
                read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
                    .await
                    .ok();
            return Err(format_srp_http_error(
                "opaque_challenge",
                status,
                err_body.as_ref(),
            ));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_challenge_json: {e}"))
    }

    async fn opaque_verify_blind(
        &self,
        identity_token_b64: &str,
        challenge_id: &str,
        ke3_b64: &str,
        two_factor_code: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/auth/opaque/verify", self.base_url);
        let mut body = serde_json::json!({
            "identity_token": identity_token_b64,
            "challenge_id": challenge_id,
            "ke3": ke3_b64
        });
        if let Some(code) = two_factor_code.map(str::trim).filter(|s| !s.is_empty()) {
            body["two_factor_code"] = serde_json::Value::String(code.to_string());
        }

        let resp = self
            .apply_dpop_issuance(self.http.post(&url), "POST", &url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format_transport_error("network_error", &e, self.tor_proxy))?;

        self.capture_dpop_nonce(resp.headers());

        let status = resp.status();
        if !status.is_success() {
            let err_body =
                read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
                    .await
                    .ok();
            return Err(format_srp_http_error(
                "opaque_verify",
                status,
                err_body.as_ref(),
            ));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_verify_json: {e}"))
    }

    pub async fn srp_challenge(&self, username: &str) -> Result<SrpChallengeResponse, String> {
        let val = self
            .srp_or_opaque_challenge_raw(username, None, None)
            .await?;
        serde_json::from_value::<SrpChallengeResponse>(val)
            .map_err(|e| format!("invalid_challenge_json: {e}"))
    }

    async fn srp_or_opaque_challenge_raw(
        &self,
        username: &str,
        ke1_b64: Option<&str>,
        pq_ct_b64: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/auth/srp/challenge", self.base_url);
        let mut body = serde_json::json!({ "username": username });
        if let Some(ke1) = ke1_b64 {
            body["ke1"] = serde_json::Value::String(ke1.to_string());
        }
        if let Some(pq_ct) = pq_ct_b64 {
            body["pq_ct"] = serde_json::Value::String(pq_ct.to_string());
        }
        let resp = self
            .apply_dpop_issuance(self.http.post(&url), "POST", &url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format_transport_error("network_error", &e, self.tor_proxy))?;

        self.capture_dpop_nonce(resp.headers());

        let status = resp.status();
        if !status.is_success() {
            let err_body =
                read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
                    .await
                    .ok();
            return Err(format_srp_http_error(
                "srp_challenge",
                status,
                err_body.as_ref(),
            ));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_challenge_json: {e}"))
    }

    pub async fn opaque_verify_with_user(
        &self,
        username: &str,
        challenge_id: &str,
        ke3_b64: &str,
        two_factor_code: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/auth/opaque/verify", self.base_url);
        let mut body = serde_json::json!({
            "username": username,
            "challenge_id": challenge_id,
            "ke3": ke3_b64
        });
        if let Some(code) = two_factor_code.map(str::trim).filter(|s| !s.is_empty()) {
            body["two_factor_code"] = serde_json::Value::String(code.to_string());
        }

        let resp = self
            .apply_dpop_issuance(self.http.post(&url), "POST", &url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format_transport_error("network_error", &e, self.tor_proxy))?;

        self.capture_dpop_nonce(resp.headers());

        let status = resp.status();
        if !status.is_success() {
            let err_body =
                read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
                    .await
                    .ok();
            return Err(format_srp_http_error(
                "opaque_verify",
                status,
                err_body.as_ref(),
            ));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_verify_json: {e}"))
    }

    pub async fn srp_verify(
        &self,
        challenge_id: &str,
        a_pub_hex: &str,
        m1_hex: &str,
    ) -> Result<SrpVerifyResponse, String> {
        let val = self.srp_verify_raw(challenge_id, a_pub_hex, m1_hex).await?;
        serde_json::from_value(val).map_err(|e| format!("invalid_verify_json: {e}"))
    }

    pub async fn srp_verify_raw(
        &self,
        challenge_id: &str,
        a_pub_hex: &str,
        m1_hex: &str,
    ) -> Result<serde_json::Value, String> {
        self.srp_verify_with_user("", challenge_id, a_pub_hex, m1_hex, None)
            .await
    }

    pub async fn srp_verify_with_user(
        &self,
        username: &str,
        challenge_id: &str,
        a_pub_hex: &str,
        m1_hex: &str,
        two_factor_code: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/auth/srp/verify", self.base_url);
        let mut body = serde_json::json!({
            "username": username,
            "challenge_id": challenge_id,
            "A": a_pub_hex,
            "M1": m1_hex
        });
        if let Some(code) = two_factor_code.map(str::trim).filter(|s| !s.is_empty()) {
            body["two_factor_code"] = serde_json::Value::String(code.to_string());
        }

        let resp = self
            .apply_dpop_issuance(self.http.post(&url), "POST", &url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format_transport_error("network_error", &e, self.tor_proxy))?;

        self.capture_dpop_nonce(resp.headers());

        let status = resp.status();
        if !status.is_success() {
            let err_body =
                read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
                    .await
                    .ok();
            return Err(format_srp_http_error(
                "srp_verify",
                status,
                err_body.as_ref(),
            ));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_verify_json: {e}"))
    }

    pub async fn fetch_and_pin_kt_head(
        &self,
        origin_override: Option<&str>,
    ) -> Result<(String, String, VerifiedCheckpoint), String> {
        let url = format!("{}/api/kt/head", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format_transport_error("kt_head_network_error", &e, self.tor_proxy))?;

        if !resp.status().is_success() {
            return Err(format!("kt_head_http_{}", resp.status()));
        }

        let val = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("kt_head_json_error: {e}"))?;

        let pubkey_b64 = val
            .get("public_key")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "kt_head_missing_public_key".to_string())?
            .to_string();

        let origin = origin_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                val.get("origin")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or(crate::config::DEFAULT_KT_ORIGIN)
            .to_string();

        let cp = self
            .fetch_and_verify_kt_checkpoint(&origin, &pubkey_b64)
            .await?;

        Ok((pubkey_b64, origin, cp))
    }

    pub async fn fetch_and_verify_kt_checkpoint(
        &self,
        expected_origin: &str,
        trusted_pubkey_b64: &str,
    ) -> Result<VerifiedCheckpoint, String> {
        self.fetch_and_verify_kt_checkpoint_with_witnesses(
            expected_origin,
            trusted_pubkey_b64,
            &self.kt_witnesses,
            self.kt_witness_quorum,
        )
        .await
    }

    pub async fn fetch_and_verify_kt_checkpoint_with_witnesses(
        &self,
        expected_origin: &str,
        trusted_pubkey_b64: &str,
        witnesses: &[TrustedWitness],
        quorum: usize,
    ) -> Result<VerifiedCheckpoint, String> {
        let pub_bytes_vec = BASE64_STANDARD
            .decode(trusted_pubkey_b64.trim())
            .map_err(|_| "invalid_trusted_kt_pubkey_base64".to_string())?;
        if pub_bytes_vec.len() != 32 {
            return Err("invalid_trusted_kt_pubkey_length".to_string());
        }
        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(&pub_bytes_vec);

        let url = format!("{}/api/kt/checkpoint", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format_transport_error("kt_network_error", &e, self.tor_proxy))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("kt_checkpoint_http_{}", resp.status()));
        }

        let note_text = read_bounded_text(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("kt_read_error: {e}"))?;

        let now_unix_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());

        let cp = verify_checkpoint_with_witnesses(
            &note_text,
            expected_origin,
            &pub_bytes,
            witnesses,
            quorum,
            now_unix_sec,
        )
        .map_err(|e| format!("kt_verification_failed: {e}"))?;

        if let Some(ref dir) = self.trust_state_dir {
            let trimmed_pub = trusted_pubkey_b64.trim();
            let existing_opt = crate::keychain::load_daemon_kt_state(dir)
                .map_err(|e| format!("kt_state_load_failed: {e}"))?;
            let mut next_state = match existing_opt {
                Some(existing)
                    if existing.origin == expected_origin
                        && existing.log_key_b64.trim() == trimmed_pub =>
                {
                    if existing.witness_quorum > 0 && quorum < existing.witness_quorum {
                        return Err(format!(
                            "kt_witness_quorum_downgrade_blocked: active witness quorum {} is lower than persisted quorum {}",
                            quorum, existing.witness_quorum
                        ));
                    }
                    self.verify_kt_checkpoint_advance(existing.tree_size, &existing.root_hash, &cp)
                        .await?;
                    let mut updated = existing;
                    updated.tree_size = cp.tree_size;
                    updated.root_hash = cp.root_hash.clone();
                    updated.witness_quorum = quorum;
                    updated.witness_keys = witnesses
                        .iter()
                        .map(|w| format!("{}:{}", w.name, BASE64_STANDARD.encode(w.public_key)))
                        .collect();
                    updated
                }
                _ => crate::keychain::PersistedKtState {
                    origin: expected_origin.to_string(),
                    log_key_b64: trimmed_pub.to_string(),
                    tree_size: cp.tree_size,
                    root_hash: cp.root_hash.clone(),
                    witness_quorum: quorum,
                    witness_keys: witnesses
                        .iter()
                        .map(|w| format!("{}:{}", w.name, BASE64_STANDARD.encode(w.public_key)))
                        .collect(),
                    recipients: HashMap::new(),
                },
            };
            // Ensure root_hash/tree_size always reflect the verified checkpoint.
            next_state.tree_size = cp.tree_size;
            next_state.root_hash = cp.root_hash.clone();
            crate::keychain::save_daemon_kt_state(dir, &next_state)
                .map_err(|e| format!("kt_state_persist_failed: {e}"))?;
        }

        Ok(cp)
    }

    pub async fn verify_kt_checkpoint_advance(
        &self,
        prev_size: u64,
        prev_root_b64: &str,
        new_cp: &VerifiedCheckpoint,
    ) -> Result<(), String> {
        if new_cp.tree_size < prev_size {
            return Err(format!(
                "kt_checkpoint_rollback_detected: tree shrank from {} to {}",
                prev_size, new_cp.tree_size
            ));
        }
        if new_cp.tree_size == prev_size {
            if !prev_root_b64.is_empty() && new_cp.root_hash != prev_root_b64 {
                return Err(
                    "kt_checkpoint_equivocation_detected: root changed without tree growth"
                        .to_string(),
                );
            }
            return Ok(());
        }
        if prev_size == 0 {
            if !prev_root_b64.is_empty() {
                let empty_b64 = BASE64_STANDARD.encode(rfc6962_root_from_leaf_hashes(&[]));
                if prev_root_b64 != empty_b64 {
                    return Err("kt_consistency_invalid_empty_root".to_string());
                }
            }
            return Ok(());
        }
        if prev_root_b64.is_empty() {
            return Err("kt_consistency_missing_previous_root".to_string());
        }

        let consistency_url = format!("{}/api/kt/consistency", self.base_url);
        if let Ok(resp) = self
            .http
            .get(&consistency_url)
            .query(&[("old_size", prev_size), ("new_size", new_cp.tree_size)])
            .send()
            .await
            && resp.status().is_success()
        {
            let json_val = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
                .await
                .map_err(|e| format!("kt_consistency_invalid_json: {e}"))?;
            let arr = json_val
                .get("proof")
                .and_then(|v| v.as_array())
                .or_else(|| json_val.as_array())
                .ok_or_else(|| "kt_consistency_invalid_proof_array".to_string())?;
            let mut proof_b64 = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| "kt_consistency_invalid_hash_entry".to_string())?;
                proof_b64.push(s.to_string());
            }
            return verify_consistency_proof(
                prev_size,
                new_cp.tree_size,
                prev_root_b64,
                &new_cp.root_hash,
                &proof_b64,
            )
            .map_err(|e| format!("kt_consistency_proof_invalid: {e}"));
        }

        if new_cp.tree_size <= 2_000 {
            let entries_url = format!("{}/api/kt/entries", self.base_url);
            if let Ok(resp) = self
                .http
                .get(&entries_url)
                .query(&[("start", 0u64), ("limit", new_cp.tree_size)])
                .send()
                .await
                && resp.status().is_success()
            {
                let json_val =
                    read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
                        .await
                        .map_err(|e| format!("kt_entries_invalid_json: {e}"))?;
                let arr = json_val
                    .get("leaves")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| "kt_entries_missing_leaves".to_string())?;
                let mut leaves_b64 = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item
                        .as_str()
                        .ok_or_else(|| "kt_entries_invalid_leaf".to_string())?;
                    leaves_b64.push(s.to_string());
                }
                return verify_consistency_from_leaves(
                    prev_size,
                    new_cp.tree_size,
                    prev_root_b64,
                    &new_cp.root_hash,
                    &leaves_b64,
                )
                .map_err(|e| format!("kt_consistency_entries_mismatch: {e}"));
            }
        }

        Err("kt_consistency_proof_unavailable".to_string())
    }

    async fn try_pin_continuity_manifest_after_auth(&self, kt_pubkey_b64: Option<&str>) {
        if self.trust_state_dir.is_none() {
            return;
        }
        let extra_kt = kt_pubkey_b64
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let res = if let Some(kt_pub) = extra_kt {
            let mut policy = self.default_continuity_policy();
            if let Ok(updated) = policy.clone().with_extra_ed25519_b64(kt_pub) {
                policy = updated;
            }
            self.fetch_and_pin_continuity_manifest_with_policy(&policy)
                .await
        } else {
            self.fetch_and_pin_continuity_manifest().await
        };
        if let Err(err) = res
            && err.contains("continuity_manifest_verification_failed")
        {
            eprintln!("elektrined warning: {err}");
        }
    }

    pub async fn authenticate_srp(
        &self,
        username: &str,
        password: &str,
        trusted_kt_pubkey_b64: Option<&str>,
        expected_kt_origin: &str,
    ) -> Result<RemoteSrpAuth, String> {
        self.authenticate_srp_with_options(
            username,
            password,
            SrpAuthOptions {
                two_factor_code: None,
                trusted_kt_pubkey_b64,
                expected_kt_origin,
                min_srp_version: 0,
                has_account_key_dek: false,
                require_opaque: false,
                allow_legacy_srp_upgrade: false,
                prev_kt_checkpoint: None,
            },
        )
        .await
    }

    pub async fn authenticate_srp_with_options(
        &self,
        username: &str,
        password: &str,
        opts: SrpAuthOptions<'_>,
    ) -> Result<RemoteSrpAuth, String> {
        let had_persisted_opaque_pin = self.load_pinned_pq_opaque_pk()?.is_some();
        let opaque_params = self.fetch_opaque_params_checked().await?;
        let opaque_start =
            opaque_login_start(password.as_bytes(), opaque_params.server_xwing_pk.as_ref())
                .map_err(|e| format!("opaque_start_failed: {e}"))?;
        let ke1_b64 = BASE64_STANDARD.encode(opaque_start.ke1);
        let pq_ct_b64 = opaque_start
            .pq_ct
            .as_ref()
            .map(|ct| BASE64_STANDARD.encode(ct));

        let monarch_local = if opaque_params.blind_login {
            opaque_params
                .monarch_email_domain
                .as_deref()
                .and_then(|d| extract_monarch_local_username(username, d))
        } else {
            None
        };

        let (blind_identity_token, raw_challenge) = if let Some(local) = monarch_local {
            let (id_tok, prev_id_tok) = self.monarch_blind_lookup(&local).await?;
            let raw = self
                .opaque_blind_challenge_raw(
                    &id_tok,
                    prev_id_tok.as_deref(),
                    &ke1_b64,
                    pq_ct_b64.as_deref(),
                )
                .await?;
            (Some(id_tok), raw)
        } else {
            let raw = self
                .srp_or_opaque_challenge_raw(username, Some(&ke1_b64), pq_ct_b64.as_deref())
                .await?;
            (None, raw)
        };

        let require_opaque =
            opts.require_opaque || blind_identity_token.is_some() || had_persisted_opaque_pin;

        if raw_challenge
            .get("mode")
            .and_then(|v| v.as_str())
            .is_some_and(|m| m.eq_ignore_ascii_case("opaque"))
        {
            if blind_identity_token.is_some() && opaque_start.pq_ct.is_none() {
                return Err(
                    "pq_opaque_downgrade_blocked: missing server X-Wing public key for Monarch blind PQ-OPAQUE sign-in"
                        .to_string(),
                );
            }
            if opaque_start.pq_ct.is_some()
                && raw_challenge
                    .get("pq_ake")
                    .and_then(|v| v.as_bool())
                    == Some(false)
            {
                return Err(
                    "pq_opaque_downgrade_blocked: server downgraded PQ-OPAQUE handshake to classical 3DH"
                        .to_string(),
                );
            }
            let challenge_id = raw_challenge
                .get("challenge_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "invalid_opaque_challenge_id".to_string())?;
            let ke2_b64 = raw_challenge
                .get("ke2")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "invalid_opaque_ke2".to_string())?;
            let ke2_bytes = BASE64_STANDARD
                .decode(ke2_b64)
                .map_err(|_| "invalid_opaque_ke2_base64".to_string())?;

            let finished = opaque_login_finish(&opaque_start.state, &ke2_bytes)
                .map_err(|e| format!("opaque_login_failed: {e}"))?;
            let ke3_b64 = BASE64_STANDARD.encode(finished.ke3);
            let opaque_kek = Zeroizing::new(finished.kek);

            let verify_json = if let Some(ref id_tok) = blind_identity_token {
                self.opaque_verify_blind(id_tok, challenge_id, &ke3_b64, opts.two_factor_code)
                    .await?
            } else {
                self.opaque_verify_with_user(username, challenge_id, &ke3_b64, opts.two_factor_code)
                    .await?
            };

            let token = Zeroizing::new(
                verify_json["token"]
                    .as_str()
                    .ok_or_else(|| "missing_session_token_in_opaque_verify".to_string())?
                    .to_string(),
            );

            let user_id = verify_json
                .get("user")
                .and_then(|u| u.get("id"))
                .and_then(|id| {
                    id.as_u64()
                        .or_else(|| id.as_str().and_then(|s| s.parse::<u64>().ok()))
                });

            let mut kt_verified = false;
            let mut kt_tree_size = None;
            let mut kt_root_hash = None;
            if let Some(kt_pub) = opts.trusted_kt_pubkey_b64.filter(|s| !s.trim().is_empty()) {
                let cp = self
                    .fetch_and_verify_kt_checkpoint(opts.expected_kt_origin, kt_pub)
                    .await?;
                if let Some((prev_size, prev_root)) = opts.prev_kt_checkpoint {
                    self.verify_kt_checkpoint_advance(prev_size, prev_root, &cp)
                        .await?;
                }
                kt_verified = true;
                kt_tree_size = Some(cp.tree_size);
                kt_root_hash = Some(cp.root_hash);
            } else if self.kt_witness_quorum > 0 {
                return Err("kt_witness_quorum_requires_trusted_kt_pubkey".to_string());
            }

            self.try_pin_continuity_manifest_after_auth(opts.trusted_kt_pubkey_b64)
                .await;

            return Ok(RemoteSrpAuth {
                token: token.to_string(),
                account_key: [0u8; 32],
                opaque_kek: Some(*opaque_kek),
                salt_b64: String::new(),
                verify_json,
                user_id,
                srp_version: 3,
                kt_verified,
                kt_tree_size,
                kt_root_hash,
            });
        }

        if require_opaque {
            let offered_mode = raw_challenge
                .get("mode")
                .and_then(|v| v.as_str())
                .unwrap_or("srp");
            return Err(format!(
                "opaque_downgrade_blocked: PQ-OPAQUE authentication is required (refusing silent fallback to '{offered_mode}')"
            ));
        }

        let challenge: SrpChallengeResponse = serde_json::from_value(raw_challenge)
            .map_err(|e| format!("invalid_challenge_json: {e}"))?;
        if challenge.version == 0 {
            return Err("srp_invalid_version_0".to_string());
        }
        if challenge.version < 3 {
            if opts.min_srp_version >= 3 || opts.has_account_key_dek {
                return Err(format!(
                    "srp_version_downgrade_blocked: server offered version {} for an SRP v3+ account",
                    challenge.version
                ));
            }
            if !opts.allow_legacy_srp_upgrade {
                return Err(format!(
                    "srp_legacy_version_requires_opt_in: server offered legacy SRP version {}; explicit legacy upgrade opt-in is required",
                    challenge.version
                ));
            }
        }

        let salt_bytes = BASE64_STANDARD
            .decode(&challenge.salt)
            .map_err(|_| "invalid_challenge_salt_base64".to_string())?;

        let (srp_secret, account_key) = if challenge.version >= 2 {
            let (m_kib, t_cost, p_cost) = match challenge.kdf.as_ref() {
                Some(kdf) => {
                    if let Some(alg) = kdf.algorithm.as_deref()
                        && !alg.eq_ignore_ascii_case("argon2id")
                    {
                        return Err(format!("unsupported_srp_kdf: {alg}"));
                    }
                    (
                        kdf.m.unwrap_or(DEFAULT_ARGON2_M_KIB),
                        kdf.t.unwrap_or(DEFAULT_ARGON2_T),
                        kdf.p.unwrap_or(DEFAULT_ARGON2_P),
                    )
                }
                None => (DEFAULT_ARGON2_M_KIB, DEFAULT_ARGON2_T, DEFAULT_ARGON2_P),
            };
            let ak = Zeroizing::new(
                derive_account_key_with_params(password, &salt_bytes, m_kib, t_cost, p_cost)
                    .map_err(|e| format!("kdf_error: {e}"))?,
            );
            (Zeroizing::new(derive_srp_secret(&ak)), ak)
        } else {
            (
                Zeroizing::new(password.to_string()),
                Zeroizing::new([0u8; 32]),
            )
        };

        let b_hex_trimmed = challenge.b_pub_hex.trim();
        if b_hex_trimmed.is_empty() || b_hex_trimmed.len() > N_LEN * 2 {
            return Err("invalid_srp_server_public_key_length".to_string());
        }
        let b_bytes = decode_hex_bytes(b_hex_trimmed)?;
        let b_pub = BigUint::from_bytes_be(&b_bytes);
        let legacy_n = get_legacy_n();
        let n = if challenge.group.as_deref() == Some("rfc5054-4096")
            || challenge.version >= 3
            || b_pub >= legacy_n
        {
            get_rfc_n()
        } else {
            legacy_n
        };

        let session = SrpClientSession::new(&n);
        let (m1_bytes, k_sess_raw) = session
            .compute_proof(&challenge.identity, &srp_secret, &salt_bytes, &b_pub, &n)
            .map_err(|e| format!("srp_proof_failed: {e}"))?;
        drop(srp_secret);
        let k_sess = Zeroizing::new(k_sess_raw);

        let a_hex = encode_hex_lower(&i2osp(&session.a_pub, N_LEN));
        let m1_hex = encode_hex_lower(&m1_bytes);
        let verify_username = if blind_identity_token.is_some() {
            ""
        } else {
            username
        };
        let verify_json = self
            .srp_verify_with_user(
                verify_username,
                &challenge.challenge_id,
                &a_hex,
                &m1_hex,
                opts.two_factor_code,
            )
            .await?;

        let Some(server_m2_hex) = verify_json
            .get("M2")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        else {
            return Err("srp_missing_server_m2_proof".to_string());
        };
        let server_m2_bytes =
            decode_hex_bytes(server_m2_hex).map_err(|_| "srp_server_m2_invalid_hex".to_string())?;
        let expected_m2 = srp_m2(&session.a_pub, &m1_bytes, &k_sess);
        if server_m2_bytes.len() != expected_m2.len()
            || !bool::from(server_m2_bytes.ct_eq(&expected_m2))
        {
            return Err("srp_mutual_authentication_failed_m2_mismatch".to_string());
        }
        drop(k_sess);

        let token = Zeroizing::new(
            verify_json["token"]
                .as_str()
                .ok_or_else(|| "missing_session_token_in_srp_verify".to_string())?
                .to_string(),
        );

        let user_id = verify_json
            .get("user")
            .and_then(|u| u.get("id"))
            .and_then(|id| {
                id.as_u64()
                    .or_else(|| id.as_str().and_then(|s| s.parse::<u64>().ok()))
            });

        let mut kt_verified = false;
        let mut kt_tree_size = None;
        let mut kt_root_hash = None;
        if let Some(kt_pub) = opts.trusted_kt_pubkey_b64.filter(|s| !s.trim().is_empty()) {
            let cp = self
                .fetch_and_verify_kt_checkpoint(opts.expected_kt_origin, kt_pub)
                .await?;
            if let Some((prev_size, prev_root)) = opts.prev_kt_checkpoint {
                self.verify_kt_checkpoint_advance(prev_size, prev_root, &cp)
                    .await?;
            }
            kt_verified = true;
            kt_tree_size = Some(cp.tree_size);
            kt_root_hash = Some(cp.root_hash);
        } else if self.kt_witness_quorum > 0 {
            return Err("kt_witness_quorum_requires_trusted_kt_pubkey".to_string());
        }

        self.try_pin_continuity_manifest_after_auth(opts.trusted_kt_pubkey_b64)
            .await;

        Ok(RemoteSrpAuth {
            token: token.to_string(),
            account_key: *account_key,
            opaque_kek: None,
            salt_b64: challenge.salt,
            verify_json,
            user_id,
            srp_version: challenge.version,
            kt_verified,
            kt_tree_size,
            kt_root_hash,
        })
    }

    pub async fn authenticate_and_unlock(
        &self,
        username: &str,
        password: &str,
        wrapped_dek: &WrappedDek,
        trusted_kt_pubkey_b64: Option<&str>,
        expected_kt_origin: &str,
    ) -> Result<(String, UnlockedKeys), String> {
        let is_opaque_dek = wrapped_dek.kdf.eq_ignore_ascii_case("opaque-export");
        let has_ak_dek = wrapped_dek.kdf.eq_ignore_ascii_case("account-key") || is_opaque_dek;
        let auth = self
            .authenticate_srp_with_options(
                username,
                password,
                SrpAuthOptions {
                    two_factor_code: None,
                    trusted_kt_pubkey_b64,
                    expected_kt_origin,
                    min_srp_version: if has_ak_dek { 3 } else { 0 },
                    has_account_key_dek: has_ak_dek,
                    require_opaque: is_opaque_dek,
                    allow_legacy_srp_upgrade: false,
                    prev_kt_checkpoint: None,
                },
            )
            .await?;

        let mdk_res = if wrapped_dek.kdf.eq_ignore_ascii_case("opaque-export") {
            match auth.opaque_kek.as_ref() {
                Some(kek) => unwrap_mdk(kek, wrapped_dek),
                None => Err("missing_opaque_kek_for_opaque_export_dek"),
            }
        } else {
            let kek = Zeroizing::new(derive_vault_kek(&auth.account_key));
            unwrap_mdk(&kek, wrapped_dek)
        };

        let mdk = Zeroizing::new(mdk_res.map_err(|e| format!("vault_unwrap_failed: {e}"))?);
        let keys = UnlockedKeys {
            email_key: derive_feature_subkey(&mdk, "email"),
            cal_key: derive_feature_subkey(&mdk, "calendar"),
            contacts_key: derive_feature_subkey(&mdk, "contacts"),
            soma_key: derive_feature_subkey(&mdk, "soma"),
            drive_key: derive_feature_subkey(&mdk, "drive"),
            engram_key: derive_feature_subkey(&mdk, "engram"),
            mdk: *mdk,
        };

        Ok((auth.token.clone(), keys))
    }

    pub async fn create_browser_pairing(
        &self,
        pairing_id: &str,
        secret_hash: &str,
        public_key_b64: &str,
        code_commit: &str,
    ) -> Result<(), String> {
        let url = format!("{}/api/auth/elektrined/pair", self.base_url);
        let resp = self
            .apply_dpop_issuance(self.http.post(&url), "POST", &url)
            .json(&serde_json::json!({
                "pairing_id": pairing_id,
                "secret_hash": secret_hash,
                "public_key": public_key_b64,
                "code_commit": code_commit,
            }))
            .send()
            .await
            .map_err(|e| format_transport_error("pairing_network_error", &e, self.tor_proxy))?;

        self.capture_dpop_nonce(resp.headers());

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_secs(resp.headers()).unwrap_or(15);
            return Err(format!(
                "Too many sign-in attempts right now. Please wait {retry_secs}s and try again."
            ));
        }

        if !resp.status().is_success() {
            return Err(format!("pairing_create_http_{}", resp.status()));
        }

        Ok(())
    }

    pub async fn poll_browser_pairing(
        &self,
        pairing_id: &str,
        pairing_secret: &str,
    ) -> Result<BrowserPairingStatus, String> {
        let url = format!(
            "{}/api/auth/elektrined/pair/{}",
            self.base_url,
            encode_path_segment(pairing_id)
        );
        let resp = self
            .apply_dpop_issuance(self.http.get(&url), "GET", &url)
            .header("X-Pairing-Secret", pairing_secret)
            .send()
            .await
            .map_err(|e| {
                format_transport_error("pairing_poll_network_error", &e, self.tor_proxy)
            })?;

        self.capture_dpop_nonce(resp.headers());

        let status = resp.status();
        if status == reqwest::StatusCode::ACCEPTED {
            return Ok(BrowserPairingStatus::Pending);
        }
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_after_secs = parse_retry_after_secs(resp.headers())
                .unwrap_or(15)
                .clamp(3, 900);
            return Ok(BrowserPairingStatus::RateLimited { retry_after_secs });
        }
        if !status.is_success() {
            return Err(format!("pairing_poll_http_{status}"));
        }

        let approved = read_bounded_json::<ApprovedBrowserPairing>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_pairing_poll_json: {e}"))?;
        Ok(BrowserPairingStatus::Approved(Box::new(approved)))
    }
}

pub(super) fn format_srp_http_error(
    stage: &str,
    status: reqwest::StatusCode,
    err_body: Option<&serde_json::Value>,
) -> String {
    if let Some(body) = err_body {
        let reason = body.get("reason").and_then(|v| v.as_str()).unwrap_or("");
        if reason == "two_factor_required" {
            return "2FA required: enter your 6-digit code or use Sign in with Browser."
                .to_string();
        }
        if reason == "invalid_two_factor_code" {
            return "Invalid 6-digit two-factor code.".to_string();
        }
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            if let Some(secs) = body.get("retry_after").and_then(|v| v.as_u64()) {
                return format!(
                    "Too many login attempts: wait {secs}s or use Sign in with Browser."
                );
            }
            return "Too many login attempts: please wait a moment and try again.".to_string();
        }
        if let Some(msg) = body.get("error").and_then(|v| v.as_str())
            && !msg.trim().is_empty()
        {
            return format!("{msg} (HTTP {})", status.as_u16());
        }
    }
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return "Invalid username or password (for passkey-only accounts, use Sign in with Browser).".to_string();
    }
    format!("{stage}_http_{status}")
}

#[derive(Debug, Clone)]
pub enum ParsedRecipientPubKey {
    HybridPq {
        epoch: elektrine_core::KeyEpoch,
        x25519_pk: [u8; elektrine_core::X25519_KEY_LEN],
        mlkem768_ek: Box<[u8; elektrine_core::MLKEM768_EK_LEN]>,
    },
    RsaSpki(String),
}

pub(super) const MAX_RECIPIENT_PUBKEY_NESTING_DEPTH: usize = 4;

pub fn parse_recipient_pubkey_entry(entry: &serde_json::Value) -> Option<ParsedRecipientPubKey> {
    parse_recipient_pubkey_entry_depth(entry, 0)
}

pub(super) fn parse_recipient_pubkey_entry_depth(
    entry: &serde_json::Value,
    depth: usize,
) -> Option<ParsedRecipientPubKey> {
    if depth > MAX_RECIPIENT_PUBKEY_NESTING_DEPTH {
        return None;
    }
    if let Some(s) = entry.as_str() {
        let trimmed = s.trim();
        if trimmed.starts_with('{') {
            let parsed_json: serde_json::Value = serde_json::from_str(trimmed).ok()?;
            return parse_recipient_pubkey_entry_depth(&parsed_json, depth + 1);
        }
        if trimmed.contains("BEGIN PUBLIC KEY") || trimmed.contains("BEGIN RSA PUBLIC KEY") {
            let _ = elektrine_core::parse_rsa_public_key_pem(trimmed).ok()?;
            return Some(ParsedRecipientPubKey::RsaSpki(trimmed.to_string()));
        }
        if let Ok(raw) = BASE64_STANDARD.decode(trimmed)
            && let Ok(bundle) = elektrine_core::HybridPublicKeyBundle::from_bytes(&raw)
        {
            return Some(ParsedRecipientPubKey::HybridPq {
                epoch: bundle.key_epoch,
                x25519_pk: bundle.x25519_pk,
                mlkem768_ek: Box::new(bundle.mlkem768_ek),
            });
        }
        return None;
    }

    let obj = entry.as_object()?;
    if let Some(inner_pk) = obj
        .get("pqkem_public_key")
        .or_else(|| obj.get("hybrid_public_key"))
        .or_else(|| obj.get("public_key"))
        .or_else(|| obj.get("rsa_public_key"))
        .filter(|v| !v.is_null())
    {
        return parse_recipient_pubkey_entry_depth(inner_pk, depth + 1);
    }

    let x_str = obj
        .get("x25519_pub")
        .or_else(|| obj.get("x25519_pk"))
        .or_else(|| obj.get("x25519"))
        .and_then(|v| v.as_str())?;
    let m_str = obj
        .get("mlkem_ek")
        .or_else(|| obj.get("mlkem768_ek"))
        .or_else(|| obj.get("ml_kem768"))
        .and_then(|v| v.as_str())?;
    let x_raw = BASE64_STANDARD.decode(x_str.trim()).ok()?;
    let m_raw = BASE64_STANDARD.decode(m_str.trim()).ok()?;
    if x_raw.len() != elektrine_core::X25519_KEY_LEN
        || m_raw.len() != elektrine_core::MLKEM768_EK_LEN
    {
        return None;
    }
    let epoch_u8 = obj
        .get("epoch")
        .or_else(|| obj.get("key_epoch"))
        .and_then(|v| v.as_u64())
        .and_then(|n| u8::try_from(n).ok())
        .unwrap_or(1);
    let epoch = elektrine_core::KeyEpoch::new(epoch_u8).ok()?;
    let mut x25519_pk = [0u8; elektrine_core::X25519_KEY_LEN];
    x25519_pk.copy_from_slice(&x_raw);
    let mut mlkem768_ek = Box::new([0u8; elektrine_core::MLKEM768_EK_LEN]);
    mlkem768_ek.copy_from_slice(&m_raw);
    Some(ParsedRecipientPubKey::HybridPq {
        epoch,
        x25519_pk,
        mlkem768_ek,
    })
}

pub fn recipient_key_fingerprint_string(parsed: &ParsedRecipientPubKey) -> Option<String> {
    kt_fingerprint_for_parsed_key(parsed).map(|(_, _, fp)| fp)
}

pub(super) fn kt_fingerprint_for_parsed_key(
    parsed: &ParsedRecipientPubKey,
) -> Option<(u8, Vec<u8>, String)> {
    use rsa::pkcs8::EncodePublicKey;

    match parsed {
        ParsedRecipientPubKey::HybridPq {
            x25519_pk,
            mlkem768_ek,
            ..
        } => {
            let (digest, fp_str) = compute_pqkem_kt_fingerprint(x25519_pk, mlkem768_ek);
            Some((KT_KIND_PQKEM, digest.to_vec(), fp_str))
        }
        ParsedRecipientPubKey::RsaSpki(pem) => {
            let pk = elektrine_core::parse_rsa_public_key_pem(pem).ok()?;
            let der = pk.to_public_key_der().ok()?;
            let (digest, fp_str) = compute_rsa_kt_fingerprint_from_spki_der(der.as_bytes());
            Some((KT_KIND_RSA, digest.to_vec(), fp_str))
        }
    }
}

pub(super) fn canonical_recipient_key_json(parsed: &ParsedRecipientPubKey) -> serde_json::Value {
    match parsed {
        ParsedRecipientPubKey::HybridPq {
            epoch,
            x25519_pk,
            mlkem768_ek,
        } => serde_json::json!({
            "epoch": epoch.as_u8(),
            "x25519_pub": BASE64_STANDARD.encode(x25519_pk),
            "mlkem_ek": BASE64_STANDARD.encode(mlkem768_ek.as_slice()),
        }),
        ParsedRecipientPubKey::RsaSpki(pem) => serde_json::json!({
            "public_key": pem,
        }),
    }
}

pub fn extract_recipient_keys_map(
    val: &serde_json::Value,
) -> Option<&serde_json::Map<String, serde_json::Value>> {
    val.get("keys")
        .and_then(|v| v.as_object())
        .or_else(|| val.get("available").and_then(|v| v.as_object()))
        .or_else(|| val.as_object())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct VerifiedKtProof {
    pub(super) position: u64,
    pub(super) leaf_timestamp_ms: u64,
}

pub(super) fn verify_kt_proof_response(
    proof_val: &serde_json::Value,
    addr: &str,
    expected_kind: u8,
    expected_fp_bytes: &[u8],
    expected_tree_size: u64,
    expected_root_b64: &str,
) -> Result<VerifiedKtProof, String> {
    let root_obj = proof_val
        .get("proof")
        .filter(|v| v.is_object())
        .unwrap_or(proof_val);

    if root_obj.get("revoked").and_then(|v| v.as_bool()) == Some(true) {
        return Err(format!(
            "kt_recipient_key_revoked: proof marks key for {addr} as revoked"
        ));
    }

    let leaf_b64 = root_obj
        .get("leaf")
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("kt_recipient_key_verification_failed: missing leaf for {addr}"))?;
    let leaf_bytes = BASE64_STANDARD.decode(leaf_b64.trim()).map_err(|_| {
        format!("kt_recipient_key_verification_failed: invalid leaf base64 for {addr}")
    })?;

    let leaf_timestamp_ms =
        verify_kt_leaf_with_timestamp(&leaf_bytes, addr, expected_kind, expected_fp_bytes)
            .map_err(|e| {
                format!("kt_recipient_key_verification_failed: leaf mismatch for {addr}: {e}")
            })?;

    let position = root_obj
        .get("position")
        .or_else(|| root_obj.get("tree_index"))
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            format!("kt_recipient_key_verification_failed: missing position for {addr}")
        })?;
    if let Some(latest_pos) = root_obj.get("latest_position").and_then(|v| v.as_u64())
        && latest_pos > position
    {
        return Err(format!(
            "kt_recipient_key_stale: proof position {position} is older than latest_position {latest_pos} for {addr}"
        ));
    }
    let proof_size = root_obj
        .get("size")
        .or_else(|| root_obj.get("tree_size"))
        .and_then(|v| v.as_u64())
        .unwrap_or(expected_tree_size);
    if proof_size != expected_tree_size {
        return Err(format!(
            "kt_recipient_key_verification_failed: proof size {proof_size} != checkpoint size {expected_tree_size} for {addr}"
        ));
    }

    let path_arr = root_obj
        .get("path")
        .or_else(|| root_obj.get("audit_path"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            format!("kt_recipient_key_verification_failed: missing audit path for {addr}")
        })?;
    let mut audit_path = Vec::with_capacity(path_arr.len());
    for step in path_arr {
        let s = step.as_str().ok_or_else(|| {
            format!("kt_recipient_key_verification_failed: non-string audit path hash for {addr}")
        })?;
        audit_path.push(s.to_string());
    }

    let leaf_hash = rfc6962_leaf_hash(&leaf_bytes);
    verify_inclusion_proof(
        &leaf_hash,
        position,
        expected_tree_size,
        &audit_path,
        expected_root_b64,
    )
    .map_err(|e| {
        format!("kt_recipient_key_verification_failed: invalid inclusion proof for {addr}: {e}")
    })?;

    Ok(VerifiedKtProof {
        position,
        leaf_timestamp_ms,
    })
}

#[derive(Debug, Clone, Default)]
struct OpaqueServerParams {
    server_xwing_pk: Option<[u8; XWING_PUBLIC_KEY_LEN]>,
    monarch_email_domain: Option<String>,
    blind_login: bool,
}

fn extract_monarch_local_username(raw_identifier: &str, monarch_domain: &str) -> Option<String> {
    let trimmed = raw_identifier.trim();
    let domain_expected = monarch_domain.trim().to_ascii_lowercase();
    if trimmed.is_empty() || domain_expected.is_empty() {
        return None;
    }
    let (local, domain) = trimmed.split_once('@')?;
    if domain.contains('@') || !domain.eq_ignore_ascii_case(&domain_expected) {
        return None;
    }
    let canonical_local = local.trim().to_ascii_lowercase();
    if canonical_local.is_empty()
        || canonical_local.len() > 64
        || canonical_local.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(canonical_local)
}
