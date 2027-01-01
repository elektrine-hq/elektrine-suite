use super::*;

impl ElektrineApiClient {
    pub async fn get_remote_mailbox(&self, token: &str) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/mailbox", self.base_url);
        let resp = self
            .authed_get(&url, token)
            .send()
            .await
            .map_err(|e| format_transport_error("mailbox_get_network_error", &e, self.tor_proxy))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("mailbox_get_http_{}", resp.status()));
        }

        self.capture_refreshed_token(resp.headers());

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_mailbox_json: {e}"))
    }

    pub async fn get_remote_me(&self, token: &str) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/auth/me", self.base_url);
        let resp = self
            .authed_get(&url, token)
            .send()
            .await
            .map_err(|e| format_transport_error("auth_me_network_error", &e, self.tor_proxy))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("auth_me_http_{}", resp.status()));
        }

        self.capture_refreshed_token(resp.headers());

        read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_auth_me_json: {e}"))
    }

    pub async fn fetch_remote_emails(
        &self,
        token: &str,
        folder: &str,
        page: Option<u32>,
        limit: Option<u32>,
    ) -> Result<RemoteEmailListResponse, String> {
        match self
            .fetch_remote_emails_page(token, folder, page, limit, true)
            .await
        {
            Ok(list) => Ok(list),
            Err(err) if err.contains("safety limit") => {
                self.fetch_remote_emails_page(token, folder, page, limit, false)
                    .await
            }
            Err(err) => Err(err),
        }
    }

    async fn fetch_remote_emails_page(
        &self,
        token: &str,
        folder: &str,
        page: Option<u32>,
        limit: Option<u32>,
        include_payload: bool,
    ) -> Result<RemoteEmailListResponse, String> {
        let url = format!("{}/api/emails", self.base_url);
        let mut req = self
            .authed_get(&url, token)
            .query(&[("folder", folder)]);

        if include_payload {
            req = req.query(&[("include_payload", "1")]);
        }

        if let Some(p) = page {
            req = req.query(&[("page", p)]);
        }
        if let Some(l) = limit {
            req = req.query(&[("limit", l)]);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format_transport_error("mail_fetch_network_error", &e, self.tor_proxy))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("mail_fetch_http_{}", resp.status()));
        }

        self.capture_refreshed_token(resp.headers());

        read_bounded_json::<RemoteEmailListResponse>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_email_list_json: {e}"))
    }

    pub async fn get_remote_email(
        &self,
        token: &str,
        email_id: &str,
    ) -> Result<serde_json::Value, String> {
        let url = format!(
            "{}/api/emails/{}",
            self.base_url,
            encode_path_segment(email_id)
        );
        let resp = self
            .authed_get(&url, token)
            .send()
            .await
            .map_err(|e| format!("mail_get_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("mail_get_http_{}", resp.status()));
        }

        self.capture_refreshed_token(resp.headers());

        read_bounded_json::<serde_json::Value>(resp, MAX_API_EMAIL_DETAIL_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_email_json: {e}"))
    }

    pub async fn get_remote_email_attachments(
        &self,
        token: &str,
        email_id: &str,
    ) -> Result<Vec<serde_json::Value>, String> {
        let url = format!(
            "{}/api/emails/{}/attachments",
            self.base_url,
            encode_path_segment(email_id)
        );
        let resp = self
            .authed_get(&url, token)
            .send()
            .await
            .map_err(|e| format!("mail_attachments_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("mail_attachments_http_{}", resp.status()));
        }

        let val = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_attachments_json: {e}"))?;

        Ok(val
            .get("attachments")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default())
    }

    pub async fn download_remote_email_attachment(
        &self,
        token: &str,
        email_id: &str,
        attachment_id: &str,
    ) -> Result<Vec<u8>, String> {
        let url = format!(
            "{}/api/emails/{}/attachments/{}/download",
            self.base_url,
            encode_path_segment(email_id),
            encode_path_segment(attachment_id)
        );
        let resp = self
            .authed_get(&url, token)
            .send()
            .await
            .map_err(|e| format!("mail_attachment_download_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("mail_attachment_download_http_{}", resp.status()));
        }

        read_bounded_bytes(resp, MAX_API_BINARY_BODY_BYTES)
            .await
            .map_err(|e| format!("mail_attachment_download_read_error: {e}"))
    }

    pub async fn list_remote_email_folders(
        &self,
        token: &str,
    ) -> Result<RemoteEmailFoldersResponse, String> {
        let url = format!("{}/api/email-folders", self.base_url);
        let resp = self
            .authed_get(&url, token)
            .send()
            .await
            .map_err(|e| format!("email_folders_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("email_folders_http_{}", resp.status().as_u16()));
        }

        self.capture_refreshed_token(resp.headers());

        read_bounded_json::<RemoteEmailFoldersResponse>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_email_folders_json: {e}"))
    }

    pub async fn create_remote_email_folder(
        &self,
        token: &str,
        name: &str,
    ) -> Result<RemoteCustomFolder, String> {
        let url = format!("{}/api/email-folders", self.base_url);
        let resp = self
            .authed_post(&url, token)
            .json(&serde_json::json!({ "name": name }))
            .send()
            .await
            .map_err(|e| format!("email_folder_create_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!(
                "email_folder_create_http_{}",
                resp.status().as_u16()
            ));
        }

        let val = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_email_folder_json: {e}"))?;
        let folder_val = val.get("folder").cloned().unwrap_or(val);
        serde_json::from_value(folder_val).map_err(|e| format!("invalid_email_folder_json: {e}"))
    }

    pub async fn rename_remote_email_folder(
        &self,
        token: &str,
        folder_id: u64,
        name: &str,
    ) -> Result<RemoteCustomFolder, String> {
        let url = format!("{}/api/email-folders/{folder_id}", self.base_url);
        let resp = self
            .authed_put(&url, token)
            .json(&serde_json::json!({ "name": name }))
            .send()
            .await
            .map_err(|e| format!("email_folder_rename_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!(
                "email_folder_rename_http_{}",
                resp.status().as_u16()
            ));
        }

        let val = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_email_folder_json: {e}"))?;
        let folder_val = val.get("folder").cloned().unwrap_or(val);
        serde_json::from_value(folder_val).map_err(|e| format!("invalid_email_folder_json: {e}"))
    }

    pub async fn delete_remote_email_folder(
        &self,
        token: &str,
        folder_id: u64,
    ) -> Result<(), String> {
        let url = format!("{}/api/email-folders/{folder_id}", self.base_url);
        let resp = self
            .authed_delete(&url, token)
            .send()
            .await
            .map_err(|e| format!("email_folder_delete_network_error: {e}"))?;

        if !resp.status().is_success() && resp.status() != reqwest::StatusCode::NOT_FOUND {
            return Err(format!(
                "email_folder_delete_http_{}",
                resp.status().as_u16()
            ));
        }
        Ok(())
    }

    pub async fn save_remote_draft(
        &self,
        token: &str,
        email_payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/emails/drafts", self.base_url);
        let resp = self
            .authed_post(&url, token)
            .json(&serde_json::json!({ "email": email_payload }))
            .send()
            .await
            .map_err(|e| format!("mail_draft_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("mail_draft_http_{}", resp.status().as_u16()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_draft_json: {e}"))
    }

    pub async fn import_remote_email(
        &self,
        token: &str,
        email_payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/emails/import", self.base_url);
        let resp = self
            .authed_post(&url, token)
            .json(&serde_json::json!({ "email": email_payload }))
            .send()
            .await
            .map_err(|e| format!("mail_import_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("mail_import_http_{}", resp.status().as_u16()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_import_json: {e}"))
    }

    pub async fn update_remote_email(
        &self,
        token: &str,
        email_id: &str,
        patch: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!(
            "{}/api/emails/{}",
            self.base_url,
            encode_path_segment(email_id)
        );
        let resp = self
            .authed_put(&url, token)
            .json(patch)
            .send()
            .await
            .map_err(|e| format!("mail_update_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("mail_update_http_{}", resp.status().as_u16()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_mail_update_json: {e}"))
    }

    pub async fn delete_remote_email(&self, token: &str, email_id: &str) -> Result<(), String> {
        let url = format!(
            "{}/api/emails/{}",
            self.base_url,
            encode_path_segment(email_id)
        );
        let resp = self
            .authed_delete(&url, token)
            .send()
            .await
            .map_err(|e| format!("mail_delete_network_error: {e}"))?;

        if !resp.status().is_success() && resp.status() != reqwest::StatusCode::NOT_FOUND {
            return Err(format!("mail_delete_http_{}", resp.status().as_u16()));
        }
        Ok(())
    }

    pub async fn list_soma_folder(
        &self,
        token: &str,
        folder: &str,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/soma", self.base_url);
        let mut req = self.authed_get(&url, token);
        if !folder.is_empty() {
            req = req.query(&[("folder", folder)]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("soma_list_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("rate_limited:{retry_secs}"));
        }

        if !resp.status().is_success() {
            return Err(format!("soma_list_http_{}", resp.status()));
        }

        self.capture_refreshed_token(resp.headers());

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_soma_list_json: {e}"))
    }

    pub async fn download_soma_file(
        &self,
        token: &str,
        public_id: &str,
    ) -> Result<DownloadedSomaFile, String> {
        let url = format!(
            "{}/api/soma/{}/download",
            self.base_url,
            encode_path_segment(public_id)
        );
        let resp = self
            .authed_get(&url, token)
            .send()
            .await
            .map_err(|e| format!("zk_soma_get_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("zk_soma_get_http_{}", resp.status()));
        }

        let is_encrypted = resp
            .headers()
            .get("x-elektrine-soma-encrypted")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.trim() == "1");

        let encrypted_meta = resp
            .headers()
            .get("x-elektrine-soma-meta")
            .and_then(|v| v.to_str().ok())
            .and_then(|b64| BASE64_STANDARD.decode(b64.trim()).ok())
            .and_then(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok());

        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let bytes = read_bounded_bytes(resp, MAX_API_BINARY_BODY_BYTES)
            .await
            .map_err(|e| format!("zk_soma_read_error: {e}"))?;

        Ok(DownloadedSomaFile {
            bytes,
            encrypted_meta,
            content_type,
            is_encrypted,
        })
    }

    pub(crate) fn trusted_kt_pubkey_b64(&self) -> Option<&str> {
        self.trusted_kt_pubkey_b64.as_deref()
    }

    pub(crate) async fn fetch_attestation_log_certs(
        &self,
        kt_position: u64,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/attestations/log/{kt_position}/certs", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("attestation_certs_network_error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("attestation_certs_http_{}", resp.status()));
        }
        read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_attestation_certs_json: {e}"))
    }

    pub(crate) async fn fetch_verified_uki_pins(&self) -> Result<crate::verify::UkiPins, String> {
        let canary_url = format!("{}/canary-key.mldsa65.pem", self.base_url);
        let canary_resp = self
            .http
            .get(&canary_url)
            .send()
            .await
            .map_err(|e| format!("uki_pins_canary_network_error: {e}"))?;
        if !canary_resp.status().is_success() {
            return Err(format!("uki_pins_canary_http_{}", canary_resp.status()));
        }
        let canary_bytes = read_bounded_bytes(canary_resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("uki_pins_canary_read_error: {e}"))?;
        let canary_pem = String::from_utf8_lossy(&canary_bytes);
        let canary_raw_pub = crate::verify::parse_mldsa65_pem(&canary_pem)
            .ok_or_else(|| "uki_pins_canary_invalid_pem".to_string())?;
        if crate::verify::sha256_hex(&canary_raw_pub)
            != crate::verify::PINNED_CANARY_MLDSA65_PUBKEY_SHA256
        {
            return Err("uki_pins_canary_key_pin_mismatch".to_string());
        }

        let pins_url = format!("{}/api/attestations/uki-pins", self.base_url);
        let sig_url = format!("{}/api/attestations/uki-pins.mldsa65.sig", self.base_url);
        let pins_resp = self
            .http
            .get(&pins_url)
            .send()
            .await
            .map_err(|e| format!("uki_pins_network_error: {e}"))?;
        if !pins_resp.status().is_success() {
            return Err(format!("uki_pins_http_{}", pins_resp.status()));
        }
        let pins_bytes = read_bounded_bytes(pins_resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("uki_pins_read_error: {e}"))?;

        let sig_resp = self
            .http
            .get(&sig_url)
            .send()
            .await
            .map_err(|e| format!("uki_pins_sig_network_error: {e}"))?;
        if !sig_resp.status().is_success() {
            return Err(format!("uki_pins_sig_http_{}", sig_resp.status()));
        }
        let sig_bytes = read_bounded_bytes(sig_resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("uki_pins_sig_read_error: {e}"))?;

        if !crate::verify::verify_mldsa65_raw(&pins_bytes, &sig_bytes, &canary_raw_pub) {
            return Err("uki_pins_mldsa65_signature_invalid".to_string());
        }
        let parsed: serde_json::Value = serde_json::from_slice(&pins_bytes)
            .map_err(|e| format!("uki_pins_invalid_json: {e}"))?;
        Ok(crate::verify::UkiPins::from_value(&parsed))
    }

    pub async fn fetch_outbound_seal_keys(
        &self,
        token: &str,
        domain: Option<&str>,
    ) -> Result<OutboundSealKeysResponse, String> {
        const MAX_OUTBOUND_SEAL_KEYS_BODY_BYTES: usize = 512 * 1024;
        let url = format!("{}/api/emails/outbound-seal-keys", self.base_url);
        let mut req = self.authed_get(&url, token);
        if let Some(dom) = domain.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.query(&[("domain", dom)]);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format!("outbound_seal_keys_network_error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("outbound_seal_keys_http_{}", resp.status()));
        }
        let val = read_bounded_json::<serde_json::Value>(resp, MAX_OUTBOUND_SEAL_KEYS_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_outbound_seal_keys_json: {e}"))?;

        let mut hosted_domains = Vec::new();
        if let Some(arr) = val.get("hosted_domains").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(dom) = item.as_str() {
                    let norm = dom.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !norm.is_empty() && !hosted_domains.contains(&norm) {
                        hosted_domains.push(norm);
                    }
                }
            }
        }
        let hosted_domains_signature = val
            .get("hosted_domains_signature")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let hosted_domains_pubkey = val
            .get("hosted_domains_pubkey")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let mut keys = Vec::new();
        if let Some(raw_keys) = val.get("keys").and_then(|v| v.as_array()) {
            for entry in raw_keys {
                let Some(key_id) = entry
                    .get("key_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err("invalid_outbound_seal_key_missing_key_id".to_string());
                };
                let Some(xwing_b64_raw) = entry
                    .get("xwing_public_key")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let raw = BASE64_STANDARD
                    .decode(xwing_b64_raw.as_bytes())
                    .map_err(|_| "invalid_outbound_seal_xwing_public_key_base64".to_string())?;
                if raw.len() != elektrine_core::XWING_PUBLIC_KEY_LEN {
                    return Err("invalid_outbound_seal_xwing_public_key_length".to_string());
                }
                let mut xwing_public_key = [0u8; elektrine_core::XWING_PUBLIC_KEY_LEN];
                xwing_public_key.copy_from_slice(&raw);

                let public_key_b64 = entry
                    .get("public_key")
                    .or_else(|| entry.get("public_key_b64"))
                    .or_else(|| entry.get("x25519_pub"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let ed25519_pub_b64 = entry
                    .get("ed25519_pub")
                    .or_else(|| entry.get("ed25519_public_key"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let attestation = entry
                    .get("attestation")
                    .or_else(|| entry.get("outbound_attestation"))
                    .filter(|v| v.is_object())
                    .cloned();
                let seal_key_sha256 = entry
                    .get("seal_key_sha256")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        attestation
                            .as_ref()
                            .and_then(|a| a.get("seal_key_sha256"))
                            .and_then(|v| v.as_str())
                    })
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty());
                let sev_snp_certs = entry
                    .get("sev_snp_certs")
                    .or_else(|| entry.get("certs"))
                    .or_else(|| {
                        attestation
                            .as_ref()
                            .and_then(|a| a.get("sev_snp_certs").or_else(|| a.get("certs")))
                    })
                    .filter(|v| v.is_object())
                    .cloned();

                keys.push(OutboundSealKeyEntry {
                    key_id: key_id.to_string(),
                    xwing_public_key,
                    xwing_public_key_b64: BASE64_STANDARD.encode(xwing_public_key),
                    public_key_b64,
                    ed25519_pub_b64,
                    seal_key_sha256,
                    attestation,
                    sev_snp_certs,
                });
            }
        }
        Ok(OutboundSealKeysResponse {
            keys,
            hosted_domains,
            hosted_domains_signature,
            hosted_domains_pubkey,
        })
    }

    pub async fn send_remote_email(
        &self,
        token: &str,
        payload: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/emails/send", self.base_url);
        let resp = self
            .authed_post(&url, token)
            .json(payload)
            .send()
            .await
            .map_err(|e| format!("mail_send_network_error: {e}"))?;

        if resp.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let retry_secs = parse_retry_after_header(resp.headers(), 60);
            return Err(format!("mail_send_http_429:{retry_secs}"));
        }

        if !resp.status().is_success() {
            let status = resp.status();
            let detail = read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
                .await
                .ok()
                .and_then(|v| {
                    v.get("error")
                        .or_else(|| v.get("message"))
                        .or_else(|| v.pointer("/errors/detail"))
                        .and_then(|s| s.as_str())
                        .map(|s| s.trim().to_string())
                })
                .filter(|s| !s.is_empty());
            return match detail {
                Some(d) => Err(format!("mail_send_http_{}: {d}", status.as_u16())),
                None => Err(format!("mail_send_http_{status}")),
            };
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_send_json: {e}"))
    }

    pub async fn fetch_kt_inclusion_proof(
        &self,
        token: Option<&str>,
        address: &str,
        fingerprint: &str,
        tree_size: u64,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/kt/proof", self.base_url);
        let size_str = tree_size.to_string();
        let mut req = self.http.get(&url).query(&[
            ("address", address),
            ("fingerprint", fingerprint),
            ("size", size_str.as_str()),
        ]);
        if let Some(tok) = token {
            req = self.apply_token_auth(req, "GET", &url, tok);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| format_transport_error("kt_proof_network_error", &e, self.tor_proxy))?;

        if !resp.status().is_success() {
            return Err(format!("kt_proof_http_{}", resp.status()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_kt_proof_json: {e}"))
    }

    pub async fn lookup_recipient_public_keys(
        &self,
        token: &str,
        addresses: &[String],
    ) -> Result<serde_json::Value, String> {
        if addresses.is_empty() {
            return Ok(serde_json::json!({ "keys": {}, "local_recipients": [] }));
        }
        let url = format!("{}/api/emails/recipient-keys", self.base_url);
        let resp = self
            .authed_post(&url, token)
            .json(&serde_json::json!({ "addresses": addresses }))
            .send()
            .await
            .map_err(|e| format!("recipient_keys_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("recipient_keys_http_{}", resp.status()));
        }

        let json_val = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_recipient_keys_json: {e}"))?;

        let mut verified_map = serde_json::Map::new();
        let requested_set: std::collections::HashSet<String> = addresses
            .iter()
            .map(|r| {
                let t = r.trim();
                if let (Some(a), Some(b)) = (t.find('<'), t.rfind('>'))
                    && a < b
                {
                    t[a + 1..b].trim().to_ascii_lowercase()
                } else {
                    t.to_ascii_lowercase()
                }
            })
            .filter(|s| !s.is_empty())
            .collect();

        let keys_map_opt = extract_recipient_keys_map(&json_val);
        let local_recipients: Vec<String> = json_val
            .get("local_recipients")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();

        if let Some(ref kt_pub_b64) = self.trusted_kt_pubkey_b64 {
            let (tree_size, root_hash) = match self.verified_kt_checkpoint.clone() {
                Some(cp) => cp,
                None => {
                    let cp = self
                        .fetch_and_verify_kt_checkpoint(&self.trusted_kt_origin, kt_pub_b64)
                        .await?;
                    (cp.tree_size, cp.root_hash)
                }
            };

            if let Some(keys_map) = keys_map_opt {
                for (addr, entry) in keys_map {
                    if entry.is_null() || entry.as_bool() == Some(false) {
                        continue;
                    }
                    let norm_addr = addr.trim().to_ascii_lowercase();
                    if !requested_set.is_empty() && !requested_set.contains(&norm_addr) {
                        return Err(format!(
                            "kt_recipient_key_verification_failed: unexpected recipient entry {addr}"
                        ));
                    }
                    if verified_map.contains_key(&norm_addr) {
                        return Err(format!(
                            "kt_recipient_key_verification_failed: duplicate recipient entry {norm_addr}"
                        ));
                    }

                    let parsed_key = parse_recipient_pubkey_entry(entry).ok_or_else(|| {
                        format!(
                            "kt_recipient_key_verification_failed: unsupported or malformed recipient key for {norm_addr}"
                        )
                    })?;
                    let (expected_kind, expected_fp_bytes, fp_string) =
                        kt_fingerprint_for_parsed_key(&parsed_key).ok_or_else(|| {
                            format!(
                                "kt_recipient_key_verification_failed: unsupported or malformed recipient key for {norm_addr}"
                            )
                        })?;

                    let proof_val = if let Some(inline_proof) = entry
                        .as_object()
                        .and_then(|o| o.get("kt_proof").or_else(|| o.get("proof")))
                        .filter(|v| !v.is_null())
                    {
                        inline_proof.clone()
                    } else {
                        self.fetch_kt_inclusion_proof(
                            Some(token),
                            &norm_addr,
                            &fp_string,
                            tree_size,
                        )
                        .await
                        .map_err(|e| {
                            format!(
                                "kt_recipient_key_verification_failed: missing proof for {norm_addr}: {e}"
                            )
                        })?
                    };

                    let verified_proof = verify_kt_proof_response(
                        &proof_val,
                        &norm_addr,
                        expected_kind,
                        &expected_fp_bytes,
                        tree_size,
                        &root_hash,
                    )?;
                    let cur_key_epoch = match &parsed_key {
                        ParsedRecipientPubKey::HybridPq { epoch, .. } => Some(epoch.as_u8() as u64),
                        ParsedRecipientPubKey::RsaSpki(_) => None,
                    };
                    self.check_and_record_kt_recipient_high_water(
                        kt_pub_b64,
                        tree_size,
                        &root_hash,
                        &norm_addr,
                        &fp_string,
                        verified_proof,
                        cur_key_epoch,
                    )?;
                    verified_map.insert(norm_addr, canonical_recipient_key_json(&parsed_key));
                }
            }
            return Ok(serde_json::json!({
                "keys": verified_map,
                "local_recipients": local_recipients
            }));
        }

        if let Some(keys_map) = keys_map_opt {
            for (addr, entry) in keys_map {
                if entry.is_null() || entry.as_bool() == Some(false) {
                    continue;
                }
                let norm_addr = addr.trim().to_ascii_lowercase();
                if !requested_set.is_empty() && !requested_set.contains(&norm_addr) {
                    continue;
                }
                if let Some(parsed_key) = parse_recipient_pubkey_entry(entry) {
                    verified_map
                        .entry(norm_addr)
                        .or_insert_with(|| canonical_recipient_key_json(&parsed_key));
                }
            }
        }

        Ok(serde_json::json!({
            "keys": verified_map,
            "local_recipients": local_recipients
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn check_and_record_kt_recipient_high_water(
        &self,
        kt_pub_b64: &str,
        tree_size: u64,
        root_hash: &str,
        norm_addr: &str,
        fp_string: &str,
        verified_proof: VerifiedKtProof,
        cur_key_epoch: Option<u64>,
    ) -> Result<(), String> {
        let validate_transition =
            |prev: &crate::keychain::PersistedKtRecipientEntry| -> Result<(), String> {
                if verified_proof.position < prev.tree_position {
                    return Err(format!(
                        "kt_recipient_key_rollback_detected: proof position {} for {norm_addr} is older than previously observed position {}",
                        verified_proof.position, prev.tree_position
                    ));
                }
                if verified_proof.leaf_timestamp_ms < prev.leaf_timestamp_ms {
                    return Err(format!(
                        "kt_recipient_key_rollback_detected: leaf timestamp {} for {norm_addr} is older than previously observed timestamp {}",
                        verified_proof.leaf_timestamp_ms, prev.leaf_timestamp_ms
                    ));
                }
                if let Some(prev_ep) = prev.key_epoch {
                    match cur_key_epoch {
                        None => {
                            return Err(format!(
                                "kt_recipient_epoch_rollback_detected: refusing PQ-to-RSA downgrade for {norm_addr} (previous PQ epoch {prev_ep})"
                            ));
                        }
                        Some(cur_ep) if cur_ep < prev_ep => {
                            return Err(format!(
                                "kt_recipient_epoch_rollback_detected: key epoch {cur_ep} for {norm_addr} rolled back from previously observed epoch {prev_ep}"
                            ));
                        }
                        _ => {}
                    }
                }
                if verified_proof.position == prev.tree_position && fp_string != prev.fingerprint {
                    return Err(format!(
                        "kt_recipient_key_equivocation_detected: conflicting fingerprint at position {} for {norm_addr}",
                        verified_proof.position
                    ));
                }
                Ok(())
            };

        let next_entry = crate::keychain::PersistedKtRecipientEntry {
            fingerprint: fp_string.to_string(),
            tree_position: verified_proof.position,
            leaf_timestamp_ms: verified_proof.leaf_timestamp_ms,
            key_epoch: cur_key_epoch,
        };

        if let Some(ref dir) = self.trust_state_dir {
            let trimmed_pub = kt_pub_b64.trim();
            let key = format!("{}|{norm_addr}", self.trusted_kt_origin);
            let mut state = match crate::keychain::load_daemon_kt_state(dir)
                .map_err(|e| format!("kt_state_load_failed: {e}"))?
            {
                Some(existing)
                    if existing.origin == self.trusted_kt_origin
                        && existing.log_key_b64.trim() == trimmed_pub =>
                {
                    existing
                }
                _ => crate::keychain::PersistedKtState {
                    origin: self.trusted_kt_origin.clone(),
                    log_key_b64: trimmed_pub.to_string(),
                    tree_size,
                    root_hash: root_hash.to_string(),
                    witness_quorum: self.kt_witness_quorum,
                    witness_keys: self
                        .kt_witnesses
                        .iter()
                        .map(|w| format!("{}:{}", w.name, BASE64_STANDARD.encode(w.public_key)))
                        .collect(),
                    recipients: HashMap::new(),
                },
            };
            if let Some(prev) = state.recipients.get(&key) {
                validate_transition(prev)?;
            }
            if state.recipients.get(&key) != Some(&next_entry) {
                state.recipients.insert(key, next_entry);
                crate::keychain::save_daemon_kt_state(dir, &state)
                    .map_err(|e| format!("kt_state_persist_failed: {e}"))?;
            }
            return Ok(());
        }

        let mem_key = format!("{}|{}|{norm_addr}", self.base_url, self.trusted_kt_origin);
        let mut guard = observed_kt_recipients()
            .lock()
            .map_err(|_| "kt_recipient_cache_lock_poisoned".to_string())?;
        if let Some(prev) = guard.get(&mem_key) {
            validate_transition(prev)?;
        }
        guard.insert(mem_key, next_entry);
        Ok(())
    }

    pub async fn jmap_call(
        &self,
        token: &str,
        jmap_request: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/jmap/", self.base_url);
        let resp = self
            .authed_post(&url, token)
            .json(jmap_request)
            .send()
            .await
            .map_err(|e| format!("jmap_network_error: {e}"))?;

        if !resp.status().is_success() {
            return Err(format!("jmap_http_{}", resp.status()));
        }

        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_jmap_json: {e}"))
    }

    pub async fn register_omr_key(
        &self,
        clue_public_key_b64: &str,
        detection_key_b64: &str,
        key_handle: Option<&str>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/monarch/omr/keys", self.base_url);
        let mut body = serde_json::json!({
            "clue_public_key_b64": clue_public_key_b64,
            "detection_key_b64": detection_key_b64,
        });
        if let Some(h) = key_handle {
            body["key_handle"] = serde_json::Value::String(h.to_string());
        }
        let resp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("omr_register_network_error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("omr_register_http_{}", resp.status()));
        }
        read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_omr_register_json: {e}"))
    }

    pub async fn fetch_omr_ghost_pool_epochs(
        &self,
        since: Option<u64>,
    ) -> Result<(u64, Vec<u64>), String> {
        let url = match since {
            Some(s) => format!("{}/api/monarch/omr/epochs?since={s}", self.base_url),
            None => format!("{}/api/monarch/omr/epochs", self.base_url),
        };
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("omr_epochs_network_error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("omr_epochs_http_{}", resp.status()));
        }
        let val = read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_omr_epochs_json: {e}"))?;
        let current_epoch = val
            .get("current_epoch")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        let epochs = val
            .get("epochs")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_u64()).collect())
            .unwrap_or_default();
        Ok((current_epoch, epochs))
    }

    pub async fn scan_omr_ghost_pool(
        &self,
        key_handle: &str,
        epoch: u64,
        max_pertinent: usize,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/monarch/omr/scan", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(&serde_json::json!({
                "key_handle": key_handle,
                "epoch": epoch,
                "max_pertinent": max_pertinent,
            }))
            .send()
            .await
            .map_err(|e| format!("omr_scan_network_error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("omr_scan_http_{}", resp.status()));
        }
        read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_omr_scan_json: {e}"))
    }

    pub async fn fetch_omr_cas_blob(&self, cas_id_hex: &str) -> Result<Vec<u8>, String> {
        let url = format!(
            "{}/api/monarch/omr/blobs/{}",
            self.base_url,
            encode_path_segment(cas_id_hex)
        );
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("omr_cas_blob_network_error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("omr_cas_blob_http_{}", resp.status()));
        }
        let val = read_bounded_json::<serde_json::Value>(resp, MAX_API_JSON_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_omr_cas_blob_json: {e}"))?;
        let ct_b64 = val
            .get("ciphertext_b64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing_omr_cas_ciphertext".to_string())?;
        BASE64_STANDARD
            .decode(ct_b64.trim())
            .map_err(|_| "invalid_omr_cas_ciphertext_b64".to_string())
    }

    pub async fn set_mailbox_omr_clue_key(
        &self,
        token: &str,
        clue_pk: Option<&[u8]>,
    ) -> Result<serde_json::Value, String> {
        let url = format!("{}/api/emails/omr-clue-key", self.base_url);
        let b64_opt = clue_pk.map(|b| BASE64_STANDARD.encode(b));
        let resp = self
            .authed_put(&url, token)
            .json(&serde_json::json!({
                "omr_clue_public_key_b64": b64_opt,
            }))
            .send()
            .await
            .map_err(|e| format!("omr_clue_key_network_error: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("omr_clue_key_http_{}", resp.status()));
        }
        read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES)
            .await
            .map_err(|e| format!("invalid_omr_clue_key_json: {e}"))
    }
}
