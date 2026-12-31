use super::*;

impl VaultStore {
    pub fn import_private_hybrid_key(
        &mut self,
        epoch: u8,
        x25519_sk_bytes: &[u8],
        mlkem768_sk_bytes: &[u8],
    ) -> Result<(), String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let key_epoch =
            KeyEpoch::new(epoch).map_err(|e| format!("Invalid hybrid key epoch: {e}"))?;
        let bundle =
            HybridSecretKeyBundle::from_raw_keys(key_epoch, x25519_sk_bytes, mlkem768_sk_bytes)
                .map_err(|e| format!("Invalid hybrid secret key material: {e}"))?;
        if x25519_sk_bytes.len() == 32 {
            let mut x_arr = [0u8; 32];
            x_arr.copy_from_slice(x25519_sk_bytes);
            if !self
                .private_hybrid_raw_keys
                .iter()
                .any(|(existing_x, _)| bool::from(existing_x.ct_eq(&x_arr)))
            {
                self.private_hybrid_raw_keys
                    .push((x_arr, mlkem768_sk_bytes.to_vec()));
            } else {
                zeroize_with_fence(&mut x_arr);
            }
        }
        self.private_hybrid_keys.insert(epoch, bundle);
        Ok(())
    }

    pub fn import_private_openpgp_key(&mut self, key_bytes: &[u8]) -> Result<(), String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let parsed = OpenPgpCurve25519SecretKey::from_bytes(key_bytes)?;
        let new_fp = parsed.subkeys().first().map(|s| s.fingerprint);
        let already_present = new_fp
            .map(|fp| {
                self.private_openpgp_keys
                    .iter()
                    .any(|k| k.subkeys().iter().any(|s| s.fingerprint == fp))
            })
            .unwrap_or(false);
        if !already_present {
            self.private_openpgp_keys.push(parsed);
        }
        Ok(())
    }

    pub fn import_private_rsa_pkcs8(&mut self, pkcs8_der: &[u8]) -> Result<(), String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let sk = RsaPrivateKey::from_pkcs8_der(pkcs8_der)
            .or_else(|_| RsaPrivateKey::from_pkcs1_der(pkcs8_der))
            .map_err(|e| format!("Invalid RSA private key DER: {e}"))?;
        if !self.private_rsa_keys.contains(&sk) {
            self.private_rsa_keys.push(sk);
        }
        Ok(())
    }

    pub fn has_private_mailbox_keys(&self) -> bool {
        !self.private_hybrid_keys.is_empty()
            || !self.private_openpgp_keys.is_empty()
            || !self.private_rsa_keys.is_empty()
    }

    pub fn hybrid_x25519_secret_keys(&self) -> Vec<zeroize::Zeroizing<[u8; 32]>> {
        if !self.unlocked {
            return Vec::new();
        }
        let mut keys: Vec<zeroize::Zeroizing<[u8; 32]>> = Vec::new();
        let mut push_unique = |sk: &[u8; 32]| {
            if !keys.iter().any(|existing| bool::from(existing[..].ct_eq(sk))) {
                keys.push(zeroize::Zeroizing::new(*sk));
            }
        };
        for (x_sk, _) in &self.private_hybrid_raw_keys {
            push_unique(x_sk);
        }
        for bundle in self.private_hybrid_keys.values() {
            push_unique(bundle.x25519_secret_key());
        }
        if let Some(active_sk) = &self.active_sk {
            push_unique(active_sk.x25519_secret_key());
        }
        keys
    }

    pub fn mailbox_public_key(&self) -> Option<&serde_json::Value> {
        self.mailbox_public_key.as_ref()
    }

    pub fn import_wrapped_mailbox_keys(
        &mut self,
        mailbox_or_priv: &serde_json::Value,
    ) -> Result<usize, String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let email_key = zeroize::Zeroizing::new(
            self.subkeys
                .as_ref()
                .map(|s| s.email_key)
                .ok_or_else(|| "Missing vault feature subkeys".to_string())?,
        );

        let mb_root = mailbox_or_priv.get("mailbox").unwrap_or(mailbox_or_priv);
        let priv_root = mb_root.get("private_storage").unwrap_or(mb_root);

        let server_pk_opt = priv_root
            .get("public_key")
            .or_else(|| priv_root.get("private_storage_public_key"))
            .or_else(|| mb_root.get("private_storage_public_key"))
            .filter(|v| !v.is_null() && v.as_str().map(str::trim) != Some(""));

        let wrapped_priv_opt = priv_root
            .get("wrapped_private_key")
            .or_else(|| priv_root.get("wrapped_key"))
            .or_else(|| priv_root.get("wrappedKey"))
            .or_else(|| priv_root.get("private_storage_wrapped_private_key"))
            .or_else(|| mb_root.get("private_storage_wrapped_private_key"))
            .filter(|v| !v.is_null());

        if server_pk_opt.is_some() && wrapped_priv_opt.is_none() {
            self.mailbox_public_key = None;
            return Err(
                "mailbox_public_key_unverified: server returned public_key without wrapped_private_key"
                    .to_string(),
            );
        }

        let mut imported = 0usize;

        if let Some(wrapped_priv) = wrapped_priv_opt {
            let key_bytes = zeroize::Zeroizing::new(
                match unwrap_bytes_with_master_email_key(&email_key, wrapped_priv, "private_key") {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        self.mailbox_public_key = None;
                        return Err(format!("mailbox_wrapped_private_key_unwrap_failed: {err}"));
                    }
                },
            );

            if let Some(parsed_json) = try_parse_hybrid_privkey_json(&key_bytes) {
                let epoch = parsed_json
                    .get("epoch")
                    .and_then(|v| v.as_u64())
                    .and_then(|n| u8::try_from(n).ok())
                    .unwrap_or(1);
                let (Some(x_b64), Some(dk_b64)) = (
                    parsed_json.get("x25519_priv").and_then(|v| v.as_str()),
                    parsed_json.get("mlkem_dk").and_then(|v| v.as_str()),
                ) else {
                    self.mailbox_public_key = None;
                    return Err(
                        "mailbox_wrapped_private_key_invalid: missing x25519_priv or mlkem_dk"
                            .to_string(),
                    );
                };
                let (Ok(x_bytes_raw), Ok(dk_bytes_raw)) = (
                    BASE64_STANDARD.decode(x_b64.trim()),
                    BASE64_STANDARD.decode(dk_b64.trim()),
                ) else {
                    self.mailbox_public_key = None;
                    return Err(
                        "mailbox_wrapped_private_key_invalid: base64 decode failed".to_string()
                    );
                };
                let x_bytes = zeroize::Zeroizing::new(x_bytes_raw);
                let dk_bytes = zeroize::Zeroizing::new(dk_bytes_raw);
                if x_bytes.len() != 32 {
                    self.mailbox_public_key = None;
                    return Err(
                        "mailbox_wrapped_private_key_invalid: x25519_priv must be 32 bytes"
                            .to_string(),
                    );
                }

                let mut x_arr = zeroize::Zeroizing::new([0u8; 32]);
                x_arr.copy_from_slice(&x_bytes);
                let x_secret = x25519_dalek::StaticSecret::from(*x_arr);
                let derived_x_pub = x25519_dalek::PublicKey::from(&x_secret).to_bytes();

                let key_epoch = match KeyEpoch::new(epoch) {
                    Ok(ep) => ep,
                    Err(e) => {
                        self.mailbox_public_key = None;
                        return Err(format!("Invalid hybrid key epoch: {e}"));
                    }
                };
                let bundle =
                    match HybridSecretKeyBundle::from_raw_keys(key_epoch, &x_bytes, &dk_bytes) {
                        Ok(b) => b,
                        Err(e) => {
                            self.mailbox_public_key = None;
                            return Err(format!("Invalid hybrid secret key material: {e}"));
                        }
                    };

                let derived_mlkem_ek = *bundle.mlkem768_encapsulation_key();
                if !bool::from(bundle.x25519_public_key().ct_eq(&derived_x_pub))
                    || (dk_bytes.len() == 2400
                        && !bool::from(dk_bytes[1152..2336].ct_eq(&derived_mlkem_ek)))
                {
                    self.mailbox_public_key = None;
                    return Err(
                        "mailbox_public_key_mismatch: inconsistent unwrapped hybrid keypair"
                            .to_string(),
                    );
                }

                if let Some(srv_pk) = server_pk_opt
                    && !verify_server_hybrid_pubkey_matches(
                        srv_pk,
                        epoch,
                        &derived_x_pub,
                        &derived_mlkem_ek,
                    )
                {
                    self.mailbox_public_key = None;
                    return Err(
                        "mailbox_public_key_mismatch: server public_key does not match unwrapped wrapped_private_key"
                            .to_string(),
                    );
                }

                if let Err(e) = self.import_private_hybrid_key(epoch, &x_bytes, &dk_bytes) {
                    self.mailbox_public_key = None;
                    return Err(e);
                }
                imported += 1;

                self.mailbox_public_key = Some(serde_json::json!({
                    "format": "elektrine-pqkem-pubkey-v1",
                    "epoch": epoch,
                    "x25519_pub": BASE64_STANDARD.encode(derived_x_pub),
                    "mlkem_ek": BASE64_STANDARD.encode(derived_mlkem_ek),
                }));

                if let Some(legacy_rsa_b64) = parsed_json
                    .get("legacy_rsa_pkcs8")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    && let Ok(rsa_der) = BASE64_STANDARD
                        .decode(legacy_rsa_b64.trim())
                        .map(zeroize::Zeroizing::new)
                    && self.import_private_rsa_pkcs8(&rsa_der).is_ok()
                {
                    imported += 1;
                }
            } else {
                let sk = RsaPrivateKey::from_pkcs8_der(&key_bytes)
                    .or_else(|_| RsaPrivateKey::from_pkcs1_der(&key_bytes))
                    .map_err(|e| {
                        self.mailbox_public_key = None;
                        format!("Invalid RSA private key DER: {e}")
                    })?;
                let derived_pub = sk.to_public_key();
                let derived_spki = match derived_pub.to_public_key_der() {
                    Ok(der) => der,
                    Err(e) => {
                        self.mailbox_public_key = None;
                        return Err(format!("Failed to encode RSA SPKI DER: {e}"));
                    }
                };
                if let Some(srv_pk) = server_pk_opt {
                    let srv_matches = srv_pk
                        .as_str()
                        .and_then(|pem| elektrine_core::parse_rsa_public_key_pem(pem).ok())
                        .and_then(|pk| pk.to_public_key_der().ok())
                        .is_some_and(|srv_der| {
                            srv_der.as_bytes().len() == derived_spki.as_bytes().len()
                                && bool::from(srv_der.as_bytes().ct_eq(derived_spki.as_bytes()))
                        });
                    if !srv_matches {
                        self.mailbox_public_key = None;
                        return Err(
                            "mailbox_public_key_mismatch: server RSA public_key does not match unwrapped wrapped_private_key"
                                .to_string(),
                        );
                    }
                }
                if !self.private_rsa_keys.contains(&sk) {
                    self.private_rsa_keys.push(sk);
                }
                imported += 1;
                if let Ok(pem) = derived_pub.to_public_key_pem(rsa::pkcs8::LineEnding::LF) {
                    self.mailbox_public_key = Some(serde_json::Value::String(pem));
                }
            }
        }

        let pgp_wrapped_opt = priv_root
            .get("pgp_wrapped_private_key")
            .or_else(|| priv_root.get("pgp_wrapped_key"))
            .or_else(|| priv_root.get("pgpWrappedKey"))
            .or_else(|| priv_root.get("private_storage_pgp_wrapped_private_key"))
            .or_else(|| mb_root.get("private_storage_pgp_wrapped_private_key"))
            .filter(|v| !v.is_null());

        if let Some(pgp_wrapped) = pgp_wrapped_opt
            && let Ok(pgp_bytes) =
                unwrap_bytes_with_master_email_key(&email_key, pgp_wrapped, "pgp_private_key")
                    .map(zeroize::Zeroizing::new)
            && self.import_private_openpgp_key(&pgp_bytes).is_ok()
        {
            imported += 1;
        }

        Ok(imported)
    }

    pub fn unseal_inbound_hybrid_v4(&self, blob: &[u8], kind: &str) -> Result<Vec<u8>, String> {
        self.unseal_inbound_hybrid_v4_with_ctx(blob, kind, None)
    }

    pub fn unseal_inbound_hybrid_v4_with_ctx(
        &self,
        blob: &[u8],
        kind: &str,
        expected_ctx_tag: Option<&[u8; 32]>,
    ) -> Result<Vec<u8>, String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        if blob.is_empty() {
            return Err("Empty hybrid envelope".to_string());
        }
        let epoch = KeyEpoch::new(blob[0]).map_err(|e| format!("Invalid envelope epoch: {e}"))?;
        if let Some(imported_sk) = self.private_hybrid_keys.get(&epoch.as_u8())
            && let Ok(plain) =
                unseal_mailbox_hybrid_v4_with_ctx(imported_sk, blob, kind, expected_ctx_tag)
        {
            return Ok(plain.to_vec());
        }
        for (x_sk, mlkem_dk) in &self.private_hybrid_raw_keys {
            if let Ok(plain) = unseal_mailbox_hybrid_v4_with_raw_keys_and_ctx(
                x_sk,
                mlkem_dk,
                blob,
                kind,
                expected_ctx_tag,
            ) {
                return Ok(plain.to_vec());
            }
        }
        if let Some(active_sk) = &self.active_sk
            && active_sk.key_epoch() == epoch
            && let Ok(plain) =
                unseal_mailbox_hybrid_v4_with_ctx(active_sk, blob, kind, expected_ctx_tag)
        {
            return Ok(plain.to_vec());
        }
        if let Some(mvk) = &self.mvk
            && let Ok((_pk, derived_sk)) = mvk.derive_epoch_kem_keypair(epoch)
            && let Ok(plain) =
                unseal_mailbox_hybrid_v4_with_ctx(&derived_sk, blob, kind, expected_ctx_tag)
        {
            return Ok(plain.to_vec());
        }
        Err("Failed to unseal inbound hybrid v4 envelope".to_string())
    }

    pub fn unseal_private_mailbox_envelope(
        &self,
        env_val: &serde_json::Value,
        expected_kind: &str,
    ) -> Result<Vec<u8>, String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }

        let parsed_from_str;
        let obj = if let Some(m) = env_val.as_object() {
            m
        } else if let Some(s) = env_val.as_str() {
            parsed_from_str = serde_json::from_str::<serde_json::Value>(s)
                .map_err(|e| format!("Invalid envelope JSON: {e}"))?;
            parsed_from_str
                .as_object()
                .ok_or_else(|| "Envelope is not a JSON object".to_string())?
        } else {
            return Err("Envelope is not a JSON object".to_string());
        };

        let version = obj.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
        let format_str = obj.get("format").and_then(|v| v.as_str()).unwrap_or("");
        let env_kind = obj.get("kind").and_then(|v| v.as_str()).or_else(|| {
            obj.get("aad_context")
                .and_then(|c| c.get("kind"))
                .and_then(|v| v.as_str())
        });

        if version == 4 || format_str == "hybrid_x25519_mlkem768_xchacha20" || format_str == "pqkem"
        {
            if let Some(k) = env_kind
                && k != expected_kind
            {
                return Err("Hybrid envelope kind mismatch".to_string());
            }
            let expected_ctx_tag = match obj.get("ctx_tag").and_then(|v| v.as_str()) {
                Some(s) if !s.trim().is_empty() => {
                    let raw = BASE64_STANDARD
                        .decode(s.trim())
                        .map_err(|_| "Invalid hybrid envelope ctx_tag base64".to_string())?;
                    let arr: [u8; 32] = raw
                        .try_into()
                        .map_err(|_| "Invalid hybrid envelope ctx_tag length".to_string())?;
                    Some(arr)
                }
                _ => None,
            };
            let blob_bytes = extract_hybrid_v4_blob(obj)?;
            let plain = self.unseal_inbound_hybrid_v4_with_ctx(
                &blob_bytes,
                expected_kind,
                expected_ctx_tag.as_ref(),
            )?;
            return validate_and_strip_elektrine_context(plain, expected_kind, None);
        }

        if version == 3 && format_str == "openpgp" {
            if let Some(k) = env_kind
                && k != expected_kind
            {
                return Err("OpenPGP envelope kind mismatch".to_string());
            }
            let msg_field = obj
                .get("message")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing OpenPGP message field".to_string())?;
            let msg_bytes = if msg_field.trim_start().starts_with("-----BEGIN ") {
                msg_field.as_bytes().to_vec()
            } else {
                BASE64_STANDARD
                    .decode(msg_field.trim())
                    .map_err(|_| "Invalid OpenPGP message base64".to_string())?
            };

            for pgp_key in &self.private_openpgp_keys {
                if let Ok(plain) = pgp_key.decrypt_mailbox_envelope(&msg_bytes, expected_kind) {
                    return Ok(plain);
                }
            }
            return Err("Failed to decrypt OpenPGP v3 mailbox envelope".to_string());
        }

        let key_alg = obj
            .get("key_algorithm")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if (version == 2 || version == 1 || key_alg == "RSA-OAEP-SHA256")
            && obj.contains_key("encrypted_key")
        {
            return self.unseal_rsa_v2_envelope_obj(obj, expected_kind, version);
        }

        Err("Unsupported private mailbox envelope format".to_string())
    }

    pub fn try_decrypt_inline_openpgp(&self, text: &str) -> Option<DecryptedInlinePgp> {
        if !self.unlocked || self.private_openpgp_keys.is_empty() {
            return None;
        }
        const BEGIN: &str = "-----BEGIN PGP MESSAGE-----";
        const END: &str = "-----END PGP MESSAGE-----";
        let start = text.find(BEGIN)?;
        let end = text[start..].find(END).map(|rel| start + rel + END.len())?;
        let armored = &text[start..end];

        for pgp_key in &self.private_openpgp_keys {
            if let Ok(mut plain_bytes) = pgp_key.decrypt_message(armored.as_bytes()) {
                let raw_str = String::from_utf8_lossy(&plain_bytes).into_owned();
                zeroize_with_fence(&mut plain_bytes);
                return Some(parse_decrypted_openpgp_mime(&raw_str));
            }
        }
        None
    }

    fn unseal_rsa_v2_envelope_obj(
        &self,
        obj: &serde_json::Map<String, serde_json::Value>,
        expected_kind: &str,
        version: u64,
    ) -> Result<Vec<u8>, String> {
        if self.private_rsa_keys.is_empty() {
            return Err("No RSA private key available".to_string());
        }
        let aad_bytes = if version >= 2 {
            if let Some(ctx_map) = obj.get("aad_context").and_then(|v| v.as_object()) {
                if let Some(k) = ctx_map.get("kind").and_then(|v| v.as_str())
                    && k != expected_kind
                {
                    return Err("RSA v2 envelope kind mismatch".to_string());
                }
                canonical_aad(ctx_map)
            } else if expected_kind == "preview" {
                return Err("RSA v2 preview missing aad_context".to_string());
            } else if expected_kind == "attachment" {
                b"ElektrineMailboxAttachmentV1".to_vec()
            } else {
                b"ElektrineMailboxStorageV1".to_vec()
            }
        } else if expected_kind == "preview" {
            return Err("RSA v1 preview unsupported".to_string());
        } else if expected_kind == "attachment" {
            b"ElektrineMailboxAttachmentV1".to_vec()
        } else {
            b"ElektrineMailboxStorageV1".to_vec()
        };

        let enc_key = BASE64_STANDARD
            .decode(
                obj.get("encrypted_key")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim(),
            )
            .map_err(|_| "Invalid RSA encrypted_key base64".to_string())?;
        let iv_vec = BASE64_STANDARD
            .decode(obj.get("iv").and_then(|v| v.as_str()).unwrap_or("").trim())
            .map_err(|_| "Invalid RSA iv base64".to_string())?;
        if iv_vec.len() != 12 {
            return Err("Invalid RSA iv length".to_string());
        }
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);

        let ct = BASE64_STANDARD
            .decode(
                obj.get("ciphertext")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim(),
            )
            .map_err(|_| "Invalid RSA ciphertext base64".to_string())?;
        let tag_vec = BASE64_STANDARD
            .decode(obj.get("tag").and_then(|v| v.as_str()).unwrap_or("").trim())
            .map_err(|_| "Invalid RSA tag base64".to_string())?;
        if tag_vec.len() != 16 {
            return Err("Invalid RSA tag length".to_string());
        }
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&tag_vec);

        for sk in &self.private_rsa_keys {
            if let Ok(plain) = unseal_mailbox_rsa_v2(sk, &enc_key, &iv, &ct, &tag, &aad_bytes) {
                return validate_and_strip_elektrine_context(plain.to_vec(), expected_kind, None);
            }
        }
        Err("Failed to unseal RSA-OAEP-SHA256 v2 mailbox envelope".to_string())
    }

    #[allow(clippy::type_complexity)]
    pub(super) fn trial_decrypt_mail(
        sk: &HybridSecretKeyBundle,
        subkeys: &FeatureSubkeys,
        folders: &BTreeMap<String, Vec<StoredMessage>>,
        mail_overflow: &HashMap<String, crate::crypto::envelope::EnvelopeV3>,
    ) -> Result<
        BTreeMap<
            String,
            Vec<(
                Option<SealedMailMetadata>,
                String,
                Option<String>,
                Vec<Attachment>,
                Option<Vec<u8>>,
            )>,
        >,
        String,
    > {
        let mut out = BTreeMap::new();
        for (folder_name, messages) in folders {
            let mut patches = Vec::with_capacity(messages.len());
            for msg in messages {
                let header_aad = format!("elektrined-mail-header|{}", msg.id);
                let header_plain =
                    unseal_header_blob_hybrid(sk, &msg.header_blob, header_aad.as_bytes())
                        .map_err(|e| format!("Header unseal failed: {e}"))?;

                let meta_opt = serde_json::from_slice::<SealedMailMetadata>(&header_plain).ok();

                let (body_plaintext, body_html, attachments, raw_rfc822) = if let Some(env) =
                    mail_overflow.get(&msg.id)
                {
                    let aad = serde_json::json!({
                        "purpose": "mail_body",
                        "id": &msg.id,
                    });
                    let body_plain =
                        crate::crypto::envelope::envelope_v3_decrypt(&subkeys.email_key, env, &aad)
                            .map_err(|e| format!("Mail overflow unseal failed: {e}"))?;
                    match serde_json::from_slice::<SealedMailContent>(&body_plain) {
                        Ok(content) => (
                            content.body_plaintext,
                            content.body_html,
                            content.attachments,
                            content.raw_rfc822,
                        ),
                        Err(_) => (
                            String::from_utf8_lossy(&body_plain).to_string(),
                            None,
                            Vec::new(),
                            None,
                        ),
                    }
                } else {
                    let body_aad = format!("elektrined-mail-body|{}", msg.id);
                    let body_plain =
                        unseal_body_blob_hybrid(sk, &msg.body_blob, body_aad.as_bytes())
                            .map_err(|e| format!("Body unseal failed: {e}"))?;

                    match serde_json::from_slice::<SealedMailContent>(&body_plain) {
                        Ok(content) => (
                            content.body_plaintext,
                            content.body_html,
                            content.attachments,
                            content.raw_rfc822,
                        ),
                        Err(_) => (
                            String::from_utf8_lossy(&body_plain).to_string(),
                            None,
                            Vec::new(),
                            None,
                        ),
                    }
                };
                patches.push((meta_opt, body_plaintext, body_html, attachments, raw_rfc822));
            }
            out.insert(folder_name.clone(), patches);
        }
        Ok(out)
    }

    pub(super) fn trial_decrypt_webdav(
        sk: &HybridSecretKeyBundle,
        subkeys: &FeatureSubkeys,
        webdav_items: &BTreeMap<String, WebDavItem>,
        webdav_overflow: &HashMap<String, crate::crypto::envelope::EnvelopeV3>,
    ) -> Result<BTreeMap<String, Vec<u8>>, String> {
        let mut out = BTreeMap::new();
        for item in webdav_items.values() {
            if let Some(blob) = &item.body_blob {
                let aad = format!("elektrined-webdav|{}", item.path);
                let plain = unseal_body_blob_hybrid(sk, blob, aad.as_bytes())
                    .map_err(|e| format!("WebDAV item unseal failed: {e}"))?;
                out.insert(item.path.clone(), plain.to_vec());
            } else if let Some(env) = webdav_overflow.get(&item.path) {
                let aad = serde_json::json!({
                    "purpose": "webdav",
                    "path": &item.path,
                });
                let plain =
                    crate::crypto::envelope::envelope_v3_decrypt(&subkeys.drive_key, env, &aad)
                        .map_err(|e| format!("WebDAV overflow unseal failed: {e}"))?;
                out.insert(item.path.clone(), plain);
            }
        }
        Ok(out)
    }
}

pub(super) fn try_parse_hybrid_privkey_json(bytes: &[u8]) -> Option<serde_json::Value> {
    let first_non_ws = bytes.iter().copied().find(|b| !b.is_ascii_whitespace())?;
    if first_non_ws != b'{' {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let obj = parsed.as_object()?;
    if obj.get("format").and_then(|v| v.as_str()) == Some("elektrine-pqkem-privkey-v1")
        || (obj.contains_key("x25519_priv") && obj.contains_key("mlkem_dk"))
    {
        Some(parsed)
    } else {
        None
    }
}

pub(super) const MAX_HYBRID_PUBKEY_NESTING_DEPTH: usize = 4;

pub(super) fn verify_server_hybrid_pubkey_matches(
    srv_pk: &serde_json::Value,
    expected_epoch: u8,
    expected_x25519_pub: &[u8; 32],
    expected_mlkem_ek: &[u8; 1184],
) -> bool {
    verify_server_hybrid_pubkey_matches_depth(
        srv_pk,
        expected_epoch,
        expected_x25519_pub,
        expected_mlkem_ek,
        0,
    )
}

pub(super) fn verify_server_hybrid_pubkey_matches_depth(
    srv_pk: &serde_json::Value,
    expected_epoch: u8,
    expected_x25519_pub: &[u8; 32],
    expected_mlkem_ek: &[u8; 1184],
    depth: usize,
) -> bool {
    if depth > MAX_HYBRID_PUBKEY_NESTING_DEPTH {
        return false;
    }
    if let Some(s) = srv_pk.as_str() {
        let trimmed = s.trim();
        if trimmed.starts_with('{') {
            let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                return false;
            };
            return verify_server_hybrid_pubkey_matches_depth(
                &parsed,
                expected_epoch,
                expected_x25519_pub,
                expected_mlkem_ek,
                depth + 1,
            );
        }
        if let Ok(raw) = BASE64_STANDARD.decode(trimmed)
            && let Ok(bundle) = HybridPublicKeyBundle::from_bytes(&raw)
        {
            return bundle.key_epoch.as_u8() == expected_epoch
                && bool::from(bundle.x25519_pk.ct_eq(expected_x25519_pub))
                && bool::from(bundle.mlkem768_ek.ct_eq(expected_mlkem_ek));
        }
        return false;
    }

    let Some(obj) = srv_pk.as_object() else {
        return false;
    };
    if let Some(inner) = obj
        .get("pqkem_public_key")
        .or_else(|| obj.get("hybrid_public_key"))
        .or_else(|| obj.get("public_key"))
    {
        return verify_server_hybrid_pubkey_matches_depth(
            inner,
            expected_epoch,
            expected_x25519_pub,
            expected_mlkem_ek,
            depth + 1,
        );
    }

    if let Some(srv_ep) = obj
        .get("epoch")
        .or_else(|| obj.get("key_epoch"))
        .and_then(|v| v.as_u64())
        && srv_ep != u64::from(expected_epoch)
    {
        return false;
    }

    let Some(x_str) = obj
        .get("x25519_pub")
        .or_else(|| obj.get("x25519_pk"))
        .or_else(|| obj.get("x25519"))
        .and_then(|v| v.as_str())
    else {
        return false;
    };
    let Some(m_str) = obj
        .get("mlkem_ek")
        .or_else(|| obj.get("mlkem768_ek"))
        .or_else(|| obj.get("ml_kem768"))
        .and_then(|v| v.as_str())
    else {
        return false;
    };

    let Ok(x_raw) = BASE64_STANDARD.decode(x_str.trim()) else {
        return false;
    };
    let Ok(m_raw) = BASE64_STANDARD.decode(m_str.trim()) else {
        return false;
    };
    if x_raw.len() != 32 || m_raw.len() != 1184 {
        return false;
    }

    bool::from(x_raw.ct_eq(expected_x25519_pub)) && bool::from(m_raw.ct_eq(expected_mlkem_ek))
}

pub(super) fn extract_hybrid_v4_blob(
    obj: &serde_json::Map<String, serde_json::Value>,
) -> Result<Vec<u8>, String> {
    if let Some(blob_b64) = obj.get("blob").and_then(|v| v.as_str()) {
        let raw = BASE64_STANDARD
            .decode(blob_b64.trim())
            .map_err(|_| "Invalid hybrid v4 blob base64".to_string())?;
        if raw.len() < 1166 {
            return Err("Malformed hybrid v4 blob length".to_string());
        }
        return Ok(raw);
    }

    let epk = BASE64_STANDARD
        .decode(
            obj.get("epk_x25519")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing hybrid epk_x25519".to_string())?
                .trim(),
        )
        .map_err(|_| "Invalid epk_x25519 base64".to_string())?;
    let ct_mlkem = BASE64_STANDARD
        .decode(
            obj.get("ct_mlkem768")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing hybrid ct_mlkem768".to_string())?
                .trim(),
        )
        .map_err(|_| "Invalid ct_mlkem768 base64".to_string())?;
    let nonce = BASE64_STANDARD
        .decode(
            obj.get("nonce")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing hybrid nonce".to_string())?
                .trim(),
        )
        .map_err(|_| "Invalid hybrid nonce base64".to_string())?;
    let ct = BASE64_STANDARD
        .decode(
            obj.get("ciphertext")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing hybrid ciphertext".to_string())?
                .trim(),
        )
        .map_err(|_| "Invalid hybrid ciphertext base64".to_string())?;
    let tag = BASE64_STANDARD
        .decode(
            obj.get("tag")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Missing hybrid tag".to_string())?
                .trim(),
        )
        .map_err(|_| "Invalid hybrid tag base64".to_string())?;

    if epk.len() != 32 || ct_mlkem.len() != 1088 || nonce.len() != 24 || tag.len() != 16 {
        return Err("Invalid hybrid v4 component lengths".to_string());
    }
    let epoch = obj
        .get("aad_context")
        .and_then(|c| c.get("epoch"))
        .or_else(|| obj.get("epoch"))
        .and_then(|v| v.as_u64())
        .and_then(|n| u8::try_from(n).ok())
        .unwrap_or(1);

    let mut blob = Vec::with_capacity(2 + 32 + 1088 + 24 + ct.len() + 16);
    blob.push(epoch);
    blob.push(0x02);
    blob.extend_from_slice(&epk);
    blob.extend_from_slice(&ct_mlkem);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    blob.extend_from_slice(&tag);
    Ok(blob)
}

pub(super) fn validate_and_strip_elektrine_context(
    mut plain: Vec<u8>,
    expected_kind: &str,
    expected_ver: Option<u64>,
) -> Result<Vec<u8>, String> {
    let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&plain) else {
        return Ok(plain);
    };
    let Some(obj) = val.as_object_mut() else {
        return Ok(plain);
    };
    if let Some(ctx) = obj.get("elektrine").and_then(|v| v.as_object()) {
        if let Some(k) = ctx.get("kind").and_then(|v| v.as_str())
            && k != expected_kind
        {
            zeroize_with_fence(&mut plain);
            return Err("Envelope inner kind mismatch".to_string());
        }
        if let Some(ver) = expected_ver
            && ctx.get("version").and_then(|v| v.as_u64()) != Some(ver)
        {
            zeroize_with_fence(&mut plain);
            return Err("Envelope inner version mismatch".to_string());
        }
        obj.remove("elektrine");
        zeroize_with_fence(&mut plain);
        return serde_json::to_vec(&val).map_err(|e| format!("JSON serialize error: {e}"));
    }
    Ok(plain)
}
