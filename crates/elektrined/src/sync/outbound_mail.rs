use super::*;

pub(super) fn seal_mailbox_envelope_single(
    pub_key: &ParsedRecipientPubKey,
    inner_bytes: &[u8],
    kind: &str,
    floor: usize,
) -> Result<serde_json::Value, String> {
    match pub_key {
        ParsedRecipientPubKey::HybridPq {
            epoch,
            x25519_pk,
            mlkem768_ek,
        } => {
            let sealed =
                seal_mailbox_hybrid_v4(*epoch, x25519_pk, mlkem768_ek, inner_bytes, kind, floor)
                    .map_err(|e| format!("Failed to seal hybrid {kind} envelope: {e}"))?;
            Ok(serde_json::json!({
                "version": 4,
                "format": "hybrid_x25519_mlkem768_xchacha20",
                "kind": kind,
                "epoch": sealed.epoch,
                "aad_context": {
                    "kind": kind,
                    "purpose": "elektrine-private-mailbox",
                    "suite": "hybrid_x25519_mlkem768_xchacha20",
                    "version": 4
                },
                "blob": BASE64_STANDARD.encode(&sealed.blob),
            }))
        }
        ParsedRecipientPubKey::RsaSpki(pem) => {
            let pk = parse_rsa_public_key_pem(pem)
                .map_err(|e| format!("Invalid RSA public key: {e}"))?;
            let aad_str = format!(
                "{{\"content_algorithm\":\"AES-256-GCM\",\"key_algorithm\":\"RSA-OAEP-SHA256\",\"kind\":\"{kind}\",\"purpose\":\"elektrine-private-mailbox\",\"version\":2}}"
            );
            let sealed = seal_mailbox_rsa_v2(&pk, inner_bytes, aad_str.as_bytes())
                .map_err(|e| format!("Failed to seal RSA {kind} envelope: {e}"))?;
            Ok(serde_json::json!({
                "version": 2,
                "key_algorithm": "RSA-OAEP-SHA256",
                "content_algorithm": "AES-256-GCM",
                "aad_context": {
                    "content_algorithm": "AES-256-GCM",
                    "key_algorithm": "RSA-OAEP-SHA256",
                    "kind": kind,
                    "purpose": "elektrine-private-mailbox",
                    "version": 2
                },
                "encrypted_key": BASE64_STANDARD.encode(&sealed.encrypted_key),
                "iv": BASE64_STANDARD.encode(sealed.iv),
                "ciphertext": BASE64_STANDARD.encode(&sealed.ciphertext),
                "tag": BASE64_STANDARD.encode(sealed.tag),
            }))
        }
    }
}

pub(super) fn seal_recipient_envelope_pair(
    rcpt_key: &ParsedRecipientPubKey,
    msg_inner_bytes: &[u8],
    preview_inner_bytes: &[u8],
) -> Result<(serde_json::Value, serde_json::Value), String> {
    let msg_env =
        seal_mailbox_envelope_single(rcpt_key, msg_inner_bytes, "message", BODY_BLOB_LEN)?;
    let prev_env =
        seal_mailbox_envelope_single(rcpt_key, preview_inner_bytes, "preview", HEADER_BLOB_LEN)?;
    Ok((msg_env, prev_env))
}

pub(super) fn seal_attachments_for_pubkey(
    pub_key: &ParsedRecipientPubKey,
    attachments: &[Attachment],
) -> Result<Vec<serde_json::Value>, String> {
    let env_version = match pub_key {
        ParsedRecipientPubKey::HybridPq { .. } => 4,
        ParsedRecipientPubKey::RsaSpki(_) => 2,
    };
    let mut out = Vec::with_capacity(attachments.len());
    for (idx, att) in attachments.iter().enumerate() {
        let inner = serde_json::to_vec(&serde_json::json!({
            "elektrine": {
                "purpose": "elektrine-private-mailbox",
                "version": env_version,
                "kind": "attachment"
            },
            "filename": att.filename,
            "content_type": att.content_type,
            "size": att.data.len(),
            "encoding": "base64",
            "data": BASE64_STANDARD.encode(&att.data)
        }))
        .unwrap_or_default();
        let sealed_env =
            seal_mailbox_envelope_single(pub_key, &inner, "attachment", BODY_BLOB_LEN)?;
        let padded_size = if att.data.is_empty() {
            512
        } else {
            padme_padded_length(att.data.len().max(512))
        };
        out.push(serde_json::json!({
            "id": idx.to_string(),
            "filename": "encrypted-attachment.bin",
            "content_type": "application/octet-stream",
            "size": padded_size,
            "private_encrypted": true,
            "private_encrypted_payload": sealed_env
        }));
    }
    Ok(out)
}

#[derive(Default)]
pub(super) struct OutboundParsedDetails {
    pub(super) to: Option<String>,
    pub(super) cc: Option<String>,
    pub(super) message_id: Option<String>,
    pub(super) in_reply_to: Option<String>,
    pub(super) references: Option<String>,
    pub(super) text_body: Option<String>,
    pub(super) html_body: Option<String>,
    pub(super) attachments: Vec<Attachment>,
    pub(super) pgp_encrypted: bool,
}

pub(super) fn extract_normalized_header_emails(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
            continue;
        }
        if !in_quotes && (ch == ',' || ch == ';') {
            if let Some(addr) = extract_clean_email_token(&cur) {
                out.push(addr);
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    if let Some(addr) = extract_clean_email_token(&cur) {
        out.push(addr);
    }
    out
}

pub(super) fn extract_clean_email_token(entry: &str) -> Option<String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>'))
        && lt < gt
    {
        trimmed[lt + 1..gt].trim()
    } else {
        trimmed
    };
    let lower = candidate.to_ascii_lowercase();
    if lower.contains('@') && !lower.contains(char::is_whitespace) {
        Some(lower)
    } else {
        None
    }
}

pub(super) fn parse_outbound_raw_rfc822(raw_bytes: &[u8]) -> OutboundParsedDetails {
    let raw_str = String::from_utf8_lossy(raw_bytes);
    let header_part = if let Some(idx) = raw_str.find("\r\n\r\n") {
        &raw_str[..idx]
    } else if let Some(idx) = raw_str.find("\n\n") {
        &raw_str[..idx]
    } else {
        ""
    };

    let mut unfolded: Vec<String> = Vec::new();
    for line in header_part.lines() {
        let clean = line.trim_end_matches('\r');
        if (clean.starts_with(' ') || clean.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(clean.trim());
            }
        } else {
            unfolded.push(clean.to_string());
        }
    }

    let mut details = OutboundParsedDetails::default();
    let mut content_type = String::new();
    let mut transfer_encoding = String::new();
    for h in unfolded {
        if let Some((name, val)) = h.split_once(':') {
            let val = val.trim();
            if val.is_empty() {
                continue;
            }
            match name.trim().to_ascii_lowercase().as_str() {
                "to" => details.to = Some(crate::vault::decode_rfc2047_header(val)),
                "cc" => details.cc = Some(crate::vault::decode_rfc2047_header(val)),
                "message-id" => details.message_id = Some(val.to_string()),
                "in-reply-to" => details.in_reply_to = Some(val.to_string()),
                "references" => details.references = Some(val.to_string()),
                "content-type" => content_type = val.to_ascii_lowercase(),
                "content-transfer-encoding" => transfer_encoding = val.to_ascii_lowercase(),
                _ => {}
            }
        }
    }

    if content_type.starts_with("multipart/")
        || content_type.starts_with("text/html")
        || transfer_encoding == "base64"
        || transfer_encoding == "quoted-printable"
    {
        let (_subj, plain_opt, html_opt, atts) = crate::vault::parse_rfc822_mime_parts(&raw_str);
        details.text_body = plain_opt;
        details.html_body = html_opt;
        details.attachments = atts;
    }

    if details.text_body.is_none() {
        const BEGIN: &str = "-----BEGIN PGP MESSAGE-----";
        const END: &str = "-----END PGP MESSAGE-----";
        if let Some(start) = raw_str.find(BEGIN)
            && let Some(end) = raw_str[start..].find(END).map(|r| start + r + END.len())
        {
            details.text_body = Some(raw_str[start..end].to_string());
        }
    }

    let has_pgp = content_type.starts_with("multipart/encrypted")
        || details
            .text_body
            .as_deref()
            .is_some_and(|t| t.contains("-----BEGIN PGP MESSAGE-----"));
    details.pgp_encrypted = has_pgp;
    details
}

pub(super) fn strip_html_for_snippet(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn generate_opaque_message_id(sender_domain: &str) -> String {
    let mut rand_bytes = [0u8; 16];
    crate::crypto::b64::fill_csprng(&mut rand_bytes);
    let hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    rand_bytes.zeroize();
    format!("<msg-{hex}@{sender_domain}>")
}

pub fn strip_bcc_headers_from_raw_rfc822(raw: &[u8]) -> Vec<u8> {
    let sep_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4usize))
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, 2usize))
        });

    let (hdr_bytes, sep_bytes, body_bytes) = match sep_pos {
        Some((pos, sep_len)) => (&raw[..pos], &raw[pos..pos + sep_len], &raw[pos + sep_len..]),
        None => (raw, &[][..], &[][..]),
    };

    let mut out = Vec::with_capacity(raw.len());
    let mut skip_folded = false;
    let mut i = 0usize;
    while i < hdr_bytes.len() {
        let line_start = i;
        while i < hdr_bytes.len() && hdr_bytes[i] != b'\n' {
            i += 1;
        }
        if i < hdr_bytes.len() && hdr_bytes[i] == b'\n' {
            i += 1;
        }
        let line = &hdr_bytes[line_start..i];
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if !skip_folded {
                out.extend_from_slice(line);
            }
            continue;
        }
        let is_bcc = line
            .iter()
            .position(|&b| b == b':')
            .and_then(|colon| std::str::from_utf8(&line[..colon]).ok())
            .is_some_and(|name| name.trim().eq_ignore_ascii_case("bcc"));
        if is_bcc {
            skip_folded = true;
        } else {
            skip_folded = false;
            out.extend_from_slice(line);
        }
    }

    // If the final kept header line lacked its own trailing newline because `sep_bytes` began
    // immediately after it, `sep_bytes` starts with `\r\n` or `\n` that closes the last header.
    // However, if the very last header was `Bcc:` (stripped), `out` already ends with `\r\n` (or is
    // empty), so we only need a single blank line separator instead of `\r\n\r\n`.
    if !sep_bytes.is_empty() {
        let line_end = if sep_bytes.len() == 4 {
            b"\r\n".as_slice()
        } else {
            b"\n".as_slice()
        };
        if out.is_empty() || out.ends_with(line_end) {
            out.extend_from_slice(line_end);
        } else {
            out.extend_from_slice(sep_bytes);
        }
        out.extend_from_slice(body_bytes);
    }

    out
}

#[allow(clippy::too_many_arguments)]
pub async fn build_outbound_email_payload(
    api_client: &ElektrineApiClient,
    token: &str,
    email_key: Option<&[u8; 32]>,
    user_id: Option<u64>,
    from: &str,
    recipients: &[String],
    subject: &str,
    body: &str,
    raw_rfc822: Option<&[u8]>,
) -> Result<serde_json::Value, String> {
    build_outbound_email_payload_with_mailbox_key(
        api_client, token, email_key, None, user_id, from, recipients, subject, body, raw_rfc822,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn build_outbound_email_payload_with_mailbox_key(
    api_client: &ElektrineApiClient,
    token: &str,
    email_key: Option<&[u8; 32]>,
    own_mailbox_pubkey: Option<&serde_json::Value>,
    user_id: Option<u64>,
    from: &str,
    recipients: &[String],
    subject: &str,
    body: &str,
    raw_rfc822: Option<&[u8]>,
) -> Result<serde_json::Value, String> {
    build_outbound_email_payload_with_pins(
        api_client,
        token,
        email_key,
        own_mailbox_pubkey,
        user_id,
        from,
        recipients,
        subject,
        body,
        raw_rfc822,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn build_outbound_email_payload_with_pins(
    api_client: &ElektrineApiClient,
    token: &str,
    email_key: Option<&[u8; 32]>,
    own_mailbox_pubkey: Option<&serde_json::Value>,
    user_id: Option<u64>,
    from: &str,
    recipients: &[String],
    subject: &str,
    body: &str,
    raw_rfc822: Option<&[u8]>,
    pinned_recipients: Option<&mut std::collections::HashMap<String, String>>,
) -> Result<serde_json::Value, String> {
    let now_date = utc_http_date();

    let parsed_raw = raw_rfc822
        .map(parse_outbound_raw_rfc822)
        .unwrap_or_default();

    let has_header_rcpts = parsed_raw.to.is_some() || parsed_raw.cc.is_some();
    let to_hdr_set: std::collections::HashSet<String> = parsed_raw
        .to
        .as_deref()
        .map(extract_normalized_header_emails)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let cc_hdr_set: std::collections::HashSet<String> = parsed_raw
        .cc
        .as_deref()
        .map(extract_normalized_header_emails)
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut env_to: Vec<String> = Vec::new();
    let mut env_cc: Vec<String> = Vec::new();
    let mut env_bcc: Vec<String> = Vec::new();
    if has_header_rcpts {
        for r in recipients {
            let norm =
                extract_clean_email_token(r).unwrap_or_else(|| r.trim().to_ascii_lowercase());
            if to_hdr_set.contains(&norm) {
                env_to.push(r.clone());
            } else if cc_hdr_set.contains(&norm) {
                env_cc.push(r.clone());
            } else {
                env_bcc.push(r.clone());
            }
        }
    } else {
        env_to = recipients.to_vec();
    }

    let to_joined = parsed_raw
        .to
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| env_to.join(", "));
    let bcc_joined = env_bcc.join(", ");
    let to_cc_set: std::collections::HashSet<String> =
        to_hdr_set.union(&cc_hdr_set).cloned().collect();
    let bcc_norm_set: std::collections::HashSet<String> = env_bcc
        .iter()
        .map(|r| extract_clean_email_token(r).unwrap_or_else(|| r.trim().to_ascii_lowercase()))
        .collect();
    let effective_text = parsed_raw
        .text_body
        .clone()
        .unwrap_or_else(|| body.to_string());
    let effective_html = parsed_raw.html_body.clone();
    let sender_domain = extract_clean_email_token(from)
        .and_then(|addr| addr.split_once('@').map(|(_, d)| d.to_string()))
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "elektrine.com".to_string());
    let effective_message_id = parsed_raw
        .message_id
        .clone()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| format!("<{}@{sender_domain}>", uuid::Uuid::new_v4()));
    let snippet_source = if !effective_text.trim().is_empty() {
        effective_text.clone()
    } else if let Some(ref html) = effective_html {
        strip_html_for_snippet(html)
    } else {
        String::new()
    };
    let snippet: String = snippet_source.chars().take(200).collect();

    let attachments_meta: Vec<serde_json::Value> = parsed_raw
        .attachments
        .iter()
        .enumerate()
        .map(|(idx, att)| {
            serde_json::json!({
                "id": idx.to_string(),
                "filename": att.filename,
                "content_type": att.content_type,
                "size": att.data.len()
            })
        })
        .collect();

    let build_inner_pair = |env_version: u8, bcc_opt: Option<&str>| -> (Vec<u8>, Vec<u8>) {
        let mut msg_map = serde_json::Map::new();
        msg_map.insert(
            "elektrine".to_string(),
            serde_json::json!({
                "purpose": "elektrine-private-mailbox",
                "version": env_version,
                "kind": "message"
            }),
        );
        msg_map.insert("from".to_string(), serde_json::json!(from));
        msg_map.insert("to".to_string(), serde_json::json!(to_joined));
        if let Some(ref cc) = parsed_raw.cc {
            msg_map.insert("cc".to_string(), serde_json::json!(cc));
        }
        if let Some(bcc_val) = bcc_opt
            && !bcc_val.trim().is_empty()
        {
            msg_map.insert("bcc".to_string(), serde_json::json!(bcc_val));
        }
        msg_map.insert("subject".to_string(), serde_json::json!(subject));
        msg_map.insert("text_body".to_string(), serde_json::json!(effective_text));
        msg_map.insert("body".to_string(), serde_json::json!(effective_text));
        if let Some(ref html) = effective_html {
            msg_map.insert("html_body".to_string(), serde_json::json!(html));
        }
        msg_map.insert(
            "message_id".to_string(),
            serde_json::json!(effective_message_id),
        );
        if let Some(ref irt) = parsed_raw.in_reply_to {
            msg_map.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            msg_map.insert("references".to_string(), serde_json::json!(refs));
        }
        msg_map.insert("date".to_string(), serde_json::json!(now_date));
        msg_map.insert(
            "attachments".to_string(),
            serde_json::Value::Array(attachments_meta.clone()),
        );

        let mut prev_map = serde_json::Map::new();
        prev_map.insert(
            "elektrine".to_string(),
            serde_json::json!({
                "purpose": "elektrine-private-mailbox",
                "version": env_version,
                "kind": "preview"
            }),
        );
        prev_map.insert("from".to_string(), serde_json::json!(from));
        prev_map.insert("to".to_string(), serde_json::json!(to_joined));
        prev_map.insert("subject".to_string(), serde_json::json!(subject));
        prev_map.insert("snippet".to_string(), serde_json::json!(snippet));
        prev_map.insert(
            "message_id".to_string(),
            serde_json::json!(effective_message_id),
        );
        if let Some(ref irt) = parsed_raw.in_reply_to {
            prev_map.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            prev_map.insert("references".to_string(), serde_json::json!(refs));
        }

        (
            serde_json::to_vec(&serde_json::Value::Object(msg_map)).unwrap_or_default(),
            serde_json::to_vec(&serde_json::Value::Object(prev_map)).unwrap_or_default(),
        )
    };

    let mut sender_payload_opt: Option<serde_json::Value> = None;
    let mut sender_preview_opt: Option<serde_json::Value> = None;
    let mut sender_attachments_opt: Option<Vec<serde_json::Value>> = None;

    if let Some(own_pk_val) = own_mailbox_pubkey {
        let own_key = parse_recipient_pubkey_entry(own_pk_val)
            .ok_or_else(|| "invalid_own_mailbox_public_key".to_string())?;
        let ver = match own_key {
            ParsedRecipientPubKey::HybridPq { .. } => 4,
            ParsedRecipientPubKey::RsaSpki(_) => 2,
        };
        let sender_bcc_opt = if bcc_joined.is_empty() {
            None
        } else {
            Some(bcc_joined.as_str())
        };
        let (mut msg_inner, mut prev_inner) = build_inner_pair(ver, sender_bcc_opt);
        let seal_res = seal_recipient_envelope_pair(&own_key, &msg_inner, &prev_inner);
        msg_inner.zeroize();
        prev_inner.zeroize();
        let (msg_env, prev_env) = seal_res?;
        sender_payload_opt = Some(msg_env);
        sender_preview_opt = Some(prev_env);
        if !parsed_raw.attachments.is_empty() {
            let sealed_atts = seal_attachments_for_pubkey(&own_key, &parsed_raw.attachments)?;
            sender_attachments_opt = Some(sealed_atts);
        }
    } else if let Some(ek) = email_key {
        let uid_for_aad =
            user_id.ok_or_else(|| "missing_authenticated_user_id_for_sender_aad".to_string())?;
        let sym_attachments: Vec<serde_json::Value> = parsed_raw
            .attachments
            .iter()
            .enumerate()
            .map(|(idx, att)| {
                serde_json::json!({
                    "id": idx.to_string(),
                    "filename": att.filename,
                    "content_type": att.content_type,
                    "size": att.data.len(),
                    "data": BASE64_STANDARD.encode(&att.data),
                })
            })
            .collect();
        let mut sender_obj = serde_json::Map::new();
        sender_obj.insert("from".to_string(), serde_json::json!(from));
        sender_obj.insert("to".to_string(), serde_json::json!(to_joined));
        if let Some(ref cc) = parsed_raw.cc {
            sender_obj.insert("cc".to_string(), serde_json::json!(cc));
        }
        if !bcc_joined.is_empty() {
            sender_obj.insert("bcc".to_string(), serde_json::json!(bcc_joined));
        }
        sender_obj.insert("subject".to_string(), serde_json::json!(subject));
        sender_obj.insert("body".to_string(), serde_json::json!(effective_text));
        sender_obj.insert("text_body".to_string(), serde_json::json!(effective_text));
        if let Some(ref html) = effective_html {
            sender_obj.insert("html_body".to_string(), serde_json::json!(html));
        }
        sender_obj.insert("date".to_string(), serde_json::json!(now_date));
        sender_obj.insert(
            "message_id".to_string(),
            serde_json::json!(effective_message_id),
        );
        if let Some(ref irt) = parsed_raw.in_reply_to {
            sender_obj.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            sender_obj.insert("references".to_string(), serde_json::json!(refs));
        }
        sender_obj.insert(
            "attachments".to_string(),
            serde_json::Value::Array(sym_attachments),
        );
        let mut sender_plain = serde_json::to_vec(&serde_json::Value::Object(sender_obj))
            .map_err(|e| format!("sender_envelope_serialize_failed: {e}"))?;
        let sender_aad = serde_json::json!({
            "purpose": "email-headers",
            "uid": uid_for_aad,
            "v": 3
        });
        let env_res = envelope_v3_encrypt(ek, &sender_plain, &sender_aad, Some(512));
        sender_plain.zeroize();
        let env = env_res.map_err(|e| format!("sender_envelope_encrypt_failed: {e}"))?;
        let val =
            serde_json::to_value(env).map_err(|e| format!("sender_envelope_value_error: {e}"))?;
        sender_payload_opt = Some(val);

        let mut preview_plain = serde_json::to_vec(&serde_json::json!({
            "from": from,
            "to": to_joined,
            "subject": subject,
            "snippet": snippet,
            "message_id": effective_message_id,
        }))
        .map_err(|e| format!("sender_preview_serialize_failed: {e}"))?;
        let preview_aad = serde_json::json!({
            "purpose": "email-preview",
            "uid": uid_for_aad,
            "v": 3
        });
        let prev_res = envelope_v3_encrypt(ek, &preview_plain, &preview_aad, Some(256));
        preview_plain.zeroize();
        let prev_env = prev_res.map_err(|e| format!("sender_preview_encrypt_failed: {e}"))?;
        let prev_val = serde_json::to_value(prev_env)
            .map_err(|e| format!("sender_preview_value_error: {e}"))?;
        sender_preview_opt = Some(prev_val);
    }

    let mut recipient_envelopes = serde_json::Map::new();
    let mut recipient_previews = serde_json::Map::new();
    let mut recipient_attachments = serde_json::Map::new();
    let mut local_recipients_set: HashSet<String> = HashSet::new();
    if (email_key.is_some() || own_mailbox_pubkey.is_some()) && !recipients.is_empty() {
        let keys_resp = api_client
            .lookup_recipient_public_keys(token, recipients)
            .await?;
        if let Some(arr) = keys_resp.get("local_recipients").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(raw) = item.as_str() {
                    let norm = extract_clean_email_token(raw)
                        .unwrap_or_else(|| raw.trim().to_ascii_lowercase());
                    if !norm.is_empty() {
                        local_recipients_set.insert(norm);
                    }
                }
            }
        }
        let keys_map_opt = crate::client::extract_recipient_keys_map(&keys_resp);

        let pin_scope = api_client.base_url().trim_end_matches('/');
        let mut new_pins: Vec<(String, String)> = Vec::new();
        if let Some(keys_map) = keys_map_opt {
            for rcpt in recipients {
                let norm = extract_clean_email_token(rcpt)
                    .unwrap_or_else(|| rcpt.trim().to_ascii_lowercase());
                let entry_opt = keys_map
                    .get(rcpt.as_str())
                    .or_else(|| keys_map.get(&norm))
                    .or_else(|| {
                        keys_map
                            .iter()
                            .find(|(k, _)| k.trim().eq_ignore_ascii_case(&norm))
                            .map(|(_, v)| v)
                    });
                if let Some(entry) =
                    entry_opt.filter(|v| !v.is_null() && v.as_bool() != Some(false))
                {
                    let parsed_key = parse_recipient_pubkey_entry(entry)
                        .ok_or_else(|| format!("invalid_recipient_public_key_for_{norm}"))?;
                    if let Some(pins) = pinned_recipients.as_deref() {
                        let pin_key = format!("{pin_scope}|{norm}");
                        let fp = crate::client::recipient_key_fingerprint_string(&parsed_key)
                            .ok_or_else(|| {
                                format!("invalid_recipient_public_key_fingerprint_for_{norm}")
                            })?;
                        if let Some(prev_fp) = pins.get(&pin_key) {
                            if prev_fp != &fp {
                                return Err(format!(
                                    "e2ee_recipient_key_changed: encryption key for {norm} changed from pinned {prev_fp} to {fp}; refusing to seal"
                                ));
                            }
                        } else {
                            new_pins.push((pin_key, fp));
                        }
                    }
                    let ver = match parsed_key {
                        ParsedRecipientPubKey::HybridPq { .. } => 4,
                        ParsedRecipientPubKey::RsaSpki(_) => 2,
                    };
                    let rcpt_bcc_opt = if bcc_norm_set.contains(&norm) && !to_cc_set.contains(&norm)
                    {
                        Some(norm.as_str())
                    } else {
                        None
                    };
                    let (mut msg_inner, mut prev_inner) = build_inner_pair(ver, rcpt_bcc_opt);
                    let seal_res =
                        seal_recipient_envelope_pair(&parsed_key, &msg_inner, &prev_inner);
                    msg_inner.zeroize();
                    prev_inner.zeroize();
                    let (msg_env, prev_env) = seal_res?;
                    if !parsed_raw.attachments.is_empty() {
                        let sealed_atts =
                            seal_attachments_for_pubkey(&parsed_key, &parsed_raw.attachments)?;
                        recipient_attachments
                            .insert(norm.clone(), serde_json::Value::Array(sealed_atts));
                    }
                    recipient_envelopes.insert(norm.clone(), msg_env);
                    recipient_previews.insert(norm, prev_env);
                }
            }
        }

        if let Some(pins) = pinned_recipients.as_deref() {
            for rcpt in recipients {
                let norm = extract_clean_email_token(rcpt)
                    .unwrap_or_else(|| rcpt.trim().to_ascii_lowercase());
                let pin_key = format!("{pin_scope}|{norm}");
                if pins.contains_key(&pin_key) && !recipient_envelopes.contains_key(&norm) {
                    return Err(format!(
                        "e2ee_recipient_downgrade_blocked: encryption key missing for previously pinned E2EE recipient {norm}; refusing plaintext downgrade"
                    ));
                }
            }
        }

        let allow_hosted_plaintext = std::env::var("ELEKTRINED_ALLOW_HOSTED_PLAINTEXT_FALLBACK")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
        if !allow_hosted_plaintext {
            let explicit_sender_domain = extract_clean_email_token(from)
                .and_then(|addr| addr.split_once('@').map(|(_, d)| d.to_ascii_lowercase()))
                .filter(|d| !d.is_empty());
            let server_hosted_domain = reqwest::Url::parse(api_client.base_url())
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .filter(|h| {
                    !h.eq_ignore_ascii_case("localhost")
                        && !h.ends_with(".onion")
                        && !h.ends_with(".i2p")
                        && h.trim_matches(|c| c == '[' || c == ']')
                            .parse::<std::net::IpAddr>()
                            .is_err()
                });

            for rcpt in recipients {
                let norm = extract_clean_email_token(rcpt)
                    .unwrap_or_else(|| rcpt.trim().to_ascii_lowercase());
                if recipient_envelopes.contains_key(&norm) {
                    continue;
                }
                let Some((_, rcpt_dom_raw)) = norm.split_once('@') else {
                    continue;
                };
                let rcpt_dom = rcpt_dom_raw.to_ascii_lowercase();
                let matches_sender_domain = explicit_sender_domain
                    .as_deref()
                    .is_some_and(|sd| rcpt_dom == sd);
                let matches_server_domain = server_hosted_domain
                    .as_deref()
                    .is_some_and(|sh| rcpt_dom == sh || sh.ends_with(&format!(".{rcpt_dom}")));
                if matches_sender_domain || matches_server_domain {
                    return Err(format!(
                        "e2ee_hosted_recipient_key_missing: encryption key omitted for same-domain hosted recipient {norm}; refusing silent plaintext downgrade"
                    ));
                }
            }
        }

        if let Some(pins) = pinned_recipients {
            for (pin_key, fp) in new_pins {
                pins.entry(pin_key).or_insert(fp);
            }
        }
    }

    let all_recipients_sealed = !recipients.is_empty()
        && recipients.iter().all(|r| {
            let norm =
                extract_clean_email_token(r).unwrap_or_else(|| r.trim().to_ascii_lowercase());
            recipient_envelopes.contains_key(&norm)
        });

    let mut map = serde_json::Map::new();
    map.insert(
        "from".to_string(),
        serde_json::Value::String(from.to_string()),
    );
    map.insert(
        "to".to_string(),
        serde_json::Value::Array(
            env_to
                .iter()
                .map(|r| serde_json::Value::String(r.clone()))
                .collect(),
        ),
    );
    if !env_cc.is_empty() {
        map.insert(
            "cc".to_string(),
            serde_json::Value::Array(
                env_cc
                    .iter()
                    .map(|r| serde_json::Value::String(r.clone()))
                    .collect(),
            ),
        );
    } else if let Some(ref cc) = parsed_raw.cc {
        map.insert("cc".to_string(), serde_json::Value::String(cc.clone()));
    }
    if !env_bcc.is_empty() {
        map.insert(
            "bcc".to_string(),
            serde_json::Value::Array(
                env_bcc
                    .iter()
                    .map(|r| serde_json::Value::String(r.clone()))
                    .collect(),
            ),
        );
    }

    if all_recipients_sealed {
        map.insert(
            "message_id".to_string(),
            serde_json::Value::String(generate_opaque_message_id(&sender_domain)),
        );
        map.insert(
            "subject".to_string(),
            serde_json::Value::String("Encrypted message".to_string()),
        );
        map.insert("body".to_string(), serde_json::Value::String(String::new()));
    } else {
        // Attempt direct client-side OutboundSeal v2 to mta-outbound's SEV-SNP-attested
        // X-Wing keys when sending exclusively to external recipients so elektrine_app
        // never observes plaintext subject, body, attachments, or recipients.
        // Skip whenever any recipient is a hosted local address so InternalOrigin
        // direct internal delivery applies instead of external SMTP loopback.
        let has_local_recipient = !local_recipients_set.is_empty()
            && recipients.iter().any(|r| {
                let norm =
                    extract_clean_email_token(r).unwrap_or_else(|| r.trim().to_ascii_lowercase());
                local_recipients_set.contains(&norm)
            });
        let sealed_direct = if recipient_envelopes.is_empty() && !has_local_recipient {
            if let Ok((seal_keys, server_reports_local)) = api_client
                .fetch_outbound_seal_keys(token, Some(&sender_domain), Some(recipients))
                .await
            {
                if !server_reports_local && !seal_keys.is_empty() {
                    let mut mta_map = serde_json::Map::new();
                    mta_map.insert("from".to_string(), serde_json::Value::String(from.to_string()));
                    mta_map.insert(
                        "to".to_string(),
                        serde_json::Value::Array(
                            env_to
                                .iter()
                                .map(|r| serde_json::Value::String(r.clone()))
                                .collect(),
                        ),
                    );
                    if !env_cc.is_empty() {
                        mta_map.insert(
                            "cc".to_string(),
                            serde_json::Value::Array(
                                env_cc
                                    .iter()
                                    .map(|r| serde_json::Value::String(r.clone()))
                                    .collect(),
                            ),
                        );
                    }
                    if !env_bcc.is_empty() {
                        mta_map.insert(
                            "bcc".to_string(),
                            serde_json::Value::Array(
                                env_bcc
                                    .iter()
                                    .map(|r| serde_json::Value::String(r.clone()))
                                    .collect(),
                            ),
                        );
                    }
                    mta_map.insert(
                        "message_id".to_string(),
                        serde_json::Value::String(effective_message_id.clone()),
                    );
                    if let Some(ref irt) = parsed_raw.in_reply_to {
                        mta_map.insert(
                            "in_reply_to".to_string(),
                            serde_json::Value::String(irt.clone()),
                        );
                    }
                    if let Some(ref refs) = parsed_raw.references {
                        mta_map.insert(
                            "references".to_string(),
                            serde_json::Value::String(refs.clone()),
                        );
                    }
                    mta_map.insert(
                        "subject".to_string(),
                        serde_json::Value::String(subject.to_string()),
                    );
                    mta_map.insert(
                        "text_body".to_string(),
                        serde_json::Value::String(effective_text.clone()),
                    );
                    if let Some(ref html) = effective_html {
                        mta_map.insert(
                            "html_body".to_string(),
                            serde_json::Value::String(html.clone()),
                        );
                    }
                    if let Some(raw) = raw_rfc822 {
                        let scrubbed = strip_bcc_headers_from_raw_rfc822(raw);
                        mta_map.insert(
                            "raw_base64".to_string(),
                            serde_json::Value::String(BASE64_STANDARD.encode(&scrubbed)),
                        );
                    }
                    let targets: Vec<(&str, [u8; elektrine_core::XWING_PUBLIC_KEY_LEN])> = seal_keys
                        .iter()
                        .map(|(kid, pk)| (kid.as_str(), *pk))
                        .collect();
                    let mta_json = serde_json::to_vec(&serde_json::Value::Object(mta_map))
                        .unwrap_or_default();
                    elektrine_core::seal_outbound_xwing_payload_for_recipients(&targets, &mta_json)
                        .ok()
                        .map(|env| {
                            let rcpts: Vec<serde_json::Value> = env
                                .recipients
                                .into_iter()
                                .map(|r| {
                                    serde_json::json!({
                                        "key_id": r.key_id,
                                        "ct_xwing": BASE64_STANDARD.encode(r.ct_xwing),
                                        "nonce": BASE64_STANDARD.encode(r.nonce),
                                        "ciphertext": BASE64_STANDARD.encode(r.ciphertext),
                                        "tag": BASE64_STANDARD.encode(r.tag),
                                    })
                                })
                                .collect();
                            serde_json::json!({
                                "version": 2,
                                "algorithm": "X-Wing-XChaCha20-Poly1305",
                                "recipients": rcpts,
                                "payload_nonce": BASE64_STANDARD.encode(env.payload_nonce),
                                "ciphertext": BASE64_STANDARD.encode(env.ciphertext),
                                "tag": BASE64_STANDARD.encode(env.tag),
                            })
                        })
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };

        if let Some(sealed_outbound) = sealed_direct {
            map.remove("to");
            map.remove("cc");
            map.remove("bcc");
            map.insert("client_sealed_outbound".to_string(), sealed_outbound);
            map.insert(
                "message_id".to_string(),
                serde_json::Value::String(generate_opaque_message_id(&sender_domain)),
            );
            map.insert(
                "subject".to_string(),
                serde_json::Value::String("Encrypted message".to_string()),
            );
            map.insert("body".to_string(), serde_json::Value::String(String::new()));
        } else {
            map.insert(
                "message_id".to_string(),
                serde_json::Value::String(effective_message_id),
            );
            if let Some(ref irt) = parsed_raw.in_reply_to {
                map.insert(
                    "in_reply_to".to_string(),
                    serde_json::Value::String(irt.clone()),
                );
            }
            if let Some(ref refs) = parsed_raw.references {
                map.insert(
                    "references".to_string(),
                    serde_json::Value::String(refs.clone()),
                );
            }
            map.insert(
                "subject".to_string(),
                serde_json::Value::String(subject.to_string()),
            );
            map.insert(
                "body".to_string(),
                serde_json::Value::String(effective_text),
            );
            if let Some(html) = effective_html {
                map.insert("html_body".to_string(), serde_json::Value::String(html));
            }
            if parsed_raw.pgp_encrypted {
                map.insert("pgp_encrypted".to_string(), serde_json::Value::Bool(true));
            }
            if let Some(raw) = raw_rfc822 {
                let scrubbed = strip_bcc_headers_from_raw_rfc822(raw);
                map.insert(
                    "raw_rfc822".to_string(),
                    serde_json::Value::String(BASE64_STANDARD.encode(&scrubbed)),
                );
            }
        }
    }

    if let Some(sender_payload) = sender_payload_opt {
        map.insert("client_encrypted_payload".to_string(), sender_payload);
    }
    if let Some(sender_preview) = sender_preview_opt {
        map.insert("client_encrypted_preview".to_string(), sender_preview);
    }
    if let Some(sender_atts) = sender_attachments_opt {
        map.insert(
            "client_encrypted_attachments".to_string(),
            serde_json::Value::Array(sender_atts),
        );
    }
    if !recipient_envelopes.is_empty() {
        map.insert(
            "recipient_envelopes".to_string(),
            serde_json::Value::Object(recipient_envelopes),
        );
    }
    if !recipient_previews.is_empty() {
        map.insert(
            "recipient_previews".to_string(),
            serde_json::Value::Object(recipient_previews),
        );
    }
    if !recipient_attachments.is_empty() {
        map.insert(
            "recipient_attachments".to_string(),
            serde_json::Value::Object(recipient_attachments),
        );
    }

    Ok(serde_json::Value::Object(map))
}
pub(super) struct OutboundMailFlushCtx<'a> {
    pub(super) api_client: &'a ElektrineApiClient,
    pub(super) vault: &'a SharedVault,
    pub(super) state: &'a SharedDaemonState,
    pub(super) token: &'a str,
    pub(super) email_key: Option<&'a [u8; 32]>,
    pub(super) own_mailbox_pubkey: Option<&'a serde_json::Value>,
    pub(super) user_id: Option<u64>,
}

pub(super) async fn flush_outbound_mail_op(
    ctx: &OutboundMailFlushCtx<'_>,
    id_remap: &mut std::collections::HashMap<String, String>,
    op: &OutboundMailOp,
) -> Result<(), String> {
    let OutboundMailFlushCtx {
        api_client,
        vault,
        state,
        token,
        email_key,
        own_mailbox_pubkey,
        user_id,
    } = *ctx;
    match op {
        OutboundMailOp::SaveDraft {
            local_id,
            existing_remote_id,
            from,
            to,
            cc,
            bcc,
            subject,
            body,
            html_body,
            raw_rfc822,
        } => {
            let eff_existing = existing_remote_id
                .as_ref()
                .or_else(|| id_remap.get(local_id))
                .cloned();
            let draft_payload = build_draft_email_payload(
                email_key,
                own_mailbox_pubkey,
                user_id,
                eff_existing.as_deref(),
                from,
                to,
                cc.as_deref(),
                bcc.as_deref(),
                subject,
                body,
                html_body.as_deref(),
                raw_rfc822.as_deref(),
            )?;
            let resp = api_client.save_remote_draft(token, &draft_payload).await?;
            if let Some(remote_id) = resp
                .pointer("/email/id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let remote_id_owned = remote_id.to_string();
                if &remote_id_owned != local_id {
                    id_remap.insert(local_id.clone(), remote_id_owned.clone());
                    let mut v = vault.write().await;
                    if let Some((folder_name, prev_msg)) = v.find_mail_anywhere(local_id) {
                        let (plain_body, html_opt, atts) =
                            v.unseal_mail_content(&prev_msg).unwrap_or_else(|_| {
                                (
                                    prev_msg.body_plaintext.clone(),
                                    prev_msg.body_html.clone(),
                                    prev_msg.attachments.clone(),
                                )
                            });
                        let extra = ExtraMailHeaders {
                            cc: prev_msg.cc.clone(),
                            bcc: prev_msg.bcc.clone(),
                            message_id: prev_msg.message_id.clone(),
                            in_reply_to: prev_msg.in_reply_to.clone(),
                            references: prev_msg.references.clone(),
                            raw_rfc822: None,
                        };
                        v.update_or_rekey_mail_with_headers(
                            &folder_name,
                            local_id,
                            &remote_id_owned,
                            prev_msg.from.clone(),
                            prev_msg.to.clone(),
                            prev_msg.subject.clone(),
                            prev_msg.date.clone(),
                            plain_body,
                            html_opt,
                            atts,
                            extra,
                        )?;
                    }
                }
                state.write().await.synced_email_ids.insert(remote_id_owned);
            }
            Ok(())
        }
        OutboundMailOp::ImportMessage {
            local_id,
            target_folder,
            from,
            to,
            cc,
            bcc,
            subject,
            body,
            html_body,
            read,
            flagged,
            answered,
            raw_rfc822,
        } => {
            let mut import_payload = build_draft_email_payload(
                email_key,
                own_mailbox_pubkey,
                user_id,
                None,
                from,
                to,
                cc.as_deref(),
                bcc.as_deref(),
                subject,
                body,
                html_body.as_deref(),
                raw_rfc822.as_deref(),
            )?;
            let remote_folder = match target_folder.trim().to_ascii_lowercase().as_str() {
                "inbox" => "inbox".to_string(),
                "sent" => "sent".to_string(),
                "trash" => "trash".to_string(),
                "archive" | "archived" => "archive".to_string(),
                "spam" | "junk" => "spam".to_string(),
                "feed" => "feed".to_string(),
                "ledger" => "ledger".to_string(),
                "stack" => "stack".to_string(),
                other_low => {
                    let cached_fid = state
                        .read()
                        .await
                        .remote_custom_folder_ids
                        .get(other_low)
                        .copied();
                    let fid = if let Some(id) = cached_fid {
                        id
                    } else {
                        let created = api_client
                            .create_remote_email_folder(token, target_folder.trim())
                            .await?;
                        state
                            .write()
                            .await
                            .remote_custom_folder_ids
                            .insert(other_low.to_string(), created.id);
                        created.id
                    };
                    format!("folder:{fid}")
                }
            };
            let is_zk_import = email_key.is_some() || own_mailbox_pubkey.is_some();
            if let Some(obj) = import_payload.as_object_mut() {
                if is_zk_import && !obj.contains_key("client_encrypted_payload") {
                    return Err("zk_import_encryption_invariant_violated".to_string());
                }
                obj.insert(
                    "folder".to_string(),
                    serde_json::Value::String(remote_folder),
                );
                obj.insert("read".to_string(), serde_json::Value::Bool(*read));
                obj.insert("flagged".to_string(), serde_json::Value::Bool(*flagged));
                obj.insert("answered".to_string(), serde_json::Value::Bool(*answered));
                if is_zk_import {
                    let sender_domain = extract_clean_email_token(from)
                        .and_then(|addr| addr.split_once('@').map(|(_, d)| d.to_string()))
                        .filter(|d| !d.is_empty())
                        .unwrap_or_else(|| "elektrine.com".to_string());
                    obj.insert(
                        "message_id".to_string(),
                        serde_json::Value::String(generate_opaque_message_id(&sender_domain)),
                    );
                    obj.remove("in_reply_to");
                    obj.remove("references");
                } else {
                    if !obj.contains_key("client_encrypted_payload") {
                        obj.insert("from".to_string(), serde_json::Value::String(from.clone()));
                    }
                    if let Some(raw_bytes) = raw_rfc822 {
                        let parsed = parse_outbound_raw_rfc822(raw_bytes);
                        if let Some(mid) = parsed.message_id.filter(|s| !s.trim().is_empty()) {
                            obj.insert("message_id".to_string(), serde_json::Value::String(mid));
                        }
                        if let Some(irt) = parsed.in_reply_to.filter(|s| !s.trim().is_empty()) {
                            obj.insert("in_reply_to".to_string(), serde_json::Value::String(irt));
                        }
                        if let Some(refs) = parsed.references.filter(|s| !s.trim().is_empty()) {
                            obj.insert("references".to_string(), serde_json::Value::String(refs));
                        }
                    }
                }
            }
            let resp = api_client
                .import_remote_email(token, &import_payload)
                .await?;
            if let Some(remote_id) = resp
                .pointer("/email/id")
                .or_else(|| resp.get("id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let remote_id_owned = remote_id.to_string();
                if &remote_id_owned != local_id {
                    id_remap.insert(local_id.clone(), remote_id_owned.clone());
                    let mut v = vault.write().await;
                    if let Some((folder_name, prev_msg)) = v.find_mail_anywhere(local_id) {
                        let (plain_body, html_opt, atts) =
                            v.unseal_mail_content(&prev_msg).unwrap_or_else(|_| {
                                (
                                    prev_msg.body_plaintext.clone(),
                                    prev_msg.body_html.clone(),
                                    prev_msg.attachments.clone(),
                                )
                            });
                        let extra = ExtraMailHeaders {
                            cc: prev_msg.cc.clone(),
                            bcc: prev_msg.bcc.clone(),
                            message_id: prev_msg.message_id.clone(),
                            in_reply_to: prev_msg.in_reply_to.clone(),
                            references: prev_msg.references.clone(),
                            raw_rfc822: None,
                        };
                        v.update_or_rekey_mail_with_headers(
                            &folder_name,
                            local_id,
                            &remote_id_owned,
                            prev_msg.from.clone(),
                            prev_msg.to.clone(),
                            prev_msg.subject.clone(),
                            prev_msg.date.clone(),
                            plain_body,
                            html_opt,
                            atts,
                            extra,
                        )?;
                    }
                }
                state.write().await.synced_email_ids.insert(remote_id_owned);
            }
            Ok(())
        }
        OutboundMailOp::TrashMessage { message_id } => {
            let eff_id = id_remap
                .get(message_id)
                .map(String::as_str)
                .unwrap_or(message_id.as_str());
            let is_known_remote = state.read().await.synced_email_ids.contains(eff_id);
            if !is_known_remote {
                return Ok(());
            }
            match api_client
                .update_remote_email(token, eff_id, &serde_json::json!({ "folder": "trash" }))
                .await
            {
                Ok(_) => Ok(()),
                Err(err) if err.starts_with("mail_update_http_404") => Ok(()),
                Err(err) => Err(err),
            }
        }
        OutboundMailOp::MoveMessage {
            message_id,
            target_folder,
        } => {
            let eff_id = id_remap
                .get(message_id)
                .map(String::as_str)
                .unwrap_or(message_id.as_str());
            let is_known_remote = state.read().await.synced_email_ids.contains(eff_id);
            if !is_known_remote {
                return Ok(());
            }
            let remote_target = match target_folder.trim().to_ascii_lowercase().as_str() {
                "inbox" => "inbox".to_string(),
                "trash" => "trash".to_string(),
                "archive" | "archived" => "archive".to_string(),
                "spam" | "junk" => "spam".to_string(),
                "feed" => "feed".to_string(),
                "ledger" => "ledger".to_string(),
                "stack" => "stack".to_string(),
                other_low => {
                    let known_fid = state
                        .read()
                        .await
                        .remote_custom_folder_ids
                        .get(other_low)
                        .copied();
                    match known_fid {
                        Some(fid) => format!("folder:{fid}"),
                        None => target_folder.trim().to_string(),
                    }
                }
            };
            match api_client
                .update_remote_email(
                    token,
                    eff_id,
                    &serde_json::json!({ "folder": remote_target }),
                )
                .await
            {
                Ok(_) => Ok(()),
                Err(err) if err.starts_with("mail_update_http_404") => Ok(()),
                Err(err) => Err(err),
            }
        }
        OutboundMailOp::UpdateFlags {
            message_id,
            read,
            flagged,
            answered,
        } => {
            let eff_id = id_remap
                .get(message_id)
                .map(String::as_str)
                .unwrap_or(message_id.as_str());
            let is_known_remote = state.read().await.synced_email_ids.contains(eff_id);
            if !is_known_remote {
                return Ok(());
            }
            let mut patch = serde_json::Map::new();
            if let Some(r) = read {
                patch.insert("read".to_string(), serde_json::Value::Bool(*r));
            }
            if let Some(f) = flagged {
                patch.insert("flagged".to_string(), serde_json::Value::Bool(*f));
            }
            if let Some(a) = answered {
                patch.insert("answered".to_string(), serde_json::Value::Bool(*a));
            }
            if patch.is_empty() {
                return Ok(());
            }
            match api_client
                .update_remote_email(token, eff_id, &serde_json::Value::Object(patch))
                .await
            {
                Ok(_) => Ok(()),
                Err(err) if err.starts_with("mail_update_http_404") => Ok(()),
                Err(err) => Err(err),
            }
        }
        OutboundMailOp::DeletePermanent { message_id } => {
            let eff_id = id_remap
                .get(message_id)
                .map(String::as_str)
                .unwrap_or(message_id.as_str())
                .to_string();
            let is_known_remote = state.read().await.synced_email_ids.contains(&eff_id);
            if !is_known_remote {
                return Ok(());
            }
            api_client.delete_remote_email(token, &eff_id).await?;
            let mut st = state.write().await;
            st.synced_email_ids.remove(&eff_id);
            st.clear_preview_retry(&eff_id);
            Ok(())
        }
        OutboundMailOp::CreateFolder { name } => {
            let created = api_client.create_remote_email_folder(token, name).await?;
            state
                .write()
                .await
                .remote_custom_folder_ids
                .insert(created.name.trim().to_ascii_lowercase(), created.id);
            Ok(())
        }
        OutboundMailOp::RenameFolder { old_name, new_name } => {
            let old_low = old_name.trim().to_ascii_lowercase();
            let mut folder_id_opt = state
                .read()
                .await
                .remote_custom_folder_ids
                .get(&old_low)
                .copied();
            if folder_id_opt.is_none()
                && let Ok(meta) = api_client.list_remote_email_folders(token).await
            {
                for cf in meta.folders {
                    if cf.name.trim().eq_ignore_ascii_case(old_name.trim()) {
                        folder_id_opt = Some(cf.id);
                    }
                }
            }
            if let Some(fid) = folder_id_opt {
                let updated = api_client
                    .rename_remote_email_folder(token, fid, new_name)
                    .await?;
                let mut st = state.write().await;
                st.remote_custom_folder_ids.remove(&old_low);
                st.remote_custom_folder_ids
                    .insert(updated.name.trim().to_ascii_lowercase(), updated.id);
            }
            Ok(())
        }
        OutboundMailOp::DeleteFolder { name } => {
            let low = name.trim().to_ascii_lowercase();
            let mut folder_id_opt = state
                .read()
                .await
                .remote_custom_folder_ids
                .get(&low)
                .copied();
            if folder_id_opt.is_none()
                && let Ok(meta) = api_client.list_remote_email_folders(token).await
            {
                for cf in meta.folders {
                    if cf.name.trim().eq_ignore_ascii_case(name.trim()) {
                        folder_id_opt = Some(cf.id);
                    }
                }
            }
            if let Some(fid) = folder_id_opt {
                api_client.delete_remote_email_folder(token, fid).await?;
                state.write().await.remote_custom_folder_ids.remove(&low);
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_draft_email_payload(
    email_key: Option<&[u8; 32]>,
    own_mailbox_pubkey: Option<&serde_json::Value>,
    user_id: Option<u64>,
    existing_remote_id: Option<&str>,
    from: &str,
    to: &str,
    cc: Option<&str>,
    bcc: Option<&str>,
    subject: &str,
    body: &str,
    html_body: Option<&str>,
    raw_rfc822: Option<&[u8]>,
) -> Result<serde_json::Value, String> {
    let now_date = utc_http_date();
    let parsed_raw = raw_rfc822
        .map(parse_outbound_raw_rfc822)
        .unwrap_or_default();

    let eff_to = parsed_raw
        .to
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(to);
    let eff_cc = cc
        .or(parsed_raw.cc.as_deref())
        .filter(|s| !s.trim().is_empty());
    let eff_bcc = bcc.filter(|s| !s.trim().is_empty());
    let eff_text = parsed_raw.text_body.as_deref().unwrap_or(body).to_string();
    let eff_html = html_body
        .map(str::to_string)
        .or(parsed_raw.html_body.clone());
    let sender_domain = extract_clean_email_token(from)
        .and_then(|addr| addr.split_once('@').map(|(_, d)| d.to_string()))
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "elektrine.com".to_string());
    let eff_msg_id = parsed_raw
        .message_id
        .clone()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| format!("<draft-{}@{sender_domain}>", uuid::Uuid::new_v4()));
    let snippet_src = if !eff_text.trim().is_empty() {
        eff_text.clone()
    } else if let Some(ref html) = eff_html {
        strip_html_for_snippet(html)
    } else {
        String::new()
    };
    let snippet: String = snippet_src.chars().take(200).collect();

    let attachments_meta: Vec<serde_json::Value> = parsed_raw
        .attachments
        .iter()
        .enumerate()
        .map(|(idx, att)| {
            serde_json::json!({
                "id": idx.to_string(),
                "filename": att.filename,
                "content_type": att.content_type,
                "size": att.data.len()
            })
        })
        .collect();

    let mut enc_payload_opt: Option<serde_json::Value> = None;
    let mut enc_preview_opt: Option<serde_json::Value> = None;
    let mut enc_atts_opt: Option<Vec<serde_json::Value>> = None;

    if let Some(own_pk_val) = own_mailbox_pubkey {
        let own_key = parse_recipient_pubkey_entry(own_pk_val)
            .ok_or_else(|| "invalid_own_mailbox_public_key".to_string())?;
        let ver = match own_key {
            ParsedRecipientPubKey::HybridPq { .. } => 4,
            ParsedRecipientPubKey::RsaSpki(_) => 2,
        };
        let mut msg_map = serde_json::Map::new();
        msg_map.insert(
            "elektrine".to_string(),
            serde_json::json!({
                "purpose": "elektrine-private-mailbox",
                "version": ver,
                "kind": "message"
            }),
        );
        msg_map.insert("from".to_string(), serde_json::json!(from));
        msg_map.insert("to".to_string(), serde_json::json!(eff_to));
        if let Some(c) = eff_cc {
            msg_map.insert("cc".to_string(), serde_json::json!(c));
        }
        if let Some(b) = eff_bcc {
            msg_map.insert("bcc".to_string(), serde_json::json!(b));
        }
        msg_map.insert("subject".to_string(), serde_json::json!(subject));
        msg_map.insert("text_body".to_string(), serde_json::json!(eff_text));
        msg_map.insert("body".to_string(), serde_json::json!(eff_text));
        if let Some(ref html) = eff_html {
            msg_map.insert("html_body".to_string(), serde_json::json!(html));
        }
        msg_map.insert("message_id".to_string(), serde_json::json!(eff_msg_id));
        if let Some(ref irt) = parsed_raw.in_reply_to {
            msg_map.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            msg_map.insert("references".to_string(), serde_json::json!(refs));
        }
        msg_map.insert("date".to_string(), serde_json::json!(now_date));
        msg_map.insert(
            "attachments".to_string(),
            serde_json::Value::Array(attachments_meta.clone()),
        );

        let mut prev_map = serde_json::Map::new();
        prev_map.insert(
            "elektrine".to_string(),
            serde_json::json!({
                "purpose": "elektrine-private-mailbox",
                "version": ver,
                "kind": "preview"
            }),
        );
        prev_map.insert("from".to_string(), serde_json::json!(from));
        prev_map.insert("to".to_string(), serde_json::json!(eff_to));
        prev_map.insert("subject".to_string(), serde_json::json!(subject));
        prev_map.insert("snippet".to_string(), serde_json::json!(snippet));
        prev_map.insert("message_id".to_string(), serde_json::json!(eff_msg_id));
        if let Some(ref irt) = parsed_raw.in_reply_to {
            prev_map.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            prev_map.insert("references".to_string(), serde_json::json!(refs));
        }

        let mut msg_bytes = serde_json::to_vec(&serde_json::Value::Object(msg_map))
            .map_err(|e| format!("draft_message_serialize_failed: {e}"))?;
        let mut prev_bytes = serde_json::to_vec(&serde_json::Value::Object(prev_map))
            .map_err(|e| format!("draft_preview_serialize_failed: {e}"))?;
        let seal_res = seal_recipient_envelope_pair(&own_key, &msg_bytes, &prev_bytes);
        msg_bytes.zeroize();
        prev_bytes.zeroize();
        let (msg_env, prev_env) = seal_res?;
        enc_payload_opt = Some(msg_env);
        enc_preview_opt = Some(prev_env);
        if !parsed_raw.attachments.is_empty() {
            let sealed_atts = seal_attachments_for_pubkey(&own_key, &parsed_raw.attachments)?;
            enc_atts_opt = Some(sealed_atts);
        }
    } else if let Some(ek) = email_key {
        let uid_for_aad =
            user_id.ok_or_else(|| "missing_authenticated_user_id_for_sender_aad".to_string())?;
        let sym_attachments: Vec<serde_json::Value> = parsed_raw
            .attachments
            .iter()
            .enumerate()
            .map(|(idx, att)| {
                serde_json::json!({
                    "id": idx.to_string(),
                    "filename": att.filename,
                    "content_type": att.content_type,
                    "size": att.data.len(),
                    "data": BASE64_STANDARD.encode(&att.data),
                })
            })
            .collect();
        let mut draft_obj = serde_json::Map::new();
        draft_obj.insert("from".to_string(), serde_json::json!(from));
        draft_obj.insert("to".to_string(), serde_json::json!(eff_to));
        if let Some(c) = eff_cc {
            draft_obj.insert("cc".to_string(), serde_json::json!(c));
        }
        if let Some(b) = eff_bcc {
            draft_obj.insert("bcc".to_string(), serde_json::json!(b));
        }
        draft_obj.insert("subject".to_string(), serde_json::json!(subject));
        draft_obj.insert("body".to_string(), serde_json::json!(eff_text));
        draft_obj.insert("text_body".to_string(), serde_json::json!(eff_text));
        if let Some(ref html) = eff_html {
            draft_obj.insert("html_body".to_string(), serde_json::json!(html));
        }
        draft_obj.insert("date".to_string(), serde_json::json!(now_date));
        draft_obj.insert("message_id".to_string(), serde_json::json!(eff_msg_id));
        if let Some(ref irt) = parsed_raw.in_reply_to {
            draft_obj.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            draft_obj.insert("references".to_string(), serde_json::json!(refs));
        }
        draft_obj.insert(
            "attachments".to_string(),
            serde_json::Value::Array(sym_attachments),
        );
        let mut plain = serde_json::to_vec(&serde_json::Value::Object(draft_obj))
            .map_err(|e| format!("draft_envelope_serialize_failed: {e}"))?;
        let aad = serde_json::json!({
            "purpose": "email-headers",
            "uid": uid_for_aad,
            "v": 3
        });
        let env_res = envelope_v3_encrypt(ek, &plain, &aad, Some(512));
        plain.zeroize();
        let env = env_res.map_err(|e| format!("draft_envelope_encrypt_failed: {e}"))?;
        let val =
            serde_json::to_value(env).map_err(|e| format!("draft_envelope_value_error: {e}"))?;
        enc_payload_opt = Some(val);

        let mut prev_plain = serde_json::to_vec(&serde_json::json!({
            "from": from,
            "to": eff_to,
            "subject": subject,
            "snippet": snippet,
            "message_id": eff_msg_id,
        }))
        .map_err(|e| format!("draft_preview_serialize_failed: {e}"))?;
        let prev_aad = serde_json::json!({
            "purpose": "email-preview",
            "uid": uid_for_aad,
            "v": 3
        });
        let prev_res = envelope_v3_encrypt(ek, &prev_plain, &prev_aad, Some(256));
        prev_plain.zeroize();
        let prev_env = prev_res.map_err(|e| format!("draft_preview_encrypt_failed: {e}"))?;
        let prev_val = serde_json::to_value(prev_env)
            .map_err(|e| format!("draft_preview_value_error: {e}"))?;
        enc_preview_opt = Some(prev_val);
    }

    let mut out = serde_json::Map::new();
    if let Some(id) = existing_remote_id {
        out.insert("id".to_string(), serde_json::Value::String(id.to_string()));
    }
    if let Some(enc_payload) = enc_payload_opt {
        out.insert(
            "subject".to_string(),
            serde_json::Value::String("Encrypted message".to_string()),
        );
        out.insert(
            "text_body".to_string(),
            serde_json::Value::String(String::new()),
        );
        out.insert("client_encrypted_payload".to_string(), enc_payload);
        if let Some(enc_prev) = enc_preview_opt {
            out.insert("client_encrypted_preview".to_string(), enc_prev);
        }
        if let Some(enc_atts) = enc_atts_opt {
            out.insert(
                "client_encrypted_attachments".to_string(),
                serde_json::Value::Array(enc_atts),
            );
        }
    } else {
        if email_key.is_some() || own_mailbox_pubkey.is_some() {
            return Err("zk_draft_encryption_invariant_violated".to_string());
        }
        out.insert(
            "to".to_string(),
            serde_json::Value::String(eff_to.to_string()),
        );
        if let Some(c) = eff_cc {
            out.insert("cc".to_string(), serde_json::Value::String(c.to_string()));
        }
        if let Some(b) = eff_bcc {
            out.insert("bcc".to_string(), serde_json::Value::String(b.to_string()));
        }
        out.insert(
            "subject".to_string(),
            serde_json::Value::String(subject.to_string()),
        );
        out.insert("text_body".to_string(), serde_json::Value::String(eff_text));
        if let Some(html) = eff_html {
            out.insert("html_body".to_string(), serde_json::Value::String(html));
        }
    }
    Ok(serde_json::Value::Object(out))
}
