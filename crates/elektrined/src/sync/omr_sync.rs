use super::loop_sync::try_decrypt_remote_mail_envelope;
use super::*;
use elektrine_core::{
    BfvCiphertext, OMR_CAS_POINTER_VERSION_V2, OmrCasPointer, OmrCasPointerV2, OmrScanDigest,
    derive_omr_key_handle, derive_omr_seed_and_handle, omr_client_decode, omr_keygen_from_seed,
    open_ghost_inbound_cas_envelope_v2,
};
use std::time::{SystemTime, UNIX_EPOCH};

const OMR_SCAN_MIN_INTERVAL: Duration = Duration::from_secs(60);
const OMR_DEFAULT_LOOKBACK_HOURS: u64 = 30 * 24;
const OMR_ALLOW_EXPERIMENTAL_ENV: &str = "ELEKTRINED_OMR_ALLOW_EXPERIMENTAL_PARAMS";

fn parse_omr_experimental_opt_in(raw: Option<&str>) -> bool {
    raw.map(|v| {
        let norm = v.trim();
        norm.eq_ignore_ascii_case("true") || norm == "1"
    })
    .unwrap_or(false)
}

pub(crate) fn omr_experimental_params_allowed() -> bool {
    parse_omr_experimental_opt_in(std::env::var(OMR_ALLOW_EXPERIMENTAL_ENV).ok().as_deref())
}

fn current_omr_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() / 3600)
        .unwrap_or(0)
}

fn parse_scan_digest_json(val: &serde_json::Value) -> Result<OmrScanDigest, String> {
    let pool_size = val
        .get("pool_size")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let num_buckets = val
        .get("num_buckets")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as usize;
    let seed_b64 = val
        .get("scan_seed_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing scan_seed_b64".to_string())?;
    let seed_vec = BASE64_STANDARD
        .decode(seed_b64.trim())
        .map_err(|_| "invalid scan_seed_b64".to_string())?;
    if seed_vec.len() != 32 {
        return Err("invalid scan_seed length".to_string());
    }
    let mut scan_seed = [0u8; 32];
    scan_seed.copy_from_slice(&seed_vec);

    let pert_b64 = val
        .get("pertinence_ct_b64")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing pertinence_ct_b64".to_string())?;
    let pert_bytes = BASE64_STANDARD
        .decode(pert_b64.trim())
        .map_err(|_| "invalid pertinence_ct_b64".to_string())?;
    let pertinence_ct =
        BfvCiphertext::from_bytes(&pert_bytes).map_err(|_| "malformed pertinence_ct".to_string())?;

    let mut bucket_cts = Vec::new();
    if let Some(arr) = val.get("bucket_cts_b64").and_then(|v| v.as_array()) {
        for item in arr {
            let s = item
                .as_str()
                .ok_or_else(|| "invalid bucket_ct entry".to_string())?;
            let bytes = BASE64_STANDARD
                .decode(s.trim())
                .map_err(|_| "invalid bucket_ct_b64".to_string())?;
            let ct =
                BfvCiphertext::from_bytes(&bytes).map_err(|_| "malformed bucket_ct".to_string())?;
            bucket_cts.push(ct);
        }
    }

    Ok(OmrScanDigest {
        pool_size,
        num_buckets,
        scan_seed,
        pertinence_ct,
        bucket_cts,
    })
}

/// Scans the shared Monarch Ghost Pool (Single-Server RLWE OMR) whenever the
/// user has opted their Private/Monarch mailbox into Ghost Pool delivery AND
/// `ELEKTRINED_OMR_ALLOW_EXPERIMENTAL_PARAMS=true` (or `1`) is explicitly set.
///
/// Experimental `N=256` `elektrine-omr-rlwe-v1` parameters are gated fail-closed
/// by default so `elektrined` never generates, uploads, or scans with weak RLWE
/// detection/clue keys until production parameters (`N>=4096`/`N>=8192`) ship.
pub(super) async fn maybe_scan_omr_ghost_pool(
    api_client: &ElektrineApiClient,
    vault: &SharedVault,
    state: &SharedDaemonState,
    subkeys: Option<&crate::vault::FeatureSubkeys>,
    user_id: Option<u64>,
    force: bool,
) -> usize {
    maybe_scan_omr_ghost_pool_with_policy(
        api_client,
        vault,
        state,
        subkeys,
        user_id,
        force,
        omr_experimental_params_allowed(),
    )
    .await
}

async fn maybe_scan_omr_ghost_pool_with_policy(
    api_client: &ElektrineApiClient,
    vault: &SharedVault,
    state: &SharedDaemonState,
    subkeys: Option<&crate::vault::FeatureSubkeys>,
    user_id: Option<u64>,
    force: bool,
    allow_experimental: bool,
) -> usize {
    let Some(sk) = subkeys else {
        return 0;
    };

    let (enabled, already_registered, recently_scanned, saved_epoch, saved_handle, vault_path) = {
        let st = state.read().await;
        let recent = st
            .last_omr_scan_at
            .is_some_and(|t| t.elapsed() < OMR_SCAN_MIN_INTERVAL);
        (
            st.omr_ghost_pool_enabled,
            st.omr_key_registered,
            recent,
            st.last_omr_scanned_epoch,
            st.omr_key_handle.clone(),
            st.vault_path.clone(),
        )
    };
    if !enabled || (!force && recently_scanned) {
        return 0;
    }

    if !allow_experimental {
        static WARNED: std::sync::Once = std::sync::Once::new();
        WARNED.call_once(|| {
            eprintln!(
                "elektrined security notice: refusing experimental N=256 OMR v1 key generation/registration/scan (set {OMR_ALLOW_EXPERIMENTAL_ENV}=true to opt in for testing)"
            );
        });
        return 0;
    }

    let (mut seed, _legacy_handle) = derive_omr_seed_and_handle(&sk.email_key);
    let keygen_res = omr_keygen_from_seed(&seed);
    elektrine_core::zeroize_with_fence(&mut seed);
    let Ok((omr_sk, clue_pk, det_key)) = keygen_res else {
        return 0;
    };
    let det_bytes = det_key.to_bytes();
    let key_handle = derive_omr_key_handle(&det_bytes);

    if !already_registered {
        let clue_b64 = BASE64_STANDARD.encode(clue_pk.to_bytes());
        let det_b64 = BASE64_STANDARD.encode(&det_bytes);
        if api_client
            .register_omr_key(&clue_b64, &det_b64, Some(&key_handle))
            .await
            .is_ok()
        {
            state.write().await.omr_key_registered = true;
        }
    }

    let now_epoch = current_omr_epoch();
    let effective_saved = if saved_handle.as_deref() == Some(key_handle.as_str()) {
        saved_epoch
    } else {
        None
    };
    let since_epoch = effective_saved
        .map(|e| e.saturating_sub(1))
        .unwrap_or_else(|| now_epoch.saturating_sub(OMR_DEFAULT_LOOKBACK_HOURS));

    let (server_current_epoch, epochs) = match api_client
        .fetch_omr_ghost_pool_epochs(Some(since_epoch))
        .await
    {
        Ok((cur, list)) => (if cur > 0 { cur } else { now_epoch }, list),
        Err(_) => (now_epoch, vec![now_epoch.saturating_sub(1), now_epoch]),
    };
    let mut imported = 0usize;
    let mut had_decrypt_or_key_failure = false;
    let hybrid_x25519_keys = vault.read().await.hybrid_x25519_secret_keys();

    for epoch in epochs {
        let Ok(scan_json) = api_client.scan_omr_ghost_pool(&key_handle, epoch, 16).await else {
            had_decrypt_or_key_failure = true;
            continue;
        };
        let Ok(digest) = parse_scan_digest_json(&scan_json) else {
            had_decrypt_or_key_failure = true;
            continue;
        };
        if digest.pool_size == 0 {
            continue;
        }
        let Ok(pointers) = omr_client_decode(&omr_sk, &digest) else {
            had_decrypt_or_key_failure = true;
            continue;
        };

        for (_pool_idx, ptr_arr) in pointers {
            let cas_id = if let Ok(ptr) = OmrCasPointerV2::from_payload_256(&ptr_arr) {
                ptr.cas_id
            } else if let Ok(ptr) = OmrCasPointer::from_payload_256(&ptr_arr) {
                ptr.cas_id
            } else {
                continue;
            };
            let cas_id_hex: String = cas_id.iter().map(|b| format!("{b:02x}")).collect();
            let local_id = format!("ghost-{}", &cas_id_hex[..24]);

            let already_present = vault.read().await.has_mail_id_anywhere(&local_id);
            if already_present {
                continue;
            }

            let Ok(cas_ct) = api_client.fetch_omr_cas_blob(&cas_id_hex).await else {
                had_decrypt_or_key_failure = true;
                continue;
            };
            let inner_bytes_opt = if ptr_arr[8] == OMR_CAS_POINTER_VERSION_V2 {
                if hybrid_x25519_keys.is_empty() {
                    None
                } else {
                    hybrid_x25519_keys.iter().find_map(|x_sk| {
                        open_ghost_inbound_cas_envelope_v2(&ptr_arr, &cas_ct, Some(&**x_sk)).ok()
                    })
                }
            } else {
                open_ghost_inbound_cas_envelope_v2(&ptr_arr, &cas_ct, None).ok()
            };
            let Some(inner_bytes) = inner_bytes_opt else {
                had_decrypt_or_key_failure = true;
                continue;
            };
            let Ok(inner_json) = serde_json::from_slice::<serde_json::Value>(&inner_bytes) else {
                continue;
            };

            let envelope_val = inner_json
                .get("client_encrypted_payload")
                .or_else(|| inner_json.get("client_envelope"))
                .or_else(|| inner_json.get("envelope"))
                .unwrap_or(&inner_json);

            let preferred_kind = envelope_val
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("message");

            let plain_opt = match try_decrypt_remote_mail_envelope(
                vault,
                Some(sk),
                user_id,
                &local_id,
                envelope_val,
                preferred_kind,
            )
            .await
            {
                Some(bytes) => Some(bytes),
                None if preferred_kind != "body" => {
                    try_decrypt_remote_mail_envelope(
                        vault,
                        Some(sk),
                        user_id,
                        &local_id,
                        envelope_val,
                        "body",
                    )
                    .await
                }
                None => None,
            };

            // C-4: Never import unencrypted plaintext JSON from Ghost Pool CAS blobs.
            let Some(plain_bytes) = plain_opt else {
                had_decrypt_or_key_failure = true;
                continue;
            };
            let Ok(decrypted_json) = serde_json::from_slice::<serde_json::Value>(&plain_bytes)
            else {
                continue;
            };

            let parsed_raw = extract_raw_source_from_ghost_json(&decrypted_json);
            let mut from_addr = decrypted_json
                .get("from")
                .or_else(|| decrypted_json.get("sender"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "Encrypted sender")
                .map(str::to_string)
                .or_else(|| parsed_raw.as_ref().and_then(|r| r.from.clone()))
                .unwrap_or_else(|| "Ghost Pool Sender".to_string());
            if from_addr.is_empty() {
                from_addr = "Ghost Pool Sender".to_string();
            }
            let to_addr = decrypted_json
                .get("to")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "Encrypted recipients")
                .map(str::to_string)
                .or_else(|| parsed_raw.as_ref().and_then(|r| r.to.clone()))
                .unwrap_or_default();
            let subject = decrypted_json
                .get("subject")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && *s != "Encrypted message")
                .map(str::to_string)
                .or_else(|| parsed_raw.as_ref().and_then(|r| r.subject.clone()))
                .unwrap_or_else(|| "(Ghost Pool Message)".to_string());
            let date = decrypted_json
                .get("date")
                .or_else(|| decrypted_json.get("sent_at"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| parsed_raw.as_ref().and_then(|r| r.date.clone()))
                .or_else(|| {
                    inner_json
                        .get("date")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                })
                .unwrap_or_else(utc_http_date);

            let raw_text_body = decrypted_json
                .get("text_body")
                .or_else(|| decrypted_json.get("body"))
                .or_else(|| decrypted_json.get("text"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| parsed_raw.as_ref().and_then(|r| r.text_body.clone()))
                .unwrap_or_default();
            let raw_html_body = decrypted_json
                .get("html_body")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| parsed_raw.as_ref().and_then(|r| r.html_body.clone()));

            let (body_plaintext, body_html) =
                crate::vault::normalize_mail_bodies(raw_text_body, raw_html_body);

            let mut attachments = decode_ghost_attachments(
                vault,
                sk,
                user_id,
                &local_id,
                &inner_json,
                &decrypted_json,
            )
            .await;
            if let Some(ref parsed) = parsed_raw {
                for raw_att in &parsed.attachments {
                    let dup = attachments.iter().any(|existing| {
                        existing.filename == raw_att.filename
                            && existing.data.len() == raw_att.data.len()
                    });
                    if !dup {
                        attachments.push(raw_att.clone());
                    }
                }
            }

            let extra_headers = ExtraMailHeaders {
                cc: decrypted_json
                    .get("cc")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && *s != "Encrypted recipients")
                    .map(str::to_string)
                    .or_else(|| parsed_raw.as_ref().and_then(|r| r.cc.clone())),
                bcc: None,
                message_id: decrypted_json
                    .get("message_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| parsed_raw.as_ref().and_then(|r| r.message_id.clone())),
                in_reply_to: decrypted_json
                    .get("in_reply_to")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| parsed_raw.as_ref().and_then(|r| r.in_reply_to.clone())),
                references: decrypted_json
                    .get("references")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .or_else(|| parsed_raw.as_ref().and_then(|r| r.references.clone())),
                raw_rfc822: parsed_raw.map(|r| r.raw_bytes),
            };

            let mut v = vault.write().await;
            if v.store_mail_with_id_html_and_headers(
                "INBOX",
                local_id,
                from_addr,
                to_addr,
                subject,
                date,
                body_plaintext,
                body_html,
                attachments,
                HashSet::new(),
                extra_headers,
            )
            .is_ok()
            {
                imported += 1;
            }
        }
    }

    if !had_decrypt_or_key_failure {
        let next_epoch = effective_saved
            .unwrap_or(0)
            .max(server_current_epoch)
            .max(now_epoch);
        {
            let mut st = state.write().await;
            st.last_omr_scan_at = Some(Instant::now());
            st.last_omr_scanned_epoch = Some(next_epoch);
            st.omr_key_handle = Some(key_handle.clone());
        }
        let _ = crate::keychain::save_daemon_omr_state(
            &vault_path,
            &crate::keychain::PersistedOmrState {
                key_handle: Some(key_handle),
                last_scanned_epoch: Some(next_epoch),
            },
        );
    } else {
        let mut st = state.write().await;
        st.last_omr_scan_at = Some(Instant::now());
        st.omr_key_handle = Some(key_handle);
    }
    imported
}

struct ParsedGhostRawSource {
    from: Option<String>,
    to: Option<String>,
    cc: Option<String>,
    subject: Option<String>,
    date: Option<String>,
    message_id: Option<String>,
    in_reply_to: Option<String>,
    references: Option<String>,
    text_body: Option<String>,
    html_body: Option<String>,
    attachments: Vec<Attachment>,
    raw_bytes: Vec<u8>,
}

fn extract_raw_source_from_ghost_json(
    decrypted_json: &serde_json::Value,
) -> Option<ParsedGhostRawSource> {
    let raw_bytes = if let Some(b64) = decrypted_json
        .get("raw_source_base64")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        BASE64_STANDARD.decode(compact.as_bytes()).ok()?
    } else if let Some(raw_str) = decrypted_json
        .get("raw_source")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        raw_str.as_bytes().to_vec()
    } else {
        return None;
    };

    let raw_str = String::from_utf8_lossy(&raw_bytes).into_owned();
    let header_block = if let Some(idx) = raw_str.find("\r\n\r\n") {
        &raw_str[..idx]
    } else if let Some(idx) = raw_str.find("\n\n") {
        &raw_str[..idx]
    } else {
        &raw_str[..]
    };

    let mut unfolded: Vec<String> = Vec::new();
    for line in header_block.lines() {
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

    let mut from = None;
    let mut to = None;
    let mut cc = None;
    let mut subject = None;
    let mut date = None;
    let mut message_id = None;
    let mut in_reply_to = None;
    let mut references = None;

    for h in unfolded {
        if let Some((name, val)) = h.split_once(':') {
            let val = val.trim();
            if val.is_empty() {
                continue;
            }
            match name.trim().to_ascii_lowercase().as_str() {
                "from" => from = Some(crate::vault::decode_rfc2047_header(val)),
                "to" => to = Some(crate::vault::decode_rfc2047_header(val)),
                "cc" => cc = Some(crate::vault::decode_rfc2047_header(val)),
                "subject" => subject = Some(crate::vault::decode_rfc2047_header(val)),
                "date" => date = Some(val.to_string()),
                "message-id" => message_id = Some(val.to_string()),
                "in-reply-to" => in_reply_to = Some(val.to_string()),
                "references" => references = Some(val.to_string()),
                _ => {}
            }
        }
    }

    let (mime_subj, text_body, html_body, attachments) =
        crate::vault::parse_rfc822_mime_parts(&raw_str);
    if subject.is_none() {
        subject = mime_subj;
    }

    Some(ParsedGhostRawSource {
        from,
        to,
        cc,
        subject,
        date,
        message_id,
        in_reply_to,
        references,
        text_body,
        html_body,
        attachments,
        raw_bytes,
    })
}

async fn decode_ghost_attachments(
    vault: &SharedVault,
    sk: &crate::vault::FeatureSubkeys,
    user_id: Option<u64>,
    local_id: &str,
    inner_json: &serde_json::Value,
    decrypted_json: &serde_json::Value,
) -> Vec<Attachment> {
    let mut attachments = Vec::new();

    // 1. Top-level E2EE sealed attachments carried alongside internal Ghost Pool deposits.
    if let Some(raw_atts) = inner_json.get("attachments") {
        let entries = collect_attachment_entries(raw_atts);
        for att_val in entries {
            if let Some(enc_att_payload) = att_val
                .get("private_encrypted_payload")
                .filter(|v| !v.is_null())
                && let Some(dec_att_bytes) = try_decrypt_remote_mail_envelope(
                    vault,
                    Some(sk),
                    user_id,
                    local_id,
                    enc_att_payload,
                    "attachment",
                )
                .await
                && let Ok(dec_att) =
                    serde_json::from_slice::<DecryptedMailAttachment>(&dec_att_bytes)
                && let Some(data_b64) = dec_att.data
            {
                let compact: String = data_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                if let Ok(bytes) = BASE64_STANDARD.decode(compact.as_bytes()) {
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
            }
        }
    }

    // 2. Inline decrypted attachments embedded inside the unsealed message JSON.
    for key in ["attachments", "sender_attachments"] {
        if let Some(raw_atts) = decrypted_json.get(key) {
            for att_val in collect_attachment_entries(raw_atts) {
                if let Some(data_b64) = att_val.get("data").and_then(|v| v.as_str()) {
                    let compact: String =
                        data_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                    if let Ok(bytes) = BASE64_STANDARD.decode(compact.as_bytes()) {
                        let filename = att_val
                            .get("filename")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("attachment.bin")
                            .to_string();
                        let content_type = att_val
                            .get("content_type")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .unwrap_or("application/octet-stream")
                            .to_string();
                        let dup = attachments
                            .iter()
                            .any(|a| a.filename == filename && a.data.len() == bytes.len());
                        if !dup {
                            attachments.push(Attachment {
                                filename,
                                content_type,
                                data: bytes,
                            });
                        }
                    }
                }
            }
        }
    }

    attachments
}

fn collect_attachment_entries(raw_atts: &serde_json::Value) -> Vec<&serde_json::Value> {
    match raw_atts {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(map) => {
            let mut keyed: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            keyed.sort_by(|(a, _), (b, _)| match (a.parse::<usize>(), b.parse::<usize>()) {
                (Ok(ia), Ok(ib)) => ia.cmp(&ib),
                (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                (Err(_), Err(_)) => a.cmp(b),
            });
            keyed.into_iter().map(|(_, v)| v).collect()
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_raw_source_from_ghost_json_parses_headers_html_and_attachments() {
        let raw_eml = concat!(
            "From: =?UTF-8?B?QWxpY2U=?= <alice@example.org>\r\n",
            "To: bob@elektrine.com\r\n",
            "Subject: =?UTF-8?Q?Split_MX_HTML?=\r\n",
            "Date: Wed, 30 Dec 2026 12:00:00 +0000\r\n",
            "Content-Type: multipart/mixed; boundary=\"MIX42\"\r\n",
            "\r\n",
            "--MIX42\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<p>Hello <b>Ghost Pool</b></p>\r\n",
            "--MIX42\r\n",
            "Content-Type: text/plain; name=\"doc.txt\"\r\n",
            "Content-Disposition: attachment; filename=\"doc.txt\"\r\n",
            "Content-Transfer-Encoding: base64\r\n",
            "\r\n",
            "aGVsbG8tYXR0YWNobWVudA==\r\n",
            "--MIX42--\r\n"
        );
        let val = serde_json::json!({
            "raw_source_base64": BASE64_STANDARD.encode(raw_eml.as_bytes())
        });
        let parsed = extract_raw_source_from_ghost_json(&val).expect("parsed raw source");
        assert_eq!(parsed.from.as_deref(), Some("Alice <alice@example.org>"));
        assert_eq!(parsed.to.as_deref(), Some("bob@elektrine.com"));
        assert_eq!(parsed.subject.as_deref(), Some("Split MX HTML"));
        assert!(parsed.html_body.as_deref().unwrap_or("").contains("Ghost Pool"));
        assert_eq!(parsed.attachments.len(), 1);
        assert_eq!(parsed.attachments[0].filename, "doc.txt");
        assert_eq!(parsed.attachments[0].data, b"hello-attachment");
    }

    #[test]
    fn crit03_experimental_omr_gate_defaults_closed_and_accepts_only_explicit_opt_in() {
        assert!(!parse_omr_experimental_opt_in(None));
        assert!(!parse_omr_experimental_opt_in(Some("")));
        assert!(!parse_omr_experimental_opt_in(Some("0")));
        assert!(!parse_omr_experimental_opt_in(Some("false")));
        assert!(!parse_omr_experimental_opt_in(Some("FALSE")));
        assert!(!parse_omr_experimental_opt_in(Some("yes")));
        assert!(!parse_omr_experimental_opt_in(Some("2")));
        assert!(parse_omr_experimental_opt_in(Some("true")));
        assert!(parse_omr_experimental_opt_in(Some("TRUE")));
        assert!(parse_omr_experimental_opt_in(Some(" true ")));
        assert!(parse_omr_experimental_opt_in(Some("1")));
        assert!(parse_omr_experimental_opt_in(Some(" 1 ")));
    }

    #[tokio::test]
    async fn crit03_omr_sync_refuses_keygen_registration_and_scan_when_not_opted_in() {
        use axum::{Json, Router, routing::{get, post}};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;

        let register_hits = Arc::new(AtomicUsize::new(0));
        let epoch_hits = Arc::new(AtomicUsize::new(0));
        let scan_hits = Arc::new(AtomicUsize::new(0));

        let reg_c = register_hits.clone();
        let ep_c = epoch_hits.clone();
        let sc_c = scan_hits.clone();

        let app = Router::new()
            .route(
                "/api/omr/register",
                post(move || {
                    let c = reg_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({ "ok": true }))
                    }
                }),
            )
            .route(
                "/api/emails/omr-key",
                post({
                    let reg_c2 = register_hits.clone();
                    move || {
                        let c = reg_c2.clone();
                        async move {
                            c.fetch_add(1, Ordering::SeqCst);
                            Json(serde_json::json!({ "ok": true }))
                        }
                    }
                }),
            )
            .route(
                "/api/omr/epochs",
                get(move || {
                    let c = ep_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({ "current_epoch": 1, "epochs": [] }))
                    }
                }),
            )
            .route(
                "/api/omr/scan",
                post(move || {
                    let c = sc_c.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({ "pool_size": 0 }))
                    }
                }),
            )
            .fallback({
                let any_reg = register_hits.clone();
                move || {
                    let c = any_reg.clone();
                    async move {
                        c.fetch_add(1, Ordering::SeqCst);
                        Json(serde_json::json!({ "ok": true }))
                    }
                }
            });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let api_client = ElektrineApiClient::new(&base_url);
        let mut v = crate::vault::VaultStore::new_locked();
        v.unlock_with_mdk([0x33u8; 32], CustodyMode::SovereignZeroKnowledge)
            .unwrap();
        let subkeys = v.subkeys().unwrap().clone();
        let vault: SharedVault = Arc::new(RwLock::new(v));

        let mut cfg = Config::default();
        cfg.vault_path = std::env::temp_dir().join(format!(
            "elektrined-crit03-omr-{}",
            uuid::Uuid::new_v4()
        ));
        let state = DaemonSyncState::new_shared(&cfg);
        state.write().await.omr_ghost_pool_enabled = true;

        // Fail-closed default (allow_experimental = false): zero network calls, zero registration.
        let imported = maybe_scan_omr_ghost_pool_with_policy(
            &api_client,
            &vault,
            &state,
            Some(&subkeys),
            Some(42),
            true,
            false,
        )
        .await;
        assert_eq!(imported, 0);
        assert_eq!(register_hits.load(Ordering::SeqCst), 0);
        assert_eq!(epoch_hits.load(Ordering::SeqCst), 0);
        assert_eq!(scan_hits.load(Ordering::SeqCst), 0);
        assert!(!state.read().await.omr_key_registered);
        assert!(state.read().await.omr_key_handle.is_none());

        // Explicit opt-in (allow_experimental = true) permits the experimental flow.
        let _ = maybe_scan_omr_ghost_pool_with_policy(
            &api_client,
            &vault,
            &state,
            Some(&subkeys),
            Some(42),
            true,
            true,
        )
        .await;
        assert!(
            register_hits.load(Ordering::SeqCst) > 0 || epoch_hits.load(Ordering::SeqCst) > 0,
            "explicit opt-in should allow experimental OMR registration/scan"
        );

        let _ = std::fs::remove_dir_all(&cfg.vault_path);
        srv.abort();
    }
}
