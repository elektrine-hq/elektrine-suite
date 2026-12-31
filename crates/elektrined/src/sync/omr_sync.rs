use super::loop_sync::try_decrypt_remote_mail_envelope;
use super::*;
use elektrine_core::{
    BfvCiphertext, OmrCasPointer, OmrScanDigest, derive_omr_key_handle,
    derive_omr_seed_and_handle, omr_client_decode, omr_keygen_from_seed,
    open_ghost_inbound_cas_envelope,
};
use std::time::{SystemTime, UNIX_EPOCH};

const OMR_SCAN_MIN_INTERVAL: Duration = Duration::from_secs(60);
const OMR_DEFAULT_LOOKBACK_HOURS: u64 = 30 * 24;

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
/// user has opted their Private/Monarch mailbox into Ghost Pool delivery.
///
/// Uses the exact same deterministic keypair derived from `subkeys.email_key`
/// as Webmail (`omr_client.js`), decrypts recovered CTX-AES-256-GCM CAS blobs
/// and inner Hybrid PQ V4 envelopes, and stores new emails directly into local
/// IMAP `INBOX` (`ghost-<cas_id_prefix>`).
pub(super) async fn maybe_scan_omr_ghost_pool(
    api_client: &ElektrineApiClient,
    vault: &SharedVault,
    state: &SharedDaemonState,
    subkeys: Option<&crate::vault::FeatureSubkeys>,
    user_id: Option<u64>,
    force: bool,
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

    for epoch in epochs {
        let Ok(scan_json) = api_client.scan_omr_ghost_pool(&key_handle, epoch, 16).await else {
            continue;
        };
        let Ok(digest) = parse_scan_digest_json(&scan_json) else {
            continue;
        };
        if digest.pool_size == 0 {
            continue;
        }
        let Ok(pointers) = omr_client_decode(&omr_sk, &digest) else {
            continue;
        };

        for (_pool_idx, ptr_arr) in pointers {
            let Ok(ptr) = OmrCasPointer::from_payload_256(&ptr_arr) else {
                continue;
            };
            let cas_id_hex: String = ptr.cas_id.iter().map(|b| format!("{b:02x}")).collect();
            let local_id = format!("ghost-{}", &cas_id_hex[..24]);

            let already_present = vault.read().await.has_mail_id_anywhere(&local_id);
            if already_present {
                continue;
            }

            let Ok(cas_ct) = api_client.fetch_omr_cas_blob(&cas_id_hex).await else {
                continue;
            };
            let Ok(inner_bytes) = open_ghost_inbound_cas_envelope(&ptr_arr, &cas_ct) else {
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
                continue;
            };
            let Ok(decrypted_json) = serde_json::from_slice::<serde_json::Value>(&plain_bytes)
            else {
                continue;
            };

            let from_addr = decrypted_json
                .get("from")
                .or_else(|| decrypted_json.get("sender"))
                .and_then(|v| v.as_str())
                .unwrap_or("Ghost Pool Sender")
                .to_string();
            let to_addr = decrypted_json
                .get("to")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let subject = decrypted_json
                .get("subject")
                .and_then(|v| v.as_str())
                .unwrap_or("(Ghost Pool Message)")
                .to_string();
            let date = decrypted_json
                .get("date")
                .or_else(|| decrypted_json.get("sent_at"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
                .unwrap_or_else(utc_http_date);
            let body_plaintext = decrypted_json
                .get("text_body")
                .or_else(|| decrypted_json.get("body"))
                .or_else(|| decrypted_json.get("text"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let body_html = decrypted_json
                .get("html_body")
                .and_then(|v| v.as_str())
                .map(str::to_string);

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
                Vec::new(),
                HashSet::new(),
                ExtraMailHeaders::default(),
            )
            .is_ok()
            {
                imported += 1;
            }
        }
    }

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
    imported
}
