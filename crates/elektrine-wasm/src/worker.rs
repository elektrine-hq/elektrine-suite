use std::sync::Mutex;

use crate::EnclaveError;
use crate::crypto_bridge::{
    decode_base64, decode_hex_fixed, encode_base64, encode_hex, format_uuid, parse_bytes_32,
    parse_bytes_64, parse_bytes_512, parse_key_bytes_flexible, parse_optional_aad,
    parse_plaintext_or_base64, parse_rsa_public_key, parse_uuid, seal_body_hybrid, seal_cas_chunk,
    seal_chat_hybrid, seal_header_hybrid, unseal_body_hybrid_blob, unseal_cas_chunk,
    unseal_chat_hybrid_frame, unseal_header_hybrid_blob, verify_franking,
    verify_franking_commitment,
};
use crate::fts5::build_fts5_query;
use crate::session::EnclaveSession;
use elektrine_core::{
    AliasRevokedBitmap, BODY_BLOB_LEN, BlindVoucherResponse, BodyBlob, ChatFrame, FrankingStamp,
    HEADER_BLOB_LEN, HeaderBlob, HybridPublicKeyBundle, KeyEpoch, MLKEM768_EK_LEN, MasterVaultKey,
    PrivacyPassChallenge, VoucherPurpose, Zeroizing, blind_privacy_pass_voucher,
    blind_rsa_pss_sha256, decode_stateless_burner_alias, derive_argon2id_raw,
    encode_stateless_burner_alias, seal_mailbox_hybrid_v4, unblind_privacy_pass_voucher,
    unblind_rsa_pss_sha256, voprf_client_blind, voprf_client_blind_with_scalar,
    voprf_client_unblind_and_finalize, zeroize_with_fence,
};
use serde::{Deserialize, Serialize};

static GLOBAL_SESSION: Mutex<Option<EnclaveSession>> = Mutex::new(None);

#[cfg(not(target_arch = "wasm32"))]
pub fn current_time_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = Date, js_name = now)]
    fn js_date_now() -> f64;
}

#[cfg(target_arch = "wasm32")]
pub fn current_time_ms() -> i64 {
    js_date_now() as i64
}

pub fn with_session<R>(f: impl FnOnce(&mut EnclaveSession) -> R) -> R {
    let mut lock = GLOBAL_SESSION.lock().unwrap_or_else(|e| {
        let mut g = e.into_inner();
        if let Some(session) = g.as_mut() {
            session.lock();
        }
        g
    });
    if lock.is_none() {
        *lock = Some(EnclaveSession::new());
    }
    f(lock.as_mut().expect("GLOBAL_SESSION initialized"))
}

#[derive(Debug, Deserialize)]
pub struct EnclaveRpcEnvelope {
    pub id: String,
    pub cmd: String,
    #[serde(default)]
    pub payload: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct EnclaveRpcResponse {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

pub fn dispatch_enclave_rpc(request_json: &str) -> String {
    let envelope: EnclaveRpcEnvelope = match serde_json::from_str(request_json) {
        Ok(env) => env,
        Err(e) => {
            let res = EnclaveRpcResponse {
                id: "unknown".to_string(),
                ok: false,
                data: None,
                error: Some(format!("Invalid JSON request envelope: {e}")),
                code: Some("InvalidJson".to_string()),
            };
            return serde_json::to_string(&res).unwrap();
        }
    };

    let req_id = envelope.id.clone();
    let result = with_session(|session| dispatch_command(session, &envelope));

    let response = match result {
        Ok(data) => EnclaveRpcResponse {
            id: req_id,
            ok: true,
            data: Some(data),
            error: None,
            code: None,
        },
        Err(err) => EnclaveRpcResponse {
            id: req_id,
            ok: false,
            data: None,
            error: Some(err.to_string()),
            code: Some(err.error_code().to_string()),
        },
    };

    serde_json::to_string(&response).unwrap_or_else(|_| {
        r#"{"id":"unknown","ok":false,"error":"Failed to serialize response","code":"InternalError"}"#.to_string()
    })
}

fn dispatch_command(
    session: &mut EnclaveSession,
    envelope: &EnclaveRpcEnvelope,
) -> Result<serde_json::Value, EnclaveError> {
    let now = current_time_ms();
    session.check_auto_lock(now);
    let payload = &envelope.payload;

    match envelope.cmd.as_str() {
        "status" => {
            session.check_auto_lock(now);
            let status = session.status(now);
            serde_json::to_value(status)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "lock" => {
            session.lock();
            Ok(serde_json::json!({ "status": "locked" }))
        }
        "current_time_ms" | "time" => Ok(serde_json::json!({ "current_time_ms": now })),
        "unlock_raw" => {
            let mvk_raw = payload["mvk_b64"]
                .as_str()
                .or_else(|| payload["mvk"].as_str())
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing mvk_b64".to_string()))?;
            let mut raw_mvk = Zeroizing::new(parse_bytes_32(mvk_raw)?);
            let account_uuid = match payload.get("account_uuid").and_then(|v| v.as_str()) {
                Some(s) if !s.is_empty() => parse_uuid(s)?,
                _ => [0u8; 16],
            };
            let epoch = if let Some(val) = payload.get("epoch") {
                let e = val.as_u64().ok_or_else(|| {
                    EnclaveError::InvalidPayload("Epoch must be an integer".to_string())
                })?;
                if e == 0 || e > u8::MAX as u64 {
                    return Err(EnclaveError::Core(
                        elektrine_core::CoreError::InvalidKeyEpoch,
                    ));
                }
                e as u8
            } else {
                1
            };

            let status = session.unlock_raw(&account_uuid, &mut raw_mvk, epoch, now)?;
            session.touch(current_time_ms());
            Ok(serde_json::json!({
                "status": "unlocked",
                "custody": status.custody,
                "active_epoch": status.active_epoch
            }))
        }
        "get_public_bundle" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, &unlocked.account_uuid)?;
            let target_epoch = if let Some(val) = payload.get("epoch") {
                let e = val.as_u64().ok_or_else(|| {
                    EnclaveError::InvalidPayload("Epoch must be an integer".to_string())
                })?;
                if e > 255 || e == 0 {
                    return Err(EnclaveError::Core(
                        elektrine_core::CoreError::InvalidKeyEpoch,
                    ));
                }
                KeyEpoch::new(e as u8).map_err(EnclaveError::from)?
            } else {
                unlocked.active_epoch
            };

            let (pk_bundle, _sk_bundle) = unlocked
                .mvk
                .derive_epoch_kem_keypair(target_epoch)
                .map_err(EnclaveError::from)?;

            let pk_bytes = pk_bundle.to_bytes();
            let fp = encode_hex(&pk_bundle.fingerprint_blake3());

            Ok(serde_json::json!({
                "epoch": target_epoch.as_u8(),
                "public_bundle": encode_base64(&pk_bytes),
                "x25519_pk": encode_base64(&pk_bundle.x25519_pk),
                "mlkem768_ek": encode_base64(&pk_bundle.mlkem768_ek),
                "fingerprint_blake3": fp
            }))
        }
        "seal_header_hybrid" => {
            session.touch(now);
            let recipient_bundle = payload["recipient_bundle"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing recipient_bundle".to_string())
            })?;
            let plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;

            let blob_b64 = seal_header_hybrid(recipient_bundle, &plaintext, aad.as_deref())?;
            Ok(serde_json::json!({
                "blob": blob_b64,
                "len": 2048
            }))
        }
        "unseal_header_hybrid" => {
            session.touch(now);
            let blob_b64 = payload["blob"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing blob".to_string()))?;
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;
            let caller_keys = parse_optional_caller_hybrid_keys(payload)?;
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload);

            let blob_bytes = decode_base64(blob_b64)?;
            let blob = HeaderBlob::from_slice(&blob_bytes).map_err(EnclaveError::from)?;
            let epoch = blob.key_epoch().map_err(EnclaveError::from)?;

            let mut plain = session.with_hybrid_secret_key_scoped(
                &account_id,
                &mailbox_id,
                epoch,
                caller_keys
                    .as_ref()
                    .map(|(x, m)| (x.as_slice(), m.as_slice())),
                now,
                |sk| unseal_header_hybrid_blob(sk, &blob, aad.as_deref()),
            )?;
            let plaintext_val = match std::str::from_utf8(&plain) {
                Ok(s) => s.to_string(),
                Err(_) => encode_base64(&plain),
            };
            zeroize_with_fence(&mut *plain);

            Ok(serde_json::json!({ "plaintext": plaintext_val }))
        }
        "seal_body_hybrid" => {
            session.touch(now);
            let recipient_bundle = payload["recipient_bundle"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing recipient_bundle".to_string())
            })?;
            let plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;

            let blob_b64 = seal_body_hybrid(recipient_bundle, &plaintext, aad.as_deref())?;
            Ok(serde_json::json!({
                "blob": blob_b64,
                "len": 65536
            }))
        }
        "unseal_body_hybrid" => {
            session.touch(now);
            let blob_b64 = payload["blob"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing blob".to_string()))?;
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;
            let caller_keys = parse_optional_caller_hybrid_keys(payload)?;
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload);

            let blob_bytes = decode_base64(blob_b64)?;
            let blob = BodyBlob::from_slice(&blob_bytes).map_err(EnclaveError::from)?;
            let epoch = blob.key_epoch().map_err(EnclaveError::from)?;

            let mut plain = session.with_hybrid_secret_key_scoped(
                &account_id,
                &mailbox_id,
                epoch,
                caller_keys
                    .as_ref()
                    .map(|(x, m)| (x.as_slice(), m.as_slice())),
                now,
                |sk| unseal_body_hybrid_blob(sk, &blob, aad.as_deref()),
            )?;
            let plaintext_val = match std::str::from_utf8(&plain) {
                Ok(s) => s.to_string(),
                Err(_) => encode_base64(&plain),
            };
            zeroize_with_fence(&mut *plain);

            Ok(serde_json::json!({ "plaintext": plaintext_val }))
        }
        "seal_chat_hybrid" => {
            session.touch(now);
            let recipient_bundle = payload["recipient_bundle"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing recipient_bundle".to_string())
            })?;
            let plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;

            let frame_b64 = seal_chat_hybrid(recipient_bundle, &plaintext, aad.as_deref())?;
            Ok(serde_json::json!({
                "frame": frame_b64,
                "len": 4096
            }))
        }
        "unseal_chat_hybrid" => {
            session.touch(now);
            let frame_b64 = payload["frame"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing frame".to_string()))?;
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;
            let caller_keys = parse_optional_caller_hybrid_keys(payload)?;
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload);

            let frame_bytes = decode_base64(frame_b64)?;
            let frame = ChatFrame::from_slice(&frame_bytes).map_err(EnclaveError::from)?;
            let epoch = frame.key_epoch().map_err(EnclaveError::from)?;

            let mut plain = session.with_hybrid_secret_key_scoped(
                &account_id,
                &mailbox_id,
                epoch,
                caller_keys
                    .as_ref()
                    .map(|(x, m)| (x.as_slice(), m.as_slice())),
                now,
                |sk| unseal_chat_hybrid_frame(sk, &frame, aad.as_deref()),
            )?;
            let plaintext_val = match std::str::from_utf8(&plain) {
                Ok(s) => s.to_string(),
                Err(_) => encode_base64(&plain),
            };
            zeroize_with_fence(&mut *plain);

            Ok(serde_json::json!({ "plaintext": plaintext_val }))
        }
        "import_mailbox_hybrid_key" => {
            let epoch_raw = payload.get("epoch").and_then(|v| v.as_u64()).unwrap_or(1);
            if epoch_raw == 0 || epoch_raw > 255 {
                return Err(EnclaveError::Core(
                    elektrine_core::CoreError::InvalidKeyEpoch,
                ));
            }
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload);
            let (x25519_sk, mlkem_sk) =
                parse_optional_caller_hybrid_keys(payload)?.ok_or_else(|| {
                    EnclaveError::InvalidPayload(
                        "Missing x25519_sk/x25519_priv and mlkem768_sk/mlkem_dk".to_string(),
                    )
                })?;
            session.import_mailbox_hybrid_key_scoped(
                &account_id,
                &mailbox_id,
                epoch_raw as u8,
                &x25519_sk,
                &mlkem_sk,
                now,
            )?;
            Ok(serde_json::json!({ "imported": true, "epoch": epoch_raw }))
        }
        "unseal_mailbox_hybrid" => {
            let blob_b64 = payload["blob"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing blob".to_string()))?;
            let kind = payload
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("message");
            let blob_bytes = decode_base64(blob_b64)?;
            let caller_keys = parse_optional_caller_hybrid_keys(payload)?;
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload);

            let mut plain = if let Some((x25519_sk, mlkem_sk)) = caller_keys {
                session.unseal_mailbox_hybrid_with_keys(
                    &blob_bytes,
                    kind,
                    &x25519_sk,
                    &mlkem_sk,
                    now,
                )?
            } else {
                session.unseal_mailbox_hybrid_scoped(
                    &account_id,
                    &mailbox_id,
                    &blob_bytes,
                    kind,
                    now,
                )?
            };
            let plaintext_val = match std::str::from_utf8(&plain) {
                Ok(s) => s.to_string(),
                Err(_) => encode_base64(&plain),
            };
            zeroize_with_fence(&mut *plain);
            Ok(serde_json::json!({ "plaintext": plaintext_val }))
        }
        "seal_cas_chunk" => {
            session.touch(now);
            let epoch_raw = payload["epoch"]
                .as_u64()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing epoch".to_string()))?;
            if epoch_raw > 255 || epoch_raw == 0 {
                return Err(EnclaveError::Core(
                    elektrine_core::CoreError::InvalidKeyEpoch,
                ));
            }
            let epoch = epoch_raw as u8;
            let seed_raw = payload["cas_master_seed"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing cas_master_seed".to_string())
            })?;
            let seed = Zeroizing::new(parse_bytes_32(seed_raw)?);
            let account_uuid = parse_uuid(payload["account_uuid"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing account_uuid".to_string())
            })?)?;
            let chunk_id =
                parse_uuid(payload["chunk_id"].as_str().ok_or_else(|| {
                    EnclaveError::InvalidPayload("Missing chunk_id".to_string())
                })?)?;
            let chunk_index_raw = payload["chunk_index"]
                .as_u64()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing chunk_index".to_string()))?;
            let chunk_index = u32::try_from(chunk_index_raw).map_err(|_| {
                EnclaveError::InvalidPayload("chunk_index out of u32 range".to_string())
            })?;
            let plaintext_b64 = payload["plaintext"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing plaintext".to_string()))?;
            let mut plaintext = Zeroizing::new(decode_base64(plaintext_b64)?);

            let (chunk_b64, blake3_hex) = seal_cas_chunk(
                epoch,
                &seed,
                &account_uuid,
                &chunk_id,
                chunk_index,
                &plaintext,
            )?;
            zeroize_with_fence(&mut *plaintext);

            Ok(serde_json::json!({
                "chunk": chunk_b64,
                "len": 1048576,
                "ciphertext_blake3": blake3_hex
            }))
        }
        "unseal_cas_chunk" => {
            session.touch(now);
            let seed_raw = payload["cas_master_seed"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing cas_master_seed".to_string())
            })?;
            let seed = Zeroizing::new(parse_bytes_32(seed_raw)?);
            let account_uuid = parse_uuid(payload["account_uuid"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing account_uuid".to_string())
            })?)?;
            let chunk_id =
                parse_uuid(payload["chunk_id"].as_str().ok_or_else(|| {
                    EnclaveError::InvalidPayload("Missing chunk_id".to_string())
                })?)?;
            let chunk_index_raw = payload["chunk_index"]
                .as_u64()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing chunk_index".to_string()))?;
            let chunk_index = u32::try_from(chunk_index_raw).map_err(|_| {
                EnclaveError::InvalidPayload("chunk_index out of u32 range".to_string())
            })?;
            let chunk_b64 = payload["chunk"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing chunk".to_string()))?;

            let mut plain =
                unseal_cas_chunk(&seed, &account_uuid, &chunk_id, chunk_index, chunk_b64)?;
            let out_b64 = encode_base64(&plain);
            zeroize_with_fence(&mut *plain);
            Ok(serde_json::json!({
                "plaintext": out_b64
            }))
        }
        "build_fts5_query" => {
            session.touch(now);
            let query = payload["query"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing query".to_string()))?;
            let scope = payload["scope"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing scope".to_string()))?;
            let limit = match payload.get("limit") {
                Some(v) if !v.is_null() => {
                    let raw = v.as_u64().ok_or_else(|| {
                        EnclaveError::InvalidPayload(
                            "limit must be an unsigned integer".to_string(),
                        )
                    })?;
                    Some(u32::try_from(raw).map_err(|_| {
                        EnclaveError::InvalidPayload("limit out of u32 range".to_string())
                    })?)
                }
                _ => None,
            };

            let res = build_fts5_query(query, scope, limit)?;
            serde_json::to_value(res)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "blind_voucher" => {
            session.touch(now);
            let pk_b64 = payload["issuer_pk_der"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing issuer_pk_der".to_string()))?;
            let issuer_pk = parse_rsa_public_key(pk_b64)?;
            let epoch_id_raw = payload["epoch_id"]
                .as_u64()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing epoch_id".to_string()))?;
            let epoch_id = u32::try_from(epoch_id_raw).map_err(|_| {
                EnclaveError::InvalidPayload("epoch_id out of u32 range".to_string())
            })?;
            let purpose_str = payload["purpose"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing purpose".to_string()))?;

            let purpose = match purpose_str {
                "maid_vpn_exit" => VoucherPurpose::MaidVpnExit,
                "outbound_smtp_quota" => VoucherPurpose::OutboundSmtpQuota,
                other => {
                    return Err(EnclaveError::InvalidPayload(format!(
                        "Invalid voucher purpose: '{other}'"
                    )));
                }
            };

            let challenge =
                PrivacyPassChallenge::generate(epoch_id, purpose).map_err(EnclaveError::from)?;
            let (blind_req, state) =
                blind_privacy_pass_voucher(&issuer_pk, &challenge).map_err(EnclaveError::from)?;

            let blinding_state_id = uuid::Uuid::new_v4().to_string();
            session.store_blinding_state(blinding_state_id.clone(), state, challenge.clone(), now);

            Ok(serde_json::json!({
                "blinded_msg": encode_base64(&blind_req.blinded_msg),
                "challenge": challenge,
                "blinding_state_id": blinding_state_id
            }))
        }
        "unblind_voucher" => {
            session.touch(now);
            let pk_b64 = payload["issuer_pk_der"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing issuer_pk_der".to_string()))?;
            let issuer_pk = parse_rsa_public_key(pk_b64)?;
            let blind_sig_b64 = payload["blind_sig"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing blind_sig".to_string()))?;
            let blind_sig = decode_base64(blind_sig_b64)?;
            let blinding_state_id = payload["blinding_state_id"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing blinding_state_id".to_string())
            })?;

            let (state, challenge) =
                session
                    .take_blinding_state(blinding_state_id)
                    .ok_or_else(|| {
                        EnclaveError::BlindingStateNotFound(blinding_state_id.to_string())
                    })?;

            let blind_resp = BlindVoucherResponse { blind_sig };
            let voucher = unblind_privacy_pass_voucher(&issuer_pk, &challenge, state, &blind_resp)
                .map_err(EnclaveError::from)?;

            let nullifier = encode_hex(&voucher.replay_nullifier_sha256());

            Ok(serde_json::json!({
                "challenge": voucher.challenge,
                "msg_randomizer": encode_hex(&voucher.msg_randomizer),
                "signature": encode_base64(&voucher.signature),
                "replay_nullifier_sha256": nullifier
            }))
        }
        "verify_franking" => {
            session.touch(now);
            let reported = parse_plaintext_or_base64(&payload["reported_payload"])?;

            let stamp_obj = payload
                .get("stamp")
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing stamp".to_string()))?;
            let blake3_hex = stamp_obj["payload_blake3"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing stamp.payload_blake3".to_string())
            })?;
            let hmac_hex = stamp_obj["server_hmac_sha256"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing stamp.server_hmac_sha256".to_string())
            })?;

            let stamp = FrankingStamp {
                payload_blake3: decode_hex_fixed::<32>(blake3_hex)?,
                server_hmac_sha256: decode_hex_fixed::<32>(hmac_hex)?,
            };

            let actual_blake3_hex = encode_hex(blake3::hash(&reported).as_bytes());

            if let Some(server_key_hex) = payload
                .get("server_hmac_key")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                let mut server_key = Zeroizing::new(decode_hex_fixed::<32>(server_key_hex)?);
                let sender_origin = match payload
                    .get("sender_origin_hash")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                {
                    Some(origin_hex) => decode_hex_fixed::<32>(origin_hex)?,
                    None => [0u8; 32],
                };
                let valid = verify_franking(&server_key, &sender_origin, &reported, &stamp);
                zeroize_with_fence(&mut *server_key);
                Ok(serde_json::json!({
                    "valid": valid,
                    "hmac_verified": valid,
                    "payload_blake3": actual_blake3_hex
                }))
            } else {
                let valid = verify_franking_commitment(&reported, &stamp.payload_blake3);
                Ok(serde_json::json!({
                    "valid": valid,
                    "hmac_verified": serde_json::Value::Null,
                    "payload_blake3": actual_blake3_hex
                }))
            }
        }
        "derive_argon2id" => {
            session.touch(now);
            let secret_val = payload
                .get("password")
                .or_else(|| payload.get("secret"))
                .ok_or_else(|| {
                    EnclaveError::InvalidPayload("Missing password or secret".to_string())
                })?;
            let mut secret = Zeroizing::new(parse_plaintext_or_base64(secret_val)?);
            let salt_val = payload
                .get("salt")
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing salt".to_string()))?;
            let mut salt = Zeroizing::new(parse_key_bytes_flexible(salt_val)?);

            let m_cost_raw = payload
                .get("m")
                .or_else(|| payload.get("m_cost_kib"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing m (KiB)".to_string()))?;
            let m_cost = u32::try_from(m_cost_raw)
                .map_err(|_| EnclaveError::InvalidPayload("m_cost out of u32 range".to_string()))?;
            if !(19_456..=262_144).contains(&m_cost) {
                return Err(EnclaveError::InvalidPayload(
                    "m_cost must be between 19456 and 262144 KiB".to_string(),
                ));
            }
            let t_cost_raw = payload
                .get("t")
                .or_else(|| payload.get("t_cost"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing t".to_string()))?;
            let t_cost = u32::try_from(t_cost_raw)
                .map_err(|_| EnclaveError::InvalidPayload("t_cost out of u32 range".to_string()))?;
            if !(2..=10).contains(&t_cost) {
                return Err(EnclaveError::InvalidPayload(
                    "t_cost must be between 2 and 10".to_string(),
                ));
            }
            let p_cost_raw = payload
                .get("p")
                .or_else(|| payload.get("p_cost"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing p".to_string()))?;
            let p_cost = u32::try_from(p_cost_raw)
                .map_err(|_| EnclaveError::InvalidPayload("p_cost out of u32 range".to_string()))?;
            if !(1..=4).contains(&p_cost) {
                return Err(EnclaveError::InvalidPayload(
                    "p_cost must be between 1 and 4".to_string(),
                ));
            }

            let derived_res = derive_argon2id_raw(&secret, &salt, m_cost, t_cost, p_cost);
            zeroize_with_fence(&mut *secret);
            zeroize_with_fence(&mut *salt);
            let derived = derived_res.map_err(EnclaveError::from)?;
            Ok(serde_json::json!({
                "key": encode_base64(&*derived),
                "key_hex": encode_hex(&*derived)
            }))
        }
        "seal_mailbox_hybrid" => {
            session.touch(now);
            let kind = payload
                .get("kind")
                .and_then(|v| v.as_str())
                .unwrap_or("message");
            let default_floor = if kind == "preview" {
                HEADER_BLOB_LEN
            } else {
                BODY_BLOB_LEN
            };
            const MAX_HYBRID_SEAL_FLOOR: usize = 16 * 1024 * 1024;
            let floor = match payload.get("floor") {
                Some(v) if !v.is_null() => {
                    let raw = v.as_u64().ok_or_else(|| {
                        EnclaveError::InvalidPayload(
                            "floor must be an unsigned integer".to_string(),
                        )
                    })?;
                    let parsed = usize::try_from(raw).map_err(|_| {
                        EnclaveError::InvalidPayload("floor out of usize range".to_string())
                    })?;
                    if parsed > MAX_HYBRID_SEAL_FLOOR {
                        return Err(EnclaveError::InvalidPayload(format!(
                            "floor exceeds maximum allowed size ({MAX_HYBRID_SEAL_FLOOR} bytes)"
                        )));
                    }
                    parsed
                }
                _ => default_floor,
            };
            let plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);

            let (epoch, x25519_pk, mlkem768_ek) = if let Some(bundle_b64) =
                payload.get("recipient_bundle").and_then(|v| v.as_str())
            {
                let bundle_bytes = decode_base64(bundle_b64)?;
                let bundle =
                    HybridPublicKeyBundle::from_bytes(&bundle_bytes).map_err(EnclaveError::from)?;
                (bundle.key_epoch, bundle.x25519_pk, bundle.mlkem768_ek)
            } else {
                let epoch_raw = payload.get("epoch").and_then(|v| v.as_u64()).unwrap_or(1);
                if epoch_raw == 0 || epoch_raw > 255 {
                    return Err(EnclaveError::Core(
                        elektrine_core::CoreError::InvalidKeyEpoch,
                    ));
                }
                let epoch = KeyEpoch::new(epoch_raw as u8).map_err(EnclaveError::from)?;
                let x_val = payload
                    .get("x25519_pk")
                    .or_else(|| payload.get("x25519_pub"))
                    .ok_or_else(|| {
                        EnclaveError::InvalidPayload("Missing x25519_pk / x25519_pub".to_string())
                    })?;
                let m_val = payload
                    .get("mlkem768_ek")
                    .or_else(|| payload.get("mlkem_ek"))
                    .ok_or_else(|| {
                        EnclaveError::InvalidPayload("Missing mlkem768_ek / mlkem_ek".to_string())
                    })?;

                let x_bytes = parse_key_bytes_flexible(x_val)?;
                if x_bytes.len() != 32 {
                    return Err(EnclaveError::InvalidPayload(format!(
                        "Expected 32-byte X25519 public key, found {}",
                        x_bytes.len()
                    )));
                }
                let mut x_arr = [0u8; 32];
                x_arr.copy_from_slice(&x_bytes);

                let m_bytes = parse_key_bytes_flexible(m_val)?;
                if m_bytes.len() != MLKEM768_EK_LEN {
                    return Err(EnclaveError::InvalidPayload(format!(
                        "Expected {MLKEM768_EK_LEN}-byte ML-KEM-768 encapsulation key, found {}",
                        m_bytes.len()
                    )));
                }
                let mut m_arr = [0u8; MLKEM768_EK_LEN];
                m_arr.copy_from_slice(&m_bytes);
                (epoch, x_arr, m_arr)
            };

            let omit_ciphertext = payload
                .get("omit_ciphertext")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);

            let sealed =
                seal_mailbox_hybrid_v4(epoch, &x25519_pk, &mlkem768_ek, &plaintext, kind, floor)
                    .map_err(EnclaveError::from)?;

            let mut out = serde_json::Map::new();
            out.insert("epoch".to_string(), serde_json::json!(sealed.epoch));
            out.insert(
                "epk_x25519".to_string(),
                serde_json::json!(encode_base64(&sealed.epk_x25519)),
            );
            out.insert(
                "ct_mlkem768".to_string(),
                serde_json::json!(encode_base64(&sealed.ct_mlkem768)),
            );
            out.insert(
                "nonce".to_string(),
                serde_json::json!(encode_base64(&sealed.nonce)),
            );
            out.insert(
                "tag".to_string(),
                serde_json::json!(encode_base64(&sealed.tag)),
            );
            if !omit_ciphertext {
                out.insert(
                    "ciphertext".to_string(),
                    serde_json::json!(encode_base64(&sealed.ciphertext)),
                );
            }
            let blob_len = sealed.blob.len();
            out.insert(
                "blob".to_string(),
                serde_json::json!(encode_base64(&sealed.blob)),
            );
            out.insert("len".to_string(), serde_json::json!(blob_len));
            Ok(serde_json::Value::Object(out))
        }
        "blind_rsa_token" => {
            session.touch(now);
            let pk_b64 = payload["issuer_pk_der"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing issuer_pk_der".to_string()))?;
            let issuer_pk = parse_rsa_public_key(pk_b64)?;
            let token_val = payload
                .get("token")
                .or_else(|| payload.get("msg"))
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing token".to_string()))?;
            let mut token_bytes = Zeroizing::new(parse_key_bytes_flexible(token_val)?);

            let out = blind_rsa_pss_sha256(&issuer_pk, &token_bytes).map_err(EnclaveError::from)?;
            zeroize_with_fence(&mut *token_bytes);
            let blinding_state_id = uuid::Uuid::new_v4().to_string();
            session.store_rsa_token_blinding_state(
                blinding_state_id.clone(),
                Zeroizing::new(out.r_inv_be.clone()),
                out.em.clone(),
                now,
            );

            Ok(serde_json::json!({
                "blinded_token": encode_base64(&out.blinded_msg),
                "em": encode_base64(&out.em),
                "blinding_state_id": blinding_state_id
            }))
        }
        "unblind_rsa_token" => {
            session.touch(now);
            let pk_b64 = payload["issuer_pk_der"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing issuer_pk_der".to_string()))?;
            let issuer_pk = parse_rsa_public_key(pk_b64)?;
            let blind_sig_val = payload
                .get("blind_sig")
                .or_else(|| payload.get("blind_signature"))
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing blind_sig".to_string()))?;
            let blind_sig = parse_key_bytes_flexible(blind_sig_val)?;

            let (mut r_inv_be, mut em_expected) = if let Some(state_id) =
                payload.get("blinding_state_id").and_then(|v| v.as_str())
                && let Some(stored) = session.take_rsa_token_blinding_state(state_id)
            {
                stored
            } else if let Some(r_inv_val) = payload.get("r_inv") {
                let r_inv = Zeroizing::new(parse_key_bytes_flexible(r_inv_val)?);
                let em_val = payload.get("em").ok_or_else(|| {
                    EnclaveError::InvalidPayload(
                        "Missing em alongside direct r_inv parameter".to_string(),
                    )
                })?;
                let em = Zeroizing::new(parse_key_bytes_flexible(em_val)?);
                (r_inv, em)
            } else {
                let state_id = payload
                    .get("blinding_state_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or("missing");
                return Err(EnclaveError::BlindingStateNotFound(state_id.to_string()));
            };

            let sig_res = unblind_rsa_pss_sha256(&issuer_pk, &blind_sig, &r_inv_be, &em_expected);
            zeroize_with_fence(&mut *r_inv_be);
            zeroize_with_fence(&mut *em_expected);
            let sig_bytes = sig_res.map_err(EnclaveError::from)?;
            Ok(serde_json::json!({
                "signature": encode_base64(&sig_bytes),
                "signature_hex": encode_hex(&sig_bytes)
            }))
        }
        "voprf_blind" => {
            session.touch(now);
            let input_val = payload
                .get("input")
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing input".to_string()))?;
            let input = parse_plaintext_or_base64(input_val)?;

            let (blinded, state) =
                if let Some(scalar_str) = payload.get("scalar").and_then(|v| v.as_str()) {
                    let mut scalar = Zeroizing::new(parse_bytes_512(scalar_str)?);
                    let res =
                        voprf_client_blind_with_scalar(&input, &scalar).map_err(EnclaveError::from);
                    zeroize_with_fence(&mut *scalar);
                    res?
                } else {
                    voprf_client_blind(&input).map_err(EnclaveError::from)?
                };

            let blinding_state_id = uuid::Uuid::new_v4().to_string();
            session.store_voprf_blinding_state(blinding_state_id.clone(), state, input, now);

            Ok(serde_json::json!({
                "blinded_element": encode_base64(&blinded),
                "blinded_element_hex": encode_hex(&blinded),
                "blinding_state_id": blinding_state_id
            }))
        }
        "voprf_unblind_and_finalize" => {
            session.touch(now);
            let state_id = payload["blinding_state_id"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing blinding_state_id".to_string())
            })?;
            let evaluated_str = payload["evaluated_element"].as_str().ok_or_else(|| {
                EnclaveError::InvalidPayload("Missing evaluated_element".to_string())
            })?;
            let evaluated = parse_bytes_512(evaluated_str)?;

            let (state, mut input) = session
                .take_voprf_blinding_state(state_id)
                .ok_or_else(|| EnclaveError::BlindingStateNotFound(state_id.to_string()))?;

            let output_res = voprf_client_unblind_and_finalize(&input, &state, &evaluated);
            zeroize_with_fence(&mut *input);
            let output = output_res.map_err(EnclaveError::from)?;

            Ok(serde_json::json!({
                "output": encode_base64(&*output),
                "output_hex": encode_hex(&*output)
            }))
        }
        "encode_stateless_burner_alias" => {
            session.touch(now);
            let mut alias_master_key: Zeroizing<[u8; 64]> = if let Some(k_str) =
                payload.get("alias_master_key").and_then(|v| v.as_str())
                && !k_str.trim().is_empty()
            {
                Zeroizing::new(parse_bytes_64(k_str)?)
            } else {
                let unlocked = session.unlocked_session()?;
                verify_optional_account_binding(payload, &unlocked.account_uuid)?;
                unlocked.mvk.derive_siv_alias_master_key()
            };
            let account_uuid = if let Some(u_str) =
                payload.get("account_uuid").and_then(|v| v.as_str())
                && !u_str.trim().is_empty()
            {
                parse_uuid(u_str)?
            } else {
                session.unlocked_session()?.account_uuid
            };
            let alias_index_raw = payload["alias_index"]
                .as_u64()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing alias_index".to_string()))?;
            let alias_index = u16::try_from(alias_index_raw).map_err(|_| {
                EnclaveError::InvalidPayload("alias_index out of u16 range".to_string())
            })?;
            let burner_domain = payload
                .get("burner_domain")
                .and_then(|v| v.as_str())
                .unwrap_or("elektrine.com");

            let alias_res = encode_stateless_burner_alias(
                &alias_master_key,
                &account_uuid,
                alias_index,
                burner_domain,
            );
            zeroize_with_fence(&mut *alias_master_key);
            let alias = alias_res.map_err(EnclaveError::from)?;

            Ok(serde_json::json!({
                "alias": alias,
                "account_uuid": format_uuid(&account_uuid),
                "alias_index": alias_index
            }))
        }
        "decode_stateless_burner_alias" => {
            session.touch(now);
            let mut alias_master_key: Zeroizing<[u8; 64]> = if let Some(k_str) =
                payload.get("alias_master_key").and_then(|v| v.as_str())
                && !k_str.trim().is_empty()
            {
                Zeroizing::new(parse_bytes_64(k_str)?)
            } else {
                let unlocked = session.unlocked_session()?;
                verify_optional_account_binding(payload, &unlocked.account_uuid)?;
                unlocked.mvk.derive_siv_alias_master_key()
            };
            let recipient_email = payload
                .get("recipient_email")
                .or_else(|| payload.get("alias"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    EnclaveError::InvalidPayload("Missing recipient_email or alias".to_string())
                })?;
            let bitmap = match payload
                .get("revoked_bitmap")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                Some(b_str) => Some(AliasRevokedBitmap::from_bytes(parse_bytes_32(b_str)?)),
                None => None,
            };

            let decoded_res =
                decode_stateless_burner_alias(&alias_master_key, recipient_email, bitmap.as_ref());
            zeroize_with_fence(&mut *alias_master_key);
            let decoded = decoded_res.map_err(EnclaveError::from)?;

            Ok(serde_json::json!({
                "account_uuid": format_uuid(&decoded.account_uuid),
                "alias_index": decoded.alias_index
            }))
        }
        "derive_ap_signing_key" => {
            session.touch(now);
            let vk_bytes = if let Some(mvk_str) = payload
                .get("mvk_b64")
                .or_else(|| payload.get("mvk"))
                .and_then(|v| v.as_str())
                && !mvk_str.trim().is_empty()
            {
                let mut raw = parse_bytes_32(mvk_str)?;
                let mvk = MasterVaultKey::from_raw_zeroizing(&mut raw);
                mvk.derive_ap_signing_key().verifying_key().to_bytes()
            } else {
                let unlocked = session.unlocked_session()?;
                verify_optional_account_binding(payload, &unlocked.account_uuid)?;
                unlocked
                    .mvk
                    .derive_ap_signing_key()
                    .verifying_key()
                    .to_bytes()
            };

            Ok(serde_json::json!({
                "public_key": encode_base64(&vk_bytes),
                "public_key_hex": encode_hex(&vk_bytes)
            }))
        }
        "sign_ap_activity" => {
            session.touch(now);
            let msg_val = payload
                .get("message")
                .or_else(|| payload.get("payload"))
                .or_else(|| payload.get("activity"))
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing message".to_string()))?;
            let msg_bytes = Zeroizing::new(parse_plaintext_or_base64(msg_val)?);

            let (vk_bytes, sig_bytes) = if let Some(mvk_str) = payload
                .get("mvk_b64")
                .or_else(|| payload.get("mvk"))
                .and_then(|v| v.as_str())
                && !mvk_str.trim().is_empty()
            {
                let mut raw = parse_bytes_32(mvk_str)?;
                let mvk = MasterVaultKey::from_raw_zeroizing(&mut raw);
                mvk.sign_ap_activity(&msg_bytes)
            } else {
                let unlocked = session.unlocked_session()?;
                verify_optional_account_binding(payload, &unlocked.account_uuid)?;
                unlocked.mvk.sign_ap_activity(&msg_bytes)
            };

            Ok(serde_json::json!({
                "public_key": encode_base64(&vk_bytes),
                "public_key_hex": encode_hex(&vk_bytes),
                "signature": encode_base64(&sig_bytes),
                "signature_hex": encode_hex(&sig_bytes)
            }))
        }
        "openmls_init_identity" => {
            session.touch(now);
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing device_id".to_string()))?;
            let ciphersuite = payload.get("ciphersuite").and_then(|v| v.as_str());
            let state_b64 = payload.get("state_b64").and_then(|v| v.as_str());
            let out = session
                .openmls_mut(now)
                .init_identity(device_id, ciphersuite, state_b64)?;
            serde_json::to_value(out)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_generate_key_package" => {
            session.touch(now);
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing device_id".to_string()))?;
            let out = session.openmls_mut(now).generate_key_package(device_id)?;
            serde_json::to_value(out)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_create_group" => {
            session.touch(now);
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing device_id".to_string()))?;
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing group_id".to_string()))?;
            let member_kps = parse_string_array(payload.get("member_key_packages_b64"));
            let out = session
                .openmls_mut(now)
                .create_group(device_id, group_id, &member_kps)?;
            serde_json::to_value(out)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_join_welcome" => {
            session.touch(now);
            let welcome_b64 = payload["welcome_b64"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing welcome_b64".to_string()))?;
            let expected_group_id = payload.get("expected_group_id").and_then(|v| v.as_str());
            let allow_classical = payload
                .get("allow_classical")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let out = session.openmls_mut(now).join_welcome(
                welcome_b64,
                expected_group_id,
                allow_classical,
            )?;
            serde_json::to_value(out)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_commit_roster" => {
            session.touch(now);
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing device_id".to_string()))?;
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing group_id".to_string()))?;
            let add_kps = parse_string_array(payload.get("add_key_packages_b64"));
            let remove_ids = parse_string_array(payload.get("remove_device_ids"));
            let force_update = payload
                .get("force_update")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let out = session.openmls_mut(now).commit_roster_with_options(
                device_id,
                group_id,
                &add_kps,
                &remove_ids,
                force_update,
            )?;
            serde_json::to_value(out)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_process_message" => {
            session.touch(now);
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing group_id".to_string()))?;
            let message_b64 = payload["message_b64"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing message_b64".to_string()))?;
            let out = session
                .openmls_mut(now)
                .process_message(group_id, message_b64)?;
            serde_json::to_value(out)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_encrypt_application" => {
            session.touch(now);
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing device_id".to_string()))?;
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing group_id".to_string()))?;
            let plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);
            let out = session
                .openmls_mut(now)
                .encrypt_application(device_id, group_id, &plaintext)?;
            serde_json::to_value(out)
                .map_err(|e| EnclaveError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_export_state" => {
            session.touch(now);
            let state_b64 = session.openmls_mut(now).export_snapshot_b64()?;
            Ok(serde_json::json!({ "state_b64": state_b64 }))
        }
        "openmls_import_state" => {
            session.touch(now);
            let state_b64 = payload["state_b64"]
                .as_str()
                .ok_or_else(|| EnclaveError::InvalidPayload("Missing state_b64".to_string()))?;
            session.openmls_mut(now).import_snapshot_b64(state_b64)?;
            Ok(serde_json::json!({ "imported": true }))
        }
        unknown => Err(EnclaveError::UnknownCommand(unknown.to_string())),
    }
}

fn parse_string_array(val: Option<&serde_json::Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn verify_optional_account_binding(
    payload: &serde_json::Value,
    unlocked_uuid: &[u8; 16],
) -> Result<(), EnclaveError> {
    if let Some(raw) = payload
        .get("expected_account_uuid")
        .or_else(|| payload.get("account_uuid"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed = parse_uuid(raw)?;
        if parsed != *unlocked_uuid {
            return Err(EnclaveError::InvalidPayload(
                "Account UUID mismatch with unlocked enclave session".to_string(),
            ));
        }
    }
    Ok(())
}

fn extract_mailbox_scope_ids(payload: &serde_json::Value) -> (String, String) {
    let account_id = payload
        .get("account_id")
        .or_else(|| payload.get("account_uuid"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let mailbox_id = payload
        .get("mailbox_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    (account_id, mailbox_id)
}

type CallerHybridKeyPair = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

fn parse_optional_caller_hybrid_keys(
    payload: &serde_json::Value,
) -> Result<Option<CallerHybridKeyPair>, EnclaveError> {
    let x_val = payload
        .get("x25519_sk")
        .or_else(|| payload.get("x25519_priv"))
        .filter(|v| !v.is_null());
    let m_val = payload
        .get("mlkem768_sk")
        .or_else(|| payload.get("mlkem_dk"))
        .or_else(|| payload.get("mlkem768_seed"))
        .filter(|v| !v.is_null());

    match (x_val, m_val) {
        (None, None) => Ok(None),
        (Some(x), Some(m)) => {
            let x_bytes = Zeroizing::new(parse_key_bytes_flexible(x)?);
            let m_bytes = Zeroizing::new(parse_key_bytes_flexible(m)?);
            Ok(Some((x_bytes, m_bytes)))
        }
        _ => Err(EnclaveError::InvalidPayload(
            "Both x25519_sk/x25519_priv and mlkem768_sk/mlkem_dk must be provided together"
                .to_string(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::generate_rsa_2048_spki_keypair;

    #[test]
    fn blind_rsa_token_omits_secret_blinding_factors_from_rpc_response() {
        let (_rsa_sk, rsa_spki_pem) = generate_rsa_2048_spki_keypair().unwrap();
        let spki_b64: String = rsa_spki_pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let req = serde_json::json!({
            "id": "m07_no_r_hex",
            "cmd": "blind_rsa_token",
            "payload": {
                "issuer_pk_der": spki_b64,
                "token": encode_base64(&[0xABu8; 32]),
            }
        });
        let res: serde_json::Value =
            serde_json::from_str(&dispatch_enclave_rpc(&req.to_string())).unwrap();
        assert_eq!(res["ok"], true);
        assert!(res["data"]["blinded_token"].is_string());
        assert!(res["data"]["blinding_state_id"].is_string());
        assert!(res["data"].get("r_hex").is_none());
        assert!(res["data"].get("r_inv_hex").is_none());
    }

    #[test]
    fn p13_single_decode_hybrid_unseals_and_omit_ciphertext_flag() {
        let mut req_unlock = serde_json::json!({
            "id": "u1",
            "cmd": "unlock_raw",
            "payload": {
                "account_uuid": "11111111-1111-4111-8111-111111111111",
                "mvk": encode_base64(&[0x55u8; 32]),
                "epoch": 1,
            }
        });
        let u_res: serde_json::Value =
            serde_json::from_str(&dispatch_enclave_rpc(&req_unlock.to_string())).unwrap();
        assert_eq!(u_res["ok"], true);
        let _ = req_unlock.take();

        let pub_res: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({"id": "pk1", "cmd": "get_public_bundle", "payload": {"epoch": 1}})
                .to_string(),
        ))
        .unwrap();
        assert_eq!(pub_res["ok"], true);
        let bundle_b64 = pub_res["data"]["public_bundle"].as_str().unwrap();

        let sh: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "sh",
                "cmd": "seal_header_hybrid",
                "payload": {"recipient_bundle": bundle_b64, "plaintext": "hdr-ok", "aad": "h1"}
            })
            .to_string(),
        ))
        .unwrap();
        let uh: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "uh",
                "cmd": "unseal_header_hybrid",
                "payload": {"blob": sh["data"]["blob"], "aad": "h1"}
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(uh["data"]["plaintext"], "hdr-ok");

        let sb: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "sb",
                "cmd": "seal_body_hybrid",
                "payload": {"recipient_bundle": bundle_b64, "plaintext": "body-ok", "aad": "b1"}
            })
            .to_string(),
        ))
        .unwrap();
        let ub: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "ub",
                "cmd": "unseal_body_hybrid",
                "payload": {"blob": sb["data"]["blob"], "aad": "b1"}
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(ub["data"]["plaintext"], "body-ok");

        let sc: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "sc",
                "cmd": "seal_chat_hybrid",
                "payload": {"recipient_bundle": bundle_b64, "plaintext": "chat-ok", "aad": "c1"}
            })
            .to_string(),
        ))
        .unwrap();
        let uc: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "uc",
                "cmd": "unseal_chat_hybrid",
                "payload": {"frame": sc["data"]["frame"], "aad": "c1"}
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(uc["data"]["plaintext"], "chat-ok");

        let sm: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "sm",
                "cmd": "seal_mailbox_hybrid",
                "payload": {
                    "epoch": 1,
                    "x25519_pk": pub_res["data"]["x25519_pk"],
                    "mlkem768_ek": pub_res["data"]["mlkem768_ek"],
                    "plaintext": "blob-only-msg",
                    "kind": "message",
                    "omit_ciphertext": true
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(sm["ok"], true);
        assert!(sm["data"].get("ciphertext").is_none());
        let um: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "um",
                "cmd": "unseal_mailbox_hybrid",
                "payload": {"blob": sm["data"]["blob"], "kind": "message"}
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(um["data"]["plaintext"], "blob-only-msg");

        let _ = dispatch_enclave_rpc(
            &serde_json::json!({"id": "lk", "cmd": "lock", "payload": {}}).to_string(),
        );
    }
}
