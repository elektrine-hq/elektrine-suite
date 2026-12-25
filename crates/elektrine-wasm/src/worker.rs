use std::collections::HashMap;
use std::sync::Mutex;

use crate::crypto_bridge::{
    decode_base64, decode_hex_fixed, encode_base64, encode_hex, format_uuid, parse_bytes_32,
    parse_bytes_64, parse_bytes_512, parse_key_bytes_flexible, parse_optional_aad,
    parse_plaintext_or_base64, parse_rsa_public_key, parse_uuid, rsa_public_key_fingerprint,
    seal_body_hybrid, seal_cas_chunk, seal_chat_hybrid, seal_header_hybrid,
    unseal_body_hybrid_blob, unseal_cas_chunk, unseal_chat_hybrid_frame, unseal_header_hybrid_blob,
    verify_franking, verify_franking_commitment,
};
use crate::fts5::build_fts5_query;
use crate::openmls_engine::SnapshotSealContext;
use crate::session::{UnlockedSession, WorkerSession, verify_scope_matches_unlocked_account};
use crate::{MAX_HYBRID_SEAL_FLOOR, WorkerError, validate_mailbox_kind};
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

static GLOBAL_SESSION: Mutex<Option<WorkerSession>> = Mutex::new(None);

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

pub fn with_session<R>(f: impl FnOnce(&mut WorkerSession) -> R) -> R {
    let mut lock = GLOBAL_SESSION.lock().unwrap_or_else(|e| {
        let mut g = e.into_inner();
        if let Some(session) = g.as_mut() {
            session.lock();
        }
        g
    });
    if lock.is_none() {
        *lock = Some(WorkerSession::new());
    }
    f(lock.as_mut().expect("GLOBAL_SESSION initialized"))
}

pub use crate::openmls_engine::zeroize_string;

pub fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => {
            zeroize_string(s);
        }
        serde_json::Value::Number(_) | serde_json::Value::Bool(_) => {
            *val = serde_json::Value::Null;
        }
        serde_json::Value::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
                *item = serde_json::Value::Null;
            }
            arr.clear();
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
                *v = serde_json::Value::Null;
            }
            map.clear();
        }
        serde_json::Value::Null => {}
    }
}

fn zeroize_rpc_response(res: &mut WorkerRpcResponse) {
    zeroize_string(&mut res.id);
    if let Some(ref mut data) = res.data {
        zeroize_json_value(data);
    }
    res.data = None;
    if let Some(ref mut err) = res.error {
        zeroize_string(err);
    }
    res.error = None;
    if let Some(ref mut code) = res.code {
        zeroize_string(code);
    }
    res.code = None;
}

#[derive(Debug, Deserialize)]
pub struct WorkerRpcEnvelope {
    pub id: String,
    pub cmd: String,
    #[serde(default)]
    pub payload: serde_json::Value,
}

#[derive(Debug, Serialize)]
pub struct WorkerRpcResponse {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
}

/// Parses and dispatches an owned RPC request JSON string, explicitly zeroizing
/// `request_json`, the parsed `envelope` payload, the structured `response`, and
/// the serialized UTF-8 response buffer before returning the caller's projection.
pub fn dispatch_worker_rpc_with<R>(
    mut request_json: String,
    consume_serialized: impl FnOnce(&str) -> R,
) -> R {
    let parsed = serde_json::from_str::<WorkerRpcEnvelope>(&request_json);
    zeroize_string(&mut request_json);

    let mut envelope = match parsed {
        Ok(env) => env,
        Err(e) => {
            let mut res = WorkerRpcResponse {
                id: "unknown".to_string(),
                ok: false,
                data: None,
                error: Some(format!("Invalid JSON request envelope: {e}")),
                code: Some("InvalidJson".to_string()),
            };
            let mut serialized_bytes =
                Zeroizing::new(serde_json::to_vec(&res).unwrap_or_else(|_| {
                    br#"{"id":"unknown","ok":false,"error":"Failed to serialize response","code":"InternalError"}"#
                        .to_vec()
                }));
            zeroize_rpc_response(&mut res);
            let serialized_str = std::str::from_utf8(&serialized_bytes).unwrap_or(
                r#"{"id":"unknown","ok":false,"error":"Failed to serialize response","code":"InternalError"}"#,
            );
            let out = consume_serialized(serialized_str);
            zeroize_with_fence(&mut *serialized_bytes);
            return out;
        }
    };

    let req_id = envelope.id.clone();
    let result = with_session(|session| dispatch_command(session, &envelope));
    zeroize_json_value(&mut envelope.payload);
    zeroize_string(&mut envelope.id);
    zeroize_string(&mut envelope.cmd);

    let mut response = match result {
        Ok(data) => WorkerRpcResponse {
            id: req_id,
            ok: true,
            data: Some(data),
            error: None,
            code: None,
        },
        Err(err) => WorkerRpcResponse {
            id: req_id,
            ok: false,
            data: None,
            error: Some(err.to_string()),
            code: Some(err.error_code().to_string()),
        },
    };

    let mut serialized_bytes = Zeroizing::new(serde_json::to_vec(&response).unwrap_or_else(|_| {
        br#"{"id":"unknown","ok":false,"error":"Failed to serialize response","code":"InternalError"}"#
            .to_vec()
    }));
    zeroize_rpc_response(&mut response);
    let serialized_str = std::str::from_utf8(&serialized_bytes).unwrap_or(
        r#"{"id":"unknown","ok":false,"error":"Failed to serialize response","code":"InternalError"}"#,
    );
    let out = consume_serialized(serialized_str);
    zeroize_with_fence(&mut *serialized_bytes);
    out
}

pub fn dispatch_worker_rpc_owned(request_json: String) -> String {
    dispatch_worker_rpc_with(request_json, str::to_string)
}

pub fn dispatch_worker_rpc(request_json: &str) -> String {
    dispatch_worker_rpc_owned(request_json.to_string())
}

fn dispatch_command(
    session: &mut WorkerSession,
    envelope: &WorkerRpcEnvelope,
) -> Result<serde_json::Value, WorkerError> {
    let now = current_time_ms();
    session.check_auto_lock(now);
    let payload = &envelope.payload;

    match envelope.cmd.as_str() {
        "status" => {
            session.check_auto_lock(now);
            let status = session.status(now);
            serde_json::to_value(status)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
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
                .ok_or_else(|| WorkerError::InvalidPayload("Missing mvk_b64".to_string()))?;
            let mut raw_mvk = Zeroizing::new(parse_bytes_32(mvk_raw)?);
            let account_id_label = payload
                .get("account_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from);

            let (account_uuid, has_explicit_account) = match payload.get("account_uuid") {
                Some(v) if !v.is_null() => {
                    let s = v.as_str().map(str::trim).ok_or_else(|| {
                        WorkerError::InvalidPayload("account_uuid must be a string".to_string())
                    })?;
                    if s.is_empty() || s.eq_ignore_ascii_case("default") {
                        return Err(WorkerError::InvalidPayload(
                            "account_uuid cannot be empty or 'default'".to_string(),
                        ));
                    }
                    let parsed = parse_uuid(s)?;
                    if parsed.iter().all(|&b| b == 0) {
                        return Err(WorkerError::InvalidPayload(
                            "All-zero account_uuid is not permitted".to_string(),
                        ));
                    }
                    (parsed, true)
                }
                _ => {
                    if let Some(ref label) = account_id_label {
                        if label.eq_ignore_ascii_case("default") {
                            return Err(WorkerError::InvalidPayload(
                                "account_id cannot be 'default'".to_string(),
                            ));
                        }
                        if let Ok(parsed) = parse_uuid(label) {
                            if parsed.iter().all(|&b| b == 0) {
                                return Err(WorkerError::InvalidPayload(
                                    "All-zero account_id UUID is not permitted".to_string(),
                                ));
                            }
                            (parsed, true)
                        } else {
                            let derived = blake3::derive_key(
                                "elektrine:account-id-uuid-v1",
                                label.as_bytes(),
                            );
                            let mut u = [0u8; 16];
                            u.copy_from_slice(&derived[..16]);
                            if u.iter().all(|&b| b == 0) {
                                u[0] = 1;
                            }
                            (u, true)
                        }
                    } else {
                        let mut u = *uuid::Uuid::new_v4().as_bytes();
                        if u.iter().all(|&b| b == 0) {
                            u[0] = 1;
                        }
                        (u, false)
                    }
                }
            };

            let epoch = if let Some(val) = payload.get("epoch") {
                let e = val.as_u64().ok_or_else(|| {
                    WorkerError::InvalidPayload("Epoch must be an integer".to_string())
                })?;
                if e == 0 || e > u8::MAX as u64 {
                    return Err(WorkerError::Core(
                        elektrine_core::CoreError::InvalidKeyEpoch,
                    ));
                }
                e as u8
            } else {
                1
            };

            let status = session.unlock_raw_scoped(
                &account_uuid,
                account_id_label,
                has_explicit_account,
                &mut raw_mvk,
                epoch,
                now,
            )?;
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
            verify_optional_account_binding(payload, unlocked)?;
            let target_epoch = if let Some(val) = payload.get("epoch") {
                let e = val.as_u64().ok_or_else(|| {
                    WorkerError::InvalidPayload("Epoch must be an integer".to_string())
                })?;
                if e > 255 || e == 0 {
                    return Err(WorkerError::Core(
                        elektrine_core::CoreError::InvalidKeyEpoch,
                    ));
                }
                KeyEpoch::new(e as u8).map_err(WorkerError::from)?
            } else {
                unlocked.active_epoch
            };

            let (pk_bundle, _sk_bundle) = unlocked
                .mvk
                .derive_epoch_kem_keypair(target_epoch)
                .map_err(WorkerError::from)?;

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
                WorkerError::InvalidPayload("Missing recipient_bundle".to_string())
            })?;
            let mut plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;

            let blob_res = seal_header_hybrid(recipient_bundle, &plaintext, aad.as_deref());
            zeroize_with_fence(&mut *plaintext);
            let blob_b64 = blob_res?;
            Ok(serde_json::json!({
                "blob": blob_b64,
                "len": 2048
            }))
        }
        "unseal_header_hybrid" => {
            session.touch(now);
            let blob_b64 = payload["blob"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing blob".to_string()))?;
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;
            let caller_keys = parse_optional_caller_hybrid_keys(payload)?;
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload)?;

            let blob_bytes = decode_base64(blob_b64)?;
            let blob = HeaderBlob::from_slice(&blob_bytes).map_err(WorkerError::from)?;
            let epoch = blob.key_epoch().map_err(WorkerError::from)?;

            let mut plain = session.with_hybrid_secret_key_scoped_opt(
                account_id.as_deref(),
                &mailbox_id,
                epoch,
                caller_keys
                    .as_ref()
                    .map(|(x, m)| (x.as_slice(), m.as_slice())),
                now,
                |sk| unseal_header_hybrid_blob(sk, &blob, aad.as_deref()),
            )?;
            let (plaintext_val, encoding) = match std::str::from_utf8(&plain) {
                Ok(s) => (s.to_string(), "utf8"),
                Err(_) => (encode_base64(&plain), "base64"),
            };
            zeroize_with_fence(&mut *plain);

            Ok(serde_json::json!({
                "plaintext": plaintext_val,
                "plaintext_encoding": encoding
            }))
        }
        "seal_body_hybrid" => {
            session.touch(now);
            let recipient_bundle = payload["recipient_bundle"].as_str().ok_or_else(|| {
                WorkerError::InvalidPayload("Missing recipient_bundle".to_string())
            })?;
            let mut plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;

            let blob_res = seal_body_hybrid(recipient_bundle, &plaintext, aad.as_deref());
            zeroize_with_fence(&mut *plaintext);
            let blob_b64 = blob_res?;
            Ok(serde_json::json!({
                "blob": blob_b64,
                "len": 65536
            }))
        }
        "unseal_body_hybrid" => {
            session.touch(now);
            let blob_b64 = payload["blob"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing blob".to_string()))?;
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;
            let caller_keys = parse_optional_caller_hybrid_keys(payload)?;
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload)?;

            let blob_bytes = decode_base64(blob_b64)?;
            let blob = BodyBlob::from_slice(&blob_bytes).map_err(WorkerError::from)?;
            let epoch = blob.key_epoch().map_err(WorkerError::from)?;

            let mut plain = session.with_hybrid_secret_key_scoped_opt(
                account_id.as_deref(),
                &mailbox_id,
                epoch,
                caller_keys
                    .as_ref()
                    .map(|(x, m)| (x.as_slice(), m.as_slice())),
                now,
                |sk| unseal_body_hybrid_blob(sk, &blob, aad.as_deref()),
            )?;
            let (plaintext_val, encoding) = match std::str::from_utf8(&plain) {
                Ok(s) => (s.to_string(), "utf8"),
                Err(_) => (encode_base64(&plain), "base64"),
            };
            zeroize_with_fence(&mut *plain);

            Ok(serde_json::json!({
                "plaintext": plaintext_val,
                "plaintext_encoding": encoding
            }))
        }
        "seal_chat_hybrid" => {
            session.touch(now);
            let recipient_bundle = payload["recipient_bundle"].as_str().ok_or_else(|| {
                WorkerError::InvalidPayload("Missing recipient_bundle".to_string())
            })?;
            let mut plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;

            let frame_res = seal_chat_hybrid(recipient_bundle, &plaintext, aad.as_deref());
            zeroize_with_fence(&mut *plaintext);
            let frame_b64 = frame_res?;
            Ok(serde_json::json!({
                "frame": frame_b64,
                "len": 4096
            }))
        }
        "unseal_chat_hybrid" => {
            session.touch(now);
            let frame_b64 = payload["frame"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing frame".to_string()))?;
            let aad = parse_optional_aad(&payload.get("aad").cloned())?;
            let caller_keys = parse_optional_caller_hybrid_keys(payload)?;
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload)?;

            let frame_bytes = decode_base64(frame_b64)?;
            let frame = ChatFrame::from_slice(&frame_bytes).map_err(WorkerError::from)?;
            let epoch = frame.key_epoch().map_err(WorkerError::from)?;

            let mut plain = session.with_hybrid_secret_key_scoped_opt(
                account_id.as_deref(),
                &mailbox_id,
                epoch,
                caller_keys
                    .as_ref()
                    .map(|(x, m)| (x.as_slice(), m.as_slice())),
                now,
                |sk| unseal_chat_hybrid_frame(sk, &frame, aad.as_deref()),
            )?;
            let (plaintext_val, encoding) = match std::str::from_utf8(&plain) {
                Ok(s) => (s.to_string(), "utf8"),
                Err(_) => (encode_base64(&plain), "base64"),
            };
            zeroize_with_fence(&mut *plain);

            Ok(serde_json::json!({
                "plaintext": plaintext_val,
                "plaintext_encoding": encoding
            }))
        }
        "import_mailbox_hybrid_key" => {
            let epoch_raw = payload
                .get("epoch")
                .and_then(|v| v.as_u64())
                .ok_or_else(|| {
                    WorkerError::InvalidPayload("Missing or invalid integer epoch".to_string())
                })?;
            if epoch_raw == 0 || epoch_raw > 255 {
                return Err(WorkerError::Core(
                    elektrine_core::CoreError::InvalidKeyEpoch,
                ));
            }
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload)?;
            let (x25519_sk, mlkem_sk) =
                parse_optional_caller_hybrid_keys(payload)?.ok_or_else(|| {
                    WorkerError::InvalidPayload(
                        "Missing x25519_sk/x25519_priv and mlkem768_sk/mlkem_dk".to_string(),
                    )
                })?;
            session.import_mailbox_hybrid_key_scoped(
                account_id.as_deref().unwrap_or(""),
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
                .ok_or_else(|| WorkerError::InvalidPayload("Missing blob".to_string()))?;
            let kind = validate_mailbox_kind(
                payload
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("message"),
            )?;
            let blob_bytes = decode_base64(blob_b64)?;
            let caller_keys = parse_optional_caller_hybrid_keys(payload)?;
            let (account_id, mailbox_id) = extract_mailbox_scope_ids(payload)?;

            let mut plain = if let Some((x25519_sk, mlkem_sk)) = caller_keys {
                session.unseal_mailbox_hybrid_with_keys(
                    &blob_bytes,
                    kind,
                    &x25519_sk,
                    &mlkem_sk,
                    now,
                )?
            } else {
                session.unseal_mailbox_hybrid_scoped_opt(
                    account_id.as_deref(),
                    &mailbox_id,
                    &blob_bytes,
                    kind,
                    now,
                )?
            };
            let (plaintext_val, encoding) = match std::str::from_utf8(&plain) {
                Ok(s) => (s.to_string(), "utf8"),
                Err(_) => (encode_base64(&plain), "base64"),
            };
            zeroize_with_fence(&mut *plain);
            Ok(serde_json::json!({
                "plaintext": plaintext_val,
                "plaintext_encoding": encoding
            }))
        }
        "seal_cas_chunk" => {
            session.touch(now);
            let epoch_raw = payload["epoch"]
                .as_u64()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing epoch".to_string()))?;
            if epoch_raw > 255 || epoch_raw == 0 {
                return Err(WorkerError::Core(
                    elektrine_core::CoreError::InvalidKeyEpoch,
                ));
            }
            let epoch = epoch_raw as u8;
            let seed_raw = payload["cas_master_seed"].as_str().ok_or_else(|| {
                WorkerError::InvalidPayload("Missing cas_master_seed".to_string())
            })?;
            let seed = Zeroizing::new(parse_bytes_32(seed_raw)?);
            let account_uuid =
                parse_uuid(payload["account_uuid"].as_str().ok_or_else(|| {
                    WorkerError::InvalidPayload("Missing account_uuid".to_string())
                })?)?;
            let chunk_id = parse_uuid(
                payload["chunk_id"]
                    .as_str()
                    .ok_or_else(|| WorkerError::InvalidPayload("Missing chunk_id".to_string()))?,
            )?;
            let chunk_index_raw = payload["chunk_index"]
                .as_u64()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing chunk_index".to_string()))?;
            let chunk_index = u32::try_from(chunk_index_raw).map_err(|_| {
                WorkerError::InvalidPayload("chunk_index out of u32 range".to_string())
            })?;
            let plaintext_b64 = payload["plaintext"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing plaintext".to_string()))?;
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
                WorkerError::InvalidPayload("Missing cas_master_seed".to_string())
            })?;
            let seed = Zeroizing::new(parse_bytes_32(seed_raw)?);
            let account_uuid =
                parse_uuid(payload["account_uuid"].as_str().ok_or_else(|| {
                    WorkerError::InvalidPayload("Missing account_uuid".to_string())
                })?)?;
            let chunk_id = parse_uuid(
                payload["chunk_id"]
                    .as_str()
                    .ok_or_else(|| WorkerError::InvalidPayload("Missing chunk_id".to_string()))?,
            )?;
            let chunk_index_raw = payload["chunk_index"]
                .as_u64()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing chunk_index".to_string()))?;
            let chunk_index = u32::try_from(chunk_index_raw).map_err(|_| {
                WorkerError::InvalidPayload("chunk_index out of u32 range".to_string())
            })?;
            let chunk_b64 = payload["chunk"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing chunk".to_string()))?;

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
                .ok_or_else(|| WorkerError::InvalidPayload("Missing query".to_string()))?;
            let scope = payload["scope"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing scope".to_string()))?;
            let limit = match payload.get("limit") {
                Some(v) if !v.is_null() => {
                    let raw = v.as_u64().ok_or_else(|| {
                        WorkerError::InvalidPayload("limit must be an unsigned integer".to_string())
                    })?;
                    Some(u32::try_from(raw).map_err(|_| {
                        WorkerError::InvalidPayload("limit out of u32 range".to_string())
                    })?)
                }
                _ => None,
            };

            let res = build_fts5_query(query, scope, limit)?;
            serde_json::to_value(res)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "blind_voucher" => {
            session.touch(now);
            let pk_b64 = payload["issuer_pk_der"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing issuer_pk_der".to_string()))?;
            let issuer_pk = parse_rsa_public_key(pk_b64)?;
            let issuer_pk_fp = rsa_public_key_fingerprint(&issuer_pk)?;
            let epoch_id_raw = payload["epoch_id"]
                .as_u64()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing epoch_id".to_string()))?;
            let epoch_id = u32::try_from(epoch_id_raw).map_err(|_| {
                WorkerError::InvalidPayload("epoch_id out of u32 range".to_string())
            })?;
            let purpose_str = payload["purpose"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing purpose".to_string()))?;

            let purpose = match purpose_str {
                "maid_vpn_exit" => VoucherPurpose::MaidVpnExit,
                "outbound_smtp_quota" => VoucherPurpose::OutboundSmtpQuota,
                other => {
                    return Err(WorkerError::InvalidPayload(format!(
                        "Invalid voucher purpose: '{other}'"
                    )));
                }
            };

            let challenge =
                PrivacyPassChallenge::generate(epoch_id, purpose).map_err(WorkerError::from)?;
            let (blind_req, state) =
                blind_privacy_pass_voucher(&issuer_pk, &challenge).map_err(WorkerError::from)?;

            let blinding_state_id = uuid::Uuid::new_v4().to_string();
            session.store_blinding_state(
                blinding_state_id.clone(),
                state,
                challenge.clone(),
                issuer_pk_fp,
                now,
            );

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
                .ok_or_else(|| WorkerError::InvalidPayload("Missing issuer_pk_der".to_string()))?;
            let issuer_pk = parse_rsa_public_key(pk_b64)?;
            let issuer_pk_fp = rsa_public_key_fingerprint(&issuer_pk)?;
            let blind_sig_b64 = payload["blind_sig"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing blind_sig".to_string()))?;
            let blind_sig = decode_base64(blind_sig_b64)?;
            let blinding_state_id = payload["blinding_state_id"].as_str().ok_or_else(|| {
                WorkerError::InvalidPayload("Missing blinding_state_id".to_string())
            })?;

            let (state, challenge, stored_fp) = session
                .take_blinding_state(blinding_state_id)
                .ok_or_else(|| WorkerError::BlindingStateNotFound(blinding_state_id.to_string()))?;

            if issuer_pk_fp != stored_fp {
                return Err(WorkerError::InvalidPayload(
                    "Issuer public key does not match voucher blinding state".to_string(),
                ));
            }

            let blind_resp = BlindVoucherResponse { blind_sig };
            let voucher = unblind_privacy_pass_voucher(&issuer_pk, &challenge, state, &blind_resp)
                .map_err(WorkerError::from)?;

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
            let reported = Zeroizing::new(parse_plaintext_or_base64(&payload["reported_payload"])?);

            let stamp_obj = payload
                .get("stamp")
                .ok_or_else(|| WorkerError::InvalidPayload("Missing stamp".to_string()))?;
            let blake3_hex = stamp_obj["payload_blake3"].as_str().ok_or_else(|| {
                WorkerError::InvalidPayload("Missing stamp.payload_blake3".to_string())
            })?;
            let hmac_hex = stamp_obj["server_hmac_sha256"].as_str().ok_or_else(|| {
                WorkerError::InvalidPayload("Missing stamp.server_hmac_sha256".to_string())
            })?;

            let stamp = FrankingStamp {
                payload_blake3: decode_hex_fixed::<32>(blake3_hex)?,
                server_hmac_sha256: decode_hex_fixed::<32>(hmac_hex)?,
            };

            let actual_blake3_hex = encode_hex(blake3::hash(&reported).as_bytes());
            let commitment_ok = verify_franking_commitment(&reported, &stamp.payload_blake3);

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
                    "commitment_valid": commitment_ok,
                    "hmac_verified": valid,
                    "payload_blake3": actual_blake3_hex
                }))
            } else {
                Ok(serde_json::json!({
                    "valid": false,
                    "commitment_valid": commitment_ok,
                    "hmac_verified": false,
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
                    WorkerError::InvalidPayload("Missing password or secret".to_string())
                })?;
            let mut secret = Zeroizing::new(parse_plaintext_or_base64(secret_val)?);
            let salt_val = payload
                .get("salt")
                .ok_or_else(|| WorkerError::InvalidPayload("Missing salt".to_string()))?;
            let mut salt = Zeroizing::new(parse_key_bytes_flexible(salt_val)?);

            let m_cost_raw = payload
                .get("m")
                .or_else(|| payload.get("m_cost_kib"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing m (KiB)".to_string()))?;
            let m_cost = u32::try_from(m_cost_raw)
                .map_err(|_| WorkerError::InvalidPayload("m_cost out of u32 range".to_string()))?;
            if !(19_456..=262_144).contains(&m_cost) {
                return Err(WorkerError::InvalidPayload(
                    "m_cost must be between 19456 and 262144 KiB".to_string(),
                ));
            }
            let t_cost_raw = payload
                .get("t")
                .or_else(|| payload.get("t_cost"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing t".to_string()))?;
            let t_cost = u32::try_from(t_cost_raw)
                .map_err(|_| WorkerError::InvalidPayload("t_cost out of u32 range".to_string()))?;
            if !(2..=10).contains(&t_cost) {
                return Err(WorkerError::InvalidPayload(
                    "t_cost must be between 2 and 10".to_string(),
                ));
            }
            let p_cost_raw = payload
                .get("p")
                .or_else(|| payload.get("p_cost"))
                .and_then(|v| v.as_u64())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing p".to_string()))?;
            let p_cost = u32::try_from(p_cost_raw)
                .map_err(|_| WorkerError::InvalidPayload("p_cost out of u32 range".to_string()))?;
            if !(1..=4).contains(&p_cost) {
                return Err(WorkerError::InvalidPayload(
                    "p_cost must be between 1 and 4".to_string(),
                ));
            }

            let derived_res = derive_argon2id_raw(&secret, &salt, m_cost, t_cost, p_cost);
            zeroize_with_fence(&mut *secret);
            zeroize_with_fence(&mut *salt);
            let derived = derived_res.map_err(WorkerError::from)?;
            Ok(serde_json::json!({
                "key": encode_base64(&*derived),
                "key_hex": encode_hex(&*derived)
            }))
        }
        "seal_mailbox_hybrid" => {
            session.touch(now);
            let kind = validate_mailbox_kind(
                payload
                    .get("kind")
                    .and_then(|v| v.as_str())
                    .unwrap_or("message"),
            )?;
            let default_floor = if kind == "preview" {
                HEADER_BLOB_LEN
            } else {
                BODY_BLOB_LEN
            };
            let floor = match payload.get("floor") {
                Some(v) if !v.is_null() => {
                    let raw = v.as_u64().ok_or_else(|| {
                        WorkerError::InvalidPayload("floor must be an unsigned integer".to_string())
                    })?;
                    let parsed = usize::try_from(raw).map_err(|_| {
                        WorkerError::InvalidPayload("floor out of usize range".to_string())
                    })?;
                    if parsed > MAX_HYBRID_SEAL_FLOOR {
                        return Err(WorkerError::InvalidPayload(format!(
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
                    HybridPublicKeyBundle::from_bytes(&bundle_bytes).map_err(WorkerError::from)?;
                (bundle.key_epoch, bundle.x25519_pk, bundle.mlkem768_ek)
            } else {
                let epoch_raw = payload
                    .get("epoch")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| {
                        WorkerError::InvalidPayload("Missing or invalid integer epoch".to_string())
                    })?;
                if epoch_raw == 0 || epoch_raw > 255 {
                    return Err(WorkerError::Core(
                        elektrine_core::CoreError::InvalidKeyEpoch,
                    ));
                }
                let epoch = KeyEpoch::new(epoch_raw as u8).map_err(WorkerError::from)?;
                let x_val = payload
                    .get("x25519_pk")
                    .or_else(|| payload.get("x25519_pub"))
                    .ok_or_else(|| {
                        WorkerError::InvalidPayload("Missing x25519_pk / x25519_pub".to_string())
                    })?;
                let m_val = payload
                    .get("mlkem768_ek")
                    .or_else(|| payload.get("mlkem_ek"))
                    .ok_or_else(|| {
                        WorkerError::InvalidPayload("Missing mlkem768_ek / mlkem_ek".to_string())
                    })?;

                let x_bytes = parse_key_bytes_flexible(x_val)?;
                if x_bytes.len() != 32 {
                    return Err(WorkerError::InvalidPayload(format!(
                        "Expected 32-byte X25519 public key, found {}",
                        x_bytes.len()
                    )));
                }
                let mut x_arr = [0u8; 32];
                x_arr.copy_from_slice(&x_bytes);

                let m_bytes = parse_key_bytes_flexible(m_val)?;
                if m_bytes.len() != MLKEM768_EK_LEN {
                    return Err(WorkerError::InvalidPayload(format!(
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
                    .map_err(WorkerError::from)?;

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
                .ok_or_else(|| WorkerError::InvalidPayload("Missing issuer_pk_der".to_string()))?;
            let issuer_pk = parse_rsa_public_key(pk_b64)?;
            let issuer_pk_fp = rsa_public_key_fingerprint(&issuer_pk)?;
            let token_val = payload
                .get("token")
                .or_else(|| payload.get("msg"))
                .ok_or_else(|| WorkerError::InvalidPayload("Missing token".to_string()))?;
            let mut token_bytes = Zeroizing::new(parse_key_bytes_flexible(token_val)?);

            let mut out =
                blind_rsa_pss_sha256(&issuer_pk, &token_bytes).map_err(WorkerError::from)?;
            zeroize_with_fence(&mut *token_bytes);
            let blinding_state_id = uuid::Uuid::new_v4().to_string();
            let blinded_token_b64 = encode_base64(&out.blinded_msg);
            let em_b64 = encode_base64(&out.em);
            let r_inv_owned = Zeroizing::new(std::mem::take(&mut out.r_inv_be));
            let em_owned = std::mem::take(&mut out.em);
            session.store_rsa_token_blinding_state(
                blinding_state_id.clone(),
                r_inv_owned,
                em_owned,
                issuer_pk_fp,
                now,
            );

            Ok(serde_json::json!({
                "blinded_token": blinded_token_b64,
                "em": em_b64,
                "blinding_state_id": blinding_state_id
            }))
        }
        "unblind_rsa_token" => {
            session.touch(now);
            let pk_b64 = payload["issuer_pk_der"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing issuer_pk_der".to_string()))?;
            let issuer_pk = parse_rsa_public_key(pk_b64)?;
            let issuer_pk_fp = rsa_public_key_fingerprint(&issuer_pk)?;
            let blind_sig_val = payload
                .get("blind_sig")
                .or_else(|| payload.get("blind_signature"))
                .ok_or_else(|| WorkerError::InvalidPayload("Missing blind_sig".to_string()))?;
            let blind_sig = parse_key_bytes_flexible(blind_sig_val)?;

            if payload.get("r_inv").is_some()
                && payload
                    .get("blinding_state_id")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .is_none()
            {
                return Err(WorkerError::InvalidPayload(
                    "Direct r_inv unblinding is disabled; provide blinding_state_id".to_string(),
                ));
            }

            let state_id = payload
                .get("blinding_state_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| WorkerError::BlindingStateNotFound("missing".to_string()))?;

            let (mut r_inv_be, mut em_expected, stored_fp) = session
                .take_rsa_token_blinding_state(state_id)
                .ok_or_else(|| WorkerError::BlindingStateNotFound(state_id.to_string()))?;

            if issuer_pk_fp != stored_fp {
                zeroize_with_fence(&mut *r_inv_be);
                zeroize_with_fence(&mut *em_expected);
                return Err(WorkerError::InvalidPayload(
                    "Issuer public key does not match RSA blinding state".to_string(),
                ));
            }

            let sig_res = unblind_rsa_pss_sha256(&issuer_pk, &blind_sig, &r_inv_be, &em_expected);
            zeroize_with_fence(&mut *r_inv_be);
            zeroize_with_fence(&mut *em_expected);
            let sig_bytes = sig_res.map_err(WorkerError::from)?;
            Ok(serde_json::json!({
                "signature": encode_base64(&sig_bytes),
                "signature_hex": encode_hex(&sig_bytes)
            }))
        }
        "voprf_blind" => {
            session.touch(now);
            let input_val = payload
                .get("input")
                .ok_or_else(|| WorkerError::InvalidPayload("Missing input".to_string()))?;
            let input = Zeroizing::new(parse_plaintext_or_base64(input_val)?);

            let (blinded, state) =
                if let Some(scalar_str) = payload.get("scalar").and_then(|v| v.as_str()) {
                    let mut scalar = Zeroizing::new(parse_bytes_512(scalar_str)?);
                    let res =
                        voprf_client_blind_with_scalar(&input, &scalar).map_err(WorkerError::from);
                    zeroize_with_fence(&mut *scalar);
                    res?
                } else {
                    voprf_client_blind(&input).map_err(WorkerError::from)?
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
                WorkerError::InvalidPayload("Missing blinding_state_id".to_string())
            })?;
            let evaluated_str = payload["evaluated_element"].as_str().ok_or_else(|| {
                WorkerError::InvalidPayload("Missing evaluated_element".to_string())
            })?;
            let evaluated = parse_bytes_512(evaluated_str)?;

            let (state, mut input) = session
                .take_voprf_blinding_state(state_id)
                .ok_or_else(|| WorkerError::BlindingStateNotFound(state_id.to_string()))?;

            let output_res = voprf_client_unblind_and_finalize(&input, &state, &evaluated);
            zeroize_with_fence(&mut *input);
            let output = output_res.map_err(WorkerError::from)?;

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
                verify_optional_account_binding(payload, unlocked)?;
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
                .ok_or_else(|| WorkerError::InvalidPayload("Missing alias_index".to_string()))?;
            let alias_index = u16::try_from(alias_index_raw).map_err(|_| {
                WorkerError::InvalidPayload("alias_index out of u16 range".to_string())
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
            let alias = alias_res.map_err(WorkerError::from)?;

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
                verify_optional_account_binding(payload, unlocked)?;
                unlocked.mvk.derive_siv_alias_master_key()
            };
            let recipient_email = payload
                .get("recipient_email")
                .or_else(|| payload.get("alias"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    WorkerError::InvalidPayload("Missing recipient_email or alias".to_string())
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
            let decoded = decoded_res.map_err(WorkerError::from)?;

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
                verify_optional_account_binding(payload, unlocked)?;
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
                .ok_or_else(|| WorkerError::InvalidPayload("Missing message".to_string()))?;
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
                verify_optional_account_binding(payload, unlocked)?;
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
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing device_id".to_string()))?;
            let ciphersuite = payload.get("ciphersuite").and_then(|v| v.as_str());
            let state_b64 = payload.get("state_b64").and_then(|v| v.as_str());
            let out = session.openmls_mut(now).init_identity_with_seal(
                device_id,
                ciphersuite,
                state_b64,
                Some(&seal_ctx),
            )?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_generate_key_package" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing device_id".to_string()))?;
            let out = session
                .openmls_mut(now)
                .generate_key_package_with_seal(device_id, Some(&seal_ctx))?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_create_group" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing device_id".to_string()))?;
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing group_id".to_string()))?;
            let member_kps = parse_string_array(payload.get("member_key_packages_b64"));
            let pinned_keys = parse_optional_pinned_member_keys(payload)?;
            let out = session.openmls_mut(now).create_group_with_options(
                device_id,
                group_id,
                &member_kps,
                pinned_keys.as_ref(),
                Some(&seal_ctx),
            )?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_join_welcome" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let welcome_b64 = payload["welcome_b64"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing welcome_b64".to_string()))?;
            let expected_group_id = payload.get("expected_group_id").and_then(|v| v.as_str());
            let allow_classical = payload
                .get("allow_classical")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pinned_keys = parse_optional_pinned_member_keys(payload)?;
            let out = session.openmls_mut(now).join_welcome_with_options(
                welcome_b64,
                expected_group_id,
                allow_classical,
                pinned_keys.as_ref(),
                Some(&seal_ctx),
            )?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_commit_roster" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing device_id".to_string()))?;
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing group_id".to_string()))?;
            let add_kps = parse_string_array(payload.get("add_key_packages_b64"));
            let remove_ids = parse_string_array(payload.get("remove_device_ids"));
            let force_update = payload
                .get("force_update")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pinned_keys = parse_optional_pinned_member_keys(payload)?;
            let out = session.openmls_mut(now).commit_roster_full(
                device_id,
                group_id,
                &add_kps,
                &remove_ids,
                force_update,
                pinned_keys.as_ref(),
                Some(&seal_ctx),
            )?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_stage_commit" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing device_id".to_string()))?;
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing group_id".to_string()))?;
            let add_kps = parse_string_array(payload.get("add_key_packages_b64"));
            let remove_ids = parse_string_array(payload.get("remove_device_ids"));
            let force_update = payload
                .get("force_update")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let pinned_keys = parse_optional_pinned_member_keys(payload)?;
            let out = session.openmls_mut(now).stage_commit_roster(
                device_id,
                group_id,
                &add_kps,
                &remove_ids,
                force_update,
                pinned_keys.as_ref(),
                Some(&seal_ctx),
            )?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_merge_pending_commit" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing group_id".to_string()))?;
            let out = session
                .openmls_mut(now)
                .merge_pending_commit_with_seal(group_id, Some(&seal_ctx))?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_clear_pending_commit" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing group_id".to_string()))?;
            let out = session
                .openmls_mut(now)
                .clear_pending_commit_with_seal(group_id, Some(&seal_ctx))?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_process_message" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing group_id".to_string()))?;
            let message_b64 = payload["message_b64"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing message_b64".to_string()))?;
            let pinned_keys = parse_optional_pinned_member_keys(payload)?;
            let out = session.openmls_mut(now).process_message_with_options(
                group_id,
                message_b64,
                pinned_keys.as_ref(),
                Some(&seal_ctx),
            )?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_encrypt_application" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let device_id = payload["device_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing device_id".to_string()))?;
            let group_id = payload["group_id"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing group_id".to_string()))?;
            let mut plaintext = Zeroizing::new(parse_plaintext_or_base64(&payload["plaintext"])?);
            let out = session.openmls_mut(now).encrypt_application_with_seal(
                device_id,
                group_id,
                &plaintext,
                Some(&seal_ctx),
            );
            zeroize_with_fence(&mut *plaintext);
            let out = out?;
            serde_json::to_value(&out)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "openmls_export_state" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let state_b64 = session
                .openmls_mut(now)
                .export_snapshot_b64_with_seal(Some(&seal_ctx))?;
            Ok(serde_json::json!({
                "state_b64": state_b64,
                "sealed": true
            }))
        }
        "openmls_import_state" => {
            session.touch(now);
            let unlocked = session.unlocked_session()?;
            verify_optional_account_binding(payload, unlocked)?;
            let (seal_key, seal_aad) = unlocked.derive_openmls_state_seal_key();
            let seal_ctx = SnapshotSealContext {
                key: &seal_key,
                aad: seal_aad.as_slice(),
            };
            let state_b64 = payload["state_b64"]
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing state_b64".to_string()))?;
            let allow_classical = payload
                .get("allow_classical")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            session.openmls_mut(now).import_snapshot_b64_with_options(
                state_b64,
                allow_classical,
                Some(&seal_ctx),
            )?;
            Ok(serde_json::json!({ "imported": true }))
        }
        "shamir_split_secret" => {
            let secret_b64 = payload
                .get("secret_b64")
                .or_else(|| payload.get("secret"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing secret_b64".to_string()))?;
            let mut secret_vec = Zeroizing::new(parse_bytes_32(secret_b64)?);
            let k_u64 = payload["threshold"]
                .as_u64()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing threshold".to_string()))?;
            let n_u64 = payload["total_shards"]
                .as_u64()
                .ok_or_else(|| WorkerError::InvalidPayload("Missing total_shards".to_string()))?;
            let k = u8::try_from(k_u64)
                .map_err(|_| WorkerError::Core(elektrine_core::CoreError::ShamirSplitError))?;
            let n = u8::try_from(n_u64)
                .map_err(|_| WorkerError::Core(elektrine_core::CoreError::ShamirSplitError))?;
            let flags = payload
                .get("flags")
                .and_then(|v| v.as_u64())
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(elektrine_core::SHAMIR_FLAG_SRS_WRAPPED);
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(&*secret_vec);
            zeroize_with_fence(&mut *secret_vec);
            let shards_res = elektrine_core::shamir::split_secret(&secret, k, n, flags);
            zeroize_with_fence(&mut *secret);
            let shards = shards_res?;
            let set_id_hex = shards
                .first()
                .map(|s| {
                    s.set_id
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                })
                .unwrap_or_default();
            let mut codes: Vec<String> = shards.iter().map(|s| s.to_code().to_string()).collect();
            let resp = serde_json::json!({
                "set_id_hex": set_id_hex,
                "threshold": k,
                "total_shards": n,
                "shards": codes,
            });
            for code in &mut codes {
                zeroize_string(code);
            }
            Ok(resp)
        }
        "shamir_reconstruct_secret" => {
            let raw_shards = payload
                .get("shards")
                .and_then(|v| v.as_array())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing shards array".to_string()))?;
            let mut parsed = Vec::with_capacity(raw_shards.len());
            for item in raw_shards {
                let s = item.as_str().ok_or(WorkerError::Core(
                    elektrine_core::CoreError::InvalidShamirShard,
                ))?;
                parsed.push(elektrine_core::shamir::ShamirShard::from_code(s)?);
            }
            let secret = elektrine_core::shamir::reconstruct_secret(&parsed)?;
            Ok(serde_json::json!({
                "secret_b64": encode_base64(&*secret),
            }))
        }
        "attested_rln_commit" => {
            let secret_bytes = Zeroizing::new(
                payload
                    .get("secret_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| WorkerError::InvalidPayload("Missing secret_hex".to_string()))?
                    .as_bytes()
                    .to_vec(),
            );
            let secret_hex = std::str::from_utf8(&secret_bytes)
                .map_err(|e| WorkerError::InvalidPayload(format!("Invalid secret_hex: {e}")))?;
            let secret: Zeroizing<[u64; 4]> = Zeroizing::new(
                elektrine_core::attested_rln::hex_to_fe4(secret_hex)
                    .map_err(|e| WorkerError::InvalidPayload(format!("Invalid secret_hex: {e}")))?,
            );
            let commitment = elektrine_core::attested_rln::commit_identity(&secret);
            Ok(serde_json::json!({
                "commitment_hex": elektrine_core::attested_rln::fe4_to_hex(&commitment),
                "commitment": commitment
            }))
        }
        "attested_rln_prove" => {
            let secret_bytes = Zeroizing::new(
                payload
                    .get("secret_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| WorkerError::InvalidPayload("Missing secret_hex".to_string()))?
                    .as_bytes()
                    .to_vec(),
            );
            let secret_hex = std::str::from_utf8(&secret_bytes)
                .map_err(|e| WorkerError::InvalidPayload(format!("Invalid secret_hex: {e}")))?;
            let root_hex = payload
                .get("merkle_root_hex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    WorkerError::InvalidPayload("Missing merkle_root_hex".to_string())
                })?;
            let domain = payload
                .get("domain")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing domain".to_string()))?;
            let epoch = payload
                .get("epoch")
                .and_then(|v| v.as_str())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing epoch".to_string()))?;
            let slot = payload.get("slot").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
            let message = payload
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let sibling_hexes = parse_string_array(payload.get("merkle_siblings_hex"));
            let path_bits: Vec<bool> = payload
                .get("merkle_path_bits")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .map(|item| item.as_bool().unwrap_or(false))
                        .collect()
                })
                .unwrap_or_default();

            let secret: Zeroizing<[u64; 4]> = Zeroizing::new(
                elektrine_core::attested_rln::hex_to_fe4(secret_hex)
                    .map_err(|e| WorkerError::InvalidPayload(format!("Invalid secret_hex: {e}")))?,
            );
            let merkle_root = elektrine_core::attested_rln::hex_to_fe4(root_hex)
                .map_err(|e| WorkerError::InvalidPayload(format!("Invalid root_hex: {e}")))?;
            let mut siblings = Vec::with_capacity(sibling_hexes.len());
            for h in &sibling_hexes {
                siblings.push(elektrine_core::attested_rln::hex_to_fe4(h).map_err(|e| {
                    WorkerError::InvalidPayload(format!("Invalid sibling_hex: {e}"))
                })?);
            }
            let scope = elektrine_core::attested_rln::derive_scope(domain, epoch, slot);
            let msg_m = elektrine_core::attested_rln::hash_message(message.as_bytes());
            let mut witness = elektrine_core::attested_rln::RlnWitness {
                secret: *secret,
                merkle_siblings: siblings,
                merkle_path_bits: path_bits,
            };
            let proof_res =
                elektrine_core::attested_rln::prove_rln(&witness, &merkle_root, &scope, &msg_m);
            drop(Zeroizing::new(std::mem::take(&mut witness.secret)));
            let proof = proof_res
                .map_err(|e| WorkerError::InvalidPayload(format!("RLN prove failed: {e}")))?;
            serde_json::to_value(&proof)
                .map_err(|e| WorkerError::InternalError(format!("Serialization error: {e}")))
        }
        "attested_rln_verify" => {
            let proof_val = payload.get("proof").unwrap_or(payload);
            let proof: elektrine_core::attested_rln::AttestedRlnProof =
                match serde_json::from_value(proof_val.clone()) {
                    Ok(p) => p,
                    Err(e) => {
                        return Ok(serde_json::json!({
                            "valid": false,
                            "reason": format!("malformed_proof: {e}")
                        }));
                    }
                };
            match elektrine_core::attested_rln::verify_rln(&proof) {
                Ok(()) => Ok(serde_json::json!({
                    "valid": true,
                    "version": proof.version,
                    "nullifier_hex": elektrine_core::attested_rln::fe4_to_hex(&proof.public_inputs.nullifier),
                    "merkle_root_hex": elektrine_core::attested_rln::fe4_to_hex(&proof.public_inputs.merkle_root)
                })),
                Err(e) => Ok(serde_json::json!({
                    "valid": false,
                    "reason": format!("{e}")
                })),
            }
        }
        "attested_rln_recover_slash" => {
            let scope_x = elektrine_core::attested_rln::hex_to_fe4(
                payload
                    .get("scope_x_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        WorkerError::InvalidPayload("Missing scope_x_hex".to_string())
                    })?,
            )
            .map_err(|e| WorkerError::InvalidPayload(format!("{e}")))?;
            let nullifier = elektrine_core::attested_rln::hex_to_fe4(
                payload
                    .get("nullifier_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        WorkerError::InvalidPayload("Missing nullifier_hex".to_string())
                    })?,
            )
            .map_err(|e| WorkerError::InvalidPayload(format!("{e}")))?;
            let m1 = elektrine_core::attested_rln::hex_to_fe4(
                payload
                    .get("msg_m1_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| WorkerError::InvalidPayload("Missing msg_m1_hex".to_string()))?,
            )
            .map_err(|e| WorkerError::InvalidPayload(format!("{e}")))?;
            let y1 = elektrine_core::attested_rln::hex_to_fe4(
                payload
                    .get("share_y1_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        WorkerError::InvalidPayload("Missing share_y1_hex".to_string())
                    })?,
            )
            .map_err(|e| WorkerError::InvalidPayload(format!("{e}")))?;
            let m2 = elektrine_core::attested_rln::hex_to_fe4(
                payload
                    .get("msg_m2_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| WorkerError::InvalidPayload("Missing msg_m2_hex".to_string()))?,
            )
            .map_err(|e| WorkerError::InvalidPayload(format!("{e}")))?;
            let y2 = elektrine_core::attested_rln::hex_to_fe4(
                payload
                    .get("share_y2_hex")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        WorkerError::InvalidPayload("Missing share_y2_hex".to_string())
                    })?,
            )
            .map_err(|e| WorkerError::InvalidPayload(format!("{e}")))?;

            let secret = Zeroizing::new(
                elektrine_core::attested_rln::recover_secret_from_shares(
                    &scope_x, &nullifier, &m1, &y1, &m2, &y2,
                )
                .map_err(|e| WorkerError::InvalidPayload(format!("{e}")))?,
            );
            let commitment = elektrine_core::attested_rln::commit_identity(&secret);
            Ok(serde_json::json!({
                "slashed": true,
                "secret_hex": elektrine_core::attested_rln::fe4_to_hex(&secret),
                "commitment_hex": elektrine_core::attested_rln::fe4_to_hex(&commitment)
            }))
        }
        "epoch_chain_rotate" => {
            use elektrine_core::epoch_chain::{
                EPOCH_SECRET_RAW_LEN, IndependentEpochKeypair, wrap_epoch_secret,
            };

            let current_epoch_raw = payload
                .get("current_epoch")
                .and_then(|v| v.as_u64())
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(1);
            let current_epoch = KeyEpoch::new(current_epoch_raw)
                .map_err(|_| WorkerError::InvalidPayload("Invalid current_epoch".to_string()))?;
            let next_epoch = current_epoch
                .next()
                .map_err(|_| WorkerError::InvalidPayload("Epoch overflow".to_string()))?;

            let prev_kp =
                if let Some(b64) = payload.get("current_secret_b64").and_then(|v| v.as_str()) {
                    let mut raw = Zeroizing::new(decode_base64(b64)?);
                    let arr_res: Result<[u8; EPOCH_SECRET_RAW_LEN], _> = raw.as_slice().try_into();
                    zeroize_with_fence(&mut *raw);
                    let mut arr = Zeroizing::new(arr_res.map_err(|_| {
                        WorkerError::InvalidPayload(format!(
                            "current_secret_b64 must decode to {EPOCH_SECRET_RAW_LEN} bytes"
                        ))
                    })?);
                    let kp_res = IndependentEpochKeypair::from_entropy(current_epoch, &arr);
                    zeroize_with_fence(&mut *arr);
                    kp_res.map_err(|e| WorkerError::InternalError(format!("{e:?}")))?
                } else {
                    IndependentEpochKeypair::generate(current_epoch)
                        .map_err(|e| WorkerError::InternalError(format!("{e:?}")))?
                };

            let next_kp = IndependentEpochKeypair::generate(next_epoch)
                .map_err(|e| WorkerError::InternalError(format!("{e:?}")))?;

            let link = wrap_epoch_secret(&prev_kp, &next_kp)
                .map_err(|e| WorkerError::InternalError(format!("{e:?}")))?;

            let pub_json = serde_json::json!({
                "format": "elektrine-pqkem-pubkey-v1",
                "epoch": next_epoch.as_u8(),
                "x25519_pub": encode_base64(&next_kp.public_bundle().x25519_pk),
                "mlkem768_ek": encode_base64(&next_kp.public_bundle().mlkem768_ek)
            })
            .to_string();

            Ok(serde_json::json!({
                "prev_epoch": current_epoch.as_u8(),
                "next_epoch": next_epoch.as_u8(),
                "public_key": pub_json,
                "next_secret_b64": encode_base64(next_kp.raw_secret_bytes()),
                "wrapped_prev_link": {
                    "prev_epoch": link.prev_epoch.as_u8(),
                    "wrapped_by_epoch": link.wrapped_by_epoch.as_u8(),
                    "sealed_secret_blob": encode_base64(&link.sealed_secret_blob)
                }
            }))
        }
        "epoch_chain_unwrap" => {
            use elektrine_core::epoch_chain::{
                EPOCH_SECRET_RAW_LEN, EpochKeyChain, IndependentEpochKeypair, WrappedEpochLink,
            };

            let current_epoch_raw = payload
                .get("current_epoch")
                .and_then(|v| v.as_u64())
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing current_epoch".to_string()))?;
            let target_epoch_raw = payload
                .get("target_epoch")
                .and_then(|v| v.as_u64())
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| WorkerError::InvalidPayload("Missing target_epoch".to_string()))?;
            let cur_b64 = payload
                .get("current_secret_b64")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    WorkerError::InvalidPayload("Missing current_secret_b64".to_string())
                })?;
            let mut cur_raw = Zeroizing::new(decode_base64(cur_b64)?);
            let cur_arr_res: Result<[u8; EPOCH_SECRET_RAW_LEN], _> = cur_raw.as_slice().try_into();
            zeroize_with_fence(&mut *cur_raw);
            let mut cur_arr = Zeroizing::new(cur_arr_res.map_err(|_| {
                WorkerError::InvalidPayload(format!(
                    "current_secret_b64 must decode to {EPOCH_SECRET_RAW_LEN} bytes"
                ))
            })?);

            let current_epoch = KeyEpoch::new(current_epoch_raw)
                .map_err(|_| WorkerError::InvalidPayload("Invalid current_epoch".to_string()))?;
            let target_epoch = KeyEpoch::new(target_epoch_raw)
                .map_err(|_| WorkerError::InvalidPayload("Invalid target_epoch".to_string()))?;
            let current_kp_res = IndependentEpochKeypair::from_entropy(current_epoch, &cur_arr);
            zeroize_with_fence(&mut *cur_arr);
            let current_kp =
                current_kp_res.map_err(|e| WorkerError::InternalError(format!("{e:?}")))?;

            let mut links = Vec::new();
            if let Some(arr) = payload.get("links").and_then(|v| v.as_array()) {
                for item in arr {
                    let prev_ep = item
                        .get("prev_epoch")
                        .and_then(|v| v.as_u64())
                        .and_then(|v| u8::try_from(v).ok())
                        .ok_or_else(|| {
                            WorkerError::InvalidPayload("Invalid link prev_epoch".to_string())
                        })?;
                    let by_ep = item
                        .get("wrapped_by_epoch")
                        .and_then(|v| v.as_u64())
                        .and_then(|v| u8::try_from(v).ok())
                        .ok_or_else(|| {
                            WorkerError::InvalidPayload("Invalid link wrapped_by_epoch".to_string())
                        })?;
                    let blob_b64 = item
                        .get("sealed_secret_blob")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            WorkerError::InvalidPayload("Missing sealed_secret_blob".to_string())
                        })?;
                    links.push(WrappedEpochLink {
                        prev_epoch: KeyEpoch::new(prev_ep).map_err(|_| {
                            WorkerError::InvalidPayload("Invalid link epoch".to_string())
                        })?,
                        wrapped_by_epoch: KeyEpoch::new(by_ep).map_err(|_| {
                            WorkerError::InvalidPayload("Invalid link epoch".to_string())
                        })?,
                        sealed_secret_blob: decode_base64(blob_b64)?,
                    });
                }
            }

            let chain = EpochKeyChain::from_parts(current_kp, links);
            let recovered = chain
                .unwrap_epoch(target_epoch)
                .map_err(|e| WorkerError::InternalError(format!("{e:?}")))?;
            Ok(serde_json::json!({
                "epoch": recovered.epoch().as_u8(),
                "x25519_pub": encode_base64(&recovered.public_bundle().x25519_pk),
                "mlkem768_ek": encode_base64(&recovered.public_bundle().mlkem768_ek)
            }))
        }
        unknown => Err(WorkerError::UnknownCommand(unknown.to_string())),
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

fn parse_optional_pinned_member_keys(
    payload: &serde_json::Value,
) -> Result<Option<HashMap<String, String>>, WorkerError> {
    let raw = payload
        .get("expected_member_keys")
        .or_else(|| payload.get("pinned_signature_pks"))
        .filter(|v| !v.is_null());
    let Some(val) = raw else {
        return Ok(None);
    };
    let obj = val.as_object().ok_or_else(|| {
        WorkerError::InvalidPayload(
            "expected_member_keys / pinned_signature_pks must be a JSON object".to_string(),
        )
    })?;
    let mut map = HashMap::with_capacity(obj.len());
    for (k, v) in obj {
        let pk_str = v.as_str().ok_or_else(|| {
            WorkerError::InvalidPayload(format!(
                "Pinned signature key for '{k}' must be a base64 string"
            ))
        })?;
        map.insert(k.clone(), pk_str.to_string());
    }
    Ok(Some(map))
}

fn verify_optional_account_binding(
    payload: &serde_json::Value,
    unlocked: &UnlockedSession,
) -> Result<(), WorkerError> {
    if unlocked.account_uuid.iter().all(|&b| b == 0) {
        return Err(WorkerError::InvalidPayload(
            "All-zero unlocked account UUID is not permitted".to_string(),
        ));
    }
    for key in ["expected_account_uuid", "account_uuid", "account_id"] {
        if let Some(val) = payload.get(key)
            && !val.is_null()
        {
            let raw = val
                .as_str()
                .ok_or_else(|| WorkerError::InvalidPayload(format!("{key} must be a string")))?;
            verify_scope_matches_unlocked_account(raw, unlocked)?;
        }
    }
    Ok(())
}

fn extract_mailbox_scope_ids(
    payload: &serde_json::Value,
) -> Result<(Option<String>, String), WorkerError> {
    let account_val = payload
        .get("account_id")
        .or_else(|| payload.get("account_uuid"))
        .filter(|v| !v.is_null());
    let account_id = match account_val {
        Some(v) => {
            let s = v.as_str().ok_or_else(|| {
                WorkerError::InvalidPayload("account_id / account_uuid must be a string".into())
            })?;
            Some(s.trim().to_string())
        }
        None => None,
    };
    let mailbox_id = payload
        .get("mailbox_id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    Ok((account_id, mailbox_id))
}

type CallerHybridKeyPair = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

fn parse_optional_caller_hybrid_keys(
    payload: &serde_json::Value,
) -> Result<Option<CallerHybridKeyPair>, WorkerError> {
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
        _ => Err(WorkerError::InvalidPayload(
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
            serde_json::from_str(&dispatch_worker_rpc(&req.to_string())).unwrap();
        assert_eq!(res["ok"], true);
        assert!(res["data"]["blinded_token"].is_string());
        assert!(res["data"]["blinding_state_id"].is_string());
        assert!(res["data"].get("r_hex").is_none());
        assert!(res["data"].get("r_inv_hex").is_none());
    }

    #[test]
    fn high16_zeroize_json_value_recursively_wipes_nested_strings_and_byte_arrays() {
        let mut val = serde_json::json!({
            "password": "super-secret-password",
            "raw_bytes": [0xde, 0xad, 0xbe, 0xef],
            "nested": {
                "mvk": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "list": ["secret-item-1", "secret-item-2", 42, true]
            }
        });
        zeroize_json_value(&mut val);
        assert_eq!(val, serde_json::json!({}));
    }

    #[test]
    fn dispatch_worker_rpc_with_zeroizes_request_and_serialized_buffers() {
        // Verify zeroize_string overwrites underlying bytes in place before clear.
        let mut req_copy = serde_json::json!({
            "id": "z-1",
            "cmd": "status",
            "payload": { "secret_marker": "SENSITIVE_MARKER_XYZ_987654321" }
        })
        .to_string();
        let cap = req_copy.capacity();
        assert!(cap > 0);
        zeroize_string(&mut req_copy);
        assert!(req_copy.is_empty());

        // Verify dispatch_worker_rpc_with works on valid & invalid JSON and exposes serialized
        // response only inside the callback before zeroizing the internal buffer.
        let mut observed_ok = false;
        let ok_res: serde_json::Value = dispatch_worker_rpc_with(
            serde_json::json!({
                "id": "z-2",
                "cmd": "shamir_split_secret",
                "payload": {
                    "secret_b64": encode_base64(&[0x77u8; 32]),
                    "threshold": 2,
                    "total_shards": 3,
                    "flags": 1
                }
            })
            .to_string(),
            |serialized| {
                observed_ok = serialized.contains("\"shards\"");
                serde_json::from_str(serialized).unwrap()
            },
        );
        assert!(observed_ok);
        assert_eq!(ok_res["ok"], true);
        assert_eq!(ok_res["data"]["shards"].as_array().unwrap().len(), 3);

        let bad_res: serde_json::Value = dispatch_worker_rpc_with(
            "{\"secret\":\"SENSITIVE_INVALID_JSON".to_string(),
            |serialized| serde_json::from_str(serialized).unwrap(),
        );
        assert_eq!(bad_res["ok"], false);
        assert_eq!(bad_res["code"], "InvalidJson");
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
            serde_json::from_str(&dispatch_worker_rpc(&req_unlock.to_string())).unwrap();
        assert_eq!(u_res["ok"], true);
        let _ = req_unlock.take();

        let pub_res: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({"id": "pk1", "cmd": "get_public_bundle", "payload": {"epoch": 1}})
                .to_string(),
        ))
        .unwrap();
        assert_eq!(pub_res["ok"], true);
        let bundle_b64 = pub_res["data"]["public_bundle"].as_str().unwrap();

        let sh: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "sh",
                "cmd": "seal_header_hybrid",
                "payload": {"recipient_bundle": bundle_b64, "plaintext": "hdr-ok", "aad": "h1"}
            })
            .to_string(),
        ))
        .unwrap();
        let uh: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "uh",
                "cmd": "unseal_header_hybrid",
                "payload": {"blob": sh["data"]["blob"], "aad": "h1"}
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(uh["data"]["plaintext"], "hdr-ok");
        assert_eq!(uh["data"]["plaintext_encoding"], "utf8");

        let sb: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "sb",
                "cmd": "seal_body_hybrid",
                "payload": {"recipient_bundle": bundle_b64, "plaintext": "body-ok", "aad": "b1"}
            })
            .to_string(),
        ))
        .unwrap();
        let ub: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "ub",
                "cmd": "unseal_body_hybrid",
                "payload": {"blob": sb["data"]["blob"], "aad": "b1"}
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(ub["data"]["plaintext"], "body-ok");

        let sc: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "sc",
                "cmd": "seal_chat_hybrid",
                "payload": {"recipient_bundle": bundle_b64, "plaintext": "chat-ok", "aad": "c1"}
            })
            .to_string(),
        ))
        .unwrap();
        let uc: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "uc",
                "cmd": "unseal_chat_hybrid",
                "payload": {"frame": sc["data"]["frame"], "aad": "c1"}
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(uc["data"]["plaintext"], "chat-ok");

        let sm: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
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
        let um: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "um",
                "cmd": "unseal_mailbox_hybrid",
                "payload": {"blob": sm["data"]["blob"], "kind": "message"}
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(um["data"]["plaintext"], "blob-only-msg");

        let _ = dispatch_worker_rpc(
            &serde_json::json!({"id": "lk", "cmd": "lock", "payload": {}}).to_string(),
        );
    }

    #[test]
    fn shamir_split_and_reconstruct_rpc_roundtrip() {
        let secret = [0x42u8; 32];
        let split_res: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "ss1",
                "cmd": "shamir_split_secret",
                "payload": {
                    "secret_b64": encode_base64(&secret),
                    "threshold": 2,
                    "total_shards": 3,
                    "flags": 1
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(split_res["ok"], true);
        let shards = split_res["data"]["shards"].as_array().unwrap();
        assert_eq!(shards.len(), 3);

        let rec_res: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "sr1",
                "cmd": "shamir_reconstruct_secret",
                "payload": {
                    "shards": [shards[0], shards[2]]
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(rec_res["ok"], true);
        assert_eq!(rec_res["data"]["secret_b64"], encode_base64(&secret));
    }

    #[test]
    fn attested_rln_rpc_commit_prove_verify_and_slash_roundtrip() {
        let secret = elektrine_core::attested_rln::bytes_to_fe4(b"wasm-rln-test\0", b"alice");
        let secret_hex = elektrine_core::attested_rln::fe4_to_hex(&secret);

        let commit_res: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "rln-c1",
                "cmd": "attested_rln_commit",
                "payload": { "secret_hex": secret_hex }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(commit_res["ok"], true);
        let commitment_hex = commit_res["data"]["commitment_hex"].as_str().unwrap();
        let commitment = elektrine_core::attested_rln::hex_to_fe4(commitment_hex).unwrap();

        let (root, siblings, bits) =
            elektrine_core::attested_rln::merkle_root_and_path(&[commitment], 0).unwrap();
        let root_hex = elektrine_core::attested_rln::fe4_to_hex(&root);
        let siblings_hex: Vec<String> = siblings
            .iter()
            .map(elektrine_core::attested_rln::fe4_to_hex)
            .collect();

        let p1: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "rln-p1",
                "cmd": "attested_rln_prove",
                "payload": {
                    "secret_hex": secret_hex,
                    "merkle_root_hex": root_hex,
                    "merkle_siblings_hex": siblings_hex,
                    "merkle_path_bits": bits,
                    "domain": "any-site.example",
                    "epoch": "2026-12-07T23",
                    "slot": 0,
                    "message": "req-1"
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(p1["ok"], true);
        let proof1 = p1["data"].clone();

        let v1: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "rln-v1",
                "cmd": "attested_rln_verify",
                "payload": { "proof": proof1 }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(v1["ok"], true);
        assert_eq!(v1["data"]["valid"], true);

        let p2: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "rln-p2",
                "cmd": "attested_rln_prove",
                "payload": {
                    "secret_hex": secret_hex,
                    "merkle_root_hex": root_hex,
                    "merkle_siblings_hex": siblings_hex,
                    "merkle_path_bits": bits,
                    "domain": "any-site.example",
                    "epoch": "2026-12-07T23",
                    "slot": 0,
                    "message": "req-2"
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(p2["ok"], true);

        let pub1: elektrine_core::attested_rln::RlnPublicInputs =
            serde_json::from_value(p1["data"]["public_inputs"].clone()).unwrap();
        let pub2: elektrine_core::attested_rln::RlnPublicInputs =
            serde_json::from_value(p2["data"]["public_inputs"].clone()).unwrap();

        let slash_res: serde_json::Value = serde_json::from_str(&dispatch_worker_rpc(
            &serde_json::json!({
                "id": "rln-s1",
                "cmd": "attested_rln_recover_slash",
                "payload": {
                    "scope_x_hex": elektrine_core::attested_rln::fe4_to_hex(&pub1.scope_x),
                    "nullifier_hex": elektrine_core::attested_rln::fe4_to_hex(&pub1.nullifier),
                    "msg_m1_hex": elektrine_core::attested_rln::fe4_to_hex(&pub1.msg_m),
                    "share_y1_hex": elektrine_core::attested_rln::fe4_to_hex(&pub1.share_y),
                    "msg_m2_hex": elektrine_core::attested_rln::fe4_to_hex(&pub2.msg_m),
                    "share_y2_hex": elektrine_core::attested_rln::fe4_to_hex(&pub2.share_y)
                }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(slash_res["ok"], true);
        assert_eq!(slash_res["data"]["slashed"], true);
        assert_eq!(slash_res["data"]["secret_hex"], secret_hex);
        assert_eq!(slash_res["data"]["commitment_hex"], commitment_hex);
    }

    #[test]
    fn h14_openmls_rpc_handlers_reject_when_locked_and_enforce_account_binding() {
        let mut session = WorkerSession::new();
        let locked_cmds = [
            (
                "openmls_init_identity",
                serde_json::json!({ "device_id": "dev-locked" }),
            ),
            (
                "openmls_generate_key_package",
                serde_json::json!({ "device_id": "dev-locked" }),
            ),
            (
                "openmls_create_group",
                serde_json::json!({ "device_id": "dev-locked", "group_id": "g1" }),
            ),
            (
                "openmls_join_welcome",
                serde_json::json!({ "welcome_b64": "AAAA" }),
            ),
            (
                "openmls_commit_roster",
                serde_json::json!({ "device_id": "dev-locked", "group_id": "g1" }),
            ),
            (
                "openmls_stage_commit",
                serde_json::json!({ "device_id": "dev-locked", "group_id": "g1" }),
            ),
            (
                "openmls_merge_pending_commit",
                serde_json::json!({ "group_id": "g1" }),
            ),
            (
                "openmls_clear_pending_commit",
                serde_json::json!({ "group_id": "g1" }),
            ),
            (
                "openmls_process_message",
                serde_json::json!({ "group_id": "g1", "message_b64": "AAAA" }),
            ),
            (
                "openmls_encrypt_application",
                serde_json::json!({ "device_id": "dev-locked", "group_id": "g1", "plaintext": "hi" }),
            ),
            ("openmls_export_state", serde_json::json!({})),
            (
                "openmls_import_state",
                serde_json::json!({ "state_b64": "AAAA" }),
            ),
        ];

        for (cmd, payload) in locked_cmds {
            let env = WorkerRpcEnvelope {
                id: format!("locked-{cmd}"),
                cmd: cmd.to_string(),
                payload,
            };
            let err = dispatch_command(&mut session, &env).unwrap_err();
            assert_eq!(
                err.error_code(),
                "WorkerLocked",
                "{cmd} must fail with WorkerLocked when session is locked, got: {err:?}"
            );
        }

        // Unlock for account A, verify openmls_export_state succeeds sealed, and rejects mismatched account_uuid.
        let unlock_env = WorkerRpcEnvelope {
            id: "unlock-a".to_string(),
            cmd: "unlock_raw".to_string(),
            payload: serde_json::json!({
                "account_uuid": "11111111-1111-4111-8111-111111111111",
                "mvk": encode_base64(&[0x33u8; 32]),
                "epoch": 1
            }),
        };
        dispatch_command(&mut session, &unlock_env).unwrap();

        let export_ok = dispatch_command(
            &mut session,
            &WorkerRpcEnvelope {
                id: "exp-ok".to_string(),
                cmd: "openmls_export_state".to_string(),
                payload: serde_json::json!({
                    "account_uuid": "11111111-1111-4111-8111-111111111111"
                }),
            },
        )
        .unwrap();
        assert_eq!(export_ok["sealed"], true);

        let mismatch_err = dispatch_command(
            &mut session,
            &WorkerRpcEnvelope {
                id: "exp-mismatch".to_string(),
                cmd: "openmls_export_state".to_string(),
                payload: serde_json::json!({
                    "account_uuid": "22222222-2222-4222-8222-222222222222"
                }),
            },
        )
        .unwrap_err();
        assert_eq!(mismatch_err.error_code(), "InvalidPayload");
        assert!(
            mismatch_err
                .to_string()
                .to_ascii_lowercase()
                .contains("account"),
            "unexpected error: {mismatch_err}"
        );
    }

    #[test]
    fn epoch_chain_rotate_and_unwrap_rpc_roundtrip() {
        let mut session = WorkerSession::new();
        let seed_e1 = encode_base64(&[0x19u8; 96]);

        let rot12 = dispatch_command(
            &mut session,
            &WorkerRpcEnvelope {
                id: "rot-12".to_string(),
                cmd: "epoch_chain_rotate".to_string(),
                payload: serde_json::json!({
                    "current_epoch": 1,
                    "current_secret_b64": seed_e1
                }),
            },
        )
        .unwrap();
        assert_eq!(rot12["prev_epoch"], 1);
        assert_eq!(rot12["next_epoch"], 2);

        let rot23 = dispatch_command(
            &mut session,
            &WorkerRpcEnvelope {
                id: "rot-23".to_string(),
                cmd: "epoch_chain_rotate".to_string(),
                payload: serde_json::json!({
                    "current_epoch": 2,
                    "current_secret_b64": rot12["next_secret_b64"]
                }),
            },
        )
        .unwrap();
        assert_eq!(rot23["next_epoch"], 3);

        // Unwrap epoch 1 from epoch 3 using the two wrapped links.
        let unwr = dispatch_command(
            &mut session,
            &WorkerRpcEnvelope {
                id: "unwr-1".to_string(),
                cmd: "epoch_chain_unwrap".to_string(),
                payload: serde_json::json!({
                    "current_epoch": 3,
                    "current_secret_b64": rot23["next_secret_b64"],
                    "target_epoch": 1,
                    "links": [rot12["wrapped_prev_link"], rot23["wrapped_prev_link"]]
                }),
            },
        )
        .unwrap();
        assert_eq!(unwr["epoch"], 1);

        // With link 1->2 pruned, unwrapping epoch 1 fails closed.
        let pruned_err = dispatch_command(
            &mut session,
            &WorkerRpcEnvelope {
                id: "unwr-pruned".to_string(),
                cmd: "epoch_chain_unwrap".to_string(),
                payload: serde_json::json!({
                    "current_epoch": 3,
                    "current_secret_b64": rot23["next_secret_b64"],
                    "target_epoch": 1,
                    "links": [rot23["wrapped_prev_link"]]
                }),
            },
        );
        assert!(pruned_err.is_err());
    }
}
