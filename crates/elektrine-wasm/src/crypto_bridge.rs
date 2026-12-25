use crate::WorkerError;
use data_encoding::{BASE64, HEXLOWER, HEXLOWER_PERMISSIVE};
use elektrine_core::{
    BodyBlob, CAS_CHUNK_LEN, CAS_CHUNK_OVERHEAD, CasChunk, ChatFrame, FrankingStamp, HeaderBlob,
    HybridPublicKeyBundle, HybridSecretKeyBundle, KeyEpoch, Zeroizing, seal_body_blob_hybrid,
    seal_cas_chunk_into, seal_chat_frame_hybrid, seal_header_blob_hybrid, unseal_body_blob_hybrid,
    unseal_cas_chunk as core_unseal_cas_chunk, unseal_chat_frame_hybrid, unseal_header_blob_hybrid,
    verify_franking_stamp, zeroize_with_fence,
};
use rsa::PublicKey;
use rsa::pkcs1::DecodeRsaPublicKey;
use rsa::pkcs8::{DecodePublicKey, EncodePublicKey};
use uuid::Uuid;

pub fn encode_base64(data: &[u8]) -> String {
    BASE64.encode(data)
}

pub fn decode_base64(s: &str) -> Result<Vec<u8>, WorkerError> {
    BASE64
        .decode(s.trim().as_bytes())
        .map_err(|e| WorkerError::InvalidPayload(format!("Base64 decoding failed: {e}")))
}

pub fn encode_hex(data: &[u8]) -> String {
    HEXLOWER.encode(data)
}

pub fn decode_hex(s: &str) -> Result<Vec<u8>, WorkerError> {
    HEXLOWER_PERMISSIVE
        .decode(s.trim().as_bytes())
        .map_err(|e| WorkerError::InvalidPayload(format!("Hex decoding failed: {e}")))
}

pub fn decode_hex_fixed<const N: usize>(s: &str) -> Result<[u8; N], WorkerError> {
    let mut bytes = Zeroizing::new(decode_hex(s)?);
    if bytes.len() != N {
        zeroize_with_fence(&mut *bytes);
        return Err(WorkerError::InvalidPayload(format!(
            "Expected {N} bytes in hex, found {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&bytes);
    zeroize_with_fence(&mut *bytes);
    Ok(out)
}

pub fn parse_bytes_fixed<const N: usize>(s: &str) -> Result<[u8; N], WorkerError> {
    let clean = s.trim();
    if let Some(hex_part) = clean.strip_prefix("hex:") {
        return decode_hex_fixed::<N>(hex_part.trim());
    }
    if let Some(b64_part) = clean.strip_prefix("base64:") {
        let mut bytes = Zeroizing::new(decode_base64(b64_part.trim())?);
        if bytes.len() != N {
            zeroize_with_fence(&mut *bytes);
            return Err(WorkerError::InvalidPayload(format!(
                "Expected {N} bytes in Base64, found {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes);
        zeroize_with_fence(&mut *bytes);
        return Ok(out);
    }
    if clean.len() == N * 2 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        decode_hex_fixed::<N>(clean)
    } else {
        let mut bytes = Zeroizing::new(decode_base64(clean)?);
        if bytes.len() != N {
            zeroize_with_fence(&mut *bytes);
            return Err(WorkerError::InvalidPayload(format!(
                "Expected {N} bytes in Base64, found {}",
                bytes.len()
            )));
        }
        let mut out = [0u8; N];
        out.copy_from_slice(&bytes);
        zeroize_with_fence(&mut *bytes);
        Ok(out)
    }
}

pub fn parse_bytes_32(s: &str) -> Result<[u8; 32], WorkerError> {
    parse_bytes_fixed::<32>(s)
}

pub fn parse_bytes_64(s: &str) -> Result<[u8; 64], WorkerError> {
    parse_bytes_fixed::<64>(s)
}

pub fn parse_bytes_512(s: &str) -> Result<[u8; 512], WorkerError> {
    parse_bytes_fixed::<512>(s)
}

pub fn parse_uuid(s: &str) -> Result<[u8; 16], WorkerError> {
    let clean = s.trim();
    if let Ok(parsed) = Uuid::parse_str(clean) {
        return Ok(*parsed.as_bytes());
    }
    if clean.len() == 32 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return decode_hex_fixed::<16>(clean);
    }
    Err(WorkerError::InvalidPayload(format!(
        "Invalid UUID or 16-byte hex representation: '{clean}'"
    )))
}

pub fn format_uuid(bytes: &[u8; 16]) -> String {
    Uuid::from_bytes(*bytes).to_string()
}

pub fn parse_rsa_public_key(der_b64: &str) -> Result<PublicKey, WorkerError> {
    let der = decode_base64(der_b64)?;
    if let Ok(pk) = PublicKey::from_pkcs1_der(&der) {
        return Ok(pk);
    }
    if let Ok(pk) = PublicKey::from_public_key_der(&der) {
        return Ok(pk);
    }
    Err(WorkerError::InvalidPayload(
        "Invalid RSA public key DER encoding (neither PKCS#1 nor PKCS#8 format)".to_string(),
    ))
}

pub fn rsa_public_key_fingerprint(pk: &PublicKey) -> Result<[u8; 32], WorkerError> {
    let spki = pk.to_public_key_der().map_err(|e| {
        WorkerError::InternalError(format!(
            "Failed to encode RSA SPKI DER for fingerprint: {e}"
        ))
    })?;
    Ok(*blake3::hash(spki.as_bytes()).as_bytes())
}

pub fn parse_plaintext_or_base64(val: &serde_json::Value) -> Result<Vec<u8>, WorkerError> {
    match val {
        serde_json::Value::Object(map) => {
            if let Some(b64) = map.get("base64").and_then(|v| v.as_str()) {
                decode_base64(b64.trim())
            } else if let Some(utf8) = map.get("utf8").and_then(|v| v.as_str()) {
                Ok(utf8.as_bytes().to_vec())
            } else {
                Err(WorkerError::InvalidPayload(
                    "Expected object with 'base64' or 'utf8' field".to_string(),
                ))
            }
        }
        serde_json::Value::Array(arr) => {
            let mut bytes = Zeroizing::new(Vec::with_capacity(arr.len()));
            for v in arr {
                if let Some(b) = v.as_u64()
                    && b <= 255
                {
                    bytes.push(b as u8);
                    continue;
                }
                zeroize_with_fence(&mut *bytes);
                return Err(WorkerError::InvalidPayload(
                    "Expected byte array in range 0..=255".to_string(),
                ));
            }
            Ok(std::mem::take(&mut *bytes))
        }
        serde_json::Value::String(s) => {
            if let Some(rest) = s.strip_prefix("base64:") {
                decode_base64(rest.trim())
            } else {
                Ok(s.as_bytes().to_vec())
            }
        }
        serde_json::Value::Null => Ok(Vec::new()),
        _ => Err(WorkerError::InvalidPayload(
            "Expected string or Base64 payload".to_string(),
        )),
    }
}

pub fn parse_optional_aad(val: &Option<serde_json::Value>) -> Result<Option<Vec<u8>>, WorkerError> {
    match val {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => {
            if let Some(rest) = s.strip_prefix("base64:") {
                Ok(Some(decode_base64(rest.trim())?))
            } else {
                Ok(Some(s.as_bytes().to_vec()))
            }
        }
        Some(serde_json::Value::Array(arr)) => {
            let mut bytes = Zeroizing::new(Vec::with_capacity(arr.len()));
            for v in arr {
                if let Some(b) = v.as_u64()
                    && b <= 255
                {
                    bytes.push(b as u8);
                    continue;
                }
                zeroize_with_fence(&mut *bytes);
                return Err(WorkerError::InvalidPayload(
                    "Expected AAD byte array in range 0..=255".to_string(),
                ));
            }
            Ok(Some(std::mem::take(&mut *bytes)))
        }
        Some(serde_json::Value::Object(map)) => {
            if let Some(b64) = map.get("base64").and_then(|v| v.as_str()) {
                return Ok(Some(decode_base64(b64.trim())?));
            }
            if let Some(utf8) = map.get("utf8").and_then(|v| v.as_str()) {
                return Ok(Some(utf8.as_bytes().to_vec()));
            }
            if !map.is_empty() {
                let mut bytes = Vec::with_capacity(map.len());
                let mut all_indexed = true;
                for idx in 0..map.len() {
                    if let Some(b) = map.get(&idx.to_string()).and_then(|v| v.as_u64())
                        && b <= 255
                    {
                        bytes.push(b as u8);
                    } else {
                        all_indexed = false;
                        break;
                    }
                }
                if all_indexed {
                    return Ok(Some(bytes));
                }
            } else {
                return Ok(Some(Vec::new()));
            }
            Err(WorkerError::InvalidPayload(
                "Expected string or Uint8Array AAD".to_string(),
            ))
        }
        Some(_) => Err(WorkerError::InvalidPayload(
            "Expected string or Uint8Array AAD".to_string(),
        )),
    }
}

pub fn parse_key_bytes_flexible(val: &serde_json::Value) -> Result<Vec<u8>, WorkerError> {
    match val {
        serde_json::Value::String(s) => {
            let clean = s.trim();
            if let Some(rest) = clean.strip_prefix("base64:") {
                return decode_base64(rest.trim());
            }
            if let Some(rest) = clean.strip_prefix("hex:") {
                return decode_hex(rest.trim());
            }
            if clean.len() % 2 == 0
                && !clean.is_empty()
                && clean.chars().all(|c| c.is_ascii_hexdigit())
                && matches!(clean.len(), 64 | 128 | 4800)
            {
                return decode_hex(clean);
            }
            decode_base64(clean)
        }
        serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
            parse_plaintext_or_base64(val)
        }
        _ => Err(WorkerError::InvalidPayload(
            "Expected Base64/hex string or byte array key".to_string(),
        )),
    }
}

pub fn seal_header_hybrid(
    recipient_bundle_b64: &str,
    plaintext: &[u8],
    aad: Option<&[u8]>,
) -> Result<String, WorkerError> {
    let bundle_bytes = decode_base64(recipient_bundle_b64)?;
    let bundle = HybridPublicKeyBundle::from_bytes(&bundle_bytes).map_err(WorkerError::from)?;
    let blob = seal_header_blob_hybrid(&bundle, plaintext, aad.unwrap_or(b""))
        .map_err(WorkerError::from)?;
    Ok(encode_base64(blob.as_bytes()))
}

pub fn unseal_header_hybrid_blob(
    sk_bundle: &HybridSecretKeyBundle,
    blob: &HeaderBlob,
    aad: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    unseal_header_blob_hybrid(sk_bundle, blob, aad.unwrap_or(b"")).map_err(WorkerError::from)
}

pub fn unseal_header_hybrid(
    sk_bundle: &HybridSecretKeyBundle,
    blob_b64: &str,
    aad: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    let blob_bytes = decode_base64(blob_b64)?;
    let blob = HeaderBlob::from_slice(&blob_bytes).map_err(WorkerError::from)?;
    unseal_header_hybrid_blob(sk_bundle, &blob, aad)
}

pub fn seal_body_hybrid(
    recipient_bundle_b64: &str,
    plaintext: &[u8],
    aad: Option<&[u8]>,
) -> Result<String, WorkerError> {
    let bundle_bytes = decode_base64(recipient_bundle_b64)?;
    let bundle = HybridPublicKeyBundle::from_bytes(&bundle_bytes).map_err(WorkerError::from)?;
    let blob =
        seal_body_blob_hybrid(&bundle, plaintext, aad.unwrap_or(b"")).map_err(WorkerError::from)?;
    Ok(encode_base64(blob.as_bytes()))
}

pub fn unseal_body_hybrid_blob(
    sk_bundle: &HybridSecretKeyBundle,
    blob: &BodyBlob,
    aad: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    unseal_body_blob_hybrid(sk_bundle, blob, aad.unwrap_or(b"")).map_err(WorkerError::from)
}

pub fn unseal_body_hybrid(
    sk_bundle: &HybridSecretKeyBundle,
    blob_b64: &str,
    aad: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    let blob_bytes = decode_base64(blob_b64)?;
    let blob = BodyBlob::from_slice(&blob_bytes).map_err(WorkerError::from)?;
    unseal_body_hybrid_blob(sk_bundle, &blob, aad)
}

pub fn seal_chat_hybrid(
    recipient_bundle_b64: &str,
    plaintext: &[u8],
    aad: Option<&[u8]>,
) -> Result<String, WorkerError> {
    let bundle_bytes = decode_base64(recipient_bundle_b64)?;
    let bundle = HybridPublicKeyBundle::from_bytes(&bundle_bytes).map_err(WorkerError::from)?;
    let frame = seal_chat_frame_hybrid(&bundle, plaintext, aad.unwrap_or(b""))
        .map_err(WorkerError::from)?;
    Ok(encode_base64(frame.as_bytes()))
}

pub fn unseal_chat_hybrid_frame(
    sk_bundle: &HybridSecretKeyBundle,
    frame: &ChatFrame,
    aad: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    unseal_chat_frame_hybrid(sk_bundle, frame, aad.unwrap_or(b"")).map_err(WorkerError::from)
}

pub fn unseal_chat_hybrid(
    sk_bundle: &HybridSecretKeyBundle,
    frame_b64: &str,
    aad: Option<&[u8]>,
) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    let frame_bytes = decode_base64(frame_b64)?;
    let frame = ChatFrame::from_slice(&frame_bytes).map_err(WorkerError::from)?;
    unseal_chat_hybrid_frame(sk_bundle, &frame, aad)
}

pub fn seal_cas_chunk_binary(
    epoch: u8,
    cas_master_seed: &[u8; 32],
    account_uuid: &[u8; 16],
    chunk_id: &[u8; 16],
    chunk_index: u32,
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 32]), WorkerError> {
    let key_epoch = KeyEpoch::new(epoch).map_err(WorkerError::from)?;
    let mut scratch_frame = Zeroizing::new(vec![0u8; CAS_CHUNK_LEN - CAS_CHUNK_OVERHEAD]);
    let mut out_chunk = CasChunk::zeroed();

    let seal_res = seal_cas_chunk_into(
        key_epoch,
        cas_master_seed,
        account_uuid,
        chunk_id,
        chunk_index,
        plaintext,
        &mut scratch_frame,
        &mut out_chunk,
    );
    zeroize_with_fence(&mut *scratch_frame);
    seal_res.map_err(WorkerError::from)?;

    let chunk_bytes = out_chunk.as_bytes();
    let blake3_hash = *blake3::hash(chunk_bytes).as_bytes();
    Ok((chunk_bytes.to_vec(), blake3_hash))
}

pub fn seal_cas_chunk(
    epoch: u8,
    cas_master_seed: &[u8; 32],
    account_uuid: &[u8; 16],
    chunk_id: &[u8; 16],
    chunk_index: u32,
    plaintext: &[u8],
) -> Result<(String, String), WorkerError> {
    let (chunk_bytes, blake3_hash) = seal_cas_chunk_binary(
        epoch,
        cas_master_seed,
        account_uuid,
        chunk_id,
        chunk_index,
        plaintext,
    )?;
    let ciphertext_blake3 = encode_hex(&blake3_hash);
    let chunk_b64 = encode_base64(&chunk_bytes);
    Ok((chunk_b64, ciphertext_blake3))
}

pub fn unseal_cas_chunk_binary(
    cas_master_seed: &[u8; 32],
    account_uuid: &[u8; 16],
    chunk_id: &[u8; 16],
    chunk_index: u32,
    chunk_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    let chunk = CasChunk::from_slice(chunk_bytes).map_err(WorkerError::from)?;
    core_unseal_cas_chunk(cas_master_seed, account_uuid, chunk_id, chunk_index, &chunk)
        .map_err(WorkerError::from)
}

pub fn unseal_cas_chunk(
    cas_master_seed: &[u8; 32],
    account_uuid: &[u8; 16],
    chunk_id: &[u8; 16],
    chunk_index: u32,
    chunk_b64: &str,
) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
    let chunk_bytes = decode_base64(chunk_b64)?;
    unseal_cas_chunk_binary(
        cas_master_seed,
        account_uuid,
        chunk_id,
        chunk_index,
        &chunk_bytes,
    )
}

pub fn verify_franking(
    server_hmac_key: &[u8; 32],
    sender_origin_hash: &[u8; 32],
    reported_payload: &[u8],
    stamp: &FrankingStamp,
) -> bool {
    verify_franking_stamp(server_hmac_key, sender_origin_hash, reported_payload, stamp)
}

pub fn verify_franking_commitment(reported_payload: &[u8], expected_blake3: &[u8; 32]) -> bool {
    blake3::hash(reported_payload) == blake3::Hash::from_bytes(*expected_blake3)
}
