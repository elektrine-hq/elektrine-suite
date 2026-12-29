use crate::crypto::b64::*;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvelopeV3 {
    pub version: u8,
    pub algorithm: String,
    pub iv: String,
    pub ciphertext: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctx_tag: Option<String>,
}

pub fn padme_padded_length(len: usize) -> usize {
    if len <= 8 {
        return 8;
    }
    let e = (usize::BITS - 1 - len.leading_zeros()) as usize;
    let s = (usize::BITS - 1 - e.leading_zeros()) as usize + 1;
    let last_bits = e - s;
    let bit_mask = (1usize << last_bits) - 1;
    (len + bit_mask) & !bit_mask
}

pub fn padme_pad(plaintext: &[u8], floor: usize) -> Vec<u8> {
    let raw_len = plaintext.len() + 4;
    let target = padme_padded_length(raw_len.max(floor));
    let mut out = vec![0u8; target];
    out[0..4].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    out[4..4 + plaintext.len()].copy_from_slice(plaintext);
    out
}

pub fn padme_unpad(padded: &[u8]) -> Result<Vec<u8>, &'static str> {
    if padded.len() < 4 {
        return Err("padded_envelope_too_short");
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    if len > padded.len() - 4 {
        return Err("padded_envelope_corrupted_length");
    }
    Ok(padded[4..4 + len].to_vec())
}

pub fn canonical_aad(aad_map: &serde_json::Map<String, serde_json::Value>) -> Vec<u8> {
    let mut keys: Vec<&String> = aad_map.keys().collect();
    keys.sort();

    let mut ordered = serde_json::Map::new();
    for k in keys {
        if let Some(v) = aad_map.get(k) {
            ordered.insert(k.clone(), v.clone());
        }
    }
    serde_json::to_vec(&serde_json::Value::Object(ordered)).unwrap_or_default()
}

pub fn envelope_v3_decrypt(
    key: &[u8; 32],
    envelope: &EnvelopeV3,
    aad: &serde_json::Value,
) -> Result<Vec<u8>, &'static str> {
    if envelope.version != 3 {
        return Err("unsupported_envelope_version");
    }

    let iv_bytes = BASE64_STANDARD
        .decode(&envelope.iv)
        .map_err(|_| "invalid_iv_base64")?;
    if iv_bytes.len() != 12 {
        return Err("invalid_iv_length");
    }

    let ct_bytes = BASE64_STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|_| "invalid_ct_base64")?;

    let aad_bytes = match aad {
        serde_json::Value::Object(map) => canonical_aad(map),
        _ => vec![],
    };

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| "invalid_key")?;
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&iv_bytes);

    if let Some(ref ctx_b64) = envelope.ctx_tag {
        if ct_bytes.len() < 16 {
            return Err("aead_ciphertext_too_short");
        }
        let ctx_raw = BASE64_STANDARD
            .decode(ctx_b64.trim())
            .map_err(|_| "invalid_ctx_tag_base64")?;
        let expected_ctx: [u8; 32] = ctx_raw.try_into().map_err(|_| "invalid_ctx_tag_length")?;
        let raw_tag: [u8; 16] = ct_bytes[ct_bytes.len() - 16..]
            .try_into()
            .map_err(|_| "invalid_raw_tag_length")?;
        elektrine_core::verify_ctx_cmt4_tag(key, &nonce_arr, &aad_bytes, &raw_tag, &expected_ctx)
            .map_err(|_| "ctx_tag_mismatch")?;
    }

    let mut padded = cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: &ct_bytes,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| "aead_decryption_failed")?;

    let unpadded = padme_unpad(&padded);
    padded.zeroize();
    unpadded
}

pub fn envelope_v3_encrypt(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &serde_json::Value,
    pad_floor: Option<usize>,
) -> Result<EnvelopeV3, &'static str> {
    let mut padded = padme_pad(plaintext, pad_floor.unwrap_or(512));

    let aad_bytes = match aad {
        serde_json::Value::Object(map) => canonical_aad(map),
        _ => vec![],
    };

    let mut iv = [0u8; 12];
    crate::crypto::b64::fill_csprng(&mut iv);

    let cipher = match Aes256Gcm::new_from_slice(key) {
        Ok(c) => c,
        Err(_) => {
            padded.zeroize();
            return Err("invalid_key");
        }
    };
    let ct_res = cipher.encrypt(
        &Nonce::from(iv),
        Payload {
            msg: &padded,
            aad: &aad_bytes,
        },
    );
    padded.zeroize();
    let ciphertext = ct_res.map_err(|_| "aead_encryption_failed")?;
    let raw_tag: [u8; 16] = ciphertext
        .get(ciphertext.len().saturating_sub(16)..)
        .and_then(|s| s.try_into().ok())
        .ok_or("aead_encryption_failed")?;
    let ctx_tag = elektrine_core::compute_ctx_cmt4_tag(key, &iv, &aad_bytes, &raw_tag);

    Ok(EnvelopeV3 {
        version: 3,
        algorithm: "AES-GCM".to_string(),
        iv: BASE64_STANDARD.encode(iv),
        ciphertext: BASE64_STANDARD.encode(ciphertext),
        ctx_tag: Some(BASE64_STANDARD.encode(ctx_tag)),
    })
}
