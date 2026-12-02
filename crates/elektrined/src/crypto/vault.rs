use crate::crypto::b64::*;
use crate::crypto::envelope::canonical_aad;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use ring::pbkdf2;
use serde::{Deserialize, Serialize};
use std::num::NonZeroU32;
use zeroize::Zeroize;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WrappedDek {
    pub version: u8,
    pub algorithm: String,
    pub kdf: String,
    #[serde(default)]
    pub salt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opaque_version: Option<u8>,
    pub iv: String,
    pub ciphertext: String,
}

fn extract_mdk_bytes(mut plain: Vec<u8>) -> Result<[u8; 32], &'static str> {
    let mdk_slice = if plain.len() == 32 {
        &plain[..]
    } else if plain.len() >= 36 {
        let embedded_len = u32::from_be_bytes([plain[0], plain[1], plain[2], plain[3]]) as usize;
        if embedded_len == 32 {
            &plain[4..36]
        } else {
            plain.zeroize();
            return Err("invalid_mdk_length");
        }
    } else {
        plain.zeroize();
        return Err("invalid_mdk_length");
    };

    let mut mdk = [0u8; 32];
    mdk.copy_from_slice(mdk_slice);
    plain.zeroize();
    Ok(mdk)
}

pub fn unwrap_mdk(vault_kek: &[u8; 32], wrapped: &WrappedDek) -> Result<[u8; 32], &'static str> {
    if wrapped.version != 3 {
        return Err("unsupported_wrapped_dek_version");
    }

    let iv_bytes = BASE64_STANDARD
        .decode(&wrapped.iv)
        .map_err(|_| "invalid_iv_base64")?;
    if iv_bytes.len() != 12 {
        return Err("invalid_iv_length");
    }

    let ct_bytes = BASE64_STANDARD
        .decode(&wrapped.ciphertext)
        .map_err(|_| "invalid_ciphertext_base64")?;

    let cipher = Aes256Gcm::new_from_slice(vault_kek).map_err(|_| "invalid_kek")?;
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&iv_bytes);
    let nonce = Nonce::from(nonce_arr);

    let prod_aad = if wrapped.kdf.eq_ignore_ascii_case("opaque-export") {
        serde_json::to_vec(&serde_json::json!([
            "elektrine:vault-mdk",
            wrapped.version,
            wrapped.kdf,
            wrapped.opaque_version.unwrap_or(1)
        ]))
        .unwrap_or_default()
    } else {
        serde_json::to_vec(&serde_json::json!([
            "elektrine:vault-mdk",
            wrapped.version,
            wrapped.kdf,
            wrapped.salt
        ]))
        .unwrap_or_default()
    };

    if let Ok(plain) = cipher.decrypt(
        &nonce,
        Payload {
            msg: &ct_bytes,
            aad: &prod_aad,
        },
    ) {
        return extract_mdk_bytes(plain);
    }

    let legacy_aad_obj = serde_json::json!({
        "purpose": "account-key",
        "salt": wrapped.salt,
        "v": wrapped.version
    });
    let legacy_aad = legacy_aad_obj
        .as_object()
        .map(canonical_aad)
        .unwrap_or_default();

    let plain = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &ct_bytes,
                aad: &legacy_aad,
            },
        )
        .map_err(|_| "unwrap_mdk_decryption_failed")?;

    extract_mdk_bytes(plain)
}

pub fn unwrap_mdk_with_pbkdf2(
    secret: &str,
    wrapped: &WrappedDek,
    iterations: Option<u32>,
) -> Result<[u8; 32], &'static str> {
    let salt_bytes = BASE64_STANDARD
        .decode(&wrapped.salt)
        .map_err(|_| "invalid_salt_base64")?;
    let iv_bytes = BASE64_STANDARD
        .decode(&wrapped.iv)
        .map_err(|_| "invalid_iv_base64")?;
    if iv_bytes.len() != 12 {
        return Err("invalid_iv_length");
    }
    let ct_bytes = BASE64_STANDARD
        .decode(&wrapped.ciphertext)
        .map_err(|_| "invalid_ciphertext_base64")?;

    const MIN_PBKDF2_ITERATIONS: u32 = 100_000;
    const MAX_PBKDF2_ITERATIONS: u32 = 2_000_000;
    let raw_iters = iterations.unwrap_or(600_000);
    if !(MIN_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&raw_iters) {
        return Err("invalid_pbkdf2_iterations");
    }
    let iters = NonZeroU32::new(raw_iters).ok_or("invalid_pbkdf2_iterations")?;
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iters,
        &salt_bytes,
        secret.as_bytes(),
        &mut key,
    );

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| "invalid_kek")?;
    key.zeroize();

    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&iv_bytes);
    let plain = cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: &ct_bytes,
                aad: &[],
            },
        )
        .map_err(|_| "unwrap_mdk_decryption_failed")?;

    extract_mdk_bytes(plain)
}

pub fn unwrap_bytes_with_master_email_key(
    email_key: &[u8; 32],
    payload: &serde_json::Value,
    fallback_kind: &str,
) -> Result<Vec<u8>, String> {
    let parsed_from_str;
    let obj = if let Some(map) = payload.as_object() {
        map
    } else if let Some(raw_str) = payload.as_str() {
        parsed_from_str = serde_json::from_str::<serde_json::Value>(raw_str)
            .map_err(|e| format!("invalid_key_wrap_json: {e}"))?;
        parsed_from_str
            .as_object()
            .ok_or_else(|| "key_wrap_not_object".to_string())?
    } else {
        return Err("key_wrap_not_object".to_string());
    };

    let iv_b64 = obj
        .get("iv")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing_wrap_iv".to_string())?;
    let ct_b64 = obj
        .get("ciphertext")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing_wrap_ciphertext".to_string())?;

    let iv_bytes = BASE64_STANDARD
        .decode(iv_b64.trim())
        .map_err(|_| "invalid_wrap_iv_base64".to_string())?;
    if iv_bytes.len() != 12 {
        return Err("invalid_wrap_iv_length".to_string());
    }
    let ct_bytes = BASE64_STANDARD
        .decode(ct_b64.trim())
        .map_err(|_| "invalid_wrap_ciphertext_base64".to_string())?;

    let version = obj.get("version").and_then(|v| v.as_u64()).unwrap_or(1);
    let aad_bytes = if version >= 2 {
        if let Some(aad_map) = obj.get("aad_context").and_then(|v| v.as_object()) {
            let purpose_ok = aad_map.get("purpose").and_then(|v| v.as_str())
                == Some("elektrine-private-mailbox-key-wrap");
            let kind_ok = aad_map.get("kind").and_then(|v| v.as_str()) == Some(fallback_kind);
            if !purpose_ok || !kind_ok {
                return Err("master_key_unwrap_aad_mismatch".to_string());
            }
            canonical_aad(aad_map)
        } else {
            let synth = serde_json::json!({
                "algorithm": "AES-GCM",
                "kdf": "master",
                "kind": fallback_kind,
                "purpose": "elektrine-private-mailbox-key-wrap",
                "unlock_mode": "master",
                "version": 2
            });
            synth.as_object().map(canonical_aad).unwrap_or_default()
        }
    } else {
        Vec::new()
    };

    let cipher =
        Aes256Gcm::new_from_slice(email_key).map_err(|_| "invalid_email_key".to_string())?;
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&iv_bytes);

    cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: &ct_bytes,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| "master_key_unwrap_failed".to_string())
}

pub fn wrap_bytes_with_master_email_key(
    email_key: &[u8; 32],
    plaintext: &[u8],
    kind: &str,
) -> Result<serde_json::Value, String> {
    let mut iv = [0u8; 12];
    getrandom::fill(&mut iv).map_err(|_| "entropy_unavailable".to_string())?;

    let aad_context = serde_json::json!({
        "algorithm": "AES-GCM",
        "kdf": "master",
        "kind": kind,
        "purpose": "elektrine-private-mailbox-key-wrap",
        "unlock_mode": "master",
        "version": 2
    });
    let aad_bytes = aad_context
        .as_object()
        .map(canonical_aad)
        .unwrap_or_default();

    let cipher =
        Aes256Gcm::new_from_slice(email_key).map_err(|_| "invalid_email_key".to_string())?;
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: plaintext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| "master_key_wrap_failed".to_string())?;

    Ok(serde_json::json!({
        "version": 2,
        "algorithm": "AES-GCM",
        "kdf": "master",
        "unlock_mode": "master",
        "aad_context": aad_context,
        "iv": BASE64_STANDARD.encode(iv),
        "ciphertext": BASE64_STANDARD.encode(ciphertext),
    }))
}

const DEFAULT_MONARCH_IDENTITY_AAD: &[u8] =
    b"{\"algorithm\":\"AES-GCM\",\"kdf\":\"master\",\"purpose\":\"elektrine-monarch-identity-v1\",\"version\":1}";

pub fn decrypt_monarch_identity_username(
    mdk: &[u8; 32],
    envelope: &serde_json::Value,
) -> Option<String> {
    let mut key_bytes = crate::crypto::kdf::derive_feature_subkey(mdk, "monarch_identity");
    let out = decrypt_monarch_identity_username_with_subkey(&key_bytes, envelope);
    key_bytes.zeroize();
    out
}

pub fn decrypt_monarch_identity_username_with_subkey(
    subkey: &[u8; 32],
    envelope: &serde_json::Value,
) -> Option<String> {
    let parsed_from_str;
    let obj = if let Some(map) = envelope.as_object() {
        map
    } else {
        let raw_str = envelope.as_str()?;
        parsed_from_str = serde_json::from_str::<serde_json::Value>(raw_str.trim()).ok()?;
        parsed_from_str.as_object()?
    };

    let iv_b64 = obj.get("iv")?.as_str()?;
    let ct_b64 = obj.get("ciphertext")?.as_str()?;

    let iv_bytes = BASE64_STANDARD.decode(iv_b64.trim()).ok()?;
    if iv_bytes.len() != 12 {
        return None;
    }
    let ct_bytes = BASE64_STANDARD.decode(ct_b64.trim()).ok()?;
    if ct_bytes.len() < 16 {
        return None;
    }

    let version = obj.get("version").and_then(|v| v.as_u64()).unwrap_or(1);

    let aad_bytes: Vec<u8> = if version >= 2 {
        let mut map = serde_json::Map::new();
        map.insert(
            "purpose".to_string(),
            serde_json::Value::String("elektrine-monarch-identity-v1".to_string()),
        );
        if version >= 3 {
            map.insert("v".to_string(), serde_json::Value::Number(version.into()));
        }
        canonical_aad(&map)
    } else {
        match obj.get("aad_context") {
            None | Some(serde_json::Value::Null) => DEFAULT_MONARCH_IDENTITY_AAD.to_vec(),
            Some(serde_json::Value::Object(map)) => {
                if map.get("purpose").and_then(|v| v.as_str())
                    != Some("elektrine-monarch-identity-v1")
                {
                    return None;
                }
                canonical_aad(map)
            }
            Some(_) => return None,
        }
    };

    let cipher = Aes256Gcm::new_from_slice(subkey).ok()?;

    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&iv_bytes);

    let mut plaintext = cipher
        .decrypt(
            &Nonce::from(nonce_arr),
            Payload {
                msg: &ct_bytes,
                aad: &aad_bytes,
            },
        )
        .ok()?;

    let json_slice: &[u8] = if version >= 3 {
        if plaintext.len() < 4 {
            plaintext.zeroize();
            return None;
        }
        let payload_len =
            u32::from_be_bytes([plaintext[0], plaintext[1], plaintext[2], plaintext[3]]) as usize;
        if payload_len > plaintext.len() - 4 {
            plaintext.zeroize();
            return None;
        }
        let mut pad_or = 0u8;
        for &b in &plaintext[4 + payload_len..] {
            pad_or |= b;
        }
        if pad_or != 0 {
            plaintext.zeroize();
            return None;
        }
        &plaintext[4..4 + payload_len]
    } else {
        &plaintext
    };

    let parsed = serde_json::from_slice::<serde_json::Value>(json_slice).ok();
    plaintext.zeroize();
    let parsed = parsed?;

    parsed
        .get("username")
        .and_then(|u| u.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}
