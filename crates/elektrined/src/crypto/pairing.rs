use crate::crypto::b64::*;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use hkdf::Hkdf;
use ring::agreement::{ECDH_P256, EphemeralPrivateKey, UnparsedPublicKey, agree_ephemeral};
use ring::pbkdf2;
use ring::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::num::NonZeroU32;
use zeroize::{Zeroize, Zeroizing};

pub struct BrowserPairingMaterial {
    pub pairing_id: String,
    pub pairing_secret: String,
    pub secret_hash: String,
    pub code_digits: String,
    pub public_key_b64: String,
    pub code_commit: String,
    private_key: Option<EphemeralPrivateKey>,
}

impl Drop for BrowserPairingMaterial {
    fn drop(&mut self) {
        self.pairing_secret.zeroize();
        self.code_digits.zeroize();
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedBrowserPayload {
    pub browser_pk: String,
    pub iv: String,
    pub ciphertext: String,
}

#[derive(Clone, PartialEq, Eq, Zeroize)]
pub struct UnsealedBrowserBundle {
    pub mdk: Option<[u8; 32]>,
    pub username: Option<String>,
}

impl std::fmt::Debug for UnsealedBrowserBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnsealedBrowserBundle")
            .field("mdk", &self.mdk.as_ref().map(|_| "[REDACTED]"))
            .field("username", &self.username)
            .finish()
    }
}

impl Drop for UnsealedBrowserBundle {
    fn drop(&mut self) {
        if let Some(ref mut mdk) = self.mdk {
            mdk.zeroize();
        }
        if let Some(ref mut u) = self.username {
            u.zeroize();
        }
    }
}

#[derive(Serialize, Deserialize)]
struct UnsealedVaultPayload {
    v: u8,
    mdk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    username: Option<String>,
}

pub fn compute_secret_hash(pairing_secret: &str) -> String {
    let digest = Sha256::digest(pairing_secret.as_bytes());
    data_encoding::HEXLOWER.encode(&digest)
}

pub const PAIRING_CODE_PBKDF2_ITERS: u32 = 100_000;

pub fn compute_code_commit(pairing_id: &str, public_key_b64: &str, code_digits: &str) -> String {
    let salt = format!("elektrined-pair-code-v2:{pairing_id}:{public_key_b64}");
    let mut out = [0u8; 16];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PAIRING_CODE_PBKDF2_ITERS).expect("non-zero iterations"),
        salt.as_bytes(),
        code_digits.as_bytes(),
        &mut out,
    );
    data_encoding::HEXLOWER.encode(&out)
}

pub fn compute_pk_sas(pairing_id: &str, public_key_b64: &str) -> String {
    let digest = Sha256::digest(
        format!(
            "elektrined-pair-pk-sas-v1:{pairing_id}:{}",
            public_key_b64.trim()
        )
        .as_bytes(),
    );
    let hex = data_encoding::HEXUPPER.encode(&digest[..6]);
    format!("{}-{}-{}", &hex[0..4], &hex[4..8], &hex[8..12])
}

pub fn format_verification_code(code_digits: &str) -> String {
    if code_digits.len() == 6 {
        format!("{}-{}", &code_digits[..3], &code_digits[3..])
    } else {
        code_digits.to_string()
    }
}

fn derive_seal_key(
    shared_secret: &[u8],
    pairing_id: &str,
    daemon_pk_b64: &str,
    browser_pk_b64: &str,
    code_digits: &str,
) -> [u8; 32] {
    let kdf_salt =
        format!("elektrined-pair-seal-kdf-v2:{pairing_id}:{daemon_pk_b64}:{browser_pk_b64}");
    let mut stretched_code = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PAIRING_CODE_PBKDF2_ITERS).expect("non-zero iterations"),
        kdf_salt.as_bytes(),
        code_digits.as_bytes(),
        &mut *stretched_code,
    );
    let mut ikm = Zeroizing::new(Vec::with_capacity(
        shared_secret.len() + stretched_code.len(),
    ));
    ikm.extend_from_slice(shared_secret);
    ikm.extend_from_slice(&*stretched_code);

    let hk = Hkdf::<Sha256>::new(Some(pairing_id.as_bytes()), &ikm);
    let info = format!("elektrined-pair-seal-v2:{daemon_pk_b64}:{browser_pk_b64}");
    let mut key = [0u8; 32];
    hk.expand(info.as_bytes(), &mut key)
        .expect("32-byte HKDF output");
    key
}

fn pairing_aad(pairing_id: &str) -> Vec<u8> {
    format!("elektrined-pair-aad-v1:{pairing_id}").into_bytes()
}

impl BrowserPairingMaterial {
    pub fn generate() -> Result<Self, String> {
        let mut id_bytes = [0u8; 16];
        let mut secret_bytes = [0u8; 32];
        fill_csprng(&mut id_bytes);
        fill_csprng(&mut secret_bytes);
        let code_num: u32 = {
            const RANGE: u32 = 1_000_000;
            const LIMIT: u32 = u32::MAX - (u32::MAX % RANGE);
            loop {
                let mut raw = [0u8; 4];
                fill_csprng(&mut raw);
                let sample = u32::from_be_bytes(raw);
                if sample < LIMIT {
                    break sample % RANGE;
                }
            }
        };

        let pairing_id = data_encoding::HEXLOWER.encode(&id_bytes);
        let pairing_secret = data_encoding::HEXLOWER.encode(&secret_bytes);
        secret_bytes.zeroize();
        let secret_hash = compute_secret_hash(&pairing_secret);
        let code_digits = format!("{code_num:06}");

        let sys_rng = SystemRandom::new();
        let private_key = EphemeralPrivateKey::generate(&ECDH_P256, &sys_rng)
            .map_err(|_| "failed_to_generate_pairing_keypair".to_string())?;
        let public_key = private_key
            .compute_public_key()
            .map_err(|_| "failed_to_compute_pairing_public_key".to_string())?;
        let public_key_b64 = BASE64_URL_SAFE_NO_PAD.encode(public_key.as_ref());
        let code_commit = compute_code_commit(&pairing_id, &public_key_b64, &code_digits);

        Ok(Self {
            pairing_id,
            pairing_secret,
            secret_hash,
            code_digits,
            public_key_b64,
            code_commit,
            private_key: Some(private_key),
        })
    }

    pub fn unseal_mdk(
        &mut self,
        sealed: &SealedBrowserPayload,
    ) -> Result<Option<[u8; 32]>, String> {
        let mut bundle = self.unseal_bundle(sealed)?;
        Ok(bundle.mdk.take())
    }

    pub fn unseal_bundle(
        &mut self,
        sealed: &SealedBrowserPayload,
    ) -> Result<UnsealedBrowserBundle, String> {
        let sk = self
            .private_key
            .take()
            .ok_or_else(|| "pairing_key_already_consumed".to_string())?;

        let browser_pk_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(sealed.browser_pk.trim())
            .map_err(|_| "invalid_browser_pk_base64".to_string())?;
        if browser_pk_bytes.len() != 65 || browser_pk_bytes[0] != 0x04 {
            return Err("invalid_browser_pk_point".to_string());
        }

        let iv_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(sealed.iv.trim())
            .map_err(|_| "invalid_pairing_iv_base64".to_string())?;
        if iv_bytes.len() != 12 {
            return Err("invalid_pairing_iv_length".to_string());
        }

        let ct_bytes = BASE64_URL_SAFE_NO_PAD
            .decode(sealed.ciphertext.trim())
            .map_err(|_| "invalid_pairing_ciphertext_base64".to_string())?;
        if ct_bytes.len() < 16 || ct_bytes.len() > 4096 {
            return Err("invalid_pairing_ciphertext_length".to_string());
        }

        let peer_pk = UnparsedPublicKey::new(&ECDH_P256, &browser_pk_bytes);
        let pairing_id = self.pairing_id.clone();
        let daemon_pk_b64 = self.public_key_b64.clone();
        let browser_pk_b64 = sealed.browser_pk.trim().to_string();
        let code_digits = Zeroizing::new(self.code_digits.clone());

        let seal_key = Zeroizing::new(
            agree_ephemeral(sk, &peer_pk, |shared_secret| {
                derive_seal_key(
                    shared_secret,
                    &pairing_id,
                    &daemon_pk_b64,
                    &browser_pk_b64,
                    &code_digits,
                )
            })
            .map_err(|_| "pairing_ecdh_agreement_failed".to_string())?,
        );

        let cipher = Aes256Gcm::new_from_slice(&*seal_key).map_err(|_| "invalid_seal_key")?;

        let mut nonce_arr = [0u8; 12];
        nonce_arr.copy_from_slice(&iv_bytes);
        let aad = pairing_aad(&pairing_id);

        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &Nonce::from(nonce_arr),
                    Payload {
                        msg: &ct_bytes,
                        aad: &aad,
                    },
                )
                .map_err(|_| "pairing_unseal_decryption_failed".to_string())?,
        );

        let mut parsed: UnsealedVaultPayload = serde_json::from_slice(&plaintext)
            .map_err(|_| "invalid_pairing_payload_json".to_string())?;

        if parsed.v != 1 {
            if let Some(ref mut m) = parsed.mdk {
                m.zeroize();
            }
            if let Some(ref mut u) = parsed.username {
                u.zeroize();
            }
            return Err("unsupported_pairing_payload_version".to_string());
        }

        let mut username = parsed
            .username
            .take()
            .map(|mut s| {
                let trimmed = s.trim().to_string();
                s.zeroize();
                trimmed
            })
            .filter(|s| !s.is_empty());

        let mdk = match parsed.mdk.take() {
            None => None,
            Some(mdk_b64_raw) => {
                let mdk_b64 = Zeroizing::new(mdk_b64_raw);
                let mdk_vec =
                    Zeroizing::new(BASE64_STANDARD.decode(mdk_b64.trim()).map_err(|_| {
                        if let Some(ref mut u) = username {
                            u.zeroize();
                        }
                        "invalid_paired_mdk_base64".to_string()
                    })?);
                if mdk_vec.len() != 32 {
                    if let Some(ref mut u) = username {
                        u.zeroize();
                    }
                    return Err("invalid_paired_mdk_length".to_string());
                }
                let mut mdk = [0u8; 32];
                mdk.copy_from_slice(&mdk_vec);
                Some(mdk)
            }
        };

        Ok(UnsealedBrowserBundle { mdk, username })
    }
}

pub fn seal_pairing_payload_for_daemon(
    pairing_id: &str,
    daemon_pk_b64: &str,
    code_digits: &str,
    mdk: Option<&[u8; 32]>,
) -> Result<SealedBrowserPayload, String> {
    seal_pairing_bundle_for_daemon(pairing_id, daemon_pk_b64, code_digits, mdk, None)
}

pub fn seal_pairing_bundle_for_daemon(
    pairing_id: &str,
    daemon_pk_b64: &str,
    code_digits: &str,
    mdk: Option<&[u8; 32]>,
    username: Option<&str>,
) -> Result<SealedBrowserPayload, String> {
    let daemon_pk_bytes = BASE64_URL_SAFE_NO_PAD
        .decode(daemon_pk_b64.trim())
        .map_err(|_| "invalid_daemon_pk_base64".to_string())?;
    if daemon_pk_bytes.len() != 65 || daemon_pk_bytes[0] != 0x04 {
        return Err("invalid_daemon_pk_point".to_string());
    }

    let sys_rng = SystemRandom::new();
    let browser_sk = EphemeralPrivateKey::generate(&ECDH_P256, &sys_rng)
        .map_err(|_| "failed_to_generate_browser_keypair".to_string())?;
    let browser_pk = browser_sk
        .compute_public_key()
        .map_err(|_| "failed_to_compute_browser_public_key".to_string())?;
    let browser_pk_b64 = BASE64_URL_SAFE_NO_PAD.encode(browser_pk.as_ref());

    let peer_pk = UnparsedPublicKey::new(&ECDH_P256, &daemon_pk_bytes);
    let mut seal_key = agree_ephemeral(browser_sk, &peer_pk, |shared_secret| {
        derive_seal_key(
            shared_secret,
            pairing_id,
            daemon_pk_b64.trim(),
            &browser_pk_b64,
            code_digits,
        )
    })
    .map_err(|_| "browser_ecdh_agreement_failed".to_string())?;

    let mut iv = [0u8; 12];
    fill_csprng(&mut iv);

    let mut payload = UnsealedVaultPayload {
        v: 1,
        mdk: mdk.map(|bytes| BASE64_STANDARD.encode(bytes)),
        username: username
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    };
    let plaintext_res = serde_json::to_vec(&payload);
    if let Some(ref mut m) = payload.mdk {
        m.zeroize();
    }
    if let Some(ref mut u) = payload.username {
        u.zeroize();
    }
    let mut plaintext = plaintext_res.map_err(|_| "pairing_json_encode_failed".to_string())?;

    let cipher = Aes256Gcm::new_from_slice(&seal_key).map_err(|_| "invalid_seal_key")?;
    seal_key.zeroize();

    let aad = pairing_aad(pairing_id);
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| "pairing_seal_encryption_failed".to_string())?;
    plaintext.zeroize();

    Ok(SealedBrowserPayload {
        browser_pk: browser_pk_b64,
        iv: BASE64_URL_SAFE_NO_PAD.encode(iv),
        ciphertext: BASE64_URL_SAFE_NO_PAD.encode(ciphertext),
    })
}
