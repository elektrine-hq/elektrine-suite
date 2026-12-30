//! RFC 9449 OAuth 2.0 Demonstrating Proof-of-Possession (DPoP) EdDSA (Ed25519)
//! signer and RFC 7638 JWK thumbprint calculator for `elektrined`.

use crate::crypto::b64::*;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, Zeroizing};

/// Persistent device Ed25519 DPoP signing keypair (zeroized on drop).
#[derive(Clone)]
pub struct DpopKey {
    seed: Zeroizing<[u8; 32]>,
    pub_bytes: [u8; 32],
    jkt: String,
}

impl std::fmt::Debug for DpopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopKey")
            .field("jkt", &self.jkt)
            .finish_non_exhaustive()
    }
}

impl DpopKey {
    pub fn generate() -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        fill_csprng(&mut *seed);
        Self::from_seed(*seed)
    }

    pub fn from_seed(seed_bytes: [u8; 32]) -> Self {
        let seed = Zeroizing::new(seed_bytes);
        let signing = SigningKey::from_bytes(&seed);
        let pub_bytes = signing.verifying_key().to_bytes();
        let jkt = compute_ed25519_jkt(&pub_bytes);
        Self {
            seed,
            pub_bytes,
            jkt,
        }
    }

    pub fn seed_bytes(&self) -> [u8; 32] {
        *self.seed
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.pub_bytes
    }

    pub fn jwk_thumbprint(&self) -> &str {
        &self.jkt
    }

    /// Signs a compact RFC 9449 `dpop+jwt` proof for `(method, url, access_token, nonce)`.
    pub fn sign_proof(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
    ) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut jti_bytes = [0u8; 16];
        fill_csprng(&mut jti_bytes);
        let jti = BASE64_URL_SAFE_NO_PAD.encode(jti_bytes);
        jti_bytes.zeroize();

        let x_b64 = BASE64_URL_SAFE_NO_PAD.encode(self.pub_bytes);
        let header = serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "EdDSA",
            "jwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": x_b64
            }
        });

        let htu = normalize_htu(url);
        let mut claims = serde_json::json!({
            "htm": method.trim().to_ascii_uppercase(),
            "htu": htu,
            "iat": now,
            "jti": jti
        });

        if let Some(tok) = access_token.map(str::trim).filter(|s| !s.is_empty()) {
            let ath = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(tok.as_bytes()));
            claims["ath"] = serde_json::Value::String(ath);
        }
        if let Some(n) = nonce.map(str::trim).filter(|s| !s.is_empty()) {
            claims["nonce"] = serde_json::Value::String(n.to_string());
        }

        let h_b64 = BASE64_URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
        let p_b64 = BASE64_URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
        let signing_input = format!("{h_b64}.{p_b64}");

        let signing = SigningKey::from_bytes(&self.seed);
        let sig = signing.sign(signing_input.as_bytes());
        let s_b64 = BASE64_URL_SAFE_NO_PAD.encode(sig.to_bytes());
        format!("{signing_input}.{s_b64}")
    }
}

/// Computes the RFC 7638 SHA-256 JWK thumbprint for an Ed25519 public key.
pub fn compute_ed25519_jkt(pub_bytes: &[u8; 32]) -> String {
    let x_b64 = BASE64_URL_SAFE_NO_PAD.encode(pub_bytes);
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#);
    BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Normalizes an HTTP target URI per RFC 9449 §4.2 (strips query & fragment,
/// lowercases scheme/host, drops default port).
pub fn normalize_htu(raw_url: &str) -> String {
    if let Ok(mut parsed) = reqwest::Url::parse(raw_url.trim()) {
        parsed.set_query(None);
        parsed.set_fragment(None);
        parsed.to_string()
    } else {
        raw_url
            .split(['?', '#'])
            .next()
            .unwrap_or(raw_url)
            .trim()
            .to_string()
    }
}

/// Returns `true` when an `elektrine` stateless `APIAuth` token carries a signed
/// `:dpop=<43-char-jkt>:` binding segment (so legacy unbound tokens and mock
/// test tokens keep using `Bearer` transparently).
pub fn token_is_dpop_bound(token: &str) -> bool {
    let trimmed = token.trim();
    if trimmed.is_empty() || trimmed.starts_with("ekt_") {
        return false;
    }
    let decoded = match BASE64_URL_SAFE_NO_PAD.decode(trimmed.trim_end_matches('=').as_bytes()) {
        Ok(bytes) => bytes,
        Err(_) => return false,
    };
    let Ok(text) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let parts: Vec<&str> = text.split(':').collect();
    parts.len() == 8
        && parts[6]
            .strip_prefix("dpop=")
            .is_some_and(|jkt| jkt.len() == 43)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[test]
    fn signs_valid_rfc9449_eddsa_proof_and_strips_query() {
        let key = DpopKey::generate();
        assert_eq!(key.jwk_thumbprint().len(), 43);

        let token = "sample-access-token";
        let proof = key.sign_proof(
            "get",
            "https://elektrine.com/api/mailbox?folder=inbox#frag",
            Some(token),
            Some("nonce-123"),
        );

        let parts: Vec<&str> = proof.split('.').collect();
        assert_eq!(parts.len(), 3);

        let header: serde_json::Value =
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["typ"], "dpop+jwt");
        assert_eq!(header["alg"], "EdDSA");
        assert_eq!(header["jwk"]["kty"], "OKP");
        assert_eq!(header["jwk"]["crv"], "Ed25519");

        let claims: serde_json::Value =
            serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["htm"], "GET");
        assert_eq!(claims["htu"], "https://elektrine.com/api/mailbox");
        assert_eq!(claims["nonce"], "nonce-123");
        let expected_ath = BASE64_URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()));
        assert_eq!(claims["ath"], expected_ath);

        let sig_bytes = BASE64_URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        let sig = Signature::from_slice(&sig_bytes).unwrap();
        let vk = VerifyingKey::from_bytes(&key.public_key_bytes()).unwrap();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        vk.verify(signing_input.as_bytes(), &sig).unwrap();
    }

    #[test]
    fn detects_dpop_bound_api_tokens() {
        let key = DpopKey::generate();
        let bound_raw = format!("1:1700000000:1700000000:0:0:jti123:dpop={}:sig", key.jwk_thumbprint());
        let bound_tok = format!("{}=", BASE64_URL_SAFE_NO_PAD.encode(bound_raw.as_bytes()));
        assert!(token_is_dpop_bound(&bound_tok));

        let legacy_raw = "1:1700000000:1700000000:0:0:jti123:sig";
        let legacy_tok = BASE64_URL_SAFE_NO_PAD.encode(legacy_raw.as_bytes());
        assert!(!token_is_dpop_bound(&legacy_tok));
        assert!(!token_is_dpop_bound("test-token"));
    }
}
