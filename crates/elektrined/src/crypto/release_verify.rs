use crate::crypto::b64::*;
use ed25519_dalek::{Signature, VerifyingKey};
use ml_dsa::{
    KeyInit, MlDsa65, Signature as MlDsa65Signature, Verifier as MlDsaVerifier,
    VerifyingKey as MlDsa65VerifyingKey,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use subtle::ConstantTimeEq;

pub const RELEASE_SUMS_DOMAIN_PREFIX: &[u8] = b"elektrine-release-sums-v1\n";

pub const DEFAULT_RELEASE_PUBKEY_B64: &str = "JjJS/1LA41G/DAdQ7gpK64WeK1IZC6yhKPu3P+0kQZk=";

pub const DEFAULT_RELEASE_PQ_PUBKEY_B64: &str = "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";

pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const ML_DSA_65_SPKI_PREFIX: [u8; 22] = [
    0x30, 0x82, 0x07, 0xB2, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xA1, 0x00,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseManifest {
    pub entries: Vec<(String, String)>,
    pub verified_artifact_sha256: Option<String>,
    pub pq_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseVerifyError {
    Io {
        kind: &'static str,
        path: String,
        reason: String,
    },
    InvalidPublicKeyEncoding,
    InvalidPublicKeyPoint,
    InvalidSignatureEncoding,
    SignatureVerificationFailed,
    InvalidPqPublicKeyEncoding,
    InvalidPqSignatureEncoding,
    MissingPqSignature {
        path: String,
    },
    PqSignatureVerificationFailed,
    InvalidManifestFormat,
    ArtifactNotInManifest {
        artifact: String,
    },
    AmbiguousArtifactEntry {
        artifact: String,
    },
    ArtifactHashMismatch {
        artifact: String,
        expected: String,
        actual: String,
    },
}

impl std::fmt::Display for ReleaseVerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io { kind, path, reason } => {
                write!(f, "failed to read {kind} file '{path}': {reason}")
            }
            Self::InvalidPublicKeyEncoding => {
                f.write_str("invalid Ed25519 release public key encoding")
            }
            Self::InvalidPublicKeyPoint => {
                f.write_str("invalid Ed25519 release public key (weak or malformed curve point)")
            }
            Self::InvalidSignatureEncoding => f.write_str("invalid SHA256SUMS.sig base64 encoding"),
            Self::SignatureVerificationFailed => {
                f.write_str("Ed25519 signature verification failed for SHA256SUMS")
            }
            Self::InvalidPqPublicKeyEncoding => {
                f.write_str("invalid ML-DSA-65 release public key encoding")
            }
            Self::InvalidPqSignatureEncoding => {
                f.write_str("invalid SHA256SUMS.mldsa65.sig base64 encoding")
            }
            Self::MissingPqSignature { path } => write!(
                f,
                "required ML-DSA-65 post-quantum signature file '{path}' is missing (pass --allow-classical-only to explicitly allow legacy Ed25519-only verification)"
            ),
            Self::PqSignatureVerificationFailed => {
                f.write_str("ML-DSA-65 signature verification failed for SHA256SUMS")
            }
            Self::InvalidManifestFormat => {
                f.write_str("SHA256SUMS manifest is empty or contains malformed digest lines")
            }
            Self::ArtifactNotInManifest { artifact } => {
                write!(
                    f,
                    "artifact '{artifact}' is not listed in signed SHA256SUMS"
                )
            }
            Self::AmbiguousArtifactEntry { artifact } => {
                write!(
                    f,
                    "conflicting SHA256SUMS entries found for artifact '{artifact}'"
                )
            }
            Self::ArtifactHashMismatch {
                artifact,
                expected,
                actual,
            } => write!(
                f,
                "SHA-256 mismatch for '{artifact}': expected {expected}, computed {actual}"
            ),
        }
    }
}

impl std::error::Error for ReleaseVerifyError {}

pub fn parse_ed25519_release_pubkey(input: &str) -> Result<[u8; 32], ReleaseVerifyError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ReleaseVerifyError::InvalidPublicKeyEncoding);
    }

    let b64_body: String = if let Some(rest) = trimmed.strip_prefix("-----BEGIN PUBLIC KEY-----") {
        let Some((inner, _)) = rest.split_once("-----END PUBLIC KEY-----") else {
            return Err(ReleaseVerifyError::InvalidPublicKeyEncoding);
        };
        inner.chars().filter(|c| !c.is_ascii_whitespace()).collect()
    } else {
        trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect()
    };

    let decoded = BASE64_STANDARD
        .decode(&b64_body)
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(&b64_body))
        .map_err(|_| ReleaseVerifyError::InvalidPublicKeyEncoding)?;

    let mut pub32 = [0u8; 32];
    match decoded.len() {
        32 => {
            pub32.copy_from_slice(&decoded);
            Ok(pub32)
        }
        44 if decoded[..12] == ED25519_SPKI_PREFIX => {
            pub32.copy_from_slice(&decoded[12..44]);
            Ok(pub32)
        }
        _ => Err(ReleaseVerifyError::InvalidPublicKeyEncoding),
    }
}

pub fn resolve_release_pubkey(cli_pubkey: Option<&str>) -> Result<[u8; 32], ReleaseVerifyError> {
    if let Some(cli) = cli_pubkey.map(str::trim).filter(|s| !s.is_empty()) {
        return load_or_parse_pubkey_arg(cli);
    }

    if let Ok(env_val) = std::env::var("ELEKTRINED_RELEASE_PUBKEY") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return load_or_parse_pubkey_arg(trimmed);
        }
    }

    parse_ed25519_release_pubkey(DEFAULT_RELEASE_PUBKEY_B64)
}

fn load_or_parse_pubkey_arg(raw_arg: &str) -> Result<[u8; 32], ReleaseVerifyError> {
    let candidate_path = Path::new(raw_arg);
    if !raw_arg.starts_with("-----BEGIN") && candidate_path.is_file() {
        let content = fs::read_to_string(candidate_path).map_err(|e| ReleaseVerifyError::Io {
            kind: "public key",
            path: raw_arg.to_string(),
            reason: e.to_string(),
        })?;
        return parse_ed25519_release_pubkey(&content);
    }
    parse_ed25519_release_pubkey(raw_arg)
}

pub fn build_release_sums_signed_message(sha256sums_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(RELEASE_SUMS_DOMAIN_PREFIX.len() + sha256sums_bytes.len());
    msg.extend_from_slice(RELEASE_SUMS_DOMAIN_PREFIX);
    msg.extend_from_slice(sha256sums_bytes);
    msg
}

pub fn verify_sha256sums_signature(
    sha256sums_bytes: &[u8],
    sig_b64_text: &str,
    pubkey_bytes: &[u8; 32],
) -> Result<(), ReleaseVerifyError> {
    let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|_| ReleaseVerifyError::InvalidPublicKeyPoint)?;
    if verifying_key.is_weak() {
        return Err(ReleaseVerifyError::InvalidPublicKeyPoint);
    }

    let compact_sig: String = sig_b64_text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact_sig.is_empty() {
        return Err(ReleaseVerifyError::InvalidSignatureEncoding);
    }

    let sig_vec = BASE64_STANDARD
        .decode(&compact_sig)
        .map_err(|_| ReleaseVerifyError::InvalidSignatureEncoding)?;
    if sig_vec.len() != 64 {
        return Err(ReleaseVerifyError::InvalidSignatureEncoding);
    }

    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&sig_vec);
    let signature = Signature::from_bytes(&sig_bytes);

    let signed_msg = build_release_sums_signed_message(sha256sums_bytes);
    verifying_key
        .verify_strict(&signed_msg, &signature)
        .map_err(|_| ReleaseVerifyError::SignatureVerificationFailed)
}

pub fn parse_mldsa65_release_pubkey(input: &str) -> Result<Vec<u8>, ReleaseVerifyError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(ReleaseVerifyError::InvalidPqPublicKeyEncoding);
    }

    let b64_body: String = if let Some(rest) = trimmed.strip_prefix("-----BEGIN PUBLIC KEY-----") {
        let Some((inner, _)) = rest.split_once("-----END PUBLIC KEY-----") else {
            return Err(ReleaseVerifyError::InvalidPqPublicKeyEncoding);
        };
        inner.chars().filter(|c| !c.is_ascii_whitespace()).collect()
    } else {
        trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect()
    };

    let decoded = BASE64_STANDARD
        .decode(&b64_body)
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(&b64_body))
        .map_err(|_| ReleaseVerifyError::InvalidPqPublicKeyEncoding)?;

    match decoded.len() {
        ML_DSA_65_PUBLIC_KEY_LEN => Ok(decoded),
        len if len == ML_DSA_65_SPKI_PREFIX.len() + ML_DSA_65_PUBLIC_KEY_LEN
            && decoded[..ML_DSA_65_SPKI_PREFIX.len()] == ML_DSA_65_SPKI_PREFIX =>
        {
            Ok(decoded[ML_DSA_65_SPKI_PREFIX.len()..].to_vec())
        }
        _ => Err(ReleaseVerifyError::InvalidPqPublicKeyEncoding),
    }
}

pub fn resolve_release_pq_pubkey(
    cli_pq_pubkey: Option<&str>,
) -> Result<Vec<u8>, ReleaseVerifyError> {
    if let Some(cli) = cli_pq_pubkey.map(str::trim).filter(|s| !s.is_empty()) {
        return load_or_parse_pq_pubkey_arg(cli);
    }

    if let Ok(env_val) = std::env::var("ELEKTRINED_RELEASE_PQ_PUBKEY") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return load_or_parse_pq_pubkey_arg(trimmed);
        }
    }

    parse_mldsa65_release_pubkey(DEFAULT_RELEASE_PQ_PUBKEY_B64)
}

fn load_or_parse_pq_pubkey_arg(raw_arg: &str) -> Result<Vec<u8>, ReleaseVerifyError> {
    let candidate_path = Path::new(raw_arg);
    if !raw_arg.starts_with("-----BEGIN") && candidate_path.is_file() {
        let content = fs::read_to_string(candidate_path).map_err(|e| ReleaseVerifyError::Io {
            kind: "ML-DSA-65 public key",
            path: raw_arg.to_string(),
            reason: e.to_string(),
        })?;
        return parse_mldsa65_release_pubkey(&content);
    }
    parse_mldsa65_release_pubkey(raw_arg)
}

pub fn verify_sha256sums_mldsa65_signature(
    sha256sums_bytes: &[u8],
    sig_b64_text: &str,
    pubkey_bytes: &[u8],
) -> Result<(), ReleaseVerifyError> {
    if pubkey_bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
        return Err(ReleaseVerifyError::InvalidPqPublicKeyEncoding);
    }
    let verifying_key = MlDsa65VerifyingKey::<MlDsa65>::new_from_slice(pubkey_bytes)
        .map_err(|_| ReleaseVerifyError::InvalidPqPublicKeyEncoding)?;

    let compact_sig: String = sig_b64_text
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if compact_sig.is_empty() {
        return Err(ReleaseVerifyError::InvalidPqSignatureEncoding);
    }

    let sig_vec = BASE64_STANDARD
        .decode(&compact_sig)
        .map_err(|_| ReleaseVerifyError::InvalidPqSignatureEncoding)?;
    if sig_vec.len() != ML_DSA_65_SIGNATURE_LEN {
        return Err(ReleaseVerifyError::InvalidPqSignatureEncoding);
    }

    let signature = MlDsa65Signature::<MlDsa65>::try_from(sig_vec.as_slice())
        .map_err(|_| ReleaseVerifyError::InvalidPqSignatureEncoding)?;

    let signed_msg = build_release_sums_signed_message(sha256sums_bytes);
    verifying_key
        .verify(&signed_msg, &signature)
        .map_err(|_| ReleaseVerifyError::PqSignatureVerificationFailed)
}

pub fn parse_sha256sums(sums_text: &str) -> Result<Vec<(String, String)>, ReleaseVerifyError> {
    let mut entries = Vec::new();

    for raw_line in sums_text.lines() {
        let line = raw_line.trim_end_matches('\r').trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let Some((digest_part, rest)) = line.split_once(char::is_whitespace) else {
            return Err(ReleaseVerifyError::InvalidManifestFormat);
        };
        if digest_part.len() != 64 || !digest_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ReleaseVerifyError::InvalidManifestFormat);
        }

        let raw_name = rest.trim_start();
        let clean_name = raw_name
            .strip_prefix('*')
            .unwrap_or(raw_name)
            .trim()
            .strip_prefix("./")
            .unwrap_or_else(|| raw_name.strip_prefix('*').unwrap_or(raw_name).trim());

        if clean_name.is_empty() {
            return Err(ReleaseVerifyError::InvalidManifestFormat);
        }

        entries.push((digest_part.to_ascii_lowercase(), clean_name.to_string()));
    }

    if entries.is_empty() {
        return Err(ReleaseVerifyError::InvalidManifestFormat);
    }

    Ok(entries)
}

pub fn verify_artifact_against_sums(
    artifact_path: &Path,
    entries: &[(String, String)],
) -> Result<String, ReleaseVerifyError> {
    let bytes = fs::read(artifact_path).map_err(|e| ReleaseVerifyError::Io {
        kind: "artifact",
        path: artifact_path.display().to_string(),
        reason: e.to_string(),
    })?;

    let actual_hex: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let file_name = artifact_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let display_path = artifact_path.to_string_lossy();
    let trimmed_rel = display_path.strip_prefix("./").unwrap_or(&display_path);

    let mut matched_expected: Option<&str> = None;
    for (digest_hex, entry_name) in entries {
        let entry_basename = Path::new(entry_name)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(entry_name.as_str());
        if entry_name == trimmed_rel || (!file_name.is_empty() && entry_basename == file_name) {
            if let Some(prev) = matched_expected
                && prev != digest_hex
            {
                return Err(ReleaseVerifyError::AmbiguousArtifactEntry {
                    artifact: artifact_path.display().to_string(),
                });
            }
            matched_expected = Some(digest_hex.as_str());
        }
    }

    let Some(expected_hex) = matched_expected else {
        return Err(ReleaseVerifyError::ArtifactNotInManifest {
            artifact: artifact_path.display().to_string(),
        });
    };

    if !bool::from(actual_hex.as_bytes().ct_eq(expected_hex.as_bytes())) {
        return Err(ReleaseVerifyError::ArtifactHashMismatch {
            artifact: artifact_path.display().to_string(),
            expected: expected_hex.to_string(),
            actual: actual_hex,
        });
    }

    Ok(actual_hex)
}

pub fn verify_release_files(
    sums_path: &Path,
    sig_path: &Path,
    artifact_path: Option<&Path>,
    pubkey_override: Option<&str>,
) -> Result<VerifiedReleaseManifest, ReleaseVerifyError> {
    verify_release_files_hybrid(
        sums_path,
        sig_path,
        artifact_path,
        pubkey_override,
        None,
        None,
    )
}

pub fn verify_release_files_hybrid(
    sums_path: &Path,
    sig_path: &Path,
    artifact_path: Option<&Path>,
    pubkey_override: Option<&str>,
    pq_sig_path: Option<&Path>,
    pq_pubkey_override: Option<&str>,
) -> Result<VerifiedReleaseManifest, ReleaseVerifyError> {
    verify_release_files_with_policy(
        sums_path,
        sig_path,
        artifact_path,
        pubkey_override,
        pq_sig_path,
        pq_pubkey_override,
        false,
    )
}

pub fn verify_release_files_with_policy(
    sums_path: &Path,
    sig_path: &Path,
    artifact_path: Option<&Path>,
    pubkey_override: Option<&str>,
    pq_sig_path: Option<&Path>,
    pq_pubkey_override: Option<&str>,
    allow_classical_only: bool,
) -> Result<VerifiedReleaseManifest, ReleaseVerifyError> {
    let pubkey = resolve_release_pubkey(pubkey_override)?;

    let sums_bytes = fs::read(sums_path).map_err(|e| ReleaseVerifyError::Io {
        kind: "SHA256SUMS",
        path: sums_path.display().to_string(),
        reason: e.to_string(),
    })?;
    let sig_text = fs::read_to_string(sig_path).map_err(|e| ReleaseVerifyError::Io {
        kind: "SHA256SUMS.sig",
        path: sig_path.display().to_string(),
        reason: e.to_string(),
    })?;

    verify_sha256sums_signature(&sums_bytes, &sig_text, &pubkey)?;

    let sibling_pq_sig = PathBuf::from(format!("{}.mldsa65.sig", sums_path.display()));
    let env_pq_set = std::env::var("ELEKTRINED_RELEASE_PQ_PUBKEY")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let require_pq = !allow_classical_only
        || pq_sig_path.is_some()
        || pq_pubkey_override
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false)
        || env_pq_set
        || sibling_pq_sig.is_file();

    let pq_verified = if require_pq {
        let effective_pq_sig_path = pq_sig_path.unwrap_or(sibling_pq_sig.as_path());
        if !effective_pq_sig_path.is_file() {
            return Err(ReleaseVerifyError::MissingPqSignature {
                path: effective_pq_sig_path.display().to_string(),
            });
        }
        let pq_pubkey = resolve_release_pq_pubkey(pq_pubkey_override)?;
        let pq_sig_text =
            fs::read_to_string(effective_pq_sig_path).map_err(|e| ReleaseVerifyError::Io {
                kind: "SHA256SUMS.mldsa65.sig",
                path: effective_pq_sig_path.display().to_string(),
                reason: e.to_string(),
            })?;
        verify_sha256sums_mldsa65_signature(&sums_bytes, &pq_sig_text, &pq_pubkey)?;
        true
    } else {
        false
    };

    let sums_text =
        std::str::from_utf8(&sums_bytes).map_err(|_| ReleaseVerifyError::InvalidManifestFormat)?;
    let entries = parse_sha256sums(sums_text)?;

    let verified_artifact_sha256 = match artifact_path {
        Some(path) => Some(verify_artifact_against_sums(path, &entries)?),
        None => None,
    };

    Ok(VerifiedReleaseManifest {
        entries,
        verified_artifact_sha256,
        pq_verified,
    })
}
