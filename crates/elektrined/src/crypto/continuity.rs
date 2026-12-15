use crate::crypto::b64::*;
use crate::crypto::release_verify::{
    DEFAULT_RELEASE_PQ_PUBKEY_B64, DEFAULT_RELEASE_PUBKEY_B64, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN, parse_ed25519_release_pubkey, parse_mldsa65_release_pubkey,
};
use crate::keychain::{ensure_secure_dir, read_owner_file, write_owner_only_file};
use crate::time::parse_timestamp_utc_secs;
use ed25519_dalek::{Signature, VerifyingKey};
use ml_dsa::{
    KeyInit, MlDsa65, Signature as MlDsa65Signature, Verifier as MlDsaVerifier,
    VerifyingKey as MlDsa65VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const CONTINUITY_MANIFEST_VERSION: &str = "elektrine-continuity-manifest-v1";
pub const CONTINUITY_DOMAIN_PREFIX: &[u8] = b"elektrine-continuity-manifest-v1\n";
pub const CONTINUITY_WELL_KNOWN_PATH: &str = "/.well-known/elektrine-continuity.json";
pub const CONTINUITY_API_PATH: &str = "/api/continuity-manifest";
pub const DEFAULT_KT_LOG_PUBKEY_B64: &str = "vmrV/+F76kPT0WSuknBzqRHecQbN0al4+FafqKfc+74=";
pub const OFFICIAL_ELEKTRINE_ONION_HOSTS: &[&str] =
    &["elekhj7afj4qnrr4yd3bkzslsyo5jgfxw3orgjkhlcxifueodybyiiad.onion"];

const PINNED_MANIFEST_FILENAME: &str = "continuity_manifest.json";
const MAX_FUTURE_SKEW_SECS: i64 = 300;
const SIGNATURE_FIELDS: &[&str] = &["signed_by", "ed25519_sig", "pq_signed_by", "mldsa65_sig"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedEdgeIp {
    pub ip: String,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub tls_spki_sha256: Option<String>,
    #[serde(default)]
    pub sev_snp_attested: bool,
    #[serde(default)]
    pub measured_boot_uki: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct ContinuityMirrors {
    #[serde(default)]
    pub github: Option<String>,
    #[serde(default)]
    pub ipfs: Option<String>,
    #[serde(default)]
    pub nostr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuityManifest {
    pub version: String,
    pub sequence: u64,
    pub issued_at: String,
    pub expires_at: String,
    pub primary_domain: String,
    #[serde(default)]
    pub backup_domains: Vec<String>,
    #[serde(default)]
    pub onion_hosts: Vec<String>,
    #[serde(default)]
    pub i2p_hosts: Vec<String>,
    #[serde(default)]
    pub pinned_edge_ips: Vec<PinnedEdgeIp>,
    #[serde(default)]
    pub dnssec_ds_pins: Vec<String>,
    #[serde(default)]
    pub mirrors: ContinuityMirrors,
    pub signed_by: String,
    pub ed25519_sig: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signed_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_sig: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailoverEndpointKind {
    BackupDomain,
    Onion,
    EdgeIp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailoverEndpoint {
    pub kind: FailoverEndpointKind,
    pub url: String,
    pub host: String,
    #[serde(default)]
    pub tls_spki_sha256: Option<String>,
    #[serde(default)]
    pub site: Option<String>,
    #[serde(default)]
    pub sev_snp_attested: bool,
    #[serde(default)]
    pub measured_boot_uki: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedContinuityState {
    pub manifest: ContinuityManifest,
    pub sequence: u64,
    pub signed_by: String,
    pub pq_verified: bool,
    #[serde(default)]
    pub pq_signed_by: Option<String>,
    pub payload_sha256: String,
    pub pinned_at_unix: u64,
    pub verified_at_unix: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedContinuityManifest {
    pub manifest: ContinuityManifest,
    pub sequence: u64,
    pub signed_by: String,
    pub pq_verified: bool,
    pub pq_signed_by: Option<String>,
    pub payload_sha256: String,
}

#[derive(Debug, Clone, Default)]
pub struct ContinuityTrustPolicy {
    pub trusted_ed25519_pubkeys: Vec<[u8; 32]>,
    pub trusted_pq_pubkeys: Vec<Vec<u8>>,
    pub require_pq: bool,
    pub allow_local: bool,
    pub now_unix_secs: Option<i64>,
}

impl ContinuityTrustPolicy {
    pub fn default_official_elektrine() -> Self {
        let mut ed_keys = Vec::new();
        if let Ok(k) = parse_ed25519_release_pubkey(DEFAULT_RELEASE_PUBKEY_B64) {
            ed_keys.push(k);
        }
        if let Ok(k) = parse_ed25519_release_pubkey(DEFAULT_KT_LOG_PUBKEY_B64) {
            ed_keys.push(k);
        }

        let mut pq_keys = Vec::new();
        if let Ok(k) = parse_mldsa65_release_pubkey(DEFAULT_RELEASE_PQ_PUBKEY_B64) {
            pq_keys.push(k);
        }

        Self {
            trusted_ed25519_pubkeys: ed_keys,
            trusted_pq_pubkeys: pq_keys,
            require_pq: false,
            allow_local: false,
            now_unix_secs: None,
        }
    }

    pub fn with_extra_ed25519_b64(mut self, key_b64: &str) -> Result<Self, ContinuityError> {
        let parsed = parse_ed25519_release_pubkey(key_b64)
            .map_err(|_| ContinuityError::InvalidEd25519PublicKey)?;
        if !self.trusted_ed25519_pubkeys.contains(&parsed) {
            self.trusted_ed25519_pubkeys.push(parsed);
        }
        Ok(self)
    }

    pub fn with_extra_pq_b64(mut self, key_b64: &str) -> Result<Self, ContinuityError> {
        let parsed = parse_mldsa65_release_pubkey(key_b64)
            .map_err(|_| ContinuityError::InvalidPqPublicKey)?;
        if !self.trusted_pq_pubkeys.contains(&parsed) {
            self.trusted_pq_pubkeys.push(parsed);
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContinuityError {
    InvalidJson(String),
    UnsupportedVersion(String),
    InvalidSequence,
    InvalidTimestamp,
    InvalidValidityWindow,
    IssuedInFuture,
    Expired,
    InvalidPrimaryDomain,
    InvalidBackupDomains,
    InvalidOnionHosts,
    InvalidI2pHosts,
    InvalidPinnedEdgeIps,
    InvalidDnssecDsPins,
    InvalidMirrors,
    SequenceRollback { incoming: u64, pinned: u64 },
    SequenceEquivocation { sequence: u64 },
    InvalidEd25519PublicKey,
    InvalidSignatureEncoding,
    UntrustedSigner,
    Ed25519VerificationFailed,
    IncompletePqSignature,
    PqDowngradeDetected,
    InvalidPqPublicKey,
    InvalidPqSignatureEncoding,
    UntrustedPqSigner,
    MlDsa65VerificationFailed,
    PersistenceError(String),
}

impl std::fmt::Display for ContinuityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidJson(reason) => write!(f, "invalid continuity manifest JSON: {reason}"),
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported continuity manifest version '{v}'")
            }
            Self::InvalidSequence => {
                f.write_str("continuity manifest sequence must be an integer >= 1")
            }
            Self::InvalidTimestamp => f.write_str("invalid issued_at or expires_at timestamp"),
            Self::InvalidValidityWindow => {
                f.write_str("continuity manifest expires_at must be after issued_at")
            }
            Self::IssuedInFuture => {
                f.write_str("continuity manifest issued_at is too far in the future")
            }
            Self::Expired => f.write_str("continuity manifest has expired"),
            Self::InvalidPrimaryDomain => f.write_str("invalid continuity manifest primary_domain"),
            Self::InvalidBackupDomains => f.write_str("invalid continuity manifest backup_domains"),
            Self::InvalidOnionHosts => {
                f.write_str("invalid Tor v3 onion_hosts in continuity manifest")
            }
            Self::InvalidI2pHosts => f.write_str("invalid i2p_hosts in continuity manifest"),
            Self::InvalidPinnedEdgeIps => {
                f.write_str("invalid pinned_edge_ips entry in continuity manifest")
            }
            Self::InvalidDnssecDsPins => {
                f.write_str("invalid dnssec_ds_pins in continuity manifest")
            }
            Self::InvalidMirrors => f.write_str("invalid mirrors object in continuity manifest"),
            Self::SequenceRollback { incoming, pinned } => write!(
                f,
                "continuity manifest sequence rollback detected ({incoming} < pinned {pinned})"
            ),
            Self::SequenceEquivocation { sequence } => write!(
                f,
                "continuity manifest equivocation detected at pinned sequence {sequence}"
            ),
            Self::InvalidEd25519PublicKey => {
                f.write_str("invalid Ed25519 signed_by public key in continuity manifest")
            }
            Self::InvalidSignatureEncoding => {
                f.write_str("invalid Ed25519 signature base64 encoding in continuity manifest")
            }
            Self::UntrustedSigner => {
                f.write_str("continuity manifest Ed25519 signer is not in trusted pinned keys")
            }
            Self::Ed25519VerificationFailed => {
                f.write_str("continuity manifest Ed25519 signature verification failed")
            }
            Self::IncompletePqSignature => f.write_str(
                "continuity manifest must include both pq_signed_by and mldsa65_sig when PQ-signed",
            ),
            Self::PqDowngradeDetected => f.write_str(
                "continuity manifest omitted ML-DSA-65 signature after PQ verification was pinned or required",
            ),
            Self::InvalidPqPublicKey => {
                f.write_str("invalid ML-DSA-65 pq_signed_by public key in continuity manifest")
            }
            Self::InvalidPqSignatureEncoding => {
                f.write_str("invalid ML-DSA-65 signature base64 encoding in continuity manifest")
            }
            Self::UntrustedPqSigner => {
                f.write_str("continuity manifest ML-DSA-65 signer is not in trusted pinned keys")
            }
            Self::MlDsa65VerificationFailed => {
                f.write_str("continuity manifest FIPS 204 ML-DSA-65 signature verification failed")
            }
            Self::PersistenceError(reason) => {
                write!(f, "continuity manifest persistence error: {reason}")
            }
        }
    }
}

impl std::error::Error for ContinuityError {}

pub fn is_official_elektrine_host(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower == "elektrine.com"
        || lower.ends_with(".elektrine.com")
        || lower == "elektrine.org"
        || lower.ends_with(".elektrine.org")
        || lower == "elektrine.net"
        || lower.ends_with(".elektrine.net")
    {
        return true;
    }
    OFFICIAL_ELEKTRINE_ONION_HOSTS
        .iter()
        .any(|onion| lower == *onion || lower.ends_with(&format!(".{onion}")))
}

fn canonicalize_json_value(val: &serde_json::Value) -> serde_json::Value {
    match val {
        serde_json::Value::Object(map) => {
            let mut sorted: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
            for (k, v) in map {
                sorted.insert(k.as_str(), canonicalize_json_value(v));
            }
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k.to_string(), v);
            }
            serde_json::Value::Object(out)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

fn serialize_canonical_json_value(val: &serde_json::Value) -> Result<String, ContinuityError> {
    let serde_json::Value::Object(map) = val else {
        return Err(ContinuityError::InvalidJson(
            "manifest root must be a JSON object".to_string(),
        ));
    };

    let mut stripped: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    for (k, v) in map {
        if SIGNATURE_FIELDS.contains(&k.as_str()) {
            continue;
        }
        stripped.insert(k.as_str(), canonicalize_json_value(v));
    }

    serde_json::to_string(&stripped).map_err(|e| ContinuityError::InvalidJson(e.to_string()))
}

pub fn canonical_payload_from_value(val: &serde_json::Value) -> Result<Vec<u8>, ContinuityError> {
    let json = serialize_canonical_json_value(val)?;
    let mut out = Vec::with_capacity(CONTINUITY_DOMAIN_PREFIX.len() + json.len());
    out.extend_from_slice(CONTINUITY_DOMAIN_PREFIX);
    out.extend_from_slice(json.as_bytes());
    Ok(out)
}

pub fn canonical_payload_from_manifest(
    manifest: &ContinuityManifest,
) -> Result<Vec<u8>, ContinuityError> {
    let val =
        serde_json::to_value(manifest).map_err(|e| ContinuityError::InvalidJson(e.to_string()))?;
    canonical_payload_from_value(&val)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    data_encoding::HEXLOWER.encode(&digest)
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_domain(domain: &str, allow_local: bool) -> bool {
    if domain.is_empty() || domain.len() > 253 {
        return false;
    }
    if domain.bytes().any(|b| b.is_ascii_uppercase()) {
        return false;
    }
    if domain.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '/' | ':' | '?' | '#' | '@' | '*' | '\\')
    }) {
        return false;
    }
    if domain.ends_with(".onion") || domain.ends_with(".i2p") {
        return false;
    }
    if domain.parse::<IpAddr>().is_ok() {
        return false;
    }
    if !allow_local && (domain == "localhost" || domain.ends_with(".localhost")) {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < if allow_local { 1 } else { 2 } {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn is_valid_onion_v3(host: &str) -> bool {
    let Some(stem) = host.strip_suffix(".onion") else {
        return false;
    };
    stem.len() == 56
        && stem
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
}

fn is_valid_i2p_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let Some(stem) = host.strip_suffix(".i2p") else {
        return false;
    };
    if stem.is_empty() {
        return false;
    }
    stem.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn is_forbidden_edge_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            octets[0] == 0 || v4.is_loopback() || (octets[0] == 169 && octets[1] == 254)
        }
        IpAddr::V6(v6) => v6.is_unspecified() || v6.is_loopback(),
    }
}

fn is_valid_edge_ip(ip_str: &str, allow_local: bool) -> bool {
    let Ok(ip) = ip_str.parse::<IpAddr>() else {
        return false;
    };
    allow_local || !is_forbidden_edge_ip(ip)
}

fn is_safe_label(s: &str, max_len: usize) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && s.len() <= max_len
        && !s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn validate_manifest_fields(
    manifest: &ContinuityManifest,
    now_secs: i64,
    allow_local: bool,
) -> Result<(), ContinuityError> {
    if manifest.version != CONTINUITY_MANIFEST_VERSION {
        return Err(ContinuityError::UnsupportedVersion(
            manifest.version.clone(),
        ));
    }
    if manifest.sequence == 0 {
        return Err(ContinuityError::InvalidSequence);
    }

    let issued_secs =
        parse_timestamp_utc_secs(&manifest.issued_at).ok_or(ContinuityError::InvalidTimestamp)?;
    let expires_secs =
        parse_timestamp_utc_secs(&manifest.expires_at).ok_or(ContinuityError::InvalidTimestamp)?;
    if expires_secs <= issued_secs {
        return Err(ContinuityError::InvalidValidityWindow);
    }
    if issued_secs - now_secs > MAX_FUTURE_SKEW_SECS {
        return Err(ContinuityError::IssuedInFuture);
    }
    if now_secs >= expires_secs {
        return Err(ContinuityError::Expired);
    }

    if !is_valid_domain(&manifest.primary_domain, allow_local) {
        return Err(ContinuityError::InvalidPrimaryDomain);
    }

    let mut seen_backups = HashSet::new();
    for d in &manifest.backup_domains {
        if !is_valid_domain(d, allow_local) || !seen_backups.insert(d.as_str()) {
            return Err(ContinuityError::InvalidBackupDomains);
        }
    }

    let mut seen_onions = HashSet::new();
    for o in &manifest.onion_hosts {
        if !is_valid_onion_v3(o) || !seen_onions.insert(o.as_str()) {
            return Err(ContinuityError::InvalidOnionHosts);
        }
    }

    let mut seen_i2p = HashSet::new();
    for h in &manifest.i2p_hosts {
        if !is_valid_i2p_host(h) || !seen_i2p.insert(h.as_str()) {
            return Err(ContinuityError::InvalidI2pHosts);
        }
    }

    for edge in &manifest.pinned_edge_ips {
        if !is_valid_edge_ip(&edge.ip, allow_local) {
            return Err(ContinuityError::InvalidPinnedEdgeIps);
        }
        if let Some(ref spki) = edge.tls_spki_sha256
            && !is_sha256_hex(spki)
        {
            return Err(ContinuityError::InvalidPinnedEdgeIps);
        }
        if let Some(ref site) = edge.site
            && !is_safe_label(site, 100)
        {
            return Err(ContinuityError::InvalidPinnedEdgeIps);
        }
    }

    for pin in &manifest.dnssec_ds_pins {
        if !is_safe_label(pin, 256)
            || !pin.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b' ' | b':' | b'.' | b'_' | b'-')
            })
        {
            return Err(ContinuityError::InvalidDnssecDsPins);
        }
    }

    if let Some(ref gh) = manifest.mirrors.github {
        if !is_safe_label(gh, 512) {
            return Err(ContinuityError::InvalidMirrors);
        }
        let parsed = reqwest::Url::parse(gh).map_err(|_| ContinuityError::InvalidMirrors)?;
        if parsed.scheme() != "https" || parsed.host_str().is_none() {
            return Err(ContinuityError::InvalidMirrors);
        }
    }

    if let Some(ref ipfs) = manifest.mirrors.ipfs {
        let valid_cid = (46..=128).contains(&ipfs.len())
            && ipfs.bytes().all(|b| b.is_ascii_alphanumeric());
        if !is_safe_label(ipfs, 512)
            || !(ipfs.starts_with("ipfs://")
                || ipfs.starts_with("ipns://")
                || ipfs.starts_with("https://")
                || valid_cid)
        {
            return Err(ContinuityError::InvalidMirrors);
        }
    }

    if let Some(ref nostr) = manifest.mirrors.nostr
        && (!is_safe_label(nostr, 512)
            || !(nostr.starts_with("npub1")
                || nostr.starts_with("naddr1")
                || nostr.starts_with("nevent1")
                || nostr.starts_with("nprofile1")
                || nostr.starts_with("wss://")
                || is_sha256_hex(&nostr.to_ascii_lowercase())))
    {
        return Err(ContinuityError::InvalidMirrors);
    }

    Ok(())
}

pub fn verify_continuity_manifest(
    raw_value: &serde_json::Value,
    policy: &ContinuityTrustPolicy,
    pinned: Option<&PersistedContinuityState>,
) -> Result<VerifiedContinuityManifest, ContinuityError> {
    let manifest: ContinuityManifest = serde_json::from_value(raw_value.clone())
        .map_err(|e| ContinuityError::InvalidJson(e.to_string()))?;

    let now_secs = policy.now_unix_secs.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });

    validate_manifest_fields(&manifest, now_secs, policy.allow_local)?;

    let payload = canonical_payload_from_value(raw_value)?;
    let payload_sha256 = sha256_hex(&payload);

    if let Some(prev) = pinned {
        if manifest.sequence < prev.sequence {
            return Err(ContinuityError::SequenceRollback {
                incoming: manifest.sequence,
                pinned: prev.sequence,
            });
        }
        if manifest.sequence == prev.sequence
            && !bool::from(
                payload_sha256
                    .as_bytes()
                    .ct_eq(prev.payload_sha256.as_bytes()),
            )
        {
            return Err(ContinuityError::SequenceEquivocation {
                sequence: manifest.sequence,
            });
        }
    }

    // 1. Verify Ed25519 signature (strict RFC 8032 / weak-key check)
    let ed_pub_bytes = parse_ed25519_release_pubkey(&manifest.signed_by)
        .map_err(|_| ContinuityError::InvalidEd25519PublicKey)?;
    let verifying_key = VerifyingKey::from_bytes(&ed_pub_bytes)
        .map_err(|_| ContinuityError::InvalidEd25519PublicKey)?;
    if verifying_key.is_weak() {
        return Err(ContinuityError::InvalidEd25519PublicKey);
    }

    // Fail closed when no trusted Ed25519 signing keys are pinned; never accept
    // arbitrary self-signed manifests.
    if policy.trusted_ed25519_pubkeys.is_empty() {
        return Err(ContinuityError::UntrustedSigner);
    }
    let trusted = policy
        .trusted_ed25519_pubkeys
        .iter()
        .any(|k| bool::from(k.ct_eq(&ed_pub_bytes)));
    if !trusted {
        return Err(ContinuityError::UntrustedSigner);
    }

    let compact_ed_sig: String = manifest
        .ed25519_sig
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let ed_sig_vec = BASE64_STANDARD
        .decode(&compact_ed_sig)
        .map_err(|_| ContinuityError::InvalidSignatureEncoding)?;
    let ed_sig_arr: [u8; 64] = ed_sig_vec
        .try_into()
        .map_err(|_| ContinuityError::InvalidSignatureEncoding)?;
    let ed_sig = Signature::from_bytes(&ed_sig_arr);
    verifying_key
        .verify_strict(&payload, &ed_sig)
        .map_err(|_| ContinuityError::Ed25519VerificationFailed)?;

    // 2. Verify FIPS 204 ML-DSA-65 signature (when present) & enforce PQ anti-downgrade
    let pq_required = policy.require_pq || pinned.map(|p| p.pq_verified).unwrap_or(false);
    let (pq_verified, pq_signed_by) = match (&manifest.pq_signed_by, &manifest.mldsa65_sig) {
        (None, None) => {
            if pq_required {
                return Err(ContinuityError::PqDowngradeDetected);
            }
            (false, None)
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(ContinuityError::IncompletePqSignature);
        }
        (Some(pq_pub_b64), Some(pq_sig_b64)) => {
            let pq_pub_bytes = parse_mldsa65_release_pubkey(pq_pub_b64)
                .map_err(|_| ContinuityError::InvalidPqPublicKey)?;
            if pq_pub_bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
                return Err(ContinuityError::InvalidPqPublicKey);
            }
            if policy.trusted_pq_pubkeys.is_empty() {
                return Err(ContinuityError::UntrustedPqSigner);
            }
            let trusted = policy.trusted_pq_pubkeys.iter().any(|k| {
                k.len() == pq_pub_bytes.len()
                    && bool::from(k.as_slice().ct_eq(pq_pub_bytes.as_slice()))
            });
            if !trusted {
                return Err(ContinuityError::UntrustedPqSigner);
            }

            let pq_vk = MlDsa65VerifyingKey::<MlDsa65>::new_from_slice(&pq_pub_bytes)
                .map_err(|_| ContinuityError::InvalidPqPublicKey)?;

            let compact_pq_sig: String = pq_sig_b64
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let pq_sig_vec = BASE64_STANDARD
                .decode(&compact_pq_sig)
                .map_err(|_| ContinuityError::InvalidPqSignatureEncoding)?;
            if pq_sig_vec.len() != ML_DSA_65_SIGNATURE_LEN {
                return Err(ContinuityError::InvalidPqSignatureEncoding);
            }
            let pq_sig = MlDsa65Signature::<MlDsa65>::try_from(pq_sig_vec.as_slice())
                .map_err(|_| ContinuityError::InvalidPqSignatureEncoding)?;
            pq_vk
                .verify(&payload, &pq_sig)
                .map_err(|_| ContinuityError::MlDsa65VerificationFailed)?;

            (true, Some(BASE64_STANDARD.encode(&pq_pub_bytes)))
        }
    };

    Ok(VerifiedContinuityManifest {
        sequence: manifest.sequence,
        signed_by: BASE64_STANDARD.encode(ed_pub_bytes),
        pq_verified,
        pq_signed_by,
        payload_sha256,
        manifest,
    })
}

pub fn pinned_continuity_file_path(state_dir: &Path) -> PathBuf {
    state_dir.join(PINNED_MANIFEST_FILENAME)
}

pub fn load_pinned_continuity_state(
    state_dir: &Path,
) -> Result<Option<PersistedContinuityState>, ContinuityError> {
    let path = pinned_continuity_file_path(state_dir);
    let raw = match read_owner_file(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(ContinuityError::PersistenceError(format!(
                "failed to read {}: {e}",
                path.display()
            )));
        }
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| ContinuityError::PersistenceError(format!("corrupted pinned state JSON: {e}")))
}

pub fn save_pinned_continuity_state(
    state_dir: &Path,
    state: &PersistedContinuityState,
) -> Result<(), ContinuityError> {
    ensure_secure_dir(state_dir).map_err(ContinuityError::PersistenceError)?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| ContinuityError::PersistenceError(format!("failed to serialize state: {e}")))?;
    write_owner_only_file(&pinned_continuity_file_path(state_dir), &bytes)
        .map_err(ContinuityError::PersistenceError)
}

pub fn verify_and_pin_continuity_manifest(
    raw_value: &serde_json::Value,
    policy: &ContinuityTrustPolicy,
    state_dir: Option<&Path>,
) -> Result<VerifiedContinuityManifest, ContinuityError> {
    let existing = match state_dir {
        Some(dir) => load_pinned_continuity_state(dir)?,
        None => None,
    };

    let verified = verify_continuity_manifest(raw_value, policy, existing.as_ref())?;

    if let Some(dir) = state_dir {
        let now_u64 = policy
            .now_unix_secs
            .and_then(|s| u64::try_from(s).ok())
            .unwrap_or_else(|| {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            });

        let persisted = PersistedContinuityState {
            manifest: verified.manifest.clone(),
            sequence: verified.sequence,
            signed_by: verified.signed_by.clone(),
            pq_verified: verified.pq_verified,
            pq_signed_by: verified.pq_signed_by.clone(),
            payload_sha256: verified.payload_sha256.clone(),
            pinned_at_unix: existing.as_ref().map(|e| e.pinned_at_unix).unwrap_or(now_u64),
            verified_at_unix: now_u64,
        };
        save_pinned_continuity_state(dir, &persisted)?;
    }

    Ok(verified)
}

/// Computes ordered sovereign failover endpoints from a verified continuity manifest:
///   1. `backup_domains` (`https://<domain>`)
///   2. `onion_hosts` (`http://<onion>`) when `tor_enabled == true`
///   3. `pinned_edge_ips` (`https://<ip>` / `https://[<ipv6>]`) with TLS SPKI pin metadata
pub fn failover_endpoints(manifest: &ContinuityManifest, tor_enabled: bool) -> Vec<FailoverEndpoint> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    for domain in &manifest.backup_domains {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if !is_valid_domain(&clean, false) {
            continue;
        }
        let url = format!("https://{clean}");
        if seen.insert(url.clone()) {
            out.push(FailoverEndpoint {
                kind: FailoverEndpointKind::BackupDomain,
                url,
                host: clean,
                tls_spki_sha256: None,
                site: None,
                sev_snp_attested: false,
                measured_boot_uki: false,
            });
        }
    }

    if tor_enabled {
        for onion in &manifest.onion_hosts {
            let clean = onion.trim().trim_end_matches('.').to_ascii_lowercase();
            if !is_valid_onion_v3(&clean) {
                continue;
            }
            let url = format!("http://{clean}");
            if seen.insert(url.clone()) {
                out.push(FailoverEndpoint {
                    kind: FailoverEndpointKind::Onion,
                    url,
                    host: clean,
                    tls_spki_sha256: None,
                    site: None,
                    sev_snp_attested: false,
                    measured_boot_uki: false,
                });
            }
        }
    }

    for edge in &manifest.pinned_edge_ips {
        let ip_str = edge.ip.trim();
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            continue;
        };
        if is_forbidden_edge_ip(ip) {
            continue;
        }
        let formatted_host = match ip {
            IpAddr::V4(_) => ip.to_string(),
            IpAddr::V6(_) => format!("[{ip}]"),
        };
        let url = format!("https://{formatted_host}");
        let spki = edge
            .tls_spki_sha256
            .as_deref()
            .filter(|s| is_sha256_hex(s))
            .map(str::to_string);
        if seen.insert(url.clone()) {
            out.push(FailoverEndpoint {
                kind: FailoverEndpointKind::EdgeIp,
                url,
                host: ip.to_string(),
                tls_spki_sha256: spki,
                site: edge.site.clone(),
                sev_snp_attested: edge.sev_snp_attested,
                measured_boot_uki: edge.measured_boot_uki,
            });
        }
    }

    out
}

/// Ordered failover server URLs derived from `failover_endpoints`.
pub fn failover_server_urls(manifest: &ContinuityManifest, tor_enabled: bool) -> Vec<String> {
    failover_endpoints(manifest, tor_enabled)
        .into_iter()
        .map(|ep| ep.url)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use ml_dsa::{B32, ExpandedSigningKey};
    use serde_json::json;

    const FIXED_NOW: i64 = 1_796_700_000; // 2026-12-08T03:20:00Z
    const VALID_SPKI: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const VALID_ONION: &str = "elekhj7afj4qnrr4yd3bkzslsyo5jgfxw3orgjkhlcxifueodybyiiad.onion";

    fn build_unsigned_json(seq: u64) -> serde_json::Value {
        json!({
            "version": CONTINUITY_MANIFEST_VERSION,
            "sequence": seq,
            "issued_at": "2026-12-08T03:00:00Z",
            "expires_at": "2027-01-07T03:00:00Z",
            "primary_domain": "elektrine.com",
            "backup_domains": ["elektrine.org", "elektrine.net"],
            "onion_hosts": [VALID_ONION],
            "i2p_hosts": ["elektrine.i2p"],
            "pinned_edge_ips": [
                {
                    "ip": "198.51.100.10",
                    "measured_boot_uki": true,
                    "sev_snp_attested": true,
                    "site": "edge-eu1",
                    "tls_spki_sha256": VALID_SPKI
                },
                {
                    "ip": "2001:db8::42",
                    "measured_boot_uki": true,
                    "sev_snp_attested": true,
                    "site": "edge-us1",
                    "tls_spki_sha256": VALID_SPKI
                }
            ],
            "dnssec_ds_pins": ["2371 13 2 1234567890abcdef"],
            "mirrors": {
                "github": "https://github.com/elektrine-hq",
                "ipfs": "ipns://elektrine.com",
                "nostr": "npub1elektrine0000000000000000000000000000000000000000000000"
            }
        })
    }

    fn sign_manifest(
        mut val: serde_json::Value,
        ed_sk: &SigningKey,
        pq_sk: Option<&ExpandedSigningKey<MlDsa65>>,
    ) -> serde_json::Value {
        let payload = canonical_payload_from_value(&val).expect("canonical payload");
        let ed_sig = ed_sk.sign(&payload);
        let obj = val.as_object_mut().expect("object");
        obj.insert(
            "signed_by".to_string(),
            serde_json::Value::String(BASE64_STANDARD.encode(ed_sk.verifying_key().as_bytes())),
        );
        obj.insert(
            "ed25519_sig".to_string(),
            serde_json::Value::String(BASE64_STANDARD.encode(ed_sig.to_bytes())),
        );
        if let Some(sk) = pq_sk {
            let pq_pub = sk.verifying_key().encode();
            let pq_sig = sk
                .sign_deterministic(&payload, &[])
                .expect("mldsa65 sign")
                .encode();
            obj.insert(
                "pq_signed_by".to_string(),
                serde_json::Value::String(BASE64_STANDARD.encode(pq_pub.as_slice())),
            );
            obj.insert(
                "mldsa65_sig".to_string(),
                serde_json::Value::String(BASE64_STANDARD.encode(pq_sig.as_slice())),
            );
        }
        val
    }

    fn test_policy(
        ed_sk: &SigningKey,
        pq_sk: Option<&ExpandedSigningKey<MlDsa65>>,
    ) -> ContinuityTrustPolicy {
        ContinuityTrustPolicy {
            trusted_ed25519_pubkeys: vec![*ed_sk.verifying_key().as_bytes()],
            trusted_pq_pubkeys: pq_sk
                .map(|sk| vec![sk.verifying_key().encode().as_slice().to_vec()])
                .unwrap_or_default(),
            require_pq: false,
            allow_local: false,
            now_unix_secs: Some(FIXED_NOW),
        }
    }

    fn unique_temp_dir(label: &str) -> PathBuf {
        let mut rnd = [0u8; 8];
        crate::crypto::b64::fill_csprng(&mut rnd);
        std::env::temp_dir().join(format!(
            "elektrined-continuity-{label}-{}",
            data_encoding::HEXLOWER.encode(&rnd)
        ))
    }

    #[test]
    fn verifies_valid_hybrid_ed25519_and_mldsa65_manifest() {
        let ed_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x22u8; 32]));
        let signed = sign_manifest(build_unsigned_json(1), &ed_sk, Some(&pq_sk));
        let policy = test_policy(&ed_sk, Some(&pq_sk));

        let verified = verify_continuity_manifest(&signed, &policy, None).expect("valid hybrid");
        assert_eq!(verified.sequence, 1);
        assert!(verified.pq_verified);
        assert!(verified.pq_signed_by.is_some());
        assert_eq!(verified.manifest.primary_domain, "elektrine.com");
    }

    #[test]
    fn rejects_tampered_field_after_signing() {
        let ed_sk = SigningKey::from_bytes(&[0x12u8; 32]);
        let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x23u8; 32]));
        let mut signed = sign_manifest(build_unsigned_json(2), &ed_sk, Some(&pq_sk));
        signed["backup_domains"] = json!(["evil-hijack.example"]);

        let policy = test_policy(&ed_sk, Some(&pq_sk));
        let err = verify_continuity_manifest(&signed, &policy, None).unwrap_err();
        assert_eq!(err, ContinuityError::Ed25519VerificationFailed);
    }

    #[test]
    fn rejects_sequence_rollback_and_same_sequence_equivocation() {
        let ed_sk = SigningKey::from_bytes(&[0x13u8; 32]);
        let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x24u8; 32]));
        let policy = test_policy(&ed_sk, Some(&pq_sk));
        let dir = unique_temp_dir("rollback");

        let seq5 = sign_manifest(build_unsigned_json(5), &ed_sk, Some(&pq_sk));
        let v5 =
            verify_and_pin_continuity_manifest(&seq5, &policy, Some(&dir)).expect("pin seq 5");
        assert_eq!(v5.sequence, 5);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(pinned_continuity_file_path(&dir)).expect("stat");
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        // Rollback to seq 4 must fail closed.
        let seq4 = sign_manifest(build_unsigned_json(4), &ed_sk, Some(&pq_sk));
        let err = verify_and_pin_continuity_manifest(&seq4, &policy, Some(&dir)).unwrap_err();
        assert_eq!(
            err,
            ContinuityError::SequenceRollback {
                incoming: 4,
                pinned: 5
            }
        );

        // Equivocating different payload at same seq 5 must fail closed.
        let mut alt_seq5_raw = build_unsigned_json(5);
        alt_seq5_raw["backup_domains"] = json!(["different-backup.org"]);
        let alt_seq5 = sign_manifest(alt_seq5_raw, &ed_sk, Some(&pq_sk));
        let eq_err =
            verify_and_pin_continuity_manifest(&alt_seq5, &policy, Some(&dir)).unwrap_err();
        assert_eq!(eq_err, ContinuityError::SequenceEquivocation { sequence: 5 });

        // Advancing to seq 6 succeeds and updates pinned file.
        let seq6 = sign_manifest(build_unsigned_json(6), &ed_sk, Some(&pq_sk));
        let v6 = verify_and_pin_continuity_manifest(&seq6, &policy, Some(&dir))
            .expect("advance to seq 6");
        assert_eq!(v6.sequence, 6);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_pq_downgrade_after_pq_pin() {
        let ed_sk = SigningKey::from_bytes(&[0x14u8; 32]);
        let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x25u8; 32]));
        let policy = test_policy(&ed_sk, Some(&pq_sk));
        let dir = unique_temp_dir("pq-downgrade");

        let seq1_pq = sign_manifest(build_unsigned_json(1), &ed_sk, Some(&pq_sk));
        verify_and_pin_continuity_manifest(&seq1_pq, &policy, Some(&dir))
            .expect("pin hybrid pq seq 1");

        // Next sequence omits ML-DSA-65 -> PQ downgrade must be rejected!
        let seq2_classical = sign_manifest(build_unsigned_json(2), &ed_sk, None);
        let err =
            verify_and_pin_continuity_manifest(&seq2_classical, &policy, Some(&dir)).unwrap_err();
        assert_eq!(err, ContinuityError::PqDowngradeDetected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_expired_and_invalid_mldsa65_signature() {
        let ed_sk = SigningKey::from_bytes(&[0x15u8; 32]);
        let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x26u8; 32]));
        let mut policy = test_policy(&ed_sk, Some(&pq_sk));

        // Corrupt ML-DSA-65 signature while keeping Ed25519 valid.
        let mut bad_pq = sign_manifest(build_unsigned_json(1), &ed_sk, Some(&pq_sk));
        let mut sig_bytes = BASE64_STANDARD
            .decode(bad_pq["mldsa65_sig"].as_str().unwrap())
            .unwrap();
        sig_bytes[0] ^= 0xFF;
        bad_pq["mldsa65_sig"] = serde_json::Value::String(BASE64_STANDARD.encode(&sig_bytes));
        assert_eq!(
            verify_continuity_manifest(&bad_pq, &policy, None).unwrap_err(),
            ContinuityError::MlDsa65VerificationFailed
        );

        // Expired manifest rejected.
        let valid = sign_manifest(build_unsigned_json(1), &ed_sk, Some(&pq_sk));
        policy.now_unix_secs = Some(1_850_000_000);
        assert_eq!(
            verify_continuity_manifest(&valid, &policy, None).unwrap_err(),
            ContinuityError::Expired
        );
    }

    #[test]
    fn computes_ordered_failover_urls_with_and_without_tor() {
        let ed_sk = SigningKey::from_bytes(&[0x16u8; 32]);
        let signed = sign_manifest(build_unsigned_json(1), &ed_sk, None);
        let manifest: ContinuityManifest = serde_json::from_value(signed).expect("parse");

        let without_tor = failover_server_urls(&manifest, false);
        assert_eq!(
            without_tor,
            vec![
                "https://elektrine.org".to_string(),
                "https://elektrine.net".to_string(),
                "https://198.51.100.10".to_string(),
                "https://[2001:db8::42]".to_string(),
            ]
        );

        let with_tor = failover_server_urls(&manifest, true);
        assert_eq!(
            with_tor,
            vec![
                "https://elektrine.org".to_string(),
                "https://elektrine.net".to_string(),
                format!("http://{VALID_ONION}"),
                "https://198.51.100.10".to_string(),
                "https://[2001:db8::42]".to_string(),
            ]
        );

        let endpoints = failover_endpoints(&manifest, true);
        assert_eq!(endpoints[0].kind, FailoverEndpointKind::BackupDomain);
        assert_eq!(endpoints[2].kind, FailoverEndpointKind::Onion);
        assert_eq!(endpoints[3].kind, FailoverEndpointKind::EdgeIp);
        assert_eq!(endpoints[3].tls_spki_sha256.as_deref(), Some(VALID_SPKI));
        assert_eq!(endpoints[3].site.as_deref(), Some("edge-eu1"));
    }

    #[tokio::test]
    async fn client_fetches_pins_and_fails_over_when_primary_is_hijacked() {
        use axum::{Json, Router, routing::get};
        use std::sync::{Arc, Mutex};

        let ed_sk = SigningKey::from_bytes(&[0x31u8; 32]);
        let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x41u8; 32]));
        let valid_manifest = sign_manifest(build_unsigned_json(3), &ed_sk, Some(&pq_sk));
        let policy = test_policy(&ed_sk, Some(&pq_sk));

        let served = Arc::new(Mutex::new(valid_manifest.clone()));
        let served_clone = Arc::clone(&served);

        let app = Router::new().route(
            CONTINUITY_WELL_KNOWN_PATH,
            get(move || {
                let body = served_clone.lock().unwrap().clone();
                async move { Json(body) }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = unique_temp_dir("client-failover");
        let client = crate::client::ElektrineApiClient::new(&format!("http://{addr}"))
            .with_trust_state_dir(&dir);

        // 1. Primary serves authentic hybrid-signed manifest -> pinned atomically.
        let verified = client
            .fetch_and_pin_continuity_manifest_with_policy(&policy)
            .await
            .expect("fetch and pin");
        assert_eq!(verified.sequence, 3);
        assert!(verified.pq_verified);

        let failovers = client.resolve_failover_urls().expect("resolve failovers");
        assert_eq!(failovers[0].url, "https://elektrine.org");
        assert_eq!(failovers[2].url, "https://198.51.100.10");

        // 2. Simulate registrar seizure: primary now returns a manifest signed by an attacker key.
        let attacker_sk = SigningKey::from_bytes(&[0x99u8; 32]);
        let hijacked = sign_manifest(build_unsigned_json(99), &attacker_sk, None);
        *served.lock().unwrap() = hijacked;

        let outcome = client
            .refresh_continuity_or_failover(&policy)
            .await
            .expect("failover fallback returned");
        let fallback_endpoints = outcome.expect_err("must fall back on hijacked primary");
        assert_eq!(fallback_endpoints[0].url, "https://elektrine.org");
        assert_eq!(fallback_endpoints[2].tls_spki_sha256.as_deref(), Some(VALID_SPKI));

        server_task.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_empty_trusted_ed25519_pubkeys_fail_closed() {
        let ed_sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let signed = sign_manifest(build_unsigned_json(1), &ed_sk, None);
        let empty_policy = ContinuityTrustPolicy {
            trusted_ed25519_pubkeys: Vec::new(),
            trusted_pq_pubkeys: Vec::new(),
            require_pq: false,
            allow_local: false,
            now_unix_secs: Some(FIXED_NOW),
        };
        assert_eq!(
            verify_continuity_manifest(&signed, &empty_policy, None).unwrap_err(),
            ContinuityError::UntrustedSigner
        );
    }

    #[test]
    fn m7_rejects_empty_trusted_pq_pubkeys_fail_closed() {
        let ed_sk = SigningKey::from_bytes(&[0x56u8; 32]);
        let pq_sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x66u8; 32]));
        let signed = sign_manifest(build_unsigned_json(1), &ed_sk, Some(&pq_sk));
        let policy_without_pq = ContinuityTrustPolicy {
            trusted_ed25519_pubkeys: vec![*ed_sk.verifying_key().as_bytes()],
            trusted_pq_pubkeys: Vec::new(),
            require_pq: false,
            allow_local: false,
            now_unix_secs: Some(FIXED_NOW),
        };
        assert_eq!(
            verify_continuity_manifest(&signed, &policy_without_pq, None).unwrap_err(),
            ContinuityError::UntrustedPqSigner
        );
    }

    #[test]
    fn official_elektrine_hosts_include_backup_domains_and_onion() {
        assert!(is_official_elektrine_host("elektrine.com"));
        assert!(is_official_elektrine_host("mail.elektrine.com"));
        assert!(is_official_elektrine_host("elektrine.org"));
        assert!(is_official_elektrine_host("api.elektrine.org"));
        assert!(is_official_elektrine_host("elektrine.net"));
        assert!(is_official_elektrine_host("edge.elektrine.net."));
        assert!(is_official_elektrine_host(VALID_ONION));
        assert!(!is_official_elektrine_host("evil-elektrine.org"));
        assert!(!is_official_elektrine_host("example.com"));
    }
}
