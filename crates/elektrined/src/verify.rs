//! End-to-end cryptographic transparency verifier (`elektrined verify`).
//!
//! Independently verifies every public transparency claim published by an
//! Elektrine server using statically pinned roots (FIPS 204 ML-DSA-65 canary
//! key SHA-256, offline Ed25519 + ML-DSA-65 release keys, KT log & witness
//! keys, and AMD SEV-SNP ARK root fingerprints):
//!
//! 1. Pinned canary ML-DSA-65 public key (`/canary-key.mldsa65.pem`)
//! 2. Signing keys ledger (`/api/transparency/keys` + `.mldsa65.sig`)
//! 3. Pinned UKI launch measurements (`/api/attestations/uki-pins` + `.mldsa65.sig`)
//! 4. Warrant canary (`/canary/current.md` + `.mldsa65.sig` + freshness)
//! 5. Key Transparency signed tree head (Ed25519), C2SP witness checkpoint quorum,
//!    and KT witness SEV-SNP reports (`/api/kt/head`, `/api/kt/checkpoint`, `/api/kt/witnesses`)
//! 6. Live AMD SEV-SNP hardware chains (pinned AMD ARK -> ASK -> VCEK X.509,
//!    CVE-2024-56161 TCB floors, VCEK OIDs, ECDSA P-384 signature over bytes 0..672,
//!    `REPORT_DATA` key bindings, ML-DSA-65 UKI pin match, and KT Merkle inclusion)
//!    across Mail, Edge, Maid, and Monarch (`/api/attestations/log`, `/health/monarch`)
//! 7. Frontend build manifest (`/.well-known/elektrine-build.json`) & Sovereign
//!    Continuity Manifest (`/.well-known/elektrine-continuity.json`)
//! 8. `elektrined` release `SHA256SUMS` Ed25519 + ML-DSA-65 signatures

use crate::config::Config;
use crate::crypto::b64::*;
use crate::crypto::continuity::canonical_payload_from_value;
use crate::crypto::kt::{
    TrustedWitness, rfc6962_leaf_hash, verify_checkpoint_with_witnesses, verify_consistency_proof,
    verify_inclusion_proof,
};
use crate::crypto::release_verify::{
    DEFAULT_RELEASE_PQ_PUBKEY_B64, DEFAULT_RELEASE_PUBKEY_B64, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN, parse_ed25519_release_pubkey, parse_mldsa65_release_pubkey,
    verify_sha256sums_mldsa65_signature, verify_sha256sums_signature,
};
use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519Key};
use ml_dsa::{
    KeyInit, MlDsa65, Signature as MlDsa65Signature, VerifyingKey as MlDsa65VerifyingKey,
};
use ring::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_FIXED,
    RSA_PKCS1_2048_8192_SHA384, RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384,
    RSA_PSS_2048_8192_SHA512, UnparsedPublicKey,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const PINNED_CANARY_MLDSA65_PUBKEY_SHA256: &str =
    "343c42e5c2ebbd654a66e5ff9ed6799bd4d5018060cf537193ef1393e1d71dfc";

const ARK_MILAN_SHA256: &str = "69d063b45344d26a2e94e1f4210de49ef555308287d4c174445c95639a540bcd";
const ARK_GENOA_SHA256: &str = "4c6598d19c18719c5dfd4a7d335f674e5bfe1d8f800cea2cf270c10d103db2f1";
const ARK_TURIN_SHA256: &str = "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a";

const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";
const OID_SHA384: &str = "2.16.840.1.101.3.4.2.2";
const OID_SHA512: &str = "2.16.840.1.101.3.4.2.3";
const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_AMD_BL_SPL: &str = "1.3.6.1.4.1.3704.1.3.1";
const OID_AMD_TEE_SPL: &str = "1.3.6.1.4.1.3704.1.3.2";
const OID_AMD_SNP_SPL: &str = "1.3.6.1.4.1.3704.1.3.3";
const OID_AMD_UCODE_SPL: &str = "1.3.6.1.4.1.3704.1.3.8";
const OID_AMD_FMC_SPL: &str = "1.3.6.1.4.1.3704.1.3.9";
const OID_AMD_HWID: &str = "1.3.6.1.4.1.3704.1.4";

const REKOR_DEFAULT_PUBLIC_KEY_SPKI_B64: &str =
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwrkBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==";
const REKOR_DEFAULT_LOG_ID: &str =
    "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d";

#[derive(Debug, Clone, Default)]
pub(crate) struct UkiPins {
    all: HashSet<String>,
    by_profile: HashMap<String, HashSet<String>>,
}

impl UkiPins {
    pub(crate) fn from_value(parsed: &Value) -> Self {
        let mut out = Self::default();
        if let Some(arr) = parsed.get("measurements").and_then(Value::as_array) {
            for item in arr {
                let Some(m) = item.get("measurement").and_then(Value::as_str) else {
                    continue;
                };
                let hex = m.trim().to_ascii_lowercase();
                if hex.len() != 96 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    continue;
                }
                out.all.insert(hex.clone());
                if let Some(profile) = item.get("profile").and_then(Value::as_str) {
                    let norm_p = profile.trim().to_ascii_lowercase();
                    if !norm_p.is_empty() {
                        out.by_profile.entry(norm_p).or_default().insert(hex);
                    }
                }
            }
        }
        out
    }

    pub(crate) fn is_pinned_for_kind(&self, kind: &str, measurement_hex: &str) -> bool {
        let norm = measurement_hex.trim().to_ascii_lowercase();
        let allowed: &[&str] = match kind {
            "mta_relay" | "mta_outbound_relay" => &["mx"],
            "edge_node" => &["edge"],
            "maid_node" => &["maid", "mx"],
            "kt_witness" => &["mx", "edge", "witness"],
            "dedicated_node" => &["node"],
            _ => return false,
        };
        if !self.by_profile.is_empty() {
            return allowed
                .iter()
                .any(|p| self.by_profile.get(*p).is_some_and(|s| s.contains(&norm)));
        }
        self.all.contains(&norm)
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let trimmed = s.trim();
    if trimmed.is_empty() || !trimmed.len().is_multiple_of(2) {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_iso_date_end_unix(s: &str) -> Option<u64> {
    let parts: Vec<&str> = s.trim().split('-').collect();
    if parts.len() != 3 {
        return None;
    }
    let y: i64 = parts[0].parse().ok()?;
    let m: i64 = parts[1].parse().ok()?;
    let d: i64 = parts[2].parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let secs = days_from_civil(y, m, d) * 86_400 + 86_399;
    u64::try_from(secs).ok()
}

fn parse_rfc3339_unix(s: &str) -> Option<u64> {
    let trimmed = s.trim();
    let (date_part, time_raw) = trimmed.split_once('T')?;
    let time_part = time_raw
        .strip_suffix('Z')
        .or_else(|| time_raw.strip_suffix('z'))
        .or_else(|| time_raw.split_once('+').map(|(t, _)| t))?;
    let time_main = time_part.split('.').next()?;
    let dparts: Vec<&str> = date_part.split('-').collect();
    let tparts: Vec<&str> = time_main.split(':').collect();
    if dparts.len() != 3 || tparts.len() != 3 {
        return None;
    }
    let y: i64 = dparts[0].parse().ok()?;
    let mo: i64 = dparts[1].parse().ok()?;
    let da: i64 = dparts[2].parse().ok()?;
    let hh: i64 = tparts[0].parse().ok()?;
    let mm: i64 = tparts[1].parse().ok()?;
    let ss: i64 = tparts[2].parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&da) || hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let secs = days_from_civil(y, mo, da) * 86_400 + hh * 3600 + mm * 60 + ss;
    u64::try_from(secs).ok()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_canary_date_or_timestamp(s: &str) -> Option<u64> {
    parse_rfc3339_unix(s).or_else(|| parse_iso_date_end_unix(s))
}

fn parse_canary_valid_until_from_markdown(markdown: &str) -> Option<(String, u64)> {
    let mut found: Option<(String, u64)> = None;
    for raw_line in markdown.lines() {
        let line = raw_line.trim();
        if line.len() < 12 || !line[..12].eq_ignore_ascii_case("valid until:") {
            continue;
        }
        let rest = line[12..].trim();
        let token = rest.split_whitespace().next()?;
        let unix = parse_canary_date_or_timestamp(token)?;
        if found.is_some() {
            return None;
        }
        found = Some((token.to_string(), unix));
    }
    found
}

fn verify_canary_freshness(
    canary_bytes: &[u8],
    canaries_json: &Value,
    now_secs: u64,
) -> Result<u64, &'static str> {
    let markdown = std::str::from_utf8(canary_bytes).map_err(|_| "invalid_canary_utf8")?;
    let (_signed_raw, signed_exp) =
        parse_canary_valid_until_from_markdown(markdown).ok_or("missing_signed_valid_until")?;
    if signed_exp < now_secs {
        return Err("signed_canary_expired");
    }

    let cur = canaries_json
        .get("current")
        .ok_or("missing_current_canary")?;
    if cur.get("status").and_then(Value::as_str) != Some("active") {
        return Err("canary_not_active");
    }
    let expected_sha = sha256_hex(canary_bytes);
    let digest_ok = cur
        .get("sha256")
        .and_then(Value::as_str)
        .is_some_and(|s| s.trim().eq_ignore_ascii_case(&expected_sha));
    if !digest_ok {
        return Err("canary_digest_mismatch");
    }
    let json_exp = cur
        .get("valid_until")
        .and_then(Value::as_str)
        .and_then(parse_canary_date_or_timestamp)
        .ok_or("missing_json_valid_until")?;
    if json_exp < now_secs {
        return Err("json_canary_expired");
    }
    if json_exp != signed_exp {
        return Err("canary_valid_until_mismatch");
    }
    Ok(signed_exp)
}

fn verify_kt_manifest_leaf(leaf: &[u8], address: &str, fingerprint: &str) -> bool {
    if leaf.len() != 75 || leaf[0] != 1 || leaf[33] != 4 || leaf[34] != 32 {
        return false;
    }
    let Some(fp_hex) = fingerprint.trim().strip_prefix("manifest:") else {
        return false;
    };
    let Some(fp_bytes) = hex_decode(fp_hex) else {
        return false;
    };
    if fp_bytes.len() != 32 {
        return false;
    }
    let mut addr_hasher = Sha256::new();
    addr_hasher.update(b"elektrine-kt:");
    addr_hasher.update(address.trim().to_ascii_lowercase().as_bytes());
    let expected_addr_hash = addr_hasher.finalize();
    leaf[1..33] == expected_addr_hash[..] && leaf[35..67] == fp_bytes[..]
}

fn verify_rekor_anchor(
    anchor: &Value,
    head_origin: Option<&str>,
    head_size: u64,
    head_root_b64: &str,
) -> Result<(u64, String, u64), &'static str> {
    let log_id = anchor
        .get("log_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if log_id != REKOR_DEFAULT_LOG_ID {
        return Err("rekor_log_id_mismatch");
    }

    let spki = decode_b64_loose(REKOR_DEFAULT_PUBLIC_KEY_SPKI_B64).ok_or("invalid_rekor_spki")?;
    let spki_hash = Sha256::digest(&spki);
    if hex_encode(&spki_hash) != REKOR_DEFAULT_LOG_ID || spki.len() < 65 {
        return Err("invalid_rekor_spki");
    }
    let raw_p256_pub = &spki[spki.len() - 65..];
    let expected_key_id = &spki_hash[0..4];

    let proof = anchor
        .get("inclusion_proof")
        .ok_or("missing_inclusion_proof")?;
    let proof_root_hex = proof
        .get("rootHash")
        .and_then(Value::as_str)
        .ok_or("missing_proof_root_hash")?;
    let proof_root = hex_decode(proof_root_hex).ok_or("invalid_proof_root_hash")?;
    if proof_root.len() != 32 {
        return Err("invalid_proof_root_hash");
    }
    let proof_tree_size = proof
        .get("treeSize")
        .and_then(Value::as_u64)
        .filter(|&s| s > 0)
        .ok_or("invalid_proof_tree_size")?;
    let proof_index = proof
        .get("logIndex")
        .and_then(Value::as_u64)
        .filter(|&i| i < proof_tree_size)
        .ok_or("invalid_proof_log_index")?;
    let proof_hashes = proof
        .get("hashes")
        .and_then(Value::as_array)
        .ok_or("missing_proof_hashes")?;

    let checkpoint_note = proof
        .get("checkpoint")
        .and_then(Value::as_str)
        .ok_or("missing_rekor_checkpoint")?;
    let (body_no_lf, sig_block) = checkpoint_note
        .split_once("\n\n")
        .ok_or("malformed_rekor_checkpoint")?;
    let lines: Vec<&str> = body_no_lf.split('\n').collect();
    if lines.len() < 3 {
        return Err("malformed_rekor_checkpoint");
    }
    let cp_size: u64 = lines[1].parse().map_err(|_| "malformed_rekor_checkpoint")?;
    let cp_root = decode_b64_loose(lines[2]).ok_or("malformed_rekor_checkpoint")?;
    if cp_size != proof_tree_size || cp_root != proof_root {
        return Err("rekor_checkpoint_root_mismatch");
    }
    let signed_body = format!("{body_no_lf}\n");

    let verifier = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, raw_p256_pub);
    let mut cp_sig_ok = false;
    for raw_line in sig_block.lines() {
        let line = raw_line.trim();
        let rest = line
            .strip_prefix('\u{2014}')
            .or_else(|| line.strip_prefix("--"))
            .map(str::trim_start);
        let Some(rest) = rest else { continue };
        let Some((_name, sig_b64)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        let Some(decoded) = decode_b64_loose(sig_b64.trim()) else {
            continue;
        };
        if decoded.len() > 4
            && &decoded[0..4] == expected_key_id
            && verifier
                .verify(signed_body.as_bytes(), &decoded[4..])
                .is_ok()
        {
            cp_sig_ok = true;
            break;
        }
    }
    if !cp_sig_ok {
        return Err("invalid_rekor_checkpoint_signature");
    }

    // Bind DSSE entry body to this Elektrine KT checkpoint and verify RFC 6962 inclusion.
    let entry_body_b64 = anchor
        .get("entry_body")
        .and_then(Value::as_str)
        .or_else(|| proof.get("entryBody").and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("missing_rekor_entry_body")?;
    let raw_entry = decode_b64_loose(entry_body_b64).ok_or("invalid_rekor_entry_body")?;
    let entry_json: Value =
        serde_json::from_slice(&raw_entry).map_err(|_| "invalid_rekor_entry_body")?;
    if entry_json.get("kind").and_then(Value::as_str) != Some("dsse") {
        return Err("rekor_entry_not_dsse");
    }

    let anchor_origin_raw = anchor
        .get("origin")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let head_origin_clean = head_origin.map(str::trim).filter(|s| !s.is_empty());
    if let (Some(ao), Some(ho)) = (anchor_origin_raw, head_origin_clean)
        && ao != ho
    {
        return Err("rekor_origin_mismatch");
    }
    let anchor_origin = anchor_origin_raw
        .or(head_origin_clean)
        .ok_or("missing_anchor_origin")?;
    let anchor_size = anchor
        .get("tree_size")
        .and_then(Value::as_u64)
        .filter(|&s| s > 0)
        .ok_or("invalid_anchor_tree_size")?;
    let anchor_root = anchor
        .get("root_hash")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("missing_anchor_root_hash")?;
    if anchor_size > head_size {
        return Err("rekor_anchor_exceeds_head_size");
    }
    if anchor_size == head_size && anchor_root != head_root_b64.trim() {
        return Err("rekor_anchor_root_mismatch");
    }

    let expected_cp = format!("{anchor_origin}\n{anchor_size}\n{anchor_root}\n");
    let spec = entry_json.get("spec").ok_or("rekor_entry_not_dsse")?;
    let mut binds_cp = false;
    if let Some(env_val) = spec
        .get("proposedContent")
        .and_then(|pc| pc.get("envelope"))
    {
        let env_obj: Option<Value> = match env_val {
            Value::String(s) => serde_json::from_str(s).ok(),
            Value::Object(_) => Some(env_val.clone()),
            _ => None,
        };
        let ptype_ok = env_obj
            .as_ref()
            .and_then(|o| o.get("payloadType"))
            .and_then(Value::as_str)
            .is_none_or(|pt| pt == "text/plain");
        if ptype_ok
            && let Some(payload_b64) = env_obj
                .as_ref()
                .and_then(|o| o.get("payload"))
                .and_then(Value::as_str)
            && let Some(payload) = decode_b64_loose(payload_b64)
            && payload == expected_cp.as_bytes()
        {
            binds_cp = true;
        }
    } else if spec
        .get("payloadHash")
        .and_then(|ph| ph.get("algorithm"))
        .and_then(Value::as_str)
        == Some("sha256")
        && spec
            .get("payloadType")
            .and_then(Value::as_str)
            .is_none_or(|pt| pt == "text/plain")
        && let Some(val) = spec
            .get("payloadHash")
            .and_then(|ph| ph.get("value"))
            .and_then(Value::as_str)
        && val.trim().eq_ignore_ascii_case(&sha256_hex(expected_cp.as_bytes()))
    {
        binds_cp = true;
    }
    if !binds_cp {
        return Err("rekor_entry_checkpoint_mismatch");
    }

    let mut path_b64 = Vec::with_capacity(proof_hashes.len());
    for h in proof_hashes {
        let hs = h.as_str().ok_or("invalid_proof_hashes")?;
        let hb = hex_decode(hs).ok_or("invalid_proof_hashes")?;
        if hb.len() != 32 {
            return Err("invalid_proof_hashes");
        }
        path_b64.push(BASE64_STANDARD.encode(&hb));
    }
    let rekor_leaf_hash = rfc6962_leaf_hash(&raw_entry);
    let proof_root_b64 = BASE64_STANDARD.encode(&proof_root);
    verify_inclusion_proof(
        &rekor_leaf_hash,
        proof_index,
        proof_tree_size,
        &path_b64,
        &proof_root_b64,
    )
    .map_err(|_| "rekor_merkle_inclusion_failed")?;

    if let Some(set_b64) = anchor
        .get("signed_entry_timestamp")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let int_time = anchor
            .get("integrated_time")
            .and_then(Value::as_i64)
            .ok_or("invalid_rekor_set_metadata")?;
        let entry_idx = anchor
            .get("log_index")
            .and_then(Value::as_u64)
            .ok_or("invalid_rekor_set_metadata")?;
        let set_sig = decode_b64_loose(set_b64).ok_or("invalid_rekor_set_signature")?;
        let body_json = serde_json::to_string(entry_body_b64).map_err(|_| "invalid_rekor_set_metadata")?;
        let log_id_json = serde_json::to_string(anchor.get("log_id").and_then(Value::as_str).unwrap_or(""))
            .map_err(|_| "invalid_rekor_set_metadata")?;
        let canonical_set = format!(
            r#"{{"body":{body_json},"integratedTime":{int_time},"logID":{log_id_json},"logIndex":{entry_idx}}}"#
        );
        verifier
            .verify(canonical_set.as_bytes(), &set_sig)
            .map_err(|_| "invalid_rekor_set_signature")?;
    }

    Ok((anchor_size, anchor_root.to_string(), proof_index))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditCheck {
    pub id: String,
    pub title: String,
    pub status: CheckStatus,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditSummary {
    pub pass: usize,
    pub warn: usize,
    pub fail: usize,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    pub origin: String,
    pub duration_ms: u64,
    pub summary: AuditSummary,
    pub checks: Vec<AuditCheck>,
}

impl AuditReport {
    pub fn print_human(&self) {
        println!(
            "Elektrine Transparency Audit - {} ({}ms)",
            self.origin, self.duration_ms
        );
        println!(
            "Summary: {} passed, {} notes/warnings, {} failed ({} total)\n",
            self.summary.pass, self.summary.warn, self.summary.fail, self.summary.total
        );
        for check in &self.checks {
            let tag = match check.status {
                CheckStatus::Pass => "PASS",
                CheckStatus::Warn => "WARN",
                CheckStatus::Fail => "FAIL",
            };
            println!("  [{tag}] {} - {}", check.title, check.summary);
        }
    }
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub(crate) fn sha512_bytes(bytes: &[u8]) -> [u8; 64] {
    let digest = Sha512::digest(bytes);
    let mut out = [0u8; 64];
    out.copy_from_slice(&digest);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_b64_loose(input: &str) -> Option<Vec<u8>> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            other => other,
        })
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let pad = (4 - (cleaned.len() % 4)) % 4;
    let padded = format!("{cleaned}{}", "=".repeat(pad));
    BASE64_STANDARD.decode(padded.as_bytes()).ok()
}

pub fn parse_mldsa65_pem(pem_text: &str) -> Option<Vec<u8>> {
    let body: String = pem_text
        .lines()
        .filter(|l| !l.trim().starts_with("-----"))
        .collect();
    let der = decode_b64_loose(&body)?;
    if der.len() < ML_DSA_65_PUBLIC_KEY_LEN {
        return None;
    }
    Some(der[der.len() - ML_DSA_65_PUBLIC_KEY_LEN..].to_vec())
}

pub fn verify_mldsa65_raw(payload: &[u8], sig: &[u8], pubkey: &[u8]) -> bool {
    if sig.len() != ML_DSA_65_SIGNATURE_LEN || pubkey.len() != ML_DSA_65_PUBLIC_KEY_LEN {
        return false;
    }
    let Ok(vk_bytes) = pubkey.try_into() else {
        return false;
    };
    let Ok(sig_bytes) = sig.try_into() else {
        return false;
    };
    let vk = MlDsa65VerifyingKey::<MlDsa65>::new(vk_bytes);
    let Some(signature) = MlDsa65Signature::<MlDsa65>::decode(sig_bytes) else {
        return false;
    };
    vk.verify(payload, &signature).is_ok()
}

pub(crate) fn verify_ed25519_b64(pub_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
    let Some(pub_bytes) = decode_b64_loose(pub_b64) else {
        return false;
    };
    let Some(sig_bytes) = decode_b64_loose(sig_b64) else {
        return false;
    };
    let Ok(pk_arr): Result<[u8; 32], _> = pub_bytes.try_into() else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_bytes.try_into() else {
        return false;
    };
    let Ok(vk) = Ed25519Key::from_bytes(&pk_arr) else {
        return false;
    };
    if vk.is_weak() {
        return false;
    }
    let sig = Ed25519Signature::from_bytes(&sig_arr);
    vk.verify_strict(msg, &sig).is_ok()
}

// --- Minimal strict ASN.1 DER / X.509 / AMD SEV-SNP verifier ----------------

struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
    next: usize,
}

fn read_der_tlv(bytes: &[u8], offset: usize) -> Result<DerTlv<'_>, &'static str> {
    if offset + 2 > bytes.len() {
        return Err("der_eof");
    }
    let tag = bytes[offset];
    let lb = bytes[offset + 1];
    let (len, hdr) = if lb < 0x80 {
        (lb as usize, 2usize)
    } else {
        let n = (lb & 0x7f) as usize;
        if n == 0 || n > 4 || offset + 2 + n > bytes.len() {
            return Err("der_len");
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | (bytes[offset + 2 + i] as usize);
        }
        (l, 2 + n)
    };
    let vs = offset + hdr;
    let ve = vs.checked_add(len).ok_or("der_oob")?;
    if ve > bytes.len() {
        return Err("der_oob");
    }
    Ok(DerTlv {
        tag,
        raw: &bytes[offset..ve],
        value: &bytes[vs..ve],
        next: ve,
    })
}

fn read_der_children(bytes: &[u8]) -> Result<Vec<DerTlv<'_>>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let child = read_der_tlv(bytes, pos)?;
        pos = child.next;
        out.push(child);
    }
    if pos != bytes.len() {
        return Err("der_trailing");
    }
    Ok(out)
}

fn parse_der_oid(val: &[u8]) -> Result<String, &'static str> {
    if val.is_empty() {
        return Err("der_oid");
    }
    let mut parts = vec![(val[0] / 40).to_string(), (val[0] % 40).to_string()];
    let mut acc: u128 = 0;
    let mut in_arc = false;
    for &b in &val[1..] {
        acc = (acc << 7) | u128::from(b & 0x7f);
        in_arc = true;
        if (b & 0x80) == 0 {
            parts.push(acc.to_string());
            acc = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err("der_oid");
    }
    Ok(parts.join("."))
}

fn parse_der_uint(der: &[u8]) -> Result<u64, &'static str> {
    let tlv = read_der_tlv(der, 0)?;
    if tlv.tag != 0x02 || tlv.value.is_empty() || tlv.value.len() > 8 || (tlv.value[0] & 0x80) != 0
    {
        return Err("der_uint");
    }
    let mut val = 0u64;
    for &b in tlv.value {
        val = (val << 8) | u64::from(b);
    }
    Ok(val)
}

struct ParsedX509<'a> {
    tbs: &'a [u8],
    spki_pubkey_bits: &'a [u8],
    sig_alg_oid: String,
    pss_hash_oid: String,
    sig_bytes: &'a [u8],
    is_ca: bool,
    not_before_unix: u64,
    not_after_unix: u64,
    extensions: HashMap<String, &'a [u8]>,
}

fn parse_asn1_time_unix(tlv: &DerTlv<'_>) -> Result<u64, &'static str> {
    let s = std::str::from_utf8(tlv.value).map_err(|_| "x509_time_utf8")?;
    let (year, rest): (i64, &str) = match tlv.tag {
        0x17 if s.len() >= 13 && s.ends_with('Z') => {
            let yy: i64 = s[0..2].parse().map_err(|_| "x509_time_parse")?;
            let yr = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (yr, &s[2..12])
        }
        0x18 if s.len() >= 15 && s.ends_with('Z') => {
            let yr: i64 = s[0..4].parse().map_err(|_| "x509_time_parse")?;
            (yr, &s[4..14])
        }
        _ => return Err("x509_time_tag"),
    };
    let month: i64 = rest[0..2].parse().map_err(|_| "x509_time_parse")?;
    let day: i64 = rest[2..4].parse().map_err(|_| "x509_time_parse")?;
    let hour: i64 = rest[4..6].parse().map_err(|_| "x509_time_parse")?;
    let minute: i64 = rest[6..8].parse().map_err(|_| "x509_time_parse")?;
    let second: i64 = rest[8..10].parse().map_err(|_| "x509_time_parse")?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return Err("x509_time_range");
    }
    // Howard Hinnant civil-from-days inverse (UTC days since 1970-01-01).
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + hour * 3600 + minute * 60 + second;
    u64::try_from(secs).map_err(|_| "x509_time_before_epoch")
}

fn parse_x509(der: &[u8]) -> Result<ParsedX509<'_>, &'static str> {
    let outer = read_der_tlv(der, 0)?;
    if outer.tag != 0x30 || outer.next != der.len() {
        return Err("x509_outer");
    }
    let top = read_der_children(outer.value)?;
    if top.len() != 3 || top[0].tag != 0x30 || top[1].tag != 0x30 || top[2].tag != 0x03 {
        return Err("x509_top");
    }
    if top[2].value.len() < 2 || top[2].value[0] != 0 {
        return Err("x509_sig_bits");
    }
    let sig_alg_children = read_der_children(top[1].value)?;
    let sig_alg_oid = parse_der_oid(sig_alg_children.first().ok_or("x509_alg")?.value)?;
    let mut pss_hash_oid = OID_SHA384.to_string();
    if sig_alg_oid == OID_RSA_PSS
        && let Some(params) = sig_alg_children.get(1)
        && params.tag == 0x30
    {
        for field in read_der_children(params.value)? {
            if field.tag == 0xa0 {
                let hash_alg = read_der_tlv(field.value, 0)?;
                let hash_oid = read_der_tlv(hash_alg.value, 0)?;
                pss_hash_oid = parse_der_oid(hash_oid.value)?;
            }
        }
    }

    let tbs_fields = read_der_children(top[0].value)?;
    let idx = usize::from(tbs_fields.first().is_some_and(|f| f.tag == 0xa0));
    let validity = tbs_fields.get(idx + 3).ok_or("x509_validity")?;
    let validity_fields = read_der_children(validity.value)?;
    if validity_fields.len() != 2 {
        return Err("x509_validity");
    }
    let not_before_unix = parse_asn1_time_unix(&validity_fields[0])?;
    let not_after_unix = parse_asn1_time_unix(&validity_fields[1])?;
    let spki = tbs_fields.get(idx + 5).ok_or("x509_spki")?;
    let spki_children = read_der_children(spki.value)?;
    let spki_bitstr = spki_children.get(1).ok_or("x509_spki_bits")?;
    if spki_bitstr.tag != 0x03 || spki_bitstr.value.len() < 2 || spki_bitstr.value[0] != 0 {
        return Err("x509_spki_bits");
    }
    let spki_pubkey_bits = &spki_bitstr.value[1..];

    let mut is_ca = false;
    let mut extensions = HashMap::new();
    for field in tbs_fields.iter().skip(idx + 6) {
        if field.tag == 0xa3 {
            let ext_seq = read_der_tlv(field.value, 0)?;
            for ext in read_der_children(ext_seq.value)? {
                let parts = read_der_children(ext.value)?;
                if parts.len() >= 2 {
                    let oid = parse_der_oid(parts[0].value)?;
                    let val = parts.last().ok_or("x509_ext")?;
                    if val.tag == 0x04 {
                        if oid == OID_BASIC_CONSTRAINTS {
                            let bc_seq = read_der_tlv(val.value, 0)?;
                            let bc = read_der_children(bc_seq.value)?;
                            if bc.first().is_some_and(|b| b.tag == 0x01 && !b.value.is_empty() && b.value[0] != 0) {
                                is_ca = true;
                            }
                        }
                        extensions.insert(oid, val.value);
                    }
                }
            }
        }
    }

    Ok(ParsedX509 {
        tbs: top[0].raw,
        spki_pubkey_bits,
        sig_alg_oid,
        pss_hash_oid,
        sig_bytes: &top[2].value[1..],
        is_ca,
        not_before_unix,
        not_after_unix,
        extensions,
    })
}

fn verify_x509_sig(cert: &ParsedX509<'_>, issuer: &ParsedX509<'_>) -> bool {
    match cert.sig_alg_oid.as_str() {
        OID_RSA_PSS => {
            let alg: &'static dyn ring::signature::VerificationAlgorithm =
                match cert.pss_hash_oid.as_str() {
                    OID_SHA256 => &RSA_PSS_2048_8192_SHA256,
                    OID_SHA512 => &RSA_PSS_2048_8192_SHA512,
                    _ => &RSA_PSS_2048_8192_SHA384,
                };
            UnparsedPublicKey::new(alg, issuer.spki_pubkey_bits)
                .verify(cert.tbs, cert.sig_bytes)
                .is_ok()
        }
        OID_SHA384_WITH_RSA => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA384, issuer.spki_pubkey_bits)
                .verify(cert.tbs, cert.sig_bytes)
                .is_ok()
        }
        OID_ECDSA_WITH_SHA384 => {
            UnparsedPublicKey::new(&ECDSA_P384_SHA384_ASN1, issuer.spki_pubkey_bits)
                .verify(cert.tbs, cert.sig_bytes)
                .is_ok()
        }
        _ => false,
    }
}

#[derive(Debug, Clone, Copy)]
struct Tcb {
    fmc: u8,
    bl: u8,
    tee: u8,
    snp: u8,
    ucode: u8,
}

fn decode_tcb_for_gen(bytes: &[u8], off: usize, generation: &str) -> Option<Tcb> {
    let s = bytes.get(off..off + 8)?;
    if s.iter().all(|&b| b == 0) {
        return None;
    }
    if generation == "Turin" {
        Some(Tcb {
            fmc: s[0],
            bl: s[1],
            tee: s[2],
            snp: s[3],
            ucode: s[7],
        })
    } else {
        Some(Tcb {
            fmc: 0,
            bl: s[0],
            tee: s[1],
            snp: s[6],
            ucode: s[7],
        })
    }
}

fn tcb_meets(tcb: Option<Tcb>, floor: Tcb) -> bool {
    match tcb {
        None => true,
        Some(t) => {
            t.fmc >= floor.fmc
                && t.bl >= floor.bl
                && t.tee >= floor.tee
                && t.snp >= floor.snp
                && t.ucode >= floor.ucode
        }
    }
}

pub struct ParsedSevSnpReport {
    pub raw: Vec<u8>,
    pub version: u32,
    pub report_data: [u8; 64],
    pub measurement_hex: String,
    pub chip_id: [u8; 64],
    pub smt_allowed: bool,
    pub platform_smt_enabled: bool,
    pub smt_disabled_verified: bool,
}

pub fn parse_sev_snp_report(report_b64: &str) -> Result<ParsedSevSnpReport, &'static str> {
    let raw = decode_b64_loose(report_b64).ok_or("invalid_report_b64")?;
    if raw.len() != 1184 {
        return Err("invalid_report_length");
    }
    let version = u32::from_le_bytes(raw[0..4].try_into().unwrap());
    if !(2..=5).contains(&version) {
        return Err("unsupported_report_version");
    }
    let policy = u64::from_le_bytes(raw[8..16].try_into().unwrap());
    let platform_info = u64::from_le_bytes(raw[0x40..0x48].try_into().unwrap());
    let smt_allowed = ((policy >> 16) & 1) != 0;
    let platform_smt_enabled = (platform_info & 1) != 0;
    let smt_disabled_verified = !smt_allowed && !platform_smt_enabled;
    let vmpl = u32::from_le_bytes(raw[48..52].try_into().unwrap());
    let sig_algo = u32::from_le_bytes(raw[52..56].try_into().unwrap());
    let flags = u32::from_le_bytes(raw[72..76].try_into().unwrap());
    if (policy & (1u64 << 19)) != 0 {
        return Err("debug_policy_enabled");
    }
    if (policy & (1u64 << 18)) != 0 {
        return Err("migrate_ma_enabled");
    }
    if vmpl != 0 || sig_algo != 1 || ((flags >> 2) & 0x7) != 0 {
        return Err("invalid_report_flags");
    }
    let mut report_data = [0u8; 64];
    report_data.copy_from_slice(&raw[80..144]);
    let measurement = &raw[144..192];
    if measurement.iter().all(|&b| b == 0) {
        return Err("zero_measurement");
    }
    let mut chip_id = [0u8; 64];
    chip_id.copy_from_slice(&raw[0x1a0..0x1e0]);
    if chip_id.iter().all(|&b| b == 0) {
        return Err("zero_chip_id");
    }
    Ok(ParsedSevSnpReport {
        version,
        measurement_hex: hex_encode(measurement),
        report_data,
        chip_id,
        smt_allowed,
        platform_smt_enabled,
        smt_disabled_verified,
        raw,
    })
}

pub(crate) fn verify_sev_snp_chain(
    parsed: &ParsedSevSnpReport,
    certs: &Value,
) -> Result<String, &'static str> {
    if std::env::var("ELEKTRINED_REQUIRE_SMT_DISABLED")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
        && !parsed.smt_disabled_verified
    {
        return Err("smt_enabled");
    }
    let generation = certs
        .get("generation")
        .and_then(Value::as_str)
        .ok_or("missing_generation")?;
    let (expected_ark, floor) = match generation {
        "Milan" => (
            ARK_MILAN_SHA256,
            Tcb {
                fmc: 0,
                bl: 4,
                tee: 0,
                snp: 24,
                ucode: 213,
            },
        ),
        "Genoa" => (
            ARK_GENOA_SHA256,
            Tcb {
                fmc: 0,
                bl: 10,
                tee: 0,
                snp: 24,
                ucode: 84,
            },
        ),
        "Turin" => (
            ARK_TURIN_SHA256,
            Tcb {
                fmc: 0,
                bl: 4,
                tee: 0,
                snp: 4,
                ucode: 16,
            },
        ),
        _ => return Err("unpinned_generation"),
    };

    let current_tcb = decode_tcb_for_gen(&parsed.raw, 0x38, generation);
    let reported_tcb = decode_tcb_for_gen(&parsed.raw, 0x180, generation).unwrap_or(Tcb {
        fmc: 0,
        bl: 0,
        tee: 0,
        snp: 0,
        ucode: 0,
    });
    let committed_tcb = decode_tcb_for_gen(&parsed.raw, 0x1e0, generation);
    let launch_tcb = decode_tcb_for_gen(&parsed.raw, 0x1f0, generation);

    if !tcb_meets(current_tcb, floor) {
        return Err("current_tcb_below_minimum_floor");
    }
    if !tcb_meets(committed_tcb, floor) || !tcb_meets(launch_tcb, floor) {
        return Err("tcb_below_minimum_floor");
    }
    let reported_floor = if generation == "Milan"
        && committed_tcb.is_some()
        && launch_tcb.is_some()
        && floor.snp == 24
    {
        Tcb { snp: 23, ..floor }
    } else {
        floor
    };
    if !tcb_meets(Some(reported_tcb), reported_floor) {
        return Err("reported_tcb_below_minimum_floor");
    }

    let ark_der = decode_b64_loose(certs.get("ark_der_b64").and_then(Value::as_str).unwrap_or(""))
        .ok_or("missing_ark_der")?;
    let ask_der = decode_b64_loose(certs.get("ask_der_b64").and_then(Value::as_str).unwrap_or(""))
        .ok_or("missing_ask_der")?;
    let vcek_der =
        decode_b64_loose(certs.get("vcek_der_b64").and_then(Value::as_str).unwrap_or(""))
            .ok_or("missing_vcek_der")?;

    if sha256_hex(&ark_der) != expected_ark {
        return Err("ark_fingerprint_mismatch");
    }
    let ark = parse_x509(&ark_der)?;
    let ask = parse_x509(&ask_der)?;
    let vcek = parse_x509(&vcek_der)?;
    if !ark.is_ca || !ask.is_ca || vcek.is_ca {
        return Err("invalid_ca_constraints");
    }
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    for c in [&ark, &ask, &vcek] {
        if now_unix < c.not_before_unix || now_unix > c.not_after_unix {
            return Err("cert_expired_or_not_yet_valid");
        }
    }
    if !verify_x509_sig(&ark, &ark) || !verify_x509_sig(&ask, &ark) || !verify_x509_sig(&vcek, &ask)
    {
        return Err("cert_chain_signature_invalid");
    }

    let hwid = vcek
        .extensions
        .get(OID_AMD_HWID)
        .ok_or("missing_vcek_hwid")?;
    if generation == "Turin" && parsed.chip_id[8..].iter().any(|&b| b != 0) {
        return Err("invalid_turin_chip_id_padding");
    }
    let expected_hwid: &[u8] = if generation == "Turin" {
        &parsed.chip_id[..8]
    } else {
        &parsed.chip_id[..]
    };
    if *hwid != expected_hwid {
        return Err("hwid_mismatch");
    }
    let check_oid = |oid: &str, expected: u8| -> bool {
        vcek.extensions
            .get(oid)
            .and_then(|d| parse_der_uint(d).ok())
            .is_some_and(|v| v == u64::from(expected))
    };
    if !check_oid(OID_AMD_BL_SPL, reported_tcb.bl)
        || !check_oid(OID_AMD_TEE_SPL, reported_tcb.tee)
        || !check_oid(OID_AMD_SNP_SPL, reported_tcb.snp)
        || !check_oid(OID_AMD_UCODE_SPL, reported_tcb.ucode)
        || (generation == "Turin" && !check_oid(OID_AMD_FMC_SPL, reported_tcb.fmc))
    {
        return Err("vcek_tcb_oid_mismatch");
    }

    let r_le = &parsed.raw[672..744];
    let s_le = &parsed.raw[744..816];
    if r_le[48..72].iter().any(|&b| b != 0) || s_le[48..72].iter().any(|&b| b != 0) {
        return Err("invalid_report_sig_padding");
    }
    let mut p1363 = [0u8; 96];
    for i in 0..48 {
        p1363[i] = r_le[47 - i];
        p1363[48 + i] = s_le[47 - i];
    }
    UnparsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, vcek.spki_pubkey_bits)
        .verify(&parsed.raw[0..672], &p1363)
        .map_err(|_| "invalid_report_signature")?;

    Ok(generation.to_string())
}

fn normalize_host(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn opt_trimmed_str<'a>(val: &'a Value, key: &str) -> Option<&'a str> {
    val.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn parse_report_data_v1_flag(val: Option<&Value>) -> Option<bool> {
    match val {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(n.as_u64() == Some(1)),
        Some(Value::String(s)) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.eq_ignore_ascii_case("v1") || t == "1")
            }
        }
        _ => Some(false),
    }
}

fn checked_manifest_field(
    entry: &Value,
    manifest: &Value,
    entry_key: &str,
    manifest_key: &str,
    case_insensitive: bool,
    normalize_dot: bool,
) -> Result<Option<String>, ()> {
    let norm = |s: &str| -> String {
        if normalize_dot {
            normalize_host(s)
        } else if case_insensitive {
            s.trim().to_ascii_lowercase()
        } else {
            s.trim().to_string()
        }
    };
    let m_val = opt_trimmed_str(manifest, manifest_key).map(norm);
    let e_val = opt_trimmed_str(entry, entry_key).map(norm);
    match (e_val, m_val) {
        (Some(ev), Some(mv)) => {
            if ev == mv {
                Ok(Some(mv))
            } else {
                Err(())
            }
        }
        (Some(_), None) => Err(()),
        (None, mv) => Ok(mv),
    }
}

pub(crate) fn expected_report_data_candidates(entry: &Value) -> Vec<[u8; 64]> {
    let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
    let Some(mj) = entry
        .get("manifest_json")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        return Vec::new();
    };
    let Ok(manifest) = serde_json::from_str::<Value>(mj) else {
        return Vec::new();
    };
    if !manifest.is_object() {
        return Vec::new();
    }

    let manifest_v1 = parse_report_data_v1_flag(manifest.get("sev_snp_report_data_version"));
    let entry_v1 = parse_report_data_v1_flag(entry.get("sev_snp_report_data_version"));
    if let Some(ev1) = entry_v1 {
        match manifest_v1 {
            Some(mv1) if mv1 == ev1 => {}
            _ => return Vec::new(),
        }
    }
    let is_explicit_v1 = manifest_v1.unwrap_or(false);

    let pubkey = if kind == "maid_node" {
        let m_pk = opt_trimmed_str(&manifest, "wg_public_key")
            .or_else(|| opt_trimmed_str(&manifest, "public_key"));
        let e_pk = opt_trimmed_str(entry, "public_key");
        match (e_pk, m_pk) {
            (Some(ep), Some(mp)) if ep == mp => mp.to_string(),
            (None, Some(mp)) => mp.to_string(),
            _ => return Vec::new(),
        }
    } else {
        match checked_manifest_field(entry, &manifest, "public_key", "public_key", false, false) {
            Ok(Some(pk)) => pk,
            _ => return Vec::new(),
        }
    };
    let v1 = sha512_bytes(pubkey.as_bytes());

    match kind {
        "maid_node" => {
            if checked_manifest_field(entry, &manifest, "boot_id", "boot_id", false, false).is_err()
            {
                return Vec::new();
            }
            let Ok(ap_opt) = checked_manifest_field(
                entry,
                &manifest,
                "attestation_pubkey",
                "attestation_pubkey",
                false,
                false,
            ) else {
                return Vec::new();
            };
            let Ok(bin_opt) = checked_manifest_field(
                entry,
                &manifest,
                "binary_sha256",
                "agent_sha256",
                true,
                false,
            ) else {
                return Vec::new();
            };
            let ap = ap_opt.unwrap_or_default();
            let bin = bin_opt.unwrap_or_default();
            if !ap.is_empty() && !bin.is_empty() {
                let mut buf = Vec::new();
                buf.extend_from_slice(b"maid-sev-snp-v2\0");
                buf.extend_from_slice(pubkey.as_bytes());
                buf.push(0);
                buf.extend_from_slice(ap.as_bytes());
                buf.push(0);
                buf.extend_from_slice(bin.as_bytes());
                vec![sha512_bytes(&buf)]
            } else if is_explicit_v1 {
                vec![v1]
            } else {
                Vec::new()
            }
        }
        "mta_relay" => {
            let Ok(Some(host)) =
                checked_manifest_field(entry, &manifest, "subject", "hostname", true, true)
            else {
                return Vec::new();
            };
            let Ok(Some(boot_id)) =
                checked_manifest_field(entry, &manifest, "boot_id", "boot_id", false, false)
            else {
                return Vec::new();
            };
            let Ok(role_opt) =
                checked_manifest_field(entry, &manifest, "role", "role", false, false)
            else {
                return Vec::new();
            };
            let role = role_opt.unwrap_or_default();
            let mut buf = Vec::new();
            buf.extend_from_slice(b"mta-inbound-sev-snp-v2\0");
            buf.extend_from_slice(pubkey.as_bytes());
            buf.push(0);
            buf.extend_from_slice(host.as_bytes());
            buf.push(0);
            buf.extend_from_slice(role.as_bytes());
            buf.push(0);
            buf.extend_from_slice(boot_id.as_bytes());
            vec![sha512_bytes(&buf)]
        }
        "mta_outbound_relay" => {
            let Ok(Some(host)) =
                checked_manifest_field(entry, &manifest, "subject", "hostname", true, true)
            else {
                return Vec::new();
            };
            let Ok(Some(boot_id)) =
                checked_manifest_field(entry, &manifest, "boot_id", "boot_id", false, false)
            else {
                return Vec::new();
            };
            let Ok(role_opt) =
                checked_manifest_field(entry, &manifest, "role", "role", false, false)
            else {
                return Vec::new();
            };
            let Ok(seal_opt) = checked_manifest_field(
                entry,
                &manifest,
                "seal_key_sha256",
                "seal_key_sha256",
                true,
                false,
            ) else {
                return Vec::new();
            };
            let role = role_opt.unwrap_or_default();
            let seal = seal_opt.unwrap_or_default();
            let mut buf = Vec::new();
            buf.extend_from_slice(b"mta-outbound-sev-snp-v2\0");
            buf.extend_from_slice(pubkey.as_bytes());
            buf.push(0);
            buf.extend_from_slice(host.as_bytes());
            buf.push(0);
            buf.extend_from_slice(role.as_bytes());
            buf.push(0);
            buf.extend_from_slice(boot_id.as_bytes());
            buf.push(0);
            buf.extend_from_slice(seal.as_bytes());
            vec![sha512_bytes(&buf)]
        }
        "edge_node" => {
            let zero = "0".repeat(64);
            let Ok(Some(site)) =
                checked_manifest_field(entry, &manifest, "subject", "site_name", true, true)
            else {
                return Vec::new();
            };
            let Ok(Some(boot_id)) =
                checked_manifest_field(entry, &manifest, "boot_id", "boot_id", false, false)
            else {
                return Vec::new();
            };
            let Ok(ech_opt) =
                checked_manifest_field(entry, &manifest, "ech_sha256", "ech_sha256", true, false)
            else {
                return Vec::new();
            };
            let Ok(ohttp_opt) = checked_manifest_field(
                entry,
                &manifest,
                "ohttp_sha256",
                "ohttp_sha256",
                true,
                false,
            ) else {
                return Vec::new();
            };
            let Ok(tls_opt) = checked_manifest_field(
                entry,
                &manifest,
                "tls_spki_sha256",
                "tls_spki_sha256",
                true,
                false,
            ) else {
                return Vec::new();
            };
            let ech = ech_opt.unwrap_or_else(|| zero.clone());
            let ohttp = ohttp_opt.unwrap_or_else(|| zero.clone());
            let tls = tls_opt.unwrap_or_default();
            if !tls.is_empty() {
                let mut v3 = Vec::new();
                v3.extend_from_slice(b"elektrine-edge-sev-snp-v3\0");
                v3.extend_from_slice(pubkey.as_bytes());
                v3.push(0);
                v3.extend_from_slice(site.as_bytes());
                v3.push(0);
                v3.extend_from_slice(boot_id.as_bytes());
                v3.push(0);
                v3.extend_from_slice(ech.as_bytes());
                v3.push(0);
                v3.extend_from_slice(ohttp.as_bytes());
                v3.push(0);
                v3.extend_from_slice(tls.as_bytes());
                vec![sha512_bytes(&v3)]
            } else {
                let mut v2 = Vec::new();
                v2.extend_from_slice(b"elektrine-edge-sev-snp-v2\0");
                v2.extend_from_slice(pubkey.as_bytes());
                v2.push(0);
                v2.extend_from_slice(site.as_bytes());
                v2.push(0);
                v2.extend_from_slice(boot_id.as_bytes());
                v2.push(0);
                v2.extend_from_slice(ech.as_bytes());
                v2.push(0);
                v2.extend_from_slice(ohttp.as_bytes());
                vec![sha512_bytes(&v2)]
            }
        }
        "dedicated_node" => {
            let Ok(Some(host)) =
                checked_manifest_field(entry, &manifest, "subject", "hostname", true, true)
            else {
                return Vec::new();
            };
            let Ok(Some(boot_id)) =
                checked_manifest_field(entry, &manifest, "boot_id", "boot_id", false, false)
            else {
                return Vec::new();
            };
            let Ok(Some(role_mask)) = checked_manifest_field(
                entry,
                &manifest,
                "role_mask_digest",
                "role_mask_digest",
                true,
                false,
            ) else {
                return Vec::new();
            };
            let Ok(iso_opt) = checked_manifest_field(
                entry,
                &manifest,
                "isolation_level",
                "isolation_level",
                true,
                false,
            ) else {
                return Vec::new();
            };
            let Ok(admin_opt) = checked_manifest_field(
                entry,
                &manifest,
                "control_plane_admin_mode",
                "control_plane_admin_mode",
                true,
                false,
            ) else {
                return Vec::new();
            };
            let isolation_level = iso_opt.unwrap_or_default();
            let admin_mode = admin_opt.unwrap_or_default();
            let mut buf = Vec::new();
            if !isolation_level.is_empty() || !admin_mode.is_empty() {
                buf.extend_from_slice(b"elektrine-dedicated-node-sev-snp-v2\0");
                buf.extend_from_slice(pubkey.as_bytes());
                buf.push(0);
                buf.extend_from_slice(host.as_bytes());
                buf.push(0);
                buf.extend_from_slice(boot_id.as_bytes());
                buf.push(0);
                buf.extend_from_slice(role_mask.as_bytes());
                buf.push(0);
                buf.extend_from_slice(isolation_level.as_bytes());
                buf.push(0);
                buf.extend_from_slice(admin_mode.as_bytes());
            } else {
                buf.extend_from_slice(b"elektrine-dedicated-node-sev-snp-v1\0");
                buf.extend_from_slice(pubkey.as_bytes());
                buf.push(0);
                buf.extend_from_slice(host.as_bytes());
                buf.push(0);
                buf.extend_from_slice(boot_id.as_bytes());
                buf.push(0);
                buf.extend_from_slice(role_mask.as_bytes());
            }
            vec![sha512_bytes(&buf)]
        }
        _ => Vec::new(),
    }
}

fn is_dedicated_node_host(name: &str) -> bool {
    let lower = normalize_host(name);
    lower.ends_with(".nodes.elektrine.com")
        || lower.ends_with(".nodes.elektrine.net")
        || lower.ends_with(".nodes.elektrine.org")
}

fn is_fleet_attestation_kind(kind: &str) -> bool {
    matches!(
        kind,
        "mta_relay" | "mta_outbound_relay" | "edge_node" | "maid_node" | "kt_witness"
    )
}

fn allows_unpinned_dedicated_warn(kind: &str, subject: &str) -> bool {
    kind == "dedicated_node" && is_dedicated_node_host(subject)
}

fn verify_canonical_kt_address(
    kind: &str,
    subject: &str,
    manifest: &Value,
    kt_address: &str,
) -> bool {
    let addr = kt_address.trim().to_ascii_lowercase();
    let subj = normalize_host(subject);
    match kind {
        "mta_relay" => !subj.is_empty() && addr == format!("_mta-relay-{subj}@elektrine.internal"),
        "mta_outbound_relay" => {
            !subj.is_empty() && addr == format!("_mta-outbound-{subj}@elektrine.internal")
        }
        "edge_node" => !subj.is_empty() && addr == format!("_edge-{subj}@elektrine.internal"),
        "maid_node" => {
            let Some(server_id) = manifest
                .get("server_id")
                .and_then(Value::as_u64)
                .filter(|&id| id > 0)
            else {
                return false;
            };
            if let Some(rest) = subj.strip_prefix("node-")
                && let Ok(subj_id) = rest.parse::<u64>()
                && subj_id != server_id
            {
                return false;
            }
            addr == format!("_maid-node-{server_id}@elektrine.internal")
        }
        "dedicated_node" => {
            let Some(pid) = manifest
                .get("public_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| {
                    !s.is_empty()
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                })
            else {
                return false;
            };
            addr == format!("_node-{}@elektrine.internal", pid.to_ascii_lowercase())
        }
        "host" => !subj.is_empty() && addr == format!("_host-{subj}@elektrine.internal"),
        _ => false,
    }
}

fn verify_kt_witness_against_trusted(
    name: &str,
    pub_b64: &str,
    trusted_witnesses: &[crate::config::TrustedWitnessConfig],
) -> Result<(), &'static str> {
    if trusted_witnesses.is_empty() {
        return Err("untrusted_witness");
    }
    let Some(trusted) = trusted_witnesses
        .iter()
        .find(|w| w.name.trim().eq_ignore_ascii_case(name.trim()))
    else {
        return Err("untrusted_witness_name");
    };
    let got_bytes = decode_b64_loose(pub_b64.trim()).ok_or("invalid_witness_pubkey")?;
    if got_bytes.len() != 32 {
        return Err("invalid_witness_pubkey");
    }
    let expected_bytes =
        decode_b64_loose(trusted.pubkey_b64.trim()).ok_or("invalid_trusted_witness_pubkey")?;
    if expected_bytes.len() != 32 {
        return Err("invalid_trusted_witness_pubkey");
    }
    if !bool::from(got_bytes.as_slice().ct_eq(expected_bytes.as_slice())) {
        return Err("witness_pubkey_mismatch");
    }
    Ok(())
}

fn verify_attestation_manifest_fields(
    entry: &Value,
    kind: &str,
    subject: &str,
    parsed_rep: &ParsedSevSnpReport,
) -> Option<Value> {
    let mj = entry
        .get("manifest_json")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?;
    let fp = entry.get("manifest_fingerprint").and_then(Value::as_str)?;
    let expected_fp = format!("manifest:{}", sha256_hex(mj.as_bytes()));
    if !fp.trim().eq_ignore_ascii_case(&expected_fp) {
        return None;
    }
    let m = serde_json::from_str::<Value>(mj).ok()?;
    if !m.is_object() {
        return None;
    }

    let m_pub = if kind == "maid_node" {
        opt_trimmed_str(&m, "wg_public_key").or_else(|| opt_trimmed_str(&m, "public_key"))
    } else {
        opt_trimmed_str(&m, "public_key")
    };
    let e_pub = opt_trimmed_str(entry, "public_key");
    let pub_ok = matches!((m_pub, e_pub), (Some(mp), Some(ep)) if mp == ep);

    let subj_norm = normalize_host(subject);
    let host_ok = match kind {
        "mta_relay" | "mta_outbound_relay" | "dedicated_node" => {
            opt_trimmed_str(&m, "hostname")
                .is_some_and(|mh| !subj_norm.is_empty() && normalize_host(mh) == subj_norm)
        }
        "edge_node" => opt_trimmed_str(&m, "site_name")
            .is_some_and(|ms| !subj_norm.is_empty() && normalize_host(ms) == subj_norm),
        "maid_node" => {
            let sid_ok = m
                .get("server_id")
                .and_then(Value::as_u64)
                .is_some_and(|id| id > 0);
            let opt_host_ok = opt_trimmed_str(&m, "hostname")
                .is_none_or(|mh| !subj_norm.is_empty() && normalize_host(mh) == subj_norm);
            sid_ok && opt_host_ok
        }
        _ => false,
    };

    let m_meas_ok = opt_trimmed_str(&m, "sev_snp_measurement")
        .is_some_and(|mm| mm.eq_ignore_ascii_case(&parsed_rep.measurement_hex));
    let e_meas_ok = opt_trimmed_str(entry, "sev_snp_measurement")
        .is_none_or(|em| em.eq_ignore_ascii_case(&parsed_rep.measurement_hex));

    let boot_ok = match (
        opt_trimmed_str(entry, "boot_id"),
        opt_trimmed_str(&m, "boot_id"),
    ) {
        (Some(eb), Some(mb)) => eb == mb,
        _ => false,
    };

    if pub_ok && host_ok && m_meas_ok && e_meas_ok && boot_ok {
        Some(m)
    } else {
        None
    }
}

fn verify_kt_head_sig(head: &Value) -> bool {
    let Some(pub_b64) = head.get("public_key").and_then(Value::as_str) else {
        return false;
    };
    let Some(root_b64) = head.get("root").and_then(Value::as_str) else {
        return false;
    };
    let Some(sig_b64) = head.get("signature").and_then(Value::as_str) else {
        return false;
    };
    let Some(size) = head.get("size").and_then(Value::as_u64) else {
        return false;
    };
    let Some(ts) = head.get("timestamp").and_then(Value::as_u64) else {
        return false;
    };
    let Some(root) = decode_b64_loose(root_b64) else {
        return false;
    };
    if root.len() != 32 {
        return false;
    }
    let mut msg = Vec::with_capacity(20 + 8 + 32 + 8);
    msg.extend_from_slice(b"elektrine-kt-head-v1");
    msg.extend_from_slice(&size.to_be_bytes());
    msg.extend_from_slice(&root);
    msg.extend_from_slice(&ts.to_be_bytes());
    verify_ed25519_b64(pub_b64, &msg, sig_b64)
}

const MAX_VERIFY_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

async fn get_bytes(
    client: &reqwest::Client,
    origin: &str,
    path: &str,
) -> Result<(u16, Vec<u8>), String> {
    let url = format!("{origin}{path}");
    let resp = client
        .get(&url)
        .header("cache-control", "no-cache")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let bytes = crate::client::read_bounded_bytes(resp, MAX_VERIFY_RESPONSE_BYTES).await?;
    Ok((status, bytes))
}

fn build_http_client(
    cfg: &Config,
    validated_origin: &reqwest::Url,
) -> Result<reqwest::Client, String> {
    let origin_host = validated_origin
        .host_str()
        .ok_or_else(|| "Server URL missing host".to_string())?
        .to_ascii_lowercase();
    let origin_scheme = validated_origin.scheme().to_string();
    let origin_port = validated_origin.port_or_known_default();

    let redirect_policy = reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("too many redirects");
        }
        let next = attempt.url();
        let next_scheme = next.scheme();
        let Some(next_host) = next.host_str() else {
            return attempt.error("redirect target missing host");
        };
        if !next_host.eq_ignore_ascii_case(&origin_host) {
            return attempt.error("cross-origin redirect blocked");
        }
        if next.port_or_known_default() != origin_port {
            return attempt.error("cross-port redirect blocked");
        }
        if origin_scheme == "https" && next_scheme != "https" {
            return attempt.error("HTTPS downgrade redirect blocked");
        }
        attempt.follow()
    });

    let mut builder = reqwest::Client::builder()
        .redirect(redirect_policy)
        .timeout(Duration::from_secs(20))
        .connect_timeout(Duration::from_secs(10));
    if cfg.tor_enabled {
        let proxy = reqwest::Proxy::all(format!("socks5h://{}", cfg.tor_proxy))
            .map_err(|e| format!("invalid tor proxy: {e}"))?;
        builder = builder.proxy(proxy);
    }
    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

pub async fn run_transparency_audit(cfg: &Config) -> Result<AuditReport, String> {
    let validated = crate::client::validate_server_url(&cfg.server_url, cfg.tor_enabled)?;
    let origin = validated.as_str().trim_end_matches('/').to_string();
    let client = build_http_client(cfg, &validated)?;
    let started = Instant::now();
    let mut checks = Vec::new();
    let mut add = |id: &str, title: &str, status: CheckStatus, summary: String| {
        checks.push(AuditCheck {
            id: id.to_string(),
            title: title.to_string(),
            status,
            summary,
        });
    };

    let release_ed_pub = parse_ed25519_release_pubkey(DEFAULT_RELEASE_PUBKEY_B64)
        .map_err(|e| e.to_string())?;
    let release_pq_pub = parse_mldsa65_release_pubkey(DEFAULT_RELEASE_PQ_PUBKEY_B64)
        .map_err(|e| e.to_string())?;
    let mut trusted_ed_keys: HashSet<String> = HashSet::new();
    trusted_ed_keys.insert(DEFAULT_RELEASE_PUBKEY_B64.to_string());
    if let Some(ref k) = cfg.trusted_kt_pubkey_b64 {
        trusted_ed_keys.insert(k.clone());
    }

    // 1. Pinned Canary ML-DSA-65 Public Key
    let mut canary_pq_pub: Option<Vec<u8>> = None;
    match get_bytes(&client, &origin, "/canary-key.mldsa65.pem").await {
        Ok((200, bytes)) => {
            let pem = String::from_utf8_lossy(&bytes);
            if let Some(raw_pub) = parse_mldsa65_pem(&pem) {
                let hash = sha256_hex(&raw_pub);
                if hash == PINNED_CANARY_MLDSA65_PUBKEY_SHA256 {
                    canary_pq_pub = Some(raw_pub);
                    add(
                        "canary-pq-key",
                        "Pinned Canary ML-DSA-65 Key",
                        CheckStatus::Pass,
                        format!("SHA-256 matches pinned key ({}…)", &hash[..16]),
                    );
                } else {
                    add(
                        "canary-pq-key",
                        "Pinned Canary ML-DSA-65 Key",
                        CheckStatus::Fail,
                        format!("SHA-256 mismatch (got {hash})"),
                    );
                }
            } else {
                add(
                    "canary-pq-key",
                    "Pinned Canary ML-DSA-65 Key",
                    CheckStatus::Fail,
                    "Invalid ML-DSA-65 PEM encoding".into(),
                );
            }
        }
        Ok((code, _)) => add(
            "canary-pq-key",
            "Pinned Canary ML-DSA-65 Key",
            CheckStatus::Fail,
            format!("HTTP {code}"),
        ),
        Err(e) => add(
            "canary-pq-key",
            "Pinned Canary ML-DSA-65 Key",
            CheckStatus::Fail,
            e,
        ),
    }

    // 2. Signing Keys Ledger (FIPS 204 ML-DSA-65)
    if let (Ok((200, keys_bytes)), Ok((pq_code, pq_bytes))) = (
        get_bytes(&client, &origin, "/api/transparency/keys").await,
        get_bytes(&client, &origin, "/api/transparency/keys.mldsa65.sig").await,
    ) {
        let pq_ok = pq_code == 200
            && canary_pq_pub
                .as_deref()
                .is_some_and(|pk| verify_mldsa65_raw(&keys_bytes, &pq_bytes, pk));
        if pq_ok
            && let Ok(parsed) = serde_json::from_slice::<Value>(&keys_bytes)
            && let Some(list) = parsed.get("infrastructure_keys").and_then(Value::as_array)
        {
            for k in list {
                let active = k.get("status").and_then(Value::as_str) == Some("active");
                let is_ed = k
                    .get("algorithm")
                    .and_then(Value::as_str)
                    .is_some_and(|a| a.to_ascii_lowercase().contains("ed25519"));
                if active
                    && is_ed
                    && let Some(fp) = k.get("fingerprint").and_then(Value::as_str)
                {
                    trusted_ed_keys.insert(fp.trim().to_string());
                }
            }
        }
        add(
            "signing-keys",
            "Signing Keys Ledger (ML-DSA-65)",
            if pq_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if pq_ok {
                "ML-DSA-65 signature verified against pinned canary key".into()
            } else {
                format!("Failed (mldsa65={pq_ok}, http={pq_code})")
            },
        );
    } else {
        add(
            "signing-keys",
            "Signing Keys Ledger (ML-DSA-65)",
            CheckStatus::Fail,
            "Failed to fetch /api/transparency/keys".into(),
        );
    }

    // 3. Pinned UKI Measurements (FIPS 204 ML-DSA-65)
    let mut uki_pins: Option<UkiPins> = None;
    if let (Ok((200, pins_bytes)), Ok((pq_code, pq_bytes))) = (
        get_bytes(&client, &origin, "/api/attestations/uki-pins").await,
        get_bytes(&client, &origin, "/api/attestations/uki-pins.mldsa65.sig").await,
    ) {
        let pq_ok = pq_code == 200
            && canary_pq_pub
                .as_deref()
                .is_some_and(|pk| verify_mldsa65_raw(&pins_bytes, &pq_bytes, pk));
        if pq_ok && let Ok(parsed) = serde_json::from_slice::<Value>(&pins_bytes) {
            uki_pins = Some(UkiPins::from_value(&parsed));
        }
        let count = uki_pins.as_ref().map_or(0, |p| p.all.len());
        let ok = pq_ok && count > 0;
        add(
            "uki-pins",
            "Pinned UKI Measurements (ML-DSA-65)",
            if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if ok {
                format!("{count} pinned UKI launch digest(s) verified (ML-DSA-65)")
            } else {
                format!("Failed (mldsa65={pq_ok}, http={pq_code}, count={count})")
            },
        );
    } else {
        add(
            "uki-pins",
            "Pinned UKI Measurements (ML-DSA-65)",
            CheckStatus::Fail,
            "Failed to fetch /api/attestations/uki-pins".into(),
        );
    }

    // 4. Warrant Canary
    if let (Ok((200, canary_bytes)), Ok((pq_code, pq_bytes)), Ok((log_code, log_bytes))) = (
        get_bytes(&client, &origin, "/canary/current.md").await,
        get_bytes(&client, &origin, "/canary/current.md.mldsa65.sig").await,
        get_bytes(&client, &origin, "/api/transparency/canaries").await,
    ) {
        let pq_ok = pq_code == 200
            && canary_pq_pub
                .as_deref()
                .is_some_and(|pk| verify_mldsa65_raw(&canary_bytes, &pq_bytes, pk));
        let freshness_res = if log_code != 200 {
            Err("canaries_feed_http_error")
        } else if let Ok(parsed) = serde_json::from_slice::<Value>(&log_bytes) {
            verify_canary_freshness(&canary_bytes, &parsed, now_unix_secs())
        } else {
            Err("invalid_canaries_json")
        };
        let active_ok = freshness_res.is_ok();
        add(
            "canary",
            "Warrant Canary (ML-DSA-65 + Freshness)",
            if pq_ok && active_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if pq_ok && active_ok {
                format!(
                    "ML-DSA-65 verified & active (SHA-256 {}...)",
                    &sha256_hex(&canary_bytes)[..16]
                )
            } else {
                format!(
                    "Failed (mldsa65={pq_ok}, active={active_ok}, reason={})",
                    freshness_res.err().unwrap_or("sig_failed")
                )
            },
        );
    } else {
        add(
            "canary",
            "Warrant Canary (ML-DSA-65 + Freshness)",
            CheckStatus::Fail,
            "Failed to fetch /canary/current.md".into(),
        );
    }

    // 5. Key Transparency Tree Head + C2SP Witness Checkpoint + KT Witnesses
    let mut verified_kt_head: Option<(u64, String, [u8; 32])> = None;
    if let Ok((200, head_bytes)) = get_bytes(&client, &origin, "/api/kt/head").await {
        if let Ok(head) = serde_json::from_slice::<Value>(&head_bytes) {
            let sig_ok = verify_kt_head_sig(&head);
            let pub_str = head.get("public_key").and_then(Value::as_str).unwrap_or("");
            let pin_ok = cfg
                .trusted_kt_pubkey_b64
                .as_deref()
                .is_none_or(|pinned| pinned == pub_str);
            let size = head.get("size").and_then(Value::as_u64).unwrap_or(0);
            let root = head
                .get("root")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if sig_ok
                && pin_ok
                && let Some(pk_vec) = decode_b64_loose(pub_str)
                && let Ok(pk_arr) = <[u8; 32]>::try_from(pk_vec)
            {
                trusted_ed_keys.insert(pub_str.to_string());
                verified_kt_head = Some((size, root.clone(), pk_arr));
            }
            add(
                "kt-head",
                "Key Transparency Tree Head (Ed25519)",
                if sig_ok && pin_ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                if sig_ok && pin_ok {
                    format!("Tree #{size} verified against pinned KT key")
                } else {
                    format!("Failed (sig={sig_ok}, pin_match={pin_ok})")
                },
            );
            if let Some(rekor) = head.get("rekor_anchor").filter(|v| v.is_object()) {
                let head_origin = head
                    .get("origin")
                    .and_then(Value::as_str)
                    .or(Some(cfg.trusted_kt_origin.as_str()));
                match verify_rekor_anchor(rekor, head_origin, size, &root) {
                    Ok((anchor_size, anchor_root, proof_index)) => {
                        let mut cons_ok = anchor_size == size;
                        if anchor_size < size {
                            let cpath = format!(
                                "/api/kt/consistency?old_size={anchor_size}&new_size={size}"
                            );
                            if let Ok((200, cbytes)) = get_bytes(&client, &origin, &cpath).await
                                && let Ok(cv) = serde_json::from_slice::<Value>(&cbytes)
                                && let Some(arr) = cv.get("proof").and_then(Value::as_array)
                            {
                                let proof_list: Vec<String> = arr
                                    .iter()
                                    .filter_map(|v| v.as_str().map(str::to_string))
                                    .collect();
                                cons_ok = verify_consistency_proof(
                                    anchor_size,
                                    size,
                                    &anchor_root,
                                    &root,
                                    &proof_list,
                                )
                                .is_ok();
                            }
                        }
                        if cons_ok {
                            add(
                                "kt-rekor",
                                "Sigstore Rekor Anchor",
                                CheckStatus::Pass,
                                format!(
                                    "Rekor logIndex #{proof_index} · P-256 checkpoint + DSSE + RFC 6962 inclusion + consistency verified (KT #{anchor_size}→#{size})"
                                ),
                            );
                        } else {
                            add(
                                "kt-rekor",
                                "Sigstore Rekor Anchor",
                                CheckStatus::Fail,
                                format!(
                                    "Rekor anchor KT #{anchor_size} consistency proof to head #{size} FAILED"
                                ),
                            );
                        }
                    }
                    Err(e) => add(
                        "kt-rekor",
                        "Sigstore Rekor Anchor",
                        CheckStatus::Fail,
                        format!("Rekor anchor verification failed ({e})"),
                    ),
                }
            }
        } else {
            add(
                "kt-head",
                "Key Transparency Tree Head (Ed25519)",
                CheckStatus::Fail,
                "Invalid JSON".into(),
            );
        }
    } else {
        add(
            "kt-head",
            "Key Transparency Tree Head (Ed25519)",
            CheckStatus::Fail,
            "Failed to fetch /api/kt/head".into(),
        );
    }

    let mut witnessed_kt_anchor: Option<(u64, String)> = None;
    if let Some((head_size, head_root, log_pk)) = verified_kt_head.as_ref() {
        let witnesses: Vec<TrustedWitness> = cfg
            .trusted_kt_witnesses
            .iter()
            .filter_map(|w| {
                let bytes = decode_b64_loose(&w.pubkey_b64)?;
                let arr: [u8; 32] = bytes.try_into().ok()?;
                Some(TrustedWitness {
                    name: w.name.clone(),
                    public_key: arr,
                })
            })
            .collect();
        let now_sec = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs());
        if cfg.kt_witness_quorum == 0 || witnesses.is_empty() {
            add(
                "kt-checkpoint",
                "C2SP Witness Checkpoint",
                CheckStatus::Warn,
                "No witness quorum configured for this origin".into(),
            );
            witnessed_kt_anchor = Some((*head_size, head_root.clone()));
        } else {
            match get_bytes(&client, &origin, "/api/kt/checkpoint").await {
                Ok((200, cp_bytes)) => {
                    let note_text = String::from_utf8_lossy(&cp_bytes);
                    match verify_checkpoint_with_witnesses(
                        &note_text,
                        &cfg.trusted_kt_origin,
                        log_pk,
                        &witnesses,
                        cfg.kt_witness_quorum,
                        now_sec,
                    ) {
                        Ok(verified) => {
                            let mut cp_consistent = false;
                            if verified.tree_size == *head_size {
                                cp_consistent = verified.root_hash == *head_root;
                            } else if verified.tree_size < *head_size {
                                let cpath = format!(
                                    "/api/kt/consistency?old_size={}&new_size={head_size}",
                                    verified.tree_size
                                );
                                if let Ok((200, cbytes)) = get_bytes(&client, &origin, &cpath).await
                                    && let Ok(cv) = serde_json::from_slice::<Value>(&cbytes)
                                    && let Some(arr) = cv.get("proof").and_then(Value::as_array)
                                {
                                    let proof_list: Vec<String> = arr
                                        .iter()
                                        .filter_map(|v| v.as_str().map(str::to_string))
                                        .collect();
                                    cp_consistent = verify_consistency_proof(
                                        verified.tree_size,
                                        *head_size,
                                        &verified.root_hash,
                                        head_root,
                                        &proof_list,
                                    )
                                    .is_ok();
                                }
                            }
                            if cp_consistent {
                                witnessed_kt_anchor =
                                    Some((verified.tree_size, verified.root_hash.clone()));
                                add(
                                    "kt-checkpoint",
                                    "C2SP Witness Checkpoint",
                                    CheckStatus::Pass,
                                    format!(
                                        "Verified {} witness cosignature(s) on tree #{} (consistent with head #{head_size})",
                                        verified.verified_witnesses.len(),
                                        verified.tree_size
                                    ),
                                );
                            } else {
                                add(
                                    "kt-checkpoint",
                                    "C2SP Witness Checkpoint",
                                    CheckStatus::Fail,
                                    format!(
                                        "Witnessed checkpoint #{} disagrees or failed consistency against /api/kt/head #{head_size}",
                                        verified.tree_size
                                    ),
                                );
                            }
                        }
                        Err(e) => add(
                            "kt-checkpoint",
                            "C2SP Witness Checkpoint",
                            CheckStatus::Fail,
                            e.to_string(),
                        ),
                    }
                }
                Ok((code, _)) => add(
                    "kt-checkpoint",
                    "C2SP Witness Checkpoint",
                    CheckStatus::Fail,
                    format!("HTTP {code} fetching /api/kt/checkpoint"),
                ),
                Err(e) => add(
                    "kt-checkpoint",
                    "C2SP Witness Checkpoint",
                    CheckStatus::Fail,
                    format!("Failed to fetch /api/kt/checkpoint ({e})"),
                ),
            }
        }
    }

    // Witness hardware attestations
    if let Ok((200, w_bytes)) = get_bytes(&client, &origin, "/api/kt/witnesses").await
        && let Ok(parsed) = serde_json::from_slice::<Value>(&w_bytes)
        && let Some(list) = parsed.get("witnesses").and_then(Value::as_array)
    {
        for w in list {
            let name = w.get("name").and_then(Value::as_str).unwrap_or("witness");
            let pub_b64 = w.get("public_key").and_then(Value::as_str).unwrap_or("");
            if let Err(trust_err) =
                verify_kt_witness_against_trusted(name, pub_b64, &cfg.trusted_kt_witnesses)
            {
                add(
                    &format!("kt-witness-{name}"),
                    &format!("KT Witness · {name}"),
                    CheckStatus::Fail,
                    format!("Untrusted or mismatched witness key ({trust_err})"),
                );
                continue;
            }
            if let Some(report_b64) = w
                .get("sev_snp_report")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match parse_sev_snp_report(report_b64) {
                    Ok(rep) => {
                        let expected_rd =
                            sha512_bytes(format!("elektrine-kt-witness-v1:{name}:{pub_b64}").as_bytes());
                        let rd_ok = rep.report_data == expected_rd;
                        let certs_path =
                            format!("/api/kt/witnesses/{}/certs", urlencoding_simple(name));
                        let chain_res = match get_bytes(&client, &origin, &certs_path).await {
                            Ok((200, cbytes)) => match serde_json::from_slice::<Value>(&cbytes) {
                                Ok(cval) => verify_sev_snp_chain(&rep, &cval),
                                Err(_) => Err("invalid_certs_json"),
                            },
                            _ => Err("certs_fetch_failed"),
                        };
                        let in_static_pins = uki_pins
                            .as_ref()
                            .is_some_and(|pins| pins.is_pinned_for_kind("kt_witness", &rep.measurement_hex));
                        let hw_ok = rd_ok && chain_res.is_ok();
                        let status = if hw_ok && in_static_pins {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Fail
                        };
                        add(
                            &format!("kt-witness-{name}"),
                            &format!("KT Witness · {name}"),
                            status,
                            match status {
                                CheckStatus::Pass => {
                                    let cpu_gen = chain_res.as_deref().unwrap_or("AMD");
                                    format!(
                                        "AMD {cpu_gen} ARK->VCEK P-384 + REPORT_DATA + pinned UKI ({}...)",
                                        &rep.measurement_hex[..16]
                                    )
                                }
                                _ => format!(
                                    "Failed (report_data={rd_ok}, chain={}, uki_pin={in_static_pins})",
                                    chain_res.err().unwrap_or("ok")
                                ),
                            },
                        );
                    }
                    Err(e) => add(
                        &format!("kt-witness-{name}"),
                        &format!("KT Witness · {name}"),
                        CheckStatus::Fail,
                        format!("Invalid SEV-SNP report ({e})"),
                    ),
                }
            } else {
                add(
                    &format!("kt-witness-{name}"),
                    &format!("KT Witness · {name}"),
                    CheckStatus::Fail,
                    "KT witness omitted required AMD SEV-SNP hardware report".into(),
                );
            }
        }
    }

    // 6. Live AMD SEV-SNP Hardware Attestations + KT Merkle Inclusion
    if let Ok((200, log_bytes)) =
        get_bytes(&client, &origin, "/api/attestations/log?limit=25&include_reports=1").await
    {
        if let Ok(parsed) = serde_json::from_slice::<Value>(&log_bytes)
            && let Some(entries) = parsed.get("entries").and_then(Value::as_array)
        {
            if entries.is_empty() {
                add(
                    "attestation-log",
                    "Attestation Log",
                    CheckStatus::Fail,
                    "Attestation log returned zero entries".into(),
                );
            }
            let mut seen = HashSet::new();
            for entry in entries {
                let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("node");
                let subject = entry.get("subject").and_then(Value::as_str).unwrap_or("?");
                if !seen.insert(format!("{kind}:{subject}")) {
                    continue;
                }
                let title = format!("Hardware · {kind} ({subject})");
                let kt_pos = entry.get("kt_position").and_then(Value::as_u64);
                let Some(report_b64) = entry
                    .get("sev_snp_report")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    let claims_sev = entry
                        .get("amd_sev_snp")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let fleet_requires_sev = is_fleet_attestation_kind(kind);
                    add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        if claims_sev || fleet_requires_sev {
                            CheckStatus::Fail
                        } else {
                            CheckStatus::Warn
                        },
                        if claims_sev {
                            "Claims AMD SEV-SNP but raw report is missing".into()
                        } else if fleet_requires_sev {
                            "Fleet node omitted required AMD SEV-SNP hardware report".into()
                        } else {
                            "RAM-only self-attested (No SEV-SNP)".into()
                        },
                    );
                    continue;
                };

                let parsed_rep = match parse_sev_snp_report(report_b64) {
                    Ok(r) => r,
                    Err(e) => {
                        add(
                            &format!("hw-{kind}-{subject}"),
                            &title,
                            CheckStatus::Fail,
                            format!("Report rejected ({e})"),
                        );
                        continue;
                    }
                };
                let rd_ok = expected_report_data_candidates(entry)
                    .contains(&parsed_rep.report_data);
                let chain_res = match kt_pos {
                    Some(pos) => {
                        match get_bytes(&client, &origin, &format!("/api/attestations/log/{pos}/certs")).await {
                            Ok((200, cbytes)) => match serde_json::from_slice::<Value>(&cbytes) {
                                Ok(cval) => verify_sev_snp_chain(&parsed_rep, &cval),
                                Err(_) => Err("invalid_certs_json"),
                            },
                            _ => Err("certs_fetch_failed"),
                        }
                    }
                    None => Err("missing_kt_position"),
                };
                // Restrict unpinned dedicated-node Warn downgrade strictly to
                // kind == "dedicated_node" && is_dedicated_node_host(subject).
                // Fleet nodes must ALWAYS match a profile-compatible ML-DSA-65 signed UKI pin.
                let is_dedicated_entry = allows_unpinned_dedicated_warn(kind, subject);
                let in_static_pins = uki_pins
                    .as_ref()
                    .is_some_and(|pins| pins.is_pinned_for_kind(kind, &parsed_rep.measurement_hex));

                let verified_manifest =
                    verify_attestation_manifest_fields(entry, kind, subject, &parsed_rep);
                let manifest_hash_ok = verified_manifest.is_some();

                let mut kt_ok = false;
                if let (
                    Some((tree_size, root_b64)),
                    Some(expected_pos),
                    Some(addr),
                    Some(fp),
                    Some(ref manifest_val),
                ) = (
                    witnessed_kt_anchor.as_ref(),
                    kt_pos,
                    entry.get("kt_address").and_then(Value::as_str),
                    entry.get("manifest_fingerprint").and_then(Value::as_str),
                    verified_manifest,
                ) && verify_canonical_kt_address(kind, subject, manifest_val, addr)
                {
                    let proof_path = format!(
                        "/api/kt/proof?address={}&fingerprint={}&size={tree_size}",
                        urlencoding_simple(addr),
                        urlencoding_simple(fp)
                    );
                    kt_ok = match get_bytes(&client, &origin, &proof_path).await {
                        Ok((200, pbytes)) => serde_json::from_slice::<Value>(&pbytes)
                            .ok()
                            .and_then(|pv| {
                                let leaf = decode_b64_loose(pv.get("leaf")?.as_str()?)?;
                                if !verify_kt_manifest_leaf(&leaf, addr, fp) {
                                    return None;
                                }
                                let pos = pv.get("position")?.as_u64()?;
                                if pos != expected_pos {
                                    return None;
                                }
                                let path: Vec<String> = pv
                                    .get("path")?
                                    .as_array()?
                                    .iter()
                                    .filter_map(|v| v.as_str().map(str::to_string))
                                    .collect();
                                let lh = rfc6962_leaf_hash(&leaf);
                                verify_inclusion_proof(&lh, pos, *tree_size, &path, root_b64).ok()
                            })
                            .is_some(),
                        _ => false,
                    };
                }

                match chain_res {
                    Ok(cpu_gen) if rd_ok && manifest_hash_ok && kt_ok && in_static_pins => add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        CheckStatus::Pass,
                        format!(
                            "AMD {cpu_gen} ARK->VCEK P-384 + REPORT_DATA + UKI pin + KT #{}",
                            kt_pos.unwrap_or(0)
                        ),
                    ),
                    Ok(cpu_gen) if rd_ok && manifest_hash_ok && kt_ok && is_dedicated_entry => add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        CheckStatus::Warn,
                        format!(
                            "AMD {cpu_gen} ARK->VCEK P-384 + REPORT_DATA + KT #{} · per-VM dedicated Compute measurement unpinned",
                            kt_pos.unwrap_or(0)
                        ),
                    ),
                    Ok(_) => add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        CheckStatus::Fail,
                        format!(
                            "Failed (report_data={rd_ok}, uki_pin={in_static_pins}, manifest_hash={manifest_hash_ok}, kt_inclusion={kt_ok})"
                        ),
                    ),
                    Err(e) => add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        CheckStatus::Fail,
                        format!("Hardware chain failed ({e})"),
                    ),
                }
            }
        } else {
            add(
                "attestation-log",
                "Attestation Log",
                CheckStatus::Fail,
                "Invalid /api/attestations/log payload".into(),
            );
        }
    } else {
        add(
            "attestation-log",
            "Attestation Log",
            CheckStatus::Fail,
            "Failed to fetch /api/attestations/log".into(),
        );
    }

    // Monarch health (unverified self-reported endpoint; never emits CheckStatus::Pass)
    match get_bytes(&client, &origin, "/health/monarch").await {
        Ok((200, m_bytes)) => {
            if let Ok(m) = serde_json::from_slice::<Value>(&m_bytes) {
                let status_str = m.get("status").and_then(Value::as_str).unwrap_or("unknown");
                let quorum = m.get("quorum_met").and_then(Value::as_bool).unwrap_or(false);
                let unsealed = m.get("unsealed_nodes").and_then(Value::as_u64).unwrap_or(0);
                let total = m.get("total_nodes").and_then(Value::as_u64).unwrap_or(0);
                let sev = m.get("sev_snp_nodes").and_then(Value::as_u64).unwrap_or(0);
                let status = if (status_str == "unsealed" && quorum)
                    || status_str == "not_configured"
                    || status_str == "degraded"
                {
                    CheckStatus::Warn
                } else {
                    CheckStatus::Fail
                };
                add(
                    "monarch",
                    "Monarch Key Servers (unverified self-reported health)",
                    status,
                    format!("{status_str} · {unsealed}/{total} unsealed · {sev} self-reported SEV-SNP (unverified health endpoint; inspect raw SEV-SNP reports in attestation-log)"),
                );
            } else {
                add("monarch", "Monarch Key Servers", CheckStatus::Fail, "Invalid JSON".into());
            }
        }
        Ok((404, _)) => {}
        Ok((code, _)) => add(
            "monarch",
            "Monarch Key Servers",
            CheckStatus::Fail,
            format!("HTTP {code} fetching /health/monarch"),
        ),
        Err(e) => add(
            "monarch",
            "Monarch Key Servers",
            CheckStatus::Fail,
            format!("Failed to fetch /health/monarch ({e})"),
        ),
    }

    // 7. Frontend Build Manifest & Continuity Manifest
    match get_bytes(&client, &origin, "/.well-known/elektrine-build.json").await {
        Ok((200, b_bytes)) => {
            if let Ok(build) = serde_json::from_slice::<Value>(&b_bytes) {
                let expected_sha = build
                    .get("manifest_sha256")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .trim_start_matches("manifest:")
                    .to_ascii_lowercase();
                let alg = build
                    .get("algorithm")
                    .and_then(Value::as_str)
                    .unwrap_or("sha384");
                let mut sorted_assets = BTreeMap::new();
                if let Some(obj) = build.get("assets").and_then(Value::as_object) {
                    for (k, v) in obj {
                        if let Some(s) = v.as_str() {
                            sorted_assets.insert(k.clone(), s.to_string());
                        }
                    }
                }
                let canon = serde_json::json!({
                    "algorithm": alg,
                    "assets": sorted_assets,
                    "format": "elektrine-frontend-manifest-v1",
                });
                let computed = serde_json::to_vec(&canon)
                    .map(|v| sha256_hex(&v))
                    .unwrap_or_default();
                let hash_ok = !expected_sha.is_empty() && computed == expected_sha;

                let mut signed_matches_assets = false;
                let mut ed_ok = false;
                let mut pq_ok = false;
                let mut has_pq = false;
                if let Some(signed) = build.get("signed")
                    && let Some(manifest_str) = signed.get("manifest").and_then(Value::as_str)
                {
                    if let Ok(sm) = serde_json::from_str::<Value>(manifest_str) {
                        let s_alg = sm.get("algorithm").and_then(Value::as_str).unwrap_or(alg);
                        let mut s_assets = BTreeMap::new();
                        if let Some(obj) = sm.get("assets").and_then(Value::as_object) {
                            for (k, v) in obj {
                                if let Some(s) = v.as_str() {
                                    s_assets.insert(k.clone(), s.to_string());
                                }
                            }
                        }
                        let s_canon = serde_json::json!({
                            "algorithm": s_alg,
                            "assets": s_assets,
                            "format": "elektrine-frontend-manifest-v1",
                        });
                        if let Ok(bytes) = serde_json::to_vec(&s_canon) {
                            signed_matches_assets = sha256_hex(&bytes) == expected_sha;
                        }
                    }
                    if let Some(sig_b64) = signed.get("signature").and_then(Value::as_str) {
                        ed_ok = verify_ed25519_b64(
                            DEFAULT_RELEASE_PUBKEY_B64,
                            manifest_str.as_bytes(),
                            sig_b64,
                        );
                    }
                    if let Some(pq_b64) = signed.get("pq_signature").and_then(Value::as_str) {
                        has_pq = true;
                        pq_ok = decode_b64_loose(pq_b64).is_some_and(|sig| {
                            verify_mldsa65_raw(manifest_str.as_bytes(), &sig, &release_pq_pub)
                        });
                    }
                }
                let ok = hash_ok && signed_matches_assets && ed_ok && pq_ok;
                let check_status = if ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                };
                add(
                    "build-manifest",
                    "Frontend Build Manifest (Offline Ed25519 + ML-DSA-65)",
                    check_status,
                    if ok {
                        "Canonical SHA-256 + offline Ed25519 + ML-DSA-65 verified".to_string()
                    } else if hash_ok && signed_matches_assets && ed_ok && !has_pq {
                        "Failed: ML-DSA-65 pq_signature is missing (PQ downgrade rejected)".to_string()
                    } else {
                        format!(
                            "Failed (hash={hash_ok}, signed_match={signed_matches_assets}, ed25519={ed_ok}, mldsa65={pq_ok})"
                        )
                    },
                );
            } else {
                add(
                    "build-manifest",
                    "Frontend Build Manifest (Offline Ed25519 + ML-DSA-65)",
                    CheckStatus::Fail,
                    "Invalid JSON".into(),
                );
            }
        }
        Ok((code, _)) => add(
            "build-manifest",
            "Frontend Build Manifest (Offline Ed25519 + ML-DSA-65)",
            CheckStatus::Fail,
            format!("HTTP {code} fetching /.well-known/elektrine-build.json"),
        ),
        Err(e) => add(
            "build-manifest",
            "Frontend Build Manifest (Offline Ed25519 + ML-DSA-65)",
            CheckStatus::Fail,
            format!("Failed to fetch /.well-known/elektrine-build.json ({e})"),
        ),
    }

    match get_bytes(&client, &origin, "/.well-known/elektrine-continuity.json").await {
        Ok((200, c_bytes)) => {
            if let Ok(cont) = serde_json::from_slice::<Value>(&c_bytes) {
                let signer = cont
                    .get("signed_by")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let sig = cont.get("ed25519_sig").and_then(Value::as_str).unwrap_or("");
                let seq = cont.get("sequence").and_then(Value::as_u64).unwrap_or(0);
                let now_secs = now_unix_secs();
                let unexpired = cont
                    .get("expires_at")
                    .and_then(Value::as_str)
                    .is_none_or(|exp| parse_rfc3339_unix(exp).is_some_and(|ts| ts > now_secs));
                let payload_res = canonical_payload_from_value(&cont).ok();
                let ed_ok = payload_res.as_deref().is_some_and(|payload| {
                    trusted_ed_keys.contains(signer) && verify_ed25519_b64(signer, payload, sig)
                });
                let (pq_ok, pq_missing) = match cont.get("mldsa65_sig").and_then(Value::as_str) {
                    Some(pq_b64) if !pq_b64.trim().is_empty() => {
                        let ok = payload_res.as_deref().is_some_and(|payload| {
                            decode_b64_loose(pq_b64).is_some_and(|sig_bytes| {
                                verify_mldsa65_raw(payload, &sig_bytes, &release_pq_pub)
                                    || canary_pq_pub
                                        .as_deref()
                                        .is_some_and(|pk| verify_mldsa65_raw(payload, &sig_bytes, pk))
                            })
                        });
                        (ok, false)
                    }
                    _ => (false, true),
                };
                let ok = ed_ok && pq_ok && unexpired;
                let check_status = if ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                };
                add(
                    "continuity",
                    "Sovereign Continuity Manifest",
                    check_status,
                    if ok {
                        format!("seq #{seq} · Ed25519 + ML-DSA-65 verified & unexpired")
                    } else if ed_ok && unexpired && pq_missing {
                        format!("Failed: seq #{seq} ML-DSA-65 signature is missing (PQ downgrade rejected)")
                    } else {
                        format!("Failed (ed25519={ed_ok}, mldsa65={pq_ok}, unexpired={unexpired})")
                    },
                );
            } else {
                add(
                    "continuity",
                    "Sovereign Continuity Manifest",
                    CheckStatus::Fail,
                    "Invalid JSON".into(),
                );
            }
        }
        Ok((404, _)) => {}
        Ok((code, _)) => add(
            "continuity",
            "Sovereign Continuity Manifest",
            CheckStatus::Fail,
            format!("HTTP {code} fetching /.well-known/elektrine-continuity.json"),
        ),
        Err(e) => add(
            "continuity",
            "Sovereign Continuity Manifest",
            CheckStatus::Fail,
            format!("Failed to fetch /.well-known/elektrine-continuity.json ({e})"),
        ),
    }

    // 8. elektrined Release SHA256SUMS
    match get_bytes(&client, &origin, "/elektrined/SHA256SUMS").await {
        Ok((200, sums_bytes)) => {
            let ed_ok = match get_bytes(&client, &origin, "/elektrined/SHA256SUMS.sig").await {
                Ok((200, sig_bytes)) => {
                    let sig_str = String::from_utf8_lossy(&sig_bytes);
                    verify_sha256sums_signature(&sums_bytes, sig_str.trim(), &release_ed_pub).is_ok()
                }
                _ => false,
            };
            let pq_res = get_bytes(&client, &origin, "/elektrined/SHA256SUMS.mldsa65.sig").await;
            let (pq_ok, pq_missing) = match pq_res {
                Ok((200, pq_bytes)) => {
                    let ok = if pq_bytes.len() == ML_DSA_65_SIGNATURE_LEN {
                        let b64 = BASE64_STANDARD.encode(&pq_bytes);
                        verify_sha256sums_mldsa65_signature(&sums_bytes, &b64, &release_pq_pub)
                            .is_ok()
                    } else {
                        let s = String::from_utf8_lossy(&pq_bytes);
                        verify_sha256sums_mldsa65_signature(&sums_bytes, s.trim(), &release_pq_pub)
                            .is_ok()
                    };
                    (ok, false)
                }
                Ok((404, _)) => (false, true),
                _ => (false, false),
            };
            let ok = ed_ok && pq_ok;
            let sums_status = if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            };
            add(
                "elektrined-sums",
                "elektrined Release SHA256SUMS",
                sums_status,
                if ok {
                    "Ed25519 + ML-DSA-65 verified".into()
                } else if ed_ok && pq_missing {
                    "Failed: SHA256SUMS.mldsa65.sig is missing (PQ downgrade rejected)".into()
                } else {
                    format!("Failed (ed25519={ed_ok}, mldsa65={pq_ok})")
                },
            );
        }
        Ok((404, _)) => add(
            "elektrined-sums",
            "elektrined Release SHA256SUMS",
            CheckStatus::Warn,
            "No elektrined binaries published on this host (HTTP 404)".into(),
        ),
        Ok((code, _)) => add(
            "elektrined-sums",
            "elektrined Release SHA256SUMS",
            CheckStatus::Fail,
            format!("HTTP {code} fetching /elektrined/SHA256SUMS"),
        ),
        Err(e) => add(
            "elektrined-sums",
            "elektrined Release SHA256SUMS",
            CheckStatus::Fail,
            format!("Failed to fetch /elektrined/SHA256SUMS ({e})"),
        ),
    }

    let pass = checks.iter().filter(|c| c.status == CheckStatus::Pass).count();
    let warn = checks.iter().filter(|c| c.status == CheckStatus::Warn).count();
    let fail = checks.iter().filter(|c| c.status == CheckStatus::Fail).count();
    let total = checks.len();

    Ok(AuditReport {
        origin,
        duration_ms: started.elapsed().as_millis() as u64,
        summary: AuditSummary {
            pass,
            warn,
            fail,
            total,
        },
        checks,
    })
}

fn urlencoding_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn verifies_bundled_canary_mldsa65_key_uki_pins_and_rejects_tamper() {
        use ml_dsa::{B32, ExpandedSigningKey};

        // Always test ML-DSA-65 PEM parsing, verification, and tamper rejection in-memory
        // so standalone builds (Dockerfile.releases, mirrored elektrine-suite repo) do not
        // depend on monorepo files outside `elektrine-suite/`.
        let sk = ExpandedSigningKey::<MlDsa65>::from_seed(&B32::from([0x5au8; 32]));
        let raw_pub = sk.verifying_key().encode();
        let mut fake_spki = vec![0x30u8; 22];
        fake_spki.extend_from_slice(raw_pub.as_slice());
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            BASE64_STANDARD.encode(&fake_spki)
        );
        let parsed_pub = parse_mldsa65_pem(&pem).expect("parse synthetic pem");
        assert_eq!(parsed_pub.as_slice(), raw_pub.as_slice());

        let payload = br#"{"measurements":[{"profile":"mx"}]}"#;
        let mut sig = sk
            .sign_deterministic(payload, &[])
            .expect("sign synthetic payload")
            .encode()
            .as_slice()
            .to_vec();
        assert!(verify_mldsa65_raw(payload, &sig, &parsed_pub));
        sig[0] ^= 0xff;
        assert!(!verify_mldsa65_raw(payload, &sig, &parsed_pub));

        // When running inside the monorepo checkout, also verify the live pinned canary key
        // and signed UKI pins on disk.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let canary_pem_path =
            root.join("apps/elektrine_web/priv/canary/canary-public-key.mldsa65.pem");
        if canary_pem_path.exists() {
            let pem = std::fs::read_to_string(&canary_pem_path).expect("canary pem");
            let raw_pub = parse_mldsa65_pem(&pem).expect("parse pem");
            assert_eq!(sha256_hex(&raw_pub), PINNED_CANARY_MLDSA65_PUBKEY_SHA256);

            let pins =
                std::fs::read(root.join("apps/elektrine/priv/security/uki_measurements.json"))
                    .expect("uki pins");
            let mut sig = std::fs::read(
                root.join("apps/elektrine/priv/security/uki_measurements.json.mldsa65.sig"),
            )
            .expect("uki sig");

            assert!(verify_mldsa65_raw(&pins, &sig, &raw_pub));
            sig[0] ^= 0xff;
            assert!(!verify_mldsa65_raw(&pins, &sig, &raw_pub));
        }
    }

    #[test]
    fn parse_sev_snp_report_rejects_short_and_debug_reports() {
        assert!(parse_sev_snp_report("AAAA").is_err());
        let mut raw = vec![0u8; 1184];
        raw[0..4].copy_from_slice(&2u32.to_le_bytes());
        raw[8..16].copy_from_slice(&(1u64 << 19).to_le_bytes()); // DEBUG bit set
        raw[52..56].copy_from_slice(&1u32.to_le_bytes());
        raw[144] = 1;
        raw[0x1a0] = 1;
        let b64 = BASE64_STANDARD.encode(&raw);
        assert_eq!(parse_sev_snp_report(&b64).err(), Some("debug_policy_enabled"));
    }

    #[test]
    fn dedicated_node_report_data_and_host_detection() {
        let entry = serde_json::json!({
            "kind": "dedicated_node",
            "subject": "a24ab0477d6f.nodes.elektrine.com",
            "public_key": "pub_b64_val",
            "boot_id": "boot-123",
            "manifest_json": "{\"public_key\":\"pub_b64_val\",\"boot_id\":\"boot-123\",\"hostname\":\"a24ab0477d6f.nodes.elektrine.com\",\"role_mask_digest\":\"abcdef0123456789\"}"
        });
        let cands = expected_report_data_candidates(&entry);
        let expected = sha512_bytes(
            b"elektrine-dedicated-node-sev-snp-v1\0pub_b64_val\0a24ab0477d6f.nodes.elektrine.com\0boot-123\0abcdef0123456789",
        );
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0], expected);
        assert!(is_dedicated_node_host("a24ab0477d6f.nodes.elektrine.com"));
        assert!(!is_dedicated_node_host("mx.elektrine.com"));

        // v2 REPORT_DATA when isolation_level or control_plane_admin_mode is present
        let v2_entry = serde_json::json!({
            "kind": "dedicated_node",
            "subject": "a24ab0477d6f.nodes.elektrine.com.",
            "public_key": "pub_b64_val",
            "boot_id": "boot-123",
            "manifest_json": "{\"public_key\":\"pub_b64_val\",\"boot_id\":\"boot-123\",\"hostname\":\"A24AB0477D6F.nodes.elektrine.com.\",\"role_mask_digest\":\"ABCDEF0123456789\",\"isolation_level\":\"Hardware_Isolated\",\"control_plane_admin_mode\":\"Disabled\"}"
        });
        let v2_cands = expected_report_data_candidates(&v2_entry);
        let expected_v2 = sha512_bytes(
            b"elektrine-dedicated-node-sev-snp-v2\0pub_b64_val\0a24ab0477d6f.nodes.elektrine.com\0boot-123\0abcdef0123456789\0hardware_isolated\0disabled",
        );
        assert_eq!(v2_cands.len(), 1);
        assert_eq!(v2_cands[0], expected_v2);
        assert_ne!(v2_cands[0], expected);

        // v2 with only isolation_level set keeps empty admin field after trailing null byte
        let v2_iso_only = serde_json::json!({
            "kind": "dedicated_node",
            "subject": "a24ab0477d6f.nodes.elektrine.com",
            "public_key": "pub_b64_val",
            "boot_id": "boot-123",
            "manifest_json": "{\"public_key\":\"pub_b64_val\",\"boot_id\":\"boot-123\",\"hostname\":\"a24ab0477d6f.nodes.elektrine.com\",\"role_mask_digest\":\"abcdef0123456789\",\"isolation_level\":\"operator_managed_tee\"}"
        });
        let v2_iso_cands = expected_report_data_candidates(&v2_iso_only);
        let expected_v2_iso = sha512_bytes(
            b"elektrine-dedicated-node-sev-snp-v2\0pub_b64_val\0a24ab0477d6f.nodes.elektrine.com\0boot-123\0abcdef0123456789\0operator_managed_tee\0",
        );
        assert_eq!(v2_iso_cands.len(), 1);
        assert_eq!(v2_iso_cands[0], expected_v2_iso);
    }

    #[test]
    fn uki_pins_enforce_profile_binding_and_kt_leaf_checks_digest() {
        let m_edge = "a".repeat(96);
        let m_mx = "b".repeat(96);
        let pins = UkiPins::from_value(&serde_json::json!({
            "measurements": [
                { "profile": "edge", "measurement": m_edge },
                { "profile": "mx", "measurement": m_mx }
            ]
        }));
        assert!(pins.is_pinned_for_kind("edge_node", &m_edge));
        assert!(!pins.is_pinned_for_kind("mta_relay", &m_edge));
        assert!(pins.is_pinned_for_kind("mta_relay", &m_mx));
        assert!(pins.is_pinned_for_kind("kt_witness", &m_mx));

        let addr = "_edge-fra@elektrine.internal";
        let fp_bytes = [0x42u8; 32];
        let fp = format!("manifest:{}", hex_encode(&fp_bytes));
        let mut leaf = Vec::with_capacity(75);
        leaf.push(1);
        let mut h = Sha256::new();
        h.update(b"elektrine-kt:");
        h.update(addr.as_bytes());
        leaf.extend_from_slice(&h.finalize());
        leaf.push(4);
        leaf.push(32);
        leaf.extend_from_slice(&fp_bytes);
        leaf.extend_from_slice(&0u64.to_be_bytes());
        assert!(verify_kt_manifest_leaf(&leaf, addr, &fp));
        assert!(!verify_kt_manifest_leaf(&leaf, "_edge-other@elektrine.internal", &fp));
        leaf[35] ^= 0xff;
        assert!(!verify_kt_manifest_leaf(&leaf, addr, &fp));
    }

    #[test]
    fn edge_node_report_data_rejects_v2_or_v1_downgrade_when_tls_present() {
        let manifest = serde_json::json!({
            "site_name": "edge-fra",
            "public_key": "pk",
            "boot_id": "boot-1",
            "ech_sha256": "1".repeat(64),
            "ohttp_sha256": "2".repeat(64),
            "tls_spki_sha256": "3".repeat(64)
        })
        .to_string();
        let entry = serde_json::json!({
            "kind": "edge_node",
            "subject": "edge-fra",
            "public_key": "pk",
            "boot_id": "boot-1",
            "ech_sha256": "1".repeat(64),
            "ohttp_sha256": "2".repeat(64),
            "tls_spki_sha256": "3".repeat(64),
            "manifest_json": manifest
        });
        let cands = expected_report_data_candidates(&entry);
        assert_eq!(cands.len(), 1);
        assert_ne!(cands[0], sha512_bytes(b"pk"));
    }

    #[tokio::test]
    async fn l3_verify_rejects_invalid_server_url_oversized_response_and_cross_origin_redirect() {
        use axum::{Router, http::StatusCode, response::Redirect, routing::get};
        use tokio::net::TcpListener;

        // 1. Cleartext non-loopback server_url rejected via validate_server_url
        let bad_cfg = Config {
            server_url: "http://example.com".to_string(),
            ..Config::default()
        };
        let url_err = run_transparency_audit(&bad_cfg).await.unwrap_err();
        assert!(url_err.contains("cleartext http://"), "got: {url_err}");

        // 2. Oversized body (> 4 MiB) rejected by bounded read, and cross-origin redirect blocked
        let app = Router::new()
            .route(
                "/big",
                get(|| async { (StatusCode::OK, vec![b'A'; MAX_VERIFY_RESPONSE_BYTES + 1024]) }),
            )
            .route(
                "/redir",
                get(|| async { Redirect::temporary("https://evil.example/payload") }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let origin = format!("http://{addr}");
        let cfg = Config {
            server_url: origin.clone(),
            tor_enabled: false,
            ..Config::default()
        };
        let validated = crate::client::validate_server_url(&cfg.server_url, false).unwrap();
        let client = build_http_client(&cfg, &validated).unwrap();

        let big_err = get_bytes(&client, &origin, "/big").await.unwrap_err();
        assert!(big_err.contains("safety limit"), "got: {big_err}");

        let redir_err = get_bytes(&client, &origin, "/redir").await.unwrap_err();
        assert!(
            redir_err.contains("cross-origin redirect blocked")
                || redir_err.contains("redirect"),
            "got: {redir_err}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn verify_fails_closed_on_stripped_mldsa65_and_never_passes_unverified_monarch_health() {
        use axum::{Router, http::StatusCode, routing::get};
        use tokio::net::TcpListener;

        let app = Router::new()
            .route(
                "/health/monarch",
                get(|| async {
                    axum::Json(serde_json::json!({
                        "status": "unsealed",
                        "quorum_met": true,
                        "unsealed_nodes": 2,
                        "total_nodes": 3,
                        "sev_snp_nodes": 2
                    }))
                }),
            )
            .route(
                "/.well-known/elektrine-build.json",
                get(|| async {
                    // Valid assets hash + signed object with NO pq_signature (PQ stripped).
                    let canon = serde_json::json!({
                        "algorithm": "sha384",
                        "assets": {"app.js": "sha384-abc"},
                        "format": "elektrine-frontend-manifest-v1"
                    });
                    let manifest_str = serde_json::to_string(&canon).unwrap();
                    let sha = sha256_hex(manifest_str.as_bytes());
                    axum::Json(serde_json::json!({
                        "algorithm": "sha384",
                        "assets": {"app.js": "sha384-abc"},
                        "manifest_sha256": sha,
                        "signed": {
                            "manifest": manifest_str,
                            "signature": "AAAA"
                        }
                    }))
                }),
            )
            .route(
                "/.well-known/elektrine-continuity.json",
                get(|| async {
                    // Continuity manifest with stripped mldsa65_sig.
                    axum::Json(serde_json::json!({
                        "sequence": 1,
                        "signed_by": DEFAULT_RELEASE_PUBKEY_B64,
                        "ed25519_sig": "AAAA",
                        "expires_at": "2099-01-01T00:00:00Z"
                    }))
                }),
            )
            .route(
                "/elektrined/SHA256SUMS",
                get(|| async { (StatusCode::OK, "00".repeat(32) + "  elektrined\n") }),
            )
            .route(
                "/elektrined/SHA256SUMS.sig",
                get(|| async { (StatusCode::OK, "AAAA\n") }),
            )
            .route(
                "/elektrined/SHA256SUMS.mldsa65.sig",
                get(|| async { StatusCode::NOT_FOUND }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let cfg = Config {
            server_url: format!("http://{addr}"),
            tor_enabled: false,
            ..Config::default()
        };
        let report = run_transparency_audit(&cfg).await.unwrap();
        srv.abort();

        // /health/monarch is unverified self-reported health -> MUST NEVER emit Pass!
        let monarch = report
            .checks
            .iter()
            .find(|c| c.id == "monarch")
            .expect("monarch check present");
        assert_eq!(
            monarch.status,
            CheckStatus::Warn,
            "unverified /health/monarch must emit Warn, never Pass"
        );

        // Stripped ML-DSA-65 signatures MUST emit Fail (so CLI exits non-zero!).
        for id in ["build-manifest", "continuity", "elektrined-sums"] {
            let check = report
                .checks
                .iter()
                .find(|c| c.id == id)
                .unwrap_or_else(|| panic!("missing check {id}"));
            assert_eq!(
                check.status,
                CheckStatus::Fail,
                "check {id} must Fail when ML-DSA-65 signature is missing/stripped"
            );
        }
        assert!(report.summary.fail >= 3);
    }

    #[test]
    fn low07_verify_ed25519_b64_uses_strict_verification_and_rejects_weak_keys() {
        use ed25519_dalek::{Signer as _, SigningKey};

        // 1. Canonical signature with normal key verifies.
        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let pk_b64 = BASE64_STANDARD.encode(sk.verifying_key().to_bytes());
        let msg = b"elektrine-low07-strict-ed25519-test";
        let sig = sk.sign(msg);
        let sig_b64 = BASE64_STANDARD.encode(sig.to_bytes());
        assert!(verify_ed25519_b64(&pk_b64, msg, &sig_b64));
        assert!(!verify_ed25519_b64(&pk_b64, b"tampered-msg", &sig_b64));

        // 2. Small-order / identity public key ([1, 0, ..., 0]) with R = identity, S = 0.
        // Non-strict verification can accept small-order points; verify_ed25519_b64 must reject.
        let mut identity_point = [0u8; 32];
        identity_point[0] = 1;
        let weak_vk = Ed25519Key::from_bytes(&identity_point).expect("valid compressed point");
        assert!(weak_vk.is_weak());
        let mut forged_sig = [0u8; 64];
        forged_sig[..32].copy_from_slice(&identity_point);
        assert!(
            !verify_ed25519_b64(
                &BASE64_STANDARD.encode(identity_point),
                msg,
                &BASE64_STANDARD.encode(forged_sig),
            ),
            "weak identity public key must be rejected"
        );

        // 3. Order-2 small-order point (y = -1 mod p = 2^255 - 20) must also be rejected.
        let mut order2_point = [0xffu8; 32];
        order2_point[0] = 0xec;
        order2_point[31] = 0x7f;
        let order2_vk = Ed25519Key::from_bytes(&order2_point).expect("valid order-2 point");
        assert!(order2_vk.is_weak());
        assert!(
            !verify_ed25519_b64(
                &BASE64_STANDARD.encode(order2_point),
                msg,
                &BASE64_STANDARD.encode(forged_sig),
            ),
            "order-2 weak public key must be rejected"
        );

        // 4. Non-canonical S (high bit set, S >= L) must be rejected by verify_strict.
        let mut non_canonical_sig = sig.to_bytes();
        non_canonical_sig[63] |= 0x80;
        assert!(
            !verify_ed25519_b64(&pk_b64, msg, &BASE64_STANDARD.encode(non_canonical_sig)),
            "non-canonical S signature must be rejected"
        );

        // 5. Small-order R component with a normal key must be rejected by verify_strict.
        let mut small_r_sig = sig.to_bytes();
        small_r_sig[..32].copy_from_slice(&identity_point);
        assert!(
            !verify_ed25519_b64(&pk_b64, msg, &BASE64_STANDARD.encode(small_r_sig)),
            "small-order R signature must be rejected"
        );
    }

    #[test]
    fn h09_canary_freshness_rejects_expired_or_missing_signed_valid_until_despite_forged_json() {
        let now_secs = parse_iso_date_end_unix("2027-02-01").unwrap();

        // 1. Expired signed canary markdown paired with forged future /api/transparency/canaries JSON MUST fail closed!
        let expired_md = b"# Elektrine Transparency Canary\n\nPublished: 2026-12-29\nValid until: 2027-01-29\n";
        let forged_future_json = serde_json::json!({
            "current": {
                "status": "active",
                "sha256": sha256_hex(expired_md),
                "valid_until": "2099-12-31"
            }
        });
        assert_eq!(
            verify_canary_freshness(expired_md, &forged_future_json, now_secs),
            Err("signed_canary_expired")
        );

        // 2. Signed canary missing Valid until line with forged future JSON MUST fail closed!
        let missing_date_md = b"# Elektrine Transparency Canary\n\nPublished: 2027-01-01\nNo expiry line.\n";
        let forged_missing_json = serde_json::json!({
            "current": {
                "status": "active",
                "sha256": sha256_hex(missing_date_md),
                "valid_until": "2099-12-31"
            }
        });
        assert_eq!(
            verify_canary_freshness(missing_date_md, &forged_missing_json, now_secs),
            Err("missing_signed_valid_until")
        );

        // 3. Unexpired signed canary whose Valid until disagrees with /api/transparency/canaries JSON MUST fail closed!
        let valid_md = b"# Elektrine Transparency Canary\n\nPublished: 2027-02-01\nValid until: 2027-03-01  \n";
        let mismatched_json = serde_json::json!({
            "current": {
                "status": "active",
                "sha256": sha256_hex(valid_md),
                "valid_until": "2099-12-31"
            }
        });
        assert_eq!(
            verify_canary_freshness(valid_md, &mismatched_json, now_secs),
            Err("canary_valid_until_mismatch")
        );

        // 4. Matching unexpired YYYY-MM-DD and RFC3339 timestamps succeed.
        let matching_json = serde_json::json!({
            "current": {
                "status": "active",
                "sha256": sha256_hex(valid_md),
                "valid_until": "2027-03-01"
            }
        });
        assert!(verify_canary_freshness(valid_md, &matching_json, now_secs).is_ok());

        let rfc3339_md = b"# Elektrine Transparency Canary\nValid until: 2027-03-01T12:00:00Z\n";
        let rfc3339_json = serde_json::json!({
            "current": {
                "status": "active",
                "sha256": sha256_hex(rfc3339_md),
                "valid_until": "2027-03-01T12:00:00Z"
            }
        });
        assert!(verify_canary_freshness(rfc3339_md, &rfc3339_json, now_secs).is_ok());
    }

    #[test]
    fn h10_manifest_report_data_binding_dedicated_warn_restriction_kt_address_and_witness_pins() {
        // 1. expected_report_data_candidates MUST derive strictly from manifest_json and reject
        //    top-level disagreements or missing required fields.
        let valid_manifest = serde_json::json!({
            "hostname": "mx.elektrine.com.",
            "public_key": "pk-mta-1",
            "boot_id": "boot-mta-1",
            "role": "primary",
            "seal_key_sha256": "a".repeat(64),
            "sev_snp_measurement": "b".repeat(96)
        })
        .to_string();
        let valid_entry = serde_json::json!({
            "kind": "mta_outbound_relay",
            "subject": "MX.elektrine.com",
            "public_key": "pk-mta-1",
            "boot_id": "boot-mta-1",
            "seal_key_sha256": "A".repeat(64),
            "manifest_json": valid_manifest,
            "manifest_fingerprint": format!("manifest:{}", sha256_hex(valid_manifest.as_bytes()))
        });
        assert_eq!(expected_report_data_candidates(&valid_entry).len(), 1);

        // Trailing dot normalized consistently in verify_attestation_manifest_fields too.
        let mut raw_rep = vec![0u8; 1184];
        raw_rep[0..4].copy_from_slice(&2u32.to_le_bytes());
        raw_rep[52..56].copy_from_slice(&1u32.to_le_bytes());
        raw_rep[144..192].fill(0xbb);
        raw_rep[0x1a0..0x1e0].fill(0x11);
        let parsed_rep = parse_sev_snp_report(&BASE64_STANDARD.encode(&raw_rep)).unwrap();
        assert!(verify_attestation_manifest_fields(
            &valid_entry,
            "mta_outbound_relay",
            "MX.elektrine.com",
            &parsed_rep
        )
        .is_some());

        // Top-level seal_key_sha256 disagreeing with manifest_json MUST fail closed!
        let mut tampered_seal = valid_entry.clone();
        tampered_seal["seal_key_sha256"] = serde_json::Value::String("c".repeat(64));
        assert!(expected_report_data_candidates(&tampered_seal).is_empty());

        // Top-level boot_id disagreeing with manifest_json MUST fail closed!
        let mut tampered_boot = valid_entry.clone();
        tampered_boot["boot_id"] = serde_json::Value::String("other-boot".to_string());
        assert!(expected_report_data_candidates(&tampered_boot).is_empty());

        // Missing hostname or boot_id inside manifest_json MUST fail closed!
        let missing_boot_manifest = serde_json::json!({
            "hostname": "mx.elektrine.com",
            "public_key": "pk-mta-1",
            "role": "primary",
            "sev_snp_measurement": "b".repeat(96)
        })
        .to_string();
        let missing_boot_entry = serde_json::json!({
            "kind": "mta_relay",
            "subject": "mx.elektrine.com",
            "public_key": "pk-mta-1",
            "boot_id": "boot-uncommitted",
            "manifest_json": missing_boot_manifest,
            "manifest_fingerprint": format!("manifest:{}", sha256_hex(missing_boot_manifest.as_bytes()))
        });
        assert!(expected_report_data_candidates(&missing_boot_entry).is_empty());
        assert!(verify_attestation_manifest_fields(
            &missing_boot_entry,
            "mta_relay",
            "mx.elektrine.com",
            &parsed_rep
        )
        .is_none());

        // 2. Unpinned dedicated-node Warn downgrade strictly restricted to kind == "dedicated_node"
        //    AND is_dedicated_node_host(subject). NEVER applies to fleet kinds!
        assert!(allows_unpinned_dedicated_warn(
            "dedicated_node",
            "abc123.nodes.elektrine.com"
        ));
        assert!(!allows_unpinned_dedicated_warn(
            "dedicated_node",
            "mx.elektrine.com"
        ));
        for fleet_kind in [
            "mta_relay",
            "mta_outbound_relay",
            "edge_node",
            "maid_node",
            "kt_witness",
        ] {
            assert!(
                !allows_unpinned_dedicated_warn(fleet_kind, "spoof.nodes.elektrine.com"),
                "fleet kind {fleet_kind} must NEVER get dedicated-node Warn downgrade"
            );
        }

        // 3. Canonical kt_address binding for every attestation kind.
        let empty_obj = serde_json::json!({});
        assert!(verify_canonical_kt_address(
            "mta_relay",
            "mx.elektrine.com.",
            &empty_obj,
            "_mta-relay-mx.elektrine.com@elektrine.internal"
        ));
        assert!(!verify_canonical_kt_address(
            "mta_relay",
            "mx.elektrine.com",
            &empty_obj,
            "_mta-relay-other.elektrine.com@elektrine.internal"
        ));
        assert!(verify_canonical_kt_address(
            "mta_outbound_relay",
            "mx.elektrine.com",
            &empty_obj,
            "_mta-outbound-mx.elektrine.com@elektrine.internal"
        ));
        assert!(verify_canonical_kt_address(
            "edge_node",
            "edge-fra",
            &empty_obj,
            "_edge-edge-fra@elektrine.internal"
        ));
        assert!(!verify_canonical_kt_address(
            "edge_node",
            "edge-fra",
            &empty_obj,
            "_mta-relay-edge-fra@elektrine.internal"
        ));
        let maid_manifest = serde_json::json!({ "server_id": 20 });
        assert!(verify_canonical_kt_address(
            "maid_node",
            "node-20",
            &maid_manifest,
            "_maid-node-20@elektrine.internal"
        ));
        assert!(!verify_canonical_kt_address(
            "maid_node",
            "node-20",
            &maid_manifest,
            "_maid-node-99@elektrine.internal"
        ));
        let ded_manifest = serde_json::json!({ "public_id": "nod_abc123" });
        assert!(verify_canonical_kt_address(
            "dedicated_node",
            "abc123.nodes.elektrine.com",
            &ded_manifest,
            "_node-nod_abc123@elektrine.internal"
        ));
        assert!(!verify_canonical_kt_address(
            "dedicated_node",
            "abc123.nodes.elektrine.com",
            &ded_manifest,
            "_node-other@elektrine.internal"
        ));

        // 4. KT witness cross-check against cfg.trusted_kt_witnesses.
        let good_pk = BASE64_STANDARD.encode([0x11u8; 32]);
        let wrong_pk = BASE64_STANDARD.encode([0x22u8; 32]);
        let trusted = vec![crate::config::TrustedWitnessConfig {
            name: "witness-bg.elektrine.com".to_string(),
            pubkey_b64: good_pk.clone(),
        }];
        assert!(verify_kt_witness_against_trusted("witness-bg.elektrine.com", &good_pk, &trusted).is_ok());
        assert_eq!(
            verify_kt_witness_against_trusted("witness-bg.elektrine.com", &wrong_pk, &trusted),
            Err("witness_pubkey_mismatch")
        );
        assert_eq!(
            verify_kt_witness_against_trusted("rogue-witness.example", &good_pk, &trusted),
            Err("untrusted_witness_name")
        );
        assert_eq!(
            verify_kt_witness_against_trusted("witness-bg.elektrine.com", &good_pk, &[]),
            Err("untrusted_witness")
        );
    }

    #[tokio::test]
    async fn h10_audit_fails_closed_on_empty_attestation_log_omitted_fleet_sev_and_untrusted_witness() {
        use axum::{Router, routing::get};
        use tokio::net::TcpListener;

        let trusted_pk = BASE64_STANDARD.encode([0x33u8; 32]);
        let rogue_pk = BASE64_STANDARD.encode([0x44u8; 32]);

        // Case A: empty entries array in /api/attestations/log + mismatched witness key in /api/kt/witnesses.
        let app_empty = Router::new()
            .route(
                "/api/kt/witnesses",
                get({
                    let rogue = rogue_pk.clone();
                    move || {
                        let rogue = rogue.clone();
                        async move {
                            axum::Json(serde_json::json!({
                                "witnesses": [{
                                    "name": "witness-bg.elektrine.com",
                                    "public_key": rogue,
                                    "reachable": true
                                }]
                            }))
                        }
                    }
                }),
            )
            .route(
                "/api/attestations/log",
                get(|| async { axum::Json(serde_json::json!({ "entries": [] })) }),
            );
        let listener_a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let srv_a = tokio::spawn(async move {
            let _ = axum::serve(listener_a, app_empty).await;
        });

        let cfg_a = Config {
            server_url: format!("http://{addr_a}"),
            tor_enabled: false,
            trusted_kt_witnesses: vec![crate::config::TrustedWitnessConfig {
                name: "witness-bg.elektrine.com".to_string(),
                pubkey_b64: trusted_pk.clone(),
            }],
            kt_witness_quorum: 1,
            ..Config::default()
        };
        let report_a = run_transparency_audit(&cfg_a).await.unwrap();
        srv_a.abort();

        let att_check = report_a
            .checks
            .iter()
            .find(|c| c.id == "attestation-log")
            .expect("empty attestation log must emit check");
        assert_eq!(att_check.status, CheckStatus::Fail);
        assert!(att_check.summary.contains("zero entries"));

        let wit_check = report_a
            .checks
            .iter()
            .find(|c| c.id == "kt-witness-witness-bg.elektrine.com")
            .expect("witness check present");
        assert_eq!(wit_check.status, CheckStatus::Fail);
        assert!(wit_check.summary.contains("witness_pubkey_mismatch"));

        // Case B: fleet node omitting sev_snp_report (even with amd_sev_snp: false) MUST Fail (never Warn!).
        let app_omit = Router::new().route(
            "/api/attestations/log",
            get(|| async {
                axum::Json(serde_json::json!({
                    "entries": [{
                        "kind": "mta_relay",
                        "subject": "mx.elektrine.com",
                        "amd_sev_snp": false,
                        "kt_position": 5
                    }]
                }))
            }),
        );
        let listener_b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_b = listener_b.local_addr().unwrap();
        let srv_b = tokio::spawn(async move {
            let _ = axum::serve(listener_b, app_omit).await;
        });
        let cfg_b = Config {
            server_url: format!("http://{addr_b}"),
            tor_enabled: false,
            trusted_kt_witnesses: Vec::new(),
            kt_witness_quorum: 0,
            ..Config::default()
        };
        let report_b = run_transparency_audit(&cfg_b).await.unwrap();
        srv_b.abort();

        let fleet_check = report_b
            .checks
            .iter()
            .find(|c| c.id == "hw-mta_relay-mx.elektrine.com")
            .expect("fleet check present");
        assert_eq!(
            fleet_check.status,
            CheckStatus::Fail,
            "fleet node omitting sev_snp_report must Fail, not Warn"
        );
    }
}
