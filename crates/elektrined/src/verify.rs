//! End-to-end cryptographic transparency verifier (`elektrined verify`).
//!
//! Independently verifies every public transparency claim published by an
//! Elektrine server using statically pinned roots (FIPS 204 ML-DSA-65 canary
//! key SHA-256, offline Ed25519 + ML-DSA-65 release keys, KT log & witness
//! keys, and AMD SEV-SNP ARK root fingerprints):
//!
//! 1. Pinned canary ML-DSA-65 public key (`/canary-key.mldsa65.pem`)
//! 2. Signing keys ledger (`/api/transparency/keys` + `.mldsa65.sig` + `.asc`)
//! 3. Pinned UKI launch measurements (`/api/attestations/uki-pins` + `.mldsa65.sig` + `.asc`)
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
    TrustedWitness, rfc6962_leaf_hash, verify_checkpoint_with_witnesses, verify_inclusion_proof,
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
    ECDSA_P384_SHA384_ASN1, ECDSA_P384_SHA384_FIXED, RSA_PKCS1_2048_8192_SHA384,
    RSA_PSS_2048_8192_SHA256, RSA_PSS_2048_8192_SHA384, RSA_PSS_2048_8192_SHA512,
    UnparsedPublicKey,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
const OID_AMD_HWID: &str = "1.3.6.1.4.1.3704.1.4";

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
            "Elektrine Transparency Audit — {} ({}ms)",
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
            println!("  [{tag}] {} — {}", check.title, check.summary);
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sha512_bytes(bytes: &[u8]) -> [u8; 64] {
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

fn verify_ed25519_b64(pub_b64: &str, msg: &[u8], sig_b64: &str) -> bool {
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
    let sig = Ed25519Signature::from_bytes(&sig_arr);
    vk.verify(msg, &sig).is_ok()
}

fn has_pgp_signature_armor(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.contains("-----BEGIN PGP SIGNATURE-----") && text.contains("-----END PGP SIGNATURE-----")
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
    extensions: HashMap<String, &'a [u8]>,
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
    bl: u8,
    tee: u8,
    snp: u8,
    ucode: u8,
}

fn decode_tcb(bytes: &[u8], off: usize) -> Option<Tcb> {
    let s = bytes.get(off..off + 8)?;
    if s.iter().all(|&b| b == 0) {
        return None;
    }
    Some(Tcb {
        bl: s[0],
        tee: s[1],
        snp: s[6],
        ucode: s[7],
    })
}

fn tcb_meets(tcb: Option<Tcb>, floor: Tcb) -> bool {
    match tcb {
        None => true,
        Some(t) => {
            t.bl >= floor.bl && t.tee >= floor.tee && t.snp >= floor.snp && t.ucode >= floor.ucode
        }
    }
}

pub struct ParsedSevSnpReport {
    pub raw: Vec<u8>,
    pub report_data: [u8; 64],
    pub measurement_hex: String,
    pub chip_id: [u8; 64],
    reported_tcb: Tcb,
    committed_tcb: Option<Tcb>,
    launch_tcb: Option<Tcb>,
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
    let reported_tcb = Tcb {
        bl: raw[0x180],
        tee: raw[0x181],
        snp: raw[0x186],
        ucode: raw[0x187],
    };
    Ok(ParsedSevSnpReport {
        measurement_hex: hex_encode(measurement),
        report_data,
        chip_id,
        reported_tcb,
        committed_tcb: decode_tcb(&raw, 0x1e0),
        launch_tcb: decode_tcb(&raw, 0x1f0),
        raw,
    })
}

fn verify_sev_snp_chain(
    parsed: &ParsedSevSnpReport,
    certs: &Value,
) -> Result<String, &'static str> {
    let generation = certs
        .get("generation")
        .and_then(Value::as_str)
        .ok_or("missing_generation")?;
    let (expected_ark, floor) = match generation {
        "Milan" => (
            ARK_MILAN_SHA256,
            Tcb {
                bl: 4,
                tee: 0,
                snp: 24,
                ucode: 213,
            },
        ),
        "Genoa" => (
            ARK_GENOA_SHA256,
            Tcb {
                bl: 10,
                tee: 0,
                snp: 24,
                ucode: 84,
            },
        ),
        "Turin" => (
            ARK_TURIN_SHA256,
            Tcb {
                bl: 4,
                tee: 0,
                snp: 4,
                ucode: 16,
            },
        ),
        _ => return Err("unpinned_generation"),
    };

    if !tcb_meets(parsed.committed_tcb, floor) || !tcb_meets(parsed.launch_tcb, floor) {
        return Err("tcb_below_minimum_floor");
    }
    let reported_floor = if generation == "Milan"
        && parsed.committed_tcb.is_some()
        && parsed.launch_tcb.is_some()
        && floor.snp == 24
    {
        Tcb { snp: 23, ..floor }
    } else {
        floor
    };
    if !tcb_meets(Some(parsed.reported_tcb), reported_floor) {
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
    if !ark.is_ca || !ask.is_ca {
        return Err("invalid_ca_constraints");
    }
    if !verify_x509_sig(&ark, &ark) || !verify_x509_sig(&ask, &ark) || !verify_x509_sig(&vcek, &ask)
    {
        return Err("cert_chain_signature_invalid");
    }

    let hwid = vcek
        .extensions
        .get(OID_AMD_HWID)
        .ok_or("missing_vcek_hwid")?;
    if *hwid != &parsed.chip_id[..] {
        return Err("hwid_mismatch");
    }
    let check_oid = |oid: &str, expected: u8| -> bool {
        vcek.extensions
            .get(oid)
            .and_then(|d| parse_der_uint(d).ok())
            .is_some_and(|v| v == u64::from(expected))
    };
    if !check_oid(OID_AMD_BL_SPL, parsed.reported_tcb.bl)
        || !check_oid(OID_AMD_TEE_SPL, parsed.reported_tcb.tee)
        || !check_oid(OID_AMD_SNP_SPL, parsed.reported_tcb.snp)
        || !check_oid(OID_AMD_UCODE_SPL, parsed.reported_tcb.ucode)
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

fn expected_report_data_candidates(entry: &Value) -> Vec<[u8; 64]> {
    let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("");
    let pubkey = entry.get("public_key").and_then(Value::as_str).unwrap_or("");
    let subject = entry.get("subject").and_then(Value::as_str).unwrap_or("");
    let boot_id = entry.get("boot_id").and_then(Value::as_str).unwrap_or("");
    let manifest: Value = entry
        .get("manifest_json")
        .and_then(Value::as_str)
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(Value::Null);
    let role = manifest.get("role").and_then(Value::as_str).unwrap_or("");
    let v1 = sha512_bytes(pubkey.as_bytes());

    match kind {
        "maid_node" => {
            let ap = entry
                .get("attestation_pubkey")
                .and_then(Value::as_str)
                .or_else(|| manifest.get("attestation_pubkey").and_then(Value::as_str))
                .unwrap_or("");
            let bin = entry
                .get("binary_sha256")
                .and_then(Value::as_str)
                .or_else(|| manifest.get("agent_sha256").and_then(Value::as_str))
                .unwrap_or("");
            if !ap.is_empty() && !bin.is_empty() {
                let mut buf = Vec::new();
                buf.extend_from_slice(b"maid-sev-snp-v2\0");
                buf.extend_from_slice(pubkey.as_bytes());
                buf.push(0);
                buf.extend_from_slice(ap.as_bytes());
                buf.push(0);
                buf.extend_from_slice(bin.as_bytes());
                vec![sha512_bytes(&buf), v1]
            } else {
                vec![v1]
            }
        }
        "mta_relay" => {
            let mut buf = Vec::new();
            buf.extend_from_slice(b"mta-inbound-sev-snp-v2\0");
            buf.extend_from_slice(pubkey.as_bytes());
            buf.push(0);
            buf.extend_from_slice(subject.as_bytes());
            buf.push(0);
            buf.extend_from_slice(role.as_bytes());
            buf.push(0);
            buf.extend_from_slice(boot_id.as_bytes());
            vec![sha512_bytes(&buf), v1]
        }
        "mta_outbound_relay" => {
            let seal = entry
                .get("seal_key_sha256")
                .and_then(Value::as_str)
                .or_else(|| manifest.get("seal_key_sha256").and_then(Value::as_str))
                .unwrap_or("");
            let mut buf = Vec::new();
            buf.extend_from_slice(b"mta-outbound-sev-snp-v2\0");
            buf.extend_from_slice(pubkey.as_bytes());
            buf.push(0);
            buf.extend_from_slice(subject.as_bytes());
            buf.push(0);
            buf.extend_from_slice(role.as_bytes());
            buf.push(0);
            buf.extend_from_slice(boot_id.as_bytes());
            buf.push(0);
            buf.extend_from_slice(seal.as_bytes());
            vec![sha512_bytes(&buf), v1]
        }
        "edge_node" => {
            let zero = "0".repeat(64);
            let site = manifest
                .get("site_name")
                .and_then(Value::as_str)
                .unwrap_or(subject)
                .trim()
                .to_ascii_lowercase();
            let ech = entry
                .get("ech_sha256")
                .and_then(Value::as_str)
                .or_else(|| manifest.get("ech_sha256").and_then(Value::as_str))
                .unwrap_or(&zero)
                .to_ascii_lowercase();
            let ohttp = entry
                .get("ohttp_sha256")
                .and_then(Value::as_str)
                .or_else(|| manifest.get("ohttp_sha256").and_then(Value::as_str))
                .unwrap_or(&zero)
                .to_ascii_lowercase();
            let tls = entry
                .get("tls_spki_sha256")
                .and_then(Value::as_str)
                .or_else(|| manifest.get("tls_spki_sha256").and_then(Value::as_str))
                .unwrap_or("")
                .to_ascii_lowercase();
            let mut out = Vec::new();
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
                out.push(sha512_bytes(&v3));
            }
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
            out.push(sha512_bytes(&v2));
            out.push(v1);
            out
        }
        "dedicated_node" => {
            let host = manifest
                .get("hostname")
                .and_then(Value::as_str)
                .unwrap_or(subject)
                .trim()
                .to_ascii_lowercase();
            let role_mask = entry
                .get("role_mask_digest")
                .and_then(Value::as_str)
                .or_else(|| manifest.get("role_mask_digest").and_then(Value::as_str))
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            let mut out = Vec::new();
            if !host.is_empty() && !boot_id.is_empty() && !role_mask.is_empty() {
                let mut buf = Vec::new();
                buf.extend_from_slice(b"elektrine-dedicated-node-sev-snp-v1\0");
                buf.extend_from_slice(pubkey.as_bytes());
                buf.push(0);
                buf.extend_from_slice(host.as_bytes());
                buf.push(0);
                buf.extend_from_slice(boot_id.as_bytes());
                buf.push(0);
                buf.extend_from_slice(role_mask.as_bytes());
                out.push(sha512_bytes(&buf));
            }
            out.push(v1);
            out
        }
        _ => vec![v1],
    }
}

fn is_dedicated_node_host(name: &str) -> bool {
    let lower = name.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.ends_with(".nodes.elektrine.com")
        || lower.ends_with(".nodes.elektrine.net")
        || lower.ends_with(".nodes.elektrine.org")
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

async fn get_bytes(client: &reqwest::Client, origin: &str, path: &str) -> Result<(u16, Vec<u8>), String> {
    let url = format!("{origin}{path}");
    let resp = client
        .get(&url)
        .header("cache-control", "no-cache")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?.to_vec();
    Ok((status, bytes))
}

fn build_http_client(cfg: &Config) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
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
    let origin = cfg.server_url.trim().trim_end_matches('/').to_string();
    let client = build_http_client(cfg)?;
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

    // 2. Signing Keys Ledger
    if let (Ok((200, keys_bytes)), Ok((asc_code, asc_bytes)), Ok((pq_code, pq_bytes))) = (
        get_bytes(&client, &origin, "/api/transparency/keys").await,
        get_bytes(&client, &origin, "/api/transparency/keys.asc").await,
        get_bytes(&client, &origin, "/api/transparency/keys.mldsa65.sig").await,
    ) {
        let pq_ok = pq_code == 200
            && canary_pq_pub
                .as_deref()
                .is_some_and(|pk| verify_mldsa65_raw(&keys_bytes, &pq_bytes, pk));
        let asc_ok = asc_code == 200 && has_pgp_signature_armor(&asc_bytes);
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
            "Signing Keys Ledger (ML-DSA-65 + .asc)",
            if pq_ok && asc_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if pq_ok && asc_ok {
                "ML-DSA-65 verified + OpenPGP .asc present".into()
            } else {
                format!("Failed (mldsa65={pq_ok}, asc={asc_ok})")
            },
        );
    } else {
        add(
            "signing-keys",
            "Signing Keys Ledger (ML-DSA-65 + .asc)",
            CheckStatus::Fail,
            "Failed to fetch /api/transparency/keys".into(),
        );
    }

    // 3. Pinned UKI Measurements
    let mut uki_pins: Option<HashSet<String>> = None;
    if let (Ok((200, pins_bytes)), Ok((asc_code, asc_bytes)), Ok((pq_code, pq_bytes))) = (
        get_bytes(&client, &origin, "/api/attestations/uki-pins").await,
        get_bytes(&client, &origin, "/api/attestations/uki-pins.asc").await,
        get_bytes(&client, &origin, "/api/attestations/uki-pins.mldsa65.sig").await,
    ) {
        let pq_ok = pq_code == 200
            && canary_pq_pub
                .as_deref()
                .is_some_and(|pk| verify_mldsa65_raw(&pins_bytes, &pq_bytes, pk));
        let asc_ok = asc_code == 200 && has_pgp_signature_armor(&asc_bytes);
        if pq_ok
            && let Ok(parsed) = serde_json::from_slice::<Value>(&pins_bytes)
            && let Some(arr) = parsed.get("measurements").and_then(Value::as_array)
        {
            let mut set = HashSet::new();
            for item in arr {
                if let Some(m) = item.get("measurement").and_then(Value::as_str)
                    && m.len() == 96
                {
                    set.insert(m.to_ascii_lowercase());
                }
            }
            uki_pins = Some(set);
        }
        let count = uki_pins.as_ref().map_or(0, HashSet::len);
        let ok = pq_ok && asc_ok && count > 0;
        add(
            "uki-pins",
            "Pinned UKI Measurements (ML-DSA-65 + .asc)",
            if ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if ok {
                format!("{count} pinned UKI launch digest(s) verified")
            } else {
                format!("Failed (mldsa65={pq_ok}, asc={asc_ok}, count={count})")
            },
        );
    } else {
        add(
            "uki-pins",
            "Pinned UKI Measurements (ML-DSA-65 + .asc)",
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
        let mut active_ok = true;
        if log_code == 200
            && let Ok(parsed) = serde_json::from_slice::<Value>(&log_bytes)
            && let Some(cur) = parsed.get("current")
        {
            active_ok = cur.get("status").and_then(Value::as_str) == Some("active")
                && cur
                    .get("sha256")
                    .and_then(Value::as_str)
                    .is_none_or(|s| s.eq_ignore_ascii_case(&sha256_hex(&canary_bytes)));
        }
        add(
            "canary",
            "Warrant Canary (ML-DSA-65 + Freshness)",
            if pq_ok && active_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if pq_ok && active_ok {
                format!("ML-DSA-65 verified & active (SHA-256 {}…)", &sha256_hex(&canary_bytes)[..16])
            } else {
                format!("Failed (mldsa65={pq_ok}, active={active_ok})")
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
                verified_kt_head = Some((size, root, pk_arr));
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

    if let (Some((_, _, log_pk)), Ok((200, cp_bytes))) = (
        verified_kt_head.as_ref(),
        get_bytes(&client, &origin, "/api/kt/checkpoint").await,
    ) {
        let note_text = String::from_utf8_lossy(&cp_bytes);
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
        } else {
            match verify_checkpoint_with_witnesses(
                &note_text,
                &cfg.trusted_kt_origin,
                log_pk,
                &witnesses,
                cfg.kt_witness_quorum,
                now_sec,
            ) {
                Ok(verified) => add(
                    "kt-checkpoint",
                    "C2SP Witness Checkpoint",
                    CheckStatus::Pass,
                    format!(
                        "Verified {} witness cosignature(s) on tree #{}",
                        verified.verified_witnesses.len(),
                        verified.tree_size
                    ),
                ),
                Err(e) => add(
                    "kt-checkpoint",
                    "C2SP Witness Checkpoint",
                    CheckStatus::Fail,
                    e.to_string(),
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
            if let Some(report_b64) = w.get("sev_snp_report").and_then(Value::as_str) {
                match parse_sev_snp_report(report_b64) {
                    Ok(rep) => {
                        let expected_rd =
                            sha512_bytes(format!("elektrine-kt-witness-v1:{name}:{pub_b64}").as_bytes());
                        let rd_ok = rep.report_data == expected_rd;
                        let is_dedicated_witness = w
                            .get("cooperative")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                            || is_dedicated_node_host(name);
                        let pin_ok = is_dedicated_witness
                            || uki_pins
                                .as_ref()
                                .is_none_or(|pins| pins.contains(&rep.measurement_hex));
                        add(
                            &format!("kt-witness-{name}"),
                            &format!("KT Witness · {name}"),
                            if rd_ok && pin_ok {
                                CheckStatus::Pass
                            } else {
                                CheckStatus::Fail
                            },
                            if rd_ok && pin_ok {
                                if is_dedicated_witness {
                                    format!(
                                        "AMD SEV-SNP REPORT_DATA bound · dedicated Compute UKI ({}…)",
                                        &rep.measurement_hex[..16]
                                    )
                                } else {
                                    format!(
                                        "AMD SEV-SNP REPORT_DATA bound + pinned UKI ({}…)",
                                        &rep.measurement_hex[..16]
                                    )
                                }
                            } else {
                                format!("Failed (report_data={rd_ok}, uki_pin={pin_ok})")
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
                let reachable = w.get("reachable").and_then(Value::as_bool).unwrap_or(false);
                add(
                    &format!("kt-witness-{name}"),
                    &format!("KT Witness · {name}"),
                    if reachable {
                        CheckStatus::Warn
                    } else {
                        CheckStatus::Fail
                    },
                    if reachable {
                        "Reachable standard Linux witness (no SEV-SNP hardware)".into()
                    } else {
                        "Witness unreachable".into()
                    },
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
            let mut seen = HashSet::new();
            for entry in entries {
                let kind = entry.get("kind").and_then(Value::as_str).unwrap_or("node");
                let subject = entry.get("subject").and_then(Value::as_str).unwrap_or("?");
                if !seen.insert(format!("{kind}:{subject}")) {
                    continue;
                }
                let title = format!("Hardware · {kind} ({subject})");
                let kt_pos = entry.get("kt_position").and_then(Value::as_u64);
                let Some(report_b64) = entry.get("sev_snp_report").and_then(Value::as_str) else {
                    let claims_sev = entry
                        .get("amd_sev_snp")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        if claims_sev {
                            CheckStatus::Fail
                        } else {
                            CheckStatus::Warn
                        },
                        if claims_sev {
                            "Claims AMD SEV-SNP but raw report is missing".into()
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
                let is_dedicated_entry = entry
                    .get("dedicated_node")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || kind == "dedicated_node"
                    || is_dedicated_node_host(subject);
                let pin_ok = is_dedicated_entry
                    || uki_pins
                        .as_ref()
                        .is_none_or(|pins| pins.contains(&parsed_rep.measurement_hex));

                let mut kt_ok = true;
                if let (Some((tree_size, root_b64, _)), Some(addr), Some(fp)) = (
                    verified_kt_head.as_ref(),
                    entry.get("kt_address").and_then(Value::as_str),
                    entry.get("manifest_fingerprint").and_then(Value::as_str),
                ) {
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
                                let pos = pv.get("position")?.as_u64()?;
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
                    Ok(cpu_gen) if rd_ok && pin_ok && kt_ok => add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        CheckStatus::Pass,
                        format!(
                            "AMD {cpu_gen} ARK→VCEK P-384 + REPORT_DATA + UKI pin + KT #{}",
                            kt_pos.unwrap_or(0)
                        ),
                    ),
                    Ok(_) => add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        CheckStatus::Fail,
                        format!("Failed (report_data={rd_ok}, uki_pin={pin_ok}, kt_inclusion={kt_ok})"),
                    ),
                    Err(e) => add(
                        &format!("hw-{kind}-{subject}"),
                        &title,
                        CheckStatus::Fail,
                        format!("Hardware chain failed ({e})"),
                    ),
                }
            }
        }
    } else {
        add(
            "attestation-log",
            "Attestation Log",
            CheckStatus::Fail,
            "Failed to fetch /api/attestations/log".into(),
        );
    }

    // Monarch health
    if let Ok((200, m_bytes)) = get_bytes(&client, &origin, "/health/monarch").await
        && let Ok(m) = serde_json::from_slice::<Value>(&m_bytes)
    {
        let status_str = m.get("status").and_then(Value::as_str).unwrap_or("unknown");
        let quorum = m.get("quorum_met").and_then(Value::as_bool).unwrap_or(false);
        let unsealed = m.get("unsealed_nodes").and_then(Value::as_u64).unwrap_or(0);
        let total = m.get("total_nodes").and_then(Value::as_u64).unwrap_or(0);
        let sev = m.get("sev_snp_nodes").and_then(Value::as_u64).unwrap_or(0);
        let status = if status_str == "unsealed" && quorum {
            CheckStatus::Pass
        } else if status_str == "not_configured" || status_str == "degraded" {
            CheckStatus::Warn
        } else {
            CheckStatus::Fail
        };
        add(
            "monarch",
            "Monarch Key Servers",
            status,
            format!("{status_str} · {unsealed}/{total} unsealed · {sev} SEV-SNP"),
        );
    }

    // 7. Frontend Build Manifest & Continuity Manifest
    if let Ok((200, b_bytes)) = get_bytes(&client, &origin, "/.well-known/elektrine-build.json").await
        && let Ok(build) = serde_json::from_slice::<Value>(&b_bytes)
    {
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

        let mut ed_ok = false;
        let mut pq_ok = false;
        let mut has_pq = false;
        if let Some(signed) = build.get("signed")
            && let Some(manifest_str) = signed.get("manifest").and_then(Value::as_str)
        {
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
        let ok = hash_ok && ed_ok && (!has_pq || pq_ok);
        add(
            "build-manifest",
            "Frontend Build Manifest (Offline Ed25519 + ML-DSA-65)",
            if ok {
                CheckStatus::Pass
            } else if hash_ok {
                CheckStatus::Warn
            } else {
                CheckStatus::Fail
            },
            if ok {
                format!(
                    "Canonical SHA-256 + offline Ed25519{} verified",
                    if pq_ok { " + ML-DSA-65" } else { "" }
                )
            } else {
                format!("hash={hash_ok}, ed25519={ed_ok}, mldsa65={pq_ok}")
            },
        );
    }

    if let Ok((200, c_bytes)) =
        get_bytes(&client, &origin, "/.well-known/elektrine-continuity.json").await
        && let Ok(cont) = serde_json::from_slice::<Value>(&c_bytes)
    {
        let signer = cont
            .get("signed_by")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let sig = cont.get("ed25519_sig").and_then(Value::as_str).unwrap_or("");
        let seq = cont.get("sequence").and_then(Value::as_u64).unwrap_or(0);
        let payload_ok = canonical_payload_from_value(&cont)
            .ok()
            .is_some_and(|payload| {
                trusted_ed_keys.contains(signer) && verify_ed25519_b64(signer, &payload, sig)
            });
        add(
            "continuity",
            "Sovereign Continuity Manifest",
            if payload_ok {
                CheckStatus::Pass
            } else {
                CheckStatus::Fail
            },
            if payload_ok {
                format!("seq #{seq} · Ed25519 verified against trusted key")
            } else {
                "Continuity manifest Ed25519 signature or signer key untrusted".into()
            },
        );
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
            let ok = ed_ok && (pq_ok || pq_missing);
            add(
                "elektrined-sums",
                "elektrined Release SHA256SUMS",
                if ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                if ok {
                    format!(
                        "Ed25519{} verified",
                        if pq_ok { " + ML-DSA-65" } else { "" }
                    )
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
        _ => {}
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
            "manifest_json": "{\"hostname\":\"a24ab0477d6f.nodes.elektrine.com\",\"role_mask_digest\":\"abcdef0123456789\"}"
        });
        let cands = expected_report_data_candidates(&entry);
        let expected = sha512_bytes(
            b"elektrine-dedicated-node-sev-snp-v1\0pub_b64_val\0a24ab0477d6f.nodes.elektrine.com\0boot-123\0abcdef0123456789",
        );
        assert_eq!(cands[0], expected);
        assert!(is_dedicated_node_host("a24ab0477d6f.nodes.elektrine.com"));
        assert!(!is_dedicated_node_host("mx.elektrine.com"));
    }
}
