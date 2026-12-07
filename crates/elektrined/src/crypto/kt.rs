use crate::crypto::b64::*;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use subtle::ConstantTimeEq;

pub const MAX_WITNESS_FUTURE_SKEW_SECS: u64 = 86_400;

pub const MAX_WITNESS_PAST_AGE_SECS: u64 = 365 * 86_400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedWitness {
    pub name: String,
    pub public_key: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedCheckpoint {
    pub origin: String,
    pub tree_size: u64,
    pub root_hash: String,
    pub raw_body: String,
    pub verified_witnesses: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KtError {
    InvalidNoteStructure,
    InvalidCheckpointBodyLines,
    CheckpointOriginMismatch,
    InvalidTreeSize,
    InvalidTrustedPubkey,
    SignatureVerificationFailed,
    InsufficientWitnessQuorum { verified: usize, required: usize },
    TreeRollback,
    SameSizeRootEquivocation,
    ConsistencyProofInvalid,
    InclusionProofInvalid,
    LeafMismatch,
}

impl std::fmt::Display for KtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsufficientWitnessQuorum { verified, required } => write!(
                f,
                "insufficient_witness_quorum: verified {verified} of {required} required witnesses"
            ),
            other => f.write_str(other.as_static_str()),
        }
    }
}

impl std::error::Error for KtError {}

impl KtError {
    pub fn as_static_str(&self) -> &'static str {
        match self {
            Self::InvalidNoteStructure => "invalid_note_structure",
            Self::InvalidCheckpointBodyLines => "invalid_checkpoint_body_lines",
            Self::CheckpointOriginMismatch => "checkpoint_origin_mismatch",
            Self::InvalidTreeSize => "invalid_tree_size",
            Self::InvalidTrustedPubkey => "invalid_trusted_pubkey",
            Self::SignatureVerificationFailed => "signature_verification_failed",
            Self::InsufficientWitnessQuorum { .. } => "insufficient_witness_quorum",
            Self::TreeRollback => "tree_rollback_detected",
            Self::SameSizeRootEquivocation => "same_size_root_equivocation",
            Self::ConsistencyProofInvalid => "consistency_proof_invalid",
            Self::InclusionProofInvalid => "inclusion_proof_invalid",
            Self::LeafMismatch => "kt_leaf_mismatch",
        }
    }
}

pub const KT_KIND_PGP: u8 = 1;
pub const KT_KIND_RSA: u8 = 2;
pub const KT_KIND_PQKEM: u8 = 3;
pub const KT_KIND_MANIFEST: u8 = 4;

fn c2sp_key_id_with_alg(key_name: &str, alg_byte: u8, pubkey_bytes: &[u8; 32]) -> [u8; 4] {
    let mut hasher = Sha256::new();
    hasher.update(key_name.as_bytes());
    hasher.update(b"\n");
    hasher.update([alg_byte]);
    hasher.update(pubkey_bytes);
    let digest = hasher.finalize();

    let mut id = [0u8; 4];
    id.copy_from_slice(&digest[0..4]);
    id
}

pub fn c2sp_key_id(key_name: &str, pubkey_bytes: &[u8; 32]) -> [u8; 4] {
    c2sp_key_id_with_alg(key_name, 0x01, pubkey_bytes)
}

pub fn c2sp_cosig_key_id(key_name: &str, pubkey_bytes: &[u8; 32]) -> [u8; 4] {
    c2sp_key_id_with_alg(key_name, 0x04, pubkey_bytes)
}

pub fn matches_c2sp_key_id(kid: &[u8], key_name: &str, pubkey_bytes: &[u8; 32]) -> bool {
    if kid.len() != 4 {
        return false;
    }
    let id_v1 = c2sp_key_id(key_name, pubkey_bytes);
    let id_v4 = c2sp_cosig_key_id(key_name, pubkey_bytes);
    bool::from(kid.ct_eq(&id_v1) | kid.ct_eq(&id_v4))
}

pub fn cosignature_v1_signed_message(signed_body: &str, timestamp_sec: u64) -> Vec<u8> {
    format!("cosignature/v1\ntime {timestamp_sec}\n{signed_body}").into_bytes()
}

pub fn verify_checkpoint(
    note_text: &str,
    expected_origin: &str,
    trusted_pubkey_bytes: &[u8; 32],
) -> Result<VerifiedCheckpoint, &'static str> {
    verify_checkpoint_with_witnesses(
        note_text,
        expected_origin,
        trusted_pubkey_bytes,
        &[],
        0,
        None,
    )
    .map_err(|e| e.as_static_str())
}

pub fn verify_checkpoint_with_witnesses(
    note_text: &str,
    expected_origin: &str,
    trusted_pubkey_bytes: &[u8; 32],
    witnesses: &[TrustedWitness],
    quorum: usize,
    now_unix_sec: Option<u64>,
) -> Result<VerifiedCheckpoint, KtError> {
    let parts: Vec<&str> = note_text.split("\n\n").collect();
    if parts.len() != 2 {
        return Err(KtError::InvalidNoteStructure);
    }

    let body_without_trailing_nl = parts[0];
    let signed_body = format!("{body_without_trailing_nl}\n");

    let body_lines: Vec<&str> = body_without_trailing_nl.split('\n').collect();
    if body_lines.len() < 3 {
        return Err(KtError::InvalidCheckpointBodyLines);
    }

    let origin = body_lines[0];
    if origin != expected_origin {
        return Err(KtError::CheckpointOriginMismatch);
    }

    let tree_size_str = body_lines[1];
    if tree_size_str.is_empty()
        || !tree_size_str.bytes().all(|b| b.is_ascii_digit())
        || (tree_size_str.len() > 1 && tree_size_str.starts_with('0'))
    {
        return Err(KtError::InvalidTreeSize);
    }
    let tree_size = tree_size_str
        .parse::<u64>()
        .map_err(|_| KtError::InvalidTreeSize)?;
    let root_hash = body_lines[2].to_string();
    if root_hash.is_empty() || root_hash.trim() != root_hash {
        return Err(KtError::InvalidCheckpointBodyLines);
    }

    let verifying_key = VerifyingKey::from_bytes(trusted_pubkey_bytes)
        .map_err(|_| KtError::InvalidTrustedPubkey)?;
    if verifying_key.is_weak() {
        return Err(KtError::InvalidTrustedPubkey);
    }

    let sig_section = parts[1];
    let mut primary_matched = false;
    let mut verified_witness_names = BTreeSet::new();
    let mut verified_witness_pubkeys = BTreeSet::new();

    for raw_line in sig_section.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let rest = if let Some(s) = line.strip_prefix("\u{2014} ") {
            s
        } else if let Some(s) = line.strip_prefix("-- ") {
            s
        } else {
            continue;
        };

        let mut tokens = rest.split_whitespace();
        let Some(key_name) = tokens.next() else {
            continue;
        };
        let Some(sig_b64) = tokens.next() else {
            continue;
        };
        if tokens.next().is_some() {
            continue;
        }

        let Ok(sig_raw) = BASE64_STANDARD.decode(sig_b64) else {
            continue;
        };

        if key_name == expected_origin
            && !primary_matched
            && sig_raw.len() == 68
            && matches_c2sp_key_id(&sig_raw[0..4], expected_origin, trusted_pubkey_bytes)
        {
            let mut sig_bytes = [0u8; 64];
            sig_bytes.copy_from_slice(&sig_raw[4..68]);
            let signature = Signature::from_bytes(&sig_bytes);
            if verifying_key
                .verify_strict(signed_body.as_bytes(), &signature)
                .is_ok()
            {
                primary_matched = true;
            }
        }

        if !witnesses.is_empty()
            && let Some(witness_pk) =
                verify_witness_line(key_name, &sig_raw, &signed_body, witnesses, now_unix_sec)
            && verified_witness_pubkeys.insert(witness_pk)
        {
            verified_witness_names.insert(key_name.to_string());
        }
    }

    if !primary_matched {
        return Err(KtError::SignatureVerificationFailed);
    }

    let verified_count = verified_witness_names.len();
    if verified_count < quorum {
        return Err(KtError::InsufficientWitnessQuorum {
            verified: verified_count,
            required: quorum,
        });
    }

    Ok(VerifiedCheckpoint {
        origin: origin.to_string(),
        tree_size,
        root_hash,
        raw_body: signed_body,
        verified_witnesses: verified_witness_names.into_iter().collect(),
    })
}

fn verify_witness_line(
    key_name: &str,
    sig_raw: &[u8],
    signed_body: &str,
    witnesses: &[TrustedWitness],
    now_unix_sec: Option<u64>,
) -> Option<[u8; 32]> {
    if sig_raw.len() != 76 {
        return None;
    }
    let kid = &sig_raw[0..4];
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&sig_raw[4..12]);
    let ts = u64::from_be_bytes(ts_bytes);
    let sig_slice = &sig_raw[12..76];

    if let Some(now) = now_unix_sec
        && (ts > now.saturating_add(MAX_WITNESS_FUTURE_SKEW_SECS)
            || ts.saturating_add(MAX_WITNESS_PAST_AGE_SECS) < now)
    {
        return None;
    }

    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(sig_slice);
    let signature = Signature::from_bytes(&sig_bytes);

    for witness in witnesses.iter().filter(|w| w.name == key_name) {
        if !matches_c2sp_key_id(kid, &witness.name, &witness.public_key) {
            continue;
        }
        let Ok(vk) = VerifyingKey::from_bytes(&witness.public_key) else {
            continue;
        };
        if vk.is_weak() {
            continue;
        }

        let c2sp_msg = cosignature_v1_signed_message(signed_body, ts);
        let valid = if vk.verify_strict(&c2sp_msg, &signature).is_ok() {
            true
        } else {
            let mut compact_msg = Vec::with_capacity(signed_body.len() + 8);
            compact_msg.extend_from_slice(signed_body.as_bytes());
            compact_msg.extend_from_slice(&ts.to_be_bytes());
            vk.verify_strict(&compact_msg, &signature).is_ok()
        };

        if valid {
            return Some(witness.public_key);
        }
    }

    None
}

pub fn rfc6962_leaf_hash(leaf: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(leaf);
    h.finalize().into()
}

pub fn rfc6962_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn rfc6962_root_from_leaf_hashes(hashes: &[[u8; 32]]) -> [u8; 32] {
    match hashes.len() {
        0 => Sha256::digest(b"").into(),
        1 => hashes[0],
        n => {
            let mut k = 1usize;
            while k * 2 < n {
                k *= 2;
            }
            let left = rfc6962_root_from_leaf_hashes(&hashes[..k]);
            let right = rfc6962_root_from_leaf_hashes(&hashes[k..]);
            rfc6962_node_hash(&left, &right)
        }
    }
}

fn decode_root_32(b64: &str) -> Result<[u8; 32], KtError> {
    let raw = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|_| KtError::ConsistencyProofInvalid)?;
    if raw.len() != 32 {
        return Err(KtError::ConsistencyProofInvalid);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn verify_consistency_proof(
    old_size: u64,
    new_size: u64,
    old_root_b64: &str,
    new_root_b64: &str,
    proof_b64_list: &[String],
) -> Result<(), KtError> {
    if new_size < old_size {
        return Err(KtError::TreeRollback);
    }
    let old_root = decode_root_32(old_root_b64)?;
    let new_root = decode_root_32(new_root_b64)?;

    if old_size == new_size {
        if !bool::from(old_root.ct_eq(&new_root)) || !proof_b64_list.is_empty() {
            return Err(KtError::SameSizeRootEquivocation);
        }
        return Ok(());
    }

    if old_size == 0 {
        let empty = rfc6962_root_from_leaf_hashes(&[]);
        if !bool::from(old_root.ct_eq(&empty)) || !proof_b64_list.is_empty() {
            return Err(KtError::ConsistencyProofInvalid);
        }
        return Ok(());
    }

    if proof_b64_list.is_empty() {
        return Err(KtError::ConsistencyProofInvalid);
    }

    let mut proof = Vec::with_capacity(proof_b64_list.len());
    for item in proof_b64_list {
        proof.push(decode_root_32(item)?);
    }

    let mut path = Vec::with_capacity(proof.len() + 1);
    if old_size.is_power_of_two() {
        path.push(old_root);
    }
    path.extend_from_slice(&proof);

    let mut fn_val = old_size - 1;
    let mut sn_val = new_size - 1;
    while (fn_val & 1) == 1 {
        fn_val >>= 1;
        sn_val >>= 1;
    }

    let mut fr = path[0];
    let mut sr = path[0];
    for c in &path[1..] {
        if sn_val == 0 {
            return Err(KtError::ConsistencyProofInvalid);
        }
        if (fn_val & 1) == 1 || fn_val == sn_val {
            fr = rfc6962_node_hash(c, &fr);
            sr = rfc6962_node_hash(c, &sr);
            while (fn_val & 1) == 0 && fn_val != 0 {
                fn_val >>= 1;
                sn_val >>= 1;
            }
        } else {
            sr = rfc6962_node_hash(&sr, c);
        }
        fn_val >>= 1;
        sn_val >>= 1;
    }

    if sn_val == 0 && bool::from(fr.ct_eq(&old_root)) && bool::from(sr.ct_eq(&new_root)) {
        Ok(())
    } else {
        Err(KtError::ConsistencyProofInvalid)
    }
}

pub fn verify_consistency_from_leaves(
    old_size: u64,
    new_size: u64,
    old_root_b64: &str,
    new_root_b64: &str,
    leaves_b64: &[String],
) -> Result<(), KtError> {
    if new_size < old_size {
        return Err(KtError::TreeRollback);
    }
    let old_root = decode_root_32(old_root_b64)?;
    let new_root = decode_root_32(new_root_b64)?;
    if old_size == new_size {
        if bool::from(old_root.ct_eq(&new_root)) {
            return Ok(());
        }
        return Err(KtError::SameSizeRootEquivocation);
    }
    let new_usize = usize::try_from(new_size).map_err(|_| KtError::ConsistencyProofInvalid)?;
    let old_usize = usize::try_from(old_size).map_err(|_| KtError::ConsistencyProofInvalid)?;
    if leaves_b64.len() < new_usize {
        return Err(KtError::ConsistencyProofInvalid);
    }
    let mut leaf_hashes = Vec::with_capacity(new_usize);
    for b64 in &leaves_b64[..new_usize] {
        let raw = BASE64_STANDARD
            .decode(b64.trim())
            .map_err(|_| KtError::ConsistencyProofInvalid)?;
        leaf_hashes.push(rfc6962_leaf_hash(&raw));
    }
    let computed_old = rfc6962_root_from_leaf_hashes(&leaf_hashes[..old_usize]);
    let computed_new = rfc6962_root_from_leaf_hashes(&leaf_hashes[..new_usize]);
    if bool::from(computed_old.ct_eq(&old_root)) && bool::from(computed_new.ct_eq(&new_root)) {
        Ok(())
    } else {
        Err(KtError::ConsistencyProofInvalid)
    }
}

fn decode_hash_32(b64: &str, err: KtError) -> Result<[u8; 32], KtError> {
    let raw = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|_| err.clone())?;
    if raw.len() != 32 {
        return Err(err);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn kt_address_hash(address: &str) -> [u8; 32] {
    let norm = address.trim().to_lowercase();
    let mut h = Sha256::new();
    h.update(b"elektrine-kt:");
    h.update(norm.as_bytes());
    h.finalize().into()
}

pub fn compute_pqkem_kt_fingerprint(
    x25519_pk: &[u8; 32],
    mlkem_ek: &[u8; 1184],
) -> ([u8; 32], String) {
    let mut h = Sha256::new();
    h.update(x25519_pk);
    h.update(mlkem_ek);
    let digest: [u8; 32] = h.finalize().into();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    (digest, format!("pqkem:{hex}"))
}

pub fn compute_rsa_kt_fingerprint_from_spki_der(spki_der: &[u8]) -> ([u8; 32], String) {
    let digest: [u8; 32] = Sha256::digest(spki_der).into();
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    (digest, format!("rsa:{hex}"))
}

pub fn build_kt_leaf(address: &str, kind: u8, fp_bytes: &[u8], unix_ms: u64) -> Vec<u8> {
    let addr_hash = kt_address_hash(address);
    let mut out = Vec::with_capacity(1 + 32 + 1 + 1 + fp_bytes.len() + 8);
    out.push(1u8);
    out.extend_from_slice(&addr_hash);
    out.push(kind);
    out.push(fp_bytes.len() as u8);
    out.extend_from_slice(fp_bytes);
    out.extend_from_slice(&unix_ms.to_be_bytes());
    out
}

pub fn parse_kt_leaf_timestamp_ms(leaf: &[u8]) -> Result<u64, KtError> {
    if leaf.len() < 1 + 32 + 1 + 1 + 1 + 8 {
        return Err(KtError::LeafMismatch);
    }
    let fp_len = leaf[34] as usize;
    let expected_total_len = 1 + 32 + 1 + 1 + fp_len + 8;
    if !matches!(leaf[0], 1 | 3) || fp_len == 0 || leaf.len() != expected_total_len {
        return Err(KtError::LeafMismatch);
    }
    let ts_offset = 35 + fp_len;
    let mut ts_bytes = [0u8; 8];
    ts_bytes.copy_from_slice(&leaf[ts_offset..ts_offset + 8]);
    Ok(u64::from_be_bytes(ts_bytes))
}

pub fn verify_kt_leaf_with_timestamp(
    leaf: &[u8],
    expected_address: &str,
    expected_kind: u8,
    expected_fp_bytes: &[u8],
) -> Result<u64, KtError> {
    verify_kt_leaf(leaf, expected_address, expected_kind, expected_fp_bytes)?;
    parse_kt_leaf_timestamp_ms(leaf)
}

pub fn verify_kt_leaf(
    leaf: &[u8],
    expected_address: &str,
    expected_kind: u8,
    expected_fp_bytes: &[u8],
) -> Result<(), KtError> {
    if expected_fp_bytes.is_empty() || expected_fp_bytes.len() > 255 {
        return Err(KtError::LeafMismatch);
    }
    let expected_total_len = 1 + 32 + 1 + 1 + expected_fp_bytes.len() + 8;
    if leaf.len() != expected_total_len {
        return Err(KtError::LeafMismatch);
    }
    if leaf[0] != 1 || leaf[33] != expected_kind || (leaf[34] as usize) != expected_fp_bytes.len() {
        return Err(KtError::LeafMismatch);
    }
    let expected_addr_hash = kt_address_hash(expected_address);
    let addr_ok = leaf[1..33].ct_eq(&expected_addr_hash);
    let fp_ok = leaf[35..35 + expected_fp_bytes.len()].ct_eq(expected_fp_bytes);
    if bool::from(addr_ok & fp_ok) {
        Ok(())
    } else {
        Err(KtError::LeafMismatch)
    }
}

pub fn rfc6962_audit_path_from_leaf_hashes(hashes: &[[u8; 32]], position: usize) -> Vec<[u8; 32]> {
    if hashes.len() <= 1 || position >= hashes.len() {
        return Vec::new();
    }
    let mut k = 1usize;
    while k * 2 < hashes.len() {
        k *= 2;
    }
    let (left, right) = hashes.split_at(k);
    if position < k {
        let mut p = rfc6962_audit_path_from_leaf_hashes(left, position);
        p.push(rfc6962_root_from_leaf_hashes(right));
        p
    } else {
        let mut p = rfc6962_audit_path_from_leaf_hashes(right, position - k);
        p.push(rfc6962_root_from_leaf_hashes(left));
        p
    }
}

pub fn verify_inclusion_proof(
    leaf_hash: &[u8; 32],
    tree_index: u64,
    tree_size: u64,
    audit_path_b64: &[String],
    expected_root_b64: &str,
) -> Result<(), KtError> {
    if tree_size == 0 || tree_index >= tree_size {
        return Err(KtError::InclusionProofInvalid);
    }
    let expected_root = decode_hash_32(expected_root_b64, KtError::InclusionProofInvalid)?;

    let mut fn_idx = tree_index;
    let mut sn = tree_size - 1;
    let mut r = *leaf_hash;

    if sn == 0 {
        if audit_path_b64.is_empty() && bool::from(r.ct_eq(&expected_root)) {
            return Ok(());
        }
        return Err(KtError::InclusionProofInvalid);
    }

    for step_b64 in audit_path_b64 {
        if sn == 0 {
            return Err(KtError::InclusionProofInvalid);
        }
        let p = decode_hash_32(step_b64, KtError::InclusionProofInvalid)?;
        if (fn_idx & 1) == 1 || fn_idx == sn {
            r = rfc6962_node_hash(&p, &r);
            while (fn_idx & 1) == 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            r = rfc6962_node_hash(&r, &p);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn == 0 && bool::from(r.ct_eq(&expected_root)) {
        Ok(())
    } else {
        Err(KtError::InclusionProofInvalid)
    }
}
