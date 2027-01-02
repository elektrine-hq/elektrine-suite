use super::*;
use subtle::ConstantTimeEq;

const OUTBOUND_SEAL_ALLOW_UNATTESTED_DEV_ENV: &str = "ELEKTRINED_OUTBOUND_SEAL_ALLOW_UNATTESTED_DEV";

fn parse_outbound_seal_dev_override(raw: Option<&str>) -> bool {
    raw.map(|v| {
        let norm = v.trim();
        norm.eq_ignore_ascii_case("true") || norm == "1"
    })
    .unwrap_or(false)
}

#[derive(Debug, Clone)]
pub(crate) struct OutboundSealVerifyPolicy {
    pub allow_unattested_dev: bool,
    pub uki_pins: Option<crate::verify::UkiPins>,
    pub trusted_hosted_domains_pubkeys_b64: Vec<String>,
    #[cfg(test)]
    pub skip_amd_ark_chain_for_test: bool,
}

impl OutboundSealVerifyPolicy {
    pub(crate) fn from_env(api_client: &ElektrineApiClient) -> Self {
        let mut trusted = vec![crate::crypto::release_verify::DEFAULT_RELEASE_PUBKEY_B64.to_string()];
        if let Some(kt_pk) = api_client
            .trusted_kt_pubkey_b64()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            trusted.push(kt_pk.to_string());
        }
        Self {
            allow_unattested_dev: parse_outbound_seal_dev_override(
                std::env::var(OUTBOUND_SEAL_ALLOW_UNATTESTED_DEV_ENV)
                    .ok()
                    .as_deref(),
            ),
            uki_pins: None,
            trusted_hosted_domains_pubkeys_b64: trusted,
            #[cfg(test)]
            skip_amd_ark_chain_for_test: false,
        }
    }
}

fn ct_eq_str_ascii(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

pub(crate) fn compute_mta_outbound_seal_key_bundle_sha256(
    key_id: &str,
    x25519_pub_b64: &str,
    xwing_pub_b64: &str,
    ed25519_pub_b64: &str,
) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(b"mta-outbound-seal-key-v1\0");
    hasher.update(key_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(x25519_pub_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(xwing_pub_b64.as_bytes());
    hasher.update(b"\0");
    hasher.update(ed25519_pub_b64.as_bytes());
    data_encoding::HEXLOWER.encode(&hasher.finalize())
}

fn is_valid_dns_domain(domain: &str) -> bool {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

fn recipient_domain_in_set(recipient: &str, domains: &HashSet<String>) -> bool {
    let norm =
        extract_clean_email_token(recipient).unwrap_or_else(|| recipient.trim().to_ascii_lowercase());
    let Some((_, dom)) = norm.split_once('@') else {
        return false;
    };
    let dom_norm = dom.trim().trim_end_matches('.').to_ascii_lowercase();
    !dom_norm.is_empty() && domains.contains(&dom_norm)
}

fn build_client_local_domains(from: &str, base_url: &str) -> HashSet<String> {
    let mut domains = HashSet::new();
    if let Some(sender_dom) = extract_clean_email_token(from)
        .and_then(|addr| addr.split_once('@').map(|(_, d)| d.trim().trim_end_matches('.').to_ascii_lowercase()))
        .filter(|d| !d.is_empty())
    {
        domains.insert(sender_dom);
    }
    if let Some(server_dom) = reqwest::Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()))
        .filter(|h| {
            !h.is_empty()
                && !h.eq_ignore_ascii_case("localhost")
                && !h.ends_with(".onion")
                && !h.ends_with(".i2p")
                && h.trim_matches(|c| c == '[' || c == ']')
                    .parse::<std::net::IpAddr>()
                    .is_err()
        })
    {
        domains.insert(server_dom);
    }
    if crate::config::url_uses_official_elektrine_host(base_url) {
        domains.insert("elektrine.com".to_string());
        domains.insert("elektrine.net".to_string());
        domains.insert("elektrine.org".to_string());
    }
    domains
}

fn canonical_mta_outbound_attestation_payload(att: &serde_json::Value) -> Result<String, String> {
    let base_keys = ["boot_id", "hostname", "public_key", "role"];
    let optional_keys = [
        "binary_sha256",
        "kernel_release",
        "runtime_invariants_digest",
        "seal_key_sha256",
        "sev_snp_report",
        "sev_snp_report_data_version",
    ];
    let mut fields = std::collections::BTreeMap::<&str, String>::new();
    for key in base_keys {
        let val = att
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("outbound_seal_attestation_missing_{key}"))?;
        fields.insert(key, val.to_string());
    }
    for key in optional_keys {
        if let Some(val) = att
            .get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            fields.insert(key, val.to_string());
        }
    }
    let mut out = String::with_capacity(256);
    out.push_str("mta-outbound-attest-v1\n");
    for (k, v) in fields {
        out.push_str(k);
        out.push('=');
        out.push_str(&v);
        out.push('\n');
    }
    Ok(out)
}

fn verify_seal_key_sha256_binding(
    entry: &crate::client::OutboundSealKeyEntry,
    allow_missing_for_dev: bool,
) -> Result<Option<String>, String> {
    let raw_xwing_sha256 = crate::verify::sha256_hex(&entry.xwing_public_key);
    let bundle_sha256 = match (entry.public_key_b64.as_deref(), entry.ed25519_pub_b64.as_deref()) {
        (Some(x25519_b64), Some(ed_b64)) => {
            let x_raw = BASE64_STANDARD
                .decode(x25519_b64.trim().as_bytes())
                .map_err(|_| "outbound_seal_invalid_x25519_public_key".to_string())?;
            let e_raw = BASE64_STANDARD
                .decode(ed_b64.trim().as_bytes())
                .map_err(|_| "outbound_seal_invalid_ed25519_public_key".to_string())?;
            if x_raw.len() != 32 || e_raw.len() != 32 {
                return Err("outbound_seal_invalid_bundle_key_lengths".to_string());
            }
            Some(compute_mta_outbound_seal_key_bundle_sha256(
                &entry.key_id,
                &BASE64_STANDARD.encode(&x_raw),
                &entry.xwing_public_key_b64,
                &BASE64_STANDARD.encode(&e_raw),
            ))
        }
        _ => None,
    };

    let entry_sha = entry
        .seal_key_sha256
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let att_sha = entry
        .attestation
        .as_ref()
        .and_then(|a| a.get("seal_key_sha256"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if let (Some(es), Some(ats)) = (&entry_sha, &att_sha)
        && !ct_eq_str_ascii(es, ats)
    {
        return Err("outbound_seal_key_sha256_attestation_mismatch".to_string());
    }

    let Some(claimed) = att_sha.or(entry_sha) else {
        if allow_missing_for_dev && entry.attestation.is_none() {
            return Ok(None);
        }
        return Err("outbound_seal_missing_seal_key_sha256".to_string());
    };

    if claimed.len() != 64 || !claimed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("outbound_seal_invalid_seal_key_sha256_format".to_string());
    }
    let matches_raw = ct_eq_str_ascii(&claimed, &raw_xwing_sha256);
    let matches_bundle = bundle_sha256
        .as_deref()
        .is_some_and(|b| ct_eq_str_ascii(&claimed, b));
    if !matches_raw && !matches_bundle {
        return Err(format!(
            "outbound_seal_key_sha256_mismatch: key '{}' digest does not match xwing_public_key",
            entry.key_id
        ));
    }
    Ok(Some(claimed))
}

async fn verify_outbound_seal_key_entry(
    api_client: &ElektrineApiClient,
    entry: &crate::client::OutboundSealKeyEntry,
    policy: &OutboundSealVerifyPolicy,
    resolved_uki_pins: Option<&crate::verify::UkiPins>,
) -> Result<Option<String>, String> {
    let verified_seal_sha = verify_seal_key_sha256_binding(entry, policy.allow_unattested_dev)?;

    let Some(att) = entry.attestation.as_ref() else {
        if policy.allow_unattested_dev {
            return Ok(None);
        }
        return Err(format!(
            "outbound_seal_missing_attestation: key '{}' lacks required mta-outbound-sev-snp-v2 attestation",
            entry.key_id
        ));
    };

    if let Some(ver) = att.get("version").and_then(|v| v.as_str())
        && ver.trim() != "mta-outbound-attest-v1"
    {
        return Err(format!(
            "outbound_seal_unsupported_attestation_version: {}",
            ver.trim()
        ));
    }

    let seal_sha256 = verified_seal_sha
        .ok_or_else(|| "outbound_seal_missing_seal_key_sha256".to_string())?;

    let hostname = att
        .get("hostname")
        .or_else(|| att.get("subject"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "outbound_seal_attestation_missing_hostname".to_string())?;
    let role = att
        .get("role")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "primary" | "backup" | "dedicated"))
        .ok_or_else(|| "outbound_seal_attestation_invalid_role".to_string())?;
    let boot_id = att
        .get("boot_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "outbound_seal_attestation_missing_boot_id".to_string())?;
    let pub_b64 = att
        .get("public_key")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "outbound_seal_attestation_missing_public_key".to_string())?;
    let sig_b64 = att
        .get("signature")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "outbound_seal_attestation_missing_signature".to_string())?;

    let canonical = canonical_mta_outbound_attestation_payload(att)?;
    if !crate::verify::verify_ed25519_b64(pub_b64, canonical.as_bytes(), sig_b64) {
        return Err(format!(
            "outbound_seal_attestation_signature_invalid: key '{}' failed strict Ed25519 attestation check",
            entry.key_id
        ));
    }

    let report_b64 = att
        .get("sev_snp_report")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            format!(
                "outbound_seal_missing_sev_snp_report: key '{}' lacks AMD SEV-SNP hardware report",
                entry.key_id
            )
        })?;
    let parsed_rep = crate::verify::parse_sev_snp_report(report_b64)
        .map_err(|e| format!("outbound_seal_invalid_sev_snp_report: {e}"))?;

    let rd_entry = serde_json::json!({
        "kind": "mta_outbound_relay",
        "public_key": pub_b64,
        "subject": hostname,
        "boot_id": boot_id,
        "seal_key_sha256": seal_sha256,
        "manifest_json": serde_json::json!({
            "public_key": pub_b64,
            "hostname": hostname,
            "role": role,
            "boot_id": boot_id,
            "seal_key_sha256": seal_sha256,
        }).to_string(),
    });
    let expected_rds = crate::verify::expected_report_data_candidates(&rd_entry);
    if expected_rds.is_empty()
        || !expected_rds
            .iter()
            .any(|cand| bool::from(parsed_rep.report_data.ct_eq(cand)))
    {
        return Err(format!(
            "outbound_seal_report_data_mismatch: key '{}' SEV-SNP REPORT_DATA does not bind mta-outbound-sev-snp-v2 fields and seal_key_sha256",
            entry.key_id
        ));
    }

    #[cfg(test)]
    let skip_chain = policy.skip_amd_ark_chain_for_test;
    #[cfg(not(test))]
    let skip_chain = false;

    if !skip_chain {
        let fetched_certs = if entry.sev_snp_certs.is_none()
            && att.get("certs").is_none()
            && att.get("sev_snp_certs").is_none()
        {
            if let Some(kt_pos) = att.get("kt_position").and_then(|v| v.as_u64()) {
                Some(
                    api_client
                        .fetch_attestation_log_certs(kt_pos)
                        .await
                        .map_err(|e| format!("outbound_seal_sev_snp_certs_fetch_failed: {e}"))?,
                )
            } else {
                None
            }
        } else {
            None
        };
        let certs_val = entry
            .sev_snp_certs
            .as_ref()
            .or_else(|| att.get("certs").filter(|v| v.is_object()))
            .or_else(|| att.get("sev_snp_certs").filter(|v| v.is_object()))
            .or(fetched_certs.as_ref())
            .ok_or_else(|| {
                format!(
                    "outbound_seal_missing_sev_snp_certs: key '{}' lacks AMD ARK/ASK/VCEK cert chain",
                    entry.key_id
                )
            })?;
        crate::verify::verify_sev_snp_chain(&parsed_rep, certs_val)
            .map_err(|e| format!("outbound_seal_sev_snp_chain_invalid: {e}"))?;
    }

    let uki_pins = resolved_uki_pins.ok_or_else(|| {
        "outbound_seal_missing_uki_pins: unable to verify UKI launch measurement against ML-DSA-65 signed pins"
            .to_string()
    })?;
    if !uki_pins.is_pinned_for_kind("mta_outbound_relay", &parsed_rep.measurement_hex) {
        return Err(format!(
            "outbound_seal_uki_measurement_not_pinned: key '{}' SEV-SNP measurement {} is not in pinned mx UKI list",
            entry.key_id, parsed_rep.measurement_hex
        ));
    }

    Ok(Some(pub_b64.to_string()))
}

fn verify_and_merge_hosted_domains(
    seal_resp: &crate::client::OutboundSealKeysResponse,
    trusted_pubkeys: &[String],
    allow_unattested_dev: bool,
    target: &mut HashSet<String>,
) -> Result<(), String> {
    let mut validated: Vec<String> = Vec::new();
    for raw_dom in &seal_resp.hosted_domains {
        let norm = raw_dom.trim().trim_end_matches('.').to_ascii_lowercase();
        if !is_valid_dns_domain(&norm) {
            return Err(format!(
                "outbound_seal_invalid_hosted_domain: refusing malformed hosted domain '{raw_dom}'"
            ));
        }
        if !validated.contains(&norm) {
            validated.push(norm);
        }
    }

    let sig_opt = seal_resp
        .hosted_domains_signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if let Some(sig_b64) = sig_opt {
        if trusted_pubkeys.is_empty() {
            return Err("outbound_seal_hosted_domains_untrusted_pubkey".to_string());
        }
        let mut sorted = validated.clone();
        sorted.sort();
        let mut canonical = String::from("elektrine-hosted-domains-v1\n");
        for d in &sorted {
            canonical.push_str(d);
            canonical.push('\n');
        }
        let sig_ok = if let Some(resp_pk) = seal_resp
            .hosted_domains_pubkey
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            trusted_pubkeys.iter().any(|tp| ct_eq_str_ascii(tp, resp_pk))
                && crate::verify::verify_ed25519_b64(resp_pk, canonical.as_bytes(), sig_b64)
        } else {
            trusted_pubkeys
                .iter()
                .any(|tp| crate::verify::verify_ed25519_b64(tp, canonical.as_bytes(), sig_b64))
        };
        if !sig_ok {
            return Err("outbound_seal_hosted_domains_signature_invalid".to_string());
        }
    } else if !validated.is_empty() && !allow_unattested_dev {
        return Err(
            "outbound_seal_hosted_domains_unsigned: refusing unsigned hosted_domains list"
                .to_string(),
        );
    }

    for dom in validated {
        target.insert(dom);
    }
    Ok(())
}

pub(super) fn seal_mailbox_envelope_single(
    pub_key: &ParsedRecipientPubKey,
    inner_bytes: &[u8],
    kind: &str,
    floor: usize,
) -> Result<serde_json::Value, String> {
    match pub_key {
        ParsedRecipientPubKey::HybridPq {
            epoch,
            x25519_pk,
            mlkem768_ek,
        } => {
            let sealed =
                seal_mailbox_hybrid_v4(*epoch, x25519_pk, mlkem768_ek, inner_bytes, kind, floor)
                    .map_err(|e| format!("Failed to seal hybrid {kind} envelope: {e}"))?;
            Ok(serde_json::json!({
                "version": 4,
                "format": "hybrid_x25519_mlkem768_xchacha20",
                "kind": kind,
                "epoch": sealed.epoch,
                "aad_context": {
                    "kind": kind,
                    "purpose": "elektrine-private-mailbox",
                    "suite": "hybrid_x25519_mlkem768_xchacha20",
                    "version": 4
                },
                "blob": BASE64_STANDARD.encode(&sealed.blob),
            }))
        }
        ParsedRecipientPubKey::RsaSpki(pem) => {
            let pk = parse_rsa_public_key_pem(pem)
                .map_err(|e| format!("Invalid RSA public key: {e}"))?;
            let aad_str = format!(
                "{{\"content_algorithm\":\"AES-256-GCM\",\"key_algorithm\":\"RSA-OAEP-SHA256\",\"kind\":\"{kind}\",\"purpose\":\"elektrine-private-mailbox\",\"version\":2}}"
            );
            let sealed = seal_mailbox_rsa_v2(&pk, inner_bytes, aad_str.as_bytes())
                .map_err(|e| format!("Failed to seal RSA {kind} envelope: {e}"))?;
            Ok(serde_json::json!({
                "version": 2,
                "key_algorithm": "RSA-OAEP-SHA256",
                "content_algorithm": "AES-256-GCM",
                "aad_context": {
                    "content_algorithm": "AES-256-GCM",
                    "key_algorithm": "RSA-OAEP-SHA256",
                    "kind": kind,
                    "purpose": "elektrine-private-mailbox",
                    "version": 2
                },
                "encrypted_key": BASE64_STANDARD.encode(&sealed.encrypted_key),
                "iv": BASE64_STANDARD.encode(sealed.iv),
                "ciphertext": BASE64_STANDARD.encode(&sealed.ciphertext),
                "tag": BASE64_STANDARD.encode(sealed.tag),
            }))
        }
    }
}

pub(super) fn seal_recipient_envelope_pair(
    rcpt_key: &ParsedRecipientPubKey,
    msg_inner_bytes: &[u8],
    preview_inner_bytes: &[u8],
) -> Result<(serde_json::Value, serde_json::Value), String> {
    let msg_env =
        seal_mailbox_envelope_single(rcpt_key, msg_inner_bytes, "message", BODY_BLOB_LEN)?;
    let prev_env =
        seal_mailbox_envelope_single(rcpt_key, preview_inner_bytes, "preview", HEADER_BLOB_LEN)?;
    Ok((msg_env, prev_env))
}

pub(super) fn seal_attachments_for_pubkey(
    pub_key: &ParsedRecipientPubKey,
    attachments: &[Attachment],
) -> Result<Vec<serde_json::Value>, String> {
    let env_version = match pub_key {
        ParsedRecipientPubKey::HybridPq { .. } => 4,
        ParsedRecipientPubKey::RsaSpki(_) => 2,
    };
    let mut out = Vec::with_capacity(attachments.len());
    for (idx, att) in attachments.iter().enumerate() {
        let inner = serde_json::to_vec(&serde_json::json!({
            "elektrine": {
                "purpose": "elektrine-private-mailbox",
                "version": env_version,
                "kind": "attachment"
            },
            "filename": att.filename,
            "content_type": att.content_type,
            "size": att.data.len(),
            "encoding": "base64",
            "data": BASE64_STANDARD.encode(&att.data)
        }))
        .unwrap_or_default();
        let sealed_env =
            seal_mailbox_envelope_single(pub_key, &inner, "attachment", BODY_BLOB_LEN)?;
        let padded_size = if att.data.is_empty() {
            512
        } else {
            padme_padded_length(att.data.len().max(512))
        };
        out.push(serde_json::json!({
            "id": idx.to_string(),
            "filename": "encrypted-attachment.bin",
            "content_type": "application/octet-stream",
            "size": padded_size,
            "private_encrypted": true,
            "private_encrypted_payload": sealed_env
        }));
    }
    Ok(out)
}

#[derive(Default)]
pub(super) struct OutboundParsedDetails {
    pub(super) to: Option<String>,
    pub(super) cc: Option<String>,
    pub(super) message_id: Option<String>,
    pub(super) in_reply_to: Option<String>,
    pub(super) references: Option<String>,
    pub(super) text_body: Option<String>,
    pub(super) html_body: Option<String>,
    pub(super) attachments: Vec<Attachment>,
    pub(super) pgp_encrypted: bool,
}

pub(super) fn extract_normalized_header_emails(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
            continue;
        }
        if !in_quotes && (ch == ',' || ch == ';') {
            if let Some(addr) = extract_clean_email_token(&cur) {
                out.push(addr);
            }
            cur.clear();
            continue;
        }
        cur.push(ch);
    }
    if let Some(addr) = extract_clean_email_token(&cur) {
        out.push(addr);
    }
    out
}

pub(super) fn extract_clean_email_token(entry: &str) -> Option<String> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>'))
        && lt < gt
    {
        trimmed[lt + 1..gt].trim()
    } else {
        trimmed
    };
    let lower = candidate.to_ascii_lowercase();
    if lower.contains('@') && !lower.contains(char::is_whitespace) {
        Some(lower)
    } else {
        None
    }
}

pub(super) fn parse_outbound_raw_rfc822(raw_bytes: &[u8]) -> OutboundParsedDetails {
    let raw_str = String::from_utf8_lossy(raw_bytes);
    let header_part = if let Some(idx) = raw_str.find("\r\n\r\n") {
        &raw_str[..idx]
    } else if let Some(idx) = raw_str.find("\n\n") {
        &raw_str[..idx]
    } else {
        ""
    };

    let mut unfolded: Vec<String> = Vec::new();
    for line in header_part.lines() {
        let clean = line.trim_end_matches('\r');
        if (clean.starts_with(' ') || clean.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(clean.trim());
            }
        } else {
            unfolded.push(clean.to_string());
        }
    }

    let mut details = OutboundParsedDetails::default();
    let mut content_type = String::new();
    let mut transfer_encoding = String::new();
    for h in unfolded {
        if let Some((name, val)) = h.split_once(':') {
            let val = val.trim();
            if val.is_empty() {
                continue;
            }
            match name.trim().to_ascii_lowercase().as_str() {
                "to" => details.to = Some(crate::vault::decode_rfc2047_header(val)),
                "cc" => details.cc = Some(crate::vault::decode_rfc2047_header(val)),
                "message-id" => details.message_id = Some(val.to_string()),
                "in-reply-to" => details.in_reply_to = Some(val.to_string()),
                "references" => details.references = Some(val.to_string()),
                "content-type" => content_type = val.to_ascii_lowercase(),
                "content-transfer-encoding" => transfer_encoding = val.to_ascii_lowercase(),
                _ => {}
            }
        }
    }

    if content_type.starts_with("multipart/")
        || content_type.starts_with("text/html")
        || transfer_encoding == "base64"
        || transfer_encoding == "quoted-printable"
    {
        let (_subj, plain_opt, html_opt, atts) = crate::vault::parse_rfc822_mime_parts(&raw_str);
        details.text_body = plain_opt;
        details.html_body = html_opt;
        details.attachments = atts;
    }

    if details.text_body.is_none() {
        const BEGIN: &str = "-----BEGIN PGP MESSAGE-----";
        const END: &str = "-----END PGP MESSAGE-----";
        if let Some(start) = raw_str.find(BEGIN)
            && let Some(end) = raw_str[start..].find(END).map(|r| start + r + END.len())
        {
            details.text_body = Some(raw_str[start..end].to_string());
        }
    }

    let has_pgp = content_type.starts_with("multipart/encrypted")
        || details
            .text_body
            .as_deref()
            .is_some_and(|t| t.contains("-----BEGIN PGP MESSAGE-----"));
    details.pgp_encrypted = has_pgp;
    details
}

pub(super) fn strip_html_for_snippet(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => {
                in_tag = true;
                out.push(' ');
            }
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn generate_opaque_message_id(sender_domain: &str) -> String {
    let mut rand_bytes = [0u8; 16];
    crate::crypto::b64::fill_csprng(&mut rand_bytes);
    let hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    rand_bytes.zeroize();
    format!("<msg-{hex}@{sender_domain}>")
}

pub fn strip_bcc_headers_from_raw_rfc822(raw: &[u8]) -> Vec<u8> {
    let sep_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4usize))
        .or_else(|| {
            raw.windows(2)
                .position(|w| w == b"\n\n")
                .map(|p| (p, 2usize))
        });

    let (hdr_bytes, sep_bytes, body_bytes) = match sep_pos {
        Some((pos, sep_len)) => (&raw[..pos], &raw[pos..pos + sep_len], &raw[pos + sep_len..]),
        None => (raw, &[][..], &[][..]),
    };

    let mut out = Vec::with_capacity(raw.len());
    let mut skip_folded = false;
    let mut i = 0usize;
    while i < hdr_bytes.len() {
        let line_start = i;
        while i < hdr_bytes.len() && hdr_bytes[i] != b'\n' {
            i += 1;
        }
        if i < hdr_bytes.len() && hdr_bytes[i] == b'\n' {
            i += 1;
        }
        let line = &hdr_bytes[line_start..i];
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if !skip_folded {
                out.extend_from_slice(line);
            }
            continue;
        }
        let is_bcc = line
            .iter()
            .position(|&b| b == b':')
            .and_then(|colon| std::str::from_utf8(&line[..colon]).ok())
            .is_some_and(|name| name.trim().eq_ignore_ascii_case("bcc"));
        if is_bcc {
            skip_folded = true;
        } else {
            skip_folded = false;
            out.extend_from_slice(line);
        }
    }

    // If the final kept header line lacked its own trailing newline because `sep_bytes` began
    // immediately after it, `sep_bytes` starts with `\r\n` or `\n` that closes the last header.
    // However, if the very last header was `Bcc:` (stripped), `out` already ends with `\r\n` (or is
    // empty), so we only need a single blank line separator instead of `\r\n\r\n`.
    if !sep_bytes.is_empty() {
        let line_end = if sep_bytes.len() == 4 {
            b"\r\n".as_slice()
        } else {
            b"\n".as_slice()
        };
        if out.is_empty() || out.ends_with(line_end) {
            out.extend_from_slice(line_end);
        } else {
            out.extend_from_slice(sep_bytes);
        }
        out.extend_from_slice(body_bytes);
    }

    out
}

#[allow(clippy::too_many_arguments)]
pub async fn build_outbound_email_payload(
    api_client: &ElektrineApiClient,
    token: &str,
    email_key: Option<&[u8; 32]>,
    user_id: Option<u64>,
    from: &str,
    recipients: &[String],
    subject: &str,
    body: &str,
    raw_rfc822: Option<&[u8]>,
) -> Result<serde_json::Value, String> {
    build_outbound_email_payload_with_mailbox_key(
        api_client, token, email_key, None, user_id, from, recipients, subject, body, raw_rfc822,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn build_outbound_email_payload_with_mailbox_key(
    api_client: &ElektrineApiClient,
    token: &str,
    email_key: Option<&[u8; 32]>,
    own_mailbox_pubkey: Option<&serde_json::Value>,
    user_id: Option<u64>,
    from: &str,
    recipients: &[String],
    subject: &str,
    body: &str,
    raw_rfc822: Option<&[u8]>,
) -> Result<serde_json::Value, String> {
    build_outbound_email_payload_with_pins(
        api_client,
        token,
        email_key,
        own_mailbox_pubkey,
        user_id,
        from,
        recipients,
        subject,
        body,
        raw_rfc822,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn build_outbound_email_payload_with_pins(
    api_client: &ElektrineApiClient,
    token: &str,
    email_key: Option<&[u8; 32]>,
    own_mailbox_pubkey: Option<&serde_json::Value>,
    user_id: Option<u64>,
    from: &str,
    recipients: &[String],
    subject: &str,
    body: &str,
    raw_rfc822: Option<&[u8]>,
    pinned_recipients: Option<&mut std::collections::HashMap<String, String>>,
) -> Result<serde_json::Value, String> {
    let policy = OutboundSealVerifyPolicy::from_env(api_client);
    build_outbound_email_payload_with_policy(
        api_client,
        token,
        email_key,
        own_mailbox_pubkey,
        user_id,
        from,
        recipients,
        subject,
        body,
        raw_rfc822,
        pinned_recipients,
        &policy,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn build_outbound_email_payload_with_policy(
    api_client: &ElektrineApiClient,
    token: &str,
    email_key: Option<&[u8; 32]>,
    own_mailbox_pubkey: Option<&serde_json::Value>,
    user_id: Option<u64>,
    from: &str,
    recipients: &[String],
    subject: &str,
    body: &str,
    raw_rfc822: Option<&[u8]>,
    pinned_recipients: Option<&mut std::collections::HashMap<String, String>>,
    outbound_seal_policy: &OutboundSealVerifyPolicy,
) -> Result<serde_json::Value, String> {
    let now_date = utc_http_date();

    let parsed_raw = raw_rfc822
        .map(parse_outbound_raw_rfc822)
        .unwrap_or_default();

    let has_header_rcpts = parsed_raw.to.is_some() || parsed_raw.cc.is_some();
    let to_hdr_set: std::collections::HashSet<String> = parsed_raw
        .to
        .as_deref()
        .map(extract_normalized_header_emails)
        .unwrap_or_default()
        .into_iter()
        .collect();
    let cc_hdr_set: std::collections::HashSet<String> = parsed_raw
        .cc
        .as_deref()
        .map(extract_normalized_header_emails)
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut env_to: Vec<String> = Vec::new();
    let mut env_cc: Vec<String> = Vec::new();
    let mut env_bcc: Vec<String> = Vec::new();
    if has_header_rcpts {
        for r in recipients {
            let norm =
                extract_clean_email_token(r).unwrap_or_else(|| r.trim().to_ascii_lowercase());
            if to_hdr_set.contains(&norm) {
                env_to.push(r.clone());
            } else if cc_hdr_set.contains(&norm) {
                env_cc.push(r.clone());
            } else {
                env_bcc.push(r.clone());
            }
        }
    } else {
        env_to = recipients.to_vec();
    }

    let to_joined = parsed_raw
        .to
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| env_to.join(", "));
    let bcc_joined = env_bcc.join(", ");
    let to_cc_set: std::collections::HashSet<String> =
        to_hdr_set.union(&cc_hdr_set).cloned().collect();
    let bcc_norm_set: std::collections::HashSet<String> = env_bcc
        .iter()
        .map(|r| extract_clean_email_token(r).unwrap_or_else(|| r.trim().to_ascii_lowercase()))
        .collect();
    let effective_text = parsed_raw
        .text_body
        .clone()
        .unwrap_or_else(|| body.to_string());
    let effective_html = parsed_raw.html_body.clone();
    let sender_domain = extract_clean_email_token(from)
        .and_then(|addr| addr.split_once('@').map(|(_, d)| d.to_string()))
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "elektrine.com".to_string());
    let effective_message_id = parsed_raw
        .message_id
        .clone()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| format!("<{}@{sender_domain}>", uuid::Uuid::new_v4()));
    let snippet_source = if !effective_text.trim().is_empty() {
        effective_text.clone()
    } else if let Some(ref html) = effective_html {
        strip_html_for_snippet(html)
    } else {
        String::new()
    };
    let snippet: String = snippet_source.chars().take(200).collect();

    let attachments_meta: Vec<serde_json::Value> = parsed_raw
        .attachments
        .iter()
        .enumerate()
        .map(|(idx, att)| {
            serde_json::json!({
                "id": idx.to_string(),
                "filename": att.filename,
                "content_type": att.content_type,
                "size": att.data.len()
            })
        })
        .collect();

    let build_inner_pair = |env_version: u8, bcc_opt: Option<&str>| -> (Vec<u8>, Vec<u8>) {
        let mut msg_map = serde_json::Map::new();
        msg_map.insert(
            "elektrine".to_string(),
            serde_json::json!({
                "purpose": "elektrine-private-mailbox",
                "version": env_version,
                "kind": "message"
            }),
        );
        msg_map.insert("from".to_string(), serde_json::json!(from));
        msg_map.insert("to".to_string(), serde_json::json!(to_joined));
        if let Some(ref cc) = parsed_raw.cc {
            msg_map.insert("cc".to_string(), serde_json::json!(cc));
        }
        if let Some(bcc_val) = bcc_opt
            && !bcc_val.trim().is_empty()
        {
            msg_map.insert("bcc".to_string(), serde_json::json!(bcc_val));
        }
        msg_map.insert("subject".to_string(), serde_json::json!(subject));
        msg_map.insert("text_body".to_string(), serde_json::json!(effective_text));
        msg_map.insert("body".to_string(), serde_json::json!(effective_text));
        if let Some(ref html) = effective_html {
            msg_map.insert("html_body".to_string(), serde_json::json!(html));
        }
        msg_map.insert(
            "message_id".to_string(),
            serde_json::json!(effective_message_id),
        );
        if let Some(ref irt) = parsed_raw.in_reply_to {
            msg_map.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            msg_map.insert("references".to_string(), serde_json::json!(refs));
        }
        msg_map.insert("date".to_string(), serde_json::json!(now_date));
        msg_map.insert(
            "attachments".to_string(),
            serde_json::Value::Array(attachments_meta.clone()),
        );

        let mut prev_map = serde_json::Map::new();
        prev_map.insert(
            "elektrine".to_string(),
            serde_json::json!({
                "purpose": "elektrine-private-mailbox",
                "version": env_version,
                "kind": "preview"
            }),
        );
        prev_map.insert("from".to_string(), serde_json::json!(from));
        prev_map.insert("to".to_string(), serde_json::json!(to_joined));
        prev_map.insert("subject".to_string(), serde_json::json!(subject));
        prev_map.insert("snippet".to_string(), serde_json::json!(snippet));
        prev_map.insert(
            "message_id".to_string(),
            serde_json::json!(effective_message_id),
        );
        if let Some(ref irt) = parsed_raw.in_reply_to {
            prev_map.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            prev_map.insert("references".to_string(), serde_json::json!(refs));
        }

        (
            serde_json::to_vec(&serde_json::Value::Object(msg_map)).unwrap_or_default(),
            serde_json::to_vec(&serde_json::Value::Object(prev_map)).unwrap_or_default(),
        )
    };

    let mut sender_payload_opt: Option<serde_json::Value> = None;
    let mut sender_preview_opt: Option<serde_json::Value> = None;
    let mut sender_attachments_opt: Option<Vec<serde_json::Value>> = None;

    if let Some(own_pk_val) = own_mailbox_pubkey {
        let own_key = parse_recipient_pubkey_entry(own_pk_val)
            .ok_or_else(|| "invalid_own_mailbox_public_key".to_string())?;
        let ver = match own_key {
            ParsedRecipientPubKey::HybridPq { .. } => 4,
            ParsedRecipientPubKey::RsaSpki(_) => 2,
        };
        let sender_bcc_opt = if bcc_joined.is_empty() {
            None
        } else {
            Some(bcc_joined.as_str())
        };
        let (mut msg_inner, mut prev_inner) = build_inner_pair(ver, sender_bcc_opt);
        let seal_res = seal_recipient_envelope_pair(&own_key, &msg_inner, &prev_inner);
        msg_inner.zeroize();
        prev_inner.zeroize();
        let (msg_env, prev_env) = seal_res?;
        sender_payload_opt = Some(msg_env);
        sender_preview_opt = Some(prev_env);
        if !parsed_raw.attachments.is_empty() {
            let sealed_atts = seal_attachments_for_pubkey(&own_key, &parsed_raw.attachments)?;
            sender_attachments_opt = Some(sealed_atts);
        }
    } else if let Some(ek) = email_key {
        let uid_for_aad =
            user_id.ok_or_else(|| "missing_authenticated_user_id_for_sender_aad".to_string())?;
        let sym_attachments: Vec<serde_json::Value> = parsed_raw
            .attachments
            .iter()
            .enumerate()
            .map(|(idx, att)| {
                serde_json::json!({
                    "id": idx.to_string(),
                    "filename": att.filename,
                    "content_type": att.content_type,
                    "size": att.data.len(),
                    "data": BASE64_STANDARD.encode(&att.data),
                })
            })
            .collect();
        let mut sender_obj = serde_json::Map::new();
        sender_obj.insert("from".to_string(), serde_json::json!(from));
        sender_obj.insert("to".to_string(), serde_json::json!(to_joined));
        if let Some(ref cc) = parsed_raw.cc {
            sender_obj.insert("cc".to_string(), serde_json::json!(cc));
        }
        if !bcc_joined.is_empty() {
            sender_obj.insert("bcc".to_string(), serde_json::json!(bcc_joined));
        }
        sender_obj.insert("subject".to_string(), serde_json::json!(subject));
        sender_obj.insert("body".to_string(), serde_json::json!(effective_text));
        sender_obj.insert("text_body".to_string(), serde_json::json!(effective_text));
        if let Some(ref html) = effective_html {
            sender_obj.insert("html_body".to_string(), serde_json::json!(html));
        }
        sender_obj.insert("date".to_string(), serde_json::json!(now_date));
        sender_obj.insert(
            "message_id".to_string(),
            serde_json::json!(effective_message_id),
        );
        if let Some(ref irt) = parsed_raw.in_reply_to {
            sender_obj.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            sender_obj.insert("references".to_string(), serde_json::json!(refs));
        }
        sender_obj.insert(
            "attachments".to_string(),
            serde_json::Value::Array(sym_attachments),
        );
        let mut sender_plain = serde_json::to_vec(&serde_json::Value::Object(sender_obj))
            .map_err(|e| format!("sender_envelope_serialize_failed: {e}"))?;
        let sender_aad = serde_json::json!({
            "purpose": "email-headers",
            "uid": uid_for_aad,
            "v": 3
        });
        let env_res = envelope_v3_encrypt(ek, &sender_plain, &sender_aad, Some(512));
        sender_plain.zeroize();
        let env = env_res.map_err(|e| format!("sender_envelope_encrypt_failed: {e}"))?;
        let val =
            serde_json::to_value(env).map_err(|e| format!("sender_envelope_value_error: {e}"))?;
        sender_payload_opt = Some(val);

        let mut preview_plain = serde_json::to_vec(&serde_json::json!({
            "from": from,
            "to": to_joined,
            "subject": subject,
            "snippet": snippet,
            "message_id": effective_message_id,
        }))
        .map_err(|e| format!("sender_preview_serialize_failed: {e}"))?;
        let preview_aad = serde_json::json!({
            "purpose": "email-preview",
            "uid": uid_for_aad,
            "v": 3
        });
        let prev_res = envelope_v3_encrypt(ek, &preview_plain, &preview_aad, Some(256));
        preview_plain.zeroize();
        let prev_env = prev_res.map_err(|e| format!("sender_preview_encrypt_failed: {e}"))?;
        let prev_val = serde_json::to_value(prev_env)
            .map_err(|e| format!("sender_preview_value_error: {e}"))?;
        sender_preview_opt = Some(prev_val);
    }

    let mut recipient_envelopes = serde_json::Map::new();
    let mut recipient_previews = serde_json::Map::new();
    let mut recipient_attachments = serde_json::Map::new();
    let allow_hosted_plaintext = std::env::var("ELEKTRINED_ALLOW_HOSTED_PLAINTEXT_FALLBACK")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false);
    if (email_key.is_some() || own_mailbox_pubkey.is_some()) && !recipients.is_empty() {
        let keys_resp = api_client
            .lookup_recipient_public_keys(token, recipients)
            .await?;
        let keys_map_opt = crate::client::extract_recipient_keys_map(&keys_resp);

        let pin_scope = api_client.base_url().trim_end_matches('/');
        let mut new_pins: Vec<(String, String)> = Vec::new();
        if let Some(keys_map) = keys_map_opt {
            for rcpt in recipients {
                let norm = extract_clean_email_token(rcpt)
                    .unwrap_or_else(|| rcpt.trim().to_ascii_lowercase());
                let entry_opt = keys_map
                    .get(rcpt.as_str())
                    .or_else(|| keys_map.get(&norm))
                    .or_else(|| {
                        keys_map
                            .iter()
                            .find(|(k, _)| k.trim().eq_ignore_ascii_case(&norm))
                            .map(|(_, v)| v)
                    });
                if let Some(entry) =
                    entry_opt.filter(|v| !v.is_null() && v.as_bool() != Some(false))
                {
                    let parsed_key = parse_recipient_pubkey_entry(entry)
                        .ok_or_else(|| format!("invalid_recipient_public_key_for_{norm}"))?;
                    if let Some(pins) = pinned_recipients.as_deref() {
                        let pin_key = format!("{pin_scope}|{norm}");
                        let fp = crate::client::recipient_key_fingerprint_string(&parsed_key)
                            .ok_or_else(|| {
                                format!("invalid_recipient_public_key_fingerprint_for_{norm}")
                            })?;
                        if let Some(prev_fp) = pins.get(&pin_key) {
                            if prev_fp != &fp {
                                return Err(format!(
                                    "e2ee_recipient_key_changed: encryption key for {norm} changed from pinned {prev_fp} to {fp}; refusing to seal"
                                ));
                            }
                        } else {
                            new_pins.push((pin_key, fp));
                        }
                    }
                    let ver = match parsed_key {
                        ParsedRecipientPubKey::HybridPq { .. } => 4,
                        ParsedRecipientPubKey::RsaSpki(_) => 2,
                    };
                    let rcpt_bcc_opt = if bcc_norm_set.contains(&norm) && !to_cc_set.contains(&norm)
                    {
                        Some(norm.as_str())
                    } else {
                        None
                    };
                    let (mut msg_inner, mut prev_inner) = build_inner_pair(ver, rcpt_bcc_opt);
                    let seal_res =
                        seal_recipient_envelope_pair(&parsed_key, &msg_inner, &prev_inner);
                    msg_inner.zeroize();
                    prev_inner.zeroize();
                    let (msg_env, prev_env) = seal_res?;
                    if !parsed_raw.attachments.is_empty() {
                        let sealed_atts =
                            seal_attachments_for_pubkey(&parsed_key, &parsed_raw.attachments)?;
                        recipient_attachments
                            .insert(norm.clone(), serde_json::Value::Array(sealed_atts));
                    }
                    recipient_envelopes.insert(norm.clone(), msg_env);
                    recipient_previews.insert(norm, prev_env);
                }
            }
        }

        if let Some(pins) = pinned_recipients.as_deref() {
            for rcpt in recipients {
                let norm = extract_clean_email_token(rcpt)
                    .unwrap_or_else(|| rcpt.trim().to_ascii_lowercase());
                let pin_key = format!("{pin_scope}|{norm}");
                if pins.contains_key(&pin_key) && !recipient_envelopes.contains_key(&norm) {
                    return Err(format!(
                        "e2ee_recipient_downgrade_blocked: encryption key missing for previously pinned E2EE recipient {norm}; refusing plaintext downgrade"
                    ));
                }
            }
        }

        if !allow_hosted_plaintext {
            let explicit_sender_domain = extract_clean_email_token(from)
                .and_then(|addr| addr.split_once('@').map(|(_, d)| d.to_ascii_lowercase()))
                .filter(|d| !d.is_empty());
            let server_hosted_domain = reqwest::Url::parse(api_client.base_url())
                .ok()
                .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
                .filter(|h| {
                    !h.eq_ignore_ascii_case("localhost")
                        && !h.ends_with(".onion")
                        && !h.ends_with(".i2p")
                        && h.trim_matches(|c| c == '[' || c == ']')
                            .parse::<std::net::IpAddr>()
                            .is_err()
                });

            for rcpt in recipients {
                let norm = extract_clean_email_token(rcpt)
                    .unwrap_or_else(|| rcpt.trim().to_ascii_lowercase());
                if recipient_envelopes.contains_key(&norm) {
                    continue;
                }
                let Some((_, rcpt_dom_raw)) = norm.split_once('@') else {
                    continue;
                };
                let rcpt_dom = rcpt_dom_raw.to_ascii_lowercase();
                let matches_sender_domain = explicit_sender_domain
                    .as_deref()
                    .is_some_and(|sd| rcpt_dom == sd);
                let matches_server_domain = server_hosted_domain
                    .as_deref()
                    .is_some_and(|sh| rcpt_dom == sh || sh.ends_with(&format!(".{rcpt_dom}")));
                if matches_sender_domain || matches_server_domain {
                    return Err(format!(
                        "e2ee_hosted_recipient_key_missing: encryption key omitted for same-domain hosted recipient {norm}; refusing silent plaintext downgrade"
                    ));
                }
            }
        }

        if let Some(pins) = pinned_recipients {
            for (pin_key, fp) in new_pins {
                pins.entry(pin_key).or_insert(fp);
            }
        }
    }

    let all_recipients_sealed = !recipients.is_empty()
        && recipients.iter().all(|r| {
            let norm =
                extract_clean_email_token(r).unwrap_or_else(|| r.trim().to_ascii_lowercase());
            recipient_envelopes.contains_key(&norm)
        });

    let mut map = serde_json::Map::new();
    map.insert(
        "from".to_string(),
        serde_json::Value::String(from.to_string()),
    );
    map.insert(
        "to".to_string(),
        serde_json::Value::Array(
            env_to
                .iter()
                .map(|r| serde_json::Value::String(r.clone()))
                .collect(),
        ),
    );
    if !env_cc.is_empty() {
        map.insert(
            "cc".to_string(),
            serde_json::Value::Array(
                env_cc
                    .iter()
                    .map(|r| serde_json::Value::String(r.clone()))
                    .collect(),
            ),
        );
    } else if let Some(ref cc) = parsed_raw.cc {
        map.insert("cc".to_string(), serde_json::Value::String(cc.clone()));
    }
    if !env_bcc.is_empty() {
        map.insert(
            "bcc".to_string(),
            serde_json::Value::Array(
                env_bcc
                    .iter()
                    .map(|r| serde_json::Value::String(r.clone()))
                    .collect(),
            ),
        );
    }

    if all_recipients_sealed {
        map.insert(
            "message_id".to_string(),
            serde_json::Value::String(generate_opaque_message_id(&sender_domain)),
        );
        map.insert(
            "subject".to_string(),
            serde_json::Value::String("Encrypted message".to_string()),
        );
        map.insert("body".to_string(), serde_json::Value::String(String::new()));
    } else {
        // Attempt direct client-side OutboundSeal v2 to mta-outbound's SEV-SNP-attested
        // X-Wing keys whenever there are unsealed external recipients (including mixed
        // internal E2EE + external sends) so elektrine_app never observes plaintext
        // subject, body, attachments, or external recipients.
        // Local vs external classification uses client-known hosted domains plus
        // verified/signed `hosted_domains` from the server, NEVER an unauthenticated
        // `has_local_recipient: true` boolean.
        let mut known_hosted_domains = build_client_local_domains(from, api_client.base_url());
        let collect_unsealed_external = |hosted: &HashSet<String>| -> HashSet<String> {
            recipients
                .iter()
                .filter_map(|r| {
                    let norm = extract_clean_email_token(r)
                        .unwrap_or_else(|| r.trim().to_ascii_lowercase());
                    if recipient_envelopes.contains_key(&norm) || recipient_domain_in_set(r, hosted) {
                        None
                    } else {
                        Some(norm)
                    }
                })
                .collect()
        };
        let mut unsealed_external_set = collect_unsealed_external(&known_hosted_domains);

        let sealed_direct = if !unsealed_external_set.is_empty() {
            let seal_resp = api_client
                .fetch_outbound_seal_keys(token, Some(&sender_domain))
                .await
                .map_err(|e| {
                    format!(
                        "outbound_seal_keys_unavailable: {e}; refusing plaintext external outbound send"
                    )
                })?;

            let needs_uki_pins = seal_resp
                .keys
                .iter()
                .any(|k| k.attestation.is_some());
            let fetched_uki_pins = if needs_uki_pins && outbound_seal_policy.uki_pins.is_none() {
                Some(
                    api_client
                        .fetch_verified_uki_pins()
                        .await
                        .map_err(|e| format!("outbound_seal_uki_pins_unavailable: {e}"))?,
                )
            } else {
                None
            };
            let effective_uki_pins = outbound_seal_policy
                .uki_pins
                .as_ref()
                .or(fetched_uki_pins.as_ref());

            let mut verified_keys: Vec<(String, [u8; elektrine_core::XWING_PUBLIC_KEY_LEN])> =
                Vec::with_capacity(seal_resp.keys.len());
            let mut trusted_domain_pubkeys =
                outbound_seal_policy.trusted_hosted_domains_pubkeys_b64.clone();
            for entry in &seal_resp.keys {
                if let Some(attested_mta_pk) = verify_outbound_seal_key_entry(
                    api_client,
                    entry,
                    outbound_seal_policy,
                    effective_uki_pins,
                )
                .await?
                {
                    trusted_domain_pubkeys.push(attested_mta_pk);
                }
                verified_keys.push((entry.key_id.clone(), entry.xwing_public_key));
            }

            verify_and_merge_hosted_domains(
                &seal_resp,
                &trusted_domain_pubkeys,
                outbound_seal_policy.allow_unattested_dev,
                &mut known_hosted_domains,
            )?;

            unsealed_external_set = collect_unsealed_external(&known_hosted_domains);
            let has_unsealed_local = recipients.iter().any(|r| {
                let norm = extract_clean_email_token(r)
                    .unwrap_or_else(|| r.trim().to_ascii_lowercase());
                !recipient_envelopes.contains_key(&norm)
                    && recipient_domain_in_set(r, &known_hosted_domains)
            });

            if has_unsealed_local
                && (email_key.is_some() || own_mailbox_pubkey.is_some())
                && !allow_hosted_plaintext
            {
                for rcpt in recipients {
                    let norm = extract_clean_email_token(rcpt)
                        .unwrap_or_else(|| rcpt.trim().to_ascii_lowercase());
                    if !recipient_envelopes.contains_key(&norm)
                        && recipient_domain_in_set(rcpt, &known_hosted_domains)
                    {
                        return Err(format!(
                            "e2ee_hosted_recipient_key_missing: encryption key omitted for hosted recipient {norm}; refusing silent plaintext downgrade"
                        ));
                    }
                }
            }

            if unsealed_external_set.is_empty() {
                None
            } else {
                if verified_keys.is_empty() {
                    return Err(
                        "outbound_seal_keys_empty: no attested mta-outbound X-Wing seal keys available; refusing plaintext external outbound send"
                            .to_string(),
                    );
                }
                let filter_external = |list: &[String]| -> Vec<String> {
                    list.iter()
                        .filter(|r| {
                            let norm = extract_clean_email_token(r)
                                .unwrap_or_else(|| r.trim().to_ascii_lowercase());
                            unsealed_external_set.contains(&norm)
                        })
                        .cloned()
                        .collect()
                };
                let ext_to = filter_external(&env_to);
                let ext_cc = filter_external(&env_cc);
                let ext_bcc = filter_external(&env_bcc);

                let mut mta_map = serde_json::Map::new();
                mta_map.insert("from".to_string(), serde_json::Value::String(from.to_string()));
                mta_map.insert(
                    "to".to_string(),
                    serde_json::Value::Array(
                        ext_to
                            .iter()
                            .map(|r| serde_json::Value::String(r.clone()))
                            .collect(),
                    ),
                );
                if !ext_cc.is_empty() {
                    mta_map.insert(
                        "cc".to_string(),
                        serde_json::Value::Array(
                            ext_cc
                                .iter()
                                .map(|r| serde_json::Value::String(r.clone()))
                                .collect(),
                        ),
                    );
                }
                if !ext_bcc.is_empty() {
                    mta_map.insert(
                        "bcc".to_string(),
                        serde_json::Value::Array(
                            ext_bcc
                                .iter()
                                .map(|r| serde_json::Value::String(r.clone()))
                                .collect(),
                        ),
                    );
                }
                if !recipient_envelopes.is_empty() {
                    if !env_to.is_empty() {
                        mta_map.insert(
                            "header_to".to_string(),
                            serde_json::Value::Array(
                                env_to
                                    .iter()
                                    .map(|r| serde_json::Value::String(r.clone()))
                                    .collect(),
                            ),
                        );
                    }
                    if !env_cc.is_empty() {
                        mta_map.insert(
                            "header_cc".to_string(),
                            serde_json::Value::Array(
                                env_cc
                                    .iter()
                                    .map(|r| serde_json::Value::String(r.clone()))
                                    .collect(),
                            ),
                        );
                    }
                }
                mta_map.insert(
                    "message_id".to_string(),
                    serde_json::Value::String(effective_message_id.clone()),
                );
                if let Some(ref irt) = parsed_raw.in_reply_to {
                    mta_map.insert(
                        "in_reply_to".to_string(),
                        serde_json::Value::String(irt.clone()),
                    );
                }
                if let Some(ref refs) = parsed_raw.references {
                    mta_map.insert(
                        "references".to_string(),
                        serde_json::Value::String(refs.clone()),
                    );
                }
                mta_map.insert(
                    "subject".to_string(),
                    serde_json::Value::String(subject.to_string()),
                );
                mta_map.insert(
                    "text_body".to_string(),
                    serde_json::Value::String(effective_text.clone()),
                );
                if let Some(ref html) = effective_html {
                    mta_map.insert(
                        "html_body".to_string(),
                        serde_json::Value::String(html.clone()),
                    );
                }
                if let Some(raw) = raw_rfc822 {
                    let scrubbed = strip_bcc_headers_from_raw_rfc822(raw);
                    mta_map.insert(
                        "raw_base64".to_string(),
                        serde_json::Value::String(BASE64_STANDARD.encode(&scrubbed)),
                    );
                }
                let targets: Vec<(&str, [u8; elektrine_core::XWING_PUBLIC_KEY_LEN])> =
                    verified_keys
                        .iter()
                        .map(|(kid, pk)| (kid.as_str(), *pk))
                        .collect();
                let mut mta_json = serde_json::to_vec(&serde_json::Value::Object(mta_map))
                    .map_err(|e| format!("outbound_seal_serialize_failed: {e}"))?;
                let env_res =
                    elektrine_core::seal_outbound_xwing_payload_for_recipients(&targets, &mta_json);
                mta_json.zeroize();
                let env = env_res.map_err(|e| format!("outbound_seal_encrypt_failed: {e}"))?;
                let rcpts: Vec<serde_json::Value> = env
                    .recipients
                    .into_iter()
                    .map(|r| {
                        serde_json::json!({
                            "key_id": r.key_id,
                            "ct_xwing": BASE64_STANDARD.encode(r.ct_xwing),
                            "nonce": BASE64_STANDARD.encode(r.nonce),
                            "ciphertext": BASE64_STANDARD.encode(r.ciphertext),
                            "tag": BASE64_STANDARD.encode(r.tag),
                        })
                    })
                    .collect();
                Some(serde_json::json!({
                    "version": 2,
                    "algorithm": "X-Wing-XChaCha20-Poly1305",
                    "recipients": rcpts,
                    "payload_nonce": BASE64_STANDARD.encode(env.payload_nonce),
                    "ciphertext": BASE64_STANDARD.encode(env.ciphertext),
                    "tag": BASE64_STANDARD.encode(env.tag),
                }))
            }
        } else {
            None
        };

        if let Some(sealed_outbound) = sealed_direct {
            if recipient_envelopes.is_empty() {
                map.remove("to");
                map.remove("cc");
                map.remove("bcc");
            } else {
                let filter_sealed = |list: &[String]| -> Vec<serde_json::Value> {
                    list.iter()
                        .filter(|r| {
                            let norm = extract_clean_email_token(r)
                                .unwrap_or_else(|| r.trim().to_ascii_lowercase());
                            recipient_envelopes.contains_key(&norm)
                        })
                        .map(|r| serde_json::Value::String(r.clone()))
                        .collect()
                };
                let sealed_to = filter_sealed(&env_to);
                if sealed_to.is_empty() {
                    map.remove("to");
                } else {
                    map.insert("to".to_string(), serde_json::Value::Array(sealed_to));
                }
                let sealed_cc = filter_sealed(&env_cc);
                if sealed_cc.is_empty() {
                    map.remove("cc");
                } else {
                    map.insert("cc".to_string(), serde_json::Value::Array(sealed_cc));
                }
                let sealed_bcc = filter_sealed(&env_bcc);
                if sealed_bcc.is_empty() {
                    map.remove("bcc");
                } else {
                    map.insert("bcc".to_string(), serde_json::Value::Array(sealed_bcc));
                }
            }
            map.remove("html_body");
            map.remove("raw_rfc822");
            map.remove("in_reply_to");
            map.remove("references");
            map.insert("client_sealed_outbound".to_string(), sealed_outbound);
            map.insert(
                "message_id".to_string(),
                serde_json::Value::String(generate_opaque_message_id(&sender_domain)),
            );
            map.insert(
                "subject".to_string(),
                serde_json::Value::String("Encrypted message".to_string()),
            );
            map.insert("body".to_string(), serde_json::Value::String(String::new()));
        } else {
            if !unsealed_external_set.is_empty() {
                return Err(
                    "outbound_seal_required: refusing plaintext external outbound send"
                        .to_string(),
                );
            }
            map.insert(
                "message_id".to_string(),
                serde_json::Value::String(effective_message_id),
            );
            if let Some(ref irt) = parsed_raw.in_reply_to {
                map.insert(
                    "in_reply_to".to_string(),
                    serde_json::Value::String(irt.clone()),
                );
            }
            if let Some(ref refs) = parsed_raw.references {
                map.insert(
                    "references".to_string(),
                    serde_json::Value::String(refs.clone()),
                );
            }
            map.insert(
                "subject".to_string(),
                serde_json::Value::String(subject.to_string()),
            );
            map.insert(
                "body".to_string(),
                serde_json::Value::String(effective_text),
            );
            if let Some(html) = effective_html {
                map.insert("html_body".to_string(), serde_json::Value::String(html));
            }
            if parsed_raw.pgp_encrypted {
                map.insert("pgp_encrypted".to_string(), serde_json::Value::Bool(true));
            }
            if let Some(raw) = raw_rfc822 {
                let scrubbed = strip_bcc_headers_from_raw_rfc822(raw);
                map.insert(
                    "raw_rfc822".to_string(),
                    serde_json::Value::String(BASE64_STANDARD.encode(&scrubbed)),
                );
            }
        }
    }

    if let Some(sender_payload) = sender_payload_opt {
        map.insert("client_encrypted_payload".to_string(), sender_payload);
    }
    if let Some(sender_preview) = sender_preview_opt {
        map.insert("client_encrypted_preview".to_string(), sender_preview);
    }
    if let Some(sender_atts) = sender_attachments_opt {
        map.insert(
            "client_encrypted_attachments".to_string(),
            serde_json::Value::Array(sender_atts),
        );
    }
    if !recipient_envelopes.is_empty() {
        map.insert(
            "recipient_envelopes".to_string(),
            serde_json::Value::Object(recipient_envelopes),
        );
    }
    if !recipient_previews.is_empty() {
        map.insert(
            "recipient_previews".to_string(),
            serde_json::Value::Object(recipient_previews),
        );
    }
    if !recipient_attachments.is_empty() {
        map.insert(
            "recipient_attachments".to_string(),
            serde_json::Value::Object(recipient_attachments),
        );
    }

    Ok(serde_json::Value::Object(map))
}
pub(super) struct OutboundMailFlushCtx<'a> {
    pub(super) api_client: &'a ElektrineApiClient,
    pub(super) vault: &'a SharedVault,
    pub(super) state: &'a SharedDaemonState,
    pub(super) token: &'a str,
    pub(super) email_key: Option<&'a [u8; 32]>,
    pub(super) own_mailbox_pubkey: Option<&'a serde_json::Value>,
    pub(super) user_id: Option<u64>,
}

pub(super) async fn flush_outbound_mail_op(
    ctx: &OutboundMailFlushCtx<'_>,
    id_remap: &mut std::collections::HashMap<String, String>,
    op: &OutboundMailOp,
) -> Result<(), String> {
    let OutboundMailFlushCtx {
        api_client,
        vault,
        state,
        token,
        email_key,
        own_mailbox_pubkey,
        user_id,
    } = *ctx;
    match op {
        OutboundMailOp::SaveDraft {
            local_id,
            existing_remote_id,
            from,
            to,
            cc,
            bcc,
            subject,
            body,
            html_body,
            raw_rfc822,
        } => {
            let eff_existing = existing_remote_id
                .as_ref()
                .or_else(|| id_remap.get(local_id))
                .cloned();
            let draft_payload = build_draft_email_payload(
                email_key,
                own_mailbox_pubkey,
                user_id,
                eff_existing.as_deref(),
                from,
                to,
                cc.as_deref(),
                bcc.as_deref(),
                subject,
                body,
                html_body.as_deref(),
                raw_rfc822.as_deref(),
            )?;
            let resp = api_client.save_remote_draft(token, &draft_payload).await?;
            if let Some(remote_id) = resp
                .pointer("/email/id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let remote_id_owned = remote_id.to_string();
                if &remote_id_owned != local_id {
                    id_remap.insert(local_id.clone(), remote_id_owned.clone());
                    let mut v = vault.write().await;
                    if let Some((folder_name, prev_msg)) = v.find_mail_anywhere(local_id) {
                        let (plain_body, html_opt, atts) =
                            v.unseal_mail_content(&prev_msg).unwrap_or_else(|_| {
                                (
                                    prev_msg.body_plaintext.clone(),
                                    prev_msg.body_html.clone(),
                                    prev_msg.attachments.clone(),
                                )
                            });
                        let extra = ExtraMailHeaders {
                            cc: prev_msg.cc.clone(),
                            bcc: prev_msg.bcc.clone(),
                            message_id: prev_msg.message_id.clone(),
                            in_reply_to: prev_msg.in_reply_to.clone(),
                            references: prev_msg.references.clone(),
                            raw_rfc822: None,
                        };
                        v.update_or_rekey_mail_with_headers(
                            &folder_name,
                            local_id,
                            &remote_id_owned,
                            prev_msg.from.clone(),
                            prev_msg.to.clone(),
                            prev_msg.subject.clone(),
                            prev_msg.date.clone(),
                            plain_body,
                            html_opt,
                            atts,
                            extra,
                        )?;
                    }
                }
                state.write().await.synced_email_ids.insert(remote_id_owned);
            }
            Ok(())
        }
        OutboundMailOp::ImportMessage {
            local_id,
            target_folder,
            from,
            to,
            cc,
            bcc,
            subject,
            body,
            html_body,
            read,
            flagged,
            answered,
            raw_rfc822,
        } => {
            let mut import_payload = build_draft_email_payload(
                email_key,
                own_mailbox_pubkey,
                user_id,
                None,
                from,
                to,
                cc.as_deref(),
                bcc.as_deref(),
                subject,
                body,
                html_body.as_deref(),
                raw_rfc822.as_deref(),
            )?;
            let remote_folder = match target_folder.trim().to_ascii_lowercase().as_str() {
                "inbox" => "inbox".to_string(),
                "sent" => "sent".to_string(),
                "trash" => "trash".to_string(),
                "archive" | "archived" => "archive".to_string(),
                "spam" | "junk" => "spam".to_string(),
                "feed" => "feed".to_string(),
                "ledger" => "ledger".to_string(),
                "stack" => "stack".to_string(),
                other_low => {
                    let cached_fid = state
                        .read()
                        .await
                        .remote_custom_folder_ids
                        .get(other_low)
                        .copied();
                    let fid = if let Some(id) = cached_fid {
                        id
                    } else {
                        let created = api_client
                            .create_remote_email_folder(token, target_folder.trim())
                            .await?;
                        state
                            .write()
                            .await
                            .remote_custom_folder_ids
                            .insert(other_low.to_string(), created.id);
                        created.id
                    };
                    format!("folder:{fid}")
                }
            };
            let is_zk_import = email_key.is_some() || own_mailbox_pubkey.is_some();
            if let Some(obj) = import_payload.as_object_mut() {
                if is_zk_import && !obj.contains_key("client_encrypted_payload") {
                    return Err("zk_import_encryption_invariant_violated".to_string());
                }
                obj.insert(
                    "folder".to_string(),
                    serde_json::Value::String(remote_folder),
                );
                obj.insert("read".to_string(), serde_json::Value::Bool(*read));
                obj.insert("flagged".to_string(), serde_json::Value::Bool(*flagged));
                obj.insert("answered".to_string(), serde_json::Value::Bool(*answered));
                if is_zk_import {
                    let sender_domain = extract_clean_email_token(from)
                        .and_then(|addr| addr.split_once('@').map(|(_, d)| d.to_string()))
                        .filter(|d| !d.is_empty())
                        .unwrap_or_else(|| "elektrine.com".to_string());
                    obj.insert(
                        "message_id".to_string(),
                        serde_json::Value::String(generate_opaque_message_id(&sender_domain)),
                    );
                    obj.remove("in_reply_to");
                    obj.remove("references");
                } else {
                    if !obj.contains_key("client_encrypted_payload") {
                        obj.insert("from".to_string(), serde_json::Value::String(from.clone()));
                    }
                    if let Some(raw_bytes) = raw_rfc822 {
                        let parsed = parse_outbound_raw_rfc822(raw_bytes);
                        if let Some(mid) = parsed.message_id.filter(|s| !s.trim().is_empty()) {
                            obj.insert("message_id".to_string(), serde_json::Value::String(mid));
                        }
                        if let Some(irt) = parsed.in_reply_to.filter(|s| !s.trim().is_empty()) {
                            obj.insert("in_reply_to".to_string(), serde_json::Value::String(irt));
                        }
                        if let Some(refs) = parsed.references.filter(|s| !s.trim().is_empty()) {
                            obj.insert("references".to_string(), serde_json::Value::String(refs));
                        }
                    }
                }
            }
            let resp = api_client
                .import_remote_email(token, &import_payload)
                .await?;
            if let Some(remote_id) = resp
                .pointer("/email/id")
                .or_else(|| resp.get("id"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let remote_id_owned = remote_id.to_string();
                if &remote_id_owned != local_id {
                    id_remap.insert(local_id.clone(), remote_id_owned.clone());
                    let mut v = vault.write().await;
                    if let Some((folder_name, prev_msg)) = v.find_mail_anywhere(local_id) {
                        let (plain_body, html_opt, atts) =
                            v.unseal_mail_content(&prev_msg).unwrap_or_else(|_| {
                                (
                                    prev_msg.body_plaintext.clone(),
                                    prev_msg.body_html.clone(),
                                    prev_msg.attachments.clone(),
                                )
                            });
                        let extra = ExtraMailHeaders {
                            cc: prev_msg.cc.clone(),
                            bcc: prev_msg.bcc.clone(),
                            message_id: prev_msg.message_id.clone(),
                            in_reply_to: prev_msg.in_reply_to.clone(),
                            references: prev_msg.references.clone(),
                            raw_rfc822: None,
                        };
                        v.update_or_rekey_mail_with_headers(
                            &folder_name,
                            local_id,
                            &remote_id_owned,
                            prev_msg.from.clone(),
                            prev_msg.to.clone(),
                            prev_msg.subject.clone(),
                            prev_msg.date.clone(),
                            plain_body,
                            html_opt,
                            atts,
                            extra,
                        )?;
                    }
                }
                state.write().await.synced_email_ids.insert(remote_id_owned);
            }
            Ok(())
        }
        OutboundMailOp::TrashMessage { message_id } => {
            let eff_id = id_remap
                .get(message_id)
                .map(String::as_str)
                .unwrap_or(message_id.as_str());
            let is_known_remote = state.read().await.synced_email_ids.contains(eff_id);
            if !is_known_remote {
                return Ok(());
            }
            match api_client
                .update_remote_email(token, eff_id, &serde_json::json!({ "folder": "trash" }))
                .await
            {
                Ok(_) => Ok(()),
                Err(err) if err.starts_with("mail_update_http_404") => Ok(()),
                Err(err) => Err(err),
            }
        }
        OutboundMailOp::MoveMessage {
            message_id,
            target_folder,
        } => {
            let eff_id = id_remap
                .get(message_id)
                .map(String::as_str)
                .unwrap_or(message_id.as_str());
            let is_known_remote = state.read().await.synced_email_ids.contains(eff_id);
            if !is_known_remote {
                return Ok(());
            }
            let remote_target = match target_folder.trim().to_ascii_lowercase().as_str() {
                "inbox" => "inbox".to_string(),
                "trash" => "trash".to_string(),
                "archive" | "archived" => "archive".to_string(),
                "spam" | "junk" => "spam".to_string(),
                "feed" => "feed".to_string(),
                "ledger" => "ledger".to_string(),
                "stack" => "stack".to_string(),
                other_low => {
                    let known_fid = state
                        .read()
                        .await
                        .remote_custom_folder_ids
                        .get(other_low)
                        .copied();
                    match known_fid {
                        Some(fid) => format!("folder:{fid}"),
                        None => target_folder.trim().to_string(),
                    }
                }
            };
            match api_client
                .update_remote_email(
                    token,
                    eff_id,
                    &serde_json::json!({ "folder": remote_target }),
                )
                .await
            {
                Ok(_) => Ok(()),
                Err(err) if err.starts_with("mail_update_http_404") => Ok(()),
                Err(err) => Err(err),
            }
        }
        OutboundMailOp::UpdateFlags {
            message_id,
            read,
            flagged,
            answered,
        } => {
            let eff_id = id_remap
                .get(message_id)
                .map(String::as_str)
                .unwrap_or(message_id.as_str());
            let is_known_remote = state.read().await.synced_email_ids.contains(eff_id);
            if !is_known_remote {
                return Ok(());
            }
            let mut patch = serde_json::Map::new();
            if let Some(r) = read {
                patch.insert("read".to_string(), serde_json::Value::Bool(*r));
            }
            if let Some(f) = flagged {
                patch.insert("flagged".to_string(), serde_json::Value::Bool(*f));
            }
            if let Some(a) = answered {
                patch.insert("answered".to_string(), serde_json::Value::Bool(*a));
            }
            if patch.is_empty() {
                return Ok(());
            }
            match api_client
                .update_remote_email(token, eff_id, &serde_json::Value::Object(patch))
                .await
            {
                Ok(_) => Ok(()),
                Err(err) if err.starts_with("mail_update_http_404") => Ok(()),
                Err(err) => Err(err),
            }
        }
        OutboundMailOp::DeletePermanent { message_id } => {
            let eff_id = id_remap
                .get(message_id)
                .map(String::as_str)
                .unwrap_or(message_id.as_str())
                .to_string();
            let is_known_remote = state.read().await.synced_email_ids.contains(&eff_id);
            if !is_known_remote {
                return Ok(());
            }
            api_client.delete_remote_email(token, &eff_id).await?;
            let mut st = state.write().await;
            st.synced_email_ids.remove(&eff_id);
            st.clear_preview_retry(&eff_id);
            Ok(())
        }
        OutboundMailOp::CreateFolder { name } => {
            let created = api_client.create_remote_email_folder(token, name).await?;
            state
                .write()
                .await
                .remote_custom_folder_ids
                .insert(created.name.trim().to_ascii_lowercase(), created.id);
            Ok(())
        }
        OutboundMailOp::RenameFolder { old_name, new_name } => {
            let old_low = old_name.trim().to_ascii_lowercase();
            let mut folder_id_opt = state
                .read()
                .await
                .remote_custom_folder_ids
                .get(&old_low)
                .copied();
            if folder_id_opt.is_none()
                && let Ok(meta) = api_client.list_remote_email_folders(token).await
            {
                for cf in meta.folders {
                    if cf.name.trim().eq_ignore_ascii_case(old_name.trim()) {
                        folder_id_opt = Some(cf.id);
                    }
                }
            }
            if let Some(fid) = folder_id_opt {
                let updated = api_client
                    .rename_remote_email_folder(token, fid, new_name)
                    .await?;
                let mut st = state.write().await;
                st.remote_custom_folder_ids.remove(&old_low);
                st.remote_custom_folder_ids
                    .insert(updated.name.trim().to_ascii_lowercase(), updated.id);
            }
            Ok(())
        }
        OutboundMailOp::DeleteFolder { name } => {
            let low = name.trim().to_ascii_lowercase();
            let mut folder_id_opt = state
                .read()
                .await
                .remote_custom_folder_ids
                .get(&low)
                .copied();
            if folder_id_opt.is_none()
                && let Ok(meta) = api_client.list_remote_email_folders(token).await
            {
                for cf in meta.folders {
                    if cf.name.trim().eq_ignore_ascii_case(name.trim()) {
                        folder_id_opt = Some(cf.id);
                    }
                }
            }
            if let Some(fid) = folder_id_opt {
                api_client.delete_remote_email_folder(token, fid).await?;
                state.write().await.remote_custom_folder_ids.remove(&low);
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_draft_email_payload(
    email_key: Option<&[u8; 32]>,
    own_mailbox_pubkey: Option<&serde_json::Value>,
    user_id: Option<u64>,
    existing_remote_id: Option<&str>,
    from: &str,
    to: &str,
    cc: Option<&str>,
    bcc: Option<&str>,
    subject: &str,
    body: &str,
    html_body: Option<&str>,
    raw_rfc822: Option<&[u8]>,
) -> Result<serde_json::Value, String> {
    let now_date = utc_http_date();
    let parsed_raw = raw_rfc822
        .map(parse_outbound_raw_rfc822)
        .unwrap_or_default();

    let eff_to = parsed_raw
        .to
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(to);
    let eff_cc = cc
        .or(parsed_raw.cc.as_deref())
        .filter(|s| !s.trim().is_empty());
    let eff_bcc = bcc.filter(|s| !s.trim().is_empty());
    let eff_text = parsed_raw.text_body.as_deref().unwrap_or(body).to_string();
    let eff_html = html_body
        .map(str::to_string)
        .or(parsed_raw.html_body.clone());
    let sender_domain = extract_clean_email_token(from)
        .and_then(|addr| addr.split_once('@').map(|(_, d)| d.to_string()))
        .filter(|d| !d.is_empty())
        .unwrap_or_else(|| "elektrine.com".to_string());
    let eff_msg_id = parsed_raw
        .message_id
        .clone()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| format!("<draft-{}@{sender_domain}>", uuid::Uuid::new_v4()));
    let snippet_src = if !eff_text.trim().is_empty() {
        eff_text.clone()
    } else if let Some(ref html) = eff_html {
        strip_html_for_snippet(html)
    } else {
        String::new()
    };
    let snippet: String = snippet_src.chars().take(200).collect();

    let attachments_meta: Vec<serde_json::Value> = parsed_raw
        .attachments
        .iter()
        .enumerate()
        .map(|(idx, att)| {
            serde_json::json!({
                "id": idx.to_string(),
                "filename": att.filename,
                "content_type": att.content_type,
                "size": att.data.len()
            })
        })
        .collect();

    let mut enc_payload_opt: Option<serde_json::Value> = None;
    let mut enc_preview_opt: Option<serde_json::Value> = None;
    let mut enc_atts_opt: Option<Vec<serde_json::Value>> = None;

    if let Some(own_pk_val) = own_mailbox_pubkey {
        let own_key = parse_recipient_pubkey_entry(own_pk_val)
            .ok_or_else(|| "invalid_own_mailbox_public_key".to_string())?;
        let ver = match own_key {
            ParsedRecipientPubKey::HybridPq { .. } => 4,
            ParsedRecipientPubKey::RsaSpki(_) => 2,
        };
        let mut msg_map = serde_json::Map::new();
        msg_map.insert(
            "elektrine".to_string(),
            serde_json::json!({
                "purpose": "elektrine-private-mailbox",
                "version": ver,
                "kind": "message"
            }),
        );
        msg_map.insert("from".to_string(), serde_json::json!(from));
        msg_map.insert("to".to_string(), serde_json::json!(eff_to));
        if let Some(c) = eff_cc {
            msg_map.insert("cc".to_string(), serde_json::json!(c));
        }
        if let Some(b) = eff_bcc {
            msg_map.insert("bcc".to_string(), serde_json::json!(b));
        }
        msg_map.insert("subject".to_string(), serde_json::json!(subject));
        msg_map.insert("text_body".to_string(), serde_json::json!(eff_text));
        msg_map.insert("body".to_string(), serde_json::json!(eff_text));
        if let Some(ref html) = eff_html {
            msg_map.insert("html_body".to_string(), serde_json::json!(html));
        }
        msg_map.insert("message_id".to_string(), serde_json::json!(eff_msg_id));
        if let Some(ref irt) = parsed_raw.in_reply_to {
            msg_map.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            msg_map.insert("references".to_string(), serde_json::json!(refs));
        }
        msg_map.insert("date".to_string(), serde_json::json!(now_date));
        msg_map.insert(
            "attachments".to_string(),
            serde_json::Value::Array(attachments_meta.clone()),
        );

        let mut prev_map = serde_json::Map::new();
        prev_map.insert(
            "elektrine".to_string(),
            serde_json::json!({
                "purpose": "elektrine-private-mailbox",
                "version": ver,
                "kind": "preview"
            }),
        );
        prev_map.insert("from".to_string(), serde_json::json!(from));
        prev_map.insert("to".to_string(), serde_json::json!(eff_to));
        prev_map.insert("subject".to_string(), serde_json::json!(subject));
        prev_map.insert("snippet".to_string(), serde_json::json!(snippet));
        prev_map.insert("message_id".to_string(), serde_json::json!(eff_msg_id));
        if let Some(ref irt) = parsed_raw.in_reply_to {
            prev_map.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            prev_map.insert("references".to_string(), serde_json::json!(refs));
        }

        let mut msg_bytes = serde_json::to_vec(&serde_json::Value::Object(msg_map))
            .map_err(|e| format!("draft_message_serialize_failed: {e}"))?;
        let mut prev_bytes = serde_json::to_vec(&serde_json::Value::Object(prev_map))
            .map_err(|e| format!("draft_preview_serialize_failed: {e}"))?;
        let seal_res = seal_recipient_envelope_pair(&own_key, &msg_bytes, &prev_bytes);
        msg_bytes.zeroize();
        prev_bytes.zeroize();
        let (msg_env, prev_env) = seal_res?;
        enc_payload_opt = Some(msg_env);
        enc_preview_opt = Some(prev_env);
        if !parsed_raw.attachments.is_empty() {
            let sealed_atts = seal_attachments_for_pubkey(&own_key, &parsed_raw.attachments)?;
            enc_atts_opt = Some(sealed_atts);
        }
    } else if let Some(ek) = email_key {
        let uid_for_aad =
            user_id.ok_or_else(|| "missing_authenticated_user_id_for_sender_aad".to_string())?;
        let sym_attachments: Vec<serde_json::Value> = parsed_raw
            .attachments
            .iter()
            .enumerate()
            .map(|(idx, att)| {
                serde_json::json!({
                    "id": idx.to_string(),
                    "filename": att.filename,
                    "content_type": att.content_type,
                    "size": att.data.len(),
                    "data": BASE64_STANDARD.encode(&att.data),
                })
            })
            .collect();
        let mut draft_obj = serde_json::Map::new();
        draft_obj.insert("from".to_string(), serde_json::json!(from));
        draft_obj.insert("to".to_string(), serde_json::json!(eff_to));
        if let Some(c) = eff_cc {
            draft_obj.insert("cc".to_string(), serde_json::json!(c));
        }
        if let Some(b) = eff_bcc {
            draft_obj.insert("bcc".to_string(), serde_json::json!(b));
        }
        draft_obj.insert("subject".to_string(), serde_json::json!(subject));
        draft_obj.insert("body".to_string(), serde_json::json!(eff_text));
        draft_obj.insert("text_body".to_string(), serde_json::json!(eff_text));
        if let Some(ref html) = eff_html {
            draft_obj.insert("html_body".to_string(), serde_json::json!(html));
        }
        draft_obj.insert("date".to_string(), serde_json::json!(now_date));
        draft_obj.insert("message_id".to_string(), serde_json::json!(eff_msg_id));
        if let Some(ref irt) = parsed_raw.in_reply_to {
            draft_obj.insert("in_reply_to".to_string(), serde_json::json!(irt));
        }
        if let Some(ref refs) = parsed_raw.references {
            draft_obj.insert("references".to_string(), serde_json::json!(refs));
        }
        draft_obj.insert(
            "attachments".to_string(),
            serde_json::Value::Array(sym_attachments),
        );
        let mut plain = serde_json::to_vec(&serde_json::Value::Object(draft_obj))
            .map_err(|e| format!("draft_envelope_serialize_failed: {e}"))?;
        let aad = serde_json::json!({
            "purpose": "email-headers",
            "uid": uid_for_aad,
            "v": 3
        });
        let env_res = envelope_v3_encrypt(ek, &plain, &aad, Some(512));
        plain.zeroize();
        let env = env_res.map_err(|e| format!("draft_envelope_encrypt_failed: {e}"))?;
        let val =
            serde_json::to_value(env).map_err(|e| format!("draft_envelope_value_error: {e}"))?;
        enc_payload_opt = Some(val);

        let mut prev_plain = serde_json::to_vec(&serde_json::json!({
            "from": from,
            "to": eff_to,
            "subject": subject,
            "snippet": snippet,
            "message_id": eff_msg_id,
        }))
        .map_err(|e| format!("draft_preview_serialize_failed: {e}"))?;
        let prev_aad = serde_json::json!({
            "purpose": "email-preview",
            "uid": uid_for_aad,
            "v": 3
        });
        let prev_res = envelope_v3_encrypt(ek, &prev_plain, &prev_aad, Some(256));
        prev_plain.zeroize();
        let prev_env = prev_res.map_err(|e| format!("draft_preview_encrypt_failed: {e}"))?;
        let prev_val = serde_json::to_value(prev_env)
            .map_err(|e| format!("draft_preview_value_error: {e}"))?;
        enc_preview_opt = Some(prev_val);
    }

    let mut out = serde_json::Map::new();
    if let Some(id) = existing_remote_id {
        out.insert("id".to_string(), serde_json::Value::String(id.to_string()));
    }
    if let Some(enc_payload) = enc_payload_opt {
        out.insert(
            "subject".to_string(),
            serde_json::Value::String("Encrypted message".to_string()),
        );
        out.insert(
            "text_body".to_string(),
            serde_json::Value::String(String::new()),
        );
        out.insert("client_encrypted_payload".to_string(), enc_payload);
        if let Some(enc_prev) = enc_preview_opt {
            out.insert("client_encrypted_preview".to_string(), enc_prev);
        }
        if let Some(enc_atts) = enc_atts_opt {
            out.insert(
                "client_encrypted_attachments".to_string(),
                serde_json::Value::Array(enc_atts),
            );
        }
    } else {
        if email_key.is_some() || own_mailbox_pubkey.is_some() {
            return Err("zk_draft_encryption_invariant_violated".to_string());
        }
        out.insert(
            "to".to_string(),
            serde_json::Value::String(eff_to.to_string()),
        );
        if let Some(c) = eff_cc {
            out.insert("cc".to_string(), serde_json::Value::String(c.to_string()));
        }
        if let Some(b) = eff_bcc {
            out.insert("bcc".to_string(), serde_json::Value::String(b.to_string()));
        }
        out.insert(
            "subject".to_string(),
            serde_json::Value::String(subject.to_string()),
        );
        out.insert("text_body".to_string(), serde_json::Value::String(eff_text));
        if let Some(html) = eff_html {
            out.insert("html_body".to_string(), serde_json::Value::String(html));
        }
    }
    Ok(serde_json::Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::StatusCode, routing::{get, post}};
    use ed25519_dalek::{Signer as _, SigningKey};
    use elektrine_core::XWingSecretKey;
    use tokio::net::TcpListener;

    fn build_synthetic_sev_snp_report(report_data: [u8; 64], measurement: [u8; 48]) -> String {
        let mut raw = vec![0u8; 1184];
        raw[0..4].copy_from_slice(&2u32.to_le_bytes()); // version 2
        raw[8..16].copy_from_slice(&0u64.to_le_bytes()); // policy: DEBUG=0, MIGRATE_MA=0
        raw[48..52].copy_from_slice(&0u32.to_le_bytes()); // vmpl = 0
        raw[52..56].copy_from_slice(&1u32.to_le_bytes()); // sig_algo = ECDSA P-384
        raw[72..76].copy_from_slice(&0u32.to_le_bytes()); // flags = 0
        raw[80..144].copy_from_slice(&report_data);
        raw[144..192].copy_from_slice(&measurement);
        raw[0x1a0..0x1e0].fill(0x5A); // non-zero chip_id
        BASE64_STANDARD.encode(&raw)
    }

    fn build_signed_mta_attestation(
        att_sk: &SigningKey,
        hostname: &str,
        role: &str,
        boot_id: &str,
        seal_key_sha256: &str,
        measurement: [u8; 48],
    ) -> serde_json::Value {
        let pub_b64 = BASE64_STANDARD.encode(att_sk.verifying_key().to_bytes());
        let mut rd_input = Vec::new();
        rd_input.extend_from_slice(b"mta-outbound-sev-snp-v2\0");
        rd_input.extend_from_slice(pub_b64.as_bytes());
        rd_input.push(0);
        rd_input.extend_from_slice(hostname.to_ascii_lowercase().as_bytes());
        rd_input.push(0);
        rd_input.extend_from_slice(role.as_bytes());
        rd_input.push(0);
        rd_input.extend_from_slice(boot_id.as_bytes());
        rd_input.push(0);
        rd_input.extend_from_slice(seal_key_sha256.to_ascii_lowercase().as_bytes());
        let rd = crate::verify::sha512_bytes(&rd_input);
        let report_b64 = build_synthetic_sev_snp_report(rd, measurement);

        let mut att = serde_json::json!({
            "version": "mta-outbound-attest-v1",
            "hostname": hostname,
            "role": role,
            "boot_id": boot_id,
            "public_key": pub_b64,
            "seal_key_sha256": seal_key_sha256,
            "sev_snp_report_data_version": "v2",
            "sev_snp_report": report_b64,
        });
        let canonical = canonical_mta_outbound_attestation_payload(&att).unwrap();
        let sig_b64 = BASE64_STANDARD.encode(att_sk.sign(canonical.as_bytes()).to_bytes());
        att["signature"] = serde_json::Value::String(sig_b64);
        att
    }

    #[tokio::test]
    async fn high07_outbound_seal_verifies_attestation_omits_recipients_query_and_fails_closed() {
        let mta_seal_key = elektrine_core::OutboundEphemeralSealKey::generate().unwrap();
        let xwing_pk = *mta_seal_key.xwing_public_key_bytes();
        let xwing_pk_b64 = BASE64_STANDARD.encode(xwing_pk);
        let raw_seal_sha = crate::verify::sha256_hex(&xwing_pk);

        let x25519_pub_b64 = BASE64_STANDARD.encode([0x12u8; 32]);
        let ed_seal_pub_b64 = BASE64_STANDARD.encode([0x34u8; 32]);
        let bundle_seal_sha = compute_mta_outbound_seal_key_bundle_sha256(
            "mta-bundle-1",
            &x25519_pub_b64,
            &xwing_pk_b64,
            &ed_seal_pub_b64,
        );

        let att_sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let measurement = [0xABu8; 48];
        let meas_hex = data_encoding::HEXLOWER.encode(&measurement);
        let pins = crate::verify::UkiPins::from_value(&serde_json::json!({
            "measurements": [{ "profile": "mx", "measurement": meas_hex }]
        }));

        let seen_queries: Arc<RwLock<Vec<String>>> = Arc::new(RwLock::new(Vec::new()));
        let response_body: Arc<RwLock<(StatusCode, serde_json::Value)>> = Arc::new(RwLock::new((
            StatusCode::OK,
            serde_json::json!({ "keys": [] }),
        )));

        let app = Router::new()
            .route(
                "/api/emails/recipient-keys",
                post(|| async {
                    // Even if server claims external address in local_recipients, client must ignore it.
                    Json(serde_json::json!({
                        "keys": {},
                        "local_recipients": ["victim@external.example"]
                    }))
                }),
            )
            .route(
                "/api/emails/outbound-seal-keys",
                get({
                    let seen = seen_queries.clone();
                    let body = response_body.clone();
                    move |uri: axum::http::Uri| {
                        let seen = seen.clone();
                        let body = body.clone();
                        async move {
                            seen.write()
                                .await
                                .push(uri.query().unwrap_or("").to_string());
                            let (code, val) = body.read().await.clone();
                            (code, Json(val))
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let api_client = ElektrineApiClient::new(&base_url);
        let email_key = [0x55u8; 32];
        let rcpts = vec![
            "victim@external.example".to_string(),
            "secret-bcc@remote.test".to_string(),
        ];

        // 1. Valid raw SHA-256(xwing_public_key) + mta-outbound-sev-snp-v2 attestation seals cleanly
        //    and NEVER leaks plaintext recipients in query string!
        let valid_att_raw = build_signed_mta_attestation(
            &att_sk,
            "mx.elektrine.com",
            "primary",
            "boot-mx-1",
            &raw_seal_sha,
            measurement,
        );
        let att_pk_b64 = BASE64_STANDARD.encode(att_sk.verifying_key().to_bytes());
        let hd1_canon = "elektrine-hosted-domains-v1\nelektrine.com\n";
        let hd1_sig = BASE64_STANDARD.encode(att_sk.sign(hd1_canon.as_bytes()).to_bytes());
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [{
                    "key_id": "mta-raw-1",
                    "xwing_public_key": xwing_pk_b64,
                    "seal_key_sha256": raw_seal_sha,
                    "attestation": valid_att_raw,
                }],
                "hosted_domains": ["elektrine.com"],
                "hosted_domains_pubkey": att_pk_b64,
                "hosted_domains_signature": hd1_sig
            }),
        );
        let test_policy = OutboundSealVerifyPolicy {
            allow_unattested_dev: false,
            uki_pins: Some(pins.clone()),
            trusted_hosted_domains_pubkeys_b64: Vec::new(),
            skip_amd_ark_chain_for_test: true,
        };
        let payload = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Top Secret Subject",
            "Top Secret Body",
            Some(b"From: alice@elektrine.com\r\nTo: victim@external.example\r\nSubject: Top Secret Subject\r\n\r\nTop Secret Body\r\n"),
            None,
            &test_policy,
        )
        .await
        .expect("attested outbound seal should succeed");

        assert!(payload.get("client_sealed_outbound").is_some());
        assert!(payload.get("to").is_none());
        assert!(payload.get("cc").is_none());
        assert!(payload.get("bcc").is_none());
        assert!(payload.get("raw_rfc822").is_none());
        assert_eq!(payload["subject"], "Encrypted message");
        assert_eq!(payload["body"], "");
        assert!(!payload.to_string().contains("Top Secret Subject"));
        assert!(!payload.to_string().contains("victim@external.example"));
        assert!(!payload.to_string().contains("secret-bcc@remote.test"));

        {
            let qs = seen_queries.read().await;
            assert_eq!(qs.len(), 1);
            assert_eq!(qs[0], "domain=elektrine.com");
            assert!(!qs[0].contains("recipients"));
            assert!(!qs[0].contains("victim@external.example"));
            assert!(!qs[0].contains("secret-bcc@remote.test"));
        }

        // 2. Valid canonical mta-outbound-seal-key-v1 bundle digest also verifies!
        let valid_att_bundle = build_signed_mta_attestation(
            &att_sk,
            "mx.elektrine.com",
            "primary",
            "boot-mx-1",
            &bundle_seal_sha,
            measurement,
        );
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [{
                    "key_id": "mta-bundle-1",
                    "xwing_public_key": xwing_pk_b64,
                    "public_key": x25519_pub_b64,
                    "ed25519_pub": ed_seal_pub_b64,
                    "seal_key_sha256": bundle_seal_sha,
                    "attestation": valid_att_bundle,
                }]
            }),
        );
        let bundle_payload = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Bundle Subject",
            "Bundle Body",
            None,
            None,
            &test_policy,
        )
        .await
        .expect("bundle-attested outbound seal should succeed");
        assert!(bundle_payload.get("client_sealed_outbound").is_some());

        // 3. Production policy (skip_amd_ark_chain_for_test = false) MUST reject missing/forged AMD cert chain!
        let prod_policy = OutboundSealVerifyPolicy {
            allow_unattested_dev: false,
            uki_pins: Some(pins.clone()),
            trusted_hosted_domains_pubkeys_b64: Vec::new(),
            skip_amd_ark_chain_for_test: false,
        };
        let err_no_certs = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &prod_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_no_certs.contains("outbound_seal_missing_sev_snp_certs"),
            "got: {err_no_certs}"
        );

        // 4. Unauthenticated has_local_recipient: true with keys: [] MUST FAIL CLOSED!
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [],
                "has_local_recipient": true
            }),
        );
        let err_fake_local = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_fake_local.contains("outbound_seal_keys_empty"),
            "got: {err_fake_local}"
        );

        // 5. Missing attestation fails closed in production!
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [{
                    "key_id": "mta-unattested",
                    "xwing_public_key": xwing_pk_b64,
                    "seal_key_sha256": raw_seal_sha,
                }]
            }),
        );
        let err_unatt = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_unatt.contains("outbound_seal_missing_attestation"),
            "got: {err_unatt}"
        );

        // 6. Substituted X-Wing public key (SHA-256 mismatch) MUST fail closed!
        let attacker_sk = XWingSecretKey::generate().unwrap();
        let attacker_pk_b64 = BASE64_STANDARD.encode(attacker_sk.public_key_bytes());
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [{
                    "key_id": "mta-raw-1",
                    "xwing_public_key": attacker_pk_b64,
                    "seal_key_sha256": raw_seal_sha,
                    "attestation": valid_att_raw,
                }]
            }),
        );
        let err_swap = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_swap.contains("outbound_seal_key_sha256_mismatch"),
            "got: {err_swap}"
        );

        // 7. Tampered Ed25519 attestation signature MUST fail closed!
        let mut bad_sig_att = valid_att_raw.clone();
        bad_sig_att["signature"] = serde_json::Value::String(BASE64_STANDARD.encode([0x99u8; 64]));
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [{
                    "key_id": "mta-raw-1",
                    "xwing_public_key": xwing_pk_b64,
                    "seal_key_sha256": raw_seal_sha,
                    "attestation": bad_sig_att,
                }]
            }),
        );
        let err_sig = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_sig.contains("outbound_seal_attestation_signature_invalid"),
            "got: {err_sig}"
        );

        // 8. Unpinned UKI measurement MUST fail closed!
        let other_pins = crate::verify::UkiPins::from_value(&serde_json::json!({
            "measurements": [{ "profile": "mx", "measurement": "cc".repeat(48) }]
        }));
        let wrong_pin_policy = OutboundSealVerifyPolicy {
            uki_pins: Some(other_pins),
            ..test_policy.clone()
        };
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [{
                    "key_id": "mta-raw-1",
                    "xwing_public_key": xwing_pk_b64,
                    "seal_key_sha256": raw_seal_sha,
                    "attestation": valid_att_raw,
                }]
            }),
        );
        let err_uki = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &wrong_pin_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_uki.contains("outbound_seal_uki_measurement_not_pinned"),
            "got: {err_uki}"
        );

        // 9. HTTP 500 on /api/emails/outbound-seal-keys MUST fail closed (never downgrade to plaintext)!
        *response_body.write().await = (
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "boom" }),
        );
        let err_http = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_http.contains("outbound_seal_keys_unavailable"),
            "got: {err_http}"
        );

        // 10. Compromised server stuffing external.example into unsigned hosted_domains
        //     MUST FAIL CLOSED via outbound_seal_hosted_domains_unsigned (both ZK and StandardKms)!
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [],
                "hosted_domains": ["elektrine.com", "external.example"]
            }),
        );
        let err_zk_spoof = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_zk_spoof.contains("outbound_seal_hosted_domains_unsigned"),
            "got: {err_zk_spoof}"
        );

        let err_std_spoof = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            None,
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_std_spoof.contains("outbound_seal_hosted_domains_unsigned"),
            "got: {err_std_spoof}"
        );

        // 11. Wildcard hosted_domains or tampered hosted_domains_signature MUST fail closed!
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [],
                "hosted_domains": ["*.example"]
            }),
        );
        let err_wild = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            None,
            None,
            Some(7),
            "alice@elektrine.com",
            &rcpts,
            "Subj",
            "Body",
            None,
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_wild.contains("outbound_seal_invalid_hosted_domain"),
            "got: {err_wild}"
        );

        let hd_sk = SigningKey::from_bytes(&[0x88u8; 32]);
        let hd_pk_b64 = BASE64_STANDARD.encode(hd_sk.verifying_key().to_bytes());
        let bad_hd_sig = BASE64_STANDARD.encode([0x11u8; 64]);
        let signed_hd_policy = OutboundSealVerifyPolicy {
            trusted_hosted_domains_pubkeys_b64: vec![hd_pk_b64.clone()],
            ..test_policy.clone()
        };
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [],
                "hosted_domains": ["elektrine.com", "customhosted.example"],
                "hosted_domains_pubkey": hd_pk_b64,
                "hosted_domains_signature": bad_hd_sig
            }),
        );
        let err_hd_sig = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            None,
            None,
            Some(7),
            "alice@elektrine.com",
            &["bob@customhosted.example".to_string()],
            "Subj",
            "Body",
            None,
            None,
            &signed_hd_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_hd_sig.contains("outbound_seal_hosted_domains_signature_invalid"),
            "got: {err_hd_sig}"
        );

        // Valid signed hosted_domains classifies customhosted.example as local for StandardKms.
        let hd_canon = "elektrine-hosted-domains-v1\ncustomhosted.example\nelektrine.com\n";
        let good_hd_sig = BASE64_STANDARD.encode(hd_sk.sign(hd_canon.as_bytes()).to_bytes());
        *response_body.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [],
                "hosted_domains": ["elektrine.com", "customhosted.example"],
                "hosted_domains_pubkey": hd_pk_b64,
                "hosted_domains_signature": good_hd_sig
            }),
        );
        let local_payload = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            None,
            None,
            Some(7),
            "alice@elektrine.com",
            &["bob@customhosted.example".to_string()],
            "Internal Hosted Subject",
            "Internal Hosted Body",
            None,
            None,
            &signed_hd_policy,
        )
        .await
        .expect("signed hosted domain should classify recipient as local");
        assert!(local_payload.get("client_sealed_outbound").is_none());
        assert_eq!(local_payload["subject"], "Internal Hosted Subject");

        srv.abort();
    }

    #[tokio::test]
    async fn h04_mixed_recipients_seal_external_and_reject_unsigned_hosted_domains() {
        // 1. Direct unit check on verify_and_merge_hosted_domains:
        //    - unsigned non-empty hosted_domains rejected unless allow_unattested_dev = true
        //    - signed non-empty hosted_domains rejected when trusted_pubkeys is empty
        let hd_sk = SigningKey::from_bytes(&[0x66u8; 32]);
        let hd_pk_b64 = BASE64_STANDARD.encode(hd_sk.verifying_key().to_bytes());
        let hd_canon = "elektrine-hosted-domains-v1\nspoofed.example\n";
        let hd_sig_b64 = BASE64_STANDARD.encode(hd_sk.sign(hd_canon.as_bytes()).to_bytes());

        let unsigned_resp = crate::client::OutboundSealKeysResponse {
            keys: Vec::new(),
            hosted_domains: vec!["spoofed.example".to_string()],
            hosted_domains_signature: None,
            hosted_domains_pubkey: None,
        };
        let mut target = HashSet::new();
        let err_unsigned = verify_and_merge_hosted_domains(
            &unsigned_resp,
            std::slice::from_ref(&hd_pk_b64),
            false,
            &mut target,
        )
        .unwrap_err();
        assert!(
            err_unsigned.contains("outbound_seal_hosted_domains_unsigned"),
            "got: {err_unsigned}"
        );
        assert!(target.is_empty());

        let signed_resp = crate::client::OutboundSealKeysResponse {
            keys: Vec::new(),
            hosted_domains: vec!["spoofed.example".to_string()],
            hosted_domains_signature: Some(hd_sig_b64),
            hosted_domains_pubkey: Some(hd_pk_b64.clone()),
        };
        let err_empty_trust =
            verify_and_merge_hosted_domains(&signed_resp, &[], false, &mut target).unwrap_err();
        assert!(
            err_empty_trust.contains("outbound_seal_hosted_domains_untrusted_pubkey"),
            "got: {err_empty_trust}"
        );
        assert!(target.is_empty());

        // Dev override explicitly allows unsigned hosted_domains when no signature is attached.
        verify_and_merge_hosted_domains(&unsigned_resp, &[], true, &mut target)
            .expect("dev override allows unsigned hosted_domains");
        assert!(target.contains("spoofed.example"));

        // 2. Mixed internal E2EE + external recipients MUST seal external copy via OutboundSeal v2,
        //    keep recipient_envelopes for internal E2EE recipients, and NEVER leak plaintext top-level fields.
        let mta_seal_key = elektrine_core::OutboundEphemeralSealKey::generate().unwrap();
        let mta_key_id = mta_seal_key.key_id().to_string();
        let xwing_pk = *mta_seal_key.xwing_public_key_bytes();
        let xwing_pk_b64 = BASE64_STANDARD.encode(xwing_pk);
        let raw_seal_sha = crate::verify::sha256_hex(&xwing_pk);

        let att_sk = SigningKey::from_bytes(&[0x45u8; 32]);
        let measurement = [0xCDu8; 48];
        let meas_hex = data_encoding::HEXLOWER.encode(&measurement);
        let pins = crate::verify::UkiPins::from_value(&serde_json::json!({
            "measurements": [{ "profile": "mx", "measurement": meas_hex }]
        }));

        // Generate a valid HybridPq recipient public key for bob@elektrine.com.
        let bob_x25519 = [0x21u8; 32];
        let bob_mlkem_sk = XWingSecretKey::generate().unwrap();
        let bob_mlkem_ek = &bob_mlkem_sk.public_key_bytes()[..elektrine_core::MLKEM768_EK_LEN];
        let bob_key_json = serde_json::json!({
            "version": 4,
            "epoch": 1,
            "x25519_pub": BASE64_STANDARD.encode(bob_x25519),
            "mlkem_ek": BASE64_STANDARD.encode(bob_mlkem_ek),
        });

        let seal_response: Arc<RwLock<(StatusCode, serde_json::Value)>> =
            Arc::new(RwLock::new((StatusCode::OK, serde_json::json!({ "keys": [] }))));

        let app = Router::new()
            .route(
                "/api/emails/recipient-keys",
                post({
                    let bob_key = bob_key_json.clone();
                    move || {
                        let bob_key = bob_key.clone();
                        async move {
                            Json(serde_json::json!({
                                "keys": {
                                    "bob@elektrine.com": bob_key
                                }
                            }))
                        }
                    }
                }),
            )
            .route(
                "/api/emails/outbound-seal-keys",
                get({
                    let body = seal_response.clone();
                    move || {
                        let body = body.clone();
                        async move {
                            let (code, val) = body.read().await.clone();
                            (code, Json(val))
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let api_client = ElektrineApiClient::new(&base_url);
        let email_key = [0x55u8; 32];
        let test_policy = OutboundSealVerifyPolicy {
            allow_unattested_dev: false,
            uki_pins: Some(pins),
            trusted_hosted_domains_pubkeys_b64: Vec::new(),
            skip_amd_ark_chain_for_test: true,
        };

        let valid_att = build_signed_mta_attestation(
            &att_sk,
            "mx.elektrine.com",
            "primary",
            "boot-mx-mixed",
            &raw_seal_sha,
            measurement,
        );
        *seal_response.write().await = (
            StatusCode::OK,
            serde_json::json!({
                "keys": [{
                    "key_id": mta_key_id,
                    "xwing_public_key": xwing_pk_b64,
                    "seal_key_sha256": raw_seal_sha,
                    "attestation": valid_att,
                }]
            }),
        );

        let raw_msg = concat!(
            "From: alice@elektrine.com\r\n",
            "To: bob@elektrine.com, victim@external.example\r\n",
            "Subject: Mixed Secret Subject\r\n",
            "MIME-Version: 1.0\r\n",
            "Content-Type: multipart/alternative; boundary=\"b1\"\r\n",
            "\r\n",
            "--b1\r\n",
            "Content-Type: text/plain; charset=utf-8\r\n",
            "\r\n",
            "Mixed Secret Plaintext Body\r\n",
            "--b1\r\n",
            "Content-Type: text/html; charset=utf-8\r\n",
            "\r\n",
            "<p>Mixed Secret HTML Body</p>\r\n",
            "--b1--\r\n"
        );
        let mixed_rcpts = vec![
            "bob@elektrine.com".to_string(),
            "victim@external.example".to_string(),
            "secret-bcc@remote.test".to_string(),
        ];

        let payload = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &mixed_rcpts,
            "Mixed Secret Subject",
            "Mixed Secret Plaintext Body",
            Some(raw_msg.as_bytes()),
            None,
            &test_policy,
        )
        .await
        .expect("mixed internal+external send should seal both internal and external copies");

        // Internal E2EE envelope preserved for bob@elektrine.com.
        assert!(
            payload
                .get("recipient_envelopes")
                .and_then(|v| v.get("bob@elektrine.com"))
                .is_some(),
            "internal E2EE recipient envelope must be preserved"
        );
        // External copy sealed with OutboundSeal v2.
        let sealed_obj = payload
            .get("client_sealed_outbound")
            .expect("mixed send must include client_sealed_outbound");
        assert_eq!(sealed_obj["version"], 2);

        // Top-level plaintext fields MUST be scrubbed/replaced.
        assert_eq!(payload["subject"], "Encrypted message");
        assert_eq!(payload["body"], "");
        assert!(payload.get("html_body").is_none());
        assert!(payload.get("raw_rfc822").is_none());
        assert!(payload.get("bcc").is_none());
        assert_eq!(
            payload["to"],
            serde_json::json!(["bob@elektrine.com"]),
            "top-level to must only contain internal E2EE recipients, never external recipients"
        );

        let serialized = payload.to_string();
        assert!(!serialized.contains("Mixed Secret Subject"));
        assert!(!serialized.contains("Mixed Secret Plaintext Body"));
        assert!(!serialized.contains("Mixed Secret HTML Body"));
        assert!(!serialized.contains("victim@external.example"));
        assert!(!serialized.contains("secret-bcc@remote.test"));

        // Decrypt client_sealed_outbound and confirm it is scoped strictly to external recipients.
        let rcpt0 = &sealed_obj["recipients"][0];
        let rcpt_bytes = elektrine_core::OutboundXWingSealedRecipientBytes {
            key_id: rcpt0["key_id"].as_str().unwrap().to_string(),
            ct_xwing: BASE64_STANDARD
                .decode(rcpt0["ct_xwing"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            nonce: BASE64_STANDARD
                .decode(rcpt0["nonce"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            ciphertext: BASE64_STANDARD
                .decode(rcpt0["ciphertext"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
            tag: BASE64_STANDARD
                .decode(rcpt0["tag"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        };
        let payload_nonce: [u8; 24] = BASE64_STANDARD
            .decode(sealed_obj["payload_nonce"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let payload_ct = BASE64_STANDARD
            .decode(sealed_obj["ciphertext"].as_str().unwrap())
            .unwrap();
        let payload_tag: [u8; 16] = BASE64_STANDARD
            .decode(sealed_obj["tag"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let opened_bytes = mta_seal_key
            .unseal_xwing_payload(&rcpt_bytes, &payload_nonce, &payload_ct, &payload_tag)
            .expect("mta-outbound should decrypt mixed client_sealed_outbound");
        let opened: serde_json::Value = serde_json::from_slice(&opened_bytes).unwrap();
        assert_eq!(opened["to"], serde_json::json!(["victim@external.example"]));
        assert_eq!(opened["bcc"], serde_json::json!(["secret-bcc@remote.test"]));
        assert_eq!(
            opened["header_to"],
            serde_json::json!(["bob@elektrine.com", "victim@external.example"])
        );
        assert_eq!(opened["subject"], "Mixed Secret Subject");
        assert!(opened["text_body"].as_str().unwrap().contains("Mixed Secret Plaintext Body"));
        assert!(opened["html_body"].as_str().unwrap().contains("Mixed Secret HTML Body"));

        // 3. Mixed send MUST fail closed when mta-outbound keys are unavailable (never leak plaintext).
        *seal_response.write().await = (
            StatusCode::INTERNAL_SERVER_ERROR,
            serde_json::json!({ "error": "down" }),
        );
        let err_unavail = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &mixed_rcpts,
            "Mixed Secret Subject",
            "Mixed Secret Plaintext Body",
            Some(raw_msg.as_bytes()),
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_unavail.contains("outbound_seal_keys_unavailable"),
            "got: {err_unavail}"
        );

        *seal_response.write().await = (StatusCode::OK, serde_json::json!({ "keys": [] }));
        let err_empty = build_outbound_email_payload_with_policy(
            &api_client,
            "tok",
            Some(&email_key),
            None,
            Some(7),
            "alice@elektrine.com",
            &mixed_rcpts,
            "Mixed Secret Subject",
            "Mixed Secret Plaintext Body",
            Some(raw_msg.as_bytes()),
            None,
            &test_policy,
        )
        .await
        .unwrap_err();
        assert!(
            err_empty.contains("outbound_seal_keys_empty"),
            "got: {err_empty}"
        );

        srv.abort();
    }
}
