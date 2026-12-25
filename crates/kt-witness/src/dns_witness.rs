use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DNS_WITNESS_VERSION_V1: &str = "dns-witness-v1";
pub const DNS_WITNESS_VERSION: &str = "dns-witness-v2";
pub const DEFAULT_REKOR_URL: &str = "https://rekor.sigstore.dev";
pub const REKOR_DSSE_PAYLOAD_TYPE: &str = "application/vnd.elektrine.dns-witness.v2+text";
pub const DEFAULT_DOMAIN: &str = "elektrine.com";
pub const DEFAULT_PINNED_DS: &str =
    "38783 13 2 50fe86f2b302723182f8b410e677dd3af72a1aad8eb354a0c0fa434260fcf23a";
pub const DEFAULT_EXPECTED_NS: &[&str] = &["ns1.elektrine.com", "ns2.elektrine.com"];
pub const DEFAULT_EXPECTED_MX: &[&str] = &["mx.elektrine.com", "mx2.elektrine.com"];
pub const DEFAULT_DOH_URLS: &[&str] = &[
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/resolve",
];

const DNS_TYPE_NS: u16 = 2;
const DNS_TYPE_MX: u16 = 15;
const DNS_TYPE_TXT: u16 = 16;
const DNS_TYPE_DS: u16 = 43;
const DNS_TYPE_TLSA: u16 = 52;
const DNS_TYPE_CAA: u16 = 257;

const WELL_KNOWN_MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Tracked deterministic `/.well-known/*` and security/canary paths relative to `site_base_url`.
/// (`mta-sts.txt` is fetched separately from `mta_sts_url` on the `mta-sts.` host.)
pub const TRACKED_WELL_KNOWN_PATHS: &[(&str, &str)] = &[
    ("elektrine-build.json", "/.well-known/elektrine-build.json"),
    (
        "elektrine-continuity.json",
        "/.well-known/elektrine-continuity.json",
    ),
    ("ohttp-gateway", "/.well-known/ohttp-gateway"),
    (
        "private-token-issuer-directory",
        "/.well-known/private-token-issuer-directory",
    ),
    ("security.txt", "/.well-known/security.txt"),
    ("_arblarg", "/.well-known/_arblarg"),
    ("autoconfig", "/.well-known/autoconfig/mail/config-v1.1.xml"),
    ("host-meta", "/.well-known/host-meta"),
    ("nodeinfo", "/.well-known/nodeinfo"),
    ("canary", "/canary/current.md"),
];

#[derive(Clone, Debug)]
pub struct DnsWitnessConfig {
    pub enabled: bool,
    pub domain: String,
    pub expected_ds: Vec<String>,
    pub expected_ns: Vec<String>,
    pub expected_mx: Vec<String>,
    pub doh_urls: Vec<String>,
    pub mta_sts_url: String,
    pub site_base_url: String,
    pub check_well_known: bool,
    pub rekor_enabled: bool,
    pub rekor_url: String,
    pub rekor_heartbeat_interval: Duration,
    pub interval: Duration,
    pub timeout: Duration,
}

impl Default for DnsWitnessConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            domain: DEFAULT_DOMAIN.to_string(),
            expected_ds: vec![DEFAULT_PINNED_DS.to_string()],
            expected_ns: DEFAULT_EXPECTED_NS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            expected_mx: DEFAULT_EXPECTED_MX
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            doh_urls: DEFAULT_DOH_URLS.iter().map(|s| (*s).to_string()).collect(),
            mta_sts_url: format!("https://mta-sts.{DEFAULT_DOMAIN}/.well-known/mta-sts.txt"),
            site_base_url: format!("https://{DEFAULT_DOMAIN}"),
            check_well_known: true,
            rekor_enabled: true,
            rekor_url: DEFAULT_REKOR_URL.to_string(),
            rekor_heartbeat_interval: Duration::from_secs(86_400),
            interval: Duration::from_secs(60),
            timeout: Duration::from_secs(8),
        }
    }
}

impl DnsWitnessConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(raw) = std::env::var("KT_WITNESS_DNS_ENABLED") {
            let low = raw.trim().to_ascii_lowercase();
            cfg.enabled = !matches!(low.as_str(), "0" | "false" | "no" | "off");
        }
        if let Ok(dom) = std::env::var("KT_WITNESS_DNS_DOMAIN") {
            let norm = normalize_dns_name(&dom);
            if !norm.is_empty() {
                cfg.domain = norm.clone();
                cfg.mta_sts_url = format!("https://mta-sts.{norm}/.well-known/mta-sts.txt");
                cfg.site_base_url = format!("https://{norm}");
            }
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_DNS_EXPECTED_DS") {
            let parsed: Vec<String> = split_csv(&raw)
                .into_iter()
                .filter_map(|s| normalize_ds_record(&s))
                .collect();
            if !parsed.is_empty() {
                cfg.expected_ds = sorted_unique(parsed);
            }
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_DNS_EXPECTED_NS") {
            let parsed: Vec<String> = split_csv(&raw)
                .into_iter()
                .map(|s| normalize_dns_name(&s))
                .filter(|s| !s.is_empty())
                .collect();
            if !parsed.is_empty() {
                cfg.expected_ns = sorted_unique(parsed);
            }
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_DNS_EXPECTED_MX") {
            let parsed: Vec<String> = split_csv(&raw)
                .into_iter()
                .map(|s| normalize_dns_name(&s))
                .filter(|s| !s.is_empty())
                .collect();
            if !parsed.is_empty() {
                cfg.expected_mx = sorted_unique(parsed);
            }
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_DNS_DOH_URLS") {
            let parsed = split_csv(&raw);
            if !parsed.is_empty() {
                cfg.doh_urls = parsed;
            }
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_DNS_MTA_STS_URL") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cfg.mta_sts_url = trimmed.to_string();
            }
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_SITE_BASE_URL") {
            let trimmed = raw.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                cfg.site_base_url = trimmed.to_string();
            }
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_CHECK_WELL_KNOWN") {
            let low = raw.trim().to_ascii_lowercase();
            cfg.check_well_known = !matches!(low.as_str(), "0" | "false" | "no" | "off");
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_REKOR_ENABLED") {
            let low = raw.trim().to_ascii_lowercase();
            cfg.rekor_enabled = !matches!(low.as_str(), "0" | "false" | "no" | "off");
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_REKOR_URL") {
            let trimmed = raw.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                cfg.rekor_url = trimmed.to_string();
            }
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_REKOR_HEARTBEAT_SECS")
            && let Ok(secs) = raw.trim().parse::<u64>()
        {
            cfg.rekor_heartbeat_interval = Duration::from_secs(secs.clamp(300, 7 * 86_400));
        }
        if let Ok(raw) = std::env::var("KT_WITNESS_DNS_INTERVAL_SECS")
            && let Ok(secs) = raw.trim().parse::<u64>()
        {
            cfg.interval = Duration::from_secs(secs.clamp(15, 3600));
        }
        cfg
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RekorAnchorReceipt {
    pub rekor_url: String,
    pub entry_uuid: String,
    pub log_index: i64,
    pub log_id: String,
    pub integrated_time: i64,
    pub state_sha256: String,
    pub search_url: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DnsWitnessObservation {
    pub version: String,
    pub witness_name: String,
    pub witness_pubkey_b64: String,
    pub domain: String,
    pub checked_at: u64,
    /// `"ok"`, `"alert"` (cryptographic/pin mismatch), or `"degraded"` (transient resolver/fetch error).
    pub status: String,
    pub ds: Vec<String>,
    pub ns: Vec<String>,
    pub mx: Vec<String>,
    pub mx_tlsa: BTreeMap<String, Vec<String>>,
    pub edge_tlsa: Vec<String>,
    pub mta_sts_mode: String,
    pub mta_sts_max_age: u64,
    #[serde(default)]
    pub mta_sts_id: String,
    #[serde(default)]
    pub mta_sts_mx: Vec<String>,
    #[serde(default)]
    pub mta_sts_sha256: String,
    #[serde(default)]
    pub caa: Vec<String>,
    #[serde(default)]
    pub spf: Vec<String>,
    #[serde(default)]
    pub dmarc: Vec<String>,
    #[serde(default)]
    pub tls_rpt: Vec<String>,
    #[serde(default)]
    pub well_known: BTreeMap<String, String>,
    pub checks: BTreeMap<String, String>,
    pub alerts: Vec<String>,
    pub signature_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rekor_anchor: Option<RekorAnchorReceipt>,
}

#[derive(Deserialize)]
struct DohAnswer {
    #[serde(rename = "type", default)]
    rr_type: u16,
    #[serde(default)]
    data: String,
}

#[derive(Deserialize)]
struct DohResponse {
    #[serde(rename = "Status", default)]
    status: u16,
    #[serde(rename = "AD", default)]
    ad: bool,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

pub fn normalize_dns_name(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn sorted_unique(mut items: Vec<String>) -> Vec<String> {
    items.sort();
    items.dedup();
    items
}

pub fn normalize_ds_record(raw: &str) -> Option<String> {
    let fields: Vec<&str> = raw.split_whitespace().collect();
    if fields.len() < 4 {
        return None;
    }
    let digest: String = fields[3..].concat().to_ascii_lowercase();
    if digest.len() < 40 || !digest.len().is_multiple_of(2) {
        return None;
    }
    if !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(format!(
        "{} {} {} {digest}",
        fields[0], fields[1], fields[2]
    ))
}

pub fn normalize_mx_host(raw: &str) -> Option<String> {
    let fields: Vec<&str> = raw.split_whitespace().collect();
    if fields.len() < 2 {
        return None;
    }
    let host = normalize_dns_name(fields[fields.len() - 1]);
    if host.is_empty() { None } else { Some(host) }
}

pub fn parse_tlsa_311_digest(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("\\#") {
        let mut parts = rest.split_whitespace();
        let _len = parts.next()?;
        let hex: String = parts.collect::<String>().to_ascii_lowercase();
        if hex.len() == 70
            && hex.starts_with("030101")
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hex[6..].to_string());
        }
        return None;
    }
    let cleaned = trimmed.replace(['(', ')'], " ");
    let fields: Vec<&str> = cleaned.split_whitespace().collect();
    if fields.len() < 4 || fields[0] != "3" || fields[1] != "1" || fields[2] != "1" {
        return None;
    }
    let digest: String = fields[3..].concat().to_ascii_lowercase();
    if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(digest)
    } else {
        None
    }
}

pub fn parse_mta_sts_policy(body: &str) -> (String, Vec<String>, u64) {
    let mut mode = String::new();
    let mut mx = Vec::new();
    let mut max_age = 0u64;
    for raw_line in body.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "mode" => mode = val.to_ascii_lowercase(),
            "mx" => {
                let host = normalize_dns_name(val);
                if !host.is_empty() {
                    mx.push(host);
                }
            }
            "max_age" => {
                if let Ok(n) = val.parse::<u64>() {
                    max_age = n;
                }
            }
            _ => {}
        }
    }
    (mode, sorted_unique(mx), max_age)
}

pub fn unquote_doh_txt(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with('"') {
        return trimmed.to_string();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in trimmed.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            _ if in_quotes => out.push(ch),
            _ => {}
        }
    }
    out.trim().to_string()
}

pub fn parse_mta_sts_txt_id(raw: &str) -> Option<String> {
    let txt = unquote_doh_txt(raw);
    let mut has_version = false;
    let mut id: Option<String> = None;
    for part in txt.split(';') {
        let Some((k, v)) = part.trim().split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "v" if val.eq_ignore_ascii_case("STSv1") => has_version = true,
            "id" if !val.is_empty() && val.bytes().all(|b| b.is_ascii_alphanumeric()) => {
                id = Some(val.to_string());
            }
            _ => {}
        }
    }
    if has_version { id } else { None }
}

pub fn normalize_caa_record(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("\\#") {
        let mut parts = rest.split_whitespace();
        let _len = parts.next()?;
        let hex: String = parts.collect::<String>().to_ascii_lowercase();
        if hex.len() < 4 || !hex.len().is_multiple_of(2) {
            return None;
        }
        let bytes = HEXLOWER.decode(hex.as_bytes()).ok()?;
        if bytes.len() < 2 {
            return None;
        }
        let flags = bytes[0];
        let tag_len = bytes[1] as usize;
        if tag_len == 0 || bytes.len() < 2 + tag_len {
            return None;
        }
        let tag = std::str::from_utf8(&bytes[2..2 + tag_len])
            .ok()?
            .trim()
            .to_ascii_lowercase();
        let value = std::str::from_utf8(&bytes[2 + tag_len..]).ok()?.trim();
        if tag.is_empty() {
            return None;
        }
        return Some(format!("{flags} {tag} \"{value}\""));
    }

    let mut parts = trimmed.splitn(3, char::is_whitespace);
    let flags: u8 = parts.next()?.trim().parse().ok()?;
    let tag = parts.next()?.trim().to_ascii_lowercase();
    let val_raw = parts.next()?.trim();
    if tag.is_empty() {
        return None;
    }
    let val = val_raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(val_raw)
        .trim();
    Some(format!("{flags} {tag} \"{val}\""))
}

pub fn parse_spf_txt(raw: &str) -> Option<String> {
    let txt = unquote_doh_txt(raw);
    let low = txt.to_ascii_lowercase();
    if low == "v=spf1" || low.starts_with("v=spf1 ") {
        Some(txt)
    } else {
        None
    }
}

pub fn parse_dmarc_txt(raw: &str) -> Option<String> {
    let txt = unquote_doh_txt(raw);
    if txt.to_ascii_lowercase().starts_with("v=dmarc1") {
        Some(txt)
    } else {
        None
    }
}

pub fn parse_tls_rpt_txt(raw: &str) -> Option<String> {
    let txt = unquote_doh_txt(raw);
    if txt.to_ascii_lowercase().starts_with("v=tlsrptv1") {
        Some(txt)
    } else {
        None
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    HEXLOWER.encode(&digest)
}

fn canonicalize_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.cmp(b));
            let mut sorted = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                sorted.insert(k.clone(), canonicalize_json_value(v));
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonicalize_json_value).collect())
        }
        other => other.clone(),
    }
}

/// Computes a deterministic SHA-256 hex digest for `/.well-known/elektrine-build.json`,
/// stripping the volatile per-request `kt` inclusion/checkpoint proof so unchanged
/// release manifests produce an identical digest across sweeps.
pub fn digest_elektrine_build_json(body: &[u8]) -> Result<String, String> {
    let mut parsed: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| "invalid_json".to_string())?;
    let Some(obj) = parsed.as_object_mut() else {
        return Err("invalid_json".to_string());
    };
    obj.remove("kt");
    let canonical = canonicalize_json_value(&parsed);
    let bytes = serde_json::to_vec(&canonical).map_err(|_| "serialize_failed".to_string())?;
    Ok(sha256_hex(&bytes))
}

pub fn canonical_dns_witness_payload(obs: &DnsWitnessObservation) -> String {
    let mx_tlsa_str = obs
        .mx_tlsa
        .iter()
        .map(|(h, digests)| format!("{h}={}", digests.join("|")))
        .collect::<Vec<_>>()
        .join(";");

    if obs.version == DNS_WITNESS_VERSION_V1 {
        return format!(
            "elektrine-dns-witness-v1\n{}\n{}\n{}\n{}\nds={}\nns={}\nmx={}\nmx_tlsa={}\nedge_tlsa={}\nmta_sts={}:{}\nalerts={}",
            obs.witness_name,
            obs.domain,
            obs.checked_at,
            obs.status,
            obs.ds.join(","),
            obs.ns.join(","),
            obs.mx.join(","),
            mx_tlsa_str,
            obs.edge_tlsa.join(","),
            obs.mta_sts_mode,
            obs.mta_sts_max_age,
            obs.alerts.join(";")
        );
    }

    let well_known_str = obs
        .well_known
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(";");

    format!(
        "elektrine-dns-witness-v2\n{}\n{}\n{}\n{}\nds={}\nns={}\nmx={}\nmx_tlsa={}\nedge_tlsa={}\nmta_sts={}:{}:{}:{}:{}\ncaa={}\nspf={}\ndmarc={}\ntls_rpt={}\nwell_known={}\nalerts={}",
        obs.witness_name,
        obs.domain,
        obs.checked_at,
        obs.status,
        obs.ds.join(","),
        obs.ns.join(","),
        obs.mx.join(","),
        mx_tlsa_str,
        obs.edge_tlsa.join(","),
        obs.mta_sts_mode,
        obs.mta_sts_max_age,
        obs.mta_sts_id,
        obs.mta_sts_mx.join(","),
        obs.mta_sts_sha256,
        obs.caa.join(";"),
        obs.spf.join(";"),
        obs.dmarc.join(";"),
        obs.tls_rpt.join(";"),
        well_known_str,
        obs.alerts.join(";")
    )
}

pub fn sign_dns_witness_observation(obs: &mut DnsWitnessObservation, signing_key: &SigningKey) {
    obs.alerts = sorted_unique(std::mem::take(&mut obs.alerts));
    obs.ds = sorted_unique(std::mem::take(&mut obs.ds));
    obs.ns = sorted_unique(std::mem::take(&mut obs.ns));
    obs.mx = sorted_unique(std::mem::take(&mut obs.mx));
    obs.edge_tlsa = sorted_unique(std::mem::take(&mut obs.edge_tlsa));
    obs.mta_sts_mx = sorted_unique(std::mem::take(&mut obs.mta_sts_mx));
    obs.caa = sorted_unique(std::mem::take(&mut obs.caa));
    obs.spf = sorted_unique(std::mem::take(&mut obs.spf));
    obs.dmarc = sorted_unique(std::mem::take(&mut obs.dmarc));
    obs.tls_rpt = sorted_unique(std::mem::take(&mut obs.tls_rpt));
    for v in obs.mx_tlsa.values_mut() {
        *v = sorted_unique(std::mem::take(v));
    }
    let payload = canonical_dns_witness_payload(obs);
    let sig = signing_key.sign(payload.as_bytes());
    obs.signature_b64 = BASE64.encode(&sig.to_bytes());
}

pub fn verify_dns_witness_observation(
    obs: &DnsWitnessObservation,
    verifying_key: &VerifyingKey,
) -> Result<(), String> {
    if obs.version != DNS_WITNESS_VERSION && obs.version != DNS_WITNESS_VERSION_V1 {
        return Err(format!("unexpected dns-witness version '{}'", obs.version));
    }
    let sig_raw = BASE64
        .decode(obs.signature_b64.trim().as_bytes())
        .map_err(|_| "malformed signature_b64".to_string())?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| "invalid Ed25519 signature length".to_string())?;
    let sig = Signature::from_bytes(&sig_arr);
    let payload = canonical_dns_witness_payload(obs);
    verifying_key
        .verify_strict(payload.as_bytes(), &sig)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

const MIN_DOH_QUORUM: usize = 2;

enum DohQueryOutcome {
    Agreed(Vec<String>),
    Alert(String),
    Degraded,
}

async fn query_doh_multi(
    client: &reqwest::Client,
    doh_urls: &[String],
    qname: &str,
    qtype: &str,
    want_rr_type: u16,
    normalize: fn(&str) -> Option<String>,
) -> DohQueryOutcome {
    let mut seen_endpoints: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut agreed: Option<Vec<String>> = None;
    let mut agreeing_responders: usize = 0;

    for endpoint in doh_urls {
        let canonical_ep = endpoint.trim().trim_end_matches('/').to_ascii_lowercase();
        if canonical_ep.is_empty() || !seen_endpoints.insert(canonical_ep) {
            continue;
        }
        let sep = if endpoint.contains('?') { '&' } else { '?' };
        let url = format!("{endpoint}{sep}name={qname}&type={qtype}&do=1");
        let resp = match client
            .get(&url)
            .header("Accept", "application/dns-json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => {
                continue;
            }
        };
        if !resp.status().is_success() {
            continue;
        }
        let parsed: DohResponse = match resp.json().await {
            Ok(p) => p,
            Err(_) => {
                continue;
            }
        };
        if parsed.status != 0 {
            continue;
        }
        if !parsed.ad {
            return DohQueryOutcome::Alert(format!(
                "{qname} {qtype}: DNSSEC validation failed (AD=false)"
            ));
        }
        let vals = sorted_unique(
            parsed
                .answer
                .iter()
                .filter(|a| a.rr_type == want_rr_type)
                .filter_map(|a| normalize(&a.data))
                .collect(),
        );
        match &agreed {
            None => {
                agreed = Some(vals);
                agreeing_responders = 1;
            }
            Some(prev) if prev != &vals => {
                return DohQueryOutcome::Alert(format!(
                    "{qname} {qtype}: DNSSEC split-view mismatch across external resolvers"
                ));
            }
            Some(_) => {
                agreeing_responders += 1;
            }
        }
    }

    match agreed {
        Some(vals) if agreeing_responders >= MIN_DOH_QUORUM => DohQueryOutcome::Agreed(vals),
        _ => DohQueryOutcome::Degraded,
    }
}

pub async fn run_dns_witness_sweep(
    client: &reqwest::Client,
    cfg: &DnsWitnessConfig,
    witness_name: &str,
    signing_key: &SigningKey,
) -> DnsWitnessObservation {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pubkey_b64 = BASE64.encode(signing_key.verifying_key().as_bytes());

    let mut checks = BTreeMap::new();
    let mut alerts = Vec::new();
    let mut has_alert = false;
    let mut has_degraded = false;

    let expected_ds = sorted_unique(cfg.expected_ds.clone());
    let expected_ns = sorted_unique(cfg.expected_ns.clone());
    let expected_mx = sorted_unique(cfg.expected_mx.clone());

    // 1. Parent DS check (registrar DS pin + DNSSEC AD=true)
    let ds = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &cfg.domain,
        "DS",
        DNS_TYPE_DS,
        normalize_ds_record,
    )
    .await
    {
        DohQueryOutcome::Agreed(vals) => {
            if vals.is_empty() || (!expected_ds.is_empty() && vals != expected_ds) {
                has_alert = true;
                checks.insert("ds".to_string(), "alert".to_string());
                alerts.push("DS: DNSSEC DS pin mismatch".to_string());
            } else {
                checks.insert("ds".to_string(), "ok".to_string());
            }
            vals
        }
        DohQueryOutcome::Alert(msg) => {
            has_alert = true;
            checks.insert("ds".to_string(), "alert".to_string());
            alerts.push(format!("DS: {msg}"));
            Vec::new()
        }
        DohQueryOutcome::Degraded => {
            has_degraded = true;
            checks.insert("ds".to_string(), "degraded".to_string());
            Vec::new()
        }
    };

    // 2. Authoritative NS check (registrar NS pin + DNSSEC AD=true)
    let ns = match query_doh_multi(client, &cfg.doh_urls, &cfg.domain, "NS", DNS_TYPE_NS, |s| {
        let n = normalize_dns_name(s);
        if n.is_empty() { None } else { Some(n) }
    })
    .await
    {
        DohQueryOutcome::Agreed(vals) => {
            if !expected_ns.is_empty() && vals != expected_ns {
                has_alert = true;
                checks.insert("ns".to_string(), "alert".to_string());
                alerts.push("NS: Registrar NS pin mismatch".to_string());
            } else {
                checks.insert("ns".to_string(), "ok".to_string());
            }
            vals
        }
        DohQueryOutcome::Alert(msg) => {
            has_alert = true;
            checks.insert("ns".to_string(), "alert".to_string());
            alerts.push(format!("NS: {msg}"));
            Vec::new()
        }
        DohQueryOutcome::Degraded => {
            has_degraded = true;
            checks.insert("ns".to_string(), "degraded".to_string());
            Vec::new()
        }
    };

    // 3. MX check (no rogue plaintext MX injection)
    let mx = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &cfg.domain,
        "MX",
        DNS_TYPE_MX,
        normalize_mx_host,
    )
    .await
    {
        DohQueryOutcome::Agreed(vals) => {
            if !expected_mx.is_empty() && vals != expected_mx {
                has_alert = true;
                checks.insert("mx".to_string(), "alert".to_string());
                alerts.push("MX: DNS MX pin mismatch".to_string());
            } else {
                checks.insert("mx".to_string(), "ok".to_string());
            }
            vals
        }
        DohQueryOutcome::Alert(msg) => {
            has_alert = true;
            checks.insert("mx".to_string(), "alert".to_string());
            alerts.push(format!("MX: {msg}"));
            Vec::new()
        }
        DohQueryOutcome::Degraded => {
            has_degraded = true;
            checks.insert("mx".to_string(), "degraded".to_string());
            Vec::new()
        }
    };

    // 4. Per-MX and Edge DANE TLSA 3 1 1 checks
    let mut mx_tlsa = BTreeMap::new();
    let mut tlsa_alert = false;
    let mut tlsa_degraded = false;
    for host in &expected_mx {
        let qname = format!("_25._tcp.{host}");
        match query_doh_multi(
            client,
            &cfg.doh_urls,
            &qname,
            "TLSA",
            DNS_TYPE_TLSA,
            parse_tlsa_311_digest,
        )
        .await
        {
            DohQueryOutcome::Agreed(vals) => {
                if vals.is_empty() {
                    tlsa_alert = true;
                    alerts.push(format!("TLSA: missing _25._tcp.{host} TLSA 3 1 1"));
                }
                mx_tlsa.insert(host.clone(), vals);
            }
            DohQueryOutcome::Alert(msg) => {
                tlsa_alert = true;
                alerts.push(format!("TLSA: {msg}"));
            }
            DohQueryOutcome::Degraded => {
                tlsa_degraded = true;
            }
        }
    }
    let edge_qname = format!("_443._tcp.{}", cfg.domain);
    let edge_tlsa = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &edge_qname,
        "TLSA",
        DNS_TYPE_TLSA,
        parse_tlsa_311_digest,
    )
    .await
    {
        DohQueryOutcome::Agreed(vals) => {
            if vals.is_empty() {
                tlsa_alert = true;
                alerts.push(format!("TLSA: missing {edge_qname} TLSA 3 1 1"));
            }
            vals
        }
        DohQueryOutcome::Alert(msg) => {
            tlsa_alert = true;
            alerts.push(format!("TLSA: {msg}"));
            Vec::new()
        }
        DohQueryOutcome::Degraded => {
            tlsa_degraded = true;
            Vec::new()
        }
    };
    if tlsa_alert {
        has_alert = true;
        checks.insert("tlsa".to_string(), "alert".to_string());
    } else if tlsa_degraded {
        has_degraded = true;
        checks.insert("tlsa".to_string(), "degraded".to_string());
    } else {
        checks.insert("tlsa".to_string(), "ok".to_string());
    }

    // 5. MTA-STS policy check (_mta-sts TXT id + HTTPS policy file)
    let mut mta_sts_mode = String::new();
    let mut mta_sts_max_age = 0u64;
    let mut mta_sts_mx = Vec::new();
    let mut mta_sts_sha256 = String::new();
    let mut mta_sts_alert = false;
    let mut mta_sts_degraded = false;
    let mut well_known = BTreeMap::new();

    let mta_sts_txt_qname = format!("_mta-sts.{}", cfg.domain);
    let mta_sts_id = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &mta_sts_txt_qname,
        "TXT",
        DNS_TYPE_TXT,
        parse_mta_sts_txt_id,
    )
    .await
    {
        DohQueryOutcome::Agreed(vals) => {
            if let Some(first) = vals.first() {
                first.clone()
            } else {
                mta_sts_alert = true;
                alerts.push("MTA-STS: missing or invalid _mta-sts TXT record".to_string());
                String::new()
            }
        }
        DohQueryOutcome::Alert(msg) => {
            mta_sts_alert = true;
            alerts.push(format!("MTA-STS: {msg}"));
            String::new()
        }
        DohQueryOutcome::Degraded => {
            mta_sts_degraded = true;
            String::new()
        }
    };

    match fetch_bounded_http_body(client, &cfg.mta_sts_url).await {
        Ok((status_code, body)) if (200..300).contains(&status_code) => {
            let digest = sha256_hex(&body);
            mta_sts_sha256 = digest.clone();
            well_known.insert("mta-sts.txt".to_string(), format!("{status_code}:{digest}"));
            let body_str = String::from_utf8_lossy(&body);
            let (mode, policy_mx, max_age) = parse_mta_sts_policy(&body_str);
            mta_sts_mode = mode.clone();
            mta_sts_max_age = max_age;
            mta_sts_mx = policy_mx.clone();
            if mode != "enforce"
                || (!expected_mx.is_empty() && policy_mx != expected_mx)
                || max_age < 86_400
            {
                mta_sts_alert = true;
                alerts.push("MTA-STS: policy mismatch or weakened mode".to_string());
            }
        }
        Ok((status_code, body)) => {
            let digest = sha256_hex(&body);
            well_known.insert("mta-sts.txt".to_string(), format!("{status_code}:{digest}"));
            mta_sts_degraded = true;
        }
        Err(_) => {
            well_known.insert("mta-sts.txt".to_string(), "err".to_string());
            mta_sts_degraded = true;
        }
    }

    if mta_sts_alert {
        has_alert = true;
        checks.insert("mta_sts".to_string(), "alert".to_string());
    } else if mta_sts_degraded {
        has_degraded = true;
        checks.insert("mta_sts".to_string(), "degraded".to_string());
    } else {
        checks.insert("mta_sts".to_string(), "ok".to_string());
    }

    // 6. DNS mail & CA policy records (CAA, SPF, DMARC, TLS-RPT)
    let mut policies_alert = false;
    let mut policies_degraded = false;

    let caa = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &cfg.domain,
        "CAA",
        DNS_TYPE_CAA,
        normalize_caa_record,
    )
    .await
    {
        DohQueryOutcome::Agreed(vals) => vals,
        DohQueryOutcome::Alert(msg) => {
            policies_alert = true;
            alerts.push(format!("CAA: {msg}"));
            Vec::new()
        }
        DohQueryOutcome::Degraded => {
            policies_degraded = true;
            Vec::new()
        }
    };

    let spf = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &cfg.domain,
        "TXT",
        DNS_TYPE_TXT,
        parse_spf_txt,
    )
    .await
    {
        DohQueryOutcome::Agreed(vals) => vals,
        DohQueryOutcome::Alert(msg) => {
            policies_alert = true;
            alerts.push(format!("SPF: {msg}"));
            Vec::new()
        }
        DohQueryOutcome::Degraded => {
            policies_degraded = true;
            Vec::new()
        }
    };

    let dmarc_qname = format!("_dmarc.{}", cfg.domain);
    let dmarc = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &dmarc_qname,
        "TXT",
        DNS_TYPE_TXT,
        parse_dmarc_txt,
    )
    .await
    {
        DohQueryOutcome::Agreed(vals) => vals,
        DohQueryOutcome::Alert(msg) => {
            policies_alert = true;
            alerts.push(format!("DMARC: {msg}"));
            Vec::new()
        }
        DohQueryOutcome::Degraded => {
            policies_degraded = true;
            Vec::new()
        }
    };

    let tls_rpt_qname = format!("_smtp._tls.{}", cfg.domain);
    let tls_rpt = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &tls_rpt_qname,
        "TXT",
        DNS_TYPE_TXT,
        parse_tls_rpt_txt,
    )
    .await
    {
        DohQueryOutcome::Agreed(vals) => vals,
        DohQueryOutcome::Alert(msg) => {
            policies_alert = true;
            alerts.push(format!("TLS-RPT: {msg}"));
            Vec::new()
        }
        DohQueryOutcome::Degraded => {
            policies_degraded = true;
            Vec::new()
        }
    };

    if policies_alert {
        has_alert = true;
        checks.insert("policies".to_string(), "alert".to_string());
    } else if policies_degraded {
        has_degraded = true;
        checks.insert("policies".to_string(), "degraded".to_string());
    } else {
        checks.insert("policies".to_string(), "ok".to_string());
    }

    // 7. /.well-known/* and /canary/current.md deterministic digest tracking
    if cfg.check_well_known && !cfg.site_base_url.is_empty() {
        let base = cfg.site_base_url.trim_end_matches('/').to_string();
        let mut join_set = tokio::task::JoinSet::new();
        for &(key, path) in TRACKED_WELL_KNOWN_PATHS {
            let http = client.clone();
            let url = format!("{base}{path}");
            join_set.spawn(async move {
                let res = fetch_bounded_http_body(&http, &url).await;
                (key, res)
            });
        }
        let mut well_known_degraded = false;
        while let Some(joined) = join_set.join_next().await {
            let Ok((key, outcome)) = joined else {
                well_known_degraded = true;
                continue;
            };
            match outcome {
                Ok((status_code, body)) if status_code == 200 => {
                    if key == "elektrine-build.json" {
                        match digest_elektrine_build_json(&body) {
                            Ok(digest) => {
                                well_known.insert(key.to_string(), format!("200:{digest}"));
                            }
                            Err(_) => {
                                well_known.insert(key.to_string(), "200:invalid_json".to_string());
                                well_known_degraded = true;
                            }
                        }
                    } else {
                        let digest = sha256_hex(&body);
                        well_known.insert(key.to_string(), format!("200:{digest}"));
                    }
                }
                Ok((status_code, body)) => {
                    let digest = sha256_hex(&body);
                    well_known.insert(key.to_string(), format!("{status_code}:{digest}"));
                    well_known_degraded = true;
                }
                Err(_) => {
                    well_known.insert(key.to_string(), "err".to_string());
                    well_known_degraded = true;
                }
            }
        }
        if well_known_degraded || mta_sts_degraded {
            has_degraded = true;
            checks.insert("well_known".to_string(), "degraded".to_string());
        } else {
            checks.insert("well_known".to_string(), "ok".to_string());
        }
    }

    let status = if has_alert {
        "alert"
    } else if has_degraded {
        "degraded"
    } else {
        "ok"
    }
    .to_string();

    let mut obs = DnsWitnessObservation {
        version: DNS_WITNESS_VERSION.to_string(),
        witness_name: witness_name.to_string(),
        witness_pubkey_b64: pubkey_b64,
        domain: cfg.domain.clone(),
        checked_at: now_secs,
        status,
        ds,
        ns,
        mx,
        mx_tlsa,
        edge_tlsa,
        mta_sts_mode,
        mta_sts_max_age,
        mta_sts_id,
        mta_sts_mx,
        mta_sts_sha256,
        caa,
        spf,
        dmarc,
        tls_rpt,
        well_known,
        checks,
        alerts,
        signature_b64: String::new(),
        rekor_anchor: None,
    };
    sign_dns_witness_observation(&mut obs, signing_key);
    obs
}

/// Computes a deterministic SHA-256 hex digest of an observation's witnessed
/// state excluding `checked_at` and `signature_b64`, so identical sweeps do
/// not re-submit duplicate entries to Sigstore Rekor.
pub fn observation_state_sha256(obs: &DnsWitnessObservation) -> String {
    let mut normalized = obs.clone();
    normalized.checked_at = 0;
    normalized.signature_b64.clear();
    normalized.rekor_anchor = None;
    let payload = canonical_dns_witness_payload(&normalized);
    sha256_hex(payload.as_bytes())
}

/// Encodes a 32-byte Ed25519 verifying key as standard RFC 8410 SPKI PEM.
pub fn ed25519_spki_pem(verifying_key: &VerifyingKey) -> String {
    const ED25519_SPKI_PREFIX: [u8; 12] = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    let mut der = Vec::with_capacity(44);
    der.extend_from_slice(&ED25519_SPKI_PREFIX);
    der.extend_from_slice(verifying_key.as_bytes());
    let b64 = BASE64.encode(&der);
    format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
}

/// Computes DSSE v1 Pre-Authentication Encoding (PAE) bytes.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + payload_type.len() + payload.len());
    out.extend_from_slice(
        format!(
            "DSSEv1 {} {} {} ",
            payload_type.len(),
            payload_type,
            payload.len()
        )
        .as_bytes(),
    );
    out.extend_from_slice(payload);
    out
}

/// Builds a Sigstore Rekor `dsse` v0.0.1 submission payload containing the
/// full canonical `dns-witness-v2` observation signed by the SEV-SNP witness's
/// Ed25519 key.
pub fn build_rekor_dsse_request(
    obs: &DnsWitnessObservation,
    signing_key: &SigningKey,
) -> serde_json::Value {
    let payload = canonical_dns_witness_payload(obs);
    let pae = dsse_pae(REKOR_DSSE_PAYLOAD_TYPE, payload.as_bytes());
    let sig = signing_key.sign(&pae);
    let sig_b64 = BASE64.encode(&sig.to_bytes());
    let pub_pem = ed25519_spki_pem(&signing_key.verifying_key());
    let pub_pem_b64 = BASE64.encode(pub_pem.as_bytes());

    let envelope_json = serde_json::json!({
        "payloadType": REKOR_DSSE_PAYLOAD_TYPE,
        "payload": BASE64.encode(payload.as_bytes()),
        "signatures": [{"sig": sig_b64}],
    })
    .to_string();

    serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": {
            "proposedContent": {
                "envelope": envelope_json,
                "verifiers": [pub_pem_b64],
            }
        }
    })
}

fn rekor_search_url(rekor_base: &str, log_index: i64) -> String {
    if rekor_base == DEFAULT_REKOR_URL {
        format!("https://search.sigstore.dev/?logIndex={log_index}")
    } else {
        format!("{rekor_base}/api/v1/log/entries?logIndex={log_index}")
    }
}

/// Anchors a signed `DnsWitnessObservation` directly to Sigstore Rekor from
/// inside the SEV-SNP witness enclave, independently of Elektrine's main
/// control plane.
pub async fn anchor_observation_to_rekor(
    client: &reqwest::Client,
    rekor_url: &str,
    obs: &DnsWitnessObservation,
    signing_key: &SigningKey,
) -> Result<RekorAnchorReceipt, String> {
    let base = rekor_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err("empty rekor_url".to_string());
    }
    let endpoint = format!("{base}/api/v1/log/entries");
    let state_sha256 = observation_state_sha256(obs);
    let body = build_rekor_dsse_request(obs, signing_key);

    let resp = client
        .post(&endpoint)
        .header("Accept", "application/json")
        .header("Content-Type", "application/json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("rekor request failed: {e}"))?;

    let status = resp.status();
    let resp_bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("rekor read body failed: {e}"))?;

    if !status.is_success() {
        return Err(format!("rekor HTTP {}", status.as_u16()));
    }

    let parsed: serde_json::Value =
        serde_json::from_slice(&resp_bytes).map_err(|_| "malformed rekor response".to_string())?;
    let Some(map) = parsed.as_object() else {
        return Err("unexpected rekor response shape".to_string());
    };
    let Some((uuid, entry)) = map.iter().next() else {
        return Err("empty rekor response".to_string());
    };
    let log_index = entry
        .get("logIndex")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "missing logIndex".to_string())?;
    let log_id = entry
        .get("logID")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing logID".to_string())?
        .to_string();
    let integrated_time = entry
        .get("integratedTime")
        .and_then(|v| v.as_i64())
        .ok_or_else(|| "missing integratedTime".to_string())?;

    Ok(RekorAnchorReceipt {
        rekor_url: base.to_string(),
        entry_uuid: uuid.clone(),
        log_index,
        log_id,
        integrated_time,
        state_sha256,
        search_url: rekor_search_url(base, log_index),
    })
}

/// Stateful helper used by `spawn_dns_witness_loop` to anchor changed or
/// alerted observations directly to Sigstore Rekor with deduplication and
/// backoff.
#[derive(Default)]
pub struct RekorAnchorState {
    pub last_receipt: Option<RekorAnchorReceipt>,
    pub last_anchored_at: Option<std::time::Instant>,
    pub last_attempt_at: Option<std::time::Instant>,
}

impl RekorAnchorState {
    pub async fn maybe_anchor(
        &mut self,
        client: &reqwest::Client,
        cfg: &DnsWitnessConfig,
        obs: &mut DnsWitnessObservation,
        signing_key: &SigningKey,
    ) {
        if !cfg.rekor_enabled || obs.status == "degraded" {
            obs.rekor_anchor = self.last_receipt.clone();
            return;
        }
        let state_sha = observation_state_sha256(obs);
        let now = std::time::Instant::now();
        let state_changed = self
            .last_receipt
            .as_ref()
            .map(|r| r.state_sha256 != state_sha)
            .unwrap_or(true);
        let heartbeat_due = self
            .last_anchored_at
            .map(|t| now.saturating_duration_since(t) >= cfg.rekor_heartbeat_interval)
            .unwrap_or(true);
        let retry_cooldown_ok = self
            .last_attempt_at
            .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(60))
            .unwrap_or(true);

        if (state_changed || heartbeat_due) && retry_cooldown_ok {
            self.last_attempt_at = Some(now);
            match anchor_observation_to_rekor(client, &cfg.rekor_url, obs, signing_key).await {
                Ok(receipt) => {
                    eprintln!(
                        "dns-witness '{}' anchored {} state {} directly to Rekor (logIndex={})",
                        obs.witness_name,
                        obs.domain,
                        &receipt.state_sha256[..12],
                        receipt.log_index
                    );
                    self.last_receipt = Some(receipt.clone());
                    self.last_anchored_at = Some(now);
                    obs.rekor_anchor = Some(receipt);
                    return;
                }
                Err(err) => {
                    eprintln!(
                        "warning: dns-witness '{}' direct Rekor anchor failed: {err}",
                        obs.witness_name
                    );
                }
            }
        }
        obs.rekor_anchor = self.last_receipt.clone();
    }
}

async fn fetch_bounded_http_body(
    client: &reqwest::Client,
    url: &str,
) -> Result<(u16, Vec<u8>), String> {
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|_| "http_request_failed".to_string())?;
    let status = resp.status().as_u16();
    let mut out = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "http_body_read_failed".to_string())?
    {
        if out.len().saturating_add(chunk.len()) > WELL_KNOWN_MAX_BODY_BYTES {
            return Err("body_too_large".to_string());
        }
        out.extend_from_slice(&chunk);
    }
    Ok((status, out))
}

pub fn build_dns_witness_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("elektrine-kt-dns-witness/2.0")
        .build()
        .map_err(|e| format!("failed to build dns-witness HTTP client: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, http::Uri, routing::get};
    use std::collections::HashMap;
    use tokio::net::TcpListener;

    async fn spawn_mock_dns_and_sts(
        ds_val: String,
        ns_vals: Vec<String>,
        mx_vals: Vec<String>,
        mta_sts_body: String,
    ) -> (String, String, String) {
        let app = Router::new()
            .route(
                "/doh",
                get({
                    let ds_val = ds_val.clone();
                    let ns_vals = ns_vals.clone();
                    let mx_vals = mx_vals.clone();
                    move |uri: Uri| {
                        let ds_val = ds_val.clone();
                        let ns_vals = ns_vals.clone();
                        let mx_vals = mx_vals.clone();
                        async move {
                            let q: HashMap<String, String> = uri
                                .query()
                                .unwrap_or("")
                                .split('&')
                                .filter_map(|pair| pair.split_once('='))
                                .map(|(k, v)| (k.to_string(), v.to_string()))
                                .collect();
                            let name = q.get("name").cloned().unwrap_or_default();
                            let rtype = q.get("type").cloned().unwrap_or_default();
                            let mut answers = Vec::new();
                            match (name.as_str(), rtype.as_str()) {
                                ("elektrine.com", "DS") => answers.push(serde_json::json!({
                                    "type": DNS_TYPE_DS,
                                    "data": ds_val
                                })),
                                ("elektrine.com", "NS") => {
                                    for n in ns_vals {
                                        answers.push(serde_json::json!({
                                            "type": DNS_TYPE_NS,
                                            "data": n
                                        }));
                                    }
                                }
                                ("elektrine.com", "MX") => {
                                    for m in mx_vals {
                                        answers.push(serde_json::json!({
                                            "type": DNS_TYPE_MX,
                                            "data": m
                                        }));
                                    }
                                }
                                ("_25._tcp.mx.elektrine.com", "TLSA") => {
                                    answers.push(serde_json::json!({
                                        "type": DNS_TYPE_TLSA,
                                        "data": format!("3 1 1 {}", "11".repeat(32))
                                    }));
                                }
                                ("_25._tcp.mx2.elektrine.com", "TLSA") => {
                                    answers.push(serde_json::json!({
                                        "type": DNS_TYPE_TLSA,
                                        "data": format!("3 1 1 {}", "22".repeat(32))
                                    }));
                                }
                                ("_443._tcp.elektrine.com", "TLSA") => {
                                    answers.push(serde_json::json!({
                                        "type": DNS_TYPE_TLSA,
                                        "data": format!("3 1 1 {}", "33".repeat(32))
                                    }));
                                }
                                ("_mta-sts.elektrine.com", "TXT") => {
                                    answers.push(serde_json::json!({
                                        "type": DNS_TYPE_TXT,
                                        "data": "\"v=STSv1; id=2026122101\""
                                    }));
                                }
                                ("elektrine.com", "CAA") => {
                                    answers.push(serde_json::json!({
                                        "type": DNS_TYPE_CAA,
                                        "data": "0 issue \"letsencrypt.org\""
                                    }));
                                }
                                ("elektrine.com", "TXT") => {
                                    answers.push(serde_json::json!({
                                        "type": DNS_TYPE_TXT,
                                        "data": "\"v=spf1 mx -all\""
                                    }));
                                }
                                ("_dmarc.elektrine.com", "TXT") => {
                                    answers.push(serde_json::json!({
                                        "type": DNS_TYPE_TXT,
                                        "data": "\"v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s\""
                                    }));
                                }
                                ("_smtp._tls.elektrine.com", "TXT") => {
                                    answers.push(serde_json::json!({
                                        "type": DNS_TYPE_TXT,
                                        "data": "\"v=TLSRPTv1; rua=mailto:postmaster@elektrine.com\""
                                    }));
                                }
                                _ => {}
                            }
                            axum::Json(serde_json::json!({
                                "Status": 0,
                                "AD": true,
                                "Answer": answers
                            }))
                        }
                    }
                }),
            )
            .route(
                "/mta-sts",
                get(move || {
                    let body = mta_sts_body.clone();
                    async move { body }
                }),
            )
            .route(
                "/.well-known/elektrine-build.json",
                get(|| async {
                    let ts = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap()
                        .as_nanos();
                    axum::Json(serde_json::json!({
                        "version": "0.1.0",
                        "manifest_sha256": "abcd1234",
                        "kt": {"timestamp": ts, "size": 999}
                    }))
                }),
            )
            .route(
                "/.well-known/elektrine-continuity.json",
                get(|| async { "{\"version\":\"v1\"}" }),
            )
            .route(
                "/.well-known/ohttp-gateway",
                get(|| async { "ohttp-key-bytes" }),
            )
            .route(
                "/.well-known/private-token-issuer-directory",
                get(|| async { "{\"token-keys\":[]}" }),
            )
            .route(
                "/.well-known/security.txt",
                get(|| async { "Contact: mailto:security@elektrine.com\n" }),
            )
            .route("/.well-known/_arblarg", get(|| async { "arblarg-v1" }))
            .route(
                "/.well-known/autoconfig/mail/config-v1.1.xml",
                get(|| async { "<clientConfig version=\"1.1\"/>" }),
            )
            .route(
                "/.well-known/host-meta",
                get(|| async { "<?xml version=\"1.0\"?><XRD/>" }),
            )
            .route(
                "/.well-known/nodeinfo",
                get(|| async { "{\"links\":[]}" }),
            )
            .route("/canary/current.md", get(|| async { "# Elektrine Canary\n" }));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (
            format!("http://{addr}/doh"),
            format!("http://{addr}/mta-sts"),
            format!("http://{addr}"),
        )
    }

    #[tokio::test]
    async fn signed_dns_witness_sweep_verifies_and_detects_registrar_ds_swap() {
        let sk = SigningKey::from_bytes(&[0x7Au8; 32]);
        let vk = sk.verifying_key();
        let client = build_dns_witness_http_client(Duration::from_secs(3)).unwrap();

        let (doh_ok_1, sts_ok, site_ok) = spawn_mock_dns_and_sts(
            DEFAULT_PINNED_DS.to_string(),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            "version: STSv1\nmode: enforce\nmx: mx.elektrine.com\nmx: mx2.elektrine.com\nmax_age: 604800\n"
                .into(),
        )
        .await;
        let (doh_ok_2, _, _) = spawn_mock_dns_and_sts(
            DEFAULT_PINNED_DS.to_string(),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            "version: STSv1\nmode: enforce\nmx: mx.elektrine.com\nmx: mx2.elektrine.com\nmax_age: 604800\n"
                .into(),
        )
        .await;

        let cfg = DnsWitnessConfig {
            doh_urls: vec![doh_ok_1, doh_ok_2],
            mta_sts_url: sts_ok,
            site_base_url: site_ok,
            ..DnsWitnessConfig::default()
        };

        let obs = run_dns_witness_sweep(&client, &cfg, "node1.nodes.elektrine.com", &sk).await;
        assert_eq!(obs.version, DNS_WITNESS_VERSION);
        assert_eq!(obs.status, "ok");
        assert!(obs.alerts.is_empty());
        assert_eq!(obs.mta_sts_max_age, 604_800);
        assert_eq!(obs.mta_sts_id, "2026122101");
        assert_eq!(
            obs.mta_sts_mx,
            vec![
                "mx.elektrine.com".to_string(),
                "mx2.elektrine.com".to_string()
            ]
        );
        assert_eq!(obs.mta_sts_sha256.len(), 64);
        assert_eq!(obs.caa, vec!["0 issue \"letsencrypt.org\"".to_string()]);
        assert_eq!(obs.spf, vec!["v=spf1 mx -all".to_string()]);
        assert_eq!(
            obs.dmarc,
            vec!["v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s".to_string()]
        );
        assert_eq!(
            obs.tls_rpt,
            vec!["v=TLSRPTv1; rua=mailto:postmaster@elektrine.com".to_string()]
        );
        assert_eq!(obs.well_known.len(), 11);
        assert!(obs.well_known["security.txt"].starts_with("200:"));
        assert!(obs.well_known["elektrine-build.json"].starts_with("200:"));
        verify_dns_witness_observation(&obs, &vk).unwrap();

        // Second sweep must yield the exact same elektrine-build.json digest even though `kt.timestamp` changed.
        let obs2 = run_dns_witness_sweep(&client, &cfg, "node1.nodes.elektrine.com", &sk).await;
        assert_eq!(
            obs.well_known["elektrine-build.json"],
            obs2.well_known["elektrine-build.json"]
        );

        // Tampering with signed status, policy, or well-known digest must fail verification.
        let mut tampered = obs.clone();
        tampered.status = "alert".to_string();
        assert!(verify_dns_witness_observation(&tampered, &vk).is_err());

        let mut tampered_wk = obs.clone();
        tampered_wk
            .well_known
            .insert("security.txt".to_string(), "200:deadbeef".to_string());
        assert!(verify_dns_witness_observation(&tampered_wk, &vk).is_err());

        let mut tampered_caa = obs.clone();
        tampered_caa.caa = vec!["0 issue \"evil-ca.example\"".to_string()];
        assert!(verify_dns_witness_observation(&tampered_caa, &vk).is_err());

        // Registrar DS swap produces a signed `alert` observation.
        let (doh_bad_1, sts_bad, site_bad) = spawn_mock_dns_and_sts(
            format!("99999 13 2 {}", "aa".repeat(32)),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            "version: STSv1\nmode: enforce\nmx: mx.elektrine.com\nmx: mx2.elektrine.com\nmax_age: 604800\n"
                .into(),
        )
        .await;
        let (doh_bad_2, _, _) = spawn_mock_dns_and_sts(
            format!("99999 13 2 {}", "aa".repeat(32)),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            "version: STSv1\nmode: enforce\nmx: mx.elektrine.com\nmx: mx2.elektrine.com\nmax_age: 604800\n"
                .into(),
        )
        .await;
        let bad_cfg = DnsWitnessConfig {
            doh_urls: vec![doh_bad_1, doh_bad_2],
            mta_sts_url: sts_bad,
            site_base_url: site_bad,
            ..DnsWitnessConfig::default()
        };
        let bad_obs =
            run_dns_witness_sweep(&client, &bad_cfg, "node1.nodes.elektrine.com", &sk).await;
        assert_eq!(bad_obs.status, "alert");
        assert!(
            bad_obs
                .alerts
                .iter()
                .any(|a| a.contains("DNSSEC DS pin mismatch"))
        );
        verify_dns_witness_observation(&bad_obs, &vk).unwrap();
    }

    #[test]
    fn parses_caa_rfc3597_and_mta_sts_txt_and_verifies_v1_compat() {
        // RFC 3597 CAA: flags=0, tag_len=5 ("issue"), value="letsencrypt.org"
        let rfc3597 = "\\# 22 000569737375656c657473656e63727970742e6f7267";
        assert_eq!(
            normalize_caa_record(rfc3597).as_deref(),
            Some("0 issue \"letsencrypt.org\"")
        );
        assert_eq!(
            parse_mta_sts_txt_id("\"v=STSv1; \" \"id=2026122101\"").as_deref(),
            Some("2026122101")
        );

        let sk = SigningKey::from_bytes(&[0x42u8; 32]);
        let vk = sk.verifying_key();
        let mut v1 = DnsWitnessObservation {
            version: DNS_WITNESS_VERSION_V1.to_string(),
            witness_name: "node1.nodes.elektrine.com".to_string(),
            witness_pubkey_b64: BASE64.encode(vk.as_bytes()),
            domain: "elektrine.com".to_string(),
            checked_at: 1_760_000_000,
            status: "ok".to_string(),
            ds: vec![DEFAULT_PINNED_DS.to_string()],
            ns: vec!["ns1.elektrine.com".to_string()],
            mx: vec!["mx.elektrine.com".to_string()],
            mx_tlsa: BTreeMap::new(),
            edge_tlsa: vec![],
            mta_sts_mode: "enforce".to_string(),
            mta_sts_max_age: 604_800,
            mta_sts_id: String::new(),
            mta_sts_mx: vec![],
            mta_sts_sha256: String::new(),
            caa: vec![],
            spf: vec![],
            dmarc: vec![],
            tls_rpt: vec![],
            well_known: BTreeMap::new(),
            checks: BTreeMap::new(),
            alerts: vec![],
            signature_b64: String::new(),
            rekor_anchor: None,
        };
        sign_dns_witness_observation(&mut v1, &sk);
        verify_dns_witness_observation(&v1, &vk).unwrap();
    }

    #[tokio::test]
    async fn anchors_changed_dns_witness_v2_directly_to_rekor_and_deduplicates() {
        use axum::routing::post;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let sk = SigningKey::from_bytes(&[0x55u8; 32]);
        let vk = sk.verifying_key();
        let client = build_dns_witness_http_client(Duration::from_secs(3)).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let expected_pem_b64 = BASE64.encode(ed25519_spki_pem(&vk).as_bytes());

        let rekor_app = Router::new().route(
            "/api/v1/log/entries",
            post({
                let hits = hits.clone();
                let expected_pem_b64 = expected_pem_b64.clone();
                move |axum::Json(body): axum::Json<serde_json::Value>| {
                    let hits = hits.clone();
                    let expected_pem_b64 = expected_pem_b64.clone();
                    async move {
                        let n = hits.fetch_add(1, Ordering::SeqCst) as i64 + 1;
                        assert_eq!(body["kind"], "dsse");
                        assert_eq!(body["apiVersion"], "0.0.1");
                        assert_eq!(
                            body["spec"]["proposedContent"]["verifiers"][0],
                            expected_pem_b64
                        );
                        let env_str = body["spec"]["proposedContent"]["envelope"]
                            .as_str()
                            .unwrap();
                        let env: serde_json::Value = serde_json::from_str(env_str).unwrap();
                        assert_eq!(env["payloadType"], REKOR_DSSE_PAYLOAD_TYPE);
                        let payload_bytes = BASE64
                            .decode(env["payload"].as_str().unwrap().as_bytes())
                            .unwrap();
                        let sig_bytes = BASE64
                            .decode(env["signatures"][0]["sig"].as_str().unwrap().as_bytes())
                            .unwrap();
                        let pae = dsse_pae(REKOR_DSSE_PAYLOAD_TYPE, &payload_bytes);
                        let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();
                        vk.verify_strict(&pae, &Signature::from_bytes(&sig_arr))
                            .unwrap();

                        axum::Json(serde_json::json!({
                            format!("uuid-{n}"): {
                                "logIndex": 1000 + n,
                                "logID": "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d",
                                "integratedTime": 1_797_900_000 + n
                            }
                        }))
                    }
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, rekor_app).await;
        });

        let cfg = DnsWitnessConfig {
            rekor_enabled: true,
            rekor_url: format!("http://{addr}"),
            rekor_heartbeat_interval: Duration::from_secs(86_400),
            ..DnsWitnessConfig::default()
        };

        let mut obs1 = DnsWitnessObservation {
            version: DNS_WITNESS_VERSION.to_string(),
            witness_name: "bg-witness-01.nodes.elektrine.com".to_string(),
            witness_pubkey_b64: BASE64.encode(vk.as_bytes()),
            domain: "elektrine.com".to_string(),
            checked_at: 1_797_900_000,
            status: "ok".to_string(),
            ds: vec![DEFAULT_PINNED_DS.to_string()],
            ns: vec!["ns1.elektrine.com".to_string()],
            mx: vec!["mx.elektrine.com".to_string()],
            mx_tlsa: BTreeMap::new(),
            edge_tlsa: vec![],
            mta_sts_mode: "enforce".to_string(),
            mta_sts_max_age: 604_800,
            mta_sts_id: "2026122101".to_string(),
            mta_sts_mx: vec!["mx.elektrine.com".to_string()],
            mta_sts_sha256: "11".repeat(32),
            caa: vec!["0 issue \"letsencrypt.org\"".to_string()],
            spf: vec!["v=spf1 mx -all".to_string()],
            dmarc: vec!["v=DMARC1; p=reject".to_string()],
            tls_rpt: vec!["v=TLSRPTv1; rua=mailto:postmaster@elektrine.com".to_string()],
            well_known: BTreeMap::from([(
                "security.txt".to_string(),
                format!("200:{}", "22".repeat(32)),
            )]),
            checks: BTreeMap::new(),
            alerts: vec![],
            signature_b64: String::new(),
            rekor_anchor: None,
        };
        sign_dns_witness_observation(&mut obs1, &sk);

        let mut anchor_state = RekorAnchorState::default();
        anchor_state
            .maybe_anchor(&client, &cfg, &mut obs1, &sk)
            .await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(obs1.rekor_anchor.as_ref().unwrap().log_index, 1001);
        verify_dns_witness_observation(&obs1, &vk).unwrap();

        // Identical state at a later timestamp does not re-submit to Rekor, preserves receipt.
        let mut obs2 = obs1.clone();
        obs2.checked_at += 60;
        obs2.rekor_anchor = None;
        sign_dns_witness_observation(&mut obs2, &sk);
        anchor_state
            .maybe_anchor(&client, &cfg, &mut obs2, &sk)
            .await;
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert_eq!(obs2.rekor_anchor.as_ref().unwrap().log_index, 1001);

        // Changing a /.well-known/* digest triggers a fresh Rekor anchor (after cooldown).
        anchor_state.last_attempt_at = None;
        let mut obs3 = obs2.clone();
        obs3.well_known.insert(
            "security.txt".to_string(),
            format!("200:{}", "99".repeat(32)),
        );
        obs3.rekor_anchor = None;
        sign_dns_witness_observation(&mut obs3, &sk);
        anchor_state
            .maybe_anchor(&client, &cfg, &mut obs3, &sk)
            .await;
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(obs3.rekor_anchor.as_ref().unwrap().log_index, 1002);
    }

    #[tokio::test]
    async fn query_doh_multi_requires_quorum_of_two_independent_agreeing_responders() {
        use axum::http::StatusCode;

        let client = build_dns_witness_http_client(Duration::from_secs(3)).unwrap();
        let (doh_good, _, _) = spawn_mock_dns_and_sts(
            DEFAULT_PINNED_DS.to_string(),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            String::new(),
        )
        .await;

        // Failing responder returning HTTP 500.
        let fail_http_app = Router::new().route("/doh", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }));
        let fail_http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fail_http_url = format!("http://{}/doh", fail_http_listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(fail_http_listener, fail_http_app).await;
        });

        // Failing responder returning DNS SERVFAIL (Status: 2).
        let servfail_app = Router::new().route(
            "/doh",
            get(|| async {
                axum::Json(serde_json::json!({
                    "Status": 2,
                    "AD": false,
                    "Answer": []
                }))
            }),
        );
        let servfail_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let servfail_url = format!("http://{}/doh", servfail_listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(servfail_listener, servfail_app).await;
        });

        // 1. Single responder + HTTP 500 error MUST be Degraded (never Agreed!).
        let res_http_err = query_doh_multi(
            &client,
            &[doh_good.clone(), fail_http_url],
            "elektrine.com",
            "DS",
            DNS_TYPE_DS,
            normalize_ds_record,
        )
        .await;
        assert!(
            matches!(res_http_err, DohQueryOutcome::Degraded),
            "1 agreeing + 1 HTTP 500 must be Degraded, never Agreed"
        );

        // 2. Single responder + SERVFAIL MUST be Degraded (never Agreed!).
        let res_servfail = query_doh_multi(
            &client,
            &[doh_good.clone(), servfail_url],
            "elektrine.com",
            "DS",
            DNS_TYPE_DS,
            normalize_ds_record,
        )
        .await;
        assert!(
            matches!(res_servfail, DohQueryOutcome::Degraded),
            "1 agreeing + 1 SERVFAIL must be Degraded, never Agreed"
        );

        // 3. Duplicate identical URL MUST NOT count as 2 independent responders.
        let res_dup = query_doh_multi(
            &client,
            &[doh_good.clone(), doh_good.clone()],
            "elektrine.com",
            "DS",
            DNS_TYPE_DS,
            normalize_ds_record,
        )
        .await;
        assert!(
            matches!(res_dup, DohQueryOutcome::Degraded),
            "duplicate identical DoH URL must not satisfy quorum"
        );

        // 4. Two independent agreeing responders return Agreed.
        let (doh_good_2, _, _) = spawn_mock_dns_and_sts(
            DEFAULT_PINNED_DS.to_string(),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            String::new(),
        )
        .await;
        let res_quorum = query_doh_multi(
            &client,
            &[doh_good.clone(), doh_good_2],
            "elektrine.com",
            "DS",
            DNS_TYPE_DS,
            normalize_ds_record,
        )
        .await;
        assert!(matches!(res_quorum, DohQueryOutcome::Agreed(_)));

        // 5. Two independent disagreeing responders return Alert (split-view!).
        let (doh_split, _, _) = spawn_mock_dns_and_sts(
            format!("99999 13 2 {}", "bb".repeat(32)),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            String::new(),
        )
        .await;
        let res_split = query_doh_multi(
            &client,
            &[doh_good, doh_split],
            "elektrine.com",
            "DS",
            DNS_TYPE_DS,
            normalize_ds_record,
        )
        .await;
        assert!(matches!(res_split, DohQueryOutcome::Alert(_)));
    }
}
