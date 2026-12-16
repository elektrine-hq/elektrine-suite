use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const DNS_WITNESS_VERSION: &str = "dns-witness-v1";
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
const DNS_TYPE_DS: u16 = 43;
const DNS_TYPE_TLSA: u16 = 52;

#[derive(Clone, Debug)]
pub struct DnsWitnessConfig {
    pub enabled: bool,
    pub domain: String,
    pub expected_ds: Vec<String>,
    pub expected_ns: Vec<String>,
    pub expected_mx: Vec<String>,
    pub doh_urls: Vec<String>,
    pub mta_sts_url: String,
    pub interval: Duration,
    pub timeout: Duration,
}

impl Default for DnsWitnessConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            domain: DEFAULT_DOMAIN.to_string(),
            expected_ds: vec![DEFAULT_PINNED_DS.to_string()],
            expected_ns: DEFAULT_EXPECTED_NS.iter().map(|s| (*s).to_string()).collect(),
            expected_mx: DEFAULT_EXPECTED_MX.iter().map(|s| (*s).to_string()).collect(),
            doh_urls: DEFAULT_DOH_URLS.iter().map(|s| (*s).to_string()).collect(),
            mta_sts_url: format!("https://mta-sts.{DEFAULT_DOMAIN}/.well-known/mta-sts.txt"),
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
        if let Ok(raw) = std::env::var("KT_WITNESS_DNS_INTERVAL_SECS")
            && let Ok(secs) = raw.trim().parse::<u64>()
        {
            cfg.interval = Duration::from_secs(secs.clamp(15, 3600));
        }
        cfg
    }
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
    pub checks: BTreeMap<String, String>,
    pub alerts: Vec<String>,
    pub signature_b64: String,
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
    Some(format!("{} {} {} {digest}", fields[0], fields[1], fields[2]))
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
        if hex.len() == 70 && hex.starts_with("030101") && hex.bytes().all(|b| b.is_ascii_hexdigit())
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

pub fn canonical_dns_witness_payload(obs: &DnsWitnessObservation) -> String {
    let mx_tlsa_str = obs
        .mx_tlsa
        .iter()
        .map(|(h, digests)| format!("{h}={}", digests.join("|")))
        .collect::<Vec<_>>()
        .join(";");
    format!(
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
    )
}

pub fn sign_dns_witness_observation(obs: &mut DnsWitnessObservation, signing_key: &SigningKey) {
    obs.alerts = sorted_unique(std::mem::take(&mut obs.alerts));
    obs.ds = sorted_unique(std::mem::take(&mut obs.ds));
    obs.ns = sorted_unique(std::mem::take(&mut obs.ns));
    obs.mx = sorted_unique(std::mem::take(&mut obs.mx));
    obs.edge_tlsa = sorted_unique(std::mem::take(&mut obs.edge_tlsa));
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
    if obs.version != DNS_WITNESS_VERSION {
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
    let mut agreed: Option<Vec<String>> = None;

    for endpoint in doh_urls {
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
            None => agreed = Some(vals),
            Some(prev) if prev != &vals => {
                return DohQueryOutcome::Alert(format!(
                    "{qname} {qtype}: DNSSEC split-view mismatch across external resolvers"
                ));
            }
            Some(_) => {}
        }
    }

    match agreed {
        Some(vals) => DohQueryOutcome::Agreed(vals),
        None => DohQueryOutcome::Degraded,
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
    let ns = match query_doh_multi(
        client,
        &cfg.doh_urls,
        &cfg.domain,
        "NS",
        DNS_TYPE_NS,
        |s| {
            let n = normalize_dns_name(s);
            if n.is_empty() { None } else { Some(n) }
        },
    )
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

    // 5. MTA-STS policy check
    let mut mta_sts_mode = String::new();
    let mut mta_sts_max_age = 0u64;
    match client.get(&cfg.mta_sts_url).send().await {
        Ok(resp) if resp.status().is_success() => match resp.text().await {
            Ok(body) => {
                let (mode, policy_mx, max_age) = parse_mta_sts_policy(&body);
                mta_sts_mode = mode.clone();
                mta_sts_max_age = max_age;
                if mode != "enforce"
                    || (!expected_mx.is_empty() && policy_mx != expected_mx)
                    || max_age < 86_400
                {
                    has_alert = true;
                    checks.insert("mta_sts".to_string(), "alert".to_string());
                    alerts.push("MTA-STS: policy mismatch or weakened mode".to_string());
                } else {
                    checks.insert("mta_sts".to_string(), "ok".to_string());
                }
            }
            Err(_) => {
                has_degraded = true;
                checks.insert("mta_sts".to_string(), "degraded".to_string());
            }
        },
        _ => {
            has_degraded = true;
            checks.insert("mta_sts".to_string(), "degraded".to_string());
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
        checks,
        alerts,
        signature_b64: String::new(),
    };
    sign_dns_witness_observation(&mut obs, signing_key);
    obs
}

pub fn build_dns_witness_http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("elektrine-kt-dns-witness/1.0")
        .build()
        .map_err(|e| format!("failed to build dns-witness HTTP client: {e}"))
}

#[allow(dead_code)]
fn _hex_unused_guard(b: &[u8]) -> String {
    HEXLOWER.encode(b)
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
    ) -> (String, String) {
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
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}/doh"), format!("http://{addr}/mta-sts"))
    }

    #[tokio::test]
    async fn signed_dns_witness_sweep_verifies_and_detects_registrar_ds_swap() {
        let sk = SigningKey::from_bytes(&[0x7Au8; 32]);
        let vk = sk.verifying_key();
        let client = build_dns_witness_http_client(Duration::from_secs(3)).unwrap();

        let (doh_ok, sts_ok) = spawn_mock_dns_and_sts(
            DEFAULT_PINNED_DS.to_string(),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            "version: STSv1\nmode: enforce\nmx: mx.elektrine.com\nmx: mx2.elektrine.com\nmax_age: 604800\n"
                .into(),
        )
        .await;

        let cfg = DnsWitnessConfig {
            doh_urls: vec![doh_ok.clone(), doh_ok],
            mta_sts_url: sts_ok,
            ..DnsWitnessConfig::default()
        };

        let obs = run_dns_witness_sweep(&client, &cfg, "node1.nodes.elektrine.com", &sk).await;
        assert_eq!(obs.status, "ok");
        assert!(obs.alerts.is_empty());
        assert_eq!(obs.mta_sts_max_age, 604_800);
        verify_dns_witness_observation(&obs, &vk).unwrap();

        // Tampering with signed status or alerts must fail verification.
        let mut tampered = obs.clone();
        tampered.status = "alert".to_string();
        assert!(verify_dns_witness_observation(&tampered, &vk).is_err());

        // Registrar DS swap produces a signed `alert` observation.
        let (doh_bad, sts_bad) = spawn_mock_dns_and_sts(
            format!("99999 13 2 {}", "aa".repeat(32)),
            vec!["ns1.elektrine.com.".into(), "ns2.elektrine.com.".into()],
            vec!["10 mx.elektrine.com.".into(), "20 mx2.elektrine.com.".into()],
            "version: STSv1\nmode: enforce\nmx: mx.elektrine.com\nmx: mx2.elektrine.com\nmax_age: 604800\n"
                .into(),
        )
        .await;
        let bad_cfg = DnsWitnessConfig {
            doh_urls: vec![doh_bad.clone(), doh_bad],
            mta_sts_url: sts_bad,
            ..DnsWitnessConfig::default()
        };
        let bad_obs =
            run_dns_witness_sweep(&client, &bad_cfg, "node1.nodes.elektrine.com", &sk).await;
        assert_eq!(bad_obs.status, "alert");
        assert!(bad_obs.alerts.iter().any(|a| a.contains("DNSSEC DS pin mismatch")));
        verify_dns_witness_observation(&bad_obs, &vk).unwrap();
    }
}
