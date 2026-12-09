use crate::config::TrustedWitnessConfig;
use crate::crypto::b64::*;
use crate::crypto::kdf::{
    DEFAULT_ARGON2_M_KIB, DEFAULT_ARGON2_P, DEFAULT_ARGON2_T, derive_account_key_with_params,
    derive_feature_subkey, derive_srp_secret, derive_vault_kek,
};
use crate::crypto::kt::{
    KT_KIND_PQKEM, KT_KIND_RSA, TrustedWitness, VerifiedCheckpoint, compute_pqkem_kt_fingerprint,
    compute_rsa_kt_fingerprint_from_spki_der, rfc6962_leaf_hash, rfc6962_root_from_leaf_hashes,
    verify_checkpoint_with_witnesses, verify_consistency_from_leaves, verify_consistency_proof,
    verify_inclusion_proof, verify_kt_leaf_with_timestamp,
};
use crate::crypto::pairing::SealedBrowserPayload;
use crate::crypto::srp::{N_LEN, SrpClientSession, get_legacy_n, get_rfc_n, i2osp, srp_m2};
use crate::crypto::vault::{WrappedDek, unwrap_mdk};
use elektrine_core::{XWING_PUBLIC_KEY_LEN, opaque_login_finish, opaque_login_start};
use num_bigint::BigUint;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MAX_API_METADATA_BODY_BYTES: usize = 64 * 1024;
pub const MAX_API_JSON_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_API_EMAIL_DETAIL_BODY_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_API_BINARY_BODY_BYTES: usize = 128 * 1024 * 1024;

fn observed_pq_opaque_pks() -> &'static Mutex<HashMap<String, [u8; XWING_PUBLIC_KEY_LEN]>> {
    static CACHE: OnceLock<Mutex<HashMap<String, [u8; XWING_PUBLIC_KEY_LEN]>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn observed_kt_recipients()
-> &'static Mutex<HashMap<String, crate::keychain::PersistedKtRecipientEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, crate::keychain::PersistedKtRecipientEntry>>> =
        OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn default_pq_opaque_pins_dir() -> &'static Mutex<Option<std::path::PathBuf>> {
    static DIR: OnceLock<Mutex<Option<std::path::PathBuf>>> = OnceLock::new();
    DIR.get_or_init(|| Mutex::new(None))
}

pub fn init_pq_opaque_pins_from_dir(vault_dir: &std::path::Path) -> Result<(), String> {
    let persisted = crate::keychain::load_daemon_pq_opaque_pins(vault_dir)?;
    let mut decoded_map: HashMap<String, [u8; XWING_PUBLIC_KEY_LEN]> = HashMap::new();
    for (base_url, pk_b64) in persisted {
        let raw = BASE64_STANDARD
            .decode(pk_b64.trim())
            .map_err(|e| format!("Corrupted PQ-OPAQUE pin base64 for {base_url}: {e}"))?;
        let arr: [u8; XWING_PUBLIC_KEY_LEN] = raw.try_into().map_err(|_| {
            format!("Corrupted PQ-OPAQUE pin length for {base_url} (expected {XWING_PUBLIC_KEY_LEN} bytes)")
        })?;
        decoded_map.insert(base_url, arr);
    }
    if let Ok(mut dir_guard) = default_pq_opaque_pins_dir().lock() {
        *dir_guard = Some(vault_dir.to_path_buf());
    }
    if let Ok(mut cache) = observed_pq_opaque_pks().lock() {
        for (k, v) in decoded_map {
            cache.entry(k).or_insert(v);
        }
    }
    Ok(())
}

pub async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "response body Content-Length ({cl} bytes) exceeds {max_bytes} byte safety limit"
        ));
    }
    let initial_cap = resp
        .content_length()
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| n.min(max_bytes).min(1024 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("response stream read error: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "response body exceeded {max_bytes} byte safety limit"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub async fn read_bounded_text(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, String> {
    let bytes = read_bounded_bytes(resp, max_bytes).await?;
    String::from_utf8(bytes).map_err(|e| format!("response body is not valid UTF-8: {e}"))
}

pub async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    max_bytes: usize,
) -> Result<T, String> {
    let bytes = read_bounded_bytes(resp, max_bytes).await?;
    serde_json::from_slice(&bytes).map_err(|e| format!("invalid JSON response: {e}"))
}

mod auth;
mod dav_soma;
mod mail;
mod types;

use auth::*;
pub use auth::{
    ParsedRecipientPubKey, extract_recipient_keys_map, parse_recipient_pubkey_entry,
    recipient_key_fingerprint_string,
};
pub use types::*;

#[derive(Clone)]
pub struct ElektrineApiClient {
    base_url: String,
    http: Client,
    tor_proxy: Option<SocketAddr>,
    kt_witnesses: Vec<TrustedWitness>,
    kt_witness_quorum: usize,
    trusted_kt_pubkey_b64: Option<String>,
    trusted_kt_origin: String,
    verified_kt_checkpoint: Option<(u64, String)>,
    trust_state_dir: Option<std::path::PathBuf>,
    refreshed_token: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

fn format_transport_error(
    prefix: &str,
    err: &reqwest::Error,
    tor_proxy: Option<SocketAddr>,
) -> String {
    use std::error::Error as StdError;

    let mut msg = format!("{prefix}: {err}");
    let mut source = err.source();
    while let Some(cause) = source {
        msg.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    if let Some(proxy_addr) = tor_proxy {
        msg.push_str(&format!(" (via Tor SOCKS5 proxy {proxy_addr})"));
    }
    msg
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    stripped
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

fn is_onion_or_i2p_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower.ends_with(".onion") || lower.ends_with(".i2p")
}

pub fn validate_server_url(raw_url: &str, tor_enabled: bool) -> Result<reqwest::Url, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("Server URL must not be empty".to_string());
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(
                c,
                '\'' | '"' | ';' | '|' | '&' | '$' | '`' | '<' | '>' | '\\' | '(' | ')' | '{' | '}'
            )
    }) {
        return Err(format!(
            "Invalid server URL '{raw_url}': contains forbidden whitespace, control, or shell metacharacters"
        ));
    }

    let parsed =
        reqwest::Url::parse(trimmed).map_err(|e| format!("Invalid server URL '{raw_url}': {e}"))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!(
            "Invalid server URL '{raw_url}': embedded userinfo/credentials are forbidden"
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "Invalid server URL '{raw_url}': query strings and fragments are forbidden"
        ));
    }

    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(format!(
            "Unsupported server URL scheme '{scheme}': only https:// (or loopback/.onion http://) is allowed"
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| format!("Server URL '{raw_url}' is missing a host"))?;

    let is_onion = is_onion_or_i2p_host(host);
    if is_onion && !tor_enabled {
        return Err(format!(
            "Refusing to connect to privacy host '{host}' while Tor SOCKS5 routing is disabled"
        ));
    }

    if scheme == "http" && !is_loopback_host(host) && !is_onion {
        return Err(format!(
            "Insecure cleartext http:// is forbidden for non-loopback host '{host}'; use https://"
        ));
    }

    Ok(parsed)
}

pub fn decode_hex_bytes(hex_str: &str) -> Result<Vec<u8>, String> {
    let clean = hex_str.trim();
    if !clean.is_ascii() {
        return Err("invalid_hex: non-ascii input".to_string());
    }
    if !clean.len().is_multiple_of(2) {
        return Err("odd_length_hex_string".to_string());
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| format!("invalid_hex: {e}")))
        .collect()
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for &b in segment.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn encode_dav_subpath(raw_path: &str) -> String {
    raw_path
        .trim_start_matches('/')
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .map(encode_path_segment)
        .collect::<Vec<_>>()
        .join("/")
}

impl ElektrineApiClient {
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn new(base_url: &str) -> Self {
        Self::try_new(base_url, false, None, None)
            .expect("ElektrineApiClient::new called with invalid URL")
    }

    pub fn new_with_tor(
        base_url: &str,
        tor_enabled: bool,
        tor_proxy: SocketAddr,
    ) -> Result<Self, String> {
        Self::try_new(base_url, tor_enabled, Some(tor_proxy), None)
    }

    pub fn new_with_tor_isolated(
        base_url: &str,
        tor_enabled: bool,
        tor_proxy: SocketAddr,
        isolation_token: Option<&str>,
    ) -> Result<Self, String> {
        Self::try_new(base_url, tor_enabled, Some(tor_proxy), isolation_token)
    }

    fn try_new(
        base_url: &str,
        tor_enabled: bool,
        tor_proxy: Option<SocketAddr>,
        isolation_token: Option<&str>,
    ) -> Result<Self, String> {
        let validated = validate_server_url(base_url, tor_enabled)?;
        let origin_host = validated
            .host_str()
            .ok_or_else(|| "Server URL missing host".to_string())?
            .to_ascii_lowercase();
        let origin_scheme = validated.scheme().to_string();
        let origin_port = validated.port_or_known_default();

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
                return attempt.error("cross-host redirect blocked");
            }
            if next.port_or_known_default() != origin_port {
                return attempt.error("cross-port redirect blocked");
            }
            if origin_scheme == "https" && next_scheme != "https" {
                return attempt.error("HTTPS downgrade redirect blocked");
            }
            if next_scheme != "https"
                && !is_loopback_host(next_host)
                && !is_onion_or_i2p_host(next_host)
            {
                return attempt.error("cleartext HTTP redirect blocked");
            }
            attempt.follow()
        });

        let mut builder = Client::builder()
            .user_agent(concat!("elektrined/", env!("CARGO_PKG_VERSION")))
            .redirect(redirect_policy)
            .tcp_keepalive(Duration::from_secs(30))
            .pool_idle_timeout(Duration::from_secs(60))
            .pool_max_idle_per_host(4)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30));

        let active_tor_proxy = if tor_enabled {
            let proxy_addr = tor_proxy
                .ok_or_else(|| "Tor routing enabled without SOCKS5 proxy address".to_string())?;
            let mut iso_tok = isolation_token
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(crate::tor::generate_tor_isolation_token);
            let mut proxy_url = format!("socks5h://elektrined:{iso_tok}@{proxy_addr}");
            iso_tok.zeroize();
            let proxy_res = reqwest::Proxy::all(&proxy_url)
                .map_err(|e| format!("Invalid Tor SOCKS5h proxy '{proxy_addr}': {e}"));
            proxy_url.zeroize();
            builder = builder.proxy(proxy_res?);
            Some(proxy_addr)
        } else {
            builder = builder.no_proxy();
            None
        };

        let http = builder
            .build()
            .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

        Ok(Self {
            base_url: validated.as_str().trim_end_matches('/').to_string(),
            http,
            tor_proxy: active_tor_proxy,
            kt_witnesses: Vec::new(),
            kt_witness_quorum: 0,
            trusted_kt_pubkey_b64: None,
            trusted_kt_origin: crate::config::DEFAULT_KT_ORIGIN.to_string(),
            verified_kt_checkpoint: None,
            trust_state_dir: None,
            refreshed_token: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }

    pub fn with_trust_state_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.trust_state_dir = Some(dir.into());
        self
    }

    pub fn trust_state_dir(&self) -> Option<&std::path::Path> {
        self.trust_state_dir.as_deref()
    }

    fn capture_refreshed_token(&self, headers: &reqwest::header::HeaderMap) {
        if let Some(val) = headers
            .get("x-refreshed-token")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(mut guard) = self.refreshed_token.lock()
        {
            *guard = Some(val.to_string());
        }
    }

    pub fn take_refreshed_token(&self) -> Option<String> {
        self.refreshed_token
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    pub fn with_kt_witnesses(mut self, witnesses: Vec<TrustedWitness>, quorum: usize) -> Self {
        self.kt_witnesses = witnesses;
        self.kt_witness_quorum = quorum;
        self
    }

    pub fn with_kt_trust(
        mut self,
        trusted_kt_pubkey_b64: Option<String>,
        trusted_kt_origin: impl Into<String>,
        verified_kt_checkpoint: Option<(u64, String)>,
    ) -> Self {
        self.trusted_kt_pubkey_b64 = trusted_kt_pubkey_b64
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let orig = trusted_kt_origin.into();
        if !orig.trim().is_empty() {
            self.trusted_kt_origin = orig.trim().to_string();
        }
        self.verified_kt_checkpoint = verified_kt_checkpoint.filter(|(_, r)| !r.trim().is_empty());
        self
    }

    pub fn with_kt_witness_configs(
        self,
        configs: &[TrustedWitnessConfig],
        quorum: usize,
    ) -> Result<Self, String> {
        let witnesses = TrustedWitnessConfig::resolve_all(configs)?;
        Ok(self.with_kt_witnesses(witnesses, quorum))
    }

    pub fn tor_enabled(&self) -> bool {
        self.tor_proxy.is_some()
    }

    pub fn default_continuity_policy(&self) -> crate::crypto::continuity::ContinuityTrustPolicy {
        let parsed_host = reqwest::Url::parse(&self.base_url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default();

        let mut policy = if crate::crypto::continuity::is_official_elektrine_host(&parsed_host) {
            crate::crypto::continuity::ContinuityTrustPolicy::default_official_elektrine()
        } else {
            crate::crypto::continuity::ContinuityTrustPolicy {
                allow_local: is_loopback_host(&parsed_host),
                ..Default::default()
            }
        };

        if let Some(ref kt_pub) = self.trusted_kt_pubkey_b64
            && let Ok(updated) = policy.clone().with_extra_ed25519_b64(kt_pub)
        {
            policy = updated;
        }
        policy
    }

    /// Fetches, verifies (Ed25519 + optional ML-DSA-65 with anti-rollback and
    /// PQ anti-downgrade), and atomically pins (`0600`) the server's
    /// `elektrine-continuity-manifest-v1` manifest into `trust_state_dir`.
    pub async fn fetch_and_pin_continuity_manifest(
        &self,
    ) -> Result<crate::crypto::continuity::VerifiedContinuityManifest, String> {
        let policy = self.default_continuity_policy();
        self.fetch_and_pin_continuity_manifest_with_policy(&policy)
            .await
    }

    pub async fn fetch_and_pin_continuity_manifest_with_policy(
        &self,
        policy: &crate::crypto::continuity::ContinuityTrustPolicy,
    ) -> Result<crate::crypto::continuity::VerifiedContinuityManifest, String> {
        use crate::crypto::continuity::{
            CONTINUITY_API_PATH, CONTINUITY_WELL_KNOWN_PATH, verify_and_pin_continuity_manifest,
        };

        let paths = [CONTINUITY_WELL_KNOWN_PATH, CONTINUITY_API_PATH];
        let mut last_err = String::new();

        for (idx, path) in paths.iter().enumerate() {
            let url = format!("{}{}", self.base_url, path);
            let resp = match self.http.get(&url).send().await {
                Ok(r) => r,
                Err(e) => {
                    return Err(format_transport_error(
                        "Continuity manifest fetch failed",
                        &e,
                        self.tor_proxy,
                    ));
                }
            };

            let status = resp.status();
            if status == reqwest::StatusCode::NOT_FOUND && idx + 1 < paths.len() {
                last_err = format!("Continuity endpoint {path} returned HTTP 404");
                continue;
            }
            if !status.is_success() {
                return Err(format!(
                    "Continuity manifest request to {url} returned HTTP {}",
                    status.as_u16()
                ));
            }

            let raw_val =
                read_bounded_json::<serde_json::Value>(resp, MAX_API_METADATA_BODY_BYTES).await?;
            return verify_and_pin_continuity_manifest(
                &raw_val,
                policy,
                self.trust_state_dir.as_deref(),
            )
            .map_err(|e| format!("continuity_manifest_verification_failed: {e}"));
        }

        Err(if last_err.is_empty() {
            "Continuity manifest endpoint not found".to_string()
        } else {
            last_err
        })
    }

    /// Resolves ordered sovereign failover URLs (`backup_domains` -> `.onion`
    /// when Tor enabled -> direct attested `https://<edge_ip>` with SPKI pin)
    /// from the persisted continuity manifest in `trust_state_dir`.
    pub fn resolve_failover_urls(
        &self,
    ) -> Result<Vec<crate::crypto::continuity::FailoverEndpoint>, String> {
        let Some(dir) = self.trust_state_dir.as_deref() else {
            return Ok(Vec::new());
        };
        let Some(pinned) = crate::crypto::continuity::load_pinned_continuity_state(dir)
            .map_err(|e| e.to_string())?
        else {
            return Ok(Vec::new());
        };
        Ok(crate::crypto::continuity::failover_endpoints(
            &pinned.manifest,
            self.tor_enabled(),
        ))
    }

    /// Refreshes the continuity manifest against the primary `base_url`; if
    /// primary verification fails or the primary host is unreachable/seized,
    /// falls back to the pinned sovereign failover endpoints so callers can
    /// automatically switch servers.
    pub async fn refresh_continuity_or_failover(
        &self,
        policy: &crate::crypto::continuity::ContinuityTrustPolicy,
    ) -> Result<
        Result<
            crate::crypto::continuity::VerifiedContinuityManifest,
            Vec<crate::crypto::continuity::FailoverEndpoint>,
        >,
        String,
    > {
        match self.fetch_and_pin_continuity_manifest_with_policy(policy).await {
            Ok(verified) => Ok(Ok(verified)),
            Err(primary_err) => {
                let failovers = self.resolve_failover_urls()?;
                if failovers.is_empty() {
                    Err(primary_err)
                } else {
                    Ok(Err(failovers))
                }
            }
        }
    }
}

fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn parse_retry_after_header(headers: &reqwest::header::HeaderMap, default_secs: u64) -> u64 {
    parse_retry_after_secs(headers)
        .unwrap_or(default_secs)
        .clamp(1, 900)
}
