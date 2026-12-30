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
use elektrine_core::{
    R255_ELEMENT_LEN, XWING_PUBLIC_KEY_LEN, opaque_login_finish, opaque_login_start,
    r255_client_blind_input, r255_client_unblind_point,
};
use num_bigint::BigUint;
use reqwest::Client;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, DistinguishedName, Error as RustlsError,
    RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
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

fn default_dpop_key() -> &'static Mutex<crate::crypto::dpop::DpopKey> {
    static KEY: OnceLock<Mutex<crate::crypto::dpop::DpopKey>> = OnceLock::new();
    KEY.get_or_init(|| Mutex::new(crate::crypto::dpop::DpopKey::generate()))
}

pub fn init_dpop_key_from_dir(vault_dir: &std::path::Path) -> Result<(), String> {
    let key = crate::keychain::load_or_create_dpop_key(vault_dir)?;
    if let Ok(mut guard) = default_dpop_key().lock() {
        *guard = key;
    }
    Ok(())
}

/// Applies RFC 9449 DPoP headers (using the process-wide persisted device key)
/// when `token` is a DPoP-bound API token, or falls back to `Bearer` for legacy tokens.
pub fn apply_default_token_auth(
    req: reqwest::RequestBuilder,
    method: &str,
    url: &str,
    token: &str,
) -> reqwest::RequestBuilder {
    if crate::crypto::dpop::token_is_dpop_bound(token)
        && let Ok(key) = default_dpop_key().lock()
    {
        let proof = key.sign_proof(method, url, Some(token), None);
        req.header("Authorization", format!("DPoP {}", token.trim()))
            .header("DPoP", proof)
    } else {
        req.bearer_auth(token)
    }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdgeIpTlsPin {
    pub sni_host: String,
    pub ip: IpAddr,
    pub expected_spki_sha256: [u8; 32],
}

pub fn parse_spki_sha256_hex(hex_str: &str) -> Result<[u8; 32], String> {
    let clean = hex_str.trim();
    if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid tls_spki_sha256: expected 64 hex characters".to_string());
    }
    let decoded = decode_hex_bytes(clean)?;
    decoded
        .try_into()
        .map_err(|_| "invalid tls_spki_sha256 length".to_string())
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    if input.len() < 2 {
        return None;
    }
    let tag = input[0];
    let len_byte = input[1];
    let (header_len, val_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else {
        let num_len_bytes = (len_byte & 0x7f) as usize;
        if num_len_bytes == 0 || num_len_bytes > 4 || input.len() < 2 + num_len_bytes {
            return None;
        }
        // Reject non-canonical DER lengths with leading zero bytes.
        if input[2] == 0 {
            return None;
        }
        let mut len: usize = 0;
        for &b in &input[2..2 + num_len_bytes] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return None;
        }
        (2 + num_len_bytes, len)
    };
    let total_len = header_len.checked_add(val_len)?;
    if total_len > input.len() {
        return None;
    }
    Some((
        tag,
        &input[..total_len],
        &input[header_len..total_len],
        &input[total_len..],
    ))
}

/// Extracts the exact DER-encoded `SubjectPublicKeyInfo` (RFC 5280 §4.1) from
/// a DER-encoded X.509 certificate.
pub fn extract_x509_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (cert_tag, _, cert_body, trailing) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 || !trailing.is_empty() {
        return None;
    }
    let (tbs_tag, _, mut cursor, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional explicit [0] version tag (present in X.509 v2/v3 certificates).
    if cursor.first() == Some(&0xA0) {
        let (_, _, _, rest) = read_der_tlv(cursor)?;
        cursor = rest;
    }
    // Skip serialNumber (INTEGER), signature (SEQUENCE), issuer (SEQUENCE),
    // validity (SEQUENCE), and subject (SEQUENCE).
    for expected_tag in [0x02u8, 0x30, 0x30, 0x30, 0x30] {
        let (tag, _, _, rest) = read_der_tlv(cursor)?;
        if tag != expected_tag {
            return None;
        }
        cursor = rest;
    }
    // Next field is subjectPublicKeyInfo (SEQUENCE).
    let (spki_tag, spki_full_der, _, _) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(spki_full_der)
}

pub fn cert_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = extract_x509_spki_der(cert_der)?;
    let digest = Sha256::digest(spki);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

#[derive(Debug)]
struct SpkiPinnedCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    expected_spki_sha256: [u8; 32],
}

impl ServerCertVerifier for SpkiPinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let actual_spki = cert_spki_sha256(end_entity.as_ref())
            .ok_or(RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
        if !bool::from(actual_spki.ct_eq(&self.expected_spki_sha256)) {
            return Err(RustlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

fn build_spki_pinned_rustls_config(expected_spki_sha256: [u8; 32]) -> Result<ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let inner = WebPkiServerVerifier::builder_with_provider(
        Arc::new(root_store),
        Arc::clone(&provider),
    )
    .build()
    .map_err(|e| format!("Failed to construct WebPKI verifier for SPKI pin: {e}"))?;

    let verifier = Arc::new(SpkiPinnedCertVerifier {
        inner,
        expected_spki_sha256,
    });

    let mut tls_config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("Failed to configure TLS versions for SPKI pin: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tls_config)
}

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
    dpop_key: std::sync::Arc<std::sync::Mutex<crate::crypto::dpop::DpopKey>>,
    dpop_key_loaded: std::sync::Arc<std::sync::atomic::AtomicBool>,
    dpop_nonce: std::sync::Arc<std::sync::Mutex<Option<(String, std::time::Instant)>>>,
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
    pub fn http_client(&self) -> &Client {
        &self.http
    }
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn new(base_url: &str) -> Self {
        Self::try_new(base_url, false, None, None, None)
            .expect("ElektrineApiClient::new called with invalid URL")
    }

    pub fn new_with_tor(
        base_url: &str,
        tor_enabled: bool,
        tor_proxy: SocketAddr,
    ) -> Result<Self, String> {
        Self::try_new(base_url, tor_enabled, Some(tor_proxy), None, None)
    }

    pub fn new_with_tor_isolated(
        base_url: &str,
        tor_enabled: bool,
        tor_proxy: SocketAddr,
        isolation_token: Option<&str>,
    ) -> Result<Self, String> {
        Self::try_new(
            base_url,
            tor_enabled,
            Some(tor_proxy),
            isolation_token,
            None,
        )
    }

    /// Builds an API client pinned to a continuity `pinned_edge_ips` address:
    /// resolves `sni_host` (e.g. `elektrine.com`) directly to `SocketAddr::new(ip, 443)`
    /// so TLS SNI and HTTP `Host` match the certificate, AND enforces a custom
    /// `rustls::client::danger::ServerCertVerifier` checking
    /// `SHA-256(leaf_spki_der) == tls_spki_sha256_hex`.
    pub fn new_with_edge_ip_pin(
        sni_host: &str,
        ip: IpAddr,
        tls_spki_sha256_hex: &str,
        tor_enabled: bool,
        tor_proxy: Option<SocketAddr>,
        isolation_token: Option<&str>,
    ) -> Result<Self, String> {
        let host = sni_host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() || host.contains('/') || host.contains(':') {
            return Err(format!("Invalid SNI host for edge IP pin: '{sni_host}'"));
        }
        let expected_spki_sha256 = parse_spki_sha256_hex(tls_spki_sha256_hex)?;
        let base_url = format!("https://{host}");
        let pin = EdgeIpTlsPin {
            sni_host: host,
            ip,
            expected_spki_sha256,
        };
        Self::try_new(&base_url, tor_enabled, tor_proxy, isolation_token, Some(pin))
    }

    fn try_new(
        base_url: &str,
        tor_enabled: bool,
        tor_proxy: Option<SocketAddr>,
        isolation_token: Option<&str>,
        edge_ip_pin: Option<EdgeIpTlsPin>,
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

        if let Some(ref pin) = edge_ip_pin {
            let tls_config = build_spki_pinned_rustls_config(pin.expected_spki_sha256)?;
            builder = builder
                .resolve(&pin.sni_host, SocketAddr::new(pin.ip, 443))
                .use_preconfigured_tls(tls_config);
        }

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
            dpop_key: std::sync::Arc::new(std::sync::Mutex::new(
                default_dpop_key()
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| crate::crypto::dpop::DpopKey::generate()),
            )),
            dpop_key_loaded: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            dpop_nonce: std::sync::Arc::new(std::sync::Mutex::new(None)),
        })
    }

    pub fn with_trust_state_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.trust_state_dir = Some(dir.into());
        self
    }

    fn ensure_dpop_key_loaded(&self) {
        use std::sync::atomic::Ordering;
        if self.dpop_key_loaded.load(Ordering::Acquire) {
            return;
        }
        if let Some(ref dir) = self.trust_state_dir
            && let Ok(key) = crate::keychain::load_or_create_dpop_key(dir)
            && let Ok(mut guard) = self.dpop_key.lock()
        {
            *guard = key;
        }
        self.dpop_key_loaded.store(true, Ordering::Release);
    }

    pub fn with_dpop_key(self, key: crate::crypto::dpop::DpopKey) -> Self {
        if let Ok(mut guard) = self.dpop_key.lock() {
            *guard = key;
        }
        self.dpop_key_loaded
            .store(true, std::sync::atomic::Ordering::Release);
        self
    }

    pub fn dpop_jkt(&self) -> String {
        self.ensure_dpop_key_loaded();
        self.dpop_key
            .lock()
            .map(|g| g.jwk_thumbprint().to_string())
            .unwrap_or_default()
    }

    pub(super) fn capture_dpop_nonce(&self, headers: &reqwest::header::HeaderMap) {
        if let Some(val) = headers
            .get("dpop-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(mut guard) = self.dpop_nonce.lock()
        {
            *guard = Some((val.to_string(), std::time::Instant::now()));
        }
    }

    pub(super) fn current_dpop_nonce(&self) -> Option<String> {
        let mut guard = self.dpop_nonce.lock().ok()?;
        match guard.as_ref() {
            Some((nonce, captured_at)) if captured_at.elapsed() < Duration::from_secs(240) => {
                Some(nonce.clone())
            }
            Some(_) => {
                *guard = None;
                None
            }
            None => None,
        }
    }

    pub(super) fn apply_dpop_issuance(
        &self,
        req: reqwest::RequestBuilder,
        method: &str,
        url: &str,
    ) -> reqwest::RequestBuilder {
        self.ensure_dpop_key_loaded();
        let nonce = self.current_dpop_nonce();
        let proof = self
            .dpop_key
            .lock()
            .ok()
            .map(|k| k.sign_proof(method, url, None, nonce.as_deref()));
        if let Some(p) = proof {
            req.header("DPoP", p)
        } else {
            req
        }
    }

    pub(super) fn apply_token_auth(
        &self,
        req: reqwest::RequestBuilder,
        method: &str,
        url: &str,
        token: &str,
    ) -> reqwest::RequestBuilder {
        if crate::crypto::dpop::token_is_dpop_bound(token) {
            self.ensure_dpop_key_loaded();
            if let Ok(k) = self.dpop_key.lock() {
                let nonce = self.current_dpop_nonce();
                let proof = k.sign_proof(method, url, Some(token), nonce.as_deref());
                return req
                    .header("Authorization", format!("DPoP {}", token.trim()))
                    .header("DPoP", proof);
            }
        }
        req.bearer_auth(token)
    }

    pub(super) fn authed_get(&self, url: &str, token: &str) -> reqwest::RequestBuilder {
        self.apply_token_auth(self.http.get(url), "GET", url, token)
    }

    pub(super) fn authed_post(&self, url: &str, token: &str) -> reqwest::RequestBuilder {
        self.apply_token_auth(self.http.post(url), "POST", url, token)
    }

    pub(super) fn authed_put(&self, url: &str, token: &str) -> reqwest::RequestBuilder {
        self.apply_token_auth(self.http.put(url), "PUT", url, token)
    }

    pub(super) fn authed_delete(&self, url: &str, token: &str) -> reqwest::RequestBuilder {
        self.apply_token_auth(self.http.delete(url), "DELETE", url, token)
    }

    pub fn trust_state_dir(&self) -> Option<&std::path::Path> {
        self.trust_state_dir.as_deref()
    }

    fn capture_refreshed_token(&self, headers: &reqwest::header::HeaderMap) {
        self.capture_dpop_nonce(headers);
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

#[cfg(test)]
mod spki_pin_tests {
    use super::*;

    fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push(((len >> 8) & 0xff) as u8);
            out.push((len & 0xff) as u8);
        }
        out.extend_from_slice(content);
        out
    }

    fn build_synthetic_x509(include_v3_version: bool, spki_payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let spki_der = der_wrap(0x30, spki_payload);
        let mut tbs_body = Vec::new();
        if include_v3_version {
            // [0] EXPLICIT INTEGER 2 (v3)
            tbs_body.extend_from_slice(&der_wrap(0xA0, &der_wrap(0x02, &[2])));
        }
        // serialNumber INTEGER 1
        tbs_body.extend_from_slice(&der_wrap(0x02, &[1]));
        // signature AlgorithmIdentifier SEQUENCE
        tbs_body.extend_from_slice(&der_wrap(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]));
        // issuer Name SEQUENCE
        tbs_body.extend_from_slice(&der_wrap(0x30, &[]));
        // validity Validity SEQUENCE
        tbs_body.extend_from_slice(&der_wrap(0x30, &[]));
        // subject Name SEQUENCE
        tbs_body.extend_from_slice(&der_wrap(0x30, &[]));
        // subjectPublicKeyInfo SEQUENCE
        tbs_body.extend_from_slice(&spki_der);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&der_wrap(0x30, &tbs_body));
        cert_body.extend_from_slice(&der_wrap(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]));
        cert_body.extend_from_slice(&der_wrap(0x03, &[0x00, 0xaa, 0xbb]));
        (der_wrap(0x30, &cert_body), spki_der)
    }

    #[test]
    fn extracts_x509_spki_der_and_sha256_for_v1_and_v3_and_rejects_malformed() {
        let fake_ed25519_spki_inner = [
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9,
            10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
            32,
        ];

        for include_v3 in [true, false] {
            let (cert_der, expected_spki) =
                build_synthetic_x509(include_v3, &fake_ed25519_spki_inner);
            let extracted = extract_x509_spki_der(&cert_der).expect("extract spki");
            assert_eq!(extracted, expected_spki.as_slice());

            let actual_hash = cert_spki_sha256(&cert_der).expect("spki sha256");
            let expected_hash: [u8; 32] = Sha256::digest(&expected_spki).into();
            assert_eq!(actual_hash, expected_hash);
        }

        // Indefinite-length DER and truncated certs must return None.
        assert!(extract_x509_spki_der(&[0x30, 0x80, 0x00, 0x00]).is_none());
        assert!(extract_x509_spki_der(&[0x30, 0x05, 0x01, 0x02]).is_none());
        assert!(extract_x509_spki_der(&[]).is_none());
    }

    #[test]
    fn new_with_edge_ip_pin_builds_spki_pinned_client_and_rejects_invalid_pins() {
        let ip: IpAddr = "198.51.100.10".parse().unwrap();
        let valid_spki = "a".repeat(64);
        let client = ElektrineApiClient::new_with_edge_ip_pin(
            "elektrine.com",
            ip,
            &valid_spki,
            false,
            None,
            None,
        )
        .expect("valid SPKI-pinned edge client");
        assert_eq!(client.base_url(), "https://elektrine.com");

        // IPv6 edge IP also supported
        let ipv6: IpAddr = "2001:db8::42".parse().unwrap();
        assert!(
            ElektrineApiClient::new_with_edge_ip_pin(
                "elektrine.com",
                ipv6,
                &valid_spki,
                false,
                None,
                None,
            )
            .is_ok()
        );

        // Missing/short/non-hex SPKI pin fails closed
        assert!(
            ElektrineApiClient::new_with_edge_ip_pin("elektrine.com", ip, "", false, None, None)
                .is_err()
        );
        assert!(
            ElektrineApiClient::new_with_edge_ip_pin(
                "elektrine.com",
                ip,
                "not-hex",
                false,
                None,
                None,
            )
            .is_err()
        );
    }
}
