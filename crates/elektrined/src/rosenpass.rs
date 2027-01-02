use crate::client::ElektrineApiClient;
use crate::config::Config;
use crate::crypto::b64::*;
use crate::keychain::load_daemon_session;
use data_encoding::HEXLOWER;
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use elektrine_core::{
    RosenpassInitHello, RosenpassRespHello, XWING_CIPHERTEXT_LEN, XWING_PUBLIC_KEY_LEN,
    XWingSecretKey, rosenpass_finalize, rosenpass_initiate,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const ROSENPASS_PROTOCOL_ID: &str = "elektrine-rosenpass-xwing-v1";
const ROSENPASS_PINS_FILE: &str = "rosenpass_pins.json";

#[derive(Debug, Clone, Deserialize)]
pub struct RosenpassServerInfo {
    pub protocol: String,
    pub server_id: u64,
    pub server_wg_public_key: String,
    pub server_xwing_public_key: String,
    #[serde(default)]
    pub server_xwing_public_key_sha256: Option<String>,
    #[serde(default)]
    pub server_xwing_public_key_signature: Option<String>,
    #[serde(default)]
    pub attestation_ed25519_pubkey: Option<String>,
    #[serde(default = "default_rekey_interval")]
    pub rekey_interval_secs: u64,
}

fn default_rekey_interval() -> u64 {
    120
}

#[derive(Debug, Clone)]
pub struct RosenpassRekeyOptions {
    pub server_id: u64,
    pub interface: String,
    pub peer_pubkey: Option<String>,
    pub psk_out: Option<PathBuf>,
    pub expected_xwing_pk: Option<String>,
    pub attestation_pubkey: Option<String>,
    pub server_wg_pubkey: Option<String>,
    pub pin_store_dir: Option<PathBuf>,
    pub once: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosenpassServerPin {
    pub server_wg_public_key: String,
    pub xwing_public_key_sha256: String,
    #[serde(default)]
    pub attestation_ed25519_pubkey: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRosenpassServerKey {
    pub xwing_sha256: String,
    pub updated_pin: RosenpassServerPin,
    pub authenticated_by_pinned_attestation: bool,
    pub authenticated_by_explicit_pin: bool,
}

fn rosenpass_pin_key(base_url: &str, server_id: u64) -> String {
    format!("{}|{server_id}", base_url.trim().trim_end_matches('/'))
}

pub fn load_rosenpass_pins(dir: &Path) -> Result<BTreeMap<String, RosenpassServerPin>, String> {
    let path = dir.join(ROSENPASS_PINS_FILE);
    let raw = match crate::keychain::read_owner_file(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(format!("rosenpass_pin_store_read_error: {e}")),
    };
    serde_json::from_slice(&raw)
        .map_err(|e| format!("rosenpass_pin_store_corrupted: {e}"))
}

pub fn save_rosenpass_pins(
    dir: &Path,
    pins: &BTreeMap<String, RosenpassServerPin>,
) -> Result<(), String> {
    crate::keychain::ensure_secure_dir(dir)?;
    let bytes = serde_json::to_vec_pretty(pins)
        .map_err(|e| format!("rosenpass_pin_store_serialize_error: {e}"))?;
    crate::keychain::write_owner_only_file(&dir.join(ROSENPASS_PINS_FILE), &bytes)
}

fn decode_fixed<const N: usize>(b64: &str, label: &str) -> Result<[u8; N], String> {
    let raw = BASE64_STANDARD
        .decode(b64.trim())
        .map_err(|_| format!("invalid base64 for {label}"))?;
    if raw.len() != N {
        return Err(format!(
            "invalid length for {label}: expected {N}, got {}",
            raw.len()
        ));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(&raw);
    Ok(out)
}

pub fn init_hello_to_json(hello: &RosenpassInitHello) -> serde_json::Value {
    serde_json::json!({
        "sidi": BASE64_STANDARD.encode(hello.sidi),
        "espk_i": BASE64_STANDARD.encode(hello.espk_i),
        "sct_r": BASE64_STANDARD.encode(hello.sct_r),
        "enc_nonce": BASE64_STANDARD.encode(hello.enc_nonce),
        "encrypted_identity": BASE64_STANDARD.encode(&hello.encrypted_identity),
        "mac1": BASE64_STANDARD.encode(hello.mac1),
    })
}

pub fn resp_hello_from_json(val: &serde_json::Value) -> Result<RosenpassRespHello, String> {
    let obj = val.get("resp_hello").unwrap_or(val);
    let get_str = |k: &str| {
        obj.get(k)
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("missing '{k}' in Rosenpass RespHello"))
    };
    Ok(RosenpassRespHello {
        sidi: decode_fixed::<4>(get_str("sidi")?, "sidi")?,
        sidr: decode_fixed::<4>(get_str("sidr")?, "sidr")?,
        ect_i: decode_fixed::<XWING_CIPHERTEXT_LEN>(get_str("ect_i")?, "ect_i")?,
        sct_i: decode_fixed::<XWING_CIPHERTEXT_LEN>(get_str("sct_i")?, "sct_i")?,
        confirm_tag: decode_fixed::<32>(get_str("confirm_tag")?, "confirm_tag")?,
    })
}

fn validate_wg_interface_name(interface: &str) -> Result<&str, String> {
    let trimmed = interface.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("invalid WireGuard interface name '{interface}'"));
    }
    Ok(trimmed)
}

fn read_wg_interface_pubkey(interface: &str) -> Result<String, String> {
    let iface = validate_wg_interface_name(interface)?;
    let out = Command::new("wg")
        .args(["show", iface, "public-key"])
        .output()
        .map_err(|e| format!("failed to run 'wg show {iface} public-key': {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "'wg show {iface} public-key' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let pk = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if pk.is_empty() {
        return Err(format!(
            "WireGuard interface '{iface}' returned an empty public key"
        ));
    }
    Ok(pk)
}

pub fn parse_wg_peers_output(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

fn read_wg_interface_peers(interface: &str) -> Result<Vec<String>, String> {
    let iface = validate_wg_interface_name(interface)?;
    let out = Command::new("wg")
        .args(["show", iface, "peers"])
        .output()
        .map_err(|e| format!("failed to run 'wg show {iface} peers': {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "'wg show {iface} peers' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(parse_wg_peers_output(&String::from_utf8_lossy(&out.stdout)))
}

pub fn verify_wg_peer_configured(
    interface: &str,
    server_wg_pk_b64: &str,
    configured_peers: &[String],
    expected_server_wg_pin: Option<&str>,
) -> Result<(), String> {
    let iface = validate_wg_interface_name(interface)?;
    let target = server_wg_pk_b64.trim();
    if target.is_empty() {
        return Err("rosenpass_empty_server_wg_pubkey".to_string());
    }
    if let Some(pin) = expected_server_wg_pin
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !ct_eq_str(pin, target)
    {
        return Err(format!(
            "rosenpass_server_wg_pubkey_mismatch: API peer '{target}' does not match pinned --server-wg-pubkey"
        ));
    }
    if !configured_peers
        .iter()
        .any(|peer| ct_eq_str(peer.trim(), target))
    {
        return Err(format!(
            "rosenpass_unknown_wg_peer: peer '{target}' is not configured on WireGuard interface '{iface}'; refusing to create dummy peer"
        ));
    }
    Ok(())
}

fn apply_wg_psk(
    interface: &str,
    server_wg_pk_b64: &str,
    psk_bytes: &[u8; 32],
    expected_server_wg_pin: Option<&str>,
) -> Result<(), String> {
    let iface = validate_wg_interface_name(interface)?;
    let configured_peers = read_wg_interface_peers(iface)?;
    verify_wg_peer_configured(
        iface,
        server_wg_pk_b64,
        &configured_peers,
        expected_server_wg_pin,
    )?;

    let psk_line = Zeroizing::new(format!("{}\n", BASE64_STANDARD.encode(psk_bytes)));
    let mut child = Command::new("wg")
        .args([
            "set",
            iface,
            "peer",
            server_wg_pk_b64.trim(),
            "preshared-key",
            "/dev/stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn 'wg set': {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(psk_line.as_bytes())
            .map_err(|e| format!("failed to write PSK to 'wg set' stdin: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for 'wg set': {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "'wg set' failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn write_psk_file(path: &PathBuf, psk_bytes: &[u8; 32]) -> Result<(), String> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "refusing to write PSK file to symlink {}",
            path.display()
        ));
    }
    let mut psk_line = Zeroizing::new(format!("{}\n", BASE64_STANDARD.encode(psk_bytes)));
    let res = crate::keychain::write_owner_only_file(path, psk_line.as_bytes())
        .map_err(|e| format!("failed to write PSK file {}: {e}", path.display()));
    psk_line.zeroize();
    res
}

fn ct_eq_str(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

fn verify_strict_ed25519_key_bind(
    att_pk_b64: &str,
    sig_b64: &str,
    server_id: u64,
    server_wg_pk: &str,
    actual_xwing_sha256: &str,
) -> Result<(), String> {
    let pk_bytes = decode_fixed::<32>(att_pk_b64, "attestation_ed25519_pubkey")?;
    let sig_bytes = decode_fixed::<64>(sig_b64, "server_xwing_public_key_signature")?;
    let vk = Ed25519VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|_| "rosenpass_attestation_pubkey_invalid".to_string())?;
    if vk.is_weak() {
        return Err("rosenpass_attestation_pubkey_weak".to_string());
    }
    let sig = Ed25519Signature::from_bytes(&sig_bytes);
    let signing_msg = format!(
        "elektrine:rosenpass:xwing:v1:key-bind|{}|{}|{}",
        server_id,
        server_wg_pk.trim(),
        actual_xwing_sha256
    );
    vk.verify_strict(signing_msg.as_bytes(), &sig)
        .map_err(|_| "rosenpass_attestation_signature_invalid".to_string())
}

/// Verifies `RosenpassServerInfo.server_xwing_public_key` against protocol
/// metadata, optional response SHA-256 fingerprint, optional explicit X-Wing /
/// WireGuard / Ed25519 attestation pins, and optional persisted TOFU pin state.
///
/// Security invariants:
/// 1. Whenever `attestation_ed25519_pubkey` is present (in config, TOFU pin, or
///    API response), a valid strict Ed25519 `server_xwing_public_key_signature`
///    over the canonical key-bind payload is mandatory (fail-closed).
/// 2. When a persisted TOFU pin exists, any X-Wing key rotation is refused
///    unless authenticated by a valid signature from the configured/pinned
///    attestation key OR an explicit `--expected-xwing-pk` pin.
pub fn verify_server_xwing_key_with_pin(
    info: &RosenpassServerInfo,
    expected_server_id: u64,
    server_xwing_pk: &[u8; XWING_PUBLIC_KEY_LEN],
    expected_xwing_pin: Option<&str>,
    expected_attestation_pubkey_b64: Option<&str>,
    expected_server_wg_pubkey_b64: Option<&str>,
    persisted_pin: Option<&RosenpassServerPin>,
) -> Result<VerifiedRosenpassServerKey, String> {
    if info.protocol.trim() != ROSENPASS_PROTOCOL_ID {
        return Err(format!(
            "rosenpass_unsupported_protocol: {}",
            info.protocol.trim()
        ));
    }
    if info.server_id != expected_server_id {
        return Err(format!(
            "rosenpass_server_id_mismatch: expected {expected_server_id}, got {}",
            info.server_id
        ));
    }

    let server_wg_trimmed = info.server_wg_public_key.trim();
    if let Some(wg_pin) = expected_server_wg_pubkey_b64
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && !ct_eq_str(wg_pin, server_wg_trimmed)
    {
        return Err("rosenpass_server_wg_pubkey_mismatch".to_string());
    }

    let actual_sha256 = HEXLOWER.encode(&Sha256::digest(server_xwing_pk));

    if let Some(ref declared_sha256) = info.server_xwing_public_key_sha256 {
        let norm = declared_sha256.trim().to_ascii_lowercase();
        if !ct_eq_str(&norm, &actual_sha256) {
            return Err("server_xwing_public_key_sha256_mismatch".to_string());
        }
    }

    let mut authenticated_by_explicit_pin = false;
    if let Some(pin) = expected_xwing_pin.map(str::trim).filter(|s| !s.is_empty()) {
        let pin_lower = pin.to_ascii_lowercase();
        let matches_sha256 = pin.len() == 64
            && pin.bytes().all(|b| b.is_ascii_hexdigit())
            && ct_eq_str(&pin_lower, &actual_sha256);
        let matches_b64 = ct_eq_str(pin, info.server_xwing_public_key.trim());
        if !matches_sha256 && !matches_b64 {
            return Err("server_xwing_public_key_pin_mismatch".to_string());
        }
        authenticated_by_explicit_pin = true;
    }

    let explicit_att_pk = expected_attestation_pubkey_b64
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let persisted_att_pk = persisted_pin
        .and_then(|p| p.attestation_ed25519_pubkey.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let pinned_att_pk = explicit_att_pk.or(persisted_att_pk);
    let resp_att_pk = info
        .attestation_ed25519_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut authenticated_by_pinned_attestation = false;
    let verified_att_pk: Option<String>;

    if let Some(expected_pk) = pinned_att_pk {
        if let Some(resp_pk) = resp_att_pk
            && !ct_eq_str(expected_pk, resp_pk)
        {
            return Err("rosenpass_attestation_pubkey_mismatch".to_string());
        }
        let Some(sig_b64) = info
            .server_xwing_public_key_signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err("rosenpass_missing_attestation_signature".to_string());
        };
        verify_strict_ed25519_key_bind(
            expected_pk,
            sig_b64,
            info.server_id,
            server_wg_trimmed,
            &actual_sha256,
        )?;
        authenticated_by_pinned_attestation = true;
        verified_att_pk = Some(expected_pk.to_string());
    } else if let Some(resp_pk) = resp_att_pk {
        // Fail closed whenever attestation_ed25519_pubkey is present without a valid signature.
        let Some(sig_b64) = info
            .server_xwing_public_key_signature
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Err("rosenpass_missing_attestation_signature".to_string());
        };
        verify_strict_ed25519_key_bind(
            resp_pk,
            sig_b64,
            info.server_id,
            server_wg_trimmed,
            &actual_sha256,
        )?;
        verified_att_pk = Some(resp_pk.to_string());
    } else if info
        .server_xwing_public_key_signature
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return Err("rosenpass_signature_without_attestation_pubkey".to_string());
    } else {
        verified_att_pk = None;
    }

    if let Some(prev) = persisted_pin {
        if !ct_eq_str(prev.server_wg_public_key.trim(), server_wg_trimmed)
            && expected_server_wg_pubkey_b64
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            && !authenticated_by_pinned_attestation
        {
            return Err(
                "rosenpass_unauthenticated_wg_key_rotation: server WireGuard public key changed from TOFU pin without a valid attestation signature or explicit --server-wg-pubkey"
                    .to_string(),
            );
        }
        if !ct_eq_str(&prev.xwing_public_key_sha256, &actual_sha256)
            && !authenticated_by_pinned_attestation
            && !authenticated_by_explicit_pin
        {
            return Err(
                "rosenpass_unauthenticated_key_rotation: server X-Wing public key changed from TOFU pin without a valid attestation signature or explicit --expected-xwing-pk"
                    .to_string(),
            );
        }
    }

    // Never upgrade an existing TOFU pin from attestation_ed25519_pubkey: None to
    // Some(resp_pk) based on an unauthenticated API response. Only persist an
    // attestation key when explicitly configured via CLI/env or observed during
    // initial TOFU pin creation.
    let updated_att_pk = if explicit_att_pk.is_some() || persisted_pin.is_none() {
        verified_att_pk
    } else {
        persisted_att_pk.map(str::to_string)
    };

    Ok(VerifiedRosenpassServerKey {
        xwing_sha256: actual_sha256.clone(),
        updated_pin: RosenpassServerPin {
            server_wg_public_key: server_wg_trimmed.to_string(),
            xwing_public_key_sha256: actual_sha256,
            attestation_ed25519_pubkey: updated_att_pk,
        },
        authenticated_by_pinned_attestation,
        authenticated_by_explicit_pin,
    })
}

/// Verifies `RosenpassServerInfo.server_xwing_public_key` against protocol
/// metadata, optional response SHA-256 fingerprint, optional expected/pinned
/// key or fingerprint, and strict Ed25519 attestation signature.
pub fn verify_server_xwing_key(
    info: &RosenpassServerInfo,
    expected_server_id: u64,
    server_xwing_pk: &[u8; XWING_PUBLIC_KEY_LEN],
    expected_xwing_pin: Option<&str>,
    expected_attestation_pubkey_b64: Option<&str>,
) -> Result<String, String> {
    verify_server_xwing_key_with_pin(
        info,
        expected_server_id,
        server_xwing_pk,
        expected_xwing_pin,
        expected_attestation_pubkey_b64,
        None,
        None,
    )
    .map(|v| v.xwing_sha256)
}

fn resolve_api_token(cfg: &Config) -> Result<String, String> {
    if let Ok(env_tok) = std::env::var("ELEKTRINE_API_TOKEN") {
        let trimmed = env_tok.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }
    match load_daemon_session(&cfg.vault_path) {
        Ok(Some(saved)) if !saved.auth_token.trim().is_empty() => Ok(saved.auth_token.clone()),
        _ => Err(
            "No saved Elektrine session token found. Sign into elektrined first or set ELEKTRINE_API_TOKEN."
                .to_string(),
        ),
    }
}

pub async fn run_rosenpass_handshake_once(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    client_xwing_sk: &XWingSecretKey,
    client_wg_pk: &[u8; 32],
    opts: &RosenpassRekeyOptions,
) -> Result<(u64, Zeroizing<[u8; 32]>, String), String> {
    let env_xwing_pin = std::env::var("ELEKTRINED_ROSENPASS_EXPECTED_XWING_PK")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_att_pk = std::env::var("ELEKTRINED_ROSENPASS_ATTESTATION_PUBKEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let env_server_wg_pk = std::env::var("ELEKTRINED_ROSENPASS_SERVER_WG_PUBKEY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let effective_xwing_pin = opts
        .expected_xwing_pk
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(env_xwing_pin.as_deref());
    let effective_att_pk = opts
        .attestation_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(env_att_pk.as_deref());
    let effective_server_wg_pk = opts
        .server_wg_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or(env_server_wg_pk.as_deref());

    if effective_xwing_pin.is_none()
        && effective_att_pk.is_none()
        && opts.pin_store_dir.is_none()
    {
        return Err(
            "rosenpass_unauthenticated_server_key: pass --attestation-pubkey, --expected-xwing-pk, or a persistent pin_store_dir for TOFU pinning"
                .to_string(),
        );
    }

    let pin_key = rosenpass_pin_key(base_url, opts.server_id);
    let mut all_pins = match opts.pin_store_dir.as_deref() {
        Some(dir) => load_rosenpass_pins(dir)?,
        None => BTreeMap::new(),
    };
    let persisted_pin = all_pins.get(&pin_key).cloned();

    let info_url = format!(
        "{}/api/maid/servers/{}/rosenpass",
        base_url.trim_end_matches('/'),
        opts.server_id
    );
    let info_resp = crate::client::apply_default_token_auth(
        http.get(&info_url),
        "GET",
        &info_url,
        token,
    )
    .send()
    .await
    .map_err(|e| format!("rosenpass_info_network_error: {e}"))?;
    if !info_resp.status().is_success() {
        return Err(format!("rosenpass_info_http_{}", info_resp.status()));
    }
    let info: RosenpassServerInfo = crate::client::read_bounded_json(
        info_resp,
        crate::client::MAX_API_METADATA_BODY_BYTES,
    )
    .await
    .map_err(|e| format!("rosenpass_info_invalid_json: {e}"))?;

    let server_xwing_pk =
        decode_fixed::<XWING_PUBLIC_KEY_LEN>(&info.server_xwing_public_key, "server_xwing_public_key")?;
    let server_wg_pk = decode_fixed::<32>(&info.server_wg_public_key, "server_wg_public_key")?;
    let verified_key = verify_server_xwing_key_with_pin(
        &info,
        opts.server_id,
        &server_xwing_pk,
        effective_xwing_pin,
        effective_att_pk,
        effective_server_wg_pk,
        persisted_pin.as_ref(),
    )?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let (init_hello, init_state) = rosenpass_initiate(
        &server_xwing_pk,
        &server_wg_pk,
        client_xwing_sk.public_key_bytes(),
        client_wg_pk,
        now_secs,
    )
    .map_err(|e| format!("rosenpass_initiate_failed: {e}"))?;

    let hs_url = format!(
        "{}/api/maid/servers/{}/rosenpass/handshake",
        base_url.trim_end_matches('/'),
        opts.server_id
    );
    let hs_resp = crate::client::apply_default_token_auth(
        http.post(&hs_url),
        "POST",
        &hs_url,
        token,
    )
    .json(&serde_json::json!({ "init_hello": init_hello_to_json(&init_hello) }))
    .send()
    .await
    .map_err(|e| format!("rosenpass_handshake_network_error: {e}"))?;
    if !hs_resp.status().is_success() {
        return Err(format!("rosenpass_handshake_http_{}", hs_resp.status()));
    }
    let hs_json: serde_json::Value = crate::client::read_bounded_json(
        hs_resp,
        crate::client::MAX_API_METADATA_BODY_BYTES,
    )
    .await
    .map_err(|e| format!("rosenpass_handshake_invalid_json: {e}"))?;
    let resp_hello = resp_hello_from_json(&hs_json)?;

    let wg_psk = rosenpass_finalize(init_state, client_xwing_sk, &resp_hello)
        .map_err(|e| format!("rosenpass_finalize_failed: {e}"))?;

    if let Some(ref psk_path) = opts.psk_out {
        write_psk_file(psk_path, &wg_psk)?;
    } else {
        apply_wg_psk(
            &opts.interface,
            &info.server_wg_public_key,
            &wg_psk,
            effective_server_wg_pk,
        )?;
    }

    if let Some(dir) = opts.pin_store_dir.as_deref() {
        all_pins.insert(pin_key, verified_key.updated_pin);
        save_rosenpass_pins(dir, &all_pins)?;
    }

    Ok((info.rekey_interval_secs.max(30), wg_psk, info.server_wg_public_key))
}

pub async fn run_rosenpass_rekey_loop(cfg: &Config, opts: &RosenpassRekeyOptions) -> Result<(), String> {
    let mut effective_opts = opts.clone();
    if effective_opts.pin_store_dir.is_none() {
        effective_opts.pin_store_dir = Some(cfg.vault_path.clone());
    }
    let token = resolve_api_token(cfg)?;
    let peer_pk_b64 = match effective_opts.peer_pubkey.as_deref() {
        Some(pk) if !pk.trim().is_empty() => pk.trim().to_string(),
        _ => read_wg_interface_pubkey(&effective_opts.interface)?,
    };
    let client_wg_pk = decode_fixed::<32>(&peer_pk_b64, "peer_pubkey")?;
    let client_xwing_sk =
        XWingSecretKey::generate().map_err(|e| format!("xwing_keygen_failed: {e}"))?;

    let api_client =
        ElektrineApiClient::new_with_tor(&cfg.server_url, cfg.tor_enabled, cfg.tor_proxy)?;
    let http = api_client.http_client().clone();

    loop {
        match run_rosenpass_handshake_once(
            &http,
            &cfg.server_url,
            &token,
            &client_xwing_sk,
            &client_wg_pk,
            &effective_opts,
        )
        .await
        {
            Ok((interval_secs, _psk, server_wg_pk)) => {
                eprintln!(
                    "elektrined rosenpass: rotated X-Wing PQ-PSK for server #{} ({}...) on interface '{}'; next rekey in {}s",
                    effective_opts.server_id,
                    server_wg_pk.chars().take(12).collect::<String>(),
                    effective_opts.interface,
                    interval_secs
                );
                if effective_opts.once {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_secs(interval_secs)).await;
            }
            Err(err) => {
                if effective_opts.once {
                    return Err(err);
                }
                eprintln!("elektrined rosenpass: rekey attempt failed ({err}); retrying in 15s");
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::rosenpass_respond;

    #[test]
    fn rosenpass_json_codec_and_handshake_roundtrip() {
        let server_sk = XWingSecretKey::generate().unwrap();
        let client_sk = XWingSecretKey::generate().unwrap();
        let server_wg = [0x11u8; 32];
        let client_wg = [0x22u8; 32];

        let (init_hello, init_state) = rosenpass_initiate(
            server_sk.public_key_bytes(),
            &server_wg,
            client_sk.public_key_bytes(),
            &client_wg,
            1_767_000_000,
        )
        .unwrap();

        let init_json = init_hello_to_json(&init_hello);
        assert!(init_json.get("sidi").and_then(|v| v.as_str()).is_some());
        assert!(init_json.get("mac1").and_then(|v| v.as_str()).is_some());

        let resp = rosenpass_respond(&server_sk, &server_wg, &init_hello).unwrap();
        let resp_json = serde_json::json!({
            "resp_hello": {
                "sidi": BASE64_STANDARD.encode(resp.resp_hello.sidi),
                "sidr": BASE64_STANDARD.encode(resp.resp_hello.sidr),
                "ect_i": BASE64_STANDARD.encode(resp.resp_hello.ect_i),
                "sct_i": BASE64_STANDARD.encode(resp.resp_hello.sct_i),
                "confirm_tag": BASE64_STANDARD.encode(resp.resp_hello.confirm_tag),
            }
        });
        let parsed_resp = resp_hello_from_json(&resp_json).unwrap();
        let client_psk = rosenpass_finalize(init_state, &client_sk, &parsed_resp).unwrap();
        assert_eq!(*client_psk, *resp.wg_psk);
    }

    #[test]
    fn verify_server_xwing_key_enforces_pin_sha256_and_ed25519_attestation() {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let server_sk = XWingSecretKey::generate().unwrap();
        let pk_bytes = server_sk.public_key_bytes();
        let sha = HEXLOWER.encode(&Sha256::digest(pk_bytes));
        let server_wg_b64 = BASE64_STANDARD.encode([0x11u8; 32]);

        let att_kp = Ed25519KeyPair::from_seed_unchecked(&[0x33u8; 32]).unwrap();
        let att_pk_b64 = BASE64_STANDARD.encode(att_kp.public_key().as_ref());
        let msg = format!("elektrine:rosenpass:xwing:v1:key-bind|42|{server_wg_b64}|{sha}");
        let sig_b64 = BASE64_STANDARD.encode(att_kp.sign(msg.as_bytes()).as_ref());

        let info = RosenpassServerInfo {
            protocol: ROSENPASS_PROTOCOL_ID.to_string(),
            server_id: 42,
            server_wg_public_key: server_wg_b64,
            server_xwing_public_key: BASE64_STANDARD.encode(pk_bytes),
            server_xwing_public_key_sha256: Some(sha.clone()),
            server_xwing_public_key_signature: Some(sig_b64),
            attestation_ed25519_pubkey: Some(att_pk_b64.clone()),
            rekey_interval_secs: 120,
        };

        assert_eq!(
            verify_server_xwing_key(&info, 42, pk_bytes, Some(&sha), Some(&att_pk_b64)).unwrap(),
            sha
        );
        assert!(
            verify_server_xwing_key(&info, 42, pk_bytes, Some(&"00".repeat(32)), None).is_err()
        );

        let mut bad_sha = info.clone();
        bad_sha.server_xwing_public_key_sha256 = Some("ff".repeat(32));
        assert!(verify_server_xwing_key(&bad_sha, 42, pk_bytes, None, None).is_err());

        let mut bad_sig = info.clone();
        bad_sig.server_xwing_public_key_signature = Some(BASE64_STANDARD.encode([0x99u8; 64]));
        assert!(verify_server_xwing_key(&bad_sig, 42, pk_bytes, None, Some(&att_pk_b64)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn write_psk_file_uses_owner_only_0600_and_rejects_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "elektrined-rosenpass-psk-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let psk_path = dir.join("peer.psk");
        let psk = [0x5Au8; 32];

        write_psk_file(&psk_path, &psk).unwrap();
        let mode = std::fs::symlink_metadata(&psk_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let target = dir.join("target.txt");
        std::fs::write(&target, b"untouched").unwrap();
        let link = dir.join("link.psk");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_psk_file(&link, &psk).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn med10_fails_closed_on_missing_attestation_signature_weak_key_and_unauthenticated_tofu_rotation() {
        use ed25519_dalek::{Signer as _, SigningKey};

        let server_sk1 = XWingSecretKey::generate().unwrap();
        let pk1 = server_sk1.public_key_bytes();
        let sha1 = HEXLOWER.encode(&Sha256::digest(pk1));
        let server_sk2 = XWingSecretKey::generate().unwrap();
        let pk2 = server_sk2.public_key_bytes();
        let sha2 = HEXLOWER.encode(&Sha256::digest(pk2));
        let server_wg_b64 = BASE64_STANDARD.encode([0x11u8; 32]);
        let other_wg_b64 = BASE64_STANDARD.encode([0x99u8; 32]);

        let att_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let att_pk_b64 = BASE64_STANDARD.encode(att_sk.verifying_key().to_bytes());
        let sign_bind = |sk: &SigningKey, wg: &str, sha: &str| {
            let msg = format!("elektrine:rosenpass:xwing:v1:key-bind|42|{wg}|{sha}");
            BASE64_STANDARD.encode(sk.sign(msg.as_bytes()).to_bytes())
        };

        // 1. attestation_ed25519_pubkey present in response WITHOUT signature must fail closed even when no CLI pin is set.
        let unsigned_with_att = RosenpassServerInfo {
            protocol: ROSENPASS_PROTOCOL_ID.to_string(),
            server_id: 42,
            server_wg_public_key: server_wg_b64.clone(),
            server_xwing_public_key: BASE64_STANDARD.encode(pk1),
            server_xwing_public_key_sha256: Some(sha1.clone()),
            server_xwing_public_key_signature: None,
            attestation_ed25519_pubkey: Some(att_pk_b64.clone()),
            rekey_interval_secs: 120,
        };
        let err = verify_server_xwing_key(&unsigned_with_att, 42, pk1, None, None).unwrap_err();
        assert!(
            err.contains("rosenpass_missing_attestation_signature"),
            "got: {err}"
        );

        // 2. Weak/small-order attestation Ed25519 public key must be rejected.
        let mut identity_pt = [0u8; 32];
        identity_pt[0] = 1;
        let mut forged_sig = [0u8; 64];
        forged_sig[..32].copy_from_slice(&identity_pt);
        let weak_info = RosenpassServerInfo {
            attestation_ed25519_pubkey: Some(BASE64_STANDARD.encode(identity_pt)),
            server_xwing_public_key_signature: Some(BASE64_STANDARD.encode(forged_sig)),
            ..unsigned_with_att.clone()
        };
        let weak_err = verify_server_xwing_key(&weak_info, 42, pk1, None, None).unwrap_err();
        assert!(
            weak_err.contains("rosenpass_attestation_pubkey_weak"),
            "got: {weak_err}"
        );

        // 3. TOFU pin established on key 1 (without attestation pubkey).
        let tofu_pin = RosenpassServerPin {
            server_wg_public_key: server_wg_b64.clone(),
            xwing_public_key_sha256: sha1.clone(),
            attestation_ed25519_pubkey: None,
        };
        let rotated_unauth = RosenpassServerInfo {
            protocol: ROSENPASS_PROTOCOL_ID.to_string(),
            server_id: 42,
            server_wg_public_key: server_wg_b64.clone(),
            server_xwing_public_key: BASE64_STANDARD.encode(pk2),
            server_xwing_public_key_sha256: Some(sha2.clone()),
            server_xwing_public_key_signature: None,
            attestation_ed25519_pubkey: None,
            rekey_interval_secs: 120,
        };
        let rot_err = verify_server_xwing_key_with_pin(
            &rotated_unauth,
            42,
            pk2,
            None,
            None,
            None,
            Some(&tofu_pin),
        )
        .unwrap_err();
        assert!(
            rot_err.contains("rosenpass_unauthenticated_key_rotation"),
            "got: {rot_err}"
        );

        // 4. Attacker attaching a fresh unpinned self-signed attestation key during TOFU rotation must STILL fail closed!
        let attacker_sk = SigningKey::from_bytes(&[0x77u8; 32]);
        let attacker_pk_b64 = BASE64_STANDARD.encode(attacker_sk.verifying_key().to_bytes());
        let attacker_self_signed = RosenpassServerInfo {
            attestation_ed25519_pubkey: Some(attacker_pk_b64),
            server_xwing_public_key_signature: Some(sign_bind(&attacker_sk, &server_wg_b64, &sha2)),
            ..rotated_unauth.clone()
        };
        let spoof_err = verify_server_xwing_key_with_pin(
            &attacker_self_signed,
            42,
            pk2,
            None,
            None,
            None,
            Some(&tofu_pin),
        )
        .unwrap_err();
        assert!(
            spoof_err.contains("rosenpass_unauthenticated_key_rotation"),
            "got: {spoof_err}"
        );

        // 5. Explicit --expected-xwing-pk authorizes rotation cleanly.
        let ok_explicit = verify_server_xwing_key_with_pin(
            &rotated_unauth,
            42,
            pk2,
            Some(&sha2),
            None,
            None,
            Some(&tofu_pin),
        )
        .unwrap();
        assert_eq!(ok_explicit.xwing_sha256, sha2);

        // 6. Rotation signed by previously pinned attestation key succeeds and updates pin.
        let attested_pin = RosenpassServerPin {
            server_wg_public_key: server_wg_b64.clone(),
            xwing_public_key_sha256: sha1,
            attestation_ed25519_pubkey: Some(att_pk_b64.clone()),
        };
        let rotated_attested = RosenpassServerInfo {
            attestation_ed25519_pubkey: Some(att_pk_b64),
            server_xwing_public_key_signature: Some(sign_bind(&att_sk, &server_wg_b64, &sha2)),
            ..rotated_unauth.clone()
        };
        let ok_attested = verify_server_xwing_key_with_pin(
            &rotated_attested,
            42,
            pk2,
            None,
            None,
            None,
            Some(&attested_pin),
        )
        .unwrap();
        assert!(ok_attested.authenticated_by_pinned_attestation);
        assert_eq!(ok_attested.updated_pin.xwing_public_key_sha256, sha2);

        // 7. Unauthenticated WireGuard server pubkey swap is refused.
        let wg_swapped = RosenpassServerInfo {
            server_wg_public_key: other_wg_b64,
            ..unsigned_with_att
        };
        let wg_err = verify_server_xwing_key_with_pin(
            &wg_swapped,
            42,
            pk1,
            None,
            None,
            Some(&server_wg_b64),
            None,
        )
        .unwrap_err();
        assert!(
            wg_err.contains("rosenpass_server_wg_pubkey_mismatch"),
            "got: {wg_err}"
        );
    }

    #[test]
    fn med10_wg_peer_verification_refuses_unknown_or_mismatched_peers() {
        let peer_a = BASE64_STANDARD.encode([0x11u8; 32]);
        let peer_b = BASE64_STANDARD.encode([0x22u8; 32]);
        let peer_evil = BASE64_STANDARD.encode([0x99u8; 32]);

        let parsed = parse_wg_peers_output(&format!("{peer_a}\n  {peer_b}  \n\n"));
        assert_eq!(parsed, vec![peer_a.clone(), peer_b.clone()]);

        assert!(verify_wg_peer_configured("wg0", &peer_a, &parsed, None).is_ok());
        assert!(verify_wg_peer_configured("wg0", &peer_a, &parsed, Some(&peer_a)).is_ok());

        let unknown_err = verify_wg_peer_configured("wg0", &peer_evil, &parsed, None).unwrap_err();
        assert!(
            unknown_err.contains("rosenpass_unknown_wg_peer"),
            "got: {unknown_err}"
        );

        let mismatch_err =
            verify_wg_peer_configured("wg0", &peer_a, &parsed, Some(&peer_b)).unwrap_err();
        assert!(
            mismatch_err.contains("rosenpass_server_wg_pubkey_mismatch"),
            "got: {mismatch_err}"
        );

        assert!(verify_wg_peer_configured("-bad", &peer_a, &parsed, None).is_err());
    }

    #[tokio::test]
    async fn med10_handshake_enforces_bounded_json_and_persistent_tofu_across_rekeys() {
        use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::{get, post}};
        use std::sync::{Arc, Mutex};
        use tokio::net::TcpListener;

        let server_sk1 = Arc::new(XWingSecretKey::generate().unwrap());
        let server_sk2 = Arc::new(XWingSecretKey::generate().unwrap());
        let server_wg = [0x11u8; 32];
        let server_wg_b64 = BASE64_STANDARD.encode(server_wg);

        #[derive(Clone, Copy)]
        enum Mode {
            Key1,
            Key2Unauth,
            OversizedInfo,
            OversizedHandshake,
        }
        let mode = Arc::new(Mutex::new(Mode::Key1));

        let app = Router::new()
            .route(
                "/api/maid/servers/42/rosenpass",
                get({
                    let mode = mode.clone();
                    let sk1 = server_sk1.clone();
                    let sk2 = server_sk2.clone();
                    let wg_b64 = server_wg_b64.clone();
                    move || {
                        let mode = mode.clone();
                        let sk1 = sk1.clone();
                        let sk2 = sk2.clone();
                        let wg_b64 = wg_b64.clone();
                        async move {
                            let cur = *mode.lock().unwrap();
                            match cur {
                                Mode::OversizedInfo => {
                                    let big = vec![b' '; crate::client::MAX_API_METADATA_BODY_BYTES + 2048];
                                    (StatusCode::OK, big).into_response()
                                }
                                Mode::Key2Unauth => {
                                    let pk = sk2.public_key_bytes();
                                    let sha = HEXLOWER.encode(&Sha256::digest(pk));
                                    Json(serde_json::json!({
                                        "protocol": ROSENPASS_PROTOCOL_ID,
                                        "server_id": 42,
                                        "server_wg_public_key": wg_b64,
                                        "server_xwing_public_key": BASE64_STANDARD.encode(pk),
                                        "server_xwing_public_key_sha256": sha,
                                        "rekey_interval_secs": 120
                                    }))
                                    .into_response()
                                }
                                Mode::Key1 | Mode::OversizedHandshake => {
                                    let pk = sk1.public_key_bytes();
                                    let sha = HEXLOWER.encode(&Sha256::digest(pk));
                                    Json(serde_json::json!({
                                        "protocol": ROSENPASS_PROTOCOL_ID,
                                        "server_id": 42,
                                        "server_wg_public_key": wg_b64,
                                        "server_xwing_public_key": BASE64_STANDARD.encode(pk),
                                        "server_xwing_public_key_sha256": sha,
                                        "rekey_interval_secs": 120
                                    }))
                                    .into_response()
                                }
                            }
                        }
                    }
                }),
            )
            .route(
                "/api/maid/servers/42/rosenpass/handshake",
                post({
                    let mode = mode.clone();
                    let sk1 = server_sk1.clone();
                    move |Json(body): Json<serde_json::Value>| {
                        let mode = mode.clone();
                        let sk1 = sk1.clone();
                        async move {
                            let cur = *mode.lock().unwrap();
                            if matches!(cur, Mode::OversizedHandshake) {
                                let big = vec![b' '; crate::client::MAX_API_METADATA_BODY_BYTES + 2048];
                                return (StatusCode::OK, big).into_response();
                            }
                            let ih = &body["init_hello"];
                            let init_hello = RosenpassInitHello {
                                sidi: decode_fixed::<4>(ih["sidi"].as_str().unwrap(), "sidi").unwrap(),
                                espk_i: decode_fixed::<XWING_PUBLIC_KEY_LEN>(ih["espk_i"].as_str().unwrap(), "espk_i").unwrap(),
                                sct_r: decode_fixed::<XWING_CIPHERTEXT_LEN>(ih["sct_r"].as_str().unwrap(), "sct_r").unwrap(),
                                enc_nonce: decode_fixed::<12>(ih["enc_nonce"].as_str().unwrap(), "enc_nonce").unwrap(),
                                encrypted_identity: BASE64_STANDARD
                                    .decode(ih["encrypted_identity"].as_str().unwrap())
                                    .unwrap(),
                                mac1: decode_fixed::<32>(ih["mac1"].as_str().unwrap(), "mac1").unwrap(),
                            };
                            let resp = rosenpass_respond(&sk1, &server_wg, &init_hello).unwrap();
                            Json(serde_json::json!({
                                "resp_hello": {
                                    "sidi": BASE64_STANDARD.encode(resp.resp_hello.sidi),
                                    "sidr": BASE64_STANDARD.encode(resp.resp_hello.sidr),
                                    "ect_i": BASE64_STANDARD.encode(resp.resp_hello.ect_i),
                                    "sct_i": BASE64_STANDARD.encode(resp.resp_hello.sct_i),
                                    "confirm_tag": BASE64_STANDARD.encode(resp.resp_hello.confirm_tag),
                                }
                            }))
                            .into_response()
                        }
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = std::env::temp_dir().join(format!("elektrined-rp-tofu-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let psk_path = dir.join("wg.psk");
        let http = reqwest::Client::new();
        let client_sk = XWingSecretKey::generate().unwrap();
        let client_wg = [0x22u8; 32];

        // 0. Refuses completely unpinned handshake (no pin_store_dir, no expected_xwing_pk, no attestation_pubkey).
        let unpinned_opts = RosenpassRekeyOptions {
            server_id: 42,
            interface: "wg0".to_string(),
            peer_pubkey: None,
            psk_out: Some(psk_path.clone()),
            expected_xwing_pk: None,
            attestation_pubkey: None,
            server_wg_pubkey: None,
            pin_store_dir: None,
            once: true,
        };
        let unpinned_err = run_rosenpass_handshake_once(
            &http,
            &base_url,
            "tok",
            &client_sk,
            &client_wg,
            &unpinned_opts,
        )
        .await
        .unwrap_err();
        assert!(
            unpinned_err.contains("rosenpass_unauthenticated_server_key"),
            "got: {unpinned_err}"
        );

        let opts = RosenpassRekeyOptions {
            pin_store_dir: Some(dir.clone()),
            ..unpinned_opts
        };

        // 1. First handshake succeeds and persists TOFU pin.
        let (interval, _psk, wg_pk) = run_rosenpass_handshake_once(
            &http,
            &base_url,
            "tok",
            &client_sk,
            &client_wg,
            &opts,
        )
        .await
        .expect("initial TOFU handshake");
        assert_eq!(interval, 120);
        assert_eq!(wg_pk, server_wg_b64);
        assert!(dir.join(ROSENPASS_PINS_FILE).exists());

        // 2. Unauthenticated rotation to key 2 is blocked by persisted TOFU pin!
        *mode.lock().unwrap() = Mode::Key2Unauth;
        let rot_err = run_rosenpass_handshake_once(
            &http,
            &base_url,
            "tok",
            &client_sk,
            &client_wg,
            &opts,
        )
        .await
        .unwrap_err();
        assert!(
            rot_err.contains("rosenpass_unauthenticated_key_rotation"),
            "got: {rot_err}"
        );

        // 3. Oversized /rosenpass info response is rejected by read_bounded_json.
        *mode.lock().unwrap() = Mode::OversizedInfo;
        let big_info_err = run_rosenpass_handshake_once(
            &http,
            &base_url,
            "tok",
            &client_sk,
            &client_wg,
            &opts,
        )
        .await
        .unwrap_err();
        assert!(
            big_info_err.contains("safety limit"),
            "got: {big_info_err}"
        );

        // 4. Oversized /rosenpass/handshake response is rejected by read_bounded_json.
        *mode.lock().unwrap() = Mode::OversizedHandshake;
        let big_hs_err = run_rosenpass_handshake_once(
            &http,
            &base_url,
            "tok",
            &client_sk,
            &client_wg,
            &opts,
        )
        .await
        .unwrap_err();
        assert!(
            big_hs_err.contains("safety limit"),
            "got: {big_hs_err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
        srv.abort();
    }

    #[test]
    fn h11_blocks_two_step_tofu_pin_hijack_via_unauthenticated_attestation_upgrade() {
        use ed25519_dalek::{Signer as _, SigningKey};

        let sk1 = XWingSecretKey::generate().unwrap();
        let pk1 = sk1.public_key_bytes();
        let sha1 = HEXLOWER.encode(&Sha256::digest(pk1));
        let sk2 = XWingSecretKey::generate().unwrap();
        let pk2 = sk2.public_key_bytes();
        let sha2 = HEXLOWER.encode(&Sha256::digest(pk2));

        let wg1 = BASE64_STANDARD.encode([0x11u8; 32]);
        let wg2 = BASE64_STANDARD.encode([0x22u8; 32]);

        let attacker_sk = SigningKey::from_bytes(&[0x99u8; 32]);
        let attacker_pk_b64 = BASE64_STANDARD.encode(attacker_sk.verifying_key().to_bytes());
        let legit_sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let legit_pk_b64 = BASE64_STANDARD.encode(legit_sk.verifying_key().to_bytes());

        let sign_bind = |sk: &SigningKey, wg: &str, sha: &str| -> String {
            let msg = format!("elektrine:rosenpass:xwing:v1:key-bind|42|{wg}|{sha}");
            BASE64_STANDARD.encode(sk.sign(msg.as_bytes()).to_bytes())
        };

        // Initial TOFU pin established without attestation key.
        let initial_info = RosenpassServerInfo {
            protocol: ROSENPASS_PROTOCOL_ID.to_string(),
            server_id: 42,
            server_wg_public_key: wg1.clone(),
            server_xwing_public_key: BASE64_STANDARD.encode(pk1),
            server_xwing_public_key_sha256: Some(sha1.clone()),
            server_xwing_public_key_signature: None,
            attestation_ed25519_pubkey: None,
            rekey_interval_secs: 120,
        };
        let initial_verified =
            verify_server_xwing_key_with_pin(&initial_info, 42, pk1, None, None, None, None)
                .expect("initial TOFU pin succeeds");
        assert!(initial_verified.updated_pin.attestation_ed25519_pubkey.is_none());

        // Step 1 of 2-step hijack: attacker echoes same (wg1, pk1) but attaches self-signed attacker_pk.
        let step1_info = RosenpassServerInfo {
            attestation_ed25519_pubkey: Some(attacker_pk_b64.clone()),
            server_xwing_public_key_signature: Some(sign_bind(&attacker_sk, &wg1, &sha1)),
            ..initial_info.clone()
        };
        let step1_res = verify_server_xwing_key_with_pin(
            &step1_info,
            42,
            pk1,
            None,
            None,
            None,
            Some(&initial_verified.updated_pin),
        )
        .expect("same pinned key still verifies");
        assert!(
            step1_res.updated_pin.attestation_ed25519_pubkey.is_none(),
            "existing TOFU pin must NEVER be upgraded to an unauthenticated API attestation key"
        );

        // Step 2 of 2-step hijack: attacker rotates X-Wing key signed by attacker_pk -> MUST FAIL CLOSED!
        let step2_xwing_rotate = RosenpassServerInfo {
            protocol: ROSENPASS_PROTOCOL_ID.to_string(),
            server_id: 42,
            server_wg_public_key: wg1.clone(),
            server_xwing_public_key: BASE64_STANDARD.encode(pk2),
            server_xwing_public_key_sha256: Some(sha2.clone()),
            attestation_ed25519_pubkey: Some(attacker_pk_b64.clone()),
            server_xwing_public_key_signature: Some(sign_bind(&attacker_sk, &wg1, &sha2)),
            rekey_interval_secs: 120,
        };
        let err_xwing = verify_server_xwing_key_with_pin(
            &step2_xwing_rotate,
            42,
            pk2,
            None,
            None,
            None,
            Some(&step1_res.updated_pin),
        )
        .unwrap_err();
        assert!(
            err_xwing.contains("rosenpass_unauthenticated_key_rotation"),
            "got: {err_xwing}"
        );

        // Step 2 variant: attacker rotates WireGuard server pubkey signed by attacker_pk -> MUST FAIL CLOSED!
        let step2_wg_rotate = RosenpassServerInfo {
            server_wg_public_key: wg2.clone(),
            server_xwing_public_key_signature: Some(sign_bind(&attacker_sk, &wg2, &sha1)),
            ..step1_info.clone()
        };
        let err_wg = verify_server_xwing_key_with_pin(
            &step2_wg_rotate,
            42,
            pk1,
            None,
            None,
            None,
            Some(&step1_res.updated_pin),
        )
        .unwrap_err();
        assert!(
            err_wg.contains("rosenpass_unauthenticated_wg_key_rotation"),
            "got: {err_wg}"
        );

        // Explicit CLI/env --attestation-pubkey IS allowed to upgrade an existing TOFU pin.
        let legit_info = RosenpassServerInfo {
            attestation_ed25519_pubkey: Some(legit_pk_b64.clone()),
            server_xwing_public_key_signature: Some(sign_bind(&legit_sk, &wg1, &sha1)),
            ..initial_info
        };
        let explicit_upgrade = verify_server_xwing_key_with_pin(
            &legit_info,
            42,
            pk1,
            None,
            Some(&legit_pk_b64),
            None,
            Some(&initial_verified.updated_pin),
        )
        .expect("explicit attestation pin upgrade succeeds");
        assert_eq!(
            explicit_upgrade.updated_pin.attestation_ed25519_pubkey.as_deref(),
            Some(legit_pk_b64.as_str())
        );

        // Initial pin creation (persisted_pin == None) with valid attestation key persists it.
        let initial_attested =
            verify_server_xwing_key_with_pin(&legit_info, 42, pk1, None, None, None, None)
                .expect("initial attested TOFU pin succeeds");
        assert_eq!(
            initial_attested.updated_pin.attestation_ed25519_pubkey.as_deref(),
            Some(legit_pk_b64.as_str())
        );
    }
}
