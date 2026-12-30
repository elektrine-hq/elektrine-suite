use crate::crypto::b64::*;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use blake3::Hasher;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const KEYCHAIN_SERVICE: &str = "com.elektrine.elektrined";
const SESSION_ENVELOPE_AAD_V1: &[u8] = b"elektrined-saved-session-v1";

fn session_envelope_aad_v2(version: u8, backend: &str, account: &str) -> Vec<u8> {
    format!("elektrined-saved-session-v2|v={version}|backend={backend}|account={account}")
        .into_bytes()
}

#[cfg(unix)]
pub(crate) fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0x10000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
}

pub(crate) fn read_owner_file(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(unix_o_nofollow())
            .open(path)?;
        let meta = f.metadata()?;
        if !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to read non-regular file",
            ));
        }
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }

    #[cfg(not(unix))]
    {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to follow symlink or non-regular file",
            ));
        }
        let mut f = fs::File::open(path)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        Ok(buf)
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn apply_windows_owner_only_acl(path: &Path, is_dir: bool) -> Result<(), String> {
    let sys_root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let icacls = sys_root.join("System32").join("icacls.exe");
    let user = std::env::var("USERNAME")
        .ok()
        .map(|u| u.trim().to_string())
        .filter(|u| !u.is_empty() && !u.chars().any(|c| c.is_control() || matches!(c, '*' | '?')))
        .ok_or_else(|| "Unable to determine current Windows user for ACL hardening".to_string())?;
    let domain = std::env::var("USERDOMAIN")
        .ok()
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty() && !d.chars().any(|c| c.is_control() || matches!(c, '*' | '?')));
    let principal = match domain {
        Some(d) => format!("{d}\\{user}"),
        None => user,
    };
    let grant = if is_dir {
        format!("{principal}:(OI)(CI)F")
    } else {
        format!("{principal}:(F)")
    };
    let output = std::process::Command::new(&icacls)
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|e| format!("Failed to invoke icacls for {}: {e}", path.display()))?;
    if !output.status.success() {
        return Err(format!(
            "icacls failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SavedDaemonSession {
    pub version: u8,
    pub server_url: String,
    pub username: String,
    #[serde(default)]
    pub user_id: Option<u64>,
    #[serde(default)]
    pub primary_domain: Option<String>,
    pub auth_token: String,
    pub mdk_b64: String,
    pub kt_public_key: Option<String>,
    pub kt_origin: String,
    pub kt_verified: bool,
    #[zeroize(skip)]
    pub kt_tree_size: Option<u64>,
    #[serde(default)]
    pub kt_root_hash: Option<String>,
    #[serde(default)]
    pub min_srp_version: u8,
    #[serde(default)]
    #[zeroize(skip)]
    pub tor_enabled: bool,
    #[serde(default)]
    #[zeroize(skip)]
    pub tor_proxy: Option<std::net::SocketAddr>,
    #[serde(default)]
    #[zeroize(skip)]
    pub theme: Option<crate::client::AccountTheme>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonNetworkSettings {
    pub tor_enabled: bool,
    pub tor_proxy: std::net::SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonKtSettings {
    pub kt_public_key: Option<String>,
    pub kt_origin: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonUpdateSettings {
    pub check_updates: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonRuntimeBinds {
    pub ui_bind: std::net::SocketAddr,
    pub imap_bind: std::net::SocketAddr,
    pub smtp_bind: std::net::SocketAddr,
    pub webdav_bind: std::net::SocketAddr,
}

#[derive(Serialize, Deserialize)]
struct EncryptedSessionEnvelope {
    version: u8,
    backend: String,
    iv: String,
    ciphertext: String,
    #[serde(default)]
    dpapi_wrapped_key: Option<String>,
}

fn session_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("session.enc")
}

fn fallback_key_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("session.key")
}

fn network_settings_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("network.json")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PersistedKtRecipientEntry {
    pub fingerprint: String,
    #[serde(default)]
    pub tree_position: u64,
    #[serde(default)]
    pub leaf_timestamp_ms: u64,
    #[serde(default)]
    pub key_epoch: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct PersistedKtState {
    pub origin: String,
    pub log_key_b64: String,
    pub tree_size: u64,
    pub root_hash: String,
    #[serde(default)]
    pub witness_quorum: usize,
    #[serde(default)]
    pub witness_keys: Vec<String>,
    #[serde(default)]
    pub recipients: std::collections::HashMap<String, PersistedKtRecipientEntry>,
}

fn pq_opaque_pins_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("pq_opaque_pins.json")
}

fn dpop_key_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("dpop_ed25519.key")
}

fn dpop_dpapi_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("dpop_ed25519.dpapi")
}

fn dpop_keychain_account(vault_dir: &Path) -> String {
    format!("{}-dpop-ed25519", keychain_account_for_vault(vault_dir))
}

fn decode_dpop_seed(raw: &[u8]) -> Result<[u8; 32], String> {
    let trimmed = std::str::from_utf8(raw)
        .map_err(|_| "Corrupted DPoP key material (non-UTF8)".to_string())?
        .trim();
    let decoded = Zeroizing::new(
        BASE64_STANDARD
            .decode(trimmed)
            .map_err(|e| format!("Corrupted DPoP key base64: {e}"))?,
    );
    let seed: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| "Corrupted DPoP key length (expected 32 bytes)".to_string())?;
    Ok(seed)
}

fn load_dpop_seed_from_os_keychain(vault_dir: &Path) -> Option<[u8; 32]> {
    let _account = dpop_keychain_account(vault_dir);

    #[cfg(target_os = "macos")]
    {
        if let Ok(mut raw) = macos_load_generic_password(&_account) {
            let res = decode_dpop_seed(&raw).ok();
            raw.zeroize();
            return res;
        }
        None
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(mut raw) = linux_secret_tool_lookup(&_account) {
            let res = decode_dpop_seed(&raw).ok();
            raw.zeroize();
            return res;
        }
        None
    }

    #[cfg(target_os = "windows")]
    {
        let dpapi_path = dpop_dpapi_file_path(vault_dir);
        if let Ok(b64_bytes) = read_owner_file(&dpapi_path)
            && let Ok(b64) = String::from_utf8(b64_bytes)
            && let Ok(mut raw) = windows_dpapi_unprotect(b64.trim())
        {
            let res: Option<[u8; 32]> = raw.as_slice().try_into().ok();
            raw.zeroize();
            return res;
        }
        None
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        None
    }
}

fn store_dpop_seed_in_os_keychain(vault_dir: &Path, seed: &[u8; 32]) -> Result<(), String> {
    let _account = dpop_keychain_account(vault_dir);
    let mut encoded = Zeroizing::new(BASE64_STANDARD.encode(seed));

    #[cfg(target_os = "macos")]
    {
        let res = macos_store_generic_password(&_account, &encoded);
        encoded.zeroize();
        res
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let res = linux_secret_tool_store(&_account, &encoded);
        encoded.zeroize();
        res
    }

    #[cfg(target_os = "windows")]
    {
        encoded.zeroize();
        ensure_secure_dir(vault_dir)?;
        let wrapped = windows_dpapi_protect(seed)?;
        write_owner_only_file(&dpop_dpapi_file_path(vault_dir), wrapped.as_bytes())
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        encoded.zeroize();
        Err("OS keychain is unavailable on this platform".to_string())
    }
}

fn delete_os_dpop_keychain_entry(vault_dir: &Path) {
    if std::env::var("ELEKTRINE_KEYCHAIN_BACKEND")
        .map(|v| v.eq_ignore_ascii_case("file") || v.eq_ignore_ascii_case("disabled"))
        .unwrap_or(false)
    {
        return;
    }

    let _account = dpop_keychain_account(vault_dir);

    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                &_account,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(bin) = resolve_secret_tool_bin() {
            let _ = std::process::Command::new(bin)
                .args(["clear", "service", KEYCHAIN_SERVICE, "account", &_account])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

fn dpop_key_mem_cache() -> &'static Mutex<HashMap<PathBuf, crate::crypto::dpop::DpopKey>> {
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, crate::crypto::dpop::DpopKey>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn load_or_create_dpop_key(vault_dir: &Path) -> Result<crate::crypto::dpop::DpopKey, String> {
    if let Ok(cache) = dpop_key_mem_cache().lock()
        && let Some(cached) = cache.get(vault_dir)
    {
        return Ok(cached.clone());
    }
    let backend = std::env::var("ELEKTRINE_KEYCHAIN_BACKEND").ok();
    let key = load_or_create_dpop_key_with_policy(
        vault_dir,
        backend.as_deref(),
        insecure_file_keystore_opted_in(),
    )?;
    if let Ok(mut cache) = dpop_key_mem_cache().lock() {
        cache.insert(vault_dir.to_path_buf(), key.clone());
    }
    Ok(key)
}

fn load_or_create_dpop_key_with_policy(
    vault_dir: &Path,
    backend_override: Option<&str>,
    allow_insecure_file: bool,
) -> Result<crate::crypto::dpop::DpopKey, String> {
    let path = dpop_key_file_path(vault_dir);
    let force_file_or_disabled = backend_override
        .map(|v| v.eq_ignore_ascii_case("file") || v.eq_ignore_ascii_case("disabled"))
        .unwrap_or(false);

    if !force_file_or_disabled {
        if let Some(mut seed) = load_dpop_seed_from_os_keychain(vault_dir) {
            let key = crate::crypto::dpop::DpopKey::from_seed(seed);
            seed.zeroize();
            // Scrub any legacy plaintext file once OS keychain holds the key.
            scrub_and_remove_file(&path);
            return Ok(key);
        }

        // Migrate an existing legacy plaintext DPoP key into OS keychain when possible.
        if let Ok(mut raw) = read_owner_file(&path) {
            let seed_res = decode_dpop_seed(&raw);
            raw.zeroize();
            let mut seed = seed_res?;
            if store_dpop_seed_in_os_keychain(vault_dir, &seed).is_ok() {
                let key = crate::crypto::dpop::DpopKey::from_seed(seed);
                seed.zeroize();
                scrub_and_remove_file(&path);
                return Ok(key);
            }
            if allow_insecure_file {
                let key = crate::crypto::dpop::DpopKey::from_seed(seed);
                seed.zeroize();
                return Ok(key);
            }
            seed.zeroize();
            return Err(
                "OS keychain is unavailable; refusing to use plaintext dpop_ed25519.key without ELEKTRINED_INSECURE_FILE_KEYSTORE=1"
                    .to_string(),
            );
        }

        let key = crate::crypto::dpop::DpopKey::generate();
        let mut seed = key.seed_bytes();
        if store_dpop_seed_in_os_keychain(vault_dir, &seed).is_ok() {
            seed.zeroize();
            return Ok(key);
        }
        seed.zeroize();

        if !allow_insecure_file {
            return Err(
                "OS keychain is unavailable; refusing to store plaintext dpop_ed25519.key on disk (install libsecret/Keychain or set ELEKTRINED_INSECURE_FILE_KEYSTORE=1)"
                    .to_string(),
            );
        }

        ensure_secure_dir(vault_dir)?;
        let mut encoded = Zeroizing::new(BASE64_STANDARD.encode(key.seed_bytes()));
        let res = write_owner_only_file(&path, encoded.as_bytes());
        encoded.zeroize();
        res?;
        return Ok(key);
    }

    if !allow_insecure_file {
        return Err(
            "Refusing plaintext dpop_ed25519.key storage without ELEKTRINED_INSECURE_FILE_KEYSTORE=1"
                .to_string(),
        );
    }

    match read_owner_file(&path) {
        Ok(mut raw) => {
            let seed_res = decode_dpop_seed(&raw);
            raw.zeroize();
            let mut seed = seed_res?;
            let key = crate::crypto::dpop::DpopKey::from_seed(seed);
            seed.zeroize();
            Ok(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure_secure_dir(vault_dir)?;
            let key = crate::crypto::dpop::DpopKey::generate();
            let mut encoded = Zeroizing::new(BASE64_STANDARD.encode(key.seed_bytes()));
            let res = write_owner_only_file(&path, encoded.as_bytes());
            encoded.zeroize();
            res?;
            Ok(key)
        }
        Err(e) => Err(format!("Failed to read DPoP key file: {e}")),
    }
}

pub fn save_daemon_pq_opaque_pins(
    vault_dir: &Path,
    pins: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;
    let bytes = serde_json::to_vec_pretty(pins)
        .map_err(|e| format!("Failed to serialize PQ-OPAQUE key pins: {e}"))?;
    write_owner_only_file(&pq_opaque_pins_file_path(vault_dir), &bytes)
}

pub fn load_daemon_pq_opaque_pins(
    vault_dir: &Path,
) -> Result<std::collections::HashMap<String, String>, String> {
    let path = pq_opaque_pins_file_path(vault_dir);
    let raw = match read_owner_file(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(std::collections::HashMap::new());
        }
        Err(e) => return Err(format!("Failed to read PQ-OPAQUE key pins: {e}")),
    };
    serde_json::from_slice(&raw)
        .map_err(|e| format!("Failed to parse corrupted PQ-OPAQUE key pins JSON: {e}"))
}

fn kt_state_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("kt_state.json")
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistedOmrState {
    #[serde(default)]
    pub key_handle: Option<String>,
    #[serde(default)]
    pub last_scanned_epoch: Option<u64>,
}

fn omr_state_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("omr_state.json")
}

pub fn save_daemon_omr_state(vault_dir: &Path, state: &PersistedOmrState) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("Failed to serialize OMR Ghost Pool state: {e}"))?;
    write_owner_only_file(&omr_state_file_path(vault_dir), &bytes)
}

pub fn load_daemon_omr_state(vault_dir: &Path) -> Option<PersistedOmrState> {
    let raw = read_owner_file(&omr_state_file_path(vault_dir)).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn save_daemon_kt_state(vault_dir: &Path, state: &PersistedKtState) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| format!("Failed to serialize KT checkpoint state: {e}"))?;
    write_owner_only_file(&kt_state_file_path(vault_dir), &bytes)
}

pub fn load_daemon_kt_state(vault_dir: &Path) -> Result<Option<PersistedKtState>, String> {
    let path = kt_state_file_path(vault_dir);
    let raw = match read_owner_file(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Failed to read KT checkpoint state: {e}")),
    };
    serde_json::from_slice(&raw)
        .map(Some)
        .map_err(|e| format!("Failed to parse corrupted KT checkpoint state JSON: {e}"))
}

fn recipient_pins_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("recipient_pins.json")
}

pub fn save_daemon_recipient_pins(
    vault_dir: &Path,
    pins: &std::collections::HashMap<String, String>,
) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;
    let bytes = serde_json::to_vec_pretty(pins)
        .map_err(|e| format!("Failed to serialize recipient key pins: {e}"))?;
    write_owner_only_file(&recipient_pins_file_path(vault_dir), &bytes)
}

pub fn load_daemon_recipient_pins(
    vault_dir: &Path,
) -> Result<std::collections::HashMap<String, String>, String> {
    let path = recipient_pins_file_path(vault_dir);
    let raw = match read_owner_file(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(std::collections::HashMap::new());
        }
        Err(e) => return Err(format!("Failed to read recipient key pins: {e}")),
    };
    serde_json::from_slice(&raw)
        .map_err(|e| format!("Failed to parse corrupted recipient key pins JSON: {e}"))
}

pub fn save_daemon_network_settings(
    vault_dir: &Path,
    settings: &DaemonNetworkSettings,
) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;
    let bytes = serde_json::to_vec_pretty(settings)
        .map_err(|e| format!("Failed to serialize network settings: {e}"))?;
    write_owner_only_file(&network_settings_file_path(vault_dir), &bytes)
}

pub fn load_daemon_network_settings(vault_dir: &Path) -> Option<DaemonNetworkSettings> {
    let path = network_settings_file_path(vault_dir);
    let raw = read_owner_file(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn kt_settings_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("kt.json")
}

pub fn save_daemon_kt_settings(
    vault_dir: &Path,
    settings: &DaemonKtSettings,
) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;
    let bytes = serde_json::to_vec_pretty(settings)
        .map_err(|e| format!("Failed to serialize KT settings: {e}"))?;
    write_owner_only_file(&kt_settings_file_path(vault_dir), &bytes)
}

pub fn load_daemon_kt_settings(vault_dir: &Path) -> Option<DaemonKtSettings> {
    let path = kt_settings_file_path(vault_dir);
    let raw = read_owner_file(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn update_settings_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("updates.json")
}

pub fn save_daemon_update_settings(
    vault_dir: &Path,
    settings: &DaemonUpdateSettings,
) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;
    let bytes = serde_json::to_vec_pretty(settings)
        .map_err(|e| format!("Failed to serialize update settings: {e}"))?;
    write_owner_only_file(&update_settings_file_path(vault_dir), &bytes)
}

pub fn load_daemon_update_settings(vault_dir: &Path) -> Option<DaemonUpdateSettings> {
    let path = update_settings_file_path(vault_dir);
    let raw = read_owner_file(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn runtime_binds_file_path(vault_dir: &Path) -> PathBuf {
    vault_dir.join("runtime_binds.json")
}

pub fn save_daemon_runtime_binds(
    vault_dir: &Path,
    binds: &DaemonRuntimeBinds,
) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;
    let bytes = serde_json::to_vec_pretty(binds)
        .map_err(|e| format!("Failed to serialize runtime binds: {e}"))?;
    write_owner_only_file(&runtime_binds_file_path(vault_dir), &bytes)
}

pub fn load_daemon_runtime_binds(vault_dir: &Path) -> Option<DaemonRuntimeBinds> {
    let path = runtime_binds_file_path(vault_dir);
    let raw = read_owner_file(&path).ok()?;
    serde_json::from_slice(&raw).ok()
}

pub fn clear_daemon_runtime_binds(vault_dir: &Path) {
    let _ = fs::remove_file(runtime_binds_file_path(vault_dir));
}

fn keychain_account_for_vault(vault_dir: &Path) -> String {
    let canonical = vault_dir
        .canonicalize()
        .unwrap_or_else(|_| vault_dir.to_path_buf());
    let mut h = Hasher::new();
    h.update(b"elektrined-keychain-account-v1|");
    h.update(canonical.to_string_lossy().as_bytes());
    let hex = data_encoding::HEXLOWER.encode(h.finalize().as_bytes());
    format!("vault-{}", &hex[..16])
}

pub fn has_saved_session(vault_dir: &Path) -> bool {
    fs::symlink_metadata(session_file_path(vault_dir))
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

pub fn save_daemon_session(vault_dir: &Path, session: &SavedDaemonSession) -> Result<(), String> {
    ensure_secure_dir(vault_dir)?;

    let mut wrapping_key = [0u8; 32];
    crate::crypto::b64::fill_csprng(&mut wrapping_key);

    let (backend_name, dpapi_wrapped_key) = store_wrapping_key(vault_dir, &wrapping_key)?;

    let mut iv = [0u8; 12];
    crate::crypto::b64::fill_csprng(&mut iv);

    let mut plaintext =
        serde_json::to_vec(session).map_err(|e| format!("Failed to serialize session: {e}"))?;

    let cipher = Aes256Gcm::new_from_slice(&wrapping_key).map_err(|_| "Invalid AES key")?;
    wrapping_key.zeroize();

    let account = keychain_account_for_vault(vault_dir);
    let aad = session_envelope_aad_v2(2, &backend_name, &account);
    let ciphertext_res = cipher.encrypt(
        &Nonce::from(iv),
        Payload {
            msg: &plaintext,
            aad: &aad,
        },
    );
    plaintext.zeroize();

    let ciphertext = ciphertext_res.map_err(|_| "Failed to encrypt session envelope")?;

    let envelope = EncryptedSessionEnvelope {
        version: 2,
        backend: backend_name,
        iv: BASE64_STANDARD.encode(iv),
        ciphertext: BASE64_STANDARD.encode(ciphertext),
        dpapi_wrapped_key,
    };

    let serialized = serde_json::to_vec_pretty(&envelope)
        .map_err(|e| format!("Failed to format session envelope: {e}"))?;

    write_owner_only_file(&session_file_path(vault_dir), &serialized)
}

pub fn load_daemon_session(vault_dir: &Path) -> Result<Option<SavedDaemonSession>, String> {
    let path = session_file_path(vault_dir);
    let raw = match read_owner_file(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Failed to read {}: {e}", path.display())),
    };
    let envelope: EncryptedSessionEnvelope =
        serde_json::from_slice(&raw).map_err(|e| format!("Corrupted session.enc JSON: {e}"))?;

    if envelope.version != 1 && envelope.version != 2 {
        return Err(format!(
            "Unsupported session.enc version {}",
            envelope.version
        ));
    }

    let iv_vec = BASE64_STANDARD
        .decode(envelope.iv.trim())
        .map_err(|_| "Invalid session.enc IV base64".to_string())?;
    if iv_vec.len() != 12 {
        return Err("Invalid session.enc IV length".to_string());
    }
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);

    let ciphertext = BASE64_STANDARD
        .decode(envelope.ciphertext.trim())
        .map_err(|_| "Invalid session.enc ciphertext base64".to_string())?;

    let mut wrapping_key = load_wrapping_key(
        vault_dir,
        &envelope.backend,
        envelope.dpapi_wrapped_key.as_deref(),
    )?;

    let cipher = Aes256Gcm::new_from_slice(&wrapping_key).map_err(|_| "Invalid AES key")?;
    wrapping_key.zeroize();

    let aad_v2;
    let aad: &[u8] = if envelope.version == 2 {
        let account = keychain_account_for_vault(vault_dir);
        aad_v2 = session_envelope_aad_v2(envelope.version, &envelope.backend, &account);
        &aad_v2
    } else {
        SESSION_ENVELOPE_AAD_V1
    };

    let mut plaintext = cipher
        .decrypt(
            &Nonce::from(iv),
            Payload {
                msg: &ciphertext,
                aad,
            },
        )
        .map_err(|_| "Session envelope authentication failed".to_string())?;

    let parsed = serde_json::from_slice::<SavedDaemonSession>(&plaintext)
        .map_err(|e| format!("Invalid decrypted session payload: {e}"));
    plaintext.zeroize();

    parsed.map(Some)
}

pub fn clear_daemon_session(vault_dir: &Path) -> Result<(), String> {
    let enc_path = session_file_path(vault_dir);
    if fs::symlink_metadata(&enc_path).is_ok() {
        let _ = fs::remove_file(&enc_path);
    }

    let key_path = fallback_key_file_path(vault_dir);
    scrub_and_remove_file(&key_path);

    let dpop_path = dpop_key_file_path(vault_dir);
    scrub_and_remove_file(&dpop_path);

    let dpop_dpapi_path = dpop_dpapi_file_path(vault_dir);
    scrub_and_remove_file(&dpop_dpapi_path);

    if let Ok(mut cache) = dpop_key_mem_cache().lock() {
        cache.remove(vault_dir);
    }
    delete_os_keychain_entry(vault_dir);
    delete_os_dpop_keychain_entry(vault_dir);
    Ok(())
}

pub fn load_or_create_bridge_password(vault_dir: &Path, fallback_random: &str) -> String {
    let account = format!("{}-bridge-auth", keychain_account_for_vault(vault_dir));

    if std::env::var("ELEKTRINE_KEYCHAIN_BACKEND")
        .map(|v| v.eq_ignore_ascii_case("file") || v.eq_ignore_ascii_case("disabled"))
        .unwrap_or(false)
    {
        return fallback_random.to_string();
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(mut raw) = macos_load_generic_password(&account) {
            let valid = std::str::from_utf8(&raw)
                .ok()
                .map(|s| s.trim())
                .filter(|s| s.len() >= 24)
                .map(str::to_string);
            raw.zeroize();
            if let Some(pw) = valid {
                return pw;
            }
        }
        let _ = macos_store_generic_password(&account, fallback_random);
        fallback_random.to_string()
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(mut raw) = linux_secret_tool_lookup(&account) {
            let valid = std::str::from_utf8(&raw)
                .ok()
                .map(|s| s.trim())
                .filter(|s| s.len() >= 24)
                .map(str::to_string);
            raw.zeroize();
            if let Some(pw) = valid {
                return pw;
            }
        }
        let _ = linux_secret_tool_store(&account, fallback_random);
        fallback_random.to_string()
    }

    #[cfg(target_os = "windows")]
    {
        let _ = ensure_secure_dir(vault_dir);
        let dpapi_file = vault_dir.join("bridge_auth.dpapi");
        if let Ok(b64_bytes) = read_owner_file(&dpapi_file)
            && let Ok(b64) = String::from_utf8(b64_bytes)
            && let Ok(mut raw) = windows_dpapi_unprotect(b64.trim())
        {
            let valid = std::str::from_utf8(&raw)
                .ok()
                .map(|s| s.trim())
                .filter(|s| s.len() >= 24)
                .map(str::to_string);
            raw.zeroize();
            if let Some(pw) = valid {
                return pw;
            }
        }
        if let Ok(wrapped) = windows_dpapi_protect(fallback_random.as_bytes()) {
            let _ = write_owner_only_file(&dpapi_file, wrapped.as_bytes());
        }
        let _ = account;
        fallback_random.to_string()
    }

    #[cfg(not(any(unix, target_os = "windows")))]
    {
        fallback_random.to_string()
    }
}

fn insecure_file_keystore_opted_in() -> bool {
    std::env::var("ELEKTRINED_INSECURE_FILE_KEYSTORE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn scrub_and_remove_file(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_symlink() && meta.is_file() {
        let len = meta.len().min(65_536) as usize;
        if len > 0 {
            use std::io::Write;
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                if let Ok(mut f) = fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(unix_o_nofollow())
                    .open(path)
                {
                    let zeros = vec![0u8; len];
                    let _ = f.write_all(&zeros);
                    let _ = f.sync_all();
                }
            }
            #[cfg(not(unix))]
            {
                if let Ok(mut f) = fs::OpenOptions::new().write(true).open(path) {
                    let zeros = vec![0u8; len];
                    let _ = f.write_all(&zeros);
                    let _ = f.sync_all();
                }
            }
        }
    }
    let _ = fs::remove_file(path);
}

fn store_wrapping_key(
    vault_dir: &Path,
    wrapping_key: &[u8; 32],
) -> Result<(String, Option<String>), String> {
    let account = keychain_account_for_vault(vault_dir);
    let mut key_hex = data_encoding::HEXLOWER.encode(wrapping_key);

    if std::env::var("ELEKTRINE_KEYCHAIN_BACKEND")
        .map(|v| v.eq_ignore_ascii_case("disabled"))
        .unwrap_or(false)
    {
        if !insecure_file_keystore_opted_in() {
            key_hex.zeroize();
            return Err(
                "OS keychain backend is disabled and plaintext file fallback is refused (set ELEKTRINED_INSECURE_FILE_KEYSTORE=1 to override on headless systems)".to_string(),
            );
        }
        let res = write_owner_only_file(&fallback_key_file_path(vault_dir), key_hex.as_bytes());
        key_hex.zeroize();
        res?;
        return Ok(("file-0600".to_string(), None));
    }

    if std::env::var("ELEKTRINE_KEYCHAIN_BACKEND")
        .map(|v| v.eq_ignore_ascii_case("file"))
        .unwrap_or(false)
    {
        if !insecure_file_keystore_opted_in() {
            key_hex.zeroize();
            return Err(
                "Refusing plaintext session.key storage without ELEKTRINED_INSECURE_FILE_KEYSTORE=1".to_string(),
            );
        }
        let res = write_owner_only_file(&fallback_key_file_path(vault_dir), key_hex.as_bytes());
        key_hex.zeroize();
        res?;
        return Ok(("file-0600".to_string(), None));
    }

    #[cfg(target_os = "macos")]
    {
        if macos_store_generic_password(&account, &key_hex).is_ok() {
            key_hex.zeroize();
            scrub_and_remove_file(&fallback_key_file_path(vault_dir));
            return Ok(("macos-keychain".to_string(), None));
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = &account;
        if let Ok(dpapi_b64) = windows_dpapi_protect(wrapping_key) {
            key_hex.zeroize();
            scrub_and_remove_file(&fallback_key_file_path(vault_dir));
            return Ok(("windows-dpapi".to_string(), Some(dpapi_b64)));
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if linux_secret_tool_store(&account, &key_hex).is_ok() {
            key_hex.zeroize();
            scrub_and_remove_file(&fallback_key_file_path(vault_dir));
            return Ok(("freedesktop-secret-service".to_string(), None));
        }
    }

    if !insecure_file_keystore_opted_in() {
        key_hex.zeroize();
        return Err(
            "OS keychain is unavailable; refusing to store unencrypted wrapping key on disk (install libsecret/Keychain or set ELEKTRINED_INSECURE_FILE_KEYSTORE=1)".to_string(),
        );
    }

    let res = write_owner_only_file(&fallback_key_file_path(vault_dir), key_hex.as_bytes());
    key_hex.zeroize();
    res?;
    Ok(("file-0600".to_string(), None))
}

fn load_wrapping_key(
    vault_dir: &Path,
    backend: &str,
    dpapi_wrapped_key: Option<&str>,
) -> Result<[u8; 32], String> {
    let account = keychain_account_for_vault(vault_dir);

    match backend {
        "macos-keychain" => {
            #[cfg(target_os = "macos")]
            {
                let mut secret = macos_load_generic_password(&account)?;
                let res = decode_wrapping_key_bytes(&secret);
                secret.zeroize();
                res
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = account;
                Err("session.enc was sealed with macos-keychain on a different OS".to_string())
            }
        }
        "windows-dpapi" => {
            #[cfg(target_os = "windows")]
            {
                let _ = account;
                let wrapped = dpapi_wrapped_key
                    .ok_or_else(|| "Missing dpapi_wrapped_key in session.enc".to_string())?;
                let mut raw = windows_dpapi_unprotect(wrapped)?;
                if raw.len() != 32 {
                    raw.zeroize();
                    return Err("Unprotected DPAPI key was not 32 bytes".to_string());
                }
                let mut out = [0u8; 32];
                out.copy_from_slice(&raw);
                raw.zeroize();
                Ok(out)
            }
            #[cfg(not(target_os = "windows"))]
            {
                let _ = (account, dpapi_wrapped_key);
                Err("session.enc was sealed with windows-dpapi on a different OS".to_string())
            }
        }
        "freedesktop-secret-service" => {
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                let mut secret = linux_secret_tool_lookup(&account)?;
                let res = decode_wrapping_key_bytes(&secret);
                secret.zeroize();
                res
            }
            #[cfg(not(all(unix, not(target_os = "macos"))))]
            {
                let _ = (account, dpapi_wrapped_key);
                Err(
                    "session.enc was sealed with freedesktop-secret-service on a different OS"
                        .to_string(),
                )
            }
        }
        "file-0600" => {
            let _ = (account, dpapi_wrapped_key);
            if !insecure_file_keystore_opted_in() {
                return Err(
                    "Refusing to load file-0600 session.key without ELEKTRINED_INSECURE_FILE_KEYSTORE=1"
                        .to_string(),
                );
            }
            let key_path = fallback_key_file_path(vault_dir);
            let mut raw = read_owner_file(&key_path)
                .map_err(|e| format!("Missing wrapping key {}: {e}", key_path.display()))?;
            let res = decode_wrapping_key_bytes(&raw);
            raw.zeroize();
            res
        }
        other => Err(format!("Unknown keychain backend '{other}'")),
    }
}

fn decode_wrapping_key_bytes(raw: &[u8]) -> Result<[u8; 32], String> {
    let trimmed = std::str::from_utf8(raw)
        .map_err(|_| "Invalid UTF-8 wrapping key".to_string())?
        .trim();
    let mut decoded = data_encoding::HEXLOWER_PERMISSIVE
        .decode(trimmed.as_bytes())
        .map_err(|_| "Invalid hex wrapping key".to_string())?;
    if decoded.len() != 32 {
        let bad_len = decoded.len();
        decoded.zeroize();
        return Err(format!(
            "Invalid wrapping key length {bad_len} (expected 32)"
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    decoded.zeroize();
    Ok(out)
}

fn delete_os_keychain_entry(vault_dir: &Path) {
    if std::env::var("ELEKTRINE_KEYCHAIN_BACKEND")
        .map(|v| v.eq_ignore_ascii_case("file") || v.eq_ignore_ascii_case("disabled"))
        .unwrap_or(false)
    {
        return;
    }

    let _account = keychain_account_for_vault(vault_dir);

    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("/usr/bin/security")
            .args([
                "delete-generic-password",
                "-s",
                KEYCHAIN_SERVICE,
                "-a",
                &_account,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(bin) = resolve_secret_tool_bin() {
            let _ = std::process::Command::new(bin)
                .args(["clear", "service", KEYCHAIN_SERVICE, "account", &_account])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

pub(crate) fn ensure_secure_dir(dir: &Path) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing to use symlinked vault directory {}",
                dir.display()
            ));
        }
        if !meta.is_dir() {
            return Err(format!(
                "Vault path {} exists and is not a directory",
                dir.display()
            ));
        }
    } else {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| format!("Failed to create vault directory {}: {e}", dir.display()))?;
        }
        #[cfg(not(unix))]
        {
            fs::create_dir_all(dir)
                .map_err(|e| format!("Failed to create vault directory {}: {e}", dir.display()))?;
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(dir, perms)
            .map_err(|e| format!("Failed to set 0700 permissions on {}: {e}", dir.display()))?;
    }

    #[cfg(target_os = "windows")]
    {
        apply_windows_owner_only_acl(dir, true)?;
    }

    Ok(())
}

pub(crate) fn write_owner_only_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut suffix_bytes = [0u8; 16];
    crate::crypto::b64::fill_csprng(&mut suffix_bytes);
    let rand_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("secret"),
        data_encoding::HEXLOWER.encode(&suffix_bytes)
    );
    let tmp_path = path.with_file_name(rand_name);

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(unix_o_nofollow())
            .open(&tmp_path)
            .map_err(|e| format!("Failed to open {}: {e}", tmp_path.display()))?;
        if let Err(e) = f.set_permissions(fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Failed to set 0600 permissions on {}: {e}",
                tmp_path.display()
            ));
        }
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to write {}: {e}", tmp_path.display()));
        }
    }

    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| format!("Failed to create {}: {e}", tmp_path.display()))?;
        if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to write {}: {e}", tmp_path.display()));
        }
        drop(f);
        #[cfg(target_os = "windows")]
        if let Err(e) = apply_windows_owner_only_acl(&tmp_path, false) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "Failed to move {} -> {}: {e}",
            tmp_path.display(),
            path.display()
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
mod macos_sec {
    use super::KEYCHAIN_SERVICE;
    use std::ffi::c_void;
    use std::ptr;

    type OSStatus = i32;
    const ERR_SEC_SUCCESS: OSStatus = 0;
    const ERR_SEC_ITEM_NOT_FOUND: OSStatus = -25300;

    #[link(name = "Security", kind = "framework")]
    // SAFETY: Apple Security.framework C API declarations for generic Keychain items.
    unsafe extern "C" {
        fn SecKeychainSetUserInteractionAllowed(state: u8) -> OSStatus;

        fn SecKeychainItemDelete(item_ref: *mut c_void) -> OSStatus;

        fn SecKeychainAddGenericPassword(
            keychain: *mut c_void,
            service_name_len: u32,
            service_name: *const u8,
            account_name_len: u32,
            account_name: *const u8,
            password_len: u32,
            password_data: *const u8,
            item_ref: *mut *mut c_void,
        ) -> OSStatus;

        fn SecKeychainFindGenericPassword(
            keychain_or_array: *mut c_void,
            service_name_len: u32,
            service_name: *const u8,
            account_name_len: u32,
            account_name: *const u8,
            password_len: *mut u32,
            password_data: *mut *mut c_void,
            item_ref: *mut *mut c_void,
        ) -> OSStatus;

        fn SecKeychainItemModifyAttributesAndData(
            item_ref: *mut c_void,
            attr_list: *const c_void,
            length: u32,
            data: *const c_void,
        ) -> OSStatus;

        fn SecKeychainItemFreeContent(attr_list: *mut c_void, data: *mut c_void) -> OSStatus;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    // SAFETY: CoreFoundation C API declaration for releasing Keychain object references.
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    pub fn store_generic_password(account: &str, secret_hex: &str) -> Result<(), String> {
        let svc = KEYCHAIN_SERVICE.as_bytes();
        let acc = account.as_bytes();
        let pw = secret_hex.as_bytes();

        // SAFETY: All slice pointers and lengths come from live `&[u8]` buffers, and valid `item_ref`
        // handles returned by Security.framework are released before returning.
        unsafe {
            let _ = SecKeychainSetUserInteractionAllowed(0);
            let mut item_ref: *mut c_void = ptr::null_mut();
            let find_status = SecKeychainFindGenericPassword(
                ptr::null_mut(),
                svc.len() as u32,
                svc.as_ptr(),
                acc.len() as u32,
                acc.as_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut item_ref,
            );

            if find_status == ERR_SEC_SUCCESS && !item_ref.is_null() {
                let mod_status = SecKeychainItemModifyAttributesAndData(
                    item_ref,
                    ptr::null(),
                    pw.len() as u32,
                    pw.as_ptr() as *const c_void,
                );
                if mod_status == ERR_SEC_SUCCESS {
                    CFRelease(item_ref);
                    return Ok(());
                }
                let _ = SecKeychainItemDelete(item_ref);
                CFRelease(item_ref);
            } else if find_status != ERR_SEC_ITEM_NOT_FOUND && !item_ref.is_null() {
                let _ = SecKeychainItemDelete(item_ref);
                CFRelease(item_ref);
            }

            let add_status = SecKeychainAddGenericPassword(
                ptr::null_mut(),
                svc.len() as u32,
                svc.as_ptr(),
                acc.len() as u32,
                acc.as_ptr(),
                pw.len() as u32,
                pw.as_ptr(),
                ptr::null_mut(),
            );
            if add_status == ERR_SEC_SUCCESS {
                Ok(())
            } else {
                Err(format!(
                    "SecKeychainAddGenericPassword failed with OSStatus {add_status}"
                ))
            }
        }
    }

    pub fn load_generic_password(account: &str) -> Result<Vec<u8>, String> {
        let svc = KEYCHAIN_SERVICE.as_bytes();
        let acc = account.as_bytes();

        // SAFETY: Service/account pointers remain valid across the call and allocated Keychain buffers
        // are copied then freed via `SecKeychainItemFreeContent`.
        unsafe {
            let _ = SecKeychainSetUserInteractionAllowed(0);
            let mut pw_len: u32 = 0;
            let mut pw_ptr: *mut c_void = ptr::null_mut();

            let status = SecKeychainFindGenericPassword(
                ptr::null_mut(),
                svc.len() as u32,
                svc.as_ptr(),
                acc.len() as u32,
                acc.as_ptr(),
                &mut pw_len,
                &mut pw_ptr,
                ptr::null_mut(),
            );

            if status != ERR_SEC_SUCCESS {
                return Err(format!(
                    "SecKeychainFindGenericPassword failed with OSStatus {status}"
                ));
            }
            if pw_ptr.is_null() {
                return Err("Keychain returned null password buffer".to_string());
            }

            let slice = std::slice::from_raw_parts_mut(pw_ptr as *mut u8, pw_len as usize);
            let out = slice.to_vec();
            zeroize::Zeroize::zeroize(slice);
            let _ = SecKeychainItemFreeContent(ptr::null_mut(), pw_ptr);
            Ok(out)
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_store_generic_password(account: &str, secret_hex: &str) -> Result<(), String> {
    macos_sec::store_generic_password(account, secret_hex)
}

#[cfg(target_os = "macos")]
fn macos_load_generic_password(account: &str) -> Result<Vec<u8>, String> {
    macos_sec::load_generic_password(account)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn resolve_secret_tool_bin() -> Option<PathBuf> {
    for candidate in [
        "/usr/bin/secret-tool",
        "/bin/secret-tool",
        "/usr/local/bin/secret-tool",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_secret_tool_store(account: &str, secret_hex: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let bin = resolve_secret_tool_bin()
        .ok_or_else(|| "secret-tool not found in standard system paths".to_string())?;

    let mut child = Command::new(bin)
        .args([
            "store",
            "--label=Elektrine Local Bridge",
            "service",
            KEYCHAIN_SERVICE,
            "account",
            account,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("secret-tool unavailable: {e}"))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(secret_hex.as_bytes())
            .map_err(|e| format!("Failed writing to secret-tool stdin: {e}"))?;
    }

    let status = child
        .wait()
        .map_err(|e| format!("secret-tool wait failed: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err("secret-tool store returned non-zero status".to_string())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_secret_tool_lookup(account: &str) -> Result<Vec<u8>, String> {
    let bin = resolve_secret_tool_bin()
        .ok_or_else(|| "secret-tool not found in standard system paths".to_string())?;
    let out = std::process::Command::new(bin)
        .args(["lookup", "service", KEYCHAIN_SERVICE, "account", account])
        .output()
        .map_err(|e| format!("secret-tool lookup failed: {e}"))?;

    if !out.status.success() || out.stdout.is_empty() {
        return Err("secret-tool entry not found".to_string());
    }
    Ok(out.stdout)
}

#[cfg(target_os = "windows")]
mod windows_dpapi {
    use std::ffi::c_void;
    use std::ptr;

    #[repr(C)]
    struct CryptoApiBlob {
        cb_data: u32,
        pb_data: *mut u8,
    }

    const CRYPTPROTECT_UI_FORBIDDEN: u32 = 0x1;

    #[link(name = "crypt32")]
    // SAFETY: Win32 DPAPI function declarations from `crypt32.dll`.
    unsafe extern "system" {
        fn CryptProtectData(
            p_data_in: *const CryptoApiBlob,
            sz_data_descr: *const u16,
            p_optional_entropy: *const CryptoApiBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut CryptoApiBlob,
        ) -> i32;

        fn CryptUnprotectData(
            p_data_in: *const CryptoApiBlob,
            ppsz_data_descr: *mut *mut u16,
            p_optional_entropy: *const CryptoApiBlob,
            pv_reserved: *mut c_void,
            p_prompt_struct: *mut c_void,
            dw_flags: u32,
            p_data_out: *mut CryptoApiBlob,
        ) -> i32;
    }

    #[link(name = "kernel32")]
    // SAFETY: Win32 `LocalFree` declaration from `kernel32.dll`.
    unsafe extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    static ENTROPY: &[u8] = b"com.elektrine.elektrined.dpapi.v1";

    pub fn protect(secret: &[u8]) -> Result<Vec<u8>, String> {
        let mut in_buf = secret.to_vec();
        let mut ent_buf = ENTROPY.to_vec();
        let in_blob = CryptoApiBlob {
            cb_data: in_buf.len() as u32,
            pb_data: in_buf.as_mut_ptr(),
        };
        let ent_blob = CryptoApiBlob {
            cb_data: ent_buf.len() as u32,
            pb_data: ent_buf.as_mut_ptr(),
        };
        let mut out_blob = CryptoApiBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        // SAFETY: `in_blob`, `ent_blob`, and `out_blob` point to valid initialized buffers and writable
        // output storage for the duration of `CryptProtectData`.
        let ok = unsafe {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        zeroize::Zeroize::zeroize(&mut in_buf);

        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("CryptProtectData failed".to_string());
        }

        // SAFETY: `CryptProtectData` succeeded with a non-null `pb_data` buffer of `cb_data` bytes,
        // copied out before freeing via `LocalFree`.
        let out = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
            let vec = slice.to_vec();
            LocalFree(out_blob.pb_data as *mut c_void);
            vec
        };
        Ok(out)
    }

    pub fn unprotect(ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let mut in_buf = ciphertext.to_vec();
        let mut ent_buf = ENTROPY.to_vec();
        let in_blob = CryptoApiBlob {
            cb_data: in_buf.len() as u32,
            pb_data: in_buf.as_mut_ptr(),
        };
        let ent_blob = CryptoApiBlob {
            cb_data: ent_buf.len() as u32,
            pb_data: ent_buf.as_mut_ptr(),
        };
        let mut out_blob = CryptoApiBlob {
            cb_data: 0,
            pb_data: ptr::null_mut(),
        };

        // SAFETY: `in_blob`, `ent_blob`, and `out_blob` point to valid buffers and writable output storage
        // for `CryptUnprotectData`.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                &ent_blob,
                ptr::null_mut(),
                ptr::null_mut(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };
        if ok == 0 || out_blob.pb_data.is_null() {
            return Err("CryptUnprotectData failed".to_string());
        }

        // SAFETY: `CryptUnprotectData` returned non-null `pb_data` of `cb_data` bytes; it is copied,
        // zeroed in place, and freed with `LocalFree`.
        let out = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_data as usize);
            let vec = slice.to_vec();
            ptr::write_bytes(out_blob.pb_data, 0, out_blob.cb_data as usize);
            LocalFree(out_blob.pb_data as *mut c_void);
            vec
        };
        Ok(out)
    }
}

#[cfg(target_os = "windows")]
fn windows_dpapi_protect(secret: &[u8]) -> Result<String, String> {
    windows_dpapi::protect(secret).map(|b| BASE64_STANDARD.encode(b))
}

#[cfg(target_os = "windows")]
fn windows_dpapi_unprotect(wrapped_b64: &str) -> Result<Vec<u8>, String> {
    let bytes = BASE64_STANDARD
        .decode(wrapped_b64.trim())
        .map_err(|_| "Invalid DPAPI base64".to_string())?;
    windows_dpapi::unprotect(&bytes)
}

#[cfg(all(test, unix))]
mod unix_dir_perm_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn ensure_secure_dir_creates_parents_and_leaf_with_0700_mode() {
        let base =
            std::env::temp_dir().join(format!("elektrined-secure-dir-{}", uuid::Uuid::new_v4()));
        let parent = base.join("nested_parent");
        let leaf = parent.join("vault");

        ensure_secure_dir(&leaf).expect("ensure_secure_dir must succeed");

        for p in [&base, &parent, &leaf] {
            let mode = fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode,
                0o700,
                "directory {} must be created with 0700 permissions, got {:o}",
                p.display(),
                mode
            );
        }

        // Pre-existing directory with permissive 0755 must also be tightened to 0700.
        let existing = base.join("preexisting");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_secure_dir(&existing).expect("ensure_secure_dir must tighten preexisting dir");
        let tightened_mode = fs::symlink_metadata(&existing)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tightened_mode, 0o700);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dpop_key_refuses_plaintext_without_opt_in_and_clears_on_session_wipe() {
        let dir = std::env::temp_dir().join(format!(
            "elektrined-dpop-keystore-{}",
            uuid::Uuid::new_v4()
        ));

        // File backend without ELEKTRINED_INSECURE_FILE_KEYSTORE=1 must fail closed.
        let refused = load_or_create_dpop_key_with_policy(&dir, Some("file"), false);
        assert!(refused.is_err());
        assert!(!dpop_key_file_path(&dir).exists());

        // With explicit opt-in, key persists with 0600 permissions and reloads identically.
        let key1 = load_or_create_dpop_key_with_policy(&dir, Some("file"), true).unwrap();
        let key2 = load_or_create_dpop_key_with_policy(&dir, Some("file"), true).unwrap();
        assert_eq!(key1.jwk_thumbprint(), key2.jwk_thumbprint());

        let mode = fs::symlink_metadata(dpop_key_file_path(&dir))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // clear_daemon_session scrubs and removes dpop_ed25519.key.
        clear_daemon_session(&dir).unwrap();
        assert!(!dpop_key_file_path(&dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
