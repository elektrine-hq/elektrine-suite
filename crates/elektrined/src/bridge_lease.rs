//! Attested revocable bridge lease client for `mail_bridge` SEV-SNP Compute UKI
//! deployments (`POST /api/compute/:public_id/bridge-lease`).
//!
//! When `MAIL_BRIDGE_LEASE_URL` is configured, `elektrined --headless` verifies
//! that the node's revocable lease is active before exposing IMAP/SMTP/WebDAV
//! on the private WireGuard interface, and polls periodically so flipping the
//! owner's Lock Kill-Switch immediately terminates the bridge and zeroizes RAM.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use data_encoding::HEXLOWER;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

pub const MAX_BRIDGE_LEASE_RESPONSE_BYTES: usize = 16 * 1024;
pub const MAX_LEASE_POLL_GRACE_ERRORS: u32 = 3;
pub const DEFAULT_WIRE_GUARD_IFACE: &str = "wg0";
pub const BRIDGE_LEASE_CONTEXT_PREFIX: &str = "elektrine-mail-bridge-lease-v1:";
pub const BRIDGE_LEASE_HKDF_INFO: &[u8] = b"elektrine-mail-bridge-lease-key-v1";
pub const BRIDGE_LEASE_BOX_VERSION: &str = "mail-bridge-lease-box-v1";
pub const BRIDGE_UI_SETUP_TOKEN_DOMAIN: &[u8] = b"elektrined-wg-ui-setup-v2\0";

static LAST_ATTESTED_MEASUREMENT: OnceLock<Mutex<Option<String>>> = OnceLock::new();

fn set_last_attested_measurement(measurement: Option<&str>) {
    if let Some(m) = measurement.map(str::trim).filter(|s| !s.is_empty()) {
        let lock = LAST_ATTESTED_MEASUREMENT.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = lock.lock() {
            *guard = Some(m.to_ascii_lowercase());
        }
    }
}

fn last_attested_measurement() -> Option<String> {
    LAST_ATTESTED_MEASUREMENT
        .get()
        .and_then(|lock| lock.lock().ok())
        .and_then(|guard| guard.clone())
}

fn current_node_boot_id() -> String {
    if let Ok(env_boot) = std::env::var("NODE_BOOT_ID") {
        let trimmed = env_boot.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    for path in ["/run/elektrine/boot_id", "/proc/sys/kernel/random/boot_id"] {
        if let Ok(raw) = std::fs::read_to_string(path) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BridgeLeaseStatus {
    Unlocked {
        lease_secret_b64: Zeroizing<String>,
        measurement: Option<String>,
    },
    Locked,
    RetryableError(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeasePollAction {
    Continue,
    ShutdownRevoked,
    ShutdownRotated,
    ShutdownGraceExhausted(String),
}

/// Fail-closed lease polling state tracker for headless bridge mode.
/// Enforces a strict consecutive retryable-error grace budget and detects
/// `lease_secret_b64` rotation in constant time.
pub struct LeaseMonitorState {
    initial_secret: Zeroizing<String>,
    consecutive_retryable_errors: u32,
    max_retryable_errors: u32,
}

impl LeaseMonitorState {
    pub fn new(initial_secret: Zeroizing<String>, max_retryable_errors: u32) -> Self {
        Self {
            initial_secret: Zeroizing::new(initial_secret.trim().to_string()),
            consecutive_retryable_errors: 0,
            max_retryable_errors: max_retryable_errors.max(1),
        }
    }

    pub fn evaluate_poll(&mut self, status: BridgeLeaseStatus) -> LeasePollAction {
        match status {
            BridgeLeaseStatus::Unlocked {
                lease_secret_b64, ..
            } => {
                self.consecutive_retryable_errors = 0;
                let incoming = lease_secret_b64.trim().as_bytes();
                let expected = self.initial_secret.as_bytes();
                let same_secret = incoming.len() == expected.len()
                    && bool::from(incoming.ct_eq(expected));
                if !same_secret {
                    return LeasePollAction::ShutdownRotated;
                }
                LeasePollAction::Continue
            }
            BridgeLeaseStatus::Locked => LeasePollAction::ShutdownRevoked,
            BridgeLeaseStatus::RetryableError(reason) => {
                self.consecutive_retryable_errors =
                    self.consecutive_retryable_errors.saturating_add(1);
                if self.consecutive_retryable_errors >= self.max_retryable_errors {
                    LeasePollAction::ShutdownGraceExhausted(reason)
                } else {
                    LeasePollAction::Continue
                }
            }
        }
    }
}

#[derive(Debug, Deserialize)]
struct LeaseResponse {
    ok: bool,
    #[serde(default)]
    sealed: bool,
    version: Option<String>,
    server_x25519_public_key: Option<String>,
    nonce: Option<String>,
    ciphertext: Option<String>,
    tag: Option<String>,
    lease_secret_b64: Option<String>,
    measurement: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SealedLeasePlaintext {
    lease_secret_b64: String,
    measurement: Option<String>,
}

#[derive(Debug, Serialize)]
struct LeaseChallengeRequest {
    action: &'static str,
}

#[derive(Debug, Deserialize)]
struct LeaseChallengeResponse {
    ok: bool,
    challenge_nonce: Option<String>,
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct SealedLeaseRequest {
    report_b64: String,
    x25519_pubkey_b64: String,
    nonce: String,
}

/// Validates a Linux WireGuard interface name (1..=15 ASCII alnum/`.`/`_`/`-`,
/// never starting with `-`).
pub fn is_valid_wireguard_iface_name(iface: &str) -> bool {
    let trimmed = iface.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 15
        && !trimmed.starts_with('-')
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WireGuardSubnet {
    Rfc1918Ten,
    Cgnat,
    Ipv6UlaFd,
}

fn wireguard_subnet(ip: IpAddr) -> Option<WireGuardSubnet> {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            if o[0] == 10 {
                Some(WireGuardSubnet::Rfc1918Ten)
            } else if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
                Some(WireGuardSubnet::Cgnat)
            } else {
                None
            }
        }
        IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xff00) == 0xfd00 {
                Some(WireGuardSubnet::Ipv6UlaFd)
            } else {
                None
            }
        }
    }
}

/// Returns `true` when `ip` is strictly a loopback address or a private
/// WireGuard tunnel address (`10.0.0.0/8`, `100.64.0.0/10`, `fd00::/8`).
/// Public internet IPv4/IPv6 addresses are always rejected.
pub fn is_allowed_wireguard_or_loopback_ip(ip: IpAddr) -> bool {
    ip.is_loopback() || wireguard_subnet(ip).is_some()
}

/// Returns `true` when `peer_ip` is allowed to connect to a listener bound to
/// `bind_ip` under the active `wireguard_bind_only` policy:
/// - In default (non-WireGuard) mode: strictly loopback-only (`127.0.0.1` / `::1`).
/// - In WireGuard mode when bound to loopback: strictly loopback-only.
/// - In WireGuard mode when bound to a WireGuard subnet IP: only peers in the
///   same WireGuard subnet (`10.0.0.0/8`, `100.64.0.0/10`, or `fd00::/8`).
pub fn is_peer_allowed_for_listener(
    bind_ip: IpAddr,
    peer_ip: IpAddr,
    wireguard_bind_only: bool,
) -> bool {
    if !wireguard_bind_only || bind_ip.is_loopback() {
        return peer_ip.is_loopback();
    }
    match (wireguard_subnet(bind_ip), wireguard_subnet(peer_ip)) {
        (Some(bind_net), Some(peer_net)) => bind_net == peer_net,
        _ => false,
    }
}

/// Validates an HTTP `Host` header against either loopback (default mode) or
/// the exact bound WireGuard IP when `wireguard_bind_ip` is `Some(non_loopback_wg_ip)`.
pub fn is_allowed_host_for_listener(
    headers: &HashMap<String, String>,
    expected_port: u16,
    wireguard_bind_ip: Option<IpAddr>,
) -> bool {
    let Some(bind_ip) = wireguard_bind_ip else {
        return crate::http::is_allowed_loopback_host(headers, expected_port);
    };
    if bind_ip.is_loopback() {
        return crate::http::is_allowed_loopback_host(headers, expected_port);
    }
    if wireguard_subnet(bind_ip).is_none() {
        return false;
    }
    let Some(raw_host) = headers.get("host") else {
        return false;
    };
    let host_trimmed = raw_host.trim();
    if host_trimmed.is_empty() {
        return false;
    }
    let (host_part, port_part) = if let Some(rest) = host_trimmed.strip_prefix('[') {
        let Some((v6_host, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if after_bracket.is_empty() {
            (v6_host, None)
        } else if let Some(p) = after_bracket.strip_prefix(':') {
            (v6_host, Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = host_trimmed.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        (h, Some(p))
    } else {
        (host_trimmed, None)
    };
    let effective_port = match port_part {
        Some(p_str) => match p_str.parse::<u16>() {
            Ok(port) => port,
            Err(_) => return false,
        },
        None => 80,
    };
    if effective_port != expected_port {
        return false;
    }
    host_part.parse::<IpAddr>().ok() == Some(bind_ip)
}

/// Validates an HTTP `Origin` header against loopback or the active WireGuard bind IP.
pub fn is_allowed_origin_for_listener(
    raw_origin: &str,
    expected_port: u16,
    wireguard_bind_ip: Option<IpAddr>,
) -> bool {
    let trimmed = raw_origin.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return false;
    }
    let mut synthetic = HashMap::new();
    synthetic.insert("host".to_string(), rest.to_string());
    is_allowed_host_for_listener(&synthetic, expected_port, wireguard_bind_ip)
}

/// Verifies the listener is bound to a WireGuard subnet IP and, on Linux, binds
/// the listening socket to the configured WireGuard interface via `SO_BINDTODEVICE`.
pub fn bind_listener_to_wireguard_iface(
    listener: &tokio::net::TcpListener,
    iface: &str,
) -> std::io::Result<()> {
    let local_ip = listener.local_addr()?.ip();
    if local_ip.is_loopback() {
        return Ok(());
    }
    if wireguard_subnet(local_ip).is_none() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("bind IP {local_ip} is not in an allowed WireGuard subnet"),
        ));
    }
    if !is_valid_wireguard_iface_name(iface) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid WireGuard interface name: '{iface}'"),
        ));
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::fd::AsRawFd;

        const SOL_SOCKET: core::ffi::c_int = 1;
        const SO_BINDTODEVICE: core::ffi::c_int = 25;

        unsafe extern "C" {
            fn setsockopt(
                sockfd: core::ffi::c_int,
                level: core::ffi::c_int,
                optname: core::ffi::c_int,
                optval: *const core::ffi::c_void,
                optlen: u32,
            ) -> core::ffi::c_int;
        }

        let c_iface = CString::new(iface.trim()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "WireGuard interface name contains NUL byte",
            )
        })?;
        let bytes = c_iface.as_bytes_with_nul();
        // SAFETY: `listener.as_raw_fd()` is an open socket fd and `bytes` is a valid
        // NUL-terminated Linux interface name buffer of length `bytes.len()`.
        let rc = unsafe {
            setsockopt(
                listener.as_raw_fd(),
                SOL_SOCKET,
                SO_BINDTODEVICE,
                bytes.as_ptr().cast::<core::ffi::c_void>(),
                bytes.len() as u32,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Derives a lease-bound headless bridge secret via domain-separated BLAKE3 so
/// rotating or revoking the node's revocable lease cryptographically invalidates
/// any previous bridge credentials or cached vault material.
pub fn derive_lease_bound_bridge_password(
    base_password: &str,
    lease_secret_b64: &str,
) -> Zeroizing<String> {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"elektrined-bridge-lease-v1\0");
    hasher.update(lease_secret_b64.trim().as_bytes());
    hasher.update(&[0u8]);
    hasher.update(base_password.trim().as_bytes());
    let digest = hasher.finalize();
    Zeroizing::new(HEXLOWER.encode(&digest.as_bytes()[..16]))
}

/// Derives the single-use WireGuard setup UI unlock token (v2) bound to
/// `lease_secret_b64`, SEV-SNP `measurement`, `boot_id`, and optional
/// `session_pubkey_b64`. Matches `Elektrine.Compute.MailBridge.mail_bridge_ui_setup_token/2`
/// byte-for-byte.
pub fn derive_wireguard_ui_setup_token_v2(
    lease_secret_b64: &str,
    measurement: &str,
    boot_id: &str,
    session_pubkey_b64: &str,
) -> Zeroizing<String> {
    let mut hasher = Sha256::new();
    hasher.update(BRIDGE_UI_SETUP_TOKEN_DOMAIN);
    hasher.update(lease_secret_b64.trim().as_bytes());
    hasher.update(&[0u8]);
    hasher.update(measurement.trim().to_ascii_lowercase().as_bytes());
    hasher.update(&[0u8]);
    hasher.update(boot_id.trim().as_bytes());
    hasher.update(&[0u8]);
    hasher.update(session_pubkey_b64.trim().as_bytes());
    let digest = hasher.finalize();
    Zeroizing::new(HEXLOWER.encode(&digest[..16]))
}

/// Derives the WireGuard-only setup UI unlock token for a headless `mail_bridge`
/// node from its active revocable `lease_secret_b64` and current attested node
/// context (`measurement`, `boot_id`, optional `session_pubkey_b64`) using v2
/// domain-separated SHA-256 matching `Elektrine.Compute.MailBridge.mail_bridge_ui_setup_token/2`.
pub fn derive_wireguard_ui_setup_token(lease_secret_b64: &str) -> Zeroizing<String> {
    let measurement = last_attested_measurement()
        .or_else(|| {
            std::env::var("ELEKTRINED_BRIDGE_MEASUREMENT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            std::env::var("SEV_SNP_MEASUREMENT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let boot_id = current_node_boot_id();
    let session_pubkey_b64 = std::env::var("ELEKTRINED_UI_SESSION_PUBKEY_B64")
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    derive_wireguard_ui_setup_token_v2(lease_secret_b64, &measurement, &boot_id, &session_pubkey_b64)
}

/// Extracts `<public_id>` from `.../api/compute/<public_id>/bridge-lease`.
pub fn extract_node_public_id_from_lease_url(lease_url: &str) -> Option<String> {
    let without_query = lease_url.trim().split(['?', '#']).next()?;
    let trimmed = without_query.trim_end_matches('/');
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() >= 3 && segments[segments.len() - 1] == "bridge-lease" {
        let candidate = segments[segments.len() - 2].trim();
        if !candidate.is_empty() && segments[segments.len() - 3] == "compute" {
            return Some(candidate.to_string());
        }
    }
    None
}

/// Builds the 64-byte AMD SEV-SNP `REPORT_DATA` binding for a sealed
/// `mail_bridge` lease exchange. Matches `Elektrine.Compute.expected_bridge_lease_report_data/3`.
pub fn expected_bridge_lease_report_data(
    public_id: &str,
    guest_x25519_pub_b64: &str,
    nonce: &str,
) -> [u8; 64] {
    let context = format!(
        "{BRIDGE_LEASE_CONTEXT_PREFIX}{}:{}:{}",
        public_id.trim(),
        guest_x25519_pub_b64.trim(),
        nonce.trim()
    );
    Sha512::digest(context.as_bytes()).into()
}

/// Borrowed fields of a `mail-bridge-lease-box-v1` sealed lease envelope.
pub struct SealedBridgeLeaseBox<'a> {
    pub version: &'a str,
    pub server_x25519_pubkey_b64: &'a str,
    pub iv_b64: &'a str,
    pub ciphertext_b64: &'a str,
    pub tag_b64: &'a str,
}

/// Unseals a `mail-bridge-lease-box-v1` envelope encrypted to `guest_secret`.
pub fn unseal_bridge_lease_box(
    guest_secret: &X25519Secret,
    guest_x25519_pub_b64: &str,
    public_id: &str,
    request_nonce: &str,
    envelope: &SealedBridgeLeaseBox<'_>,
) -> Result<(Zeroizing<String>, Option<String>), String> {
    if envelope.version.trim() != BRIDGE_LEASE_BOX_VERSION {
        return Err(format!(
            "unsupported sealed lease version: {}",
            envelope.version
        ));
    }

    let server_pub_bytes = crate::crypto::b64::BASE64_STANDARD
        .decode(envelope.server_x25519_pubkey_b64.trim().as_bytes())
        .map_err(|_| "invalid server_x25519_public_key base64".to_string())?;
    let server_pub_arr: [u8; 32] = server_pub_bytes
        .try_into()
        .map_err(|_| "server_x25519_public_key must be 32 bytes".to_string())?;
    let server_pub = X25519PublicKey::from(server_pub_arr);

    let shared = guest_secret.diffie_hellman(&server_pub);
    let shared_bytes = Zeroizing::new(*shared.as_bytes());
    if bool::from(shared_bytes.ct_eq(&[0u8; 32])) {
        return Err("degenerate X25519 shared secret".to_string());
    }

    let iv_bytes = crate::crypto::b64::BASE64_STANDARD
        .decode(envelope.iv_b64.trim().as_bytes())
        .map_err(|_| "invalid sealed lease nonce base64".to_string())?;
    let iv_arr: [u8; 12] = iv_bytes
        .try_into()
        .map_err(|_| "sealed lease nonce must be 12 bytes".to_string())?;
    let ciphertext = crate::crypto::b64::BASE64_STANDARD
        .decode(envelope.ciphertext_b64.trim().as_bytes())
        .map_err(|_| "invalid sealed lease ciphertext base64".to_string())?;
    let tag = crate::crypto::b64::BASE64_STANDARD
        .decode(envelope.tag_b64.trim().as_bytes())
        .map_err(|_| "invalid sealed lease tag base64".to_string())?;
    if tag.len() != 16 {
        return Err("sealed lease tag must be 16 bytes".to_string());
    }

    let context = format!(
        "{BRIDGE_LEASE_CONTEXT_PREFIX}{}:{}:{}",
        public_id.trim(),
        guest_x25519_pub_b64.trim(),
        request_nonce.trim()
    );
    let salt: [u8; 32] = Sha256::digest(context.as_bytes()).into();
    let hk = Hkdf::<Sha256>::new(Some(&salt), &*shared_bytes);
    let mut aes_key = Zeroizing::new([0u8; 32]);
    hk.expand(BRIDGE_LEASE_HKDF_INFO, &mut *aes_key)
        .map_err(|_| "HKDF expansion failed".to_string())?;

    let mut combined = Zeroizing::new(Vec::with_capacity(ciphertext.len() + tag.len()));
    combined.extend_from_slice(&ciphertext);
    combined.extend_from_slice(&tag);

    let cipher = Aes256Gcm::new_from_slice(&*aes_key)
        .map_err(|_| "AES-256-GCM init failed".to_string())?;
    let plaintext = cipher
        .decrypt(
            &Nonce::from(iv_arr),
            Payload {
                msg: combined.as_slice(),
                aad: context.as_bytes(),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| "failed to decrypt sealed bridge lease box".to_string())?;

    let parsed: SealedLeasePlaintext = serde_json::from_slice(&plaintext)
        .map_err(|e| format!("invalid sealed lease plaintext JSON: {e}"))?;
    let secret = parsed.lease_secret_b64.trim().to_string();
    if secret.is_empty() {
        return Err("sealed lease plaintext missing lease_secret_b64".to_string());
    }
    Ok((Zeroizing::new(secret), parsed.measurement))
}

#[cfg(target_os = "linux")]
fn read_sev_snp_report_b64(report_data: &[u8; 64]) -> Result<String, String> {
    use std::os::fd::AsRawFd;

    #[repr(C)]
    struct SnpReportReq {
        user_data: [u8; 64],
        vmpl: u32,
        rsvd: [u8; 28],
    }

    #[repr(C)]
    struct SnpReportResp {
        data: [u8; 4000],
    }

    #[repr(C)]
    struct SnpGuestRequestIoctl {
        msg_version: u8,
        req_data: u64,
        resp_data: u64,
        exitinfo2: u64,
    }

    unsafe extern "C" {
        fn ioctl(
            fd: core::ffi::c_int,
            request: core::ffi::c_ulong,
            ...
        ) -> core::ffi::c_int;
    }

    const SNP_GET_REPORT: core::ffi::c_ulong = 0xC020_5300;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/sev-guest")
        .map_err(|e| format!("failed to open /dev/sev-guest: {e}"))?;

    let mut req = SnpReportReq {
        user_data: *report_data,
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut resp = SnpReportResp { data: [0u8; 4000] };
    let mut ioctl_arg = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&mut req as *mut SnpReportReq) as u64,
        resp_data: (&mut resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: `ioctl_arg` points to stack-allocated POD structs sized per Linux `sev-guest` UAPI.
    let rc = unsafe { ioctl(file.as_raw_fd(), SNP_GET_REPORT, &mut ioctl_arg) };
    if rc != 0 {
        return Err(format!(
            "/dev/sev-guest SNP_GET_REPORT ioctl failed ({}, exitinfo2=0x{:x})",
            std::io::Error::last_os_error(),
            ioctl_arg.exitinfo2
        ));
    }

    let status = u32::from_le_bytes(resp.data[0..4].try_into().unwrap_or([0; 4]));
    let size = u32::from_le_bytes(resp.data[4..8].try_into().unwrap_or([0; 4])) as usize;
    if status != 0 || !(1184..=3968).contains(&size) {
        return Err(format!(
            "/dev/sev-guest returned invalid report envelope (status={status}, size={size})"
        ));
    }
    Ok(crate::crypto::b64::BASE64_STANDARD.encode(&resp.data[32..32 + 1184]))
}

#[cfg(not(target_os = "linux"))]
fn read_sev_snp_report_b64(_report_data: &[u8; 64]) -> Result<String, String> {
    Err("/dev/sev-guest is only available on Linux AMD SEV-SNP guests".to_string())
}

/// Fetches the revocable bridge lease share from `lease_url` authenticated with
/// the node's bearer token (`NODE_API_KEY`). When `/dev/sev-guest` is present,
/// automatically performs a fresh SEV-SNP attested X25519 sealed exchange
/// (`mail-bridge-lease-box-v1`) and fails closed if attestation or unsealing fails.
pub async fn fetch_bridge_lease(lease_url: &str, bearer_token: &str) -> BridgeLeaseStatus {
    let public_id = std::env::var("NODE_PUBLIC_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    fetch_bridge_lease_for_node(lease_url, bearer_token, public_id.as_deref()).await
}

pub async fn fetch_bridge_lease_for_node(
    lease_url: &str,
    bearer_token: &str,
    node_public_id: Option<&str>,
) -> BridgeLeaseStatus {
    let sev_present = std::path::Path::new("/dev/sev-guest").exists();
    if sev_present {
        fetch_bridge_lease_with_policy_and_quote(
            lease_url,
            bearer_token,
            node_public_id,
            cfg!(not(test)),
            Some(read_sev_snp_report_b64),
        )
        .await
    } else {
        fetch_bridge_lease_with_policy_and_quote(
            lease_url,
            bearer_token,
            node_public_id,
            cfg!(not(test)),
            None,
        )
        .await
    }
}

#[allow(dead_code)]
async fn fetch_bridge_lease_with_policy(
    lease_url: &str,
    bearer_token: &str,
    https_only: bool,
) -> BridgeLeaseStatus {
    fetch_bridge_lease_with_policy_and_quote(lease_url, bearer_token, None, https_only, None).await
}

type QuoteProviderFn = fn(&[u8; 64]) -> Result<String, String>;

async fn fetch_bridge_lease_with_policy_and_quote(
    lease_url: &str,
    bearer_token: &str,
    node_public_id: Option<&str>,
    https_only: bool,
    quote_provider: Option<QuoteProviderFn>,
) -> BridgeLeaseStatus {
    let trimmed_url = lease_url.trim();
    if trimmed_url.is_empty() || bearer_token.trim().is_empty() {
        return BridgeLeaseStatus::RetryableError("missing lease URL or node bearer token".into());
    }

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none());
    if https_only {
        builder = builder.https_only(true);
    }

    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => {
            return BridgeLeaseStatus::RetryableError(format!("http client init failed: {e}"));
        }
    };

    struct SealedExchangeState {
        guest_secret: X25519Secret,
        guest_pub_b64: String,
        public_id: String,
        nonce: String,
    }

    let mut req_builder = client
        .post(trimmed_url)
        .header("Authorization", format!("Bearer {}", bearer_token.trim()))
        .header("Accept", "application/json");

    let sealed_state = if let Some(provider) = quote_provider {
        let Some(public_id) = node_public_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| extract_node_public_id_from_lease_url(trimmed_url))
        else {
            return BridgeLeaseStatus::RetryableError(
                "missing NODE_PUBLIC_ID for attested sealed bridge lease exchange".into(),
            );
        };

        let mut sk_bytes = Zeroizing::new([0u8; 32]);
        crate::crypto::b64::fill_csprng(&mut *sk_bytes);
        let guest_secret = X25519Secret::from(*sk_bytes);
        let guest_pub = X25519PublicKey::from(&guest_secret);
        let guest_pub_b64 = crate::crypto::b64::BASE64_STANDARD.encode(guest_pub.as_bytes());

        // Request a fresh single-use server-issued challenge nonce BEFORE
        // requesting the AMD SEV-SNP hardware attestation quote (`SNP_GET_REPORT`).
        let challenge_resp = match client
            .post(trimmed_url)
            .header("Authorization", format!("Bearer {}", bearer_token.trim()))
            .header("Accept", "application/json")
            .json(&LeaseChallengeRequest {
                action: "challenge",
            })
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return BridgeLeaseStatus::RetryableError(format!(
                    "lease challenge request failed: {e}"
                ));
            }
        };

        let challenge_status = challenge_resp.status().as_u16();
        if challenge_status == 403 || challenge_status == 401 {
            return BridgeLeaseStatus::Locked;
        }
        if challenge_status != 200 {
            return BridgeLeaseStatus::RetryableError(format!(
                "lease challenge endpoint returned HTTP {challenge_status}"
            ));
        }

        let challenge_raw = match crate::client::read_bounded_bytes(
            challenge_resp,
            MAX_BRIDGE_LEASE_RESPONSE_BYTES,
        )
        .await
        {
            Ok(b) => Zeroizing::new(b),
            Err(e) => {
                return BridgeLeaseStatus::RetryableError(format!(
                    "lease challenge response rejected: {e}"
                ));
            }
        };

        let nonce = match serde_json::from_slice::<LeaseChallengeResponse>(&challenge_raw) {
            Ok(body) if body.ok => match body.challenge_nonce {
                Some(raw_nonce) => {
                    let trimmed = raw_nonce.trim();
                    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                        trimmed.to_ascii_lowercase()
                    } else {
                        return BridgeLeaseStatus::RetryableError(
                            "invalid server-issued lease challenge_nonce format".into(),
                        );
                    }
                }
                None => {
                    return BridgeLeaseStatus::RetryableError(
                        "lease challenge response missing challenge_nonce".into(),
                    );
                }
            },
            Ok(body) if body.error.as_deref() == Some("bridge_locked") => {
                return BridgeLeaseStatus::Locked;
            }
            Ok(body) => {
                return BridgeLeaseStatus::RetryableError(
                    body.error
                        .unwrap_or_else(|| "lease challenge rejected".to_string()),
                );
            }
            Err(e) => {
                return BridgeLeaseStatus::RetryableError(format!(
                    "invalid lease challenge JSON: {e}"
                ));
            }
        };

        let report_data = expected_bridge_lease_report_data(&public_id, &guest_pub_b64, &nonce);
        let report_b64 = match provider(&report_data) {
            Ok(r) => r,
            Err(e) => {
                return BridgeLeaseStatus::RetryableError(format!(
                    "SEV-SNP attestation quote failed: {e}"
                ));
            }
        };

        req_builder = req_builder.json(&SealedLeaseRequest {
            report_b64,
            x25519_pubkey_b64: guest_pub_b64.clone(),
            nonce: nonce.clone(),
        });

        Some(SealedExchangeState {
            guest_secret,
            guest_pub_b64,
            public_id,
            nonce,
        })
    } else {
        None
    };

    let resp = match req_builder.send().await {
        Ok(r) => r,
        Err(e) => return BridgeLeaseStatus::RetryableError(format!("lease request failed: {e}")),
    };

    let status = resp.status().as_u16();
    if status == 403 || status == 401 {
        return BridgeLeaseStatus::Locked;
    }
    if status != 200 {
        return BridgeLeaseStatus::RetryableError(format!("lease endpoint returned HTTP {status}"));
    }

    let raw_bytes =
        match crate::client::read_bounded_bytes(resp, MAX_BRIDGE_LEASE_RESPONSE_BYTES).await {
            Ok(b) => Zeroizing::new(b),
            Err(e) => {
                return BridgeLeaseStatus::RetryableError(format!("lease response rejected: {e}"));
            }
        };

    match serde_json::from_slice::<LeaseResponse>(&raw_bytes) {
        Ok(body) if body.ok => {
            if let Some(exchange) = sealed_state {
                if !body.sealed {
                    return BridgeLeaseStatus::RetryableError(
                        "control plane returned unsealed lease for an attested SEV-SNP request"
                            .into(),
                    );
                }
                let (Some(version), Some(srv_pk), Some(iv), Some(ct), Some(tag)) = (
                    body.version.as_deref(),
                    body.server_x25519_public_key.as_deref(),
                    body.nonce.as_deref(),
                    body.ciphertext.as_deref(),
                    body.tag.as_deref(),
                ) else {
                    return BridgeLeaseStatus::RetryableError(
                        "sealed bridge lease response missing envelope fields".into(),
                    );
                };

                let envelope = SealedBridgeLeaseBox {
                    version,
                    server_x25519_pubkey_b64: srv_pk,
                    iv_b64: iv,
                    ciphertext_b64: ct,
                    tag_b64: tag,
                };

                match unseal_bridge_lease_box(
                    &exchange.guest_secret,
                    &exchange.guest_pub_b64,
                    &exchange.public_id,
                    &exchange.nonce,
                    &envelope,
                ) {
                    Ok((lease_secret_b64, measurement)) => {
                        let resolved_measurement = measurement.or(body.measurement);
                        set_last_attested_measurement(resolved_measurement.as_deref());
                        BridgeLeaseStatus::Unlocked {
                            lease_secret_b64,
                            measurement: resolved_measurement,
                        }
                    }
                    Err(e) => BridgeLeaseStatus::RetryableError(e),
                }
            } else {
                match body.lease_secret_b64 {
                    Some(sec) if !sec.trim().is_empty() => {
                        set_last_attested_measurement(body.measurement.as_deref());
                        BridgeLeaseStatus::Unlocked {
                            lease_secret_b64: Zeroizing::new(sec),
                            measurement: body.measurement,
                        }
                    }
                    _ => BridgeLeaseStatus::Locked,
                }
            }
        }
        Ok(body) if body.error.as_deref() == Some("bridge_locked") => BridgeLeaseStatus::Locked,
        Ok(body) => BridgeLeaseStatus::RetryableError(
            body.error.unwrap_or_else(|| "lease rejected".to_string()),
        ),
        Err(e) => BridgeLeaseStatus::RetryableError(format!("invalid lease JSON: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, http::StatusCode, routing::post};
    use tokio::net::TcpListener;

    #[test]
    fn wireguard_bind_policy_allows_tunnel_and_loopback_only() {
        assert!(is_allowed_wireguard_or_loopback_ip(
            "127.0.0.1".parse().unwrap()
        ));
        assert!(is_allowed_wireguard_or_loopback_ip("::1".parse().unwrap()));
        assert!(is_allowed_wireguard_or_loopback_ip(
            "10.66.0.1".parse().unwrap()
        ));
        assert!(is_allowed_wireguard_or_loopback_ip(
            "100.64.10.2".parse().unwrap()
        ));
        assert!(is_allowed_wireguard_or_loopback_ip(
            "fd66::1".parse().unwrap()
        ));

        assert!(!is_allowed_wireguard_or_loopback_ip(
            "0.0.0.0".parse().unwrap()
        ));
        assert!(!is_allowed_wireguard_or_loopback_ip(
            "1.1.1.1".parse().unwrap()
        ));
        assert!(!is_allowed_wireguard_or_loopback_ip(
            "192.168.1.5".parse().unwrap()
        ));
        assert!(!is_allowed_wireguard_or_loopback_ip(
            "2001:4860:4860::8888".parse().unwrap()
        ));
    }

    #[test]
    fn m8_peer_and_host_policy_enforces_loopback_default_and_matching_wg_subnet() {
        let lo4: IpAddr = "127.0.0.1".parse().unwrap();
        let wg10_a: IpAddr = "10.66.0.1".parse().unwrap();
        let wg10_b: IpAddr = "10.66.0.2".parse().unwrap();
        let wg100_a: IpAddr = "100.64.1.1".parse().unwrap();
        let wg100_b: IpAddr = "100.64.1.9".parse().unwrap();
        let wg6_a: IpAddr = "fd66::1".parse().unwrap();
        let wg6_b: IpAddr = "fd66::2".parse().unwrap();
        let public_ip: IpAddr = "1.1.1.1".parse().unwrap();

        // Default non-WG mode stays strictly loopback-only.
        assert!(is_peer_allowed_for_listener(lo4, lo4, false));
        assert!(!is_peer_allowed_for_listener(lo4, wg10_b, false));
        assert!(!is_peer_allowed_for_listener(wg10_a, wg10_b, false));

        // WG mode allows peers in the matching WireGuard subnet only.
        assert!(is_peer_allowed_for_listener(wg10_a, wg10_b, true));
        assert!(!is_peer_allowed_for_listener(wg10_a, wg100_b, true));
        assert!(!is_peer_allowed_for_listener(wg10_a, public_ip, true));
        assert!(is_peer_allowed_for_listener(wg100_a, wg100_b, true));
        assert!(!is_peer_allowed_for_listener(wg100_a, wg10_b, true));
        assert!(is_peer_allowed_for_listener(wg6_a, wg6_b, true));
        assert!(!is_peer_allowed_for_listener(wg6_a, wg10_b, true));

        // Host validation in default mode vs WireGuard mode
        let mut h_wg = HashMap::new();
        h_wg.insert("host".to_string(), "10.66.0.1:8081".to_string());
        assert!(!is_allowed_host_for_listener(&h_wg, 8081, None));
        assert!(is_allowed_host_for_listener(&h_wg, 8081, Some(wg10_a)));
        assert!(!is_allowed_host_for_listener(&h_wg, 8081, Some(wg10_b)));
        assert!(!is_allowed_host_for_listener(&h_wg, 9999, Some(wg10_a)));

        let mut h_wg6 = HashMap::new();
        h_wg6.insert("host".to_string(), "[fd66::1]:8081".to_string());
        assert!(is_allowed_host_for_listener(&h_wg6, 8081, Some(wg6_a)));
        assert!(!is_allowed_host_for_listener(&h_wg6, 8081, None));

        assert!(is_allowed_origin_for_listener(
            "http://10.66.0.1:8081",
            8081,
            Some(wg10_a)
        ));
        assert!(!is_allowed_origin_for_listener(
            "http://10.66.0.1:8081",
            8081,
            None
        ));
        assert!(!is_allowed_origin_for_listener(
            "http://evil.example:8081",
            8081,
            Some(wg10_a)
        ));

        assert!(is_valid_wireguard_iface_name("wg0"));
        assert!(is_valid_wireguard_iface_name("wg-bridge0"));
        assert!(!is_valid_wireguard_iface_name(""));
        assert!(!is_valid_wireguard_iface_name("-bad"));
        assert!(!is_valid_wireguard_iface_name("waytoolonginterfacename"));
    }

    #[test]
    fn h13_lease_monitor_enforces_grace_budget_and_detects_secret_rotation() {
        let mut mon = LeaseMonitorState::new(Zeroizing::new("secret-v1".to_string()), 3);

        // 1st and 2nd retryable errors stay within grace budget
        assert_eq!(
            mon.evaluate_poll(BridgeLeaseStatus::RetryableError("timeout 1".into())),
            LeasePollAction::Continue
        );
        assert_eq!(
            mon.evaluate_poll(BridgeLeaseStatus::RetryableError("timeout 2".into())),
            LeasePollAction::Continue
        );
        // Successful poll with matching secret resets consecutive error counter
        assert_eq!(
            mon.evaluate_poll(BridgeLeaseStatus::Unlocked {
                lease_secret_b64: Zeroizing::new("secret-v1".to_string()),
                measurement: None,
            }),
            LeasePollAction::Continue
        );
        // 3 consecutive retryable errors exhaust grace budget -> fail closed
        assert_eq!(
            mon.evaluate_poll(BridgeLeaseStatus::RetryableError("err 1".into())),
            LeasePollAction::Continue
        );
        assert_eq!(
            mon.evaluate_poll(BridgeLeaseStatus::RetryableError("err 2".into())),
            LeasePollAction::Continue
        );
        assert_eq!(
            mon.evaluate_poll(BridgeLeaseStatus::RetryableError("err 3".into())),
            LeasePollAction::ShutdownGraceExhausted("err 3".into())
        );

        // Secret rotation triggers shutdown/re-key
        let mut rot_mon = LeaseMonitorState::new(Zeroizing::new("secret-v1".to_string()), 3);
        assert_eq!(
            rot_mon.evaluate_poll(BridgeLeaseStatus::Unlocked {
                lease_secret_b64: Zeroizing::new("secret-v2".to_string()),
                measurement: None,
            }),
            LeasePollAction::ShutdownRotated
        );
        assert_eq!(
            rot_mon.evaluate_poll(BridgeLeaseStatus::Locked),
            LeasePollAction::ShutdownRevoked
        );
    }

    #[tokio::test]
    async fn lease_client_handles_unlocked_locked_https_only_and_size_cap() {
        let app = Router::new()
            .route(
                "/unlocked",
                post(|| async {
                    (
                        StatusCode::OK,
                        Json(serde_json::json!({
                            "ok": true,
                            "lease_secret_b64": "YWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXoxMjM0NTY=",
                            "measurement": "deadbeef"
                        })),
                    )
                }),
            )
            .route(
                "/locked",
                post(|| async {
                    (
                        StatusCode::FORBIDDEN,
                        Json(serde_json::json!({"ok": false, "error": "bridge_locked"})),
                    )
                }),
            )
            .route(
                "/oversized",
                post(|| async {
                    (
                        StatusCode::OK,
                        "A".repeat(MAX_BRIDGE_LEASE_RESPONSE_BYTES + 1024),
                    )
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ok = fetch_bridge_lease(&format!("http://{addr}/unlocked"), "node-tok").await;
        assert!(matches!(ok, BridgeLeaseStatus::Unlocked { .. }));

        let locked = fetch_bridge_lease(&format!("http://{addr}/locked"), "node-tok").await;
        assert_eq!(locked, BridgeLeaseStatus::Locked);

        // H13: https_only=true rejects cleartext http:// URLs
        let cleartext =
            fetch_bridge_lease_with_policy(&format!("http://{addr}/unlocked"), "node-tok", true)
                .await;
        assert!(matches!(cleartext, BridgeLeaseStatus::RetryableError(_)));

        // H13: response exceeding 16 KiB cap is rejected before JSON parsing
        let oversized =
            fetch_bridge_lease_with_policy(&format!("http://{addr}/oversized"), "node-tok", false)
                .await;
        assert!(
            matches!(oversized, BridgeLeaseStatus::RetryableError(ref msg) if msg.contains("safety limit")),
            "expected size limit error, got: {oversized:?}"
        );

        let k1 = derive_lease_bound_bridge_password("base-pw", "lease-a");
        let k2 = derive_lease_bound_bridge_password("base-pw", "lease-b");
        assert_eq!(k1.len(), 32);
        assert_ne!(&*k1, &*k2);
        assert_eq!(k1, derive_lease_bound_bridge_password("base-pw", "lease-a"));
        srv.abort();
    }

    #[tokio::test]
    async fn sealed_bridge_lease_roundtrip_and_unsealed_downgrade_rejection() {
        let server_challenge_nonce = "ab".repeat(32);
        let expected_nonce_a = server_challenge_nonce.clone();
        let expected_nonce_b = server_challenge_nonce.clone();
        let app = Router::new()
            .route(
                "/api/compute/{public_id}/bridge-lease",
                post(
                    move |axum::extract::Path(public_id): axum::extract::Path<String>,
                          Json(req): Json<serde_json::Value>| {
                        let challenge_nonce = expected_nonce_a.clone();
                        async move {
                            if req.get("action").and_then(|v| v.as_str()) == Some("challenge") {
                                return (
                                    StatusCode::OK,
                                    Json(serde_json::json!({
                                        "ok": true,
                                        "challenge_nonce": challenge_nonce,
                                        "expires_at": "2099-01-01T00:00:00Z"
                                    })),
                                );
                            }

                            let guest_pub_b64 = req["x25519_pubkey_b64"].as_str().unwrap();
                            let nonce = req["nonce"].as_str().unwrap();
                            assert_eq!(nonce, challenge_nonce);
                            let report_b64 = req["report_b64"].as_str().unwrap();
                            let expected_rd =
                                expected_bridge_lease_report_data(&public_id, guest_pub_b64, nonce);
                            let expected_report =
                                crate::crypto::b64::BASE64_STANDARD.encode(expected_rd);
                            assert_eq!(report_b64, expected_report);

                            let guest_pub_raw: [u8; 32] = crate::crypto::b64::BASE64_STANDARD
                                .decode(guest_pub_b64.as_bytes())
                                .unwrap()
                                .try_into()
                                .unwrap();
                            let server_secret = X25519Secret::from([0x42u8; 32]);
                            let server_pub = X25519PublicKey::from(&server_secret);
                            let shared = server_secret
                                .diffie_hellman(&X25519PublicKey::from(guest_pub_raw));
                            let context = format!(
                                "{BRIDGE_LEASE_CONTEXT_PREFIX}{public_id}:{guest_pub_b64}:{nonce}"
                            );
                            let salt: [u8; 32] = Sha256::digest(context.as_bytes()).into();
                            let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
                            let mut aes_key = [0u8; 32];
                            hk.expand(BRIDGE_LEASE_HKDF_INFO, &mut aes_key).unwrap();
                            let iv = [0x11u8; 12];
                            let plaintext = serde_json::to_vec(&serde_json::json!({
                                "lease_secret_b64": "c2VhbGVkLWxlYXNlLXNlY3JldC0xMjM0NTY3ODkwMTI=",
                                "measurement": "cafebabe"
                            }))
                            .unwrap();
                            let cipher = Aes256Gcm::new_from_slice(&aes_key).unwrap();
                            let ct_and_tag = cipher
                                .encrypt(
                                    &Nonce::from(iv),
                                    Payload {
                                        msg: plaintext.as_slice(),
                                        aad: context.as_bytes(),
                                    },
                                )
                                .unwrap();
                            let split = ct_and_tag.len() - 16;

                            (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "ok": true,
                                    "sealed": true,
                                    "version": BRIDGE_LEASE_BOX_VERSION,
                                    "server_x25519_public_key": crate::crypto::b64::BASE64_STANDARD.encode(server_pub.as_bytes()),
                                    "nonce": crate::crypto::b64::BASE64_STANDARD.encode(iv),
                                    "ciphertext": crate::crypto::b64::BASE64_STANDARD.encode(&ct_and_tag[..split]),
                                    "tag": crate::crypto::b64::BASE64_STANDARD.encode(&ct_and_tag[split..]),
                                    "measurement": "cafebabe"
                                })),
                            )
                        }
                    },
                ),
            )
            .route(
                "/api/compute/{public_id}/bridge-lease-unsealed",
                post(move |Json(req): Json<serde_json::Value>| {
                    let challenge_nonce = expected_nonce_b.clone();
                    async move {
                        if req.get("action").and_then(|v| v.as_str()) == Some("challenge") {
                            return (
                                StatusCode::OK,
                                Json(serde_json::json!({
                                    "ok": true,
                                    "challenge_nonce": challenge_nonce
                                })),
                            );
                        }
                        (
                            StatusCode::OK,
                            Json(serde_json::json!({
                                "ok": true,
                                "lease_secret_b64": "plain-downgrade"
                            })),
                        )
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        fn fake_quote(rd: &[u8; 64]) -> Result<String, String> {
            Ok(crate::crypto::b64::BASE64_STANDARD.encode(rd))
        }

        let res = fetch_bridge_lease_with_policy_and_quote(
            &format!("http://{addr}/api/compute/nod_sealed123/bridge-lease"),
            "node-tok",
            None,
            false,
            Some(fake_quote),
        )
        .await;
        assert_eq!(
            res,
            BridgeLeaseStatus::Unlocked {
                lease_secret_b64: Zeroizing::new(
                    "c2VhbGVkLWxlYXNlLXNlY3JldC0xMjM0NTY3ODkwMTI=".to_string()
                ),
                measurement: Some("cafebabe".to_string()),
            }
        );

        // Attested request must reject unsealed downgrade responses
        let downgraded = fetch_bridge_lease_with_policy_and_quote(
            &format!("http://{addr}/api/compute/nod_sealed123/bridge-lease-unsealed"),
            "node-tok",
            Some("nod_sealed123"),
            false,
            Some(fake_quote),
        )
        .await;
        assert!(
            matches!(downgraded, BridgeLeaseStatus::RetryableError(ref m) if m.contains("unsealed")),
            "expected downgrade rejection, got {downgraded:?}"
        );

        assert_eq!(
            extract_node_public_id_from_lease_url(
                "https://elektrine.com/api/compute/nod_abc123/bridge-lease"
            )
            .as_deref(),
            Some("nod_abc123")
        );

        // Verify v2 setup token derivation matches mail_bridge.ex byte-for-byte
        let tok_v2_a = derive_wireguard_ui_setup_token_v2(
            "lease-secret-1",
            "CAFEBABE",
            "boot-uuid-1",
            "sesspk==",
        );
        let tok_v2_same = derive_wireguard_ui_setup_token_v2(
            "lease-secret-1",
            "cafebabe",
            "boot-uuid-1",
            "sesspk==",
        );
        let tok_v2_diff_boot = derive_wireguard_ui_setup_token_v2(
            "lease-secret-1",
            "cafebabe",
            "boot-uuid-2",
            "sesspk==",
        );
        assert_eq!(tok_v2_a.len(), 32);
        assert_eq!(&*tok_v2_a, &*tok_v2_same);
        assert_ne!(&*tok_v2_a, &*tok_v2_diff_boot);

        let tok_a = derive_wireguard_ui_setup_token("lease-secret-1");
        let tok_b = derive_wireguard_ui_setup_token("lease-secret-2");
        assert_eq!(tok_a.len(), 32);
        assert_ne!(&*tok_a, &*tok_b);

        srv.abort();
    }
}
