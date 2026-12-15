//! Attested revocable bridge lease client for `mail_bridge` SEV-SNP Compute UKI
//! deployments (`POST /api/compute/:public_id/bridge-lease`).
//!
//! When `MAIL_BRIDGE_LEASE_URL` is configured, `elektrined --headless` verifies
//! that the node's revocable lease is active before exposing IMAP/SMTP/WebDAV
//! on the private WireGuard interface, and polls periodically so flipping the
//! owner's Lock Kill-Switch immediately terminates the bridge and zeroizes RAM.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use data_encoding::HEXLOWER;
use serde::Deserialize;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MAX_BRIDGE_LEASE_RESPONSE_BYTES: usize = 16 * 1024;
pub const MAX_LEASE_POLL_GRACE_ERRORS: u32 = 3;
pub const DEFAULT_WIRE_GUARD_IFACE: &str = "wg0";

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
    lease_secret_b64: Option<String>,
    measurement: Option<String>,
    error: Option<String>,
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

/// Fetches the revocable bridge lease share from `lease_url` authenticated with
/// the node's bearer token (`NODE_API_KEY`).
pub async fn fetch_bridge_lease(lease_url: &str, bearer_token: &str) -> BridgeLeaseStatus {
    fetch_bridge_lease_with_policy(lease_url, bearer_token, cfg!(not(test))).await
}

async fn fetch_bridge_lease_with_policy(
    lease_url: &str,
    bearer_token: &str,
    https_only: bool,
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

    let resp = match client
        .post(trimmed_url)
        .header("Authorization", format!("Bearer {}", bearer_token.trim()))
        .header("Accept", "application/json")
        .send()
        .await
    {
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
        Ok(body) if body.ok => match body.lease_secret_b64 {
            Some(sec) if !sec.trim().is_empty() => BridgeLeaseStatus::Unlocked {
                lease_secret_b64: Zeroizing::new(sec),
                measurement: body.measurement,
            },
            _ => BridgeLeaseStatus::Locked,
        },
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
}
