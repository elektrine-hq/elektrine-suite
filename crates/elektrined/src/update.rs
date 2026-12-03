use crate::client::ElektrineApiClient;
use crate::sync::{SharedConfig, SharedDaemonState};
use crate::time::utc_http_date;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const UPDATE_CHECK_INTERVAL_SECS: u64 = 6 * 3600;

pub fn current_build_id() -> Option<&'static str> {
    option_env!("ELEKTRINED_BUILD_ID")
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

pub fn short_build_id(build: &str) -> &str {
    let primary = build.split('-').next().unwrap_or(build);
    match primary.char_indices().nth(8) {
        Some((idx, _)) => &primary[..idx],
        None => primary,
    }
}

pub fn formatted_current_version() -> String {
    match current_build_id() {
        Some(build) => format!("{CURRENT_VERSION} ({})", short_build_id(build)),
        None => CURRENT_VERSION.to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteReleaseInfo {
    pub version: String,
    #[serde(default)]
    pub build: Option<String>,
    #[serde(default)]
    pub platforms: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum UpdateStatus {
    #[default]
    Unchecked,
    UpToDate {
        checked_at: String,
        remote_version: String,
        remote_build: Option<String>,
    },
    UpdateAvailable {
        checked_at: String,
        remote_version: String,
        remote_build: Option<String>,
    },
    DevBuild {
        checked_at: String,
        remote_version: String,
        remote_build: Option<String>,
    },
    Error {
        checked_at: String,
        message: String,
    },
}

impl UpdateStatus {
    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::Unchecked => serde_json::json!({
                "state": "unchecked",
                "current_version": CURRENT_VERSION,
                "current_build": current_build_id(),
            }),
            Self::UpToDate {
                checked_at,
                remote_version,
                remote_build,
            } => serde_json::json!({
                "state": "up_to_date",
                "current_version": CURRENT_VERSION,
                "current_build": current_build_id(),
                "remote_version": remote_version,
                "remote_build": remote_build,
                "checked_at": checked_at,
            }),
            Self::UpdateAvailable {
                checked_at,
                remote_version,
                remote_build,
            } => serde_json::json!({
                "state": "update_available",
                "current_version": CURRENT_VERSION,
                "current_build": current_build_id(),
                "remote_version": remote_version,
                "remote_build": remote_build,
                "checked_at": checked_at,
            }),
            Self::DevBuild {
                checked_at,
                remote_version,
                remote_build,
            } => serde_json::json!({
                "state": "dev_build",
                "current_version": CURRENT_VERSION,
                "current_build": current_build_id(),
                "remote_version": remote_version,
                "remote_build": remote_build,
                "checked_at": checked_at,
            }),
            Self::Error {
                checked_at,
                message,
            } => serde_json::json!({
                "state": "error",
                "current_version": CURRENT_VERSION,
                "current_build": current_build_id(),
                "error": message,
                "checked_at": checked_at,
            }),
        }
    }
}

fn parse_semver_triplet(raw: &str) -> Option<(u64, u64, u64)> {
    let core = raw
        .trim()
        .strip_prefix('v')
        .unwrap_or(raw.trim())
        .split(['-', '+'])
        .next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    let patch = parts.next().unwrap_or("0").parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

pub fn compare_release(
    local_version: &str,
    local_build: Option<&str>,
    remote: &RemoteReleaseInfo,
    checked_at: String,
) -> UpdateStatus {
    let remote_version = remote.version.trim().to_string();
    let remote_build = remote
        .build
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let local_build = local_build.map(str::trim).filter(|s| !s.is_empty());

    if let (Some(local_sem), Some(remote_sem)) = (
        parse_semver_triplet(local_version),
        parse_semver_triplet(&remote_version),
    ) {
        if remote_sem > local_sem {
            return UpdateStatus::UpdateAvailable {
                checked_at,
                remote_version,
                remote_build,
            };
        }
        if remote_sem < local_sem {
            return UpdateStatus::UpToDate {
                checked_at,
                remote_version,
                remote_build,
            };
        }
    }

    match (local_build, remote_build.as_deref()) {
        (Some(lb), Some(rb)) if lb != rb => UpdateStatus::UpdateAvailable {
            checked_at,
            remote_version,
            remote_build,
        },
        (None, Some(_)) => UpdateStatus::DevBuild {
            checked_at,
            remote_version,
            remote_build,
        },
        _ => UpdateStatus::UpToDate {
            checked_at,
            remote_version,
            remote_build,
        },
    }
}

fn posix_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn powershell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

pub fn format_install_command_for_os(
    server_url: &str,
    tor_enabled: bool,
    tor_proxy: SocketAddr,
    windows: bool,
) -> Result<String, String> {
    let allow_privacy = tor_enabled || crate::config::url_uses_privacy_host(server_url);
    let validated = crate::client::validate_server_url(server_url, allow_privacy)?;
    let base = validated.as_str().trim_end_matches('/');
    let require_tor = tor_enabled || crate::config::url_uses_privacy_host(base);
    if require_tor {
        if windows {
            return Err(format!(
                "Automatic PowerShell `irm | iex` cannot safely route through Tor SOCKS5h ({tor_proxy}); download the update manually via Tor Browser or `curl.exe --socks5-hostname {tor_proxy}`."
            ));
        }
        let script_url = format!("{base}/elektrined/install.sh");
        let quoted_proxy = posix_single_quote(&tor_proxy.to_string());
        Ok(format!(
            "curl --socks5-hostname {quoted_proxy} -fsSL {} | ELEKTRINE_TOR_PROXY={quoted_proxy} sh",
            posix_single_quote(&script_url)
        ))
    } else if windows {
        let script_url = format!("{base}/elektrined/install.ps1");
        Ok(format!(
            "irm {} | iex",
            powershell_single_quote(&script_url)
        ))
    } else {
        let script_url = format!("{base}/elektrined/install.sh");
        Ok(format!(
            "curl -fsSL {} | sh",
            posix_single_quote(&script_url)
        ))
    }
}

pub fn format_install_command(
    server_url: &str,
    tor_enabled: bool,
    tor_proxy: SocketAddr,
) -> Result<String, String> {
    format_install_command_for_os(
        server_url,
        tor_enabled,
        tor_proxy,
        cfg!(target_os = "windows"),
    )
}

pub async fn check_for_updates(
    config: &SharedConfig,
    state: &SharedDaemonState,
) -> Result<UpdateStatus, String> {
    let (server_url, tor_enabled, tor_proxy) = {
        let cfg = config.read().await;
        (cfg.server_url.clone(), cfg.tor_enabled, cfg.tor_proxy)
    };
    let iso_tok = {
        let st = state.read().await;
        st.tor_isolation_token.clone()
    };

    let checked_at = utc_http_date();
    let api = match ElektrineApiClient::new_with_tor_isolated(
        &server_url,
        tor_enabled,
        tor_proxy,
        Some(&iso_tok),
    ) {
        Ok(client) => client,
        Err(err) => {
            let status = UpdateStatus::Error {
                checked_at,
                message: err.clone(),
            };
            let mut st = state.write().await;
            st.update_status = status;
            st.last_update_check_at = Some(Instant::now());
            return Err(err);
        }
    };

    match api.fetch_elektrined_version().await {
        Ok(remote) => {
            let status = compare_release(CURRENT_VERSION, current_build_id(), &remote, checked_at);
            let mut st = state.write().await;
            st.update_status = status.clone();
            st.last_update_check_at = Some(Instant::now());
            Ok(status)
        }
        Err(err) => {
            let status = UpdateStatus::Error {
                checked_at,
                message: err.clone(),
            };
            let mut st = state.write().await;
            st.update_status = status;
            st.last_update_check_at = Some(Instant::now());
            Err(err)
        }
    }
}

pub async fn maybe_check_for_updates_background(config: &SharedConfig, state: &SharedDaemonState) {
    let check_enabled = config.read().await.check_updates;
    if !check_enabled {
        return;
    }

    let due = {
        let st = state.read().await;
        if st.auth_token.is_none() {
            return;
        }
        match st.last_update_check_at {
            None => true,
            Some(last) => last.elapsed() >= Duration::from_secs(UPDATE_CHECK_INTERVAL_SECS),
        }
    };

    if due {
        let _ = check_for_updates(config, state).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_release_detects_newer_semver_even_for_dev_builds() {
        let remote = RemoteReleaseInfo {
            version: "0.2.0".to_string(),
            build: Some("abcd1234ef56-999988887777".to_string()),
            platforms: vec!["macos-arm64".to_string()],
        };
        let status = compare_release("0.1.0", None, &remote, "now".to_string());
        assert!(matches!(status, UpdateStatus::UpdateAvailable { .. }));
    }

    #[test]
    fn compare_release_detects_changed_build_id_for_same_semver() {
        let remote = RemoteReleaseInfo {
            version: "0.1.0".to_string(),
            build: Some("bbbbbbbbbbbb-222222222222".to_string()),
            platforms: vec![],
        };
        let status = compare_release(
            "0.1.0",
            Some("aaaaaaaaaaaa-111111111111"),
            &remote,
            "now".to_string(),
        );
        assert!(matches!(status, UpdateStatus::UpdateAvailable { .. }));

        let same = compare_release(
            "0.1.0",
            Some("bbbbbbbbbbbb-222222222222"),
            &remote,
            "now".to_string(),
        );
        assert!(matches!(same, UpdateStatus::UpToDate { .. }));
    }

    #[test]
    fn compare_release_marks_local_dev_build_without_false_nag() {
        let remote = RemoteReleaseInfo {
            version: "0.1.0".to_string(),
            build: Some("bbbbbbbbbbbb-222222222222".to_string()),
            platforms: vec![],
        };
        let status = compare_release("0.1.0", None, &remote, "now".to_string());
        assert!(matches!(status, UpdateStatus::DevBuild { .. }));
    }

    #[test]
    fn compare_release_does_not_downgrade_nag_when_local_is_newer() {
        let remote = RemoteReleaseInfo {
            version: "0.1.0".to_string(),
            build: Some("bbbbbbbbbbbb-222222222222".to_string()),
            platforms: vec![],
        };
        let status = compare_release(
            "0.2.0",
            Some("cccccccccccc-333333333333"),
            &remote,
            "now".to_string(),
        );
        assert!(matches!(status, UpdateStatus::UpToDate { .. }));
    }

    #[test]
    fn high11_format_install_command_rejects_injection_and_quotes_valid_urls() {
        let proxy: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        for evil in [
            "https://elektrine.com; id",
            "https://elektrine.com$(whoami)",
            "https://elektrine.com`id`",
            "https://elektrine.com' | sh #",
            "https://elektrine.com\" | sh",
            "https://elektrine.com\nid",
            "https://elektrine.com/foo?x=1",
            "http://attacker.example.com",
            "javascript:alert(1)",
            "https://user:pass@elektrine.com",
        ] {
            assert!(
                format_install_command_for_os(evil, false, proxy, false).is_err(),
                "expected malicious server_url '{evil}' to be rejected"
            );
            assert!(
                format_install_command_for_os(evil, false, proxy, true).is_err(),
                "expected malicious server_url '{evil}' to be rejected on Windows"
            );
        }

        let posix = format_install_command_for_os("https://elektrine.com/", false, proxy, false)
            .expect("valid https url");
        assert_eq!(
            posix,
            "curl -fsSL 'https://elektrine.com/elektrined/install.sh' | sh"
        );

        let posix_tor = format_install_command_for_os("https://elektrine.com", true, proxy, false)
            .expect("valid tor url");
        assert_eq!(
            posix_tor,
            "curl --socks5-hostname '127.0.0.1:9050' -fsSL 'https://elektrine.com/elektrined/install.sh' | ELEKTRINE_TOR_PROXY='127.0.0.1:9050' sh"
        );

        let win = format_install_command_for_os("https://elektrine.com", false, proxy, true)
            .expect("valid windows url");
        assert_eq!(
            win,
            "irm 'https://elektrine.com/elektrined/install.ps1' | iex"
        );
    }

    #[test]
    fn tor_update_install_command_never_bypasses_tor_on_windows_or_privacy_hosts() {
        let proxy: SocketAddr = "127.0.0.1:9050".parse().unwrap();
        let v6_proxy: SocketAddr = "[::1]:9150".parse().unwrap();
        let onion = "http://example56charv3onionaddressxxxxxxxxxxxxxxxxxxxxxxxxxx.onion";

        let win_tor_err = format_install_command_for_os("https://elektrine.com", true, proxy, true)
            .expect_err("Windows with tor_enabled must fail closed instead of emitting irm | iex");
        assert!(win_tor_err.contains("SOCKS5h"));
        assert!(win_tor_err.contains("Tor Browser") || win_tor_err.contains("curl.exe"));

        let win_onion_err = format_install_command_for_os(onion, false, proxy, true)
            .expect_err("Windows with .onion URL must fail closed even when tor_enabled=false");
        assert!(win_onion_err.contains("SOCKS5h"));

        let posix_onion = format_install_command_for_os(onion, false, v6_proxy, false)
            .expect("POSIX with .onion URL must route through Tor proxy");
        assert_eq!(
            posix_onion,
            format!(
                "curl --socks5-hostname '[::1]:9150' -fsSL '{onion}/elektrined/install.sh' | ELEKTRINE_TOR_PROXY='[::1]:9150' sh"
            )
        );
    }
}
