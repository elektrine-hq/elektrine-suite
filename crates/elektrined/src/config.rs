use crate::crypto::b64::*;
use crate::crypto::kt::TrustedWitness;
use serde::{Deserialize, Serialize};
use std::env;
use std::net::SocketAddr;
use std::path::PathBuf;
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_KT_ORIGIN: &str = "elektrine.com/kt/v1";
pub const DEFAULT_KT_WITNESS_QUORUM: usize = 1;
pub const DEFAULT_KT_WITNESSES: &[(&str, &str)] = &[
    (
        "witness-bg.elektrine.com",
        "8yHeMPDFaJuHXJynIKhPToB8LfWyFm5TvEfU23HulwA=",
    ),
    (
        "witness-ns2.elektrine.com",
        "bmgkxtNr2lNmgqpbZRl4KKjAbw2R0p17LG9p3C/xbhg=",
    ),
];

pub fn default_kt_witnesses() -> Vec<TrustedWitnessConfig> {
    DEFAULT_KT_WITNESSES
        .iter()
        .map(|(name, pubkey_b64)| TrustedWitnessConfig {
            name: (*name).to_string(),
            pubkey_b64: (*pubkey_b64).to_string(),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedWitnessConfig {
    pub name: String,
    #[serde(alias = "public_key")]
    pub pubkey_b64: String,
}

impl TrustedWitnessConfig {
    pub fn to_trusted_witness(&self) -> Result<TrustedWitness, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err("trusted KT witness name must not be empty".to_string());
        }
        let public_key = decode_witness_pubkey(&self.pubkey_b64)
            .map_err(|e| format!("invalid public key for KT witness '{name}': {e}"))?;
        Ok(TrustedWitness {
            name: name.to_string(),
            public_key,
        })
    }

    pub fn resolve_all(configs: &[Self]) -> Result<Vec<TrustedWitness>, String> {
        configs.iter().map(Self::to_trusted_witness).collect()
    }
}

pub fn decode_witness_pubkey(encoded: &str) -> Result<[u8; 32], String> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() {
        return Err("empty witness public key".to_string());
    }

    let b64_part = if trimmed.contains('+') && trimmed.split('+').count() >= 3 {
        trimmed.rsplit('+').next().unwrap_or(trimmed)
    } else {
        trimmed
    };

    let decoded = BASE64_STANDARD
        .decode(b64_part)
        .or_else(|_| BASE64_URL_SAFE_NO_PAD.decode(b64_part))
        .map_err(|_| "invalid base64 witness public key".to_string())?;

    let mut out = [0u8; 32];
    match decoded.len() {
        32 => {
            out.copy_from_slice(&decoded);
            Ok(out)
        }
        33 => {
            out.copy_from_slice(&decoded[1..33]);
            Ok(out)
        }
        other => Err(format!("expected 32-byte Ed25519 key, got {other} bytes")),
    }
}

pub fn parse_trusted_witnesses_spec(raw: &str) -> Result<Vec<TrustedWitnessConfig>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if trimmed.starts_with('[') {
        let parsed: Vec<TrustedWitnessConfig> = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid trusted KT witnesses JSON: {e}"))?;
        for w in &parsed {
            let _ = w.to_trusted_witness()?;
        }
        return Ok(parsed);
    }

    let mut out = Vec::new();
    for entry in trimmed.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let mut parts = entry.splitn(3, '|');
        let name = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid witness spec '{entry}': expected name|pubkey_b64"))?;
        let pubkey_b64 = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("invalid witness spec '{entry}': expected name|pubkey_b64"))?;
        let cfg = TrustedWitnessConfig {
            name: name.to_string(),
            pubkey_b64: pubkey_b64.to_string(),
        };
        let _ = cfg.to_trusted_witness()?;
        out.push(cfg);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliAction {
    RunDaemon,
    ServiceInstall,
    ServiceUninstall,
    ServiceStatus,
    DaemonStatus,
    BridgePassword,
    MountDrive,
    UnmountDrive,
    VerifyRelease {
        sums: PathBuf,
        sig: PathBuf,
        file: Option<PathBuf>,
        pubkey: Option<String>,
        pq_sig: Option<PathBuf>,
        pq_pubkey: Option<String>,
        allow_classical_only: bool,
    },
    VerifyTransparency {
        json: bool,
    },
    RosenpassRekey {
        server_id: u64,
        interface: String,
        peer_pubkey: Option<String>,
        psk_out: Option<PathBuf>,
        expected_xwing_pk: Option<String>,
        attestation_pubkey: Option<String>,
        server_wg_pubkey: Option<String>,
        once: bool,
    },
    PrintHelp,
    PrintVersion,
}

#[derive(Clone)]
pub struct Config {
    pub action: CliAction,
    pub ui_bind: SocketAddr,
    pub ui_bind_explicit: bool,
    pub allow_non_loopback_ui: bool,
    pub imap_bind: SocketAddr,
    pub smtp_bind: SocketAddr,
    pub webdav_bind: SocketAddr,
    pub tor_proxy: SocketAddr,
    pub tor_enabled: bool,
    pub tor_explicit: bool,
    pub tor_proxy_explicit: bool,
    pub open_browser: bool,
    pub bridge_password: Zeroizing<String>,
    pub vault_path: PathBuf,
    pub server_url: String,
    pub username: Option<String>,
    pub trusted_kt_pubkey_b64: Option<String>,
    pub trusted_kt_origin: String,
    pub kt_pubkey_explicit: bool,
    pub kt_origin_explicit: bool,
    pub trusted_kt_witnesses: Vec<TrustedWitnessConfig>,
    pub kt_witness_quorum: usize,
    pub kt_witnesses_explicit: bool,
    pub kt_quorum_explicit: bool,
    pub sync_interval_secs: u64,
    pub check_updates: bool,
    pub check_updates_explicit: bool,
    pub headless: bool,
    pub wireguard_bind_only: bool,
    pub wireguard_bind_iface: String,
    pub bridge_lease_url: Option<String>,
    pub bridge_node_api_key: Option<Zeroizing<String>>,
    pub bridge_node_public_id: Option<String>,
    pub bridge_ui_setup_token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("action", &self.action)
            .field("ui_bind", &self.ui_bind)
            .field("ui_bind_explicit", &self.ui_bind_explicit)
            .field("allow_non_loopback_ui", &self.allow_non_loopback_ui)
            .field("imap_bind", &self.imap_bind)
            .field("smtp_bind", &self.smtp_bind)
            .field("webdav_bind", &self.webdav_bind)
            .field("tor_proxy", &self.tor_proxy)
            .field("tor_enabled", &self.tor_enabled)
            .field("tor_explicit", &self.tor_explicit)
            .field("tor_proxy_explicit", &self.tor_proxy_explicit)
            .field("open_browser", &self.open_browser)
            .field("bridge_password", &"[REDACTED]")
            .field("vault_path", &self.vault_path)
            .field("server_url", &self.server_url)
            .field("username", &self.username)
            .field("trusted_kt_pubkey_b64", &self.trusted_kt_pubkey_b64)
            .field("trusted_kt_origin", &self.trusted_kt_origin)
            .field("kt_pubkey_explicit", &self.kt_pubkey_explicit)
            .field("kt_origin_explicit", &self.kt_origin_explicit)
            .field("trusted_kt_witnesses", &self.trusted_kt_witnesses)
            .field("kt_witness_quorum", &self.kt_witness_quorum)
            .field("kt_witnesses_explicit", &self.kt_witnesses_explicit)
            .field("kt_quorum_explicit", &self.kt_quorum_explicit)
            .field("sync_interval_secs", &self.sync_interval_secs)
            .field("check_updates", &self.check_updates)
            .field("check_updates_explicit", &self.check_updates_explicit)
            .field("headless", &self.headless)
            .field("wireguard_bind_only", &self.wireguard_bind_only)
            .field("wireguard_bind_iface", &self.wireguard_bind_iface)
            .field("bridge_lease_url", &self.bridge_lease_url)
            .field(
                "bridge_node_api_key",
                &self.bridge_node_api_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bridge_node_public_id", &self.bridge_node_public_id)
            .field(
                "bridge_ui_setup_token",
                &self.bridge_ui_setup_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

fn generate_bridge_password() -> String {
    let mut bytes = Zeroizing::new([0u8; 16]);
    crate::crypto::b64::fill_csprng(&mut *bytes);
    data_encoding::HEXLOWER.encode(&*bytes)
}

impl Config {
    pub fn zeroize_secrets(&mut self) {
        self.bridge_password.zeroize();
        if let Some(ref mut api_key) = self.bridge_node_api_key {
            api_key.zeroize();
        }
        if let Some(ref mut tok) = self.bridge_ui_setup_token {
            tok.zeroize();
        }
    }

    /// Resolves effective KT verification settings for `target_url`.
    /// Official Elektrine hosts always receive the built-in pinned KT log key,
    /// witnesses, and quorum (`1`) by default; non-official / self-hosted URLs
    /// only use KT defaults when explicitly configured rather than inherited
    /// verbatim from `Config::default()`.
    pub fn effective_kt_settings_for_url(
        &self,
        target_url: &str,
    ) -> (Option<String>, String, Vec<TrustedWitnessConfig>, usize) {
        if url_uses_official_elektrine_host(target_url) {
            return (
                self.trusted_kt_pubkey_b64.clone(),
                self.trusted_kt_origin.clone(),
                self.trusted_kt_witnesses.clone(),
                self.kt_witness_quorum,
            );
        }

        let using_default_pub = !self.kt_pubkey_explicit
            && self.trusted_kt_pubkey_b64.as_deref()
                == Some(crate::crypto::continuity::DEFAULT_KT_LOG_PUBKEY_B64);
        let using_default_witnesses =
            !self.kt_witnesses_explicit && self.trusted_kt_witnesses == default_kt_witnesses();

        let pubkey = if using_default_pub {
            None
        } else {
            self.trusted_kt_pubkey_b64.clone()
        };
        let witnesses = if using_default_witnesses {
            Vec::new()
        } else {
            self.trusted_kt_witnesses.clone()
        };
        let quorum = if !self.kt_quorum_explicit
            && self.kt_witness_quorum == DEFAULT_KT_WITNESS_QUORUM
            && using_default_witnesses
            && (using_default_pub || self.trusted_kt_pubkey_b64.is_some())
        {
            0
        } else {
            self.kt_witness_quorum
        };

        (pubkey, self.trusted_kt_origin.clone(), witnesses, quorum)
    }
}

pub type DaemonConfig = Config;

impl Default for Config {
    fn default() -> Self {
        let vault_path = env::var_os("HOME")
            .or_else(|| env::var_os("USERPROFILE"))
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".elektrine")
            .join("vault");

        let bridge_password = Zeroizing::new(
            env::var("ELEKTRINE_BRIDGE_PASSWORD")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(generate_bridge_password),
        );

        Self {
            action: CliAction::RunDaemon,
            ui_bind: "127.0.0.1:8080".parse().expect("valid loopback addr"),
            ui_bind_explicit: false,
            allow_non_loopback_ui: false,
            imap_bind: "127.0.0.1:1143".parse().expect("valid loopback addr"),
            smtp_bind: "127.0.0.1:1025".parse().expect("valid loopback addr"),
            webdav_bind: "127.0.0.1:8081".parse().expect("valid loopback addr"),
            tor_proxy: "127.0.0.1:9050".parse().expect("valid loopback addr"),
            tor_enabled: false,
            tor_explicit: false,
            tor_proxy_explicit: false,
            open_browser: true,
            bridge_password,
            vault_path,
            server_url: "https://elektrine.com".to_string(),
            username: None,
            trusted_kt_pubkey_b64: Some(
                crate::crypto::continuity::DEFAULT_KT_LOG_PUBKEY_B64.to_string(),
            ),
            trusted_kt_origin: DEFAULT_KT_ORIGIN.to_string(),
            kt_pubkey_explicit: false,
            kt_origin_explicit: false,
            trusted_kt_witnesses: default_kt_witnesses(),
            kt_witness_quorum: DEFAULT_KT_WITNESS_QUORUM,
            kt_witnesses_explicit: false,
            kt_quorum_explicit: false,
            sync_interval_secs: 30,
            check_updates: true,
            check_updates_explicit: false,
            headless: false,
            wireguard_bind_only: false,
            wireguard_bind_iface: crate::bridge_lease::DEFAULT_WIRE_GUARD_IFACE.to_string(),
            bridge_lease_url: None,
            bridge_node_api_key: None,
            bridge_node_public_id: None,
            bridge_ui_setup_token: None,
        }
    }
}

impl Config {
    pub fn from_env_and_args(args: &[String]) -> Result<Self, String> {
        if args.first().map(String::as_str) == Some("verify-release") {
            return Self::parse_verify_release_subcommand(&args[1..]);
        }
        if args.first().map(String::as_str) == Some("verify") {
            return Self::parse_verify_subcommand(&args[1..]);
        }

        let mut cfg = Self::default();
        let mut tor_explicit = false;
        let mut tor_proxy_set = false;
        let mut vault_path_explicit = false;

        if let Ok(val) = env::var("MAIL_BRIDGE_BIND_MODE")
            && val.trim().eq_ignore_ascii_case("wireguard_only")
        {
            cfg.wireguard_bind_only = true;
        }
        if let Ok(val) = env::var("MAIL_BRIDGE_WG_IFACE") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.wireguard_bind_iface = trimmed.to_string();
            }
        }
        if let Ok(val) = env::var("MAIL_BRIDGE_LEASE_URL") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.bridge_lease_url = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = env::var("NODE_API_KEY") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.bridge_node_api_key = Some(Zeroizing::new(trimmed.to_string()));
            }
        }
        if let Ok(val) = env::var("NODE_PUBLIC_ID") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.bridge_node_public_id = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = env::var("ELEKTRINE_API_BASE_URL") {
            let trimmed = val.trim().trim_end_matches('/');
            if !trimmed.is_empty() {
                cfg.server_url = trimmed.to_string();
            }
        }

        if let Ok(val) = env::var("ELEKTRINE_UI_BIND") {
            cfg.ui_bind = val
                .parse()
                .map_err(|e| format!("Invalid ELEKTRINE_UI_BIND: {e}"))?;
            cfg.ui_bind_explicit = true;
        }
        if let Ok(val) = env::var("ELEKTRINE_UI_ALLOW_REMOTE") {
            cfg.allow_non_loopback_ui = matches!(
                val.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            );
        }
        if let Ok(val) = env::var("ELEKTRINE_IMAP_BIND") {
            cfg.imap_bind = val
                .parse()
                .map_err(|e| format!("Invalid ELEKTRINE_IMAP_BIND: {e}"))?;
        }
        if let Ok(val) = env::var("ELEKTRINE_SMTP_BIND") {
            cfg.smtp_bind = val
                .parse()
                .map_err(|e| format!("Invalid ELEKTRINE_SMTP_BIND: {e}"))?;
        }
        if let Ok(val) = env::var("ELEKTRINE_WEBDAV_BIND") {
            cfg.webdav_bind = val
                .parse()
                .map_err(|e| format!("Invalid ELEKTRINE_WEBDAV_BIND: {e}"))?;
        }
        if let Ok(val) = env::var("ELEKTRINE_TOR_PROXY") {
            cfg.tor_proxy = val
                .parse()
                .map_err(|e| format!("Invalid ELEKTRINE_TOR_PROXY: {e}"))?;
            tor_proxy_set = true;
        }
        if let Ok(val) = env::var("ELEKTRINE_TOR_ENABLED") {
            cfg.tor_enabled = !matches!(val.to_lowercase().as_str(), "0" | "false" | "no" | "off");
            tor_explicit = true;
        }
        if let Ok(val) = env::var("ELEKTRINE_OPEN_BROWSER") {
            cfg.open_browser = !matches!(val.to_lowercase().as_str(), "0" | "false" | "no" | "off");
        }
        if let Ok(val) = env::var("ELEKTRINE_BRIDGE_PASSWORD") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.bridge_password = Zeroizing::new(trimmed.to_string());
            }
        }
        if let Ok(val) = env::var("ELEKTRINE_VAULT_PATH") {
            cfg.vault_path = PathBuf::from(val);
            vault_path_explicit = true;
        }
        if let Ok(val) = env::var("ELEKTRINE_SERVER_URL") {
            cfg.server_url = val.trim_end_matches('/').to_string();
        }
        if let Ok(val) = env::var("ELEKTRINE_USERNAME") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.username = Some(trimmed.to_string());
            }
        }
        if let Ok(val) = env::var("ELEKTRINE_KT_PUBKEY") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.trusted_kt_pubkey_b64 = Some(trimmed.to_string());
                cfg.kt_pubkey_explicit = true;
            }
        }
        if let Ok(val) = env::var("ELEKTRINE_KT_ORIGIN") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.trusted_kt_origin = trimmed.to_string();
                cfg.kt_origin_explicit = true;
            }
        }
        if let Ok(val) = env::var("ELEKTRINE_KT_WITNESSES") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.trusted_kt_witnesses = parse_trusted_witnesses_spec(trimmed)?;
                cfg.kt_witnesses_explicit = true;
            }
        }
        if let Ok(val) = env::var("ELEKTRINE_KT_WITNESS_QUORUM") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                cfg.kt_witness_quorum = trimmed
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid ELEKTRINE_KT_WITNESS_QUORUM: {e}"))?;
                cfg.kt_quorum_explicit = true;
            }
        }
        if let Ok(val) = env::var("ELEKTRINE_SYNC_INTERVAL") {
            cfg.sync_interval_secs = val
                .parse::<u64>()
                .map_err(|e| format!("Invalid ELEKTRINE_SYNC_INTERVAL: {e}"))?;
        }
        if let Ok(val) = env::var("ELEKTRINE_CHECK_UPDATES") {
            cfg.check_updates = !matches!(
                val.trim().to_ascii_lowercase().as_str(),
                "0" | "false" | "no" | "off"
            );
            cfg.check_updates_explicit = true;
        }

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "-h" | "--help" | "help" => {
                    cfg.action = CliAction::PrintHelp;
                    return Ok(cfg);
                }
                "-V" | "--version" | "version" => {
                    cfg.action = CliAction::PrintVersion;
                    return Ok(cfg);
                }
                "status" => {
                    cfg.action = CliAction::DaemonStatus;
                }
                "bridge-password" => {
                    cfg.action = CliAction::BridgePassword;
                }
                "mount-drive" | "mount" => {
                    cfg.action = CliAction::MountDrive;
                }
                "unmount-drive" | "unmount" => {
                    cfg.action = CliAction::UnmountDrive;
                }
                "rosenpass-rekey" => {
                    return Self::parse_rosenpass_rekey_subcommand(&args[i + 1..]);
                }
                "service" => {
                    i += 1;
                    match args.get(i).map(|s| s.as_str()) {
                        Some("install") => cfg.action = CliAction::ServiceInstall,
                        Some("uninstall" | "remove") => cfg.action = CliAction::ServiceUninstall,
                        Some("status") | None => cfg.action = CliAction::ServiceStatus,
                        Some(other) => {
                            return Err(format!(
                                "Unknown service subcommand '{other}'. Expected install, uninstall, or status."
                            ));
                        }
                    }
                }
                "--ui-port" => {
                    i += 1;
                    let port_str = args.get(i).ok_or("--ui-port requires a value")?;
                    let port: u16 = port_str
                        .parse()
                        .map_err(|_| format!("Invalid --ui-port: {port_str}"))?;
                    cfg.ui_bind.set_port(port);
                    cfg.ui_bind_explicit = true;
                }
                "--ui-bind" => {
                    i += 1;
                    let addr_str = args.get(i).ok_or("--ui-bind requires a value")?;
                    cfg.ui_bind = addr_str
                        .parse()
                        .map_err(|e| format!("Invalid --ui-bind: {e}"))?;
                    cfg.ui_bind_explicit = true;
                }
                "--allow-remote-ui" => {
                    cfg.allow_non_loopback_ui = true;
                }
                "--imap-port" => {
                    i += 1;
                    let port_str = args.get(i).ok_or("--imap-port requires a value")?;
                    let port: u16 = port_str
                        .parse()
                        .map_err(|_| format!("Invalid --imap-port: {port_str}"))?;
                    cfg.imap_bind.set_port(port);
                }
                "--imap-bind" => {
                    i += 1;
                    let addr_str = args.get(i).ok_or("--imap-bind requires a value")?;
                    cfg.imap_bind = addr_str
                        .parse()
                        .map_err(|e| format!("Invalid --imap-bind: {e}"))?;
                }
                "--smtp-port" => {
                    i += 1;
                    let port_str = args.get(i).ok_or("--smtp-port requires a value")?;
                    let port: u16 = port_str
                        .parse()
                        .map_err(|_| format!("Invalid --smtp-port: {port_str}"))?;
                    cfg.smtp_bind.set_port(port);
                }
                "--smtp-bind" => {
                    i += 1;
                    let addr_str = args.get(i).ok_or("--smtp-bind requires a value")?;
                    cfg.smtp_bind = addr_str
                        .parse()
                        .map_err(|e| format!("Invalid --smtp-bind: {e}"))?;
                }
                "--webdav-port" => {
                    i += 1;
                    let port_str = args.get(i).ok_or("--webdav-port requires a value")?;
                    let port: u16 = port_str
                        .parse()
                        .map_err(|_| format!("Invalid --webdav-port: {port_str}"))?;
                    cfg.webdav_bind.set_port(port);
                }
                "--webdav-bind" => {
                    i += 1;
                    let addr_str = args.get(i).ok_or("--webdav-bind requires a value")?;
                    cfg.webdav_bind = addr_str
                        .parse()
                        .map_err(|e| format!("Invalid --webdav-bind: {e}"))?;
                }
                "--tor-proxy" => {
                    i += 1;
                    let addr_str = args.get(i).ok_or("--tor-proxy requires a value")?;
                    cfg.tor_proxy = addr_str
                        .parse()
                        .map_err(|e| format!("Invalid --tor-proxy: {e}"))?;
                    tor_proxy_set = true;
                }
                "--tor" => {
                    cfg.tor_enabled = true;
                    tor_explicit = true;
                }
                "--no-tor" => {
                    cfg.tor_enabled = false;
                    tor_explicit = true;
                }
                "--no-open" => {
                    cfg.open_browser = false;
                }
                "--headless" => {
                    cfg.headless = true;
                    cfg.open_browser = false;
                    cfg.check_updates = false;
                    cfg.check_updates_explicit = true;
                }
                "--no-update-check" => {
                    cfg.check_updates = false;
                    cfg.check_updates_explicit = true;
                }
                "--check-updates" => {
                    cfg.check_updates = true;
                    cfg.check_updates_explicit = true;
                }
                "--vault-path" => {
                    i += 1;
                    let path_str = args.get(i).ok_or("--vault-path requires a value")?;
                    cfg.vault_path = PathBuf::from(path_str);
                    vault_path_explicit = true;
                }
                "--server-url" => {
                    i += 1;
                    let url_str = args.get(i).ok_or("--server-url requires a value")?;
                    cfg.server_url = url_str.trim_end_matches('/').to_string();
                }
                "--username" => {
                    i += 1;
                    let user_str = args.get(i).ok_or("--username requires a value")?;
                    cfg.username = Some(user_str.trim().to_string());
                }
                "--kt-public-key" => {
                    i += 1;
                    let pk_str = args.get(i).ok_or("--kt-public-key requires a value")?;
                    cfg.trusted_kt_pubkey_b64 = Some(pk_str.trim().to_string());
                    cfg.kt_pubkey_explicit = true;
                }
                "--kt-origin" => {
                    i += 1;
                    let orig_str = args.get(i).ok_or("--kt-origin requires a value")?;
                    cfg.trusted_kt_origin = orig_str.trim().to_string();
                    cfg.kt_origin_explicit = true;
                }
                "--kt-witness" => {
                    i += 1;
                    let w_str = args.get(i).ok_or("--kt-witness requires a value")?;
                    if !cfg.kt_witnesses_explicit {
                        cfg.trusted_kt_witnesses.clear();
                        cfg.kt_witnesses_explicit = true;
                    }
                    cfg.trusted_kt_witnesses
                        .extend(parse_trusted_witnesses_spec(w_str)?);
                }
                "--kt-witness-quorum" => {
                    i += 1;
                    let q_str = args.get(i).ok_or("--kt-witness-quorum requires a value")?;
                    cfg.kt_witness_quorum = q_str
                        .parse::<usize>()
                        .map_err(|_| format!("Invalid --kt-witness-quorum: {q_str}"))?;
                    cfg.kt_quorum_explicit = true;
                }
                "--sync-interval" => {
                    i += 1;
                    let sec_str = args.get(i).ok_or("--sync-interval requires a value")?;
                    cfg.sync_interval_secs = sec_str
                        .parse::<u64>()
                        .map_err(|_| format!("Invalid --sync-interval: {sec_str}"))?;
                }
                other => {
                    if let Some((flag, val)) = other.split_once('=') {
                        match flag {
                            "--server-url" => {
                                cfg.server_url = val.trim_end_matches('/').to_string()
                            }
                            "--username" => cfg.username = Some(val.trim().to_string()),
                            "--kt-public-key" => {
                                cfg.trusted_kt_pubkey_b64 = Some(val.trim().to_string());
                                cfg.kt_pubkey_explicit = true;
                            }
                            "--kt-origin" => {
                                cfg.trusted_kt_origin = val.trim().to_string();
                                cfg.kt_origin_explicit = true;
                            }
                            "--kt-witness" => {
                                if !cfg.kt_witnesses_explicit {
                                    cfg.trusted_kt_witnesses.clear();
                                    cfg.kt_witnesses_explicit = true;
                                }
                                cfg.trusted_kt_witnesses
                                    .extend(parse_trusted_witnesses_spec(val)?);
                            }
                            "--kt-witness-quorum" => {
                                cfg.kt_witness_quorum = val
                                    .parse::<usize>()
                                    .map_err(|_| format!("Invalid --kt-witness-quorum: {val}"))?;
                                cfg.kt_quorum_explicit = true;
                            }
                            "--ui-port" => {
                                let port: u16 = val
                                    .parse()
                                    .map_err(|_| format!("Invalid --ui-port: {val}"))?;
                                cfg.ui_bind.set_port(port);
                                cfg.ui_bind_explicit = true;
                            }
                            "--tor-proxy" => {
                                cfg.tor_proxy = val
                                    .parse()
                                    .map_err(|e| format!("Invalid --tor-proxy: {e}"))?;
                                tor_proxy_set = true;
                            }
                            "--sync-interval" => {
                                cfg.sync_interval_secs = val
                                    .parse()
                                    .map_err(|_| format!("Invalid --sync-interval: {val}"))?;
                            }
                            _ => return Err(format!("Unknown argument: {other}")),
                        }
                    } else {
                        return Err(format!("Unknown argument: {other}"));
                    }
                }
            }
            i += 1;
        }

        cfg.tor_explicit = tor_explicit;
        cfg.tor_proxy_explicit = tor_proxy_set;

        if !tor_explicit && (tor_proxy_set || url_uses_privacy_host(&cfg.server_url)) {
            cfg.tor_enabled = true;
        }

        // Built-in official Elektrine KT defaults apply automatically when
        // targeting official elektrine.com/elektrine.org/elektrine.net/.onion
        // hosts; clear non-explicit official defaults for custom/local servers.
        if !url_uses_official_elektrine_host(&cfg.server_url) {
            if !cfg.kt_pubkey_explicit {
                cfg.trusted_kt_pubkey_b64 = None;
            }
            if !cfg.kt_witnesses_explicit {
                cfg.trusted_kt_witnesses.clear();
            }
            if !cfg.kt_quorum_explicit {
                cfg.kt_witness_quorum = 0;
            }
        }

        let ui_allowed_via_wg = cfg.wireguard_bind_only
            && cfg.headless
            && crate::bridge_lease::is_allowed_wireguard_or_loopback_ip(cfg.ui_bind.ip());
        if !cfg.ui_bind.ip().is_loopback() && !cfg.allow_non_loopback_ui && !ui_allowed_via_wg {
            return Err(
                "ui_bind must be a loopback address unless --allow-remote-ui or ELEKTRINE_UI_ALLOW_REMOTE=1 is set (or a WireGuard subnet IP in headless wireguard_only mode)"
                    .into(),
            );
        }

        cfg.validate_bridge_bind_policy()?;

        if vault_path_explicit {
            cfg.apply_persisted_network_settings();
        }

        Ok(cfg)
    }

    pub fn validate_bridge_bind_policy(&self) -> Result<(), String> {
        if self.wireguard_bind_only {
            if !self.headless {
                return Err(
                    "MAIL_BRIDGE_BIND_MODE=wireguard_only is only permitted in --headless mode"
                        .into(),
                );
            }
            if !crate::bridge_lease::is_valid_wireguard_iface_name(&self.wireguard_bind_iface) {
                return Err(format!(
                    "Invalid MAIL_BRIDGE_WG_IFACE '{}': must be a valid network interface name",
                    self.wireguard_bind_iface
                ));
            }
        }
        for (label, addr) in [
            ("imap_bind", self.imap_bind),
            ("smtp_bind", self.smtp_bind),
            ("webdav_bind", self.webdav_bind),
        ] {
            if !addr.ip().is_loopback()
                && !(self.wireguard_bind_only
                    && crate::bridge_lease::is_allowed_wireguard_or_loopback_ip(addr.ip()))
            {
                return Err(format!("{label} must be a loopback address"));
            }
        }
        Ok(())
    }

    pub fn apply_persisted_network_settings(&mut self) {
        if let Some(net) = crate::keychain::load_daemon_network_settings(&self.vault_path) {
            if !self.tor_proxy_explicit {
                self.tor_proxy = net.tor_proxy;
            }
            if !self.tor_explicit {
                self.tor_enabled = net.tor_enabled
                    || self.tor_proxy_explicit
                    || url_uses_privacy_host(&self.server_url);
            }
        }
        if let Some(kt) = crate::keychain::load_daemon_kt_settings(&self.vault_path) {
            if !self.kt_pubkey_explicit
                && let Some(pk) = kt.kt_public_key.filter(|s| !s.trim().is_empty())
            {
                self.trusted_kt_pubkey_b64 = Some(pk);
            }
            if !self.kt_origin_explicit
                && let Some(orig) = kt.kt_origin.filter(|s| !s.trim().is_empty())
            {
                self.trusted_kt_origin = orig;
            }
        }
        if !self.check_updates_explicit
            && let Some(upd) = crate::keychain::load_daemon_update_settings(&self.vault_path)
        {
            self.check_updates = upd.check_updates;
        }
    }

    fn parse_verify_subcommand(sub_args: &[String]) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut json = false;
        let mut i = 0;
        while i < sub_args.len() {
            match sub_args[i].as_str() {
                "-h" | "--help" => {
                    cfg.action = CliAction::PrintHelp;
                    return Ok(cfg);
                }
                "--json" => json = true,
                "--tor" => {
                    cfg.tor_enabled = true;
                    cfg.tor_explicit = true;
                }
                "--no-tor" => {
                    cfg.tor_enabled = false;
                    cfg.tor_explicit = true;
                }
                "--server" | "--server-url" => {
                    i += 1;
                    let val = sub_args
                        .get(i)
                        .ok_or("--server-url requires a URL")?;
                    cfg.server_url = val.trim().to_string();
                }
                "--tor-proxy" => {
                    i += 1;
                    let val = sub_args
                        .get(i)
                        .ok_or("--tor-proxy requires HOST:PORT")?;
                    cfg.tor_proxy = val
                        .parse()
                        .map_err(|e| format!("Invalid --tor-proxy: {e}"))?;
                    cfg.tor_proxy_explicit = true;
                }
                other => {
                    if let Some((flag, val)) = other.split_once('=') {
                        match flag {
                            "--server" | "--server-url" => cfg.server_url = val.trim().to_string(),
                            "--tor-proxy" => {
                                cfg.tor_proxy = val
                                    .parse()
                                    .map_err(|e| format!("Invalid --tor-proxy: {e}"))?;
                                cfg.tor_proxy_explicit = true;
                            }
                            _ => return Err(format!("Unknown verify argument: {other}")),
                        }
                    } else {
                        return Err(format!("Unknown verify argument: {other}"));
                    }
                }
            }
            i += 1;
        }
        if !cfg.tor_explicit && (cfg.tor_proxy_explicit || url_uses_privacy_host(&cfg.server_url)) {
            cfg.tor_enabled = true;
        }
        crate::client::validate_server_url(&cfg.server_url, cfg.tor_enabled)?;
        if !url_uses_official_elektrine_host(&cfg.server_url) {
            cfg.trusted_kt_pubkey_b64 = None;
            cfg.trusted_kt_witnesses.clear();
            cfg.kt_witness_quorum = 0;
        }
        cfg.action = CliAction::VerifyTransparency { json };
        Ok(cfg)
    }

    fn parse_rosenpass_rekey_subcommand(sub_args: &[String]) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut server_id: Option<u64> = None;
        let mut interface = "wg0".to_string();
        let mut peer_pubkey: Option<String> = None;
        let mut psk_out: Option<PathBuf> = None;
        let mut expected_xwing_pk: Option<String> = env::var("ELEKTRINED_ROSENPASS_EXPECTED_XWING_PK")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut attestation_pubkey: Option<String> = env::var("ELEKTRINED_ROSENPASS_ATTESTATION_PUBKEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut server_wg_pubkey: Option<String> = env::var("ELEKTRINED_ROSENPASS_SERVER_WG_PUBKEY")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let mut once = false;

        let mut i = 0;
        while i < sub_args.len() {
            match sub_args[i].as_str() {
                "-h" | "--help" | "help" => {
                    cfg.action = CliAction::PrintHelp;
                    return Ok(cfg);
                }
                "--once" => {
                    once = true;
                }
                "--server-id" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--server-id requires a server ID")?;
                    server_id = Some(
                        val.trim()
                            .parse::<u64>()
                            .map_err(|e| format!("Invalid --server-id: {e}"))?,
                    );
                }
                "--interface" | "-i" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--interface requires an interface name")?;
                    interface = val.trim().to_string();
                }
                "--peer-pubkey" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--peer-pubkey requires a WireGuard pubkey")?;
                    peer_pubkey = Some(val.trim().to_string());
                }
                "--psk-out" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--psk-out requires a file path")?;
                    psk_out = Some(PathBuf::from(val));
                }
                "--expected-xwing-pk" => {
                    i += 1;
                    let val = sub_args
                        .get(i)
                        .ok_or("--expected-xwing-pk requires a base64 public key or SHA-256 hex digest")?;
                    expected_xwing_pk = Some(val.trim().to_string()).filter(|s| !s.is_empty());
                }
                "--attestation-pubkey" => {
                    i += 1;
                    let val = sub_args
                        .get(i)
                        .ok_or("--attestation-pubkey requires a base64 Ed25519 public key")?;
                    attestation_pubkey = Some(val.trim().to_string()).filter(|s| !s.is_empty());
                }
                "--server-wg-pubkey" => {
                    i += 1;
                    let val = sub_args
                        .get(i)
                        .ok_or("--server-wg-pubkey requires a base64 WireGuard public key")?;
                    server_wg_pubkey = Some(val.trim().to_string()).filter(|s| !s.is_empty());
                }
                "--server" | "--server-url" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--server-url requires a URL")?;
                    cfg.server_url = val.trim().to_string();
                }
                "--tor" => {
                    cfg.tor_enabled = true;
                    cfg.tor_explicit = true;
                }
                other => {
                    if let Some((flag, val)) = other.split_once('=') {
                        match flag {
                            "--server-id" => {
                                server_id = Some(
                                    val.trim()
                                        .parse::<u64>()
                                        .map_err(|e| format!("Invalid --server-id: {e}"))?,
                                );
                            }
                            "--interface" => interface = val.trim().to_string(),
                            "--peer-pubkey" => peer_pubkey = Some(val.trim().to_string()),
                            "--psk-out" => psk_out = Some(PathBuf::from(val)),
                            "--expected-xwing-pk" => {
                                expected_xwing_pk =
                                    Some(val.trim().to_string()).filter(|s| !s.is_empty());
                            }
                            "--attestation-pubkey" => {
                                attestation_pubkey =
                                    Some(val.trim().to_string()).filter(|s| !s.is_empty());
                            }
                            "--server-wg-pubkey" => {
                                server_wg_pubkey =
                                    Some(val.trim().to_string()).filter(|s| !s.is_empty());
                            }
                            "--server" | "--server-url" => cfg.server_url = val.trim().to_string(),
                            _ => return Err(format!("Unknown rosenpass-rekey argument: {other}")),
                        }
                    } else {
                        return Err(format!("Unknown rosenpass-rekey argument: {other}"));
                    }
                }
            }
            i += 1;
        }
        let server_id = server_id
            .filter(|&id| id > 0)
            .ok_or("rosenpass-rekey requires --server-id <id>")?;
        if interface.is_empty()
            || interface.starts_with('-')
            || interface.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(format!("Invalid --interface name: '{interface}'"));
        }
        crate::client::validate_server_url(&cfg.server_url, cfg.tor_enabled)?;
        cfg.action = CliAction::RosenpassRekey {
            server_id,
            interface,
            peer_pubkey,
            psk_out,
            expected_xwing_pk,
            attestation_pubkey,
            server_wg_pubkey,
            once,
        };
        Ok(cfg)
    }

    fn parse_verify_release_subcommand(sub_args: &[String]) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut sums: Option<PathBuf> = None;
        let mut sig: Option<PathBuf> = None;
        let mut file: Option<PathBuf> = None;
        let mut pubkey: Option<String> = None;
        let mut pq_sig: Option<PathBuf> = None;
        let mut pq_pubkey: Option<String> = None;
        let mut allow_classical_only = false;

        let mut i = 0;
        while i < sub_args.len() {
            match sub_args[i].as_str() {
                "-h" | "--help" => {
                    cfg.action = CliAction::PrintHelp;
                    return Ok(cfg);
                }
                "--allow-classical-only" => {
                    allow_classical_only = true;
                }
                "--sums" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--sums requires a path")?;
                    sums = Some(PathBuf::from(val));
                }
                "--sig" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--sig requires a path")?;
                    sig = Some(PathBuf::from(val));
                }
                "--file" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--file requires a path")?;
                    file = Some(PathBuf::from(val));
                }
                "--pubkey" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--pubkey requires a value")?;
                    pubkey = Some(val.trim().to_string());
                }
                "--pq-sig" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--pq-sig requires a path")?;
                    pq_sig = Some(PathBuf::from(val));
                }
                "--pq-pubkey" => {
                    i += 1;
                    let val = sub_args.get(i).ok_or("--pq-pubkey requires a value")?;
                    pq_pubkey = Some(val.trim().to_string());
                }
                other => {
                    if let Some((flag, val)) = other.split_once('=') {
                        match flag {
                            "--sums" => sums = Some(PathBuf::from(val)),
                            "--sig" => sig = Some(PathBuf::from(val)),
                            "--file" => file = Some(PathBuf::from(val)),
                            "--pubkey" => pubkey = Some(val.trim().to_string()),
                            "--pq-sig" => pq_sig = Some(PathBuf::from(val)),
                            "--pq-pubkey" => pq_pubkey = Some(val.trim().to_string()),
                            _ => {
                                return Err(format!("Unknown verify-release argument: {other}"));
                            }
                        }
                    } else {
                        return Err(format!("Unknown verify-release argument: {other}"));
                    }
                }
            }
            i += 1;
        }

        let sums_path = sums.ok_or_else(|| {
            "verify-release requires --sums <SHA256SUMS> and --sig <SHA256SUMS.sig>".to_string()
        })?;
        let sig_path = sig.ok_or_else(|| {
            "verify-release requires --sums <SHA256SUMS> and --sig <SHA256SUMS.sig>".to_string()
        })?;

        cfg.action = CliAction::VerifyRelease {
            sums: sums_path,
            sig: sig_path,
            file,
            pubkey,
            pq_sig,
            pq_pubkey,
            allow_classical_only,
        };
        Ok(cfg)
    }

    pub fn help_text() -> &'static str {
        concat!(
            "elektrined ",
            env!("CARGO_PKG_VERSION"),
            " - Local IMAP, SMTP, CalDAV, CardDAV, and WebDAV daemon\n\n",
            "USAGE:\n",
            "  elektrined [OPTIONS]\n",
            "  elektrined service <install|uninstall|status> [--server-url <URL>]\n",
            "  elektrined status\n",
            "  elektrined bridge-password\n",
            "  elektrined mount-drive\n",
            "  elektrined unmount-drive\n",
            "  elektrined verify [--server-url <URL>] [--tor] [--json]\n",
            "  elektrined verify-release --sums <SHA256SUMS> --sig <SHA256SUMS.sig> [--pq-sig <SHA256SUMS.mldsa65.sig>] [--file <artifact>] [--pubkey <base64_ed25519_pub>] [--pq-pubkey <base64_mldsa65_pub>]\n",
            "  elektrined rosenpass-rekey --server-id <ID> [--interface <IFACE>] [--expected-xwing-pk <PK_OR_SHA256>] [--attestation-pubkey <ED25519_B64>] [--server-wg-pubkey <WG_B64>] [--once]\n\n",
            "OPTIONS:\n",
            "  --server-url <URL>          Remote Elektrine server URL (default: https://elektrine.com)\n",
            "  --ui-port <PORT>            Loopback Web UI port (default: 8080, auto-falls back if busy)\n",
            "  --imap-port <PORT>          Loopback IMAP4rev1 port (default: 1143)\n",
            "  --smtp-port <PORT>          Loopback SMTP submission port (default: 1025)\n",
            "  --webdav-port <PORT>        Loopback CalDAV/CardDAV/WebDAV port (default: 8081)\n",
            "  --tor                       Route outbound server traffic through Tor SOCKS5\n",
            "  --tor-proxy <HOST:PORT>     Tor SOCKS5 proxy address (default: 127.0.0.1:9050)\n",
            "  --no-tor                    Connect directly over HTTPS instead of Tor SOCKS5 (default)\n",
            "  --no-open                   Do not automatically open the Web UI in a browser\n",
            "  --no-update-check           Disable automatic background update checks\n",
            "  --kt-public-key <B64>       Pinned Ed25519 Key Transparency log public key\n",
            "  --kt-witness <NAME|PUBKEY>  Trusted Key Transparency witness (repeatable)\n",
            "  --kt-witness-quorum <N>     Minimum verified KT witness cosignatures required\n",
            "  --sync-interval <SECS>      Background sync interval in seconds (default: 30)\n",
            "  -h, --help                  Print help\n",
            "  -V, --version               Print version\n"
        )
    }
}

pub fn url_uses_privacy_host(raw_url: &str) -> bool {
    reqwest::Url::parse(raw_url.trim())
        .ok()
        .and_then(|u| {
            u.host_str().map(|h| {
                let lower = h.to_ascii_lowercase();
                lower.ends_with(".onion") || lower.ends_with(".i2p")
            })
        })
        .unwrap_or(false)
}

pub fn url_uses_official_elektrine_host(raw_url: &str) -> bool {
    reqwest::Url::parse(raw_url.trim())
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(crate::crypto::continuity::is_official_elektrine_host)
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_enables_kt_and_witnesses_for_official_elektrine_domains() {
        let cfg = Config::default();
        assert_eq!(
            cfg.trusted_kt_pubkey_b64.as_deref(),
            Some(crate::crypto::continuity::DEFAULT_KT_LOG_PUBKEY_B64)
        );
        assert_eq!(cfg.kt_witness_quorum, 1);
        assert_eq!(cfg.trusted_kt_witnesses.len(), 2);
        assert_eq!(cfg.trusted_kt_witnesses[0].name, "witness-bg.elektrine.com");
        assert_eq!(
            cfg.trusted_kt_witnesses[1].name,
            "witness-ns2.elektrine.com"
        );
        assert!(TrustedWitnessConfig::resolve_all(&cfg.trusted_kt_witnesses).is_ok());

        let local = Config::from_env_and_args(&["--server-url=http://127.0.0.1:4000".to_string()])
            .expect("local server config");
        assert_eq!(local.trusted_kt_pubkey_b64, None);
        assert!(local.trusted_kt_witnesses.is_empty());
        assert_eq!(local.kt_witness_quorum, 0);

        let official_backup =
            Config::from_env_and_args(&["--server-url=https://elektrine.org".to_string()])
                .expect("official backup config");
        assert_eq!(
            official_backup.trusted_kt_pubkey_b64.as_deref(),
            Some(crate::crypto::continuity::DEFAULT_KT_LOG_PUBKEY_B64)
        );
        assert_eq!(official_backup.kt_witness_quorum, 1);
        assert_eq!(official_backup.trusted_kt_witnesses.len(), 2);
    }

    #[test]
    fn r3_w3_08_config_zeroizes_bridge_password_on_drop() {
        assert!(std::mem::needs_drop::<Config>());
        let secret = "super_secret_bridge_pw_r3w308";
        let mut cfg = Config {
            bridge_password: Zeroizing::new(secret.to_string()),
            ..Config::default()
        };
        let cap = cfg.bridge_password.capacity();
        let len = cfg.bridge_password.len();
        let ptr = cfg.bridge_password.as_ptr();
        assert!(cap >= len && len == secret.len());

        cfg.zeroize_secrets();
        assert!(cfg.bridge_password.is_empty());

        // SAFETY: `ptr` comes from `self.bridge_password.as_ptr()` and `len <= cap`,
        // while `cfg` owns the backing allocation across the read.
        let cleared = unsafe { std::slice::from_raw_parts(ptr, len) };
        assert!(
            cleared.iter().all(|&b| b == 0),
            "expected bridge_password bytes to be zeroized, found: {cleared:?}"
        );
    }

    #[test]
    fn m8_wireguard_bind_mode_requires_headless_and_valid_subnet() {
        let mut non_headless = Config {
            headless: false,
            wireguard_bind_only: true,
            imap_bind: "10.66.0.1:1143".parse().unwrap(),
            ..Config::default()
        };
        let err = non_headless.validate_bridge_bind_policy().unwrap_err();
        assert!(err.contains("--headless"), "got: {err}");

        non_headless.headless = true;
        assert!(non_headless.validate_bridge_bind_policy().is_ok());

        non_headless.imap_bind = "192.168.1.5:1143".parse().unwrap();
        assert!(non_headless.validate_bridge_bind_policy().is_err());

        non_headless.imap_bind = "10.66.0.1:1143".parse().unwrap();
        non_headless.wireguard_bind_iface = "-bad".to_string();
        assert!(non_headless.validate_bridge_bind_policy().is_err());
    }

    #[test]
    fn med10_rosenpass_rekey_parses_pinning_cli_flags_and_rejects_bad_interface() {
        let args = vec![
            "rosenpass-rekey".to_string(),
            "--server-id".to_string(),
            "42".to_string(),
            "--interface".to_string(),
            "wg-maid".to_string(),
            "--expected-xwing-pk".to_string(),
            "aa".repeat(32),
            "--attestation-pubkey".to_string(),
            "att-pk-b64".to_string(),
            "--server-wg-pubkey=wg-srv-pk-b64".to_string(),
            "--once".to_string(),
        ];
        let cfg = Config::from_env_and_args(&args).expect("parse rosenpass-rekey flags");
        assert_eq!(
            cfg.action,
            CliAction::RosenpassRekey {
                server_id: 42,
                interface: "wg-maid".to_string(),
                peer_pubkey: None,
                psk_out: None,
                expected_xwing_pk: Some("aa".repeat(32)),
                attestation_pubkey: Some("att-pk-b64".to_string()),
                server_wg_pubkey: Some("wg-srv-pk-b64".to_string()),
                once: true,
            }
        );

        let eq_args = vec![
            "rosenpass-rekey".to_string(),
            "--server-id=9".to_string(),
            "--expected-xwing-pk=pk-b64".to_string(),
            "--attestation-pubkey=ed-b64".to_string(),
            "--server-wg-pubkey=wg-b64".to_string(),
        ];
        let eq_cfg = Config::from_env_and_args(&eq_args).expect("parse = flags");
        assert_eq!(
            eq_cfg.action,
            CliAction::RosenpassRekey {
                server_id: 9,
                interface: "wg0".to_string(),
                peer_pubkey: None,
                psk_out: None,
                expected_xwing_pk: Some("pk-b64".to_string()),
                attestation_pubkey: Some("ed-b64".to_string()),
                server_wg_pubkey: Some("wg-b64".to_string()),
                once: false,
            }
        );

        let bad_iface = vec![
            "rosenpass-rekey".to_string(),
            "--server-id".to_string(),
            "42".to_string(),
            "--interface".to_string(),
            "-evil".to_string(),
        ];
        assert!(Config::from_env_and_args(&bad_iface).is_err());
    }
}
