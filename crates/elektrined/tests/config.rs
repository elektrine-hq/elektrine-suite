use elektrined::config::Config;
use elektrined::service::{render_launchd_plist, render_systemd_unit, render_xdg_autostart};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

#[test]
fn defaults() {
    let cfg = Config::default();
    assert_eq!(cfg.ui_bind, "127.0.0.1:8080".parse::<SocketAddr>().unwrap());
    assert_eq!(
        cfg.imap_bind,
        "127.0.0.1:1143".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        cfg.smtp_bind,
        "127.0.0.1:1025".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        cfg.webdav_bind,
        "127.0.0.1:8081".parse::<SocketAddr>().unwrap()
    );
    assert_eq!(
        cfg.tor_proxy,
        "127.0.0.1:9050".parse::<SocketAddr>().unwrap()
    );
    assert!(!cfg.tor_enabled);
    assert_eq!(cfg.server_url, "https://elektrine.com");
}

#[test]
fn tor_opt_in_and_onion_auto_enable() {
    let explicit_tor = Config::from_env_and_args(&["--tor".to_string()]).unwrap();
    assert!(explicit_tor.tor_enabled);

    let proxy_implies_tor =
        Config::from_env_and_args(&["--tor-proxy".to_string(), "127.0.0.1:9150".to_string()])
            .unwrap();
    assert!(proxy_implies_tor.tor_enabled);

    let onion_auto = Config::from_env_and_args(&[
        "--server-url".to_string(),
        "http://elektrinetest7x.onion".to_string(),
    ])
    .unwrap();
    assert!(onion_auto.tor_enabled);

    let onion_explicit_off = Config::from_env_and_args(&[
        "--server-url".to_string(),
        "http://elektrinetest7x.onion".to_string(),
        "--no-tor".to_string(),
    ])
    .unwrap();
    assert!(!onion_explicit_off.tor_enabled);
}

#[test]
fn cli_flag_parsing() {
    let args = vec![
        "--ui-port".to_string(),
        "9090".to_string(),
        "--imap-port".to_string(),
        "2143".to_string(),
        "--smtp-port".to_string(),
        "2025".to_string(),
        "--webdav-port".to_string(),
        "9091".to_string(),
        "--tor-proxy".to_string(),
        "127.0.0.1:9150".to_string(),
        "--no-tor".to_string(),
        "--vault-path".to_string(),
        "/tmp/custom-vault".to_string(),
        "--server-url".to_string(),
        "https://staging.elektrine.com".to_string(),
    ];

    let cfg = Config::from_env_and_args(&args).unwrap();
    assert_eq!(cfg.ui_bind.port(), 9090);
    assert!(cfg.ui_bind_explicit);
    assert_eq!(cfg.imap_bind.port(), 2143);
    assert_eq!(cfg.smtp_bind.port(), 2025);
    assert_eq!(cfg.webdav_bind.port(), 9091);
    assert_eq!(
        cfg.tor_proxy,
        "127.0.0.1:9150".parse::<SocketAddr>().unwrap()
    );
    assert!(!cfg.tor_enabled);
    assert_eq!(cfg.vault_path, PathBuf::from("/tmp/custom-vault"));
    assert_eq!(cfg.server_url, "https://staging.elektrine.com");
}

#[test]
fn equals_syntax_and_invalid_port() {
    let cfg =
        Config::from_env_and_args(&["--server-url=http://127.0.0.1:4000".to_string()]).unwrap();
    assert_eq!(cfg.server_url, "http://127.0.0.1:4000");

    assert!(Config::from_env_and_args(&["--ui-port".to_string(), "invalid".to_string()]).is_err());
}

#[test]
fn service_unit_rendering_and_no_open_flag() {
    let cfg = Config::from_env_and_args(&["--no-open".to_string()]).unwrap();
    assert!(!cfg.open_browser);
    assert!(!cfg.ui_bind_explicit);

    let plist = render_launchd_plist(
        Path::new("/Users/alice/.local/bin/elektrined"),
        Path::new("/Users/alice/.elektrine/elektrined.log"),
        Some("https://elektrine.com"),
        false,
        None,
    );
    assert!(plist.contains("<string>com.elektrine.elektrined</string>"));
    assert!(plist.contains("<string>--no-open</string>"));

    let unit = render_systemd_unit(
        Path::new("/home/alice/.local/bin/elektrined"),
        None,
        false,
        None,
    )
    .unwrap();
    assert!(unit.contains("ExecStart=\"/home/alice/.local/bin/elektrined\" --no-open"));

    let desktop = render_xdg_autostart(
        Path::new("/home/alice/.local/bin/elektrined"),
        None,
        false,
        None,
    );
    assert!(desktop.contains("Exec=/home/alice/.local/bin/elektrined --no-open"));
}

#[test]
fn kt_witness_flags_and_verify_release_subcommand_parsing() {
    use elektrined::config::{CliAction, DaemonConfig};
    use elektrined::crypto::b64::*;

    let w1_b64 = BASE64_STANDARD.encode([0x11u8; 32]);
    let w2_b64 = BASE64_STANDARD.encode([0x22u8; 32]);

    let cfg = DaemonConfig::from_env_and_args(&[
        "--kt-witness".to_string(),
        format!("witness.one|{w1_b64}"),
        format!("--kt-witness=witness.two|{w2_b64}"),
        "--kt-witness-quorum".to_string(),
        "2".to_string(),
    ])
    .unwrap();
    assert_eq!(cfg.trusted_kt_witnesses.len(), 2);
    assert_eq!(cfg.trusted_kt_witnesses[0].name, "witness.one");
    assert_eq!(cfg.trusted_kt_witnesses[1].name, "witness.two");
    assert_eq!(cfg.kt_witness_quorum, 2);

    let bad_delim = DaemonConfig::from_env_and_args(&[
        "--kt-witness".to_string(),
        format!("witness.one={w1_b64}"),
    ]);
    assert!(
        bad_delim.is_err(),
        "expected name=pk_b64 --kt-witness spec to be rejected"
    );

    let vr_cfg = DaemonConfig::from_env_and_args(&[
        "verify-release".to_string(),
        "--sums".to_string(),
        "/tmp/SHA256SUMS".to_string(),
        "--sig=/tmp/SHA256SUMS.sig".to_string(),
        "--pq-sig=/tmp/SHA256SUMS.mldsa65.sig".to_string(),
        "--file".to_string(),
        "/tmp/elektrined-macos-arm64".to_string(),
        format!("--pubkey={w1_b64}"),
        "--pq-pubkey=/tmp/release-key.mldsa65.pub".to_string(),
    ])
    .unwrap();
    assert_eq!(
        vr_cfg.action,
        CliAction::VerifyRelease {
            sums: PathBuf::from("/tmp/SHA256SUMS"),
            sig: PathBuf::from("/tmp/SHA256SUMS.sig"),
            file: Some(PathBuf::from("/tmp/elektrined-macos-arm64")),
            pubkey: Some(w1_b64),
            pq_sig: Some(PathBuf::from("/tmp/SHA256SUMS.mldsa65.sig")),
            pq_pubkey: Some("/tmp/release-key.mldsa65.pub".to_string()),
            allow_classical_only: false,
        }
    );

    assert!(DaemonConfig::from_env_and_args(&["verify-release".to_string()]).is_err());

    let bp_cfg = DaemonConfig::from_env_and_args(&[
        "bridge-password".to_string(),
        "--vault-path".to_string(),
        "/tmp/bp-vault".to_string(),
    ])
    .unwrap();
    assert_eq!(bp_cfg.action, CliAction::BridgePassword);
    assert_eq!(bp_cfg.vault_path, PathBuf::from("/tmp/bp-vault"));
    assert!(DaemonConfig::help_text().contains("elektrined bridge-password"));
}

#[test]
fn browser_url_scheme_validation() {
    use elektrined::service::is_safe_browser_url;

    assert!(is_safe_browser_url(
        "https://elektrine.com/account/elektrined/connect?id=abc&pk=xyz_123"
    ));
    assert!(is_safe_browser_url("http://127.0.0.1:8080"));
    assert!(!is_safe_browser_url("file:///C:/Windows/System32/calc.exe"));
    assert!(!is_safe_browser_url("javascript:alert(1)"));
    assert!(!is_safe_browser_url("https://elektrine.com/\r\nevil"));
    assert!(!is_safe_browser_url(""));
}

#[test]
fn eld04_persisted_network_settings_and_tor_service_flags() {
    use elektrined::config::DaemonConfig;
    use elektrined::keychain::{
        DaemonNetworkSettings, load_daemon_network_settings, save_daemon_network_settings,
    };

    let tmp_vault =
        std::env::temp_dir().join(format!("elektrined-cfg-net-{}", uuid::Uuid::new_v4()));
    let custom_proxy: SocketAddr = "127.0.0.1:9150".parse().unwrap();
    save_daemon_network_settings(
        &tmp_vault,
        &DaemonNetworkSettings {
            tor_enabled: true,
            tor_proxy: custom_proxy,
        },
    )
    .unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(tmp_vault.join("network.json")).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    let loaded = load_daemon_network_settings(&tmp_vault).unwrap();
    assert!(loaded.tor_enabled);
    assert_eq!(loaded.tor_proxy, custom_proxy);

    let mut cfg = DaemonConfig::from_env_and_args(&[
        "--vault-path".to_string(),
        tmp_vault.display().to_string(),
    ])
    .unwrap();
    cfg.apply_persisted_network_settings();
    assert!(cfg.tor_enabled);
    assert_eq!(cfg.tor_proxy, custom_proxy);

    let mut cfg_no_tor = DaemonConfig::from_env_and_args(&[
        "--vault-path".to_string(),
        tmp_vault.display().to_string(),
        "--no-tor".to_string(),
    ])
    .unwrap();
    cfg_no_tor.apply_persisted_network_settings();
    assert!(!cfg_no_tor.tor_enabled);

    let _ = std::fs::remove_dir_all(&tmp_vault);

    let plist = render_launchd_plist(
        Path::new("/Users/alice/.local/bin/elektrined"),
        Path::new("/Users/alice/.elektrine/elektrined.log"),
        Some("https://elektrine.com"),
        true,
        Some(custom_proxy),
    );
    assert!(plist.contains("<string>--tor</string>"));
    assert!(plist.contains("<string>--tor-proxy</string>"));
    assert!(plist.contains("<string>127.0.0.1:9150</string>"));

    let unit = render_systemd_unit(
        Path::new("/home/alice/.local/bin/elektrined"),
        Some("https://elektrine.com"),
        true,
        Some(custom_proxy),
    )
    .unwrap();
    assert!(unit.contains("--tor --tor-proxy \"127.0.0.1:9150\""));

    let desktop = render_xdg_autostart(
        Path::new("/home/alice/.local/bin/elektrined"),
        Some("https://elektrine.com"),
        true,
        Some(custom_proxy),
    );
    assert!(desktop.contains("--tor --tor-proxy 127.0.0.1:9150"));
}

#[test]
fn eld10_and_eld12_secure_log_permissions_and_service_url_injection_guard() {
    use elektrined::service::{ensure_secure_log_file, validate_service_server_url};

    let tmp_dir = std::env::temp_dir().join(format!("elektrined-sec-log-{}", uuid::Uuid::new_v4()));
    let log_file = ensure_secure_log_file(&tmp_dir).unwrap();
    assert!(log_file.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
        let log_mode = std::fs::metadata(&log_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(log_mode, 0o600);
    }
    let _ = std::fs::remove_dir_all(&tmp_dir);

    assert!(validate_service_server_url("https://elektrine.com", false).is_ok());
    assert!(validate_service_server_url("http://elektrinetest7x.onion", true).is_ok());
    assert!(validate_service_server_url("http://elektrine.com", false).is_err());
    for bad in [
        "https://elektrine.com --evil",
        "https://elektrine.com\" --evil",
        "https://elektrine.com' --evil",
        "https://elektrine.com\\evil",
        "https://elektrine.com/$HOME",
        "https://elektrine.com/%20",
        "https://elektrine.com\nExecStart=/bin/sh",
        "https://elektrine.com\r\n",
    ] {
        assert!(
            validate_service_server_url(bad, false).is_err(),
            "expected service URL injection guard to reject: {bad:?}"
        );
    }

    let pct_unit = render_systemd_unit(
        Path::new("/home/alice/100%safe/elektrined"),
        Some("https://elektrine.com/path%20ok"),
        false,
        None,
    )
    .unwrap();
    assert!(pct_unit.contains("\"/home/alice/100%%safe/elektrined\""));
    assert!(pct_unit.contains("--server-url \"https://elektrine.com/path%%20ok\""));

    for bad_exe in [
        "/home/alice/bad\"quote/elektrined",
        "/home/alice/bad'quote/elektrined",
        "/home/alice/bad\nExecStart=/bin/sh",
        "/home/alice/bad\r/elektrined",
        "/home/alice/$HOME/elektrined",
        "/home/alice/back\\slash/elektrined",
    ] {
        assert!(
            render_systemd_unit(Path::new(bad_exe), None, false, None).is_err(),
            "unsafe systemd exe must be rejected: {bad_exe:?}"
        );
    }
    assert!(
        render_systemd_unit(
            Path::new("/home/alice/elektrined"),
            Some("https://elektrine.com\"\nExecStart=/bin/sh"),
            false,
            None,
        )
        .is_err()
    );
}

#[test]
fn l12_non_loopback_ui_bind_requires_explicit_allow_remote_ui() {
    let rejected =
        Config::from_env_and_args(&["--ui-bind".to_string(), "0.0.0.0:8080".to_string()]);
    assert!(
        rejected.is_err(),
        "non-loopback --ui-bind without --allow-remote-ui must be rejected"
    );

    let allowed = Config::from_env_and_args(&[
        "--ui-bind".to_string(),
        "0.0.0.0:8080".to_string(),
        "--allow-remote-ui".to_string(),
    ])
    .expect("non-loopback --ui-bind with --allow-remote-ui must succeed");
    assert_eq!(
        allowed.ui_bind,
        "0.0.0.0:8080".parse::<SocketAddr>().unwrap()
    );
    assert!(allowed.allow_non_loopback_ui);
}
