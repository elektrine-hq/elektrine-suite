use elektrined::bridge_lease::{
    BridgeLeaseStatus, LeaseMonitorState, LeasePollAction, MAX_LEASE_POLL_GRACE_ERRORS,
    bind_listener_to_wireguard_iface, derive_lease_bound_bridge_password,
    derive_wireguard_ui_setup_token, fetch_bridge_lease_for_node,
};
use elektrined::config::{CliAction, Config};
use elektrined::crypto::release_verify::verify_release_files_with_policy;
use elektrined::http::derive_webdav_capability_token;
use elektrined::imap::{run_imap_server, run_imap_server_with_policy};
use elektrined::keychain::{
    DaemonRuntimeBinds, clear_daemon_runtime_binds, load_daemon_runtime_binds,
    load_or_create_bridge_password, save_daemon_runtime_binds,
};
use elektrined::service::{
    install_and_start_service_with_tor, mount_windows_webdav_drive, open_browser_url,
    service_status, uninstall_service, unmount_windows_webdav_drive, wake_windows_webclient,
};
use elektrined::smtp::{run_smtp_server, run_smtp_server_with_policy};
use elektrined::sync::{
    DaemonSyncState, SrpLoginRequest, authenticate_remote_srp_bundle, run_autosync_loop,
    sync_daemon_once, try_restore_saved_session_with_opts,
};
use elektrined::ui::{
    discover_running_webdav_port, ensure_ui_auth_token_file, load_existing_ui_auth_token,
    request_mutual_ui_challenge_proof, request_ui_bootstrap_nonce, run_ui_server_with_state,
};
use elektrined::vault::VaultStore;
use elektrined::webdav::{run_webdav_server, run_webdav_server_with_policy};
use std::env;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Notify, RwLock};

#[cfg(unix)]
fn disable_core_dumps() {
    #[repr(C)]
    struct Rlimit {
        rlim_cur: u64,
        rlim_max: u64,
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    const RLIMIT_CORE: i32 = 4;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    const RLIMIT_CORE: i32 = 4;

    // SAFETY: Standard POSIX/Linux FFI declarations for `setrlimit` and `prctl`.
    unsafe extern "C" {
        fn setrlimit(resource: i32, rlim: *const Rlimit) -> i32;
        #[cfg(target_os = "linux")]
        fn prctl(
            option: core::ffi::c_int,
            arg2: core::ffi::c_ulong,
            arg3: core::ffi::c_ulong,
            arg4: core::ffi::c_ulong,
            arg5: core::ffi::c_ulong,
        ) -> core::ffi::c_int;
    }
    let lim = Rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is an initialized `Rlimit` struct and `RLIMIT_CORE`/`PR_SET_DUMPABLE` take integer/value arguments.
    unsafe {
        let _ = setrlimit(RLIMIT_CORE, &lim);
        #[cfg(target_os = "linux")]
        {
            const PR_SET_DUMPABLE: i32 = 4;
            let _ = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
        }
    }
}

#[tokio::main]
async fn main() {
    #[cfg(unix)]
    disable_core_dumps();
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = match Config::from_env_and_args(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("error: {err}\n\n{}", Config::help_text());
            std::process::exit(1);
        }
    };
    cfg.apply_persisted_network_settings();
    if let Err(err) = elektrined::client::init_pq_opaque_pins_from_dir(&cfg.vault_path) {
        eprintln!("elektrined warning: failed to load persisted PQ-OPAQUE pins: {err}");
    }
    if let Err(err) = elektrined::client::init_dpop_key_from_dir(&cfg.vault_path) {
        eprintln!("elektrined warning: failed to load persisted DPoP key: {err}");
    }

    match cfg.action {
        CliAction::PrintHelp => {
            print!("{}", Config::help_text());
            return;
        }
        CliAction::PrintVersion => {
            println!(
                "elektrined {}",
                elektrined::update::formatted_current_version()
            );
            return;
        }
        CliAction::ServiceInstall => {
            let server_arg = Some(cfg.server_url.clone());
            match install_and_start_service_with_tor(
                server_arg.as_deref(),
                cfg.tor_enabled,
                Some(cfg.tor_proxy),
            ) {
                Ok(msg) => println!("{msg}"),
                Err(err) => {
                    eprintln!("error: {err}");
                    std::process::exit(1);
                }
            }
            return;
        }
        CliAction::ServiceUninstall => {
            match uninstall_service() {
                Ok(msg) => println!("{msg}"),
                Err(err) => {
                    eprintln!("error: {err}");
                    std::process::exit(1);
                }
            }
            return;
        }
        CliAction::ServiceStatus => {
            println!("Service: {}", service_status());
            return;
        }
        CliAction::DaemonStatus => {
            run_status_probe(&cfg).await;
            return;
        }
        CliAction::BridgePassword => {
            let pw = if env::var("ELEKTRINE_BRIDGE_PASSWORD")
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                zeroize::Zeroizing::new(load_or_create_bridge_password(
                    &cfg.vault_path,
                    &cfg.bridge_password,
                ))
            } else {
                cfg.bridge_password.clone()
            };
            println!("{}", *pw);
            return;
        }
        CliAction::MountDrive | CliAction::UnmountDrive => {
            let pw = if env::var("ELEKTRINE_BRIDGE_PASSWORD")
                .map(|s| s.trim().is_empty())
                .unwrap_or(true)
            {
                zeroize::Zeroizing::new(load_or_create_bridge_password(
                    &cfg.vault_path,
                    &cfg.bridge_password,
                ))
            } else {
                cfg.bridge_password.clone()
            };
            let cap_token = derive_webdav_capability_token(&pw);
            let port = detect_running_webdav_port(&cfg)
                .await
                .unwrap_or_else(|| cfg.webdav_bind.port());
            let res = if cfg.action == CliAction::MountDrive {
                mount_windows_webdav_drive(port, &cap_token)
            } else {
                unmount_windows_webdav_drive(port, &cap_token)
            };
            match res {
                Ok(msg) => println!("{msg}"),
                Err(err) => {
                    eprintln!("error: {err}");
                    std::process::exit(1);
                }
            }
            return;
        }
        CliAction::VerifyRelease {
            ref sums,
            ref sig,
            ref file,
            ref pubkey,
            ref pq_sig,
            ref pq_pubkey,
            allow_classical_only,
        } => match verify_release_files_with_policy(
            sums,
            sig,
            file.as_deref(),
            pubkey.as_deref(),
            pq_sig.as_deref(),
            pq_pubkey.as_deref(),
            allow_classical_only,
        ) {
            Ok(verified) => {
                let sig_kind = if verified.pq_verified {
                    "Ed25519 + ML-DSA-65 signatures"
                } else {
                    "signature"
                };
                if let (Some(artifact), Some(sha256)) =
                    (file.as_ref(), verified.verified_artifact_sha256.as_ref())
                {
                    println!(
                        "OK: verified SHA256SUMS {sig_kind} ({} entries) and {} ({sha256})",
                        verified.entries.len(),
                        artifact.display()
                    );
                } else {
                    println!(
                        "OK: verified SHA256SUMS {sig_kind} ({} entries)",
                        verified.entries.len()
                    );
                }
                return;
            }
            Err(err) => {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
        },
        CliAction::VerifyTransparency { json } => {
            match elektrined::verify::run_transparency_audit(&cfg).await {
                Ok(report) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&report)
                                .unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        report.print_human();
                    }
                    if report.summary.fail > 0 {
                        std::process::exit(1);
                    }
                    return;
                }
                Err(err) => {
                    eprintln!("error: {err}");
                    std::process::exit(1);
                }
            }
        }
        CliAction::RosenpassRekey {
            server_id,
            ref interface,
            ref peer_pubkey,
            ref psk_out,
            ref expected_xwing_pk,
            ref attestation_pubkey,
            ref server_wg_pubkey,
            once,
        } => {
            let opts = elektrined::rosenpass::RosenpassRekeyOptions {
                server_id,
                interface: interface.clone(),
                peer_pubkey: peer_pubkey.clone(),
                psk_out: psk_out.clone(),
                expected_xwing_pk: expected_xwing_pk.clone(),
                attestation_pubkey: attestation_pubkey.clone(),
                server_wg_pubkey: server_wg_pubkey.clone(),
                pin_store_dir: Some(cfg.vault_path.clone()),
                once,
            };
            if let Err(err) = elektrined::rosenpass::run_rosenpass_rekey_loop(&cfg, &opts).await {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
            return;
        }
        CliAction::RunDaemon => {}
    }

    let lease_shutdown = Arc::new(Notify::new());
    let mut active_bridge_lease_secret = None;
    let mut lease_handle = None;
    if cfg.headless
        && let Err(err) = install_sev_snp_runtime_hardening()
    {
        eprintln!("elektrined: fatal SEV-SNP hardening error: {err}");
        cfg.zeroize_secrets();
        std::process::exit(1);
    }
    if cfg.headless
        && let (Some(lease_url), Some(api_key)) = (
            cfg.bridge_lease_url.clone(),
            cfg.bridge_node_api_key.clone(),
        )
    {
        let node_public_id = cfg.bridge_node_public_id.clone();
        match fetch_bridge_lease_for_node(&lease_url, &api_key, node_public_id.as_deref()).await {
            BridgeLeaseStatus::Unlocked {
                lease_secret_b64, ..
            } => {
                active_bridge_lease_secret = Some(lease_secret_b64.clone());
                let shutdown_notify = Arc::clone(&lease_shutdown);
                lease_handle = Some(tokio::spawn(async move {
                    let mut monitor =
                        LeaseMonitorState::new(lease_secret_b64, MAX_LEASE_POLL_GRACE_ERRORS);
                    let mut interval = tokio::time::interval(Duration::from_secs(60));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let status = fetch_bridge_lease_for_node(
                            &lease_url,
                            &api_key,
                            node_public_id.as_deref(),
                        )
                        .await;
                        match monitor.evaluate_poll(status) {
                            LeasePollAction::Continue => {}
                            LeasePollAction::ShutdownRevoked => {
                                eprintln!(
                                    "elektrined: bridge lease revoked by owner kill-switch; triggering graceful shutdown"
                                );
                                shutdown_notify.notify_one();
                                break;
                            }
                            LeasePollAction::ShutdownRotated => {
                                eprintln!(
                                    "elektrined: bridge lease secret rotated; triggering graceful shutdown for re-key"
                                );
                                shutdown_notify.notify_one();
                                break;
                            }
                            LeasePollAction::ShutdownGraceExhausted(reason) => {
                                eprintln!(
                                    "elektrined: bridge lease failed closed after {MAX_LEASE_POLL_GRACE_ERRORS} consecutive retryable errors ({reason}); triggering graceful shutdown"
                                );
                                shutdown_notify.notify_one();
                                break;
                            }
                        }
                    }
                }));
            }
            BridgeLeaseStatus::Locked => {
                eprintln!(
                    "elektrined: bridge lease is locked by owner kill-switch; staying locked"
                );
                cfg.zeroize_secrets();
                std::process::exit(0);
            }
            BridgeLeaseStatus::RetryableError(reason) => {
                eprintln!("elektrined: waiting for attested bridge lease ({reason})");
                cfg.zeroize_secrets();
                std::process::exit(1);
            }
        }
    }

    if env::var("ELEKTRINE_BRIDGE_PASSWORD")
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
    {
        cfg.bridge_password =
            load_or_create_bridge_password(&cfg.vault_path, &cfg.bridge_password).into();
    }
    if let Some(lease_secret) = active_bridge_lease_secret {
        cfg.bridge_password =
            derive_lease_bound_bridge_password(&cfg.bridge_password, &lease_secret);
        if cfg.wireguard_bind_only {
            cfg.bridge_ui_setup_token = Some(derive_wireguard_ui_setup_token(&lease_secret));
        }
    }

    if !cfg.ui_bind_explicit && check_existing_elektrined(cfg.ui_bind, &cfg.vault_path).await {
        let url = format!("http://{}", cfg.ui_bind);
        println!("elektrined is already running at {url}");
        if cfg.open_browser
            && let Ok(tok) = ensure_ui_auth_token_file(&cfg.vault_path)
            && let Some(nonce) = request_ui_bootstrap_nonce(cfg.ui_bind, &tok).await
        {
            let launch_url = format!("{url}/?ui_nonce={nonce}");
            open_browser_url(&launch_url);
        }
        return;
    }

    let wireguard_bind_only = cfg.wireguard_bind_only;
    let wg_iface = cfg.wireguard_bind_iface.clone();
    let ui_listener = bind_ui_listener(&mut cfg)
        .await
        .and_then(|l| {
            if wireguard_bind_only && !cfg.ui_bind.ip().is_loopback() {
                bind_listener_to_wireguard_iface(&l, &wg_iface)?;
            }
            Ok(l)
        })
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind Web UI listener ({}): {e}", cfg.ui_bind);
            std::process::exit(1);
        });
    let imap_listener = bind_protocol_listener(&mut cfg.imap_bind, "IMAP")
        .await
        .and_then(|l| {
            if wireguard_bind_only && !cfg.imap_bind.ip().is_loopback() {
                bind_listener_to_wireguard_iface(&l, &wg_iface)?;
            }
            Ok(l)
        })
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind IMAP listener ({}): {e}", cfg.imap_bind);
            std::process::exit(1);
        });
    let smtp_listener = bind_protocol_listener(&mut cfg.smtp_bind, "SMTP")
        .await
        .and_then(|l| {
            if wireguard_bind_only && !cfg.smtp_bind.ip().is_loopback() {
                bind_listener_to_wireguard_iface(&l, &wg_iface)?;
            }
            Ok(l)
        })
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind SMTP listener ({}): {e}", cfg.smtp_bind);
            std::process::exit(1);
        });
    let webdav_listener = bind_protocol_listener(&mut cfg.webdav_bind, "WebDAV")
        .await
        .and_then(|l| {
            if wireguard_bind_only && !cfg.webdav_bind.ip().is_loopback() {
                bind_listener_to_wireguard_iface(&l, &wg_iface)?;
            }
            Ok(l)
        })
        .unwrap_or_else(|e| {
            eprintln!("Failed to bind WebDAV listener ({}): {e}", cfg.webdav_bind);
            std::process::exit(1);
        });

    let ui_addr = ui_listener.local_addr().expect("ui local_addr");
    let imap_addr = imap_listener.local_addr().expect("imap local_addr");
    let smtp_addr = smtp_listener.local_addr().expect("smtp local_addr");
    let webdav_addr = webdav_listener.local_addr().expect("webdav local_addr");

    cfg.ui_bind = ui_addr;
    cfg.imap_bind = imap_addr;
    cfg.smtp_bind = smtp_addr;
    cfg.webdav_bind = webdav_addr;
    let runtime_vault_path = cfg.vault_path.clone();
    let _ = save_daemon_runtime_binds(
        &runtime_vault_path,
        &DaemonRuntimeBinds {
            ui_bind: ui_addr,
            imap_bind: imap_addr,
            smtp_bind: smtp_addr,
            webdav_bind: webdav_addr,
        },
    );

    let mut initial_vault = VaultStore::new_locked();
    initial_vault.set_bridge_password(cfg.bridge_password.clone());
    let vault = Arc::new(RwLock::new(initial_vault));
    let sync_interval_secs = cfg.sync_interval_secs;
    let open_browser = cfg.open_browser;
    let daemon_state = DaemonSyncState::new_shared(&cfg);
    let config_arc = Arc::new(RwLock::new(cfg));

    let mut companion_handles = Vec::new();
    if ui_addr.ip().is_ipv4() && ui_addr.ip().is_loopback() {
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), ui_addr.port());
        if let Ok(v6_ui) = TcpListener::bind(v6_addr).await {
            let v = vault.clone();
            let c = config_arc.clone();
            let st = daemon_state.clone();
            companion_handles.push(tokio::spawn(async move {
                let _ = run_ui_server_with_state(v6_ui, v, c, st).await;
            }));
        }
    }
    if imap_addr.ip().is_ipv4() && imap_addr.ip().is_loopback() {
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), imap_addr.port());
        if let Ok(v6_imap) = TcpListener::bind(v6_addr).await {
            let v = vault.clone();
            companion_handles.push(tokio::spawn(async move {
                let _ = run_imap_server(v6_imap, v).await;
            }));
        }
    }
    if smtp_addr.ip().is_ipv4() && smtp_addr.ip().is_loopback() {
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), smtp_addr.port());
        if let Ok(v6_smtp) = TcpListener::bind(v6_addr).await {
            let v = vault.clone();
            companion_handles.push(tokio::spawn(async move {
                let _ = run_smtp_server(v6_smtp, v).await;
            }));
        }
    }
    if webdav_addr.ip().is_ipv4() && webdav_addr.ip().is_loopback() {
        let v6_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), webdav_addr.port());
        if let Ok(v6_dav) = TcpListener::bind(v6_addr).await {
            let v = vault.clone();
            companion_handles.push(tokio::spawn(async move {
                let _ = run_webdav_server(v6_dav, v).await;
            }));
        }
    }

    wake_windows_webclient();

    let v_ui = vault.clone();
    let c_ui = config_arc.clone();
    let st_ui = daemon_state.clone();
    let ui_handle = tokio::spawn(async move {
        let _ = run_ui_server_with_state(ui_listener, v_ui, c_ui, st_ui).await;
    });

    let v_imap = vault.clone();
    let imap_handle = tokio::spawn(async move {
        let _ = run_imap_server_with_policy(imap_listener, v_imap, wireguard_bind_only).await;
    });

    let v_smtp = vault.clone();
    let smtp_handle = tokio::spawn(async move {
        let _ = run_smtp_server_with_policy(smtp_listener, v_smtp, wireguard_bind_only).await;
    });

    let v_webdav = vault.clone();
    let webdav_handle = tokio::spawn(async move {
        let _ = run_webdav_server_with_policy(webdav_listener, v_webdav, wireguard_bind_only).await;
    });

    let ui_url = format!("http://{ui_addr}");
    println!(
        "elektrined v{} listening (ui={ui_url}, imap={imap_addr}, smtp={smtp_addr}, dav=http://{webdav_addr})",
        env!("CARGO_PKG_VERSION")
    );

    if open_browser {
        let vp = config_arc.read().await.vault_path.clone();
        let launch_url = match ensure_ui_auth_token_file(&vp) {
            Ok(_) => {
                let nonce = daemon_state.write().await.mint_ui_bootstrap_nonce();
                format!("{ui_url}/?ui_nonce={nonce}")
            }
            Err(_) => ui_url,
        };
        open_browser_url(&launch_url);
    }

    let server_url_explicit = args.iter().any(|a| a == "--server-url")
        || env::var("ELEKTRINE_SERVER_URL")
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false);
    let restored_from_keychain = try_restore_saved_session_with_opts(
        &config_arc,
        &vault,
        &daemon_state,
        server_url_explicit,
    )
    .await;

    if !restored_from_keychain
        && let Ok(mut pass) = env::var("ELEKTRINE_PASSWORD")
        && !pass.is_empty()
    {
        let user_opt = config_arc.read().await.username.clone();
        if let Some(user) = user_opt {
            let _ = authenticate_remote_srp_bundle(
                &config_arc,
                &vault,
                &daemon_state,
                SrpLoginRequest {
                    username: &user,
                    password: &pass,
                    persist_to_keychain: true,
                    ..Default::default()
                },
            )
            .await;
        } else {
            let mut v = vault.write().await;
            if v.has_passphrase_verifier() {
                let _ = v.unlock_with_passphrase(&pass);
            } else {
                let _ = v.initialize_with_passphrase(&pass);
            }
        }
        zeroize::Zeroize::zeroize(&mut pass);
    }

    let has_initial_session =
        restored_from_keychain || daemon_state.read().await.auth_token.is_some();
    if has_initial_session && sync_interval_secs == 0 {
        let v_init = vault.clone();
        let c_init = config_arc.clone();
        let s_init = daemon_state.clone();
        tokio::spawn(async move {
            let _ = sync_daemon_once(&v_init, &c_init, &s_init).await;
        });
    }

    let sync_handle = if sync_interval_secs > 0 {
        if has_initial_session {
            vault.read().await.notify_sync();
        }
        let v_sync = vault.clone();
        let c_sync = config_arc.clone();
        let st_sync = daemon_state.clone();
        Some(tokio::spawn(async move {
            run_autosync_loop(v_sync, c_sync, st_sync, sync_interval_secs).await;
        }))
    } else {
        None
    };

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = lease_shutdown.notified() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    let _ = s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = lease_shutdown.notified() => {}
        }
    }

    {
        let mut v = vault.write().await;
        v.lock();
    }
    {
        let mut st = daemon_state.write().await;
        if let Some(mut tok) = st.auth_token.take() {
            zeroize::Zeroize::zeroize(&mut tok);
        }
    }
    {
        let mut c = config_arc.write().await;
        c.zeroize_secrets();
    }

    ui_handle.abort();
    imap_handle.abort();
    smtp_handle.abort();
    webdav_handle.abort();
    for h in companion_handles {
        h.abort();
    }
    if let Some(h) = sync_handle {
        h.abort();
    }
    if let Some(h) = lease_handle {
        h.abort();
    }
    clear_daemon_runtime_binds(&runtime_vault_path);
}

async fn detect_running_webdav_port(cfg: &Config) -> Option<u16> {
    discover_running_webdav_port(&cfg.vault_path, cfg.ui_bind).await
}

async fn bind_ui_listener(cfg: &mut Config) -> std::io::Result<TcpListener> {
    match TcpListener::bind(cfg.ui_bind).await {
        Ok(l) => Ok(l),
        Err(err) if !cfg.ui_bind_explicit && err.kind() == std::io::ErrorKind::AddrInUse => {
            for port in 8082..=8099 {
                let candidate = SocketAddr::new(cfg.ui_bind.ip(), port);
                if let Ok(l) = TcpListener::bind(candidate).await {
                    cfg.ui_bind = candidate;
                    return Ok(l);
                }
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

async fn bind_protocol_listener(
    addr: &mut SocketAddr,
    label: &str,
) -> std::io::Result<TcpListener> {
    match TcpListener::bind(*addr).await {
        Ok(l) => Ok(l),
        Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
            let base = addr.port();
            for offset in 1..=20 {
                let candidate = SocketAddr::new(addr.ip(), base.saturating_add(offset));
                if let Ok(l) = TcpListener::bind(candidate).await {
                    eprintln!("{label} port {base} busy; bound {candidate}");
                    *addr = candidate;
                    return Ok(l);
                }
            }
            Err(err)
        }
        Err(err) => Err(err),
    }
}

async fn check_existing_elektrined(ui_bind: SocketAddr, vault_path: &std::path::Path) -> bool {
    if !ui_bind.ip().is_loopback() {
        return false;
    }
    let Some(ui_token) = load_existing_ui_auth_token(vault_path).map(zeroize::Zeroizing::new)
    else {
        return false;
    };
    let Ok(client) = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(400))
        .build()
    else {
        return false;
    };
    let Some(proof) = request_mutual_ui_challenge_proof(
        &client,
        ui_bind,
        ui_token.as_str(),
        "GET",
        "/status.json",
    )
    .await
    else {
        return false;
    };
    let url = format!("http://{ui_bind}/status.json");
    let Ok(resp) = client
        .get(&url)
        .header("X-UI-Challenge-Proof", proof)
        .send()
        .await
    else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    let Ok(bytes) = elektrined::client::read_bounded_bytes(resp, 64 * 1024).await else {
        return false;
    };
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };
    json["daemon"].as_str() == Some("elektrined") && json["authenticated"].as_bool() == Some(true)
}

async fn run_status_probe(cfg: &Config) {
    let mut candidates: Vec<SocketAddr> = Vec::new();
    if let Some(binds) = load_daemon_runtime_binds(&cfg.vault_path)
        && binds.ui_bind.ip().is_loopback()
    {
        candidates.push(binds.ui_bind);
    }
    if cfg.ui_bind.ip().is_loopback() && !candidates.contains(&cfg.ui_bind) {
        candidates.push(cfg.ui_bind);
    }

    let ui_token = load_existing_ui_auth_token(&cfg.vault_path).map(zeroize::Zeroizing::new);

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_millis(500))
        .build()
        .expect("http client");

    for addr in candidates {
        let url = format!("http://{addr}/status.json");
        let req = if let Some(ref tok) = ui_token {
            let Some(proof) = request_mutual_ui_challenge_proof(
                &client,
                addr,
                tok.as_str(),
                "GET",
                "/status.json",
            )
            .await
            else {
                continue;
            };
            client.get(&url).header("X-UI-Challenge-Proof", proof)
        } else {
            client.get(&url)
        };
        if let Ok(resp) = req.send().await
            && resp.status().is_success()
            && let Ok(bytes) = elektrined::client::read_bounded_bytes(resp, 64 * 1024).await
            && let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes)
            && json["daemon"].as_str() == Some("elektrined")
            && (ui_token.is_none() || json["authenticated"].as_bool() == Some(true))
        {
            println!(
                "elektrined v{} is running at http://{addr}",
                json["version"]
                    .as_str()
                    .unwrap_or(env!("CARGO_PKG_VERSION"))
            );
            println!(
                "  Account : {}",
                json["authenticated_user"]
                    .as_str()
                    .unwrap_or("(not signed in)")
            );
            println!(
                "  Vault   : {} ({})",
                if json["unlocked"].as_bool().unwrap_or(false) {
                    "Unlocked"
                } else {
                    "Locked"
                },
                json["custody"].as_str().unwrap_or("unknown")
            );
            println!(
                "  Sync    : {}",
                json["last_sync_status"].as_str().unwrap_or("idle")
            );
            println!(
                "  IMAP    : {}",
                json["imap_bind"].as_str().unwrap_or("127.0.0.1:1143")
            );
            println!(
                "  SMTP    : {}",
                json["smtp_bind"].as_str().unwrap_or("127.0.0.1:1025")
            );
            println!(
                "  WebDAV  : http://{}",
                json["webdav_bind"].as_str().unwrap_or("127.0.0.1:8081")
            );
            println!("  Service : {}", service_status());
            return;
        }
    }

    println!("elektrined is not currently running.");
    println!("  Service : {}", service_status());
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
fn install_sev_snp_runtime_hardening() -> Result<(), String> {
    if !std::path::Path::new("/dev/sev-guest").exists() {
        return Ok(());
    }

    const MCL_CURRENT: core::ffi::c_int = 1;
    const MCL_FUTURE: core::ffi::c_int = 2;
    const PR_SET_NO_NEW_PRIVS: core::ffi::c_int = 38;
    const SECCOMP_SET_MODE_FILTER: core::ffi::c_long = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: core::ffi::c_long = 1;

    unsafe extern "C" {
        fn mlockall(flags: core::ffi::c_int) -> core::ffi::c_int;
        fn prctl(
            option: core::ffi::c_int,
            arg2: core::ffi::c_ulong,
            arg3: core::ffi::c_ulong,
            arg4: core::ffi::c_ulong,
            arg5: core::ffi::c_ulong,
        ) -> core::ffi::c_int;
        fn syscall(num: core::ffi::c_long, ...) -> core::ffi::c_long;
    }

    // SAFETY: Requires CAP_IPC_LOCK / LimitMEMLOCK=infinity on SEV-SNP UKI.
    if unsafe { mlockall(MCL_CURRENT | MCL_FUTURE) } != 0 {
        return Err(format!(
            "mlockall(MCL_CURRENT | MCL_FUTURE) failed: {}",
            std::io::Error::last_os_error()
        ));
    }

    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        return Err("unsupported Linux architecture for SEV-SNP seccomp filter".to_string());
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        #[repr(C)]
        struct SockFilter {
            code: u16,
            jt: u8,
            jf: u8,
            k: u32,
        }
        #[repr(C)]
        struct SockFprog {
            len: u16,
            filter: *const SockFilter,
        }

        #[cfg(target_arch = "x86_64")]
        const ARCH_AND_SYSCALLS: (u32, u32, core::ffi::c_long) = (0xC000_003E, 16, 317);
        #[cfg(target_arch = "aarch64")]
        const ARCH_AND_SYSCALLS: (u32, u32, core::ffi::c_long) = (0xC000_00B7, 29, 277);
        let (audit_arch, sys_ioctl, sys_seccomp) = ARCH_AND_SYSCALLS;

        // Irreversibly block `/dev/sev-guest` `SNP_GET_DERIVED_KEY` (0xC0205301) and x32 ABI
        // across all threads (`SECCOMP_FILTER_FLAG_TSYNC`) while allowing `SNP_GET_REPORT`.
        let filter = [
            SockFilter { code: 0x20, jt: 0, jf: 0, k: 4 },
            SockFilter { code: 0x15, jt: 1, jf: 0, k: audit_arch },
            SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x0005_0001 },
            SockFilter { code: 0x20, jt: 0, jf: 0, k: 0 },
            SockFilter { code: 0x35, jt: 0, jf: 1, k: 0x4000_0000 },
            SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x0005_0001 },
            SockFilter { code: 0x15, jt: 0, jf: 3, k: sys_ioctl },
            SockFilter { code: 0x20, jt: 0, jf: 0, k: 24 },
            SockFilter { code: 0x15, jt: 0, jf: 1, k: 0xC020_5301 },
            SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x0005_0001 },
            SockFilter { code: 0x06, jt: 0, jf: 0, k: 0x7FFF_0000 },
        ];
        let prog = SockFprog {
            len: filter.len() as u16,
            filter: filter.as_ptr(),
        };

        // SAFETY: Standard Linux seccomp filter installation with stack-valid BPF array.
        unsafe {
            if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(format!(
                    "prctl(PR_SET_NO_NEW_PRIVS) failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
            let rc = syscall(
                sys_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC,
                (&prog as *const SockFprog) as core::ffi::c_long,
            );
            if rc != 0 {
                return Err(format!(
                    "failed to install seccomp SNP_GET_DERIVED_KEY filter (tsync rc={rc}, err={})",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }

    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn install_sev_snp_runtime_hardening() -> Result<(), String> {
    Ok(())
}
