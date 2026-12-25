use data_encoding::BASE64;
use ed25519_dalek::SigningKey;
use kt_witness::{
    AntiRollbackPolicy, WitnessConfig, WitnessKeyOrigin, WitnessRuntime, c2sp_key_id,
    fetch_peer_floor_logs_with_witness_keys, load_or_generate_key_file,
    load_or_generate_key_file_with_origin, missing_peer_floor_origins, parse_ed25519_seed_b64,
    parse_min_tree_sizes_spec, parse_pinned_logs_spec, validate_c2sp_name,
    validate_peer_floor_config, validate_peer_floor_coverage,
};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use zeroize::Zeroizing;

fn usage() -> ! {
    eprintln!(
        "kt-witness - Standalone C2SP tlog-witness cosigner for Elektrine Key Transparency\n\n\
         Usage:\n  \
           kt-witness keygen --name <witness.example.com> [--key-file <path>]\n  \
           kt-witness serve [--listen 0.0.0.0:8090] [--name <witness.example.com>]\n                   \
                            [--ephemeral-key | --key-file <path>] [--state-file <path> | --ephemeral-state]\n                   \
                            [--log-origin <origin> --log-pubkey <b64> | --logs <origin|b64;...>]\n                   \
                            [--min-tree-size <size|origin=size;...>] [--require-existing-state]\n                   \
                            [--peer-floor-urls <http://host:port/pubkey,...>] [--peer-pubkeys <name|b64;...>] [--require-peer-floor]\n\n\
         Env vars: KT_WITNESS_NAME, KT_WITNESS_LISTEN, KT_WITNESS_EPHEMERAL_KEY, KT_WITNESS_KEY_FILE,\n\
                   KT_WITNESS_PRIVATE_KEY, KT_WITNESS_STATE_FILE, KT_WITNESS_EPHEMERAL_STATE,\n\
                   KT_WITNESS_LOG_ORIGIN, KT_WITNESS_LOG_PUBKEY, KT_WITNESS_LOGS,\n\
                   KT_WITNESS_MIN_TREE_SIZE, KT_WITNESS_REQUIRE_EXISTING_STATE,\n\
                   KT_WITNESS_PEER_FLOOR_URLS, KT_WITNESS_PEER_PUBKEYS, KT_WITNESS_REQUIRE_PEER_FLOOR"
    );
    std::process::exit(2);
}

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find_map(|w| {
        if w[0] == flag {
            Some(w[1].clone())
        } else {
            None
        }
    })
}

fn run_keygen(args: &[String]) -> Result<(), String> {
    let name = arg_value(args, "--name")
        .or_else(|| std::env::var("KT_WITNESS_NAME").ok())
        .unwrap_or_else(|| "witness.example.com".to_string());
    validate_c2sp_name(&name).map_err(|e| format!("invalid witness name '{name}': {e}"))?;
    let key_file = arg_value(args, "--key-file")
        .or_else(|| std::env::var("KT_WITNESS_KEY_FILE").ok())
        .map(PathBuf::from);

    let seed = Zeroizing::new(if let Some(ref path) = key_file {
        load_or_generate_key_file(path)?
    } else {
        let mut s = [0u8; 32];
        getrandom::fill(&mut s).map_err(|e| format!("CSPRNG error: {e}"))?;
        s
    });

    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key();
    let pk_b64 = BASE64.encode(pk.as_bytes());
    let kid = c2sp_key_id(&name, pk.as_bytes(), 0x04);
    let mut verifier_raw = Vec::with_capacity(33);
    verifier_raw.push(0x04);
    verifier_raw.extend_from_slice(pk.as_bytes());

    if let Some(ref path) = key_file {
        println!("Saved witness signing key (0600): {}", path.display());
    } else {
        let encoded = Zeroizing::new(BASE64.encode(&*seed));
        println!("KT_WITNESS_PRIVATE_KEY={}", encoded.as_str());
    }
    println!("Witness name:       {name}");
    println!("Public key (b64):   {pk_b64}");
    println!(
        "C2SP verifier key:  {name}+{}+{}",
        data_encoding::HEXLOWER.encode(&kid),
        BASE64.encode(&verifier_raw)
    );
    println!("KT_WITNESSES entry: {name}|{pk_b64}|https://{name}");
    println!("elektrined flag:    --kt-witness {name}|{pk_b64}");
    Ok(())
}

#[cfg(target_os = "linux")]
fn harden_process_memory() -> Result<(), String> {
    #[repr(C)]
    struct RLimit {
        rlim_cur: u64,
        rlim_max: u64,
    }

    const RLIMIT_CORE: core::ffi::c_int = 4;
    const PR_SET_DUMPABLE: core::ffi::c_int = 4;
    const MCL_CURRENT: core::ffi::c_int = 1;
    const MCL_FUTURE: core::ffi::c_int = 2;

    unsafe extern "C" {
        fn setrlimit(resource: core::ffi::c_int, rlim: *const RLimit) -> core::ffi::c_int;
        fn prctl(option: core::ffi::c_int, ...) -> core::ffi::c_int;
        fn mlockall(flags: core::ffi::c_int) -> core::ffi::c_int;
    }

    let zero_core = RLimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let on_sev_snp = std::path::Path::new("/dev/sev-guest").exists();
    // SAFETY: `zero_core` is a valid POD `rlimit` struct for the duration of the syscall.
    if unsafe { setrlimit(RLIMIT_CORE, &zero_core) } != 0 {
        let msg = format!(
            "setrlimit(RLIMIT_CORE, 0) failed: {}",
            std::io::Error::last_os_error()
        );
        if on_sev_snp {
            return Err(msg);
        }
        eprintln!("warning: {msg}");
    }
    // SAFETY: `PR_SET_DUMPABLE` takes integer flag 0 and ignores remaining arguments.
    if unsafe {
        prctl(
            PR_SET_DUMPABLE,
            0 as core::ffi::c_ulong,
            0 as core::ffi::c_ulong,
            0 as core::ffi::c_ulong,
            0 as core::ffi::c_ulong,
        )
    } != 0
    {
        let msg = format!(
            "prctl(PR_SET_DUMPABLE, 0) failed: {}",
            std::io::Error::last_os_error()
        );
        if on_sev_snp {
            return Err(msg);
        }
        eprintln!("warning: {msg}");
    }
    // SAFETY: Requires CAP_IPC_LOCK / LimitMEMLOCK=infinity on UKI; fail closed on SEV-SNP hosts.
    if unsafe { mlockall(MCL_CURRENT | MCL_FUTURE) } != 0 {
        let msg = format!(
            "mlockall(MCL_CURRENT | MCL_FUTURE) failed: {}",
            std::io::Error::last_os_error()
        );
        if on_sev_snp {
            return Err(msg);
        }
        eprintln!("warning: {msg}");
    }

    // Irreversibly block `/dev/sev-guest` `SNP_GET_DERIVED_KEY` (0xC0205301) and x32 ABI
    // across all threads (`SECCOMP_FILTER_FLAG_TSYNC`) while allowing `SNP_GET_REPORT`.
    // Runs before Tokio spawns worker threads and fails closed on SEV-SNP hosts.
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
        const PR_SET_NO_NEW_PRIVS: core::ffi::c_int = 38;
        const PR_SET_SECCOMP: core::ffi::c_int = 22;
        const SECCOMP_MODE_FILTER: core::ffi::c_ulong = 2;
        const SECCOMP_SET_MODE_FILTER: core::ffi::c_long = 1;
        const SECCOMP_FILTER_FLAG_TSYNC: core::ffi::c_long = 1;
        #[cfg(target_arch = "x86_64")]
        const ARCH_AND_SYSCALLS: (u32, u32, core::ffi::c_long) = (0xC000_003E, 16, 317);
        #[cfg(target_arch = "aarch64")]
        const ARCH_AND_SYSCALLS: (u32, u32, core::ffi::c_long) = (0xC000_00B7, 29, 277);
        let (audit_arch, sys_ioctl, sys_seccomp) = ARCH_AND_SYSCALLS;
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
        unsafe extern "C" {
            fn syscall(num: core::ffi::c_long, ...) -> core::ffi::c_long;
        }
        let single_threaded = std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find_map(|line| line.strip_prefix("Threads:"))
                    .and_then(|v| v.trim().parse::<u32>().ok())
            })
            == Some(1);
        // SAFETY: Standard Linux seccomp filter installation with stack-valid BPF array.
        unsafe {
            if prctl(
                PR_SET_NO_NEW_PRIVS,
                1 as core::ffi::c_ulong,
                0 as core::ffi::c_ulong,
                0 as core::ffi::c_ulong,
                0 as core::ffi::c_ulong,
            ) != 0
            {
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
                let fallback_ok = single_threaded
                    && prctl(
                        PR_SET_SECCOMP,
                        SECCOMP_MODE_FILTER,
                        (&prog as *const SockFprog) as core::ffi::c_ulong,
                    ) == 0;
                if !fallback_ok {
                    return Err(format!(
                        "failed to install seccomp SNP_GET_DERIVED_KEY filter (tsync rc={rc}, err={})",
                        std::io::Error::last_os_error()
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn harden_process_memory() -> Result<(), String> {
    Ok(())
}

fn main() {
    if let Err(err) = harden_process_memory() {
        if std::path::Path::new("/dev/sev-guest").exists() {
            eprintln!("error: refusing startup on SEV-SNP host: {err}");
            std::process::exit(1);
        }
        eprintln!("warning: {err}");
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!("error: failed to build Tokio runtime: {e}");
            std::process::exit(1);
        });
    runtime.block_on(async_main());
}

async fn async_main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("keygen") {
        if let Err(err) = run_keygen(&args[1..]) {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
        return;
    }
    if args.first().map(String::as_str) == Some("--help")
        || args.first().map(String::as_str) == Some("-h")
    {
        usage();
    }

    let serve_args = if args.first().map(String::as_str) == Some("serve") {
        &args[1..]
    } else {
        &args[..]
    };

    let witness_name = arg_value(serve_args, "--name")
        .or_else(|| std::env::var("KT_WITNESS_NAME").ok())
        .unwrap_or_else(|| {
            eprintln!("error: --name or KT_WITNESS_NAME is required");
            std::process::exit(1);
        });

    let listen_str = arg_value(serve_args, "--listen")
        .or_else(|| std::env::var("KT_WITNESS_LISTEN").ok())
        .unwrap_or_else(|| "127.0.0.1:8090".to_string());
    let listen_addr: SocketAddr = listen_str.parse().unwrap_or_else(|e| {
        eprintln!("error: invalid listen address '{listen_str}': {e}");
        std::process::exit(1);
    });

    let ephemeral_key = serve_args.iter().any(|a| a == "--ephemeral-key")
        || std::env::var("KT_WITNESS_EPHEMERAL_KEY")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);
    let env_private_key = std::env::var("KT_WITNESS_PRIVATE_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(Zeroizing::new);
    let key_file_arg = arg_value(serve_args, "--key-file")
        .or_else(|| std::env::var("KT_WITNESS_KEY_FILE").ok())
        .filter(|s| !s.trim().is_empty());

    let (signing_seed, key_origin) = if ephemeral_key {
        if env_private_key.is_some() || key_file_arg.is_some() {
            eprintln!(
                "error: --ephemeral-key / KT_WITNESS_EPHEMERAL_KEY cannot be combined with KT_WITNESS_PRIVATE_KEY or --key-file"
            );
            std::process::exit(1);
        }
        let mut s = [0u8; 32];
        if let Err(e) = getrandom::fill(&mut s) {
            eprintln!("error: CSPRNG error generating ephemeral witness key: {e}");
            std::process::exit(1);
        }
        (Zeroizing::new(s), WitnessKeyOrigin::EnclaveEphemeral)
    } else if let Some(raw_env) = env_private_key {
        let seed = parse_ed25519_seed_b64(&raw_env).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(1);
        });
        (Zeroizing::new(seed), WitnessKeyOrigin::OperatorEnv)
    } else if let Some(path) = key_file_arg {
        let (seed, origin) =
            load_or_generate_key_file_with_origin(&PathBuf::from(path)).unwrap_or_else(|e| {
                eprintln!("error: {e}");
                std::process::exit(1);
            });
        (Zeroizing::new(seed), origin)
    } else {
        eprintln!(
            "error: one of --ephemeral-key / KT_WITNESS_EPHEMERAL_KEY, --key-file / KT_WITNESS_KEY_FILE, or KT_WITNESS_PRIVATE_KEY is required"
        );
        std::process::exit(1);
    };

    let state_file = arg_value(serve_args, "--state-file")
        .or_else(|| std::env::var("KT_WITNESS_STATE_FILE").ok())
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);

    let ephemeral_state = serve_args.iter().any(|a| a == "--ephemeral-state")
        || std::env::var("KT_WITNESS_EPHEMERAL_STATE")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

    if state_file.is_none() && !ephemeral_state {
        eprintln!(
            "error: --state-file / KT_WITNESS_STATE_FILE is required to prevent split-view cosigning after restarts (pass --ephemeral-state to explicitly opt in to volatile in-memory state)"
        );
        std::process::exit(1);
    }

    let mut pinned_logs: BTreeMap<String, [u8; 32]> = BTreeMap::new();
    if let Some(logs_spec) = arg_value(serve_args, "--logs")
        .or_else(|| std::env::var("KT_WITNESS_LOGS").ok())
        .filter(|s| !s.trim().is_empty())
    {
        match parse_pinned_logs_spec(&logs_spec) {
            Ok(m) => pinned_logs.extend(m),
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        }
    }
    if let (Some(origin), Some(pubkey)) = (
        arg_value(serve_args, "--log-origin")
            .or_else(|| std::env::var("KT_WITNESS_LOG_ORIGIN").ok())
            .filter(|s| !s.trim().is_empty()),
        arg_value(serve_args, "--log-pubkey")
            .or_else(|| std::env::var("KT_WITNESS_LOG_PUBKEY").ok())
            .filter(|s| !s.trim().is_empty()),
    ) {
        let pk_bytes = BASE64.decode(pubkey.trim().as_bytes()).unwrap_or_else(|_| {
            eprintln!("error: invalid base64 --log-pubkey");
            std::process::exit(1);
        });
        let arr: [u8; 32] = pk_bytes.try_into().unwrap_or_else(|_| {
            eprintln!("error: --log-pubkey must be 32 bytes");
            std::process::exit(1);
        });
        pinned_logs.insert(origin, arr);
    }

    if pinned_logs.is_empty() {
        eprintln!(
            "error: pin at least one KT log via --log-origin/--log-pubkey or KT_WITNESS_LOGS"
        );
        std::process::exit(1);
    }

    let min_tree_sizes = match arg_value(serve_args, "--min-tree-size")
        .or_else(|| std::env::var("KT_WITNESS_MIN_TREE_SIZE").ok())
        .filter(|s| !s.trim().is_empty())
    {
        Some(spec) => parse_min_tree_sizes_spec(&spec).unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(1);
        }),
        None => BTreeMap::new(),
    };

    let require_existing_state = serve_args.iter().any(|a| a == "--require-existing-state")
        || std::env::var("KT_WITNESS_REQUIRE_EXISTING_STATE")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

    let peer_floor_urls: Vec<String> = arg_value(serve_args, "--peer-floor-urls")
        .or_else(|| std::env::var("KT_WITNESS_PEER_FLOOR_URLS").ok())
        .unwrap_or_default()
        .split([',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();

    let require_peer_floor = serve_args.iter().any(|a| a == "--require-peer-floor")
        || std::env::var("KT_WITNESS_REQUIRE_PEER_FLOOR")
            .ok()
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false);

    let pinned_peer_witnesses: BTreeMap<String, [u8; 32]> =
        if let Some(raw_peers) = arg_value(serve_args, "--peer-pubkeys")
            .or_else(|| std::env::var("KT_WITNESS_PEER_PUBKEYS").ok())
            .filter(|s| !s.trim().is_empty())
        {
            parse_pinned_logs_spec(&raw_peers).unwrap_or_else(|e| {
                eprintln!("error: invalid KT_WITNESS_PEER_PUBKEYS: {e}");
                std::process::exit(1);
            })
        } else {
            BTreeMap::new()
        };

    if let Err(err) =
        validate_peer_floor_config(&peer_floor_urls, &pinned_peer_witnesses, require_peer_floor)
    {
        eprintln!("error: {err}");
        std::process::exit(1);
    }

    let peer_floor_logs = if peer_floor_urls.is_empty() {
        BTreeMap::new()
    } else {
        let report = fetch_peer_floor_logs_with_witness_keys(
            &peer_floor_urls,
            &pinned_logs,
            &pinned_peer_witnesses,
            std::time::Duration::from_secs(3),
            5,
            std::time::Duration::from_secs(1),
        )
        .await;
        if let Err(err) = validate_peer_floor_coverage(&pinned_logs, &report, require_peer_floor) {
            eprintln!("error: {err}");
            std::process::exit(1);
        }
        let missing = missing_peer_floor_origins(&pinned_logs, &report);
        if report.responded_peers == 0 || !missing.is_empty() {
            eprintln!(
                "warning: peer witness anti-rollback floor incomplete (responded_peers={}, missing={missing:?}); continuing without full peer floor",
                report.responded_peers
            );
        }
        report.logs
    };

    let rt = WitnessRuntime::new_with_anti_rollback_and_key_origin(
        WitnessConfig {
            witness_name: witness_name.clone(),
            signing_seed: *signing_seed,
            pinned_logs,
            state_file,
        },
        AntiRollbackPolicy {
            min_tree_sizes,
            require_existing_state,
            peer_floor_logs,
        },
        key_origin,
    )
    .unwrap_or_else(|e| {
        eprintln!("error: {e}");
        std::process::exit(1);
    });

    eprintln!(
        "kt-witness '{}' listening on {} (key_origin={}, pubkey={}, verifier={})",
        rt.witness_name,
        listen_addr,
        rt.key_origin.as_str(),
        rt.public_key_b64(),
        rt.c2sp_verifier_key()
    );

    let dns_cfg = kt_witness::dns_witness::DnsWitnessConfig::from_env();
    kt_witness::spawn_dns_witness_loop(rt.clone(), dns_cfg);

    let listener = tokio::net::TcpListener::bind(listen_addr)
        .await
        .unwrap_or_else(|e| {
            eprintln!("error: failed to bind {listen_addr}: {e}");
            std::process::exit(1);
        });

    kt_witness::serve_with_limits(listener, rt, shutdown_signal())
        .await
        .unwrap_or_else(|e| {
            eprintln!("error: server failed: {e}");
            std::process::exit(1);
        });
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
