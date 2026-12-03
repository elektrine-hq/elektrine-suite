use data_encoding::BASE64;
use ed25519_dalek::{Signer, SigningKey};
use kt_witness::{
    WitnessConfig, WitnessError, WitnessRuntime, build_router, c2sp_key_id, process_add_checkpoint,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

fn leaf_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x00u8]);
    h.update(data);
    h.finalize().into()
}

fn node_hash(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(l);
    h.update(r);
    h.finalize().into()
}

fn mth(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => Sha256::digest([]).into(),
        1 => leaves[0],
        n => {
            let k = (n - 1).next_power_of_two() >> 1;
            let k = if k == 0 { 1 } else { k };
            let split = if n.is_power_of_two() { n / 2 } else { k };
            node_hash(&mth(&leaves[..split]), &mth(&leaves[split..]))
        }
    }
}

fn sign_log_note(origin: &str, tree_size: u64, root: &[u8; 32], log_sk: &SigningKey) -> String {
    let body = format!("{origin}\n{tree_size}\n{}\n", BASE64.encode(root));
    let kid = c2sp_key_id(origin, log_sk.verifying_key().as_bytes(), 0x04);
    let sig = log_sk.sign(body.as_bytes());
    let mut raw = Vec::with_capacity(68);
    raw.extend_from_slice(&kid);
    raw.extend_from_slice(&sig.to_bytes());
    format!("{body}\n\u{2014} {origin} {}\n", BASE64.encode(&raw))
}

fn add_req(old_size: u64, proof: &[[u8; 32]], note: &str) -> String {
    let mut out = format!("old {old_size}\n");
    for h in proof {
        out.push_str(&BASE64.encode(h));
        out.push('\n');
    }
    out.push('\n');
    out.push_str(note);
    out
}

#[tokio::test]
async fn witness_enforces_rfc6962_consistency_detects_equivocation_and_persists_state() {
    let origin = "elektrine.com/kt/v1";
    let log_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let witness_seed = [0x22u8; 32];
    let state_path =
        std::env::temp_dir().join(format!("kt-witness-state-test-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&state_path);

    let mut pinned = BTreeMap::new();
    pinned.insert(origin.to_string(), *log_sk.verifying_key().as_bytes());

    let rt = WitnessRuntime::new(WitnessConfig {
        witness_name: "witness-md.elektrine.com".to_string(),
        signing_seed: witness_seed,
        pinned_logs: pinned.clone(),
        state_file: Some(state_path.clone()),
    })
    .unwrap();

    let l0 = leaf_hash(b"leaf-0");
    let l1 = leaf_hash(b"leaf-1");
    let l2 = leaf_hash(b"leaf-2");
    let l3 = leaf_hash(b"leaf-3");

    let root2 = mth(&[l0, l1]);
    let note2 = sign_log_note(origin, 2, &root2, &log_sk);
    let cosig2 = process_add_checkpoint(&rt, &add_req(0, &[], &note2), 1_763_900_000)
        .await
        .expect("initial checkpoint must succeed");
    assert!(cosig2.starts_with("\u{2014} witness-md.elektrine.com "));

    let root4 = mth(&[l0, l1, l2, l3]);
    let note4 = sign_log_note(origin, 4, &root4, &log_sk);
    let conflict = process_add_checkpoint(&rt, &add_req(0, &[], &note4), 1_763_900_010).await;
    assert_eq!(conflict, Err(WitnessError::Conflict(2)));

    let right_sub = node_hash(&l2, &l3);
    let cosig4 = process_add_checkpoint(&rt, &add_req(2, &[right_sub], &note4), 1_763_900_020)
        .await
        .expect("valid consistency proof 2->4 must succeed");
    assert!(cosig4.starts_with("\u{2014} witness-md.elektrine.com "));

    let forged_root4 = mth(&[l0, l1, l2, leaf_hash(b"evil-leaf-3")]);
    let evil_note4 = sign_log_note(origin, 4, &forged_root4, &log_sk);
    let eq_res = process_add_checkpoint(&rt, &add_req(4, &[], &evil_note4), 1_763_900_030).await;
    assert!(matches!(eq_res, Err(WitnessError::Unprocessable(_))));

    let rt2 = WitnessRuntime::new(WitnessConfig {
        witness_name: "witness-md.elektrine.com".to_string(),
        signing_seed: witness_seed,
        pinned_logs: pinned,
        state_file: Some(state_path.clone()),
    })
    .unwrap();
    let rollback = process_add_checkpoint(&rt2, &add_req(2, &[], &note2), 1_763_900_040).await;
    assert_eq!(rollback, Err(WitnessError::Conflict(4)));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(rt2)).await;
    });
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream
        .write_all(
            format!("GET /pubkey HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.unwrap();
    assert!(resp.contains("HTTP/1.1 200 OK"));
    assert!(resp.contains("witness-md.elektrine.com"));
    assert!(resp.contains("\"tree_size\":4"));

    let _ = std::fs::remove_file(&state_path);
}

#[test]
fn keygen_prints_pipe_delimited_elektrined_flag() {
    let bin = env!("CARGO_BIN_EXE_kt-witness");
    let out = std::process::Command::new(bin)
        .args(["keygen", "--name", "witness.test.example"])
        .output()
        .expect("kt-witness keygen should execute");
    assert!(
        out.status.success(),
        "kt-witness keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf-8 stdout");
    let pk_line = stdout
        .lines()
        .find(|l| l.starts_with("Public key (b64):"))
        .expect("missing Public key (b64) line");
    let pk_b64 = pk_line
        .split(':')
        .nth(1)
        .map(str::trim)
        .expect("missing pubkey value");
    let flag_line = stdout
        .lines()
        .find(|l| l.starts_with("elektrined flag:"))
        .expect("missing elektrined flag line");
    let expected_flag = format!("--kt-witness witness.test.example|{pk_b64}");
    assert!(
        flag_line.contains(&expected_flag),
        "expected '{expected_flag}' in '{flag_line}'"
    );
    assert!(
        !flag_line.contains("witness.test.example="),
        "must not emit '=' delimiter in '{flag_line}'"
    );
}

#[tokio::test]
async fn w4_17_checkpoint_semaphore_rejects_503_before_body_read() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let witness_seed = [0x22u8; 32];
    let rt = WitnessRuntime::new(WitnessConfig {
        witness_name: "witness-w417.elektrine.com".to_string(),
        signing_seed: witness_seed,
        pinned_logs: BTreeMap::new(),
        state_file: None,
    })
    .unwrap();

    let mut held = Vec::new();
    while let Ok(p) = rt.checkpoint_semaphore().try_acquire() {
        held.push(p);
    }
    assert!(!held.is_empty());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let rt_clone = std::sync::Arc::clone(&rt);
    tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(rt_clone)).await;
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            format!(
                "POST /add-checkpoint HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    client.flush().await.unwrap();

    let mut resp = String::new();
    let read_res = tokio::time::timeout(
        std::time::Duration::from_millis(300),
        client.read_to_string(&mut resp),
    )
    .await;
    assert!(
        read_res.is_ok(),
        "saturated /add-checkpoint stalled waiting for body instead of rejecting immediately"
    );
    assert!(
        resp.contains("503 Service Unavailable"),
        "expected 503 Service Unavailable before reading body, got: {resp:?}"
    );
    drop(held);

    let slow_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let slow_addr = slow_listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = kt_witness::serve_with_limits_and_timeouts(
            slow_listener,
            rt,
            4,
            std::time::Duration::from_millis(80),
            std::time::Duration::from_millis(250),
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await;
    });

    let mut slow_client = tokio::net::TcpStream::connect(slow_addr).await.unwrap();
    slow_client
        .write_all(b"POST /add-checkpoint HTTP/1.1\r\nHost: localhost\r\n")
        .await
        .unwrap();
    slow_client.flush().await.unwrap();
    let mut eof_buf = [0u8; 64];
    let n = tokio::time::timeout(
        std::time::Duration::from_millis(400),
        slow_client.read(&mut eof_buf),
    )
    .await
    .expect("slowloris connection must be timed out and closed promptly")
    .unwrap_or(0);
    assert!(n == 0 || String::from_utf8_lossy(&eof_buf[..n]).contains("408"));
    let _ = shutdown_tx.send(());
}

#[tokio::test]
async fn high17_slowloris_1byte_drip_enforces_hard_deadline_and_slow_body_holds_no_commit_permit() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rt = WitnessRuntime::new(WitnessConfig {
        witness_name: "witness-high17.elektrine.com".to_string(),
        signing_seed: [0x71u8; 32],
        pinned_logs: BTreeMap::new(),
        state_file: None,
    })
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let rt_server = std::sync::Arc::clone(&rt);
    tokio::spawn(async move {
        let _ = kt_witness::serve_with_limits_and_timeouts(
            listener,
            rt_server,
            8,
            std::time::Duration::from_millis(120),
            std::time::Duration::from_millis(240),
            async move {
                let _ = shutdown_rx.await;
            },
        )
        .await;
    });

    // 1. Slow-body POST /add-checkpoint must NOT hold an add_checkpoint_semaphore permit while stalling
    let initial_permits = rt.checkpoint_semaphore().available_permits();
    let mut slow_body_client = tokio::net::TcpStream::connect(addr).await.unwrap();
    slow_body_client
        .write_all(
            format!(
                "POST /add-checkpoint HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 512\r\nConnection: close\r\n\r\nold 0\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    slow_body_client.flush().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
    assert_eq!(
        rt.checkpoint_semaphore().available_permits(),
        initial_permits,
        "slow-body /add-checkpoint must not acquire commit semaphore permit before body completes"
    );
    drop(slow_body_client);

    // 2. 1-byte drip every 40ms (< io_timeout 120ms) must still be killed by overall deadline (240ms)
    let mut drip_client = tokio::net::TcpStream::connect(addr).await.unwrap();
    drip_client
        .write_all(b"POST /add-checkpoint HTTP/1.1\r\nHost: localhost\r\nX-Drip: ")
        .await
        .unwrap();
    let start = std::time::Instant::now();
    let mut closed = false;
    for _ in 0..15 {
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        if drip_client.write_all(b"a").await.is_err() {
            closed = true;
            break;
        }
        let mut probe = [0u8; 64];
        if let Ok(Ok(n)) = tokio::time::timeout(
            std::time::Duration::from_millis(5),
            drip_client.read(&mut probe),
        )
        .await
            && (n == 0 || String::from_utf8_lossy(&probe[..n]).contains("408"))
        {
            closed = true;
            break;
        }
    }
    assert!(
        closed,
        "1-byte Slowloris dripper must be disconnected by overall connection deadline"
    );
    assert!(
        start.elapsed() < std::time::Duration::from_millis(600),
        "Slowloris dripper stayed open too long: {:?}",
        start.elapsed()
    );
    let _ = shutdown_tx.send(());
}

#[test]
fn med19_serve_requires_state_file_or_explicit_ephemeral_state_flag() {
    let bin = env!("CARGO_BIN_EXE_kt-witness");
    let seed_b64 = BASE64.encode(&[0x55u8; 32]);
    let log_pk_b64 = BASE64.encode(
        &SigningKey::from_bytes(&[0x66u8; 32])
            .verifying_key()
            .to_bytes(),
    );

    let out = std::process::Command::new(bin)
        .args([
            "serve",
            "--name",
            "witness.test.example",
            "--log-origin",
            "elektrine.com/kt/v1",
            "--log-pubkey",
            &log_pk_b64,
        ])
        .env("KT_WITNESS_PRIVATE_KEY", &seed_b64)
        .env_remove("KT_WITNESS_STATE_FILE")
        .env_remove("KT_WITNESS_EPHEMERAL_STATE")
        .output()
        .expect("kt-witness serve should execute");

    assert!(
        !out.status.success(),
        "kt-witness serve without --state-file or --ephemeral-state must fail closed"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--ephemeral-state") && stderr.contains("--state-file"),
        "stderr must explain --state-file / --ephemeral-state requirement, got: {stderr}"
    );
}
