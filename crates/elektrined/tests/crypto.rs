use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use elektrined::crypto::b64::*;
use elektrined::crypto::envelope::{
    canonical_aad, envelope_v3_decrypt, envelope_v3_encrypt, padme_pad, padme_unpad,
};
use elektrined::crypto::kdf::{derive_account_key, derive_feature_subkey, derive_vault_kek};
use elektrined::crypto::kt::{
    KtError, TrustedWitness, c2sp_cosig_key_id, c2sp_key_id, cosignature_v1_signed_message,
    verify_checkpoint, verify_checkpoint_with_witnesses,
};
use elektrined::crypto::release_verify::{
    DEFAULT_RELEASE_PUBKEY_B64, ReleaseVerifyError, build_release_sums_signed_message,
    parse_ed25519_release_pubkey, verify_release_files, verify_sha256sums_signature,
};
use elektrined::crypto::srp::{
    G, N_LEN, SrpClientSession, get_rfc_n, i2osp, srp_k, srp_m1, srp_m2, srp_u, srp_verifier, srp_x,
};
use elektrined::crypto::vault::{WrappedDek, unwrap_mdk};
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

#[test]
fn padme_roundtrip() {
    let original = b"Confidential meeting discussion payload";
    let padded = padme_pad(original, 512);
    assert!(padded.len() >= 512);
    let unpadded = padme_unpad(&padded).unwrap();
    assert_eq!(unpadded, original);
}

#[test]
fn envelope_v3_roundtrip_and_aad_binding() {
    let mut key = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut key);

    let plaintext = b"Confidential email body data for local bridge unsealing.";
    let aad = serde_json::json!({
        "purpose": "email-headers",
        "rid": "msg-uuid-1234",
        "uid": 1,
        "v": 3
    });

    let envelope = envelope_v3_encrypt(&key, plaintext, &aad, Some(512)).unwrap();
    assert_eq!(envelope.version, 3);
    assert_eq!(envelope.algorithm, "AES-GCM");

    let ct_bytes = BASE64_STANDARD.decode(&envelope.ciphertext).unwrap();
    assert_eq!(ct_bytes.len(), 528);

    let decrypted = envelope_v3_decrypt(&key, &envelope, &aad).unwrap();
    assert_eq!(decrypted, plaintext);

    let forged_aad = serde_json::json!({
        "purpose": "email-headers",
        "rid": "forged-id",
        "uid": 1,
        "v": 3
    });
    assert!(envelope_v3_decrypt(&key, &envelope, &forged_aad).is_err());
}

#[test]
fn argon2id_and_subkey_derivation() {
    let password = "CorrectHorseBatteryStaple2026!";
    let mut salt = [0u8; 16];
    elektrined::crypto::b64::fill_csprng(&mut salt);

    let key1 = derive_account_key(password, &salt).unwrap();
    let key2 = derive_account_key(password, &salt).unwrap();
    assert_eq!(key1, key2);

    let mut other_salt = [0u8; 16];
    elektrined::crypto::b64::fill_csprng(&mut other_salt);
    let key3 = derive_account_key(password, &other_salt).unwrap();
    assert_ne!(key1, key3);

    let mut mdk = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);
    let email_key = derive_feature_subkey(&mdk, "email");
    let cal_key = derive_feature_subkey(&mdk, "calendar");
    let contacts_key = derive_feature_subkey(&mdk, "contacts");
    let soma_key = derive_feature_subkey(&mdk, "soma");
    let drive_key = derive_feature_subkey(&mdk, "drive");

    assert_ne!(email_key, cal_key);
    assert_ne!(cal_key, contacts_key);
    assert_ne!(contacts_key, drive_key);
    assert_ne!(contacts_key, soma_key);
    assert_ne!(drive_key, soma_key);
}

#[test]
fn vault_kek_and_mdk_unwrap() {
    let mut account_key = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut account_key);
    let kek = derive_vault_kek(&account_key);

    let mut mdk = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut mdk);

    let mut salt_bytes = [0u8; 16];
    elektrined::crypto::b64::fill_csprng(&mut salt_bytes);
    let salt_b64 = BASE64_STANDARD.encode(salt_bytes);

    let aad_val = serde_json::json!({
        "purpose": "account-key",
        "salt": salt_b64,
        "v": 3
    });
    let aad_bytes = canonical_aad(aad_val.as_object().unwrap());

    let cipher = Aes256Gcm::new_from_slice(&kek).unwrap();
    let mut iv = [0u8; 12];
    elektrined::crypto::b64::fill_csprng(&mut iv);
    let ct = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: &mdk,
                aad: &aad_bytes,
            },
        )
        .unwrap();

    let wrapped = WrappedDek {
        version: 3,
        algorithm: "AES-GCM".to_string(),
        kdf: "account-key".to_string(),
        salt: salt_b64,
        opaque_version: None,
        iv: BASE64_STANDARD.encode(iv),
        ciphertext: BASE64_STANDARD.encode(ct),
    };

    let unwrapped = unwrap_mdk(&kek, &wrapped).unwrap();
    assert_eq!(unwrapped, mdk);
}

#[test]
fn unwrap_mdk_supports_opaque_export_monarch_payload_without_salt() {
    let kek = [0x42u8; 32];
    let mdk = [0x99u8; 32];
    let iv = [0x11u8; 12];
    let aad = serde_json::to_vec(&serde_json::json!([
        "elektrine:vault-mdk",
        3,
        "opaque-export",
        2
    ]))
    .unwrap();
    let cipher = Aes256Gcm::new_from_slice(&kek).unwrap();
    let ct = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: &mdk,
                aad: &aad,
            },
        )
        .unwrap();

    let json = serde_json::json!({
        "version": 3,
        "algorithm": "AES-GCM",
        "kdf": "opaque-export",
        "opaque_version": 2,
        "iv": BASE64_STANDARD.encode(iv),
        "ciphertext": BASE64_STANDARD.encode(ct)
    });
    let wrapped: WrappedDek = serde_json::from_value(json).unwrap();
    assert_eq!(wrapped.salt, "");
    assert_eq!(wrapped.opaque_version, Some(2));
    assert_eq!(unwrap_mdk(&kek, &wrapped).unwrap(), mdk);
}

#[test]
fn c2sp_checkpoint_verify_and_forged_key_rejection() {
    let mut seed = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut seed);
    let signing_key = SigningKey::from_bytes(&seed);
    let pub_bytes = signing_key.verifying_key().to_bytes();

    let origin = "elektrine.com/kt/v1";
    let mut root_hash_bytes = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut root_hash_bytes);
    let root_hash_b64 = BASE64_STANDARD.encode(root_hash_bytes);

    let body = format!("{origin}\n42\n{root_hash_b64}\n");
    let key_id = c2sp_key_id(origin, &pub_bytes);
    let sig = signing_key.sign(body.as_bytes());

    let mut sig_blob = Vec::new();
    sig_blob.extend_from_slice(&key_id);
    sig_blob.extend_from_slice(&sig.to_bytes());
    let note_text = format!(
        "{body}\n\u{2014} {origin} {}\n",
        BASE64_STANDARD.encode(&sig_blob)
    );

    let verified = verify_checkpoint(&note_text, origin, &pub_bytes).unwrap();
    assert_eq!(verified.origin, origin);
    assert_eq!(verified.tree_size, 42);
    assert_eq!(verified.root_hash, root_hash_b64);

    let mut other_seed = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut other_seed);
    let other_pub = SigningKey::from_bytes(&other_seed)
        .verifying_key()
        .to_bytes();
    assert!(verify_checkpoint(&note_text, origin, &other_pub).is_err());

    let key_id_v4 = c2sp_cosig_key_id(origin, &pub_bytes);
    let mut sig_blob_v4 = Vec::new();
    sig_blob_v4.extend_from_slice(&key_id_v4);
    sig_blob_v4.extend_from_slice(&sig.to_bytes());
    let note_v4 = format!(
        "{body}\n\u{2014} {origin} {}\n",
        BASE64_STANDARD.encode(&sig_blob_v4)
    );
    let verified_v4 = verify_checkpoint(&note_v4, origin, &pub_bytes).unwrap();
    assert_eq!(verified_v4.tree_size, 42);
}

#[test]
fn witness_quorum_c2sp_v1_and_compact_timestamps_and_drift_bounds() {
    let origin = "elektrine.com/kt/v1";
    let now_ts: u64 = 1_763_200_000;

    let log_sk = SigningKey::from_bytes(&[11u8; 32]);
    let log_pk = log_sk.verifying_key().to_bytes();

    let w1_sk = SigningKey::from_bytes(&[21u8; 32]);
    let w1_pk = w1_sk.verifying_key().to_bytes();
    let w2_sk = SigningKey::from_bytes(&[22u8; 32]);
    let w2_pk = w2_sk.verifying_key().to_bytes();
    let w3_sk = SigningKey::from_bytes(&[23u8; 32]);
    let w3_pk = w3_sk.verifying_key().to_bytes();

    let root_b64 = BASE64_STANDARD.encode([0xABu8; 32]);
    let body = format!("{origin}\n1024\n{root_b64}\n");

    let log_kid = c2sp_cosig_key_id(origin, &log_pk);
    let log_sig = log_sk.sign(body.as_bytes());
    let mut log_raw = Vec::with_capacity(68);
    log_raw.extend_from_slice(&log_kid);
    log_raw.extend_from_slice(&log_sig.to_bytes());
    let log_line = format!("\u{2014} {origin} {}", BASE64_STANDARD.encode(&log_raw));

    let ts1 = now_ts - 120;
    let w1_msg = cosignature_v1_signed_message(&body, ts1);
    let w1_sig = w1_sk.sign(&w1_msg);
    let mut w1_raw = Vec::with_capacity(76);
    w1_raw.extend_from_slice(&c2sp_cosig_key_id("witness.alpha", &w1_pk));
    w1_raw.extend_from_slice(&ts1.to_be_bytes());
    w1_raw.extend_from_slice(&w1_sig.to_bytes());
    let w1_line = format!("\u{2014} witness.alpha {}", BASE64_STANDARD.encode(&w1_raw));

    let ts2 = now_ts + 300;
    let mut w2_msg = body.as_bytes().to_vec();
    w2_msg.extend_from_slice(&ts2.to_be_bytes());
    let w2_sig = w2_sk.sign(&w2_msg);
    let mut w2_raw = Vec::with_capacity(76);
    w2_raw.extend_from_slice(&c2sp_key_id("witness.beta", &w2_pk));
    w2_raw.extend_from_slice(&ts2.to_be_bytes());
    w2_raw.extend_from_slice(&w2_sig.to_bytes());
    let w2_line = format!("-- witness.beta {}", BASE64_STANDARD.encode(&w2_raw));

    let w3_sig = w3_sk.sign(body.as_bytes());
    let mut w3_raw = Vec::with_capacity(68);
    w3_raw.extend_from_slice(&c2sp_cosig_key_id("witness.gamma", &w3_pk));
    w3_raw.extend_from_slice(&w3_sig.to_bytes());
    let w3_line = format!("\u{2014} witness.gamma {}", BASE64_STANDARD.encode(&w3_raw));

    let trusted_witnesses = vec![
        TrustedWitness {
            name: "witness.alpha".to_string(),
            public_key: w1_pk,
        },
        TrustedWitness {
            name: "witness.beta".to_string(),
            public_key: w2_pk,
        },
        TrustedWitness {
            name: "witness.gamma".to_string(),
            public_key: w3_pk,
        },
    ];

    let full_note = format!("{body}\n{log_line}\n{w1_line}\n{w2_line}\n{w3_line}\n");
    let timeless_err = verify_checkpoint_with_witnesses(
        &full_note,
        origin,
        &log_pk,
        &trusted_witnesses,
        3,
        Some(now_ts),
    )
    .unwrap_err();
    assert_eq!(
        timeless_err,
        KtError::InsufficientWitnessQuorum {
            verified: 2,
            required: 3,
        }
    );

    let verified = verify_checkpoint_with_witnesses(
        &full_note,
        origin,
        &log_pk,
        &trusted_witnesses,
        2,
        Some(now_ts),
    )
    .unwrap();
    assert_eq!(verified.tree_size, 1024);
    assert_eq!(
        verified.verified_witnesses,
        vec!["witness.alpha".to_string(), "witness.beta".to_string()]
    );

    let dup_note = format!("{body}\n{log_line}\n{w1_line}\n{w1_line}\n");
    let dup_err = verify_checkpoint_with_witnesses(
        &dup_note,
        origin,
        &log_pk,
        &trusted_witnesses,
        2,
        Some(now_ts),
    )
    .unwrap_err();
    assert_eq!(
        dup_err,
        KtError::InsufficientWitnessQuorum {
            verified: 1,
            required: 2
        }
    );

    let future_ts = now_ts + 86_401;
    let future_sig = w1_sk.sign(&cosignature_v1_signed_message(&body, future_ts));
    let mut future_raw = Vec::with_capacity(76);
    future_raw.extend_from_slice(&c2sp_cosig_key_id("witness.alpha", &w1_pk));
    future_raw.extend_from_slice(&future_ts.to_be_bytes());
    future_raw.extend_from_slice(&future_sig.to_bytes());
    let future_line = format!(
        "\u{2014} witness.alpha {}",
        BASE64_STANDARD.encode(&future_raw)
    );

    let stale_ts = now_ts - (365 * 86_400 + 1);
    let stale_sig = w2_sk.sign(&cosignature_v1_signed_message(&body, stale_ts));
    let mut stale_raw = Vec::with_capacity(76);
    stale_raw.extend_from_slice(&c2sp_cosig_key_id("witness.beta", &w2_pk));
    stale_raw.extend_from_slice(&stale_ts.to_be_bytes());
    stale_raw.extend_from_slice(&stale_sig.to_bytes());
    let stale_line = format!(
        "\u{2014} witness.beta {}",
        BASE64_STANDARD.encode(&stale_raw)
    );

    let drifted_note = format!("{body}\n{log_line}\n{future_line}\n{stale_line}\n");
    let drift_err = verify_checkpoint_with_witnesses(
        &drifted_note,
        origin,
        &log_pk,
        &trusted_witnesses,
        1,
        Some(now_ts),
    )
    .unwrap_err();
    assert_eq!(
        drift_err,
        KtError::InsufficientWitnessQuorum {
            verified: 0,
            required: 1
        }
    );
}

#[test]
fn offline_release_verify_and_shell_scripts_roundtrip() {
    use std::process::Command;

    let weak_pk =
        parse_ed25519_release_pubkey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
    let dummy_sig = BASE64_STANDARD.encode([0u8; 64]);
    assert_eq!(
        verify_sha256sums_signature(b"00  elektrined\n", &dummy_sig, &weak_pk),
        Err(ReleaseVerifyError::InvalidPublicKeyPoint)
    );
    let default_pk = parse_ed25519_release_pubkey(DEFAULT_RELEASE_PUBKEY_B64).unwrap();
    assert_eq!(default_pk.len(), 32);
    let default_pq_pk = elektrined::crypto::release_verify::parse_mldsa65_release_pubkey(
        elektrined::crypto::release_verify::DEFAULT_RELEASE_PQ_PUBKEY_B64,
    )
    .unwrap();
    assert_eq!(
        default_pq_pk.len(),
        elektrined::crypto::release_verify::ML_DSA_65_PUBLIC_KEY_LEN
    );

    let rust_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let rust_pk = rust_sk.verifying_key().to_bytes();
    let sample_sums = format!(
        "{}  elektrined-linux-x86_64\n",
        Sha256::digest(b"sample-binary")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let rust_sig = rust_sk.sign(&build_release_sums_signed_message(sample_sums.as_bytes()));
    let rust_sig_b64 = BASE64_STANDARD.encode(rust_sig.to_bytes());
    verify_sha256sums_signature(sample_sums.as_bytes(), &rust_sig_b64, &rust_pk).unwrap();
    assert_eq!(
        verify_sha256sums_signature(b"tampered\n", &rust_sig_b64, &rust_pk),
        Err(ReleaseVerifyError::SignatureVerificationFailed)
    );

    let tmp_dir = std::env::temp_dir().join(format!(
        "elektrined-release-sign-test-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let rel_dir = tmp_dir.join("releases");
    std::fs::create_dir_all(&rel_dir).unwrap();

    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap_or_else(|| std::path::Path::new("."));
    let sign_script = repo_root.join("scripts/release/sign_elektrined_release.sh");
    let verify_script = repo_root.join("scripts/release/verify_elektrined_release.sh");
    if !sign_script.exists() || !verify_script.exists() {
        let _ = std::fs::remove_dir_all(&tmp_dir);
        return;
    }

    let key_pem = tmp_dir.join("offline-ed25519.pem");
    let gen_status = Command::new("openssl")
        .args(["genpkey", "-algorithm", "ed25519", "-out"])
        .arg(&key_pem)
        .status()
        .expect("openssl genpkey");
    assert!(gen_status.success());

    let bin_path = rel_dir.join("elektrined-macos-arm64");
    let src_path = rel_dir.join("elektrined-source.tar.gz");
    std::fs::write(&bin_path, b"compiled-elektrined-arm64-binary-payload").unwrap();
    std::fs::write(&src_path, b"vendored-elektrined-source-archive-bytes").unwrap();

    let sign_out = Command::new(&sign_script)
        .arg(&key_pem)
        .arg(&rel_dir)
        .output()
        .expect("run sign_elektrined_release.sh");
    assert!(
        sign_out.status.success(),
        "sign_elektrined_release.sh failed: {}",
        String::from_utf8_lossy(&sign_out.stderr)
    );

    let sums_path = rel_dir.join("SHA256SUMS");
    let sig_path = rel_dir.join("SHA256SUMS.sig");
    let pub_path = rel_dir.join("release-key.pub");
    let pub_b64 = std::fs::read_to_string(&pub_path)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(BASE64_STANDARD.decode(&pub_b64).unwrap().len(), 32);

    // HIGH-12: omitting SHA256SUMS.mldsa65.sig must fail closed by default!
    let missing_pq_err =
        verify_release_files(&sums_path, &sig_path, Some(&bin_path), Some(&pub_b64)).unwrap_err();
    assert!(
        matches!(
            missing_pq_err,
            ReleaseVerifyError::MissingPqSignature { .. }
        ),
        "expected MissingPqSignature when .mldsa65.sig is absent, got: {missing_pq_err:?}"
    );

    let verified = elektrined::crypto::release_verify::verify_release_files_with_policy(
        &sums_path,
        &sig_path,
        Some(&bin_path),
        Some(&pub_b64),
        None,
        None,
        true,
    )
    .unwrap();
    assert_eq!(verified.entries.len(), 2);
    assert!(verified.verified_artifact_sha256.is_some());
    assert!(!verified.pq_verified);
    elektrined::crypto::release_verify::verify_release_files_with_policy(
        &sums_path,
        &sig_path,
        Some(&src_path),
        Some(pub_path.to_str().unwrap()),
        None,
        None,
        true,
    )
    .unwrap();

    let sh_ok = Command::new(&verify_script)
        .arg(&pub_b64)
        .arg(&sums_path)
        .arg(&sig_path)
        .arg(&bin_path)
        .output()
        .expect("run verify_elektrined_release.sh");
    assert!(
        sh_ok.status.success(),
        "verify_elektrined_release.sh failed: {}",
        String::from_utf8_lossy(&sh_ok.stderr)
    );

    let sh_ok_file_key = Command::new(&verify_script)
        .arg(&pub_path)
        .arg(&sums_path)
        .arg(&sig_path)
        .arg(&src_path)
        .output()
        .unwrap();
    assert!(sh_ok_file_key.status.success());

    let bin_exe = env!("CARGO_BIN_EXE_elektrined");
    let cli_missing_pq = Command::new(bin_exe)
        .args(["verify-release", "--sums"])
        .arg(&sums_path)
        .arg("--sig")
        .arg(&sig_path)
        .arg("--file")
        .arg(&bin_path)
        .arg("--pubkey")
        .arg(&pub_b64)
        .output()
        .expect("run elektrined verify-release without PQ sig");
    assert!(
        !cli_missing_pq.status.success(),
        "CLI verify-release must fail closed without ML-DSA-65 signature unless --allow-classical-only is passed"
    );

    let cli_ok = Command::new(bin_exe)
        .args(["verify-release", "--allow-classical-only", "--sums"])
        .arg(&sums_path)
        .arg("--sig")
        .arg(&sig_path)
        .arg("--file")
        .arg(&bin_path)
        .arg("--pubkey")
        .arg(&pub_b64)
        .output()
        .expect("run elektrined verify-release");
    assert!(
        cli_ok.status.success(),
        "elektrined verify-release failed: {}",
        String::from_utf8_lossy(&cli_ok.stderr)
    );

    std::fs::write(&bin_path, b"corrupted-binary-payload").unwrap();
    let cli_tampered = Command::new(bin_exe)
        .args(["verify-release", "--allow-classical-only", "--sums"])
        .arg(&sums_path)
        .arg("--sig")
        .arg(&sig_path)
        .arg("--file")
        .arg(&bin_path)
        .arg("--pubkey")
        .arg(&pub_b64)
        .output()
        .unwrap();
    assert!(!cli_tampered.status.success());
    assert!(String::from_utf8_lossy(&cli_tampered.stderr).contains("SHA-256 mismatch"));

    let sh_tampered = Command::new(&verify_script)
        .arg(&pub_b64)
        .arg(&sums_path)
        .arg(&sig_path)
        .arg(&bin_path)
        .output()
        .unwrap();
    assert!(!sh_tampered.status.success());

    let pq_key_pem = tmp_dir.join("offline-mldsa65.pem");
    let pq_gen = Command::new("openssl")
        .args(["genpkey", "-algorithm", "ml-dsa-65", "-out"])
        .arg(&pq_key_pem)
        .status()
        .expect("openssl genpkey ml-dsa-65");
    if pq_gen.success() {
        let pq_rel_dir = tmp_dir.join("releases-pq");
        std::fs::create_dir_all(&pq_rel_dir).unwrap();
        let pq_bin_path = pq_rel_dir.join("elektrined-macos-arm64");
        std::fs::write(&pq_bin_path, b"hybrid-pq-verified-binary").unwrap();

        let sign_pq = Command::new(&sign_script)
            .arg("--pq-key")
            .arg(&pq_key_pem)
            .arg(&key_pem)
            .arg(&pq_rel_dir)
            .output()
            .expect("run sign_elektrined_release.sh with --pq-key");
        assert!(
            sign_pq.status.success(),
            "hybrid sign_elektrined_release.sh failed: {}",
            String::from_utf8_lossy(&sign_pq.stderr)
        );

        let pq_sums_path = pq_rel_dir.join("SHA256SUMS");
        let pq_ed_sig_path = pq_rel_dir.join("SHA256SUMS.sig");
        let pq_ed_pub_path = pq_rel_dir.join("release-key.pub");
        let pq_sig_path = pq_rel_dir.join("SHA256SUMS.mldsa65.sig");
        let pq_pub_path = pq_rel_dir.join("release-key.mldsa65.pub");
        assert!(pq_sig_path.is_file());
        assert!(pq_pub_path.is_file());

        let verified_hybrid = elektrined::crypto::release_verify::verify_release_files_hybrid(
            &pq_sums_path,
            &pq_ed_sig_path,
            Some(&pq_bin_path),
            Some(pq_ed_pub_path.to_str().unwrap()),
            Some(&pq_sig_path),
            Some(pq_pub_path.to_str().unwrap()),
        )
        .unwrap();
        assert!(verified_hybrid.pq_verified);
        assert!(verified_hybrid.verified_artifact_sha256.is_some());

        let cli_pq_ok = Command::new(bin_exe)
            .args(["verify-release", "--sums"])
            .arg(&pq_sums_path)
            .arg("--sig")
            .arg(&pq_ed_sig_path)
            .arg("--pq-sig")
            .arg(&pq_sig_path)
            .arg("--file")
            .arg(&pq_bin_path)
            .arg("--pubkey")
            .arg(&pq_ed_pub_path)
            .arg("--pq-pubkey")
            .arg(&pq_pub_path)
            .output()
            .unwrap();
        assert!(
            cli_pq_ok.status.success(),
            "hybrid CLI verify failed: {}",
            String::from_utf8_lossy(&cli_pq_ok.stderr)
        );
        assert!(String::from_utf8_lossy(&cli_pq_ok.stdout).contains("Ed25519 + ML-DSA-65"));

        let sh_pq_ok = Command::new(&verify_script)
            .arg("--pq-pubkey")
            .arg(&pq_pub_path)
            .arg("--pq-sig")
            .arg(&pq_sig_path)
            .arg(&pq_ed_pub_path)
            .arg(&pq_sums_path)
            .arg(&pq_ed_sig_path)
            .arg(&pq_bin_path)
            .output()
            .unwrap();
        assert!(
            sh_pq_ok.status.success(),
            "hybrid shell verify failed: {}",
            String::from_utf8_lossy(&sh_pq_ok.stderr)
        );
        assert!(String::from_utf8_lossy(&sh_pq_ok.stdout).contains("Ed25519 + ML-DSA-65"));

        let mut bad_pq_sig = BASE64_STANDARD
            .decode(std::fs::read_to_string(&pq_sig_path).unwrap().trim())
            .unwrap();
        bad_pq_sig[0] ^= 0xff;
        let bad_pq_sig_path = pq_rel_dir.join("SHA256SUMS.mldsa65.bad.sig");
        std::fs::write(&bad_pq_sig_path, BASE64_STANDARD.encode(&bad_pq_sig)).unwrap();

        let err = elektrined::crypto::release_verify::verify_release_files_hybrid(
            &pq_sums_path,
            &pq_ed_sig_path,
            Some(&pq_bin_path),
            Some(pq_ed_pub_path.to_str().unwrap()),
            Some(&bad_pq_sig_path),
            Some(pq_pub_path.to_str().unwrap()),
        )
        .unwrap_err();
        assert_eq!(err, ReleaseVerifyError::PqSignatureVerificationFailed);

        let sh_bad_pq = Command::new(&verify_script)
            .arg("--pq-pubkey")
            .arg(&pq_pub_path)
            .arg("--pq-sig")
            .arg(&bad_pq_sig_path)
            .arg(&pq_ed_pub_path)
            .arg(&pq_sums_path)
            .arg(&pq_ed_sig_path)
            .arg(&pq_bin_path)
            .output()
            .unwrap();
        assert!(!sh_bad_pq.status.success());
    }

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[test]
fn srp_mutual_handshake_and_wrong_password_rejection() {
    let n = get_rfc_n();
    assert_eq!(n.to_bytes_be().len(), N_LEN);

    let identity = "alex";
    let secret = "secret_hex_material";
    let mut salt = [0u8; 16];
    elektrined::crypto::b64::fill_csprng(&mut salt);

    let x = srp_x(identity, secret, &salt);
    let v = srp_verifier(&x, &n);

    let mut b_bytes = [0u8; 32];
    elektrined::crypto::b64::fill_csprng(&mut b_bytes);
    let b_secret = BigUint::from_bytes_be(&b_bytes);

    let k = srp_k(&n);
    let gb = BigUint::from(G).modpow(&b_secret, &n);
    let b_pub = (&k * &v + gb) % &n;

    let client = SrpClientSession::new(&n);
    let (m1_client, client_k_sess) = client
        .compute_proof(identity, secret, &salt, &b_pub, &n)
        .unwrap();

    let u = srp_u(&client.a_pub, &b_pub);
    let vu = v.modpow(&u, &n);
    let s_server = ((&client.a_pub * vu) % &n).modpow(&b_secret, &n);
    let k_digest = Sha256::digest(i2osp(&s_server, N_LEN));
    let mut server_k_sess = [0u8; 32];
    server_k_sess.copy_from_slice(&k_digest);

    assert_eq!(client_k_sess, server_k_sess);
    let m1_server = srp_m1(identity, &salt, &client.a_pub, &b_pub, &server_k_sess, &n);
    assert_eq!(m1_client, m1_server);
    assert_eq!(
        srp_m2(&client.a_pub, &m1_server, &server_k_sess),
        srp_m2(&client.a_pub, &m1_client, &client_k_sess)
    );

    let wrong_client = SrpClientSession::new(&n);
    let (m1_wrong, _) = wrong_client
        .compute_proof(identity, "wrong_secret", &salt, &b_pub, &n)
        .unwrap();
    let u_w = srp_u(&wrong_client.a_pub, &b_pub);
    let s_w = ((&wrong_client.a_pub * v.modpow(&u_w, &n)) % &n).modpow(&b_secret, &n);
    let k_w_digest = Sha256::digest(i2osp(&s_w, N_LEN));
    let mut server_k_w = [0u8; 32];
    server_k_w.copy_from_slice(&k_w_digest);
    let m1_expected = srp_m1(
        identity,
        &salt,
        &wrong_client.a_pub,
        &b_pub,
        &server_k_w,
        &n,
    );
    assert_ne!(m1_wrong, m1_expected);
}

#[test]
fn browser_pairing_ecdh_seal_and_tamper_rejection() {
    use elektrined::crypto::pairing::{
        BrowserPairingMaterial, compute_code_commit, compute_secret_hash, format_verification_code,
        seal_pairing_payload_for_daemon,
    };

    let mut material = BrowserPairingMaterial::generate().unwrap();
    assert_eq!(material.pairing_id.len(), 32);
    assert_eq!(material.pairing_secret.len(), 64);
    assert_eq!(
        material.secret_hash,
        compute_secret_hash(&material.pairing_secret)
    );
    assert_eq!(material.code_digits.len(), 6);
    assert_eq!(format_verification_code(&material.code_digits).len(), 7);
    assert_eq!(
        material.code_commit,
        compute_code_commit(
            &material.pairing_id,
            &material.public_key_b64,
            &material.code_digits
        )
    );

    let mdk = [0xA5u8; 32];
    let sealed = seal_pairing_payload_for_daemon(
        &material.pairing_id,
        &material.public_key_b64,
        &material.code_digits,
        Some(&mdk),
    )
    .unwrap();

    let unsealed = material.unseal_mdk(&sealed).unwrap();
    assert_eq!(unsealed, Some(mdk));
    assert_eq!(
        material.unseal_mdk(&sealed).unwrap_err(),
        "pairing_key_already_consumed"
    );

    let mut plain_material = BrowserPairingMaterial::generate().unwrap();
    let plain_sealed = seal_pairing_payload_for_daemon(
        &plain_material.pairing_id,
        &plain_material.public_key_b64,
        &plain_material.code_digits,
        None,
    )
    .unwrap();
    assert_eq!(plain_material.unseal_mdk(&plain_sealed).unwrap(), None);

    let mut wrong_code_material = BrowserPairingMaterial::generate().unwrap();
    let bad_code = if wrong_code_material.code_digits == "000000" {
        "999999"
    } else {
        "000000"
    };
    let bad_sealed = seal_pairing_payload_for_daemon(
        &wrong_code_material.pairing_id,
        &wrong_code_material.public_key_b64,
        bad_code,
        Some(&mdk),
    )
    .unwrap();
    assert_eq!(
        wrong_code_material.unseal_mdk(&bad_sealed).unwrap_err(),
        "pairing_unseal_decryption_failed"
    );
}

#[test]
fn matches_browser_account_key_and_vault_crypto_golden_vectors() {
    use elektrined::crypto::kdf::derive_srp_secret;

    let salt: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let password = "correct-horse-battery-staple";

    let account_key = derive_account_key(password, &salt).unwrap();
    let ak_hex: String = account_key.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        ak_hex,
        "13aa11b9fba7776f9649c8658c46301ff96021c39996c9bdd793377a71d8a791"
    );

    let srp_sec = derive_srp_secret(&account_key);
    assert_eq!(
        srp_sec,
        "99123f463fc812ea1bece1c0c083600d5a947b8a621282031c82b9a92199d105"
    );

    let kek = derive_vault_kek(&account_key);
    let kek_hex: String = kek.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        kek_hex,
        "9105a9089d10455b82da3f7d770f511169638079291694e9a1a9af9da4d551af"
    );

    let wrapped: WrappedDek = serde_json::from_value(serde_json::json!({
        "version": 3,
        "algorithm": "AES-GCM",
        "kdf": "account-key",
        "srp_version": 2,
        "salt": "AQIDBAUGBwgJCgsMDQ4PEA==",
        "iv": "stee+YG+scL0Q+xH",
        "ciphertext": "oP0KDErFVOnPAvd7bBz6C7Bz18fbi3+3K8dB+xgPO5WekAiYb5rOteLvTCDhiJbN"
    }))
    .unwrap();
    let mdk = unwrap_mdk(&kek, &wrapped).unwrap();
    let mut expected_mdk = [0u8; 32];
    for (i, byte) in expected_mdk.iter_mut().enumerate() {
        *byte = 0xa0 + (i as u8);
    }
    assert_eq!(mdk, expected_mdk);

    let email_subkey = derive_feature_subkey(&mdk, "email");
    let email_hex: String = email_subkey.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        email_hex,
        "6fe418ac17b7fd9448abf787bf1d7b8fa112740620526fd9a1433c82fc05bfff"
    );
}

#[test]
fn eld07_argon2id_kdf_floor_and_ceiling_bounds() {
    use elektrined::crypto::kdf::derive_account_key_with_params;

    let salt = [0x42u8; 16];
    let pw = "StrongPassphrase2026!";

    assert!(derive_account_key_with_params(pw, &salt, 19_455, 3, 1).is_err());
    assert!(derive_account_key_with_params(pw, &salt, 65_536, 1, 1).is_err());
    assert!(derive_account_key_with_params(pw, &salt, 65_536, 3, 0).is_err());

    assert!(derive_account_key_with_params(pw, &salt, 262_145, 3, 1).is_err());
    assert!(derive_account_key_with_params(pw, &salt, 65_536, 11, 1).is_err());
    assert!(derive_account_key_with_params(pw, &salt, 65_536, 3, 5).is_err());

    let floor_key = derive_account_key_with_params(pw, &salt, 19_456, 2, 1).unwrap();
    assert_ne!(floor_key, [0u8; 32]);
}

#[test]
fn eld06_rfc6962_merkle_inclusion_proof_and_kt_leaf_verification() {
    use elektrined::crypto::kt::{
        KT_KIND_PQKEM, build_kt_leaf, compute_pqkem_kt_fingerprint,
        rfc6962_audit_path_from_leaf_hashes, rfc6962_leaf_hash, rfc6962_root_from_leaf_hashes,
        verify_inclusion_proof, verify_kt_leaf,
    };

    let (fp, _fp_str) = compute_pqkem_kt_fingerprint(&[0x11u8; 32], &[0x22u8; 1184]);

    for tree_size in [1usize, 2, 3, 5, 7] {
        let mut leaves = Vec::new();
        let mut leaf_hashes = Vec::new();
        for idx in 0..tree_size {
            let addr = format!("user{idx}@elektrine.com");
            let mut cur_fp = fp;
            cur_fp[0] ^= idx as u8;
            let leaf = build_kt_leaf(
                &addr,
                KT_KIND_PQKEM,
                &cur_fp,
                1_763_200_000_000 + idx as u64,
            );
            leaf_hashes.push(rfc6962_leaf_hash(&leaf));
            leaves.push((addr, cur_fp, leaf));
        }
        let root = rfc6962_root_from_leaf_hashes(&leaf_hashes);

        for (idx, (addr, cur_fp, leaf)) in leaves.iter().enumerate() {
            verify_kt_leaf(leaf, addr, KT_KIND_PQKEM, cur_fp).unwrap();
            assert!(matches!(
                verify_kt_leaf(leaf, "wrong@elektrine.com", KT_KIND_PQKEM, cur_fp),
                Err(KtError::LeafMismatch)
            ));
            let mut wrong_fp = *cur_fp;
            wrong_fp[31] ^= 0xFF;
            assert!(matches!(
                verify_kt_leaf(leaf, addr, KT_KIND_PQKEM, &wrong_fp),
                Err(KtError::LeafMismatch)
            ));

            let raw_path = rfc6962_audit_path_from_leaf_hashes(&leaf_hashes, idx);
            let path: Vec<String> = raw_path.iter().map(|h| BASE64_STANDARD.encode(h)).collect();
            let root_b64 = BASE64_STANDARD.encode(root);
            let lh = rfc6962_leaf_hash(leaf);
            verify_inclusion_proof(&lh, idx as u64, tree_size as u64, &path, &root_b64).unwrap();

            let mut bad_root = root;
            bad_root[0] ^= 1;
            let bad_root_b64 = BASE64_STANDARD.encode(bad_root);
            assert!(matches!(
                verify_inclusion_proof(&lh, idx as u64, tree_size as u64, &path, &bad_root_b64),
                Err(KtError::InclusionProofInvalid)
            ));

            assert!(matches!(
                verify_inclusion_proof(&lh, tree_size as u64, tree_size as u64, &path, &root_b64),
                Err(KtError::InclusionProofInvalid)
            ));

            if !raw_path.is_empty() {
                let mut bad_raw = raw_path.clone();
                bad_raw[0][0] ^= 0x80;
                let bad_path: Vec<String> =
                    bad_raw.iter().map(|h| BASE64_STANDARD.encode(h)).collect();
                assert!(matches!(
                    verify_inclusion_proof(&lh, idx as u64, tree_size as u64, &bad_path, &root_b64),
                    Err(KtError::InclusionProofInvalid)
                ));
            }

            let mut extra_path = path.clone();
            extra_path.push(BASE64_STANDARD.encode([0xAAu8; 32]));
            assert!(matches!(
                verify_inclusion_proof(&lh, idx as u64, tree_size as u64, &extra_path, &root_b64),
                Err(KtError::InclusionProofInvalid)
            ));
        }
    }
}

#[test]
fn unseal_bundle_carries_monarch_username_and_unseal_mdk_delegates() {
    use elektrined::crypto::pairing::{
        BrowserPairingMaterial, seal_pairing_bundle_for_daemon, seal_pairing_payload_for_daemon,
    };

    let mdk = [0x5Au8; 32];

    let mut mat = BrowserPairingMaterial::generate().unwrap();
    let sealed = seal_pairing_bundle_for_daemon(
        &mat.pairing_id,
        &mat.public_key_b64,
        &mat.code_digits,
        Some(&mdk),
        Some("  monarch_alice  "),
    )
    .unwrap();
    let bundle = mat.unseal_bundle(&sealed).unwrap();
    assert_eq!(bundle.mdk, Some(mdk));
    assert_eq!(bundle.username.as_deref(), Some("monarch_alice"));

    let mut legacy_mat = BrowserPairingMaterial::generate().unwrap();
    let legacy_sealed = seal_pairing_payload_for_daemon(
        &legacy_mat.pairing_id,
        &legacy_mat.public_key_b64,
        &legacy_mat.code_digits,
        Some(&mdk),
    )
    .unwrap();
    let legacy_bundle = legacy_mat.unseal_bundle(&legacy_sealed).unwrap();
    assert_eq!(legacy_bundle.mdk, Some(mdk));
    assert_eq!(legacy_bundle.username, None);

    let mut compat_mat = BrowserPairingMaterial::generate().unwrap();
    let compat_sealed = seal_pairing_bundle_for_daemon(
        &compat_mat.pairing_id,
        &compat_mat.public_key_b64,
        &compat_mat.code_digits,
        Some(&mdk),
        Some("monarch_bob"),
    )
    .unwrap();
    assert_eq!(compat_mat.unseal_mdk(&compat_sealed).unwrap(), Some(mdk));
}

#[test]
fn decrypt_monarch_identity_username_decrypts_js_envelope_and_rejects_tampering() {
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit, Payload},
    };
    use elektrined::crypto::b64::BASE64_STANDARD;
    use elektrined::crypto::kdf::derive_feature_subkey;
    use elektrined::crypto::vault::decrypt_monarch_identity_username;

    let mdk = [0x3Cu8; 32];
    let subkey = derive_feature_subkey(&mdk, "monarch_identity");
    let cipher = Aes256Gcm::new_from_slice(&subkey).unwrap();
    let iv = [0x11u8; 12];
    let aad =
        b"{\"algorithm\":\"AES-GCM\",\"kdf\":\"master\",\"purpose\":\"elektrine-monarch-identity-v1\",\"version\":1}";
    let plaintext = br#"{"username":"  Monarch_Sovereign ","domains":["elektrine.com"]}"#;
    let ciphertext = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: plaintext.as_slice(),
                aad: aad.as_slice(),
            },
        )
        .unwrap();

    let env_unsorted_aad = serde_json::json!({
        "version": 1,
        "algorithm": "AES-GCM",
        "kdf": "master",
        "aad_context": {
            "version": 1,
            "purpose": "elektrine-monarch-identity-v1",
            "kdf": "master",
            "algorithm": "AES-GCM"
        },
        "iv": BASE64_STANDARD.encode(iv),
        "ciphertext": BASE64_STANDARD.encode(&ciphertext),
    });
    assert_eq!(
        decrypt_monarch_identity_username(&mdk, &env_unsorted_aad).as_deref(),
        Some("monarch_sovereign")
    );

    let env_default_aad = serde_json::json!({
        "version": 1,
        "iv": BASE64_STANDARD.encode(iv),
        "ciphertext": BASE64_STANDARD.encode(&ciphertext),
    });
    assert_eq!(
        decrypt_monarch_identity_username(&mdk, &env_default_aad).as_deref(),
        Some("monarch_sovereign")
    );

    let env_str = serde_json::Value::String(env_unsorted_aad.to_string());
    assert_eq!(
        decrypt_monarch_identity_username(&mdk, &env_str).as_deref(),
        Some("monarch_sovereign")
    );

    let wrong_mdk = [0x99u8; 32];
    assert_eq!(
        decrypt_monarch_identity_username(&wrong_mdk, &env_unsorted_aad),
        None
    );

    let env_bad_aad = serde_json::json!({
        "version": 1,
        "aad_context": {
            "algorithm": "AES-GCM",
            "kdf": "master",
            "purpose": "wrong-purpose",
            "version": 1
        },
        "iv": BASE64_STANDARD.encode(iv),
        "ciphertext": BASE64_STANDARD.encode(&ciphertext),
    });
    assert_eq!(decrypt_monarch_identity_username(&mdk, &env_bad_aad), None);
}

#[test]
fn srp_biguint_and_client_session_zeroize_clears_secret_state() {
    use elektrined::crypto::srp::zeroize_biguint;
    use zeroize::Zeroize;

    let mut secret = BigUint::from_bytes_be(&[0xABu8; 32]);
    assert!(secret.bits() > 0);
    zeroize_biguint(&mut secret);
    assert_eq!(secret, BigUint::from(0u32));
    assert_eq!(secret.bits(), 0);

    let n = get_rfc_n();
    let mut client = SrpClientSession::new(&n);
    let salt = [0x11u8; 16];
    let b_pub = BigUint::from(G).modpow(&BigUint::from(12345u64), &n);

    let (m1_before, k_before) = client
        .compute_proof("alice", "pw", &salt, &b_pub, &n)
        .unwrap();

    client.zeroize();

    let (m1_after, k_after) = client
        .compute_proof("alice", "pw", &salt, &b_pub, &n)
        .unwrap();
    assert_ne!(
        (m1_before, k_before),
        (m1_after, k_after),
        "zeroizing SrpClientSession must clear a_priv so subsequent proofs no longer match"
    );
}
