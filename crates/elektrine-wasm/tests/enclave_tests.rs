use elektrine_core::{
    CAS_CHUNK_LEN, CAS_CHUNK_MAX_PAYLOAD_LEN, HYBRID_BODY_MAX_PAYLOAD_LEN,
    HYBRID_CHAT_MAX_PAYLOAD_LEN, HYBRID_HEADER_MAX_PAYLOAD_LEN, KeyEpoch, MasterVaultKey,
    PrivacyPassChallenge, VoucherPurpose, blind_privacy_pass_voucher,
    blind_sign_privacy_pass_voucher, compute_franking_stamp, unblind_privacy_pass_voucher,
    verify_privacy_pass_voucher,
};
use elektrine_wasm::crypto_bridge::*;
use elektrine_wasm::fts5::*;
use elektrine_wasm::session::*;
use elektrine_wasm::worker::*;
use elektrine_wasm::*;
use rsa::pkcs8::EncodePublicKey;
use rsa::{PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use uuid::Uuid;

static TEST_DISPATCH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct TestRng(u64);

impl rsa::rand_core::TryRng for TestRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Ok((self.0 >> 32) as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dst.chunks_mut(8) {
            let n = self.try_next_u64().unwrap();
            let bytes = n.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for TestRng {}

#[test]
fn test_version_and_init() {
    assert!(!version().is_empty());
    init_enclave();
}

#[test]
fn test_session_lifecycle_and_zeroization() {
    let mut session = EnclaveSession::new();
    assert!(session.is_locked());
    let st = session.status(1000);
    assert!(st.locked);
    assert_eq!(st.auto_lock_timeout_ms, 900_000);

    let account_uuid = [0x42u8; 16];
    let mut raw_mvk = [0x99u8; 32];

    let unlock_st = session
        .unlock_raw(&account_uuid, &mut raw_mvk, 1, 1000)
        .expect("unlock raw");
    assert_eq!(raw_mvk, [0u8; 32], "unlock_raw must zeroize caller buffer");
    assert!(!unlock_st.locked);
    assert_eq!(unlock_st.custody.as_deref(), Some("Mode1"));
    assert_eq!(unlock_st.active_epoch, Some(1));

    session.set_auto_lock_timeout_ms(50);
    assert!(!session.check_auto_lock(1020));
    assert!(session.check_auto_lock(1100));
    assert!(session.is_locked());

    let mut raw_mvk_2 = [0xAAu8; 32];
    session
        .unlock_raw(&account_uuid, &mut raw_mvk_2, 2, 2000)
        .expect("re-unlock raw");
    assert!(!session.is_locked());
    session.lock();
    assert!(session.is_locked());
}

#[test]
fn test_uniform_blob_hybrid_sealing_and_exact_boundaries() {
    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pk_bundle, sk_bundle) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pk_b64 = encode_base64(&pk_bundle.to_bytes());

    let max_header_payload = vec![0x11u8; HYBRID_HEADER_MAX_PAYLOAD_LEN];
    let header_b64 = seal_header_hybrid(&pk_b64, &max_header_payload, Some(b"header-aad")).unwrap();
    let raw_header = decode_base64(&header_b64).unwrap();
    assert_eq!(raw_header.len(), 2048);
    let unsealed_header =
        unseal_header_hybrid(&sk_bundle, &header_b64, Some(b"header-aad")).unwrap();
    assert_eq!(unsealed_header.as_slice(), max_header_payload.as_slice());

    let overflow_header_payload = vec![0x11u8; HYBRID_HEADER_MAX_PAYLOAD_LEN + 1];
    let err_header = seal_header_hybrid(&pk_b64, &overflow_header_payload, None);
    assert!(err_header.is_err());
    assert_eq!(err_header.unwrap_err().error_code(), "PayloadTooLarge");

    let empty_header_b64 = seal_header_hybrid(&pk_b64, b"", None).unwrap();
    let unsealed_empty = unseal_header_hybrid(&sk_bundle, &empty_header_b64, None).unwrap();
    assert!(unsealed_empty.is_empty());

    let max_body_payload = vec![0x22u8; HYBRID_BODY_MAX_PAYLOAD_LEN];
    let body_b64 = seal_body_hybrid(&pk_b64, &max_body_payload, Some(b"body-aad")).unwrap();
    let raw_body = decode_base64(&body_b64).unwrap();
    assert_eq!(raw_body.len(), 65536);
    let unsealed_body = unseal_body_hybrid(&sk_bundle, &body_b64, Some(b"body-aad")).unwrap();
    assert_eq!(unsealed_body.as_slice(), max_body_payload.as_slice());

    let overflow_body_payload = vec![0x22u8; HYBRID_BODY_MAX_PAYLOAD_LEN + 1];
    let err_body = seal_body_hybrid(&pk_b64, &overflow_body_payload, None);
    assert!(err_body.is_err());
    assert_eq!(err_body.unwrap_err().error_code(), "PayloadTooLarge");

    let max_chat_payload = vec![0x33u8; HYBRID_CHAT_MAX_PAYLOAD_LEN];
    let chat_b64 = seal_chat_hybrid(&pk_b64, &max_chat_payload, None).unwrap();
    let raw_chat = decode_base64(&chat_b64).unwrap();
    assert_eq!(raw_chat.len(), 4096);
    let unsealed_chat = unseal_chat_hybrid(&sk_bundle, &chat_b64, None).unwrap();
    assert_eq!(unsealed_chat.as_slice(), max_chat_payload.as_slice());

    let overflow_chat_payload = vec![0x33u8; HYBRID_CHAT_MAX_PAYLOAD_LEN + 1];
    let err_chat = seal_chat_hybrid(&pk_b64, &overflow_chat_payload, None);
    assert!(err_chat.is_err());
    assert_eq!(err_chat.unwrap_err().error_code(), "PayloadTooLarge");

    let cas_seed = [0x44u8; 32];
    let acc_uuid = [0x55u8; 16];
    let chunk_id = [0x66u8; 16];
    let max_cas_payload = vec![0x77u8; CAS_CHUNK_MAX_PAYLOAD_LEN];

    let (cas_b64, digest_hex) =
        seal_cas_chunk(1, &cas_seed, &acc_uuid, &chunk_id, 0, &max_cas_payload).unwrap();
    let raw_cas = decode_base64(&cas_b64).unwrap();
    assert_eq!(raw_cas.len(), CAS_CHUNK_LEN);
    assert_eq!(digest_hex, encode_hex(blake3::hash(&raw_cas).as_bytes()));

    let unsealed_cas = unseal_cas_chunk(&cas_seed, &acc_uuid, &chunk_id, 0, &cas_b64).unwrap();
    assert_eq!(unsealed_cas.as_slice(), max_cas_payload.as_slice());

    let overflow_cas = vec![0x77u8; CAS_CHUNK_MAX_PAYLOAD_LEN + 1];
    let err_cas = seal_cas_chunk(1, &cas_seed, &acc_uuid, &chunk_id, 0, &overflow_cas);
    assert!(err_cas.is_err());
    assert_eq!(err_cas.unwrap_err().error_code(), "PayloadTooLarge");
}

#[test]
fn test_tampering_detection_and_aad_binding() {
    let mvk = MasterVaultKey::generate().unwrap();
    let (pk_bundle, sk_bundle) = mvk
        .derive_epoch_kem_keypair(KeyEpoch::new(1).unwrap())
        .unwrap();
    let pk_b64 = encode_base64(&pk_bundle.to_bytes());

    let payload = b"sensitive payload for integrity verification";
    let blob_b64 = seal_header_hybrid(&pk_b64, payload, Some(b"auth-context")).unwrap();

    let aad_mismatch = unseal_header_hybrid(&sk_bundle, &blob_b64, Some(b"tampered-context"));
    assert!(aad_mismatch.is_err());
    assert_eq!(aad_mismatch.unwrap_err().error_code(), "AeadOpenFailed");

    let mut raw_blob = decode_base64(&blob_b64).unwrap();
    raw_blob[1200] ^= 0x01;
    let corrupted_b64 = encode_base64(&raw_blob);
    let bit_flip_err = unseal_header_hybrid(&sk_bundle, &corrupted_b64, Some(b"auth-context"));
    assert!(bit_flip_err.is_err());
    assert_eq!(bit_flip_err.unwrap_err().error_code(), "AeadOpenFailed");

    let cas_seed = [0x12u8; 32];
    let acc_uuid = [0x34u8; 16];
    let chunk_id = [0x56u8; 16];
    let (chunk_b64, _) = seal_cas_chunk(1, &cas_seed, &acc_uuid, &chunk_id, 0, payload).unwrap();

    let idx_mismatch = unseal_cas_chunk(&cas_seed, &acc_uuid, &chunk_id, 1, &chunk_b64);
    assert!(idx_mismatch.is_err());
    assert_eq!(idx_mismatch.unwrap_err().error_code(), "AeadOpenFailed");

    let wrong_uuid = [0x99u8; 16];
    let uuid_mismatch = unseal_cas_chunk(&cas_seed, &wrong_uuid, &chunk_id, 0, &chunk_b64);
    assert!(uuid_mismatch.is_err());
    assert_eq!(uuid_mismatch.unwrap_err().error_code(), "AeadOpenFailed");
}

#[test]
fn test_sqlite_wasm_fts5_query_builder() {
    let query_dto = build_fts5_query("security protocol", "all", Some(25)).unwrap();
    assert!(query_dto.sql.contains("ORDER BY rank"));
    assert!(query_dto.fts_match_expr.contains("\"security\"*"));
    assert_eq!(query_dto.limit, 25);
    assert_eq!(query_dto.scope_param, None);

    let mail_query = build_fts5_query("invoice urgent", "mail", None).unwrap();
    assert_eq!(mail_query.scope_param.as_deref(), Some("mail"));
    assert_eq!(mail_query.limit, 50);

    let chat_query = build_fts5_query("app:chat secret rendezvous", "all", Some(10)).unwrap();
    assert_eq!(chat_query.scope_param.as_deref(), Some("chat"));
    assert_eq!(chat_query.limit, 10);

    let bad_scope = build_fts5_query("query", "invalid_scope", None);
    assert!(bad_scope.is_err());
    assert_eq!(bad_scope.unwrap_err().error_code(), "InvalidPayload");

    let empty_q = build_fts5_query("   ", "all", None);
    assert!(empty_q.is_err());
    assert_eq!(empty_q.unwrap_err().error_code(), "InvalidPayload");
}

#[test]
fn test_privacypass_blind_vouchers() {
    let mut rng = TestRng(0x8543_9248_1092_4821);
    let issuer_sk = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    let issuer_pk = RsaPublicKey::from(&issuer_sk);
    let pk_der = issuer_pk.to_public_key_der().unwrap().as_bytes().to_vec();
    let _pk_b64 = encode_base64(&pk_der);

    let mut session = EnclaveSession::new();
    let challenge = PrivacyPassChallenge::generate(20261112, VoucherPurpose::MaidVpnExit).unwrap();
    let (blind_req, state) = blind_privacy_pass_voucher(&issuer_pk, &challenge).unwrap();

    let state_id = Uuid::new_v4().to_string();
    let issuer_fp = rsa_public_key_fingerprint(&issuer_pk).unwrap();
    session.store_blinding_state(state_id.clone(), state, challenge.clone(), issuer_fp, 1_000);

    let blind_resp = blind_sign_privacy_pass_voucher(&issuer_sk, &blind_req).unwrap();

    let (stored_state, stored_chal, stored_fp) = session.take_blinding_state(&state_id).unwrap();
    assert_eq!(stored_fp, issuer_fp);
    let unblinded =
        unblind_privacy_pass_voucher(&issuer_pk, &stored_chal, stored_state, &blind_resp).unwrap();

    let nullifier = verify_privacy_pass_voucher(
        &issuer_pk,
        &unblinded,
        20261112,
        VoucherPurpose::MaidVpnExit,
    )
    .unwrap();
    assert_eq!(nullifier, unblinded.replay_nullifier_sha256());

    let purpose_mismatch = verify_privacy_pass_voucher(
        &issuer_pk,
        &unblinded,
        20261112,
        VoucherPurpose::OutboundSmtpQuota,
    );
    assert!(purpose_mismatch.is_err());
}

#[test]
fn test_franking_stamps() {
    let server_key = [0x5Au8; 32];
    let origin_hash = [0x7Bu8; 32];
    let payload = b"Hello Elektrine, this is a franked test message!";

    let stamp = compute_franking_stamp(&server_key, &origin_hash, payload);
    assert!(verify_franking(&server_key, &origin_hash, payload, &stamp));
    assert!(verify_franking_commitment(payload, &stamp.payload_blake3));

    let tampered_payload = b"Hello Elektrine, this is a modified test message!";
    assert!(!verify_franking(
        &server_key,
        &origin_hash,
        tampered_payload,
        &stamp
    ));
    assert!(!verify_franking_commitment(
        tampered_payload,
        &stamp.payload_blake3
    ));

    let wrong_origin = [0x00u8; 32];
    assert!(!verify_franking(
        &server_key,
        &wrong_origin,
        payload,
        &stamp
    ));

    let wrong_key = [0xFFu8; 32];
    assert!(!verify_franking(&wrong_key, &origin_hash, payload, &stamp));
}

#[test]
fn test_worker_json_rpc_dispatcher_end_to_end() {
    let _lock = TEST_DISPATCH_LOCK.lock().unwrap();

    let res_json = dispatch_enclave_rpc("not valid json");
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "InvalidJson");

    for removed in [
        "nonexistent_command",
        "unlock_passphrase",
        "unlock_webauthn_prf",
        "unlock_recovery_seed",
        "upgrade_sovereign",
        "compute_franking",
        "encode_burner",
        "decode_burner",
    ] {
        let req = serde_json::json!({ "id": "1", "cmd": removed, "payload": {} });
        let res_json = dispatch_enclave_rpc(&req.to_string());
        let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
        assert_eq!(res["ok"], false, "Expected {removed} to be rejected");
        assert_eq!(res["code"], "UnknownCommand");
    }

    let _ = dispatch_enclave_rpc(r#"{"id":"2","cmd":"lock","payload":{}}"#);
    let res_json = dispatch_enclave_rpc(r#"{"id":"3","cmd":"status","payload":{}}"#);
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["locked"], true);

    let account_uuid = [0x11u8; 16];
    let raw_mvk = [0x22u8; 32];
    let unlock_req = serde_json::json!({
        "id": "4",
        "cmd": "unlock_raw",
        "payload": {
            "account_uuid": format_uuid(&account_uuid),
            "mvk_b64": encode_base64(&raw_mvk),
            "epoch": 1
        }
    });
    let res_json = dispatch_enclave_rpc(&unlock_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["status"], "unlocked");
    assert_eq!(res["data"]["custody"], "Mode1");

    let pub_req = serde_json::json!({
        "id": "5",
        "cmd": "get_public_bundle",
        "payload": { "epoch": 1 }
    });
    let res_json = dispatch_enclave_rpc(&pub_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    let recipient_bundle_b64 = res["data"]["public_bundle"].as_str().unwrap().to_string();
    assert!(!recipient_bundle_b64.is_empty());

    let pub_req_257 = serde_json::json!({
        "id": "5_bounds_257",
        "cmd": "get_public_bundle",
        "payload": { "epoch": 257 }
    });
    let res_257: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&pub_req_257.to_string())).unwrap();
    assert_eq!(res_257["ok"], false);
    assert_eq!(res_257["code"], "InvalidKeyEpoch");

    let pub_req_0 = serde_json::json!({
        "id": "5_bounds_0",
        "cmd": "get_public_bundle",
        "payload": { "epoch": 0 }
    });
    let res_0: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&pub_req_0.to_string())).unwrap();
    assert_eq!(res_0["ok"], false);
    assert_eq!(res_0["code"], "InvalidKeyEpoch");

    let seal_hdr_req = serde_json::json!({
        "id": "6",
        "cmd": "seal_header_hybrid",
        "payload": {
            "recipient_bundle": recipient_bundle_b64,
            "plaintext": "Secret Subject Header via JSON-RPC",
            "aad": "email-aad"
        }
    });
    let res_json = dispatch_enclave_rpc(&seal_hdr_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["len"], 2048);
    let header_blob_b64 = res["data"]["blob"].as_str().unwrap().to_string();

    let unseal_hdr_req = serde_json::json!({
        "id": "7",
        "cmd": "unseal_header_hybrid",
        "payload": {
            "blob": header_blob_b64,
            "aad": "email-aad"
        }
    });
    let res_json = dispatch_enclave_rpc(&unseal_hdr_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(
        res["data"]["plaintext"],
        "Secret Subject Header via JSON-RPC"
    );

    for (idx, word) in ["AAAA", "Test", "Data", "1234"].iter().enumerate() {
        let seal_req = serde_json::json!({
            "id": format!("seal_word_{idx}"),
            "cmd": "seal_header_hybrid",
            "payload": {
                "recipient_bundle": recipient_bundle_b64,
                "plaintext": word
            }
        });
        let s_res: serde_json::Value =
            serde_json::from_str(&dispatch_enclave_rpc(&seal_req.to_string())).unwrap();
        assert_eq!(s_res["ok"], true);
        let blob = s_res["data"]["blob"].as_str().unwrap();

        let unseal_req = serde_json::json!({
            "id": format!("unseal_word_{idx}"),
            "cmd": "unseal_header_hybrid",
            "payload": { "blob": blob }
        });
        let u_res: serde_json::Value =
            serde_json::from_str(&dispatch_enclave_rpc(&unseal_req.to_string())).unwrap();
        assert_eq!(u_res["ok"], true);
        assert_eq!(
            u_res["data"]["plaintext"], *word,
            "Plaintext word '{}' must not be corrupted on unseal",
            word
        );
    }

    let seal_chat_req = serde_json::json!({
        "id": "8",
        "cmd": "seal_chat_hybrid",
        "payload": {
            "recipient_bundle": recipient_bundle_b64,
            "plaintext": "Direct E2EE Chat Message"
        }
    });
    let res_json = dispatch_enclave_rpc(&seal_chat_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["len"], 4096);
    let chat_frame_b64 = res["data"]["frame"].as_str().unwrap().to_string();

    let unseal_chat_req = serde_json::json!({
        "id": "9",
        "cmd": "unseal_chat_hybrid",
        "payload": {
            "frame": chat_frame_b64
        }
    });
    let res_json = dispatch_enclave_rpc(&unseal_chat_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["plaintext"], "Direct E2EE Chat Message");

    let cas_seed = [0x55u8; 32];
    let chunk_uuid = [0x77u8; 16];
    let chunk_data = vec![0x33u8; 1000];

    let seal_cas_req = serde_json::json!({
        "id": "10",
        "cmd": "seal_cas_chunk",
        "payload": {
            "epoch": 1,
            "cas_master_seed": encode_hex(&cas_seed),
            "account_uuid": format_uuid(&account_uuid),
            "chunk_id": format_uuid(&chunk_uuid),
            "chunk_index": 0,
            "plaintext": encode_base64(&chunk_data)
        }
    });
    let res_json = dispatch_enclave_rpc(&seal_cas_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["len"], 1048576);
    let cas_chunk_b64 = res["data"]["chunk"].as_str().unwrap().to_string();

    let bad_cas_req = serde_json::json!({
        "id": "10_bounds_257",
        "cmd": "seal_cas_chunk",
        "payload": {
            "epoch": 257,
            "cas_master_seed": encode_hex(&cas_seed),
            "account_uuid": format_uuid(&account_uuid),
            "chunk_id": format_uuid(&chunk_uuid),
            "chunk_index": 0,
            "plaintext": encode_base64(&chunk_data)
        }
    });
    let bad_cas_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&bad_cas_req.to_string())).unwrap();
    assert_eq!(bad_cas_res["ok"], false);
    assert_eq!(bad_cas_res["code"], "InvalidKeyEpoch");

    let unseal_cas_req = serde_json::json!({
        "id": "11",
        "cmd": "unseal_cas_chunk",
        "payload": {
            "cas_master_seed": encode_hex(&cas_seed),
            "account_uuid": format_uuid(&account_uuid),
            "chunk_id": format_uuid(&chunk_uuid),
            "chunk_index": 0,
            "chunk": cas_chunk_b64
        }
    });
    let res_json = dispatch_enclave_rpc(&unseal_cas_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    let unsealed_chunk_bytes = decode_base64(res["data"]["plaintext"].as_str().unwrap()).unwrap();
    assert_eq!(unsealed_chunk_bytes, chunk_data);

    let fts_req = serde_json::json!({
        "id": "12",
        "cmd": "build_fts5_query",
        "payload": {
            "query": "financial statements",
            "scope": "mail",
            "limit": 15
        }
    });
    let res_json = dispatch_enclave_rpc(&fts_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert!(
        res["data"]["sql"]
            .as_str()
            .unwrap()
            .contains("FROM vault_fts")
    );

    let stamp = compute_franking_stamp(
        &[0x11u8; 32],
        &[0x22u8; 32],
        b"Abusive content report testing",
    );
    let stamp_json = serde_json::json!({
        "payload_blake3": encode_hex(&stamp.payload_blake3),
        "server_hmac_sha256": encode_hex(&stamp.server_hmac_sha256)
    });

    let verify_req = serde_json::json!({
        "id": "14",
        "cmd": "verify_franking",
        "payload": {
            "server_hmac_key": encode_hex(&[0x11u8; 32]),
            "sender_origin_hash": encode_hex(&[0x22u8; 32]),
            "reported_payload": "Abusive content report testing",
            "stamp": stamp_json
        }
    });
    let res_json = dispatch_enclave_rpc(&verify_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["valid"], true);
    assert_eq!(res["data"]["hmac_verified"], true);

    let verify_client_req = serde_json::json!({
        "id": "14_client",
        "cmd": "verify_franking",
        "payload": {
            "reported_payload": "Abusive content report testing",
            "stamp": stamp_json
        }
    });
    let res_client: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&verify_client_req.to_string())).unwrap();
    assert_eq!(res_client["ok"], true);
    assert_eq!(res_client["data"]["valid"], false);
    assert_eq!(res_client["data"]["commitment_valid"], true);
    assert_eq!(res_client["data"]["hmac_verified"], false);

    let lock_req = serde_json::json!({ "id": "17", "cmd": "lock", "payload": {} });
    let res_json = dispatch_enclave_rpc(&lock_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);

    let unseal_locked_req = serde_json::json!({
        "id": "18",
        "cmd": "unseal_header_hybrid",
        "payload": {
            "blob": header_blob_b64
        }
    });
    let res_json = dispatch_enclave_rpc(&unseal_locked_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "EnclaveLocked");
}

#[test]
fn test_inactivity_auto_lock_and_chat_frame_resilience() {
    let _lock = TEST_DISPATCH_LOCK.lock().unwrap();

    with_session(|session| {
        session.lock();
        session.set_auto_lock_timeout_ms(15 * 60 * 1000);
    });

    let account_uuid = [0x99u8; 16];
    let raw_mvk = [0x55u8; 32];

    let unlock_req = serde_json::json!({
        "id": "auto_1",
        "cmd": "unlock_raw",
        "payload": {
            "account_uuid": format_uuid(&account_uuid),
            "mvk_b64": encode_base64(&raw_mvk),
            "epoch": 1
        }
    });
    let res_json = dispatch_enclave_rpc(&unlock_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["status"], "unlocked");

    let pub_req = serde_json::json!({
        "id": "auto_2",
        "cmd": "get_public_bundle",
        "payload": { "epoch": 1 }
    });
    let res_json = dispatch_enclave_rpc(&pub_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    let pub_bundle_b64 = res["data"]["public_bundle"].as_str().unwrap().to_string();

    let seal_hdr = serde_json::json!({
        "id": "auto_3",
        "cmd": "seal_header_hybrid",
        "payload": {
            "recipient_bundle": pub_bundle_b64,
            "plaintext": "confidential header before timeout"
        }
    });
    let res_json = dispatch_enclave_rpc(&seal_hdr.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    let header_blob_b64 = res["data"]["blob"].as_str().unwrap().to_string();

    let seal_chat = serde_json::json!({
        "id": "auto_4",
        "cmd": "seal_chat_hybrid",
        "payload": {
            "recipient_bundle": pub_bundle_b64,
            "plaintext": "confidential chat before timeout"
        }
    });
    let res_json = dispatch_enclave_rpc(&seal_chat.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    let chat_frame_b64 = res["data"]["frame"].as_str().unwrap().to_string();

    let unseal_chat_active = serde_json::json!({
        "id": "auto_5",
        "cmd": "unseal_chat_hybrid",
        "payload": { "frame": chat_frame_b64 }
    });
    let res_json = dispatch_enclave_rpc(&unseal_chat_active.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["plaintext"], "confidential chat before timeout");

    with_session(|session| {
        session.set_auto_lock_timeout_ms(60);
    });
    std::thread::sleep(std::time::Duration::from_millis(100));

    let unseal_hdr_after_timeout = serde_json::json!({
        "id": "auto_6",
        "cmd": "unseal_header_hybrid",
        "payload": { "blob": header_blob_b64 }
    });
    let res_json = dispatch_enclave_rpc(&unseal_hdr_after_timeout.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "EnclaveLocked");

    let unseal_chat_after_timeout = serde_json::json!({
        "id": "auto_7",
        "cmd": "unseal_chat_hybrid",
        "payload": { "frame": chat_frame_b64 }
    });
    let res_json = dispatch_enclave_rpc(&unseal_chat_after_timeout.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "EnclaveLocked");

    let status_req = serde_json::json!({ "id": "auto_8", "cmd": "status", "payload": {} });
    let res_json = dispatch_enclave_rpc(&status_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["locked"], true);

    let res_json = dispatch_enclave_rpc(&unlock_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);

    let empty_chat_req = serde_json::json!({
        "id": "auto_9",
        "cmd": "unseal_chat_hybrid",
        "payload": { "frame": "" }
    });
    let res_json = dispatch_enclave_rpc(&empty_chat_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "MalformedEnvelope");

    let empty_body_req = serde_json::json!({
        "id": "auto_10",
        "cmd": "unseal_body_hybrid",
        "payload": { "blob": "" }
    });
    let res_json = dispatch_enclave_rpc(&empty_body_req.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], false);
    assert_eq!(res["code"], "MalformedEnvelope");

    let seal_empty_chat = serde_json::json!({
        "id": "auto_11",
        "cmd": "seal_chat_hybrid",
        "payload": {
            "recipient_bundle": pub_bundle_b64,
            "plaintext": ""
        }
    });
    let res_json = dispatch_enclave_rpc(&seal_empty_chat.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["len"], 4096);
    let empty_frame_b64 = res["data"]["frame"].as_str().unwrap().to_string();

    let unseal_empty_chat = serde_json::json!({
        "id": "auto_12",
        "cmd": "unseal_chat_hybrid",
        "payload": { "frame": empty_frame_b64 }
    });
    let res_json = dispatch_enclave_rpc(&unseal_empty_chat.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["plaintext"], "");

    let seal_null_chat = serde_json::json!({
        "id": "auto_13",
        "cmd": "seal_chat_hybrid",
        "payload": {
            "recipient_bundle": pub_bundle_b64,
            "plaintext": null
        }
    });
    let res_json = dispatch_enclave_rpc(&seal_null_chat.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["len"], 4096);
    let null_frame_b64 = res["data"]["frame"].as_str().unwrap().to_string();

    let unseal_null_chat = serde_json::json!({
        "id": "auto_14",
        "cmd": "unseal_chat_hybrid",
        "payload": { "frame": null_frame_b64 }
    });
    let res_json = dispatch_enclave_rpc(&unseal_null_chat.to_string());
    let res: serde_json::Value = serde_json::from_str(&res_json).unwrap();
    assert_eq!(res["ok"], true);
    assert_eq!(res["data"]["plaintext"], "");

    with_session(|session| {
        session.set_auto_lock_timeout_ms(15 * 60 * 1000);
        session.lock();
    });
}

#[test]
fn test_parse_optional_aad_preserves_utf8_4char_strings_mail_and_soma() {
    use elektrine_wasm::crypto_bridge::{
        parse_optional_aad, seal_header_hybrid, unseal_header_hybrid,
    };

    let mail_aad = parse_optional_aad(&Some(serde_json::json!("mail")))
        .unwrap()
        .unwrap();
    assert_eq!(mail_aad, b"mail");

    let soma_aad = parse_optional_aad(&Some(serde_json::json!("soma")))
        .unwrap()
        .unwrap();
    assert_eq!(soma_aad, b"soma");

    let u8_aad = parse_optional_aad(&Some(serde_json::json!([109, 97, 105, 108])))
        .unwrap()
        .unwrap();
    assert_eq!(u8_aad, b"mail");

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (pk, sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let pk_b64 = encode_base64(&pk.to_bytes());

    let blob_mail =
        seal_header_hybrid(&pk_b64, b"Subject: Mail AAD Check", Some(&mail_aad)).unwrap();
    let opened_exact = unseal_header_hybrid(&sk, &blob_mail, Some(b"mail")).unwrap();
    assert_eq!(opened_exact.as_slice(), b"Subject: Mail AAD Check");

    let blob_soma =
        seal_header_hybrid(&pk_b64, b"Subject: Soma AAD Check", Some(&soma_aad)).unwrap();
    let opened_soma = unseal_header_hybrid(&sk, &blob_soma, Some(b"soma")).unwrap();
    assert_eq!(opened_soma.as_slice(), b"Subject: Soma AAD Check");
}

#[test]
fn test_wasm_enclave_session_unseals_hybrid_mailbox_with_caller_raw_keys() {
    use elektrine_core::{BODY_BLOB_LEN, seal_mailbox_hybrid_v4};
    use elektrine_wasm::WasmEnclaveSession;

    let ext_mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (ext_pk, ext_sk) = ext_mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let expanded_dk = ext_sk.export_mlkem768_dk_bytes().unwrap();
    assert_eq!(expanded_dk.len(), 2400);

    let inner_json = br#"{"subject":"Caller Unwrapped Hybrid Key","from":"bob@elektrine.com"}"#;
    let sealed = seal_mailbox_hybrid_v4(
        epoch,
        &ext_pk.x25519_pk,
        &ext_pk.mlkem768_ek,
        inner_json,
        "message",
        BODY_BLOB_LEN,
    )
    .unwrap();

    let x25519_sk_bytes = [0x37u8; 32];
    let raw_bundle =
        elektrine_core::HybridSecretKeyBundle::from_raw_keys(epoch, &x25519_sk_bytes, &expanded_dk)
            .unwrap();
    let sealed_raw = seal_mailbox_hybrid_v4(
        epoch,
        raw_bundle.x25519_public_key(),
        raw_bundle.mlkem768_encapsulation_key(),
        inner_json,
        "message",
        BODY_BLOB_LEN,
    )
    .unwrap();

    let mut session = WasmEnclaveSession::new();
    let plain_direct = session
        .unseal_mailbox_hybrid_with_keys(
            &sealed_raw.blob,
            "message",
            &x25519_sk_bytes,
            &expanded_dk,
            1000,
        )
        .unwrap();
    assert_eq!(plain_direct.as_slice(), inner_json);

    session
        .import_mailbox_hybrid_key(1, &x25519_sk_bytes, &expanded_dk, 1001)
        .unwrap();
    let plain_imported = session
        .unseal_mailbox_hybrid(&sealed_raw.blob, "message", 1002)
        .unwrap();
    assert_eq!(plain_imported.as_slice(), inner_json);

    session.lock();
    assert!(
        session
            .unseal_mailbox_hybrid(&sealed_raw.blob, "message", 1003)
            .is_err()
    );

    let mut raw_mvk = [0x91u8; 32];
    let account_uuid = [0xAAu8; 16];
    session
        .unlock_raw(&account_uuid, &mut raw_mvk, 1, 1004)
        .unwrap();
    let (mvk_pk, _) = session
        .unlocked_session()
        .unwrap()
        .mvk
        .derive_epoch_kem_keypair(epoch)
        .unwrap();
    let sealed_mvk = seal_mailbox_hybrid_v4(
        epoch,
        &mvk_pk.x25519_pk,
        &mvk_pk.mlkem768_ek,
        b"MVK Derived Envelope",
        "message",
        BODY_BLOB_LEN,
    )
    .unwrap();
    let plain_mvk = session
        .unseal_mailbox_hybrid(&sealed_mvk.blob, "message", 1005)
        .unwrap();
    assert_eq!(plain_mvk.as_slice(), b"MVK Derived Envelope");
    let _ = sealed;
}

#[test]
fn test_new_enclave_rpcs_argon2id_hybrid_seal_voprf_burner_ap_and_binary_cas() {
    use elektrine_core::{
        MonarchOracleNodeKey, VOPRF_ELEMENT_LEN, blind_sign_privacy_pass_voucher,
        generate_rsa_2048_spki_keypair,
    };
    use elektrine_wasm::{seal_cas_chunk_binary_wasm, unseal_cas_chunk_binary_wasm};

    let _lock = TEST_DISPATCH_LOCK.lock().unwrap();

    let account_uuid = [0x42u8; 16];
    let raw_mvk = [0x73u8; 32];
    let unlock_req = serde_json::json!({
        "id": "new_1",
        "cmd": "unlock_raw",
        "payload": {
            "account_uuid": format_uuid(&account_uuid),
            "mvk_b64": encode_base64(&raw_mvk),
            "epoch": 1
        }
    });
    let res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&unlock_req.to_string())).unwrap();
    assert_eq!(res["ok"], true);

    let weak_argon_req = serde_json::json!({
        "id": "weak_argon",
        "cmd": "derive_argon2id",
        "payload": {
            "password": "correct horse battery staple",
            "salt": encode_base64(&[0x11u8; 16]),
            "m": 1024,
            "t": 1,
            "p": 1
        }
    });
    let weak_argon_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&weak_argon_req.to_string())).unwrap();
    assert_eq!(weak_argon_res["ok"], false);

    let argon_req = serde_json::json!({
        "id": "new_argon",
        "cmd": "derive_argon2id",
        "payload": {
            "password": "correct horse battery staple",
            "salt": encode_base64(&[0x11u8; 16]),
            "m": 19456,
            "t": 2,
            "p": 1
        }
    });
    let argon_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&argon_req.to_string())).unwrap();
    assert_eq!(argon_res["ok"], true);
    let key_b64 = argon_res["data"]["key"].as_str().unwrap();
    assert_eq!(decode_base64(key_b64).unwrap().len(), 32);

    let bundle_req = serde_json::json!({
        "id": "new_bundle",
        "cmd": "get_public_bundle",
        "payload": { "epoch": 1 }
    });
    let bundle_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&bundle_req.to_string())).unwrap();
    let x25519_pk = bundle_res["data"]["x25519_pk"].as_str().unwrap();
    let mlkem768_ek = bundle_res["data"]["mlkem768_ek"].as_str().unwrap();

    let large_plain = "A".repeat(90_000);
    let seal_hybrid_req = serde_json::json!({
        "id": "new_seal_hybrid",
        "cmd": "seal_mailbox_hybrid",
        "payload": {
            "epoch": 1,
            "x25519_pk": x25519_pk,
            "mlkem768_ek": mlkem768_ek,
            "kind": "message",
            "plaintext": large_plain
        }
    });
    let seal_hybrid_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&seal_hybrid_req.to_string())).unwrap();
    assert_eq!(seal_hybrid_res["ok"], true);
    assert!(seal_hybrid_res["data"]["len"].as_u64().unwrap() > 65536);
    let large_blob_b64 = seal_hybrid_res["data"]["blob"].as_str().unwrap();

    let unseal_hybrid_req = serde_json::json!({
        "id": "new_unseal_hybrid",
        "cmd": "unseal_mailbox_hybrid",
        "payload": {
            "blob": large_blob_b64,
            "kind": "message"
        }
    });
    let unseal_hybrid_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&unseal_hybrid_req.to_string())).unwrap();
    assert_eq!(unseal_hybrid_res["ok"], true);
    assert_eq!(
        unseal_hybrid_res["data"]["plaintext"].as_str().unwrap(),
        large_plain
    );

    let (rsa_sk, rsa_spki_pem) = generate_rsa_2048_spki_keypair().unwrap();
    let spki_b64: String = rsa_spki_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let raw_token = [0x5Au8; 32];
    let blind_rsa_req = serde_json::json!({
        "id": "new_blind_rsa",
        "cmd": "blind_rsa_token",
        "payload": {
            "issuer_pk_der": spki_b64,
            "token": encode_base64(&raw_token)
        }
    });
    let blind_rsa_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&blind_rsa_req.to_string())).unwrap();
    assert_eq!(blind_rsa_res["ok"], true);
    let blinded_token_b64 = blind_rsa_res["data"]["blinded_token"].as_str().unwrap();
    let rsa_state_id = blind_rsa_res["data"]["blinding_state_id"].as_str().unwrap();

    let blind_sig = blind_sign_privacy_pass_voucher(
        &rsa_sk,
        &elektrine_core::BlindedVoucherRequest {
            blinded_msg: decode_base64(blinded_token_b64).unwrap(),
        },
    )
    .unwrap();

    let unblind_rsa_req = serde_json::json!({
        "id": "new_unblind_rsa",
        "cmd": "unblind_rsa_token",
        "payload": {
            "issuer_pk_der": spki_b64,
            "blind_sig": encode_base64(&blind_sig.blind_sig),
            "blinding_state_id": rsa_state_id
        }
    });
    let unblind_rsa_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&unblind_rsa_req.to_string())).unwrap();
    assert_eq!(unblind_rsa_res["ok"], true);
    let unblinded_sig =
        decode_base64(unblind_rsa_res["data"]["signature"].as_str().unwrap()).unwrap();
    assert_eq!(unblinded_sig.len(), 256);

    let voprf_blind_req = serde_json::json!({
        "id": "new_voprf_blind",
        "cmd": "voprf_blind",
        "payload": {
            "input": "alice@elektrine.com"
        }
    });
    let voprf_blind_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&voprf_blind_req.to_string())).unwrap();
    assert_eq!(voprf_blind_res["ok"], true);
    let blinded_elem_b64 = voprf_blind_res["data"]["blinded_element"].as_str().unwrap();
    let voprf_state_id = voprf_blind_res["data"]["blinding_state_id"]
        .as_str()
        .unwrap();

    let node_key = MonarchOracleNodeKey::from_secret_seed(b"test-voprf-seed", 1);
    let mut blinded_arr = [0u8; VOPRF_ELEMENT_LEN];
    blinded_arr.copy_from_slice(&decode_base64(blinded_elem_b64).unwrap());
    let evaluated = node_key.evaluate(&blinded_arr).unwrap();

    let voprf_unblind_req = serde_json::json!({
        "id": "new_voprf_unblind",
        "cmd": "voprf_unblind_and_finalize",
        "payload": {
            "blinding_state_id": voprf_state_id,
            "evaluated_element": encode_base64(&evaluated)
        }
    });
    let voprf_unblind_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&voprf_unblind_req.to_string())).unwrap();
    assert_eq!(voprf_unblind_res["ok"], true);
    assert_eq!(
        decode_base64(voprf_unblind_res["data"]["output"].as_str().unwrap())
            .unwrap()
            .len(),
        32
    );

    let enc_burner_req = serde_json::json!({
        "id": "new_burner_enc",
        "cmd": "encode_stateless_burner_alias",
        "payload": {
            "alias_index": 5,
            "burner_domain": "elektrine.com"
        }
    });
    let enc_burner_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&enc_burner_req.to_string())).unwrap();
    assert_eq!(enc_burner_res["ok"], true);
    let alias_email = enc_burner_res["data"]["alias"].as_str().unwrap();
    assert!(alias_email.ends_with("@elektrine.com"));

    let dec_burner_req = serde_json::json!({
        "id": "new_burner_dec",
        "cmd": "decode_stateless_burner_alias",
        "payload": {
            "recipient_email": alias_email
        }
    });
    let dec_burner_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&dec_burner_req.to_string())).unwrap();
    assert_eq!(dec_burner_res["ok"], true);
    assert_eq!(dec_burner_res["data"]["alias_index"], 5);
    assert_eq!(
        dec_burner_res["data"]["account_uuid"].as_str().unwrap(),
        format_uuid(&account_uuid)
    );

    let ap_key_req = serde_json::json!({
        "id": "new_ap_key",
        "cmd": "derive_ap_signing_key",
        "payload": {}
    });
    let ap_key_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&ap_key_req.to_string())).unwrap();
    assert_eq!(ap_key_res["ok"], true);
    let ap_pub_b64 = ap_key_res["data"]["public_key"].as_str().unwrap();

    let ap_sign_req = serde_json::json!({
        "id": "new_ap_sign",
        "cmd": "sign_ap_activity",
        "payload": {
            "message": "{\"type\":\"Create\",\"actor\":\"https://elektrine.com/alice\"}"
        }
    });
    let ap_sign_res: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&ap_sign_req.to_string())).unwrap();
    assert_eq!(ap_sign_res["ok"], true);
    assert_eq!(
        ap_sign_res["data"]["public_key"].as_str().unwrap(),
        ap_pub_b64
    );
    assert_eq!(
        decode_base64(ap_sign_res["data"]["signature"].as_str().unwrap())
            .unwrap()
            .len(),
        64
    );

    let seed = [0x33u8; 32];
    let chunk_id = [0x44u8; 16];
    let binary_sealed = seal_cas_chunk_binary_wasm(
        1,
        seed.to_vec(),
        &account_uuid,
        &chunk_id,
        0,
        b"binary-cas-payload".to_vec(),
    );
    assert_eq!(binary_sealed[0], 1u8);
    assert_eq!(binary_sealed.len(), 1 + 32 + 1_048_576);
    let binary_unsealed = unseal_cas_chunk_binary_wasm(
        seed.to_vec(),
        &account_uuid,
        &chunk_id,
        0,
        &binary_sealed[33..],
    );
    assert_eq!(binary_unsealed[0], 1u8);
    assert_eq!(&binary_unsealed[1..], b"binary-cas-payload");
}

#[test]
fn rpc_rejects_truncating_integer_overflows_with_invalid_payload() {
    use elektrine_core::generate_rsa_2048_spki_keypair;

    let seed_b64 = encode_base64(&[0x33u8; 32]);
    let acct_uuid = format_uuid(&[0x11u8; 16]);
    let chunk_id = format_uuid(&[0x22u8; 16]);
    let alias_key_b64 = encode_base64(&[0x44u8; 64]);
    let (_rsa_sk, rsa_spki_pem) = generate_rsa_2048_spki_keypair().unwrap();
    let spki_b64: String = rsa_spki_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();

    let u32_overflow = (u32::MAX as u64) + 1;
    let u16_overflow = (u16::MAX as u64) + 1;

    let cases = [
        serde_json::json!({
            "id": "ovf_seal_cas",
            "cmd": "seal_cas_chunk",
            "payload": {
                "epoch": 1,
                "cas_master_seed": seed_b64,
                "account_uuid": acct_uuid,
                "chunk_id": chunk_id,
                "chunk_index": u32_overflow,
                "plaintext": encode_base64(b"hello")
            }
        }),
        serde_json::json!({
            "id": "ovf_unseal_cas",
            "cmd": "unseal_cas_chunk",
            "payload": {
                "cas_master_seed": seed_b64,
                "account_uuid": acct_uuid,
                "chunk_id": chunk_id,
                "chunk_index": u32_overflow,
                "chunk": encode_base64(b"not-a-chunk")
            }
        }),
        serde_json::json!({
            "id": "ovf_blind_voucher",
            "cmd": "blind_voucher",
            "payload": {
                "issuer_pk_der": spki_b64,
                "epoch_id": u32_overflow,
                "purpose": "maid_vpn_exit"
            }
        }),
        serde_json::json!({
            "id": "ovf_argon2_m",
            "cmd": "derive_argon2id",
            "payload": {
                "password": "pw",
                "salt": encode_base64(&[1u8; 16]),
                "m": u32_overflow,
                "t": 1,
                "p": 1
            }
        }),
        serde_json::json!({
            "id": "ovf_argon2_t",
            "cmd": "derive_argon2id",
            "payload": {
                "password": "pw",
                "salt": encode_base64(&[1u8; 16]),
                "m": 1024,
                "t": u32_overflow,
                "p": 1
            }
        }),
        serde_json::json!({
            "id": "ovf_argon2_p",
            "cmd": "derive_argon2id",
            "payload": {
                "password": "pw",
                "salt": encode_base64(&[1u8; 16]),
                "m": 1024,
                "t": 1,
                "p": u32_overflow
            }
        }),
        serde_json::json!({
            "id": "ovf_alias_index",
            "cmd": "encode_stateless_burner_alias",
            "payload": {
                "alias_master_key": alias_key_b64,
                "account_uuid": acct_uuid,
                "alias_index": u16_overflow,
                "burner_domain": "elektrine.com"
            }
        }),
    ];

    for req in cases {
        let res: serde_json::Value =
            serde_json::from_str(&dispatch_enclave_rpc(&req.to_string())).unwrap();
        assert_eq!(res["ok"], false, "expected error for {req}");
        assert_eq!(
            res["code"].as_str(),
            Some("InvalidPayload"),
            "expected InvalidPayload for {req}, got: {res}"
        );
    }
}

#[test]
fn unlock_raw_validates_epoch_bounds_and_type() {
    let _lock = TEST_DISPATCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = dispatch_enclave_rpc(r#"{"id":"ep_lock_0","cmd":"lock","payload":{}}"#);
    let account_uuid = format_uuid(&[0x33u8; 16]);
    let mvk_b64 = encode_base64(&[0x44u8; 32]);

    let req_omitted = serde_json::json!({
        "id": "ep_omitted",
        "cmd": "unlock_raw",
        "payload": {
            "account_uuid": account_uuid,
            "mvk_b64": mvk_b64
        }
    });
    let res_omitted: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&req_omitted.to_string())).unwrap();
    assert_eq!(
        res_omitted["ok"], true,
        "omitted epoch failed: {res_omitted}"
    );
    assert_eq!(res_omitted["data"]["active_epoch"], 1);

    let req_255 = serde_json::json!({
        "id": "ep_255",
        "cmd": "unlock_raw",
        "payload": {
            "account_uuid": account_uuid,
            "mvk_b64": mvk_b64,
            "epoch": 255
        }
    });
    let res_255: serde_json::Value =
        serde_json::from_str(&dispatch_enclave_rpc(&req_255.to_string())).unwrap();
    assert_eq!(res_255["ok"], true, "epoch 255 failed: {res_255}");
    assert_eq!(res_255["data"]["active_epoch"], 255);

    for bad_epoch in [0u64, 256, 257] {
        let req = serde_json::json!({
            "id": format!("ep_bad_{bad_epoch}"),
            "cmd": "unlock_raw",
            "payload": {
                "account_uuid": account_uuid,
                "mvk_b64": mvk_b64,
                "epoch": bad_epoch
            }
        });
        let res: serde_json::Value =
            serde_json::from_str(&dispatch_enclave_rpc(&req.to_string())).unwrap();
        assert_eq!(res["ok"], false, "epoch {bad_epoch} should fail: {res}");
        assert_eq!(
            res["code"].as_str(),
            Some("InvalidKeyEpoch"),
            "epoch {bad_epoch} wrong error code: {res}"
        );
    }

    for non_int in [
        serde_json::json!(-1),
        serde_json::json!("1"),
        serde_json::json!(1.5),
    ] {
        let req = serde_json::json!({
            "id": "ep_non_int",
            "cmd": "unlock_raw",
            "payload": {
                "account_uuid": account_uuid,
                "mvk_b64": mvk_b64,
                "epoch": non_int
            }
        });
        let res: serde_json::Value =
            serde_json::from_str(&dispatch_enclave_rpc(&req.to_string())).unwrap();
        assert_eq!(
            res["ok"], false,
            "non-integer epoch {non_int} should fail: {res}"
        );
        assert_eq!(
            res["code"].as_str(),
            Some("InvalidPayload"),
            "non-integer epoch {non_int} wrong error code: {res}"
        );
    }

    let _ = dispatch_enclave_rpc(r#"{"id":"ep_lock_1","cmd":"lock","payload":{}}"#);
}

#[test]
fn sec36_openmls_output_debug_redacts_secrets() {
    use elektrine_wasm::openmls_engine::{
        OpenMlsCommitOutput, OpenMlsEncryptedMessageOutput, OpenMlsIdentityOutput,
        OpenMlsMemberInfo, OpenMlsProcessedOutput,
    };

    let id_out = OpenMlsIdentityOutput {
        protocol: "openmls-rfc9420-v1".into(),
        ciphersuite: "cs".into(),
        device_id: "dev1".into(),
        signature_pk_b64: "pub".into(),
        key_package_b64: "kp".into(),
        state_b64: "SECRET-STATE-1".into(),
    };
    assert!(!format!("{id_out:?}").contains("SECRET-STATE-1"));

    let commit_out = OpenMlsCommitOutput {
        protocol: "openmls-rfc9420-v1".into(),
        ciphersuite: "cs".into(),
        group_id: "g1".into(),
        epoch: 1,
        commit_b64: Some("commit".into()),
        welcome_b64: Some("SECRET-WELCOME".into()),
        export_app_key_b64: "SECRET-APP-KEY".into(),
        export_epoch_secret_b64: "SECRET-EPOCH-KEY".into(),
        member_device_ids: vec!["dev1".into()],
        members: vec![OpenMlsMemberInfo {
            device_id: "dev1".into(),
            signature_pk_b64: "pub".into(),
        }],
        state_b64: "SECRET-STATE-2".into(),
    };
    let commit_dbg = format!("{commit_out:?}");
    assert!(!commit_dbg.contains("SECRET-WELCOME"));
    assert!(!commit_dbg.contains("SECRET-APP-KEY"));
    assert!(!commit_dbg.contains("SECRET-EPOCH-KEY"));
    assert!(!commit_dbg.contains("SECRET-STATE-2"));

    let proc_out = OpenMlsProcessedOutput {
        protocol: "openmls-rfc9420-v1".into(),
        kind: "application".into(),
        group_id: "g1".into(),
        epoch: 1,
        export_app_key_b64: Some("SECRET-PROC-APP".into()),
        export_epoch_secret_b64: Some("SECRET-PROC-EPOCH".into()),
        plaintext_b64: Some("SECRET-PLAINTEXT".into()),
        sender_device_id: Some("dev1".into()),
        sender_signature_pk_b64: Some("pub".into()),
        member_device_ids: vec!["dev1".into()],
        members: vec![OpenMlsMemberInfo {
            device_id: "dev1".into(),
            signature_pk_b64: "pub".into(),
        }],
        state_b64: "SECRET-STATE-3".into(),
    };
    let proc_dbg = format!("{proc_out:?}");
    assert!(!proc_dbg.contains("SECRET-PROC-APP"));
    assert!(!proc_dbg.contains("SECRET-PROC-EPOCH"));
    assert!(!proc_dbg.contains("SECRET-PLAINTEXT"));
    assert!(!proc_dbg.contains("SECRET-STATE-3"));

    let enc_out = OpenMlsEncryptedMessageOutput {
        protocol: "openmls-rfc9420-v1".into(),
        group_id: "g1".into(),
        epoch: 1,
        message_b64: "SECRET-MSG-BYTES".into(),
        state_b64: "SECRET-STATE-4".into(),
    };
    let enc_dbg = format!("{enc_out:?}");
    assert!(!enc_dbg.contains("SECRET-MSG-BYTES"));
    assert!(!enc_dbg.contains("SECRET-STATE-4"));
}

#[test]
fn audit_med13_binary_seal_enforces_floor_cap_and_low9_kind_validation() {
    let epoch1 = KeyEpoch::new(1).unwrap();
    let sk =
        elektrine_core::HybridSecretKeyBundle::from_raw_keys(epoch1, &[0x11u8; 32], &[0x22u8; 64])
            .unwrap();

    // MED-13: floor > MAX_HYBRID_SEAL_FLOOR must fail with InvalidPayload
    let over_cap = seal_mailbox_hybrid_v4_binary_wasm(
        1,
        sk.x25519_public_key(),
        sk.mlkem768_encapsulation_key(),
        "message",
        (MAX_HYBRID_SEAL_FLOOR as u32) + 1,
        b"hi".to_vec(),
    );
    assert_eq!(over_cap[0], 0u8);
    assert_eq!(&over_cap[1..], b"InvalidPayload");

    // LOW-9: kind with JSON injection characters must be rejected in binary FFI
    for bad_kind in ["", "msg\",\"evil\":1", "msg\n", "bad space", "a{b}"] {
        let res = seal_mailbox_hybrid_v4_binary_wasm(
            1,
            sk.x25519_public_key(),
            sk.mlkem768_encapsulation_key(),
            bad_kind,
            2048,
            b"hi".to_vec(),
        );
        assert_eq!(res[0], 0u8, "kind '{bad_kind}' should be rejected");
        assert_eq!(&res[1..], b"InvalidPayload");

        let ures = unseal_mailbox_hybrid_v4_binary_wasm(
            vec![0x11u8; 32],
            vec![0x22u8; 64],
            b"dummy",
            bad_kind,
        );
        assert_eq!(ures[0], 0u8, "unseal kind '{bad_kind}' should be rejected");
        assert_eq!(&ures[1..], b"InvalidPayload");
    }
}

#[test]
fn audit_med15_med16_med18_low9_rpc_regressions() {
    use elektrine_core::{blind_sign_privacy_pass_voucher, generate_rsa_2048_spki_keypair};

    let _lock = TEST_DISPATCH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _ = dispatch_enclave_rpc(r#"{"id":"a_lock0","cmd":"lock","payload":{}}"#);

    // MED-15: unlock_raw rejects all-zero account_uuid
    let zero_unlock: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "med15_zero",
            "cmd": "unlock_raw",
            "payload": {
                "account_uuid": "00000000-0000-0000-0000-000000000000",
                "mvk_b64": encode_base64(&[0x55u8; 32]),
                "epoch": 1
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(zero_unlock["ok"], false);
    assert_eq!(zero_unlock["code"], "InvalidPayload");

    // Unlock with explicit account UUID
    let acct_uuid = "11111111-2222-4333-8444-555555555555";
    let ok_unlock: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "med15_ok",
            "cmd": "unlock_raw",
            "payload": {
                "account_uuid": acct_uuid,
                "mvk_b64": encode_base64(&[0x55u8; 32]),
                "epoch": 1
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(ok_unlock["ok"], true);

    // MED-15: empty or "default" scope bypass on get_public_bundle is rejected
    for bad_scope in [
        "",
        "default",
        "00000000-0000-0000-0000-000000000000",
        "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    ] {
        let res: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
            &serde_json::json!({
                "id": "med15_scope",
                "cmd": "get_public_bundle",
                "payload": { "epoch": 1, "account_id": bad_scope }
            })
            .to_string(),
        ))
        .unwrap();
        assert_eq!(res["ok"], false, "scope '{bad_scope}' must be rejected");
        assert_eq!(res["code"], "InvalidPayload");
    }

    // MED-18: case-insensitive hex decoding & explicit utf8 object & required epoch
    assert_eq!(
        decode_hex("DEADBEEF").unwrap(),
        vec![0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert_eq!(
        decode_hex_fixed::<4>("DeAdBeEf").unwrap(),
        [0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert_eq!(
        parse_plaintext_or_base64(&serde_json::json!({"utf8": "base64:not-actually-b64"})).unwrap(),
        b"base64:not-actually-b64"
    );
    // "base64:" prefix must NOT silently decode as hex
    assert!(parse_bytes_fixed::<32>(&format!("base64:{}", "aa".repeat(32))).is_err());

    // Missing epoch on import_mailbox_hybrid_key must fail
    let missing_ep_imp: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "med18_imp",
            "cmd": "import_mailbox_hybrid_key",
            "payload": {
                "x25519_priv": encode_base64(&[0x11u8; 32]),
                "mlkem_dk": encode_base64(&[0x22u8; 64])
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(missing_ep_imp["ok"], false);
    assert_eq!(missing_ep_imp["code"], "InvalidPayload");

    // Missing epoch on seal_mailbox_hybrid (raw keys) must fail
    let pub_res: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({"id": "med18_pk", "cmd": "get_public_bundle", "payload": {"epoch": 1}})
            .to_string(),
    ))
    .unwrap();
    let missing_ep_seal: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "med18_seal",
            "cmd": "seal_mailbox_hybrid",
            "payload": {
                "x25519_pk": pub_res["data"]["x25519_pk"],
                "mlkem768_ek": pub_res["data"]["mlkem768_ek"],
                "plaintext": "hello",
                "kind": "message"
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(missing_ep_seal["ok"], false);
    assert_eq!(missing_ep_seal["code"], "InvalidPayload");

    // LOW-9: invalid kind rejected in seal_mailbox_hybrid RPC
    let bad_kind_rpc: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "low9_kind",
            "cmd": "seal_mailbox_hybrid",
            "payload": {
                "epoch": 1,
                "x25519_pk": pub_res["data"]["x25519_pk"],
                "mlkem768_ek": pub_res["data"]["mlkem768_ek"],
                "plaintext": "hello",
                "kind": "msg\",\"injected\":true"
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(bad_kind_rpc["ok"], false);
    assert_eq!(bad_kind_rpc["code"], "InvalidPayload");

    // LOW-9: blind_rsa_token binds issuer_pk fingerprint & rejects direct r_inv
    let (rsa_sk1, rsa_pem1) = generate_rsa_2048_spki_keypair().unwrap();
    let (_rsa_sk2, rsa_pem2) = generate_rsa_2048_spki_keypair().unwrap();
    let spki1: String = rsa_pem1
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    let spki2: String = rsa_pem2
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();

    let blind_res: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "low9_blind",
            "cmd": "blind_rsa_token",
            "payload": {
                "issuer_pk_der": spki1,
                "token": encode_base64(&[0x33u8; 32])
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(blind_res["ok"], true);
    let blinded_b64 = blind_res["data"]["blinded_token"].as_str().unwrap();
    let state_id = blind_res["data"]["blinding_state_id"].as_str().unwrap();
    let blind_sig = blind_sign_privacy_pass_voucher(
        &rsa_sk1,
        &elektrine_core::BlindedVoucherRequest {
            blinded_msg: decode_base64(blinded_b64).unwrap(),
        },
    )
    .unwrap();

    // Wrong issuer_pk_der must be rejected
    let wrong_issuer: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "low9_wrong_issuer",
            "cmd": "unblind_rsa_token",
            "payload": {
                "issuer_pk_der": spki2,
                "blind_sig": encode_base64(&blind_sig.blind_sig),
                "blinding_state_id": state_id
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(wrong_issuer["ok"], false);
    assert_eq!(wrong_issuer["code"], "InvalidPayload");

    // Raw r_inv without blinding_state_id must be rejected
    let raw_rinv: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "low9_raw_rinv",
            "cmd": "unblind_rsa_token",
            "payload": {
                "issuer_pk_der": spki1,
                "blind_sig": encode_base64(&blind_sig.blind_sig),
                "r_inv": encode_base64(&[0x01u8; 256]),
                "em": encode_base64(&[0x02u8; 256])
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(raw_rinv["ok"], false);
    assert_eq!(raw_rinv["code"], "InvalidPayload");

    // HIGH-15 + MED-17 via JSON-RPC: unlocked enclave seals OpenMLS state_b64 transparently
    let om_init: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "om_init",
            "cmd": "openmls_init_identity",
            "payload": { "device_id": "dev-sealed-rpc" }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(om_init["ok"], true);
    let sealed_state = om_init["data"]["state_b64"].as_str().unwrap();
    assert!(
        elektrine_wasm::openmls_engine::is_sealed_snapshot_b64(sealed_state),
        "unlocked enclave must AEAD-seal exported OpenMLS state_b64"
    );
    let om_create: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "om_create",
            "cmd": "openmls_create_group",
            "payload": { "device_id": "dev-sealed-rpc", "group_id": "conv:rpc-2phase" }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(om_create["ok"], true);
    assert_eq!(om_create["data"]["members"].as_array().unwrap().len(), 1);

    let om_stage: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "om_stage",
            "cmd": "openmls_stage_commit",
            "payload": {
                "device_id": "dev-sealed-rpc",
                "group_id": "conv:rpc-2phase",
                "force_update": true
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(om_stage["ok"], true);
    assert_eq!(om_stage["data"]["pending"], true);

    let om_merge: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "om_merge",
            "cmd": "openmls_merge_pending_commit",
            "payload": { "group_id": "conv:rpc-2phase" }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(om_merge["ok"], true);
    assert_eq!(om_merge["data"]["epoch"], 1);

    // Plaintext unsealed snapshot must be rejected while unlocked (seal_ctx active)
    let mut unsealed_eng = elektrine_wasm::openmls_engine::OpenMlsEngine::new();
    let unsealed_id = unsealed_eng
        .init_identity("dev-unsealed-rpc", Some("pq"), None)
        .unwrap();
    let plain_imp_unlocked: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "om_plain_unlocked_imp",
            "cmd": "openmls_import_state",
            "payload": { "state_b64": unsealed_id.state_b64 }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(plain_imp_unlocked["ok"], false);
    assert_eq!(plain_imp_unlocked["code"], "InvalidPayload");

    let plain_init_unlocked: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "om_plain_unlocked_init",
            "cmd": "openmls_init_identity",
            "payload": { "device_id": "dev-unsealed-rpc", "state_b64": unsealed_id.state_b64 }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(plain_init_unlocked["ok"], false);
    assert_eq!(plain_init_unlocked["code"], "InvalidPayload");

    // Lock enclave -> importing sealed OpenMLS snapshot must fail with EnclaveLocked
    let _ = dispatch_enclave_rpc(r#"{"id":"a_lock1","cmd":"lock","payload":{}}"#);
    let locked_imp: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "om_locked_imp",
            "cmd": "openmls_import_state",
            "payload": { "state_b64": sealed_state }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(locked_imp["ok"], false);
    assert_eq!(locked_imp["code"], "EnclaveLocked");
}

#[test]
fn test_attested_rln_v2_fp2_stark_rpc_and_tamper() {
    let _guard = TEST_DISPATCH_LOCK.lock().unwrap();

    use elektrine_core::attested_rln::{
        RLN_PROTOCOL_VERSION, bytes_to_fe4, commit_identity, fe4_to_hex, merkle_root_and_path,
        verify_rln,
    };

    let secret = bytes_to_fe4(b"enclave-rln-v2\0", b"alice");
    let commit = commit_identity(&secret);
    let (root, siblings, path_bits) = merkle_root_and_path(&[commit], 0).unwrap();

    let prove_resp: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "rln_v2_prove",
            "cmd": "attested_rln_prove",
            "payload": {
                "secret_hex": fe4_to_hex(&secret),
                "merkle_root_hex": fe4_to_hex(&root),
                "merkle_siblings_hex": siblings.iter().map(fe4_to_hex).collect::<Vec<_>>(),
                "merkle_path_bits": path_bits,
                "domain": "enclave.example",
                "epoch": "2026-12-08T00",
                "slot": 0,
                "message": "POST /v2"
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(prove_resp["ok"], true);
    let proof_json = &prove_resp["data"];
    assert_eq!(proof_json["version"], RLN_PROTOCOL_VERSION);
    assert_eq!(proof_json["fri_roots"].as_array().unwrap().len(), 9);
    assert_eq!(proof_json["fri_openings"].as_array().unwrap().len(), 9);
    assert_eq!(proof_json["fri_final"].as_array().unwrap().len(), 2);

    // Direct Rust core verification of RPC proof
    let parsed: elektrine_core::attested_rln::AttestedRlnProof =
        serde_json::from_value(proof_json.clone()).unwrap();
    verify_rln(&parsed).expect("valid v2 proof");

    // Compact JSON must fit well inside elektrine-edge's 192 KiB token cap
    let serialized = serde_json::to_string(&parsed).unwrap();
    assert!(
        serialized.len() < 110 * 1024,
        "expected compact v2 RLN proof JSON < 110 KiB, got {} bytes",
        serialized.len()
    );

    // Tamper imaginary F_{p^2} OOD limb -> RPC verify must reject
    let mut bad_ood = proof_json.clone();
    bad_ood["ood_trace_cur"][0][1] = serde_json::json!("1");
    let bad_resp: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "rln_v2_bad_ood",
            "cmd": "attested_rln_verify",
            "payload": { "proof": bad_ood }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(bad_resp["ok"], true);
    assert_eq!(bad_resp["data"]["valid"], false);

    // Optional cross-language check if scratch proofs exist during local parity runs
    if let Ok(path) = std::env::var("RLN_CROSS_VERIFY_JSON") {
        let raw = std::fs::read_to_string(&path).expect("read cross-verify proof");
        let ext_proof: elektrine_core::attested_rln::AttestedRlnProof =
            serde_json::from_str(&raw).expect("parse external v2 proof");
        verify_rln(&ext_proof).expect("Rust must verify JS/Elixir v2 proof");
    }
    if let Ok(out_path) = std::env::var("RLN_DUMP_RUST_PROOF_JSON") {
        std::fs::write(&out_path, &serialized).expect("write Rust v2 proof");
    }
}

#[test]
fn test_kt_stark_v2_poseidon2_fp2_rpc_and_tamper() {
    let _guard = TEST_DISPATCH_LOCK.lock().unwrap();

    let empty_root_b64 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
    let new_root = [0x42u8; 32];
    let prove_res: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "kt_v2_prove",
            "cmd": "prove_kt_stark_transition",
            "payload": {
                "origin": "elektrine.com/kt/v1",
                "old_size": 0,
                "old_root": empty_root_b64,
                "new_size": 11,
                "new_root": encode_base64(&new_root),
                "consistency_path": []
            }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(prove_res["ok"], true);
    let proof = &prove_res["data"];
    assert_eq!(proof["version"], elektrine_wasm::kt_stark::PROTOCOL_VERSION);
    assert_eq!(proof["extension_degree"], 2);
    assert_eq!(proof["fri_rounds"], 7);
    assert_eq!(proof["num_queries"], 40);
    assert_eq!(proof["fri_pow_bits"], 12);
    assert_eq!(proof["sponge_digest"].as_array().unwrap().len(), 4);

    let verify_ok: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "kt_v2_verify",
            "cmd": "verify_kt_stark_transition",
            "payload": { "proof": proof }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(verify_ok["ok"], true);
    assert_eq!(verify_ok["data"]["valid"], true);
    assert_eq!(verify_ok["data"]["queries_checked"], 40);
    assert_eq!(verify_ok["data"]["fri_rounds_checked"], 7);

    // Tampered Poseidon2 sponge digest must be rejected
    let mut bad_sponge = proof.clone();
    bad_sponge["sponge_digest"][0] = serde_json::json!("0");
    let verify_bad: serde_json::Value = serde_json::from_str(&dispatch_enclave_rpc(
        &serde_json::json!({
            "id": "kt_v2_bad_sponge",
            "cmd": "verify_kt_stark_transition",
            "payload": { "proof": bad_sponge }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(verify_bad["ok"], true);
    assert_eq!(verify_bad["data"]["valid"], false);
    assert_eq!(verify_bad["data"]["reason"], "sponge_digest_mismatch");
}
