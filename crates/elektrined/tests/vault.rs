use elektrine_core::{BodyBlob, HeaderBlob};
use elektrined::vault::{
    Attachment, CustodyMode, StoredMessage, VaultStore, WebDavItem, decode_rfc2047_header,
};
use std::collections::HashSet;

#[test]
fn unlock_and_lock_lifecycle() {
    let mut vault = VaultStore::new_locked();
    assert!(!vault.is_unlocked());

    assert!(
        vault
            .unlock_with_passphrase("correct-horse-battery-staple")
            .is_err()
    );
    assert!(!vault.is_unlocked());

    vault
        .initialize_with_passphrase("correct-horse-battery-staple")
        .unwrap();
    assert!(vault.is_unlocked());
    assert_eq!(vault.custody_info(), (true, "Passphrase"));
    assert!(vault.subkeys().is_some());

    vault.lock();
    assert!(!vault.is_unlocked());
    assert_eq!(vault.custody_info(), (false, "Locked"));
    assert!(vault.subkeys().is_none());

    vault
        .unlock_with_mdk([7u8; 32], CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    assert_eq!(vault.custody_info(), (true, "Sovereign"));
}

#[test]
fn store_unseal_and_delete_mail() {
    let mut vault = VaultStore::new_unlocked_default();

    let mut flags = HashSet::new();
    flags.insert("\\Seen".to_string());

    let stored = vault
        .store_mail(
            "INBOX",
            "alice@elektrine.com".to_string(),
            "bob@elektrine.com".to_string(),
            "Quarterly Update".to_string(),
            "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            "Confidential meeting notes.".to_string(),
            Vec::new(),
            flags.clone(),
        )
        .unwrap();

    assert_eq!(stored.sequence, 1);
    assert_eq!(stored.uid, 1);
    assert_eq!(stored.flags, flags);

    let retrieved = vault.get_mail("INBOX", &stored.id).unwrap();
    assert_eq!(retrieved.subject, "Quarterly Update");

    let (header_json, body_text) = vault.unseal_mail_payload(&retrieved).unwrap();
    assert!(header_json.contains("Quarterly Update"));
    assert_eq!(body_text, "Confidential meeting notes.");

    vault.delete_mail("INBOX", &stored.id);
    assert!(vault.get_mail("INBOX", &stored.id).is_none());
}

#[test]
fn rfc822_mime_reconstruction() {
    let mut flags = HashSet::new();
    flags.insert("\\Seen".to_string());

    let att = Attachment {
        filename: "report.txt".to_string(),
        content_type: "text/plain".to_string(),
        data: b"attachment payload".to_vec(),
    };

    let msg = StoredMessage {
        id: "test-uuid-1234".to_string(),
        uid: 1,
        sequence: 1,
        flags,
        date: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
        from: "sender@example.com".to_string(),
        to: "receiver@example.com".to_string(),
        cc: None,
        bcc: None,
        message_id: None,
        in_reply_to: None,
        references: None,
        raw_rfc822: None,
        subject: "Encrypted Report".to_string(),
        body_plaintext: "Attached report.".to_string(),
        body_html: None,
        attachments: vec![att],
        header_blob: HeaderBlob::from_array([0u8; 2048]),
        body_blob: BodyBlob::from_boxed(Box::new([0u8; 65536])),
    };

    let rfc822_str = String::from_utf8(msg.to_rfc822()).unwrap();
    assert!(rfc822_str.contains("From: sender@example.com"));
    assert!(rfc822_str.contains("To: receiver@example.com"));
    assert!(rfc822_str.contains("Subject: Encrypted Report"));
    assert!(rfc822_str.contains("Content-Type: multipart/mixed"));
    assert!(rfc822_str.contains("filename=\"report.txt\""));
    assert!(rfc822_str.contains("Attached report."));
}

#[test]
fn webdav_encrypted_item_roundtrip() {
    let mut vault = VaultStore::new_unlocked_default();
    assert!(vault.webdav_items.is_empty());

    let cal_data = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nSUMMARY:Team Sync\r\nEND:VCALENDAR\r\n";
    vault
        .store_webdav_item(WebDavItem {
            path: "/calendars/default/test.ics".to_string(),
            content_type: "text/calendar".to_string(),
            etag: "\"cal-test-1\"".to_string(),
            modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            data: cal_data.to_vec(),
            body_blob: None,
        })
        .unwrap();

    let retrieved = vault
        .get_webdav_item("/calendars/default/test.ics")
        .unwrap();
    assert!(retrieved.body_blob.is_some());

    let unsealed = vault
        .unseal_webdav_payload("/calendars/default/test.ics")
        .unwrap();
    assert_eq!(unsealed, cal_data);
}

#[test]
fn lock_zeroizes_mail_plaintext_and_unlock_restores_it() {
    let mut vault = VaultStore::new_locked();
    vault
        .initialize_with_passphrase("correct-horse-battery-staple")
        .unwrap();

    let attachment = Attachment {
        filename: "proof.txt".to_string(),
        content_type: "text/plain".to_string(),
        data: b"secret-attachment".to_vec(),
    };

    let stored = vault
        .store_mail(
            "INBOX",
            "alice@elektrine.com".to_string(),
            "bob@elektrine.com".to_string(),
            "Confidential Update".to_string(),
            "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            "Body text.".to_string(),
            vec![attachment],
            HashSet::new(),
        )
        .unwrap();

    vault
        .store_webdav_item(WebDavItem {
            path: "/files/secret.txt".to_string(),
            content_type: "text/plain".to_string(),
            etag: "\"etag-1\"".to_string(),
            modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            data: b"top-secret-webdav-cache".to_vec(),
            body_blob: None,
        })
        .unwrap();

    vault.lock();

    let locked = vault.get_mail("INBOX", &stored.id).unwrap();
    assert!(locked.subject.is_empty());
    assert!(locked.from.is_empty());
    assert!(locked.to.is_empty());
    assert!(locked.body_plaintext.is_empty());
    assert!(locked.attachments.is_empty());
    assert!(
        vault
            .get_webdav_item("/files/secret.txt")
            .unwrap()
            .data
            .is_empty()
    );

    assert!(
        vault
            .unlock_with_mdk([0xEE; 32], CustodyMode::SovereignZeroKnowledge)
            .is_err()
    );
    assert!(!vault.is_unlocked());
    assert!(vault.subkeys().is_none());

    vault
        .unlock_with_passphrase("correct-horse-battery-staple")
        .unwrap();

    let restored = vault.get_mail("INBOX", &stored.id).unwrap();
    assert_eq!(restored.subject, "Confidential Update");
    assert_eq!(restored.from, "alice@elektrine.com");
    assert_eq!(restored.to, "bob@elektrine.com");
    // VaultStore must NOT retain redundant full plaintext mail body/attachments or WebDAV
    // data in RAM alongside the sealed PQ blobs; unseal on demand instead.
    assert!(restored.body_plaintext.is_empty());
    assert!(restored.body_html.is_none());
    assert!(restored.attachments.is_empty());
    assert!(restored.raw_rfc822.is_none());
    assert!(
        vault
            .get_webdav_item("/files/secret.txt")
            .unwrap()
            .data
            .is_empty()
    );

    let (unsealed_body, _, unsealed_atts) = vault.unseal_mail_content(&restored).unwrap();
    assert_eq!(unsealed_body, "Body text.");
    assert_eq!(unsealed_atts.len(), 1);
    assert_eq!(unsealed_atts[0].filename, "proof.txt");
    assert_eq!(unsealed_atts[0].data, b"secret-attachment");
    assert_eq!(
        vault.unseal_webdav_payload("/files/secret.txt").unwrap(),
        b"top-secret-webdav-cache"
    );
    assert_eq!(
        vault.webdav_payload_len("/files/secret.txt").unwrap(),
        b"top-secret-webdav-cache".len()
    );
}

#[test]
fn decodes_rfc2047_headers_on_store_and_emits_rfc2047_for_non_ascii_rfc822() {
    let raw_subject = "=?UTF-8?Q?Reactivate_Business_Starter=3A_Save_90=25_and_secure_you?= =?UTF-8?Q?r_data_before_it=E2=80=99s_deleted?=";
    let expected =
        "Reactivate Business Starter: Save 90% and secure your data before it\u{2019}s deleted";

    assert_eq!(decode_rfc2047_header(raw_subject), expected);
    assert_eq!(
        decode_rfc2047_header("=?UTF-8?Q?it=E2?= =?UTF-8?Q?=80=99s_deleted?="),
        "it\u{2019}s deleted"
    );

    let mut vault = VaultStore::new_unlocked_default();
    let stored = vault
        .store_mail(
            "INBOX",
            "=?UTF-8?B?R29vZ2xl?= <noreply@google.com>".to_string(),
            "user@elektrine.com".to_string(),
            raw_subject.to_string(),
            "Mon, 16 Nov 2026 12:00:00 +0000".to_string(),
            "Body".to_string(),
            Vec::new(),
            HashSet::new(),
        )
        .unwrap();

    assert_eq!(stored.subject, expected);
    assert_eq!(stored.from, "Google <noreply@google.com>");

    let rfc822 = String::from_utf8(stored.to_rfc822()).unwrap();
    assert!(rfc822.is_ascii());
    let subject_line: String = rfc822
        .split("\r\n\r\n")
        .next()
        .unwrap()
        .replace("\r\n ", " ")
        .lines()
        .find(|l| l.starts_with("Subject: "))
        .unwrap()
        .trim_start_matches("Subject: ")
        .to_string();
    assert_eq!(decode_rfc2047_header(&subject_line), expected);
}

#[test]
fn eld03_wrapped_mailbox_public_key_verified_against_unwrapped_private_key() {
    use elektrine_core::{HybridSecretKeyBundle, KeyEpoch, MasterVaultKey};
    use elektrined::crypto::b64::*;
    use elektrined::crypto::vault::wrap_bytes_with_master_email_key;
    use elektrined::vault::CustodyMode;
    use serde_json::json;

    let mdk = [0x33u8; 32];
    let mut vault = VaultStore::new_locked();
    vault
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    let email_key = vault.subkeys().unwrap().email_key;

    let mvk = MasterVaultKey::generate().unwrap();
    let epoch = KeyEpoch::new(1).unwrap();
    let (_tmp_pk, tmp_sk) = mvk.derive_epoch_kem_keypair(epoch).unwrap();
    let dk_2400 = tmp_sk.export_mlkem768_dk_bytes().unwrap();
    let x_priv = [0x44u8; 32];
    let bundle = HybridSecretKeyBundle::from_raw_keys(epoch, &x_priv, &dk_2400).unwrap();
    let x_pub = *bundle.x25519_public_key();
    let mlkem_ek = *bundle.mlkem768_encapsulation_key();

    let genuine_pub_json = json!({
        "format": "elektrine-pqkem-pubkey-v1",
        "epoch": 1,
        "x25519_pub": BASE64_STANDARD.encode(x_pub),
        "mlkem_ek": BASE64_STANDARD.encode(mlkem_ek),
    });

    let unauthenticated_mb = json!({
        "mailbox": {
            "private_storage": {
                "public_key": genuine_pub_json.to_string()
            }
        }
    });
    assert!(
        vault
            .import_wrapped_mailbox_keys(&unauthenticated_mb)
            .is_err()
    );
    assert!(vault.mailbox_public_key().is_none());

    let priv_inner = serde_json::to_vec(&json!({
        "format": "elektrine-pqkem-privkey-v1",
        "epoch": 1,
        "x25519_priv": BASE64_STANDARD.encode(x_priv),
        "mlkem_dk": BASE64_STANDARD.encode(&*dk_2400),
    }))
    .unwrap();
    let wrapped_b64 =
        wrap_bytes_with_master_email_key(&email_key, &priv_inner, "private_key").unwrap();

    let mut bad_x = x_pub;
    bad_x[0] ^= 0xFF;
    let tampered_x_mb = json!({
        "mailbox": {
            "private_storage": {
                "wrapped_private_key": wrapped_b64,
                "public_key": json!({
                    "format": "elektrine-pqkem-pubkey-v1",
                    "epoch": 1,
                    "x25519_pub": BASE64_STANDARD.encode(bad_x),
                    "mlkem_ek": BASE64_STANDARD.encode(mlkem_ek),
                }).to_string()
            }
        }
    });
    let mut v_bad_x = VaultStore::new_locked();
    v_bad_x
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    assert!(v_bad_x.import_wrapped_mailbox_keys(&tampered_x_mb).is_err());
    assert!(v_bad_x.mailbox_public_key().is_none());

    let mut bad_ek = mlkem_ek;
    bad_ek[10] ^= 0xFF;
    let tampered_ek_mb = json!({
        "mailbox": {
            "private_storage": {
                "wrapped_private_key": wrapped_b64,
                "public_key": json!({
                    "format": "elektrine-pqkem-pubkey-v1",
                    "epoch": 1,
                    "x25519_pub": BASE64_STANDARD.encode(x_pub),
                    "mlkem_ek": BASE64_STANDARD.encode(bad_ek),
                }).to_string()
            }
        }
    });
    let mut v_bad_ek = VaultStore::new_locked();
    v_bad_ek
        .unlock_with_mdk(mdk, CustodyMode::SovereignZeroKnowledge)
        .unwrap();
    assert!(
        v_bad_ek
            .import_wrapped_mailbox_keys(&tampered_ek_mb)
            .is_err()
    );
    assert!(v_bad_ek.mailbox_public_key().is_none());

    let valid_mb = json!({
        "mailbox": {
            "private_storage": {
                "wrapped_private_key": wrapped_b64,
                "public_key": genuine_pub_json.to_string()
            }
        }
    });
    vault.import_wrapped_mailbox_keys(&valid_mb).unwrap();
    assert!(vault.mailbox_public_key().is_some());
}

#[test]
fn eld11_and_eld13_folder_control_char_rejection_and_lock_queue_clearing() {
    use elektrined::vault::{OutboundDavOp, OutboundMailOp, OutboundSubmission};

    let mut vault = VaultStore::new_unlocked_default();

    assert!(!vault.create_folder(""));
    assert!(!vault.create_folder("   "));
    assert!(!vault.create_folder("Evil\r\nFolder"));
    assert!(!vault.create_folder("Evil\nFolder"));
    assert!(!vault.create_folder("Evil\0Folder"));
    assert!(vault.create_folder("CleanFolder"));
    assert!(!vault.rename_folder("CleanFolder", ""));
    assert!(!vault.rename_folder("CleanFolder", "Bad\rName"));
    assert!(!vault.rename_folder("CleanFolder", "Bad\nName"));
    assert!(!vault.rename_folder("CleanFolder", "Bad\0Name"));

    vault.queue_outbound(OutboundSubmission {
        from: "alice@elektrine.com".to_string(),
        recipients: vec!["bob@elektrine.com".to_string()],
        subject: "Secret Outbound".to_string(),
        body: "Sensitive body".to_string(),
        raw_rfc822: b"Subject: Secret Outbound\r\n\r\nSensitive body\r\n".to_vec(),
    });
    vault.record_failed_outbound(
        OutboundSubmission {
            from: "alice@elektrine.com".to_string(),
            recipients: vec!["bad@elektrine.com".to_string()],
            subject: "Failed Secret".to_string(),
            body: "Failed body".to_string(),
            raw_rfc822: b"Failed raw".to_vec(),
        },
        "permanent_422".to_string(),
    );
    vault.requeue_dav_ops(vec![OutboundDavOp::Put {
        path: "/files/confidential.txt".to_string(),
        content_type: "text/plain".to_string(),
        data: b"secret-dav-payload".to_vec(),
    }]);
    vault.queue_mail_op(OutboundMailOp::SaveDraft {
        local_id: "draft-1".to_string(),
        existing_remote_id: None,
        from: "alice@elektrine.com".to_string(),
        to: "bob@elektrine.com".to_string(),
        cc: None,
        bcc: None,
        subject: "Secret Draft".to_string(),
        body: "Draft plaintext".to_string(),
        html_body: None,
        raw_rfc822: Some(b"Draft raw".to_vec()),
    });

    vault.lock();
    assert!(vault.drain_outbound().is_empty());
    assert_eq!(vault.failed_outbound_len(), 0);
    assert!(vault.drain_dav_ops().is_empty());
    assert!(vault.drain_mail_ops().is_empty());
}

#[test]
fn html_to_plaintext_never_panics_on_multibyte_utf8_near_ampersand() {
    use elektrined::vault::html_to_plaintext;

    for payload in [
        "&aaaaaaaaaaaa😀",
        "&aaaaaaaaaaa😀;",
        "&😀😀😀😀😀😀",
        "<p>R&D - café résumé 日本語テスト &amp; 🎉</p>",
        "&123456789012é",
        "&1234567890123é",
        "&日本語テスト;",
    ] {
        let out = html_to_plaintext(payload);
        assert!(!out.is_empty());
    }
    assert_eq!(html_to_plaintext("A &amp; B &lt;3&gt;"), "A & B <3>");
}

#[test]
fn vault_does_not_retain_plaintext_copies_and_reseals_on_rekey() {
    let mut vault = VaultStore::new_unlocked_default();
    let att = Attachment {
        filename: "secret.bin".to_string(),
        content_type: "application/octet-stream".to_string(),
        data: b"attachment-secret-bytes".to_vec(),
    };
    let stored = vault
        .store_mail_with_html(
            "INBOX",
            "alice@elektrine.com".to_string(),
            "bob@elektrine.com".to_string(),
            "Top Secret".to_string(),
            "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            "Sensitive mail body plaintext".to_string(),
            Some("<p>Sensitive HTML body</p>".to_string()),
            vec![att],
            HashSet::new(),
        )
        .unwrap();

    // Stored message must NOT keep plaintext copies in RAM alongside sealed blobs.
    let in_mem = vault.get_mail_ref("INBOX", &stored.id).unwrap();
    assert!(in_mem.body_plaintext.is_empty());
    assert!(in_mem.body_html.is_none());
    assert!(in_mem.attachments.is_empty());
    assert!(in_mem.raw_rfc822.is_none());

    // Small PQ WebDAV item and large overflow (> 64 KiB) WebDAV item both zeroize `item.data`.
    let small_payload = b"small-secret-webdav-item".to_vec();
    let large_payload = vec![0x5Au8; 70_000];
    vault
        .store_webdav_item(WebDavItem {
            path: "/files/small.txt".to_string(),
            content_type: "text/plain".to_string(),
            etag: "\"e1\"".to_string(),
            modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            data: small_payload.clone(),
            body_blob: None,
        })
        .unwrap();
    vault
        .store_webdav_item(WebDavItem {
            path: "/files/large.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            etag: "\"e2\"".to_string(),
            modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            data: large_payload.clone(),
            body_blob: None,
        })
        .unwrap();

    assert!(vault.get_webdav_item("/files/small.txt").unwrap().data.is_empty());
    assert!(vault.get_webdav_item("/files/large.bin").unwrap().data.is_empty());
    assert_eq!(vault.webdav_payload_len("/files/small.txt").unwrap(), small_payload.len());
    assert_eq!(vault.webdav_payload_len("/files/large.bin").unwrap(), large_payload.len());

    // Re-key while unlocked: must reseal all sealed blobs under the new MDK without retaining plaintext.
    vault
        .unlock_with_mdk([0x44u8; 32], CustodyMode::SovereignZeroKnowledge)
        .unwrap();

    let after_rekey = vault.get_mail_ref("INBOX", &stored.id).unwrap();
    assert!(after_rekey.body_plaintext.is_empty());
    assert!(after_rekey.body_html.is_none());
    assert!(after_rekey.attachments.is_empty());
    assert!(vault.get_webdav_item("/files/small.txt").unwrap().data.is_empty());
    assert!(vault.get_webdav_item("/files/large.bin").unwrap().data.is_empty());

    let (body, html, atts) = vault.unseal_mail_content(after_rekey).unwrap();
    assert_eq!(body, "Sensitive mail body plaintext");
    assert_eq!(html.as_deref(), Some("<p>Sensitive HTML body</p>"));
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0].data, b"attachment-secret-bytes");
    assert_eq!(vault.unseal_webdav_payload("/files/small.txt").unwrap(), small_payload);
    assert_eq!(vault.unseal_webdav_payload("/files/large.bin").unwrap(), large_payload);
}
