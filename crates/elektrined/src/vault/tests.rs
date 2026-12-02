use super::*;

#[test]
fn verify_server_hybrid_pubkey_matches_caps_nesting_depth() {
    let mut nested = serde_json::json!({ "public_key": "not-a-key" });
    for _ in 0..8 {
        nested = serde_json::json!({ "public_key": nested.to_string() });
    }
    assert!(!verify_server_hybrid_pubkey_matches(
        &nested,
        1,
        &[0u8; 32],
        &[0u8; 1184]
    ));
}

#[test]
fn p11_mail_index_consistency_across_mutations() {
    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("VaultIndexPass2026!")
        .unwrap();
    store.create_folder("Work");

    let mut f1 = HashSet::new();
    f1.insert("\\Seen".to_string());
    store
        .store_mail_with_headers(
            "INBOX",
            "a@example.com".to_string(),
            "b@example.com".to_string(),
            "Hello 1".to_string(),
            "2026-11-30T12:00:00Z".to_string(),
            "body 1".to_string(),
            None,
            Vec::new(),
            f1,
            ExtraMailHeaders::default(),
        )
        .unwrap();
    let m1_id = store.list_mail_ref("INBOX")[0].id.clone();

    store
        .store_mail_with_headers(
            "INBOX",
            "a@example.com".to_string(),
            "b@example.com".to_string(),
            "Hello 2".to_string(),
            "2026-11-30T12:01:00Z".to_string(),
            "body 2".to_string(),
            None,
            Vec::new(),
            HashSet::new(),
            ExtraMailHeaders::default(),
        )
        .unwrap();
    let m2_id = store.list_mail_ref("INBOX")[1].id.clone();

    assert!(store.get_mail_ref("inbox", &m1_id).is_some());
    assert!(store.get_mail_ref("Sent", &m1_id).is_none());
    assert_eq!(
        store.find_mail_anywhere_ref(&m2_id).map(|(f, _)| f),
        Some("INBOX")
    );

    let mut deleted_flags = HashSet::new();
    deleted_flags.insert("\\Deleted".to_string());
    assert!(store.set_mail_flags_in_folder("INBOX", &m1_id, deleted_flags));
    assert!(
        store
            .get_mail_ref("INBOX", &m1_id)
            .unwrap()
            .flags
            .contains("\\Deleted")
    );

    let m2_uid = store.get_mail_ref("INBOX", &m2_id).unwrap().uid;
    store
        .copy_or_move_uids("INBOX", "Work", |m| m.uid == m2_uid, false)
        .unwrap();
    assert!(store.get_mail_ref("INBOX", &m2_id).is_some());
    assert!(store.get_mail_ref("Work", &m2_id).is_some());

    let exp = store.expunge_folder_with_ids("INBOX", |_| true);
    assert_eq!(exp.len(), 1);
    assert!(!store.has_mail_id_anywhere(&m1_id));
    assert_eq!(
        store.get_mail_ref("INBOX", &m2_id).unwrap().subject,
        "Hello 2"
    );

    assert!(store.delete_mail("INBOX", &m2_id));
    assert!(store.has_mail_id_anywhere(&m2_id));
    assert!(store.get_mail_ref("INBOX", &m2_id).is_none());
    assert!(store.relocate_mail_to_folder(&m2_id, "Archive", HashSet::new()));
    assert!(store.get_mail_ref("Work", &m2_id).is_none());
    assert!(store.get_mail_ref("Archive", &m2_id).is_some());

    store
        .copy_or_move_uids("Archive", "Work", |_| true, false)
        .unwrap();
    assert!(store.rename_folder("Work", "Projects"));
    assert!(store.get_mail_ref("Projects", &m2_id).is_some());
    assert!(store.delete_folder("Projects"));
    assert!(store.get_mail_ref("Projects", &m2_id).is_none());
    assert!(store.get_mail_ref("Archive", &m2_id).is_some());
}
