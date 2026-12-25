use super::*;
use crate::vault::VaultStore;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::RwLock;

fn webdav_test_mutex() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[tokio::test]
async fn w4_18_webdav_unauthenticated_large_put_rejects_401_before_body_read() {
    let _guard = webdav_test_mutex().lock().await;
    reset_webdav_auth_failures();
    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("WebdavW418Pass2026!")
        .unwrap();
    let vault = Arc::new(RwLock::new(store));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(listener, v_clone).await;
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            format!(
                "PUT /files/huge.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 67108864\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    client.flush().await.unwrap();

    let mut resp = String::new();
    let read_res =
        tokio::time::timeout(Duration::from_millis(300), client.read_to_string(&mut resp)).await;
    assert!(
        read_res.is_ok(),
        "unauthenticated large PUT stalled waiting for body instead of immediate 401"
    );
    assert!(
        resp.contains("401 Unauthorized"),
        "expected 401 Unauthorized before buffering body, got: {resp:?}"
    );
    reset_webdav_auth_failures();
}

#[tokio::test]
async fn r3_w2_02_caldav_collection_delete_returns_405_and_preserves_events() {
    let _guard = webdav_test_mutex().lock().await;
    reset_webdav_auth_failures();
    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("WebdavR3W202Pass2026!")
        .unwrap();
    store.register_webdav_collection("/calendars/work/");
    store
        .store_webdav_item(crate::vault::WebDavItem {
            path: "/calendars/work/ev1.ics".to_string(),
            content_type: "text/calendar; charset=utf-8".to_string(),
            etag: "\"ev1-etag\"".to_string(),
            modified_at: "2026-11-30T12:00:00Z".to_string(),
            data: b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:ev1\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n".to_vec(),
            body_blob: None,
        })
        .unwrap();
    store.register_webdav_collection("/contacts/team/");
    store
        .store_webdav_item(crate::vault::WebDavItem {
            path: "/contacts/team/c1.vcf".to_string(),
            content_type: "text/vcard; charset=utf-8".to_string(),
            etag: "\"c1-etag\"".to_string(),
            modified_at: "2026-11-30T12:00:00Z".to_string(),
            data: b"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c1\r\nFN:Alice\r\nEND:VCARD\r\n".to_vec(),
            body_blob: None,
        })
        .unwrap();
    let cap = crate::http::derive_webdav_capability_token(store.bridge_password());
    let vault = Arc::new(RwLock::new(store));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(listener, v_clone).await;
    });

    for target in [
        format!("/dav-{cap}/calendars/work/"),
        format!("/dav-{cap}/contacts/team/"),
    ] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                format!(
                    "DELETE {target} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 405 "),
            "expected 405 Method Not Allowed for DELETE {target}, got: {resp:?}"
        );
        let header_block = resp.split("\r\n\r\n").next().unwrap_or("");
        let allow_line = header_block
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("allow:"))
            .unwrap_or("");
        assert!(
            !allow_line.contains("DELETE"),
            "Allow header must not advertise DELETE for CalDAV/CardDAV collection, got: {allow_line:?}"
        );
    }

    let v = vault.read().await;
    assert!(v.webdav_collections.contains("/calendars/work/"));
    assert!(v.webdav_collections.contains("/contacts/team/"));
    assert!(v.get_webdav_item("/calendars/work/ev1.ics").is_some());
    assert!(v.get_webdav_item("/contacts/team/c1.vcf").is_some());
    assert!(!v.has_pending_dav_op("/calendars/work/ev1.ics"));
    assert!(!v.has_pending_dav_op("/contacts/team/c1.vcf"));
    reset_webdav_auth_failures();
}

#[tokio::test]
async fn p11_webdav_head_returns_content_length_without_decrypting() {
    let _guard = webdav_test_mutex().lock().await;
    reset_webdav_auth_failures();
    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("WebdavP11HeadPass2026!")
        .unwrap();
    store
        .store_webdav_item(crate::vault::WebDavItem {
            path: "/files/sample.bin".to_string(),
            content_type: "application/octet-stream".to_string(),
            etag: "\"sample-etag\"".to_string(),
            modified_at: "2026-11-30T12:00:00Z".to_string(),
            data: vec![b'Y'; 123],
            body_blob: None,
        })
        .unwrap();
    let sealed_blob = store
        .webdav_items
        .get("/files/sample.bin")
        .unwrap()
        .body_blob
        .clone();
    assert!(sealed_blob.is_some());
    assert!(
        store
            .webdav_items
            .get("/files/sample.bin")
            .unwrap()
            .data
            .is_empty(),
        "VaultStore must zeroize plaintext WebDavItem.data after sealing"
    );
    assert_eq!(store.webdav_payload_len("/files/sample.bin").unwrap(), 123);
    assert_eq!(
        store
            .unseal_webdav_payload("/files/sample.bin")
            .unwrap()
            .len(),
        123
    );

    let cap = crate::http::derive_webdav_capability_token(store.bridge_password());
    let vault = Arc::new(RwLock::new(store));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(listener, v_clone).await;
    });

    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            format!(
                "HEAD /dav-{cap}/files/sample.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    client.flush().await.unwrap();

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.unwrap();
    let resp_str = String::from_utf8_lossy(&resp);
    let (head_block, body_block) = resp_str.split_once("\r\n\r\n").unwrap();
    assert!(head_block.starts_with("HTTP/1.1 200 OK"));
    assert!(
        head_block
            .to_ascii_lowercase()
            .contains("content-length: 123")
    );
    assert!(body_block.is_empty());
    reset_webdav_auth_failures();
}

#[tokio::test]
async fn webdav_auth_lockout_cannot_be_bypassed_by_rotating_usernames() {
    let _guard = webdav_test_mutex().lock().await;
    reset_webdav_auth_failures();

    let mut store = VaultStore::new_locked();
    store
        .initialize_with_passphrase("WebdavRotateLockoutPass2026!")
        .unwrap();
    let bridge_pw = store.bridge_password().to_string();
    let vault = Arc::new(RwLock::new(store));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let port = addr.port();
    let v_clone = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(listener, v_clone).await;
    });

    let threshold = MAX_WEBDAV_AUTH_FAILURES.saturating_mul(2);
    for idx in 0..threshold {
        let creds = crate::crypto::b64::BASE64_STANDARD.encode(format!("rot_user_{idx}:wrong-pw"));
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                format!(
                    "PROPFIND /files/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Basic {creds}\r\nDepth: 1\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.flush().await.unwrap();
        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 401 "),
            "expected 401 on attempt {idx}, got: {resp:?}"
        );
    }

    // Even with a brand-new username and the valid password, the IP must now get 429 lockout.
    let valid_creds =
        crate::crypto::b64::BASE64_STANDARD.encode(format!("brand_new_user:{bridge_pw}"));
    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(
            format!(
                "PROPFIND /files/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Basic {valid_creds}\r\nDepth: 1\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    client.flush().await.unwrap();
    let mut locked_resp = String::new();
    client.read_to_string(&mut locked_resp).await.unwrap();
    assert!(
        locked_resp.starts_with("HTTP/1.1 429 "),
        "expected 429 Too Many Requests after rotating usernames, got: {locked_resp:?}"
    );

    reset_webdav_auth_failures();
}
