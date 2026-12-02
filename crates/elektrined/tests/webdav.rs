use elektrined::crypto::b64::*;
use elektrined::vault::{VaultStore, WebDavItem};
use elektrined::webdav::run_webdav_server;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

async fn setup_webdav_server() -> (std::net::SocketAddr, Arc<RwLock<VaultStore>>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut initial = VaultStore::new_unlocked_default();
    let bridge_pw = initial.bridge_password().to_string();

    initial
        .store_webdav_item(WebDavItem {
            path: "/calendars/default/planning.ics".to_string(),
            content_type: "text/calendar; charset=utf-8".to_string(),
            etag: "\"cal-1\"".to_string(),
            modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            data:
                b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nSUMMARY:Quarterly Planning\r\nEND:VCALENDAR\r\n"
                    .to_vec(),
            body_blob: None,
        })
        .unwrap();

    initial
        .store_webdav_item(WebDavItem {
            path: "/contacts/default/alice.vcf".to_string(),
            content_type: "text/vcard; charset=utf-8".to_string(),
            etag: "\"card-1\"".to_string(),
            modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
            data: b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice Example\r\nEND:VCARD\r\n".to_vec(),
            body_blob: None,
        })
        .unwrap();

    let vault = Arc::new(RwLock::new(initial));
    let v = vault.clone();
    tokio::spawn(async move {
        let _ = run_webdav_server(listener, v).await;
    });

    (addr, vault, bridge_pw)
}

async fn send_webdav_req(addr: std::net::SocketAddr, bridge_pw: &str, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let authed_req = if !req.to_ascii_lowercase().contains("\r\nauthorization:") {
        let b64 = BASE64_STANDARD.encode(format!("elektrine:{bridge_pw}"));
        if let Some((first_line, rest)) = req.split_once("\r\n") {
            format!("{first_line}\r\nAuthorization: Basic {b64}\r\n{rest}")
        } else {
            req.to_string()
        }
    } else {
        req.to_string()
    };
    stream.write_all(authed_req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut response = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            break;
        }
        response.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&response).to_string()
}

#[tokio::test]
async fn options_propfind_and_reports() {
    let (addr, _, pw) = setup_webdav_server().await;

    let opt_resp = send_webdav_req(
        addr,
        &pw,
        &format!("OPTIONS / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(opt_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(opt_resp.contains("DAV: 1, 2, calendar-access, addressbook"));
    assert!(opt_resp.contains("Allow: OPTIONS, GET, HEAD, POST, PUT, DELETE, PROPFIND, REPORT"));

    let prop_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PROPFIND /calendars/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(prop_resp.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(prop_resp.contains("<D:multistatus"));
    assert!(prop_resp.contains(
        "<APPLE:calendar-color xmlns:APPLE=\"http://apple.com/ns/ical/\">#1f5f99FF</APPLE:calendar-color>"
    ));
    assert!(prop_resp.contains("<D:href>/calendars/default/planning.ics</D:href>"));
    assert!(
        prop_resp.contains("<D:getcontenttype>text/calendar; charset=utf-8</D:getcontenttype>")
    );

    let cal_body = "<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"/>";
    let cal_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /calendars/default/ HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cal_body}",
            cal_body.len()
        ),
    )
    .await;
    assert!(cal_resp.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(cal_resp.contains("<C:calendar-data>"));
    assert!(cal_resp.contains("Quarterly Planning"));

    let card_body = "<CARD:addressbook-query xmlns:CARD=\"urn:ietf:params:xml:ns:carddav\"/>";
    let card_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /contacts/default/ HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{card_body}",
            card_body.len()
        ),
    )
    .await;
    assert!(card_resp.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(card_resp.contains("<CARD:address-data>"));
    assert!(card_resp.contains("Alice Example"));
}

#[tokio::test]
async fn put_get_delete_and_large_payload_streaming() {
    let (addr, _, pw) = setup_webdav_server().await;
    let content = "Encrypted storage note payload.";

    let put_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /files/note.txt HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{content}",
            content.len()
        ),
    )
    .await;
    assert!(put_resp.starts_with("HTTP/1.1 201 Created"));

    let get_req =
        format!("GET /files/note.txt HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    let get_resp = send_webdav_req(addr, &pw, &get_req).await;
    assert!(get_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(get_resp.contains(content));

    let del_resp = send_webdav_req(
        addr,
        &pw,
        &format!("DELETE /files/note.txt HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(del_resp.starts_with("HTTP/1.1 200 OK"));

    let get_after_del = send_webdav_req(addr, &pw, &get_req).await;
    assert!(get_after_del.starts_with("HTTP/1.1 404 Not Found"));

    let auth_b64 = BASE64_STANDARD.encode(format!("elektrine:{pw}"));
    let mut large_payload = vec![0u8; 160 * 1024];
    for (idx, b) in large_payload.iter_mut().enumerate() {
        *b = ((idx * 31 + 7) & 0xFF) as u8;
    }

    let put_headers = format!(
        "PUT /files/large_160kb.bin HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {auth_b64}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        large_payload.len()
    );
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(put_headers.as_bytes()).await.unwrap();
    for chunk in large_payload.chunks(16 * 1024) {
        stream.write_all(chunk).await.unwrap();
        stream.flush().await.unwrap();
    }
    let mut raw_put_resp = Vec::new();
    stream.read_to_end(&mut raw_put_resp).await.unwrap();
    assert!(String::from_utf8_lossy(&raw_put_resp).starts_with("HTTP/1.1 201 Created"));

    let mut get_stream = TcpStream::connect(addr).await.unwrap();
    get_stream
        .write_all(
            format!(
                "GET /files/large_160kb.bin HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {auth_b64}\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut raw_get = Vec::new();
    get_stream.read_to_end(&mut raw_get).await.unwrap();
    let hdr_end = raw_get.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert!(String::from_utf8_lossy(&raw_get[..hdr_end]).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(&raw_get[hdr_end + 4..], large_payload.as_slice());
}

#[tokio::test]
async fn auth_locked_status_and_xml_escaping() {
    let (addr, vault, pw) = setup_webdav_server().await;

    let mut unauth_stream = TcpStream::connect(addr).await.unwrap();
    unauth_stream
        .write_all(
            format!("PROPFIND /files/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut unauth_buf = Vec::new();
    unauth_stream.read_to_end(&mut unauth_buf).await.unwrap();
    let unauth_str = String::from_utf8_lossy(&unauth_buf);
    assert!(unauth_str.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(unauth_str.contains("WWW-Authenticate: Basic realm=\"elektrined\""));

    let inject_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PROPFIND /calendars/<inject_tag>val</inject_tag>/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(inject_resp.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(inject_resp.contains("&lt;inject_tag&gt;val&lt;/inject_tag&gt;"));
    assert!(!inject_resp.contains("<inject_tag>val</inject_tag>"));

    let malicious_vcal = "BEGIN:VCALENDAR\r\nSUMMARY:Breakout]]><evil:tag>HACK</evil:tag><![CDATA[test\r\nEND:VCALENDAR";
    {
        vault
            .write()
            .await
            .store_webdav_item(WebDavItem {
                path: "/calendars/default/breakout.ics".to_string(),
                content_type: "text/calendar".to_string(),
                etag: "\"breakout-1\"".to_string(),
                modified_at: "Sun, 15 Nov 2026 12:00:00 GMT".to_string(),
                data: malicious_vcal.as_bytes().to_vec(),
                body_blob: None,
            })
            .unwrap();
    }

    let cdata_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /calendars/default/ HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/xml\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(cdata_resp.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(cdata_resp.contains("]]]]><![CDATA[>"));
    assert!(!cdata_resp.contains("Breakout]]><evil:tag>"));

    vault.write().await.lock();

    let opt_resp = send_webdav_req(
        addr,
        &pw,
        &format!("OPTIONS / HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(opt_resp.starts_with("HTTP/1.1 200 OK"));

    let locked_get = send_webdav_req(
        addr,
        &pw,
        &format!("GET /calendars/default/planning.ics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(locked_get.starts_with("HTTP/1.1 423 Locked"));

    let locked_put = send_webdav_req(
        addr,
        &pw,
        &format!("PUT /files/test.txt HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest"),
    )
    .await;
    assert!(locked_put.starts_with("HTTP/1.1 423 Locked"));

    let locked_report = send_webdav_req(
        addr,
        &pw,
        &format!("REPORT /calendars/default/ HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(locked_report.starts_with("HTTP/1.1 423 Locked"));
}

#[tokio::test]
async fn finder_and_windows_webclient_digest_mkcol_move_copy_lock_and_chunked_put() {
    use elektrined::http::md5_hex;

    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(
        md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
        "d174ab98d277d9f5a5611c2c9f419d9f"
    );

    let (addr, _, pw) = setup_webdav_server().await;

    let mut opt_stream = TcpStream::connect(addr).await.unwrap();
    opt_stream
        .write_all(
            format!("OPTIONS /files/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut opt_buf = Vec::new();
    opt_stream.read_to_end(&mut opt_buf).await.unwrap();
    let opt_str = String::from_utf8_lossy(&opt_buf);
    assert!(opt_str.starts_with("HTTP/1.1 200 OK"));
    assert!(opt_str.contains("DAV: 1, 2"));
    assert!(opt_str.contains("MS-Author-Via: DAV"));

    let mut ch_stream = TcpStream::connect(addr).await.unwrap();
    ch_stream
        .write_all(
            format!(
                "PROPFIND /files/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut ch_buf = Vec::new();
    ch_stream.read_to_end(&mut ch_buf).await.unwrap();
    let ch_str = String::from_utf8_lossy(&ch_buf);
    assert!(ch_str.starts_with("HTTP/1.1 401 Unauthorized"));
    assert!(ch_str.contains("WWW-Authenticate: Digest realm=\"elektrined\""));

    let nonce = ch_str
        .lines()
        .find(|l| l.starts_with("WWW-Authenticate: Digest"))
        .and_then(|l| l.split("nonce=\"").nth(1))
        .and_then(|r| r.split('"').next())
        .expect("digest nonce");
    let nc = "00000001";
    let cnonce = "abcdef0123456789";
    let uri = "/files/";
    let ha1 = md5_hex(format!("antifield:elektrined:{pw}").as_bytes());
    let ha2 = md5_hex(format!("PROPFIND:{uri}").as_bytes());
    let digest_resp = md5_hex(format!("{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}").as_bytes());

    let mut dig_stream = TcpStream::connect(addr).await.unwrap();
    dig_stream
        .write_all(
            format!(
                "PROPFIND {uri} HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nAuthorization: Digest username=\"antifield\", realm=\"elektrined\", nonce=\"{nonce}\", uri=\"{uri}\", qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{digest_resp}\", algorithm=MD5\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut dig_buf = Vec::new();
    dig_stream.read_to_end(&mut dig_buf).await.unwrap();
    let dig_str = String::from_utf8_lossy(&dig_buf);
    assert!(
        dig_str.starts_with("HTTP/1.1 207 Multi-Status"),
        "Digest auth PROPFIND failed: {dig_str}"
    );

    let missing_prop = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PROPFIND /files/.DS_Store HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(missing_prop.starts_with("HTTP/1.1 404 Not Found"));

    let mkcol = send_webdav_req(
        addr,
        &pw,
        &format!(
            "MKCOL /files/New%20Folder/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(mkcol.starts_with("HTTP/1.1 201 Created"));

    let chunked_body = "5\r\nHello\r\n7\r\n World!\r\n0\r\n\r\n";
    let chunked_put = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /files/New%20Folder/My%20Doc.txt HTTP/1.1\r\nHost: {addr}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunked_body}"
        ),
    )
    .await;
    assert!(chunked_put.starts_with("HTTP/1.1 201 Created"));

    let lock_resp = send_webdav_req(
        addr,
        &pw,
        &format!("LOCK /files/New%20Folder/My%20Doc.txt HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(lock_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(lock_resp.contains("Lock-Token: <opaquelocktoken:"));

    let unlock_resp = send_webdav_req(
        addr,
        &pw,
        &format!("UNLOCK /files/New%20Folder/My%20Doc.txt HTTP/1.1\r\nHost: {addr}\r\nLock-Token: <opaquelocktoken:test>\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(unlock_resp.starts_with("HTTP/1.1 204 No Content"));

    let proppatch_resp = send_webdav_req(
        addr,
        &pw,
        &format!("PROPPATCH /files/New%20Folder/My%20Doc.txt HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(proppatch_resp.starts_with("HTTP/1.1 207 Multi-Status"));

    let move_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "MOVE /files/New%20Folder/My%20Doc.txt HTTP/1.1\r\nHost: {addr}\r\nDestination: http://{addr}/files/New%20Folder/Renamed.txt\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(move_resp.starts_with("HTTP/1.1 201 Created"));

    let get_moved = send_webdav_req(
        addr,
        &pw,
        &format!("GET /files/New%20Folder/Renamed.txt HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(get_moved.starts_with("HTTP/1.1 200 OK"));
    assert!(get_moved.ends_with("Hello World!"));

    let copy_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "COPY /files/New%20Folder/Renamed.txt HTTP/1.1\r\nHost: {addr}\r\nDestination: /files/Copy.txt\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(copy_resp.starts_with("HTTP/1.1 201 Created"));

    let dir_listing = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PROPFIND /files/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(dir_listing.contains("<D:href>/files/New%20Folder/</D:href>"));
    assert!(dir_listing.contains("<D:href>/files/Copy.txt</D:href>"));
}

#[tokio::test]
async fn windows_mrxdav_capability_path_and_keep_alive_pipelined_session() {
    use elektrined::http::derive_webdav_capability_token;

    let (addr, _, pw) = setup_webdav_server().await;
    let port = addr.port();
    let cap = derive_webdav_capability_token(&pw);

    let mut bad_stream = TcpStream::connect(addr).await.unwrap();
    bad_stream
        .write_all(
            format!(
                "PROPFIND /dav-00000000000000000000000000000000/files HTTP/1.1\r\nHost: localhost:{port}\r\nDepth: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let mut bad_buf = Vec::new();
    bad_stream.read_to_end(&mut bad_buf).await.unwrap();
    assert!(String::from_utf8_lossy(&bad_buf).starts_with("HTTP/1.1 401 Unauthorized"));

    let mut keep_stream = TcpStream::connect(addr).await.unwrap();
    let payload = "Windows Explorer WebDAV payload";
    let pipelined = format!(
        "OPTIONS /dav-{cap}/files HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: Keep-Alive\r\n\r\n\
         PROPFIND /dav-{cap}/files HTTP/1.1\r\nHost: localhost:{port}\r\nDepth: 0\r\nConnection: Keep-Alive\r\n\r\n\
         PUT /dav-{cap}/files/win_doc.txt HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Length: {}\r\nConnection: Keep-Alive\r\n\r\n{payload}\
         MOVE /dav-{cap}/files/win_doc.txt HTTP/1.1\r\nHost: localhost:{port}\r\nDestination: http://localhost:{port}/dav-{cap}/files/win_renamed.txt\r\nConnection: Keep-Alive\r\n\r\n\
         PROPFIND /dav-{cap}/files/ HTTP/1.1\r\nHost: localhost:{port}\r\nDepth: 1\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    keep_stream.write_all(pipelined.as_bytes()).await.unwrap();
    keep_stream.flush().await.unwrap();

    let mut all_resp = Vec::new();
    keep_stream.read_to_end(&mut all_resp).await.unwrap();
    let transcript = String::from_utf8_lossy(&all_resp);

    assert!(transcript.contains("HTTP/1.1 200 OK\r\n"));
    assert!(transcript.contains("Public: OPTIONS, GET, HEAD"));
    assert!(transcript.contains("Connection: keep-alive\r\n"));
    assert!(transcript.contains("HTTP/1.1 207 Multi-Status\r\n"));
    assert!(transcript.contains(&format!("<D:href>/dav-{cap}/files/</D:href>")));
    assert!(transcript.contains("HTTP/1.1 201 Created\r\n"));
    assert!(transcript.contains(&format!(
        "<D:href>/dav-{cap}/files/win_renamed.txt</D:href>"
    )));
}

#[tokio::test]
async fn head_returns_exact_content_length_with_empty_body_preserving_keepalive() {
    let (addr, vault, pw) = setup_webdav_server().await;
    let file_bytes = b"Exact RFC 9110 Section 9.3.2 WebDAV HEAD payload length verification bytes!";
    {
        let mut v = vault.write().await;
        v.store_webdav_item(WebDavItem {
            path: "/files/rfc9110.txt".to_string(),
            content_type: "text/plain; charset=utf-8".to_string(),
            etag: "\"head-etag-1\"".to_string(),
            modified_at: "Tue, 17 Nov 2026 12:00:00 GMT".to_string(),
            data: file_bytes.to_vec(),
            body_blob: None,
        })
        .unwrap();
    }

    let get_col = send_webdav_req(
        addr,
        &pw,
        &format!("GET /files/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    let (_, col_body) = get_col.split_once("\r\n\r\n").unwrap();
    let expected_col_len = col_body.len();
    assert!(expected_col_len > 0);

    let b64 = BASE64_STANDARD.encode(format!("elektrine:{pw}"));
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let pipelined = format!(
        "HEAD /files/rfc9110.txt HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {b64}\r\nConnection: keep-alive\r\n\r\n\
         HEAD /files/ HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {b64}\r\nConnection: keep-alive\r\n\r\n\
         GET /files/rfc9110.txt HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {b64}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(pipelined.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let transcript = String::from_utf8(raw).unwrap();

    let parts: Vec<&str> = transcript.split("\r\n\r\n").collect();
    assert_eq!(
        parts.len(),
        4,
        "expected 2 header-only HEAD responses + 1 GET header + 1 GET body, got:\n{transcript}"
    );
    assert!(parts[0].starts_with("HTTP/1.1 200 OK"));
    assert!(
        parts[0].contains(&format!("Content-Length: {}\r\n", file_bytes.len())),
        "HEAD on file must report exact GET Content-Length ({}), got:\n{}",
        file_bytes.len(),
        parts[0]
    );
    assert!(parts[1].starts_with("HTTP/1.1 200 OK"));
    assert!(
        parts[1].contains(&format!("Content-Length: {expected_col_len}\r\n")),
        "HEAD on collection must report exact HTML listing Content-Length ({expected_col_len}), got:\n{}",
        parts[1]
    );
    assert!(parts[2].starts_with("HTTP/1.1 200 OK"));
    assert_eq!(parts[3].as_bytes(), file_bytes);
}

#[tokio::test]
async fn multiget_returns_only_requested_hrefs_and_report_404_on_missing_collection() {
    use elektrined::http::derive_webdav_capability_token;

    let (addr, vault, pw) = setup_webdav_server().await;
    let cap = derive_webdav_capability_token(&pw);
    {
        let mut v = vault.write().await;
        v.store_webdav_item(WebDavItem {
            path: "/calendars/default/standup.ics".to_string(),
            content_type: "text/calendar; charset=utf-8".to_string(),
            etag: "\"cal-2\"".to_string(),
            modified_at: "Tue, 17 Nov 2026 12:00:00 GMT".to_string(),
            data: b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nSUMMARY:Daily Standup\r\nEND:VCALENDAR\r\n"
                .to_vec(),
            body_blob: None,
        })
        .unwrap();
        v.store_webdav_item(WebDavItem {
            path: "/calendars/default/retro.ics".to_string(),
            content_type: "text/calendar; charset=utf-8".to_string(),
            etag: "\"cal-3\"".to_string(),
            modified_at: "Tue, 17 Nov 2026 12:00:00 GMT".to_string(),
            data: b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nSUMMARY:Sprint Retro\r\nEND:VCALENDAR\r\n"
                .to_vec(),
            body_blob: None,
        })
        .unwrap();
        v.store_webdav_item(WebDavItem {
            path: "/contacts/default/bob smith.vcf".to_string(),
            content_type: "text/vcard; charset=utf-8".to_string(),
            etag: "\"card-2\"".to_string(),
            modified_at: "Tue, 17 Nov 2026 12:00:00 GMT".to_string(),
            data: b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob Smith\r\nEND:VCARD\r\n".to_vec(),
            body_blob: None,
        })
        .unwrap();
        v.store_webdav_item(WebDavItem {
            path: "/contacts/default/carol.vcf".to_string(),
            content_type: "text/vcard; charset=utf-8".to_string(),
            etag: "\"card-3\"".to_string(),
            modified_at: "Tue, 17 Nov 2026 12:00:00 GMT".to_string(),
            data: b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Carol Dan\r\nEND:VCARD\r\n".to_vec(),
            body_blob: None,
        })
        .unwrap();
    }

    let missing_cal_report = "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><D:prop><D:getetag/></D:prop></C:calendar-query>";
    let missing_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /calendars/does-not-exist/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{missing_cal_report}",
            missing_cal_report.len()
        ),
    )
    .await;
    assert!(
        missing_resp.starts_with("HTTP/1.1 404 Not Found"),
        "expected 404 for REPORT on non-existent calendar collection, got:\n{missing_resp}"
    );

    let cal_multiget = "<C:calendar-multiget xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
        <D:prop><D:getetag/><C:calendar-data/></D:prop>\
        <D:href>/calendars/default/standup.ics</D:href>\
        <D:href>/calendars/default/ghost.ics</D:href>\
        </C:calendar-multiget>";
    let cal_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /calendars/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{cal_multiget}",
            cal_multiget.len()
        ),
    )
    .await;
    assert!(cal_resp.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(cal_resp.contains("SUMMARY:Daily Standup"));
    assert!(cal_resp.contains("<D:href>/calendars/default/ghost.ics</D:href>"));
    assert!(cal_resp.contains("HTTP/1.1 404 Not Found"));
    assert!(
        !cal_resp.contains("Quarterly Planning") && !cal_resp.contains("Sprint Retro"),
        "calendar-multiget must NOT leak unrequested sibling events:\n{cal_resp}"
    );

    let card_multiget = format!(
        "<CR:addressbook-multiget xmlns=\"DAV:\" xmlns:CR=\"urn:ietf:params:xml:ns:carddav\">\
         <prop><getetag/><CR:address-data/></prop>\
         <href>/dav-{cap}/contacts/default/bob%20smith.vcf</href>\
         </CR:addressbook-multiget>"
    );
    let card_resp = send_raw_dav(
        addr,
        &format!(
            "REPORT /dav-{cap}/contacts/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{card_multiget}",
            card_multiget.len()
        ),
    )
    .await;
    assert!(card_resp.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(card_resp.contains("FN:Bob Smith"));
    assert!(
        !card_resp.contains("Alice Example") && !card_resp.contains("Carol Dan"),
        "addressbook-multiget must NOT leak unrequested sibling contacts:\n{card_resp}"
    );
}

async fn send_raw_dav(addr: std::net::SocketAddr, req: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    String::from_utf8_lossy(&buf).to_string()
}

#[tokio::test]
async fn apple_coredav_principal_discovery_and_well_known_propfind_redirects() {
    use elektrined::http::derive_webdav_capability_token;

    let (addr, _, pw) = setup_webdav_server().await;
    let cap = derive_webdav_capability_token(&pw);

    let principal_resp = send_raw_dav(
        addr,
        &format!(
            "PROPFIND /dav-{cap}/principals/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(principal_resp.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(principal_resp.contains("<D:principal/>"));
    assert!(principal_resp.contains(&format!(
        "<D:principal-URL><D:href>/dav-{cap}/principals/default/</D:href></D:principal-URL>"
    )));
    assert!(principal_resp.contains(&format!(
        "<C:calendar-home-set><D:href>/dav-{cap}/calendars/</D:href></C:calendar-home-set>"
    )));
    assert!(principal_resp.contains(&format!(
        "<CARD:addressbook-home-set><D:href>/dav-{cap}/contacts/</D:href></CARD:addressbook-home-set>"
    )));
    assert!(principal_resp.contains("<D:current-user-privilege-set>"));

    let cal_home = send_raw_dav(
        addr,
        &format!(
            "PROPFIND /dav-{cap}/calendars/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(cal_home.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(cal_home.contains("<D:collection/><C:calendar/>"));
    assert!(cal_home.contains("<C:supported-calendar-component-set>"));
    assert!(cal_home.contains("<CS:getctag>"));

    for wk in ["/.well-known/caldav", "/.well-known/carddav"] {
        let wk_resp = send_webdav_req(
            addr,
            &pw,
            &format!(
                "PROPFIND {wk} HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nConnection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(wk_resp.starts_with("HTTP/1.1 301 Moved Permanently"));
        assert!(wk_resp.contains("Location: /principals/default/"));
    }

    let put_jpg = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /files/photo.jpg HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nJPEG"
        ),
    )
    .await;
    assert!(put_jpg.starts_with("HTTP/1.1 201 Created"));

    let files_prop = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PROPFIND /files/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(files_prop.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(!files_prop.contains("<D:principal-URL>"));
    assert!(!files_prop.contains("<C:calendar-home-set>"));
    assert!(!files_prop.contains("<CARD:addressbook-home-set>"));
    assert!(files_prop.contains("<D:getcontenttype>image/jpeg</D:getcontenttype>"));
}

#[tokio::test]
async fn eld09_webdav_files_csp_attachment_headers_and_crlf_response_sanitization() {
    use elektrined::http::write_http_response_keepalive;

    let (addr, vault, _cap) = setup_webdav_server().await;
    let pw = vault.read().await.bridge_password().to_string();

    let xss_payload = "<html><body><script>alert('xss')</script></body></html>";
    let put_html = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /files/malicious.html HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xss_payload}",
            xss_payload.len()
        ),
    )
    .await;
    assert!(put_html.starts_with("HTTP/1.1 201 Created"));

    for method in ["GET", "HEAD"] {
        let resp = send_webdav_req(
            addr,
            &pw,
            &format!("{method} /files/malicious.html HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"));
        assert!(
            resp.contains("Content-Security-Policy: sandbox; default-src 'none'\r\n"),
            "missing sandbox CSP on {method}: {resp}"
        );
        assert!(
            resp.contains("X-Content-Type-Options: nosniff\r\n"),
            "missing nosniff on {method}: {resp}"
        );
        assert!(
            resp.contains("Content-Disposition: attachment\r\n"),
            "missing Content-Disposition: attachment on {method}: {resp}"
        );
    }

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = l.accept().await.unwrap();
        let headers = [(
            "X-Test\r\nInjected-Name",
            "safe-val\r\nEvil-Header: 1\0trailing",
        )];
        write_http_response_keepalive(&mut sock, "200 OK\r\nBad: 1", &headers, b"ok", false)
            .await
            .unwrap();
    });
    let mut client = TcpStream::connect(raw_addr).await.unwrap();
    let mut raw_resp = Vec::new();
    client.read_to_end(&mut raw_resp).await.unwrap();
    let resp_text = String::from_utf8(raw_resp).unwrap();
    assert!(!resp_text.contains("\r\nEvil-Header:"));
    assert!(!resp_text.contains('\0'));
    assert!(resp_text.contains("X-TestInjected-Name: safe-valEvil-Header: 1trailing\r\n"));
}

#[tokio::test]
async fn thunderbird_sync_collection_returns_sync_token_content_type_and_autoconfig_dav_urls() {
    use elektrined::config::Config;
    use elektrined::ui::autoconfig::build_thunderbird_autoconfig_xml;

    let (addr, vault, _cap) = setup_webdav_server().await;
    let pw = vault.read().await.bridge_password().to_string();

    let vcard = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:tb-cnt-1\r\nFN:Thunderbird Contact\r\nEMAIL:tb@elektrine.com\r\nEND:VCARD\r\n";
    let put_card = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /contacts/default/tb-cnt-1.vcf HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/vcard; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{vcard}",
            vcard.len()
        ),
    )
    .await;
    assert!(put_card.starts_with("HTTP/1.1 201 Created"));

    let sync_req_1 = "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/><D:getcontenttype/></D:prop></D:sync-collection>";
    let sync_resp_1 = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /contacts/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sync_req_1}",
            sync_req_1.len()
        ),
    )
    .await;
    assert!(sync_resp_1.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(sync_resp_1.contains("<D:href>/contacts/default/tb-cnt-1.vcf</D:href>"));
    assert!(sync_resp_1.contains("<D:getcontenttype>text/vcard; charset=utf-8</D:getcontenttype>"));
    assert!(sync_resp_1.contains("<D:sync-token>data:,ctag-"));

    let token_start = sync_resp_1.find("<D:sync-token>").unwrap() + "<D:sync-token>".len();
    let token_end = sync_resp_1[token_start..].find("</D:sync-token>").unwrap() + token_start;
    let issued_token = &sync_resp_1[token_start..token_end];

    let sync_req_2 = format!(
        "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>{issued_token}</D:sync-token><D:sync-level>1</D:sync-level><D:prop><D:getetag/><D:getcontenttype/></D:prop></D:sync-collection>"
    );
    let sync_resp_2 = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /contacts/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sync_req_2}",
            sync_req_2.len()
        ),
    )
    .await;
    assert!(sync_resp_2.starts_with("HTTP/1.1 207 Multi-Status"));
    assert!(!sync_resp_2.contains("<D:response>"));
    assert!(sync_resp_2.contains(&format!("<D:sync-token>{issued_token}</D:sync-token>")));

    let cfg = Config::default();
    let xml = build_thunderbird_autoconfig_xml(&cfg, Some("alice"));
    assert!(xml.contains("<addressBook type=\"carddav\">"));
    assert!(xml.contains("/contacts/default/</serverURL>"));
    assert!(xml.contains("<calendar type=\"caldav\">"));
    assert!(xml.contains("/calendars/default/</serverURL>"));
}

#[tokio::test]
async fn webdav_all_gets_have_sandbox_csp_and_caldav_carddav_restrict_active_mimes_and_auth_cap() {
    let (addr, vault, _cap) = setup_webdav_server().await;
    let pw = vault.read().await.bridge_password().to_string();

    let xss = "<script>alert(1)</script>";
    let put_cal = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /calendars/default/evil.html HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xss}",
            xss.len()
        ),
    )
    .await;
    assert!(put_cal.starts_with("HTTP/1.1 201 Created"));

    let put_card = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /contacts/default/evil.svg HTTP/1.1\r\nHost: {addr}\r\nContent-Type: image/svg+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xss}",
            xss.len()
        ),
    )
    .await;
    assert!(put_card.starts_with("HTTP/1.1 201 Created"));

    let get_cal = send_webdav_req(
        addr,
        &pw,
        &format!(
            "GET /calendars/default/evil.html HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(get_cal.starts_with("HTTP/1.1 200 OK"));
    assert!(get_cal.contains("Content-Type: text/calendar; charset=utf-8\r\n"));
    assert!(!get_cal.contains("text/html"));
    assert!(get_cal.contains("Content-Security-Policy: sandbox; default-src 'none'\r\n"));
    assert!(get_cal.contains("X-Content-Type-Options: nosniff\r\n"));

    let get_card = send_webdav_req(
        addr,
        &pw,
        &format!(
            "GET /contacts/default/evil.svg HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(get_card.starts_with("HTTP/1.1 200 OK"));
    assert!(get_card.contains("Content-Type: text/vcard; charset=utf-8\r\n"));
    assert!(!get_card.contains("image/svg+xml"));
    assert!(get_card.contains("Content-Security-Policy: sandbox; default-src 'none'\r\n"));
    assert!(get_card.contains("X-Content-Type-Options: nosniff\r\n"));

    let get_cal_col = send_webdav_req(
        addr,
        &pw,
        &format!("GET /calendars/default/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(get_cal_col.starts_with("HTTP/1.1 200 OK"));
    assert!(get_cal_col.contains("Content-Security-Policy: sandbox; default-src 'none'\r\n"));
    assert!(get_cal_col.contains("X-Content-Type-Options: nosniff\r\n"));

    let bad_b64 = BASE64_STANDARD.encode("elektrine:wrong-password");
    let mut stream = TcpStream::connect(addr).await.unwrap();
    for attempt in 1..=5 {
        let req = format!(
            "GET /files/ HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Basic {bad_b64}\r\nConnection: keep-alive\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();

        let mut resp_buf = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "unexpected EOF on attempt {attempt}");
            resp_buf.extend_from_slice(&chunk[..n]);
            if resp_buf.windows(4).any(|w| w == b"\r\n\r\n")
                && String::from_utf8_lossy(&resp_buf).contains("Authentication required.")
            {
                break;
            }
        }
        let resp = String::from_utf8_lossy(&resp_buf);
        assert!(resp.starts_with("HTTP/1.1 401 Unauthorized"));
        if attempt == 5 {
            assert!(
                resp.contains("Connection: close\r\n"),
                "expected Connection: close on 5th failed auth, got: {resp}"
            );
        }
    }
    let mut eof_buf = [0u8; 64];
    let n = stream.read(&mut eof_buf).await.unwrap();
    assert_eq!(
        n, 0,
        "connection must be closed after 5 failed WebDAV auth attempts"
    );
}

#[tokio::test]
async fn engram_collection_delete_preserves_note_deletes_collapses_unsent_and_protects_inbox() {
    use elektrined::vault::OutboundDavOp;

    let (addr, vault, pw) = setup_webdav_server().await;

    {
        let mut v = vault.write().await;
        v.register_webdav_collection("/engram/");
        v.register_webdav_collection("/engram/Inbox/");
        v.register_webdav_collection("/engram/MyProject/");
        v.store_webdav_item(WebDavItem {
            path: "/engram/MyProject/note.md".to_string(),
            content_type: "text/markdown; charset=utf-8".to_string(),
            etag: "\"note-1\"".to_string(),
            modified_at: "Tue, 24 Nov 2026 12:00:00 GMT".to_string(),
            data: b"# Project Note\n\nBody".to_vec(),
            body_blob: None,
        })
        .unwrap();
        v.store_webdav_item(WebDavItem {
            path: "/engram/Inbox/keep.md".to_string(),
            content_type: "text/markdown; charset=utf-8".to_string(),
            etag: "\"inbox-1\"".to_string(),
            modified_at: "Tue, 24 Nov 2026 12:00:00 GMT".to_string(),
            data: b"# Inbox Note".to_vec(),
            body_blob: None,
        })
        .unwrap();
    }

    let del_proj = send_webdav_req(
        addr,
        &pw,
        &format!("DELETE /engram/MyProject/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(del_proj.starts_with("HTTP/1.1 200 OK"), "{del_proj}");

    let ops = vault.write().await.drain_dav_ops();
    assert!(
        ops.iter().any(
            |op| matches!(op, OutboundDavOp::Delete { path } if path == "/engram/MyProject/note.md")
        ),
        "note Delete op must be preserved under deleted Engram project: {ops:?}"
    );
    assert!(
        ops.iter().any(
            |op| matches!(op, OutboundDavOp::DeleteCol { path } if path == "/engram/MyProject/")
        ),
        "DeleteCol op must be queued for Engram project: {ops:?}"
    );

    let mk_temp = send_webdav_req(
        addr,
        &pw,
        &format!("MKCOL /engram/Temp/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(mk_temp.starts_with("HTTP/1.1 201 Created"), "{mk_temp}");

    let note_body = "# Temp Note\n\nNever synced";
    let put_temp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /engram/Temp/n.md HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{note_body}",
            note_body.len()
        ),
    )
    .await;
    assert!(put_temp.starts_with("HTTP/1.1 201 Created"), "{put_temp}");

    let del_temp = send_webdav_req(
        addr,
        &pw,
        &format!("DELETE /engram/Temp/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(del_temp.starts_with("HTTP/1.1 200 OK"), "{del_temp}");

    let ops_temp = vault.write().await.drain_dav_ops();
    assert!(
        ops_temp.is_empty(),
        "offline MKCOL+PUT+DELETE on /engram/Temp/ must collapse to empty, got: {ops_temp:?}"
    );

    let del_inbox = send_webdav_req(
        addr,
        &pw,
        &format!("DELETE /engram/Inbox/ HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(del_inbox.starts_with("HTTP/1.1 200 OK"), "{del_inbox}");

    let ops_inbox = vault.write().await.drain_dav_ops();
    assert!(
        ops_inbox.iter().any(
            |op| matches!(op, OutboundDavOp::Delete { path } if path == "/engram/Inbox/keep.md")
        ),
        "expected Delete op for /engram/Inbox/keep.md: {ops_inbox:?}"
    );
    assert!(
        !ops_inbox
            .iter()
            .any(|op| matches!(op, OutboundDavOp::DeleteCol { .. })),
        "Inbox must never queue DeleteCol: {ops_inbox:?}"
    );

    {
        let mut v = vault.write().await;
        v.register_webdav_collection("/engram/SrcProj/");
        v.store_webdav_item(WebDavItem {
            path: "/engram/SrcProj/moved.md".to_string(),
            content_type: "text/markdown; charset=utf-8".to_string(),
            etag: "\"mv-1\"".to_string(),
            modified_at: "Tue, 24 Nov 2026 12:00:00 GMT".to_string(),
            data: b"# Moved".to_vec(),
            body_blob: None,
        })
        .unwrap();
    }
    let mv_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "MOVE /engram/SrcProj/ HTTP/1.1\r\nHost: {addr}\r\nDestination: http://{addr}/engram/DstProj/\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(mv_resp.starts_with("HTTP/1.1 201 Created"), "{mv_resp}");
    let ops_mv = vault.write().await.drain_dav_ops();
    assert!(
        ops_mv
            .iter()
            .any(|op| matches!(op, OutboundDavOp::Mkcol { path } if path == "/engram/DstProj/")),
        "expected Mkcol for /engram/DstProj/: {ops_mv:?}"
    );
    assert!(
        ops_mv.iter().any(
            |op| matches!(op, OutboundDavOp::DeleteCol { path } if path == "/engram/SrcProj/")
        ),
        "expected DeleteCol for /engram/SrcProj/: {ops_mv:?}"
    );
}

#[tokio::test]
async fn sync_collection_emits_404_tombstones_and_only_modified_items_on_delta() {
    let (addr, vault, _cap) = setup_webdav_server().await;
    let pw = vault.read().await.bridge_password().to_string();

    let v1 = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c-1\r\nFN:Alice\r\nEND:VCARD\r\n";
    let v2 = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c-2\r\nFN:Bob\r\nEND:VCARD\r\n";
    for (name, body) in [("c-1.vcf", v1), ("c-2.vcf", v2)] {
        let resp = send_webdav_req(
            addr,
            &pw,
            &format!(
                "PUT /contacts/default/{name} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/vcard\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 201 Created"), "{resp}");
    }

    let req1 = "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>";
    let resp1 = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /contacts/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req1}",
            req1.len()
        ),
    )
    .await;
    assert!(resp1.contains("<D:href>/contacts/default/c-1.vcf</D:href>"));
    assert!(resp1.contains("<D:href>/contacts/default/c-2.vcf</D:href>"));

    let tok_start = resp1.find("<D:sync-token>").unwrap() + "<D:sync-token>".len();
    let tok_end = resp1[tok_start..].find("</D:sync-token>").unwrap() + tok_start;
    let token1 = resp1[tok_start..tok_end].to_string();

    let del = send_webdav_req(
        addr,
        &pw,
        &format!(
            "DELETE /contacts/default/c-2.vcf HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(del.starts_with("HTTP/1.1 200 OK"), "{del}");

    let v3 = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c-3\r\nFN:Carol\r\nEND:VCARD\r\n";
    let put3 = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /contacts/default/c-3.vcf HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/vcard\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{v3}",
            v3.len()
        ),
    )
    .await;
    assert!(put3.starts_with("HTTP/1.1 201 Created"), "{put3}");

    let req2 = format!(
        "<D:sync-collection xmlns:D=\"DAV:\"><D:sync-token>{token1}</D:sync-token><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>"
    );
    let resp2 = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /contacts/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req2}",
            req2.len()
        ),
    )
    .await;
    assert!(resp2.starts_with("HTTP/1.1 207 Multi-Status"), "{resp2}");
    assert!(
        !resp2.contains("/contacts/default/c-1.vcf"),
        "unchanged item should not be re-sent: {resp2}"
    );
    assert!(
        resp2.contains("<D:href>/contacts/default/c-3.vcf</D:href>"),
        "{resp2}"
    );
    assert!(
        resp2.contains("<D:href>/contacts/default/c-2.vcf</D:href>\n                             <D:status>HTTP/1.1 404 Not Found</D:status>")
            || (resp2.contains("<D:href>/contacts/default/c-2.vcf</D:href>")
                && resp2.contains("<D:status>HTTP/1.1 404 Not Found</D:status>")),
        "expected RFC 6578 404 tombstone for deleted item: {resp2}"
    );
}

#[tokio::test]
async fn caldav_rejects_vtodo_only_advertises_vevent_only_and_supports_mkcalendar_proppatch() {
    use elektrined::vault::OutboundDavOp;
    let (addr, vault, _cap) = setup_webdav_server().await;
    let pw = vault.read().await.bridge_password().to_string();

    let pf = send_webdav_req(
        addr,
        &pw,
        &format!("PROPFIND /calendars/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(pf.contains("<C:comp name=\"VEVENT\"/>"), "{pf}");
    assert!(
        !pf.contains("VTODO"),
        "VTODO should not be advertised: {pf}"
    );

    let vtodo = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTODO\r\nUID:todo-1\r\nSUMMARY:Buy milk\r\nEND:VTODO\r\nEND:VCALENDAR\r\n";
    let put_todo = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /calendars/default/todo-1.ics HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{vtodo}",
            vtodo.len()
        ),
    )
    .await;
    assert!(put_todo.starts_with("HTTP/1.1 403 Forbidden"), "{put_todo}");
    assert!(
        put_todo.contains("<C:supported-calendar-component/>"),
        "{put_todo}"
    );

    let mkcal_body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
        <C:mkcalendar xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:APPLE=\"http://apple.com/ns/ical/\">\
          <D:set><D:prop>\
            <D:displayname>Work Calendar</D:displayname>\
            <APPLE:calendar-color>#ff5500FF</APPLE:calendar-color>\
          </D:prop></D:set>\
        </C:mkcalendar>";
    let mkcal = send_webdav_req(
        addr,
        &pw,
        &format!(
            "MKCALENDAR /calendars/work/ HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mkcal_body}",
            mkcal_body.len()
        ),
    )
    .await;
    assert!(mkcal.starts_with("HTTP/1.1 201 Created"), "{mkcal}");

    let ops = vault.write().await.drain_dav_ops();
    assert!(
        ops.iter()
            .any(|op| matches!(op, OutboundDavOp::Mkcol { path } if path == "/calendars/work/")),
        "MKCALENDAR must queue outbound Mkcol: {ops:?}"
    );

    let pf_work = send_webdav_req(
        addr,
        &pw,
        &format!("PROPFIND /calendars/work/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(
        pf_work.contains("<D:displayname>Work Calendar</D:displayname>"),
        "{pf_work}"
    );
    assert!(pf_work.contains("#ff5500FF"), "{pf_work}");

    let patch_body = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
        <D:propertyupdate xmlns:D=\"DAV:\" xmlns:APPLE=\"http://apple.com/ns/ical/\">\
          <D:set><D:prop>\
            <D:displayname>Team Ops</D:displayname>\
            <APPLE:calendar-color>#00aa88FF</APPLE:calendar-color>\
          </D:prop></D:set>\
        </D:propertyupdate>";
    let patch = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PROPPATCH /calendars/work/ HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{patch_body}",
            patch_body.len()
        ),
    )
    .await;
    assert!(patch.starts_with("HTTP/1.1 207 Multi-Status"), "{patch}");

    let pf_work2 = send_webdav_req(
        addr,
        &pw,
        &format!("PROPFIND /calendars/work/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 0\r\nConnection: close\r\n\r\n"),
    )
    .await;
    assert!(
        pf_work2.contains("<D:displayname>Team Ops</D:displayname>"),
        "{pf_work2}"
    );
    assert!(pf_work2.contains("#00aa88FF"), "{pf_work2}");
}

#[tokio::test]
async fn dav_preconditions_and_calendar_query_time_range_filtering() {
    let (addr, vault, _cap) = setup_webdav_server().await;
    let pw = vault.read().await.bridge_password().to_string();

    let ev_in = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:ev-in\r\nDTSTART:20260615T100000Z\r\nDTEND:20260615T110000Z\r\nSUMMARY:June Event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let ev_out = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:ev-out\r\nDTSTART:20260110T100000Z\r\nDTEND:20260110T110000Z\r\nSUMMARY:Jan Event\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let ev_rec = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:ev-rec\r\nDTSTART:20260101T090000Z\r\nDTEND:20260101T100000Z\r\nRRULE:FREQ=MONTHLY\r\nSUMMARY:Monthly Standup\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    let put1 = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /calendars/default/ev-in.ics HTTP/1.1\r\nHost: {addr}\r\nIf-None-Match: *\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ev_in}",
            ev_in.len()
        ),
    )
    .await;
    assert!(put1.starts_with("HTTP/1.1 201 Created"), "{put1}");

    let etag = put1
        .lines()
        .find_map(|l| {
            l.strip_prefix("ETag: ")
                .or_else(|| l.strip_prefix("etag: "))
        })
        .expect("ETag header")
        .trim()
        .to_string();

    let put_dup = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /calendars/default/ev-in.ics HTTP/1.1\r\nHost: {addr}\r\nIf-None-Match: *\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ev_in}",
            ev_in.len()
        ),
    )
    .await;
    assert!(
        put_dup.starts_with("HTTP/1.1 412 Precondition Failed"),
        "{put_dup}"
    );

    let put_stale = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /calendars/default/ev-in.ics HTTP/1.1\r\nHost: {addr}\r\nIf-Match: \"wrong\"\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ev_in}",
            ev_in.len()
        ),
    )
    .await;
    assert!(
        put_stale.starts_with("HTTP/1.1 412 Precondition Failed"),
        "{put_stale}"
    );

    let put_ok = send_webdav_req(
        addr,
        &pw,
        &format!(
            "PUT /calendars/default/ev-in.ics HTTP/1.1\r\nHost: {addr}\r\nIf-Match: {etag}\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ev_in}",
            ev_in.len()
        ),
    )
    .await;
    assert!(put_ok.starts_with("HTTP/1.1 204 No Content"), "{put_ok}");

    for (name, body) in [("ev-out.ics", ev_out), ("ev-rec.ics", ev_rec)] {
        let r = send_webdav_req(
            addr,
            &pw,
            &format!(
                "PUT /calendars/default/{name} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: text/calendar\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 201 Created"), "{r}");
    }

    let range_query = "<C:calendar-query xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\
        <D:prop><D:getetag/><C:calendar-data/></D:prop>\
        <C:filter><C:comp-filter name=\"VCALENDAR\"><C:comp-filter name=\"VEVENT\">\
          <C:time-range start=\"20260601T000000Z\" end=\"20260630T235959Z\"/>\
        </C:comp-filter></C:comp-filter></C:filter></C:calendar-query>";
    let range_resp = send_webdav_req(
        addr,
        &pw,
        &format!(
            "REPORT /calendars/default/ HTTP/1.1\r\nHost: {addr}\r\nDepth: 1\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{range_query}",
            range_query.len()
        ),
    )
    .await;
    assert!(
        range_resp.contains("/calendars/default/ev-in.ics"),
        "{range_resp}"
    );
    assert!(
        range_resp.contains("/calendars/default/ev-rec.ics"),
        "{range_resp}"
    );
    assert!(
        !range_resp.contains("/calendars/default/ev-out.ics"),
        "out-of-range event should be filtered out: {range_resp}"
    );

    let del_stale = send_webdav_req(
        addr,
        &pw,
        &format!(
            "DELETE /calendars/default/ev-in.ics HTTP/1.1\r\nHost: {addr}\r\nIf-Match: \"wrong\"\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(
        del_stale.starts_with("HTTP/1.1 412 Precondition Failed"),
        "{del_stale}"
    );

    let del_ok = send_webdav_req(
        addr,
        &pw,
        &format!(
            "DELETE /calendars/default/ev-in.ics HTTP/1.1\r\nHost: {addr}\r\nIf-Match: {etag}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(del_ok.starts_with("HTTP/1.1 200 OK"), "{del_ok}");
}
