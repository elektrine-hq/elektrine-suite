use elektrined::crypto::b64::*;
use elektrined::smtp::run_smtp_server;
use elektrined::vault::VaultStore;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

fn auth_plain_line(pw: &str) -> Vec<u8> {
    let token = BASE64_STANDARD.encode(format!("\0test\0{pw}"));
    format!("AUTH PLAIN {token}\r\n").into_bytes()
}

async fn setup_smtp_server() -> (std::net::SocketAddr, Arc<RwLock<VaultStore>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let vault = Arc::new(RwLock::new(VaultStore::new_unlocked_default()));

    let v = vault.clone();
    tokio::spawn(async move {
        let _ = run_smtp_server(listener, v).await;
    });

    (addr, vault)
}

#[tokio::test]
async fn submission_sealing_and_outbound_queueing() {
    let (addr, vault) = setup_smtp_server().await;

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);

    let mut banner = String::new();
    reader.read_line(&mut banner).await.unwrap();
    assert!(banner.starts_with("220 127.0.0.1 ESMTP elektrined"));

    write_half.write_all(b"EHLO client.test\r\n").await.unwrap();
    write_half.flush().await.unwrap();

    let mut ehlo_responses = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        ehlo_responses.push(trimmed.clone());
        if trimmed.starts_with("250 ") {
            break;
        }
    }
    assert!(ehlo_responses.iter().any(|l| l.contains("8BITMIME")));
    assert!(ehlo_responses.iter().any(|l| l.contains("SIZE")));
    assert!(ehlo_responses.iter().any(|l| l.contains("AUTH PLAIN")));

    let bridge_pw = vault.read().await.bridge_password().to_string();
    write_half
        .write_all(&auth_plain_line(&bridge_pw))
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut auth_resp = String::new();
    reader.read_line(&mut auth_resp).await.unwrap();
    assert!(auth_resp.starts_with("235 "));

    write_half
        .write_all(b"MAIL FROM:<alice@elektrine.com>\r\n")
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut mail_resp = String::new();
    reader.read_line(&mut mail_resp).await.unwrap();
    assert!(mail_resp.starts_with("250 "));

    write_half
        .write_all(b"RCPT TO:<bob@elektrine.com>\r\n")
        .await
        .unwrap();
    write_half.flush().await.unwrap();
    let mut rcpt_resp = String::new();
    reader.read_line(&mut rcpt_resp).await.unwrap();
    assert!(rcpt_resp.starts_with("250 "));

    write_half.write_all(b"DATA\r\n").await.unwrap();
    write_half.flush().await.unwrap();
    let mut data_prompt = String::new();
    reader.read_line(&mut data_prompt).await.unwrap();
    assert!(data_prompt.starts_with("354 "));

    let email_content = "From: alice@elektrine.com\r\nTo: bob@elektrine.com\r\nSubject: Encrypted Submission\r\nDate: Sun, 15 Nov 2026 13:00:00 GMT\r\n\r\nPayload verified via hybrid sealing.\r\n.\r\n";
    write_half
        .write_all(email_content.as_bytes())
        .await
        .unwrap();
    write_half.flush().await.unwrap();

    let mut queued_resp = String::new();
    reader.read_line(&mut queued_resp).await.unwrap();
    assert!(queued_resp.starts_with("250 2.0.0 OK: queued as"));

    write_half.write_all(b"QUIT\r\n").await.unwrap();
    write_half.flush().await.unwrap();
    let mut quit_resp = String::new();
    reader.read_line(&mut quit_resp).await.unwrap();
    assert!(quit_resp.starts_with("221 2.0.0"));

    let mut v = vault.write().await;
    let sent = v.list_mail("Sent");
    let msg = sent
        .iter()
        .find(|m| m.subject == "Encrypted Submission")
        .unwrap();
    assert_eq!(msg.from, "alice@elektrine.com");
    assert_eq!(msg.to, "bob@elektrine.com");
    assert_eq!(msg.body_plaintext, "Payload verified via hybrid sealing.");

    let (_, unsealed_body) = v.unseal_mail_payload(msg).unwrap();
    assert_eq!(unsealed_body, "Payload verified via hybrid sealing.");

    let outbound = v.drain_outbound();
    assert_eq!(outbound.len(), 1);
    assert_eq!(outbound[0].from, "alice@elektrine.com");
    assert_eq!(
        outbound[0].recipients,
        vec!["bob@elektrine.com".to_string()]
    );
}

#[tokio::test]
async fn auth_login_locked_vault_and_rcpt_syntax() {
    let (addr, vault) = setup_smtp_server().await;
    let bridge_pw = vault.read().await.bridge_password().to_string();

    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut reader = BufReader::new(rh);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        wh.write_all(b"MAIL FROM:<alice@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("530 5.7.0"));

        let bad_sasl = BASE64_STANDARD.encode("\0alice\0wrong-password");
        wh.write_all(format!("AUTH PLAIN {bad_sasl}\r\n").as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("535 5.7.8"));

        wh.write_all(b"AUTH LOGIN\r\n").await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("334 "));

        wh.write_all(format!("{}\r\n", BASE64_STANDARD.encode("alice")).as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("334 "));

        wh.write_all(format!("{}\r\n", BASE64_STANDARD.encode(&bridge_pw)).as_bytes())
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("235 "));

        wh.write_all(b"MAIL FROM:<alice@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));

        wh.write_all(b"RCPT TO: bob@elektrine.com\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("501 5.5.4 Syntax error in parameters"));

        wh.write_all(b"RCPT TO:<bob@elektrine.com>\r\n")
            .await
            .unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("250 "));
    }

    {
        vault.write().await.lock();
    }

    let stream = TcpStream::connect(addr).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();

    write_half
        .write_all(&auth_plain_line(&bridge_pw))
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("235 "));

    write_half
        .write_all(b"MAIL FROM:<alice@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();

    write_half
        .write_all(b"RCPT TO:<bob@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();

    write_half.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("451 4.3.0 Local error: vault is locked"));
}

#[tokio::test]
async fn eld11_smtp_oversized_command_and_data_line_rejection() {
    let (addr, vault) = setup_smtp_server().await;
    let bridge_pw = vault.read().await.bridge_password().to_string();

    {
        let stream = TcpStream::connect(addr).await.unwrap();
        let (rh, mut wh) = stream.into_split();
        let mut reader = BufReader::new(rh);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        let huge_cmd = format!("NOOP {}\r\n", "X".repeat(40_000));
        wh.write_all(huge_cmd.as_bytes()).await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(
            line.starts_with("500 5.5.2"),
            "expected 500 5.5.2 on oversized command line, got: {line}"
        );
    }

    let stream = TcpStream::connect(addr).await.unwrap();
    let (rh, mut wh) = stream.into_split();
    let mut reader = BufReader::new(rh);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    wh.write_all(&auth_plain_line(&bridge_pw)).await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("235 "));

    wh.write_all(b"MAIL FROM:<alice@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();

    wh.write_all(b"RCPT TO:<bob@elektrine.com>\r\n")
        .await
        .unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();

    wh.write_all(b"DATA\r\n").await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("354 "));

    let huge_data = format!("Subject: Test\r\n\r\n{}\r\n.\r\n", "B".repeat(70_000));
    wh.write_all(huge_data.as_bytes()).await.unwrap();
    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("552 5.3.4"),
        "expected 552 5.3.4 on >64 KiB DATA line, got: {line}"
    );
}

#[tokio::test]
async fn smtp_closes_connection_after_five_failed_auth_attempts() {
    let (addr, _vault) = setup_smtp_server().await;
    let stream = TcpStream::connect(addr).await.unwrap();
    let (rh, mut wh) = stream.into_split();
    let mut reader = BufReader::new(rh);
    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    assert!(line.starts_with("220 "));

    let bad_sasl = BASE64_STANDARD.encode("\0alice\0wrong-pw");
    for _ in 0..5 {
        wh.write_all(format!("AUTH PLAIN {bad_sasl}\r\n").as_bytes())
            .await
            .unwrap();
        wh.flush().await.unwrap();
        line.clear();
        reader.read_line(&mut line).await.unwrap();
        assert!(line.starts_with("535 5.7.8"));
    }

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    assert!(
        line.starts_with("421 4.7.0"),
        "expected 421 disconnect after 5 failed SMTP auth attempts, got: {line}"
    );
    line.clear();
    let n = reader.read_line(&mut line).await.unwrap();
    assert_eq!(
        n, 0,
        "SMTP connection must close after 421 auth failure cap"
    );
}
