use elektrined::tor::{Socks5Client, Socks5Error, Socks5ReplyError};
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_mock_socks5_server(reply_code: u8) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();

        let mut ver_nmethods = [0u8; 2];
        stream.read_exact(&mut ver_nmethods).await.unwrap();
        assert_eq!(ver_nmethods[0], 0x05);
        let mut methods = vec![0u8; ver_nmethods[1] as usize];
        stream.read_exact(&mut methods).await.unwrap();
        assert!(methods.contains(&0x00));
        assert!(methods.contains(&0x02));

        stream.write_all(&[0x05, 0x00]).await.unwrap();

        let mut req_header = [0u8; 4];
        stream.read_exact(&mut req_header).await.unwrap();
        assert_eq!(req_header[0], 0x05);
        assert_eq!(req_header[1], 0x01);

        match req_header[3] {
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await.unwrap();
                let mut domain_buf = vec![0u8; len_buf[0] as usize + 2];
                stream.read_exact(&mut domain_buf).await.unwrap();
            }
            0x01 => {
                let mut ip_port = [0u8; 6];
                stream.read_exact(&mut ip_port).await.unwrap();
            }
            _ => {}
        }

        let reply = [0x05, reply_code, 0x00, 0x01, 127, 0, 0, 1, 0x1f, 0x90];
        stream.write_all(&reply).await.unwrap();

        if reply_code == 0x00 {
            let mut echo_buf = [0u8; 128];
            if let Ok(n) = stream.read(&mut echo_buf).await
                && n > 0
            {
                let _ = stream.write_all(&echo_buf[..n]).await;
            }
        }
    });

    (addr, handle)
}

#[tokio::test]
async fn socks5_domain_tunnel() {
    let (proxy_addr, server_task) = spawn_mock_socks5_server(0x00).await;

    let client = Socks5Client::new(proxy_addr);
    let mut stream = client
        .connect_domain("elektrine-hidden.onion", 80)
        .await
        .unwrap();

    let msg = b"PING-TOR-TUNNEL";
    stream.write_all(msg).await.unwrap();

    let mut response = vec![0u8; msg.len()];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, msg);

    server_task.await.unwrap();
}

#[tokio::test]
async fn socks5_socket_tunnel() {
    let (proxy_addr, server_task) = spawn_mock_socks5_server(0x00).await;

    let client = Socks5Client::new(proxy_addr);
    let target_addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let mut stream = client.connect_socket(target_addr).await.unwrap();

    let msg = b"PING-IPV4-TUNNEL";
    stream.write_all(msg).await.unwrap();

    let mut response = vec![0u8; msg.len()];
    stream.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, msg);

    server_task.await.unwrap();
}

#[tokio::test]
async fn socks5_reply_error_mapping() {
    let (proxy_addr, server_task) = spawn_mock_socks5_server(0x05).await;

    let client = Socks5Client::new(proxy_addr);
    let res = client.connect_domain("unreachable.onion", 443).await;

    assert!(matches!(
        res,
        Err(Socks5Error::ReplyError(Socks5ReplyError::ConnectionRefused))
    ));

    server_task.await.unwrap();
}

#[tokio::test]
async fn eld13_socks5_rfc1929_isolation_auth_and_token_rotation() {
    use elektrined::tor::generate_tor_isolation_token;

    let tok1 = generate_tor_isolation_token();
    let tok2 = generate_tor_isolation_token();
    assert_eq!(tok1.len(), 32);
    assert_eq!(tok2.len(), 32);
    assert_ne!(tok1, tok2);
    assert!(tok1.chars().all(|c| c.is_ascii_hexdigit()));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let expected_tok = tok1.clone();

    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0], 0x05);
        let mut methods = vec![0u8; hdr[1] as usize];
        stream.read_exact(&mut methods).await.unwrap();
        assert!(methods.contains(&0x02));

        stream.write_all(&[0x05, 0x02]).await.unwrap();

        let mut sub_hdr = [0u8; 2];
        stream.read_exact(&mut sub_hdr).await.unwrap();
        assert_eq!(sub_hdr[0], 0x01);
        let mut uname = vec![0u8; sub_hdr[1] as usize];
        stream.read_exact(&mut uname).await.unwrap();
        assert_eq!(uname.as_slice(), b"elektrined");

        let mut plen = [0u8; 1];
        stream.read_exact(&mut plen).await.unwrap();
        let mut passwd = vec![0u8; plen[0] as usize];
        stream.read_exact(&mut passwd).await.unwrap();
        assert_eq!(passwd.as_slice(), expected_tok.as_bytes());

        stream.write_all(&[0x01, 0x00]).await.unwrap();

        let mut req = [0u8; 4];
        stream.read_exact(&mut req).await.unwrap();
        assert_eq!(req, [0x05, 0x01, 0x00, 0x03]);
        let mut dlen = [0u8; 1];
        stream.read_exact(&mut dlen).await.unwrap();
        let mut rest = vec![0u8; dlen[0] as usize + 2];
        stream.read_exact(&mut rest).await.unwrap();

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
    });

    let mut client = Socks5Client::with_isolation_token(proxy_addr, tok1);
    let _stream = client.connect_domain("isolated.onion", 80).await.unwrap();
    server_task.await.unwrap();

    client.rotate_isolation_token();
}
