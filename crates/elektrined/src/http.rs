use crate::crypto::b64::*;
use blake3::Hasher;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpHead {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body_start: usize,
    pub is_chunked: bool,
    pub content_length: usize,
    send_100_continue: bool,
}

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_HEADERS: usize = 128;

pub async fn read_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<Option<HttpRequest>, String> {
    let mut buf = Vec::with_capacity(4096);
    read_http_request_buffered(stream, &mut buf, max_body_bytes).await
}

pub async fn read_http_head_buffered(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Option<HttpHead>, String> {
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("HTTP headers exceed 64 KiB limit".to_string());
        }
        let n = stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("unexpected EOF before HTTP header terminator".to_string());
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let mut hdr_slots = [httparse::EMPTY_HEADER; MAX_HTTP_HEADERS];
    let mut parsed_req = httparse::Request::new(&mut hdr_slots);
    match parsed_req.parse(&buf[..header_end + 4]) {
        Ok(httparse::Status::Complete(_)) => {}
        Ok(httparse::Status::Partial) => {
            return Err("incomplete HTTP request headers".to_string());
        }
        Err(httparse::Error::TooManyHeaders) => {
            return Err("HTTP request exceeds maximum header count".to_string());
        }
        Err(e) => return Err(format!("malformed HTTP request head: {e}")),
    }

    let method = parsed_req.method.unwrap_or("").trim().to_ascii_uppercase();
    let path = parsed_req.path.unwrap_or("/").to_string();
    if method.is_empty() {
        return Err("missing HTTP method".to_string());
    }

    let mut headers: HashMap<String, String> = HashMap::new();
    for hdr in parsed_req.headers {
        let key = hdr.name.trim().to_ascii_lowercase();
        let val = std::str::from_utf8(hdr.value)
            .map_err(|_| "non-UTF-8 HTTP header value".to_string())?
            .trim()
            .to_string();
        if key == "host" && headers.contains_key("host") {
            return Err("duplicate Host headers".to_string());
        }
        if key == "transfer-encoding" && headers.contains_key("transfer-encoding") {
            return Err("duplicate Transfer-Encoding headers".to_string());
        }
        if key == "content-length"
            && let Some(prev) = headers.get("content-length")
            && prev != &val
        {
            return Err("conflicting Content-Length headers".to_string());
        }
        headers.insert(key, val);
    }

    let has_te = headers.contains_key("transfer-encoding");
    let has_cl = headers.contains_key("content-length");
    if has_te && has_cl {
        return Err("ambiguous request with both Transfer-Encoding and Content-Length".to_string());
    }

    let is_chunked = if let Some(te) = headers.get("transfer-encoding") {
        let normalized = te.trim().to_ascii_lowercase();
        if normalized != "chunked" {
            return Err(format!("unsupported Transfer-Encoding: {normalized}"));
        }
        true
    } else {
        false
    };

    let content_length = if is_chunked {
        0
    } else {
        match headers.get("content-length") {
            Some(raw) => {
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("invalid Content-Length".to_string());
                }
                raw.parse::<usize>()
                    .map_err(|_| "invalid Content-Length".to_string())?
            }
            None => 0,
        }
    };

    if content_length > max_body_bytes {
        return Err(format!("request body exceeds {max_body_bytes} byte limit"));
    }

    let send_100_continue = headers
        .get("expect")
        .map(|v| v.to_ascii_lowercase().contains("100-continue"))
        .unwrap_or(false);

    Ok(Some(HttpHead {
        method,
        path,
        headers,
        body_start: header_end + 4,
        is_chunked,
        content_length,
        send_100_continue,
    }))
}

pub async fn read_http_body_buffered(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    head: HttpHead,
    max_body_bytes: usize,
) -> Result<HttpRequest, String> {
    if head.send_100_continue {
        stream
            .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
            .await
            .map_err(|e| format!("failed to write 100 Continue: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("failed to flush 100 Continue: {e}"))?;
    }

    let mut tmp = vec![0u8; 64 * 1024];
    let body = if head.is_chunked {
        buf.drain(..head.body_start);
        read_chunked_body_in_place(stream, buf, max_body_bytes).await?
    } else {
        buf.drain(..head.body_start);
        let needed = head
            .content_length
            .saturating_sub(buf.len())
            .min(max_body_bytes);
        buf.reserve(needed);
        while buf.len() < head.content_length {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("failed to read HTTP request body: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF while reading HTTP request body".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        if buf.len() == head.content_length {
            std::mem::take(buf)
        } else {
            let rest = buf.split_off(head.content_length);
            std::mem::replace(buf, rest)
        }
    };

    Ok(HttpRequest {
        method: head.method,
        path: head.path,
        headers: head.headers,
        body,
    })
}

pub async fn read_http_request_buffered(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Option<HttpRequest>, String> {
    let Some(head) = read_http_head_buffered(stream, buf, max_body_bytes).await? else {
        return Ok(None);
    };
    read_http_body_buffered(stream, buf, head, max_body_bytes)
        .await
        .map(Some)
}

async fn read_chunked_body_in_place(
    stream: &mut TcpStream,
    wire: &mut Vec<u8>,
    max_body_bytes: usize,
) -> Result<Vec<u8>, String> {
    let mut cursor = 0usize;
    let mut out = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        let line_end = loop {
            if let Some(rel) = wire[cursor..].windows(2).position(|w| w == b"\r\n") {
                break cursor + rel;
            }
            if wire.len().saturating_sub(cursor) > MAX_HEADER_BYTES {
                return Err("chunked header line exceeds limit".to_string());
            }
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("failed reading chunk header: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunked body".to_string());
            }
            wire.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&wire[cursor..line_end])
            .map_err(|_| "invalid UTF-8 in chunk size line".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hex chunk length".to_string());
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| "invalid hex chunk length".to_string())?;
        cursor = line_end + 2;

        if chunk_len == 0 {
            let consumed_end = loop {
                if wire[cursor..].starts_with(b"\r\n") {
                    break cursor + 2;
                }
                if let Some(pos) = wire[cursor..].windows(4).position(|w| w == b"\r\n\r\n") {
                    break cursor + pos + 4;
                }
                if wire.len().saturating_sub(cursor) > MAX_HEADER_BYTES {
                    return Err("chunked trailers exceed limit".to_string());
                }
                let n = stream
                    .read(&mut tmp)
                    .await
                    .map_err(|e| format!("failed reading chunk trailers: {e}"))?;
                if n == 0 {
                    return Err(
                        "unexpected EOF before terminating CRLF after chunked trailers".to_string(),
                    );
                }
                wire.extend_from_slice(&tmp[..n]);
            };
            wire.drain(..consumed_end.min(wire.len()));
            return Ok(out);
        }

        if out.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(format!(
                "chunked request body exceeds {max_body_bytes} byte limit"
            ));
        }

        let needed = chunk_len + 2;
        while wire.len().saturating_sub(cursor) < needed {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("failed reading chunk payload: {e}"))?;
            if n == 0 {
                return Err("unexpected EOF in chunk payload".to_string());
            }
            wire.extend_from_slice(&tmp[..n]);
        }

        if &wire[cursor + chunk_len..cursor + chunk_len + 2] != b"\r\n" {
            return Err("missing CRLF after chunk payload".to_string());
        }
        out.extend_from_slice(&wire[cursor..cursor + chunk_len]);
        cursor += needed;

        if cursor > 64 * 1024 {
            wire.drain(..cursor);
            cursor = 0;
        }
    }
}

pub fn is_allowed_loopback_host(headers: &HashMap<String, String>, expected_port: u16) -> bool {
    let Some(raw_host) = headers.get("host") else {
        return false;
    };
    let host_trimmed = raw_host.trim();
    if host_trimmed.is_empty() {
        return false;
    }

    let (host_part, port_part) = if let Some(rest) = host_trimmed.strip_prefix('[') {
        let Some((v6_host, after_bracket)) = rest.split_once(']') else {
            return false;
        };
        if after_bracket.is_empty() {
            (v6_host, None)
        } else if let Some(p) = after_bracket.strip_prefix(':') {
            (v6_host, Some(p))
        } else {
            return false;
        }
    } else if let Some((h, p)) = host_trimmed.rsplit_once(':') {
        if h.contains(':') {
            return false;
        }
        (h, Some(p))
    } else {
        (host_trimmed, None)
    };

    let effective_port = match port_part {
        Some(p_str) => match p_str.parse::<u16>() {
            Ok(port) => port,
            Err(_) => return false,
        },
        None => 80,
    };
    if effective_port != expected_port {
        return false;
    }

    if host_part.eq_ignore_ascii_case("localhost") {
        return true;
    }

    host_part
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

pub fn is_allowed_loopback_origin(raw_origin: &str, expected_port: u16) -> bool {
    let trimmed = raw_origin.trim();
    let Some(rest) = trimmed.strip_prefix("http://") else {
        return false;
    };
    if rest.contains('/') || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return false;
    }
    let mut synthetic = HashMap::new();
    synthetic.insert("host".to_string(), rest.to_string());
    is_allowed_loopback_host(&synthetic, expected_port)
}

pub fn verify_basic_auth(headers: &HashMap<String, String>, expected_pw: &str) -> bool {
    if expected_pw.is_empty() {
        return false;
    }
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let trimmed = auth.trim();
    if trimmed.len() < 7
        || !trimmed
            .as_bytes()
            .get(..6)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"basic "))
    {
        return false;
    }
    let Ok(decoded) = BASE64_STANDARD
        .decode(trimmed[6..].trim())
        .map(Zeroizing::new)
    else {
        return false;
    };
    let Ok(creds) = std::str::from_utf8(&decoded) else {
        return false;
    };
    let Some((_user, pw)) = creds.split_once(':') else {
        return false;
    };
    bool::from(pw.as_bytes().ct_eq(expected_pw.as_bytes()))
}

const DIGEST_NONCE_TTL: Duration = Duration::from_secs(900);
const DIGEST_NONCE_MAX_ENTRIES: usize = 1024;
const DIGEST_NONCE_MAX_UNUSED_PER_PEER: usize = 32;
const DIGEST_NONCE_MAX_UNUSED_TOTAL: usize = 512;

struct DigestNonceRecord {
    issued_at: Instant,
    last_nc: u32,
    peer: IpAddr,
}

fn digest_nonce_store() -> &'static Mutex<HashMap<String, DigestNonceRecord>> {
    static STORE: OnceLock<Mutex<HashMap<String, DigestNonceRecord>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn issue_random_digest_nonce_for_peer(peer: IpAddr) -> String {
    let mut raw = [0u8; 24];
    fill_csprng(&mut raw);
    let nonce = data_encoding::HEXLOWER.encode(&raw);
    if let Ok(mut map) = digest_nonce_store().lock() {
        let now = Instant::now();
        map.retain(|_, rec| now.duration_since(rec.issued_at) <= DIGEST_NONCE_TTL);

        // Enforce per-peer unused nonce cap so one peer cannot flood the store and evict others.
        let peer_unused_count = map
            .values()
            .filter(|rec| rec.last_nc == 0 && rec.peer == peer)
            .count();
        if peer_unused_count >= DIGEST_NONCE_MAX_UNUSED_PER_PEER
            && let Some(oldest_peer_unused) = map
                .iter()
                .filter(|(_, rec)| rec.last_nc == 0 && rec.peer == peer)
                .min_by_key(|(_, rec)| rec.issued_at)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_peer_unused);
        }

        // Enforce global unused cap without ever evicting active (last_nc > 0) nonces.
        let total_unused_count = map.values().filter(|rec| rec.last_nc == 0).count();
        if total_unused_count >= DIGEST_NONCE_MAX_UNUSED_TOTAL
            && let Some(oldest_unused) = map
                .iter()
                .filter(|(_, rec)| rec.last_nc == 0)
                .min_by_key(|(_, rec)| rec.issued_at)
                .map(|(k, _)| k.clone())
        {
            map.remove(&oldest_unused);
        }

        if map.len() >= DIGEST_NONCE_MAX_ENTRIES {
            // Only evict unused nonces; if all slots hold active non-expired nonces, refuse to
            // evict active sessions and reuse the peer's newest unused nonce if present.
            if let Some(oldest_unused) = map
                .iter()
                .filter(|(_, rec)| rec.last_nc == 0)
                .min_by_key(|(_, rec)| rec.issued_at)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_unused);
            } else {
                return nonce;
            }
        }
        map.insert(
            nonce.clone(),
            DigestNonceRecord {
                issued_at: now,
                last_nc: 0,
                peer,
            },
        );
    }
    nonce
}

pub fn build_digest_challenge(_expected_pw: &str) -> String {
    build_digest_challenge_for_peer(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
}

pub fn build_digest_challenge_for_peer(peer: IpAddr) -> String {
    let nonce = issue_random_digest_nonce_for_peer(peer);
    format!("Digest realm=\"elektrined\", nonce=\"{nonce}\", qop=\"auth\", algorithm=MD5")
}

fn validate_and_advance_digest_nonce(nonce: &str, nc_hex: &str) -> bool {
    if nc_hex.len() != 8 {
        return false;
    }
    let Ok(nc_val) = u32::from_str_radix(nc_hex, 16) else {
        return false;
    };
    if nc_val == 0 {
        return false;
    }
    let Ok(mut map) = digest_nonce_store().lock() else {
        return false;
    };
    let now = Instant::now();
    map.retain(|_, rec| now.duration_since(rec.issued_at) <= DIGEST_NONCE_TTL);
    let Some(rec) = map.get_mut(nonce) else {
        return false;
    };
    if nc_val <= rec.last_nc {
        return false;
    }
    rec.last_nc = nc_val;
    true
}

pub fn extract_http_auth_username(headers: &HashMap<String, String>) -> Option<String> {
    let auth = headers.get("authorization")?.trim();
    if auth.len() >= 7
        && auth
            .as_bytes()
            .get(..6)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"basic "))
    {
        let decoded = BASE64_STANDARD
            .decode(auth[6..].trim())
            .map(Zeroizing::new)
            .ok()?;
        let creds = std::str::from_utf8(&decoded).ok()?;
        let (user, _) = creds.split_once(':')?;
        let trimmed = user.trim().to_ascii_lowercase();
        if !trimmed.is_empty() {
            return Some(trimmed);
        }
    } else if auth.len() >= 8
        && auth
            .as_bytes()
            .get(..7)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"digest "))
    {
        let params = parse_digest_params(&auth[7..]);
        if let Some(u) = params.get("username") {
            let trimmed = u.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

pub fn verify_webdav_auth(
    method: &str,
    req_target: &str,
    headers: &HashMap<String, String>,
    expected_pw: &str,
) -> bool {
    if expected_pw.is_empty() {
        return false;
    }
    if verify_basic_auth(headers, expected_pw) {
        return true;
    }
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let trimmed = auth.trim();
    if trimmed.len() < 8
        || !trimmed
            .as_bytes()
            .get(..7)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"digest "))
    {
        return false;
    }

    let params = parse_digest_params(&trimmed[7..]);
    let Some(username) = params.get("username") else {
        return false;
    };
    let Some(realm) = params.get("realm") else {
        return false;
    };
    let Some(nonce) = params.get("nonce") else {
        return false;
    };
    let Some(uri) = params.get("uri") else {
        return false;
    };
    let Some(client_resp) = params.get("response") else {
        return false;
    };

    if username.is_empty() || realm != "elektrined" {
        return false;
    }

    let Some(qop) = params.get("qop") else {
        return false;
    };
    if !qop.eq_ignore_ascii_case("auth") {
        return false;
    }
    let Some(nc) = params.get("nc") else {
        return false;
    };
    let Some(cnonce) = params.get("cnonce") else {
        return false;
    };
    if cnonce.trim().is_empty() {
        return false;
    }

    if uri_path_only(uri) != uri_path_only(req_target) {
        return false;
    }

    let alg = params
        .get("algorithm")
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_else(|| "MD5".to_string());

    let hash_fn: fn(&[u8]) -> String = match alg.as_str() {
        "MD5" | "MD5-SESS" => md5_hex,
        "SHA-256" | "SHA-256-SESS" => sha256_hex,
        _ => return false,
    };

    let base_ha1_input = Zeroizing::new(format!("{username}:{realm}:{expected_pw}"));
    let base_ha1 = Zeroizing::new(hash_fn(base_ha1_input.as_bytes()));
    let ha1 = if alg.ends_with("-SESS") {
        let sess_input = Zeroizing::new(format!("{}:{nonce}:{cnonce}", base_ha1.as_str()));
        Zeroizing::new(hash_fn(sess_input.as_bytes()))
    } else {
        base_ha1
    };

    let ha2 = Zeroizing::new(hash_fn(
        format!("{}:{uri}", method.to_ascii_uppercase()).as_bytes(),
    ));
    let resp_input = Zeroizing::new(format!(
        "{}:{nonce}:{nc}:{cnonce}:{qop}:{}",
        ha1.as_str(),
        ha2.as_str()
    ));
    let expected_resp = Zeroizing::new(hash_fn(resp_input.as_bytes()));

    let cand_lower = client_resp.trim().to_ascii_lowercase();
    let resp_ok = cand_lower.len() == expected_resp.len()
        && bool::from(cand_lower.as_bytes().ct_eq(expected_resp.as_bytes()));
    if !resp_ok {
        return false;
    }

    validate_and_advance_digest_nonce(nonce, nc.trim())
}

fn uri_path_only(raw: &str) -> &str {
    let s = raw.trim();
    let after_scheme = if let Some(idx) = s.find("://") {
        let rest = &s[idx + 3..];
        match rest.find('/') {
            Some(slash) => &rest[slash..],
            None => "/",
        }
    } else {
        s
    };
    after_scheme.split('?').next().unwrap_or("/")
}

fn parse_digest_params(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i] == b',' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b',' {
            i += 1;
        }
        let key = String::from_utf8_lossy(&bytes[key_start..i])
            .trim()
            .to_ascii_lowercase();
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut out = Vec::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    out.push(bytes[i + 1]);
                    i += 2;
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            String::from_utf8_lossy(&out).to_string()
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b',' {
                i += 1;
            }
            String::from_utf8_lossy(&bytes[v_start..i])
                .trim()
                .to_string()
        };
        if !key.is_empty() {
            map.insert(key, val);
        }
    }
    map
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    data_encoding::HEXLOWER.encode(&digest)
}

pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (idx, word) in m.iter_mut().enumerate() {
            let off = idx * 4;
            *word =
                u32::from_le_bytes([chunk[off], chunk[off + 1], chunk[off + 2], chunk[off + 3]]);
        }

        let mut a = a0;
        let mut b = b0;
        let mut c = c0;
        let mut d = d0;

        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | (!d)), (7 * i) % 16)
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());
    data_encoding::HEXLOWER.encode(&digest)
}

pub fn derive_webdav_capability_token(bridge_pw: &str) -> String {
    let mut h = Hasher::new();
    h.update(b"elektrined-webdav-capability-token-v1:");
    h.update(bridge_pw.as_bytes());
    let hex = h.finalize().to_hex();
    hex.as_str()[..32].to_string()
}

pub fn split_webdav_capability_path(raw_target: &str, bridge_pw: &str) -> Option<(String, String)> {
    let trimmed = raw_target.trim();
    let path_and_query = if let Some(idx) = trimmed.find("://") {
        let rest = &trimmed[idx + 3..];
        match rest.find('/') {
            Some(slash) => &rest[slash..],
            None => "/",
        }
    } else {
        trimmed
    };

    let (path_only, suffix) = match path_and_query.find(['?', '#']) {
        Some(q) => (&path_and_query[..q], &path_and_query[q..]),
        None => (path_and_query, ""),
    };

    let Some(after_prefix) = path_only.strip_prefix("/dav-") else {
        return Some((String::new(), raw_target.to_string()));
    };

    if bridge_pw.is_empty() {
        return None;
    }

    let (cand_tok, rest_path) = match after_prefix.find('/') {
        Some(slash) => (&after_prefix[..slash], &after_prefix[slash..]),
        None => (after_prefix, "/"),
    };

    let expected = derive_webdav_capability_token(bridge_pw);
    let ok = cand_tok.len() == expected.len()
        && bool::from(cand_tok.as_bytes().ct_eq(expected.as_bytes()));
    if !ok {
        return None;
    }

    let inner = if suffix.is_empty() {
        rest_path.to_string()
    } else {
        format!("{rest_path}{suffix}")
    };
    Some((format!("/dav-{expected}"), inner))
}

pub async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), String> {
    write_http_response_keepalive(stream, status, extra_headers, body, false).await
}

fn sanitize_http_header_component(input: &str) -> String {
    input
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

pub async fn write_http_response_keepalive(
    stream: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    keep_alive: bool,
) -> Result<(), String> {
    write_http_response_keepalive_with_timeout(
        stream,
        status,
        extra_headers,
        body,
        keep_alive,
        std::time::Duration::from_secs(30),
    )
    .await
}

async fn write_http_response_keepalive_with_timeout<W: AsyncWriteExt + Unpin>(
    stream: &mut W,
    status: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
    keep_alive: bool,
    write_timeout: std::time::Duration,
) -> Result<(), String> {
    let clean_status = sanitize_http_header_component(status);
    let mut header_block = format!("HTTP/1.1 {clean_status}\r\n");
    let mut has_content_length = false;
    for (k, v) in extra_headers {
        let clean_k = sanitize_http_header_component(k);
        if clean_k.is_empty() {
            continue;
        }
        let clean_v = sanitize_http_header_component(v);
        if clean_k.eq_ignore_ascii_case("content-length") {
            has_content_length = true;
        }
        header_block.push_str(&format!("{clean_k}: {clean_v}\r\n"));
    }
    if !has_content_length {
        header_block.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    if keep_alive {
        header_block.push_str("Connection: keep-alive\r\nKeep-Alive: timeout=30\r\n\r\n");
    } else {
        header_block.push_str("Connection: close\r\n\r\n");
    }

    tokio::time::timeout(write_timeout, async {
        stream
            .write_all(header_block.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        if !body.is_empty() {
            stream.write_all(body).await.map_err(|e| e.to_string())?;
        }
        stream.flush().await.map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| "HTTP response write timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn w4_18_http_rejects_unknown_transfer_encoding_and_signed_chunk_lengths() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l1.accept().await.unwrap();
            s.write_all(
                b"PUT /files/x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: identity\r\n\r\nhello",
            )
            .await
            .unwrap();
        });
        let mut c1 = TcpStream::connect(a1).await.unwrap();
        let r1 = read_http_request(&mut c1, 1024).await;
        assert!(
            r1.is_err(),
            "Transfer-Encoding: identity must fail instead of returning Ok: {r1:?}"
        );

        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l2.accept().await.unwrap();
            s.write_all(
                b"PUT /files/x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let mut c2 = TcpStream::connect(a2).await.unwrap();
        let r2 = read_http_request(&mut c2, 1024).await;
        assert!(
            r2.is_err(),
            "signed '+5' chunk length must be rejected: {r2:?}"
        );

        let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a3 = l3.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l3.accept().await.unwrap();
            s.write_all(
                b"PUT /files/x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let mut c3 = TcpStream::connect(a3).await.unwrap();
        let r3 = read_http_request(&mut c3, 1024).await;
        assert!(
            r3.is_err(),
            "duplicate Transfer-Encoding headers must be rejected: {r3:?}"
        );

        let l4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a4 = l4.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l4.accept().await.unwrap();
            s.write_all(
                b"PUT /files/x HTTP/1.1\r\nHost: localhost\r\nContent-Length: +5\r\n\r\nhello",
            )
            .await
            .unwrap();
        });
        let mut c4 = TcpStream::connect(a4).await.unwrap();
        let r4 = read_http_request(&mut c4, 1024).await;
        assert!(
            r4.is_err(),
            "signed Content-Length '+5' must be rejected: {r4:?}"
        );
    }

    #[tokio::test]
    async fn r2_w3_04_write_http_response_times_out_on_stalled_peer() {
        let (mut server_writer, _stalled_peer) = tokio::io::duplex(64);
        let big_body = vec![b'A'; 8192];
        let res = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            write_http_response_keepalive_with_timeout(
                &mut server_writer,
                "200 OK",
                &[],
                &big_body,
                false,
                std::time::Duration::from_millis(40),
            ),
        )
        .await;
        assert!(
            res.is_ok(),
            "write_http_response_keepalive hung past timeout"
        );
        assert!(res.unwrap().unwrap_err().contains("timed out"));
    }

    #[tokio::test]
    async fn med23_rejects_duplicate_host_header_and_chunked_trailer_eof() {
        let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a1 = l1.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l1.accept().await.unwrap();
            s.write_all(
                b"GET /status.json HTTP/1.1\r\nHost: 127.0.0.1:1080\r\nHost: evil.example\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let mut c1 = TcpStream::connect(a1).await.unwrap();
        let err1 = read_http_request(&mut c1, 1024).await.unwrap_err();
        assert!(
            err1.contains("duplicate Host"),
            "expected duplicate Host rejection, got: {err1}"
        );

        // Premature EOF immediately after terminating 0\r\n (missing final CRLF)
        let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a2 = l2.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l2.accept().await.unwrap();
            s.write_all(
                b"PUT /files/a.txt HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
            )
            .await
            .unwrap();
            let _ = s.shutdown().await;
        });
        let mut c2 = TcpStream::connect(a2).await.unwrap();
        let err2 = read_http_request(&mut c2, 1024).await.unwrap_err();
        assert!(
            err2.contains("unexpected EOF"),
            "expected premature trailer EOF error, got: {err2}"
        );

        // Premature EOF after trailer header line without blank terminating CRLF
        let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a3 = l3.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l3.accept().await.unwrap();
            s.write_all(
                b"PUT /files/a.txt HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: 1\r\n",
            )
            .await
            .unwrap();
            let _ = s.shutdown().await;
        });
        let mut c3 = TcpStream::connect(a3).await.unwrap();
        let err3 = read_http_request(&mut c3, 1024).await.unwrap_err();
        assert!(
            err3.contains("unexpected EOF"),
            "expected incomplete trailer EOF error, got: {err3}"
        );
    }

    #[test]
    fn med25_digest_nonce_flood_does_not_evict_active_session_nonces() {
        use std::net::Ipv4Addr;

        let victim_peer = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
        let attacker_peer = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let chal = build_digest_challenge_for_peer(victim_peer);
        let victim_nonce = chal
            .split("nonce=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap()
            .to_string();

        // Mark victim nonce as active (last_nc = 1)
        assert!(validate_and_advance_digest_nonce(&victim_nonce, "00000001"));

        // Flood with > 1200 unused challenges from attacker
        for _ in 0..1200 {
            let _ = build_digest_challenge_for_peer(attacker_peer);
        }

        // Victim's active nonce must NOT have been evicted
        assert!(
            validate_and_advance_digest_nonce(&victim_nonce, "00000002"),
            "active Digest nonce must survive unused-challenge flood"
        );
    }
}
