pub use crate::http::{HttpRequest, is_allowed_loopback_host, read_http_request};
use crate::http::{
    build_digest_challenge_for_peer, read_http_body_buffered, read_http_head_buffered,
    split_webdav_capability_path, verify_webdav_auth, write_http_response_keepalive,
};
use crate::imap::SharedVault;
use crate::time::utc_http_date;
use crate::vault::{VaultStore, WebDavItem};
use blake3::Hasher;
use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_WEBDAV_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_CONCURRENT_WEBDAV_CONNECTIONS: usize = 64;
const MAX_WEBDAV_AUTH_FAILURES: u32 = 5;
const MAX_WEBDAV_AUTH_BUCKETS: usize = 256;
const DAV_CAPABILITIES: &str = "1, 2, calendar-access, addressbook";
const ALLOW_METHODS: &str = "OPTIONS, GET, HEAD, POST, PUT, DELETE, PROPFIND, REPORT, PROPPATCH, MKCOL, MKCALENDAR, COPY, MOVE, LOCK, UNLOCK";

type WebdavAuthTracker = std::sync::Mutex<HashMap<String, (u32, Option<Instant>)>>;

fn webdav_auth_failure_tracker() -> &'static WebdavAuthTracker {
    static TRACKER: std::sync::OnceLock<WebdavAuthTracker> = std::sync::OnceLock::new();
    TRACKER.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn webdav_auth_bucket_key(peer_ip: IpAddr) -> String {
    peer_ip.to_string()
}

fn webdav_auth_lockout_active_for(bucket: &str) -> bool {
    if let Ok(mut map) = webdav_auth_failure_tracker().lock()
        && let Some(entry) = map.get_mut(bucket)
        && let Some(until) = entry.1
    {
        if Instant::now() < until {
            return true;
        }
        entry.0 = 0;
        entry.1 = None;
    }
    false
}

fn record_webdav_auth_failure_for(bucket: &str) -> u32 {
    if let Ok(mut map) = webdav_auth_failure_tracker().lock() {
        let now = Instant::now();
        if map.len() >= MAX_WEBDAV_AUTH_BUCKETS && !map.contains_key(bucket) {
            map.retain(|_, (_, until)| until.is_some_and(|u| u > now));
            if map.len() >= MAX_WEBDAV_AUTH_BUCKETS
                && let Some(k) = map.keys().next().cloned()
            {
                map.remove(&k);
            }
        }
        let entry = map.entry(bucket.to_string()).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= MAX_WEBDAV_AUTH_FAILURES.saturating_mul(2) {
            entry.1 = Some(now + Duration::from_secs(60));
        }
        return entry.0;
    }
    1
}

fn reset_webdav_auth_failures_for(bucket: &str) {
    if let Ok(mut map) = webdav_auth_failure_tracker().lock() {
        map.remove(bucket);
    }
}

#[cfg(test)]
fn reset_webdav_auth_failures() {
    if let Ok(mut map) = webdav_auth_failure_tracker().lock() {
        map.clear();
    }
}

fn is_valid_webdav_destination_host(
    raw_dest: &str,
    expected_port: u16,
    wireguard_bind_ip: Option<IpAddr>,
) -> bool {
    let trimmed = raw_dest.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") {
        return false;
    }
    if trimmed.starts_with('/') {
        return true;
    }
    let Some(after_scheme) = trimmed.strip_prefix("http://") else {
        return false;
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let mut fake = HashMap::new();
    fake.insert("host".to_string(), authority.to_string());
    crate::bridge_lease::is_allowed_host_for_listener(&fake, expected_port, wireguard_bind_ip)
}

pub async fn run_webdav_server(listener: TcpListener, vault: SharedVault) -> std::io::Result<()> {
    run_webdav_server_with_policy(listener, vault, false).await
}

pub async fn run_webdav_server_with_policy(
    listener: TcpListener,
    vault: SharedVault,
    wireguard_bind_only: bool,
) -> std::io::Result<()> {
    let local_addr = listener.local_addr()?;
    let bind_ip = local_addr.ip();
    let expected_port = local_addr.port();
    let wireguard_bind_ip = if wireguard_bind_only && !bind_ip.is_loopback() {
        Some(bind_ip)
    } else {
        None
    };
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(
        MAX_CONCURRENT_WEBDAV_CONNECTIONS,
    ));
    loop {
        let (socket, peer) = listener.accept().await?;
        if !crate::bridge_lease::is_peer_allowed_for_listener(
            bind_ip,
            peer.ip(),
            wireguard_bind_only,
        ) {
            drop(socket);
            continue;
        }
        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
            drop(socket);
            continue;
        };
        let vault_clone = vault.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_webdav_connection(
                socket,
                vault_clone,
                expected_port,
                wireguard_bind_ip,
            )
            .await;
        });
    }
}

async fn handle_webdav_connection(
    mut socket: TcpStream,
    vault: SharedVault,
    expected_port: u16,
    wireguard_bind_ip: Option<IpAddr>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut read_buf = Vec::with_capacity(4096);
    let mut failed_auth_attempts: u32 = 0;

    loop {
        let peer_ip = socket
            .peer_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

        let head_opt = match tokio::time::timeout(
            Duration::from_secs(30),
            read_http_head_buffered(&mut socket, &mut read_buf, MAX_WEBDAV_BODY_BYTES),
        )
        .await
        {
            Ok(Ok(Some(head))) => Some(head),
            Ok(Ok(None)) | Err(_) => None,
            Ok(Err(_)) => {
                let _ = write_http_response_keepalive(
                    &mut socket,
                    "400 Bad Request",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Malformed HTTP request.\n",
                    false,
                )
                .await;
                return Ok(());
            }
        };

        let Some(head) = head_opt else {
            return Ok(());
        };

        let keep_alive = !head
            .headers
            .get("connection")
            .is_some_and(|v| v.to_ascii_lowercase().contains("close"));

        let has_unread_body = head.is_chunked || head.content_length > 0;
        let precheck_keep_alive = keep_alive && !has_unread_body;

        if !crate::bridge_lease::is_allowed_host_for_listener(
            &head.headers,
            expected_port,
            wireguard_bind_ip,
        ) {
            write_http_response_keepalive(
                &mut socket,
                "421 Misdirected Request",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"Invalid Host header for WebDAV listener.\n",
                false,
            )
            .await?;
            return Ok(());
        }

        if let Some(origin) = head.headers.get("origin")
            && !crate::bridge_lease::is_allowed_origin_for_listener(
                origin,
                expected_port,
                wireguard_bind_ip,
            )
        {
            write_http_response_keepalive(
                &mut socket,
                "403 Forbidden",
                &[("Content-Type", "text/plain; charset=utf-8")],
                b"Cross-origin WebDAV request forbidden.\n",
                false,
            )
            .await?;
            return Ok(());
        }

        if head.method == "OPTIONS" {
            if has_unread_body {
                write_http_response_keepalive(
                    &mut socket,
                    "413 Payload Too Large",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Request body is not allowed on OPTIONS.\n",
                    false,
                )
                .await?;
                return Ok(());
            }
            write_http_response_keepalive(
                &mut socket,
                "200 OK",
                &[
                    ("DAV", DAV_CAPABILITIES),
                    ("MS-Author-Via", "DAV"),
                    ("Allow", ALLOW_METHODS),
                    ("Public", ALLOW_METHODS),
                ],
                b"",
                keep_alive,
            )
            .await?;
            if !keep_alive {
                break;
            }
            read_buf.drain(..head.body_start);
            continue;
        }

        let auth_bucket = webdav_auth_bucket_key(peer_ip);

        if head.method != "OPTIONS" {
            if webdav_auth_lockout_active_for(&auth_bucket) {
                write_dav_response(
                    &mut socket,
                    head.method == "HEAD",
                    "429 Too Many Requests",
                    &[
                        ("Retry-After", "60"),
                        ("Content-Type", "text/plain; charset=utf-8"),
                    ],
                    b"Too many failed WebDAV authentication attempts. Try again later.\n",
                    false,
                )
                .await?;
                return Ok(());
            }

            let (is_unlocked, bridge_pw) = {
                let v = vault.read().await;
                (
                    v.is_unlocked(),
                    Zeroizing::new(v.bridge_password().to_string()),
                )
            };
            let supplied_credentials =
                head.headers.contains_key("authorization") || head.path.starts_with("/dav-");
            let (mount_prefix, effective_raw_path, pre_authed) =
                match split_webdav_capability_path(&head.path, &bridge_pw) {
                    Some((prefix, inner)) if !prefix.is_empty() => {
                        let parsed_inner = parse_dav_path(&inner);
                        let in_dav_scope = parsed_inner.as_ref().is_some_and(|p| {
                            p.file_path == "/files"
                                || p.file_path.starts_with("/files/")
                                || p.file_path == "/engram"
                                || p.file_path.starts_with("/engram/")
                                || p.file_path == "/calendars"
                                || p.file_path.starts_with("/calendars/")
                                || p.file_path == "/contacts"
                                || p.file_path.starts_with("/contacts/")
                                || p.file_path == "/addressbooks"
                                || p.file_path.starts_with("/addressbooks/")
                                || p.file_path == "/principals"
                                || p.file_path.starts_with("/principals/")
                                || (p.file_path == "/"
                                    && matches!(head.method.as_str(), "OPTIONS" | "PROPFIND"))
                        });
                        (prefix, inner, in_dav_scope)
                    }
                    Some((_, inner)) => {
                        let ok =
                            verify_webdav_auth(&head.method, &head.path, &head.headers, &bridge_pw);
                        (String::new(), inner, ok)
                    }
                    None => (String::new(), head.path.clone(), false),
                };

            if !pre_authed {
                let digest_challenge = build_digest_challenge_for_peer(peer_ip);
                failed_auth_attempts = failed_auth_attempts.saturating_add(1);
                let bucket_failures = if supplied_credentials {
                    record_webdav_auth_failure_for(&auth_bucket)
                } else {
                    0
                };
                let effective_failures = failed_auth_attempts.max(bucket_failures);
                let backoff_ms = (50u64 << effective_failures.min(4).saturating_sub(1)).min(800);
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                let allow_keep_alive = precheck_keep_alive
                    && failed_auth_attempts < MAX_WEBDAV_AUTH_FAILURES
                    && !webdav_auth_lockout_active_for(&auth_bucket);
                write_dav_response(
                    &mut socket,
                    head.method == "HEAD",
                    "401 Unauthorized",
                    &[
                        ("WWW-Authenticate", "Basic realm=\"elektrined\""),
                        ("WWW-Authenticate", &digest_challenge),
                        ("DAV", DAV_CAPABILITIES),
                        ("MS-Author-Via", "DAV"),
                        ("Content-Type", "text/plain; charset=utf-8"),
                    ],
                    b"Authentication required.\n",
                    allow_keep_alive,
                )
                .await?;
                if !allow_keep_alive {
                    break;
                }
                read_buf.drain(..head.body_start);
                continue;
            }
            reset_webdav_auth_failures_for(&auth_bucket);
            failed_auth_attempts = 0;

            if !is_unlocked {
                write_dav_response(
                    &mut socket,
                    head.method == "HEAD",
                    "423 Locked",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Vault is locked. Unlock via local Web UI first.",
                    precheck_keep_alive,
                )
                .await?;
                if !precheck_keep_alive {
                    break;
                }
                read_buf.drain(..head.body_start);
                continue;
            }
            let _ = (mount_prefix, effective_raw_path);
        }

        let is_options = head.method == "OPTIONS";
        let pre_resolved = if is_options {
            None
        } else {
            let (is_unlocked, bridge_pw) = {
                let v = vault.read().await;
                (
                    v.is_unlocked(),
                    Zeroizing::new(v.bridge_password().to_string()),
                )
            };
            let (mp, erp) = match split_webdav_capability_path(&head.path, &bridge_pw) {
                Some((prefix, inner)) if !prefix.is_empty() => (prefix, inner),
                Some((_, inner)) => (String::new(), inner),
                None => (String::new(), head.path.clone()),
            };
            Some((mp, erp, is_unlocked, bridge_pw))
        };

        let req = match tokio::time::timeout(
            Duration::from_secs(30),
            read_http_body_buffered(&mut socket, &mut read_buf, head, MAX_WEBDAV_BODY_BYTES),
        )
        .await
        {
            Ok(Ok(req)) => req,
            Ok(Err(_)) | Err(_) => return Ok(()),
        };

        if !handle_single_webdav_request(
            &mut socket,
            peer_ip,
            &vault,
            expected_port,
            wireguard_bind_ip,
            req,
            keep_alive,
            &mut failed_auth_attempts,
            pre_resolved,
        )
        .await?
        {
            break;
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_single_webdav_request(
    socket: &mut TcpStream,
    peer_ip: IpAddr,
    vault: &SharedVault,
    expected_port: u16,
    wireguard_bind_ip: Option<IpAddr>,
    req: HttpRequest,
    keep_alive: bool,
    failed_auth_attempts: &mut u32,
    pre_resolved: Option<(String, String, bool, Zeroizing<String>)>,
) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
    if !crate::bridge_lease::is_allowed_host_for_listener(
        &req.headers,
        expected_port,
        wireguard_bind_ip,
    ) {
        write_http_response_keepalive(
            socket,
            "421 Misdirected Request",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"Invalid Host header for WebDAV listener.\n",
            false,
        )
        .await?;
        return Ok(false);
    }

    if let Some(origin) = req.headers.get("origin")
        && !crate::bridge_lease::is_allowed_origin_for_listener(
            origin,
            expected_port,
            wireguard_bind_ip,
        )
    {
        write_http_response_keepalive(
            socket,
            "403 Forbidden",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"Cross-origin WebDAV request forbidden.\n",
            false,
        )
        .await?;
        return Ok(false);
    }

    if req.method == "OPTIONS" {
        write_http_response_keepalive(
            socket,
            "200 OK",
            &[
                ("DAV", DAV_CAPABILITIES),
                ("MS-Author-Via", "DAV"),
                ("Allow", ALLOW_METHODS),
                ("Public", ALLOW_METHODS),
            ],
            b"",
            keep_alive,
        )
        .await?;
        return Ok(keep_alive);
    }

    let auth_bucket = webdav_auth_bucket_key(peer_ip);

    if webdav_auth_lockout_active_for(&auth_bucket) {
        write_dav_response(
            socket,
            req.method == "HEAD",
            "429 Too Many Requests",
            &[
                ("Retry-After", "60"),
                ("Content-Type", "text/plain; charset=utf-8"),
            ],
            b"Too many failed WebDAV authentication attempts. Try again later.\n",
            false,
        )
        .await?;
        return Ok(false);
    }

    let (is_unlocked, (mount_prefix, effective_raw_path, authed), pre_bridge_pw) =
        if let Some((mp, erp, unlocked, bp)) = pre_resolved {
            (unlocked, (mp, erp, true), Some(bp))
        } else {
            let (is_unlocked, bridge_pw) = {
                let v = vault.read().await;
                (
                    v.is_unlocked(),
                    Zeroizing::new(v.bridge_password().to_string()),
                )
            };

            let pair = match split_webdav_capability_path(&req.path, &bridge_pw) {
                Some((prefix, inner)) if !prefix.is_empty() => {
                    let parsed_inner = parse_dav_path(&inner);
                    let in_dav_scope = parsed_inner.as_ref().is_some_and(|p| {
                        p.file_path == "/files"
                            || p.file_path.starts_with("/files/")
                            || p.file_path == "/engram"
                            || p.file_path.starts_with("/engram/")
                            || p.file_path == "/calendars"
                            || p.file_path.starts_with("/calendars/")
                            || p.file_path == "/contacts"
                            || p.file_path.starts_with("/contacts/")
                            || p.file_path == "/addressbooks"
                            || p.file_path.starts_with("/addressbooks/")
                            || p.file_path == "/principals"
                            || p.file_path.starts_with("/principals/")
                            || (p.file_path == "/"
                                && matches!(req.method.as_str(), "OPTIONS" | "PROPFIND"))
                    });
                    (prefix, inner, in_dav_scope)
                }
                Some((_, inner)) => {
                    let ok = verify_webdav_auth(&req.method, &req.path, &req.headers, &bridge_pw);
                    (String::new(), inner, ok)
                }
                None => (String::new(), req.path.clone(), false),
            };
            (is_unlocked, pair, Some(bridge_pw))
        };

    let (supplied_credentials, bridge_pw) = if authed {
        (false, pre_bridge_pw.unwrap_or_default())
    } else {
        let bp = pre_bridge_pw.unwrap_or_default();
        (
            req.headers.contains_key("authorization") || req.path.starts_with("/dav-"),
            bp,
        )
    };

    let is_head = req.method == "HEAD";

    let Some(parsed_path) = parse_dav_path(&effective_raw_path) else {
        write_dav_response(
            socket,
            is_head,
            "400 Bad Request",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"Invalid WebDAV path.\n",
            keep_alive,
        )
        .await?;
        return Ok(keep_alive);
    };

    if !authed {
        let digest_challenge = build_digest_challenge_for_peer(peer_ip);
        *failed_auth_attempts = failed_auth_attempts.saturating_add(1);
        let bucket_failures = if supplied_credentials {
            record_webdav_auth_failure_for(&auth_bucket)
        } else {
            0
        };
        let effective_failures = (*failed_auth_attempts).max(bucket_failures);
        let backoff_ms = (50u64 << effective_failures.min(4).saturating_sub(1)).min(800);
        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
        let allow_keep_alive = keep_alive
            && *failed_auth_attempts < MAX_WEBDAV_AUTH_FAILURES
            && !webdav_auth_lockout_active_for(&auth_bucket);
        write_dav_response(
            socket,
            is_head,
            "401 Unauthorized",
            &[
                ("WWW-Authenticate", "Basic realm=\"elektrined\""),
                ("WWW-Authenticate", &digest_challenge),
                ("DAV", DAV_CAPABILITIES),
                ("MS-Author-Via", "DAV"),
                ("Content-Type", "text/plain; charset=utf-8"),
            ],
            b"Authentication required.\n",
            allow_keep_alive,
        )
        .await?;
        return Ok(allow_keep_alive);
    }

    reset_webdav_auth_failures_for(&auth_bucket);
    *failed_auth_attempts = 0;

    // Re-verify live vault unlock state after reading the request body (MED-24),
    // never trusting the pre-body snapshot across a potentially slow body read.
    let live_unlocked = vault.read().await.is_unlocked();
    let _ = is_unlocked;
    if !live_unlocked {
        write_dav_response(
            socket,
            is_head,
            "423 Locked",
            &[("Content-Type", "text/plain; charset=utf-8")],
            b"Vault is locked. Unlock via local Web UI first.",
            keep_alive,
        )
        .await?;
        return Ok(keep_alive);
    }

    let clean_path = parsed_path.file_path;
    let col_path = parsed_path.col_path;
    let had_trailing_slash = parsed_path.had_trailing_slash;

    if matches!(req.method.as_str(), "GET" | "HEAD" | "PROPFIND")
        && matches!(
            clean_path.as_str(),
            "/.well-known/caldav" | "/.well-known/carddav"
        )
    {
        let loc = format!("{mount_prefix}/principals/default/");
        write_dav_response(
            socket,
            is_head,
            "301 Moved Permanently",
            &[("Location", &loc), ("DAV", DAV_CAPABILITIES)],
            b"",
            keep_alive,
        )
        .await?;
        return Ok(keep_alive);
    }

    match req.method.as_str() {
        "GET" | "HEAD" => {
            enum GetOutcome {
                Item {
                    ct: String,
                    etag: String,
                    last_mod: String,
                    payload: Vec<u8>,
                },
                ItemHead {
                    ct: String,
                    etag: String,
                    last_mod: String,
                    content_len: usize,
                },
                Collection(String),
                NotFound,
            }

            let outcome = {
                let v = vault.read().await;
                if let Some(item) = v.get_webdav_item(&clean_path) {
                    let ct = sanitize_dav_content_type(&clean_path, &item.content_type);
                    let etag = item.etag.clone();
                    let last_mod = item.modified_at.clone();
                    if is_head {
                        let content_len = v.webdav_payload_len(&clean_path)?;
                        GetOutcome::ItemHead {
                            ct,
                            etag,
                            last_mod,
                            content_len,
                        }
                    } else {
                        let payload = v.unseal_webdav_payload(&clean_path)?;
                        GetOutcome::Item {
                            ct,
                            etag,
                            last_mod,
                            payload,
                        }
                    }
                } else if v.webdav_collections.contains(&col_path) {
                    GetOutcome::Collection(format!("elektrined WebDAV collection: {col_path}\n"))
                } else {
                    GetOutcome::NotFound
                }
            };

            let is_file_item = clean_path == "/files" || clean_path.starts_with("/files/");
            match outcome {
                GetOutcome::Item {
                    ct,
                    etag,
                    last_mod,
                    payload,
                } => {
                    let mut hdrs = vec![
                        ("Content-Type", ct.as_str()),
                        ("ETag", etag.as_str()),
                        ("Last-Modified", last_mod.as_str()),
                        ("DAV", DAV_CAPABILITIES),
                        ("Content-Security-Policy", "sandbox; default-src 'none'"),
                        ("X-Content-Type-Options", "nosniff"),
                    ];
                    if is_file_item {
                        hdrs.push(("Content-Disposition", "attachment"));
                    }
                    write_dav_response(socket, false, "200 OK", &hdrs, &payload, keep_alive)
                        .await?;
                }
                GetOutcome::ItemHead {
                    ct,
                    etag,
                    last_mod,
                    content_len,
                } => {
                    let mut hdrs = vec![
                        ("Content-Type", ct.as_str()),
                        ("ETag", etag.as_str()),
                        ("Last-Modified", last_mod.as_str()),
                        ("DAV", DAV_CAPABILITIES),
                        ("Content-Security-Policy", "sandbox; default-src 'none'"),
                        ("X-Content-Type-Options", "nosniff"),
                    ];
                    if is_file_item {
                        hdrs.push(("Content-Disposition", "attachment"));
                    }
                    write_dav_head_response(socket, "200 OK", &hdrs, content_len, keep_alive)
                        .await?;
                }
                GetOutcome::Collection(listing) => {
                    write_dav_response(
                        socket,
                        is_head,
                        "200 OK",
                        &[
                            ("Content-Type", "text/plain; charset=utf-8"),
                            ("DAV", DAV_CAPABILITIES),
                            ("Content-Security-Policy", "sandbox; default-src 'none'"),
                            ("X-Content-Type-Options", "nosniff"),
                        ],
                        listing.as_bytes(),
                        keep_alive,
                    )
                    .await?;
                }
                GetOutcome::NotFound => {
                    write_dav_response(
                        socket,
                        is_head,
                        "404 Not Found",
                        &[
                            ("Content-Type", "text/plain; charset=utf-8"),
                            ("Content-Security-Policy", "sandbox; default-src 'none'"),
                            ("X-Content-Type-Options", "nosniff"),
                        ],
                        b"Resource not found",
                        keep_alive,
                    )
                    .await?;
                }
            }
        }
        "PUT" => {
            if had_trailing_slash || clean_path == "/" {
                write_http_response_keepalive(
                    socket,
                    "405 Method Not Allowed",
                    &[("Allow", ALLOW_METHODS)],
                    b"Cannot PUT directly onto a collection path",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }

            if clean_path.starts_with("/calendars/") && is_unsupported_vtodo_only(&req.body) {
                let err_xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                    <D:error xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\">\n\
                      <C:supported-calendar-component/>\n\
                    </D:error>\n";
                write_http_response_keepalive(
                    socket,
                    "403 Forbidden",
                    &[("Content-Type", "application/xml; charset=utf-8")],
                    err_xml.as_bytes(),
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }

            let raw_content_type = req
                .headers
                .get("content-type")
                .cloned()
                .unwrap_or_else(|| infer_content_type(&clean_path));
            let content_type = sanitize_dav_content_type(&clean_path, &raw_content_type);

            let etag = compute_etag(&req.body);
            enum PutOutcome {
                Locked,
                Conflict,
                PreconditionFailed,
                Stored(bool),
            }
            let put_outcome = {
                let mut v = vault.write().await;
                if !v.is_unlocked() {
                    PutOutcome::Locked
                } else if v.webdav_collections.contains(&col_path) {
                    PutOutcome::Conflict
                } else {
                    let existing_etag = v.get_webdav_item(&clean_path).map(|i| i.etag.as_str());
                    if !check_dav_preconditions(&req.headers, existing_etag) {
                        PutOutcome::PreconditionFailed
                    } else {
                        let existed = existing_etag.is_some();
                        let sync_body = req.body.clone();
                        let sync_ct = content_type.clone();
                        let sync_path = clean_path.clone();
                        let item = WebDavItem {
                            path: clean_path,
                            content_type,
                            etag: etag.clone(),
                            modified_at: utc_http_date(),
                            data: req.body,
                            body_blob: None,
                        };
                        v.store_webdav_item(item)?;
                        if is_syncable_dav_item_path(&sync_path) {
                            v.queue_dav_put(sync_path, sync_ct, sync_body);
                        }
                        PutOutcome::Stored(existed)
                    }
                }
            };

            match put_outcome {
                PutOutcome::Locked => {
                    write_http_response_keepalive(
                        socket,
                        "423 Locked",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Vault is locked. Unlock via local Web UI first.",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                PutOutcome::Conflict => {
                    write_http_response_keepalive(
                        socket,
                        "409 Conflict",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Collection already exists at path",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                PutOutcome::PreconditionFailed => {
                    write_http_response_keepalive(
                        socket,
                        "412 Precondition Failed",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Precondition failed",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                PutOutcome::Stored(existed) => {
                    let status = if existed {
                        "204 No Content"
                    } else {
                        "201 Created"
                    };
                    write_http_response_keepalive(
                        socket,
                        status,
                        &[("ETag", &etag)],
                        b"",
                        keep_alive,
                    )
                    .await?;
                }
            }
        }
        "MKCOL" => {
            if !req.body.is_empty() {
                write_http_response_keepalive(
                    socket,
                    "415 Unsupported Media Type",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"MKCOL body is not supported",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }

            enum MkcolOutcome {
                Exists,
                MissingParent,
                Created,
            }
            let mkcol_outcome = {
                let mut v = vault.write().await;
                if v.webdav_collections.contains(&col_path)
                    || v.webdav_items.contains_key(&clean_path)
                {
                    MkcolOutcome::Exists
                } else {
                    let parent_col = parent_collection(&col_path);
                    if !v.webdav_collections.contains(&parent_col) {
                        MkcolOutcome::MissingParent
                    } else {
                        v.register_webdav_collection(&col_path);
                        if (col_path.starts_with("/files/") && col_path != "/files/")
                            || (col_path.starts_with("/engram/") && col_path != "/engram/")
                            || (col_path.starts_with("/calendars/") && col_path != "/calendars/")
                        {
                            v.queue_dav_mkcol(col_path);
                        }
                        MkcolOutcome::Created
                    }
                }
            };

            match mkcol_outcome {
                MkcolOutcome::Exists => {
                    write_http_response_keepalive(
                        socket,
                        "405 Method Not Allowed",
                        &[("Allow", ALLOW_METHODS)],
                        b"Resource or collection already exists",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                MkcolOutcome::MissingParent => {
                    write_http_response_keepalive(
                        socket,
                        "409 Conflict",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Parent collection does not exist",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                MkcolOutcome::Created => {
                    write_http_response_keepalive(
                        socket,
                        "201 Created",
                        &[("DAV", DAV_CAPABILITIES)],
                        b"",
                        keep_alive,
                    )
                    .await?;
                }
            }
        }
        "MKCALENDAR" => {
            if !col_path.starts_with("/calendars/")
                || col_path == "/calendars/"
                || col_path.trim_matches('/').split('/').count() != 2
            {
                write_http_response_keepalive(
                    socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"MKCALENDAR is only allowed directly under /calendars/",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }

            enum MkcalOutcome {
                Exists,
                MissingParent,
                Created,
            }
            let mkcal_outcome = {
                let mut v = vault.write().await;
                if v.webdav_collections.contains(&col_path)
                    || v.webdav_items.contains_key(&clean_path)
                {
                    MkcalOutcome::Exists
                } else {
                    let parent_col = parent_collection(&col_path);
                    if !v.webdav_collections.contains(&parent_col) {
                        MkcalOutcome::MissingParent
                    } else {
                        if !req.body.is_empty() {
                            let body_str = String::from_utf8_lossy(&req.body);
                            let displayname = extract_xml_tag_values(&body_str, "displayname")
                                .into_iter()
                                .next()
                                .filter(|s| !s.trim().is_empty());
                            let cal_color = extract_xml_tag_values(&body_str, "calendar-color")
                                .into_iter()
                                .next()
                                .filter(|s| !s.trim().is_empty());
                            if displayname.is_some() || cal_color.is_some() {
                                v.set_webdav_collection_props(&col_path, displayname, cal_color);
                            }
                        }

                        v.register_webdav_collection(&col_path);
                        v.queue_dav_mkcol(col_path);
                        MkcalOutcome::Created
                    }
                }
            };

            match mkcal_outcome {
                MkcalOutcome::Exists => {
                    write_http_response_keepalive(
                        socket,
                        "405 Method Not Allowed",
                        &[("Allow", ALLOW_METHODS)],
                        b"Calendar collection already exists",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                MkcalOutcome::MissingParent => {
                    write_http_response_keepalive(
                        socket,
                        "409 Conflict",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Parent collection does not exist",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                MkcalOutcome::Created => {
                    write_http_response_keepalive(
                        socket,
                        "201 Created",
                        &[("DAV", DAV_CAPABILITIES)],
                        b"",
                        keep_alive,
                    )
                    .await?;
                }
            }
        }
        "DELETE" => {
            if is_protected_root_collection(&col_path)
                && !{
                    let v = vault.read().await;
                    v.webdav_items.contains_key(&clean_path)
                }
            {
                write_http_response_keepalive(
                    socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Cannot delete root WebDAV collection",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }

            enum DeleteOutcome {
                PreconditionFailed,
                MethodNotAllowed,
                Deleted,
                NotFound,
            }
            let del_outcome = {
                let mut v = vault.write().await;
                if let Some(existing_etag) = v.get_webdav_item(&clean_path).map(|i| i.etag.as_str())
                    && !check_dav_preconditions(&req.headers, Some(existing_etag))
                {
                    DeleteOutcome::PreconditionFailed
                } else if v.get_webdav_item(&clean_path).is_some() {
                    v.remove_webdav_item(&clean_path);
                    if is_syncable_dav_item_path(&clean_path) {
                        v.queue_dav_delete(clean_path);
                    }
                    DeleteOutcome::Deleted
                } else if v.webdav_collections.contains(&col_path) {
                    if col_path.starts_with("/calendars/")
                        || col_path.starts_with("/contacts/")
                        || col_path.starts_with("/addressbooks/")
                    {
                        DeleteOutcome::MethodNotAllowed
                    } else {
                        let child_items: Vec<String> = v
                            .webdav_items
                            .keys()
                            .filter(|k| k.starts_with(&col_path))
                            .cloned()
                            .collect();
                        for k in child_items {
                            v.remove_webdav_item(&k);
                            if is_syncable_dav_item_path(&k) {
                                v.queue_dav_delete(k);
                            }
                        }
                        v.webdav_collections.retain(|c| !c.starts_with(&col_path));
                        v.remove_webdav_collection_props_under(&col_path);
                        if (col_path.starts_with("/files/") && col_path != "/files/")
                            || (col_path.starts_with("/engram/") && col_path != "/engram/")
                        {
                            v.queue_dav_delete_col(col_path);
                        }
                        DeleteOutcome::Deleted
                    }
                } else {
                    DeleteOutcome::NotFound
                }
            };

            match del_outcome {
                DeleteOutcome::PreconditionFailed => {
                    write_http_response_keepalive(
                        socket,
                        "412 Precondition Failed",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Precondition failed",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                DeleteOutcome::MethodNotAllowed => {
                    write_http_response_keepalive(
                        socket,
                        "405 Method Not Allowed",
                        &[
                            ("Content-Type", "text/plain; charset=utf-8"),
                            ("Allow", "OPTIONS, GET, HEAD, PROPFIND, PROPPATCH, REPORT"),
                        ],
                        b"Collection deletion is not supported for CalDAV/CardDAV",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
                DeleteOutcome::Deleted => {
                    write_http_response_keepalive(socket, "200 OK", &[], b"", keep_alive).await?;
                }
                DeleteOutcome::NotFound => {
                    write_http_response_keepalive(
                        socket,
                        "404 Not Found",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Not found",
                        keep_alive,
                    )
                    .await?;
                }
            }
        }
        "COPY" | "MOVE" => {
            let is_move = req.method == "MOVE";
            let Some(raw_dest) = req.headers.get("destination") else {
                write_http_response_keepalive(
                    socket,
                    "400 Bad Request",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Missing Destination header",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            };
            if !is_valid_webdav_destination_host(raw_dest, expected_port, wireguard_bind_ip) {
                write_http_response_keepalive(
                    socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Destination host does not match local WebDAV listener",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }
            let dest_inner = match split_webdav_capability_path(raw_dest, &bridge_pw) {
                Some((_, inner)) => inner,
                None => {
                    write_http_response_keepalive(
                        socket,
                        "403 Forbidden",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Invalid Destination capability token",
                        keep_alive,
                    )
                    .await?;
                    return Ok(keep_alive);
                }
            };
            let Some(dst) = parse_dav_path(&dest_inner) else {
                write_http_response_keepalive(
                    socket,
                    "400 Bad Request",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Invalid Destination path",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            };

            if is_protected_root_collection(&dst.col_path) {
                write_http_response_keepalive(
                    socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Cannot overwrite protected root WebDAV collection",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }

            if dst.file_path == clean_path {
                write_http_response_keepalive(
                    socket,
                    "403 Forbidden",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Source and Destination are identical",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            }

            let overwrite = req
                .headers
                .get("overwrite")
                .map(|s| !s.trim().eq_ignore_ascii_case("F"))
                .unwrap_or(true);

            enum CopyMoveOutcome {
                Status(&'static str),
                NotFound,
            }
            let cm_outcome = {
                let mut v = vault.write().await;
                if !v.is_unlocked() {
                    CopyMoveOutcome::Status("423 Locked")
                } else if v.webdav_items.contains_key(&clean_path) {
                    let dst_exists = v.webdav_items.contains_key(&dst.file_path)
                        || v.webdav_collections.contains(&dst.col_path);
                    if dst_exists && !overwrite {
                        CopyMoveOutcome::Status("412 Precondition Failed")
                    } else {
                        let parent_col = parent_collection(&format!("{}/", dst.file_path));
                        if !v.webdav_collections.contains(&parent_col) {
                            CopyMoveOutcome::Status("409 Conflict")
                        } else {
                            let payload = v.unseal_webdav_payload(&clean_path)?;
                            let (ct, etag) = {
                                let src_item = v.get_webdav_item(&clean_path).expect("checked key");
                                (src_item.content_type.clone(), src_item.etag.clone())
                            };
                            if dst_exists {
                                v.remove_webdav_item(&dst.file_path);
                            }
                            let sync_dst_path = dst.file_path.clone();
                            let sync_dst_ct = ct.clone();
                            let sync_dst_data = payload.clone();
                            v.store_webdav_item(WebDavItem {
                                path: dst.file_path,
                                content_type: ct,
                                etag,
                                modified_at: utc_http_date(),
                                data: payload,
                                body_blob: None,
                            })?;
                            if is_syncable_dav_item_path(&sync_dst_path) {
                                v.queue_dav_put(sync_dst_path, sync_dst_ct, sync_dst_data);
                            }
                            if is_move {
                                v.remove_webdav_item(&clean_path);
                                if is_syncable_dav_item_path(&clean_path) {
                                    v.queue_dav_delete(clean_path);
                                }
                            }
                            CopyMoveOutcome::Status(if dst_exists {
                                "204 No Content"
                            } else {
                                "201 Created"
                            })
                        }
                    }
                } else if v.webdav_collections.contains(&col_path) {
                    if (is_move && is_protected_root_collection(&col_path))
                        || dst.col_path.starts_with(&col_path)
                    {
                        CopyMoveOutcome::Status("403 Forbidden")
                    } else {
                        let dst_exists = v.webdav_collections.contains(&dst.col_path)
                            || v.webdav_items.contains_key(&dst.file_path);
                        if dst_exists && !overwrite {
                            CopyMoveOutcome::Status("412 Precondition Failed")
                        } else {
                            let parent_col = parent_collection(&dst.col_path);
                            if !v.webdav_collections.contains(&parent_col) {
                                CopyMoveOutcome::Status("409 Conflict")
                            } else {
                                let sub_cols: Vec<String> = v
                                    .webdav_collections
                                    .iter()
                                    .filter(|c| c.starts_with(&col_path))
                                    .cloned()
                                    .collect();
                                for sc in &sub_cols {
                                    let rel = &sc[col_path.len()..];
                                    let dst_sc = format!("{}{rel}", dst.col_path);
                                    v.register_webdav_collection(&dst_sc);
                                    if (dst_sc.starts_with("/files/") && dst_sc != "/files/")
                                        || (dst_sc.starts_with("/engram/") && dst_sc != "/engram/")
                                    {
                                        v.queue_dav_mkcol(dst_sc);
                                    }
                                }

                                let sub_items: Vec<String> = v
                                    .webdav_items
                                    .keys()
                                    .filter(|k| k.starts_with(&col_path))
                                    .cloned()
                                    .collect();
                                for k in &sub_items {
                                    let payload = v.unseal_webdav_payload(k)?;
                                    let (ct, etag) = {
                                        let item = v.get_webdav_item(k).expect("checked item");
                                        (item.content_type.clone(), item.etag.clone())
                                    };
                                    let rel = &k[col_path.len()..];
                                    let new_item_path = format!("{}{rel}", dst.col_path);
                                    let sync_ct = ct.clone();
                                    let sync_data = payload.clone();
                                    v.store_webdav_item(WebDavItem {
                                        path: new_item_path.clone(),
                                        content_type: ct,
                                        etag,
                                        modified_at: utc_http_date(),
                                        data: payload,
                                        body_blob: None,
                                    })?;
                                    if is_syncable_dav_item_path(&new_item_path) {
                                        v.queue_dav_put(new_item_path, sync_ct, sync_data);
                                    }
                                }

                                if is_move {
                                    for k in sub_items {
                                        v.remove_webdav_item(&k);
                                        if is_syncable_dav_item_path(&k) {
                                            v.queue_dav_delete(k);
                                        }
                                    }
                                    v.webdav_collections.retain(|c| !c.starts_with(&col_path));
                                    if (col_path.starts_with("/files/") && col_path != "/files/")
                                        || (col_path.starts_with("/engram/")
                                            && col_path != "/engram/")
                                    {
                                        v.queue_dav_delete_col(col_path);
                                    }
                                }

                                CopyMoveOutcome::Status(if dst_exists {
                                    "204 No Content"
                                } else {
                                    "201 Created"
                                })
                            }
                        }
                    }
                } else {
                    CopyMoveOutcome::NotFound
                }
            };

            match cm_outcome {
                CopyMoveOutcome::Status(status) => {
                    write_http_response_keepalive(socket, status, &[], b"", keep_alive).await?;
                }
                CopyMoveOutcome::NotFound => {
                    write_http_response_keepalive(
                        socket,
                        "404 Not Found",
                        &[],
                        b"Not found",
                        keep_alive,
                    )
                    .await?;
                }
            }
        }
        "LOCK" => {
            let mut created = false;
            let href = {
                let mut v = vault.write().await;
                if v.webdav_items.contains_key(&clean_path) {
                    Some(clean_path.clone())
                } else if v.webdav_collections.contains(&col_path) {
                    Some(col_path.clone())
                } else if !had_trailing_slash
                    && clean_path.starts_with("/files/")
                    && v.webdav_collections
                        .contains(&parent_collection(&format!("{clean_path}/")))
                {
                    let etag = compute_etag(&[]);
                    v.store_webdav_item(WebDavItem {
                        path: clean_path.clone(),
                        content_type: infer_content_type(&clean_path),
                        etag,
                        modified_at: utc_http_date(),
                        data: Vec::new(),
                        body_blob: None,
                    })?;
                    created = true;
                    Some(clean_path.clone())
                } else {
                    None
                }
            };
            let Some(href) = href else {
                write_http_response_keepalive(
                    socket,
                    "404 Not Found",
                    &[],
                    b"Not found",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            };

            let token_uri = format!("opaquelocktoken:{}", Uuid::new_v4());
            let lock_hdr = format!("<{token_uri}>");
            let full_href = format!("{mount_prefix}{href}");
            let xml = build_lock_xml(&full_href, &token_uri);
            let status = if created { "201 Created" } else { "200 OK" };
            write_http_response_keepalive(
                socket,
                status,
                &[
                    ("Content-Type", "application/xml; charset=utf-8"),
                    ("DAV", DAV_CAPABILITIES),
                    ("Lock-Token", &lock_hdr),
                ],
                xml.as_bytes(),
                keep_alive,
            )
            .await?;
        }
        "UNLOCK" => {
            write_http_response_keepalive(
                socket,
                "204 No Content",
                &[("DAV", DAV_CAPABILITIES)],
                b"",
                keep_alive,
            )
            .await?;
        }
        "PROPPATCH" => {
            let href = {
                let mut v = vault.write().await;
                let (target_href, is_collection) = if v.webdav_items.contains_key(&clean_path) {
                    (Some(clean_path), false)
                } else if v.webdav_collections.contains(&col_path) {
                    (Some(col_path), true)
                } else {
                    (None, false)
                };

                if let Some(ref href) = target_href
                    && is_collection
                    && !req.body.is_empty()
                {
                    let body_str = String::from_utf8_lossy(&req.body);
                    let set_section = extract_xml_tag_values(&body_str, "set")
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| body_str.to_string());
                    let displayname = extract_xml_tag_values(&set_section, "displayname")
                        .into_iter()
                        .next()
                        .filter(|s| !s.trim().is_empty());
                    let cal_color = extract_xml_tag_values(&set_section, "calendar-color")
                        .into_iter()
                        .next()
                        .filter(|s| !s.trim().is_empty());
                    if displayname.is_some() || cal_color.is_some() {
                        v.set_webdav_collection_props(href, displayname, cal_color);
                    }
                }
                target_href
            };

            let Some(href) = href else {
                write_http_response_keepalive(
                    socket,
                    "404 Not Found",
                    &[],
                    b"Not found",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            };

            let full_href = format!("{mount_prefix}{href}");
            let encoded_href = xml_escape(&encode_href_for_xml(&full_href));
            let xml = format!(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
                 <D:multistatus xmlns:D=\"DAV:\">\n\
                   <D:response>\n\
                     <D:href>{encoded_href}</D:href>\n\
                     <D:propstat>\n\
                       <D:prop/>\n\
                       <D:status>HTTP/1.1 200 OK</D:status>\n\
                     </D:propstat>\n\
                   </D:response>\n\
                 </D:multistatus>\n"
            );
            write_http_response_keepalive(
                socket,
                "207 Multi-Status",
                &[
                    ("Content-Type", "application/xml; charset=utf-8"),
                    ("DAV", DAV_CAPABILITIES),
                ],
                xml.as_bytes(),
                keep_alive,
            )
            .await?;
        }
        "PROPFIND" => {
            let depth = req.headers.get("depth").map(|s| s.as_str()).unwrap_or("1");
            let xml_opt = {
                let v = vault.read().await;
                build_propfind_xml(
                    &mount_prefix,
                    &clean_path,
                    &col_path,
                    had_trailing_slash,
                    depth,
                    &v,
                )
            };
            match xml_opt {
                Some(xml) => {
                    write_http_response_keepalive(
                        socket,
                        "207 Multi-Status",
                        &[
                            ("Content-Type", "application/xml; charset=utf-8"),
                            ("DAV", DAV_CAPABILITIES),
                        ],
                        xml.as_bytes(),
                        keep_alive,
                    )
                    .await?;
                }
                None => {
                    write_http_response_keepalive(
                        socket,
                        "404 Not Found",
                        &[("Content-Type", "text/plain; charset=utf-8")],
                        b"Not found",
                        keep_alive,
                    )
                    .await?;
                }
            }
        }
        "REPORT" => {
            let req_body_str = String::from_utf8_lossy(&req.body);
            let xml_opt = {
                let v = vault.read().await;
                let is_known_report_target = v.webdav_collections.contains(&col_path)
                    || v.webdav_items.contains_key(&clean_path)
                    || matches!(
                        col_path.as_str(),
                        "/addressbooks/" | "/addressbooks/default/" | "/addressbooks/contacts/"
                    );
                if is_known_report_target {
                    Some(build_report_xml(
                        &mount_prefix,
                        &clean_path,
                        &col_path,
                        &req_body_str,
                        &v,
                    ))
                } else {
                    None
                }
            };
            let Some(xml) = xml_opt else {
                write_http_response_keepalive(
                    socket,
                    "404 Not Found",
                    &[("Content-Type", "text/plain; charset=utf-8")],
                    b"Collection not found",
                    keep_alive,
                )
                .await?;
                return Ok(keep_alive);
            };
            write_http_response_keepalive(
                socket,
                "207 Multi-Status",
                &[
                    ("Content-Type", "application/xml; charset=utf-8"),
                    ("DAV", DAV_CAPABILITIES),
                ],
                xml.as_bytes(),
                keep_alive,
            )
            .await?;
        }
        _ => {
            write_http_response_keepalive(
                socket,
                "405 Method Not Allowed",
                &[("Allow", ALLOW_METHODS)],
                b"Method not allowed",
                keep_alive,
            )
            .await?;
        }
    }

    Ok(keep_alive)
}

mod paths;
#[cfg(test)]
mod tests;
mod xml;

use paths::*;
use xml::*;
