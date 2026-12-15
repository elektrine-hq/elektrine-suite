use crate::crypto::b64::*;
use crate::imap::SharedVault;
use crate::time::utc_http_date;
use crate::vault::{ExtraMailHeaders, OutboundSubmission};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use zeroize::Zeroize;

const MAX_SMTP_DATA_BYTES: usize = 25 * 1024 * 1024;
const MAX_SMTP_CMD_LINE_BYTES: usize = 32 * 1024;
const MAX_SMTP_DATA_LINE_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_SMTP_CONNECTIONS: usize = 64;
const MAX_SMTP_AUTH_FAILURES: u32 = 5;
const MAX_SMTP_RECIPIENTS: usize = 100;
const SMTP_IDLE_READ_TIMEOUT_SECS: u64 = 300;
const SMTP_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

async fn write_smtp_bytes<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    timeout: Duration,
) -> std::io::Result<()> {
    tokio::time::timeout(timeout, async {
        writer.write_all(bytes).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "smtp write timed out"))?
}

const MAX_SMTP_AUTH_BUCKETS: usize = 256;

type SmtpAuthTracker =
    std::sync::Mutex<std::collections::HashMap<String, (u32, Option<std::time::Instant>)>>;

fn smtp_auth_failure_tracker() -> &'static SmtpAuthTracker {
    static TRACKER: std::sync::OnceLock<SmtpAuthTracker> = std::sync::OnceLock::new();
    TRACKER.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn smtp_auth_bucket_key(peer_ip: std::net::IpAddr) -> String {
    peer_ip.to_string()
}

fn smtp_auth_lockout_active_for(bucket: &str) -> bool {
    if let Ok(mut map) = smtp_auth_failure_tracker().lock()
        && let Some(entry) = map.get_mut(bucket)
        && let Some(until) = entry.1
    {
        if std::time::Instant::now() < until {
            return true;
        }
        entry.0 = 0;
        entry.1 = None;
    }
    false
}

fn record_smtp_auth_failure_for(bucket: &str) {
    if let Ok(mut map) = smtp_auth_failure_tracker().lock() {
        let now = std::time::Instant::now();
        if map.len() >= MAX_SMTP_AUTH_BUCKETS && !map.contains_key(bucket) {
            map.retain(|_, (_, until)| until.is_some_and(|u| u > now));
            if map.len() >= MAX_SMTP_AUTH_BUCKETS
                && let Some(k) = map.keys().next().cloned()
            {
                map.remove(&k);
            }
        }
        let entry = map.entry(bucket.to_string()).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= MAX_SMTP_AUTH_FAILURES.saturating_mul(2) {
            entry.1 = Some(now + Duration::from_secs(60));
        }
    }
}

fn reset_smtp_auth_failures_for(bucket: &str) {
    if let Ok(mut map) = smtp_auth_failure_tracker().lock() {
        map.remove(bucket);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SmtpLineOutcome {
    Eof,
    Line(usize),
    TooLong,
    Timeout,
}

async fn read_bounded_smtp_line_timeout<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<SmtpLineOutcome> {
    match tokio::time::timeout(
        Duration::from_secs(SMTP_IDLE_READ_TIMEOUT_SECS),
        read_bounded_smtp_line(reader, out, max_bytes),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => Ok(SmtpLineOutcome::Timeout),
    }
}

async fn read_bounded_smtp_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<SmtpLineOutcome> {
    out.zeroize();
    out.clear();
    let mut raw = Vec::new();
    let mut overflowed = false;
    let mut drained = 0usize;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if overflowed {
                return Ok(SmtpLineOutcome::TooLong);
            }
            if raw.is_empty() {
                return Ok(SmtpLineOutcome::Eof);
            }
            *out = String::from_utf8_lossy(&raw).into_owned();
            raw.zeroize();
            return Ok(SmtpLineOutcome::Line(out.len()));
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if !overflowed && raw.len() + take <= max_bytes {
                raw.extend_from_slice(&available[..take]);
                reader.consume(take);
                *out = String::from_utf8_lossy(&raw).into_owned();
                raw.zeroize();
                return Ok(SmtpLineOutcome::Line(out.len()));
            }
            reader.consume(take);
            raw.zeroize();
            return Ok(SmtpLineOutcome::TooLong);
        }

        let chunk_len = available.len();
        if !overflowed && raw.len() + chunk_len <= max_bytes {
            raw.extend_from_slice(available);
            reader.consume(chunk_len);
        } else {
            overflowed = true;
            raw.zeroize();
            raw.clear();
            reader.consume(chunk_len);
            drained = drained.saturating_add(chunk_len);
            if drained > 1024 * 1024 {
                return Ok(SmtpLineOutcome::TooLong);
            }
        }
    }
}

pub async fn run_smtp_server(listener: TcpListener, vault: SharedVault) -> std::io::Result<()> {
    run_smtp_server_with_policy(listener, vault, false).await
}

pub async fn run_smtp_server_with_policy(
    listener: TcpListener,
    vault: SharedVault,
    wireguard_bind_only: bool,
) -> std::io::Result<()> {
    let bind_ip = listener.local_addr()?.ip();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_SMTP_CONNECTIONS));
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
            let _ = handle_smtp_session(socket, vault_clone).await;
        });
    }
}

async fn handle_smtp_session(
    socket: TcpStream,
    vault: SharedVault,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let peer_ip = socket
        .peer_addr()
        .map(|a| a.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let (read_half, write_half) = socket.into_split();
    let reader = BufReader::new(read_half);
    handle_smtp_io(reader, write_half, vault, SMTP_WRITE_TIMEOUT, peer_ip).await
}

async fn handle_smtp_io<R: AsyncBufReadExt + Unpin, W: AsyncWriteExt + Unpin>(
    mut reader: R,
    mut write_half: W,
    vault: SharedVault,
    write_timeout: Duration,
    peer_ip: std::net::IpAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    write_smtp_bytes(
        &mut write_half,
        b"220 127.0.0.1 ESMTP elektrined\r\n",
        write_timeout,
    )
    .await?;

    let mut authenticated = false;
    let mut failed_auth_attempts: u32 = 0;
    let mut mail_from: Option<String> = None;
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut in_data_mode = false;
    let mut prev_data_line_ended_crlf = true;
    let mut data_overflow = false;
    let mut data_streamed_bytes = 0usize;
    let mut data_buf = String::new();
    let mut line = String::new();

    loop {
        let max_line = if in_data_mode {
            MAX_SMTP_DATA_LINE_BYTES
        } else {
            MAX_SMTP_CMD_LINE_BYTES
        };

        let line_outcome = read_bounded_smtp_line_timeout(&mut reader, &mut line, max_line).await?;
        match line_outcome {
            SmtpLineOutcome::Eof => break,
            SmtpLineOutcome::Timeout => {
                write_smtp_bytes(
                    &mut write_half,
                    b"421 4.4.2 Connection timed out\r\n",
                    write_timeout,
                )
                .await?;
                break;
            }
            SmtpLineOutcome::TooLong => {
                if in_data_mode {
                    data_buf.zeroize();
                    data_buf.clear();
                    write_smtp_bytes(
                        &mut write_half,
                        b"552 5.3.4 Message line exceeds fixed maximum length\r\n",
                        write_timeout,
                    )
                    .await?;
                    break;
                } else {
                    write_smtp_bytes(
                        &mut write_half,
                        b"500 5.5.2 Command line exceeds maximum length\r\n",
                        write_timeout,
                    )
                    .await?;
                    break;
                }
            }
            SmtpLineOutcome::Line(n) => {
                if in_data_mode {
                    data_streamed_bytes = data_streamed_bytes.saturating_add(n);
                }
            }
        }

        if in_data_mode {
            let line_ended_crlf = line.ends_with("\r\n");
            let trimmed_crlf = line.trim_end_matches(['\r', '\n']);
            if line == ".\r\n" && prev_data_line_ended_crlf {
                in_data_mode = false;
                prev_data_line_ended_crlf = true;
                data_streamed_bytes = 0;
                if data_overflow {
                    data_overflow = false;
                    data_buf.zeroize();
                    data_buf.clear();
                    mail_from = None;
                    rcpt_to.clear();
                    write_smtp_bytes(
                        &mut write_half,
                        b"552 5.3.4 Message size exceeds fixed maximum message size\r\n",
                        write_timeout,
                    )
                    .await?;
                    continue;
                }

                let resp = {
                    let mut v = vault.write().await;
                    if !v.is_unlocked() {
                        None
                    } else {
                        let parsed = parse_rfc822(&data_buf);
                        let has_parsed_to = !parsed.to.is_empty();
                        let from_addr = if !parsed.from.is_empty() {
                            parsed.from
                        } else {
                            mail_from.clone().unwrap_or_default()
                        };
                        let to_addr = if has_parsed_to {
                            parsed.to
                        } else {
                            rcpt_to.join(", ")
                        };
                        let subject = if !parsed.subject.is_empty() {
                            parsed.subject
                        } else {
                            "(No Subject)".to_string()
                        };
                        let date = if !parsed.date.is_empty() {
                            parsed.date
                        } else {
                            utc_http_date()
                        };

                        let mut flags = HashSet::new();
                        flags.insert("\\Seen".to_string());

                        let recipients = if rcpt_to.is_empty() {
                            vec![to_addr.clone()]
                        } else {
                            rcpt_to.clone()
                        };

                        let visible_lower = format!(
                            "{} {}",
                            to_addr.to_ascii_lowercase(),
                            parsed.cc.as_deref().unwrap_or("").to_ascii_lowercase()
                        );
                        let inferred_bcc: Vec<String> = if has_parsed_to || parsed.cc.is_some() {
                            rcpt_to
                                .iter()
                                .filter(|r| {
                                    let bare = r.trim().to_ascii_lowercase();
                                    !bare.is_empty() && !visible_lower.contains(&bare)
                                })
                                .cloned()
                                .collect()
                        } else {
                            Vec::new()
                        };
                        let bcc_opt = parsed.bcc.or_else(|| {
                            if inferred_bcc.is_empty() {
                                None
                            } else {
                                Some(inferred_bcc.join(", "))
                            }
                        });

                        let (effective_message_id, outbound_raw_bytes) = if let Some(mid) =
                            parsed.message_id.filter(|m| !m.trim().is_empty())
                        {
                            (mid, data_buf.as_bytes().to_vec())
                        } else {
                            let domain = from_addr
                                .rsplit_once('@')
                                .map(|(_, d)| d.trim_end_matches('>').trim())
                                .filter(|d| !d.is_empty() && !d.contains(char::is_whitespace))
                                .unwrap_or("elektrine.com");
                            let generated = format!("<{}@{domain}>", uuid::Uuid::new_v4());
                            let mut stamped = format!("Message-ID: {generated}\r\n").into_bytes();
                            stamped.extend_from_slice(data_buf.as_bytes());
                            (generated, stamped)
                        };

                        Some(
                            match v.store_mail_with_headers(
                                "Sent",
                                from_addr.clone(),
                                to_addr,
                                subject.clone(),
                                date,
                                parsed.body.clone(),
                                parsed.html_body,
                                parsed.attachments,
                                flags,
                                ExtraMailHeaders {
                                    cc: parsed.cc,
                                    bcc: bcc_opt,
                                    message_id: Some(effective_message_id),
                                    in_reply_to: parsed.in_reply_to,
                                    references: parsed.references,
                                    raw_rfc822: None,
                                },
                            ) {
                                Ok(stored) => {
                                    v.queue_outbound(OutboundSubmission {
                                        from: from_addr,
                                        recipients,
                                        subject,
                                        body: parsed.body,
                                        raw_rfc822: outbound_raw_bytes,
                                    });
                                    format!("250 2.0.0 OK: queued as {}\r\n", stored.id)
                                }
                                Err(e) => format!("451 4.3.0 Local sealing failed: {e}\r\n"),
                            },
                        )
                    }
                };

                data_buf.zeroize();
                data_buf.clear();
                mail_from = None;
                rcpt_to.clear();

                let reply_bytes = resp
                    .as_deref()
                    .unwrap_or("451 4.3.0 Local error: vault is locked\r\n");
                write_smtp_bytes(&mut write_half, reply_bytes.as_bytes(), write_timeout).await?;
                continue;
            }

            let mut unstuffed = if let Some(stripped) = trimmed_crlf.strip_prefix("..") {
                format!(".{stripped}")
            } else {
                trimmed_crlf.to_string()
            };

            if !data_overflow && data_buf.len() + unstuffed.len() + 2 <= MAX_SMTP_DATA_BYTES {
                data_buf.push_str(&unstuffed);
                data_buf.push_str("\r\n");
                unstuffed.zeroize();
            } else {
                unstuffed.zeroize();
                data_overflow = true;
                data_buf.zeroize();
                data_buf.clear();
                if data_streamed_bytes > MAX_SMTP_DATA_BYTES.saturating_add(1024 * 1024) {
                    write_smtp_bytes(
                        &mut write_half,
                        b"552 5.3.4 Message size exceeds fixed maximum message size\r\n",
                        write_timeout,
                    )
                    .await?;
                    break;
                }
            }
            prev_data_line_ended_crlf =
                line_ended_crlf && !line[..line.len().saturating_sub(2)].contains('\r');
            continue;
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }

        let upper = trimmed.to_ascii_uppercase();

        if upper.starts_with("EHLO") {
            let resp = concat!(
                "250-127.0.0.1\r\n",
                "250-8BITMIME\r\n",
                "250-PIPELINING\r\n",
                "250-SIZE 26214400\r\n",
                "250 AUTH PLAIN LOGIN\r\n"
            );
            write_smtp_bytes(&mut write_half, resp.as_bytes(), write_timeout).await?;
        } else if upper.starts_with("HELO") {
            write_smtp_bytes(&mut write_half, b"250 127.0.0.1\r\n", write_timeout).await?;
        } else if upper.starts_with("AUTH") {
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            let mech = parts
                .get(1)
                .map(|s| s.to_ascii_uppercase())
                .unwrap_or_default();

            if mech == "PLAIN" {
                let token_b64 = if let Some(tok) = parts.get(2) {
                    (*tok).to_string()
                } else {
                    write_smtp_bytes(&mut write_half, b"334 \r\n", write_timeout).await?;
                    let mut cont = String::new();
                    match read_bounded_smtp_line_timeout(
                        &mut reader,
                        &mut cont,
                        MAX_SMTP_CMD_LINE_BYTES,
                    )
                    .await?
                    {
                        SmtpLineOutcome::Eof => break,
                        SmtpLineOutcome::Timeout => {
                            cont.zeroize();
                            write_smtp_bytes(
                                &mut write_half,
                                b"421 4.4.2 Connection timed out\r\n",
                                write_timeout,
                            )
                            .await?;
                            break;
                        }
                        SmtpLineOutcome::TooLong => {
                            cont.zeroize();
                            write_smtp_bytes(
                                &mut write_half,
                                b"500 5.5.2 AUTH line exceeds maximum length\r\n",
                                write_timeout,
                            )
                            .await?;
                            break;
                        }
                        SmtpLineOutcome::Line(_) => {}
                    }
                    let trimmed_cont = cont.trim().to_string();
                    cont.zeroize();
                    trimmed_cont
                };

                let mut token_clean = token_b64;
                let (_sasl_user, mut pw_opt) = BASE64_STANDARD
                    .decode(token_clean.trim())
                    .ok()
                    .map(|mut bytes| {
                        let fields: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
                        let res = if fields.len() >= 3 {
                            (
                                String::from_utf8(fields[1].to_vec()).ok(),
                                String::from_utf8(fields[2].to_vec()).ok(),
                            )
                        } else if fields.len() == 2 {
                            (
                                String::from_utf8(fields[0].to_vec()).ok(),
                                String::from_utf8(fields[1].to_vec()).ok(),
                            )
                        } else {
                            (None, None)
                        };
                        bytes.zeroize();
                        res
                    })
                    .unwrap_or((None, None));
                token_clean.zeroize();
                let auth_bucket = smtp_auth_bucket_key(peer_ip);

                if smtp_auth_lockout_active_for(&auth_bucket) {
                    if let Some(ref mut pw) = pw_opt {
                        pw.zeroize();
                    }
                    write_smtp_bytes(
                        &mut write_half,
                        b"421 4.7.0 Too many failed authentication attempts; try again shortly\r\n",
                        write_timeout,
                    )
                    .await?;
                    break;
                }
                let auth_ok = {
                    let v = vault.read().await;
                    pw_opt
                        .as_deref()
                        .is_some_and(|pw| v.verify_bridge_password(pw))
                };
                if let Some(ref mut pw) = pw_opt {
                    pw.zeroize();
                }
                if auth_ok {
                    failed_auth_attempts = 0;
                    reset_smtp_auth_failures_for(&auth_bucket);
                    authenticated = true;
                    write_smtp_bytes(
                        &mut write_half,
                        b"235 2.7.0 Authentication successful\r\n",
                        write_timeout,
                    )
                    .await?;
                } else {
                    failed_auth_attempts = failed_auth_attempts.saturating_add(1);
                    record_smtp_auth_failure_for(&auth_bucket);
                    let backoff_ms =
                        (50u64 << failed_auth_attempts.min(4).saturating_sub(1)).min(800);
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    if failed_auth_attempts >= MAX_SMTP_AUTH_FAILURES {
                        write_smtp_bytes(
                            &mut write_half,
                            b"535 5.7.8 Authentication credentials invalid\r\n421 4.7.0 Too many failed authentication attempts\r\n",
                            write_timeout,
                        )
                        .await?;
                        break;
                    }
                    write_smtp_bytes(
                        &mut write_half,
                        b"535 5.7.8 Authentication credentials invalid\r\n",
                        write_timeout,
                    )
                    .await?;
                }
            } else if mech == "LOGIN" {
                write_smtp_bytes(&mut write_half, b"334 VXNlcm5hbWU6\r\n", write_timeout).await?;
                let mut user_line = String::new();
                match read_bounded_smtp_line_timeout(
                    &mut reader,
                    &mut user_line,
                    MAX_SMTP_CMD_LINE_BYTES,
                )
                .await?
                {
                    SmtpLineOutcome::Eof => break,
                    SmtpLineOutcome::Timeout => {
                        user_line.zeroize();
                        write_smtp_bytes(
                            &mut write_half,
                            b"421 4.4.2 Connection timed out\r\n",
                            write_timeout,
                        )
                        .await?;
                        break;
                    }
                    SmtpLineOutcome::TooLong => {
                        user_line.zeroize();
                        write_smtp_bytes(
                            &mut write_half,
                            b"500 5.5.2 AUTH line exceeds maximum length\r\n",
                            write_timeout,
                        )
                        .await?;
                        break;
                    }
                    SmtpLineOutcome::Line(_) => {}
                }
                user_line.zeroize();
                let auth_bucket = smtp_auth_bucket_key(peer_ip);

                write_smtp_bytes(&mut write_half, b"334 UGFzc3dvcmQ6\r\n", write_timeout).await?;
                let mut pass_line = String::new();
                match read_bounded_smtp_line_timeout(
                    &mut reader,
                    &mut pass_line,
                    MAX_SMTP_CMD_LINE_BYTES,
                )
                .await?
                {
                    SmtpLineOutcome::Eof => break,
                    SmtpLineOutcome::Timeout => {
                        pass_line.zeroize();
                        write_smtp_bytes(
                            &mut write_half,
                            b"421 4.4.2 Connection timed out\r\n",
                            write_timeout,
                        )
                        .await?;
                        break;
                    }
                    SmtpLineOutcome::TooLong => {
                        pass_line.zeroize();
                        write_smtp_bytes(
                            &mut write_half,
                            b"500 5.5.2 AUTH line exceeds maximum length\r\n",
                            write_timeout,
                        )
                        .await?;
                        break;
                    }
                    SmtpLineOutcome::Line(_) => {}
                }

                let mut pw_opt = BASE64_STANDARD
                    .decode(pass_line.trim())
                    .ok()
                    .and_then(|mut b| {
                        let s = String::from_utf8(b.clone()).ok();
                        b.zeroize();
                        s
                    });
                pass_line.zeroize();

                if smtp_auth_lockout_active_for(&auth_bucket) {
                    if let Some(ref mut pw) = pw_opt {
                        pw.zeroize();
                    }
                    write_smtp_bytes(
                        &mut write_half,
                        b"421 4.7.0 Too many failed authentication attempts; try again shortly\r\n",
                        write_timeout,
                    )
                    .await?;
                    break;
                }
                let auth_ok = {
                    let v = vault.read().await;
                    pw_opt
                        .as_deref()
                        .is_some_and(|pw| v.verify_bridge_password(pw))
                };
                if let Some(ref mut pw) = pw_opt {
                    pw.zeroize();
                }
                if auth_ok {
                    failed_auth_attempts = 0;
                    reset_smtp_auth_failures_for(&auth_bucket);
                    authenticated = true;
                    write_smtp_bytes(
                        &mut write_half,
                        b"235 2.7.0 Authentication successful\r\n",
                        write_timeout,
                    )
                    .await?;
                } else {
                    failed_auth_attempts = failed_auth_attempts.saturating_add(1);
                    record_smtp_auth_failure_for(&auth_bucket);
                    let backoff_ms =
                        (50u64 << failed_auth_attempts.min(4).saturating_sub(1)).min(800);
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                    if failed_auth_attempts >= MAX_SMTP_AUTH_FAILURES {
                        write_smtp_bytes(
                            &mut write_half,
                            b"535 5.7.8 Authentication credentials invalid\r\n421 4.7.0 Too many failed authentication attempts\r\n",
                            write_timeout,
                        )
                        .await?;
                        break;
                    }
                    write_smtp_bytes(
                        &mut write_half,
                        b"535 5.7.8 Authentication credentials invalid\r\n",
                        write_timeout,
                    )
                    .await?;
                }
            } else {
                write_smtp_bytes(
                    &mut write_half,
                    b"504 5.5.4 Unrecognized authentication type\r\n",
                    write_timeout,
                )
                .await?;
            }
        } else if upper.starts_with("MAIL FROM:") {
            if !authenticated {
                write_smtp_bytes(
                    &mut write_half,
                    b"530 5.7.0 Authentication required\r\n",
                    write_timeout,
                )
                .await?;
            } else {
                let raw_arg = &trimmed["MAIL FROM:".len()..];
                if let Some(addr) = extract_angle_addr(raw_arg, true) {
                    mail_from = Some(addr);
                    rcpt_to.clear();
                    write_smtp_bytes(&mut write_half, b"250 2.1.0 OK\r\n", write_timeout).await?;
                } else {
                    write_smtp_bytes(
                        &mut write_half,
                        b"501 5.5.4 Syntax error in parameters or arguments\r\n",
                        write_timeout,
                    )
                    .await?;
                }
            }
        } else if upper.starts_with("RCPT TO:") {
            if !authenticated {
                write_smtp_bytes(
                    &mut write_half,
                    b"530 5.7.0 Authentication required\r\n",
                    write_timeout,
                )
                .await?;
            } else if mail_from.is_none() {
                write_smtp_bytes(
                    &mut write_half,
                    b"503 5.5.1 Bad sequence of commands: MAIL required first\r\n",
                    write_timeout,
                )
                .await?;
            } else if rcpt_to.len() >= MAX_SMTP_RECIPIENTS {
                write_smtp_bytes(
                    &mut write_half,
                    b"452 4.5.3 Too many recipients\r\n",
                    write_timeout,
                )
                .await?;
            } else {
                let raw_arg = &trimmed["RCPT TO:".len()..];
                if let Some(addr) = extract_angle_addr(raw_arg, false) {
                    rcpt_to.push(addr);
                    write_smtp_bytes(&mut write_half, b"250 2.1.5 OK\r\n", write_timeout).await?;
                } else {
                    write_smtp_bytes(
                        &mut write_half,
                        b"501 5.5.4 Syntax error in parameters or arguments\r\n",
                        write_timeout,
                    )
                    .await?;
                }
            }
        } else if upper == "DATA" {
            if !authenticated {
                write_smtp_bytes(
                    &mut write_half,
                    b"530 5.7.0 Authentication required\r\n",
                    write_timeout,
                )
                .await?;
            } else if mail_from.is_none() || rcpt_to.is_empty() {
                write_smtp_bytes(
                    &mut write_half,
                    b"503 5.5.1 Need MAIL and RCPT before DATA\r\n",
                    write_timeout,
                )
                .await?;
            } else if !vault.read().await.is_unlocked() {
                write_smtp_bytes(
                    &mut write_half,
                    b"451 4.3.0 Local error: vault is locked\r\n",
                    write_timeout,
                )
                .await?;
            } else {
                in_data_mode = true;
                data_overflow = false;
                data_streamed_bytes = 0;
                data_buf.zeroize();
                data_buf.clear();
                write_smtp_bytes(
                    &mut write_half,
                    b"354 End data with <CR><LF>.<CR><LF>\r\n",
                    write_timeout,
                )
                .await?;
            }
        } else if upper.starts_with("RSET") {
            mail_from = None;
            rcpt_to.clear();
            data_overflow = false;
            data_streamed_bytes = 0;
            data_buf.zeroize();
            data_buf.clear();
            write_smtp_bytes(&mut write_half, b"250 2.0.0 OK\r\n", write_timeout).await?;
        } else if upper.starts_with("NOOP") {
            write_smtp_bytes(&mut write_half, b"250 2.0.0 OK\r\n", write_timeout).await?;
        } else if upper.starts_with("QUIT") {
            write_smtp_bytes(
                &mut write_half,
                b"221 2.0.0 127.0.0.1 closing connection\r\n",
                write_timeout,
            )
            .await?;
            break;
        } else {
            write_smtp_bytes(
                &mut write_half,
                b"502 5.5.1 Command not implemented\r\n",
                write_timeout,
            )
            .await?;
        }
    }

    data_buf.zeroize();
    line.zeroize();
    Ok(())
}

fn extract_angle_addr(raw: &str, allow_null_sender: bool) -> Option<String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('<') {
        return None;
    }
    let end = trimmed.find('>')?;
    let inner = trimmed[1..end].trim();
    if inner.is_empty() && !allow_null_sender {
        return None;
    }
    if inner
        .bytes()
        .any(|b| b == 0 || b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    Some(inner.to_string())
}

struct ParsedRfc822 {
    from: String,
    to: String,
    cc: Option<String>,
    bcc: Option<String>,
    message_id: Option<String>,
    in_reply_to: Option<String>,
    references: Option<String>,
    subject: String,
    date: String,
    body: String,
    html_body: Option<String>,
    attachments: Vec<crate::vault::Attachment>,
}

fn parse_rfc822(raw: &str) -> ParsedRfc822 {
    let (header_part, body_part) = if let Some(idx) = raw.find("\r\n\r\n") {
        (&raw[..idx], &raw[idx + 4..])
    } else if let Some(idx) = raw.find("\n\n") {
        (&raw[..idx], &raw[idx + 2..])
    } else {
        ("", raw)
    };

    let mut unfolded_headers: Vec<String> = Vec::new();
    for line in header_part.lines() {
        let line = line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded_headers.is_empty() {
            if let Some(last) = unfolded_headers.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded_headers.push(line.to_string());
        }
    }

    let mut from = String::new();
    let mut to = String::new();
    let mut cc = None;
    let mut bcc = None;
    let mut message_id = None;
    let mut in_reply_to = None;
    let mut references = None;
    let mut subject = String::new();
    let mut date = String::new();
    let mut content_type = String::new();
    let mut transfer_encoding = String::new();

    for h in unfolded_headers {
        if let Some((name, val)) = h.split_once(':') {
            let val = val.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "from" => from = crate::vault::decode_rfc2047_header(val),
                "to" => to = crate::vault::decode_rfc2047_header(val),
                "cc" if !val.is_empty() => {
                    cc = crate::vault::strip_placeholder_recipients(Some(
                        crate::vault::decode_rfc2047_header(val),
                    ));
                }
                "bcc" if !val.is_empty() => {
                    bcc = crate::vault::strip_placeholder_recipients(Some(
                        crate::vault::decode_rfc2047_header(val),
                    ));
                }
                "message-id" if !val.is_empty() => message_id = Some(val.to_string()),
                "in-reply-to" if !val.is_empty() => in_reply_to = Some(val.to_string()),
                "references" if !val.is_empty() => references = Some(val.to_string()),
                "subject" => subject = crate::vault::decode_rfc2047_header(val),
                "date" => date = val.to_string(),
                "content-type" => content_type = val.to_ascii_lowercase(),
                "content-transfer-encoding" => transfer_encoding = val.to_ascii_lowercase(),
                _ => {}
            }
        }
    }

    let (body, html_body, attachments) = if content_type.starts_with("multipart/")
        || content_type.starts_with("text/html")
        || transfer_encoding == "base64"
        || transfer_encoding == "quoted-printable"
    {
        let (_subj, plain_opt, html_opt, atts) = crate::vault::parse_rfc822_mime_parts(raw);
        (plain_opt.unwrap_or_default(), html_opt, atts)
    } else {
        let plain = body_part
            .replace("\r\n", "\n")
            .trim_end_matches('\n')
            .to_string();
        (plain, None, Vec::new())
    };

    ParsedRfc822 {
        from,
        to,
        cc,
        bcc,
        message_id,
        in_reply_to,
        references,
        subject,
        date,
        body,
        html_body,
        attachments,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::VaultStore;
    use tokio::sync::RwLock;

    #[tokio::test]
    async fn w4_08_smtp_data_rejects_bare_lf_eod_smuggling_and_long_line_aborts() {
        let mut store = VaultStore::new_locked();
        store
            .initialize_with_passphrase("SmtpW408Pass2026!")
            .unwrap();
        let bridge_pw = store.bridge_password().to_string();
        let vault = Arc::new(RwLock::new(store));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let v_clone = vault.clone();
        tokio::spawn(async move {
            let _ = run_smtp_server(listener, v_clone).await;
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (read_half, mut write_half) = stream.into_split();
        let mut reader = BufReader::new(read_half);

        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        let b64_auth = BASE64_STANDARD.encode(format!("\0alice\0{bridge_pw}"));
        write_half
            .write_all(
                format!(
                    "EHLO localhost\r\nAUTH PLAIN {b64_auth}\r\nMAIL FROM:<alice@elektrine.com>\r\nRCPT TO:<bob@example.com>\r\nDATA\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        write_half.flush().await.unwrap();

        let mut saw_354 = false;
        for _ in 0..10 {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("354 ") {
                saw_354 = true;
                break;
            }
        }
        assert!(saw_354);

        write_half
            .write_all(b"Subject: first\r\n\r\nbody\n.\nMAIL FROM:<smuggled@evil.example>\r\n")
            .await
            .unwrap();
        write_half.flush().await.unwrap();

        let early =
            tokio::time::timeout(Duration::from_millis(120), reader.read_line(&mut line)).await;
        assert!(
            early.is_err(),
            "bare .\\n must NOT terminate DATA prematurely (got early SMTP reply: {line:?})"
        );

        drop(write_half);
        drop(reader);
        let stream2 = TcpStream::connect(addr).await.unwrap();
        let (r2, mut w2) = stream2.into_split();
        let mut rd2 = BufReader::new(r2);
        line.clear();
        rd2.read_line(&mut line).await.unwrap();
        w2.write_all(
            format!(
                "EHLO localhost\r\nAUTH PLAIN {b64_auth}\r\nMAIL FROM:<alice@elektrine.com>\r\nRCPT TO:<bob@example.com>\r\nDATA\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        w2.flush().await.unwrap();
        for _ in 0..10 {
            line.clear();
            rd2.read_line(&mut line).await.unwrap();
            if line.starts_with("354 ") {
                break;
            }
        }
        let big = vec![b'A'; 1024 * 1024 + 128];
        w2.write_all(&big).await.unwrap();
        w2.write_all(b"\r\n.\r\nNOOP\r\n").await.unwrap();
        w2.flush().await.unwrap();
        let mut resp2 = String::new();
        let _ = tokio::time::timeout(
            Duration::from_millis(400),
            tokio::io::AsyncReadExt::read_to_string(&mut rd2, &mut resp2),
        )
        .await;
        assert!(
            resp2.contains("552 "),
            "expected 552 abort on >1 MiB line overflow, got: {resp2:?}"
        );
        assert!(
            !resp2.contains("250 2.0.0 OK"),
            "smuggled EOD after >1 MiB overflow accepted or processed NOOP: {resp2:?}"
        );
    }

    #[tokio::test]
    async fn r3_w3_08_smtp_write_timeout_aborts_stalled_session_and_releases_permit() {
        use std::pin::Pin;
        use std::task::{Context, Poll};
        use tokio::io::{AsyncRead, AsyncWrite, BufReader, ReadBuf};
        use tokio::sync::Semaphore;

        struct StalledWriter;
        impl AsyncWrite for StalledWriter {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Pending
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        struct PendingReader;
        impl AsyncRead for PendingReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        let store = crate::vault::VaultStore::new_locked();
        let vault = Arc::new(RwLock::new(store));
        let sem = Arc::new(Semaphore::new(1));
        let permit = sem.clone().try_acquire_owned().unwrap();

        let join = tokio::spawn(async move {
            let _permit = permit;
            handle_smtp_io(
                BufReader::new(PendingReader),
                StalledWriter,
                vault,
                Duration::from_millis(50),
                std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            )
            .await
        });

        let res = tokio::time::timeout(Duration::from_millis(300), join)
            .await
            .expect("stalled SMTP write must abort promptly via write_timeout")
            .expect("task should not panic");
        assert!(res.is_err(), "expected write timeout error");
        assert!(
            sem.try_acquire_owned().is_ok(),
            "connection semaphore permit must be released after write timeout"
        );
    }

    #[tokio::test]
    async fn smtp_auth_lockout_cannot_be_bypassed_by_rotating_usernames() {
        let mut store = VaultStore::new_locked();
        store
            .initialize_with_passphrase("SmtpRotateLockoutPass2026!")
            .unwrap();
        let bridge_pw = store.bridge_password().to_string();
        let vault = Arc::new(RwLock::new(store));

        // Use a dedicated loopback IP so this test never interferes with parallel 127.0.0.1 tests.
        let test_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 42));
        let bucket = smtp_auth_bucket_key(test_ip);
        reset_smtp_auth_failures_for(&bucket);

        let threshold = MAX_SMTP_AUTH_FAILURES.saturating_mul(2);
        for idx in 0..threshold {
            let b64 = BASE64_STANDARD.encode(format!("\0rotated_user_{idx}\0wrong-pw"));
            let input = format!("EHLO localhost\r\nAUTH PLAIN {b64}\r\nQUIT\r\n");
            let mut out = Vec::new();
            let _ = handle_smtp_io(
                BufReader::new(input.as_bytes()),
                &mut out,
                vault.clone(),
                Duration::from_secs(2),
                test_ip,
            )
            .await;
            let resp = String::from_utf8_lossy(&out);
            assert!(
                resp.contains("535 5.7.8"),
                "expected 535 on attempt {idx}, got: {resp:?}"
            );
        }

        // Next attempt with a brand-new username and the valid password must still be locked out.
        let b64_valid = BASE64_STANDARD.encode(format!("\0brand_new_user\0{bridge_pw}"));
        let input = format!("EHLO localhost\r\nAUTH PLAIN {b64_valid}\r\nQUIT\r\n");
        let mut out = Vec::new();
        let _ = handle_smtp_io(
            BufReader::new(input.as_bytes()),
            &mut out,
            vault.clone(),
            Duration::from_secs(2),
            test_ip,
        )
        .await;
        let resp = String::from_utf8_lossy(&out);
        assert!(
            resp.contains("421 4.7.0 Too many failed authentication attempts"),
            "expected IP-scoped lockout after rotating usernames, got: {resp:?}"
        );

        reset_smtp_auth_failures_for(&bucket);
    }
}
