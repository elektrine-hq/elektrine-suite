use crate::crypto::b64::*;
use crate::time::{format_imap_internaldate, format_rfc2822_date, utc_http_date};
use crate::vault::{ExtraMailHeaders, OutboundMailOp, StoredMessage, VaultStore};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::RwLock;

const MAX_IMAP_AUTH_FAILURES: u32 = 5;
const MAX_APPEND_LITERAL_BYTES: usize = 25 * 1024 * 1024;
const MAX_IMAP_COMMAND_LINE_BYTES: usize = 32 * 1024;
const MAX_CONCURRENT_IMAP_CONNECTIONS: usize = 64;
const MAX_SEARCH_DEPTH: usize = 32;
const IMAP_PREAUTH_READ_TIMEOUT_SECS: u64 = 60;
const IMAP_IDLE_READ_TIMEOUT_SECS: u64 = 300;
const IMAP_WRITE_TIMEOUT_SECS: u64 = 30;
const IMAP_IDLE_MAX_DURATION_SECS: u64 = 29 * 60;
const IMAP_MAX_STORE_FLAGS: usize = 32;
const IMAP_MAX_FLAG_LEN: usize = 64;

struct TimeoutImapWriter<W> {
    inner: W,
    timeout: Duration,
}

impl<W: AsyncWriteExt + Unpin> TimeoutImapWriter<W> {
    fn new(inner: W, timeout: Duration) -> Self {
        Self { inner, timeout }
    }

    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        tokio::time::timeout(self.timeout, self.inner.write_all(buf))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "IMAP socket write timed out")
            })?
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        tokio::time::timeout(self.timeout, self.inner.flush())
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "IMAP socket flush timed out")
            })?
    }
}

async fn drain_exact_timeout<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    mut remaining: usize,
    timeout: Duration,
) -> bool {
    let mut scratch = zeroize::Zeroizing::new([0u8; 8192]);
    let res = tokio::time::timeout(timeout, async {
        while remaining > 0 {
            let chunk = remaining.min(scratch.len());
            reader.read_exact(&mut scratch[..chunk]).await?;
            remaining -= chunk;
        }
        Ok::<(), std::io::Error>(())
    })
    .await;
    matches!(res, Ok(Ok(())))
}

fn is_valid_imap_flag(flag: &str) -> bool {
    if flag.is_empty() || flag.len() > IMAP_MAX_FLAG_LEN {
        return false;
    }
    let body = flag.strip_prefix('\\').unwrap_or(flag);
    if body.is_empty() {
        return false;
    }
    body.bytes().all(|b| {
        (0x21..=0x7e).contains(&b)
            && !matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
    })
}

const MAX_IMAP_FETCH_BODY_SPECS: usize = 16;
const MAX_IMAP_AUTH_BUCKETS: usize = 256;

type ImapAuthTracker =
    std::sync::Mutex<std::collections::HashMap<String, (u32, Option<std::time::Instant>)>>;

fn imap_auth_failure_tracker() -> &'static ImapAuthTracker {
    static TRACKER: std::sync::OnceLock<ImapAuthTracker> = std::sync::OnceLock::new();
    TRACKER.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn imap_auth_bucket_key(peer_ip: std::net::IpAddr) -> String {
    peer_ip.to_string()
}

fn imap_auth_lockout_active_for(bucket: &str) -> bool {
    if let Ok(mut map) = imap_auth_failure_tracker().lock()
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

fn record_imap_auth_failure_for(bucket: &str) -> u32 {
    if let Ok(mut map) = imap_auth_failure_tracker().lock() {
        let now = std::time::Instant::now();
        if map.len() >= MAX_IMAP_AUTH_BUCKETS && !map.contains_key(bucket) {
            map.retain(|_, (_, until)| until.is_some_and(|u| u > now));
            if map.len() >= MAX_IMAP_AUTH_BUCKETS
                && let Some(k) = map.keys().next().cloned()
            {
                map.remove(&k);
            }
        }
        let entry = map.entry(bucket.to_string()).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= MAX_IMAP_AUTH_FAILURES.saturating_mul(2) {
            entry.1 = Some(now + Duration::from_secs(60));
        }
        return entry.0;
    }
    1
}

fn reset_imap_auth_failures_for(bucket: &str) {
    if let Ok(mut map) = imap_auth_failure_tracker().lock() {
        map.remove(bucket);
    }
}

#[cfg(test)]
fn reset_imap_auth_failures() {
    if let Ok(mut map) = imap_auth_failure_tracker().lock() {
        map.clear();
    }
}

pub type SharedVault = Arc<RwLock<VaultStore>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundedLineOutcome {
    Eof,
    Line(usize),
    TooLong,
    Timeout,
}

async fn read_bounded_imap_line_timeout<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
    timeout_secs: u64,
) -> std::io::Result<BoundedLineOutcome> {
    match tokio::time::timeout(
        Duration::from_secs(timeout_secs),
        read_bounded_imap_line(reader, out, max_bytes),
    )
    .await
    {
        Ok(res) => res,
        Err(_) => Ok(BoundedLineOutcome::Timeout),
    }
}

async fn read_bounded_imap_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut String,
    max_bytes: usize,
) -> std::io::Result<BoundedLineOutcome> {
    out.clear();
    let mut raw = Vec::new();
    let mut overflowed = false;
    let mut drained = 0usize;

    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if overflowed {
                return Ok(BoundedLineOutcome::TooLong);
            }
            if raw.is_empty() {
                return Ok(BoundedLineOutcome::Eof);
            }
            *out = String::from_utf8_lossy(&raw).into_owned();
            zeroize::Zeroize::zeroize(&mut raw);
            return Ok(BoundedLineOutcome::Line(out.len()));
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if !overflowed && raw.len() + take <= max_bytes {
                raw.extend_from_slice(&available[..take]);
                reader.consume(take);
                *out = String::from_utf8_lossy(&raw).into_owned();
                zeroize::Zeroize::zeroize(&mut raw);
                return Ok(BoundedLineOutcome::Line(out.len()));
            }
            reader.consume(take);
            zeroize::Zeroize::zeroize(&mut raw);
            return Ok(BoundedLineOutcome::TooLong);
        }

        let chunk_len = available.len();
        if !overflowed && raw.len() + chunk_len <= max_bytes {
            raw.extend_from_slice(available);
            reader.consume(chunk_len);
        } else {
            overflowed = true;
            zeroize::Zeroize::zeroize(&mut raw);
            raw.clear();
            reader.consume(chunk_len);
            drained = drained.saturating_add(chunk_len);
            if drained > 1024 * 1024 {
                return Ok(BoundedLineOutcome::TooLong);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ImapState {
    NotAuthenticated,
    Authenticated,
    Selected {
        folder: String,
        read_only: bool,
        last_exists: usize,
    },
}

pub async fn run_imap_server(listener: TcpListener, vault: SharedVault) -> std::io::Result<()> {
    run_imap_server_with_policy(listener, vault, false).await
}

pub async fn run_imap_server_with_policy(
    listener: TcpListener,
    vault: SharedVault,
    wireguard_bind_only: bool,
) -> std::io::Result<()> {
    let bind_ip = listener.local_addr()?.ip();
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_IMAP_CONNECTIONS));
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
            let _ = handle_imap_session(socket, vault_clone).await;
        });
    }
}

async fn handle_imap_session(
    socket: TcpStream,
    vault: SharedVault,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let peer_ip = socket
        .peer_addr()
        .map(|a| a.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let (read_half, raw_write_half) = socket.into_split();
    let mut reader = BufReader::new(read_half);
    let mut write_half =
        TimeoutImapWriter::new(raw_write_half, Duration::from_secs(IMAP_WRITE_TIMEOUT_SECS));

    write_half
        .write_all(
            b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN LOGIN CHILDREN UIDPLUS MOVE SPECIAL-USE IDLE ID NAMESPACE] elektrined ready\r\n",
        )
        .await?;
    write_half.flush().await?;

    let mut state = ImapState::NotAuthenticated;
    let mut failed_auth_attempts: u32 = 0;
    let mut line = String::new();

    loop {
        zeroize::Zeroize::zeroize(&mut line);
        line.clear();
        let read_timeout_secs = if state == ImapState::NotAuthenticated {
            IMAP_PREAUTH_READ_TIMEOUT_SECS
        } else {
            IMAP_IDLE_READ_TIMEOUT_SECS
        };
        match read_bounded_imap_line_timeout(
            &mut reader,
            &mut line,
            MAX_IMAP_COMMAND_LINE_BYTES,
            read_timeout_secs,
        )
        .await?
        {
            BoundedLineOutcome::Eof => break,
            BoundedLineOutcome::Timeout => {
                write_half
                    .write_all(b"* BYE Autologout; idle for too long\r\n")
                    .await?;
                write_half.flush().await?;
                break;
            }
            BoundedLineOutcome::TooLong => {
                write_half
                    .write_all(b"* BAD Command line exceeds maximum length\r\n")
                    .await?;
                write_half.flush().await?;
                break;
            }
            BoundedLineOutcome::Line(_) => {}
        }

        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            continue;
        }

        let Some((tag, rest)) = split_first_word(trimmed) else {
            write_half
                .write_all(b"* BAD Invalid command format\r\n")
                .await?;
            write_half.flush().await?;
            continue;
        };

        let (cmd_raw, args) = split_first_word(rest).unwrap_or((rest, ""));
        let cmd = cmd_raw.to_ascii_uppercase();

        let mut uid_mode = false;
        let (effective_cmd, effective_args) = if cmd == "UID" {
            uid_mode = true;
            if let Some((sub_cmd, sub_args)) = split_first_word(args) {
                (sub_cmd.to_ascii_uppercase(), sub_args)
            } else {
                write_half
                    .write_all(format!("{tag} BAD Missing UID subcommand\r\n").as_bytes())
                    .await?;
                write_half.flush().await?;
                continue;
            }
        } else {
            (cmd, args)
        };

        match effective_cmd.as_str() {
            "CAPABILITY" => {
                let resp = format!(
                    "* CAPABILITY IMAP4rev1 AUTH=PLAIN LOGIN CHILDREN UIDPLUS MOVE SPECIAL-USE IDLE ID NAMESPACE\r\n{tag} OK CAPABILITY completed\r\n"
                );
                write_half.write_all(resp.as_bytes()).await?;
            }
            "ID" => {
                let resp = format!(
                    "* ID (\"name\" \"elektrined\" \"version\" \"{}\")\r\n{tag} OK ID completed\r\n",
                    env!("CARGO_PKG_VERSION")
                );
                write_half.write_all(resp.as_bytes()).await?;
            }
            "NOOP" => {
                let mut out = String::new();
                if let ImapState::Selected {
                    ref folder,
                    ref mut last_exists,
                    ..
                } = state
                {
                    let curr_exists = vault
                        .read()
                        .await
                        .folders
                        .get(folder)
                        .map(|l| l.len())
                        .unwrap_or(0);
                    if curr_exists != *last_exists {
                        *last_exists = curr_exists;
                        out.push_str(&format!("* {curr_exists} EXISTS\r\n"));
                    }
                }
                out.push_str(&format!("{tag} OK NOOP completed\r\n"));
                write_half.write_all(out.as_bytes()).await?;
            }
            "LOGOUT" => {
                let resp =
                    format!("* BYE IMAP4rev1 Server logging out\r\n{tag} OK LOGOUT completed\r\n");
                write_half.write_all(resp.as_bytes()).await?;
                write_half.flush().await?;
                break;
            }
            "LOGIN" => {
                let mut tokens = tokenize_imap_args(effective_args);
                if tokens.len() < 2 {
                    for t in &mut tokens {
                        zeroize::Zeroize::zeroize(t);
                    }
                    write_half
                        .write_all(
                            format!("{tag} BAD LOGIN requires username and password\r\n")
                                .as_bytes(),
                        )
                        .await?;
                } else {
                    let auth_bucket = imap_auth_bucket_key(peer_ip);
                    if imap_auth_lockout_active_for(&auth_bucket) {
                        for t in &mut tokens {
                            zeroize::Zeroize::zeroize(t);
                        }
                        write_half
                            .write_all(
                                format!("{tag} NO [AUTHENTICATIONFAILED] Too many failed authentication attempts; try again shortly\r\n")
                                    .as_bytes(),
                            )
                            .await?;
                    } else {
                        let (bridge_ok, is_unlocked) = {
                            let pass = &tokens[1];
                            let v = vault.read().await;
                            (v.verify_bridge_password(pass), v.is_unlocked())
                        };
                        for t in &mut tokens {
                            zeroize::Zeroize::zeroize(t);
                        }
                        if bridge_ok && is_unlocked {
                            failed_auth_attempts = 0;
                            reset_imap_auth_failures_for(&auth_bucket);
                            state = ImapState::Authenticated;
                            write_half
                                .write_all(
                                    format!(
                                        "{tag} OK [CAPABILITY IMAP4rev1 AUTH=PLAIN LOGIN CHILDREN UIDPLUS MOVE SPECIAL-USE IDLE ID NAMESPACE] LOGIN completed\r\n"
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        } else if bridge_ok {
                            failed_auth_attempts = 0;
                            reset_imap_auth_failures_for(&auth_bucket);
                            write_half
                                .write_all(
                                    format!(
                                        "{tag} NO [LOCKED] Vault is locked; unlock in the local Web UI first\r\n"
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        } else {
                            failed_auth_attempts = failed_auth_attempts.saturating_add(1);
                            let _ = record_imap_auth_failure_for(&auth_bucket);
                            let backoff_ms =
                                (50u64 << failed_auth_attempts.min(4).saturating_sub(1)).min(800);
                            tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                            if failed_auth_attempts >= MAX_IMAP_AUTH_FAILURES {
                                write_half
                                    .write_all(
                                        format!(
                                            "{tag} NO [AUTHENTICATIONFAILED] Invalid local bridge password\r\n* BYE Too many failed authentication attempts\r\n"
                                        )
                                        .as_bytes(),
                                    )
                                    .await?;
                                write_half.flush().await?;
                                break;
                            }
                            write_half
                                .write_all(
                                    format!(
                                        "{tag} NO [AUTHENTICATIONFAILED] Invalid local bridge password\r\n"
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                        }
                    }
                }
            }
            "AUTHENTICATE" => {
                let mut tokens = tokenize_imap_args(effective_args);
                let mech = tokens
                    .first()
                    .map(|s| s.to_ascii_uppercase())
                    .unwrap_or_default();
                let inline_b64 = if mech == "PLAIN" && tokens.len() >= 2 {
                    Some(std::mem::take(&mut tokens[1]))
                } else {
                    None
                };
                for t in &mut tokens {
                    zeroize::Zeroize::zeroize(t);
                }
                if mech != "PLAIN" {
                    write_half
                        .write_all(
                            format!("{tag} NO Unsupported authentication mechanism\r\n").as_bytes(),
                        )
                        .await?;
                } else {
                    let mut b64_resp = if let Some(b64) = inline_b64 {
                        b64
                    } else {
                        write_half.write_all(b"+ \r\n").await?;
                        write_half.flush().await?;
                        let mut auth_line = String::new();
                        match read_bounded_imap_line_timeout(
                            &mut reader,
                            &mut auth_line,
                            MAX_IMAP_COMMAND_LINE_BYTES,
                            IMAP_PREAUTH_READ_TIMEOUT_SECS,
                        )
                        .await?
                        {
                            BoundedLineOutcome::Eof => break,
                            BoundedLineOutcome::Timeout => {
                                zeroize::Zeroize::zeroize(&mut auth_line);
                                write_half
                                    .write_all(b"* BYE Autologout; idle for too long\r\n")
                                    .await?;
                                write_half.flush().await?;
                                break;
                            }
                            BoundedLineOutcome::TooLong => {
                                zeroize::Zeroize::zeroize(&mut auth_line);
                                write_half
                                    .write_all(
                                        format!("{tag} BAD AUTHENTICATE line too long\r\n")
                                            .as_bytes(),
                                    )
                                    .await?;
                                write_half.flush().await?;
                                break;
                            }
                            BoundedLineOutcome::Line(_) => {}
                        }
                        let trimmed_auth = auth_line.trim().to_string();
                        zeroize::Zeroize::zeroize(&mut auth_line);
                        trimmed_auth
                    };

                    if b64_resp == "*" {
                        zeroize::Zeroize::zeroize(&mut b64_resp);
                        write_half
                            .write_all(format!("{tag} BAD AUTHENTICATE cancelled\r\n").as_bytes())
                            .await?;
                        write_half.flush().await?;
                        continue;
                    }

                    let (_sasl_user, mut pass) = decode_sasl_plain_user_and_password(&b64_resp);
                    zeroize::Zeroize::zeroize(&mut b64_resp);
                    let auth_bucket = imap_auth_bucket_key(peer_ip);
                    if imap_auth_lockout_active_for(&auth_bucket) {
                        if let Some(ref mut pw) = pass {
                            zeroize::Zeroize::zeroize(pw);
                        }
                        write_half
                            .write_all(
                                format!(
                                    "{tag} NO [AUTHENTICATIONFAILED] Too many failed authentication attempts; try again later\r\n"
                                )
                                .as_bytes(),
                            )
                            .await?;
                        write_half.flush().await?;
                        break;
                    }
                    let (bridge_ok, is_unlocked) = {
                        let v = vault.read().await;
                        let ok = pass
                            .as_deref()
                            .map(|pw| v.verify_bridge_password(pw))
                            .unwrap_or(false);
                        (ok, v.is_unlocked())
                    };
                    if let Some(ref mut pw) = pass {
                        zeroize::Zeroize::zeroize(pw);
                    }
                    if bridge_ok && is_unlocked {
                        failed_auth_attempts = 0;
                        reset_imap_auth_failures_for(&auth_bucket);
                        state = ImapState::Authenticated;
                        write_half
                            .write_all(
                                format!(
                                    "{tag} OK [CAPABILITY IMAP4rev1 AUTH=PLAIN LOGIN CHILDREN UIDPLUS MOVE SPECIAL-USE IDLE ID NAMESPACE] AUTHENTICATE completed\r\n"
                                )
                                .as_bytes(),
                            )
                            .await?;
                    } else if bridge_ok {
                        failed_auth_attempts = 0;
                        reset_imap_auth_failures_for(&auth_bucket);
                        write_half
                            .write_all(
                                format!(
                                    "{tag} NO [LOCKED] Vault is locked; unlock in the local Web UI first\r\n"
                                )
                                .as_bytes(),
                            )
                            .await?;
                    } else {
                        failed_auth_attempts = failed_auth_attempts.saturating_add(1);
                        let _ = record_imap_auth_failure_for(&auth_bucket);
                        let backoff_ms =
                            (50u64 << failed_auth_attempts.min(4).saturating_sub(1)).min(800);
                        tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                        if failed_auth_attempts >= MAX_IMAP_AUTH_FAILURES
                            || imap_auth_lockout_active_for(&auth_bucket)
                        {
                            write_half
                                .write_all(
                                    format!(
                                        "{tag} NO [AUTHENTICATIONFAILED] Invalid local bridge password\r\n* BYE Too many failed authentication attempts\r\n"
                                    )
                                    .as_bytes(),
                                )
                                .await?;
                            write_half.flush().await?;
                            break;
                        }
                        write_half
                            .write_all(
                                format!(
                                    "{tag} NO [AUTHENTICATIONFAILED] Invalid local bridge password\r\n"
                                )
                                .as_bytes(),
                            )
                            .await?;
                    }
                }
            }
            _ => {
                if state == ImapState::NotAuthenticated {
                    write_half
                        .write_all(format!("{tag} NO Must authenticate first\r\n").as_bytes())
                        .await?;
                    write_half.flush().await?;
                    continue;
                }

                if !vault.read().await.is_unlocked() {
                    write_half
                        .write_all(format!("{tag} NO [LOCKED] Vault is locked\r\n").as_bytes())
                        .await?;
                    write_half.flush().await?;
                    continue;
                }

                handle_authenticated_cmd(
                    tag,
                    &effective_cmd,
                    effective_args,
                    uid_mode,
                    &mut state,
                    &vault,
                    &mut reader,
                    &mut write_half,
                )
                .await?;
            }
        }

        write_half.flush().await?;
    }

    zeroize::Zeroize::zeroize(&mut line);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_authenticated_cmd(
    tag: &str,
    cmd: &str,
    args: &str,
    uid_mode: bool,
    state: &mut ImapState,
    vault: &SharedVault,
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut TimeoutImapWriter<tokio::net::tcp::OwnedWriteHalf>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    match cmd {
        "NAMESPACE" => {
            let resp =
                format!("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n{tag} OK NAMESPACE completed\r\n");
            writer.write_all(resp.as_bytes()).await?;
        }
        "ENABLE" => {
            let resp = format!("* ENABLED\r\n{tag} OK ENABLE completed\r\n");
            writer.write_all(resp.as_bytes()).await?;
        }
        "LIST" | "LSUB" | "XLIST" => {
            let resp_cmd = if cmd == "XLIST" { "XLIST" } else { cmd };
            let mut rest_args = args.trim_start();
            let mut select_special_use_only = false;
            if rest_args.starts_with('(')
                && let Some(close_idx) = rest_args.find(')')
            {
                let select_opts = &rest_args[1..close_idx];
                if select_opts.to_ascii_uppercase().contains("SPECIAL-USE") {
                    select_special_use_only = true;
                }
                rest_args = rest_args[close_idx + 1..].trim_start();
            }
            if let Some(ret_idx) = rest_args.to_ascii_uppercase().find(" RETURN (") {
                rest_args = rest_args[..ret_idx].trim_end();
            }
            let tokens = tokenize_imap_args(rest_args);
            let pattern = tokens.get(1).map(|s| s.as_str()).unwrap_or("*");

            if pattern.is_empty() {
                let resp =
                    format!("* {resp_cmd} (\\Noselect) \"/\" \"\"\r\n{tag} OK {cmd} completed\r\n");
                writer.write_all(resp.as_bytes()).await?;
                return Ok(());
            }

            let out = {
                let v = vault.read().await;
                let mut out = String::new();
                for folder in v.folders.keys() {
                    if matches_imap_pattern(folder, pattern) {
                        let special_flag = if folder.eq_ignore_ascii_case("Sent") {
                            " \\Sent"
                        } else if folder.eq_ignore_ascii_case("Drafts") {
                            " \\Drafts"
                        } else if folder.eq_ignore_ascii_case("Trash") {
                            " \\Trash"
                        } else if folder.eq_ignore_ascii_case("Archive") {
                            " \\Archive"
                        } else if folder.eq_ignore_ascii_case("Spam")
                            || folder.eq_ignore_ascii_case("Junk")
                        {
                            " \\Junk"
                        } else {
                            ""
                        };
                        if select_special_use_only && special_flag.is_empty() {
                            continue;
                        }
                        let escaped_folder = escape_imap_str(folder);
                        out.push_str(&format!(
                            "* {resp_cmd} (\\HasNoChildren{special_flag}) \"/\" \"{escaped_folder}\"\r\n"
                        ));
                    }
                }
                out.push_str(&format!("{tag} OK {cmd} completed\r\n"));
                out
            };
            writer.write_all(out.as_bytes()).await?;
        }
        "SELECT" | "EXAMINE" => {
            let tokens = tokenize_imap_args(args);
            let Some(req_folder) = tokens.first() else {
                writer
                    .write_all(format!("{tag} BAD Missing mailbox name\r\n").as_bytes())
                    .await?;
                return Ok(());
            };

            let out = {
                let v = vault.read().await;
                let resolved = v.resolve_folder_name(req_folder);
                if let Some(msgs) = v.folders.get(&resolved) {
                    let exists = msgs.len();
                    let recent = msgs.iter().filter(|m| m.flags.contains("\\Recent")).count();
                    let unseen_seq = msgs
                        .iter()
                        .find(|m| !m.flags.contains("\\Seen"))
                        .map(|m| m.sequence)
                        .unwrap_or(0);
                    let uidnext = msgs.last().map(|m| m.uid + 1).unwrap_or(1);

                    let read_only = cmd == "EXAMINE";
                    *state = ImapState::Selected {
                        folder: resolved,
                        read_only,
                        last_exists: exists,
                    };

                    let uid_validity = v.uid_validity();
                    let mut out = String::new();
                    out.push_str(&format!("* {exists} EXISTS\r\n"));
                    out.push_str(&format!("* {recent} RECENT\r\n"));
                    if unseen_seq > 0 {
                        out.push_str(&format!(
                            "* OK [UNSEEN {unseen_seq}] First unseen message\r\n"
                        ));
                    }
                    out.push_str(&format!("* OK [UIDVALIDITY {uid_validity}] UIDs valid\r\n"));
                    out.push_str(&format!("* OK [UIDNEXT {uidnext}] Predicted next UID\r\n"));
                    out.push_str(
                        "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
                         * OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft \\*)] Limited\r\n",
                    );

                    let mode_str = if read_only { "READ-ONLY" } else { "READ-WRITE" };
                    out.push_str(&format!("{tag} OK [{mode_str}] {cmd} completed\r\n"));
                    out
                } else {
                    format!("{tag} NO Mailbox does not exist\r\n")
                }
            };
            writer.write_all(out.as_bytes()).await?;
        }
        "STATUS" => {
            let (folder_raw, items_raw) = split_mailbox_and_rest(args);
            if folder_raw.is_empty() {
                writer
                    .write_all(format!("{tag} BAD Missing STATUS arguments\r\n").as_bytes())
                    .await?;
                return Ok(());
            }

            let resp = {
                let v = vault.read().await;
                let resolved = v.resolve_folder_name(&folder_raw);
                if let Some(msgs) = v.folders.get(&resolved) {
                    let items_upper = items_raw.to_ascii_uppercase();
                    let mut status_parts = Vec::new();
                    if items_upper.contains("MESSAGES") {
                        status_parts.push(format!("MESSAGES {}", msgs.len()));
                    }
                    if items_upper.contains("RECENT") {
                        let r = msgs.iter().filter(|m| m.flags.contains("\\Recent")).count();
                        status_parts.push(format!("RECENT {r}"));
                    }
                    if items_upper.contains("UNSEEN") {
                        let u = msgs.iter().filter(|m| !m.flags.contains("\\Seen")).count();
                        status_parts.push(format!("UNSEEN {u}"));
                    }
                    if items_upper.contains("UIDNEXT") {
                        let next = msgs.last().map(|m| m.uid + 1).unwrap_or(1);
                        status_parts.push(format!("UIDNEXT {next}"));
                    }
                    if items_upper.contains("UIDVALIDITY") {
                        status_parts.push(format!("UIDVALIDITY {}", v.uid_validity()));
                    }

                    let escaped_resolved = escape_imap_str(&resolved);
                    format!(
                        "* STATUS \"{escaped_resolved}\" ({})\r\n{tag} OK STATUS completed\r\n",
                        status_parts.join(" ")
                    )
                } else {
                    format!("{tag} NO Mailbox does not exist\r\n")
                }
            };
            writer.write_all(resp.as_bytes()).await?;
        }
        "APPEND" => {
            if uid_mode {
                writer
                    .write_all(format!("{tag} BAD UID APPEND is not valid\r\n").as_bytes())
                    .await?;
                return Ok(());
            }
            handle_append_cmd(tag, args, state, vault, reader, writer).await?;
        }
        "IDLE" => {
            if uid_mode {
                writer
                    .write_all(format!("{tag} BAD UID IDLE is not valid\r\n").as_bytes())
                    .await?;
                return Ok(());
            }
            let (mut mail_rx, mut idle_uids) = {
                let v = vault.read().await;
                let uids = match state {
                    ImapState::Selected { folder, .. } => v
                        .folders
                        .get(folder.as_str())
                        .map(|l| l.iter().map(|m| m.uid).collect::<Vec<_>>())
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
                (v.subscribe_mail_changes(), uids)
            };
            writer.write_all(b"+ idling\r\n").await?;
            writer.flush().await?;

            let mut idle_line = String::new();
            let idle_deadline =
                tokio::time::Instant::now() + Duration::from_secs(IMAP_IDLE_MAX_DURATION_SECS);
            loop {
                idle_line.clear();
                tokio::select! {
                    _ = tokio::time::sleep_until(idle_deadline) => {
                        writer.write_all(b"* BYE IDLE timeout\r\n").await?;
                        writer.flush().await?;
                        return Ok(());
                    }
                    read_res = read_bounded_imap_line(reader, &mut idle_line, MAX_IMAP_COMMAND_LINE_BYTES) => {
                        match read_res? {
                            BoundedLineOutcome::Eof
                            | BoundedLineOutcome::TooLong
                            | BoundedLineOutcome::Timeout => return Ok(()),
                            BoundedLineOutcome::Line(_) => {}
                        }
                        if idle_line.trim().eq_ignore_ascii_case("DONE") {
                            break;
                        }
                    }
                    changed = mail_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        if let ImapState::Selected {
                            folder,
                            last_exists,
                            ..
                        } = state
                        {
                            let curr_uids: Vec<u32> = vault
                                .read()
                                .await
                                .folders
                                .get(folder.as_str())
                                .map(|l| l.iter().map(|m| m.uid).collect())
                                .unwrap_or_default();
                            let curr_uid_set: std::collections::HashSet<u32> =
                                curr_uids.iter().copied().collect();
                            let mut wrote_any = false;

                            for idx in (0..idle_uids.len()).rev() {
                                if !curr_uid_set.contains(&idle_uids[idx]) {
                                    let seq = idx + 1;
                                    writer
                                        .write_all(format!("* {seq} EXPUNGE\r\n").as_bytes())
                                        .await?;
                                    idle_uids.remove(idx);
                                    wrote_any = true;
                                }
                            }

                            let curr_exists = curr_uids.len();
                            if curr_exists > idle_uids.len() {
                                writer
                                    .write_all(format!("* {curr_exists} EXISTS\r\n").as_bytes())
                                    .await?;
                                wrote_any = true;
                            }
                            idle_uids = curr_uids;
                            *last_exists = curr_exists;
                            if wrote_any {
                                writer.flush().await?;
                            }
                        }
                    }
                }
            }
            writer
                .write_all(format!("{tag} OK IDLE terminated\r\n").as_bytes())
                .await?;
        }
        "CREATE" => {
            let tokens = tokenize_imap_args(args);
            let resp = if let Some(name) = tokens.first() {
                let mut v = vault.write().await;
                if v.create_folder(name) {
                    if !is_builtin_system_folder(name) {
                        v.queue_mail_op(OutboundMailOp::CreateFolder { name: name.clone() });
                    }
                    format!("{tag} OK CREATE completed\r\n")
                } else {
                    format!("{tag} NO Folder already exists\r\n")
                }
            } else {
                format!("{tag} BAD Missing folder name\r\n")
            };
            writer.write_all(resp.as_bytes()).await?;
        }
        "DELETE" => {
            let tokens = tokenize_imap_args(args);
            let resp = if let Some(name) = tokens.first() {
                let mut v = vault.write().await;
                if v.delete_folder(name) {
                    if !is_builtin_system_folder(name) {
                        v.queue_mail_op(OutboundMailOp::DeleteFolder { name: name.clone() });
                    }
                    format!("{tag} OK DELETE completed\r\n")
                } else {
                    format!("{tag} NO Cannot delete folder\r\n")
                }
            } else {
                format!("{tag} BAD Missing folder name\r\n")
            };
            writer.write_all(resp.as_bytes()).await?;
        }
        "RENAME" => {
            let tokens = tokenize_imap_args(args);
            let resp = if tokens.len() >= 2 {
                let mut v = vault.write().await;
                if v.rename_folder(&tokens[0], &tokens[1]) {
                    if !is_builtin_system_folder(&tokens[0])
                        && !is_builtin_system_folder(&tokens[1])
                    {
                        v.queue_mail_op(OutboundMailOp::RenameFolder {
                            old_name: tokens[0].clone(),
                            new_name: tokens[1].clone(),
                        });
                    }
                    format!("{tag} OK RENAME completed\r\n")
                } else {
                    format!("{tag} NO Cannot rename folder\r\n")
                }
            } else {
                format!("{tag} BAD Missing RENAME arguments\r\n")
            };
            writer.write_all(resp.as_bytes()).await?;
        }
        "COPY" | "MOVE" => {
            let is_move = cmd == "MOVE";
            let ImapState::Selected {
                folder, read_only, ..
            } = state.clone()
            else {
                writer
                    .write_all(format!("{tag} NO No mailbox selected\r\n").as_bytes())
                    .await?;
                return Ok(());
            };
            if is_move && read_only {
                writer
                    .write_all(format!("{tag} NO Mailbox is read-only\r\n").as_bytes())
                    .await?;
                return Ok(());
            }
            let Some((seq_set, dest_rest)) = split_first_word(args) else {
                writer
                    .write_all(format!("{tag} BAD Missing {cmd} arguments\r\n").as_bytes())
                    .await?;
                return Ok(());
            };
            let (dest_folder_raw, _) = split_mailbox_and_rest(dest_rest);
            if dest_folder_raw.is_empty() {
                writer
                    .write_all(format!("{tag} BAD Missing destination mailbox\r\n").as_bytes())
                    .await?;
                return Ok(());
            }

            let out = {
                let mut v = vault.write().await;
                let src_resolved = v.resolve_folder_name(&folder);
                let dst_resolved = v.resolve_folder_name(&dest_folder_raw);
                let uid_validity = v.uid_validity();
                let max_val = v
                    .folders
                    .get(&src_resolved)
                    .and_then(|list| {
                        list.iter()
                            .map(|m| if uid_mode { m.uid } else { m.sequence })
                            .max()
                    })
                    .unwrap_or(0);

                match v.copy_or_move_uids(
                    &src_resolved,
                    &dst_resolved,
                    |m| {
                        let target_num = if uid_mode { m.uid } else { m.sequence };
                        matches_sequence_set(target_num, seq_set, max_val)
                    },
                    is_move,
                ) {
                    Ok((copied, expunged_seqs)) => {
                        for (_src_uid, _dst_uid, msg_id) in &copied {
                            queue_outbound_for_copied_or_moved(&mut v, &dst_resolved, msg_id);
                        }

                        let copyuid_opt = if !copied.is_empty() {
                            let src_uids: Vec<String> =
                                copied.iter().map(|(s, _, _)| s.to_string()).collect();
                            let dst_uids: Vec<String> =
                                copied.iter().map(|(_, d, _)| d.to_string()).collect();
                            Some(format!(
                                "[COPYUID {uid_validity} {} {}]",
                                src_uids.join(","),
                                dst_uids.join(",")
                            ))
                        } else {
                            None
                        };

                        let mut out = String::new();
                        if is_move {
                            if let Some(ref code) = copyuid_opt {
                                out.push_str(&format!("* OK {code}\r\n"));
                            }
                            for seq in expunged_seqs {
                                out.push_str(&format!("* {seq} EXPUNGE\r\n"));
                            }
                            out.push_str(&format!("{tag} OK MOVE completed\r\n"));
                        } else if let Some(code) = copyuid_opt {
                            out.push_str(&format!("{tag} OK {code} COPY completed\r\n"));
                        } else {
                            out.push_str(&format!("{tag} OK COPY completed\r\n"));
                        }
                        out
                    }
                    Err(err) if err == "TRYCREATE" => {
                        format!("{tag} NO [TRYCREATE] Destination mailbox does not exist\r\n")
                    }
                    Err(err) => {
                        format!("{tag} NO {cmd} failed: {err}\r\n")
                    }
                }
            };
            writer.write_all(out.as_bytes()).await?;
        }
        "SUBSCRIBE" | "UNSUBSCRIBE" | "CHECK" => {
            let mut out = String::new();
            if cmd == "CHECK"
                && let ImapState::Selected {
                    folder,
                    last_exists,
                    ..
                } = state
            {
                let curr_exists = vault
                    .read()
                    .await
                    .folders
                    .get(folder.as_str())
                    .map(|l| l.len())
                    .unwrap_or(0);
                if curr_exists != *last_exists {
                    *last_exists = curr_exists;
                    out.push_str(&format!("* {curr_exists} EXISTS\r\n"));
                }
            }
            out.push_str(&format!("{tag} OK {cmd} completed\r\n"));
            writer.write_all(out.as_bytes()).await?;
        }
        "CLOSE" => {
            if let ImapState::Selected {
                folder, read_only, ..
            } = state.clone()
            {
                if !read_only {
                    let mut v = vault.write().await;
                    let expunged = v.expunge_folder_with_ids(&folder, |_| true);
                    queue_outbound_for_expunged(&mut v, &folder, &expunged);
                }
                *state = ImapState::Authenticated;
                writer
                    .write_all(format!("{tag} OK CLOSE completed\r\n").as_bytes())
                    .await?;
            } else {
                writer
                    .write_all(format!("{tag} NO No mailbox selected\r\n").as_bytes())
                    .await?;
            }
        }
        "EXPUNGE" => {
            let ImapState::Selected {
                folder, read_only, ..
            } = state.clone()
            else {
                writer
                    .write_all(format!("{tag} NO No mailbox selected\r\n").as_bytes())
                    .await?;
                return Ok(());
            };
            if read_only {
                writer
                    .write_all(format!("{tag} NO Mailbox is read-only\r\n").as_bytes())
                    .await?;
                return Ok(());
            }

            let expunged = if uid_mode {
                let Some((seq_set, _)) = split_first_word(args) else {
                    writer
                        .write_all(
                            format!("{tag} BAD Missing UID EXPUNGE sequence set\r\n").as_bytes(),
                        )
                        .await?;
                    return Ok(());
                };
                let mut v = vault.write().await;
                let resolved = v.resolve_folder_name(&folder);
                let max_uid = v
                    .folders
                    .get(&resolved)
                    .and_then(|list| list.iter().map(|m| m.uid).max())
                    .unwrap_or(0);
                let removed = v.expunge_folder_with_ids(&resolved, |uid| {
                    matches_sequence_set(uid, seq_set, max_uid)
                });
                queue_outbound_for_expunged(&mut v, &resolved, &removed);
                removed
            } else {
                let mut v = vault.write().await;
                let resolved = v.resolve_folder_name(&folder);
                let removed = v.expunge_folder_with_ids(&resolved, |_| true);
                queue_outbound_for_expunged(&mut v, &resolved, &removed);
                removed
            };

            let mut out = String::new();
            for (seq, _) in &expunged {
                out.push_str(&format!("* {seq} EXPUNGE\r\n"));
            }
            if let ImapState::Selected {
                folder,
                last_exists,
                ..
            } = state
            {
                *last_exists = vault
                    .read()
                    .await
                    .folders
                    .get(folder.as_str())
                    .map(|l| l.len())
                    .unwrap_or(0);
            }
            out.push_str(&format!("{tag} OK EXPUNGE completed\r\n"));
            writer.write_all(out.as_bytes()).await?;
        }
        "SEARCH" => {
            let ImapState::Selected { folder, .. } = state.clone() else {
                writer
                    .write_all(format!("{tag} NO No mailbox selected\r\n").as_bytes())
                    .await?;
                return Ok(());
            };
            let search_expr = match parse_search_criteria(args) {
                Ok(expr) => expr,
                Err(_) => {
                    writer
                        .write_all(
                            format!(
                                "{tag} BAD SEARCH expression nesting exceeds maximum depth\r\n"
                            )
                            .as_bytes(),
                        )
                        .await?;
                    return Ok(());
                }
            };
            let resp = {
                let v = vault.read().await;
                let msgs = v.list_mail_ref(&folder);
                let max_uid = msgs.iter().map(|m| m.uid).max().unwrap_or(0);
                let max_seq = msgs.iter().map(|m| m.sequence).max().unwrap_or(0);
                let needs_body = search_expr_needs_body(&search_expr, 0);

                let mut matched = Vec::new();
                for m in msgs {
                    let is_match = if needs_body {
                        let mut effective_msg = m.clone();
                        if let Ok((unsealed_body, unsealed_html, unsealed_attachments)) =
                            v.unseal_mail_content(m)
                        {
                            effective_msg.body_plaintext = unsealed_body;
                            effective_msg.body_html = unsealed_html;
                            effective_msg.attachments = unsealed_attachments;
                        }
                        let res =
                            eval_search_expr(&search_expr, &effective_msg, max_uid, max_seq, 0);
                        zeroize::Zeroize::zeroize(&mut effective_msg.body_plaintext);
                        if let Some(ref mut h) = effective_msg.body_html {
                            zeroize::Zeroize::zeroize(h);
                        }
                        res
                    } else {
                        eval_search_expr(&search_expr, m, max_uid, max_seq, 0)
                    };
                    if is_match {
                        let id_num = if uid_mode { m.uid } else { m.sequence };
                        matched.push(id_num.to_string());
                    }
                }

                let list_str = matched.join(" ");
                if list_str.is_empty() {
                    format!("* SEARCH\r\n{tag} OK SEARCH completed\r\n")
                } else {
                    format!("* SEARCH {list_str}\r\n{tag} OK SEARCH completed\r\n")
                }
            };
            writer.write_all(resp.as_bytes()).await?;
        }
        "FETCH" => {
            let ImapState::Selected {
                folder, read_only, ..
            } = state.clone()
            else {
                writer
                    .write_all(format!("{tag} NO No mailbox selected\r\n").as_bytes())
                    .await?;
                return Ok(());
            };
            let Some((seq_set, items_str)) = split_first_word(args) else {
                writer
                    .write_all(format!("{tag} BAD Missing FETCH arguments\r\n").as_bytes())
                    .await?;
                return Ok(());
            };

            let (top_atoms, body_specs) = parse_fetch_items(items_str);
            if body_specs.len() > MAX_IMAP_FETCH_BODY_SPECS {
                writer
                    .write_all(
                        format!(
                            "{tag} BAD Too many FETCH BODY sections (max {MAX_IMAP_FETCH_BODY_SPECS})\r\n"
                        )
                        .as_bytes(),
                    )
                    .await?;
                return Ok(());
            }
            let marks_seen = !read_only
                && (body_specs.iter().any(|s| !s.peek)
                    || top_atoms
                        .iter()
                        .any(|a| a == "RFC822" || a == "RFC822.TEXT"));

            let mut out = zeroize::Zeroizing::new(Vec::new());
            if marks_seen {
                let mut v = vault.write().await;
                let folder_key = v.resolve_folder_name(&folder);
                let max_val = v
                    .folders
                    .get(&folder_key)
                    .and_then(|list| {
                        list.iter()
                            .map(|m| if uid_mode { m.uid } else { m.sequence })
                            .max()
                    })
                    .unwrap_or(0);

                let mut target_msgs = Vec::new();
                let mut newly_seen_ids = Vec::new();
                if let Some(list) = v.folders.get_mut(&folder_key) {
                    for m in list.iter_mut() {
                        let target_num = if uid_mode { m.uid } else { m.sequence };
                        if matches_sequence_set(target_num, seq_set, max_val) {
                            if m.flags.insert("\\Seen".to_string()) {
                                newly_seen_ids.push(m.id.clone());
                            }
                            target_msgs.push(m.clone());
                        }
                    }
                }
                for seen_id in newly_seen_ids {
                    v.queue_mail_op(OutboundMailOp::UpdateFlags {
                        message_id: seen_id,
                        read: Some(true),
                        flagged: None,
                        answered: None,
                    });
                }

                for m in &target_msgs {
                    let fetch_bytes = zeroize::Zeroizing::new(build_fetch_response_parsed(
                        m,
                        &top_atoms,
                        &body_specs,
                        &v,
                    ));
                    out.extend_from_slice(&fetch_bytes);
                }
            } else {
                let v = vault.read().await;
                let msgs = v.list_mail_ref(&folder);
                let max_val = msgs
                    .iter()
                    .map(|m| if uid_mode { m.uid } else { m.sequence })
                    .max()
                    .unwrap_or(0);

                for m in msgs {
                    let target_num = if uid_mode { m.uid } else { m.sequence };
                    if matches_sequence_set(target_num, seq_set, max_val) {
                        let fetch_bytes = zeroize::Zeroizing::new(build_fetch_response_parsed(
                            m,
                            &top_atoms,
                            &body_specs,
                            &v,
                        ));
                        out.extend_from_slice(&fetch_bytes);
                    }
                }
            }

            out.extend_from_slice(format!("{tag} OK FETCH completed\r\n").as_bytes());
            writer.write_all(&out).await?;
        }
        "STORE" => {
            let ImapState::Selected {
                folder, read_only, ..
            } = state.clone()
            else {
                writer
                    .write_all(format!("{tag} NO No mailbox selected\r\n").as_bytes())
                    .await?;
                return Ok(());
            };
            if read_only {
                writer
                    .write_all(format!("{tag} NO Mailbox is read-only\r\n").as_bytes())
                    .await?;
                return Ok(());
            }

            let Some((seq_set, rest_store)) = split_first_word(args) else {
                writer
                    .write_all(format!("{tag} BAD Missing STORE arguments\r\n").as_bytes())
                    .await?;
                return Ok(());
            };
            let Some((action_str, flags_raw)) = split_first_word(rest_store) else {
                writer
                    .write_all(format!("{tag} BAD Missing STORE flags\r\n").as_bytes())
                    .await?;
                return Ok(());
            };

            let action_upper = action_str.to_ascii_uppercase();
            let silent = action_upper.contains(".SILENT");
            let parsed_flags: Vec<String> = parse_flag_list(flags_raw)
                .into_iter()
                .filter(|f| is_valid_imap_flag(f))
                .take(IMAP_MAX_STORE_FLAGS)
                .collect();

            let mut v = vault.write().await;
            let folder_key = v.resolve_folder_name(&folder);
            let mut out = String::new();

            let mut pending_flag_updates = Vec::new();
            if let Some(msgs) = v.folders.get_mut(&folder_key) {
                let max_val = msgs
                    .iter()
                    .map(|m| if uid_mode { m.uid } else { m.sequence })
                    .max()
                    .unwrap_or(0);

                for m in msgs.iter_mut() {
                    let target_num = if uid_mode { m.uid } else { m.sequence };
                    if matches_sequence_set(target_num, seq_set, max_val) {
                        let prev_seen = m.flags.contains("\\Seen");
                        let prev_flagged = m.flags.contains("\\Flagged");
                        let prev_answered = m.flags.contains("\\Answered");

                        if action_upper.starts_with("+FLAGS") {
                            for f in &parsed_flags {
                                m.flags.insert(f.clone());
                            }
                        } else if action_upper.starts_with("-FLAGS") {
                            for f in &parsed_flags {
                                m.flags.remove(f);
                            }
                        } else if action_upper.starts_with("FLAGS") {
                            m.flags = parsed_flags.iter().cloned().collect();
                        }

                        let new_seen = m.flags.contains("\\Seen");
                        let new_flagged = m.flags.contains("\\Flagged");
                        let new_answered = m.flags.contains("\\Answered");
                        let read_diff = (prev_seen != new_seen).then_some(new_seen);
                        let flagged_diff = (prev_flagged != new_flagged).then_some(new_flagged);
                        let answered_diff = (prev_answered != new_answered).then_some(new_answered);
                        if read_diff.is_some() || flagged_diff.is_some() || answered_diff.is_some()
                        {
                            pending_flag_updates.push(OutboundMailOp::UpdateFlags {
                                message_id: m.id.clone(),
                                read: read_diff,
                                flagged: flagged_diff,
                                answered: answered_diff,
                            });
                        }

                        if !silent {
                            let flag_str = format_flags(&m.flags);
                            if uid_mode {
                                out.push_str(&format!(
                                    "* {} FETCH (UID {} FLAGS ({flag_str}))\r\n",
                                    m.sequence, m.uid
                                ));
                            } else {
                                out.push_str(&format!(
                                    "* {} FETCH (FLAGS ({flag_str}))\r\n",
                                    m.sequence
                                ));
                            }
                        }
                    }
                }
            }
            for op in pending_flag_updates {
                v.queue_mail_op(op);
            }
            drop(v);

            out.push_str(&format!("{tag} OK STORE completed\r\n"));
            writer.write_all(out.as_bytes()).await?;
        }
        _ => {
            writer
                .write_all(format!("{tag} BAD Unsupported command {cmd}\r\n").as_bytes())
                .await?;
        }
    }

    Ok(())
}

mod append;
mod fetch;
mod search;
#[cfg(test)]
mod tests;

use append::*;
use fetch::*;
use search::*;
