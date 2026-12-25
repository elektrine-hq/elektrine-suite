use super::*;

pub(super) async fn handle_append_cmd(
    tag: &str,
    args: &str,
    state: &mut ImapState,
    vault: &SharedVault,
    reader: &mut BufReader<tokio::net::tcp::OwnedReadHalf>,
    writer: &mut TimeoutImapWriter<tokio::net::tcp::OwnedWriteHalf>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let (folder_raw, mut rest_str) = split_mailbox_and_rest(args);
    if folder_raw.is_empty() {
        writer
            .write_all(format!("{tag} BAD Missing APPEND mailbox\r\n").as_bytes())
            .await?;
        return Ok(());
    }

    let mut flags: HashSet<String> = HashSet::new();
    let mut append_date: Option<String> = None;

    rest_str = rest_str.trim().to_string();
    if rest_str.starts_with('(') {
        let Some(close_idx) = rest_str.find(')') else {
            writer
                .write_all(format!("{tag} BAD Malformed APPEND flag list\r\n").as_bytes())
                .await?;
            return Ok(());
        };
        for f in parse_flag_list(&rest_str[..=close_idx])
            .into_iter()
            .filter(|f| is_valid_imap_flag(f))
            .take(IMAP_MAX_STORE_FLAGS)
        {
            flags.insert(f);
        }
        rest_str = rest_str[close_idx + 1..].trim().to_string();
    }

    if rest_str.starts_with('"') {
        let (dt, after_dt) = split_mailbox_and_rest(&rest_str);
        if !dt.is_empty() {
            append_date = Some(dt);
        }
        rest_str = after_dt.trim().to_string();
    }

    let Some(lit_inner) = rest_str.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        writer
            .write_all(format!("{tag} BAD Missing APPEND literal length\r\n").as_bytes())
            .await?;
        return Ok(());
    };

    let non_sync = lit_inner.ends_with('+');
    let size_str = lit_inner.trim_end_matches('+');
    let Ok(lit_len) = size_str.parse::<usize>() else {
        if non_sync {
            writer
                .write_all(
                    format!(
                        "{tag} BAD Invalid APPEND literal length\r\n* BYE Unconsumed non-synchronizing literal; closing connection\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            writer.flush().await?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid non-synchronizing literal length",
            )
            .into());
        }
        writer
            .write_all(format!("{tag} BAD Invalid APPEND literal length\r\n").as_bytes())
            .await?;
        return Ok(());
    };
    if lit_len > MAX_APPEND_LITERAL_BYTES {
        if non_sync {
            writer
                .write_all(
                    format!(
                        "{tag} NO [TOOBIG] APPEND literal exceeds limit\r\n* BYE Unconsumed non-synchronizing literal; closing connection\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            writer.flush().await?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "oversized non-synchronizing literal",
            )
            .into());
        }
        writer
            .write_all(format!("{tag} NO [TOOBIG] APPEND literal exceeds limit\r\n").as_bytes())
            .await?;
        return Ok(());
    }

    let folder_exists = {
        let v = vault.read().await;
        let resolved = v.resolve_folder_name(&folder_raw);
        v.folders.contains_key(&resolved)
    };
    if !folder_exists {
        writer
            .write_all(format!("{tag} NO [TRYCREATE] Mailbox does not exist\r\n").as_bytes())
            .await?;
        if non_sync {
            let lit_ok = drain_exact_timeout(
                reader,
                lit_len,
                Duration::from_secs(IMAP_IDLE_READ_TIMEOUT_SECS),
            )
            .await;
            if !lit_ok {
                writer
                    .write_all(
                        b"* BYE Incomplete non-synchronizing literal; closing connection\r\n",
                    )
                    .await?;
                writer.flush().await?;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "incomplete non-synchronizing literal",
                )
                .into());
            }
            let mut trailing = String::new();
            let trailing_ok = matches!(
                read_bounded_imap_line_timeout(
                    reader,
                    &mut trailing,
                    MAX_IMAP_COMMAND_LINE_BYTES,
                    IMAP_IDLE_READ_TIMEOUT_SECS,
                )
                .await,
                Ok(BoundedLineOutcome::Line(_))
            );
            zeroize::Zeroize::zeroize(&mut trailing);
            if !trailing_ok {
                writer
                    .write_all(b"* BYE Malformed trailing APPEND line; closing connection\r\n")
                    .await?;
                writer.flush().await?;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "malformed trailing non-sync APPEND line",
                )
                .into());
            }
        }
        return Ok(());
    }

    if !non_sync {
        writer.write_all(b"+ Ready for literal data\r\n").await?;
        writer.flush().await?;
    }

    const APPEND_READ_CHUNK_BYTES: usize = 64 * 1024;
    let mut literal_bytes =
        zeroize::Zeroizing::new(Vec::with_capacity(lit_len.min(APPEND_READ_CHUNK_BYTES)));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(IMAP_IDLE_READ_TIMEOUT_SECS);
    let mut chunk_buf = zeroize::Zeroizing::new(vec![0u8; lit_len.min(APPEND_READ_CHUNK_BYTES)]);
    let mut remaining = lit_len;
    while remaining > 0 {
        let to_read = remaining.min(chunk_buf.len());
        match tokio::time::timeout_at(deadline, reader.read(&mut chunk_buf[..to_read])).await {
            Ok(Ok(0)) => {
                let _ = writer
                    .write_all(b"* BYE Unexpected EOF during literal; closing connection\r\n")
                    .await;
                let _ = writer.flush().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "unexpected EOF during APPEND literal",
                )
                .into());
            }
            Ok(Ok(n)) => {
                literal_bytes.extend_from_slice(&chunk_buf[..n]);
                remaining -= n;
            }
            Ok(Err(e)) => {
                let _ = writer
                    .write_all(b"* BYE Connection error during literal; closing connection\r\n")
                    .await;
                let _ = writer.flush().await;
                return Err(e.into());
            }
            Err(_) => {
                let _ = writer
                    .write_all(b"* BYE Timeout reading APPEND literal; closing connection\r\n")
                    .await;
                let _ = writer.flush().await;
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "APPEND literal read timed out",
                )
                .into());
            }
        }
    }
    drop(chunk_buf);

    let mut trailing_line = String::new();
    match read_bounded_imap_line_timeout(
        reader,
        &mut trailing_line,
        MAX_IMAP_COMMAND_LINE_BYTES,
        IMAP_IDLE_READ_TIMEOUT_SECS,
    )
    .await?
    {
        BoundedLineOutcome::Line(_) => {}
        _ => {
            zeroize::Zeroize::zeroize(&mut literal_bytes);
            zeroize::Zeroize::zeroize(&mut trailing_line);
            writer
                .write_all(b"* BYE Malformed APPEND literal terminator; closing connection\r\n")
                .await?;
            writer.flush().await?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "malformed APPEND literal terminator",
            )
            .into());
        }
    }
    zeroize::Zeroize::zeroize(&mut trailing_line);

    let raw_text = String::from_utf8_lossy(&literal_bytes);
    let parsed = parse_appended_rfc822(&raw_text);

    let non_empty_parsed_date = if parsed.date.is_empty() {
        None
    } else {
        Some(parsed.date)
    };
    let effective_date = append_date
        .filter(|s| !s.trim().is_empty())
        .or(non_empty_parsed_date)
        .unwrap_or_else(utc_http_date);

    let subject = if parsed.subject.is_empty() {
        "(No Subject)".to_string()
    } else {
        parsed.subject
    };

    let out = {
        let mut v = vault.write().await;
        let uid_validity = v.uid_validity();
        let resolved = v.resolve_folder_name(&folder_raw);
        if resolved.eq_ignore_ascii_case("Drafts") {
            flags.insert("\\Draft".to_string());
        }
        if resolved == "Sent"
            && let Some(ref mid) = parsed.message_id
            && let Some(existing) = v.find_mail_by_message_id(&resolved, mid)
        {
            format!(
                "{tag} OK [APPENDUID {uid_validity} {}] APPEND completed\r\n",
                existing.uid
            )
        } else {
            let draft_from = parsed.from.clone();
            let draft_to = parsed.to.clone();
            let draft_cc = parsed.cc.clone();
            let draft_bcc = parsed.bcc.clone();
            let draft_subject = subject.clone();
            let draft_body = parsed.body.clone();
            let draft_html = parsed.html_body.clone();
            let draft_raw = literal_bytes.to_vec();
            let imp_read = flags.contains("\\Seen");
            let imp_flagged = flags.contains("\\Flagged");
            let imp_answered = flags.contains("\\Answered");
            match v.store_mail_with_headers(
                &resolved,
                parsed.from,
                parsed.to,
                subject,
                effective_date,
                parsed.body,
                parsed.html_body,
                parsed.attachments,
                flags,
                ExtraMailHeaders {
                    cc: parsed.cc,
                    bcc: parsed.bcc,
                    message_id: parsed.message_id,
                    in_reply_to: parsed.in_reply_to,
                    references: parsed.references,
                    raw_rfc822: Some(literal_bytes.to_vec()),
                },
            ) {
                Ok(stored) => {
                    if resolved.eq_ignore_ascii_case("Drafts") {
                        v.queue_mail_op(OutboundMailOp::SaveDraft {
                            local_id: stored.id.clone(),
                            existing_remote_id: None,
                            from: draft_from,
                            to: draft_to,
                            cc: draft_cc,
                            bcc: draft_bcc,
                            subject: draft_subject,
                            body: draft_body,
                            html_body: draft_html,
                            raw_rfc822: Some(draft_raw),
                        });
                    } else if !resolved.eq_ignore_ascii_case("Sent") {
                        v.queue_mail_op(OutboundMailOp::ImportMessage {
                            local_id: stored.id.clone(),
                            target_folder: resolved.clone(),
                            from: draft_from,
                            to: draft_to,
                            cc: draft_cc,
                            bcc: draft_bcc,
                            subject: draft_subject,
                            body: draft_body,
                            html_body: draft_html,
                            read: imp_read,
                            flagged: imp_flagged,
                            answered: imp_answered,
                            raw_rfc822: Some(draft_raw),
                        });
                    }
                    let mut out = String::new();
                    if let ImapState::Selected {
                        folder: sel_folder,
                        last_exists,
                        ..
                    } = state
                        && sel_folder == &resolved
                    {
                        *last_exists = stored.sequence as usize;
                        out.push_str(&format!("* {} EXISTS\r\n", stored.sequence));
                    }
                    out.push_str(&format!(
                        "{tag} OK [APPENDUID {uid_validity} {}] APPEND completed\r\n",
                        stored.uid
                    ));
                    out
                }
                Err(err) => format!("{tag} NO APPEND failed: {err}\r\n"),
            }
        }
    };
    writer.write_all(out.as_bytes()).await?;

    Ok(())
}

pub(super) fn is_builtin_system_folder(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "inbox" | "sent" | "drafts" | "trash" | "archive" | "spam" | "junk"
    )
}

pub(super) fn queue_outbound_for_copied_or_moved(
    v: &mut VaultStore,
    dst_resolved: &str,
    msg_id: &str,
) {
    if dst_resolved.eq_ignore_ascii_case("Drafts") {
        if let Some(msg) = v.get_mail(dst_resolved, msg_id) {
            let (body, html_body, _atts, raw_rfc822) = v.unseal_mail_full(&msg).unwrap_or_else(|_| {
                (
                    msg.body_plaintext.clone(),
                    msg.body_html.clone(),
                    Vec::new(),
                    msg.raw_rfc822.clone(),
                )
            });
            v.queue_mail_op(OutboundMailOp::SaveDraft {
                local_id: msg.id.clone(),
                existing_remote_id: None,
                from: msg.from.clone(),
                to: msg.to.clone(),
                cc: msg.cc.clone(),
                bcc: msg.bcc.clone(),
                subject: msg.subject.clone(),
                body,
                html_body,
                raw_rfc822,
            });
        }
    } else if dst_resolved.eq_ignore_ascii_case("Trash") {
        v.queue_mail_op(OutboundMailOp::TrashMessage {
            message_id: msg_id.to_string(),
        });
    } else if !dst_resolved.eq_ignore_ascii_case("Sent") {
        v.queue_mail_op(OutboundMailOp::MoveMessage {
            message_id: msg_id.to_string(),
            target_folder: dst_resolved.to_string(),
        });
    }
}

pub(super) fn queue_outbound_for_expunged(
    v: &mut VaultStore,
    folder: &str,
    expunged: &[(u32, String)],
) {
    let permanent = folder.eq_ignore_ascii_case("Trash") || folder.eq_ignore_ascii_case("Drafts");
    for (_, removed_id) in expunged {
        if permanent {
            v.queue_mail_op(OutboundMailOp::DeletePermanent {
                message_id: removed_id.clone(),
            });
        } else if !v.has_mail_id_anywhere(removed_id) {
            v.queue_mail_op(OutboundMailOp::TrashMessage {
                message_id: removed_id.clone(),
            });
        }
    }
}

#[derive(Debug, Clone)]
pub(super) struct AppendedRfc822 {
    pub(super) from: String,
    pub(super) to: String,
    pub(super) cc: Option<String>,
    pub(super) bcc: Option<String>,
    pub(super) message_id: Option<String>,
    pub(super) in_reply_to: Option<String>,
    pub(super) references: Option<String>,
    pub(super) subject: String,
    pub(super) date: String,
    pub(super) body: String,
    pub(super) html_body: Option<String>,
    pub(super) attachments: Vec<crate::vault::Attachment>,
}

pub(super) fn parse_appended_rfc822(raw: &str) -> AppendedRfc822 {
    let (header_part, body_part) = if let Some(idx) = raw.find("\r\n\r\n") {
        (&raw[..idx], &raw[idx + 4..])
    } else if let Some(idx) = raw.find("\n\n") {
        (&raw[..idx], &raw[idx + 2..])
    } else {
        ("", raw)
    };

    let mut unfolded: Vec<String> = Vec::new();
    for line in header_part.lines() {
        let line = line.trim_end_matches('\r');
        if (line.starts_with(' ') || line.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(line.trim());
            }
        } else {
            unfolded.push(line.to_string());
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

    for h in unfolded {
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

    AppendedRfc822 {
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
