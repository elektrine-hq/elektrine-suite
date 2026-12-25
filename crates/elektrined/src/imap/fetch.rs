use super::*;

pub(super) struct BodySectionSpec {
    pub(super) raw_inner: String,
    pub(super) partial: Option<(usize, Option<usize>)>,
    pub(super) peek: bool,
}

pub(super) fn build_fetch_response_parsed(
    msg: &StoredMessage,
    top_atoms: &[String],
    body_specs: &[BodySectionSpec],
    vault: &VaultStore,
) -> Vec<u8> {
    let has_atom = |name: &str| top_atoms.iter().any(|a| a == name);
    let macro_all = has_atom("ALL");
    let macro_fast = has_atom("FAST");
    let macro_full = has_atom("FULL");

    let needs_size = has_atom("RFC822.SIZE") || macro_all || macro_fast || macro_full;
    let needs_full_rfc822 =
        has_atom("RFC822") || body_specs.iter().any(|s| s.raw_inner.trim().is_empty());
    let needs_rfc822_text = has_atom("RFC822.TEXT")
        || body_specs
            .iter()
            .any(|s| s.raw_inner.trim().eq_ignore_ascii_case("TEXT"));
    let needs_headers = has_atom("RFC822.HEADER")
        || body_specs.iter().any(|s| {
            let u = s.raw_inner.trim().to_ascii_uppercase();
            u == "HEADER" || u.starts_with("HEADER.FIELDS.NOT") || u.starts_with("HEADER.FIELDS")
        });
    let needs_bodystructure = has_atom("BODYSTRUCTURE") || has_atom("BODY") || macro_full;
    let needs_mime_section = body_specs.iter().any(|s| {
        let u = s.raw_inner.trim().to_ascii_uppercase();
        !u.is_empty() && u != "HEADER" && !u.starts_with("HEADER.FIELDS") && u != "TEXT"
    });
    let needs_body_content = needs_size
        || needs_full_rfc822
        || needs_rfc822_text
        || needs_bodystructure
        || needs_mime_section;
    let needs_rfc822_bytes = needs_size || needs_full_rfc822 || needs_rfc822_text || needs_headers;

    let mut unsealed_msg: Option<StoredMessage> = None;
    if needs_body_content
        && let Ok((unsealed_body, unsealed_html, unsealed_attachments, unsealed_raw)) =
            vault.unseal_mail_full(msg)
    {
        let mut cloned = msg.clone();
        cloned.body_plaintext = unsealed_body;
        cloned.body_html = unsealed_html;
        cloned.attachments = unsealed_attachments;
        cloned.raw_rfc822 = unsealed_raw;
        unsealed_msg = Some(cloned);
    }
    let effective_msg: &StoredMessage = unsealed_msg.as_ref().unwrap_or(msg);

    let full_rfc822_opt = if needs_rfc822_bytes {
        Some(effective_msg.to_rfc822())
    } else {
        None
    };
    let (headers_only, body_section): (&[u8], &[u8]) = match full_rfc822_opt.as_deref() {
        Some(full) => StoredMessage::rfc822_parts_from_full(full),
        None => (&[], &[]),
    };

    let mut parts: Vec<Vec<u8>> = Vec::new();
    parts.push(format!("UID {}", effective_msg.uid).into_bytes());

    if has_atom("FLAGS") || macro_all || macro_fast || macro_full {
        let fl = format_flags(&effective_msg.flags);
        parts.push(format!("FLAGS ({fl})").into_bytes());
    }

    if has_atom("INTERNALDATE") || macro_all || macro_fast || macro_full {
        let imap_dt = format_imap_internaldate(&effective_msg.date);
        parts.push(format!("INTERNALDATE \"{imap_dt}\"").into_bytes());
    }

    if let Some(ref full_rfc822) = full_rfc822_opt
        && needs_size
    {
        parts.push(format!("RFC822.SIZE {}", full_rfc822.len()).into_bytes());
    }

    if has_atom("ENVELOPE") || macro_all || macro_full {
        let rfc_date = format_rfc2822_date(&effective_msg.date);
        let from_list = format_imap_address_list(&effective_msg.from);
        let to_list = format_imap_address_list(&effective_msg.to);
        let cc_list = effective_msg
            .cc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !crate::vault::is_placeholder_recipients(s))
            .map(format_imap_address_list)
            .unwrap_or_else(|| "NIL".to_string());
        let bcc_list = effective_msg
            .bcc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && !crate::vault::is_placeholder_recipients(s))
            .map(format_imap_address_list)
            .unwrap_or_else(|| "NIL".to_string());
        let in_reply_to_tok = effective_msg
            .in_reply_to
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|irt| format!("\"{}\"", escape_imap_str(irt)))
            .unwrap_or_else(|| "NIL".to_string());
        let msg_id = if let Some(orig_mid) = effective_msg
            .message_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let bare = orig_mid.trim_start_matches('<').trim_end_matches('>');
            format!("<{}>", escape_imap_str(bare))
        } else if effective_msg.id.contains('@') {
            let bare = effective_msg
                .id
                .trim_start_matches('<')
                .trim_end_matches('>');
            format!("<{}>", escape_imap_str(bare))
        } else {
            let domain = effective_msg
                .from
                .rsplit_once('@')
                .map(|(_, d)| d.trim().trim_end_matches('>').trim())
                .filter(|d| !d.is_empty() && !d.contains([' ', '\r', '\n', '<', '>']))
                .unwrap_or("elektrine.com");
            format!(
                "<{}@{}>",
                escape_imap_str(&effective_msg.id),
                escape_imap_str(domain)
            )
        };
        let env_subject = crate::vault::encode_rfc2047_if_non_ascii(&effective_msg.subject, " ");
        let env = format!(
            "ENVELOPE (\"{}\" \"{}\" {} {} {} {} {} {} {} \"{}\")",
            escape_imap_str(&rfc_date),
            escape_imap_str(&env_subject),
            from_list,
            from_list,
            from_list,
            to_list,
            cc_list,
            bcc_list,
            in_reply_to_tok,
            msg_id,
        );
        parts.push(env.into_bytes());
    }

    if has_atom("BODYSTRUCTURE") {
        let bs = format!("BODYSTRUCTURE {}", effective_msg.bodystructure(true));
        parts.push(bs.into_bytes());
    } else if has_atom("BODY") || macro_full {
        let bs = format!("BODY {}", effective_msg.bodystructure(false));
        parts.push(bs.into_bytes());
    }

    if has_atom("RFC822.HEADER") {
        let mut chunk = format!("RFC822.HEADER {{{}}}\r\n", headers_only.len()).into_bytes();
        chunk.extend_from_slice(headers_only);
        parts.push(chunk);
    }

    if has_atom("RFC822.TEXT") {
        let mut chunk = format!("RFC822.TEXT {{{}}}\r\n", body_section.len()).into_bytes();
        chunk.extend_from_slice(body_section);
        parts.push(chunk);
    }

    if has_atom("RFC822")
        && let Some(ref full_rfc822) = full_rfc822_opt
    {
        let mut chunk = format!("RFC822 {{{}}}\r\n", full_rfc822.len()).into_bytes();
        chunk.extend_from_slice(full_rfc822);
        parts.push(chunk);
    }

    for spec in body_specs {
        let section_upper = spec.raw_inner.trim().to_ascii_uppercase();
        let owned_section: Option<Vec<u8>>;
        let section_bytes: &[u8] = if section_upper.is_empty() {
            full_rfc822_opt.as_deref().unwrap_or(&[])
        } else if section_upper == "HEADER" {
            headers_only
        } else if section_upper.starts_with("HEADER.FIELDS.NOT") {
            let fields = extract_paren_field_names(&spec.raw_inner);
            owned_section = Some(filter_rfc822_headers(headers_only, &fields, true));
            owned_section.as_deref().unwrap_or(&[])
        } else if section_upper.starts_with("HEADER.FIELDS") {
            let fields = extract_paren_field_names(&spec.raw_inner);
            owned_section = Some(filter_rfc822_headers(headers_only, &fields, false));
            owned_section.as_deref().unwrap_or(&[])
        } else if section_upper == "TEXT" {
            body_section
        } else {
            owned_section = Some(effective_msg.imap_section_bytes(&section_upper));
            owned_section.as_deref().unwrap_or(&[])
        };

        if let Some((offset, count_opt)) = spec.partial {
            let start = offset.min(section_bytes.len());
            let end = match count_opt {
                Some(count) => start.saturating_add(count).min(section_bytes.len()),
                None => section_bytes.len(),
            };
            let sliced = &section_bytes[start..end];
            let mut chunk = format!(
                "BODY[{}]<{offset}> {{{}}}\r\n",
                spec.raw_inner,
                sliced.len()
            )
            .into_bytes();
            chunk.extend_from_slice(sliced);
            parts.push(chunk);
        } else {
            let mut chunk =
                format!("BODY[{}] {{{}}}\r\n", spec.raw_inner, section_bytes.len()).into_bytes();
            chunk.extend_from_slice(section_bytes);
            parts.push(chunk);
        }
    }

    if let Some(mut cloned) = unsealed_msg {
        cloned.clear_sensitive_fields();
    }

    let mut out = format!("* {} FETCH (", msg.sequence).into_bytes();
    for (idx, p) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(p);
    }
    out.extend_from_slice(b")\r\n");
    out
}

pub(super) fn parse_fetch_items(items_raw: &str) -> (Vec<String>, Vec<BodySectionSpec>) {
    let mut top_atoms = Vec::new();
    let mut body_specs = Vec::new();

    let trimmed = items_raw
        .trim()
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(items_raw.trim());

    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len()
            && (bytes[i].is_ascii_whitespace() || bytes[i] == b'(' || bytes[i] == b')')
        {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }

        let rest = &trimmed[i..];
        let rest_bytes = rest.as_bytes();
        let bracket_spec = if rest_bytes
            .get(..10)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"BODY.PEEK["))
        {
            Some((9usize, true))
        } else if rest_bytes
            .get(..5)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"BODY["))
        {
            Some((4usize, false))
        } else {
            None
        };

        if let Some((b_off, peek)) = bracket_spec {
            let open_bracket = i + b_off;
            if let Some(rel_close) = trimmed[open_bracket + 1..].find(']') {
                let close_bracket = open_bracket + 1 + rel_close;
                let raw_inner = trimmed[open_bracket + 1..close_bracket].to_string();
                let mut next_pos = close_bracket + 1;
                let mut partial = None;

                if next_pos < bytes.len()
                    && bytes[next_pos] == b'<'
                    && let Some(rel_gt) = trimmed[next_pos + 1..].find('>')
                {
                    let gt_pos = next_pos + 1 + rel_gt;
                    let bounds_str = &trimmed[next_pos + 1..gt_pos];
                    partial = parse_partial_bounds(bounds_str);
                    next_pos = gt_pos + 1;
                }

                body_specs.push(BodySectionSpec {
                    raw_inner,
                    partial,
                    peek,
                });
                i = next_pos;
                continue;
            }
        }

        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'('
            && bytes[i] != b')'
        {
            i += 1;
        }
        if i > start {
            top_atoms.push(trimmed[start..i].to_ascii_uppercase());
        }
    }

    (top_atoms, body_specs)
}

pub(super) fn parse_partial_bounds(bounds: &str) -> Option<(usize, Option<usize>)> {
    let trimmed = bounds.trim();
    if let Some((off_s, cnt_s)) = trimmed.split_once('.') {
        let offset = off_s.trim().parse::<usize>().ok()?;
        let count = cnt_s.trim().parse::<usize>().ok()?;
        Some((offset, Some(count)))
    } else {
        let offset = trimmed.parse::<usize>().ok()?;
        Some((offset, None))
    }
}

pub(super) fn extract_paren_field_names(section_inner: &str) -> Vec<String> {
    let Some(open) = section_inner.find('(') else {
        return Vec::new();
    };
    let end = section_inner.rfind(')').unwrap_or(section_inner.len());
    if end <= open {
        return Vec::new();
    }
    tokenize_imap_args(&section_inner[open + 1..end])
}

pub(super) fn filter_rfc822_headers(
    headers_only: &[u8],
    fields: &[String],
    negate: bool,
) -> Vec<u8> {
    let raw = String::from_utf8_lossy(headers_only);
    let header_block = raw
        .strip_suffix("\r\n\r\n")
        .or_else(|| raw.strip_suffix("\n\n"))
        .unwrap_or(&raw);

    let mut logical_headers: Vec<String> = Vec::new();
    for line in header_block.lines() {
        let clean = line.trim_end_matches('\r');
        if clean.is_empty() {
            continue;
        }
        if (clean.starts_with(' ') || clean.starts_with('\t')) && !logical_headers.is_empty() {
            if let Some(last) = logical_headers.last_mut() {
                last.push_str("\r\n");
                last.push_str(clean);
            }
        } else {
            logical_headers.push(clean.to_string());
        }
    }

    let mut out = String::new();
    for hdr in logical_headers {
        let Some((name, _)) = hdr.split_once(':') else {
            continue;
        };
        let name_trimmed = name.trim();
        let in_set = fields
            .iter()
            .any(|wanted| wanted.eq_ignore_ascii_case(name_trimmed));
        let keep = if negate { !in_set } else { in_set };
        if keep {
            out.push_str(&hdr);
            out.push_str("\r\n");
        }
    }
    out.push_str("\r\n");
    out.into_bytes()
}

pub(super) fn format_imap_address_list(raw: &str) -> String {
    let entries = split_address_list(raw);
    if entries.is_empty() {
        return "NIL".to_string();
    }

    let mut rendered = Vec::with_capacity(entries.len());
    for entry in entries {
        let (display_opt, mailbox, host) = parse_single_imap_address(&entry);
        let name_tok = match display_opt {
            Some(name) if !name.is_empty() => {
                let encoded_name = crate::vault::encode_rfc2047_if_non_ascii(&name, " ");
                format!("\"{}\"", escape_imap_str(&encoded_name))
            }
            _ => "NIL".to_string(),
        };
        rendered.push(format!(
            "({name_tok} NIL \"{}\" \"{}\")",
            escape_imap_str(&mailbox),
            escape_imap_str(&host)
        ));
    }
    format!("({})", rendered.join(" "))
}

pub(super) fn split_address_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in raw.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            current.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            current.push(ch);
            continue;
        }
        if ch == ',' && !in_quotes {
            let trimmed = current.trim().to_string();
            if !trimmed.is_empty() {
                out.push(trimmed);
            }
            current.clear();
        } else {
            current.push(ch);
        }
    }
    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        out.push(trimmed);
    }
    out
}

pub(super) fn parse_single_imap_address(entry: &str) -> (Option<String>, String, String) {
    let trimmed = entry.trim();
    if let (Some(lt), Some(gt)) = (trimmed.rfind('<'), trimmed.rfind('>'))
        && lt < gt
    {
        let display_raw = trimmed[..lt].trim().trim_matches('"').trim();
        let addr_part = trimmed[lt + 1..gt].trim();
        let (mb, host) = split_mailbox_host(addr_part);
        let display = if display_raw.is_empty() {
            None
        } else {
            Some(display_raw.to_string())
        };
        return (display, mb, host);
    }

    if trimmed.contains('@') {
        let (mb, host) = split_mailbox_host(trimmed);
        return (None, mb, host);
    }

    let clean_name = trimmed.trim_matches('"').trim().to_string();
    let display = if clean_name.is_empty() {
        None
    } else {
        Some(clean_name)
    };
    (
        display,
        "encrypted".to_string(),
        "elektrine.internal".to_string(),
    )
}

pub(super) fn split_mailbox_host(addr: &str) -> (String, String) {
    if let Some((local, domain)) = addr.rsplit_once('@') {
        let mb: String = local.chars().filter(|c| !c.is_whitespace()).collect();
        let host: String = domain.chars().filter(|c| !c.is_whitespace()).collect();
        (
            if mb.is_empty() {
                "unknown".to_string()
            } else {
                mb
            },
            if host.is_empty() {
                "elektrine.internal".to_string()
            } else {
                host
            },
        )
    } else {
        ("encrypted".to_string(), "elektrine.internal".to_string())
    }
}
