use super::*;

pub fn is_placeholder_recipients(raw: &str) -> bool {
    raw.trim().eq_ignore_ascii_case("Encrypted recipients")
}

pub fn is_placeholder_sender(raw: &str) -> bool {
    raw.trim().eq_ignore_ascii_case("Encrypted sender")
}

pub fn strip_placeholder_recipients(val: Option<String>) -> Option<String> {
    val.map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !is_placeholder_recipients(s))
}

pub(super) fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect::<String>()
        .trim()
        .to_string()
}

pub(crate) fn sanitize_mime_token(raw: &str, fallback: &str) -> String {
    let base = raw
        .trim_start()
        .split(|c: char| c == ';' || c.is_control() || c.is_ascii_whitespace())
        .next()
        .unwrap_or("")
        .trim();
    let cleaned: String = base
        .chars()
        .filter(|&c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '+'))
        .collect();
    if cleaned.is_empty() || !cleaned.contains('/') {
        fallback.to_string()
    } else {
        cleaned
    }
}

pub(super) fn sanitize_quoted_param(raw: &str, fallback: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0' && c != '"' && c != '\\')
        .collect::<String>()
        .trim()
        .to_string();
    if cleaned.is_empty() {
        fallback.to_string()
    } else {
        cleaned
    }
}

pub(super) fn format_rfc5322_address(safe: &str) -> String {
    if safe.is_empty() {
        "<encrypted@elektrine.internal>".to_string()
    } else if safe.contains('@') {
        if safe.is_ascii() {
            safe.to_string()
        } else if let Some(lt) = safe.rfind('<')
            && safe.ends_with('>')
        {
            let display = safe[..lt].trim().trim_matches('"');
            let addr_part = &safe[lt..];
            if display.is_empty() || display.is_ascii() {
                safe.to_string()
            } else {
                let encoded_disp = encode_rfc2047_if_non_ascii(display, " ");
                format!("{encoded_disp} {addr_part}")
            }
        } else {
            encode_rfc2047_if_non_ascii(safe, " ")
        }
    } else if safe.is_ascii() {
        let escaped = safe.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\" <encrypted@elektrine.internal>")
    } else {
        let encoded_disp = encode_rfc2047_if_non_ascii(safe, " ");
        format!("{encoded_disp} <encrypted@elektrine.internal>")
    }
}

pub fn encode_rfc2047_if_non_ascii(value: &str, fold_sep: &str) -> String {
    if value.is_ascii() {
        return value.to_string();
    }
    let mut words = Vec::new();
    let mut start = 0usize;
    while start < value.len() {
        let mut end = (start + 45).min(value.len());
        while end > start && !value.is_char_boundary(end) {
            end -= 1;
        }
        let b64 = BASE64_STANDARD.encode(&value.as_bytes()[start..end]);
        words.push(format!("=?UTF-8?B?{b64}?="));
        start = end;
    }
    words.join(fold_sep)
}

pub(super) fn normalize_crlf_body(text: &str) -> String {
    let mut normalized = text.replace("\r\n", "\n").replace('\n', "\r\n");
    if !normalized.ends_with("\r\n") {
        normalized.push_str("\r\n");
    }
    normalized
}

pub(super) fn decode_rfc2047_word_bytes(encoding: &str, encoded_text: &str) -> Option<Vec<u8>> {
    if encoding.eq_ignore_ascii_case("B") {
        let clean: String = encoded_text
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
            .collect();
        let rem = clean.len() % 4;
        let padded = match rem {
            0 => clean,
            2 => format!("{clean}=="),
            3 => format!("{clean}="),
            _ => return None,
        };
        BASE64_STANDARD.decode(padded).ok()
    } else if encoding.eq_ignore_ascii_case("Q") {
        let raw = encoded_text.as_bytes();
        let mut out = Vec::with_capacity(raw.len());
        let mut i = 0;
        while i < raw.len() {
            match raw[i] {
                b'_' => {
                    out.push(b' ');
                    i += 1;
                }
                b'=' if i + 2 < raw.len() => {
                    if let Ok(hex_str) = std::str::from_utf8(&raw[i + 1..i + 3])
                        && let Ok(byte) = u8::from_str_radix(hex_str, 16)
                    {
                        out.push(byte);
                        i += 3;
                    } else {
                        out.push(b'=');
                        i += 1;
                    }
                }
                b => {
                    out.push(b);
                    i += 1;
                }
            }
        }
        Some(out)
    } else {
        None
    }
}

pub(super) fn decode_charset_bytes_lossy(bytes: &[u8], charset: &str) -> String {
    let norm = charset.trim().to_ascii_lowercase();
    if matches!(
        norm.as_str(),
        "iso-8859-1" | "latin1" | "latin-1" | "windows-1252" | "cp1252"
    ) {
        bytes
            .iter()
            .filter(|&&b| b != 0)
            .map(|&b| char::from(b))
            .collect()
    } else {
        String::from_utf8_lossy(bytes).replace('\0', "")
    }
}

pub(super) fn parse_rfc2047_word_at(s: &str) -> Option<(usize, &str, &str, &str)> {
    let rest = s.strip_prefix("=?")?;
    let q1 = rest.find('?')?;
    if q1 == 0 {
        return None;
    }
    let raw_charset = &rest[..q1];
    if raw_charset.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    let charset = raw_charset.split('*').next().unwrap_or(raw_charset);
    let after_cs = &rest[q1 + 1..];
    let q2 = after_cs.find('?')?;
    let encoding = &after_cs[..q2];
    if !encoding.eq_ignore_ascii_case("B") && !encoding.eq_ignore_ascii_case("Q") {
        return None;
    }
    let after_enc = &after_cs[q2 + 1..];
    let end = after_enc.find("?=")?;
    let payload = &after_enc[..end];
    if payload
        .bytes()
        .any(|b| b == b'?' || b.is_ascii_whitespace())
    {
        return None;
    }
    let total_len = 2 + q1 + 1 + q2 + 1 + end + 2;
    Some((total_len, charset, encoding, payload))
}

pub fn decode_rfc2047_header(input: &str) -> String {
    if !input.contains("=?") || !input.contains("?=") {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut last_emit = 0usize;
    let mut run_charset: Option<String> = None;
    let mut run_bytes: Vec<u8> = Vec::new();

    let flush_run =
        |out: &mut String, run_charset: &mut Option<String>, run_bytes: &mut Vec<u8>| {
            if let Some(cs) = run_charset.take() {
                out.push_str(&decode_charset_bytes_lossy(run_bytes, &cs));
                run_bytes.clear();
            }
        };

    while let Some(rel_idx) = input[cursor..].find("=?") {
        let word_start = cursor + rel_idx;
        if let Some((word_len, charset, enc, payload)) = parse_rfc2047_word_at(&input[word_start..])
            && let Some(decoded) = decode_rfc2047_word_bytes(enc, payload)
        {
            let between = &input[last_emit..word_start];
            let cs_norm = charset.to_ascii_lowercase();
            let only_ws = between
                .bytes()
                .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));

            if run_charset.is_some() && only_ws {
                if run_charset.as_deref() != Some(cs_norm.as_str()) {
                    flush_run(&mut out, &mut run_charset, &mut run_bytes);
                    run_charset = Some(cs_norm);
                }
            } else {
                flush_run(&mut out, &mut run_charset, &mut run_bytes);
                out.push_str(between);
                run_charset = Some(cs_norm);
            }
            run_bytes.extend_from_slice(&decoded);
            cursor = word_start + word_len;
            last_emit = cursor;
        } else {
            cursor = word_start + 2;
        }
    }

    flush_run(&mut out, &mut run_charset, &mut run_bytes);
    out.push_str(&input[last_emit..]);
    out
}

pub(super) fn escape_imap_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

pub fn looks_like_html_markup(raw: &str) -> bool {
    let trimmed = raw.trim_start();
    if trimmed.len() < 7 || !trimmed.starts_with('<') || !trimmed.contains('>') {
        return false;
    }
    let head = trimmed
        .get(..trimmed.len().min(32))
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let known_open = [
        "<!doctype",
        "<html",
        "<head",
        "<body",
        "<table",
        "<div",
        "<p>",
        "<p ",
        "<span",
        "<section",
        "<article",
        "<header",
        "<main",
        "<center",
        "<style",
        "<!--",
        "<h1",
        "<h2",
        "<h3",
        "<h4",
        "<ul",
        "<ol",
        "<blockquote",
        "<a ",
        "<img ",
    ]
    .iter()
    .any(|prefix| head.starts_with(prefix));

    known_open
        && (trimmed.contains("</") || head.starts_with("<img ") || head.starts_with("<!doctype"))
}

pub(super) fn strip_case_insensitive_block(input: &str, open_tag: &str, close_tag: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        if let Some(start) = lower.find(open_tag) {
            out.push_str(&rest[..start]);
            let after_open = &rest[start + open_tag.len()..];
            let after_lower = &lower[start + open_tag.len()..];
            if let Some(end) = after_lower.find(close_tag) {
                rest = &after_open[end + close_tag.len()..];
            } else {
                break;
            }
        } else {
            out.push_str(rest);
            break;
        }
    }
    out
}

pub(super) fn decode_html_entity(entity: &str) -> Option<char> {
    match entity {
        "nbsp" | "#160" | "#xa0" | "#xA0" => Some(' '),
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" | "#39" => Some('\''),
        "ndash" => Some('-'),
        "mdash" => Some('-'),
        "bull" => Some('*'),
        "copy" => Some('\u{00A9}'),
        "reg" => Some('\u{00AE}'),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            u32::from_str_radix(&entity[2..], 16)
                .ok()
                .and_then(char::from_u32)
        }
        _ if let Some(dec) = entity.strip_prefix('#') => {
            dec.parse::<u32>().ok().and_then(char::from_u32)
        }
        _ => None,
    }
}

pub fn html_to_plaintext(html: &str) -> String {
    let cleaned = strip_case_insensitive_block(html, "<style", "</style>");
    let cleaned = strip_case_insensitive_block(&cleaned, "<script", "</script>");
    let cleaned = strip_case_insensitive_block(&cleaned, "<head", "</head>");
    let cleaned = strip_case_insensitive_block(&cleaned, "<!--", "-->");

    let mut raw_text = String::with_capacity(cleaned.len());
    let bytes = cleaned.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<'
            && let Some(rel_end) = cleaned[i..].find('>')
        {
            let tag_inner = cleaned[i + 1..i + rel_end].trim();
            let tag_lower = tag_inner
                .trim_end_matches('/')
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            match tag_lower.as_str() {
                "br" | "hr" => raw_text.push('\n'),
                "/p" | "/div" | "/tr" | "/li" | "/h1" | "/h2" | "/h3" | "/h4" | "/h5" | "/h6"
                | "/blockquote" | "/section" | "/article" | "/table" => raw_text.push('\n'),
                "li" => {
                    if !raw_text.ends_with('\n') && !raw_text.is_empty() {
                        raw_text.push('\n');
                    }
                    raw_text.push_str("- ");
                }
                "/td" | "/th" => raw_text.push(' '),
                _ => {}
            }
            i += rel_end + 1;
            continue;
        }
        if bytes[i] == b'&' {
            let search_end = bytes.len().min(i + 14);
            if let Some(semi_rel) = bytes[i + 1..search_end].iter().position(|&b| b == b';') {
                let ent = &cleaned[i + 1..i + 1 + semi_rel];
                if let Some(ch) = decode_html_entity(ent) {
                    raw_text.push(ch);
                    i += 1 + semi_rel + 1;
                    continue;
                }
            }
        }
        let ch = cleaned[i..].chars().next().unwrap_or(' ');
        raw_text.push(ch);
        i += ch.len_utf8();
    }

    let mut lines_out: Vec<String> = Vec::new();
    let mut blank_streak = 0usize;
    for line in raw_text.replace("\r\n", "\n").split('\n') {
        let mut collapsed = String::with_capacity(line.len());
        let mut prev_ws = false;
        for ch in line.chars() {
            if ch.is_whitespace() {
                if !prev_ws {
                    collapsed.push(' ');
                    prev_ws = true;
                }
            } else {
                collapsed.push(ch);
                prev_ws = false;
            }
        }
        let trimmed = collapsed.trim();
        if trimmed.is_empty() {
            blank_streak += 1;
            if blank_streak == 1 && !lines_out.is_empty() {
                lines_out.push(String::new());
            }
        } else {
            blank_streak = 0;
            lines_out.push(trimmed.to_string());
        }
    }
    while lines_out.last().is_some_and(|l| l.is_empty()) {
        lines_out.pop();
    }
    lines_out.join("\n")
}

pub fn normalize_mail_bodies(
    body_plaintext: String,
    body_html: Option<String>,
) -> (String, Option<String>) {
    let clean_html = body_html.filter(|h| !h.trim().is_empty());
    if let Some(html) = clean_html {
        if body_plaintext.trim().is_empty()
            || body_plaintext.trim() == html.trim()
            || looks_like_html_markup(&body_plaintext)
        {
            let derived = html_to_plaintext(&html);
            (derived, Some(html))
        } else {
            (body_plaintext, Some(html))
        }
    } else if looks_like_html_markup(&body_plaintext) {
        let derived = html_to_plaintext(&body_plaintext);
        (derived, Some(body_plaintext))
    } else {
        (body_plaintext, None)
    }
}

#[derive(Debug, Clone)]
pub(super) enum MimeNode {
    Leaf {
        media_type: String,
        subtype: String,
        params: Vec<(String, String)>,
        content_type_header: String,
        disposition_header: Option<String>,
        imap_disposition: String,
        transfer_encoding: &'static str,
        is_text: bool,
        encoded_body: Vec<u8>,
    },
    Multipart {
        subtype: &'static str,
        boundary: String,
        parts: Vec<MimeNode>,
    },
}

impl MimeNode {
    fn mime_headers(&self) -> Vec<u8> {
        match self {
            Self::Leaf {
                content_type_header,
                disposition_header,
                transfer_encoding,
                ..
            } => {
                let mut h = String::new();
                h.push_str(content_type_header);
                if let Some(disp) = disposition_header {
                    h.push_str(disp);
                }
                h.push_str(&format!(
                    "Content-Transfer-Encoding: {}\r\n\r\n",
                    transfer_encoding.to_ascii_lowercase()
                ));
                h.into_bytes()
            }
            Self::Multipart {
                subtype, boundary, ..
            } => format!(
                "Content-Type: multipart/{}; boundary=\"{boundary}\"\r\n\r\n",
                subtype.to_ascii_lowercase()
            )
            .into_bytes(),
        }
    }

    fn encoded_body_bytes(&self) -> Vec<u8> {
        match self {
            Self::Leaf { encoded_body, .. } => encoded_body.clone(),
            Self::Multipart {
                boundary, parts, ..
            } => {
                let mut out = Vec::new();
                for part in parts {
                    out.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
                    out.extend_from_slice(&part.mime_headers());
                    out.extend_from_slice(&part.encoded_body_bytes());
                    if !out.ends_with(b"\r\n") {
                        out.extend_from_slice(b"\r\n");
                    }
                }
                out.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
                out
            }
        }
    }

    fn bodystructure(&self, extensible: bool) -> String {
        match self {
            Self::Leaf {
                media_type,
                subtype,
                params,
                imap_disposition,
                transfer_encoding,
                is_text,
                encoded_body,
                ..
            } => {
                let param_str = if params.is_empty() {
                    "NIL".to_string()
                } else {
                    let inner: Vec<String> = params
                        .iter()
                        .map(|(k, v)| {
                            format!(
                                "\"{}\" \"{}\"",
                                escape_imap_quoted(k),
                                escape_imap_quoted(v)
                            )
                        })
                        .collect();
                    format!("({})", inner.join(" "))
                };
                let size = encoded_body.len();
                let lines = encoded_body.iter().filter(|&&b| b == b'\n').count().max(1);
                match (is_text, extensible) {
                    (true, true) => format!(
                        "(\"{media_type}\" \"{subtype}\" {param_str} NIL NIL \"{transfer_encoding}\" {size} {lines} NIL {imap_disposition} NIL NIL)"
                    ),
                    (true, false) => format!(
                        "(\"{media_type}\" \"{subtype}\" {param_str} NIL NIL \"{transfer_encoding}\" {size} {lines})"
                    ),
                    (false, true) => format!(
                        "(\"{media_type}\" \"{subtype}\" {param_str} NIL NIL \"{transfer_encoding}\" {size} NIL {imap_disposition} NIL NIL)"
                    ),
                    (false, false) => format!(
                        "(\"{media_type}\" \"{subtype}\" {param_str} NIL NIL \"{transfer_encoding}\" {size})"
                    ),
                }
            }
            Self::Multipart {
                subtype,
                boundary,
                parts,
            } => {
                let joined: String = parts.iter().map(|p| p.bodystructure(extensible)).collect();
                let esc_boundary = escape_imap_quoted(boundary);
                if extensible {
                    format!("({joined} \"{subtype}\" (\"BOUNDARY\" \"{esc_boundary}\") NIL NIL)")
                } else {
                    format!("({joined} \"{subtype}\")")
                }
            }
        }
    }

    fn node_at<'a>(&'a self, path: &[usize]) -> Option<&'a MimeNode> {
        if path.is_empty() {
            return Some(self);
        }
        match self {
            Self::Leaf { .. } => {
                if path == [1] {
                    Some(self)
                } else {
                    None
                }
            }
            Self::Multipart { parts, .. } => {
                let idx = path[0].checked_sub(1)?;
                let child = parts.get(idx)?;
                child.node_at(&path[1..])
            }
        }
    }
}

pub(super) fn current_epoch_uid_validity() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() as u32).max(2))
        .unwrap_or(2)
}

impl StoredMessage {
    pub(crate) fn clear_sensitive_fields(&mut self) {
        self.date.zeroize();
        self.from.zeroize();
        self.to.zeroize();
        if let Some(ref mut cc) = self.cc {
            cc.zeroize();
        }
        self.cc = None;
        if let Some(ref mut bcc) = self.bcc {
            bcc.zeroize();
        }
        self.bcc = None;
        if let Some(ref mut mid) = self.message_id {
            mid.zeroize();
        }
        self.message_id = None;
        if let Some(ref mut irt) = self.in_reply_to {
            irt.zeroize();
        }
        self.in_reply_to = None;
        if let Some(ref mut refs) = self.references {
            refs.zeroize();
        }
        self.references = None;
        if let Some(ref mut raw) = self.raw_rfc822 {
            zeroize_with_fence(raw);
        }
        self.raw_rfc822 = None;
        self.subject.zeroize();
        self.body_plaintext.zeroize();
        if let Some(ref mut html) = self.body_html {
            html.zeroize();
        }
        self.body_html = None;
        for attachment in &mut self.attachments {
            attachment.filename.zeroize();
            attachment.content_type.zeroize();
            zeroize_with_fence(&mut attachment.data);
        }
        self.attachments.clear();
        compiler_fence(Ordering::SeqCst);
    }

    fn mime_tree(&self) -> MimeNode {
        let (effective_plain, effective_html) =
            normalize_mail_bodies(self.body_plaintext.clone(), self.body_html.clone());
        let safe_id = sanitize_header_value(&self.id);
        let safe_boundary_id: String = safe_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        let seed = if safe_boundary_id.is_empty() {
            "msg"
        } else {
            &safe_boundary_id
        };

        let plain_leaf = MimeNode::Leaf {
            media_type: "TEXT".to_string(),
            subtype: "PLAIN".to_string(),
            params: vec![("CHARSET".to_string(), "UTF-8".to_string())],
            content_type_header: "Content-Type: text/plain; charset=utf-8\r\n".to_string(),
            disposition_header: None,
            imap_disposition: "NIL".to_string(),
            transfer_encoding: "8BIT",
            is_text: true,
            encoded_body: normalize_crlf_body(&effective_plain).into_bytes(),
        };

        let body_node = if let Some(html) = effective_html {
            let html_leaf = MimeNode::Leaf {
                media_type: "TEXT".to_string(),
                subtype: "HTML".to_string(),
                params: vec![("CHARSET".to_string(), "UTF-8".to_string())],
                content_type_header: "Content-Type: text/html; charset=utf-8\r\n".to_string(),
                disposition_header: None,
                imap_disposition: "NIL".to_string(),
                transfer_encoding: "8BIT",
                is_text: true,
                encoded_body: normalize_crlf_body(&html).into_bytes(),
            };
            MimeNode::Multipart {
                subtype: "ALTERNATIVE",
                boundary: format!("----=_Alt_{seed}"),
                parts: vec![plain_leaf, html_leaf],
            }
        } else {
            plain_leaf
        };

        if self.attachments.is_empty() {
            body_node
        } else {
            let mut parts = Vec::with_capacity(1 + self.attachments.len());
            parts.push(body_node);
            for att in &self.attachments {
                let safe_ct = sanitize_mime_token(&att.content_type, "application/octet-stream");
                let (mtype, msub) = safe_ct
                    .split_once('/')
                    .map(|(a, b)| (a.to_ascii_uppercase(), b.to_ascii_uppercase()))
                    .unwrap_or_else(|| ("APPLICATION".to_string(), "OCTET-STREAM".to_string()));
                let safe_fn = sanitize_quoted_param(&att.filename, "attachment.bin");
                let b64 = BASE64_STANDARD.encode(&att.data);
                let mut wrapped = String::with_capacity(b64.len() + (b64.len() / 76 + 1) * 2);
                for chunk in b64.as_bytes().chunks(76) {
                    wrapped.push_str(std::str::from_utf8(chunk).unwrap_or(""));
                    wrapped.push_str("\r\n");
                }
                if wrapped.is_empty() {
                    wrapped.push_str("\r\n");
                }
                let esc_fn = escape_imap_quoted(&safe_fn);
                parts.push(MimeNode::Leaf {
                    is_text: mtype == "TEXT",
                    media_type: mtype,
                    subtype: msub,
                    params: vec![("NAME".to_string(), safe_fn.clone())],
                    content_type_header: format!("Content-Type: {safe_ct}; name=\"{safe_fn}\"\r\n"),
                    disposition_header: Some(format!(
                        "Content-Disposition: attachment; filename=\"{safe_fn}\"\r\n"
                    )),
                    imap_disposition: format!("(\"ATTACHMENT\" (\"FILENAME\" \"{esc_fn}\"))"),
                    transfer_encoding: "BASE64",
                    encoded_body: wrapped.into_bytes(),
                });
            }
            MimeNode::Multipart {
                subtype: "MIXED",
                boundary: format!("----=_Part_{seed}"),
                parts,
            }
        }
    }

    pub fn to_rfc822(&self) -> Vec<u8> {
        if self.attachments.is_empty()
            && self.body_html.is_none()
            && let Some(ref raw) = self.raw_rfc822
            && !raw.is_empty()
            && !raw_headers_look_multipart(raw)
        {
            return ensure_crlf_rfc822(raw);
        }

        let mut out = String::new();
        let safe_id = sanitize_header_value(&self.id);
        let safe_date = format_rfc2822_date(&sanitize_header_value(&self.date));
        let safe_from = format_rfc5322_address(&sanitize_header_value(&self.from));
        let safe_to = format_rfc5322_address(&sanitize_header_value(&self.to));
        let safe_subject =
            encode_rfc2047_if_non_ascii(&sanitize_header_value(&self.subject), "\r\n ");

        if let Some(orig_mid) = self
            .message_id
            .as_deref()
            .map(sanitize_header_value)
            .filter(|s| !s.is_empty())
        {
            let bare = orig_mid.trim_start_matches('<').trim_end_matches('>');
            out.push_str(&format!("Message-ID: <{bare}>\r\n"));
        } else if safe_id.contains('@') {
            let bare = safe_id.trim_start_matches('<').trim_end_matches('>');
            out.push_str(&format!("Message-ID: <{bare}>\r\n"));
        } else {
            let domain = self
                .from
                .rsplit_once('@')
                .map(|(_, d)| d.trim().trim_end_matches('>').trim())
                .filter(|d| !d.is_empty() && !d.contains([' ', '\r', '\n', '<', '>']))
                .unwrap_or("elektrine.com");
            out.push_str(&format!("Message-ID: <{safe_id}@{domain}>\r\n"));
        }
        out.push_str(&format!("Date: {safe_date}\r\n"));
        out.push_str(&format!("From: {safe_from}\r\n"));
        if !(self.to.trim().is_empty() && self.flags.contains("\\Draft")) {
            out.push_str(&format!("To: {safe_to}\r\n"));
        }
        if let Some(safe_cc) = self
            .cc
            .as_deref()
            .map(sanitize_header_value)
            .filter(|s| !s.is_empty() && !is_placeholder_recipients(s))
        {
            out.push_str(&format!("Cc: {safe_cc}\r\n"));
        }
        if let Some(safe_bcc) = self
            .bcc
            .as_deref()
            .map(sanitize_header_value)
            .filter(|s| !s.is_empty() && !is_placeholder_recipients(s))
        {
            out.push_str(&format!("Bcc: {safe_bcc}\r\n"));
        }
        if let Some(safe_irt) = self
            .in_reply_to
            .as_deref()
            .map(sanitize_header_value)
            .filter(|s| !s.is_empty())
        {
            out.push_str(&format!("In-Reply-To: {safe_irt}\r\n"));
        }
        if let Some(safe_refs) = self
            .references
            .as_deref()
            .map(sanitize_header_value)
            .filter(|s| !s.is_empty())
        {
            out.push_str(&format!("References: {safe_refs}\r\n"));
        }
        out.push_str(&format!("Subject: {safe_subject}\r\n"));
        out.push_str("MIME-Version: 1.0\r\n");

        let tree = self.mime_tree();
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&tree.mime_headers());
        bytes.extend_from_slice(&tree.encoded_body_bytes());
        bytes
    }

    pub fn bodystructure(&self, extensible: bool) -> String {
        self.mime_tree().bodystructure(extensible)
    }

    pub fn imap_section_bytes(&self, section_upper: &str) -> Vec<u8> {
        let tree = self.mime_tree();
        let (path_str, suffix) = if let Some(p) = section_upper.strip_suffix(".MIME") {
            (p, Some("MIME"))
        } else if let Some(p) = section_upper.strip_suffix(".HEADER") {
            (p, Some("HEADER"))
        } else if let Some(p) = section_upper.strip_suffix(".TEXT") {
            (p, Some("TEXT"))
        } else {
            (section_upper, None)
        };

        let mut path = Vec::new();
        for seg in path_str.split('.') {
            let Ok(idx) = seg.parse::<usize>() else {
                return Vec::new();
            };
            if idx == 0 {
                return Vec::new();
            }
            path.push(idx);
        }

        let Some(node) = tree.node_at(&path) else {
            return Vec::new();
        };

        match suffix {
            Some("MIME") | Some("HEADER") => node.mime_headers(),
            Some("TEXT") | None => node.encoded_body_bytes(),
            _ => Vec::new(),
        }
    }

    pub fn rfc822_parts_from_full(full: &[u8]) -> (&[u8], &[u8]) {
        if let Some(pos) = full.windows(4).position(|w| w == b"\r\n\r\n") {
            (&full[..pos + 4], &full[pos + 4..])
        } else {
            (full, &[])
        }
    }

    pub fn rfc822_headers(&self) -> Vec<u8> {
        let full = self.to_rfc822();
        let (headers, _) = Self::rfc822_parts_from_full(&full);
        if headers.len() == full.len() {
            full
        } else {
            headers.to_vec()
        }
    }

    pub fn rfc822_body_section(&self) -> Vec<u8> {
        let full = self.to_rfc822();
        let (_, body) = Self::rfc822_parts_from_full(&full);
        body.to_vec()
    }
}

pub(super) fn raw_headers_look_multipart(raw: &[u8]) -> bool {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n"))
        .unwrap_or(raw.len());
    let hdr_str = String::from_utf8_lossy(&raw[..header_end]);
    let mut unfolded: Vec<String> = Vec::new();
    for line in hdr_str.lines() {
        let clean = line.trim_end_matches('\r');
        if (clean.starts_with(' ') || clean.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(clean.trim());
            }
        } else {
            unfolded.push(clean.to_string());
        }
    }
    unfolded.iter().any(|h| {
        h.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("content-type")
                && v.trim().to_ascii_lowercase().starts_with("multipart/")
        })
    })
}

pub(super) fn ensure_crlf_rfc822(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 64);
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n' {
            out.push(b'\r');
            out.push(b'\n');
            i += 2;
        } else if raw[i] == b'\n' {
            out.push(b'\r');
            out.push(b'\n');
            i += 1;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    if !out.ends_with(b"\r\n") {
        out.extend_from_slice(b"\r\n");
    }
    out
}

pub type DecryptedInlinePgp = (Option<String>, String, Option<String>, Vec<Attachment>);
pub type ParsedMimeParts = (
    Option<String>,
    Option<String>,
    Option<String>,
    Vec<Attachment>,
);

pub(super) fn normalize_message_id_token(raw: &str) -> Option<String> {
    let bare = raw
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    if bare.is_empty() || bare.ends_with("@elektrine.internal") {
        None
    } else {
        Some(bare.to_string())
    }
}

pub(super) fn unwrap_sealed_mail_content(
    content: SealedMailContent,
) -> (String, Option<String>, Vec<Attachment>) {
    if content.body_html.is_none()
        && let Some((plain, html, atts)) = unwrap_legacy_multipart_body(&content.body_plaintext)
    {
        let merged_atts = if content.attachments.is_empty() {
            atts
        } else {
            content.attachments
        };
        return (plain, html, merged_atts);
    }
    (
        content.body_plaintext,
        content.body_html,
        content.attachments,
    )
}

pub fn unwrap_legacy_multipart_body(
    raw: &str,
) -> Option<(String, Option<String>, Vec<Attachment>)> {
    let trimmed = raw.trim_start();
    if trimmed.is_empty() || trimmed.contains("-----BEGIN PGP MESSAGE-----") {
        return None;
    }
    let looks_like_mime = [
        "content-type:",
        "mime-version:",
        "content-transfer-encoding:",
    ]
    .iter()
    .any(|prefix| {
        trimmed
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    });

    let candidate = if looks_like_mime {
        trimmed.to_string()
    } else {
        let mut boundary_opt: Option<String> = None;
        let lines: Vec<&str> = trimmed.lines().collect();
        for window in lines.windows(2) {
            let l0 = window[0].trim_end_matches('\r');
            let l1 = window[1].trim_end_matches('\r').trim_start();
            if let Some(rest) = l0.strip_prefix("--") {
                let b = rest.trim();
                let next_is_mime_hdr = l1.split_once(':').is_some_and(|(k, _)| {
                    let kl = k.trim().to_ascii_lowercase();
                    kl.starts_with("content-") || kl == "mime-version"
                });
                if !b.is_empty() && !b.ends_with("--") && next_is_mime_hdr {
                    boundary_opt = Some(b.to_string());
                    break;
                }
            }
        }
        let boundary = boundary_opt?;
        format!("Content-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n{trimmed}")
    };

    let (_subj, plain_opt, html_opt, atts) = parse_rfc822_mime_parts(&candidate);
    if plain_opt.is_none() && html_opt.is_none() && atts.is_empty() {
        return None;
    }
    let (plain, html) = normalize_mail_bodies(plain_opt.unwrap_or_default(), html_opt);
    Some((plain, html, atts))
}

pub fn parse_rfc822_mime_parts(raw: &str) -> ParsedMimeParts {
    let mut found_subject: Option<String> = None;
    let mut found_text: Option<String> = None;
    let mut found_html: Option<String> = None;
    let mut attachments: Vec<Attachment> = Vec::new();
    collect_openpgp_mime_parts(
        raw,
        0,
        &mut found_subject,
        &mut found_text,
        &mut found_html,
        &mut attachments,
    );
    (found_subject, found_text, found_html, attachments)
}

pub(super) fn parse_decrypted_openpgp_mime(raw: &str) -> DecryptedInlinePgp {
    let trimmed_start = raw.trim_start();
    let looks_like_mime = [
        "content-type:",
        "mime-version:",
        "subject:",
        "content-transfer-encoding:",
        "content-disposition:",
        "from:",
        "to:",
        "cc:",
        "reply-to:",
        "date:",
        "message-id:",
        "in-reply-to:",
        "references:",
    ]
    .iter()
    .any(|prefix| {
        trimmed_start
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    });

    if !looks_like_mime {
        let (plain, html) = normalize_mail_bodies(raw.to_string(), None);
        return (None, plain, html, Vec::new());
    }

    let (found_subject, found_text, found_html, attachments) = parse_rfc822_mime_parts(raw);
    let (plain, html) = normalize_mail_bodies(found_text.unwrap_or_default(), found_html);
    (found_subject, plain, html, attachments)
}

pub(super) fn collect_openpgp_mime_parts(
    entity: &str,
    depth: usize,
    found_subject: &mut Option<String>,
    found_text: &mut Option<String>,
    found_html: &mut Option<String>,
    attachments: &mut Vec<Attachment>,
) {
    if depth > 8 {
        return;
    }
    let (hdr_block, body) = if let Some(idx) = entity.find("\r\n\r\n") {
        (&entity[..idx], &entity[idx + 4..])
    } else if let Some(idx) = entity.find("\n\n") {
        (&entity[..idx], &entity[idx + 2..])
    } else {
        ("", entity)
    };

    let mut unfolded: Vec<String> = Vec::new();
    for line in hdr_block.lines() {
        let clean = line.trim_end_matches('\r');
        if (clean.starts_with(' ') || clean.starts_with('\t')) && !unfolded.is_empty() {
            if let Some(last) = unfolded.last_mut() {
                last.push(' ');
                last.push_str(clean.trim());
            }
        } else {
            unfolded.push(clean.to_string());
        }
    }

    let mut content_type = "text/plain".to_string();
    let mut transfer_encoding = String::new();
    let mut disposition = String::new();
    for hdr in &unfolded {
        if let Some((name, val)) = hdr.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let val_trim = val.trim();
            match key.as_str() {
                "content-type" => content_type = val_trim.to_string(),
                "content-transfer-encoding" => transfer_encoding = val_trim.to_ascii_lowercase(),
                "content-disposition" => disposition = val_trim.to_string(),
                "subject" if found_subject.is_none() && !val_trim.is_empty() => {
                    *found_subject = Some(decode_rfc2047_header(val_trim));
                }
                _ => {}
            }
        }
    }

    let ct_lower = content_type.to_ascii_lowercase();
    if ct_lower.starts_with("multipart/encrypted") {
        if let Some(boundary) = extract_mime_param(&content_type, "boundary") {
            let delim = format!("--{boundary}");
            const BEGIN: &str = "-----BEGIN PGP MESSAGE-----";
            const END: &str = "-----END PGP MESSAGE-----";
            for part in body.split(&delim).skip(1) {
                if part.starts_with("--") {
                    break;
                }
                if let Some(start) = part.find(BEGIN)
                    && let Some(end) = part[start..].find(END).map(|r| start + r + END.len())
                {
                    if found_text.is_none() {
                        *found_text = Some(part[start..end].to_string());
                    }
                    break;
                }
            }
        }
        return;
    }
    if ct_lower.starts_with("multipart/") {
        if let Some(boundary) = extract_mime_param(&content_type, "boundary") {
            let delim = format!("--{boundary}");
            for part in body.split(&delim).skip(1) {
                if part.starts_with("--") {
                    break;
                }
                let trimmed = part
                    .strip_prefix("\r\n")
                    .or_else(|| part.strip_prefix('\n'))
                    .unwrap_or(part);
                let trimmed = trimmed
                    .strip_suffix("\r\n")
                    .or_else(|| trimmed.strip_suffix('\n'))
                    .unwrap_or(trimmed);
                collect_openpgp_mime_parts(
                    trimmed,
                    depth + 1,
                    found_subject,
                    found_text,
                    found_html,
                    attachments,
                );
            }
        }
        return;
    }

    if ct_lower.starts_with("application/pgp-signature") {
        return;
    }
    if ct_lower.starts_with("text/rfc822-headers") {
        let decoded_hdrs = decode_mime_transfer_bytes(body, &transfer_encoding);
        let hdr_text = format!("{}\r\n\r\n", String::from_utf8_lossy(&decoded_hdrs).trim());
        collect_openpgp_mime_parts(
            &hdr_text,
            depth + 1,
            found_subject,
            found_text,
            found_html,
            attachments,
        );
        return;
    }

    let disp_lower = disposition.to_ascii_lowercase();
    let is_text_part = ct_lower.starts_with("text/plain") || ct_lower.starts_with("text/html");
    let decoded_bytes = decode_mime_transfer_bytes(body, &transfer_encoding);

    if disp_lower.starts_with("attachment") || !is_text_part {
        let filename = extract_mime_param(&disposition, "filename")
            .or_else(|| extract_mime_param(&content_type, "name"))
            .unwrap_or_else(|| "attachment".to_string());
        let mime_only = content_type
            .split(';')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("application/octet-stream")
            .to_string();
        attachments.push(Attachment {
            filename,
            content_type: mime_only,
            data: decoded_bytes,
        });
        return;
    }

    let text_str = String::from_utf8_lossy(&decoded_bytes).into_owned();
    if ct_lower.starts_with("text/plain") && found_text.is_none() {
        *found_text = Some(text_str);
    } else if ct_lower.starts_with("text/html") && found_html.is_none() {
        *found_html = Some(text_str);
    }
}

pub(super) fn extract_mime_param(header_val: &str, param_name: &str) -> Option<String> {
    for seg in header_val.split(';').skip(1) {
        if let Some((k, v)) = seg.trim().split_once('=')
            && k.trim().eq_ignore_ascii_case(param_name)
        {
            let unquoted = v.trim().trim_matches('"').trim();
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

pub(super) fn decode_mime_transfer_bytes(body: &str, encoding: &str) -> Vec<u8> {
    if encoding == "base64" {
        let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(bytes) = BASE64_STANDARD.decode(&compact) {
            return bytes;
        }
    } else if encoding == "quoted-printable" {
        let bytes = body.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'=' {
                if i + 2 < bytes.len() && bytes[i + 1] == b'\r' && bytes[i + 2] == b'\n' {
                    i += 3;
                    continue;
                }
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                    continue;
                }
                if i + 2 < bytes.len()
                    && let (Some(hi), Some(lo)) = (
                        (bytes[i + 1] as char).to_digit(16),
                        (bytes[i + 2] as char).to_digit(16),
                    )
                {
                    out.push(((hi << 4) | lo) as u8);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        return out;
    }
    body.as_bytes().to_vec()
}

pub fn sanitize_webdav_path(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.contains('\\') || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("Invalid WebDAV path".to_string());
    }
    let trailing_slash = raw.ends_with('/') && raw.len() > 1;
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return Err("Path traversal segment rejected".to_string());
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Ok("/".to_string());
    }
    let mut out = format!("/{}", parts.join("/"));
    if trailing_slash {
        out.push('/');
    }
    Ok(out)
}
