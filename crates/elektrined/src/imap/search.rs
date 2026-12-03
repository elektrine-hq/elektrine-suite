use super::*;

#[derive(Debug, Clone)]
pub(super) enum SearchToken {
    LParen,
    RParen,
    Atom(String),
    Quoted(String),
}

impl SearchToken {
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::Atom(s) | Self::Quoted(s) => Some(s.as_str()),
            Self::LParen | Self::RParen => None,
        }
    }
}

#[derive(Debug, Clone)]
pub(super) enum SearchExpr {
    All,
    FlagPresent(&'static str),
    FlagAbsent(&'static str),
    New,
    UidSet(String),
    SeqSet(String),
    Header { field: String, needle: String },
    Subject(String),
    From(String),
    To(String),
    Cc(String),
    Body(String),
    Text(String),
    Not(Box<SearchExpr>),
    Or(Box<SearchExpr>, Box<SearchExpr>),
    And(Vec<SearchExpr>),
}

pub(super) fn tokenize_search_args(s: &str) -> Vec<SearchToken> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();

    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '(' {
            chars.next();
            out.push(SearchToken::LParen);
            continue;
        }
        if c == ')' {
            chars.next();
            out.push(SearchToken::RParen);
            continue;
        }
        if c == '"' {
            chars.next();
            let mut val = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        val.push(esc);
                    }
                } else if ch == '"' {
                    break;
                } else {
                    val.push(ch);
                }
            }
            out.push(SearchToken::Quoted(val));
        } else {
            let mut val = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() || ch == '(' || ch == ')' {
                    break;
                }
                val.push(ch);
                chars.next();
            }
            out.push(SearchToken::Atom(val));
        }
    }
    out
}

pub(super) fn parse_search_criteria(raw: &str) -> Result<SearchExpr, &'static str> {
    let tokens = tokenize_search_args(raw);
    let mut idx = 0usize;
    if let Some(SearchToken::Atom(first)) = tokens.first()
        && first.eq_ignore_ascii_case("CHARSET")
    {
        idx = 2.min(tokens.len());
    }
    let mut exprs = Vec::new();
    while idx < tokens.len() {
        if matches!(tokens[idx], SearchToken::RParen) {
            idx += 1;
            continue;
        }
        exprs.push(parse_single_search_expr(&tokens, &mut idx, 0)?);
    }
    if exprs.is_empty() {
        Ok(SearchExpr::All)
    } else if exprs.len() == 1 {
        Ok(exprs.pop().unwrap_or(SearchExpr::All))
    } else {
        Ok(SearchExpr::And(exprs))
    }
}

pub(super) fn take_search_string(tokens: &[SearchToken], idx: &mut usize) -> String {
    if *idx < tokens.len() {
        let s = tokens[*idx].as_str().unwrap_or("").to_string();
        *idx += 1;
        s
    } else {
        String::new()
    }
}

pub(super) fn looks_like_sequence_set_atom(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b',' | b':' | b'*'))
        && s.bytes().any(|b| b.is_ascii_digit() || b == b'*')
}

pub(super) fn parse_single_search_expr(
    tokens: &[SearchToken],
    idx: &mut usize,
    depth: usize,
) -> Result<SearchExpr, &'static str> {
    if depth > MAX_SEARCH_DEPTH {
        return Err("search_depth_exceeded");
    }
    if *idx >= tokens.len() {
        return Ok(SearchExpr::All);
    }
    match &tokens[*idx] {
        SearchToken::LParen => {
            *idx += 1;
            let mut group = Vec::new();
            while *idx < tokens.len() {
                if matches!(tokens[*idx], SearchToken::RParen) {
                    *idx += 1;
                    break;
                }
                group.push(parse_single_search_expr(tokens, idx, depth + 1)?);
            }
            Ok(SearchExpr::And(group))
        }
        SearchToken::RParen => {
            *idx += 1;
            Ok(SearchExpr::All)
        }
        SearchToken::Quoted(q) => {
            let val = q.clone();
            *idx += 1;
            Ok(SearchExpr::Text(val))
        }
        SearchToken::Atom(atom) => {
            let upper = atom.to_ascii_uppercase();
            *idx += 1;
            let expr = match upper.as_str() {
                "ALL" => SearchExpr::All,
                "SEEN" => SearchExpr::FlagPresent("\\Seen"),
                "UNSEEN" => SearchExpr::FlagAbsent("\\Seen"),
                "DELETED" => SearchExpr::FlagPresent("\\Deleted"),
                "UNDELETED" => SearchExpr::FlagAbsent("\\Deleted"),
                "FLAGGED" => SearchExpr::FlagPresent("\\Flagged"),
                "UNFLAGGED" => SearchExpr::FlagAbsent("\\Flagged"),
                "ANSWERED" => SearchExpr::FlagPresent("\\Answered"),
                "UNANSWERED" => SearchExpr::FlagAbsent("\\Answered"),
                "DRAFT" => SearchExpr::FlagPresent("\\Draft"),
                "UNDRAFT" => SearchExpr::FlagAbsent("\\Draft"),
                "RECENT" => SearchExpr::FlagPresent("\\Recent"),
                "OLD" => SearchExpr::FlagAbsent("\\Recent"),
                "NEW" => SearchExpr::New,
                "UID" => SearchExpr::UidSet(take_search_string(tokens, idx)),
                "HEADER" => {
                    let field = take_search_string(tokens, idx);
                    let needle = take_search_string(tokens, idx);
                    SearchExpr::Header { field, needle }
                }
                "SUBJECT" => SearchExpr::Subject(take_search_string(tokens, idx)),
                "FROM" => SearchExpr::From(take_search_string(tokens, idx)),
                "TO" => SearchExpr::To(take_search_string(tokens, idx)),
                "CC" => SearchExpr::Cc(take_search_string(tokens, idx)),
                "BODY" => SearchExpr::Body(take_search_string(tokens, idx)),
                "TEXT" => SearchExpr::Text(take_search_string(tokens, idx)),
                "NOT" => {
                    SearchExpr::Not(Box::new(parse_single_search_expr(tokens, idx, depth + 1)?))
                }
                "OR" => {
                    let lhs = parse_single_search_expr(tokens, idx, depth + 1)?;
                    let rhs = parse_single_search_expr(tokens, idx, depth + 1)?;
                    SearchExpr::Or(Box::new(lhs), Box::new(rhs))
                }
                "KEYWORD" => {
                    let kw = take_search_string(tokens, idx);
                    if kw.eq_ignore_ascii_case("\\Seen") {
                        SearchExpr::FlagPresent("\\Seen")
                    } else if kw.eq_ignore_ascii_case("\\Flagged") {
                        SearchExpr::FlagPresent("\\Flagged")
                    } else if kw.eq_ignore_ascii_case("\\Deleted") {
                        SearchExpr::FlagPresent("\\Deleted")
                    } else {
                        SearchExpr::All
                    }
                }
                "UNKEYWORD" => {
                    let _ = take_search_string(tokens, idx);
                    SearchExpr::All
                }
                "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE" | "LARGER"
                | "SMALLER" | "BCC" => {
                    let _ = take_search_string(tokens, idx);
                    SearchExpr::All
                }
                _ if looks_like_sequence_set_atom(atom) => SearchExpr::SeqSet(atom.clone()),
                _ => SearchExpr::All,
            };
            Ok(expr)
        }
    }
}

pub(super) fn contains_ascii_case_insensitive(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.to_lowercase().contains(&needle.to_lowercase())
}

pub(super) fn unfolded_rfc822_headers(msg: &StoredMessage) -> Vec<(String, String)> {
    let raw_bytes = msg.rfc822_headers();
    let raw = String::from_utf8_lossy(&raw_bytes);
    let mut lines_out: Vec<String> = Vec::new();
    for line in raw.lines() {
        let clean = line.trim_end_matches('\r');
        if clean.is_empty() {
            break;
        }
        if (clean.starts_with(' ') || clean.starts_with('\t')) && !lines_out.is_empty() {
            if let Some(last) = lines_out.last_mut() {
                last.push(' ');
                last.push_str(clean.trim());
            }
        } else {
            lines_out.push(clean.to_string());
        }
    }
    let mut pairs = Vec::new();
    for hdr in lines_out {
        if let Some((name, val)) = hdr.split_once(':') {
            pairs.push((name.trim().to_string(), val.trim().to_string()));
        }
    }
    pairs
}

pub(super) fn search_expr_needs_body(expr: &SearchExpr, depth: usize) -> bool {
    if depth > MAX_SEARCH_DEPTH {
        return true;
    }
    match expr {
        SearchExpr::Body(_) | SearchExpr::Text(_) => true,
        SearchExpr::Not(inner) => search_expr_needs_body(inner, depth + 1),
        SearchExpr::Or(lhs, rhs) => {
            search_expr_needs_body(lhs, depth + 1) || search_expr_needs_body(rhs, depth + 1)
        }
        SearchExpr::And(items) => items
            .iter()
            .any(|item| search_expr_needs_body(item, depth + 1)),
        _ => false,
    }
}

pub(super) fn eval_search_expr(
    expr: &SearchExpr,
    msg: &StoredMessage,
    max_uid: u32,
    max_seq: u32,
    depth: usize,
) -> bool {
    if depth > MAX_SEARCH_DEPTH {
        return false;
    }
    match expr {
        SearchExpr::All => true,
        SearchExpr::FlagPresent(f) => msg.flags.contains(*f),
        SearchExpr::FlagAbsent(f) => !msg.flags.contains(*f),
        SearchExpr::New => msg.flags.contains("\\Recent") && !msg.flags.contains("\\Seen"),
        SearchExpr::UidSet(set_str) => matches_sequence_set(msg.uid, set_str, max_uid),
        SearchExpr::SeqSet(set_str) => matches_sequence_set(msg.sequence, set_str, max_seq),
        SearchExpr::Header { field, needle } => {
            let hdrs = unfolded_rfc822_headers(msg);
            hdrs.iter().any(|(k, v)| {
                k.eq_ignore_ascii_case(field) && contains_ascii_case_insensitive(v, needle)
            })
        }
        SearchExpr::Subject(needle) => {
            contains_ascii_case_insensitive(&msg.subject, needle)
                || unfolded_rfc822_headers(msg).iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("Subject") && contains_ascii_case_insensitive(v, needle)
                })
        }
        SearchExpr::From(needle) => {
            contains_ascii_case_insensitive(&msg.from, needle)
                || unfolded_rfc822_headers(msg).iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("From") && contains_ascii_case_insensitive(v, needle)
                })
        }
        SearchExpr::To(needle) => {
            contains_ascii_case_insensitive(&msg.to, needle)
                || unfolded_rfc822_headers(msg).iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("To") && contains_ascii_case_insensitive(v, needle)
                })
        }
        SearchExpr::Cc(needle) => {
            msg.cc
                .as_deref()
                .filter(|cc| !crate::vault::is_placeholder_recipients(cc))
                .is_some_and(|cc| contains_ascii_case_insensitive(cc, needle))
                || unfolded_rfc822_headers(msg).iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("Cc") && contains_ascii_case_insensitive(v, needle)
                })
        }
        SearchExpr::Body(needle) => {
            contains_ascii_case_insensitive(&msg.body_plaintext, needle)
                || msg
                    .body_html
                    .as_deref()
                    .is_some_and(|h| contains_ascii_case_insensitive(h, needle))
        }
        SearchExpr::Text(needle) => {
            let full = String::from_utf8_lossy(&msg.to_rfc822()).into_owned();
            contains_ascii_case_insensitive(&full, needle)
        }
        SearchExpr::Not(inner) => !eval_search_expr(inner, msg, max_uid, max_seq, depth + 1),
        SearchExpr::Or(lhs, rhs) => {
            eval_search_expr(lhs, msg, max_uid, max_seq, depth + 1)
                || eval_search_expr(rhs, msg, max_uid, max_seq, depth + 1)
        }
        SearchExpr::And(items) => items
            .iter()
            .all(|item| eval_search_expr(item, msg, max_uid, max_seq, depth + 1)),
    }
}

pub(super) fn split_first_word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if s.is_empty() {
        return None;
    }
    if let Some(idx) = s.find(char::is_whitespace) {
        Some((&s[..idx], s[idx..].trim_start()))
    } else {
        Some((s, ""))
    }
}

pub(super) fn tokenize_imap_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = s.chars().peekable();

    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        if c == '"' {
            chars.next();
            let mut val = String::new();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(esc) = chars.next() {
                        val.push(esc);
                    }
                } else if ch == '"' {
                    break;
                } else {
                    val.push(ch);
                }
            }
            out.push(val);
        } else {
            let mut val = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                val.push(ch);
                chars.next();
            }
            out.push(val);
        }
    }
    out
}

pub(super) fn split_mailbox_and_rest(s: &str) -> (String, String) {
    let s = s.trim();
    if let Some(stripped) = s.strip_prefix('"') {
        let mut name = String::new();
        let mut chars = stripped.char_indices();
        let mut rest_start = stripped.len();
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                if let Some((_idx2, esc)) = chars.next() {
                    name.push(esc);
                }
            } else if ch == '"' {
                rest_start = idx + 1;
                break;
            } else {
                name.push(ch);
            }
        }
        let rest = if rest_start < stripped.len() {
            stripped[rest_start..].trim().to_string()
        } else {
            String::new()
        };
        (name, rest)
    } else if let Some((first, rest)) = split_first_word(s) {
        (first.to_string(), rest.to_string())
    } else {
        (String::new(), String::new())
    }
}

pub(super) fn matches_imap_pattern(folder: &str, pattern: &str) -> bool {
    if pattern == "*" || pattern == "%" {
        return true;
    }
    let f_low = folder.to_ascii_lowercase();
    let p_low = pattern.to_ascii_lowercase();
    if let Some(prefix) = p_low.strip_suffix('*') {
        f_low.starts_with(prefix)
    } else if let Some(prefix) = p_low.strip_suffix('%') {
        f_low.starts_with(prefix)
    } else {
        f_low == p_low
    }
}

pub(super) fn matches_sequence_set(num: u32, set_str: &str, max_val: u32) -> bool {
    for part in set_str.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once(':') {
            let s = if start_s == "*" {
                max_val
            } else {
                start_s.parse::<u32>().unwrap_or(0)
            };
            let e = if end_s == "*" {
                max_val
            } else {
                end_s.parse::<u32>().unwrap_or(u32::MAX)
            };
            let (low, high) = if s <= e { (s, e) } else { (e, s) };
            if num >= low && num <= high {
                return true;
            }
        } else if part == "*" {
            if num == max_val {
                return true;
            }
        } else if let Ok(exact) = part.parse::<u32>()
            && num == exact
        {
            return true;
        }
    }
    false
}

pub(super) fn parse_flag_list(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_start_matches('(').trim_end_matches(')');
    trimmed
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

pub(super) fn format_flags(flags: &HashSet<String>) -> String {
    let mut sorted: Vec<&str> = flags
        .iter()
        .map(|s| s.as_str())
        .filter(|s| is_valid_imap_flag(s))
        .collect();
    sorted.sort_unstable();
    sorted.join(" ")
}

pub(super) fn escape_imap_str(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect::<String>()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

pub(super) fn decode_sasl_plain_user_and_password(b64: &str) -> (Option<String>, Option<String>) {
    let Ok(mut bytes) = BASE64_STANDARD.decode(b64.trim()) else {
        return (None, None);
    };
    let res = {
        let parts: Vec<&[u8]> = bytes.split(|&b| b == 0).collect();
        if parts.len() >= 3 {
            (
                String::from_utf8(parts[1].to_vec()).ok(),
                String::from_utf8(parts[2].to_vec()).ok(),
            )
        } else if parts.len() == 2 {
            (
                String::from_utf8(parts[0].to_vec()).ok(),
                String::from_utf8(parts[1].to_vec()).ok(),
            )
        } else {
            (None, None)
        }
    };
    zeroize::Zeroize::zeroize(&mut bytes);
    res
}

#[cfg(test)]
pub(super) fn decode_sasl_plain_password(b64: &str) -> Option<String> {
    decode_sasl_plain_user_and_password(b64).1
}
