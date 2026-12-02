use super::*;

pub(super) struct ParsedDavPath {
    pub(super) file_path: String,
    pub(super) col_path: String,
    pub(super) had_trailing_slash: bool,
}

pub(super) fn parse_dav_path(raw: &str) -> Option<ParsedDavPath> {
    let trimmed = raw.trim();
    let without_scheme = if let Some(idx) = trimmed.find("://") {
        let rest = &trimmed[idx + 3..];
        match rest.find('/') {
            Some(slash) => &rest[slash..],
            None => "/",
        }
    } else {
        trimmed
    };

    let no_query = without_scheme.split(['?', '#']).next().unwrap_or("/");
    let decoded = percent_decode_utf8(no_query)?;
    if decoded.contains('\0') {
        return None;
    }

    let had_trailing_slash = decoded.ends_with('/');
    let mut segments = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segments.push(seg);
    }

    if segments.is_empty() {
        return Some(ParsedDavPath {
            file_path: "/".to_string(),
            col_path: "/".to_string(),
            had_trailing_slash: true,
        });
    }

    let joined = format!("/{}", segments.join("/"));
    let col_path = format!("{joined}/");
    Some(ParsedDavPath {
        file_path: joined,
        col_path,
        had_trailing_slash,
    })
}

pub(super) fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

pub(super) fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(super) fn encode_href_for_xml(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b <= 0x20 || b == b'%' || b >= 0x7f {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push(b as char);
        }
    }
    out
}

pub(super) fn parent_collection(col_path: &str) -> String {
    let trimmed = col_path.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some(("", _)) | None => "/".to_string(),
        Some((parent, _)) => format!("{parent}/"),
    }
}

pub(super) fn is_protected_root_collection(col_path: &str) -> bool {
    matches!(
        col_path,
        "/" | "/files/"
            | "/engram/"
            | "/calendars/"
            | "/calendars/default/"
            | "/contacts/"
            | "/contacts/default/"
            | "/principals/"
            | "/principals/default/"
    )
}

pub(super) fn compute_etag(bytes: &[u8]) -> String {
    let mut hasher = Hasher::new();
    hasher.update(bytes);
    let digest_hex = hasher.finalize().to_hex().to_string();
    format!("\"{}\"", &digest_hex[..16])
}

pub(super) fn collection_resource_type(col_href: &str) -> &'static str {
    if col_href.starts_with("/principals/") && col_href != "/principals/" {
        "<D:collection/><D:principal/>"
    } else if col_href.starts_with("/calendars/") && col_href != "/calendars/" {
        "<D:collection/><C:calendar/>"
    } else if (col_href.starts_with("/contacts/") && col_href != "/contacts/")
        || (col_href.starts_with("/addressbooks/") && col_href != "/addressbooks/")
    {
        "<D:collection/><CARD:addressbook/>"
    } else {
        "<D:collection/>"
    }
}

pub(super) fn compute_collection_ctag(col_href: &str, vault: &VaultStore) -> String {
    let mut hasher = Hasher::new();
    hasher.update(col_href.as_bytes());
    hasher.update(&[0]);
    for (item_path, item) in &vault.webdav_items {
        if item_path.starts_with(col_href) {
            hasher.update(item_path.as_bytes());
            hasher.update(b":");
            hasher.update(item.etag.as_bytes());
            hasher.update(&[0]);
        }
    }
    let hex = hasher.finalize().to_hex().to_string();
    format!("ctag-{}", &hex[..16])
}

pub(super) fn compute_collection_sync_token(col_href: &str, vault: &VaultStore) -> String {
    let ctag = compute_collection_ctag(col_href, vault);
    format!("data:,{ctag}-r{}", vault.webdav_sync_rev())
}

pub(super) fn parse_sync_token_rev(token: &str) -> Option<u64> {
    let (_, rev_str) = token.trim().rsplit_once("-r")?;
    rev_str.parse::<u64>().ok()
}

pub(super) fn collection_display_name<'a>(col_href: &'a str, vault: &'a VaultStore) -> &'a str {
    if let Some(custom) = vault
        .get_webdav_collection_props(col_href)
        .and_then(|p| p.displayname.as_deref())
        .filter(|s| !s.trim().is_empty())
    {
        return custom;
    }
    match col_href {
        "/calendars/default/" => "Elektrine Calendar",
        "/contacts/default/" | "/addressbooks/default/" | "/addressbooks/contacts/" => {
            "Elektrine Contacts"
        }
        _ => col_href
            .trim_matches('/')
            .rsplit('/')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("root"),
    }
}

pub(super) fn collection_extra_props(
    col_href: &str,
    escaped_prefix: &str,
    vault: &VaultStore,
) -> String {
    if col_href.starts_with("/files/") || col_href.starts_with("/engram/") {
        return String::from(
            "                  <D:current-user-privilege-set><D:privilege><D:all/></D:privilege><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege><D:privilege><D:write-properties/></D:privilege><D:privilege><D:write-content/></D:privilege><D:privilege><D:bind/></D:privilege><D:privilege><D:unbind/></D:privilege></D:current-user-privilege-set>\n",
        );
    }
    let mut extra = format!(
        "                  <D:principal-URL><D:href>{escaped_prefix}/principals/default/</D:href></D:principal-URL>\n\
                          <D:current-user-principal><D:href>{escaped_prefix}/principals/default/</D:href></D:current-user-principal>\n\
                          <D:owner><D:href>{escaped_prefix}/principals/default/</D:href></D:owner>\n\
                          <C:calendar-home-set><D:href>{escaped_prefix}/calendars/</D:href></C:calendar-home-set>\n\
                          <CARD:addressbook-home-set><D:href>{escaped_prefix}/contacts/</D:href></CARD:addressbook-home-set>\n\
                          <D:current-user-privilege-set><D:privilege><D:all/></D:privilege><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege><D:privilege><D:write-properties/></D:privilege><D:privilege><D:write-content/></D:privilege><D:privilege><D:bind/></D:privilege><D:privilege><D:unbind/></D:privilege></D:current-user-privilege-set>\n"
    );
    if col_href.starts_with("/principals/") && col_href != "/principals/" {
        extra.push_str(&format!(
            "                  <C:calendar-user-address-set><D:href>{escaped_prefix}/principals/default/</D:href></C:calendar-user-address-set>\n"
        ));
    } else if col_href.starts_with("/calendars/") && col_href != "/calendars/" {
        let ctag = xml_escape(&compute_collection_ctag(col_href, vault));
        let sync_token = xml_escape(&compute_collection_sync_token(col_href, vault));
        let cal_color = xml_escape(
            vault
                .get_webdav_collection_props(col_href)
                .and_then(|p| p.calendar_color.as_deref())
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("#1f5f99FF"),
        );
        extra.push_str(&format!(
            "                  <C:supported-calendar-component-set><C:comp name=\"VEVENT\"/></C:supported-calendar-component-set>\n\
                              <APPLE:calendar-color xmlns:APPLE=\"http://apple.com/ns/ical/\">{cal_color}</APPLE:calendar-color>\n\
                              <CS:getctag>{ctag}</CS:getctag>\n\
                              <D:sync-token>{sync_token}</D:sync-token>\n"
        ));
    } else if (col_href.starts_with("/contacts/") && col_href != "/contacts/")
        || (col_href.starts_with("/addressbooks/") && col_href != "/addressbooks/")
    {
        let ctag = xml_escape(&compute_collection_ctag(col_href, vault));
        let sync_token = xml_escape(&compute_collection_sync_token(col_href, vault));
        extra.push_str(&format!(
            "                  <CS:getctag>{ctag}</CS:getctag>\n\
                              <D:sync-token>{sync_token}</D:sync-token>\n"
        ));
    }
    extra
}

pub(super) fn is_syncable_dav_item_path(path: &str) -> bool {
    let valid_prefix = path.starts_with("/calendars/")
        || path.starts_with("/contacts/")
        || path.starts_with("/addressbooks/")
        || path.starts_with("/files/")
        || path.starts_with("/engram/");
    if !valid_prefix {
        return false;
    }
    let leaf = path.rsplit('/').next().unwrap_or("");
    if leaf.is_empty()
        || leaf == ".DS_Store"
        || leaf.starts_with("._")
        || leaf.eq_ignore_ascii_case("desktop.ini")
        || leaf.eq_ignore_ascii_case("thumbs.db")
    {
        return false;
    }
    true
}

pub(super) fn strip_any_dav_capability_prefix(raw: &str) -> String {
    let trimmed = raw.trim();
    let path_and_query = if let Some(idx) = trimmed.find("://") {
        let rest = &trimmed[idx + 3..];
        match rest.find('/') {
            Some(slash) => &rest[slash..],
            None => "/",
        }
    } else {
        trimmed
    };

    let path_only = path_and_query.split(['?', '#']).next().unwrap_or("/");
    if let Some(after_dav) = path_only.strip_prefix("/dav-") {
        match after_dav.find('/') {
            Some(slash) => after_dav[slash..].to_string(),
            None => "/".to_string(),
        }
    } else {
        path_only.to_string()
    }
}

pub(super) fn is_unsupported_vtodo_only(body: &[u8]) -> bool {
    let text = String::from_utf8_lossy(body).to_ascii_uppercase();
    text.contains("BEGIN:VTODO") && !text.contains("BEGIN:VEVENT")
}

pub(super) fn is_vtodo_only_comp_filter(lower_xml: &str) -> bool {
    let asks_vtodo = lower_xml.contains("name=\"vtodo\"") || lower_xml.contains("name='vtodo'");
    let asks_vevent = lower_xml.contains("name=\"vevent\"") || lower_xml.contains("name='vevent'");
    asks_vtodo && !asks_vevent
}

pub(super) fn check_dav_preconditions(
    headers: &std::collections::HashMap<String, String>,
    existing_etag: Option<&str>,
) -> bool {
    if let Some(if_match) = headers.get("if-match") {
        let trimmed = if_match.trim();
        if trimmed == "*" {
            if existing_etag.is_none() {
                return false;
            }
        } else {
            let Some(cur) = existing_etag else {
                return false;
            };
            let matched = trimmed.split(',').any(|tok| {
                let candidate = tok.trim().strip_prefix("W/").unwrap_or(tok.trim()).trim();
                candidate == cur || candidate.trim_matches('"') == cur.trim_matches('"')
            });
            if !matched {
                return false;
            }
        }
    }

    if let Some(if_none_match) = headers.get("if-none-match") {
        let trimmed = if_none_match.trim();
        if trimmed == "*" {
            if existing_etag.is_some() {
                return false;
            }
        } else if let Some(cur) = existing_etag {
            let matched = trimmed.split(',').any(|tok| {
                let candidate = tok.trim().strip_prefix("W/").unwrap_or(tok.trim()).trim();
                candidate == cur || candidate.trim_matches('"') == cur.trim_matches('"')
            });
            if matched {
                return false;
            }
        }
    }

    true
}

pub(super) fn sanitize_dav_content_type(path: &str, raw_ct: &str) -> String {
    let media_type = raw_ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if path == "/calendars" || path.starts_with("/calendars/") {
        return match media_type.as_str() {
            "text/calendar" => "text/calendar; charset=utf-8".to_string(),
            "text/plain" => "text/plain; charset=utf-8".to_string(),
            _ => "text/calendar; charset=utf-8".to_string(),
        };
    }
    if path == "/contacts"
        || path.starts_with("/contacts/")
        || path == "/addressbooks"
        || path.starts_with("/addressbooks/")
    {
        return match media_type.as_str() {
            "text/vcard" | "text/x-vcard" => "text/vcard; charset=utf-8".to_string(),
            "text/plain" => "text/plain; charset=utf-8".to_string(),
            _ => "text/vcard; charset=utf-8".to_string(),
        };
    }
    raw_ct.to_string()
}

pub(super) fn infer_content_type(path: &str) -> String {
    let ext = path
        .rsplit('/')
        .next()
        .and_then(|leaf| leaf.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "ics" => "text/calendar; charset=utf-8",
        "vcf" => "text/vcard; charset=utf-8",
        "md" => "text/markdown; charset=utf-8",
        "txt" | "log" => "text/plain; charset=utf-8",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "json" => "application/json",
        "xml" => "application/xml",
        "pdf" => "application/pdf",
        "jpg" | "jpeg" => "image/jpeg",
        "png" => "image/png",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "m4a" => "audio/mp4",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "tar" => "application/x-tar",
        _ => "application/octet-stream",
    }
    .to_string()
}
