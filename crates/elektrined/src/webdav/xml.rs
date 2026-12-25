use super::*;

pub(super) fn build_propfind_xml(
    mount_prefix: &str,
    file_path: &str,
    col_href: &str,
    had_trailing_slash: bool,
    depth: &str,
    vault: &VaultStore,
) -> Option<String> {
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:CARD=\"urn:ietf:params:xml:ns:carddav\" xmlns:CS=\"http://calendarserver.org/ns/\">\n",
    );

    if let Some(item) = vault.get_webdav_item(file_path) {
        let content_len = vault.webdav_payload_len(&item.path).unwrap_or(item.data.len());
        append_item_response(&mut xml, mount_prefix, item, content_len);
        xml.push_str("</D:multistatus>\n");
        return Some(xml);
    }

    let is_dynamic_dav_col = had_trailing_slash
        && (col_href.starts_with("/calendars/")
            || col_href.starts_with("/contacts/")
            || col_href.starts_with("/principals/"));
    if !vault.webdav_collections.contains(col_href) && !is_dynamic_dav_col {
        return None;
    }

    let resource_type = collection_resource_type(col_href);
    let display_name = collection_display_name(col_href, vault);

    let full_col_href = format!("{mount_prefix}{col_href}");
    let escaped_col_href = xml_escape(&encode_href_for_xml(&full_col_href));
    let escaped_display_name = xml_escape(display_name);
    let escaped_prefix = xml_escape(mount_prefix);
    let now_mod = utc_http_date();
    let extra_props = collection_extra_props(col_href, &escaped_prefix, vault);

    xml.push_str(&format!(
        "  <D:response>\n\
             <D:href>{escaped_col_href}</D:href>\n\
             <D:propstat>\n\
               <D:prop>\n\
                 <D:displayname>{escaped_display_name}</D:displayname>\n\
                 <D:resourcetype>{resource_type}</D:resourcetype>\n\
                 <D:creationdate>2026-01-01T00:00:00Z</D:creationdate>\n\
                 <D:getlastmodified>{}</D:getlastmodified>\n\
{extra_props}\
               </D:prop>\n\
               <D:status>HTTP/1.1 200 OK</D:status>\n\
             </D:propstat>\n\
           </D:response>\n",
        xml_escape(&now_mod),
    ));

    if depth != "0" {
        for sub in &vault.webdav_collections {
            if sub != col_href && sub.starts_with(col_href) {
                let rem = sub[col_href.len()..].trim_end_matches('/');
                if !rem.is_empty() && !rem.contains('/') && sub != "/principals/" {
                    append_collection_stub(
                        &mut xml,
                        mount_prefix,
                        sub,
                        collection_resource_type(sub),
                        &now_mod,
                        vault,
                    );
                }
            }
        }

        for (item_path, item) in &vault.webdav_items {
            if let Some(remainder) = item_path.strip_prefix(col_href)
                && !remainder.is_empty()
                && !remainder.contains('/')
            {
                let content_len = vault.webdav_payload_len(&item.path).unwrap_or(item.data.len());
                append_item_response(&mut xml, mount_prefix, item, content_len);
            }
        }
    }

    xml.push_str("</D:multistatus>\n");
    Some(xml)
}

pub(super) fn append_collection_stub(
    xml: &mut String,
    mount_prefix: &str,
    href: &str,
    res_type: &str,
    now_mod: &str,
    vault: &VaultStore,
) {
    let name = collection_display_name(href, vault);
    let full_href = format!("{mount_prefix}{href}");
    let escaped_href = xml_escape(&encode_href_for_xml(&full_href));
    let escaped_name = xml_escape(name);
    let escaped_prefix = xml_escape(mount_prefix);
    let extra_props = collection_extra_props(href, &escaped_prefix, vault);
    xml.push_str(&format!(
        "  <D:response>\n\
             <D:href>{escaped_href}</D:href>\n\
             <D:propstat>\n\
               <D:prop>\n\
                 <D:displayname>{escaped_name}</D:displayname>\n\
                 <D:resourcetype>{res_type}</D:resourcetype>\n\
                 <D:creationdate>2026-01-01T00:00:00Z</D:creationdate>\n\
                 <D:getlastmodified>{}</D:getlastmodified>\n\
{extra_props}\
               </D:prop>\n\
               <D:status>HTTP/1.1 200 OK</D:status>\n\
             </D:propstat>\n\
           </D:response>\n",
        xml_escape(now_mod),
    ));
}

pub(super) fn append_item_response(
    xml: &mut String,
    mount_prefix: &str,
    item: &WebDavItem,
    content_len: usize,
) {
    let name = item.path.rsplit('/').next().unwrap_or(&item.path);
    let full_href = format!("{mount_prefix}{}", item.path);
    xml.push_str(&format!(
        "  <D:response>\n\
             <D:href>{}</D:href>\n\
             <D:propstat>\n\
               <D:prop>\n\
                 <D:displayname>{}</D:displayname>\n\
                 <D:resourcetype/>\n\
                 <D:creationdate>2026-01-01T00:00:00Z</D:creationdate>\n\
                 <D:getcontentlength>{}</D:getcontentlength>\n\
                 <D:getcontenttype>{}</D:getcontenttype>\n\
                 <D:getetag>{}</D:getetag>\n\
                 <D:getlastmodified>{}</D:getlastmodified>\n\
               </D:prop>\n\
               <D:status>HTTP/1.1 200 OK</D:status>\n\
             </D:propstat>\n\
           </D:response>\n",
        xml_escape(&encode_href_for_xml(&full_href)),
        xml_escape(name),
        content_len,
        xml_escape(&item.content_type),
        xml_escape(&item.etag),
        xml_escape(&item.modified_at),
    ));
}

pub(super) fn build_lock_xml(href: &str, token_uri: &str) -> String {
    let esc_href = xml_escape(&encode_href_for_xml(href));
    let esc_tok = xml_escape(token_uri);
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:prop xmlns:D=\"DAV:\">\n\
           <D:lockdiscovery>\n\
             <D:activelock>\n\
               <D:locktype><D:write/></D:locktype>\n\
               <D:lockscope><D:exclusive/></D:lockscope>\n\
               <D:depth>infinity</D:depth>\n\
               <D:timeout>Second-3600</D:timeout>\n\
               <D:locktoken><D:href>{esc_tok}</D:href></D:locktoken>\n\
               <D:lockroot><D:href>{esc_href}</D:href></D:lockroot>\n\
             </D:activelock>\n\
           </D:lockdiscovery>\n\
         </D:prop>\n"
    )
}

pub(super) async fn write_dav_head_response(
    socket: &mut TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    content_len: usize,
    keep_alive: bool,
) -> Result<(), String> {
    let len_str = content_len.to_string();
    let mut hdrs = Vec::with_capacity(extra_headers.len() + 1);
    hdrs.extend_from_slice(extra_headers);
    hdrs.push(("Content-Length", &len_str));
    write_http_response_keepalive(socket, status, &hdrs, &[], keep_alive).await
}

pub(super) async fn write_dav_response(
    socket: &mut TcpStream,
    is_head: bool,
    status: &str,
    extra_headers: &[(&str, &str)],
    representation_body: &[u8],
    keep_alive: bool,
) -> Result<(), String> {
    if is_head {
        let len_str = representation_body.len().to_string();
        let mut hdrs = Vec::with_capacity(extra_headers.len() + 1);
        hdrs.extend_from_slice(extra_headers);
        hdrs.push(("Content-Length", &len_str));
        write_http_response_keepalive(socket, status, &hdrs, &[], keep_alive).await
    } else {
        write_http_response_keepalive(
            socket,
            status,
            extra_headers,
            representation_body,
            keep_alive,
        )
        .await
    }
}

pub(super) fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

pub(super) fn extract_xml_tag_values(body_xml: &str, target_local_name: &str) -> Vec<String> {
    let mut values = Vec::new();
    let bytes = body_xml.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(rel_lt) = body_xml[i..].find('<') else {
            break;
        };
        let tag_start = i + rel_lt;
        let Some(rel_gt) = body_xml[tag_start + 1..].find('>') else {
            break;
        };
        let tag_end = tag_start + 1 + rel_gt;
        let tag_inner = body_xml[tag_start + 1..tag_end].trim();

        if tag_inner.starts_with('/')
            || tag_inner.starts_with('!')
            || tag_inner.starts_with('?')
            || tag_inner.ends_with('/')
        {
            i = tag_end + 1;
            continue;
        }

        let name_tok = tag_inner.split_whitespace().next().unwrap_or("");
        let local_name = name_tok.rsplit(':').next().unwrap_or(name_tok);
        if !local_name.eq_ignore_ascii_case(target_local_name) {
            i = tag_end + 1;
            continue;
        }

        let content_start = tag_end + 1;
        let mut cursor = content_start;
        let mut close_pos = None;
        while cursor < bytes.len() {
            let Some(rel_close_lt) = body_xml[cursor..].find("</") else {
                break;
            };
            let cand_lt = cursor + rel_close_lt;
            let Some(rel_close_gt) = body_xml[cand_lt + 2..].find('>') else {
                break;
            };
            let close_name = body_xml[cand_lt + 2..cand_lt + 2 + rel_close_gt].trim();
            let close_local = close_name.rsplit(':').next().unwrap_or(close_name);
            if close_local.eq_ignore_ascii_case(target_local_name) {
                close_pos = Some((cand_lt, cand_lt + 2 + rel_close_gt + 1));
                break;
            }
            cursor = cand_lt + 2 + rel_close_gt + 1;
        }

        if let Some((content_end, next_idx)) = close_pos {
            let raw_val = xml_unescape(body_xml[content_start..content_end].trim());
            if !raw_val.is_empty() {
                values.push(raw_val);
            }
            i = next_idx;
        } else {
            i = tag_end + 1;
        }
    }

    values
}

pub(super) fn extract_xml_hrefs(body_xml: &str) -> Vec<String> {
    extract_xml_tag_values(body_xml, "href")
}

pub(super) fn format_report_item_response(
    mount_prefix: &str,
    item: &WebDavItem,
    vault: &VaultStore,
    is_cal: bool,
    is_card: bool,
    include_data: bool,
) -> String {
    let full_item_path = format!("{mount_prefix}{}", item.path);
    let data_prop = if include_data && (is_cal || is_card) {
        let payload = vault
            .unseal_webdav_payload(&item.path)
            .unwrap_or_else(|_| item.data.clone());
        let data_text = String::from_utf8_lossy(&payload);
        if is_cal {
            format!(
                "\n                 <C:calendar-data><![CDATA[{}]]></C:calendar-data>",
                cdata_safe(&data_text)
            )
        } else {
            format!(
                "\n                 <CARD:address-data><![CDATA[{}]]></CARD:address-data>",
                cdata_safe(&data_text)
            )
        }
    } else {
        String::new()
    };

    format!(
        "  <D:response>\n\
             <D:href>{}</D:href>\n\
             <D:propstat>\n\
               <D:prop>\n\
                 <D:getetag>{}</D:getetag>\n\
                 <D:getcontenttype>{}</D:getcontenttype>{data_prop}\n\
               </D:prop>\n\
               <D:status>HTTP/1.1 200 OK</D:status>\n\
             </D:propstat>\n\
           </D:response>\n",
        xml_escape(&encode_href_for_xml(&full_item_path)),
        xml_escape(&item.etag),
        xml_escape(&item.content_type),
    )
}

pub(super) fn build_report_xml(
    mount_prefix: &str,
    path: &str,
    col_path: &str,
    body_xml: &str,
    vault: &VaultStore,
) -> String {
    let lower_xml = body_xml.to_ascii_lowercase();
    let is_cal = path.starts_with("/calendars") || lower_xml.contains("calendar");
    let is_card = path.starts_with("/contacts")
        || path.starts_with("/addressbooks")
        || lower_xml.contains("addressbook");
    let is_multiget =
        lower_xml.contains("calendar-multiget") || lower_xml.contains("addressbook-multiget");
    let is_sync_collection = lower_xml.contains("sync-collection");
    let include_data = if is_sync_collection {
        lower_xml.contains("calendar-data") || lower_xml.contains("address-data")
    } else {
        true
    };

    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <D:multistatus xmlns:D=\"DAV:\" xmlns:C=\"urn:ietf:params:xml:ns:caldav\" xmlns:CARD=\"urn:ietf:params:xml:ns:carddav\">\n",
    );

    let effective_prefix = if col_path.starts_with("/addressbooks/") {
        "/contacts/default/".to_string()
    } else {
        col_path.to_string()
    };

    if is_sync_collection {
        let current_sync_token = compute_collection_sync_token(&effective_prefix, vault);
        let client_sync_token = extract_xml_tag_values(body_xml, "sync-token")
            .into_iter()
            .next()
            .filter(|s| !s.trim().is_empty());

        if client_sync_token.as_deref() != Some(current_sync_token.as_str()) {
            let delta_since_rev = client_sync_token
                .as_deref()
                .and_then(parse_sync_token_rev)
                .filter(|r| *r <= vault.webdav_sync_rev());

            for (item_path, item) in &vault.webdav_items {
                if !item_path.starts_with(&effective_prefix) {
                    continue;
                }
                if let Some(since_rev) = delta_since_rev
                    && vault.webdav_item_rev(item_path) <= since_rev
                {
                    continue;
                }
                xml.push_str(&format_report_item_response(
                    mount_prefix,
                    item,
                    vault,
                    is_cal,
                    is_card,
                    include_data,
                ));
            }

            if let Some(since_rev) = delta_since_rev {
                for deleted_path in vault.webdav_deleted_since(&effective_prefix, since_rev) {
                    let deleted_href = format!("{mount_prefix}{deleted_path}");
                    xml.push_str(&format!(
                        "  <D:response>\n\
                             <D:href>{}</D:href>\n\
                             <D:status>HTTP/1.1 404 Not Found</D:status>\n\
                           </D:response>\n",
                        xml_escape(&encode_href_for_xml(&deleted_href)),
                    ));
                }
            }
        }
        xml.push_str(&format!(
            "  <D:sync-token>{}</D:sync-token>\n</D:multistatus>\n",
            xml_escape(&current_sync_token)
        ));
        return xml;
    }

    if is_multiget {
        let requested_hrefs = extract_xml_hrefs(body_xml);
        let mut seen = std::collections::HashSet::new();
        for raw_href in requested_hrefs {
            let stripped = strip_any_dav_capability_prefix(&raw_href);
            let Some(parsed) = parse_dav_path(&stripped) else {
                continue;
            };
            let lookup_path = if let Some(rest) = parsed.file_path.strip_prefix("/addressbooks/") {
                let leaf = rest.rsplit('/').next().unwrap_or(rest);
                format!("/contacts/default/{leaf}")
            } else {
                parsed.file_path
            };
            if !seen.insert(lookup_path.clone()) {
                continue;
            }

            if lookup_path.starts_with(&effective_prefix)
                && let Some(item) = vault.get_webdav_item(&lookup_path)
            {
                xml.push_str(&format_report_item_response(
                    mount_prefix,
                    item,
                    vault,
                    is_cal,
                    is_card,
                    true,
                ));
            } else {
                let missing_href = format!("{mount_prefix}{lookup_path}");
                xml.push_str(&format!(
                    "  <D:response>\n\
                         <D:href>{}</D:href>\n\
                         <D:propstat>\n\
                           <D:prop/>\n\
                           <D:status>HTTP/1.1 404 Not Found</D:status>\n\
                         </D:propstat>\n\
                       </D:response>\n",
                    xml_escape(&encode_href_for_xml(&missing_href)),
                ));
            }
        }

        xml.push_str("</D:multistatus>\n");
        return xml;
    }

    if let Some(exact_item) = vault.get_webdav_item(path) {
        xml.push_str(&format_report_item_response(
            mount_prefix,
            exact_item,
            vault,
            is_cal,
            is_card,
            true,
        ));
        xml.push_str("</D:multistatus>\n");
        return xml;
    }

    if is_cal && is_vtodo_only_comp_filter(&lower_xml) {
        xml.push_str("</D:multistatus>\n");
        return xml;
    }

    let time_range = if is_cal {
        extract_time_range_attrs(body_xml)
    } else {
        None
    };

    for (item_path, item) in &vault.webdav_items {
        if !item_path.starts_with(&effective_prefix) {
            continue;
        }
        if let Some((ref range_start, ref range_end)) = time_range {
            let payload = vault
                .unseal_webdav_payload(item_path)
                .unwrap_or_else(|_| item.data.clone());
            if !ical_matches_time_range(
                &String::from_utf8_lossy(&payload),
                range_start.as_deref(),
                range_end.as_deref(),
            ) {
                continue;
            }
        }
        xml.push_str(&format_report_item_response(
            mount_prefix,
            item,
            vault,
            is_cal,
            is_card,
            true,
        ));
    }

    xml.push_str("</D:multistatus>\n");
    xml
}

pub(super) fn extract_xml_attr_value(tag_inner: &str, attr_name: &str) -> Option<String> {
    let lower = tag_inner.to_ascii_lowercase();
    let needle = format!("{attr_name}=");
    let mut cursor = 0usize;
    while let Some(rel) = lower[cursor..].find(&needle) {
        let idx = cursor + rel;
        let boundary_ok = idx == 0
            || tag_inner.as_bytes()[idx - 1].is_ascii_whitespace()
            || tag_inner.as_bytes()[idx - 1] == b':';
        if boundary_ok {
            let after_eq = tag_inner[idx + needle.len()..].trim_start();
            let quote = after_eq.as_bytes().first().copied()?;
            if quote == b'"' || quote == b'\'' {
                let rest = &after_eq[1..];
                let end = rest.find(quote as char)?;
                let val = xml_unescape(rest[..end].trim());
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
        cursor = idx + needle.len();
    }
    None
}

pub(super) fn normalize_ical_cmp_timestamp(raw: &str) -> Option<String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 14 {
        Some(digits[..14].to_string())
    } else if digits.len() >= 8 {
        Some(format!("{}000000", &digits[..8]))
    } else {
        None
    }
}

pub(super) fn extract_time_range_attrs(body_xml: &str) -> Option<(Option<String>, Option<String>)> {
    let mut i = 0usize;
    while let Some(rel_lt) = body_xml[i..].find('<') {
        let tag_start = i + rel_lt;
        let rel_gt = body_xml[tag_start + 1..].find('>')?;
        let tag_end = tag_start + 1 + rel_gt;
        let tag_inner = body_xml[tag_start + 1..tag_end].trim();
        let name_tok = tag_inner
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        let local_name = name_tok.rsplit(':').next().unwrap_or(name_tok);
        if local_name.eq_ignore_ascii_case("time-range") {
            let start = extract_xml_attr_value(tag_inner, "start")
                .and_then(|s| normalize_ical_cmp_timestamp(&s));
            let end = extract_xml_attr_value(tag_inner, "end")
                .and_then(|s| normalize_ical_cmp_timestamp(&s));
            if start.is_some() || end.is_some() {
                return Some((start, end));
            }
        }
        i = tag_end + 1;
    }
    None
}

pub(super) fn ical_matches_time_range(
    ical: &str,
    range_start: Option<&str>,
    range_end: Option<&str>,
) -> bool {
    let upper = ical.to_ascii_uppercase();
    if upper.contains("\nRRULE:")
        || upper.contains("\r\nRRULE:")
        || upper.contains("\nRDATE")
        || upper.contains("\r\nRDATE")
    {
        return true;
    }

    let mut in_vevent = false;
    let mut dtstart: Option<String> = None;
    let mut dtend: Option<String> = None;
    let mut all_day_start = false;

    for raw_line in ical.split('\n') {
        let line = raw_line.trim_end_matches('\r');
        let line_upper = line.to_ascii_uppercase();
        if line_upper == "BEGIN:VEVENT" {
            in_vevent = true;
            continue;
        }
        if line_upper == "END:VEVENT" {
            break;
        }
        if !in_vevent {
            continue;
        }
        if let Some((head, val)) = line.split_once(':') {
            let prop_name = head
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if prop_name == "DTSTART" {
                all_day_start =
                    head.to_ascii_uppercase().contains("VALUE=DATE") || val.trim().len() == 8;
                dtstart = normalize_ical_cmp_timestamp(val.trim());
            } else if prop_name == "DTEND" {
                dtend = normalize_ical_cmp_timestamp(val.trim());
            }
        }
    }

    let Some(ev_start) = dtstart else {
        return true;
    };
    let ev_end = dtend.unwrap_or_else(|| {
        if all_day_start && ev_start.len() >= 8 {
            format!("{}235959", &ev_start[..8])
        } else {
            ev_start.clone()
        }
    });

    if let Some(rs) = range_start
        && ev_end.as_str() < rs
    {
        return false;
    }
    if let Some(re) = range_end
        && ev_start.as_str() >= re
    {
        return false;
    }
    true
}

pub(super) fn cdata_safe(s: &str) -> String {
    s.replace("]]>", "]]]]><![CDATA[>")
}

pub(super) fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
