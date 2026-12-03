use super::*;

pub(super) async fn sync_inbound_calendar_item(
    ctx: &InboundSyncContext<'_>,
    item: &serde_json::Value,
    handled: &mut HashSet<String>,
) -> bool {
    sync_inbound_calendar_item_for_slug(ctx, item, None, handled)
        .await
        .is_some()
}

pub(super) async fn sync_inbound_calendar_item_for_slug(
    ctx: &InboundSyncContext<'_>,
    item: &serde_json::Value,
    override_local_cal_slug: Option<&str>,
    handled: &mut HashSet<String>,
) -> Option<String> {
    let raw_id = json_val_to_string(item.get("id"));
    let bare_id = strip_typed_id_prefix(&raw_id).to_string();
    let uid_field = json_val_to_string(item.get("uid"));
    let public_id = json_val_to_string(item.get("public_id"));
    let path_field = json_val_to_string(item.get("path"));

    let rid_source = if !uid_field.is_empty() {
        uid_field.as_str()
    } else if !bare_id.is_empty() {
        bare_id.as_str()
    } else if !public_id.is_empty() {
        public_id.as_str()
    } else {
        path_field
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("")
    };
    let rid_stem = rid_source.trim_end_matches(".ics");
    if rid_stem.is_empty() {
        return None;
    }

    let raw_cal_id = json_val_to_string(item.get("calendar_id"));
    let cal_name = item
        .get("calendar_name")
        .or_else(|| item.get("calendar_slug"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let remote_cal_id = if !raw_cal_id.is_empty() {
        raw_cal_id.as_str()
    } else if !cal_name.is_empty() {
        cal_name
    } else {
        "default"
    };
    let raw_local_cal_id: String = if let Some(slug) = override_local_cal_slug {
        slug.to_string()
    } else if !cal_name.is_empty() {
        cal_name.to_string()
    } else if !raw_cal_id.is_empty() {
        let st = ctx.state.read().await;
        st.calendar_local_to_remote_id
            .iter()
            .find(|(_, r)| r.as_str() == raw_cal_id.as_str())
            .map(|(l, _)| l.clone())
            .unwrap_or_else(|| "default".to_string())
    } else {
        "default".to_string()
    };
    let local_cal_id_owned = sanitize_dav_uid_segment(&raw_local_cal_id, "default");
    let local_path = format!("/calendars/{local_cal_id_owned}/{rid_stem}.ics");

    if is_change_deleted(item) {
        let mapped_local = {
            let mut st = ctx.state.write().await;
            let found = st
                .calendar_path_to_server_uid
                .iter()
                .find(|(_, srv_uid)| {
                    srv_uid.as_str() == rid_stem
                        || (!uid_field.is_empty() && srv_uid.as_str() == uid_field.as_str())
                })
                .map(|(lp, _)| lp.clone());
            if let Some(ref lp) = found {
                st.calendar_path_to_server_uid.remove(lp);
            }
            found
        };
        let eff_del_path = mapped_local.unwrap_or(local_path);
        let mut v = ctx.vault.write().await;
        if !v.has_pending_dav_op(&eff_del_path) {
            v.remove_webdav_item(&eff_del_path);
        }
        record_handled_keys(
            handled,
            "event",
            &[&raw_id, &bare_id, &uid_field, &public_id, rid_stem],
        );
        return Some(eff_del_path);
    }

    let inline_ical = item
        .get("icalendar_data")
        .or_else(|| item.get("ical"))
        .or_else(|| item.get("ical_data"))
        .or_else(|| item.get("data"))
        .and_then(|v| v.as_str())
        .filter(|s| s.contains("BEGIN:VCALENDAR"))
        .map(str::to_string);

    let raw_env_val = item
        .get("encrypted")
        .or_else(|| item.get("encrypted_envelope"))
        .or_else(|| item.get("envelope"))
        .or_else(|| item.get("encrypted_data"))
        .or_else(|| item.get("client_encrypted_payload"));
    let env_rid = raw_env_val
        .and_then(|v| v.get("rid"))
        .map(|v| json_val_to_string(Some(v)))
        .unwrap_or_default();
    let inline_env = raw_env_val.and_then(parse_envelope_v3_value);

    let external_rids: Vec<&str> = [&uid_field, &public_id, &bare_id, &raw_id, rid_stem]
        .into_iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let candidate_rids: Vec<&str> = if !external_rids.is_empty() {
        external_rids
    } else if !env_rid.trim().is_empty() {
        vec![env_rid.trim()]
    } else {
        vec![]
    };

    let resolved_ical = if let (Some(env), Some(sk)) = (inline_env, ctx.subkeys) {
        ctx.user_id.and_then(|uid_num| {
            decrypt_calendar_envelope(&sk.cal_key, &env, uid_num, &candidate_rids)
                .map(|plain| ensure_icalendar_payload(&plain, rid_stem))
        })
    } else if ctx.subkeys.is_some() {
        None
    } else if let Some(ical) = inline_ical {
        Some(ical)
    } else if item
        .get("summary")
        .or_else(|| item.get("title"))
        .and_then(|v| v.as_str())
        .is_some()
    {
        Some(json_event_to_ical(item, rid_stem))
    } else {
        let mut fetched = ctx
            .api_client
            .get_caldav_event(ctx.token, ctx.username, remote_cal_id, rid_stem)
            .await;
        if fetched.is_err() && remote_cal_id != "default" {
            fetched = ctx
                .api_client
                .get_caldav_event(ctx.token, ctx.username, "default", rid_stem)
                .await;
        }
        fetched.ok()
    };

    if let Some(decrypted_ical) = resolved_ical {
        let effective_local_path = if ctx.subkeys.is_some() {
            let parsed = parse_ical_vevent(&decrypted_ical, rid_stem);
            let safe_uid = sanitize_dav_uid_segment(&parsed.uid, rid_stem);
            format!("/calendars/{local_cal_id_owned}/{safe_uid}.ics")
        } else {
            local_path
        };
        let server_uid_to_record = if !uid_field.is_empty() {
            uid_field.clone()
        } else {
            rid_stem.to_string()
        };
        {
            let mut st = ctx.state.write().await;
            if ctx.subkeys.is_some() && !server_uid_to_record.is_empty() {
                st.calendar_path_to_server_uid
                    .insert(effective_local_path.clone(), server_uid_to_record);
            }
            if !raw_cal_id.is_empty() {
                st.calendar_local_to_remote_id
                    .entry(local_cal_id_owned.clone())
                    .or_insert_with(|| raw_cal_id.clone());
            }
            if !bare_id.is_empty() {
                st.calendar_path_to_event_id
                    .insert(effective_local_path.clone(), bare_id.clone());
            }
        }
        let etag = format!("\"{}\"", short_blake3_hex(decrypted_ical.as_bytes()));
        let mut v = ctx.vault.write().await;
        if local_cal_id_owned != "default" {
            let col_key = format!("/calendars/{local_cal_id_owned}/");
            if !v.has_pending_dav_op(&col_key) {
                v.register_webdav_collection(&col_key);
            }
        }
        if !v.has_pending_dav_op(&effective_local_path)
            && v.store_webdav_item(WebDavItem {
                path: effective_local_path.clone(),
                content_type: "text/calendar; charset=utf-8".to_string(),
                etag,
                modified_at: ctx.now_date.to_string(),
                data: decrypted_ical.into_bytes(),
                body_blob: None,
            })
            .is_err()
        {
            return None;
        }
        record_handled_keys(
            handled,
            "event",
            &[&raw_id, &bare_id, &uid_field, &public_id, rid_stem],
        );
        return Some(effective_local_path);
    }
    None
}

pub(super) fn compute_calendar_event_revision_fp(
    item: &serde_json::Value,
    local_cal_slug: &str,
) -> String {
    let mut h = Hasher::new();
    h.update(local_cal_slug.as_bytes());
    h.update(&[0]);
    for field in [
        "id",
        "public_id",
        "uid",
        "etag",
        "updated_at",
        "summary",
        "description",
        "location",
        "rrule",
    ] {
        let val_str = json_val_to_string(item.get(field));
        h.update(val_str.as_bytes());
        h.update(&[0]);
    }
    for dt_field in ["dtstart", "dtend"] {
        let dt_str = json_val_to_string(item.get(dt_field));
        h.update(dt_str.as_bytes());
        h.update(&[0]);
    }
    if let Some(env) = item
        .get("encrypted_envelope")
        .or_else(|| item.get("encrypted"))
        && let Ok(bytes) = serde_json::to_vec(env)
    {
        h.update(&bytes);
    }
    h.finalize().to_hex().to_string()
}

pub(super) fn sanitize_calendar_slug(raw: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if (ch == ' ' || ch == '-' || ch == '_') && !slug.is_empty() && !last_dash {
            slug.push('-');
            last_dash = true;
        }
    }
    slug.trim_matches('-').to_string()
}

pub(super) fn decrypt_calendar_meta_envelope(
    cal_key: &[u8; 32],
    cal_obj: &serde_json::Value,
    uid_num: u64,
    remote_id: &str,
) -> Option<serde_json::Value> {
    let raw_env = cal_obj
        .get("encrypted_envelope")
        .or_else(|| cal_obj.get("encrypted"))?;
    let env_rid = raw_env
        .get("rid")
        .map(|v| json_val_to_string(Some(v)))
        .unwrap_or_default();
    let cal_rid = json_val_to_string(cal_obj.get("rid"));
    let pub_id = json_val_to_string(cal_obj.get("public_id"));
    let env = parse_envelope_v3_value(raw_env)?;

    let external_rids: Vec<&str> = [&cal_rid, remote_id, &pub_id]
        .into_iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let candidates: Vec<&str> = if !external_rids.is_empty() {
        external_rids
    } else if !env_rid.trim().is_empty() {
        vec![env_rid.trim()]
    } else {
        vec![]
    };

    for r in candidates {
        let aad = serde_json::json!({
            "field": "calendar",
            "purpose": "calendar",
            "rid": r,
            "uid": uid_num,
            "v": 3,
        });
        if let Ok(bytes) = envelope_v3_decrypt(cal_key, &env, &aad)
            && let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes)
        {
            return Some(val);
        }
    }
    None
}

pub(super) fn derive_secondary_calendar_slug(
    cal_obj: &serde_json::Value,
    cal_key: Option<&[u8; 32]>,
    uid_num: u64,
    remote_id: &str,
    used_slugs: &mut HashSet<String>,
) -> String {
    let mut name_candidate = String::new();
    if let Some(key) = cal_key
        && let Some(dec) = decrypt_calendar_meta_envelope(key, cal_obj, uid_num, remote_id)
        && let Some(dec_name) = dec.get("name").and_then(|v| v.as_str())
    {
        name_candidate = dec_name.trim().to_string();
    }
    if name_candidate.is_empty()
        && let Some(raw_name) = cal_obj.get("name").and_then(|v| v.as_str())
        && !raw_name.starts_with("Encrypted calendar")
    {
        name_candidate = raw_name.trim().to_string();
    }

    let base_slug = {
        let s = sanitize_calendar_slug(&name_candidate);
        if s.is_empty() || s == "default" {
            sanitize_calendar_slug(remote_id)
        } else {
            s
        }
    };
    let fallback = if base_slug.is_empty() {
        "calendar".to_string()
    } else {
        base_slug
    };
    if used_slugs.insert(fallback.clone()) {
        return fallback;
    }
    for n in 2..100 {
        let numbered = format!("{fallback}-{n}");
        if used_slugs.insert(numbered.clone()) {
            return numbered;
        }
    }
    remote_id.to_string()
}

pub(super) fn seal_zk_calendar_meta(
    cal_key: &[u8; 32],
    uid_num: u64,
    name: &str,
    color: &str,
    is_default: bool,
) -> Result<serde_json::Value, String> {
    let cal_rid = uuid::Uuid::new_v4().to_string();
    let plain_meta = serde_json::json!({
        "name": name,
        "description": serde_json::Value::Null,
        "timezone": "UTC",
        "color": color,
    });
    let plain_bytes =
        serde_json::to_vec(&plain_meta).map_err(|e| format!("cal_meta_json_err: {e}"))?;
    let aad = serde_json::json!({
        "field": "calendar",
        "purpose": "calendar",
        "rid": cal_rid,
        "uid": uid_num,
        "v": 3,
    });
    let env = envelope_v3_encrypt(cal_key, &plain_bytes, &aad, Some(512))
        .map_err(|e| format!("cal_meta_encrypt_err: {e}"))?;
    Ok(serde_json::json!({
        "name": "Encrypted calendar",
        "color": color,
        "timezone": "UTC",
        "is_default": is_default,
        "encrypted_envelope": {
            "version": env.version,
            "algorithm": env.algorithm,
            "iv": env.iv,
            "ciphertext": env.ciphertext,
            "rid": cal_rid,
        },
    }))
}

#[derive(Debug, Clone)]
pub(super) struct ParsedIcalEvent {
    pub(super) uid: String,
    pub(super) summary: String,
    pub(super) description: Option<String>,
    pub(super) location: Option<String>,
    pub(super) dtstart: String,
    pub(super) dtend: Option<String>,
    pub(super) all_day: bool,
    pub(super) timezone: String,
    pub(super) duration: Option<String>,
    pub(super) rrule: Option<String>,
    pub(super) attendees: Vec<serde_json::Value>,
    pub(super) alarms: Vec<serde_json::Value>,
}

pub(super) fn seal_zk_calendar_event(
    cal_key: &[u8; 32],
    uid_num: u64,
    ev: &ParsedIcalEvent,
    raw_ical: &str,
    server_uid: &str,
) -> Result<serde_json::Value, String> {
    let plain_event = serde_json::json!({
        "uid": ev.uid,
        "summary": ev.summary,
        "description": ev.description,
        "location": ev.location,
        "dtstart": ev.dtstart,
        "dtend": ev.dtend,
        "all_day": ev.all_day,
        "timezone": ev.timezone,
        "duration": ev.duration,
        "rrule": ev.rrule,
        "attendees": ev.attendees,
        "alarms": ev.alarms,
        "icalendar_data": raw_ical,
    });
    let mut plain_bytes =
        serde_json::to_vec(&plain_event).map_err(|e| format!("cal_event_json_err: {e}"))?;
    let aad = serde_json::json!({
        "field": "event",
        "purpose": "calendar",
        "rid": server_uid,
        "uid": uid_num,
        "v": 3,
    });
    let env_res = envelope_v3_encrypt(cal_key, &plain_bytes, &aad, Some(512));
    plain_bytes.zeroize();
    let env = env_res.map_err(|e| format!("cal_event_encrypt_err: {e}"))?;
    Ok(serde_json::json!({
        "uid": server_uid,
        "encrypted_envelope": {
            "version": env.version,
            "algorithm": env.algorithm,
            "iv": env.iv,
            "ciphertext": env.ciphertext,
            "rid": server_uid,
        },
    }))
}

pub(super) async fn sync_calendars_via_api(
    ctx: &InboundSyncContext<'_>,
    just_uploaded_ev_ids: &HashSet<String>,
) -> bool {
    let Ok(calendars) = ctx.api_client.list_api_calendars(ctx.token).await else {
        return false;
    };
    ctx.state.write().await.calendar_api_available = true;

    let cal_key = ctx.subkeys.map(|s| &s.cal_key);
    let uid_num = if cal_key.is_some() {
        let Some(uid) = ctx.user_id else {
            return false;
        };
        uid
    } else {
        ctx.user_id.unwrap_or(0)
    };
    let default_idx = calendars
        .iter()
        .position(|c| c.get("is_default").and_then(|v| v.as_bool()) == Some(true))
        .unwrap_or(0);

    let mut used_slugs: HashSet<String> = HashSet::new();
    used_slugs.insert("default".to_string());

    let mut seen_event_ids: HashSet<String> = HashSet::new();
    let mut all_calendars_ok = true;
    let mut dummy_handled: HashSet<String> = HashSet::new();

    for (idx, cal_obj) in calendars.iter().enumerate() {
        let remote_cal_id =
            json_val_to_string(cal_obj.get("id").or_else(|| cal_obj.get("public_id")));
        if remote_cal_id.is_empty() {
            continue;
        }

        let local_slug = if idx == default_idx {
            "default".to_string()
        } else {
            derive_secondary_calendar_slug(
                cal_obj,
                cal_key,
                uid_num,
                &remote_cal_id,
                &mut used_slugs,
            )
        };

        if local_slug != "default" {
            ctx.vault
                .write()
                .await
                .register_webdav_collection(&format!("/calendars/{local_slug}/"));
        }
        ctx.state
            .write()
            .await
            .calendar_local_to_remote_id
            .insert(local_slug.clone(), remote_cal_id.clone());

        let events = match ctx
            .api_client
            .list_api_calendar_events(ctx.token, &remote_cal_id)
            .await
        {
            Ok(list) => list,
            Err(_) => {
                all_calendars_ok = false;
                continue;
            }
        };

        for ev_obj in &events {
            let ev_id = json_val_to_string(ev_obj.get("id").or_else(|| ev_obj.get("public_id")));
            let rev_fp = compute_calendar_event_revision_fp(ev_obj, &local_slug);
            let mut prev_local_path_opt: Option<String> = None;

            if !ev_id.is_empty() {
                seen_event_ids.insert(ev_id.clone());

                let cached_entry = ctx
                    .state
                    .read()
                    .await
                    .synced_calendar_revisions
                    .get(&ev_id)
                    .cloned();
                if let Some((prev_fp, prev_local_path)) = cached_entry {
                    if prev_fp == rev_fp
                        && ctx
                            .vault
                            .read()
                            .await
                            .get_webdav_item(&prev_local_path)
                            .is_some()
                    {
                        continue;
                    }
                    prev_local_path_opt = Some(prev_local_path);
                } else if just_uploaded_ev_ids.contains(&ev_id) {
                    let mapped_local = {
                        let st = ctx.state.read().await;
                        st.calendar_path_to_event_id
                            .iter()
                            .find(|(_, v)| v.as_str() == ev_id.as_str())
                            .map(|(k, _)| k.clone())
                    };
                    if let Some(local_p) = mapped_local
                        && ctx.vault.read().await.get_webdav_item(&local_p).is_some()
                    {
                        ctx.state
                            .write()
                            .await
                            .synced_calendar_revisions
                            .insert(ev_id.clone(), (rev_fp, local_p));
                        continue;
                    }
                }
            }

            if let Some(stored_local_path) = sync_inbound_calendar_item_for_slug(
                ctx,
                ev_obj,
                Some(&local_slug),
                &mut dummy_handled,
            )
            .await
                && !ev_id.is_empty()
            {
                if let Some(prev_local) = prev_local_path_opt
                    && prev_local != stored_local_path
                {
                    {
                        let mut v = ctx.vault.write().await;
                        if !v.has_pending_dav_op(&prev_local) {
                            v.remove_webdav_item(&prev_local);
                        }
                    }
                    let mut st = ctx.state.write().await;
                    if st
                        .calendar_path_to_event_id
                        .get(&prev_local)
                        .is_some_and(|id| id == &ev_id)
                    {
                        st.calendar_path_to_event_id.remove(&prev_local);
                    }
                }
                let mut st = ctx.state.write().await;
                st.synced_calendar_event_ids.insert(ev_id.clone());
                st.synced_calendar_revisions
                    .insert(ev_id.clone(), (rev_fp, stored_local_path.clone()));
                st.calendar_path_to_event_id
                    .insert(stored_local_path, ev_id);
            }
        }
    }

    if all_calendars_ok {
        let stale_entries: Vec<(String, String)> = {
            let st = ctx.state.read().await;
            st.synced_calendar_revisions
                .iter()
                .filter(|(ev_id, _)| {
                    !seen_event_ids.contains(*ev_id) && !just_uploaded_ev_ids.contains(*ev_id)
                })
                .map(|(ev_id, (_, local_p))| (ev_id.clone(), local_p.clone()))
                .collect()
        };

        if !stale_entries.is_empty() {
            let mut v = ctx.vault.write().await;
            let mut st = ctx.state.write().await;
            for (stale_ev_id, stale_path) in stale_entries {
                if !v.has_pending_dav_op(&stale_path) {
                    v.remove_webdav_item(&stale_path);
                    st.synced_calendar_revisions.remove(&stale_ev_id);
                    st.synced_calendar_event_ids.remove(&stale_ev_id);
                    if st
                        .calendar_path_to_event_id
                        .get(&stale_path)
                        .is_some_and(|id| id == &stale_ev_id)
                    {
                        st.calendar_path_to_event_id.remove(&stale_path);
                    }
                }
            }
        }
    }

    all_calendars_ok
}

pub(super) fn unfold_ical_lines(ical: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw_line in ical.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if let Some(rest) = line.strip_prefix(' ').or_else(|| line.strip_prefix('\t'))
            && let Some(last) = lines.last_mut()
        {
            last.push_str(rest);
            continue;
        }
        lines.push(line.to_string());
    }
    lines
}

pub(super) type IcalParams = Vec<(String, String)>;

pub(super) fn split_ical_property(line: &str) -> Option<(String, IcalParams, &str)> {
    let bytes = line.as_bytes();
    let mut in_quotes = false;
    let mut colon_idx = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b':' && !in_quotes {
            colon_idx = Some(idx);
            break;
        }
    }
    let c_idx = colon_idx?;
    let head = &line[..c_idx];
    let val = &line[c_idx + 1..];

    let mut segments: Vec<&str> = Vec::new();
    let mut seg_start = 0usize;
    in_quotes = false;
    for (idx, &b) in head.as_bytes().iter().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b';' && !in_quotes {
            segments.push(&head[seg_start..idx]);
            seg_start = idx + 1;
        }
    }
    segments.push(&head[seg_start..]);

    let prop_name = segments.first()?.trim().to_ascii_uppercase();
    if prop_name.is_empty() {
        return None;
    }

    let mut params = Vec::new();
    for param_seg in segments.iter().skip(1) {
        if let Some((pk, pv)) = param_seg.split_once('=') {
            let clean_val = pv.trim().trim_matches('"').to_string();
            params.push((pk.trim().to_ascii_uppercase(), clean_val));
        }
    }

    Some((prop_name, params, val))
}

pub(super) fn unescape_ical_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') | Some('N') => out.push('\n'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Default, Clone)]
pub(super) struct VTimezoneOffsets {
    pub(super) standard_offset_secs: Option<i64>,
    pub(super) daylight_offset_secs: Option<i64>,
    pub(super) daylight_month: Option<u32>,
    pub(super) standard_month: Option<u32>,
}

impl VTimezoneOffsets {
    fn offset_for_month(&self, month: u32) -> Option<i64> {
        match (self.standard_offset_secs, self.daylight_offset_secs) {
            (Some(std_off), Some(dst_off)) => {
                let dm = self.daylight_month.unwrap_or(3);
                let sm = self.standard_month.unwrap_or(11);
                if dm < sm {
                    if month > dm && month < sm {
                        Some(dst_off)
                    } else {
                        Some(std_off)
                    }
                } else if month > dm || month < sm {
                    Some(dst_off)
                } else {
                    Some(std_off)
                }
            }
            (Some(std_off), None) => Some(std_off),
            (None, Some(dst_off)) => Some(dst_off),
            (None, None) => None,
        }
    }
}

pub(super) fn fallback_iana_tz_offset_secs(tzid: &str, month: u32) -> i64 {
    let is_northern_summer = (4..=10).contains(&month);
    match tzid.trim() {
        "UTC" | "Etc/UTC" | "GMT" | "Etc/GMT" => 0,
        "America/New_York" | "America/Toronto" | "US/Eastern" => {
            if is_northern_summer {
                -4 * 3600
            } else {
                -5 * 3600
            }
        }
        "America/Chicago" | "US/Central" => {
            if is_northern_summer {
                -5 * 3600
            } else {
                -6 * 3600
            }
        }
        "America/Denver" | "US/Mountain" => {
            if is_northern_summer {
                -6 * 3600
            } else {
                -7 * 3600
            }
        }
        "America/Phoenix" => -7 * 3600,
        "America/Los_Angeles" | "America/Vancouver" | "US/Pacific" => {
            if is_northern_summer {
                -7 * 3600
            } else {
                -8 * 3600
            }
        }
        "Europe/London" => {
            if is_northern_summer {
                3600
            } else {
                0
            }
        }
        "Europe/Berlin" | "Europe/Paris" | "Europe/Amsterdam" | "Europe/Zurich"
        | "Europe/Madrid" | "Europe/Rome" | "Europe/Warsaw" | "Europe/Vienna" => {
            if is_northern_summer {
                2 * 3600
            } else {
                3600
            }
        }
        "Europe/Bucharest" | "Europe/Chisinau" | "Europe/Athens" | "Europe/Helsinki"
        | "Europe/Kyiv" => {
            if is_northern_summer {
                3 * 3600
            } else {
                2 * 3600
            }
        }
        "Asia/Tokyo" => 9 * 3600,
        "Asia/Seoul" => 9 * 3600,
        "Asia/Shanghai" | "Asia/Singapore" | "Asia/Hong_Kong" => 8 * 3600,
        "Asia/Kolkata" => 5 * 3600 + 1800,
        "Australia/Sydney" | "Australia/Melbourne" => {
            if is_northern_summer {
                10 * 3600
            } else {
                11 * 3600
            }
        }
        other => parse_tz_offset_str_secs(other).unwrap_or(0),
    }
}

pub(super) fn parse_ical_datetime_value(
    raw_val: &str,
    params: &[(String, String)],
    vtimezones: &std::collections::HashMap<String, VTimezoneOffsets>,
) -> Option<(String, bool, Option<String>)> {
    let val = raw_val.trim();
    if val.is_empty() {
        return None;
    }

    let is_date_param = params
        .iter()
        .any(|(k, v)| k == "VALUE" && v.eq_ignore_ascii_case("DATE"));
    let tzid_opt = params
        .iter()
        .find(|(k, _)| k == "TZID")
        .map(|(_, v)| v.trim().to_string())
        .filter(|s| !s.is_empty());

    if (is_date_param || val.len() == 8)
        && val.len() >= 8
        && val
            .as_bytes()
            .get(..8)
            .is_some_and(|b| b.iter().all(u8::is_ascii_digit))
    {
        let y: i64 = val.get(0..4)?.parse().ok()?;
        let m: u32 = val.get(4..6)?.parse().ok()?;
        let d: u32 = val.get(6..8)?.parse().ok()?;
        let iso = civil_to_iso8601_utc(y, m, d, 0, 0, 0, 0)?;
        return Some((iso, true, None));
    }

    if val.len() >= 10
        && val.as_bytes().get(4) == Some(&b'-')
        && val.as_bytes().get(7) == Some(&b'-')
    {
        let y: i64 = val.get(0..4)?.parse().ok()?;
        let m: u32 = val.get(5..7)?.parse().ok()?;
        let d: u32 = val.get(8..10)?.parse().ok()?;
        if val.len() == 10 {
            let iso = civil_to_iso8601_utc(y, m, d, 0, 0, 0, 0)?;
            return Some((iso, true, None));
        }
        if let Some(t_rest) = val.get(11..) {
            let hh: u32 = t_rest.get(0..2)?.parse().ok()?;
            let mm: u32 = t_rest.get(3..5)?.parse().ok()?;
            let ss: u32 = t_rest.get(6..8).and_then(|s| s.parse().ok()).unwrap_or(0);
            let iso = civil_to_iso8601_utc(y, m, d, hh, mm, ss, 0)?;
            return Some((iso, false, tzid_opt));
        }
    }

    let (dt_part, is_utc_z) =
        if let Some(stripped) = val.strip_suffix('Z').or_else(|| val.strip_suffix('z')) {
            (stripped, true)
        } else {
            (val, false)
        };

    let (date_s, time_s) = dt_part
        .split_once('T')
        .or_else(|| dt_part.split_once('t'))?;
    if date_s.len() < 8 || time_s.len() < 4 || !date_s.is_ascii() || !time_s.is_ascii() {
        return None;
    }
    let y: i64 = date_s.get(0..4)?.parse().ok()?;
    let m: u32 = date_s.get(4..6)?.parse().ok()?;
    let d: u32 = date_s.get(6..8)?.parse().ok()?;
    let hh: u32 = time_s.get(0..2)?.parse().ok()?;
    let mm: u32 = time_s.get(2..4)?.parse().ok()?;
    let ss: u32 = time_s.get(4..6).and_then(|s| s.parse().ok()).unwrap_or(0);

    let offset_secs = if is_utc_z {
        0
    } else if let Some(ref tzid) = tzid_opt {
        vtimezones
            .get(tzid)
            .and_then(|vtz| vtz.offset_for_month(m))
            .unwrap_or_else(|| fallback_iana_tz_offset_secs(tzid, m))
    } else {
        0
    };

    let iso = civil_to_iso8601_utc(y, m, d, hh, mm, ss, offset_secs)?;
    let effective_tz = if is_utc_z {
        Some("UTC".to_string())
    } else {
        tzid_opt
    };
    Some((iso, false, effective_tz))
}

pub(super) fn parse_ical_vevent(ical: &str, fallback_uid: &str) -> ParsedIcalEvent {
    let lines = unfold_ical_lines(ical);
    let mut vtimezones: std::collections::HashMap<String, VTimezoneOffsets> =
        std::collections::HashMap::new();

    let mut in_vtimezone = false;
    let mut current_tzid = String::new();
    let mut current_vtz = VTimezoneOffsets::default();
    let mut vtz_sub: Option<&str> = None;

    for line in &lines {
        let Some((name, _params, val)) = split_ical_property(line) else {
            continue;
        };
        let v_trim = val.trim();
        if name == "BEGIN" {
            if v_trim.eq_ignore_ascii_case("VTIMEZONE") {
                in_vtimezone = true;
                current_tzid.clear();
                current_vtz = VTimezoneOffsets::default();
                vtz_sub = None;
            } else if in_vtimezone && v_trim.eq_ignore_ascii_case("STANDARD") {
                vtz_sub = Some("STANDARD");
            } else if in_vtimezone && v_trim.eq_ignore_ascii_case("DAYLIGHT") {
                vtz_sub = Some("DAYLIGHT");
            }
            continue;
        }
        if name == "END" {
            if v_trim.eq_ignore_ascii_case("VTIMEZONE") {
                if !current_tzid.is_empty() {
                    vtimezones.insert(current_tzid.clone(), current_vtz.clone());
                }
                in_vtimezone = false;
                vtz_sub = None;
            } else if in_vtimezone
                && (v_trim.eq_ignore_ascii_case("STANDARD")
                    || v_trim.eq_ignore_ascii_case("DAYLIGHT"))
            {
                vtz_sub = None;
            }
            continue;
        }
        if !in_vtimezone {
            continue;
        }
        if vtz_sub.is_none() && name == "TZID" {
            current_tzid = v_trim.to_string();
        } else if name == "TZOFFSETTO" {
            if let Some(off) = parse_tz_offset_str_secs(v_trim) {
                match vtz_sub {
                    Some("STANDARD") => current_vtz.standard_offset_secs = Some(off),
                    Some("DAYLIGHT") => current_vtz.daylight_offset_secs = Some(off),
                    _ => {}
                }
            }
        } else if name == "RRULE" {
            for tok in v_trim.split(';') {
                if let Some((rk, rv)) = tok.split_once('=')
                    && rk.trim().eq_ignore_ascii_case("BYMONTH")
                    && let Ok(m_num) = rv.trim().split(',').next().unwrap_or("").parse::<u32>()
                {
                    match vtz_sub {
                        Some("STANDARD") => current_vtz.standard_month = Some(m_num),
                        Some("DAYLIGHT") => current_vtz.daylight_month = Some(m_num),
                        _ => {}
                    }
                }
            }
        }
    }

    let mut in_vevent = false;
    let mut in_valarm = false;
    let mut nested_depth = 0usize;
    let mut uid = String::new();
    let mut summary = String::new();
    let mut description: Option<String> = None;
    let mut location: Option<String> = None;
    let mut dtstart: Option<String> = None;
    let mut dtend: Option<String> = None;
    let mut all_day = false;
    let mut timezone = "UTC".to_string();
    let mut duration: Option<String> = None;
    let mut rrule: Option<String> = None;
    let mut attendees: Vec<serde_json::Value> = Vec::new();
    let mut alarms: Vec<serde_json::Value> = Vec::new();
    let mut cur_alarm_action: Option<String> = None;
    let mut cur_alarm_trigger: Option<String> = None;
    let mut cur_alarm_desc: Option<String> = None;

    for line in &lines {
        let Some((name, params, val)) = split_ical_property(line) else {
            continue;
        };
        let v_trim = val.trim();
        if name == "BEGIN" {
            if !in_vevent && v_trim.eq_ignore_ascii_case("VEVENT") {
                in_vevent = true;
                nested_depth = 0;
            } else if in_vevent {
                nested_depth += 1;
                if nested_depth == 1 && v_trim.eq_ignore_ascii_case("VALARM") {
                    in_valarm = true;
                    cur_alarm_action = None;
                    cur_alarm_trigger = None;
                    cur_alarm_desc = None;
                }
            }
            continue;
        }
        if name == "END" {
            if in_vevent {
                if nested_depth > 0 {
                    if nested_depth == 1 && in_valarm && v_trim.eq_ignore_ascii_case("VALARM") {
                        in_valarm = false;
                        if cur_alarm_trigger.is_some() || cur_alarm_action.is_some() {
                            alarms.push(serde_json::json!({
                                "action": cur_alarm_action.take().unwrap_or_else(|| "DISPLAY".to_string()),
                                "trigger": cur_alarm_trigger.take().unwrap_or_else(|| "-PT15M".to_string()),
                                "description": cur_alarm_desc.take().unwrap_or_else(|| "Reminder".to_string()),
                            }));
                        }
                    }
                    nested_depth -= 1;
                } else if v_trim.eq_ignore_ascii_case("VEVENT") {
                    break;
                }
            }
            continue;
        }
        if !in_vevent {
            continue;
        }
        if in_valarm && nested_depth == 1 {
            match name.as_str() {
                "ACTION" if !v_trim.is_empty() => cur_alarm_action = Some(v_trim.to_string()),
                "TRIGGER" if !v_trim.is_empty() => cur_alarm_trigger = Some(v_trim.to_string()),
                "DESCRIPTION" => {
                    let d = unescape_ical_text(v_trim);
                    if !d.is_empty() {
                        cur_alarm_desc = Some(d);
                    }
                }
                _ => {}
            }
            continue;
        }
        if nested_depth > 0 {
            continue;
        }

        match name.as_str() {
            "UID" => {
                let u = unescape_ical_text(v_trim);
                if !u.trim().is_empty() {
                    uid = u.trim().to_string();
                }
            }
            "SUMMARY" => {
                summary = unescape_ical_text(v_trim);
            }
            "DESCRIPTION" => {
                let d = unescape_ical_text(v_trim);
                if !d.is_empty() {
                    description = Some(d);
                }
            }
            "LOCATION" => {
                let l = unescape_ical_text(v_trim);
                if !l.is_empty() {
                    location = Some(l);
                }
            }
            "DTSTART" => {
                if let Some((iso, is_all_day, tz_opt)) =
                    parse_ical_datetime_value(v_trim, &params, &vtimezones)
                {
                    dtstart = Some(iso);
                    all_day = is_all_day;
                    if let Some(tz) = tz_opt {
                        timezone = tz;
                    }
                }
            }
            "DTEND" => {
                if let Some((iso, _, _)) = parse_ical_datetime_value(v_trim, &params, &vtimezones) {
                    dtend = Some(iso);
                }
            }
            "DURATION" => {
                if !v_trim.is_empty() {
                    duration = Some(v_trim.to_string());
                }
            }
            "RRULE" => {
                let cleaned = v_trim.strip_prefix("RRULE:").unwrap_or(v_trim).trim();
                if !cleaned.is_empty() {
                    rrule = Some(cleaned.to_string());
                }
            }
            "ATTENDEE" => {
                let email = v_trim
                    .strip_prefix("mailto:")
                    .or_else(|| v_trim.strip_prefix("MAILTO:"))
                    .unwrap_or(v_trim)
                    .trim();
                if !email.is_empty() {
                    let cn = params
                        .iter()
                        .find(|(k, _)| k == "CN")
                        .map(|(_, v)| v.clone());
                    let partstat = params
                        .iter()
                        .find(|(k, _)| k == "PARTSTAT")
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| "NEEDS-ACTION".to_string());
                    let role = params
                        .iter()
                        .find(|(k, _)| k == "ROLE")
                        .map(|(_, v)| v.clone())
                        .unwrap_or_else(|| "REQ-PARTICIPANT".to_string());
                    let rsvp = params
                        .iter()
                        .find(|(k, _)| k == "RSVP")
                        .is_some_and(|(_, v)| v.eq_ignore_ascii_case("TRUE"));
                    attendees.push(serde_json::json!({
                        "email": email,
                        "cn": cn,
                        "partstat": partstat,
                        "role": role,
                        "rsvp": rsvp,
                    }));
                }
            }
            _ => {}
        }
    }

    let final_uid = if uid.is_empty() {
        if fallback_uid.is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            fallback_uid.to_string()
        }
    } else {
        uid
    };
    let final_summary = if summary.is_empty() {
        "Event".to_string()
    } else {
        summary
    };
    let final_dtstart = dtstart.unwrap_or_else(|| "2026-01-01T09:00:00Z".to_string());

    ParsedIcalEvent {
        uid: final_uid,
        summary: final_summary,
        description,
        location,
        dtstart: final_dtstart,
        dtend,
        all_day,
        timezone,
        duration,
        rrule,
        attendees,
        alarms,
    }
}

pub(super) fn decrypt_calendar_envelope(
    cal_key: &[u8; 32],
    env: &EnvelopeV3,
    uid_num: u64,
    candidate_rids: &[&str],
) -> Option<String> {
    let mut aads = Vec::new();
    for rid in candidate_rids {
        let r = rid.trim();
        if r.is_empty() {
            continue;
        }
        aads.push(serde_json::json!({
            "field": "event",
            "purpose": "calendar",
            "rid": r,
            "uid": uid_num,
            "v": 3
        }));
        aads.push(serde_json::json!({
            "purpose": "calendar-event",
            "rid": r,
            "uid": uid_num,
            "v": 3
        }));
        aads.push(serde_json::json!({
            "purpose": "calendar",
            "rid": r,
            "uid": uid_num,
            "v": 3
        }));
        aads.push(serde_json::json!({
            "purpose": "caldav-event",
            "uid": r,
            "v": 3
        }));
    }
    if aads.is_empty() {
        return None;
    }

    for aad in &aads {
        if let Ok(bytes) = envelope_v3_decrypt(cal_key, env, aad)
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Some(text);
        }
    }
    None
}

pub(super) fn ensure_icalendar_payload(plain: &str, fallback_uid: &str) -> String {
    if plain.trim_start().starts_with("BEGIN:VCALENDAR") {
        return plain.to_string();
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(plain) {
        if let Some(ical) = val
            .get("icalendar_data")
            .or_else(|| val.get("ical"))
            .and_then(|v| v.as_str())
            .filter(|s| s.contains("BEGIN:VCALENDAR"))
        {
            return ical.to_string();
        }
        if val.is_object() {
            return json_event_to_ical(&val, fallback_uid);
        }
    }
    plain.to_string()
}

pub(super) fn escape_ical_text(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\r', "")
        .replace('\n', "\\n")
        .replace(';', "\\;")
        .replace(',', "\\,")
}

pub(super) fn normalize_ical_datetime(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 8 && trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
        return trimmed.to_string();
    }
    let digits_and_tz: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == 'T' || *c == 'Z')
        .collect();
    if !digits_and_tz.is_empty() {
        digits_and_tz
    } else {
        "20260101T000000Z".to_string()
    }
}

pub(super) fn extract_ical_date8(raw: &str) -> Option<(i64, u32, u32, String)> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).take(8).collect();
    if digits.len() != 8 {
        return None;
    }
    let y: i64 = digits[0..4].parse().ok()?;
    let m: u32 = digits[4..6].parse().ok()?;
    let d: u32 = digits[6..8].parse().ok()?;
    Some((y, m, d, digits))
}

pub(super) fn next_day_ical_date8(y: i64, m: u32, d: u32) -> Option<String> {
    let next_iso = civil_to_iso8601_utc(y, m, d, 0, 0, 0, -86_400)?;
    extract_ical_date8(&next_iso).map(|(_, _, _, s)| s)
}

pub(super) fn json_event_to_ical(val: &serde_json::Value, fallback_uid: &str) -> String {
    let uid = val
        .get("uid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_uid);
    let summary = val
        .get("summary")
        .or_else(|| val.get("title"))
        .and_then(|v| v.as_str())
        .unwrap_or("Event");
    let description = val
        .get("description")
        .or_else(|| val.get("notes"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let location = val.get("location").and_then(|v| v.as_str()).unwrap_or("");
    let all_day = val
        .get("all_day")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let rrule_opt = val
        .get("rrule")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().strip_prefix("RRULE:").unwrap_or(s.trim()))
        .filter(|s| !s.is_empty());
    let dtstart_raw = val
        .get("dtstart")
        .or_else(|| val.get("start_time"))
        .or_else(|| val.get("starts_at"))
        .and_then(|v| v.as_str())
        .unwrap_or("20260101T090000Z");
    let dtend_opt = val
        .get("dtend")
        .or_else(|| val.get("end_time"))
        .or_else(|| val.get("ends_at"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty());

    let mut out = String::from(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Elektrine//elektrined//EN\r\nBEGIN:VEVENT\r\n",
    );
    out.push_str(&format!("UID:{}\r\n", escape_ical_text(uid)));
    if all_day && let Some((sy, sm, sd, start_d8)) = extract_ical_date8(dtstart_raw) {
        out.push_str(&format!("DTSTAMP:{start_d8}T000000Z\r\n"));
        out.push_str(&format!("DTSTART;VALUE=DATE:{start_d8}\r\n"));
        let end_d8 = dtend_opt
            .and_then(extract_ical_date8)
            .map(|(_, _, _, ed)| ed)
            .filter(|ed| ed.as_str() > start_d8.as_str())
            .or_else(|| next_day_ical_date8(sy, sm, sd));
        if let Some(ed8) = end_d8 {
            out.push_str(&format!("DTEND;VALUE=DATE:{ed8}\r\n"));
        }
    } else {
        let dtstart = normalize_ical_datetime(dtstart_raw);
        out.push_str(&format!("DTSTAMP:{dtstart}\r\n"));
        out.push_str(&format!("DTSTART:{dtstart}\r\n"));
        if let Some(end_raw) = dtend_opt {
            out.push_str(&format!("DTEND:{}\r\n", normalize_ical_datetime(end_raw)));
        }
    }
    if let Some(rrule) = rrule_opt {
        let safe_rrule: String = rrule.chars().filter(|c| *c != '\r' && *c != '\n').collect();
        out.push_str(&format!("RRULE:{safe_rrule}\r\n"));
    }
    out.push_str(&format!("SUMMARY:{}\r\n", escape_ical_text(summary)));
    if !description.is_empty() {
        out.push_str(&format!(
            "DESCRIPTION:{}\r\n",
            escape_ical_text(description)
        ));
    }
    if !location.is_empty() {
        out.push_str(&format!("LOCATION:{}\r\n", escape_ical_text(location)));
    }
    if let Some(attendees) = val.get("attendees").and_then(|v| v.as_array()) {
        for att in attendees {
            if let Some(email) = att
                .get("email")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                let safe_email: String = email.chars().filter(|c| !c.is_control()).collect();
                let mut params = Vec::new();
                if let Some(cn) = att
                    .get("cn")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    let safe_cn: String = cn
                        .chars()
                        .filter(|c| !c.is_control() && *c != '"')
                        .collect();
                    params.push(format!("CN=\"{safe_cn}\""));
                }
                let partstat = match att
                    .get("partstat")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_uppercase())
                    .as_deref()
                {
                    Some("NEEDS-ACTION") => "NEEDS-ACTION",
                    Some("ACCEPTED") => "ACCEPTED",
                    Some("DECLINED") => "DECLINED",
                    Some("TENTATIVE") => "TENTATIVE",
                    Some("DELEGATED") => "DELEGATED",
                    _ => "NEEDS-ACTION",
                };
                let role = match att
                    .get("role")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_uppercase())
                    .as_deref()
                {
                    Some("CHAIR") => "CHAIR",
                    Some("REQ-PARTICIPANT") => "REQ-PARTICIPANT",
                    Some("OPT-PARTICIPANT") => "OPT-PARTICIPANT",
                    Some("NON-PARTICIPANT") => "NON-PARTICIPANT",
                    _ => "REQ-PARTICIPANT",
                };
                params.push(format!("PARTSTAT={partstat}"));
                params.push(format!("ROLE={role}"));
                if att.get("rsvp").and_then(|v| v.as_bool()) == Some(true) {
                    params.push("RSVP=TRUE".to_string());
                }
                out.push_str(&format!(
                    "ATTENDEE;{}:mailto:{}\r\n",
                    params.join(";"),
                    safe_email
                ));
            }
        }
    }
    if let Some(alarms) = val.get("alarms").and_then(|v| v.as_array()) {
        for alarm in alarms {
            let action = alarm
                .get("action")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("DISPLAY");
            let trigger = alarm
                .get("trigger")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("-PT15M");
            let desc = alarm
                .get("description")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("Reminder");
            let safe_action: String = action.chars().filter(|c| !c.is_control()).collect();
            let safe_trigger: String = trigger.chars().filter(|c| !c.is_control()).collect();
            out.push_str(&format!(
                "BEGIN:VALARM\r\nACTION:{safe_action}\r\nTRIGGER:{safe_trigger}\r\nDESCRIPTION:{}\r\nEND:VALARM\r\n",
                escape_ical_text(desc)
            ));
        }
    }
    out.push_str("END:VEVENT\r\nEND:VCALENDAR\r\n");
    out
}
