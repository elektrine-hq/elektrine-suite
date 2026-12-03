use super::*;

pub(super) enum OutboundDavUploaded {
    None,
    SomaFile(String),
    CalendarEvent(String),
    Contact(String),
    EngramNote(String),
}

pub(super) fn generate_opaque_soma_folder_segment() -> String {
    let mut rand_bytes = [0u8; 8];
    crate::crypto::b64::fill_csprng(&mut rand_bytes);
    let hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    rand_bytes.zeroize();
    format!("enc-{hex}")
}

pub fn derive_opaque_zk_uid(key: &[u8; 32], raw_uid: &str) -> String {
    let h = blake3::keyed_hash(key, raw_uid.as_bytes());
    let b = h.as_bytes();
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],
        b[1],
        b[2],
        b[3],
        b[4],
        b[5],
        b[6],
        b[7],
        b[8],
        b[9],
        b[10],
        b[11],
        b[12],
        b[13],
        b[14],
        b[15]
    )
}

pub(super) fn sanitize_dav_uid_segment<'a>(candidate: &'a str, fallback: &'a str) -> String {
    let trimmed = candidate.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed
            .chars()
            .any(|c| matches!(c, '/' | '\\' | '\0' | '\r' | '\n'))
    {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

pub(super) async fn ensure_remote_zk_soma_folder(
    api_client: &ElektrineApiClient,
    state: &SharedDaemonState,
    token: &str,
    soma_key: &[u8; 32],
    user_id: Option<u64>,
    local_dir: &str,
) -> Result<String, String> {
    let trimmed = local_dir.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(existing) = state
        .read()
        .await
        .soma_local_to_server_folder
        .get(trimmed)
        .cloned()
    {
        return Ok(existing);
    }

    let mut local_accum = String::new();
    let mut server_accum = String::new();

    for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
        if !local_accum.is_empty() {
            local_accum.push('/');
        }
        local_accum.push_str(seg);

        if let Some(mapped) = state
            .read()
            .await
            .soma_local_to_server_folder
            .get(&local_accum)
            .cloned()
        {
            server_accum = mapped;
            continue;
        }

        let uid =
            user_id.ok_or_else(|| "missing_authenticated_user_id_for_soma_folder".to_string())?;
        let enc_meta = seal_soma_meta_envelope(
            soma_key,
            &serde_json::json!({
                "filename": seg,
                "name": seg,
            }),
            Some(uid),
            "folder",
        )?;
        let opaque_seg = generate_opaque_soma_folder_segment();
        let req_path = if server_accum.is_empty() {
            opaque_seg
        } else {
            format!("{server_accum}/{opaque_seg}")
        };
        let resp = api_client
            .create_soma_folder(token, &req_path, Some(&enc_meta))
            .await?;
        let created_path = resp
            .pointer("/folder/path")
            .or_else(|| resp.get("path"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or(req_path);

        state
            .write()
            .await
            .soma_local_to_server_folder
            .insert(local_accum.clone(), created_path.clone());
        server_accum = created_path;
    }

    Ok(server_accum)
}

pub(super) async fn ensure_remote_calendar_id_with_props(
    api_client: &ElektrineApiClient,
    state: &SharedDaemonState,
    token: &str,
    cal_key: Option<&[u8; 32]>,
    uid_num: u64,
    local_cal_slug: &str,
    custom_props: Option<&crate::vault::WebDavCollectionProps>,
) -> Result<String, String> {
    let custom_displayname = custom_props.and_then(|p| p.displayname.as_deref());
    let custom_color = custom_props.and_then(|p| p.calendar_color.as_deref());
    let norm_slug = if local_cal_slug.trim().is_empty() {
        "default"
    } else {
        local_cal_slug.trim()
    };

    if let Some(cached) = state
        .read()
        .await
        .calendar_local_to_remote_id
        .get(norm_slug)
        .cloned()
    {
        return Ok(cached);
    }

    let calendars = api_client.list_api_calendars(token).await?;
    let default_idx = calendars
        .iter()
        .position(|c| c.get("is_default").and_then(|v| v.as_bool()) == Some(true))
        .unwrap_or(0);

    let mut used_slugs: HashSet<String> = HashSet::new();
    used_slugs.insert("default".to_string());
    let mut found_target: Option<String> = None;

    for (idx, cal_obj) in calendars.iter().enumerate() {
        let remote_id = json_val_to_string(cal_obj.get("id").or_else(|| cal_obj.get("public_id")));
        if remote_id.is_empty() {
            continue;
        }
        let slug = if idx == default_idx {
            "default".to_string()
        } else {
            derive_secondary_calendar_slug(cal_obj, cal_key, uid_num, &remote_id, &mut used_slugs)
        };
        if slug.eq_ignore_ascii_case(norm_slug) || remote_id == norm_slug {
            found_target = Some(remote_id.clone());
        }
        state
            .write()
            .await
            .calendar_local_to_remote_id
            .insert(slug, remote_id);
    }

    if let Some(target_id) = found_target {
        return Ok(target_id);
    }

    let is_default = norm_slug.eq_ignore_ascii_case("default");
    let display_name = custom_displayname
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(if is_default { "Default" } else { norm_slug });
    let color = custom_color
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|c| {
            if c.starts_with('#') && c.len() == 9 {
                &c[..7]
            } else {
                c
            }
        })
        .unwrap_or("#1f5f99");
    let payload = if let Some(key) = cal_key {
        seal_zk_calendar_meta(key, uid_num, display_name, color, is_default)?
    } else {
        serde_json::json!({
            "name": display_name,
            "color": color,
            "timezone": "UTC",
            "is_default": is_default,
        })
    };

    let created = api_client.create_api_calendar(token, &payload).await?;
    let created_id = json_val_to_string(created.get("id").or_else(|| created.get("public_id")));
    if created_id.is_empty() {
        return Err("calendar_api_create_missing_id".to_string());
    }
    state
        .write()
        .await
        .calendar_local_to_remote_id
        .insert(norm_slug.to_string(), created_id.clone());
    Ok(created_id)
}

pub(super) async fn ensure_remote_calendar_id(
    api_client: &ElektrineApiClient,
    state: &SharedDaemonState,
    token: &str,
    cal_key: Option<&[u8; 32]>,
    uid_num: u64,
    local_cal_slug: &str,
) -> Result<String, String> {
    ensure_remote_calendar_id_with_props(
        api_client,
        state,
        token,
        cal_key,
        uid_num,
        local_cal_slug,
        None,
    )
    .await
}

pub(super) struct CalendarPutTarget<'a> {
    pub(super) local_path: &'a str,
    pub(super) cal_slug: &'a str,
    pub(super) event_seg: &'a str,
    pub(super) ical_body: &'a str,
}

pub(super) async fn flush_outbound_calendar_put_via_api(
    api_client: &ElektrineApiClient,
    state: &SharedDaemonState,
    token: &str,
    user_id: Option<u64>,
    cal_key: Option<&[u8; 32]>,
    target: CalendarPutTarget<'_>,
) -> Result<Option<String>, String> {
    let uid_num = if cal_key.is_some() {
        user_id.ok_or_else(|| "missing_authenticated_user_id_for_calendar".to_string())?
    } else {
        user_id.unwrap_or(0)
    };
    let fallback_uid = target.event_seg.trim_end_matches(".ics");
    let parsed_ev = parse_ical_vevent(target.ical_body, fallback_uid);
    let remote_cal_id =
        ensure_remote_calendar_id(api_client, state, token, cal_key, uid_num, target.cal_slug)
            .await?;

    let (prev_event_id, existing_srv_uid) = {
        let st = state.read().await;
        (
            st.calendar_path_to_event_id.get(target.local_path).cloned(),
            st.calendar_path_to_server_uid
                .get(target.local_path)
                .cloned(),
        )
    };

    let (server_uid, payload) = if let Some(key) = cal_key {
        let srv_uid = existing_srv_uid.unwrap_or_else(|| derive_opaque_zk_uid(key, &parsed_ev.uid));
        let sealed = seal_zk_calendar_event(key, uid_num, &parsed_ev, target.ical_body, &srv_uid)?;
        (srv_uid, sealed)
    } else {
        (
            parsed_ev.uid.clone(),
            serde_json::json!({
                "uid": parsed_ev.uid,
                "summary": parsed_ev.summary,
                "description": parsed_ev.description,
                "location": parsed_ev.location,
                "dtstart": parsed_ev.dtstart,
                "dtend": parsed_ev.dtend,
                "all_day": parsed_ev.all_day,
                "timezone": parsed_ev.timezone,
                "duration": parsed_ev.duration,
                "rrule": parsed_ev.rrule,
                "attendees": parsed_ev.attendees,
                "alarms": parsed_ev.alarms,
                "icalendar_data": target.ical_body,
            }),
        )
    };

    let resp_json = if let Some(ref ev_id) = prev_event_id {
        match api_client
            .update_api_calendar_event(token, ev_id, &payload)
            .await
        {
            Ok(resp) => resp,
            Err(err) if err.starts_with("calendar_api_event_update_http_404") => {
                api_client
                    .create_api_calendar_event(token, &remote_cal_id, &payload)
                    .await?
            }
            Err(err) => return Err(err),
        }
    } else {
        match api_client
            .create_api_calendar_event(token, &remote_cal_id, &payload)
            .await
        {
            Ok(resp) => resp,
            Err(err)
                if err.starts_with("calendar_api_event_create_http_422")
                    || err.starts_with("calendar_api_event_create_http_409") =>
            {
                let events = api_client
                    .list_api_calendar_events(token, &remote_cal_id)
                    .await?;
                let existing_id = events.iter().find_map(|ev| {
                    let ev_uid = json_val_to_string(ev.get("uid"));
                    if ev_uid == server_uid || ev_uid == parsed_ev.uid {
                        let id = json_val_to_string(ev.get("id").or_else(|| ev.get("public_id")));
                        (!id.is_empty()).then_some(id)
                    } else {
                        None
                    }
                });
                if let Some(existing_ev_id) = existing_id {
                    api_client
                        .update_api_calendar_event(token, &existing_ev_id, &payload)
                        .await?
                } else {
                    return Err(err);
                }
            }
            Err(err) => return Err(err),
        }
    };

    {
        let mut st = state.write().await;
        st.calendar_path_to_server_uid
            .insert(target.local_path.to_string(), server_uid);
    }

    let ev_id = json_val_to_string(resp_json.get("id").or_else(|| resp_json.get("public_id")));
    if !ev_id.is_empty() {
        state
            .write()
            .await
            .calendar_path_to_event_id
            .insert(target.local_path.to_string(), ev_id.clone());
        Ok(Some(ev_id))
    } else {
        Ok(prev_event_id)
    }
}

pub(super) async fn flush_outbound_calendar_delete_via_api(
    api_client: &ElektrineApiClient,
    state: &SharedDaemonState,
    token: &str,
    cal_key: Option<&[u8; 32]>,
    local_path: &str,
    cal_slug: &str,
    event_seg: &str,
) -> Result<(), String> {
    let (known_ev_id, mapped_srv_uid) = {
        let mut st = state.write().await;
        let ev_id = st.calendar_path_to_event_id.remove(local_path);
        let srv_uid = st.calendar_path_to_server_uid.remove(local_path);
        if let Some(ref id_str) = ev_id {
            st.synced_calendar_revisions.remove(id_str);
            st.synced_calendar_event_ids.remove(id_str);
        }
        (ev_id, srv_uid)
    };

    if let Some(ev_id) = known_ev_id {
        return api_client.delete_api_calendar_event(token, &ev_id).await;
    }

    let target_uid = event_seg.trim_end_matches(".ics");
    if target_uid.is_empty() {
        return Ok(());
    }
    let derived_opaque = cal_key.map(|k| derive_opaque_zk_uid(k, target_uid));

    let cached_cal_id = state
        .read()
        .await
        .calendar_local_to_remote_id
        .get(cal_slug)
        .cloned();
    let candidate_cal_ids: Vec<String> = if let Some(cid) = cached_cal_id {
        vec![cid]
    } else if let Ok(cals) = api_client.list_api_calendars(token).await {
        cals.iter()
            .filter_map(|c| {
                let id = json_val_to_string(c.get("id").or_else(|| c.get("public_id")));
                (!id.is_empty()).then_some(id)
            })
            .collect()
    } else {
        Vec::new()
    };

    for remote_cal_id in candidate_cal_ids {
        if let Ok(events) = api_client
            .list_api_calendar_events(token, &remote_cal_id)
            .await
        {
            for ev in events {
                let ev_uid = json_val_to_string(ev.get("uid"));
                let ev_id = json_val_to_string(ev.get("id").or_else(|| ev.get("public_id")));
                let matches_uid = ev_uid == target_uid
                    || ev_id == target_uid
                    || mapped_srv_uid.as_deref() == Some(ev_uid.as_str())
                    || derived_opaque.as_deref() == Some(ev_uid.as_str());
                if !ev_id.is_empty() && matches_uid {
                    api_client.delete_api_calendar_event(token, &ev_id).await?;
                    return Ok(());
                }
            }
        }
    }

    Ok(())
}

pub(super) struct ContactPutTarget<'a> {
    pub(super) local_path: &'a str,
    pub(super) contact_seg: &'a str,
    pub(super) vcard_body: &'a str,
}

pub(super) async fn flush_outbound_contact_put_via_api(
    api_client: &ElektrineApiClient,
    state: &SharedDaemonState,
    token: &str,
    user_id: Option<u64>,
    contacts_key: Option<&[u8; 32]>,
    target: ContactPutTarget<'_>,
) -> Result<Option<String>, String> {
    let uid_num = if contacts_key.is_some() {
        user_id.ok_or_else(|| "missing_authenticated_user_id_for_contact".to_string())?
    } else {
        user_id.unwrap_or(0)
    };
    let fallback_uid = target.contact_seg.trim_end_matches(".vcf");
    let parsed_cnt = parse_vcard_contact(target.vcard_body, fallback_uid);

    let (prev_cnt_id, existing_srv_uid) = {
        let st = state.read().await;
        (
            st.contact_path_to_id.get(target.local_path).cloned(),
            st.contact_path_to_server_uid
                .get(target.local_path)
                .cloned(),
        )
    };

    let (server_uid, payload) = if let Some(key) = contacts_key {
        let srv_uid =
            existing_srv_uid.unwrap_or_else(|| derive_opaque_zk_uid(key, &parsed_cnt.uid));
        let sealed = seal_zk_contact(key, uid_num, &parsed_cnt, target.vcard_body, &srv_uid)?;
        (srv_uid, sealed)
    } else {
        let email = parsed_cnt
            .email
            .clone()
            .unwrap_or_else(|| format!("carddav-{}@elektrine.local", parsed_cnt.uid));
        (
            parsed_cnt.uid.clone(),
            serde_json::json!({
                "uid": parsed_cnt.uid,
                "name": parsed_cnt.name,
                "first_name": parsed_cnt.first_name,
                "last_name": parsed_cnt.last_name,
                "email": email,
                "emails": parsed_cnt.emails,
                "phone": parsed_cnt.phone,
                "phones": parsed_cnt.phones,
                "addresses": parsed_cnt.addresses,
                "organization": parsed_cnt.organization,
                "title": parsed_cnt.title,
                "notes": parsed_cnt.notes,
                "birthday": parsed_cnt.birthday,
                "anniversary": parsed_cnt.anniversary,
                "pgp_public_key": parsed_cnt.pgp_public_key,
                "vcard_data": target.vcard_body,
            }),
        )
    };

    let resp_json = if let Some(ref cnt_id) = prev_cnt_id {
        match api_client.update_api_contact(token, cnt_id, &payload).await {
            Ok(resp) => resp,
            Err(err) if err.starts_with("contacts_api_update_http_404") => {
                api_client.create_api_contact(token, &payload).await?
            }
            Err(err) => return Err(err),
        }
    } else {
        api_client.create_api_contact(token, &payload).await?
    };

    {
        let mut st = state.write().await;
        st.contact_path_to_server_uid
            .insert(target.local_path.to_string(), server_uid);
    }

    let cnt_id = json_val_to_string(resp_json.get("id"));
    if !cnt_id.is_empty() {
        state
            .write()
            .await
            .contact_path_to_id
            .insert(target.local_path.to_string(), cnt_id.clone());
        Ok(Some(cnt_id))
    } else {
        Ok(prev_cnt_id)
    }
}

pub(super) async fn flush_outbound_contact_delete_via_api(
    api_client: &ElektrineApiClient,
    state: &SharedDaemonState,
    token: &str,
    contacts_key: Option<&[u8; 32]>,
    local_path: &str,
    contact_seg: &str,
) -> Result<(), String> {
    let (known_cnt_id, mapped_srv_uid) = {
        let mut st = state.write().await;
        let cid = st.contact_path_to_id.remove(local_path);
        let srv_uid = st.contact_path_to_server_uid.remove(local_path);
        if let Some(ref id_str) = cid {
            st.synced_contact_revisions.remove(id_str);
            st.synced_contact_ids.remove(id_str);
        }
        (cid, srv_uid)
    };

    if let Some(cnt_id) = known_cnt_id {
        return api_client.delete_api_contact(token, &cnt_id).await;
    }

    let target_uid = contact_seg.trim_end_matches(".vcf");
    if target_uid.is_empty() {
        return Ok(());
    }
    let derived_opaque = contacts_key.map(|k| derive_opaque_zk_uid(k, target_uid));

    if let Ok(contacts) = api_client.list_api_contacts(token).await {
        for cnt in contacts {
            let cnt_uid = json_val_to_string(cnt.get("uid"));
            let cnt_id = json_val_to_string(cnt.get("id"));
            let matches_uid = cnt_uid == target_uid
                || cnt_id == target_uid
                || mapped_srv_uid.as_deref() == Some(cnt_uid.as_str())
                || derived_opaque.as_deref() == Some(cnt_uid.as_str());
            if !cnt_id.is_empty() && matches_uid {
                api_client.delete_api_contact(token, &cnt_id).await?;
                return Ok(());
            }
        }
    }

    Ok(())
}

pub(super) const SOMA_CHUNKED_UPLOAD_THRESHOLD_BYTES: usize = 12 * 1024 * 1024;
pub(super) const SOMA_CHUNK_PLAIN_BYTES: usize = 4 * 1024 * 1024;

#[allow(clippy::too_many_arguments)]
pub(super) async fn flush_outbound_dav_op(
    api_client: &ElektrineApiClient,
    vault: &SharedVault,
    state: &SharedDaemonState,
    token: &str,
    username: &str,
    user_id: Option<u64>,
    subkeys: Option<&crate::vault::FeatureSubkeys>,
    op: &OutboundDavOp,
) -> Result<OutboundDavUploaded, String> {
    match op {
        OutboundDavOp::Put {
            path,
            content_type,
            data,
        } => {
            if let Some(rest) = path.strip_prefix("/calendars/") {
                let trimmed = rest.trim_matches('/');
                if trimmed.is_empty() {
                    return Ok(OutboundDavUploaded::None);
                }
                let (cal_id, event_seg) = match trimmed.split_once('/') {
                    Some((c, f)) if !f.is_empty() => (c, f),
                    _ => ("default", trimmed),
                };
                let ical_body = String::from_utf8_lossy(data);
                if let Some(sk) = subkeys {
                    let uploaded_ev_id = flush_outbound_calendar_put_via_api(
                        api_client,
                        state,
                        token,
                        user_id,
                        Some(&sk.cal_key),
                        CalendarPutTarget {
                            local_path: path,
                            cal_slug: cal_id,
                            event_seg,
                            ical_body: &ical_body,
                        },
                    )
                    .await?;
                    return Ok(uploaded_ev_id.map_or(
                        OutboundDavUploaded::None,
                        OutboundDavUploaded::CalendarEvent,
                    ));
                }

                let use_calendar_api = state
                    .read()
                    .await
                    .calendar_path_to_event_id
                    .contains_key(path);

                let dav_put_res = if use_calendar_api {
                    Err("caldav_put_http_403".to_string())
                } else {
                    api_client
                        .put_caldav_event(token, username, cal_id, event_seg, &ical_body)
                        .await
                };

                match dav_put_res {
                    Ok(()) => Ok(OutboundDavUploaded::None),
                    Err(err)
                        if err.starts_with("caldav_put_http_403")
                            || err.starts_with("caldav_put_http_404") =>
                    {
                        let uploaded_ev_id = flush_outbound_calendar_put_via_api(
                            api_client,
                            state,
                            token,
                            user_id,
                            None,
                            CalendarPutTarget {
                                local_path: path,
                                cal_slug: cal_id,
                                event_seg,
                                ical_body: &ical_body,
                            },
                        )
                        .await?;
                        Ok(uploaded_ev_id.map_or(
                            OutboundDavUploaded::None,
                            OutboundDavUploaded::CalendarEvent,
                        ))
                    }
                    Err(err) => Err(err),
                }
            } else if path.starts_with("/contacts/") || path.starts_with("/addressbooks/") {
                let Some(contact_seg) = path
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                else {
                    return Ok(OutboundDavUploaded::None);
                };
                let canonical_local_path = format!("/contacts/default/{contact_seg}");
                let vcard_body = String::from_utf8_lossy(data);
                if let Some(sk) = subkeys {
                    let uploaded_cnt_id = flush_outbound_contact_put_via_api(
                        api_client,
                        state,
                        token,
                        user_id,
                        Some(&sk.contacts_key),
                        ContactPutTarget {
                            local_path: &canonical_local_path,
                            contact_seg,
                            vcard_body: &vcard_body,
                        },
                    )
                    .await?;
                    return Ok(uploaded_cnt_id
                        .map_or(OutboundDavUploaded::None, OutboundDavUploaded::Contact));
                }

                let use_contacts_api = {
                    let st = state.read().await;
                    st.contact_path_to_id.contains_key(&canonical_local_path)
                        || st.contact_path_to_id.contains_key(path)
                };

                let dav_put_res = if use_contacts_api {
                    Err("carddav_put_http_403".to_string())
                } else {
                    api_client
                        .put_carddav_contact(token, username, contact_seg, &vcard_body)
                        .await
                };

                match dav_put_res {
                    Ok(()) => Ok(OutboundDavUploaded::None),
                    Err(err)
                        if err.starts_with("carddav_put_http_403")
                            || err.starts_with("carddav_put_http_404") =>
                    {
                        let uploaded_cnt_id = flush_outbound_contact_put_via_api(
                            api_client,
                            state,
                            token,
                            user_id,
                            None,
                            ContactPutTarget {
                                local_path: &canonical_local_path,
                                contact_seg,
                                vcard_body: &vcard_body,
                            },
                        )
                        .await?;
                        Ok(uploaded_cnt_id
                            .map_or(OutboundDavUploaded::None, OutboundDavUploaded::Contact))
                    }
                    Err(err) => Err(err),
                }
            } else if let Some(rel) = path.strip_prefix("/files/") {
                let clean_rel = rel.trim_matches('/');
                if clean_rel.is_empty() {
                    return Ok(OutboundDavUploaded::None);
                }
                let (folder, leaf) = match clean_rel.rsplit_once('/') {
                    Some((dir, name)) => (dir, name),
                    None => ("", clean_rel),
                };
                if let Some(sk) = subkeys {
                    let uid = user_id
                        .ok_or_else(|| "missing_authenticated_user_id_for_soma_file".to_string())?;
                    let prev_pub_id = state.read().await.soma_path_to_public_id.get(path).cloned();
                    let server_folder = ensure_remote_zk_soma_folder(
                        api_client,
                        state,
                        token,
                        &sk.soma_key,
                        Some(uid),
                        folder,
                    )
                    .await?;
                    let eff_ct = if content_type.is_empty() {
                        "application/octet-stream"
                    } else {
                        content_type.as_str()
                    };
                    let resp_json = if data.len() > SOMA_CHUNKED_UPLOAD_THRESHOLD_BYTES {
                        upload_zk_soma_file_chunked(
                            api_client,
                            token,
                            &sk.soma_key,
                            Some(uid),
                            &server_folder,
                            leaf,
                            eff_ct,
                            data,
                            SOMA_CHUNK_PLAIN_BYTES,
                        )
                        .await?
                    } else {
                        let (transport_name, container) =
                            seal_eksoma01_container(&sk.soma_key, Some(uid), leaf, eff_ct, data)?;
                        api_client
                            .upload_zk_soma_file(token, &server_folder, &transport_name, &container)
                            .await?
                    };
                    let pub_id = resp_json
                        .get("public_id")
                        .or_else(|| resp_json.pointer("/file/public_id"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    if let Some(ref pid) = pub_id {
                        if let Some(ref old_pid) = prev_pub_id
                            && old_pid != pid
                        {
                            let _ = api_client.delete_soma_file_by_id(token, old_pid).await;
                            let mut st = state.write().await;
                            st.synced_soma_revisions.remove(old_pid);
                            st.synced_soma_public_ids.remove(old_pid);
                        }
                        state
                            .write()
                            .await
                            .soma_path_to_public_id
                            .insert(path.clone(), pid.clone());
                    }
                    return Ok(
                        pub_id.map_or(OutboundDavUploaded::None, OutboundDavUploaded::SomaFile)
                    );
                }

                api_client
                    .put_soma_file(token, username, clean_rel, data)
                    .await?;
                Ok(OutboundDavUploaded::None)
            } else if path.starts_with("/engram/") {
                flush_outbound_engram_put(api_client, state, token, user_id, subkeys, path, data)
                    .await
            } else {
                Ok(OutboundDavUploaded::None)
            }
        }
        OutboundDavOp::Delete { path } => {
            if let Some(rest) = path.strip_prefix("/calendars/") {
                let trimmed = rest.trim_matches('/');
                if trimmed.is_empty() {
                    return Ok(OutboundDavUploaded::None);
                }
                let (cal_id, event_seg) = match trimmed.split_once('/') {
                    Some((c, f)) if !f.is_empty() => (c, f),
                    _ => ("default", trimmed),
                };
                if let Some(sk) = subkeys {
                    flush_outbound_calendar_delete_via_api(
                        api_client,
                        state,
                        token,
                        Some(&sk.cal_key),
                        path,
                        cal_id,
                        event_seg,
                    )
                    .await?;
                    return Ok(OutboundDavUploaded::None);
                }
                let use_calendar_api = state
                    .read()
                    .await
                    .calendar_path_to_event_id
                    .contains_key(path);
                if use_calendar_api {
                    flush_outbound_calendar_delete_via_api(
                        api_client, state, token, None, path, cal_id, event_seg,
                    )
                    .await?;
                } else if let Err(err) = api_client
                    .delete_caldav_event(token, username, cal_id, event_seg)
                    .await
                {
                    if err.starts_with("caldav_delete_http_403") {
                        flush_outbound_calendar_delete_via_api(
                            api_client, state, token, None, path, cal_id, event_seg,
                        )
                        .await?;
                    } else {
                        return Err(err);
                    }
                }
                Ok(OutboundDavUploaded::None)
            } else if path.starts_with("/contacts/") || path.starts_with("/addressbooks/") {
                if let Some(contact_seg) = path
                    .trim_end_matches('/')
                    .rsplit('/')
                    .next()
                    .filter(|s| !s.is_empty())
                {
                    let canonical_local_path = format!("/contacts/default/{contact_seg}");
                    if let Some(sk) = subkeys {
                        flush_outbound_contact_delete_via_api(
                            api_client,
                            state,
                            token,
                            Some(&sk.contacts_key),
                            &canonical_local_path,
                            contact_seg,
                        )
                        .await?;
                        return Ok(OutboundDavUploaded::None);
                    }
                    let use_contacts_api = {
                        let st = state.read().await;
                        st.contact_path_to_id.contains_key(&canonical_local_path)
                            || st.contact_path_to_id.contains_key(path)
                    };
                    if use_contacts_api {
                        flush_outbound_contact_delete_via_api(
                            api_client,
                            state,
                            token,
                            None,
                            &canonical_local_path,
                            contact_seg,
                        )
                        .await?;
                    } else if let Err(err) = api_client
                        .delete_carddav_contact(token, username, contact_seg)
                        .await
                    {
                        if err.starts_with("carddav_delete_http_403") {
                            flush_outbound_contact_delete_via_api(
                                api_client,
                                state,
                                token,
                                None,
                                &canonical_local_path,
                                contact_seg,
                            )
                            .await?;
                        } else {
                            return Err(err);
                        }
                    }
                }
                Ok(OutboundDavUploaded::None)
            } else if let Some(rel) = path.strip_prefix("/files/") {
                let clean_rel = rel.trim_matches('/');
                if !clean_rel.is_empty() {
                    let known_pub_id = {
                        let mut st = state.write().await;
                        let pid = st.soma_path_to_public_id.remove(path);
                        if let Some(ref id_str) = pid {
                            st.synced_soma_revisions.remove(id_str);
                            st.synced_soma_public_ids.remove(id_str);
                        }
                        pid
                    };
                    if let Some(pub_id) = known_pub_id {
                        api_client.delete_soma_file_by_id(token, &pub_id).await?;
                    } else if subkeys.is_none() {
                        api_client
                            .delete_soma_file(token, username, clean_rel)
                            .await?;
                    }
                }
                Ok(OutboundDavUploaded::None)
            } else if path.starts_with("/engram/") {
                flush_outbound_engram_delete(api_client, state, token, path).await
            } else {
                Ok(OutboundDavUploaded::None)
            }
        }
        OutboundDavOp::Mkcol { path } => {
            if let Some(rel) = path.strip_prefix("/files/") {
                let clean_rel = rel.trim_matches('/');
                if !clean_rel.is_empty() {
                    if let Some(sk) = subkeys {
                        let _ = ensure_remote_zk_soma_folder(
                            api_client,
                            state,
                            token,
                            &sk.soma_key,
                            user_id,
                            clean_rel,
                        )
                        .await?;
                    } else {
                        let _ = api_client.create_soma_folder(token, clean_rel, None).await;
                    }
                    state
                        .write()
                        .await
                        .synced_soma_folders
                        .insert(format!("/files/{clean_rel}/"));
                }
            } else if let Some(rest) = path.strip_prefix("/calendars/") {
                let slug = rest.trim_matches('/');
                if !slug.is_empty() && !slug.eq_ignore_ascii_case("default") {
                    let cal_key = subkeys.map(|s| &s.cal_key);
                    let custom_props = vault
                        .read()
                        .await
                        .get_webdav_collection_props(path)
                        .cloned();
                    let uid_num = if cal_key.is_some() {
                        user_id.ok_or_else(|| {
                            "missing_authenticated_user_id_for_calendar_mkcol".to_string()
                        })?
                    } else {
                        user_id.unwrap_or(0)
                    };
                    let _ = ensure_remote_calendar_id_with_props(
                        api_client,
                        state,
                        token,
                        cal_key,
                        uid_num,
                        slug,
                        custom_props.as_ref(),
                    )
                    .await?;
                }
            } else if let Some(rel) = path.strip_prefix("/engram/") {
                let project_name = rel.trim_matches('/');
                if !project_name.is_empty() && !project_name.eq_ignore_ascii_case("inbox") {
                    let _ = ensure_remote_engram_project(
                        api_client,
                        state,
                        token,
                        user_id,
                        subkeys,
                        project_name,
                    )
                    .await?;
                }
            }
            Ok(OutboundDavUploaded::None)
        }
        OutboundDavOp::DeleteCol { path } => {
            if let Some(rel) = path.strip_prefix("/files/") {
                let clean_rel = rel.trim_matches('/');
                if !clean_rel.is_empty() {
                    let srv_folder = {
                        let mut st = state.write().await;
                        st.synced_soma_folders
                            .remove(&format!("/files/{clean_rel}/"));
                        st.soma_local_to_server_folder.remove(clean_rel)
                    };
                    if subkeys.is_some() {
                        if let Some(srv_target) = srv_folder {
                            api_client.delete_soma_folder(token, &srv_target).await?;
                        }
                    } else {
                        let target = srv_folder.as_deref().unwrap_or(clean_rel);
                        if api_client.delete_soma_folder(token, target).await.is_err() {
                            let _ = api_client.delete_soma_file(token, username, target).await;
                        }
                    }
                }
            } else if let Some(rel) = path.strip_prefix("/engram/") {
                let project_name = rel.trim_matches('/');
                if !project_name.is_empty()
                    && !project_name.contains('/')
                    && !project_name.eq_ignore_ascii_case("inbox")
                {
                    let key = project_name.to_lowercase();
                    let known_pid = {
                        let mut st = state.write().await;
                        let pid = st.engram_project_name_to_id.remove(&key);
                        if let Some(ref id) = pid {
                            st.engram_project_id_to_name.remove(id);
                        }
                        pid
                    };
                    if let Some(pid) = known_pid {
                        api_client.delete_api_engram_project(token, &pid).await?;
                    }
                }
            }
            Ok(OutboundDavUploaded::None)
        }
    }
}
