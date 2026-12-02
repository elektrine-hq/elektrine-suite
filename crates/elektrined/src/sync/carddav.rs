use super::*;

pub(super) async fn sync_inbound_contact_item(
    ctx: &InboundSyncContext<'_>,
    item: &serde_json::Value,
    handled: &mut HashSet<String>,
) -> bool {
    sync_inbound_contact_item_returning_path(ctx, item, handled)
        .await
        .is_some()
}

pub(super) async fn sync_inbound_contact_item_returning_path(
    ctx: &InboundSyncContext<'_>,
    item: &serde_json::Value,
    handled: &mut HashSet<String>,
) -> Option<String> {
    let raw_id = json_val_to_string(item.get("id"));
    let bare_id = strip_typed_id_prefix(&raw_id).to_string();
    let uid_field = json_val_to_string(item.get("uid"));
    let path_field = json_val_to_string(item.get("path"));

    let rid_source = if !uid_field.is_empty() {
        uid_field.as_str()
    } else if !bare_id.is_empty() {
        bare_id.as_str()
    } else {
        path_field
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("")
    };
    let rid_stem = rid_source.trim_end_matches(".vcf");
    if rid_stem.is_empty() {
        return None;
    }

    let local_path = format!("/contacts/default/{rid_stem}.vcf");

    if is_change_deleted(item) {
        let mapped_local = {
            let mut st = ctx.state.write().await;
            let found = st
                .contact_path_to_server_uid
                .iter()
                .find(|(_, srv_uid)| {
                    srv_uid.as_str() == rid_stem
                        || (!uid_field.is_empty() && srv_uid.as_str() == uid_field.as_str())
                })
                .map(|(lp, _)| lp.clone());
            if let Some(ref lp) = found {
                st.contact_path_to_server_uid.remove(lp);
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
            "contact",
            &[&raw_id, &bare_id, &uid_field, rid_stem],
        );
        return Some(eff_del_path);
    }

    let inline_vcard = item
        .get("vcard_data")
        .or_else(|| item.get("vcard"))
        .or_else(|| item.get("data"))
        .and_then(|v| v.as_str())
        .filter(|s| s.contains("BEGIN:VCARD"))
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

    let uid_num = ctx
        .user_id
        .or_else(|| item.get("user_id").and_then(|v| v.as_u64()))
        .unwrap_or(1);

    let external_rids: Vec<&str> = [&uid_field, &bare_id, &raw_id, rid_stem]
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

    let resolved_vcard = if let (Some(env), Some(sk)) = (inline_env, ctx.subkeys) {
        decrypt_contact_envelope(&sk.contacts_key, &env, uid_num, &candidate_rids)
            .map(|plain| ensure_vcard_payload(&plain, rid_stem))
    } else if ctx.subkeys.is_some() {
        None
    } else if let Some(vc) = inline_vcard {
        Some(vc)
    } else if item
        .get("name")
        .or_else(|| item.get("display_name"))
        .or_else(|| item.get("fn"))
        .or_else(|| item.get("email"))
        .and_then(|v| v.as_str())
        .filter(|s| *s != "Encrypted contact")
        .is_some()
    {
        Some(json_contact_to_vcard(item, rid_stem))
    } else {
        ctx.api_client
            .get_carddav_contact(ctx.token, ctx.username, rid_stem)
            .await
            .ok()
    };

    if let Some(decrypted_vcard) = resolved_vcard {
        let effective_local_path = if ctx.subkeys.is_some() {
            let parsed = parse_vcard_contact(&decrypted_vcard, rid_stem);
            let safe_uid = sanitize_dav_uid_segment(&parsed.uid, rid_stem);
            format!("/contacts/default/{safe_uid}.vcf")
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
                st.contact_path_to_server_uid
                    .insert(effective_local_path.clone(), server_uid_to_record);
            }
            if !bare_id.is_empty() {
                st.contact_path_to_id
                    .insert(effective_local_path.clone(), bare_id.clone());
            }
        }
        let etag = format!("\"{}\"", short_blake3_hex(decrypted_vcard.as_bytes()));
        let mut v = ctx.vault.write().await;
        if !v.has_pending_dav_op(&effective_local_path)
            && v.store_webdav_item(WebDavItem {
                path: effective_local_path.clone(),
                content_type: "text/vcard; charset=utf-8".to_string(),
                etag,
                modified_at: ctx.now_date.to_string(),
                data: decrypted_vcard.into_bytes(),
                body_blob: None,
            })
            .is_err()
        {
            return None;
        }
        record_handled_keys(
            handled,
            "contact",
            &[&raw_id, &bare_id, &uid_field, rid_stem],
        );
        return Some(effective_local_path);
    }
    None
}

pub(super) fn compute_contact_revision_fp(item: &serde_json::Value) -> String {
    let mut h = Hasher::new();
    for field in [
        "id",
        "uid",
        "etag",
        "updated_at",
        "name",
        "email",
        "phone",
        "organization",
        "notes",
        "vcard_data",
    ] {
        let val_str = json_val_to_string(item.get(field));
        h.update(val_str.as_bytes());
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

pub(super) async fn sync_contacts_via_api(
    ctx: &InboundSyncContext<'_>,
    just_uploaded_cnt_ids: &HashSet<String>,
) -> bool {
    let Ok(contacts) = ctx.api_client.list_api_contacts(ctx.token).await else {
        return false;
    };
    ctx.state.write().await.contacts_api_available = true;

    let mut seen_cnt_ids: HashSet<String> = HashSet::new();
    let mut dummy_handled: HashSet<String> = HashSet::new();

    for cnt_obj in &contacts {
        let cnt_id = json_val_to_string(cnt_obj.get("id"));
        let rev_fp = compute_contact_revision_fp(cnt_obj);
        let mut prev_local_path_opt: Option<String> = None;

        if !cnt_id.is_empty() {
            seen_cnt_ids.insert(cnt_id.clone());

            let cached_entry = ctx
                .state
                .read()
                .await
                .synced_contact_revisions
                .get(&cnt_id)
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
            } else if just_uploaded_cnt_ids.contains(&cnt_id) {
                let mapped_local = {
                    let st = ctx.state.read().await;
                    st.contact_path_to_id
                        .iter()
                        .find(|(_, v)| v.as_str() == cnt_id.as_str())
                        .map(|(k, _)| k.clone())
                };
                if let Some(local_p) = mapped_local
                    && ctx.vault.read().await.get_webdav_item(&local_p).is_some()
                {
                    ctx.state
                        .write()
                        .await
                        .synced_contact_revisions
                        .insert(cnt_id.clone(), (rev_fp, local_p));
                    continue;
                }
            }
        }

        if let Some(stored_local_path) =
            sync_inbound_contact_item_returning_path(ctx, cnt_obj, &mut dummy_handled).await
            && !cnt_id.is_empty()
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
                    .contact_path_to_id
                    .get(&prev_local)
                    .is_some_and(|id| id == &cnt_id)
                {
                    st.contact_path_to_id.remove(&prev_local);
                }
            }
            let mut st = ctx.state.write().await;
            st.synced_contact_ids.insert(cnt_id.clone());
            st.synced_contact_revisions
                .insert(cnt_id.clone(), (rev_fp, stored_local_path.clone()));
            st.contact_path_to_id.insert(stored_local_path, cnt_id);
        }
    }

    let stale_entries: Vec<(String, String)> = {
        let st = ctx.state.read().await;
        st.synced_contact_revisions
            .iter()
            .filter(|(cid, _)| {
                !seen_cnt_ids.contains(*cid) && !just_uploaded_cnt_ids.contains(*cid)
            })
            .map(|(cid, (_, local_p))| (cid.clone(), local_p.clone()))
            .collect()
    };

    if !stale_entries.is_empty() {
        let mut v = ctx.vault.write().await;
        let mut st = ctx.state.write().await;
        for (stale_cid, stale_path) in stale_entries {
            if !v.has_pending_dav_op(&stale_path) {
                v.remove_webdav_item(&stale_path);
                st.synced_contact_revisions.remove(&stale_cid);
                st.synced_contact_ids.remove(&stale_cid);
                if st
                    .contact_path_to_id
                    .get(&stale_path)
                    .is_some_and(|id| id == &stale_cid)
                {
                    st.contact_path_to_id.remove(&stale_path);
                }
            }
        }
    }

    true
}

#[derive(Debug, Clone)]
pub(super) struct ParsedVCardContact {
    pub(super) uid: String,
    pub(super) name: String,
    pub(super) first_name: Option<String>,
    pub(super) last_name: Option<String>,
    pub(super) email: Option<String>,
    pub(super) emails: Vec<serde_json::Value>,
    pub(super) phone: Option<String>,
    pub(super) phones: Vec<serde_json::Value>,
    pub(super) addresses: Vec<serde_json::Value>,
    pub(super) organization: Option<String>,
    pub(super) title: Option<String>,
    pub(super) notes: Option<String>,
    pub(super) birthday: Option<String>,
    pub(super) anniversary: Option<String>,
    pub(super) photo_data: Option<String>,
    pub(super) photo_content_type: Option<String>,
    pub(super) pgp_public_key: Option<String>,
}

pub(super) fn split_unescaped_vcard(s: &str, sep: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            cur.push('\\');
            cur.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == sep {
            parts.push(cur);
            cur = String::new();
        } else {
            cur.push(ch);
        }
    }
    if escaped {
        cur.push('\\');
    }
    parts.push(cur);
    parts
}

pub(super) fn decode_vcard_quoted_printable(input: &str) -> String {
    let unfolded = input.replace("=\r\n", "").replace("=\n", "");
    let bytes = unfolded.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'='
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(byte_val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(byte_val);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn parse_vcard_contact(vcard: &str, fallback_uid: &str) -> ParsedVCardContact {
    let lines = unfold_ical_lines(vcard);
    let mut in_vcard = false;
    let mut uid = String::new();
    let mut name = String::new();
    let mut first_name: Option<String> = None;
    let mut last_name: Option<String> = None;
    let mut email: Option<String> = None;
    let mut emails: Vec<serde_json::Value> = Vec::new();
    let mut phone: Option<String> = None;
    let mut phones: Vec<serde_json::Value> = Vec::new();
    let mut addresses: Vec<serde_json::Value> = Vec::new();
    let mut organization: Option<String> = None;
    let mut title: Option<String> = None;
    let mut notes: Option<String> = None;
    let mut birthday: Option<String> = None;
    let mut anniversary: Option<String> = None;
    let mut photo_data: Option<String> = None;
    let mut photo_content_type: Option<String> = None;
    let mut pgp_public_key: Option<String> = None;

    for raw_line in &lines {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.eq_ignore_ascii_case("BEGIN:VCARD") {
            in_vcard = true;
            continue;
        }
        if line.eq_ignore_ascii_case("END:VCARD") {
            if in_vcard {
                break;
            }
            continue;
        }
        if !in_vcard {
            continue;
        }

        let Some((raw_prop_name, params, val)) = split_ical_property(line) else {
            continue;
        };
        let prop_name = raw_prop_name
            .rsplit('.')
            .next()
            .unwrap_or(raw_prop_name.as_str());

        let mut types: Vec<String> = Vec::new();
        let mut is_qp = false;
        for (pk, pv) in &params {
            if pk == "TYPE" {
                for t in pv.split(',') {
                    let ct = t.trim().to_ascii_lowercase();
                    if !ct.is_empty() && ct != "internet" && ct != "pref" {
                        types.push(ct);
                    }
                }
            } else if pk == "ENCODING" && pv.eq_ignore_ascii_case("QUOTED-PRINTABLE") {
                is_qp = true;
            }
        }
        if let Some(colon_pos) = line.find(':') {
            for bare_tok in line[..colon_pos].split(';').skip(1) {
                if !bare_tok.contains('=') {
                    let ct = bare_tok.trim().to_ascii_lowercase();
                    if !ct.is_empty() && ct != "internet" && ct != "pref" {
                        types.push(ct);
                    }
                }
            }
        }

        let decoded_val = if is_qp {
            decode_vcard_quoted_printable(val)
        } else {
            val.to_string()
        };

        match prop_name {
            "UID" => {
                let u = unescape_ical_text(decoded_val.trim());
                if !u.trim().is_empty() {
                    uid = u.trim().to_string();
                }
            }
            "FN" => {
                let f = unescape_ical_text(decoded_val.trim());
                if !f.trim().is_empty() {
                    name = f.trim().to_string();
                }
            }
            "N" => {
                let n_parts: Vec<String> = split_unescaped_vcard(&decoded_val, ';')
                    .into_iter()
                    .map(|p| unescape_ical_text(p.trim()))
                    .collect();
                if let Some(ln) = n_parts.first().filter(|s| !s.is_empty()) {
                    last_name = Some(ln.clone());
                }
                if let Some(fn_part) = n_parts.get(1).filter(|s| !s.is_empty()) {
                    first_name = Some(fn_part.clone());
                }
            }
            "EMAIL" => {
                let addr = unescape_ical_text(decoded_val.trim());
                if !addr.is_empty() {
                    if email.is_none() {
                        email = Some(addr.clone());
                    }
                    let t_val = types
                        .first()
                        .cloned()
                        .map_or(serde_json::Value::Null, serde_json::Value::String);
                    emails.push(serde_json::json!({
                        "email": addr,
                        "type": t_val,
                    }));
                }
            }
            "TEL" => {
                let num = unescape_ical_text(decoded_val.trim());
                if !num.is_empty() {
                    if phone.is_none() {
                        phone = Some(num.clone());
                    }
                    let t_val = types
                        .first()
                        .cloned()
                        .map_or(serde_json::Value::Null, serde_json::Value::String);
                    phones.push(serde_json::json!({
                        "number": num,
                        "type": t_val,
                    }));
                }
            }
            "ADR" => {
                let a_parts: Vec<String> = split_unescaped_vcard(&decoded_val, ';')
                    .into_iter()
                    .map(|p| unescape_ical_text(p.trim()))
                    .collect();
                let opt_at = |idx: usize| -> Option<String> {
                    a_parts.get(idx).filter(|s| !s.is_empty()).cloned()
                };
                let street = opt_at(2);
                let city = opt_at(3);
                let state = opt_at(4);
                let postal_code = opt_at(5);
                let country = opt_at(6);
                if street.is_some()
                    || city.is_some()
                    || state.is_some()
                    || postal_code.is_some()
                    || country.is_some()
                {
                    addresses.push(serde_json::json!({
                        "street": street,
                        "city": city,
                        "state": state,
                        "postal_code": postal_code,
                        "country": country,
                        "type": types.first().cloned(),
                    }));
                }
            }
            "ORG" => {
                let org_parts: Vec<String> = split_unescaped_vcard(&decoded_val, ';')
                    .into_iter()
                    .map(|p| unescape_ical_text(p.trim()))
                    .filter(|s| !s.is_empty())
                    .collect();
                if !org_parts.is_empty() {
                    organization = Some(org_parts.join(" - "));
                }
            }
            "TITLE" => {
                let t = unescape_ical_text(decoded_val.trim());
                if !t.is_empty() {
                    title = Some(t);
                }
            }
            "NOTE" => {
                let n = unescape_ical_text(&decoded_val);
                if !n.is_empty() {
                    notes = Some(n);
                }
            }
            "BDAY" => {
                let b = unescape_ical_text(decoded_val.trim());
                if b.len() == 8 && b.chars().all(|c| c.is_ascii_digit()) {
                    birthday = Some(format!("{}-{}-{}", &b[0..4], &b[4..6], &b[6..8]));
                } else if !b.is_empty() {
                    birthday = Some(b);
                }
            }
            "ANNIVERSARY" => {
                let a = unescape_ical_text(decoded_val.trim());
                if a.len() == 8 && a.chars().all(|c| c.is_ascii_digit()) {
                    anniversary = Some(format!("{}-{}-{}", &a[0..4], &a[4..6], &a[6..8]));
                } else if !a.is_empty() {
                    anniversary = Some(a);
                }
            }
            "PHOTO" => {
                let pv = decoded_val.trim();
                if let Some(after_data) = pv.strip_prefix("data:") {
                    if let Some((meta, b64)) = after_data.split_once(',') {
                        photo_content_type =
                            Some(meta.split(';').next().unwrap_or("image/jpeg").to_string());
                        photo_data = Some(b64.trim().to_string());
                    }
                } else if !pv.is_empty() {
                    let sub = types.first().map(|s| s.as_str()).unwrap_or("jpeg");
                    photo_content_type = Some(if sub.contains('/') {
                        sub.to_string()
                    } else {
                        format!("image/{sub}")
                    });
                    photo_data = Some(pv.to_string());
                }
            }
            "KEY" => {
                let kv = unescape_ical_text(decoded_val.trim());
                if !kv.is_empty() {
                    pgp_public_key = Some(kv);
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

    let final_name = if !name.is_empty() {
        name
    } else {
        let combined = format!(
            "{} {}",
            first_name.as_deref().unwrap_or(""),
            last_name.as_deref().unwrap_or("")
        )
        .trim()
        .to_string();
        if !combined.is_empty() {
            combined
        } else if let Some(ref em) = email {
            em.clone()
        } else {
            "Unnamed Contact".to_string()
        }
    };

    ParsedVCardContact {
        uid: final_uid,
        name: final_name,
        first_name,
        last_name,
        email,
        emails,
        phone,
        phones,
        addresses,
        organization,
        title,
        notes,
        birthday,
        anniversary,
        photo_data,
        photo_content_type,
        pgp_public_key,
    }
}

pub(super) fn seal_zk_contact(
    contacts_key: &[u8; 32],
    uid_num: u64,
    c: &ParsedVCardContact,
    raw_vcard: &str,
    server_uid: &str,
) -> Result<serde_json::Value, String> {
    let plain_contact = serde_json::json!({
        "uid": c.uid,
        "name": c.name,
        "first_name": c.first_name,
        "last_name": c.last_name,
        "email": c.email,
        "emails": c.emails,
        "phone": c.phone,
        "phones": c.phones,
        "addresses": c.addresses,
        "organization": c.organization,
        "title": c.title,
        "notes": c.notes,
        "birthday": c.birthday,
        "anniversary": c.anniversary,
        "photo_data": c.photo_data,
        "photo_content_type": c.photo_content_type,
        "pgp_public_key": c.pgp_public_key,
        "vcard_data": raw_vcard,
    });
    let mut plain_bytes =
        serde_json::to_vec(&plain_contact).map_err(|e| format!("contact_json_err: {e}"))?;
    let aad = serde_json::json!({
        "purpose": "contacts",
        "rid": server_uid,
        "uid": uid_num,
        "v": 3,
    });
    let env_res = envelope_v3_encrypt(contacts_key, &plain_bytes, &aad, Some(512));
    plain_bytes.zeroize();
    let env = env_res.map_err(|e| format!("contact_encrypt_err: {e}"))?;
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

pub(super) fn decrypt_contact_envelope(
    contacts_key: &[u8; 32],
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
            "purpose": "contacts",
            "rid": r,
            "uid": uid_num,
            "v": 3
        }));
        aads.push(serde_json::json!({
            "field": "contact",
            "purpose": "contacts",
            "rid": r,
            "uid": uid_num,
            "v": 3
        }));
        aads.push(serde_json::json!({
            "purpose": "contact",
            "rid": r,
            "uid": uid_num,
            "v": 3
        }));
        aads.push(serde_json::json!({
            "purpose": "carddav-contact",
            "uid": r,
            "v": 3
        }));
    }
    aads.push(serde_json::json!({
        "purpose": "contact",
        "uid": uid_num,
        "v": 3
    }));
    aads.push(serde_json::json!({
        "purpose": "contacts",
        "uid": uid_num,
        "v": 3
    }));

    for aad in &aads {
        if let Ok(bytes) = envelope_v3_decrypt(contacts_key, env, aad)
            && let Ok(text) = String::from_utf8(bytes)
        {
            return Some(text);
        }
    }
    None
}

pub(super) fn ensure_vcard_payload(plain: &str, fallback_uid: &str) -> String {
    if plain.trim_start().starts_with("BEGIN:VCARD") {
        return plain.to_string();
    }
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(plain) {
        if let Some(vc) = val
            .get("vcard_data")
            .or_else(|| val.get("vcard"))
            .and_then(|v| v.as_str())
            .filter(|s| s.contains("BEGIN:VCARD"))
        {
            return vc.to_string();
        }
        if val.is_object() {
            return json_contact_to_vcard(&val, fallback_uid);
        }
    }
    plain.to_string()
}

pub(super) fn escape_vcard_value(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\r', "")
        .replace('\n', "\\n")
        .replace(';', "\\;")
}

pub(super) fn json_contact_to_vcard(val: &serde_json::Value, fallback_uid: &str) -> String {
    let uid = val
        .get("uid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_uid);
    let first = val.get("first_name").and_then(|v| v.as_str()).unwrap_or("");
    let last = val.get("last_name").and_then(|v| v.as_str()).unwrap_or("");
    let combined_name = format!("{first} {last}").trim().to_string();
    let full_name = val
        .get("name")
        .or_else(|| val.get("display_name"))
        .or_else(|| val.get("fn"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or(if combined_name.is_empty() {
            uid
        } else {
            combined_name.as_str()
        });

    let mut out = String::from("BEGIN:VCARD\r\nVERSION:3.0\r\n");
    out.push_str(&format!("UID:{}\r\n", escape_vcard_value(uid)));
    out.push_str(&format!("FN:{}\r\n", escape_vcard_value(full_name)));
    out.push_str(&format!(
        "N:{};{};;;\r\n",
        escape_vcard_value(last),
        escape_vcard_value(first)
    ));
    if let Some(email) = val
        .get("email")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("EMAIL:{}\r\n", escape_vcard_value(email)));
    } else if let Some(arr) = val.get("emails").and_then(|v| v.as_array()) {
        for e in arr {
            let addr = e
                .as_str()
                .or_else(|| {
                    e.get("value")
                        .or_else(|| e.get("email"))
                        .and_then(|v| v.as_str())
                })
                .unwrap_or("");
            if !addr.is_empty() {
                out.push_str(&format!("EMAIL:{}\r\n", escape_vcard_value(addr)));
            }
        }
    }
    if let Some(phone) = val
        .get("phone")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("TEL:{}\r\n", escape_vcard_value(phone)));
    }
    if let Some(org) = val
        .get("organization")
        .or_else(|| val.get("company"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("ORG:{}\r\n", escape_vcard_value(org)));
    }
    if let Some(notes) = val
        .get("notes")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("NOTE:{}\r\n", escape_vcard_value(notes)));
    }
    out.push_str("END:VCARD\r\n");
    out
}
