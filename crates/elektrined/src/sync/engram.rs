use super::*;

pub(super) fn sanitize_engram_filename(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') || ch.is_control() {
            out.push('-');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_matches('.');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.chars().take(120).collect()
    }
}

pub fn engram_format_md_with_frontmatter(title: &str, tags: &[String], body: &str) -> String {
    let mut out = String::from("---\n");
    out.push_str(&format!(
        "title: {}\n",
        serde_json::to_string(title).unwrap_or_else(|_| "\"Untitled\"".to_string())
    ));
    if !tags.is_empty() {
        let rendered: Vec<String> = tags
            .iter()
            .map(|t| t.trim().trim_start_matches('#'))
            .filter(|t| !t.is_empty())
            .map(|t| serde_json::to_string(t).unwrap_or_else(|_| format!("\"{t}\"")))
            .collect();
        if !rendered.is_empty() {
            out.push_str(&format!("tags: [{}]\n", rendered.join(", ")));
        }
    }
    out.push_str("---\n\n");
    out.push_str(body);
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

pub fn engram_parse_md_frontmatter(
    raw: &str,
    fallback_title: &str,
) -> (String, Vec<String>, String) {
    let mut title = fallback_title.to_string();
    let mut tags: Vec<String> = Vec::new();
    let normalized = raw.replace("\r\n", "\n");
    let body = if let Some(rest) = normalized.strip_prefix("---\n") {
        if let Some(end_idx) = rest.find("\n---\n").or_else(|| rest.find("\n---")) {
            let fm = &rest[..end_idx];
            let after = rest[end_idx..]
                .trim_start_matches("\n---")
                .trim_start_matches('\n');
            for line in fm.lines() {
                if let Some(val) = line.strip_prefix("title:") {
                    let v = val.trim();
                    let parsed = serde_json::from_str::<String>(v)
                        .unwrap_or_else(|_| v.trim_matches('\'').trim_matches('"').to_string());
                    if !parsed.trim().is_empty() {
                        title = parsed.trim().to_string();
                    }
                } else if let Some(val) = line.strip_prefix("tags:") {
                    let v = val.trim().trim_start_matches('[').trim_end_matches(']');
                    for part in v.split(',') {
                        let clean = part
                            .trim()
                            .trim_matches('"')
                            .trim_matches('\'')
                            .trim_start_matches('#')
                            .trim();
                        if !clean.is_empty() {
                            tags.push(clean.to_string());
                        }
                    }
                }
            }
            after.to_string()
        } else {
            normalized
        }
    } else {
        normalized
    };
    (title, tags, body)
}

pub fn engram_seal_note_envelope(
    engram_key: &[u8; 32],
    title: &str,
    body: &str,
    tags: &[String],
) -> Result<serde_json::Value, String> {
    engram_seal_note_envelope_with_context(engram_key, title, body, tags, None, None, "content")
}

pub fn engram_seal_note_envelope_with_context(
    engram_key: &[u8; 32],
    title: &str,
    body: &str,
    tags: &[String],
    user_id: Option<u64>,
    source_id: Option<&str>,
    field: &str,
) -> Result<serde_json::Value, String> {
    let field_name = if field.trim().is_empty() {
        "content"
    } else {
        field.trim()
    };
    let payload = serde_json::json!({
        "v": 1,
        "title": title,
        "body": body,
        "content": body,
        "tags": tags,
        "source_type": "markdown",
        "content_format": "markdown",
        "outgoing_links": []
    });
    let plaintext = serde_json::to_vec(&payload).map_err(|e| format!("engram_json_err: {e}"))?;
    let (aad, aad_bound) = match (user_id, source_id.map(str::trim).filter(|s| !s.is_empty())) {
        (Some(uid), Some(rid)) => (
            serde_json::json!({
                "field": field_name,
                "purpose": "engram",
                "rid": rid,
                "uid": uid,
                "v": 3
            }),
            true,
        ),
        (Some(uid), None) => (
            serde_json::json!({
                "field": field_name,
                "purpose": "elektrine-engram-source",
                "uid": uid.to_string()
            }),
            false,
        ),
        (None, _) => (
            serde_json::json!({ "purpose": "elektrine-engram-source" }),
            false,
        ),
    };
    let env = crate::crypto::envelope::envelope_v3_encrypt(engram_key, &plaintext, &aad, Some(512))
        .map_err(|e| format!("engram_encrypt_err: {e}"))?;
    let mut val = serde_json::to_value(&env).map_err(|e| format!("engram_env_json_err: {e}"))?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert(
            "label".to_string(),
            serde_json::Value::String("engram".to_string()),
        );
        if aad_bound {
            obj.insert("aad_bound".to_string(), serde_json::Value::Bool(true));
        }
    }
    Ok(val)
}

pub fn engram_open_note_envelope(
    engram_key: &[u8; 32],
    raw_env: &serde_json::Value,
    user_id: Option<u64>,
    source_id: Option<&str>,
) -> Option<(String, String, Vec<String>)> {
    let env: crate::crypto::envelope::EnvelopeV3 = serde_json::from_value(raw_env.clone()).ok()?;
    let strictly_bound = raw_env
        .get("aad_bound")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let mut candidate_aads: Vec<serde_json::Value> = Vec::new();
    if let (Some(uid), Some(rid)) = (user_id, source_id.map(str::trim).filter(|s| !s.is_empty())) {
        candidate_aads.push(serde_json::json!({
            "field": "content",
            "purpose": "engram",
            "rid": rid,
            "uid": uid,
            "v": 3
        }));
    }
    if !strictly_bound {
        if let Some(uid) = user_id {
            candidate_aads.push(serde_json::json!({
                "field": "content",
                "purpose": "elektrine-engram-source",
                "uid": uid.to_string()
            }));
        }
        candidate_aads.push(serde_json::json!({ "purpose": "elektrine-engram-source" }));
    }

    for aad in &candidate_aads {
        if let Ok(plain) = crate::crypto::envelope::envelope_v3_decrypt(engram_key, &env, aad)
            && let Ok(text) = String::from_utf8(plain)
        {
            if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&text)
                && parsed.is_object()
            {
                let title = parsed
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let body = parsed
                    .get("content")
                    .or_else(|| parsed.get("body"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let tags = parsed
                    .get("tags")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|t| t.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                let resolved_title = if title.is_empty() {
                    body.lines()
                        .map(|l| l.trim_start_matches('#').trim())
                        .find(|l| !l.is_empty())
                        .unwrap_or("Untitled")
                        .to_string()
                } else {
                    title
                };
                return Some((resolved_title, body, tags));
            }
            return Some(("Untitled".to_string(), text, Vec::new()));
        }
    }
    None
}

pub(super) fn engram_open_project_name(
    engram_key: &[u8; 32],
    project: &serde_json::Value,
    user_id: Option<u64>,
) -> Option<String> {
    if let Some(env_val) = project.get("encrypted_envelope").filter(|v| v.is_object())
        && let Ok(env) =
            serde_json::from_value::<crate::crypto::envelope::EnvelopeV3>(env_val.clone())
    {
        let pub_id = project
            .get("public_id")
            .or_else(|| project.get("id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty());
        let mut aads = Vec::new();
        if let (Some(uid), Some(pid)) = (user_id, pub_id) {
            aads.push(serde_json::json!({
                "field": "project",
                "purpose": "engram",
                "rid": pid,
                "uid": uid,
                "v": 3
            }));
        }
        aads.push(serde_json::json!({ "purpose": "elektrine-engram-project" }));
        for aad in &aads {
            if let Ok(plain) = crate::crypto::envelope::envelope_v3_decrypt(engram_key, &env, aad)
                && let Ok(v) = serde_json::from_slice::<serde_json::Value>(&plain)
                && let Some(name) = v.get("name").and_then(|n| n.as_str())
                && !name.trim().is_empty()
            {
                return Some(name.trim().to_string());
            }
        }
    }
    None
}

pub(super) fn ensure_kt_quorum_has_pubkey(
    kt_quorum: usize,
    kt_pubkey: Option<&str>,
) -> Result<(), String> {
    if kt_quorum > 0 && kt_pubkey.map(str::trim).filter(|s| !s.is_empty()).is_none() {
        return Err(
            "kt_witness_quorum_requires_trusted_kt_pubkey: configure trusted_kt_pubkey_b64 when kt_witness_quorum > 0"
                .to_string(),
        );
    }
    Ok(())
}

pub(super) async fn ensure_remote_engram_project(
    api_client: &ElektrineApiClient,
    state: &Arc<RwLock<DaemonSyncState>>,
    token: &str,
    user_id: Option<u64>,
    subkeys: Option<&crate::vault::FeatureSubkeys>,
    project_name: &str,
) -> Result<String, String> {
    let key = project_name.trim().to_lowercase();
    if let Some(existing) = state
        .read()
        .await
        .engram_project_name_to_id
        .get(&key)
        .cloned()
    {
        return Ok(existing);
    }

    let payload = if let Some(sk) = subkeys {
        let uid = user_id
            .ok_or_else(|| "missing_authenticated_user_id_for_engram_project".to_string())?;
        let pub_id = uuid::Uuid::new_v4().simple().to_string();
        let plain = serde_json::to_vec(&serde_json::json!({ "name": project_name }))
            .map_err(|e| format!("engram_project_json_err: {e}"))?;
        let aad = serde_json::json!({
            "field": "project",
            "purpose": "engram",
            "rid": pub_id,
            "uid": uid,
            "v": 3
        });
        let env =
            crate::crypto::envelope::envelope_v3_encrypt(&sk.engram_key, &plain, &aad, Some(512))
                .map_err(|e| format!("engram_project_enc_err: {e}"))?;
        let mut env_val = serde_json::to_value(&env).map_err(|e| format!("engram_env_err: {e}"))?;
        if let Some(obj) = env_val.as_object_mut() {
            obj.insert(
                "label".to_string(),
                serde_json::Value::String("engram".to_string()),
            );
        }
        serde_json::json!({
            "project": {
                "public_id": pub_id,
                "name": "Encrypted project",
                "encrypted_envelope": env_val
            }
        })
    } else {
        serde_json::json!({
            "project": {
                "name": project_name
            }
        })
    };

    let created = api_client
        .create_api_engram_project(token, &payload)
        .await?;
    let id = json_val_to_string(created.get("id").or_else(|| created.get("public_id")));
    if id.is_empty() {
        return Err("missing_created_engram_project_id".to_string());
    }
    let mut st = state.write().await;
    st.engram_project_name_to_id.insert(key, id.clone());
    st.engram_project_id_to_name
        .insert(id.clone(), project_name.to_string());
    Ok(id)
}

pub(super) async fn flush_outbound_engram_put(
    api_client: &ElektrineApiClient,
    state: &Arc<RwLock<DaemonSyncState>>,
    token: &str,
    user_id: Option<u64>,
    subkeys: Option<&crate::vault::FeatureSubkeys>,
    local_path: &str,
    data: &[u8],
) -> Result<OutboundDavUploaded, String> {
    let Some(rel) = local_path.strip_prefix("/engram/") else {
        return Ok(OutboundDavUploaded::None);
    };
    let clean_rel = rel.trim_matches('/');
    if clean_rel.is_empty() || !clean_rel.to_ascii_lowercase().ends_with(".md") {
        return Ok(OutboundDavUploaded::None);
    }

    let (folder, leaf) = match clean_rel.rsplit_once('/') {
        Some((dir, file)) => (dir, file),
        None => ("", clean_rel),
    };
    let stem = leaf
        .strip_suffix(".md")
        .or_else(|| leaf.strip_suffix(".MD"))
        .unwrap_or(leaf);
    let text = String::from_utf8_lossy(data);
    let (title, tags, body) = engram_parse_md_frontmatter(&text, stem);

    let project_id = if !folder.is_empty() && !folder.eq_ignore_ascii_case("inbox") {
        let top_project = folder.split('/').next().unwrap_or(folder);
        Some(
            ensure_remote_engram_project(api_client, state, token, user_id, subkeys, top_project)
                .await?,
        )
    } else {
        None
    };

    let existing_id = state
        .read()
        .await
        .engram_path_to_source_id
        .get(local_path)
        .cloned();

    let source_payload = if let Some(sk) = subkeys {
        let uid =
            user_id.ok_or_else(|| "missing_authenticated_user_id_for_engram_note".to_string())?;
        let sealed_content = engram_seal_note_envelope_with_context(
            &sk.engram_key,
            &title,
            &body,
            &tags,
            Some(uid),
            existing_id.as_deref(),
            "content",
        )?;
        let title_trimmed: String = title.chars().take(255).collect();
        let sealed_title = engram_seal_note_envelope_with_context(
            &sk.engram_key,
            &title_trimmed,
            "",
            &[],
            Some(uid),
            existing_id.as_deref(),
            "title",
        )?;
        let mut obj = serde_json::json!({
            "source_type": "markdown",
            "content_format": "markdown",
            "title": "Encrypted note",
            "tags": [],
            "encrypted": true,
            "encrypted_content": sealed_content,
            "encrypted_title": sealed_title
        });
        if let Some(pid) = project_id {
            obj["project_id"] = serde_json::json!(pid);
        }
        serde_json::json!({ "source": obj })
    } else {
        let mut obj = serde_json::json!({
            "source_type": "markdown",
            "content_format": "markdown",
            "title": title,
            "content": body,
            "tags": tags,
            "status": "stored"
        });
        if let Some(pid) = project_id {
            obj["project_id"] = serde_json::json!(pid);
        }
        serde_json::json!({ "source": obj })
    };

    let resp = if let Some(ref sid) = existing_id {
        api_client
            .update_api_engram_source(token, sid, &source_payload)
            .await?
    } else {
        api_client
            .create_api_engram_source(token, &source_payload)
            .await?
    };

    let source_id = resp
        .get("id")
        .map(|v| v.to_string().trim_matches('"').to_string())
        .or(existing_id);

    if let Some(ref sid) = source_id {
        state
            .write()
            .await
            .engram_path_to_source_id
            .insert(local_path.to_string(), sid.clone());
    }

    Ok(source_id.map_or(OutboundDavUploaded::None, OutboundDavUploaded::EngramNote))
}

pub(super) async fn flush_outbound_engram_delete(
    api_client: &ElektrineApiClient,
    state: &Arc<RwLock<DaemonSyncState>>,
    token: &str,
    local_path: &str,
) -> Result<OutboundDavUploaded, String> {
    let known_id = {
        let mut st = state.write().await;
        let sid = st.engram_path_to_source_id.remove(local_path);
        if let Some(ref id_str) = sid {
            st.synced_engram_revisions.remove(id_str);
            st.synced_engram_source_ids.remove(id_str);
        }
        sid
    };
    if let Some(sid) = known_id {
        api_client.delete_api_engram_source(token, &sid).await?;
    }
    Ok(OutboundDavUploaded::None)
}

pub(super) async fn sync_engram_via_api(
    ctx: &InboundSyncContext<'_>,
    just_uploaded_ids: &HashSet<String>,
) -> bool {
    let projects = match ctx.api_client.list_api_engram_projects(ctx.token).await {
        Ok(list) => list,
        Err(_) => return false,
    };
    let sources = match ctx.api_client.list_api_engram_sources(ctx.token).await {
        Ok(list) => list,
        Err(_) => return false,
    };

    let mut project_id_to_name = std::collections::HashMap::new();
    let mut project_name_to_id = std::collections::HashMap::new();
    for proj in &projects {
        let id = json_val_to_string(proj.get("id").or_else(|| proj.get("public_id")));
        if !id.is_empty() {
            let name = if let Some(sk) = ctx.subkeys {
                let Some(decrypted) = engram_open_project_name(&sk.engram_key, proj, ctx.user_id)
                else {
                    continue;
                };
                decrypted
            } else {
                proj.get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Project")
                    .trim()
                    .to_string()
            };
            let safe_dir = sanitize_engram_filename(&name, "Project");
            project_id_to_name.insert(id.clone(), safe_dir.clone());
            project_name_to_id.insert(safe_dir.to_lowercase(), id);
        }
    }

    {
        let mut v = ctx.vault.write().await;
        v.register_webdav_collection("/engram/");
        v.register_webdav_collection("/engram/Inbox/");
        for dir in project_id_to_name.values() {
            let col = format!("/engram/{dir}/");
            if !v.has_pending_dav_op(&col) {
                v.register_webdav_collection(&col);
            }
        }
    }

    let mut live_ids: HashSet<String> = HashSet::new();
    let mut used_paths: HashSet<String> = HashSet::new();

    for source in &sources {
        let Some(sid) = source
            .get("id")
            .map(|v| v.to_string().trim_matches('"').to_string())
        else {
            continue;
        };
        live_ids.insert(sid.clone());

        let is_enc = source
            .get("encrypted")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let source_type = source
            .get("source_type")
            .and_then(|v| v.as_str())
            .unwrap_or("markdown");
        if matches!(source_type, "image" | "pdf" | "file") {
            continue;
        }

        let revision_fp = engram_source_revision_fingerprint(source);

        if !just_uploaded_ids.contains(&sid) {
            let unchanged = {
                let st = ctx.state.read().await;
                st.synced_engram_revisions
                    .get(&sid)
                    .is_some_and(|(rev, _)| rev == &revision_fp && !revision_fp.is_empty())
            };
            if unchanged {
                if let Some((_, existing_path)) =
                    ctx.state.read().await.synced_engram_revisions.get(&sid)
                {
                    used_paths.insert(existing_path.to_lowercase());
                }
                continue;
            }
        }

        let (title, body, tags) = if is_enc {
            let Some(sk) = ctx.subkeys else {
                continue;
            };
            let Some(enc_content) = source.get("encrypted_content") else {
                continue;
            };
            let Some(opened) =
                engram_open_note_envelope(&sk.engram_key, enc_content, ctx.user_id, Some(&sid))
            else {
                continue;
            };
            opened
        } else if ctx.subkeys.is_some() {
            continue;
        } else {
            let t = source
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or("Untitled")
                .to_string();
            let b = source
                .get("content")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let tg = source
                .get("tags")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            (t, b, tg)
        };

        let source_pid = json_val_to_string(source.get("project_id"));
        let dir_name = if !source_pid.is_empty() {
            project_id_to_name
                .get(&source_pid)
                .cloned()
                .unwrap_or_else(|| "Inbox".to_string())
        } else {
            "Inbox".to_string()
        };

        let safe_stem = sanitize_engram_filename(&title, "Untitled");
        let mut local_path = format!("/engram/{dir_name}/{safe_stem}.md");
        let mut suffix = 2usize;
        while used_paths.contains(&local_path.to_lowercase()) {
            local_path = format!("/engram/{dir_name}/{safe_stem} ({suffix}).md");
            suffix += 1;
        }
        used_paths.insert(local_path.to_lowercase());

        let md_bytes = engram_format_md_with_frontmatter(&title, &tags, &body).into_bytes();
        let etag = format!("\"engram-{sid}-{}\"", md_bytes.len());

        let prev_path = ctx
            .state
            .read()
            .await
            .synced_engram_revisions
            .get(&sid)
            .map(|(_, p)| p.clone());

        let item = WebDavItem {
            path: local_path.clone(),
            content_type: "text/markdown; charset=utf-8".to_string(),
            etag,
            modified_at: ctx.now_date.to_string(),
            data: md_bytes,
            body_blob: None,
        };
        let _ = persist_engram_note_atomically(
            ctx.vault,
            ctx.state,
            &sid,
            &revision_fp,
            &local_path,
            prev_path.as_deref(),
            item,
        )
        .await;
    }

    let stale_entries: Vec<(String, String)> = {
        let st = ctx.state.read().await;
        st.synced_engram_revisions
            .iter()
            .filter(|(sid, _)| !live_ids.contains(*sid))
            .map(|(sid, (_, path))| (sid.clone(), path.clone()))
            .collect()
    };

    if !stale_entries.is_empty() {
        let mut v = ctx.vault.write().await;
        let mut st = ctx.state.write().await;
        for (sid, path) in stale_entries {
            v.remove_webdav_item(&path);
            st.engram_path_to_source_id.remove(&path);
            st.synced_engram_revisions.remove(&sid);
            st.synced_engram_source_ids.remove(&sid);
        }
    }

    let mut st = ctx.state.write().await;
    st.engram_project_id_to_name = project_id_to_name;
    st.engram_project_name_to_id = project_name_to_id;
    true
}

pub(super) async fn persist_engram_note_atomically(
    vault: &SharedVault,
    state: &Arc<RwLock<DaemonSyncState>>,
    sid: &str,
    updated_at: &str,
    local_path: &str,
    prev_path: Option<&str>,
    item: WebDavItem,
) -> Result<(), String> {
    {
        let mut v = vault.write().await;
        if !v.has_pending_dav_op(local_path) {
            v.store_webdav_item(item)?;
        }
        if let Some(old_p) = prev_path
            && old_p != local_path
        {
            v.remove_webdav_item(old_p);
        }
    }
    let mut st = state.write().await;
    if let Some(old_p) = prev_path
        && old_p != local_path
    {
        st.engram_path_to_source_id.remove(old_p);
    }
    st.engram_path_to_source_id
        .insert(local_path.to_string(), sid.to_string());
    st.synced_engram_revisions.insert(
        sid.to_string(),
        (updated_at.to_string(), local_path.to_string()),
    );
    st.synced_engram_source_ids.insert(sid.to_string());
    Ok(())
}

pub(super) fn hash_len_prefixed_str(hasher: &mut Hasher, value: &str) {
    let bytes = value.as_bytes();
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

pub(super) fn hash_opt_str(hasher: &mut Hasher, value: Option<&str>) {
    match value {
        Some(s) => {
            hasher.update(&[1]);
            hash_len_prefixed_str(hasher, s);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

pub(super) fn hash_opt_json(hasher: &mut Hasher, value: Option<&serde_json::Value>) {
    match value {
        Some(v) => {
            hasher.update(&[1]);
            let encoded = serde_json::to_string(v).unwrap_or_default();
            hash_len_prefixed_str(hasher, &encoded);
        }
        None => {
            hasher.update(&[0]);
        }
    }
}

pub(super) fn engram_source_revision_fingerprint(source: &serde_json::Value) -> String {
    let updated_at = source
        .get("updated_at")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let mut hasher = Hasher::new();
    hash_len_prefixed_str(&mut hasher, updated_at);
    hash_opt_json(&mut hasher, source.get("source_type"));
    hash_opt_json(&mut hasher, source.get("encrypted"));
    hash_opt_json(&mut hasher, source.get("encrypted_content"));
    hash_opt_json(&mut hasher, source.get("title"));
    hash_opt_json(&mut hasher, source.get("content"));
    hash_opt_json(&mut hasher, source.get("body"));
    hash_opt_json(&mut hasher, source.get("tags"));
    hash_opt_json(&mut hasher, source.get("project_id"));
    format!("{updated_at}:{}", hasher.finalize().to_hex())
}
