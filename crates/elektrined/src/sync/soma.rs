use super::*;

const MAX_SOMA_CHUNKED_BYTES: usize = crate::client::MAX_API_BINARY_BODY_BYTES;
const MAX_SOMA_CHUNKS: usize = 65_536;

pub(super) fn seal_soma_meta_envelope(
    soma_key: &[u8; 32],
    meta_obj: &serde_json::Value,
    user_id: Option<u64>,
    kind: &str,
) -> Result<serde_json::Value, String> {
    let meta_plain =
        serde_json::to_vec(meta_obj).map_err(|e| format!("soma_meta_serialize_error: {e}"))?;
    let (meta_aad, aad_bound) = if let Some(uid) = user_id {
        (
            serde_json::json!({
                "kind": kind,
                "purpose": "elektrine-soma-meta",
                "uid": uid.to_string(),
                "v": 3,
            }),
            true,
        )
    } else {
        (
            serde_json::json!({
                "kind": kind,
                "purpose": "elektrine-soma-meta",
                "v": 3,
            }),
            false,
        )
    };
    let env = envelope_v3_encrypt(soma_key, &meta_plain, &meta_aad, None)
        .map_err(|e| format!("soma_meta_encrypt_error: {e}"))?;
    let mut out = serde_json::json!({
        "version": env.version,
        "algorithm": env.algorithm,
        "iv": env.iv,
        "ciphertext": env.ciphertext,
        "label": "soma",
    });
    if aad_bound && let Some(obj) = out.as_object_mut() {
        obj.insert("aad_bound".to_string(), serde_json::Value::Bool(true));
    }
    Ok(out)
}

pub(super) fn seal_eksoma01_container(
    soma_key: &[u8; 32],
    user_id: Option<u64>,
    filename: &str,
    content_type: &str,
    plaintext: &[u8],
) -> Result<(String, Vec<u8>), String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    let file_id = uuid::Uuid::new_v4().to_string();
    let transport_name = format!("enc-{}.bin", uuid::Uuid::new_v4());
    let meta_envelope_val = seal_soma_meta_envelope(
        soma_key,
        &serde_json::json!({
            "filename": filename,
            "content_type": content_type,
            "file_id": file_id,
        }),
        user_id,
        "file",
    )?;
    let meta_envelope_bytes = serde_json::to_vec(&meta_envelope_val)
        .map_err(|e| format!("soma_meta_envelope_json_error: {e}"))?;

    let padded_len = padme_padded_length(8 + plaintext.len()).max(512);
    let mut framed = vec![0u8; padded_len];
    framed[0..4].copy_from_slice(b"EPAD");
    framed[4..8].copy_from_slice(&(plaintext.len() as u32).to_be_bytes());
    framed[8..8 + plaintext.len()].copy_from_slice(plaintext);

    let mut iv = [0u8; 12];
    crate::crypto::b64::fill_csprng(&mut iv);
    let cipher =
        Aes256Gcm::new_from_slice(soma_key).map_err(|_| "soma_cipher_init_error".to_string())?;
    let file_aad = format!("{{\"file_id\":\"{file_id}\",\"purpose\":\"elektrine-soma-file\"}}");
    let nonce = Nonce::from(iv);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &framed,
                aad: file_aad.as_bytes(),
            },
        )
        .map_err(|_| "soma_file_encrypt_error".to_string())?;
    framed.zeroize();

    let meta_len_u32 =
        u32::try_from(meta_envelope_bytes.len()).map_err(|_| "soma_meta_too_large".to_string())?;
    let mut container = Vec::with_capacity(8 + 4 + meta_envelope_bytes.len() + iv.len() + ct.len());
    container.extend_from_slice(b"EKSOMA01");
    container.extend_from_slice(&meta_len_u32.to_be_bytes());
    container.extend_from_slice(&meta_envelope_bytes);
    container.extend_from_slice(&iv);
    container.extend_from_slice(&ct);

    Ok((transport_name, container))
}

pub(super) fn soma_chunk_frame_byte_length(plain_bytes: usize) -> usize {
    4 + 12 + padme_padded_length(8 + plain_bytes).max(512) + 16
}

pub(super) fn seal_soma_chunk_frame(
    soma_key: &[u8; 32],
    file_id: &str,
    chunk_index: usize,
    chunk_count: usize,
    slice_bytes: &[u8],
) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    let padded_len = padme_padded_length(8 + slice_bytes.len()).max(512);
    let mut framed = vec![0u8; padded_len];
    framed[0..4].copy_from_slice(b"EPAD");
    framed[4..8].copy_from_slice(&(slice_bytes.len() as u32).to_be_bytes());
    framed[8..8 + slice_bytes.len()].copy_from_slice(slice_bytes);

    let mut iv = [0u8; 12];
    crate::crypto::b64::fill_csprng(&mut iv);
    let cipher = Aes256Gcm::new_from_slice(soma_key)
        .map_err(|_| "soma_chunk_cipher_init_error".to_string())?;
    let chunk_aad = format!(
        "{{\"chunk_count\":{chunk_count},\"chunk_index\":{chunk_index},\"file_id\":\"{file_id}\",\"purpose\":\"elektrine-soma-file-chunk\"}}"
    );
    let ct = cipher
        .encrypt(
            &Nonce::from(iv),
            Payload {
                msg: &framed,
                aad: chunk_aad.as_bytes(),
            },
        )
        .map_err(|_| "soma_chunk_encrypt_error".to_string())?;

    let frame_len =
        u32::try_from(iv.len() + ct.len()).map_err(|_| "soma_chunk_frame_too_large".to_string())?;
    let mut out = Vec::with_capacity(4 + iv.len() + ct.len());
    out.extend_from_slice(&frame_len.to_be_bytes());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ct);
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn upload_zk_soma_file_chunked(
    api_client: &ElektrineApiClient,
    token: &str,
    soma_key: &[u8; 32],
    user_id: Option<u64>,
    server_folder: &str,
    filename: &str,
    content_type: &str,
    plaintext: &[u8],
    plain_chunk_size: usize,
) -> Result<serde_json::Value, String> {
    let total_size = plaintext.len();
    let total_chunks = total_size.div_ceil(plain_chunk_size).max(1);
    let file_id = uuid::Uuid::new_v4().to_string();
    let transport_name = format!("enc-{}.bin", uuid::Uuid::new_v4());
    let full_frame_len = soma_chunk_frame_byte_length(plain_chunk_size);
    let full_chunks = total_size / plain_chunk_size;
    let last_chunk_size = total_size - full_chunks * plain_chunk_size;
    let announced_total_size = full_chunks * full_frame_len
        + if last_chunk_size > 0 || total_size == 0 {
            soma_chunk_frame_byte_length(last_chunk_size)
        } else {
            0
        };

    let meta_envelope = seal_soma_meta_envelope(
        soma_key,
        &serde_json::json!({
            "filename": filename,
            "content_type": content_type,
            "file_id": file_id,
            "chunked": true,
            "chunk_size": plain_chunk_size,
            "full_chunk_frame_len": full_frame_len,
            "chunk_count": total_chunks,
            "total_size": total_size,
        }),
        user_id,
        "file",
    )?;

    let init_resp = api_client
        .init_soma_upload(
            token,
            &serde_json::json!({
                "folder": server_folder,
                "filename": transport_name,
                "content_type": "application/octet-stream",
                "total_size": announced_total_size,
                "chunk_size": full_frame_len,
                "total_chunks": total_chunks,
                "encrypted": true,
                "encrypted_meta": meta_envelope,
            }),
        )
        .await?;

    let session_id = init_resp
        .get("session_id")
        .or_else(|| init_resp.get("upload_id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "soma_chunk_init_missing_session_id".to_string())?;

    for idx in 0..total_chunks {
        let start = idx * plain_chunk_size;
        let end = total_size.min(start + plain_chunk_size);
        let frame = match seal_soma_chunk_frame(
            soma_key,
            &file_id,
            idx,
            total_chunks,
            &plaintext[start..end],
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                let _ = api_client.abort_soma_upload(token, session_id).await;
                return Err(err);
            }
        };
        if let Err(err) = api_client
            .put_soma_upload_chunk(token, session_id, idx, &frame)
            .await
        {
            let _ = api_client.abort_soma_upload(token, session_id).await;
            return Err(err);
        }
    }

    match api_client
        .complete_soma_upload(token, session_id, &serde_json::json!({}))
        .await
    {
        Ok(resp) => Ok(resp),
        Err(err) => {
            let _ = api_client.abort_soma_upload(token, session_id).await;
            Err(err)
        }
    }
}
pub(super) fn extract_soma_meta_object(item: &serde_json::Value) -> Option<&serde_json::Value> {
    item.get("encrypted_meta")
        .filter(|v| v.is_object() || v.is_string())
        .or_else(|| item.get("meta").filter(|v| v.is_object() || v.is_string()))
        .or_else(|| {
            item.get("encrypted")
                .filter(|v| v.is_object() || v.is_string())
        })
}

pub(super) fn rewrite_soma_parent_prefix(
    raw_rel: &str,
    folder_paths: &std::collections::HashMap<String, String>,
) -> String {
    let trimmed = raw_rel.trim_matches('/');
    let Some((parent, leaf)) = trimmed.rsplit_once('/') else {
        return trimmed.to_string();
    };
    if let Some(mapped_parent) = folder_paths.get(&format!("path:{parent}")) {
        return format!("{mapped_parent}/{leaf}");
    }
    trimmed.to_string()
}

pub(super) fn compute_soma_file_revision_fp(
    item: &serde_json::Value,
    local_dir_prefix: &str,
) -> String {
    let mut h = Hasher::new();
    h.update(local_dir_prefix.as_bytes());
    h.update(&[0]);
    for field in ["public_id", "path", "original_filename", "updated_at"] {
        if let Some(s) = item.get(field).and_then(|v| v.as_str()) {
            h.update(s.as_bytes());
        }
        h.update(&[0]);
    }
    if let Some(sz) = item.get("size").and_then(|v| v.as_u64()) {
        h.update(&sz.to_le_bytes());
    }
    h.update(&[0]);
    if let Some(enc) = item.get("encrypted").and_then(|v| v.as_bool()) {
        h.update(&[u8::from(enc)]);
    }
    h.update(&[0]);
    if let Some(meta) = extract_soma_meta_object(item)
        && let Ok(bytes) = serde_json::to_vec(meta)
    {
        h.update(&bytes);
    }
    h.finalize().to_hex().to_string()
}

pub(super) async fn sync_soma_library_via_api(
    ctx: &InboundSyncContext<'_>,
    folder_paths: &mut std::collections::HashMap<String, String>,
    just_uploaded_pub_ids: &HashSet<String>,
) -> bool {
    const MAX_SOMA_FOLDERS: usize = 256;

    let Ok(root_json) = ctx.api_client.list_soma_folder(ctx.token, "").await else {
        return false;
    };

    let mut queue: std::collections::VecDeque<(String, String, Option<serde_json::Value>)> =
        std::collections::VecDeque::new();
    queue.push_back((String::new(), String::new(), Some(root_json)));

    let mut visited_server_folders: HashSet<String> = HashSet::new();
    visited_server_folders.insert(String::new());

    let mut seen_public_ids: HashSet<String> = HashSet::new();
    let mut seen_local_folders: HashSet<String> = HashSet::new();
    let mut all_folders_ok = true;
    let mut dummy_handled: HashSet<String> = HashSet::new();

    while let Some((srv_folder, local_prefix, prefetched)) = queue.pop_front() {
        let view_json = match prefetched {
            Some(j) => j,
            None => match ctx
                .api_client
                .list_soma_folder(ctx.token, &srv_folder)
                .await
            {
                Ok(j) => j,
                Err(_) => {
                    all_folders_ok = false;
                    continue;
                }
            },
        };

        if let Some(folders_arr) = view_json.get("folders").and_then(|v| v.as_array()) {
            for f_obj in folders_arr {
                let Some(f_srv_path) = f_obj
                    .get("path")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim_matches('/').to_string())
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };

                let is_enc_folder = f_obj
                    .get("encrypted")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                    || extract_soma_meta_object(f_obj).is_some();

                let mut leaf_name = if !is_enc_folder
                    && let Some(n) = f_obj
                        .get("name")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim_matches('/'))
                        .filter(|s| !s.is_empty())
                {
                    n.to_string()
                } else {
                    f_srv_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&f_srv_path)
                        .to_string()
                };

                if let Some(sk) = ctx.subkeys
                    && let Some(meta_env) = extract_soma_meta_object(f_obj)
                    && let Some(meta_plain) =
                        decrypt_soma_meta_envelope(&sk.soma_key, meta_env, ctx.user_id, "folder")
                    && let Ok(meta_json) = serde_json::from_slice::<serde_json::Value>(&meta_plain)
                    && let Some(dec_name) = meta_json
                        .get("name")
                        .or_else(|| meta_json.get("filename"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim_matches('/'))
                        .filter(|s| !s.is_empty())
                {
                    leaf_name = dec_name.to_string();
                }

                let f_local_rel = if local_prefix.is_empty() {
                    leaf_name
                } else {
                    format!("{local_prefix}/{leaf_name}")
                };

                if !f_local_rel.is_empty() {
                    let col_key = format!("/files/{f_local_rel}/");
                    seen_local_folders.insert(col_key.clone());
                    folder_paths.insert(format!("path:{f_srv_path}"), f_local_rel.clone());
                    {
                        let mut st = ctx.state.write().await;
                        st.soma_local_to_server_folder
                            .insert(f_local_rel.clone(), f_srv_path.clone());
                        st.synced_soma_folders.insert(col_key);
                    }
                    let col_key = format!("/files/{f_local_rel}/");
                    let mut v = ctx.vault.write().await;
                    if !v.has_pending_dav_op(&col_key) {
                        v.register_webdav_collection(&col_key);
                    }
                }

                if visited_server_folders.len() < MAX_SOMA_FOLDERS
                    && visited_server_folders.insert(f_srv_path.clone())
                {
                    queue.push_back((f_srv_path, f_local_rel, None));
                }
            }
        }

        if let Some(files_arr) = view_json.get("files").and_then(|v| v.as_array()) {
            for fi_obj in files_arr {
                let pub_id_opt = fi_obj
                    .get("public_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let rev_fp = compute_soma_file_revision_fp(fi_obj, &local_prefix);
                let mut prev_local_path_opt: Option<String> = None;

                if let Some(pid) = pub_id_opt {
                    seen_public_ids.insert(pid.to_string());

                    let cached_entry = ctx
                        .state
                        .read()
                        .await
                        .synced_soma_revisions
                        .get(pid)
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
                    } else if just_uploaded_pub_ids.contains(pid) {
                        let mapped_local = {
                            let st = ctx.state.read().await;
                            st.soma_path_to_public_id
                                .iter()
                                .find(|(_, v)| v.as_str() == pid)
                                .map(|(k, _)| k.clone())
                        };
                        if let Some(local_p) = mapped_local
                            && ctx.vault.read().await.get_webdav_item(&local_p).is_some()
                        {
                            ctx.state
                                .write()
                                .await
                                .synced_soma_revisions
                                .insert(pid.to_string(), (rev_fp, local_p));
                            continue;
                        }
                    }
                }

                let mut enriched = fi_obj.clone();
                if !local_prefix.is_empty()
                    && let Some(raw_p) = fi_obj.get("path").and_then(|v| v.as_str())
                {
                    let leaf = raw_p.trim_matches('/').rsplit('/').next().unwrap_or(raw_p);
                    enriched["path"] = serde_json::Value::String(format!("{local_prefix}/{leaf}"));
                }

                if let Some(pid) = pub_id_opt
                    && let Some(sk) = ctx.subkeys
                    && let Some(meta_env) = fi_obj.get("encrypted_meta")
                    && let Some(meta_plain) =
                        decrypt_soma_meta_envelope(&sk.soma_key, meta_env, ctx.user_id, "file")
                    && let Ok(meta_json) = serde_json::from_slice::<serde_json::Value>(&meta_plain)
                    && let Some(meta_name) = meta_json
                        .get("filename")
                        .or_else(|| meta_json.get("name"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                {
                    let combined_rel = if local_prefix.is_empty() {
                        sanitize_rel_segments(meta_name).join("/")
                    } else {
                        combine_soma_dir_and_name(Some(&format!("{local_prefix}/_")), meta_name)
                    };
                    if !combined_rel.is_empty() {
                        let meta_local_path =
                            format!("/files/{}", combined_rel.trim_start_matches('/'));
                        ctx.state
                            .write()
                            .await
                            .soma_path_to_public_id
                            .insert(meta_local_path, pid.to_string());
                    }
                }

                if let Some(stored_local_path) = sync_inbound_soma_file_returning_path(
                    ctx,
                    &enriched,
                    folder_paths,
                    &mut dummy_handled,
                )
                .await
                    && let Some(pid) = pub_id_opt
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
                            .soma_path_to_public_id
                            .get(&prev_local)
                            .is_some_and(|id| id == pid)
                        {
                            st.soma_path_to_public_id.remove(&prev_local);
                        }
                    }
                    let mut st = ctx.state.write().await;
                    st.synced_soma_revisions
                        .insert(pid.to_string(), (rev_fp, stored_local_path.clone()));
                    st.soma_path_to_public_id
                        .insert(stored_local_path, pid.to_string());
                }
            }
        }
    }

    if all_folders_ok && visited_server_folders.len() < MAX_SOMA_FOLDERS {
        let stale_entries: Vec<(String, String)> = {
            let st = ctx.state.read().await;
            st.synced_soma_revisions
                .iter()
                .filter(|(pid, _)| {
                    !seen_public_ids.contains(*pid) && !just_uploaded_pub_ids.contains(*pid)
                })
                .map(|(pid, (_, local_p))| (pid.clone(), local_p.clone()))
                .collect()
        };

        if !stale_entries.is_empty() {
            let mut v = ctx.vault.write().await;
            let mut st = ctx.state.write().await;
            for (stale_pid, stale_path) in stale_entries {
                if !v.has_pending_dav_op(&stale_path) {
                    v.remove_webdav_item(&stale_path);
                    st.synced_soma_revisions.remove(&stale_pid);
                    st.synced_soma_public_ids.remove(&stale_pid);
                    if st
                        .soma_path_to_public_id
                        .get(&stale_path)
                        .is_some_and(|id| id == &stale_pid)
                    {
                        st.soma_path_to_public_id.remove(&stale_path);
                    }
                }
            }
        }

        let stale_folders: Vec<String> = {
            let st = ctx.state.read().await;
            st.synced_soma_folders
                .iter()
                .filter(|col| !seen_local_folders.contains(*col))
                .cloned()
                .collect()
        };
        if !stale_folders.is_empty() {
            let mut v = ctx.vault.write().await;
            let mut st = ctx.state.write().await;
            for stale_col in stale_folders {
                let has_local_pending_or_items = v.has_pending_dav_op(&stale_col)
                    || v.webdav_items.keys().any(|k| k.starts_with(&stale_col));
                if !has_local_pending_or_items {
                    v.webdav_collections.remove(&stale_col);
                    st.synced_soma_folders.remove(&stale_col);
                    if let Some(rel) = stale_col.strip_prefix("/files/") {
                        st.soma_local_to_server_folder
                            .remove(rel.trim_end_matches('/'));
                    }
                }
            }
        }
    }

    true
}

pub(super) async fn sync_inbound_soma_folder(
    ctx: &InboundSyncContext<'_>,
    item: &serde_json::Value,
    folder_paths: &mut std::collections::HashMap<String, String>,
    handled: &mut HashSet<String>,
) {
    let raw_id = json_val_to_string(item.get("id"));
    let bare_id = strip_typed_id_prefix(&raw_id).to_string();
    let raw_server_path = item
        .get("path")
        .or_else(|| item.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim_matches('/')
        .to_string();
    let mut folder_rel = rewrite_soma_parent_prefix(&raw_server_path, folder_paths);

    if let Some(sk) = ctx.subkeys
        && let Some(meta_env) = extract_soma_meta_object(item)
        && let Some(meta_plain) =
            decrypt_soma_meta_envelope(&sk.soma_key, meta_env, ctx.user_id, "folder")
        && let Ok(meta_json) = serde_json::from_slice::<serde_json::Value>(&meta_plain)
        && let Some(name) = meta_json
            .get("name")
            .or_else(|| meta_json.get("filename"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
    {
        let parent = folder_rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        folder_rel = if parent.is_empty() {
            name.trim_matches('/').to_string()
        } else {
            format!("{parent}/{}", name.trim_matches('/'))
        };
    }

    if !folder_rel.is_empty() {
        if !bare_id.is_empty() {
            folder_paths.insert(bare_id.clone(), folder_rel.clone());
        }
        if !raw_server_path.is_empty() {
            folder_paths.insert(format!("path:{raw_server_path}"), folder_rel.clone());
            ctx.state
                .write()
                .await
                .soma_local_to_server_folder
                .insert(folder_rel.clone(), raw_server_path.clone());
        }
        ctx.vault
            .write()
            .await
            .register_webdav_collection(&format!("/files/{folder_rel}"));
    }
    record_handled_keys(handled, "folder", &[&raw_id, &bare_id]);
}

pub(super) fn is_soma_transport_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("enc-") && lower.ends_with(".bin") && lower.len() >= 16
}

pub(super) fn sanitize_rel_segments(raw: &str) -> Vec<&str> {
    raw.split(['/', '\\'])
        .map(str::trim)
        .filter(|seg| {
            !seg.is_empty()
                && *seg != "."
                && *seg != ".."
                && !seg.bytes().any(|b| b < 0x20 || b == 0x7f)
        })
        .collect()
}

pub(super) fn combine_soma_dir_and_name(rel_hint: Option<&str>, resolved_name: &str) -> String {
    let name_segs = sanitize_rel_segments(resolved_name);
    if name_segs.is_empty() {
        return String::new();
    }
    if name_segs.len() > 1 {
        return name_segs.join("/");
    }
    let leaf = name_segs[0];
    if let Some(hint) = rel_hint {
        let mut hint_segs = sanitize_rel_segments(hint);
        if hint_segs.len() > 1 {
            hint_segs.pop();
            hint_segs.push(leaf);
            return hint_segs.join("/");
        }
    }
    leaf.to_string()
}

pub(super) async fn sync_inbound_soma_file(
    ctx: &InboundSyncContext<'_>,
    item: &serde_json::Value,
    folder_paths: &std::collections::HashMap<String, String>,
    handled: &mut HashSet<String>,
) -> bool {
    sync_inbound_soma_file_returning_path(ctx, item, folder_paths, handled)
        .await
        .is_some()
}

pub(super) async fn sync_inbound_soma_file_returning_path(
    ctx: &InboundSyncContext<'_>,
    item: &serde_json::Value,
    folder_paths: &std::collections::HashMap<String, String>,
    handled: &mut HashSet<String>,
) -> Option<String> {
    let raw_id = json_val_to_string(item.get("id"));
    let bare_id = strip_typed_id_prefix(&raw_id).to_string();
    let public_id = item
        .get("public_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let folder_id = json_val_to_string(item.get("folder_id"));

    let mut rel_hint = item
        .get("path")
        .or_else(|| item.get("rel_path"))
        .or_else(|| item.get("filename"))
        .or_else(|| item.get("original_filename"))
        .or_else(|| item.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| rewrite_soma_parent_prefix(s, folder_paths))
        .filter(|s| !s.is_empty());

    if let (Some(folder_prefix), Some(existing_rel)) =
        (folder_paths.get(&folder_id), rel_hint.as_deref())
        && !existing_rel.contains('/')
    {
        rel_hint = Some(format!("{folder_prefix}/{existing_rel}"));
    }

    let meta_hint = extract_soma_meta_object(item);
    let explicitly_unencrypted = item.get("encrypted").and_then(|v| v.as_bool()) == Some(false);

    if is_change_deleted(item) {
        let mut deleted_path = None;
        if let Some(ref rel) = rel_hint {
            let local_path = format!("/files/{rel}");
            let mut v = ctx.vault.write().await;
            if !v.has_pending_dav_op(&local_path) {
                v.remove_webdav_item(&local_path);
            }
            deleted_path = Some(local_path);
        }
        record_handled_keys(
            handled,
            "file",
            &[
                &raw_id,
                &bare_id,
                public_id.unwrap_or(""),
                rel_hint.as_deref().unwrap_or(""),
            ],
        );
        return deleted_path.or_else(|| Some(String::new()));
    }

    if let Some(inline_b64) = item
        .get("data_base64")
        .or_else(|| item.get("content_base64"))
        .and_then(|v| v.as_str())
        && let Ok(bytes) = BASE64_STANDARD.decode(inline_b64.trim())
    {
        let fallback = rel_hint
            .as_deref()
            .or(public_id)
            .unwrap_or(bare_id.as_str());
        let Ok((name, ct, plain)) =
            decrypt_zk_soma_download(&bytes, meta_hint, ctx.subkeys, ctx.user_id, fallback)
        else {
            return None;
        };
        let final_rel = combine_soma_dir_and_name(rel_hint.as_deref(), &name);
        if !final_rel.is_empty() {
            let local_path = format!("/files/{final_rel}");
            let etag = format!("\"{}\"", short_blake3_hex(&plain));
            let raw_ct = item
                .get("content_type")
                .or_else(|| item.get("mime_type"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty() && ct == "application/octet-stream")
                .unwrap_or(ct.as_str());
            let content_type =
                crate::vault::sanitize_mime_token(raw_ct, "application/octet-stream");
            let mut v = ctx.vault.write().await;
            if !v.has_pending_dav_op(&local_path) {
                let _ = v.store_webdav_item(WebDavItem {
                    path: local_path.clone(),
                    content_type,
                    etag,
                    modified_at: ctx.now_date.to_string(),
                    data: plain,
                    body_blob: None,
                });
            }
            record_handled_keys(
                handled,
                "file",
                &[&raw_id, &bare_id, public_id.unwrap_or(""), &final_rel],
            );
            return Some(local_path);
        }
    }

    if let Some(pub_id) = public_id
        && let Ok(dl) = ctx.api_client.download_soma_file(ctx.token, pub_id).await
    {
        let eff_meta = dl.encrypted_meta.as_ref().or(meta_hint);
        let fallback = rel_hint.as_deref().unwrap_or(pub_id);
        let leaf_hint = fallback
            .trim_start_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or("");
        let is_plain_download = ctx.subkeys.is_none()
            && explicitly_unencrypted
            && !dl.is_encrypted
            && eff_meta.is_none()
            && !dl.bytes.starts_with(b"EKSOMA01")
            && !is_soma_transport_name(leaf_hint);

        let (filename, content_type, decrypted_bytes) = if is_plain_download {
            let plain_name = fallback
                .trim_start_matches('/')
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    item.get("original_filename")
                        .and_then(|v| v.as_str())
                        .map(|s| s.trim_matches('/'))
                        .filter(|s| !s.is_empty())
                })
                .unwrap_or(pub_id)
                .to_string();
            let raw_plain_ct = item
                .get("content_type")
                .or_else(|| item.get("mime_type"))
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or(dl.content_type)
                .unwrap_or_else(|| "application/octet-stream".to_string());
            let plain_ct =
                crate::vault::sanitize_mime_token(&raw_plain_ct, "application/octet-stream");
            (plain_name, plain_ct, dl.bytes)
        } else {
            let Ok((name, ct, bytes)) =
                decrypt_zk_soma_download(&dl.bytes, eff_meta, ctx.subkeys, ctx.user_id, fallback)
            else {
                return None;
            };
            let raw_resolved_ct = if ct == "application/octet-stream" {
                item.get("content_type")
                    .or_else(|| item.get("mime_type"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty() && *s != "application/octet-stream")
                    .map(str::to_string)
                    .or_else(|| dl.content_type.filter(|s| s != "application/octet-stream"))
                    .unwrap_or(ct)
            } else {
                ct
            };
            let resolved_ct =
                crate::vault::sanitize_mime_token(&raw_resolved_ct, "application/octet-stream");
            (name, resolved_ct, bytes)
        };

        let final_rel = combine_soma_dir_and_name(rel_hint.as_deref(), &filename);
        let local_path = format!("/files/{}", final_rel.trim_start_matches('/'));
        let etag = format!("\"{}\"", short_blake3_hex(&decrypted_bytes));
        {
            let mut v = ctx.vault.write().await;
            if !v.has_pending_dav_op(&local_path) {
                let _ = v.store_webdav_item(WebDavItem {
                    path: local_path.clone(),
                    content_type,
                    etag,
                    modified_at: ctx.now_date.to_string(),
                    data: decrypted_bytes,
                    body_blob: None,
                });
            }
        }
        {
            let mut st = ctx.state.write().await;
            st.synced_soma_public_ids.insert(pub_id.to_string());
            st.soma_path_to_public_id
                .insert(local_path.clone(), pub_id.to_string());
        }
        record_handled_keys(
            handled,
            "file",
            &[
                &raw_id,
                &bare_id,
                pub_id,
                rel_hint.as_deref().unwrap_or(""),
                &final_rel,
            ],
        );
        return Some(local_path);
    }

    if ctx.subkeys.is_none() {
        let dav_rel = rel_hint.as_deref().filter(|s| !s.is_empty()).or_else(|| {
            let b = bare_id.as_str();
            if !b.is_empty() && !b.chars().all(|c| c.is_ascii_digit()) {
                Some(b)
            } else {
                None
            }
        });

        if let Some(rel_target) = dav_rel
            && let Ok(raw_bytes) = ctx
                .api_client
                .get_soma_file(ctx.token, ctx.username, rel_target)
                .await
        {
            let (final_name, raw_ct, decrypted_bytes) =
                if raw_bytes.starts_with(b"EKSOMA01") || meta_hint.is_some() {
                    let Ok(dec) = decrypt_zk_soma_download(
                        &raw_bytes,
                        meta_hint,
                        ctx.subkeys,
                        ctx.user_id,
                        rel_target,
                    ) else {
                        return None;
                    };
                    dec
                } else {
                    let ct = item
                        .get("content_type")
                        .or_else(|| item.get("mime_type"))
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or("application/octet-stream")
                        .to_string();
                    (rel_target.to_string(), ct, raw_bytes)
                };
            let content_type =
                crate::vault::sanitize_mime_token(&raw_ct, "application/octet-stream");

            let final_rel = combine_soma_dir_and_name(Some(rel_target), &final_name);
            let clean_rel = final_rel.trim_start_matches('/');
            let local_path = format!("/files/{clean_rel}");
            let etag = format!("\"{}\"", short_blake3_hex(&decrypted_bytes));
            {
                let mut v = ctx.vault.write().await;
                if !v.has_pending_dav_op(&local_path)
                    && v.store_webdav_item(WebDavItem {
                        path: local_path.clone(),
                        content_type,
                        etag,
                        modified_at: ctx.now_date.to_string(),
                        data: decrypted_bytes,
                        body_blob: None,
                    })
                    .is_err()
                {
                    return None;
                }
            }
            record_handled_keys(
                handled,
                "file",
                &[
                    &raw_id,
                    &bare_id,
                    public_id.unwrap_or(""),
                    rel_target,
                    clean_rel,
                ],
            );
            return Some(local_path);
        }
    }

    None
}

pub(super) fn short_blake3_hex(bytes: &[u8]) -> String {
    let mut h = Hasher::new();
    h.update(bytes);
    let hex = h.finalize().to_hex().to_string();
    hex[..16].to_string()
}

pub(super) fn split_eksoma01_container(bytes: &[u8]) -> Option<(serde_json::Value, &[u8])> {
    if bytes.len() < 12 || &bytes[0..8] != b"EKSOMA01" {
        return None;
    }
    let meta_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
    let end = 12usize.checked_add(meta_len)?;
    if end.checked_add(12).is_none_or(|n| n >= bytes.len()) {
        return None;
    }
    let meta_val = serde_json::from_slice::<serde_json::Value>(&bytes[12..end]).ok()?;
    Some((meta_val, &bytes[end..]))
}

pub(super) fn decrypt_zk_soma_download(
    raw_bytes: &[u8],
    meta_val: Option<&serde_json::Value>,
    subkeys: Option<&crate::vault::FeatureSubkeys>,
    user_id: Option<u64>,
    fallback_path: &str,
) -> Result<(String, String, Vec<u8>), String> {
    let fallback_name = fallback_path
        .trim_start_matches('/')
        .split('/')
        .next_back()
        .filter(|s| !s.is_empty())
        .unwrap_or("encrypted.bin")
        .to_string();

    let Some(sk) = subkeys else {
        return Ok((
            fallback_name,
            "application/octet-stream".to_string(),
            raw_bytes.to_vec(),
        ));
    };

    let embedded = split_eksoma01_container(raw_bytes);
    let (eff_meta, mut cur_packed) = match embedded.as_ref() {
        Some((m, packed)) => (Some(m), *packed),
        None => (meta_val, raw_bytes),
    };

    let mut resolved_name = fallback_name;
    let mut resolved_type = "application/octet-stream".to_string();
    let mut file_id_opt: Option<String> = None;
    let mut chunk_count_opt: Option<usize> = None;
    let mut expected_total_size: Option<usize> = None;

    if let Some(meta_env) = eff_meta.or(meta_val)
        && let Some(meta_plain) =
            decrypt_soma_meta_envelope(&sk.soma_key, meta_env, user_id, "file")
        && let Ok(meta_json) = serde_json::from_slice::<serde_json::Value>(&meta_plain)
    {
        if let Some(n) = meta_json
            .get("filename")
            .or_else(|| meta_json.get("name"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            resolved_name = n.to_string();
        }
        if let Some(ct) = meta_json
            .get("content_type")
            .or_else(|| meta_json.get("mime_type"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            resolved_type = crate::vault::sanitize_mime_token(ct, "application/octet-stream");
        }
        if let Some(fid) = meta_json.get("file_id").and_then(|v| v.as_str()) {
            file_id_opt = Some(fid.to_string());
        }
        if meta_json.get("chunked").and_then(|v| v.as_bool()) == Some(true)
            || meta_json
                .get("chunk_count")
                .and_then(|v| v.as_u64())
                .is_some_and(|n| n > 0)
        {
            chunk_count_opt = meta_json
                .get("chunk_count")
                .and_then(|v| v.as_u64())
                .and_then(|n| usize::try_from(n).ok());
            expected_total_size = meta_json
                .get("total_size")
                .and_then(|v| v.as_u64())
                .and_then(|n| usize::try_from(n).ok());
        }
    }

    if let (Some(total_chunks), Some(fid)) = (chunk_count_opt, file_id_opt.as_deref()) {
        if let Some(opened_bytes) = decrypt_soma_chunked_bytes(
            &sk.soma_key,
            cur_packed,
            fid,
            total_chunks,
            expected_total_size,
        ) {
            return Ok((resolved_name, resolved_type, opened_bytes));
        }
        return Err("soma_chunked_decryption_failed".to_string());
    }

    if let Some(mut opened_bytes) =
        decrypt_soma_packed_bytes(&sk.soma_key, cur_packed, file_id_opt.as_deref())
    {
        for _ in 0..4 {
            let Some((inner_meta_env, inner_packed)) = split_eksoma01_container(&opened_bytes)
            else {
                break;
            };
            cur_packed = inner_packed;
            let mut inner_fid: Option<String> = None;
            if let Some(inner_plain) =
                decrypt_soma_meta_envelope(&sk.soma_key, &inner_meta_env, user_id, "file")
                && let Ok(inner_json) = serde_json::from_slice::<serde_json::Value>(&inner_plain)
            {
                if let Some(n) = inner_json
                    .get("filename")
                    .or_else(|| inner_json.get("name"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    && is_soma_transport_name(&resolved_name)
                {
                    resolved_name = n.to_string();
                }
                if let Some(ct) = inner_json
                    .get("content_type")
                    .or_else(|| inner_json.get("mime_type"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                {
                    resolved_type =
                        crate::vault::sanitize_mime_token(ct, "application/octet-stream");
                }
                inner_fid = inner_json
                    .get("file_id")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
            }
            if let Some(next_bytes) =
                decrypt_soma_packed_bytes(&sk.soma_key, cur_packed, inner_fid.as_deref())
            {
                opened_bytes = next_bytes;
            } else {
                break;
            }
        }
        return Ok((resolved_name, resolved_type, opened_bytes));
    }

    Err("soma_decryption_failed".to_string())
}

pub(super) fn decrypt_soma_meta_envelope(
    soma_key: &[u8; 32],
    meta_env: &serde_json::Value,
    user_id: Option<u64>,
    expected_kind: &str,
) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    if expected_kind != "file" && expected_kind != "folder" {
        return None;
    }

    let parsed_storage: serde_json::Value;
    let env_obj = if let Some(s) = meta_env.as_str() {
        parsed_storage = serde_json::from_str(s.trim()).ok()?;
        &parsed_storage
    } else {
        meta_env
    };

    let strictly_bound = env_obj
        .get("aad_bound")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if let Ok(env_v3) = serde_json::from_value::<EnvelopeV3>(env_obj.clone()) {
        let mut candidate_aads: Vec<serde_json::Value> = Vec::new();
        if let Some(uid) = user_id {
            let uid_str = uid.to_string();
            candidate_aads.push(serde_json::json!({
                "kind": expected_kind,
                "purpose": "elektrine-soma-meta",
                "uid": &uid_str,
                "v": 3
            }));
            candidate_aads.push(serde_json::json!({
                "kind": expected_kind,
                "purpose": "elektrine-soma-meta",
                "uid": &uid_str
            }));
            if !strictly_bound {
                candidate_aads.push(serde_json::json!({
                    "purpose": "elektrine-soma-meta",
                    "uid": &uid_str,
                    "v": 3
                }));
                candidate_aads.push(serde_json::json!({
                    "purpose": "soma-meta",
                    "uid": uid,
                    "v": 3
                }));
                candidate_aads.push(serde_json::json!({
                    "purpose": "elektrine-soma-meta",
                    "uid": &uid_str
                }));
            }
        }
        if !strictly_bound {
            candidate_aads.push(serde_json::json!({
                "kind": expected_kind,
                "purpose": "elektrine-soma-meta",
                "v": 3
            }));
            candidate_aads.push(serde_json::json!({
                "kind": expected_kind,
                "purpose": "elektrine-soma-meta"
            }));
            candidate_aads.push(serde_json::json!({
                "purpose": "elektrine-soma-meta"
            }));
            candidate_aads.push(serde_json::json!({
                "purpose": "elektrine-soma-meta",
                "v": 3
            }));
            candidate_aads.push(serde_json::json!({
                "purpose": "elektrine-drive-meta"
            }));
            candidate_aads.push(serde_json::json!({
                "purpose": "elektrine-drive-meta",
                "v": 3
            }));
        }

        for aad in &candidate_aads {
            if let Ok(plain) = envelope_v3_decrypt(soma_key, &env_v3, aad) {
                return Some(plain);
            }
        }
        if strictly_bound {
            return None;
        }
    }

    let iv_b64 = env_obj.get("iv")?.as_str()?;
    let ct_b64 = env_obj.get("ciphertext")?.as_str()?;
    let iv = BASE64_STANDARD.decode(iv_b64.trim()).ok()?;
    let ct = BASE64_STANDARD.decode(ct_b64.trim()).ok()?;
    let iv_arr: [u8; 12] = iv.try_into().ok()?;

    let cipher = Aes256Gcm::new_from_slice(soma_key).ok()?;
    let nonce = Nonce::from(iv_arr);
    for aad in [
        b"{\"purpose\":\"elektrine-soma-meta\"}".as_slice(),
        b"{\"purpose\":\"elektrine-drive-meta\"}".as_slice(),
        b"elektrine:soma:v2:meta".as_slice(),
        b"elektrine:drive:v2:meta".as_slice(),
    ] {
        if let Ok(padded) = cipher.decrypt(&nonce, Payload { msg: &ct, aad }) {
            return Some(unpad_epad_or_padme(&padded));
        }
    }
    None
}

pub(super) fn unpad_epad_or_padme(decrypted: &[u8]) -> Vec<u8> {
    if decrypted.len() >= 8 && &decrypted[0..4] == b"EPAD" {
        let actual_len =
            u32::from_be_bytes([decrypted[4], decrypted[5], decrypted[6], decrypted[7]]) as usize;
        if 8 + actual_len <= decrypted.len() {
            return decrypted[8..8 + actual_len].to_vec();
        }
    }
    if decrypted.len() >= 4 {
        let len =
            u32::from_be_bytes([decrypted[0], decrypted[1], decrypted[2], decrypted[3]]) as usize;
        if 4 + len <= decrypted.len() {
            return decrypted[4..4 + len].to_vec();
        }
    }
    decrypted.to_vec()
}

pub(super) fn decrypt_soma_packed_bytes(
    soma_key: &[u8; 32],
    packed: &[u8],
    file_id: Option<&str>,
) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    if packed.len() <= 28 {
        return None;
    }
    let (iv, ct) = packed.split_at(12);
    let iv_arr: [u8; 12] = iv.try_into().ok()?;
    let cipher = Aes256Gcm::new_from_slice(soma_key).ok()?;
    let nonce = Nonce::from(iv_arr);

    let mut candidate_aads: Vec<Vec<u8>> = Vec::new();
    let trimmed_fid = file_id.map(str::trim).filter(|s| !s.is_empty());
    if let Some(fid) = trimmed_fid {
        let fid_json = serde_json::json!({ "file_id": fid }).to_string();
        candidate_aads.push(
            serde_json::json!({ "file_id": fid, "purpose": "elektrine-soma-file" })
                .to_string()
                .into_bytes(),
        );
        candidate_aads.push(
            serde_json::json!({ "file_id": fid, "purpose": "elektrine-soma-file", "v": 3 })
                .to_string()
                .into_bytes(),
        );
        candidate_aads.push(
            serde_json::json!({ "file_id": fid, "purpose": "elektrine-drive-file" })
                .to_string()
                .into_bytes(),
        );
        candidate_aads.push(format!("elektrine:soma:v2:file:{fid_json}").into_bytes());
        candidate_aads.push(format!("elektrine:drive:v2:file:{fid_json}").into_bytes());
    } else {
        candidate_aads.push(b"{\"purpose\":\"elektrine-soma-file\"}".to_vec());
        candidate_aads.push(b"{\"purpose\":\"elektrine-soma-file\",\"v\":3}".to_vec());
        candidate_aads.push(b"{\"purpose\":\"elektrine-drive-file\"}".to_vec());
        candidate_aads.push(b"elektrine:soma:v2:file".to_vec());
        candidate_aads.push(b"elektrine:drive:v2:file".to_vec());
    }

    for aad in &candidate_aads {
        if let Ok(padded) = cipher.decrypt(&nonce, Payload { msg: ct, aad }) {
            return Some(unpad_epad_or_padme(&padded));
        }
    }
    None
}

pub(super) fn decrypt_soma_chunked_bytes(
    soma_key: &[u8; 32],
    packed: &[u8],
    file_id: &str,
    total_chunks: usize,
    expected_total_size: Option<usize>,
) -> Option<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes256Gcm, Nonce};

    if total_chunks == 0
        || total_chunks > MAX_SOMA_CHUNKS
        || file_id.is_empty()
        || packed.len() > MAX_SOMA_CHUNKED_BYTES
    {
        return None;
    }
    if let Some(exp) = expected_total_size
        && exp > MAX_SOMA_CHUNKED_BYTES
    {
        return None;
    }
    let cipher = Aes256Gcm::new_from_slice(soma_key).ok()?;
    let initial_cap = expected_total_size
        .unwrap_or(0)
        .min(packed.len())
        .min(MAX_SOMA_CHUNKED_BYTES);
    let mut out = Vec::with_capacity(initial_cap);
    let mut offset = 0usize;

    for idx in 0..total_chunks {
        if offset.checked_add(4)? > packed.len() {
            return None;
        }
        let frame_len = u32::from_be_bytes([
            packed[offset],
            packed[offset + 1],
            packed[offset + 2],
            packed[offset + 3],
        ]) as usize;
        offset += 4;
        if frame_len <= 28 || offset.checked_add(frame_len)? > packed.len() {
            return None;
        }
        let frame = &packed[offset..offset + frame_len];
        offset += frame_len;
        let iv_arr: [u8; 12] = frame[..12].try_into().ok()?;
        let ct = &frame[12..];
        let chunk_aad = serde_json::json!({
            "chunk_count": total_chunks,
            "chunk_index": idx,
            "file_id": file_id,
            "purpose": "elektrine-soma-file-chunk",
        })
        .to_string();
        let padded = cipher
            .decrypt(
                &Nonce::from(iv_arr),
                Payload {
                    msg: ct,
                    aad: chunk_aad.as_bytes(),
                },
            )
            .ok()?;
        let chunk_plain = unpad_epad_or_padme(&padded);
        if out.len().saturating_add(chunk_plain.len()) > MAX_SOMA_CHUNKED_BYTES {
            return None;
        }
        out.extend_from_slice(&chunk_plain);
    }

    if offset != packed.len() {
        return None;
    }
    if let Some(exp) = expected_total_size
        && out.len() != exp
    {
        return None;
    }
    Some(out)
}
