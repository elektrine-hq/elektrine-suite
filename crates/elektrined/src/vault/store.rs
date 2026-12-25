use super::*;

impl VaultStore {
    #[allow(clippy::too_many_arguments)]
    pub fn store_mail(
        &mut self,
        folder: &str,
        from: String,
        to: String,
        subject: String,
        date: String,
        body_plaintext: String,
        attachments: Vec<Attachment>,
        flags: HashSet<String>,
    ) -> Result<StoredMessage, String> {
        self.store_mail_with_html(
            folder,
            from,
            to,
            subject,
            date,
            body_plaintext,
            None,
            attachments,
            flags,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_mail_with_html(
        &mut self,
        folder: &str,
        from: String,
        to: String,
        subject: String,
        date: String,
        body_plaintext: String,
        body_html: Option<String>,
        attachments: Vec<Attachment>,
        flags: HashSet<String>,
    ) -> Result<StoredMessage, String> {
        self.store_mail_with_id_and_html(
            folder,
            Uuid::new_v4().to_string(),
            from,
            to,
            subject,
            date,
            body_plaintext,
            body_html,
            attachments,
            flags,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_mail_with_headers(
        &mut self,
        folder: &str,
        from: String,
        to: String,
        subject: String,
        date: String,
        body_plaintext: String,
        body_html: Option<String>,
        attachments: Vec<Attachment>,
        flags: HashSet<String>,
        extra: ExtraMailHeaders,
    ) -> Result<StoredMessage, String> {
        self.store_mail_with_id_html_and_headers(
            folder,
            Uuid::new_v4().to_string(),
            from,
            to,
            subject,
            date,
            body_plaintext,
            body_html,
            attachments,
            flags,
            extra,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_mail_with_id_and_html(
        &mut self,
        folder: &str,
        id: String,
        from: String,
        to: String,
        subject: String,
        date: String,
        body_plaintext: String,
        body_html: Option<String>,
        attachments: Vec<Attachment>,
        flags: HashSet<String>,
    ) -> Result<StoredMessage, String> {
        self.store_mail_with_id_html_and_headers(
            folder,
            id,
            from,
            to,
            subject,
            date,
            body_plaintext,
            body_html,
            attachments,
            flags,
            ExtraMailHeaders::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_mail_with_id_html_and_headers(
        &mut self,
        folder: &str,
        id: String,
        from: String,
        to: String,
        subject: String,
        date: String,
        body_plaintext: String,
        body_html: Option<String>,
        attachments: Vec<Attachment>,
        flags: HashSet<String>,
        mut extra: ExtraMailHeaders,
    ) -> Result<StoredMessage, String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let from = decode_rfc2047_header(&from);
        let to = decode_rfc2047_header(&to);
        let subject = decode_rfc2047_header(&subject);
        extra.cc = strip_placeholder_recipients(extra.cc.map(|c| decode_rfc2047_header(&c)));
        extra.bcc = strip_placeholder_recipients(extra.bcc.map(|b| decode_rfc2047_header(&b)));
        extra.message_id = extra
            .message_id
            .map(|m| sanitize_header_value(&m))
            .filter(|m| !m.is_empty());
        extra.in_reply_to = extra
            .in_reply_to
            .map(|m| sanitize_header_value(&m))
            .filter(|m| !m.is_empty());
        extra.references = extra
            .references
            .map(|m| sanitize_header_value(&m))
            .filter(|m| !m.is_empty());

        let (mut body_plaintext, mut body_html) = normalize_mail_bodies(body_plaintext, body_html);
        let mut attachments = attachments;
        let pk = self
            .active_pk
            .as_ref()
            .ok_or_else(|| "Missing active public key".to_string())?;
        let email_key = self.subkeys.as_ref().map(|s| &s.email_key);

        let sealed_res = Self::seal_mail_blobs(
            pk,
            email_key,
            &id,
            &from,
            &to,
            &subject,
            &date,
            &body_plaintext,
            body_html.as_deref(),
            &attachments,
            &extra,
        );

        // Zeroize plaintext body, attachments, and raw RFC822 immediately after sealing
        // so VaultStore never retains redundant plaintext copies alongside sealed PQ blobs.
        body_plaintext.zeroize();
        if let Some(ref mut html) = body_html {
            html.zeroize();
        }
        for att in &mut attachments {
            att.filename.zeroize();
            att.content_type.zeroize();
            zeroize_with_fence(&mut att.data);
        }
        attachments.clear();
        if let Some(ref mut raw) = extra.raw_rfc822 {
            zeroize_with_fence(raw);
        }
        extra.raw_rfc822 = None;

        let (header_blob, body_blob, overflow_opt) = sealed_res?;
        if let Some(env) = overflow_opt {
            self.mail_overflow.insert(id.clone(), env);
        } else {
            self.mail_overflow.remove(&id);
        }

        let folder_key = self.resolve_folder_name(folder);
        let uid_counter = self.next_uid.entry(folder_key.clone()).or_insert(1);
        let uid = *uid_counter;
        *uid_counter += 1;

        let list = self.folders.entry(folder_key.clone()).or_default();
        let msg_idx = list.len();
        let sequence = (msg_idx as u32) + 1;

        let msg = StoredMessage {
            id: id.clone(),
            uid,
            sequence,
            flags,
            date,
            from,
            to,
            cc: extra.cc,
            bcc: extra.bcc,
            message_id: extra.message_id,
            in_reply_to: extra.in_reply_to,
            references: extra.references,
            raw_rfc822: None,
            subject,
            body_plaintext: String::new(),
            body_html: None,
            attachments: Vec::new(),
            header_blob,
            body_blob,
        };

        list.push(msg.clone());
        self.mail_index
            .entry(id)
            .or_default()
            .push((folder_key, msg_idx));
        self.bump_mail_revision();
        Ok(msg)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_mail_with_id_and_html(
        &mut self,
        folder: &str,
        id: &str,
        from: String,
        to: String,
        subject: String,
        date: String,
        body_plaintext: String,
        body_html: Option<String>,
        attachments: Vec<Attachment>,
    ) -> Result<bool, String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let from = decode_rfc2047_header(&from);
        let to = decode_rfc2047_header(&to);
        let subject = decode_rfc2047_header(&subject);
        let (mut body_plaintext, mut body_html) = normalize_mail_bodies(body_plaintext, body_html);
        let mut attachments = attachments;
        let folder_key = self.resolve_folder_name(folder);
        let mut existing_extra = self
            .folders
            .get(&folder_key)
            .and_then(|list| list.iter().find(|m| m.id == id))
            .map(|m| {
                let raw_rfc822 = self
                    .unseal_mail_full(m)
                    .ok()
                    .and_then(|(mut p, mut h, mut a, raw)| {
                        p.zeroize();
                        if let Some(ref mut hs) = h {
                            hs.zeroize();
                        }
                        for att in &mut a {
                            att.filename.zeroize();
                            att.content_type.zeroize();
                            zeroize_with_fence(&mut att.data);
                        }
                        raw
                    });
                ExtraMailHeaders {
                    cc: strip_placeholder_recipients(m.cc.clone()),
                    bcc: strip_placeholder_recipients(m.bcc.clone()),
                    message_id: m.message_id.clone(),
                    in_reply_to: m.in_reply_to.clone(),
                    references: m.references.clone(),
                    raw_rfc822,
                }
            })
            .unwrap_or_default();

        let pk = self
            .active_pk
            .as_ref()
            .ok_or_else(|| "Missing active public key".to_string())?;
        let email_key = self.subkeys.as_ref().map(|s| &s.email_key);
        let sealed_res = Self::seal_mail_blobs(
            pk,
            email_key,
            id,
            &from,
            &to,
            &subject,
            &date,
            &body_plaintext,
            body_html.as_deref(),
            &attachments,
            &existing_extra,
        );
        body_plaintext.zeroize();
        if let Some(ref mut html) = body_html {
            html.zeroize();
        }
        for att in &mut attachments {
            att.filename.zeroize();
            att.content_type.zeroize();
            zeroize_with_fence(&mut att.data);
        }
        attachments.clear();
        if let Some(ref mut raw) = existing_extra.raw_rfc822 {
            zeroize_with_fence(raw);
        }
        existing_extra.raw_rfc822 = None;

        let (header_blob, body_blob, overflow_opt) = sealed_res?;
        if let Some(env) = overflow_opt {
            self.mail_overflow.insert(id.to_string(), env);
        } else {
            self.mail_overflow.remove(id);
        }

        if let Some(list) = self.folders.get_mut(&folder_key)
            && let Some(existing) = list.iter_mut().find(|m| m.id == id)
        {
            existing.from = from;
            existing.to = to;
            existing.subject = subject;
            existing.date = date;
            existing.body_plaintext.zeroize();
            existing.body_plaintext.clear();
            if let Some(ref mut h) = existing.body_html {
                h.zeroize();
            }
            existing.body_html = None;
            for att in &mut existing.attachments {
                att.filename.zeroize();
                att.content_type.zeroize();
                zeroize_with_fence(&mut att.data);
            }
            existing.attachments.clear();
            if let Some(ref mut raw) = existing.raw_rfc822 {
                zeroize_with_fence(raw);
            }
            existing.raw_rfc822 = None;
            existing.header_blob = header_blob;
            existing.body_blob = body_blob;
            self.bump_mail_revision();
            return Ok(true);
        }
        Ok(false)
    }

    pub fn has_mail_id(&self, folder: &str, id: &str) -> bool {
        self.get_mail_ref(folder, id).is_some()
    }

    pub fn find_mail_by_message_id(&self, folder: &str, message_id: &str) -> Option<StoredMessage> {
        let target = normalize_message_id_token(message_id)?;
        let key = self.resolve_folder_name(folder);
        self.folders.get(&key).and_then(|list| {
            list.iter()
                .find(|m| {
                    m.message_id
                        .as_deref()
                        .and_then(normalize_message_id_token)
                        .as_deref()
                        == Some(target.as_str())
                })
                .cloned()
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn update_or_rekey_mail_with_headers(
        &mut self,
        folder: &str,
        existing_id: &str,
        new_id: &str,
        from: String,
        to: String,
        subject: String,
        date: String,
        body_plaintext: String,
        body_html: Option<String>,
        attachments: Vec<Attachment>,
        mut extra: ExtraMailHeaders,
    ) -> Result<bool, String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let from = decode_rfc2047_header(&from);
        let to = decode_rfc2047_header(&to);
        let subject = decode_rfc2047_header(&subject);
        extra.cc = strip_placeholder_recipients(extra.cc.map(|c| decode_rfc2047_header(&c)));
        extra.bcc = strip_placeholder_recipients(extra.bcc.map(|b| decode_rfc2047_header(&b)));
        extra.message_id = extra
            .message_id
            .map(|m| sanitize_header_value(&m))
            .filter(|m| !m.is_empty());
        extra.in_reply_to = extra
            .in_reply_to
            .map(|m| sanitize_header_value(&m))
            .filter(|m| !m.is_empty());
        extra.references = extra
            .references
            .map(|m| sanitize_header_value(&m))
            .filter(|m| !m.is_empty());

        let (mut body_plaintext, mut body_html) = normalize_mail_bodies(body_plaintext, body_html);
        let mut attachments = attachments;
        let folder_key = self.resolve_folder_name(folder);
        if let Some(prev) = self
            .folders
            .get(&folder_key)
            .and_then(|list| list.iter().find(|m| m.id == existing_id))
        {
            if extra.cc.is_none() {
                extra.cc = strip_placeholder_recipients(prev.cc.clone());
            }
            if extra.bcc.is_none() {
                extra.bcc = strip_placeholder_recipients(prev.bcc.clone());
            }
            if extra.message_id.is_none() {
                extra.message_id = prev.message_id.clone();
            }
            if extra.in_reply_to.is_none() {
                extra.in_reply_to = prev.in_reply_to.clone();
            }
            if extra.references.is_none() {
                extra.references = prev.references.clone();
            }
        } else {
            return Ok(false);
        }

        let pk = self
            .active_pk
            .as_ref()
            .ok_or_else(|| "Missing active public key".to_string())?;
        let email_key = self.subkeys.as_ref().map(|s| &s.email_key);
        let sealed_res = Self::seal_mail_blobs(
            pk,
            email_key,
            new_id,
            &from,
            &to,
            &subject,
            &date,
            &body_plaintext,
            body_html.as_deref(),
            &attachments,
            &extra,
        );
        body_plaintext.zeroize();
        if let Some(ref mut html) = body_html {
            html.zeroize();
        }
        for att in &mut attachments {
            att.filename.zeroize();
            att.content_type.zeroize();
            zeroize_with_fence(&mut att.data);
        }
        attachments.clear();
        if let Some(ref mut raw) = extra.raw_rfc822 {
            zeroize_with_fence(raw);
        }
        extra.raw_rfc822 = None;

        let (header_blob, body_blob, overflow_opt) = sealed_res?;
        if existing_id != new_id {
            self.mail_overflow.remove(existing_id);
        }
        if let Some(env) = overflow_opt {
            self.mail_overflow.insert(new_id.to_string(), env);
        } else {
            self.mail_overflow.remove(new_id);
        }

        if let Some(list) = self.folders.get_mut(&folder_key)
            && let Some((pos, existing)) = list
                .iter_mut()
                .enumerate()
                .find(|(_, m)| m.id == existing_id)
        {
            existing.id = new_id.to_string();
            existing.from = from;
            existing.to = to;
            existing.cc = extra.cc;
            existing.bcc = extra.bcc;
            existing.message_id = extra.message_id;
            existing.in_reply_to = extra.in_reply_to;
            existing.references = extra.references;
            if let Some(ref mut raw) = existing.raw_rfc822 {
                zeroize_with_fence(raw);
            }
            existing.raw_rfc822 = None;
            existing.subject = subject;
            existing.date = date;
            existing.body_plaintext.zeroize();
            existing.body_plaintext.clear();
            if let Some(ref mut html) = existing.body_html {
                html.zeroize();
            }
            existing.body_html = None;
            for att in &mut existing.attachments {
                att.filename.zeroize();
                att.content_type.zeroize();
                zeroize_with_fence(&mut att.data);
            }
            existing.attachments.clear();
            existing.header_blob = header_blob;
            existing.body_blob = body_blob;
            if existing_id != new_id {
                self.remove_mail_index_entry(existing_id, &folder_key, pos);
                self.mail_index
                    .entry(new_id.to_string())
                    .or_default()
                    .push((folder_key, pos));
            }
            self.bump_mail_revision();
            return Ok(true);
        }
        Ok(false)
    }

    #[allow(clippy::type_complexity)]
    pub fn unseal_mail_full(
        &self,
        msg: &StoredMessage,
    ) -> Result<(String, Option<String>, Vec<Attachment>, Option<Vec<u8>>), String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let sk = self
            .active_sk
            .as_ref()
            .ok_or_else(|| "Missing secret key".to_string())?;

        if let Some(env) = self.mail_overflow.get(&msg.id)
            && let Some(subkeys) = &self.subkeys
        {
            let aad = serde_json::json!({
                "purpose": "mail_body",
                "id": &msg.id,
            });
            let mut body_plain =
                crate::crypto::envelope::envelope_v3_decrypt(&subkeys.email_key, env, &aad)
                    .map_err(|e| format!("Mail overflow unseal failed: {e}"))?;
            let parsed = serde_json::from_slice::<SealedMailContent>(&body_plain);
            zeroize_with_fence(&mut body_plain);
            if let Ok(mut content) = parsed {
                let raw = content.raw_rfc822.take();
                let (plain, html, atts) = unwrap_sealed_mail_content(content);
                return Ok((plain, html, atts, raw));
            }
        }

        let body_aad = format!("elektrined-mail-body|{}", msg.id);
        let mut body_plain = unseal_body_blob_hybrid(sk, &msg.body_blob, body_aad.as_bytes())
            .map_err(|e| format!("Body unseal failed: {e}"))?;

        let parsed = serde_json::from_slice::<SealedMailContent>(&body_plain);
        match parsed {
            Ok(mut content) => {
                zeroize_with_fence(&mut body_plain);
                let raw = content.raw_rfc822.take();
                let (plain, html, atts) = unwrap_sealed_mail_content(content);
                Ok((plain, html, atts, raw))
            }
            Err(_) => {
                let raw_str = String::from_utf8_lossy(&body_plain).to_string();
                zeroize_with_fence(&mut body_plain);
                if let Some((plain, html, atts)) = unwrap_legacy_multipart_body(&raw_str) {
                    Ok((plain, html, atts, None))
                } else {
                    Ok((raw_str, None, Vec::new(), None))
                }
            }
        }
    }

    pub fn unseal_mail_content(
        &self,
        msg: &StoredMessage,
    ) -> Result<(String, Option<String>, Vec<Attachment>), String> {
        let (plain, html, atts, mut raw) = self.unseal_mail_full(msg)?;
        if let Some(ref mut r) = raw {
            zeroize_with_fence(r);
        }
        Ok((plain, html, atts))
    }

    pub fn unseal_mail_payload(&self, msg: &StoredMessage) -> Result<(String, String), String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let sk = self
            .active_sk
            .as_ref()
            .ok_or_else(|| "Missing secret key".to_string())?;

        let header_aad = format!("elektrined-mail-header|{}", msg.id);
        let mut header_plain =
            unseal_header_blob_hybrid(sk, &msg.header_blob, header_aad.as_bytes())
                .map_err(|e| format!("Header unseal failed: {e}"))?;
        let header_str = String::from_utf8_lossy(&header_plain).to_string();
        zeroize_with_fence(&mut header_plain);

        let (body_text, _, _) = self.unseal_mail_content(msg)?;

        Ok((header_str, body_text))
    }

    pub fn queue_outbound(&mut self, submission: OutboundSubmission) {
        self.pending_outbound.push(submission);
        self.sync_notify.notify_one();
    }

    pub fn drain_outbound(&mut self) -> Vec<OutboundSubmission> {
        std::mem::take(&mut self.pending_outbound)
    }

    pub fn requeue_outbound(&mut self, failed: Vec<OutboundSubmission>) {
        if !failed.is_empty() {
            let mut combined = failed;
            combined.append(&mut self.pending_outbound);
            self.pending_outbound = combined;
        }
    }

    pub fn record_failed_outbound(&mut self, submission: OutboundSubmission, error: String) {
        self.failed_outbound.push((submission, error));
    }

    pub fn pending_outbound_len(&self) -> usize {
        self.pending_outbound.len()
    }

    pub fn failed_outbound_len(&self) -> usize {
        self.failed_outbound.len()
    }

    pub fn queue_dav_put(&mut self, path: String, content_type: String, data: Vec<u8>) {
        self.pending_dav_ops.retain(|op| op.path() != path);
        self.pending_dav_ops.push(OutboundDavOp::Put {
            path,
            content_type,
            data,
        });
        self.sync_notify.notify_one();
    }

    pub fn queue_dav_delete(&mut self, path: String) {
        self.pending_dav_ops.retain(|op| op.path() != path);
        self.pending_dav_ops.push(OutboundDavOp::Delete { path });
        self.sync_notify.notify_one();
    }

    pub fn queue_dav_mkcol(&mut self, path: String) {
        self.pending_dav_ops.retain(|op| op.path() != path);
        self.pending_dav_ops.push(OutboundDavOp::Mkcol { path });
        self.sync_notify.notify_one();
    }

    pub fn queue_dav_delete_col(&mut self, path: String) {
        let had_unsent_mkcol = self
            .pending_dav_ops
            .iter()
            .any(|op| matches!(op, OutboundDavOp::Mkcol { path: p } if p == &path));
        if path.starts_with("/engram/") {
            if had_unsent_mkcol {
                self.pending_dav_ops
                    .retain(|op| !op.path().starts_with(&path));
            } else {
                self.pending_dav_ops.retain(|op| {
                    !op.path().starts_with(&path) || matches!(op, OutboundDavOp::Delete { .. })
                });
                let rel = path
                    .strip_prefix("/engram/")
                    .unwrap_or("")
                    .trim_matches('/');
                if !rel.is_empty() && !rel.contains('/') && !rel.eq_ignore_ascii_case("inbox") {
                    self.pending_dav_ops.push(OutboundDavOp::DeleteCol { path });
                    self.sync_notify.notify_one();
                }
            }
            return;
        }
        self.pending_dav_ops
            .retain(|op| !op.path().starts_with(&path));
        if !had_unsent_mkcol {
            self.pending_dav_ops.push(OutboundDavOp::DeleteCol { path });
            self.sync_notify.notify_one();
        }
    }

    pub fn drain_dav_ops(&mut self) -> Vec<OutboundDavOp> {
        std::mem::take(&mut self.pending_dav_ops)
    }

    pub fn requeue_dav_ops(&mut self, failed: Vec<OutboundDavOp>) {
        if !failed.is_empty() {
            let mut combined = failed;
            let mut existing = std::mem::take(&mut self.pending_dav_ops);
            for op in existing.drain(..) {
                combined.retain(|prev| prev.path() != op.path());
                combined.push(op);
            }
            self.pending_dav_ops = combined;
        }
    }

    pub fn has_pending_dav_op(&self, path: &str) -> bool {
        self.pending_dav_ops.iter().any(|op| {
            op.path() == path
                || matches!(op, OutboundDavOp::DeleteCol { path: col } if path.starts_with(col.as_str()))
        })
    }

    pub fn queue_mail_op(&mut self, op: OutboundMailOp) {
        match &op {
            OutboundMailOp::SaveDraft { local_id, .. } => {
                self.pending_mail_ops.retain(|prev| {
                    !matches!(prev, OutboundMailOp::SaveDraft { local_id: id, .. } if id == local_id)
                });
            }
            OutboundMailOp::ImportMessage { local_id, .. } => {
                self.pending_mail_ops.retain(|prev| {
                    !matches!(prev, OutboundMailOp::ImportMessage { local_id: id, .. } if id == local_id)
                });
            }
            OutboundMailOp::MoveMessage { message_id, .. }
            | OutboundMailOp::TrashMessage { message_id } => {
                self.pending_mail_ops.retain(|prev| {
                    !matches!(
                        prev,
                        OutboundMailOp::MoveMessage { message_id: id, .. }
                            | OutboundMailOp::TrashMessage { message_id: id }
                            if id == message_id
                    )
                });
            }
            OutboundMailOp::DeletePermanent { message_id } => {
                let had_unsent_local = self.pending_mail_ops.iter().any(|prev| {
                    matches!(
                        prev,
                        OutboundMailOp::SaveDraft {
                            local_id,
                            existing_remote_id: None,
                            ..
                        }
                        | OutboundMailOp::ImportMessage { local_id, .. }
                            if local_id == message_id
                    )
                });
                self.pending_mail_ops
                    .retain(|prev| prev.target_message_id() != Some(message_id.as_str()));
                if had_unsent_local {
                    return;
                }
            }
            OutboundMailOp::UpdateFlags {
                message_id,
                read,
                flagged,
                answered,
            } => {
                for prev in &mut self.pending_mail_ops {
                    if let OutboundMailOp::UpdateFlags {
                        message_id: prev_id,
                        read: prev_read,
                        flagged: prev_flagged,
                        answered: prev_answered,
                    } = prev
                        && prev_id == message_id
                    {
                        if read.is_some() {
                            *prev_read = *read;
                        }
                        if flagged.is_some() {
                            *prev_flagged = *flagged;
                        }
                        if answered.is_some() {
                            *prev_answered = *answered;
                        }
                        self.sync_notify.notify_one();
                        return;
                    }
                }
            }
            OutboundMailOp::CreateFolder { name } => {
                if self.pending_mail_ops.iter().any(|prev| {
                    matches!(prev, OutboundMailOp::CreateFolder { name: n } if n.eq_ignore_ascii_case(name))
                }) {
                    return;
                }
            }
            OutboundMailOp::RenameFolder { .. } | OutboundMailOp::DeleteFolder { .. } => {}
        }
        self.pending_mail_ops.push(op);
        self.sync_notify.notify_one();
    }

    pub fn drain_mail_ops(&mut self) -> Vec<OutboundMailOp> {
        std::mem::take(&mut self.pending_mail_ops)
    }

    pub fn requeue_mail_ops(&mut self, failed: Vec<OutboundMailOp>) {
        if !failed.is_empty() {
            let mut combined = failed;
            let existing = std::mem::take(&mut self.pending_mail_ops);
            combined.extend(existing);
            self.pending_mail_ops = combined;
        }
    }

    pub fn has_pending_mail_op_for_id(&self, id: &str) -> bool {
        self.pending_mail_ops
            .iter()
            .any(|op| op.target_message_id() == Some(id))
    }

    fn remove_mail_index_entry(&mut self, id: &str, folder_key: &str, idx: usize) {
        if let Some(entries) = self.mail_index.get_mut(id) {
            entries.retain(|(f, i)| !(f == folder_key && *i == idx));
            if entries.is_empty() {
                self.mail_index.remove(id);
            }
        }
    }

    fn rebuild_mail_index_for_folder(&mut self, folder_key: &str) {
        self.mail_index.retain(|_, entries| {
            entries.retain(|(f, _)| f != folder_key);
            !entries.is_empty()
        });
        if let Some(list) = self.folders.get(folder_key) {
            for (idx, msg) in list.iter().enumerate() {
                self.mail_index
                    .entry(msg.id.clone())
                    .or_default()
                    .push((folder_key.to_string(), idx));
            }
        }
    }

    fn rebuild_all_mail_indices(&mut self) {
        self.mail_index.clear();
        for (folder_key, list) in &self.folders {
            for (idx, msg) in list.iter().enumerate() {
                self.mail_index
                    .entry(msg.id.clone())
                    .or_default()
                    .push((folder_key.clone(), idx));
            }
        }
    }

    pub fn has_mail_id_anywhere(&self, id: &str) -> bool {
        self.mail_index
            .get(id)
            .is_some_and(|entries| !entries.is_empty())
    }

    pub fn find_mail_anywhere_ref(&self, id: &str) -> Option<(&str, &StoredMessage)> {
        let entries = self.mail_index.get(id)?;
        for (folder, idx) in entries {
            if let Some(msg) = self.folders.get(folder).and_then(|list| list.get(*idx))
                && msg.id == id
            {
                return Some((folder.as_str(), msg));
            }
        }
        None
    }

    pub fn find_mail_anywhere(&self, id: &str) -> Option<(String, StoredMessage)> {
        self.find_mail_anywhere_ref(id)
            .map(|(folder, msg)| (folder.to_string(), msg.clone()))
    }

    pub fn set_mail_flags_in_folder(
        &mut self,
        folder: &str,
        id: &str,
        flags: HashSet<String>,
    ) -> bool {
        let key = self.resolve_folder_name(folder);
        if let Some(idx) = self
            .mail_index
            .get(id)
            .and_then(|entries| entries.iter().find(|(f, _)| f == &key).map(|(_, i)| *i))
            && let Some(list) = self.folders.get_mut(&key)
            && let Some(m) = list.get_mut(idx)
            && m.id == id
        {
            if m.flags != flags {
                m.flags = flags;
                return true;
            }
            return false;
        }
        false
    }

    pub fn relocate_mail_to_folder(
        &mut self,
        id: &str,
        target_folder: &str,
        flags: HashSet<String>,
    ) -> bool {
        let target_key = self.resolve_folder_name(target_folder);
        let mut moved_msg: Option<StoredMessage> = None;
        let mut changed_folders: Vec<String> = Vec::new();

        for (folder_name, list) in self.folders.iter_mut() {
            if folder_name == &target_key {
                continue;
            }
            let mut idx = 0;
            let mut removed_any = false;
            while idx < list.len() {
                if list[idx].id == id {
                    let removed = list.remove(idx);
                    removed_any = true;
                    if moved_msg.is_none() {
                        moved_msg = Some(removed);
                    }
                } else {
                    idx += 1;
                }
            }
            if removed_any {
                for (i, m) in list.iter_mut().enumerate() {
                    m.sequence = (i as u32) + 1;
                }
                changed_folders.push(folder_name.clone());
            }
        }

        let Some(mut msg) = moved_msg else {
            return false;
        };

        for fk in changed_folders {
            self.rebuild_mail_index_for_folder(&fk);
        }

        if self.get_mail_ref(&target_key, id).is_some() {
            return true;
        }

        let uid_counter = self.next_uid.entry(target_key.clone()).or_insert(1);
        msg.uid = *uid_counter;
        *uid_counter += 1;
        msg.flags = flags;

        let msg_id = msg.id.clone();
        let dst_list = self.folders.entry(target_key.clone()).or_default();
        let msg_idx = dst_list.len();
        msg.sequence = (msg_idx as u32) + 1;
        dst_list.push(msg);
        self.mail_index
            .entry(msg_id)
            .or_default()
            .push((target_key, msg_idx));
        self.bump_mail_revision();
        true
    }

    pub fn copy_or_move_uids<F>(
        &mut self,
        src_folder: &str,
        dst_folder: &str,
        uid_pred: F,
        remove_source: bool,
    ) -> Result<CopyMoveOutcome, String>
    where
        F: Fn(&StoredMessage) -> bool,
    {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let src_key = self.resolve_folder_name(src_folder);
        let dst_key = self.resolve_folder_name(dst_folder);
        if !self.folders.contains_key(&dst_key) {
            return Err("TRYCREATE".to_string());
        }
        if src_key == dst_key && remove_source {
            return Ok((Vec::new(), Vec::new()));
        }

        let mut selected: Vec<StoredMessage> = Vec::new();
        let mut expunged_seqs: Vec<u32> = Vec::new();

        if let Some(src_list) = self.folders.get_mut(&src_key) {
            if remove_source {
                let mut idx = 0;
                while idx < src_list.len() {
                    if uid_pred(&src_list[idx]) {
                        expunged_seqs.push((idx as u32) + 1);
                        selected.push(src_list.remove(idx));
                    } else {
                        idx += 1;
                    }
                }
                for (i, m) in src_list.iter_mut().enumerate() {
                    m.sequence = (i as u32) + 1;
                }
            } else {
                for m in src_list.iter() {
                    if uid_pred(m) {
                        selected.push(m.clone());
                    }
                }
            }
        }
        if remove_source && !expunged_seqs.is_empty() {
            self.rebuild_mail_index_for_folder(&src_key);
        }

        let mut copied = Vec::with_capacity(selected.len());
        for mut msg in selected {
            let src_uid = msg.uid;
            msg.flags.remove("\\Deleted");
            if dst_key.eq_ignore_ascii_case("Drafts") {
                msg.flags.insert("\\Draft".to_string());
            } else {
                msg.flags.remove("\\Draft");
            }

            if let Some(existing) = self.get_mail_ref(&dst_key, &msg.id) {
                copied.push((src_uid, existing.uid, msg.id.clone()));
                continue;
            }

            let uid_counter = self.next_uid.entry(dst_key.clone()).or_insert(1);
            let dst_uid = *uid_counter;
            *uid_counter += 1;
            msg.uid = dst_uid;
            let msg_id = msg.id.clone();

            let dst_list = self.folders.entry(dst_key.clone()).or_default();
            let dst_idx = dst_list.len();
            msg.sequence = (dst_idx as u32) + 1;
            dst_list.push(msg);
            self.mail_index
                .entry(msg_id.clone())
                .or_default()
                .push((dst_key.clone(), dst_idx));
            copied.push((src_uid, dst_uid, msg_id));
        }

        Ok((copied, expunged_seqs))
    }

    fn resolve_folder_key<'a>(&'a self, requested: &'a str) -> Option<&'a str> {
        if self.folders.contains_key(requested) {
            return Some(self.folders.get_key_value(requested)?.0.as_str());
        }
        if requested.eq_ignore_ascii_case("INBOX") {
            return self.folders.get_key_value("INBOX").map(|(k, _)| k.as_str());
        }
        self.folders
            .keys()
            .find(|k| k.eq_ignore_ascii_case(requested))
            .map(String::as_str)
    }

    pub fn resolve_folder_name(&self, requested: &str) -> String {
        if requested.eq_ignore_ascii_case("INBOX") {
            return "INBOX".to_string();
        }
        for k in self.folders.keys() {
            if k.eq_ignore_ascii_case(requested) {
                return k.clone();
            }
        }
        requested.to_string()
    }

    pub fn list_mail_ref(&self, folder: &str) -> &[StoredMessage] {
        let Some(key) = self.resolve_folder_key(folder) else {
            return &[];
        };
        self.folders.get(key).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn list_mail(&self, folder: &str) -> Vec<StoredMessage> {
        self.list_mail_ref(folder).to_vec()
    }

    pub fn get_mail_ref(&self, folder: &str, id: &str) -> Option<&StoredMessage> {
        let key = self.resolve_folder_key(folder)?;
        let entries = self.mail_index.get(id)?;
        let (_, idx) = entries.iter().find(|(f, _)| f == key)?;
        let msg = self.folders.get(key)?.get(*idx)?;
        if msg.id == id { Some(msg) } else { None }
    }

    pub fn get_mail(&self, folder: &str, id: &str) -> Option<StoredMessage> {
        self.get_mail_ref(folder, id).cloned()
    }

    pub fn delete_mail(&mut self, folder: &str, id: &str) -> bool {
        let key = self.resolve_folder_name(folder);
        let mut did_remove = false;
        if let Some(list) = self.folders.get_mut(&key) {
            let orig_len = list.len();
            list.retain(|m| m.id != id);
            for (idx, m) in list.iter_mut().enumerate() {
                m.sequence = (idx as u32) + 1;
            }
            did_remove = list.len() != orig_len;
        }
        if did_remove {
            self.rebuild_mail_index_for_folder(&key);
            if !self.has_mail_id_anywhere(id) {
                self.mail_overflow.remove(id);
            }
            self.bump_mail_revision();
        }
        did_remove
    }

    pub fn expunge_folder_with_ids<F>(&mut self, folder: &str, uid_pred: F) -> Vec<(u32, String)>
    where
        F: Fn(u32) -> bool,
    {
        let key = self.resolve_folder_name(folder);
        let mut expunged = Vec::new();
        if let Some(list) = self.folders.get_mut(&key) {
            let mut idx = 0;
            while idx < list.len() {
                if list[idx].flags.contains("\\Deleted") && uid_pred(list[idx].uid) {
                    let removed = list.remove(idx);
                    expunged.push(((idx as u32) + 1, removed.id.clone()));
                } else {
                    idx += 1;
                }
            }
            for (i, m) in list.iter_mut().enumerate() {
                m.sequence = (i as u32) + 1;
            }
        }
        if !expunged.is_empty() {
            self.rebuild_mail_index_for_folder(&key);
            for (_, id) in &expunged {
                if !self.has_mail_id_anywhere(id) {
                    self.mail_overflow.remove(id);
                }
            }
        }
        expunged
    }

    pub fn create_folder(&mut self, name: &str) -> bool {
        if name.trim().is_empty() || name.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            return false;
        }
        let key = self.resolve_folder_name(name);
        if self.folders.contains_key(&key) {
            return false;
        }
        self.folders.insert(name.to_string(), Vec::new());
        self.next_uid.insert(name.to_string(), 1);
        true
    }

    pub fn delete_folder(&mut self, name: &str) -> bool {
        if name.eq_ignore_ascii_case("INBOX") {
            return false;
        }
        let key = self.resolve_folder_name(name);
        self.next_uid.remove(&key);
        let removed = self.folders.remove(&key).is_some();
        if removed {
            self.rebuild_all_mail_indices();
        }
        removed
    }

    pub fn rename_folder(&mut self, old_name: &str, new_name: &str) -> bool {
        if old_name.eq_ignore_ascii_case("INBOX") {
            return false;
        }
        if new_name.trim().is_empty() || new_name.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            return false;
        }
        let old_key = self.resolve_folder_name(old_name);
        if let Some(msgs) = self.folders.remove(&old_key) {
            let next = self.next_uid.remove(&old_key).unwrap_or(1);
            let existing_new_key = self.resolve_folder_name(new_name);
            if existing_new_key != new_name {
                self.folders.remove(&existing_new_key);
                self.next_uid.remove(&existing_new_key);
            }
            self.folders.insert(new_name.to_string(), msgs);
            self.next_uid.insert(new_name.to_string(), next);
            self.rebuild_all_mail_indices();
            return true;
        }
        false
    }

    pub fn store_webdav_item(&mut self, mut item: WebDavItem) -> Result<(), String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        item.path = sanitize_webdav_path(&item.path)?;
        let plain_len = item.data.len();
        if plain_len <= 64_000 {
            self.webdav_overflow.remove(&item.path);
            let pk = self
                .active_pk
                .as_ref()
                .ok_or_else(|| "Missing active public key".to_string())?;
            let aad = format!("elektrined-webdav|{}", item.path);
            let blob = seal_body_blob_hybrid(pk, &item.data, aad.as_bytes())
                .map_err(|e| format!("Failed to seal WebDAV item: {e}"))?;
            item.body_blob = Some(blob);
        } else {
            item.body_blob = None;
            let sub = self
                .subkeys
                .as_ref()
                .ok_or_else(|| "Missing drive subkey for large WebDAV item".to_string())?;
            let aad = serde_json::json!({
                "purpose": "webdav",
                "path": &item.path,
            });
            let env = crate::crypto::envelope::envelope_v3_encrypt(
                &sub.drive_key,
                &item.data,
                &aad,
                None,
            )
            .map_err(|e| format!("Failed to seal WebDAV overflow item: {e}"))?;
            self.webdav_overflow.insert(item.path.clone(), env);
        }
        // Zeroize and release the plaintext buffer once sealed into the PQ blob / overflow envelope.
        zeroize_with_fence(&mut item.data);
        item.data.clear();
        item.data.shrink_to_fit();
        if let Some((parent, _)) = item.path.rsplit_once('/')
            && !parent.is_empty()
        {
            self.register_webdav_collection(parent);
        }
        let item_path = item.path.clone();
        self.webdav_item_sizes.insert(item_path.clone(), plain_len);
        self.webdav_items.insert(item_path.clone(), item);
        self.webdav_sync_rev = self.webdav_sync_rev.saturating_add(1);
        let rev = self.webdav_sync_rev;
        self.webdav_item_revs.insert(item_path.clone(), rev);
        self.webdav_tombstones.retain(|(_, p)| p != &item_path);
        Ok(())
    }

    pub fn get_webdav_item(&self, path: &str) -> Option<&WebDavItem> {
        self.webdav_items.get(path)
    }

    pub fn webdav_payload_len(&self, path: &str) -> Result<usize, String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let item = self
            .webdav_items
            .get(path)
            .ok_or_else(|| "Item not found".to_string())?;
        if let Some(&sz) = self.webdav_item_sizes.get(path) {
            return Ok(sz);
        }
        if !item.data.is_empty()
            || (item.body_blob.is_none() && !self.webdav_overflow.contains_key(path))
        {
            return Ok(item.data.len());
        }
        let mut plain = self.unseal_webdav_payload(path)?;
        let len = plain.len();
        zeroize_with_fence(&mut plain);
        Ok(len)
    }

    pub fn unseal_webdav_payload(&self, path: &str) -> Result<Vec<u8>, String> {
        if !self.unlocked {
            return Err("Vault is locked".to_string());
        }
        let item = self
            .webdav_items
            .get(path)
            .ok_or_else(|| "Item not found".to_string())?;
        if let Some(blob) = &item.body_blob {
            let sk = self
                .active_sk
                .as_ref()
                .ok_or_else(|| "Missing secret key".to_string())?;
            let aad = format!("elektrined-webdav|{path}");
            let mut plain = unseal_body_blob_hybrid(sk, blob, aad.as_bytes())
                .map_err(|e| format!("WebDAV item unseal failed: {e}"))?;
            let out = plain.to_vec();
            zeroize_with_fence(&mut plain);
            return Ok(out);
        }
        if let Some(env) = self.webdav_overflow.get(path) {
            let sub = self
                .subkeys
                .as_ref()
                .ok_or_else(|| "Missing drive subkey".to_string())?;
            let aad = serde_json::json!({
                "purpose": "webdav",
                "path": path,
            });
            return crate::crypto::envelope::envelope_v3_decrypt(&sub.drive_key, env, &aad)
                .map_err(|e| format!("WebDAV overflow unseal failed: {e}"));
        }
        Ok(item.data.clone())
    }
}
