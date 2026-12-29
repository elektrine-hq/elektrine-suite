use crate::crypto::b64::*;
use crate::crypto::envelope::canonical_aad;
use crate::crypto::kdf::derive_feature_subkey;
use crate::crypto::openpgp_v3::OpenPgpCurve25519SecretKey;
use crate::crypto::vault::unwrap_bytes_with_master_email_key;
use crate::time::format_rfc2822_date;
use argon2::{Algorithm, Argon2, Params, Version};
use blake3::Hasher;
use core::sync::atomic::{Ordering, compiler_fence};
use elektrine_core::{
    BodyBlob, CoreError, HeaderBlob, HybridPublicKeyBundle, HybridSecretKeyBundle, KeyEpoch,
    MasterVaultKey, seal_body_blob_hybrid, seal_header_blob_hybrid, unseal_body_blob_hybrid,
    unseal_header_blob_hybrid, unseal_mailbox_hybrid_v4_with_ctx,
    unseal_mailbox_hybrid_v4_with_raw_keys_and_ctx,
    unseal_mailbox_rsa_v2, zeroize_with_fence,
};
use rsa::PrivateKey as RsaPrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePublicKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyMode {
    StandardKms,
    SovereignZeroKnowledge,
}

impl CustodyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::StandardKms => "Passphrase",
            Self::SovereignZeroKnowledge => "Sovereign",
        }
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct FeatureSubkeys {
    pub email_key: [u8; 32],
    pub cal_key: [u8; 32],
    pub contacts_key: [u8; 32],
    pub soma_key: [u8; 32],
    pub drive_key: [u8; 32],
    pub engram_key: [u8; 32],
    pub monarch_identity_key: [u8; 32],
}

impl FeatureSubkeys {
    pub fn from_mdk(mdk: &[u8; 32]) -> Self {
        Self {
            email_key: derive_feature_subkey(mdk, "email"),
            cal_key: derive_feature_subkey(mdk, "calendar"),
            contacts_key: derive_feature_subkey(mdk, "contacts"),
            soma_key: derive_feature_subkey(mdk, "soma"),
            drive_key: derive_feature_subkey(mdk, "drive"),
            engram_key: derive_feature_subkey(mdk, "engram"),
            monarch_identity_key: derive_feature_subkey(mdk, "monarch_identity"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedMailMetadata {
    from: String,
    to: String,
    subject: String,
    date: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bcc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    in_reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    references: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SealedMailContent {
    body_plaintext: String,
    #[serde(default)]
    body_html: Option<String>,
    #[serde(default)]
    attachments: Vec<Attachment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_rfc822: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Default)]
pub struct ExtraMailHeaders {
    pub cc: Option<String>,
    pub bcc: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
    pub raw_rfc822: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub enum OutboundDavOp {
    Put {
        path: String,
        content_type: String,
        data: Vec<u8>,
    },
    Delete {
        path: String,
    },
    Mkcol {
        path: String,
    },
    DeleteCol {
        path: String,
    },
}

impl OutboundDavOp {
    pub fn path(&self) -> &str {
        match self {
            Self::Put { path, .. }
            | Self::Delete { path }
            | Self::Mkcol { path }
            | Self::DeleteCol { path } => path,
        }
    }

    pub fn zeroize_contents(&mut self) {
        match self {
            Self::Put {
                path,
                content_type,
                data,
            } => {
                path.zeroize();
                content_type.zeroize();
                zeroize_with_fence(data);
                data.clear();
            }
            Self::Delete { path } | Self::Mkcol { path } | Self::DeleteCol { path } => {
                path.zeroize();
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for OutboundDavOp {
    fn drop(&mut self) {
        self.zeroize_contents();
    }
}

pub type CopyMoveOutcome = (Vec<(u32, u32, String)>, Vec<u32>);

#[derive(Debug, Clone)]
pub enum OutboundMailOp {
    SaveDraft {
        local_id: String,
        existing_remote_id: Option<String>,
        from: String,
        to: String,
        cc: Option<String>,
        bcc: Option<String>,
        subject: String,
        body: String,
        html_body: Option<String>,
        raw_rfc822: Option<Vec<u8>>,
    },
    ImportMessage {
        local_id: String,
        target_folder: String,
        from: String,
        to: String,
        cc: Option<String>,
        bcc: Option<String>,
        subject: String,
        body: String,
        html_body: Option<String>,
        read: bool,
        flagged: bool,
        answered: bool,
        raw_rfc822: Option<Vec<u8>>,
    },
    MoveMessage {
        message_id: String,
        target_folder: String,
    },
    UpdateFlags {
        message_id: String,
        read: Option<bool>,
        flagged: Option<bool>,
        answered: Option<bool>,
    },
    TrashMessage {
        message_id: String,
    },
    DeletePermanent {
        message_id: String,
    },
    CreateFolder {
        name: String,
    },
    RenameFolder {
        old_name: String,
        new_name: String,
    },
    DeleteFolder {
        name: String,
    },
}

impl OutboundMailOp {
    pub fn target_message_id(&self) -> Option<&str> {
        match self {
            Self::SaveDraft { local_id, .. } | Self::ImportMessage { local_id, .. } => {
                Some(local_id.as_str())
            }
            Self::MoveMessage { message_id, .. }
            | Self::UpdateFlags { message_id, .. }
            | Self::TrashMessage { message_id }
            | Self::DeletePermanent { message_id } => Some(message_id.as_str()),
            Self::CreateFolder { .. } | Self::RenameFolder { .. } | Self::DeleteFolder { .. } => {
                None
            }
        }
    }
    pub fn zeroize_contents(&mut self) {
        match self {
            Self::SaveDraft {
                local_id,
                existing_remote_id,
                from,
                to,
                cc,
                bcc,
                subject,
                body,
                html_body,
                raw_rfc822,
            } => {
                local_id.zeroize();
                if let Some(eid) = existing_remote_id {
                    eid.zeroize();
                }
                from.zeroize();
                to.zeroize();
                if let Some(c) = cc {
                    c.zeroize();
                }
                if let Some(b) = bcc {
                    b.zeroize();
                }
                subject.zeroize();
                body.zeroize();
                if let Some(h) = html_body {
                    h.zeroize();
                }
                if let Some(raw) = raw_rfc822 {
                    zeroize_with_fence(raw);
                    raw.clear();
                }
            }
            Self::ImportMessage {
                local_id,
                target_folder,
                from,
                to,
                cc,
                bcc,
                subject,
                body,
                html_body,
                raw_rfc822,
                ..
            } => {
                local_id.zeroize();
                target_folder.zeroize();
                from.zeroize();
                to.zeroize();
                if let Some(c) = cc {
                    c.zeroize();
                }
                if let Some(b) = bcc {
                    b.zeroize();
                }
                subject.zeroize();
                body.zeroize();
                if let Some(h) = html_body {
                    h.zeroize();
                }
                if let Some(raw) = raw_rfc822 {
                    zeroize_with_fence(raw);
                    raw.clear();
                }
            }
            Self::MoveMessage {
                message_id,
                target_folder,
            } => {
                message_id.zeroize();
                target_folder.zeroize();
            }
            Self::UpdateFlags { message_id, .. }
            | Self::TrashMessage { message_id }
            | Self::DeletePermanent { message_id } => {
                message_id.zeroize();
            }
            Self::CreateFolder { name } | Self::DeleteFolder { name } => {
                name.zeroize();
            }
            Self::RenameFolder { old_name, new_name } => {
                old_name.zeroize();
                new_name.zeroize();
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for OutboundMailOp {
    fn drop(&mut self) {
        self.zeroize_contents();
    }
}

#[derive(Debug, Clone)]
pub struct OutboundSubmission {
    pub from: String,
    pub recipients: Vec<String>,
    pub subject: String,
    pub body: String,
    pub raw_rfc822: Vec<u8>,
}

impl OutboundSubmission {
    pub fn zeroize_contents(&mut self) {
        self.from.zeroize();
        for rcpt in &mut self.recipients {
            rcpt.zeroize();
        }
        self.recipients.clear();
        self.subject.zeroize();
        self.body.zeroize();
        zeroize_with_fence(&mut self.raw_rfc822);
        self.raw_rfc822.clear();
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for OutboundSubmission {
    fn drop(&mut self) {
        self.zeroize_contents();
    }
}

#[derive(Clone)]
pub struct StoredMessage {
    pub id: String,
    pub uid: u32,
    pub sequence: u32,
    pub flags: HashSet<String>,
    pub date: String,
    pub from: String,
    pub to: String,
    pub cc: Option<String>,
    pub bcc: Option<String>,
    pub message_id: Option<String>,
    pub in_reply_to: Option<String>,
    pub references: Option<String>,
    pub raw_rfc822: Option<Vec<u8>>,
    pub subject: String,
    pub body_plaintext: String,
    pub body_html: Option<String>,
    pub attachments: Vec<Attachment>,
    pub header_blob: HeaderBlob,
    pub body_blob: BodyBlob,
}

impl Drop for StoredMessage {
    fn drop(&mut self) {
        self.clear_sensitive_fields();
    }
}

mod keys;
mod mime;
#[cfg(test)]
#[path = "tests.rs"]
mod sec34_tests;
mod store;

#[cfg(test)]
use keys::*;
pub(crate) use mime::sanitize_mime_token;
use mime::*;
pub use mime::{
    DecryptedInlinePgp, ParsedMimeParts, decode_rfc2047_header, encode_rfc2047_if_non_ascii,
    html_to_plaintext, is_placeholder_recipients, is_placeholder_sender, looks_like_html_markup,
    normalize_mail_bodies, parse_rfc822_mime_parts, sanitize_webdav_path,
    strip_placeholder_recipients, unwrap_legacy_multipart_body,
};

#[derive(Clone)]
pub struct WebDavItem {
    pub path: String,
    pub content_type: String,
    pub etag: String,
    pub modified_at: String,
    pub data: Vec<u8>,
    pub body_blob: Option<BodyBlob>,
}

impl Drop for WebDavItem {
    fn drop(&mut self) {
        zeroize_with_fence(&mut self.data);
    }
}

#[derive(Debug, Clone, Default)]
pub struct WebDavCollectionProps {
    pub displayname: Option<String>,
    pub calendar_color: Option<String>,
}

pub struct VaultStore {
    unlocked: bool,
    custody_mode: CustodyMode,
    account_uuid: [u8; 16],
    mvk: Option<MasterVaultKey>,
    active_epoch: KeyEpoch,
    active_pk: Option<HybridPublicKeyBundle>,
    active_sk: Option<HybridSecretKeyBundle>,
    private_hybrid_keys: HashMap<u8, HybridSecretKeyBundle>,
    private_hybrid_raw_keys: Vec<([u8; 32], Vec<u8>)>,
    private_openpgp_keys: Vec<OpenPgpCurve25519SecretKey>,
    private_rsa_keys: Vec<RsaPrivateKey>,
    mailbox_public_key: Option<serde_json::Value>,
    subkeys: Option<FeatureSubkeys>,
    passphrase_verifier: Option<[u8; 32]>,
    passphrase_salt: [u8; 16],
    bridge_password: String,
    uid_validity: u32,
    pub folders: BTreeMap<String, Vec<StoredMessage>>,
    mail_index: HashMap<String, Vec<(String, usize)>>,
    next_uid: HashMap<String, u32>,
    mail_overflow: HashMap<String, crate::crypto::envelope::EnvelopeV3>,
    pub webdav_items: BTreeMap<String, WebDavItem>,
    pub webdav_collections: BTreeSet<String>,
    webdav_overflow: HashMap<String, crate::crypto::envelope::EnvelopeV3>,
    webdav_item_sizes: HashMap<String, usize>,
    webdav_sync_rev: u64,
    webdav_item_revs: HashMap<String, u64>,
    webdav_tombstones: Vec<(u64, String)>,
    webdav_collection_props: HashMap<String, WebDavCollectionProps>,
    pending_outbound: Vec<OutboundSubmission>,
    failed_outbound: Vec<(OutboundSubmission, String)>,
    pending_dav_ops: Vec<OutboundDavOp>,
    pending_mail_ops: Vec<OutboundMailOp>,
    sync_notify: std::sync::Arc<tokio::sync::Notify>,
    mail_change_tx: tokio::sync::watch::Sender<u64>,
}

fn random_bridge_password() -> String {
    let mut b = [0u8; 16];
    crate::crypto::b64::fill_csprng(&mut b);
    data_encoding::HEXLOWER.encode(&b)
}

impl Default for VaultStore {
    fn default() -> Self {
        Self::new_locked()
    }
}

impl VaultStore {
    pub fn new_unlocked_default() -> Self {
        let mut salt = [0u8; 16];
        crate::crypto::b64::fill_csprng(&mut salt);

        let mut store = Self {
            unlocked: false,
            custody_mode: CustodyMode::StandardKms,
            account_uuid: *Uuid::new_v4().as_bytes(),
            mvk: None,
            active_epoch: KeyEpoch::new(1).expect("epoch 1"),
            active_pk: None,
            active_sk: None,
            private_hybrid_keys: HashMap::new(),
            private_hybrid_raw_keys: Vec::new(),
            private_openpgp_keys: Vec::new(),
            private_rsa_keys: Vec::new(),
            mailbox_public_key: None,
            subkeys: None,
            passphrase_verifier: None,
            passphrase_salt: salt,
            bridge_password: random_bridge_password(),
            uid_validity: 1,
            folders: BTreeMap::new(),
            mail_index: HashMap::new(),
            next_uid: HashMap::new(),
            mail_overflow: HashMap::new(),
            webdav_items: BTreeMap::new(),
            webdav_collections: BTreeSet::new(),
            webdav_overflow: HashMap::new(),
            webdav_item_sizes: HashMap::new(),
            webdav_sync_rev: 0,
            webdav_item_revs: HashMap::new(),
            webdav_tombstones: Vec::new(),
            webdav_collection_props: HashMap::new(),
            pending_outbound: Vec::new(),
            failed_outbound: Vec::new(),
            pending_dav_ops: Vec::new(),
            pending_mail_ops: Vec::new(),
            sync_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            mail_change_tx: tokio::sync::watch::channel(0u64).0,
        };

        store.init_default_collections();
        let _ = store.initialize_with_passphrase("local_vault_passphrase");
        store
    }

    pub fn new_locked() -> Self {
        let mut salt = [0u8; 16];
        crate::crypto::b64::fill_csprng(&mut salt);

        let mut store = Self {
            unlocked: false,
            custody_mode: CustodyMode::StandardKms,
            account_uuid: *Uuid::new_v4().as_bytes(),
            mvk: None,
            active_epoch: KeyEpoch::new(1).expect("epoch 1"),
            active_pk: None,
            active_sk: None,
            private_hybrid_keys: HashMap::new(),
            private_hybrid_raw_keys: Vec::new(),
            private_openpgp_keys: Vec::new(),
            private_rsa_keys: Vec::new(),
            mailbox_public_key: None,
            subkeys: None,
            passphrase_verifier: None,
            passphrase_salt: salt,
            bridge_password: random_bridge_password(),
            uid_validity: current_epoch_uid_validity(),
            folders: BTreeMap::new(),
            mail_index: HashMap::new(),
            next_uid: HashMap::new(),
            mail_overflow: HashMap::new(),
            webdav_items: BTreeMap::new(),
            webdav_collections: BTreeSet::new(),
            webdav_overflow: HashMap::new(),
            webdav_item_sizes: HashMap::new(),
            webdav_sync_rev: 0,
            webdav_item_revs: HashMap::new(),
            webdav_tombstones: Vec::new(),
            webdav_collection_props: HashMap::new(),
            pending_outbound: Vec::new(),
            failed_outbound: Vec::new(),
            pending_dav_ops: Vec::new(),
            pending_mail_ops: Vec::new(),
            sync_notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            mail_change_tx: tokio::sync::watch::channel(0u64).0,
        };
        store.init_default_collections();
        store
    }

    pub fn subscribe_mail_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.mail_change_tx.subscribe()
    }

    fn bump_mail_revision(&self) {
        self.mail_change_tx.send_modify(|n| *n = n.wrapping_add(1));
    }

    pub fn sync_notifier(&self) -> std::sync::Arc<tokio::sync::Notify> {
        std::sync::Arc::clone(&self.sync_notify)
    }

    pub fn notify_sync(&self) {
        self.sync_notify.notify_one();
    }

    pub fn has_pending_sync_ops(&self) -> bool {
        !self.pending_outbound.is_empty()
            || !self.pending_dav_ops.is_empty()
            || !self.pending_mail_ops.is_empty()
    }

    pub fn uid_validity(&self) -> u32 {
        self.uid_validity
    }

    pub fn set_bridge_password(&mut self, password: impl AsRef<str>) {
        self.bridge_password.zeroize();
        self.bridge_password = password.as_ref().to_string();
    }

    pub fn bridge_password(&self) -> &str {
        &self.bridge_password
    }

    pub fn verify_bridge_password(&self, candidate: &str) -> bool {
        if self.bridge_password.is_empty() {
            return false;
        }
        bool::from(self.bridge_password.as_bytes().ct_eq(candidate.as_bytes()))
    }

    pub fn clear_all(&mut self) {
        self.lock();
        self.uid_validity = current_epoch_uid_validity().max(self.uid_validity.saturating_add(1));
        self.folders.clear();
        self.mail_index.clear();
        self.next_uid.clear();
        self.mail_overflow.clear();
        self.webdav_items.clear();
        self.webdav_collections.clear();
        self.webdav_overflow.clear();
        self.webdav_sync_rev = 0;
        self.webdav_item_revs.clear();
        self.webdav_tombstones.clear();
        self.webdav_collection_props.clear();
        self.pending_outbound.clear();
        self.failed_outbound.clear();
        self.pending_dav_ops.clear();
        self.pending_mail_ops.clear();
        self.passphrase_verifier = None;
        self.init_default_collections();
    }

    fn init_default_collections(&mut self) {
        for folder in ["INBOX", "Sent", "Drafts", "Trash", "Archive", "Spam"] {
            self.folders.entry(folder.to_string()).or_default();
            self.next_uid.entry(folder.to_string()).or_insert(1);
        }
        for col in [
            "/",
            "/calendars/",
            "/calendars/default/",
            "/contacts/",
            "/contacts/default/",
            "/files/",
            "/engram/",
            "/principals/",
            "/principals/default/",
        ] {
            self.webdav_collections.insert(col.to_string());
        }
    }

    pub fn register_webdav_collection(&mut self, dir_path: &str) {
        let Ok(clean_path) = sanitize_webdav_path(dir_path) else {
            return;
        };
        let trimmed = clean_path.trim_matches('/');
        self.webdav_collections.insert("/".to_string());
        if trimmed.is_empty() {
            return;
        }
        let mut accum = String::from("/");
        for seg in trimmed.split('/').filter(|s| !s.is_empty()) {
            accum.push_str(seg);
            accum.push('/');
            self.webdav_collections.insert(accum.clone());
        }
    }

    pub fn remove_webdav_item(&mut self, path: &str) -> Option<WebDavItem> {
        self.webdav_overflow.remove(path);
        self.webdav_item_sizes.remove(path);
        if let Some(mut item) = self.webdav_items.remove(path) {
            zeroize_with_fence(&mut item.data);
            self.webdav_item_revs.remove(path);
            self.webdav_sync_rev = self.webdav_sync_rev.saturating_add(1);
            let rev = self.webdav_sync_rev;
            self.webdav_tombstones.retain(|(_, p)| p != path);
            self.webdav_tombstones.push((rev, path.to_string()));
            if self.webdav_tombstones.len() > 4096 {
                let excess = self.webdav_tombstones.len() - 4096;
                self.webdav_tombstones.drain(0..excess);
            }
            return Some(item);
        }
        None
    }

    pub fn webdav_sync_rev(&self) -> u64 {
        self.webdav_sync_rev
    }

    pub fn webdav_item_rev(&self, path: &str) -> u64 {
        self.webdav_item_revs.get(path).copied().unwrap_or(0)
    }

    pub fn webdav_deleted_since(&self, col_prefix: &str, since_rev: u64) -> Vec<String> {
        self.webdav_tombstones
            .iter()
            .filter(|(rev, p)| *rev > since_rev && p.starts_with(col_prefix))
            .map(|(_, p)| p.clone())
            .collect()
    }

    pub fn set_webdav_collection_props(
        &mut self,
        col_path: &str,
        displayname: Option<String>,
        calendar_color: Option<String>,
    ) {
        let entry = self
            .webdav_collection_props
            .entry(col_path.to_string())
            .or_default();
        if let Some(name) = displayname {
            entry.displayname = Some(name);
        }
        if let Some(color) = calendar_color {
            entry.calendar_color = Some(color);
        }
    }

    pub fn get_webdav_collection_props(&self, col_path: &str) -> Option<&WebDavCollectionProps> {
        self.webdav_collection_props.get(col_path)
    }

    pub fn remove_webdav_collection_props_under(&mut self, col_prefix: &str) {
        self.webdav_collection_props
            .retain(|k, _| !k.starts_with(col_prefix));
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    pub fn custody_info(&self) -> (bool, &'static str) {
        if !self.unlocked {
            (false, "Locked")
        } else {
            (true, self.custody_mode.as_str())
        }
    }

    pub fn subkeys(&self) -> Option<&FeatureSubkeys> {
        self.subkeys.as_ref()
    }

    pub fn remote_subkeys(&self) -> Option<&FeatureSubkeys> {
        if self.custody_mode == CustodyMode::SovereignZeroKnowledge {
            self.subkeys.as_ref()
        } else {
            None
        }
    }

    pub fn has_passphrase_verifier(&self) -> bool {
        self.passphrase_verifier.is_some()
    }

    pub fn lock(&mut self) {
        self.unlocked = false;
        self.mvk = None;
        self.active_pk = None;
        self.active_sk = None;
        self.private_hybrid_keys.clear();
        for (x_sk, mlkem_dk) in &mut self.private_hybrid_raw_keys {
            zeroize_with_fence(x_sk);
            zeroize_with_fence(mlkem_dk);
        }
        self.private_hybrid_raw_keys.clear();
        self.private_openpgp_keys.clear();
        self.private_rsa_keys.clear();
        self.mailbox_public_key = None;
        self.subkeys = None;

        for messages in self.folders.values_mut() {
            for message in messages.iter_mut() {
                message.clear_sensitive_fields();
            }
        }
        for item in self.webdav_items.values_mut() {
            zeroize_with_fence(&mut item.data);
            item.data.clear();
        }
        for sub in &mut self.pending_outbound {
            sub.zeroize_contents();
        }
        self.pending_outbound.clear();
        for (sub, err) in &mut self.failed_outbound {
            sub.zeroize_contents();
            err.zeroize();
        }
        self.failed_outbound.clear();
        for op in &mut self.pending_dav_ops {
            op.zeroize_contents();
        }
        self.pending_dav_ops.clear();
        for op in &mut self.pending_mail_ops {
            op.zeroize_contents();
        }
        self.pending_mail_ops.clear();
        compiler_fence(Ordering::SeqCst);
    }

    fn derive_passphrase_material(&self, passphrase: &str) -> Result<([u8; 32], [u8; 32]), String> {
        let mut salt_hasher = Hasher::new();
        salt_hasher.update(b"elektrined-vault-passphrase-salt-v2|");
        salt_hasher.update(&self.passphrase_salt);
        let kdf_salt = salt_hasher.finalize();

        let params = Params::new(19_456, 2, 1, Some(32))
            .map_err(|e| format!("Argon2 parameter error: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

        let mut derived = [0u8; 32];
        argon2
            .hash_password_into(passphrase.as_bytes(), kdf_salt.as_bytes(), &mut derived)
            .map_err(|e| format!("Argon2 derivation failed: {e}"))?;

        let mut verifier_hasher = Hasher::new_keyed(&derived);
        verifier_hasher.update(b"elektrined-passphrase-verifier-v2");
        let verifier = *verifier_hasher.finalize().as_bytes();

        let mut mvk_hasher = Hasher::new_keyed(&derived);
        mvk_hasher.update(b"elektrined-mvk-seed|");
        mvk_hasher.update(&self.account_uuid);
        let mvk_bytes = *mvk_hasher.finalize().as_bytes();

        zeroize_with_fence(&mut derived);
        Ok((verifier, mvk_bytes))
    }

    pub fn initialize_with_passphrase(&mut self, passphrase: &str) -> Result<(), String> {
        if passphrase.is_empty() {
            return Err("Vault passphrase cannot be empty".to_string());
        }
        if self.passphrase_verifier.is_some() {
            return Err("Vault passphrase is already initialized".to_string());
        }

        let (verifier, mvk_bytes) = self.derive_passphrase_material(passphrase)?;
        self.install_mvk_bytes(mvk_bytes, CustodyMode::StandardKms)?;
        self.passphrase_verifier = Some(verifier);
        Ok(())
    }

    pub fn unlock_with_passphrase(&mut self, passphrase: &str) -> Result<(), String> {
        let Some(expected) = self.passphrase_verifier else {
            return Err(
                "Vault passphrase is not initialized; initialize explicitly or sign in via SRP"
                    .to_string(),
            );
        };

        let (verifier, mut mvk_bytes) = self.derive_passphrase_material(passphrase)?;
        if !bool::from(expected.ct_eq(&verifier)) {
            zeroize_with_fence(&mut mvk_bytes);
            return Err("Invalid vault passphrase".to_string());
        }

        self.install_mvk_bytes(mvk_bytes, CustodyMode::StandardKms)
    }

    pub fn initialize_or_unlock(&mut self, passphrase: &str) -> Result<(), String> {
        if self.passphrase_verifier.is_some() {
            self.unlock_with_passphrase(passphrase)
        } else {
            if passphrase.trim().len() < 8 {
                return Err(
                    "Vault passphrase must be at least 8 characters to initialize offline vault"
                        .to_string(),
                );
            }
            self.initialize_with_passphrase(passphrase)
        }
    }

    pub fn unlock_with_mdk(&mut self, mdk: [u8; 32], mode: CustodyMode) -> Result<(), String> {
        self.install_mvk_bytes(mdk, mode)
    }

    fn install_mvk_bytes(
        &mut self,
        mut mvk_bytes: [u8; 32],
        mode: CustodyMode,
    ) -> Result<(), String> {
        let was_unlocked = self.unlocked;
        let subkeys = FeatureSubkeys::from_mdk(&mvk_bytes);
        let mvk = MasterVaultKey::from_raw_zeroizing(&mut mvk_bytes);

        let (pk, sk) = mvk
            .derive_epoch_kem_keypair(self.active_epoch)
            .map_err(|e| format!("Failed to derive epoch keypair: {e}"))?;

        if was_unlocked {
            let (resealed_mail, resealed_mail_overflow, resealed_webdav, resealed_overflow) =
                self.trial_reseal_unlocked_items(
                    &pk,
                    Some(&subkeys.email_key),
                    Some(&subkeys.drive_key),
                )?;

            self.mvk = Some(mvk);
            self.active_pk = Some(pk);
            self.active_sk = Some(sk);
            self.subkeys = Some(subkeys);
            self.custody_mode = mode;
            self.unlocked = true;

            for (folder_name, blobs) in resealed_mail {
                if let Some(messages) = self.folders.get_mut(&folder_name) {
                    for (msg, (header_blob, body_blob)) in messages.iter_mut().zip(blobs) {
                        msg.header_blob = header_blob;
                        msg.body_blob = body_blob;
                        msg.body_plaintext.zeroize();
                        msg.body_plaintext.clear();
                        if let Some(ref mut html) = msg.body_html {
                            html.zeroize();
                        }
                        msg.body_html = None;
                        for att in &mut msg.attachments {
                            att.filename.zeroize();
                            att.content_type.zeroize();
                            zeroize_with_fence(&mut att.data);
                        }
                        msg.attachments.clear();
                        if let Some(ref mut raw) = msg.raw_rfc822 {
                            zeroize_with_fence(raw);
                        }
                        msg.raw_rfc822 = None;
                    }
                }
            }
            self.mail_overflow = resealed_mail_overflow;
            for (path, blob_opt) in resealed_webdav {
                if let Some(item) = self.webdav_items.get_mut(&path) {
                    item.body_blob = blob_opt;
                    zeroize_with_fence(&mut item.data);
                    item.data.clear();
                    item.data.shrink_to_fit();
                }
            }
            self.webdav_overflow = resealed_overflow;
        } else {
            let decrypted_mail =
                Self::trial_decrypt_mail(&sk, &subkeys, &self.folders, &self.mail_overflow)?;
            let decrypted_webdav = Self::trial_decrypt_webdav(
                &sk,
                &subkeys,
                &self.webdav_items,
                &self.webdav_overflow,
            )?;

            self.mvk = Some(mvk);
            self.active_pk = Some(pk);
            self.active_sk = Some(sk);
            self.subkeys = Some(subkeys);
            self.custody_mode = mode;
            self.unlocked = true;

            for (folder_name, mut patches) in decrypted_mail.into_iter() {
                if let Some(messages) = self.folders.get_mut(&folder_name) {
                    for (
                        msg,
                        (
                            meta_opt,
                            mut body_plaintext,
                            mut body_html,
                            mut attachments,
                            mut raw_rfc822,
                        ),
                    ) in messages.iter_mut().zip(patches.drain(..))
                    {
                        if let Some(meta) = meta_opt {
                            msg.from = decode_rfc2047_header(&meta.from);
                            msg.to = decode_rfc2047_header(&meta.to);
                            msg.cc = strip_placeholder_recipients(
                                meta.cc.map(|c| decode_rfc2047_header(&c)),
                            );
                            msg.bcc = strip_placeholder_recipients(
                                meta.bcc.map(|b| decode_rfc2047_header(&b)),
                            );
                            msg.message_id = meta.message_id;
                            msg.in_reply_to = meta.in_reply_to;
                            msg.references = meta.references;
                            msg.subject = decode_rfc2047_header(&meta.subject);
                            msg.date = meta.date;
                        }
                        // Never retain redundant full plaintext body/attachments in memory
                        // alongside the sealed PQ blobs; decrypt on demand and zeroize.
                        body_plaintext.zeroize();
                        if let Some(ref mut h) = body_html {
                            h.zeroize();
                        }
                        for att in &mut attachments {
                            att.filename.zeroize();
                            att.content_type.zeroize();
                            zeroize_with_fence(&mut att.data);
                        }
                        if let Some(ref mut raw) = raw_rfc822 {
                            zeroize_with_fence(raw);
                        }
                        msg.body_plaintext.zeroize();
                        msg.body_plaintext.clear();
                        msg.body_html = None;
                        msg.attachments.clear();
                        msg.raw_rfc822 = None;
                    }
                }
            }
            for (path, mut plain_data) in decrypted_webdav.into_iter() {
                self.webdav_item_sizes.insert(path.clone(), plain_data.len());
                zeroize_with_fence(&mut plain_data);
                if let Some(item) = self.webdav_items.get_mut(&path) {
                    zeroize_with_fence(&mut item.data);
                    item.data.clear();
                    item.data.shrink_to_fit();
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::type_complexity)]
    fn trial_reseal_unlocked_items(
        &self,
        pk: &HybridPublicKeyBundle,
        email_key: Option<&[u8; 32]>,
        drive_key: Option<&[u8; 32]>,
    ) -> Result<
        (
            BTreeMap<String, Vec<(HeaderBlob, BodyBlob)>>,
            HashMap<String, crate::crypto::envelope::EnvelopeV3>,
            BTreeMap<String, Option<BodyBlob>>,
            HashMap<String, crate::crypto::envelope::EnvelopeV3>,
        ),
        String,
    > {
        let mut resealed_mail = BTreeMap::new();
        let mut resealed_mail_overflow = HashMap::new();
        for (folder_name, messages) in &self.folders {
            let mut folder_blobs = Vec::with_capacity(messages.len());
            for msg in messages {
                let (mut body_plaintext, mut body_html, mut attachments, mut raw_rfc822) =
                    match self.unseal_mail_full(msg) {
                        Ok(parts) => parts,
                        Err(_) => (
                            msg.body_plaintext.clone(),
                            msg.body_html.clone(),
                            msg.attachments.clone(),
                            msg.raw_rfc822.clone(),
                        ),
                    };
                let extra = ExtraMailHeaders {
                    cc: strip_placeholder_recipients(msg.cc.clone()),
                    bcc: strip_placeholder_recipients(msg.bcc.clone()),
                    message_id: msg.message_id.clone(),
                    in_reply_to: msg.in_reply_to.clone(),
                    references: msg.references.clone(),
                    raw_rfc822: raw_rfc822.clone(),
                };
                let sealed_res = Self::seal_mail_blobs(
                    pk,
                    email_key,
                    &msg.id,
                    &msg.from,
                    &msg.to,
                    &msg.subject,
                    &msg.date,
                    &body_plaintext,
                    body_html.as_deref(),
                    &attachments,
                    &extra,
                );
                body_plaintext.zeroize();
                if let Some(ref mut h) = body_html {
                    h.zeroize();
                }
                for att in &mut attachments {
                    att.filename.zeroize();
                    att.content_type.zeroize();
                    zeroize_with_fence(&mut att.data);
                }
                if let Some(ref mut raw) = raw_rfc822 {
                    zeroize_with_fence(raw);
                }
                let (header_blob, body_blob, overflow_opt) = sealed_res?;
                if let Some(env) = overflow_opt {
                    resealed_mail_overflow.insert(msg.id.clone(), env);
                }
                folder_blobs.push((header_blob, body_blob));
            }
            resealed_mail.insert(folder_name.clone(), folder_blobs);
        }

        let mut resealed_webdav = BTreeMap::new();
        let mut resealed_overflow = HashMap::new();
        for item in self.webdav_items.values() {
            let mut plain = match self.unseal_webdav_payload(&item.path) {
                Ok(v) => v,
                Err(_) => item.data.clone(),
            };
            let res = if plain.len() <= 64_000 {
                let aad = format!("elektrined-webdav|{}", item.path);
                seal_body_blob_hybrid(pk, &plain, aad.as_bytes())
                    .map(|blob| {
                        resealed_webdav.insert(item.path.clone(), Some(blob));
                    })
                    .map_err(|e| format!("Failed to reseal WebDAV item: {e}"))
            } else {
                resealed_webdav.insert(item.path.clone(), None);
                if let Some(dk) = drive_key {
                    let aad = serde_json::json!({
                        "purpose": "webdav",
                        "path": &item.path,
                    });
                    crate::crypto::envelope::envelope_v3_encrypt(dk, &plain, &aad, None)
                        .map(|env| {
                            resealed_overflow.insert(item.path.clone(), env);
                        })
                        .map_err(|e| format!("Failed to reseal WebDAV overflow: {e}"))
                } else {
                    Ok(())
                }
            };
            zeroize_with_fence(&mut plain);
            res?;
        }
        Ok((
            resealed_mail,
            resealed_mail_overflow,
            resealed_webdav,
            resealed_overflow,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_mail_blobs(
        pk: &HybridPublicKeyBundle,
        email_key: Option<&[u8; 32]>,
        id: &str,
        from: &str,
        to: &str,
        subject: &str,
        date: &str,
        body_plaintext: &str,
        body_html: Option<&str>,
        attachments: &[Attachment],
        extra: &ExtraMailHeaders,
    ) -> Result<
        (
            HeaderBlob,
            BodyBlob,
            Option<crate::crypto::envelope::EnvelopeV3>,
        ),
        String,
    > {
        let mut header_json = serde_json::to_vec(&SealedMailMetadata {
            from: from.to_string(),
            to: to.to_string(),
            subject: subject.to_string(),
            date: date.to_string(),
            cc: extra.cc.clone(),
            bcc: extra.bcc.clone(),
            message_id: extra.message_id.clone(),
            in_reply_to: extra.in_reply_to.clone(),
            references: extra.references.clone(),
        })
        .map_err(|e| format!("Header serialize failed: {e}"))?;

        let header_aad = format!("elektrined-mail-header|{id}");
        let header_blob_res = seal_header_blob_hybrid(pk, &header_json, header_aad.as_bytes())
            .or_else(|e| match e {
                CoreError::PayloadTooLarge { max, .. } => {
                    let mut slim_json = serde_json::to_vec(&SealedMailMetadata {
                        from: from.to_string(),
                        to: to.to_string(),
                        subject: subject.to_string(),
                        date: date.to_string(),
                        cc: extra.cc.clone(),
                        bcc: extra.bcc.clone(),
                        message_id: extra.message_id.clone(),
                        in_reply_to: None,
                        references: None,
                    })
                    .unwrap_or_else(|_| header_json.clone());
                    let slice = &slim_json[..slim_json.len().min(max)];
                    let res = seal_header_blob_hybrid(pk, slice, header_aad.as_bytes());
                    zeroize_with_fence(&mut slim_json);
                    res
                }
                other => Err(other),
            });
        zeroize_with_fence(&mut header_json);
        let header_blob =
            header_blob_res.map_err(|e| format!("Failed to seal header blob: {e}"))?;

        let body_aad = format!("elektrined-mail-body|{id}");
        let mut body_json = serde_json::to_vec(&SealedMailContent {
            body_plaintext: body_plaintext.to_string(),
            body_html: body_html.map(str::to_string),
            attachments: attachments.to_vec(),
            raw_rfc822: extra.raw_rfc822.clone(),
        })
        .map_err(|e| format!("Body serialize failed: {e}"))?;

        let mut overflow_env = None;
        let body_blob_res = match seal_body_blob_hybrid(pk, &body_json, body_aad.as_bytes()) {
            Ok(blob) => Ok(blob),
            Err(CoreError::PayloadTooLarge { .. }) => {
                if let Some(ek) = email_key {
                    let aad = serde_json::json!({
                        "purpose": "mail_body",
                        "id": id,
                    });
                    match crate::crypto::envelope::envelope_v3_encrypt(ek, &body_json, &aad, None) {
                        Ok(env) => overflow_env = Some(env),
                        Err(e) => {
                            zeroize_with_fence(&mut body_json);
                            return Err(format!("Failed to seal mail overflow: {e}"));
                        }
                    }
                }
                let mut fallback = match serde_json::to_vec(&SealedMailContent {
                    body_plaintext: body_plaintext.chars().take(32_768).collect::<String>(),
                    body_html: None,
                    attachments: Vec::new(),
                    raw_rfc822: None,
                }) {
                    Ok(v) => v,
                    Err(e) => {
                        zeroize_with_fence(&mut body_json);
                        return Err(format!("Fallback serialize failed: {e}"));
                    }
                };
                let res = seal_body_blob_hybrid(pk, &fallback, body_aad.as_bytes())
                    .map_err(|e| format!("Failed to seal fallback body blob: {e}"));
                zeroize_with_fence(&mut fallback);
                res
            }
            Err(other) => Err(format!("Failed to seal body blob: {other}")),
        };
        zeroize_with_fence(&mut body_json);
        let body_blob = body_blob_res?;

        Ok((header_blob, body_blob, overflow_env))
    }
}

impl Drop for VaultStore {
    fn drop(&mut self) {
        self.lock();
        self.bridge_password.zeroize();
    }
}
