use std::collections::HashMap;

use data_encoding::BASE64;
use elektrine_core::{Zeroizing, zeroize_with_fence};
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::{Deserialize, Serialize};

use crate::EnclaveError;

pub const OPENMLS_PROTOCOL: &str = "openmls-rfc9420-v1";
pub const APP_EXPORT_LABEL: &str = "elektrine-chat-app-v1";
pub const EPOCH_EXPORT_LABEL: &str = "elektrine-chat-epoch-v1";

pub fn resolve_ciphersuite(name: Option<&str>) -> Ciphersuite {
    match name.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("classical") | Some("x25519") | Some("chacha20") => {
            Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519
        }
        _ => Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519,
    }
}

pub fn ciphersuite_name(cs: Ciphersuite) -> &'static str {
    match cs {
        Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => {
            "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519"
        }
        _ => "MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519",
    }
}

#[derive(Serialize, Deserialize)]
struct IdentityRecord {
    device_id: String,
    ciphersuite_id: u16,
    signature_pk_b64: String,
}

#[derive(Serialize, Deserialize)]
struct OpenMlsSnapshot {
    v: u8,
    identities: Vec<IdentityRecord>,
    group_ids_b64: Vec<String>,
    storage: Vec<(String, String)>,
}

impl Drop for OpenMlsSnapshot {
    fn drop(&mut self) {
        for (k, v) in self.storage.iter_mut() {
            // SAFETY: replacing bytes with 0x00 preserves valid UTF-8 before drop.
            unsafe {
                zeroize_with_fence(k.as_bytes_mut());
                zeroize_with_fence(v.as_bytes_mut());
            }
        }
    }
}

struct StoredIdentity {
    ciphersuite: Ciphersuite,
    credential_with_key: CredentialWithKey,
    signer: SignatureKeyPair,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenMlsIdentityOutput {
    pub protocol: String,
    pub ciphersuite: String,
    pub device_id: String,
    pub signature_pk_b64: String,
    pub key_package_b64: String,
    pub state_b64: String,
}

impl std::fmt::Debug for OpenMlsIdentityOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenMlsIdentityOutput")
            .field("protocol", &self.protocol)
            .field("ciphersuite", &self.ciphersuite)
            .field("device_id", &self.device_id)
            .field("signature_pk_b64", &self.signature_pk_b64)
            .field("key_package_b64", &self.key_package_b64)
            .field("state_b64", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenMlsCommitOutput {
    pub protocol: String,
    pub ciphersuite: String,
    pub group_id: String,
    pub epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub welcome_b64: Option<String>,
    pub export_app_key_b64: String,
    pub export_epoch_secret_b64: String,
    pub member_device_ids: Vec<String>,
    pub state_b64: String,
}

impl std::fmt::Debug for OpenMlsCommitOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenMlsCommitOutput")
            .field("protocol", &self.protocol)
            .field("ciphersuite", &self.ciphersuite)
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("commit_b64", &self.commit_b64.as_ref().map(|_| "[PRESENT]"))
            .field(
                "welcome_b64",
                &self.welcome_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("export_app_key_b64", &"[REDACTED]")
            .field("export_epoch_secret_b64", &"[REDACTED]")
            .field("member_device_ids", &self.member_device_ids)
            .field("state_b64", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenMlsProcessedOutput {
    pub protocol: String,
    pub kind: String,
    pub group_id: String,
    pub epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_app_key_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_epoch_secret_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext_b64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_device_id: Option<String>,
    pub member_device_ids: Vec<String>,
    pub state_b64: String,
}

impl std::fmt::Debug for OpenMlsProcessedOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenMlsProcessedOutput")
            .field("protocol", &self.protocol)
            .field("kind", &self.kind)
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field(
                "export_app_key_b64",
                &self.export_app_key_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "export_epoch_secret_b64",
                &self.export_epoch_secret_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "plaintext_b64",
                &self.plaintext_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("sender_device_id", &self.sender_device_id)
            .field("member_device_ids", &self.member_device_ids)
            .field("state_b64", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenMlsEncryptedMessageOutput {
    pub protocol: String,
    pub group_id: String,
    pub epoch: u64,
    pub message_b64: String,
    pub state_b64: String,
}

impl std::fmt::Debug for OpenMlsEncryptedMessageOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenMlsEncryptedMessageOutput")
            .field("protocol", &self.protocol)
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("message_b64", &"[CIPHERTEXT]")
            .field("state_b64", &"[REDACTED]")
            .finish()
    }
}

pub struct OpenMlsEngine {
    provider: OpenMlsRustCrypto,
    identities: HashMap<String, StoredIdentity>,
    groups: HashMap<String, MlsGroup>,
}

impl Default for OpenMlsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for OpenMlsEngine {
    fn drop(&mut self) {
        self.zeroize_and_clear();
    }
}

impl OpenMlsEngine {
    pub fn new() -> Self {
        Self {
            provider: OpenMlsRustCrypto::default(),
            identities: HashMap::new(),
            groups: HashMap::new(),
        }
    }

    pub fn zeroize_and_clear(&mut self) {
        self.groups.clear();
        self.identities.clear();
        if let Ok(mut values) = self.provider.storage().values.write() {
            for (_, mut val) in values.drain() {
                zeroize_with_fence(&mut val);
            }
        }
    }

    pub fn export_snapshot_b64(&self) -> Result<String, EnclaveError> {
        let storage_entries = {
            let guard =
                self.provider.storage().values.read().map_err(|_| {
                    EnclaveError::InternalError("OpenMLS storage lock poisoned".into())
                })?;
            guard
                .iter()
                .map(|(k, v)| (BASE64.encode(k), BASE64.encode(v)))
                .collect::<Vec<_>>()
        };

        let identities = self
            .identities
            .iter()
            .map(|(device_id, id)| IdentityRecord {
                device_id: device_id.clone(),
                ciphersuite_id: u16::from(id.ciphersuite),
                signature_pk_b64: BASE64.encode(id.credential_with_key.signature_key.as_slice()),
            })
            .collect::<Vec<_>>();

        let group_ids_b64 = self
            .groups
            .keys()
            .map(|gid| BASE64.encode(gid.as_bytes()))
            .collect::<Vec<_>>();

        let snapshot = OpenMlsSnapshot {
            v: 1,
            identities,
            group_ids_b64,
            storage: storage_entries,
        };
        let json =
            Zeroizing::new(serde_json::to_vec(&snapshot).map_err(|e| {
                EnclaveError::InternalError(format!("OpenMLS snapshot encode: {e}"))
            })?);
        Ok(BASE64.encode(&json))
    }

    pub fn import_snapshot_b64(&mut self, snapshot_b64: &str) -> Result<(), EnclaveError> {
        const MAX_SNAPSHOT_B64_BYTES: usize = 6 * 1024 * 1024;
        const MAX_SNAPSHOT_JSON_BYTES: usize = 4 * 1024 * 1024;
        const MAX_SNAPSHOT_ENTRIES: usize = 8192;

        let trimmed = snapshot_b64.trim();
        if trimmed.len() > MAX_SNAPSHOT_B64_BYTES {
            return Err(EnclaveError::InvalidPayload(
                "OpenMLS snapshot exceeds maximum size".into(),
            ));
        }
        let raw =
            Zeroizing::new(BASE64.decode(trimmed.as_bytes()).map_err(|_| {
                EnclaveError::InvalidPayload("Invalid OpenMLS snapshot base64".into())
            })?);
        if raw.len() > MAX_SNAPSHOT_JSON_BYTES {
            return Err(EnclaveError::InvalidPayload(
                "OpenMLS snapshot exceeds maximum decoded size".into(),
            ));
        }
        let snapshot: OpenMlsSnapshot = serde_json::from_slice(&raw)
            .map_err(|_| EnclaveError::InvalidPayload("Invalid OpenMLS snapshot JSON".into()))?;
        if snapshot.v != 1 {
            return Err(EnclaveError::InvalidPayload(
                "Unsupported OpenMLS snapshot version".into(),
            ));
        }
        if snapshot.storage.len() > MAX_SNAPSHOT_ENTRIES
            || snapshot.identities.len() > 64
            || snapshot.group_ids_b64.len() > 1024
        {
            return Err(EnclaveError::InvalidPayload(
                "OpenMLS snapshot exceeds entry limits".into(),
            ));
        }

        let mut staged = OpenMlsEngine::new();
        {
            let mut guard =
                staged.provider.storage().values.write().map_err(|_| {
                    EnclaveError::InternalError("OpenMLS storage lock poisoned".into())
                })?;
            for (k_b64, v_b64) in &snapshot.storage {
                let k = BASE64.decode(k_b64.as_bytes()).map_err(|_| {
                    EnclaveError::InvalidPayload("Corrupt OpenMLS storage key".into())
                })?;
                let v = BASE64.decode(v_b64.as_bytes()).map_err(|_| {
                    EnclaveError::InvalidPayload("Corrupt OpenMLS storage value".into())
                })?;
                guard.insert(k, v);
            }
        }

        for rec in &snapshot.identities {
            let cs = Ciphersuite::try_from(rec.ciphersuite_id)
                .map_err(|_| EnclaveError::InvalidPayload("Unknown OpenMLS ciphersuite".into()))?;
            let pk_bytes = BASE64
                .decode(rec.signature_pk_b64.as_bytes())
                .map_err(|_| EnclaveError::InvalidPayload("Corrupt signature_pk_b64".into()))?;
            let signer = SignatureKeyPair::read(
                staged.provider.storage(),
                &pk_bytes,
                cs.signature_algorithm(),
            )
            .ok_or_else(|| {
                EnclaveError::InvalidPayload("OpenMLS signature key missing from storage".into())
            })?;
            let credential_with_key = CredentialWithKey {
                credential: BasicCredential::new(rec.device_id.as_bytes().to_vec()).into(),
                signature_key: pk_bytes.into(),
            };
            staged.identities.insert(
                rec.device_id.clone(),
                StoredIdentity {
                    ciphersuite: cs,
                    credential_with_key,
                    signer,
                },
            );
        }

        for gid_b64 in &snapshot.group_ids_b64 {
            let gid_bytes = BASE64
                .decode(gid_b64.as_bytes())
                .map_err(|_| EnclaveError::InvalidPayload("Corrupt group_id_b64".into()))?;
            let gid_str = String::from_utf8(gid_bytes.clone())
                .map_err(|_| EnclaveError::InvalidPayload("Non-UTF8 OpenMLS group_id".into()))?;
            let group_id = GroupId::from_slice(&gid_bytes);
            if let Some(group) = MlsGroup::load(staged.provider.storage(), &group_id)
                .map_err(|e| EnclaveError::InternalError(format!("OpenMLS group load: {e}")))?
            {
                staged.groups.insert(gid_str, group);
            }
        }

        let mut old = std::mem::replace(self, staged);
        old.zeroize_and_clear();
        Ok(())
    }

    pub fn init_identity(
        &mut self,
        device_id: &str,
        ciphersuite_opt: Option<&str>,
        snapshot_b64: Option<&str>,
    ) -> Result<OpenMlsIdentityOutput, EnclaveError> {
        let device_id = device_id.trim();
        if device_id.is_empty() {
            return Err(EnclaveError::InvalidPayload("Missing device_id".into()));
        }

        if let Some(snap) = snapshot_b64.filter(|s| !s.trim().is_empty()) {
            self.import_snapshot_b64(snap)?;
        }

        let cs = resolve_ciphersuite(ciphersuite_opt);
        if !self.identities.contains_key(device_id) {
            let signer = SignatureKeyPair::new(cs.signature_algorithm())
                .map_err(|e| EnclaveError::InternalError(format!("OpenMLS keygen failed: {e}")))?;
            signer
                .store(self.provider.storage())
                .map_err(|e| EnclaveError::InternalError(format!("OpenMLS key store: {e}")))?;
            let credential_with_key = CredentialWithKey {
                credential: BasicCredential::new(device_id.as_bytes().to_vec()).into(),
                signature_key: signer.public().into(),
            };
            self.identities.insert(
                device_id.to_string(),
                StoredIdentity {
                    ciphersuite: cs,
                    credential_with_key,
                    signer,
                },
            );
        }

        self.generate_key_package(device_id)
    }

    pub fn generate_key_package(
        &mut self,
        device_id: &str,
    ) -> Result<OpenMlsIdentityOutput, EnclaveError> {
        let id = self.identities.get(device_id).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS identity not initialized: {device_id}"))
        })?;
        let bundle = KeyPackage::builder()
            .build(
                id.ciphersuite,
                &self.provider,
                &id.signer,
                id.credential_with_key.clone(),
            )
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS KeyPackage build: {e}")))?;

        let kp_msg: MlsMessageOut = bundle.key_package().clone().into();
        let kp_bytes = kp_msg.tls_serialize_detached().map_err(|e| {
            EnclaveError::InternalError(format!("OpenMLS KeyPackage serialize: {e}"))
        })?;

        let sig_pk_b64 = BASE64.encode(id.credential_with_key.signature_key.as_slice());
        let cs_str = ciphersuite_name(id.ciphersuite).to_string();
        let state_b64 = self.export_snapshot_b64()?;

        Ok(OpenMlsIdentityOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: cs_str,
            device_id: device_id.to_string(),
            signature_pk_b64: sig_pk_b64,
            key_package_b64: BASE64.encode(&kp_bytes),
            state_b64,
        })
    }

    pub fn create_group(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        member_key_packages_b64: &[String],
    ) -> Result<OpenMlsCommitOutput, EnclaveError> {
        if group_id_str.is_empty() {
            return Err(EnclaveError::InvalidPayload("Empty group_id".into()));
        }
        if self.groups.contains_key(group_id_str) {
            return Err(EnclaveError::InvalidPayload(format!(
                "OpenMLS group already exists: {group_id_str}"
            )));
        }
        let id = self.identities.get(device_id).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS identity not initialized: {device_id}"))
        })?;
        let cs = id.ciphersuite;
        let create_config = MlsGroupCreateConfig::builder()
            .ciphersuite(cs)
            .use_ratchet_tree_extension(true)
            .build();

        let group_id = GroupId::from_slice(group_id_str.as_bytes());
        let mut group = MlsGroup::new_with_group_id(
            &self.provider,
            &id.signer,
            &create_config,
            group_id,
            id.credential_with_key.clone(),
        )
        .map_err(|e| EnclaveError::InternalError(format!("OpenMLS group create: {e}")))?;

        let mut commit_b64 = None;
        let mut welcome_b64 = None;

        if !member_key_packages_b64.is_empty() {
            let kps = self.decode_key_packages(member_key_packages_b64)?;
            let (commit_msg, welcome_msg, _group_info) = group
                .add_members(&self.provider, &id.signer, &kps)
                .map_err(|e| EnclaveError::InternalError(format!("OpenMLS add_members: {e}")))?;
            group
                .merge_pending_commit(&self.provider)
                .map_err(|e| EnclaveError::InternalError(format!("OpenMLS merge commit: {e}")))?;

            let commit_bytes = commit_msg
                .tls_serialize_detached()
                .map_err(|e| EnclaveError::InternalError(format!("OpenMLS commit encode: {e}")))?;
            let welcome_bytes = welcome_msg
                .tls_serialize_detached()
                .map_err(|e| EnclaveError::InternalError(format!("OpenMLS welcome encode: {e}")))?;
            commit_b64 = Some(BASE64.encode(&commit_bytes));
            welcome_b64 = Some(BASE64.encode(&welcome_bytes));
        }

        let (app_key_b64, epoch_secret_b64) =
            Self::export_epoch_keys(&self.provider, &group, group_id_str)?;
        let epoch = group.epoch().as_u64();
        let members = group_member_device_ids(&group);
        self.groups.insert(group_id_str.to_string(), group);
        let state_b64 = self.export_snapshot_b64()?;

        Ok(OpenMlsCommitOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: ciphersuite_name(cs).to_string(),
            group_id: group_id_str.to_string(),
            epoch,
            commit_b64,
            welcome_b64,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            member_device_ids: members,
            state_b64,
        })
    }

    pub fn join_welcome(
        &mut self,
        welcome_b64: &str,
        expected_group_id: Option<&str>,
        allow_classical: bool,
    ) -> Result<OpenMlsCommitOutput, EnclaveError> {
        let raw = BASE64
            .decode(welcome_b64.trim().as_bytes())
            .map_err(|_| EnclaveError::InvalidPayload("Invalid welcome_b64".into()))?;
        let mls_msg_in = MlsMessageIn::tls_deserialize_exact(&raw)
            .map_err(|e| EnclaveError::InvalidPayload(format!("Malformed MLS Welcome: {e}")))?;
        let welcome = match mls_msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => {
                return Err(EnclaveError::InvalidPayload(
                    "Expected RFC 9420 Welcome message".into(),
                ));
            }
        };

        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config, welcome, None)
            .map_err(|e| {
            EnclaveError::InvalidPayload(format!("OpenMLS Welcome rejected: {e}"))
        })?;

        let group_id_str = std::str::from_utf8(staged.group_context().group_id().as_slice())
            .map_err(|_| {
                EnclaveError::InvalidPayload("OpenMLS Welcome has non-UTF8 group_id".into())
            })?
            .to_string();
        if let Some(expected) = expected_group_id
            && !expected.is_empty()
            && group_id_str != expected
        {
            return Err(EnclaveError::InvalidPayload(format!(
                "OpenMLS Welcome group_id mismatch: expected {expected}, got {group_id_str}"
            )));
        }
        if self.groups.contains_key(&group_id_str) {
            return Err(EnclaveError::InvalidPayload(format!(
                "OpenMLS group already exists: {group_id_str}"
            )));
        }
        let cs = staged.group_context().ciphersuite();
        if !allow_classical && cs != Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519 {
            return Err(EnclaveError::InvalidPayload(format!(
                "OpenMLS Welcome ciphersuite downgrade rejected: {}",
                ciphersuite_name(cs)
            )));
        }

        let group = staged
            .into_group(&self.provider)
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS join failed: {e}")))?;

        let epoch = group.epoch().as_u64();
        let members = group_member_device_ids(&group);
        let (app_key_b64, epoch_secret_b64) =
            Self::export_epoch_keys(&self.provider, &group, &group_id_str)?;

        self.groups.insert(group_id_str.clone(), group);
        let state_b64 = self.export_snapshot_b64()?;

        Ok(OpenMlsCommitOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: ciphersuite_name(cs).to_string(),
            group_id: group_id_str,
            epoch,
            commit_b64: None,
            welcome_b64: None,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            member_device_ids: members,
            state_b64,
        })
    }

    pub fn commit_roster(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        add_key_packages_b64: &[String],
        remove_device_ids: &[String],
    ) -> Result<OpenMlsCommitOutput, EnclaveError> {
        self.commit_roster_with_options(
            device_id,
            group_id_str,
            add_key_packages_b64,
            remove_device_ids,
            false,
        )
    }

    pub fn commit_roster_with_options(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        add_key_packages_b64: &[String],
        remove_device_ids: &[String],
        force_update: bool,
    ) -> Result<OpenMlsCommitOutput, EnclaveError> {
        let id = self.identities.get(device_id).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS identity not initialized: {device_id}"))
        })?;
        let add_kps = self.decode_key_packages(add_key_packages_b64)?;

        let group = self.groups.get_mut(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;

        let remove_indices: Vec<LeafNodeIndex> = group
            .members()
            .filter_map(|m| {
                let cred_id = String::from_utf8_lossy(m.credential.serialized_content());
                if remove_device_ids.iter().any(|r| r == cred_id.as_ref()) {
                    Some(m.index)
                } else {
                    None
                }
            })
            .collect();

        let own_leaf_index = group.own_leaf_index();
        let mut builder = group.commit_builder();
        if !remove_indices.is_empty() {
            builder = builder.propose_removals(remove_indices);
        }
        if !add_kps.is_empty() {
            builder = builder.propose_adds(add_kps);
        }
        if force_update || (remove_device_ids.is_empty() && add_key_packages_b64.is_empty()) {
            builder = builder.force_self_update(true);
        }

        let bundle = builder
            .load_psks(self.provider.storage())
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS load_psks: {e}")))?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &id.signer,
                |p| matches!(p.sender(), Sender::Member(idx) if *idx == own_leaf_index),
            )
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS commit build: {e}")))?
            .stage_commit(&self.provider)
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS commit stage: {e}")))?;

        let (commit_msg, welcome_opt, _group_info) = bundle.into_contents();
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS commit merge: {e}")))?;

        let commit_bytes = commit_msg
            .tls_serialize_detached()
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS commit serialize: {e}")))?;
        let welcome_b64 = match welcome_opt {
            Some(w) => {
                let msg_out = MlsMessageOut::from_welcome(w, ProtocolVersion::Mls10);
                let bytes = msg_out.tls_serialize_detached().map_err(|e| {
                    EnclaveError::InternalError(format!("OpenMLS welcome serialize: {e}"))
                })?;
                Some(BASE64.encode(&bytes))
            }
            None => None,
        };

        let cs = group.ciphersuite();
        let epoch = group.epoch().as_u64();
        let members = group_member_device_ids(group);
        let (app_key_b64, epoch_secret_b64) =
            Self::export_epoch_keys(&self.provider, group, group_id_str)?;
        let state_b64 = self.export_snapshot_b64()?;

        Ok(OpenMlsCommitOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: ciphersuite_name(cs).to_string(),
            group_id: group_id_str.to_string(),
            epoch,
            commit_b64: Some(BASE64.encode(&commit_bytes)),
            welcome_b64,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            member_device_ids: members,
            state_b64,
        })
    }

    pub fn process_message(
        &mut self,
        group_id_str: &str,
        message_b64: &str,
    ) -> Result<OpenMlsProcessedOutput, EnclaveError> {
        let raw = BASE64
            .decode(message_b64.trim().as_bytes())
            .map_err(|_| EnclaveError::InvalidPayload("Invalid message_b64".into()))?;
        let mls_msg_in = MlsMessageIn::tls_deserialize_exact(&raw)
            .map_err(|e| EnclaveError::InvalidPayload(format!("Malformed MLS message: {e}")))?;
        let protocol_msg: ProtocolMessage = mls_msg_in
            .try_into_protocol_message()
            .map_err(|_| EnclaveError::InvalidPayload("Expected MLS protocol message".into()))?;

        let group = self.groups.get_mut(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;

        let processed = group
            .process_message(&self.provider, protocol_msg)
            .map_err(|e| EnclaveError::InvalidPayload(format!("OpenMLS message rejected: {e}")))?;

        let sender_device_id =
            Some(String::from_utf8_lossy(processed.credential().serialized_content()).to_string());

        let (kind, app_key_b64, epoch_secret_b64, plaintext_b64) = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(|e| {
                        EnclaveError::InvalidPayload(format!("OpenMLS staged commit failed: {e}"))
                    })?;
                let (ak, es) = Self::export_epoch_keys(&self.provider, group, group_id_str)?;
                ("commit".to_string(), Some(ak), Some(es), None)
            }
            ProcessedMessageContent::ApplicationMessage(app_msg) => {
                let mut pt = app_msg.into_bytes();
                let b64 = BASE64.encode(&pt);
                zeroize_with_fence(&mut pt);
                ("application".to_string(), None, None, Some(b64))
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                group
                    .store_pending_proposal(self.provider.storage(), *proposal)
                    .map_err(|e| {
                        EnclaveError::InternalError(format!("OpenMLS store proposal: {e}"))
                    })?;
                ("proposal".to_string(), None, None, None)
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_) => {
                return Err(EnclaveError::InvalidPayload(
                    "External join proposals are disabled".into(),
                ));
            }
            ProcessedMessageContent::OwnPendingCommit => {
                group.merge_pending_commit(&self.provider).map_err(|e| {
                    EnclaveError::InternalError(format!("OpenMLS merge own commit: {e}"))
                })?;
                let (ak, es) = Self::export_epoch_keys(&self.provider, group, group_id_str)?;
                ("commit".to_string(), Some(ak), Some(es), None)
            }
            ProcessedMessageContent::OwnPrivateMessage => {
                ("own_application".to_string(), None, None, None)
            }
        };

        let epoch = group.epoch().as_u64();
        let members = group_member_device_ids(group);
        let state_b64 = self.export_snapshot_b64()?;

        Ok(OpenMlsProcessedOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            kind,
            group_id: group_id_str.to_string(),
            epoch,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            plaintext_b64,
            sender_device_id,
            member_device_ids: members,
            state_b64,
        })
    }

    pub fn encrypt_application(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        plaintext: &[u8],
    ) -> Result<OpenMlsEncryptedMessageOutput, EnclaveError> {
        let id = self.identities.get(device_id).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS identity not initialized: {device_id}"))
        })?;
        let group = self.groups.get_mut(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;

        let msg_out = group
            .create_message(&self.provider, &id.signer, plaintext)
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS encrypt message: {e}")))?;
        let bytes = msg_out
            .tls_serialize_detached()
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS message serialize: {e}")))?;
        let epoch = group.epoch().as_u64();
        let state_b64 = self.export_snapshot_b64()?;

        Ok(OpenMlsEncryptedMessageOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            group_id: group_id_str.to_string(),
            epoch,
            message_b64: BASE64.encode(&bytes),
            state_b64,
        })
    }

    fn decode_key_packages(&self, list_b64: &[String]) -> Result<Vec<KeyPackage>, EnclaveError> {
        let mut out = Vec::with_capacity(list_b64.len());
        for kp_b64 in list_b64 {
            let raw = BASE64
                .decode(kp_b64.trim().as_bytes())
                .map_err(|_| EnclaveError::InvalidPayload("Invalid key_package_b64".into()))?;
            let msg_in = MlsMessageIn::tls_deserialize_exact(&raw)
                .map_err(|e| EnclaveError::InvalidPayload(format!("Malformed KeyPackage: {e}")))?;
            let kp_in = match msg_in.extract() {
                MlsMessageBodyIn::KeyPackage(kp) => kp,
                _ => {
                    return Err(EnclaveError::InvalidPayload(
                        "Expected RFC 9420 KeyPackage message".into(),
                    ));
                }
            };
            let kp = kp_in
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|e| {
                    EnclaveError::InvalidPayload(format!("Invalid KeyPackage signature: {e}"))
                })?;
            out.push(kp);
        }
        Ok(out)
    }

    fn export_epoch_keys(
        provider: &OpenMlsRustCrypto,
        group: &MlsGroup,
        group_id_str: &str,
    ) -> Result<(String, String), EnclaveError> {
        let mut app_key = group
            .export_secret(
                provider.crypto(),
                APP_EXPORT_LABEL,
                group_id_str.as_bytes(),
                32,
            )
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS app export_secret: {e}")))?;
        let mut epoch_secret = group
            .export_secret(
                provider.crypto(),
                EPOCH_EXPORT_LABEL,
                group_id_str.as_bytes(),
                32,
            )
            .map_err(|e| {
                EnclaveError::InternalError(format!("OpenMLS epoch export_secret: {e}"))
            })?;

        let app_b64 = BASE64.encode(&app_key);
        let epoch_b64 = BASE64.encode(&epoch_secret);
        zeroize_with_fence(&mut app_key);
        zeroize_with_fence(&mut epoch_secret);
        Ok((app_b64, epoch_b64))
    }
}

fn group_member_device_ids(group: &MlsGroup) -> Vec<String> {
    group
        .members()
        .map(|m| String::from_utf8_lossy(m.credential.serialized_content()).to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openmls_pq_group_lifecycle_welcome_pcs_removal_and_snapshot_restore() {
        let mut alice = OpenMlsEngine::new();
        let mut bob = OpenMlsEngine::new();
        let mut charlie = OpenMlsEngine::new();

        let _alice_id = alice.init_identity("dev-alice", Some("pq"), None).unwrap();
        let bob_id = bob.init_identity("dev-bob", Some("pq"), None).unwrap();
        let charlie_id = charlie
            .init_identity("dev-charlie", Some("pq"), None)
            .unwrap();

        let created = alice
            .create_group("dev-alice", "conv:pq-test", &[bob_id.key_package_b64])
            .unwrap();
        assert_eq!(created.protocol, OPENMLS_PROTOCOL);
        assert_eq!(
            created.ciphersuite,
            "MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519"
        );
        assert_eq!(created.epoch, 1);

        let joined_bob = bob
            .join_welcome(
                created.welcome_b64.as_deref().unwrap(),
                Some("conv:pq-test"),
                false,
            )
            .unwrap();
        assert_eq!(joined_bob.group_id, "conv:pq-test");
        assert_eq!(joined_bob.epoch, 1);
        assert_eq!(joined_bob.export_app_key_b64, created.export_app_key_b64);
        assert_eq!(
            joined_bob.export_epoch_secret_b64,
            created.export_epoch_secret_b64
        );

        let enc = alice
            .encrypt_application("dev-alice", "conv:pq-test", b"hello post-quantum openmls")
            .unwrap();
        let dec = bob
            .process_message("conv:pq-test", &enc.message_b64)
            .unwrap();
        assert_eq!(dec.kind, "application");
        assert_eq!(dec.sender_device_id.as_deref(), Some("dev-alice"));
        assert_eq!(
            BASE64
                .decode(dec.plaintext_b64.unwrap().as_bytes())
                .unwrap(),
            b"hello post-quantum openmls"
        );

        let added = alice
            .commit_roster(
                "dev-alice",
                "conv:pq-test",
                &[charlie_id.key_package_b64],
                &[],
            )
            .unwrap();
        assert_eq!(added.epoch, 2);
        let bob_e2 = bob
            .process_message("conv:pq-test", added.commit_b64.as_deref().unwrap())
            .unwrap();
        let charlie_e2 = charlie
            .join_welcome(
                added.welcome_b64.as_deref().unwrap(),
                Some("conv:pq-test"),
                false,
            )
            .unwrap();
        assert_eq!(
            bob_e2.export_app_key_b64.as_deref(),
            Some(added.export_app_key_b64.as_str())
        );
        assert_eq!(charlie_e2.export_app_key_b64, added.export_app_key_b64);

        let removed = alice
            .commit_roster(
                "dev-alice",
                "conv:pq-test",
                &[],
                &["dev-charlie".to_string()],
            )
            .unwrap();
        assert_eq!(removed.epoch, 3);
        let bob_e3 = bob
            .process_message("conv:pq-test", removed.commit_b64.as_deref().unwrap())
            .unwrap();
        assert_eq!(
            bob_e3.export_app_key_b64.as_deref(),
            Some(removed.export_app_key_b64.as_str())
        );

        let post_removal = alice
            .encrypt_application("dev-alice", "conv:pq-test", b"post-compromise secret")
            .unwrap();
        assert!(
            charlie
                .process_message("conv:pq-test", &post_removal.message_b64)
                .is_err()
        );

        let mut bob_reloaded = OpenMlsEngine::new();
        bob_reloaded.import_snapshot_b64(&bob_e3.state_b64).unwrap();
        let dec_after_reload = bob_reloaded
            .process_message("conv:pq-test", &post_removal.message_b64)
            .unwrap();
        assert_eq!(
            BASE64
                .decode(dec_after_reload.plaintext_b64.unwrap().as_bytes())
                .unwrap(),
            b"post-compromise secret"
        );
    }

    #[test]
    fn export_and_import_snapshot_roundtrip_and_rejects_bad_version() {
        let mut alice = OpenMlsEngine::new();
        let id = alice.init_identity("dev-snap-alice", None, None).unwrap();
        let created = alice
            .create_group("dev-snap-alice", "conv:snap-rt", &[])
            .unwrap();
        assert_eq!(created.epoch, 0);

        let exported = alice.export_snapshot_b64().unwrap();
        let mut restored = OpenMlsEngine::new();
        restored.import_snapshot_b64(&exported).unwrap();

        let enc = restored
            .encrypt_application("dev-snap-alice", "conv:snap-rt", b"snapshot-ok")
            .unwrap();
        assert_eq!(enc.epoch, 0);
        assert!(!id.signature_pk_b64.is_empty());

        let bad_snap = OpenMlsSnapshot {
            v: 99,
            identities: vec![],
            group_ids_b64: vec![],
            storage: vec![("a2V5".to_string(), "dmFs".to_string())],
        };
        let bad_b64 = BASE64.encode(serde_json::to_vec(&bad_snap).unwrap().as_slice());
        assert!(restored.import_snapshot_b64(&bad_b64).is_err());
    }
}
