use std::collections::HashMap;

use data_encoding::BASE64;
use elektrine_core::{
    Zeroizing, xchacha20_poly1305_open, xchacha20_poly1305_seal, zeroize_with_fence,
};
use openmls::prelude::tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use serde::{Deserialize, Serialize};

use crate::EnclaveError;

pub const OPENMLS_PROTOCOL: &str = "openmls-rfc9420-v1";
pub const APP_EXPORT_LABEL: &str = "elektrine-chat-app-v1";
pub const EPOCH_EXPORT_LABEL: &str = "elektrine-chat-epoch-v1";
pub const HIDDEN_CONTEXT_EXPORT_LABEL: &str = "elektrine-hidden-mls-ctx-v1";
pub const HIDDEN_GROUP_CONTEXT_MAGIC: &[u8; 6] = b"EKHM01";
pub const PQ_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519;

const SEALED_SNAPSHOT_MAGIC: &[u8; 6] = b"EMLS1\x00";
const MAX_HIDDEN_CONTEXT_BYTES: usize = 256 * 1024;
const HIDDEN_CONTEXT_AAD_PREFIX: &[u8] = b"EKHM01:aad:";

pub struct SnapshotSealContext<'a> {
    pub key: &'a [u8; 32],
    pub aad: &'a [u8],
}

pub(crate) fn zeroize_string(s: &mut String) {
    // SAFETY: replacing bytes with 0x00 preserves valid UTF-8 before clear/drop.
    unsafe {
        zeroize_with_fence(s.as_bytes_mut());
    }
    s.clear();
}

pub fn seal_snapshot_b64(
    raw_snapshot_b64: &str,
    ctx: &SnapshotSealContext<'_>,
) -> Result<String, EnclaveError> {
    let raw = Zeroizing::new(
        BASE64
            .decode(raw_snapshot_b64.trim().as_bytes())
            .map_err(|_| EnclaveError::InternalError("Invalid OpenMLS snapshot base64".into()))?,
    );
    let ct = xchacha20_poly1305_seal(ctx.key, &raw, ctx.aad).map_err(EnclaveError::from)?;
    let mut envelope = Vec::with_capacity(SEALED_SNAPSHOT_MAGIC.len() + ct.len());
    envelope.extend_from_slice(SEALED_SNAPSHOT_MAGIC);
    envelope.extend_from_slice(&ct);
    Ok(BASE64.encode(&envelope))
}

pub fn is_sealed_snapshot_b64(snapshot_b64: &str) -> bool {
    BASE64
        .decode(snapshot_b64.trim().as_bytes())
        .map(|b| b.starts_with(SEALED_SNAPSHOT_MAGIC))
        .unwrap_or(false)
}

fn unseal_snapshot_bytes(
    snapshot_b64: &str,
    seal_ctx: Option<&SnapshotSealContext<'_>>,
    allow_unsealed_migration: bool,
) -> Result<Zeroizing<Vec<u8>>, EnclaveError> {
    const MAX_SNAPSHOT_B64_BYTES: usize = 6 * 1024 * 1024;
    const MAX_SNAPSHOT_JSON_BYTES: usize = 4 * 1024 * 1024;

    let trimmed = snapshot_b64.trim();
    if trimmed.len() > MAX_SNAPSHOT_B64_BYTES {
        return Err(EnclaveError::InvalidPayload(
            "OpenMLS snapshot exceeds maximum size".into(),
        ));
    }
    let decoded = Zeroizing::new(
        BASE64
            .decode(trimmed.as_bytes())
            .map_err(|_| EnclaveError::InvalidPayload("Invalid OpenMLS snapshot base64".into()))?,
    );
    let raw = if decoded.starts_with(SEALED_SNAPSHOT_MAGIC) {
        let ctx = seal_ctx.ok_or(EnclaveError::EnclaveLocked)?;
        let ct = &decoded[SEALED_SNAPSHOT_MAGIC.len()..];
        xchacha20_poly1305_open(ctx.key, ct, ctx.aad).map_err(EnclaveError::from)?
    } else if seal_ctx.is_some() && !allow_unsealed_migration {
        return Err(EnclaveError::InvalidPayload(
            "OpenMLS snapshot authentication failed: unsealed plaintext snapshot rejected when sealing key is active".into(),
        ));
    } else {
        decoded
    };
    if raw.len() > MAX_SNAPSHOT_JSON_BYTES {
        return Err(EnclaveError::InvalidPayload(
            "OpenMLS snapshot exceeds maximum decoded size".into(),
        ));
    }
    Ok(raw)
}

pub fn resolve_ciphersuite(name: Option<&str>) -> Result<Ciphersuite, EnclaveError> {
    match name.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("pq") | Some("mls_128_mlkem768x25519_aes256gcm_sha384_ed25519") => {
            Ok(PQ_CIPHERSUITE)
        }
        Some("classical")
        | Some("x25519")
        | Some("chacha20")
        | Some("mls_128_dhkemx25519_chacha20poly1305_sha256_ed25519") => {
            Ok(Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519)
        }
        Some(other) => Err(EnclaveError::InvalidPayload(format!(
            "Unsupported OpenMLS ciphersuite: {other}"
        ))),
    }
}

pub fn ciphersuite_name(cs: Ciphersuite) -> String {
    match cs {
        Ciphersuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519 => {
            "MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519".to_string()
        }
        Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 => {
            "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519".to_string()
        }
        Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 => {
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519".to_string()
        }
        Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256 => {
            "MLS_128_DHKEMP256_AES128GCM_SHA256_P256".to_string()
        }
        Ciphersuite::MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448 => {
            "MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448".to_string()
        }
        Ciphersuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521 => {
            "MLS_256_DHKEMP521_AES256GCM_SHA512_P521".to_string()
        }
        Ciphersuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448 => {
            "MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448".to_string()
        }
        Ciphersuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384 => {
            "MLS_256_DHKEMP384_AES256GCM_SHA384_P384".to_string()
        }
        other => format!("{other:?}"),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenMlsMemberInfo {
    pub device_id: String,
    pub signature_pk_b64: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenGroupMember {
    pub device_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_pk_b64: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenGroupContextPayload {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
    #[serde(default)]
    pub members: Vec<HiddenGroupMember>,
    #[serde(default)]
    pub roles: HashMap<String, String>,
}

/// Builds canonical AAD binding a sealed hidden MLS group context to
/// `(opaque_bucket_id, epoch)`:
/// `"EKHM01:aad:" || u32_be(bucket_id.len()) || bucket_id_utf8 || u64_be(epoch)`.
pub fn hidden_group_context_aad(opaque_bucket_id: &str, epoch: u64) -> Vec<u8> {
    let bucket_bytes = opaque_bucket_id.as_bytes();
    let mut aad = Vec::with_capacity(HIDDEN_CONTEXT_AAD_PREFIX.len() + 4 + bucket_bytes.len() + 8);
    aad.extend_from_slice(HIDDEN_CONTEXT_AAD_PREFIX);
    aad.extend_from_slice(&(bucket_bytes.len() as u32).to_be_bytes());
    aad.extend_from_slice(bucket_bytes);
    aad.extend_from_slice(&epoch.to_be_bytes());
    aad
}

/// Encrypts `{name, avatar, members, roles}` under a 32-byte MLS export secret
/// using XChaCha20-Poly1305 with the `EKHM01` prefix and AAD bound to
/// `(opaque_bucket_id, epoch)`.
pub fn seal_hidden_group_context_with_secret(
    export_secret: &[u8; 32],
    opaque_bucket_id: &str,
    epoch: u64,
    context: &HiddenGroupContextPayload,
) -> Result<Vec<u8>, EnclaveError> {
    let bucket_id = opaque_bucket_id.trim();
    if bucket_id.is_empty() {
        return Err(EnclaveError::InvalidPayload(
            "opaque_bucket_id must not be empty".into(),
        ));
    }

    let plaintext = Zeroizing::new(serde_json::to_vec(context).map_err(|e| {
        EnclaveError::InternalError(format!("Hidden MLS group context encode: {e}"))
    })?);
    if plaintext.len() > MAX_HIDDEN_CONTEXT_BYTES - HIDDEN_GROUP_CONTEXT_MAGIC.len() - 40 {
        return Err(EnclaveError::InvalidPayload(
            "Hidden MLS group context exceeds maximum size".into(),
        ));
    }

    let aad = hidden_group_context_aad(bucket_id, epoch);
    let ct =
        xchacha20_poly1305_seal(export_secret, &plaintext, &aad).map_err(EnclaveError::from)?;
    let mut out = Vec::with_capacity(HIDDEN_GROUP_CONTEXT_MAGIC.len() + ct.len());
    out.extend_from_slice(HIDDEN_GROUP_CONTEXT_MAGIC);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts an `EKHM01`-prefixed XChaCha20-Poly1305 hidden MLS group context
/// blob under a 32-byte MLS export secret and AAD bound to `(opaque_bucket_id, epoch)`.
pub fn unseal_hidden_group_context_with_secret(
    export_secret: &[u8; 32],
    opaque_bucket_id: &str,
    epoch: u64,
    sealed_bytes: &[u8],
) -> Result<HiddenGroupContextPayload, EnclaveError> {
    let bucket_id = opaque_bucket_id.trim();
    if bucket_id.is_empty() {
        return Err(EnclaveError::InvalidPayload(
            "opaque_bucket_id must not be empty".into(),
        ));
    }
    if sealed_bytes.len() > MAX_HIDDEN_CONTEXT_BYTES {
        return Err(EnclaveError::InvalidPayload(
            "Hidden MLS group context exceeds maximum size".into(),
        ));
    }
    if !sealed_bytes.starts_with(HIDDEN_GROUP_CONTEXT_MAGIC) {
        return Err(EnclaveError::InvalidPayload(
            "Hidden MLS group context missing EKHM01 prefix".into(),
        ));
    }
    let body = &sealed_bytes[HIDDEN_GROUP_CONTEXT_MAGIC.len()..];
    if body.len() < 24 + 16 {
        return Err(EnclaveError::InvalidPayload(
            "Hidden MLS group context is truncated".into(),
        ));
    }
    let aad = hidden_group_context_aad(bucket_id, epoch);
    let plaintext =
        xchacha20_poly1305_open(export_secret, body, &aad).map_err(EnclaveError::from)?;
    serde_json::from_slice::<HiddenGroupContextPayload>(&plaintext).map_err(|e| {
        EnclaveError::InvalidPayload(format!("Invalid hidden MLS group context JSON: {e}"))
    })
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
            zeroize_string(k);
            zeroize_string(v);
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

impl Drop for OpenMlsIdentityOutput {
    fn drop(&mut self) {
        zeroize_string(&mut self.state_b64);
    }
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
    pub members: Vec<OpenMlsMemberInfo>,
    pub state_b64: String,
}

impl Drop for OpenMlsCommitOutput {
    fn drop(&mut self) {
        if let Some(ref mut w) = self.welcome_b64 {
            zeroize_string(w);
        }
        zeroize_string(&mut self.export_app_key_b64);
        zeroize_string(&mut self.export_epoch_secret_b64);
        zeroize_string(&mut self.state_b64);
    }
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
            .field("members", &self.members)
            .field("state_b64", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenMlsStagedCommitOutput {
    pub protocol: String,
    pub ciphersuite: String,
    pub group_id: String,
    pub epoch: u64,
    pub pending: bool,
    pub commit_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub welcome_b64: Option<String>,
    pub member_device_ids: Vec<String>,
    pub members: Vec<OpenMlsMemberInfo>,
    pub state_b64: String,
}

impl Drop for OpenMlsStagedCommitOutput {
    fn drop(&mut self) {
        if let Some(ref mut w) = self.welcome_b64 {
            zeroize_string(w);
        }
        zeroize_string(&mut self.state_b64);
    }
}

impl std::fmt::Debug for OpenMlsStagedCommitOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenMlsStagedCommitOutput")
            .field("protocol", &self.protocol)
            .field("ciphersuite", &self.ciphersuite)
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("pending", &self.pending)
            .field("commit_b64", &"[PRESENT]")
            .field(
                "welcome_b64",
                &self.welcome_b64.as_ref().map(|_| "[REDACTED]"),
            )
            .field("member_device_ids", &self.member_device_ids)
            .field("members", &self.members)
            .field("state_b64", &"[REDACTED]")
            .finish()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OpenMlsClearPendingOutput {
    pub protocol: String,
    pub group_id: String,
    pub epoch: u64,
    pub cleared: bool,
    pub state_b64: String,
}

impl Drop for OpenMlsClearPendingOutput {
    fn drop(&mut self) {
        zeroize_string(&mut self.state_b64);
    }
}

impl std::fmt::Debug for OpenMlsClearPendingOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenMlsClearPendingOutput")
            .field("protocol", &self.protocol)
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("cleared", &self.cleared)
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sender_signature_pk_b64: Option<String>,
    pub member_device_ids: Vec<String>,
    pub members: Vec<OpenMlsMemberInfo>,
    pub state_b64: String,
}

impl Drop for OpenMlsProcessedOutput {
    fn drop(&mut self) {
        if let Some(ref mut ak) = self.export_app_key_b64 {
            zeroize_string(ak);
        }
        if let Some(ref mut es) = self.export_epoch_secret_b64 {
            zeroize_string(es);
        }
        if let Some(ref mut pt) = self.plaintext_b64 {
            zeroize_string(pt);
        }
        zeroize_string(&mut self.state_b64);
    }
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
            .field("sender_signature_pk_b64", &self.sender_signature_pk_b64)
            .field("member_device_ids", &self.member_device_ids)
            .field("members", &self.members)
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

impl Drop for OpenMlsEncryptedMessageOutput {
    fn drop(&mut self) {
        zeroize_string(&mut self.state_b64);
    }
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

    pub fn has_group(&self, group_id_str: &str) -> bool {
        self.groups.contains_key(group_id_str)
    }

    pub fn export_snapshot_b64(&self) -> Result<String, EnclaveError> {
        self.export_snapshot_b64_with_seal(None)
    }

    pub fn export_snapshot_b64_with_seal(
        &self,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
    ) -> Result<String, EnclaveError> {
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
        if let Some(ctx) = seal_ctx {
            let ct =
                xchacha20_poly1305_seal(ctx.key, &json, ctx.aad).map_err(EnclaveError::from)?;
            let mut envelope = Vec::with_capacity(SEALED_SNAPSHOT_MAGIC.len() + ct.len());
            envelope.extend_from_slice(SEALED_SNAPSHOT_MAGIC);
            envelope.extend_from_slice(&ct);
            Ok(BASE64.encode(&envelope))
        } else {
            Ok(BASE64.encode(&json))
        }
    }

    pub fn import_snapshot_b64(&mut self, snapshot_b64: &str) -> Result<(), EnclaveError> {
        self.import_snapshot_b64_with_options(snapshot_b64, false, None)
    }

    pub fn import_snapshot_b64_with_options(
        &mut self,
        snapshot_b64: &str,
        allow_classical: bool,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
    ) -> Result<(), EnclaveError> {
        const MAX_SNAPSHOT_ENTRIES: usize = 8192;

        let raw = unseal_snapshot_bytes(snapshot_b64, seal_ctx, false)?;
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
            if !allow_classical && cs != PQ_CIPHERSUITE {
                return Err(EnclaveError::InvalidPayload(format!(
                    "OpenMLS snapshot identity ciphersuite downgrade rejected: {}",
                    ciphersuite_name(cs)
                )));
            }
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
                let group_cs = group.ciphersuite();
                if !allow_classical && group_cs != PQ_CIPHERSUITE {
                    return Err(EnclaveError::InvalidPayload(format!(
                        "OpenMLS snapshot group ciphersuite downgrade rejected: {}",
                        ciphersuite_name(group_cs)
                    )));
                }
                let _ = group_members(&group)?;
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
        self.init_identity_with_seal(device_id, ciphersuite_opt, snapshot_b64, None)
    }

    pub fn init_identity_with_seal(
        &mut self,
        device_id: &str,
        ciphersuite_opt: Option<&str>,
        snapshot_b64: Option<&str>,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
    ) -> Result<OpenMlsIdentityOutput, EnclaveError> {
        let device_id = device_id.trim();
        if device_id.is_empty() {
            return Err(EnclaveError::InvalidPayload("Missing device_id".into()));
        }

        let cs = resolve_ciphersuite(ciphersuite_opt)?;
        let allow_classical = cs != PQ_CIPHERSUITE;

        if let Some(snap) = snapshot_b64.filter(|s| !s.trim().is_empty()) {
            self.import_snapshot_b64_with_options(snap, allow_classical, seal_ctx)?;
        }

        if let Some(existing) = self.identities.get(device_id) {
            if existing.ciphersuite != cs {
                return Err(EnclaveError::InvalidPayload(format!(
                    "OpenMLS identity ciphersuite mismatch/downgrade rejected: existing {}, requested {}",
                    ciphersuite_name(existing.ciphersuite),
                    ciphersuite_name(cs)
                )));
            }
        } else {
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

        self.generate_key_package_with_seal(device_id, seal_ctx)
    }

    pub fn generate_key_package(
        &mut self,
        device_id: &str,
    ) -> Result<OpenMlsIdentityOutput, EnclaveError> {
        self.generate_key_package_with_seal(device_id, None)
    }

    pub fn generate_key_package_with_seal(
        &mut self,
        device_id: &str,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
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
        let cs_str = ciphersuite_name(id.ciphersuite);
        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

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
        self.create_group_with_options(device_id, group_id_str, member_key_packages_b64, None, None)
    }

    pub fn create_group_with_options(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        member_key_packages_b64: &[String],
        expected_member_keys: Option<&HashMap<String, String>>,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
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

        let kps = if !member_key_packages_b64.is_empty() {
            let decoded = self.decode_key_packages(member_key_packages_b64)?;
            if let Some(pins) = expected_member_keys {
                verify_key_packages_against_pins(&decoded, pins)?;
            }
            decoded
        } else {
            Vec::new()
        };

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

        if !kps.is_empty() {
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
        let (member_device_ids, members) = group_members(&group)?;
        self.groups.insert(group_id_str.to_string(), group);
        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

        Ok(OpenMlsCommitOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: ciphersuite_name(cs),
            group_id: group_id_str.to_string(),
            epoch,
            commit_b64,
            welcome_b64,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            member_device_ids,
            members,
            state_b64,
        })
    }

    pub fn join_welcome(
        &mut self,
        welcome_b64: &str,
        expected_group_id: Option<&str>,
        allow_classical: bool,
    ) -> Result<OpenMlsCommitOutput, EnclaveError> {
        self.join_welcome_with_options(welcome_b64, expected_group_id, allow_classical, None, None)
    }

    pub fn join_welcome_with_options(
        &mut self,
        welcome_b64: &str,
        expected_group_id: Option<&str>,
        allow_classical: bool,
        expected_member_keys: Option<&HashMap<String, String>>,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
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
        if !allow_classical && cs != PQ_CIPHERSUITE {
            return Err(EnclaveError::InvalidPayload(format!(
                "OpenMLS Welcome ciphersuite downgrade rejected: {}",
                ciphersuite_name(cs)
            )));
        }

        let staged_members: Vec<OpenMlsMemberInfo> = staged
            .members()
            .map(|m| {
                let device_id = strict_credential_device_id(&m.credential)?;
                Ok(OpenMlsMemberInfo {
                    device_id,
                    signature_pk_b64: BASE64.encode(&m.signature_key),
                })
            })
            .collect::<Result<Vec<_>, EnclaveError>>()?;

        if let Some(pins) = expected_member_keys {
            verify_members_against_pins(&staged_members, pins, None)?;
        }

        let group = staged
            .into_group(&self.provider)
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS join failed: {e}")))?;

        let epoch = group.epoch().as_u64();
        let (member_device_ids, members) = group_members(&group)?;
        let (app_key_b64, epoch_secret_b64) =
            Self::export_epoch_keys(&self.provider, &group, &group_id_str)?;

        self.groups.insert(group_id_str.clone(), group);
        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

        Ok(OpenMlsCommitOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: ciphersuite_name(cs),
            group_id: group_id_str,
            epoch,
            commit_b64: None,
            welcome_b64: None,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            member_device_ids,
            members,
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
        self.commit_roster_full(
            device_id,
            group_id_str,
            add_key_packages_b64,
            remove_device_ids,
            force_update,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn commit_roster_full(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        add_key_packages_b64: &[String],
        remove_device_ids: &[String],
        force_update: bool,
        expected_member_keys: Option<&HashMap<String, String>>,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
    ) -> Result<OpenMlsCommitOutput, EnclaveError> {
        let (commit_b64, welcome_b64) = self.build_and_stage_commit(
            device_id,
            group_id_str,
            add_key_packages_b64,
            remove_device_ids,
            force_update,
            expected_member_keys,
        )?;

        let group = self.groups.get_mut(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS commit merge: {e}")))?;

        let cs = group.ciphersuite();
        let epoch = group.epoch().as_u64();
        let (member_device_ids, members) = group_members(group)?;
        let (app_key_b64, epoch_secret_b64) =
            Self::export_epoch_keys(&self.provider, group, group_id_str)?;
        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

        Ok(OpenMlsCommitOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: ciphersuite_name(cs),
            group_id: group_id_str.to_string(),
            epoch,
            commit_b64: Some(commit_b64),
            welcome_b64,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            member_device_ids,
            members,
            state_b64,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn stage_commit_roster(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        add_key_packages_b64: &[String],
        remove_device_ids: &[String],
        force_update: bool,
        expected_member_keys: Option<&HashMap<String, String>>,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
    ) -> Result<OpenMlsStagedCommitOutput, EnclaveError> {
        let (commit_b64, welcome_b64) = self.build_and_stage_commit(
            device_id,
            group_id_str,
            add_key_packages_b64,
            remove_device_ids,
            force_update,
            expected_member_keys,
        )?;

        let group = self.groups.get(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;
        let cs = group.ciphersuite();
        let epoch = group.epoch().as_u64();
        let (member_device_ids, members) = group_members(group)?;
        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

        Ok(OpenMlsStagedCommitOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: ciphersuite_name(cs),
            group_id: group_id_str.to_string(),
            epoch,
            pending: true,
            commit_b64,
            welcome_b64,
            member_device_ids,
            members,
            state_b64,
        })
    }

    pub fn merge_pending_commit(
        &mut self,
        group_id_str: &str,
    ) -> Result<OpenMlsCommitOutput, EnclaveError> {
        self.merge_pending_commit_with_seal(group_id_str, None)
    }

    pub fn merge_pending_commit_with_seal(
        &mut self,
        group_id_str: &str,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
    ) -> Result<OpenMlsCommitOutput, EnclaveError> {
        let group = self.groups.get_mut(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;
        if group.pending_commit().is_none() {
            return Err(EnclaveError::InvalidPayload(format!(
                "No pending OpenMLS commit to merge for group: {group_id_str}"
            )));
        }
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| EnclaveError::InternalError(format!("OpenMLS commit merge: {e}")))?;

        let cs = group.ciphersuite();
        let epoch = group.epoch().as_u64();
        let (member_device_ids, members) = group_members(group)?;
        let (app_key_b64, epoch_secret_b64) =
            Self::export_epoch_keys(&self.provider, group, group_id_str)?;
        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

        Ok(OpenMlsCommitOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            ciphersuite: ciphersuite_name(cs),
            group_id: group_id_str.to_string(),
            epoch,
            commit_b64: None,
            welcome_b64: None,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            member_device_ids,
            members,
            state_b64,
        })
    }

    pub fn clear_pending_commit(
        &mut self,
        group_id_str: &str,
    ) -> Result<OpenMlsClearPendingOutput, EnclaveError> {
        self.clear_pending_commit_with_seal(group_id_str, None)
    }

    pub fn clear_pending_commit_with_seal(
        &mut self,
        group_id_str: &str,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
    ) -> Result<OpenMlsClearPendingOutput, EnclaveError> {
        let group = self.groups.get_mut(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;
        let had_pending = group.pending_commit().is_some();
        group
            .clear_pending_commit(self.provider.storage())
            .map_err(|e| {
                EnclaveError::InternalError(format!("OpenMLS clear pending commit: {e}"))
            })?;
        let epoch = group.epoch().as_u64();
        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

        Ok(OpenMlsClearPendingOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            group_id: group_id_str.to_string(),
            epoch,
            cleared: had_pending,
            state_b64,
        })
    }

    fn build_and_stage_commit(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        add_key_packages_b64: &[String],
        remove_device_ids: &[String],
        force_update: bool,
        expected_member_keys: Option<&HashMap<String, String>>,
    ) -> Result<(String, Option<String>), EnclaveError> {
        let id = self.identities.get(device_id).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS identity not initialized: {device_id}"))
        })?;
        let add_kps = self.decode_key_packages(add_key_packages_b64)?;
        if let Some(pins) = expected_member_keys {
            verify_key_packages_against_pins(&add_kps, pins)?;
        }

        let group = self.groups.get_mut(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;

        let mut remove_indices: Vec<LeafNodeIndex> = Vec::new();
        for m in group.members() {
            let cred_id = strict_credential_device_id(&m.credential)?;
            if remove_device_ids.iter().any(|r| r == &cred_id) {
                remove_indices.push(m.index);
            }
        }

        let own_leaf_index = group.own_leaf_index();
        let mut builder = group.commit_builder();
        let has_removals = !remove_indices.is_empty();
        let has_adds = !add_kps.is_empty();
        if has_removals {
            builder = builder.propose_removals(remove_indices);
        }
        if has_adds {
            builder = builder.propose_adds(add_kps);
        }
        if force_update || (!has_removals && !has_adds) {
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
        Ok((BASE64.encode(&commit_bytes), welcome_b64))
    }

    pub fn process_message(
        &mut self,
        group_id_str: &str,
        message_b64: &str,
    ) -> Result<OpenMlsProcessedOutput, EnclaveError> {
        self.process_message_with_options(group_id_str, message_b64, None, None)
    }

    pub fn process_message_with_options(
        &mut self,
        group_id_str: &str,
        message_b64: &str,
        expected_member_keys: Option<&HashMap<String, String>>,
        seal_ctx: Option<&SnapshotSealContext<'_>>,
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

        let sender_device_id = strict_credential_device_id(processed.credential())?;
        let sender_signature_pk_b64 = match processed.sender() {
            Sender::Member(leaf_idx) => group
                .members()
                .find(|m| m.index == *leaf_idx)
                .map(|m| BASE64.encode(&m.signature_key)),
            _ => None,
        };

        if let Some(pins) = expected_member_keys {
            let Some(ref sig_pk_b64) = sender_signature_pk_b64 else {
                return Err(EnclaveError::InvalidPayload(
                    "OpenMLS message from non-member sender rejected when expected_member_keys pinning is active".into(),
                ));
            };
            let sender_member = OpenMlsMemberInfo {
                device_id: sender_device_id.clone(),
                signature_pk_b64: sig_pk_b64.clone(),
            };
            verify_members_against_pins(&[sender_member], pins, None)?;
        }

        let mut self_removed = false;
        let (kind, app_key_b64, epoch_secret_b64, plaintext_b64) = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if let Some(pins) = expected_member_keys {
                    for add_prop in staged.add_proposals() {
                        let kp = add_prop.add_proposal().key_package();
                        verify_key_packages_against_pins(std::slice::from_ref(kp), pins)?;
                    }
                    for upd_prop in staged.update_proposals() {
                        verify_leaf_node_against_pins(
                            upd_prop.update_proposal().leaf_node(),
                            pins,
                        )?;
                    }
                    if let Some(update_path_leaf) = staged.update_path_leaf_node() {
                        verify_leaf_node_against_pins(update_path_leaf, pins)?;
                    }
                }
                let is_self_removed = staged.self_removed();
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(|e| {
                        EnclaveError::InvalidPayload(format!("OpenMLS staged commit failed: {e}"))
                    })?;
                if is_self_removed || !group.is_active() {
                    self_removed = true;
                    ("self_removed".to_string(), None, None, None)
                } else {
                    let (ak, es) = Self::export_epoch_keys(&self.provider, group, group_id_str)?;
                    ("commit".to_string(), Some(ak), Some(es), None)
                }
            }
            ProcessedMessageContent::ApplicationMessage(app_msg) => {
                let mut pt = app_msg.into_bytes();
                let b64 = BASE64.encode(&pt);
                zeroize_with_fence(&mut pt);
                ("application".to_string(), None, None, Some(b64))
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                if let Some(pins) = expected_member_keys {
                    match proposal.proposal() {
                        Proposal::Add(add_prop) => {
                            verify_key_packages_against_pins(
                                std::slice::from_ref(add_prop.key_package()),
                                pins,
                            )?;
                        }
                        Proposal::Update(upd_prop) => {
                            verify_leaf_node_against_pins(upd_prop.leaf_node(), pins)?;
                        }
                        _ => {}
                    }
                }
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
        let (member_device_ids, members) = if self_removed {
            (Vec::new(), Vec::new())
        } else {
            group_members(group)?
        };

        if self_removed && let Some(mut evicted) = self.groups.remove(group_id_str) {
            let _ = evicted.delete(self.provider.storage());
        }

        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

        Ok(OpenMlsProcessedOutput {
            protocol: OPENMLS_PROTOCOL.to_string(),
            kind,
            group_id: group_id_str.to_string(),
            epoch,
            export_app_key_b64: app_key_b64,
            export_epoch_secret_b64: epoch_secret_b64,
            plaintext_b64,
            sender_device_id: Some(sender_device_id),
            sender_signature_pk_b64,
            member_device_ids,
            members,
            state_b64,
        })
    }

    pub fn encrypt_application(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        plaintext: &[u8],
    ) -> Result<OpenMlsEncryptedMessageOutput, EnclaveError> {
        self.encrypt_application_with_seal(device_id, group_id_str, plaintext, None)
    }

    pub fn encrypt_application_with_seal(
        &mut self,
        device_id: &str,
        group_id_str: &str,
        plaintext: &[u8],
        seal_ctx: Option<&SnapshotSealContext<'_>>,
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
        let state_b64 = self.export_snapshot_b64_with_seal(seal_ctx)?;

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
            let _ = strict_credential_device_id(kp.leaf_node().credential())?;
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

    /// Exports the 32-byte epoch-bound MLS secret dedicated to sealing/unsealing
    /// the hidden MLS Group Context Extension for `opaque_bucket_id`.
    pub fn export_hidden_context_secret(
        &self,
        group_id_str: &str,
        opaque_bucket_id: &str,
    ) -> Result<(Zeroizing<[u8; 32]>, u64), EnclaveError> {
        let bucket_id = opaque_bucket_id.trim();
        if bucket_id.is_empty() {
            return Err(EnclaveError::InvalidPayload(
                "opaque_bucket_id must not be empty".into(),
            ));
        }
        let group = self.groups.get(group_id_str).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!("OpenMLS group not found: {group_id_str}"))
        })?;
        let mut raw = group
            .export_secret(
                self.provider.crypto(),
                HIDDEN_CONTEXT_EXPORT_LABEL,
                bucket_id.as_bytes(),
                32,
            )
            .map_err(|e| {
                EnclaveError::InternalError(format!("OpenMLS hidden context export_secret: {e}"))
            })?;
        let mut key = Zeroizing::new([0u8; 32]);
        if raw.len() != 32 {
            zeroize_with_fence(&mut raw);
            return Err(EnclaveError::InternalError(
                "Unexpected hidden context export_secret length".into(),
            ));
        }
        key.copy_from_slice(&raw);
        zeroize_with_fence(&mut raw);
        Ok((key, group.epoch().as_u64()))
    }

    /// Seals `{name, avatar, members, roles}` strictly under the current MLS group
    /// export secret using XChaCha20-Poly1305 with the `EKHM01` prefix and AAD bound
    /// to `(opaque_bucket_id, epoch)`.
    pub fn seal_hidden_group_context(
        &self,
        group_id_str: &str,
        opaque_bucket_id: &str,
        context: &HiddenGroupContextPayload,
    ) -> Result<Vec<u8>, EnclaveError> {
        let (key, epoch) = self.export_hidden_context_secret(group_id_str, opaque_bucket_id)?;
        seal_hidden_group_context_with_secret(&key, opaque_bucket_id, epoch, context)
    }

    /// Unseals an `EKHM01`-prefixed encrypted MLS Group Context Extension using the
    /// current MLS group export secret and AAD bound to `(opaque_bucket_id, epoch)`.
    pub fn unseal_hidden_group_context(
        &self,
        group_id_str: &str,
        opaque_bucket_id: &str,
        sealed_bytes: &[u8],
    ) -> Result<HiddenGroupContextPayload, EnclaveError> {
        let (key, epoch) = self.export_hidden_context_secret(group_id_str, opaque_bucket_id)?;
        unseal_hidden_group_context_with_secret(&key, opaque_bucket_id, epoch, sealed_bytes)
    }

    /// Base64 wrapper around `seal_hidden_group_context`.
    pub fn seal_hidden_group_context_b64(
        &self,
        group_id_str: &str,
        opaque_bucket_id: &str,
        context: &HiddenGroupContextPayload,
    ) -> Result<String, EnclaveError> {
        let bytes = self.seal_hidden_group_context(group_id_str, opaque_bucket_id, context)?;
        Ok(BASE64.encode(&bytes))
    }

    /// Base64 wrapper around `unseal_hidden_group_context`.
    pub fn unseal_hidden_group_context_b64(
        &self,
        group_id_str: &str,
        opaque_bucket_id: &str,
        sealed_b64: &str,
    ) -> Result<HiddenGroupContextPayload, EnclaveError> {
        let bytes = BASE64
            .decode(sealed_b64.trim().as_bytes())
            .map_err(|_| EnclaveError::InvalidPayload("Invalid hidden group context base64".into()))?;
        self.unseal_hidden_group_context(group_id_str, opaque_bucket_id, &bytes)
    }
}

fn strict_credential_device_id(credential: &Credential) -> Result<String, EnclaveError> {
    let s = std::str::from_utf8(credential.serialized_content()).map_err(|_| {
        EnclaveError::InvalidPayload(
            "OpenMLS BasicCredential contains non-UTF-8 identity bytes".into(),
        )
    })?;
    if s.is_empty() {
        return Err(EnclaveError::InvalidPayload(
            "OpenMLS BasicCredential identity is empty".into(),
        ));
    }
    Ok(s.to_string())
}

fn group_members(group: &MlsGroup) -> Result<(Vec<String>, Vec<OpenMlsMemberInfo>), EnclaveError> {
    let mut ids = Vec::new();
    let mut infos = Vec::new();
    for m in group.members() {
        let device_id = strict_credential_device_id(&m.credential)?;
        let signature_pk_b64 = BASE64.encode(&m.signature_key);
        ids.push(device_id.clone());
        infos.push(OpenMlsMemberInfo {
            device_id,
            signature_pk_b64,
        });
    }
    Ok((ids, infos))
}

fn verify_leaf_node_against_pins(
    leaf_node: &LeafNode,
    expected: &HashMap<String, String>,
) -> Result<(), EnclaveError> {
    let device_id = strict_credential_device_id(leaf_node.credential())?;
    let actual_pk = leaf_node.signature_key().as_slice();
    let expected_b64 = expected.get(&device_id).ok_or_else(|| {
        EnclaveError::InvalidPayload(format!(
            "OpenMLS leaf node device_id '{device_id}' is not in pinned member keys"
        ))
    })?;
    let expected_pk = BASE64.decode(expected_b64.trim().as_bytes()).map_err(|_| {
        EnclaveError::InvalidPayload(format!(
            "Invalid base64 in pinned signature key for '{device_id}'"
        ))
    })?;
    if expected_pk.as_slice() != actual_pk {
        return Err(EnclaveError::InvalidPayload(format!(
            "OpenMLS leaf node signature_pk mismatch for device_id '{device_id}'"
        )));
    }
    Ok(())
}

fn verify_key_packages_against_pins(
    kps: &[KeyPackage],
    expected: &HashMap<String, String>,
) -> Result<(), EnclaveError> {
    for kp in kps {
        verify_leaf_node_against_pins(kp.leaf_node(), expected)?;
    }
    Ok(())
}

fn verify_members_against_pins(
    members: &[OpenMlsMemberInfo],
    expected: &HashMap<String, String>,
    skip_self: Option<&str>,
) -> Result<(), EnclaveError> {
    for member in members {
        if skip_self == Some(member.device_id.as_str()) && !expected.contains_key(&member.device_id)
        {
            continue;
        }
        let expected_b64 = expected.get(&member.device_id).ok_or_else(|| {
            EnclaveError::InvalidPayload(format!(
                "OpenMLS member '{}' is not in pinned member keys",
                member.device_id
            ))
        })?;
        let expected_pk = BASE64.decode(expected_b64.trim().as_bytes()).map_err(|_| {
            EnclaveError::InvalidPayload(format!(
                "Invalid base64 in pinned signature key for '{}'",
                member.device_id
            ))
        })?;
        let actual_pk = BASE64
            .decode(member.signature_pk_b64.trim().as_bytes())
            .map_err(|_| {
                EnclaveError::InternalError("Invalid base64 in member signature_pk_b64".into())
            })?;
        if expected_pk != actual_pk {
            return Err(EnclaveError::InvalidPayload(format!(
                "OpenMLS member signature_pk mismatch for device_id '{}'",
                member.device_id
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openmls_pq_group_lifecycle_welcome_pcs_removal_and_snapshot_restore() {
        let mut alice = OpenMlsEngine::new();
        let mut bob = OpenMlsEngine::new();
        let mut charlie = OpenMlsEngine::new();

        let alice_id = alice.init_identity("dev-alice", Some("pq"), None).unwrap();
        let bob_id = bob.init_identity("dev-bob", Some("pq"), None).unwrap();
        let charlie_id = charlie
            .init_identity("dev-charlie", Some("pq"), None)
            .unwrap();

        let created = alice
            .create_group(
                "dev-alice",
                "conv:pq-test",
                std::slice::from_ref(&bob_id.key_package_b64),
            )
            .unwrap();
        assert_eq!(created.protocol, OPENMLS_PROTOCOL);
        assert_eq!(
            created.ciphersuite,
            "MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519"
        );
        assert_eq!(created.epoch, 1);
        assert_eq!(created.members.len(), 2);
        assert!(created.members.iter().any(|m| {
            m.device_id == "dev-alice" && m.signature_pk_b64 == alice_id.signature_pk_b64
        }));
        assert!(created.members.iter().any(|m| {
            m.device_id == "dev-bob" && m.signature_pk_b64 == bob_id.signature_pk_b64
        }));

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
        assert_eq!(joined_bob.members.len(), 2);

        let enc = alice
            .encrypt_application("dev-alice", "conv:pq-test", b"hello post-quantum openmls")
            .unwrap();
        let dec = bob
            .process_message("conv:pq-test", &enc.message_b64)
            .unwrap();
        assert_eq!(dec.kind, "application");
        assert_eq!(dec.sender_device_id.as_deref(), Some("dev-alice"));
        assert_eq!(
            dec.sender_signature_pk_b64.as_deref(),
            Some(alice_id.signature_pk_b64.as_str())
        );
        assert_eq!(
            BASE64
                .decode(dec.plaintext_b64.as_deref().unwrap().as_bytes())
                .unwrap(),
            b"hello post-quantum openmls"
        );

        let added = alice
            .commit_roster(
                "dev-alice",
                "conv:pq-test",
                std::slice::from_ref(&charlie_id.key_package_b64),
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
                .decode(
                    dec_after_reload
                        .plaintext_b64
                        .as_deref()
                        .unwrap()
                        .as_bytes()
                )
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

    #[test]
    fn high14_high15_med17_regressions() {
        // HIGH-15: ciphersuite_name must never misreport classical suites as PQ
        assert_eq!(
            ciphersuite_name(Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519),
            "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"
        );
        assert_eq!(
            ciphersuite_name(Ciphersuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256),
            "MLS_128_DHKEMP256_AES128GCM_SHA256_P256"
        );
        assert_eq!(
            ciphersuite_name(PQ_CIPHERSUITE),
            "MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519"
        );

        // HIGH-15: Classical snapshot downgrade rejected when PQ is requested
        let mut classical = OpenMlsEngine::new();
        let classical_id = classical
            .init_identity("dev-classical", Some("classical"), None)
            .unwrap();
        assert_eq!(
            classical_id.ciphersuite,
            "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519"
        );
        let mut pq_target = OpenMlsEngine::new();
        assert!(
            pq_target
                .import_snapshot_b64(&classical_id.state_b64)
                .is_err(),
            "PQ-default import must reject classical snapshot"
        );
        assert!(
            pq_target
                .init_identity("dev-classical", Some("pq"), Some(&classical_id.state_b64))
                .is_err(),
            "init_identity(pq) must reject classical snapshot downgrade"
        );
        // Existing classical identity cannot be silently kept when PQ is requested
        assert!(
            classical
                .init_identity("dev-classical", Some("pq"), None)
                .is_err(),
            "init_identity(pq) must reject existing classical identity"
        );

        // HIGH-15: Sealed snapshot roundtrip and locked/wrong-key rejection
        let seal_key = [0xA5u8; 32];
        let seal_ctx = SnapshotSealContext {
            key: &seal_key,
            aad: b"elektrine:openmls-state:v1:test",
        };
        let mut sealed_eng = OpenMlsEngine::new();
        let sealed_id = sealed_eng
            .init_identity_with_seal("dev-sealed", Some("pq"), None, Some(&seal_ctx))
            .unwrap();
        assert!(is_sealed_snapshot_b64(&sealed_id.state_b64));
        let mut target = OpenMlsEngine::new();
        assert!(
            matches!(
                target.import_snapshot_b64_with_options(&sealed_id.state_b64, false, None),
                Err(EnclaveError::EnclaveLocked)
            ),
            "importing sealed snapshot while locked must fail with EnclaveLocked"
        );
        let wrong_key = [0x5Au8; 32];
        let wrong_ctx = SnapshotSealContext {
            key: &wrong_key,
            aad: b"elektrine:openmls-state:v1:test",
        };
        assert!(
            target
                .import_snapshot_b64_with_options(&sealed_id.state_b64, false, Some(&wrong_ctx))
                .is_err()
        );
        target
            .import_snapshot_b64_with_options(&sealed_id.state_b64, false, Some(&seal_ctx))
            .expect("sealed snapshot must unseal with matching context");

        // HIGH-14: Invalid UTF-8 BasicCredential is rejected strictly
        let bad_cred = Credential::from(BasicCredential::new(vec![0xFF, 0xFE, 0xFD]));
        assert!(strict_credential_device_id(&bad_cred).is_err());

        // HIGH-14: Unmatched remove_device_ids still forces self-update instead of failing
        let mut alice = OpenMlsEngine::new();
        let mut bob = OpenMlsEngine::new();
        let alice_id = alice.init_identity("dev-a", Some("pq"), None).unwrap();
        let bob_id = bob.init_identity("dev-b", Some("pq"), None).unwrap();
        let created = alice
            .create_group(
                "dev-a",
                "conv:unmatched-rm",
                std::slice::from_ref(&bob_id.key_package_b64),
            )
            .unwrap();
        let _ = bob
            .join_welcome(
                created.welcome_b64.as_deref().unwrap(),
                Some("conv:unmatched-rm"),
                false,
            )
            .unwrap();
        let updated = alice
            .commit_roster_with_options(
                "dev-a",
                "conv:unmatched-rm",
                &[],
                &["nonexistent-device".to_string()],
                false,
            )
            .expect("unmatched remove_device_ids must trigger force_self_update");
        assert_eq!(updated.epoch, 2);
        let bob_upd = bob
            .process_message("conv:unmatched-rm", updated.commit_b64.as_deref().unwrap())
            .unwrap();
        assert_eq!(bob_upd.epoch, 2);
        assert_eq!(
            bob_upd.sender_signature_pk_b64.as_deref(),
            Some(alice_id.signature_pk_b64.as_str())
        );

        // HIGH-14: Pinned expected_member_keys rejects spoofed signature_pk
        let mut mallory = OpenMlsEngine::new();
        let mallory_spoof = mallory.init_identity("dev-b", Some("pq"), None).unwrap();
        let mut pins = HashMap::new();
        pins.insert("dev-b".to_string(), bob_id.signature_pk_b64.clone());
        let mut fresh_alice = OpenMlsEngine::new();
        let _ = fresh_alice
            .init_identity("dev-a", Some("pq"), None)
            .unwrap();
        assert!(
            fresh_alice
                .create_group_with_options(
                    "dev-a",
                    "conv:pin-check",
                    std::slice::from_ref(&mallory_spoof.key_package_b64),
                    Some(&pins),
                    None,
                )
                .is_err(),
            "pinned member key check must reject spoofed KeyPackage with mismatched signature_pk"
        );

        // MED-17: Two-phase stage_commit -> clear_pending_commit -> stage_commit -> merge_pending_commit
        let staged = alice
            .stage_commit_roster("dev-a", "conv:unmatched-rm", &[], &[], true, None, None)
            .unwrap();
        assert!(staged.pending);
        assert_eq!(staged.epoch, 2, "epoch must not advance until merge");
        let cleared = alice.clear_pending_commit("conv:unmatched-rm").unwrap();
        assert!(cleared.cleared);
        assert_eq!(cleared.epoch, 2);

        let staged2 = alice
            .stage_commit_roster("dev-a", "conv:unmatched-rm", &[], &[], true, None, None)
            .unwrap();
        let merged = alice.merge_pending_commit("conv:unmatched-rm").unwrap();
        assert_eq!(merged.epoch, 3);
        let bob_e3 = bob
            .process_message("conv:unmatched-rm", &staged2.commit_b64)
            .unwrap();
        assert_eq!(bob_e3.epoch, 3);
        assert_eq!(
            bob_e3.export_app_key_b64.as_deref(),
            Some(merged.export_app_key_b64.as_str())
        );

        // MED-17: Self-removal cleans up group state so member can cleanly re-join via Welcome
        let evict_bob = alice
            .commit_roster("dev-a", "conv:unmatched-rm", &[], &["dev-b".to_string()])
            .unwrap();
        let bob_evicted = bob
            .process_message(
                "conv:unmatched-rm",
                evict_bob.commit_b64.as_deref().unwrap(),
            )
            .unwrap();
        assert_eq!(bob_evicted.kind, "self_removed");
        assert!(!bob.has_group("conv:unmatched-rm"));

        // Re-add Bob cleanly with a fresh KeyPackage
        let bob_kp2 = bob.generate_key_package("dev-b").unwrap();
        let readd = alice
            .commit_roster(
                "dev-a",
                "conv:unmatched-rm",
                std::slice::from_ref(&bob_kp2.key_package_b64),
                &[],
            )
            .unwrap();
        let bob_rejoined = bob
            .join_welcome(
                readd.welcome_b64.as_deref().unwrap(),
                Some("conv:unmatched-rm"),
                false,
            )
            .expect("evicted member must be able to re-join same group cleanly");
        assert_eq!(bob_rejoined.export_app_key_b64, readd.export_app_key_b64);
    }

    #[test]
    fn unsealed_plaintext_snapshot_rejected_when_seal_ctx_is_active() {
        let mut plain_eng = OpenMlsEngine::new();
        let plain_id = plain_eng
            .init_identity("dev-unsealed", Some("pq"), None)
            .unwrap();
        assert!(!is_sealed_snapshot_b64(&plain_id.state_b64));

        let seal_key = [0xC3u8; 32];
        let seal_ctx = SnapshotSealContext {
            key: &seal_key,
            aad: b"elektrine:openmls-state:v1:acct-a",
        };
        let mut target = OpenMlsEngine::new();
        let err = target
            .import_snapshot_b64_with_options(&plain_id.state_b64, false, Some(&seal_ctx))
            .expect_err("unsealed plaintext snapshot must be rejected when seal_ctx is active");
        assert!(
            err.to_string().contains("unsealed plaintext"),
            "unexpected error: {err}"
        );

        let init_err = target
            .init_identity_with_seal(
                "dev-unsealed",
                Some("pq"),
                Some(&plain_id.state_b64),
                Some(&seal_ctx),
            )
            .expect_err("init_identity_with_seal must reject unsealed plaintext snapshot");
        assert!(init_err.to_string().contains("unsealed plaintext"));
    }

    #[test]
    fn expected_member_keys_blocks_update_proposal_updatepath_standalone_proposals_and_non_member()
    {
        let mut alice = OpenMlsEngine::new();
        let mut bob = OpenMlsEngine::new();
        let mut charlie = OpenMlsEngine::new();
        let mut mallory = OpenMlsEngine::new();

        let alice_id = alice.init_identity("dev-alice", Some("pq"), None).unwrap();
        let bob_id = bob.init_identity("dev-bob", Some("pq"), None).unwrap();
        let charlie_id = charlie
            .init_identity("dev-charlie", Some("pq"), None)
            .unwrap();
        let mallory_spoof_charlie = mallory
            .init_identity("dev-charlie", Some("pq"), None)
            .unwrap();

        let created = alice
            .create_group(
                "dev-alice",
                "conv:pin-hardening",
                std::slice::from_ref(&bob_id.key_package_b64),
            )
            .unwrap();
        let _ = bob
            .join_welcome(
                created.welcome_b64.as_deref().unwrap(),
                Some("conv:pin-hardening"),
                false,
            )
            .unwrap();

        let mut pins = HashMap::new();
        pins.insert("dev-alice".to_string(), alice_id.signature_pk_b64.clone());
        pins.insert("dev-bob".to_string(), bob_id.signature_pk_b64.clone());
        pins.insert(
            "dev-charlie".to_string(),
            charlie_id.signature_pk_b64.clone(),
        );

        // 1. Standalone Add proposal with spoofed KeyPackage must be rejected before storing.
        let spoof_kps = alice
            .decode_key_packages(std::slice::from_ref(&mallory_spoof_charlie.key_package_b64))
            .unwrap();
        let add_prop_b64 = {
            let id = alice.identities.get("dev-alice").unwrap();
            let grp = alice.groups.get_mut("conv:pin-hardening").unwrap();
            let (msg_out, _ref) = grp
                .propose_add_member(&alice.provider, &id.signer, &spoof_kps[0])
                .unwrap();
            BASE64.encode(&msg_out.tls_serialize_detached().unwrap())
        };
        assert!(
            bob.process_message_with_options(
                "conv:pin-hardening",
                &add_prop_b64,
                Some(&pins),
                None
            )
            .is_err(),
            "standalone Add proposal with unpinned signature_pk must be rejected"
        );
        assert_eq!(
            bob.groups
                .get("conv:pin-hardening")
                .unwrap()
                .pending_proposals()
                .count(),
            0,
            "rejected standalone Add proposal must not be stored"
        );
        // Clear Alice's pending proposal so subsequent tests start cleanly at epoch 1.
        alice
            .groups
            .get_mut("conv:pin-hardening")
            .unwrap()
            .clear_pending_proposals(alice.provider.storage())
            .unwrap();

        // 2. Standalone Update proposal rotating Alice's signature key to an unpinned key.
        let rogue_signer = SignatureKeyPair::new(PQ_CIPHERSUITE.signature_algorithm()).unwrap();
        let rogue_cred = CredentialWithKey {
            credential: BasicCredential::new(b"dev-alice".to_vec()).into(),
            signature_key: rogue_signer.public().into(),
        };
        let upd_prop_b64 = {
            let id = alice.identities.get("dev-alice").unwrap();
            let grp = alice.groups.get_mut("conv:pin-hardening").unwrap();
            let (msg_out, _ref) = grp
                .propose_self_update_with_new_signer(
                    &alice.provider,
                    &id.signer,
                    openmls::credentials::NewSignerBundle {
                        signer: &rogue_signer,
                        credential_with_key: rogue_cred.clone(),
                    },
                    LeafNodeParameters::default(),
                )
                .unwrap();
            BASE64.encode(&msg_out.tls_serialize_detached().unwrap())
        };
        assert!(
            bob.process_message_with_options(
                "conv:pin-hardening",
                &upd_prop_b64,
                Some(&pins),
                None
            )
            .is_err(),
            "standalone Update proposal swapping signature_pk must be rejected"
        );
        assert_eq!(
            bob.groups
                .get("conv:pin-hardening")
                .unwrap()
                .pending_proposals()
                .count(),
            0,
            "rejected standalone Update proposal must not be stored"
        );

        // 3. StagedCommit containing a queued Update proposal with unpinned key must be rejected
        //    before merge_staged_commit (group epoch must stay unchanged).
        //    Per RFC 9420, a committer cannot commit their own Update proposal, so Charlie commits
        //    Alice's rogue Update proposal in a 3-member group and Bob verifies pins on the Commit.
        let mut alice3 = OpenMlsEngine::new();
        let mut bob3 = OpenMlsEngine::new();
        let mut charlie3 = OpenMlsEngine::new();
        let a3_id = alice3.init_identity("dev-alice", Some("pq"), None).unwrap();
        let b3_id = bob3.init_identity("dev-bob", Some("pq"), None).unwrap();
        let c3_id = charlie3
            .init_identity("dev-charlie", Some("pq"), None)
            .unwrap();
        let created3 = alice3
            .create_group(
                "dev-alice",
                "conv:pin-upd-commit",
                &[b3_id.key_package_b64.clone(), c3_id.key_package_b64.clone()],
            )
            .unwrap();
        let _ = bob3
            .join_welcome(
                created3.welcome_b64.as_deref().unwrap(),
                Some("conv:pin-upd-commit"),
                false,
            )
            .unwrap();
        let _ = charlie3
            .join_welcome(
                created3.welcome_b64.as_deref().unwrap(),
                Some("conv:pin-upd-commit"),
                false,
            )
            .unwrap();
        let mut pins3 = HashMap::new();
        pins3.insert("dev-alice".to_string(), a3_id.signature_pk_b64.clone());
        pins3.insert("dev-bob".to_string(), b3_id.signature_pk_b64.clone());
        pins3.insert("dev-charlie".to_string(), c3_id.signature_pk_b64.clone());

        let rogue3_upd_b64 = {
            let id = alice3.identities.get("dev-alice").unwrap();
            let grp = alice3.groups.get_mut("conv:pin-upd-commit").unwrap();
            let (msg_out, _ref) = grp
                .propose_self_update_with_new_signer(
                    &alice3.provider,
                    &id.signer,
                    openmls::credentials::NewSignerBundle {
                        signer: &rogue_signer,
                        credential_with_key: rogue_cred.clone(),
                    },
                    LeafNodeParameters::default(),
                )
                .unwrap();
            BASE64.encode(&msg_out.tls_serialize_detached().unwrap())
        };
        let _ = charlie3
            .process_message("conv:pin-upd-commit", &rogue3_upd_b64)
            .unwrap();
        let _ = bob3
            .process_message("conv:pin-upd-commit", &rogue3_upd_b64)
            .unwrap();
        let charlie_commit_b64 = {
            let id = charlie3.identities.get("dev-charlie").unwrap();
            let grp = charlie3.groups.get_mut("conv:pin-upd-commit").unwrap();
            let (commit_msg, _, _) = grp
                .commit_to_pending_proposals(&charlie3.provider, &id.signer)
                .unwrap();
            BASE64.encode(&commit_msg.tls_serialize_detached().unwrap())
        };
        let upd_commit_err = bob3
            .process_message_with_options(
                "conv:pin-upd-commit",
                &charlie_commit_b64,
                Some(&pins3),
                None,
            )
            .expect_err(
                "commit containing Update proposal with unpinned signature_pk must be rejected",
            );
        assert!(
            upd_commit_err.to_string().contains("signature_pk mismatch"),
            "unexpected error: {upd_commit_err}"
        );
        assert_eq!(
            bob3.groups
                .get("conv:pin-upd-commit")
                .unwrap()
                .epoch()
                .as_u64(),
            1,
            "rejected Update-proposal commit must not mutate group epoch"
        );
        // Clear Alice's pending proposal from step 2 on the 2-member group before step 4.
        alice
            .groups
            .get_mut("conv:pin-hardening")
            .unwrap()
            .clear_pending_proposals(alice.provider.storage())
            .unwrap();

        // 4. UpdatePath commit rotating Alice's signature key directly in the commit's UpdatePath
        //    must be rejected before merge_staged_commit (group epoch must stay at 1).
        let update_path_commit_b64 = {
            let id = alice.identities.get("dev-alice").unwrap();
            let grp = alice.groups.get_mut("conv:pin-hardening").unwrap();
            let bundle = grp
                .self_update_with_new_signer(
                    &alice.provider,
                    &id.signer,
                    openmls::credentials::NewSignerBundle {
                        signer: &rogue_signer,
                        credential_with_key: rogue_cred,
                    },
                    LeafNodeParameters::default(),
                )
                .unwrap();
            let (commit_msg, _, _) = bundle.into_contents();
            grp.clear_pending_commit(alice.provider.storage()).unwrap();
            BASE64.encode(&commit_msg.tls_serialize_detached().unwrap())
        };
        assert!(
            bob.process_message_with_options(
                "conv:pin-hardening",
                &update_path_commit_b64,
                Some(&pins),
                None
            )
            .is_err(),
            "UpdatePath commit rotating signature_pk to unpinned key must be rejected"
        );
        assert_eq!(
            bob.groups
                .get("conv:pin-hardening")
                .unwrap()
                .epoch()
                .as_u64(),
            1,
            "rejected UpdatePath commit must not mutate group epoch"
        );

        // 5. Non-Sender::Member message (External JoinProposal with Sender::NewMemberProposal)
        //    must fail closed when expected_member_keys is active.
        let ext_join_b64 = {
            let c_id = charlie.identities.get("dev-charlie").unwrap();
            let c_kp = charlie
                .decode_key_packages(std::slice::from_ref(&charlie_id.key_package_b64))
                .unwrap()
                .pop()
                .unwrap();
            let msg_out = JoinProposal::new::<openmls_rust_crypto::MemoryStorage>(
                c_kp,
                GroupId::from_slice(b"conv:pin-hardening"),
                GroupEpoch::from(1),
                &c_id.signer,
            )
            .unwrap();
            BASE64.encode(&msg_out.tls_serialize_detached().unwrap())
        };
        let ext_err = bob
            .process_message_with_options("conv:pin-hardening", &ext_join_b64, Some(&pins), None)
            .expect_err("non-Sender::Member message must fail closed when pins are active");
        assert!(
            ext_err.to_string().contains("non-member sender"),
            "expected non-member sender pin error, got: {ext_err}"
        );
    }

    #[test]
    fn hidden_group_context_seal_unseal_aad_binding_and_pcs_epoch_isolation() {
        let mut alice = OpenMlsEngine::new();
        let mut bob = OpenMlsEngine::new();
        let mut charlie = OpenMlsEngine::new();

        let alice_id = alice
            .init_identity("dev-hm-alice", Some("pq"), None)
            .unwrap();
        let bob_id = bob.init_identity("dev-hm-bob", Some("pq"), None).unwrap();
        let charlie_id = charlie
            .init_identity("dev-hm-charlie", Some("pq"), None)
            .unwrap();

        let bucket_id = "0123456789abcdef0123456789abcdef";
        let group_id = format!("hidden:{bucket_id}");

        let created = alice
            .create_group(
                "dev-hm-alice",
                &group_id,
                &[bob_id.key_package_b64.clone(), charlie_id.key_package_b64.clone()],
            )
            .unwrap();
        assert_eq!(created.epoch, 1);

        bob.join_welcome(
            created.welcome_b64.as_deref().unwrap(),
            Some(&group_id),
            false,
        )
        .unwrap();
        charlie
            .join_welcome(
                created.welcome_b64.as_deref().unwrap(),
                Some(&group_id),
                false,
            )
            .unwrap();

        let mut roles = HashMap::new();
        roles.insert("dev-hm-alice".to_string(), "admin".to_string());
        roles.insert("dev-hm-bob".to_string(), "member".to_string());
        roles.insert("dev-hm-charlie".to_string(), "member".to_string());

        let ctx_v1 = HiddenGroupContextPayload {
            name: "Zero-Roster Ops".to_string(),
            avatar: Some("https://cdn.example/avatar.webp".to_string()),
            members: vec![
                HiddenGroupMember {
                    device_id: "dev-hm-alice".to_string(),
                    display_name: Some("Alice".to_string()),
                    signature_pk_b64: Some(alice_id.signature_pk_b64.clone()),
                },
                HiddenGroupMember {
                    device_id: "dev-hm-bob".to_string(),
                    display_name: Some("Bob".to_string()),
                    signature_pk_b64: Some(bob_id.signature_pk_b64.clone()),
                },
                HiddenGroupMember {
                    device_id: "dev-hm-charlie".to_string(),
                    display_name: Some("Charlie".to_string()),
                    signature_pk_b64: Some(charlie_id.signature_pk_b64.clone()),
                },
            ],
            roles,
        };

        let sealed_v1 = alice
            .seal_hidden_group_context(&group_id, bucket_id, &ctx_v1)
            .unwrap();
        assert!(
            sealed_v1.starts_with(HIDDEN_GROUP_CONTEXT_MAGIC),
            "sealed hidden context must start with EKHM01 prefix"
        );
        // Must not leak plaintext metadata in ciphertext bytes
        assert!(
            !sealed_v1
                .windows(b"Zero-Roster Ops".len())
                .any(|w| w == b"Zero-Roster Ops")
        );

        let unsealed_bob = bob
            .unseal_hidden_group_context(&group_id, bucket_id, &sealed_v1)
            .unwrap();
        assert_eq!(unsealed_bob, ctx_v1);

        let sealed_b64 = alice
            .seal_hidden_group_context_b64(&group_id, bucket_id, &ctx_v1)
            .unwrap();
        let unsealed_b64 = bob
            .unseal_hidden_group_context_b64(&group_id, bucket_id, &sealed_b64)
            .unwrap();
        assert_eq!(unsealed_b64, ctx_v1);

        // Wrong opaque_bucket_id fails both export secret context and AAD binding
        assert!(
            bob.unseal_hidden_group_context(
                &group_id,
                "fedcba9876543210fedcba9876543210",
                &sealed_v1
            )
            .is_err()
        );

        // Wrong prefix fails
        let mut bad_prefix = sealed_v1.clone();
        bad_prefix[0] ^= 0xFF;
        assert!(
            bob.unseal_hidden_group_context(&group_id, bucket_id, &bad_prefix)
                .is_err()
        );

        // Tampered ciphertext/tag fails authentication
        let mut tampered = sealed_v1.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            bob.unseal_hidden_group_context(&group_id, bucket_id, &tampered)
                .is_err()
        );

        // Remove Charlie (advancing epoch 1 -> 2): Post-Compromise Security isolates new context
        let removed = alice
            .commit_roster(
                "dev-hm-alice",
                &group_id,
                &[],
                &["dev-hm-charlie".to_string()],
            )
            .unwrap();
        assert_eq!(removed.epoch, 2);
        let bob_e2 = bob
            .process_message(&group_id, removed.commit_b64.as_deref().unwrap())
            .unwrap();
        assert_eq!(bob_e2.epoch, 2);

        let mut ctx_v2 = ctx_v1.clone();
        ctx_v2.name = "Zero-Roster Ops (Post-Removal)".to_string();
        ctx_v2.members.retain(|m| m.device_id != "dev-hm-charlie");
        ctx_v2.roles.remove("dev-hm-charlie");

        let sealed_v2 = alice
            .seal_hidden_group_context(&group_id, bucket_id, &ctx_v2)
            .unwrap();
        assert_eq!(
            bob.unseal_hidden_group_context(&group_id, bucket_id, &sealed_v2)
                .unwrap(),
            ctx_v2
        );
        // Evicted Charlie (stuck at epoch 1) cannot unseal epoch-2 group context
        assert!(
            charlie
                .unseal_hidden_group_context(&group_id, bucket_id, &sealed_v2)
                .is_err()
        );
        // Replaying epoch-1 context into epoch 2 fails both export key and AAD epoch check
        assert!(
            bob.unseal_hidden_group_context(&group_id, bucket_id, &sealed_v1)
                .is_err()
        );

        // Direct AAD mismatch check under identical secret key
        let fixed_key = [0x42u8; 32];
        let direct_sealed =
            seal_hidden_group_context_with_secret(&fixed_key, bucket_id, 7, &ctx_v2).unwrap();
        assert_eq!(
            unseal_hidden_group_context_with_secret(&fixed_key, bucket_id, 7, &direct_sealed)
                .unwrap(),
            ctx_v2
        );
        assert!(
            unseal_hidden_group_context_with_secret(&fixed_key, bucket_id, 8, &direct_sealed)
                .is_err(),
            "epoch mismatch in AAD must fail authentication even with identical key"
        );
        assert!(
            unseal_hidden_group_context_with_secret(
                &fixed_key,
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                7,
                &direct_sealed
            )
            .is_err(),
            "bucket_id mismatch in AAD must fail authentication even with identical key"
        );

        // Cross-language JS (hidden_mls_rooms.js) -> Rust (elektrine-wasm) EKHM01 vector
        let js_sealed_b64 = "RUtITTAxEBESExQVFhcYGRobHB0eHyAhIiMkJSYnMst8QzwzE+aArbxvxOinRrbylUKpr0GYiHU6dAeIzTVei2Zheh4m1Jokrejz9QI8hx6mNykRQEvZc4Xy6aXcQwCaUXmwD+hvALAVfZEk9A7VKsVtrUwL7lAS/CL6HQdQ+xhsO/VSsbtlRbBtyOC1JxgRWy4qzjZQO8z7x6jQlJ6aiQfMcdyJ/U//MwhjPk9JECGy0Bcc2SnKO2CMMQplX7u5A5e6fE3yODPb1oA=";
        let js_sealed_bytes = BASE64.decode(js_sealed_b64.as_bytes()).unwrap();
        let unsealed_from_js =
            unseal_hidden_group_context_with_secret(&fixed_key, bucket_id, 7, &js_sealed_bytes)
                .expect("Rust must unseal JS-produced EKHM01 encrypted group context bit-for-bit");
        assert_eq!(unsealed_from_js.name, "Zero-Roster Ops");
        assert_eq!(
            unsealed_from_js.avatar.as_deref(),
            Some("https://cdn.example/room.png")
        );
        assert_eq!(unsealed_from_js.members.len(), 1);
        assert_eq!(unsealed_from_js.members[0].device_id, "dev-alice");
        assert_eq!(
            unsealed_from_js.roles.get("dev-alice").map(String::as_str),
            Some("admin")
        );
    }
}
