use core::sync::atomic::{Ordering, compiler_fence};
use std::collections::HashMap;

use crate::WorkerError;
use crate::crypto_bridge::format_uuid;
use crate::openmls_engine::OpenMlsEngine;
use crate::validate_mailbox_kind;
use elektrine_core::{
    CustodyMode, HybridSecretKeyBundle, KeyEpoch, MasterVaultKey, PrivacyPassChallenge,
    VaultDomain, VoprfClientBlindState, VoucherBlindingState, Zeroizing, unseal_mailbox_hybrid_v4,
    unseal_mailbox_hybrid_v4_with_raw_keys, zeroize_with_fence,
};
use serde::{Deserialize, Serialize};

pub type WasmWorkerSession = WorkerSession;

pub const MAX_IMPORTED_MAILBOX_HYBRID_KEYS: usize = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionStatusDto {
    pub locked: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub account_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custody: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_epoch: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime_ms: Option<i64>,
    pub auto_lock_timeout_ms: u64,
    pub current_time_ms: i64,
}

pub struct UnlockedSession {
    pub account_uuid: [u8; 16],
    pub account_id_label: Option<String>,
    pub has_explicit_account: bool,
    pub custody_mode: CustodyMode,
    pub mvk: MasterVaultKey,
    pub active_epoch: KeyEpoch,
    pub epoch_kem_cache: HashMap<u8, HybridSecretKeyBundle>,
    pub unlocked_at_ms: i64,
    pub last_activity_ms: i64,
}

impl Drop for UnlockedSession {
    fn drop(&mut self) {
        self.epoch_kem_cache.clear();
        zeroize_with_fence(&mut self.account_uuid);
        if let Some(ref mut label) = self.account_id_label {
            crate::openmls_engine::zeroize_string(label);
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl UnlockedSession {
    pub fn get_or_derive_epoch_sk(
        &mut self,
        epoch: KeyEpoch,
    ) -> Result<&HybridSecretKeyBundle, WorkerError> {
        let key = epoch.as_u8();
        if !self.epoch_kem_cache.contains_key(&key) {
            let (_pk, sk) = self
                .mvk
                .derive_epoch_kem_keypair(epoch)
                .map_err(WorkerError::from)?;
            self.epoch_kem_cache.insert(key, sk);
        }
        Ok(self
            .epoch_kem_cache
            .get(&key)
            .expect("inserted epoch keypair"))
    }

    pub fn derive_openmls_state_seal_key(&self) -> (Zeroizing<[u8; 32]>, Vec<u8>) {
        let chat_sub = self.mvk.derive_subkey(VaultDomain::Chat);
        let key = Zeroizing::new(blake3::derive_key(
            "elektrine:openmls-state-seal-v1",
            chat_sub.as_bytes(),
        ));
        let mut aad = Vec::with_capacity(27 + 16);
        aad.extend_from_slice(b"elektrine:openmls-state:v1:");
        aad.extend_from_slice(&self.account_uuid);
        (key, aad)
    }
}

pub enum WorkerSessionState {
    Locked,
    Unlocked(UnlockedSession),
}

const MAX_PENDING_BLINDING_STATES: usize = 64;
const BLINDING_STATE_TTL_MS: i64 = 5 * 60 * 1000;

pub type RsaTokenBlindingState = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>, [u8; 32]);
type RsaTokenBlindingEntry = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>, [u8; 32], i64);
type VoucherBlindingEntry = (VoucherBlindingState, PrivacyPassChallenge, [u8; 32], i64);

pub struct WorkerSession {
    pub state: WorkerSessionState,
    pub blinding_states: HashMap<String, VoucherBlindingEntry>,
    pub voprf_blinding_states: HashMap<String, (VoprfClientBlindState, Zeroizing<Vec<u8>>, i64)>,
    pub rsa_token_blinding_states: HashMap<String, RsaTokenBlindingEntry>,
    pub imported_mailbox_hybrid_keys: HashMap<(String, String, u8), HybridSecretKeyBundle>,
    pub imported_keys_last_activity_ms: HashMap<(String, String, u8), i64>,
    pub openmls: Option<OpenMlsEngine>,
    pub openmls_last_activity_ms: Option<i64>,
    pub auto_lock_timeout_ms: u64,
}

impl Default for WorkerSession {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for WorkerSession {
    fn drop(&mut self) {
        self.lock();
    }
}

impl WorkerSession {
    pub fn new() -> Self {
        Self {
            state: WorkerSessionState::Locked,
            blinding_states: HashMap::new(),
            voprf_blinding_states: HashMap::new(),
            rsa_token_blinding_states: HashMap::new(),
            imported_mailbox_hybrid_keys: HashMap::new(),
            imported_keys_last_activity_ms: HashMap::new(),
            openmls: None,
            openmls_last_activity_ms: None,
            auto_lock_timeout_ms: 15 * 60 * 1000,
        }
    }

    pub fn openmls_mut(&mut self, now_ms: i64) -> &mut OpenMlsEngine {
        self.openmls_last_activity_ms = Some(now_ms);
        self.openmls.get_or_insert_with(OpenMlsEngine::new)
    }

    pub fn openmls_state_seal_material(&self) -> Option<(Zeroizing<[u8; 32]>, Vec<u8>)> {
        match &self.state {
            WorkerSessionState::Unlocked(session) => Some(session.derive_openmls_state_seal_key()),
            WorkerSessionState::Locked => None,
        }
    }

    pub fn is_locked(&self) -> bool {
        matches!(self.state, WorkerSessionState::Locked)
    }

    fn clear_blinding_states(&mut self) {
        self.blinding_states.clear();
        for (_, (_st, mut input, _ts)) in self.voprf_blinding_states.drain() {
            zeroize_with_fence(&mut *input);
        }
        for (_, (mut r_inv, mut em, mut fp, _ts)) in self.rsa_token_blinding_states.drain() {
            zeroize_with_fence(&mut *r_inv);
            zeroize_with_fence(&mut *em);
            zeroize_with_fence(&mut fp);
        }
    }

    pub fn lock(&mut self) {
        if let WorkerSessionState::Unlocked(mut session) =
            std::mem::replace(&mut self.state, WorkerSessionState::Locked)
        {
            session.epoch_kem_cache.clear();
            zeroize_with_fence(&mut session.account_uuid);
            compiler_fence(Ordering::SeqCst);
        }
        self.clear_blinding_states();
        self.imported_mailbox_hybrid_keys.clear();
        self.imported_keys_last_activity_ms.clear();
        if let Some(mut om) = self.openmls.take() {
            om.zeroize_and_clear();
        }
        self.openmls_last_activity_ms = None;
    }

    pub fn check_auto_lock(&mut self, now_ms: i64) -> bool {
        let mut cleared_any = false;
        let timeout_ms = self.auto_lock_timeout_ms as i64;
        if let WorkerSessionState::Unlocked(ref session) = self.state
            && now_ms.saturating_sub(session.last_activity_ms) > timeout_ms
        {
            self.lock();
            cleared_any = true;
        }
        let expired_scopes: Vec<(String, String, u8)> = self
            .imported_keys_last_activity_ms
            .iter()
            .filter_map(|(k, last_ms)| {
                if now_ms.saturating_sub(*last_ms) > timeout_ms {
                    Some(k.clone())
                } else {
                    None
                }
            })
            .collect();
        if !expired_scopes.is_empty() {
            for scope_key in expired_scopes {
                self.imported_mailbox_hybrid_keys.remove(&scope_key);
                self.imported_keys_last_activity_ms.remove(&scope_key);
            }
            cleared_any = true;
        }
        if let Some(last_om_ms) = self.openmls_last_activity_ms
            && now_ms.saturating_sub(last_om_ms) > timeout_ms
        {
            if let Some(mut om) = self.openmls.take() {
                om.zeroize_and_clear();
            }
            self.openmls_last_activity_ms = None;
            cleared_any = true;
        }
        let before = self.blinding_states.len()
            + self.voprf_blinding_states.len()
            + self.rsa_token_blinding_states.len();
        self.blinding_states
            .retain(|_, (_, _, _, ts)| now_ms.saturating_sub(*ts) <= BLINDING_STATE_TTL_MS);
        self.voprf_blinding_states
            .retain(|_, (_, _, ts)| now_ms.saturating_sub(*ts) <= BLINDING_STATE_TTL_MS);
        self.rsa_token_blinding_states
            .retain(|_, (_, _, _, ts)| now_ms.saturating_sub(*ts) <= BLINDING_STATE_TTL_MS);
        let after = self.blinding_states.len()
            + self.voprf_blinding_states.len()
            + self.rsa_token_blinding_states.len();
        if after < before {
            cleared_any = true;
        }
        cleared_any
    }

    pub fn touch(&mut self, now_ms: i64) {
        if let WorkerSessionState::Unlocked(ref mut session) = self.state {
            session.last_activity_ms = now_ms;
        }
    }

    pub fn set_auto_lock_timeout_ms(&mut self, timeout_ms: u64) {
        self.auto_lock_timeout_ms = timeout_ms;
    }

    pub fn status(&self, now_ms: i64) -> SessionStatusDto {
        match &self.state {
            WorkerSessionState::Locked => SessionStatusDto {
                locked: true,
                account_uuid: None,
                custody: None,
                active_epoch: None,
                uptime_ms: None,
                auto_lock_timeout_ms: self.auto_lock_timeout_ms,
                current_time_ms: now_ms,
            },
            WorkerSessionState::Unlocked(session) => {
                let custody_str = match session.custody_mode {
                    CustodyMode::StandardKms => "Mode0",
                    CustodyMode::SovereignZeroKnowledge => "Mode1",
                };
                SessionStatusDto {
                    locked: false,
                    account_uuid: Some(format_uuid(&session.account_uuid)),
                    custody: Some(custody_str.to_string()),
                    active_epoch: Some(session.active_epoch.as_u8()),
                    uptime_ms: Some(now_ms.saturating_sub(session.unlocked_at_ms)),
                    auto_lock_timeout_ms: self.auto_lock_timeout_ms,
                    current_time_ms: now_ms,
                }
            }
        }
    }

    pub fn unlock_raw(
        &mut self,
        account_uuid: &[u8; 16],
        raw_mvk: &mut [u8; 32],
        epoch: u8,
        now_ms: i64,
    ) -> Result<SessionStatusDto, WorkerError> {
        self.unlock_raw_scoped(account_uuid, None, true, raw_mvk, epoch, now_ms)
    }

    pub fn unlock_raw_scoped(
        &mut self,
        account_uuid: &[u8; 16],
        account_id_label: Option<String>,
        has_explicit_account: bool,
        raw_mvk: &mut [u8; 32],
        epoch: u8,
        now_ms: i64,
    ) -> Result<SessionStatusDto, WorkerError> {
        if account_uuid.iter().all(|&b| b == 0) {
            zeroize_with_fence(raw_mvk);
            return Err(WorkerError::InvalidPayload(
                "All-zero account_uuid is not permitted".to_string(),
            ));
        }
        let mvk = MasterVaultKey::from_raw_zeroizing(raw_mvk);
        let active_epoch = KeyEpoch::new(epoch).map_err(WorkerError::from)?;
        self.clear_blinding_states();
        self.imported_mailbox_hybrid_keys.clear();
        self.imported_keys_last_activity_ms.clear();
        if let Some(mut om) = self.openmls.take() {
            om.zeroize_and_clear();
        }
        self.openmls_last_activity_ms = None;
        if let WorkerSessionState::Unlocked(mut prev) =
            std::mem::replace(&mut self.state, WorkerSessionState::Locked)
        {
            prev.epoch_kem_cache.clear();
            zeroize_with_fence(&mut prev.account_uuid);
            compiler_fence(Ordering::SeqCst);
        }
        self.state = WorkerSessionState::Unlocked(UnlockedSession {
            account_uuid: *account_uuid,
            account_id_label: account_id_label
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            has_explicit_account,
            custody_mode: CustodyMode::SovereignZeroKnowledge,
            mvk,
            active_epoch,
            epoch_kem_cache: HashMap::new(),
            unlocked_at_ms: now_ms,
            last_activity_ms: now_ms,
        });

        Ok(self.status(now_ms))
    }

    pub fn store_blinding_state(
        &mut self,
        id: String,
        state: VoucherBlindingState,
        challenge: PrivacyPassChallenge,
        issuer_pk_fp: [u8; 32],
        now_ms: i64,
    ) {
        if self.blinding_states.len() >= MAX_PENDING_BLINDING_STATES
            && let Some(oldest_key) = self
                .blinding_states
                .iter()
                .min_by_key(|(_, (_, _, _, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            self.blinding_states.remove(&oldest_key);
        }
        self.blinding_states
            .insert(id, (state, challenge, issuer_pk_fp, now_ms));
    }

    pub fn take_blinding_state(
        &mut self,
        id: &str,
    ) -> Option<(VoucherBlindingState, PrivacyPassChallenge, [u8; 32])> {
        self.blinding_states
            .remove(id)
            .map(|(s, c, fp, _)| (s, c, fp))
    }

    pub fn store_voprf_blinding_state(
        &mut self,
        id: String,
        state: VoprfClientBlindState,
        input: Zeroizing<Vec<u8>>,
        now_ms: i64,
    ) {
        if self.voprf_blinding_states.len() >= MAX_PENDING_BLINDING_STATES
            && let Some(oldest_key) = self
                .voprf_blinding_states
                .iter()
                .min_by_key(|(_, (_, _, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            self.voprf_blinding_states.remove(&oldest_key);
        }
        self.voprf_blinding_states
            .insert(id, (state, input, now_ms));
    }

    pub fn take_voprf_blinding_state(
        &mut self,
        id: &str,
    ) -> Option<(VoprfClientBlindState, Zeroizing<Vec<u8>>)> {
        self.voprf_blinding_states
            .remove(id)
            .map(|(s, input, _)| (s, input))
    }

    pub fn store_rsa_token_blinding_state(
        &mut self,
        id: String,
        r_inv_be: Zeroizing<Vec<u8>>,
        em: Vec<u8>,
        issuer_pk_fp: [u8; 32],
        now_ms: i64,
    ) {
        if self.rsa_token_blinding_states.len() >= MAX_PENDING_BLINDING_STATES
            && let Some(oldest_key) = self
                .rsa_token_blinding_states
                .iter()
                .min_by_key(|(_, (_, _, _, ts))| *ts)
                .map(|(k, _)| k.clone())
        {
            self.rsa_token_blinding_states.remove(&oldest_key);
        }
        self.rsa_token_blinding_states
            .insert(id, (r_inv_be, Zeroizing::new(em), issuer_pk_fp, now_ms));
    }

    pub fn take_rsa_token_blinding_state(&mut self, id: &str) -> Option<RsaTokenBlindingState> {
        self.rsa_token_blinding_states
            .remove(id)
            .map(|(r, em, fp, _)| (r, em, fp))
    }

    pub fn unlocked_session(&self) -> Result<&UnlockedSession, WorkerError> {
        match &self.state {
            WorkerSessionState::Unlocked(session) => Ok(session),
            WorkerSessionState::Locked => Err(WorkerError::WorkerLocked),
        }
    }

    pub fn unlocked_session_mut(&mut self) -> Result<&mut UnlockedSession, WorkerError> {
        match &mut self.state {
            WorkerSessionState::Unlocked(session) => Ok(session),
            WorkerSessionState::Locked => Err(WorkerError::WorkerLocked),
        }
    }

    pub fn import_mailbox_hybrid_key_scoped(
        &mut self,
        account_id: &str,
        mailbox_id: &str,
        epoch: u8,
        x25519_sk_bytes: &[u8],
        mlkem768_sk_bytes: &[u8],
        now_ms: i64,
    ) -> Result<(), WorkerError> {
        self.touch(now_ms);
        let key_epoch = KeyEpoch::new(epoch).map_err(WorkerError::from)?;
        let bundle =
            HybridSecretKeyBundle::from_raw_keys(key_epoch, x25519_sk_bytes, mlkem768_sk_bytes)
                .map_err(WorkerError::from)?;
        let scope_key = (
            account_id.trim().to_string(),
            mailbox_id.trim().to_string(),
            epoch,
        );
        if !self.imported_mailbox_hybrid_keys.contains_key(&scope_key)
            && self.imported_mailbox_hybrid_keys.len() >= MAX_IMPORTED_MAILBOX_HYBRID_KEYS
            && let Some(oldest_key) = self
                .imported_keys_last_activity_ms
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
        {
            // Dropping HybridSecretKeyBundle zeroizes its key material.
            self.imported_mailbox_hybrid_keys.remove(&oldest_key);
            self.imported_keys_last_activity_ms.remove(&oldest_key);
        }
        self.imported_mailbox_hybrid_keys
            .insert(scope_key.clone(), bundle);
        self.imported_keys_last_activity_ms
            .insert(scope_key, now_ms);
        Ok(())
    }

    pub fn import_mailbox_hybrid_key(
        &mut self,
        epoch: u8,
        x25519_sk_bytes: &[u8],
        mlkem768_sk_bytes: &[u8],
        now_ms: i64,
    ) -> Result<(), WorkerError> {
        self.import_mailbox_hybrid_key_scoped(
            "",
            "",
            epoch,
            x25519_sk_bytes,
            mlkem768_sk_bytes,
            now_ms,
        )
    }

    pub fn with_hybrid_secret_key_scoped<R>(
        &mut self,
        account_id: &str,
        mailbox_id: &str,
        epoch: KeyEpoch,
        caller_keys: Option<(&[u8], &[u8])>,
        now_ms: i64,
        f: impl FnOnce(&HybridSecretKeyBundle) -> Result<R, WorkerError>,
    ) -> Result<R, WorkerError> {
        self.with_hybrid_secret_key_scoped_opt(
            Some(account_id),
            mailbox_id,
            epoch,
            caller_keys,
            now_ms,
            f,
        )
    }

    pub fn with_hybrid_secret_key_scoped_opt<R>(
        &mut self,
        account_id: Option<&str>,
        mailbox_id: &str,
        epoch: KeyEpoch,
        caller_keys: Option<(&[u8], &[u8])>,
        now_ms: i64,
        f: impl FnOnce(&HybridSecretKeyBundle) -> Result<R, WorkerError>,
    ) -> Result<R, WorkerError> {
        if let Some((x25519_sk, mlkem768_sk)) = caller_keys {
            let bundle = HybridSecretKeyBundle::from_raw_keys(epoch, x25519_sk, mlkem768_sk)
                .map_err(WorkerError::from)?;
            return f(&bundle);
        }
        let scope_key = (
            account_id.unwrap_or("").trim().to_string(),
            mailbox_id.trim().to_string(),
            epoch.as_u8(),
        );
        if self.imported_mailbox_hybrid_keys.contains_key(&scope_key) {
            self.imported_keys_last_activity_ms
                .insert(scope_key.clone(), now_ms);
            let imported = self
                .imported_mailbox_hybrid_keys
                .get(&scope_key)
                .expect("checked contains_key");
            return f(imported);
        }
        let unlocked = self.unlocked_session_mut()?;
        if let Some(acct) = account_id {
            verify_scope_matches_unlocked_account(acct, unlocked)?;
        } else if unlocked.account_uuid.iter().all(|&b| b == 0) {
            return Err(WorkerError::InvalidPayload(
                "All-zero account_uuid session is not permitted".to_string(),
            ));
        }
        let sk = unlocked.get_or_derive_epoch_sk(epoch)?;
        f(sk)
    }

    pub fn unseal_mailbox_hybrid_with_keys(
        &mut self,
        blob: &[u8],
        kind: &str,
        x25519_sk_bytes: &[u8],
        mlkem768_sk_bytes: &[u8],
        now_ms: i64,
    ) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
        validate_mailbox_kind(kind)?;
        self.touch(now_ms);
        unseal_mailbox_hybrid_v4_with_raw_keys(x25519_sk_bytes, mlkem768_sk_bytes, blob, kind)
            .map_err(WorkerError::from)
    }

    pub fn unseal_mailbox_hybrid_scoped(
        &mut self,
        account_id: &str,
        mailbox_id: &str,
        blob: &[u8],
        kind: &str,
        now_ms: i64,
    ) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
        self.unseal_mailbox_hybrid_scoped_opt(Some(account_id), mailbox_id, blob, kind, now_ms)
    }

    pub fn unseal_mailbox_hybrid_scoped_opt(
        &mut self,
        account_id: Option<&str>,
        mailbox_id: &str,
        blob: &[u8],
        kind: &str,
        now_ms: i64,
    ) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
        validate_mailbox_kind(kind)?;
        self.touch(now_ms);
        if blob.is_empty() {
            return Err(WorkerError::Core(
                elektrine_core::CoreError::MalformedEnvelope,
            ));
        }
        let epoch = KeyEpoch::new(blob[0]).map_err(WorkerError::from)?;
        let scope_key = (
            account_id.unwrap_or("").trim().to_string(),
            mailbox_id.trim().to_string(),
            epoch.as_u8(),
        );
        if self.imported_mailbox_hybrid_keys.contains_key(&scope_key) {
            self.imported_keys_last_activity_ms
                .insert(scope_key.clone(), now_ms);
            let imported = self
                .imported_mailbox_hybrid_keys
                .get(&scope_key)
                .expect("checked contains_key");
            return unseal_mailbox_hybrid_v4(imported, blob, kind).map_err(WorkerError::from);
        }
        let unlocked = self.unlocked_session_mut()?;
        if let Some(acct) = account_id {
            verify_scope_matches_unlocked_account(acct, unlocked)?;
        } else if unlocked.account_uuid.iter().all(|&b| b == 0) {
            return Err(WorkerError::InvalidPayload(
                "All-zero account_uuid session is not permitted".to_string(),
            ));
        }
        let sk = unlocked.get_or_derive_epoch_sk(epoch)?;
        unseal_mailbox_hybrid_v4(sk, blob, kind).map_err(WorkerError::from)
    }

    pub fn unseal_mailbox_hybrid(
        &mut self,
        blob: &[u8],
        kind: &str,
        now_ms: i64,
    ) -> Result<Zeroizing<Vec<u8>>, WorkerError> {
        self.unseal_mailbox_hybrid_scoped_opt(None, "", blob, kind, now_ms)
    }
}

pub(crate) fn verify_scope_matches_unlocked_account(
    account_id: &str,
    unlocked: &UnlockedSession,
) -> Result<(), WorkerError> {
    if unlocked.account_uuid.iter().all(|&b| b == 0) {
        return Err(WorkerError::InvalidPayload(
            "All-zero unlocked account UUID is not permitted".to_string(),
        ));
    }
    let trimmed = account_id.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        if unlocked.has_explicit_account {
            return Err(WorkerError::InvalidPayload(
                "Empty or default account scope cannot bypass explicit account binding".to_string(),
            ));
        }
        return Ok(());
    }
    if let Ok(parsed) = uuid::Uuid::parse_str(trimmed) {
        if parsed.as_bytes().iter().all(|&b| b == 0) {
            return Err(WorkerError::InvalidPayload(
                "All-zero account UUID scope is not permitted".to_string(),
            ));
        }
        if parsed.as_bytes() != &unlocked.account_uuid {
            return Err(WorkerError::InvalidPayload(
                "Account scope does not match unlocked worker session".to_string(),
            ));
        }
        return Ok(());
    }
    if let Some(ref label) = unlocked.account_id_label
        && trimmed.eq_ignore_ascii_case(label)
    {
        return Ok(());
    }
    let unlocked_str = uuid::Uuid::from_bytes(unlocked.account_uuid).to_string();
    if trimmed.eq_ignore_ascii_case(&unlocked_str) {
        return Ok(());
    }
    Err(WorkerError::InvalidPayload(
        "Account scope does not match unlocked worker session".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use elektrine_core::{BODY_BLOB_LEN, seal_mailbox_hybrid_v4};

    #[test]
    fn unlock_raw_clears_imported_mailbox_hybrid_keys_from_prior_account() {
        let mut session = WorkerSession::new();
        let mut mvk_a = [0x11u8; 32];
        let mut mvk_b = [0x22u8; 32];

        session
            .unlock_raw(&[1u8; 16], &mut mvk_a, 1, 1_000)
            .expect("unlock A");

        session
            .import_mailbox_hybrid_key(1, &[0x77u8; 32], &[0x88u8; 64], 1_001)
            .expect("import A mailbox key");

        session
            .unlock_raw(&[2u8; 16], &mut mvk_b, 1, 2_000)
            .expect("unlock B");

        let epoch1 = KeyEpoch::new(1).unwrap();
        let b_mvk = MasterVaultKey::from_raw_zeroizing(&mut [0x22u8; 32]);
        let (_b_pk, b_sk) = b_mvk.derive_epoch_kem_keypair(epoch1).unwrap();
        let sealed = seal_mailbox_hybrid_v4(
            epoch1,
            b_sk.x25519_public_key(),
            b_sk.mlkem768_encapsulation_key(),
            b"hello account b",
            "message",
            BODY_BLOB_LEN,
        )
        .expect("seal to B");

        let plain = session
            .unseal_mailbox_hybrid(&sealed.blob, "message", 2_001)
            .expect("Account B must unseal without Account A's imported key shadowing epoch 1");
        assert_eq!(plain.as_slice(), b"hello account b");
    }

    #[test]
    fn m08_scoped_mailbox_keys_isolate_accounts_and_auto_lock_while_session_locked() {
        let mut session = WorkerSession::new();
        session.set_auto_lock_timeout_ms(5_000);
        assert!(session.is_locked());

        let epoch1 = KeyEpoch::new(1).unwrap();
        let sk_a =
            HybridSecretKeyBundle::from_raw_keys(epoch1, &[0x31u8; 32], &[0x41u8; 64]).unwrap();
        let sk_b =
            HybridSecretKeyBundle::from_raw_keys(epoch1, &[0x32u8; 32], &[0x42u8; 64]).unwrap();

        session
            .import_mailbox_hybrid_key_scoped(
                "acct-a",
                "mbox-1",
                1,
                &[0x31u8; 32],
                &[0x41u8; 64],
                1_000,
            )
            .expect("import acct-a");
        session
            .import_mailbox_hybrid_key_scoped(
                "acct-b",
                "mbox-2",
                1,
                &[0x32u8; 32],
                &[0x42u8; 64],
                1_000,
            )
            .expect("import acct-b");

        let sealed_a = seal_mailbox_hybrid_v4(
            epoch1,
            sk_a.x25519_public_key(),
            sk_a.mlkem768_encapsulation_key(),
            b"secret-for-a",
            "message",
            BODY_BLOB_LEN,
        )
        .unwrap();
        let sealed_b = seal_mailbox_hybrid_v4(
            epoch1,
            sk_b.x25519_public_key(),
            sk_b.mlkem768_encapsulation_key(),
            b"secret-for-b",
            "message",
            BODY_BLOB_LEN,
        )
        .unwrap();

        assert_eq!(
            session
                .unseal_mailbox_hybrid_scoped("acct-a", "mbox-1", &sealed_a.blob, "message", 2_000)
                .unwrap()
                .as_slice(),
            b"secret-for-a"
        );
        assert_eq!(
            session
                .unseal_mailbox_hybrid_scoped("acct-b", "mbox-2", &sealed_b.blob, "message", 2_000)
                .unwrap()
                .as_slice(),
            b"secret-for-b"
        );
        assert!(
            session
                .unseal_mailbox_hybrid_scoped("acct-a", "mbox-1", &sealed_b.blob, "message", 2_000)
                .is_err()
        );
        assert!(
            session
                .unseal_mailbox_hybrid(&sealed_a.blob, "message", 2_000)
                .is_err()
        );

        assert!(!session.check_auto_lock(6_500));
        assert!(session.check_auto_lock(7_500));
        assert!(session.imported_mailbox_hybrid_keys.is_empty());
        assert!(
            session
                .unseal_mailbox_hybrid_scoped("acct-a", "mbox-1", &sealed_a.blob, "message", 7_501)
                .is_err()
        );
    }

    #[test]
    fn med13_imported_key_cap_and_per_scope_idle_eviction() {
        let mut session = WorkerSession::new();
        session.set_auto_lock_timeout_ms(5_000);

        // Per-scope idle tracking: activity in acct-a does not keep acct-b alive
        let epoch1 = KeyEpoch::new(1).unwrap();
        let sk_a =
            HybridSecretKeyBundle::from_raw_keys(epoch1, &[0x51u8; 32], &[0x61u8; 64]).unwrap();
        let sk_b =
            HybridSecretKeyBundle::from_raw_keys(epoch1, &[0x52u8; 32], &[0x62u8; 64]).unwrap();
        session
            .import_mailbox_hybrid_key_scoped(
                "acct-a",
                "m1",
                1,
                &[0x51u8; 32],
                &[0x61u8; 64],
                1_000,
            )
            .unwrap();
        session
            .import_mailbox_hybrid_key_scoped(
                "acct-b",
                "m2",
                1,
                &[0x52u8; 32],
                &[0x62u8; 64],
                1_000,
            )
            .unwrap();
        let sealed_a = seal_mailbox_hybrid_v4(
            epoch1,
            sk_a.x25519_public_key(),
            sk_a.mlkem768_encapsulation_key(),
            b"a",
            "message",
            BODY_BLOB_LEN,
        )
        .unwrap();
        let sealed_b = seal_mailbox_hybrid_v4(
            epoch1,
            sk_b.x25519_public_key(),
            sk_b.mlkem768_encapsulation_key(),
            b"b",
            "message",
            BODY_BLOB_LEN,
        )
        .unwrap();

        // Only touch acct-a at t=4_000
        assert_eq!(
            session
                .unseal_mailbox_hybrid_scoped("acct-a", "m1", &sealed_a.blob, "message", 4_000)
                .unwrap()
                .as_slice(),
            b"a"
        );
        // At t=6_500: acct-b (last=1_000, idle=5_500 > 5_000) must be evicted; acct-a (last=4_000) stays!
        assert!(session.check_auto_lock(6_500));
        assert!(
            session
                .unseal_mailbox_hybrid_scoped("acct-b", "m2", &sealed_b.blob, "message", 6_501)
                .is_err()
        );
        assert_eq!(
            session
                .unseal_mailbox_hybrid_scoped("acct-a", "m1", &sealed_a.blob, "message", 6_501)
                .unwrap()
                .as_slice(),
            b"a"
        );

        // Cap at MAX_IMPORTED_MAILBOX_HYBRID_KEYS (64) with oldest eviction
        session.lock();
        for i in 0..(MAX_IMPORTED_MAILBOX_HYBRID_KEYS + 10) {
            session
                .import_mailbox_hybrid_key_scoped(
                    &format!("acct-{i}"),
                    "mbx",
                    1,
                    &[0x11u8; 32],
                    &[0x22u8; 64],
                    10_000 + i as i64,
                )
                .unwrap();
        }
        assert_eq!(
            session.imported_mailbox_hybrid_keys.len(),
            MAX_IMPORTED_MAILBOX_HYBRID_KEYS
        );
        assert!(!session.imported_mailbox_hybrid_keys.contains_key(&(
            "acct-0".to_string(),
            "mbx".to_string(),
            1
        )));
        assert!(session.imported_mailbox_hybrid_keys.contains_key(&(
            format!("acct-{}", MAX_IMPORTED_MAILBOX_HYBRID_KEYS + 9),
            "mbx".to_string(),
            1
        )));
    }

    #[test]
    fn med15_rejects_all_zero_uuid_and_empty_or_default_scope_bypass() {
        let mut session = WorkerSession::new();
        let mut raw_mvk = [0x44u8; 32];
        assert!(
            session
                .unlock_raw(&[0u8; 16], &mut raw_mvk, 1, 1_000)
                .is_err(),
            "all-zero account_uuid must be rejected"
        );
        assert_eq!(
            raw_mvk, [0u8; 32],
            "mvk buffer must still be zeroized on error"
        );

        let mut raw_mvk2 = [0x45u8; 32];
        let acct = [0x12u8; 16];
        session.unlock_raw(&acct, &mut raw_mvk2, 1, 1_000).unwrap();

        let epoch1 = KeyEpoch::new(1).unwrap();
        let mvk_copy = MasterVaultKey::from_raw_zeroizing(&mut [0x45u8; 32]);
        let (_pk, sk) = mvk_copy.derive_epoch_kem_keypair(epoch1).unwrap();
        let sealed = seal_mailbox_hybrid_v4(
            epoch1,
            sk.x25519_public_key(),
            sk.mlkem768_encapsulation_key(),
            b"scoped-secret",
            "message",
            BODY_BLOB_LEN,
        )
        .unwrap();

        // Empty or "default" scope must be rejected when bound to an explicit UUID
        assert!(
            session
                .unseal_mailbox_hybrid_scoped("", "mbx", &sealed.blob, "message", 1_001)
                .is_err()
        );
        assert!(
            session
                .unseal_mailbox_hybrid_scoped("default", "mbx", &sealed.blob, "message", 1_001)
                .is_err()
        );
        assert!(
            session
                .unseal_mailbox_hybrid_scoped(
                    "00000000-0000-0000-0000-000000000000",
                    "mbx",
                    &sealed.blob,
                    "message",
                    1_001
                )
                .is_err()
        );
        // Matching explicit UUID succeeds
        let ok = session
            .unseal_mailbox_hybrid_scoped(
                &format_uuid(&acct),
                "mbx",
                &sealed.blob,
                "message",
                1_002,
            )
            .unwrap();
        assert_eq!(ok.as_slice(), b"scoped-secret");
    }

    #[test]
    fn p13_epoch_kem_cache_populates_reuses_and_clears_on_lock() {
        let mut session = WorkerSession::new();
        let mut raw_mvk = [0x44u8; 32];
        session
            .unlock_raw(&[9u8; 16], &mut raw_mvk, 1, 1_000)
            .expect("unlock");
        assert!(
            session
                .unlocked_session()
                .unwrap()
                .epoch_kem_cache
                .is_empty()
        );

        let epoch1 = KeyEpoch::new(1).unwrap();
        let mvk_copy = MasterVaultKey::from_raw_zeroizing(&mut [0x44u8; 32]);
        let (_pk, sk) = mvk_copy.derive_epoch_kem_keypair(epoch1).unwrap();
        let sealed = seal_mailbox_hybrid_v4(
            epoch1,
            sk.x25519_public_key(),
            sk.mlkem768_encapsulation_key(),
            b"cached-kem-msg",
            "message",
            BODY_BLOB_LEN,
        )
        .unwrap();

        let p1 = session
            .unseal_mailbox_hybrid(&sealed.blob, "message", 1_001)
            .unwrap();
        assert_eq!(p1.as_slice(), b"cached-kem-msg");
        assert!(
            session
                .unlocked_session()
                .unwrap()
                .epoch_kem_cache
                .contains_key(&1)
        );
        let cached_ptr = session
            .unlocked_session()
            .unwrap()
            .epoch_kem_cache
            .get(&1)
            .unwrap() as *const HybridSecretKeyBundle;

        let p2 = session
            .unseal_mailbox_hybrid(&sealed.blob, "message", 1_002)
            .unwrap();
        assert_eq!(p2.as_slice(), b"cached-kem-msg");
        let cached_ptr2 = session
            .unlocked_session()
            .unwrap()
            .epoch_kem_cache
            .get(&1)
            .unwrap() as *const HybridSecretKeyBundle;
        assert_eq!(cached_ptr, cached_ptr2);

        session.lock();
        assert!(session.is_locked());
    }
}
