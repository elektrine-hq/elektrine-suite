use crate::client::{
    BrowserPairingStatus, ElektrineApiClient, SrpAuthOptions, validate_server_url,
};
use crate::config::Config;
use crate::crypto::b64::*;
use crate::crypto::envelope::{
    EnvelopeV3, envelope_v3_decrypt, envelope_v3_encrypt, padme_padded_length,
};
use crate::crypto::kdf::derive_vault_kek;
use crate::crypto::pairing::{BrowserPairingMaterial, format_verification_code};
use crate::crypto::vault::{
    WrappedDek, decrypt_monarch_identity_username, decrypt_monarch_identity_username_with_subkey,
    unwrap_mdk, unwrap_mdk_with_pbkdf2,
};
use crate::imap::SharedVault;
use crate::keychain::{SavedDaemonSession, load_daemon_session, save_daemon_session};
use crate::time::{civil_to_iso8601_utc, parse_tz_offset_str_secs, utc_http_date};
use crate::vault::{
    Attachment, CustodyMode, ExtraMailHeaders, OutboundDavOp, OutboundMailOp, WebDavItem,
};
use blake3::Hasher;
use elektrine_core::{
    BODY_BLOB_LEN, HEADER_BLOB_LEN, parse_rsa_public_key_pem, seal_mailbox_hybrid_v4,
    seal_mailbox_rsa_v2,
};
use serde::Deserialize;
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use zeroize::{Zeroize, Zeroizing};

pub type SharedConfig = Arc<RwLock<Config>>;
pub type SharedDaemonState = Arc<RwLock<DaemonSyncState>>;

pub struct PendingBrowserPairing {
    pub material: BrowserPairingMaterial,
    pub server_url: String,
    pub connect_url: String,
    pub display_code: String,
    pub kt_origin: String,
    pub kt_pubkey: Option<String>,
    pub persist_to_keychain: bool,
    pub expires_at: Instant,
    pub next_poll_at: Instant,
    pub rate_limited_until: Option<Instant>,
    pub poll_count: u32,
    pub in_flight: bool,
    pub last_error: Option<String>,
}

const KT_CHECKPOINT_REFRESH_INTERVAL: Duration = Duration::from_secs(600);
const MAIL_STATE_RECONCILE_INTERVAL: Duration = Duration::from_secs(900);
const DAV_STATE_RECONCILE_INTERVAL: Duration = Duration::from_secs(900);
const DAV_FALLBACK_SWEEP_INTERVAL: Duration = Duration::from_secs(300);
const THEME_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
const MAX_PREVIEW_RETRY_ATTEMPTS: u32 = 5;
const MAX_SYNC_BACKOFF_SECS: u64 = 120;

#[derive(Clone, PartialEq, Eq)]
struct CachedApiClientKey {
    server_url: String,
    tor_enabled: bool,
    tor_proxy: std::net::SocketAddr,
    tor_isolation_token: String,
    kt_witnesses_key: Vec<(String, String)>,
    kt_quorum: usize,
    edge_ip_pin: Option<crate::client::EdgeIpTlsPin>,
}

fn preview_retry_backoff_secs(attempt: u32) -> u64 {
    match attempt {
        0 | 1 => 4,
        2 => 15,
        3 => 60,
        4 => 300,
        _ => 900,
    }
}

fn sync_failure_backoff_secs(consecutive_failures: u32) -> u64 {
    let shift = consecutive_failures.saturating_sub(1).min(5);
    (5u64 << shift).min(MAX_SYNC_BACKOFF_SECS)
}

pub struct DaemonSyncState {
    pub csrf_token: String,
    pub auth_token: Option<String>,
    pub authenticated_user: Option<String>,
    pub authenticated_user_id: Option<u64>,
    pub primary_domain: Option<String>,
    pub kt_verified: bool,
    pub kt_tree_size: Option<u64>,
    pub kt_root_hash: Option<String>,
    pub min_srp_version: u8,
    pub require_opaque: bool,
    pub last_sync_version: u64,
    pub last_sync_status: String,
    pub last_sync_error: Option<String>,
    pub last_permanent_outbound_error: Option<String>,
    pub explicitly_locked: bool,
    pub synced_email_ids: HashSet<String>,
    pub synced_email_updated_at: std::collections::HashMap<String, String>,
    pub preview_only_ids: HashSet<String>,
    pub preview_retry_schedule: std::collections::HashMap<String, (u32, Instant)>,
    pub remote_custom_folder_ids: std::collections::HashMap<String, u64>,
    pub synced_soma_public_ids: HashSet<String>,
    pub synced_soma_revisions: std::collections::HashMap<String, (String, String)>,
    pub soma_path_to_public_id: std::collections::HashMap<String, String>,
    pub soma_local_to_server_folder: std::collections::HashMap<String, String>,
    pub synced_soma_folders: HashSet<String>,
    pub synced_calendar_event_ids: HashSet<String>,
    pub synced_calendar_revisions: std::collections::HashMap<String, (String, String)>,
    pub calendar_path_to_event_id: std::collections::HashMap<String, String>,
    pub calendar_path_to_server_uid: std::collections::HashMap<String, String>,
    pub calendar_local_to_remote_id: std::collections::HashMap<String, String>,
    pub calendar_api_available: bool,
    pub synced_contact_ids: HashSet<String>,
    pub synced_contact_revisions: std::collections::HashMap<String, (String, String)>,
    pub contact_path_to_id: std::collections::HashMap<String, String>,
    pub contact_path_to_server_uid: std::collections::HashMap<String, String>,
    pub contacts_api_available: bool,
    pub synced_engram_source_ids: HashSet<String>,
    pub synced_engram_revisions: std::collections::HashMap<String, (String, String)>,
    pub engram_path_to_source_id: std::collections::HashMap<String, String>,
    pub engram_project_name_to_id: std::collections::HashMap<String, String>,
    pub engram_project_id_to_name: std::collections::HashMap<String, String>,
    pub wrapped_dek: Option<WrappedDek>,
    pub pending_pairing: Option<PendingBrowserPairing>,
    pub rate_limited_until: Option<Instant>,
    pub sync_lock: Arc<tokio::sync::Mutex<()>>,
    pub sync_in_progress: bool,
    pub mailbox_keys_checked: bool,
    pub last_full_dav_sweep_at: Option<Instant>,
    pub last_kt_verified_at: Option<Instant>,
    pub last_mail_state_token: Option<String>,
    pub last_mail_reconcile_at: Option<Instant>,
    pub last_soma_state_token: Option<String>,
    pub last_calendar_state_token: Option<String>,
    pub last_contacts_state_token: Option<String>,
    pub last_engram_state_token: Option<String>,
    pub consecutive_sync_failures: u32,
    pub retry_backoff_until: Option<Instant>,
    pub auth_expired: bool,
    pub active_edge_ip_pin: Option<crate::client::EdgeIpTlsPin>,
    cached_api_client: Option<(CachedApiClientKey, ElektrineApiClient)>,
    pub tor_isolation_token: String,
    pub ui_bootstrap_nonce: Option<(String, Instant)>,
    pub ui_auth_challenges: std::collections::HashMap<String, Instant>,
    pub pinned_e2ee_recipients: std::collections::HashMap<String, String>,
    pub update_status: crate::update::UpdateStatus,
    pub last_update_check_at: Option<Instant>,
    pub account_theme: Option<crate::client::AccountTheme>,
    pub last_theme_refresh_at: Option<Instant>,
    pub omr_ghost_pool_enabled: bool,
    pub omr_key_registered: bool,
    pub last_omr_scan_at: Option<Instant>,
    pub last_omr_scanned_epoch: Option<u64>,
    pub omr_key_handle: Option<String>,
    pub vault_path: std::path::PathBuf,
}

impl Drop for DaemonSyncState {
    fn drop(&mut self) {
        self.csrf_token.zeroize();
        self.tor_isolation_token.zeroize();
        if let Some(mut tok) = self.auth_token.take() {
            tok.zeroize();
        }
        if let Some((mut nonce, _)) = self.ui_bootstrap_nonce.take() {
            nonce.zeroize();
        }
        self.ui_auth_challenges.clear();
        self.pending_pairing = None;
    }
}

fn generate_csrf_token() -> String {
    let mut bytes = Zeroizing::new([0u8; 32]);
    crate::crypto::b64::fill_csprng(&mut *bytes);
    data_encoding::HEXLOWER.encode(&*bytes)
}

impl Default for DaemonSyncState {
    fn default() -> Self {
        Self::new(&Config::default())
    }
}

impl DaemonSyncState {
    pub fn new(cfg: &Config) -> Self {
        let (pinned_e2ee_recipients, initial_pins_error) =
            match crate::keychain::load_daemon_recipient_pins(&cfg.vault_path) {
                Ok(pins) => (pins, None),
                Err(err) => {
                    eprintln!("elektrined warning: {err}");
                    (std::collections::HashMap::new(), Some(err))
                }
            };
        let (persisted_kt_size, persisted_kt_root, kt_load_err) =
            match crate::keychain::load_daemon_kt_state(&cfg.vault_path) {
                Ok(Some(kt)) => {
                    let origin_matches = kt.origin == cfg.trusted_kt_origin;
                    let key_matches = cfg
                        .trusted_kt_pubkey_b64
                        .as_deref()
                        .map(|pk| pk.trim() == kt.log_key_b64.trim())
                        .unwrap_or(false);
                    if origin_matches && key_matches && !kt.root_hash.trim().is_empty() {
                        (Some(kt.tree_size), Some(kt.root_hash), None)
                    } else {
                        (None, None, None)
                    }
                }
                Ok(None) => (None, None, None),
                Err(err) => {
                    eprintln!("elektrined warning: {err}");
                    (None, None, Some(err))
                }
            };
        let initial_sync_error = initial_pins_error.or(kt_load_err);
        let persisted_omr = crate::keychain::load_daemon_omr_state(&cfg.vault_path);
        Self {
            csrf_token: generate_csrf_token(),
            auth_token: None,
            authenticated_user: None,
            authenticated_user_id: None,
            primary_domain: None,
            kt_verified: false,
            kt_tree_size: persisted_kt_size,
            kt_root_hash: persisted_kt_root,
            min_srp_version: 0,
            require_opaque: false,
            last_sync_version: 0,
            last_sync_status: "Idle (not yet synced)".to_string(),
            last_sync_error: initial_sync_error,
            last_permanent_outbound_error: None,
            explicitly_locked: false,
            synced_email_ids: HashSet::new(),
            synced_email_updated_at: std::collections::HashMap::new(),
            preview_only_ids: HashSet::new(),
            preview_retry_schedule: std::collections::HashMap::new(),
            remote_custom_folder_ids: std::collections::HashMap::new(),
            synced_soma_public_ids: HashSet::new(),
            synced_soma_revisions: std::collections::HashMap::new(),
            soma_path_to_public_id: std::collections::HashMap::new(),
            soma_local_to_server_folder: std::collections::HashMap::new(),
            synced_soma_folders: HashSet::new(),
            synced_calendar_event_ids: HashSet::new(),
            synced_calendar_revisions: std::collections::HashMap::new(),
            calendar_path_to_event_id: std::collections::HashMap::new(),
            calendar_path_to_server_uid: std::collections::HashMap::new(),
            calendar_local_to_remote_id: std::collections::HashMap::new(),
            calendar_api_available: false,
            synced_contact_ids: HashSet::new(),
            synced_contact_revisions: std::collections::HashMap::new(),
            contact_path_to_id: std::collections::HashMap::new(),
            contact_path_to_server_uid: std::collections::HashMap::new(),
            contacts_api_available: false,
            synced_engram_source_ids: HashSet::new(),
            synced_engram_revisions: std::collections::HashMap::new(),
            engram_path_to_source_id: std::collections::HashMap::new(),
            engram_project_name_to_id: std::collections::HashMap::new(),
            engram_project_id_to_name: std::collections::HashMap::new(),
            wrapped_dek: None,
            pending_pairing: None,
            rate_limited_until: None,
            sync_lock: Arc::new(tokio::sync::Mutex::new(())),
            sync_in_progress: false,
            mailbox_keys_checked: false,
            last_full_dav_sweep_at: None,
            last_kt_verified_at: None,
            last_mail_state_token: None,
            last_mail_reconcile_at: None,
            last_soma_state_token: None,
            last_calendar_state_token: None,
            last_contacts_state_token: None,
            last_engram_state_token: None,
            consecutive_sync_failures: 0,
            retry_backoff_until: None,
            auth_expired: false,
            active_edge_ip_pin: None,
            cached_api_client: None,
            tor_isolation_token: crate::tor::generate_tor_isolation_token(),
            ui_bootstrap_nonce: None,
            ui_auth_challenges: std::collections::HashMap::new(),
            pinned_e2ee_recipients,
            update_status: crate::update::UpdateStatus::Unchecked,
            last_update_check_at: None,
            account_theme: None,
            last_theme_refresh_at: None,
            omr_ghost_pool_enabled: false,
            omr_key_registered: false,
            last_omr_scan_at: None,
            last_omr_scanned_epoch: persisted_omr.as_ref().and_then(|s| s.last_scanned_epoch),
            omr_key_handle: persisted_omr.and_then(|s| s.key_handle),
            vault_path: cfg.vault_path.clone(),
        }
    }

    pub fn new_shared(cfg: &Config) -> SharedDaemonState {
        Arc::new(RwLock::new(Self::new(cfg)))
    }

    pub fn mint_ui_bootstrap_nonce(&mut self) -> String {
        if let Some((mut prev, _)) = self.ui_bootstrap_nonce.take() {
            prev.zeroize();
        }
        let nonce = generate_csrf_token();
        self.ui_bootstrap_nonce = Some((nonce.clone(), Instant::now()));
        nonce
    }

    pub fn consume_ui_bootstrap_nonce(&mut self, candidate: &str) -> bool {
        use subtle::ConstantTimeEq;
        let trimmed = candidate.trim();
        let Some((mut stored, issued_at)) = self.ui_bootstrap_nonce.take() else {
            return false;
        };
        let fresh = issued_at.elapsed() <= Duration::from_secs(30);
        let matched = !trimmed.is_empty()
            && trimmed.len() == stored.len()
            && bool::from(trimmed.as_bytes().ct_eq(stored.as_bytes()));
        stored.zeroize();
        fresh && matched
    }

    pub fn mint_ui_auth_challenge(&mut self) -> String {
        const MAX_CHALLENGES: usize = 64;
        const CHALLENGE_TTL: Duration = Duration::from_secs(30);
        let now = Instant::now();
        self.ui_auth_challenges
            .retain(|_, issued_at| now.saturating_duration_since(*issued_at) <= CHALLENGE_TTL);
        while self.ui_auth_challenges.len() >= MAX_CHALLENGES {
            if let Some(oldest_key) = self
                .ui_auth_challenges
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                self.ui_auth_challenges.remove(&oldest_key);
            } else {
                break;
            }
        }
        let nonce = generate_csrf_token();
        self.ui_auth_challenges.insert(nonce.clone(), now);
        nonce
    }

    pub fn consume_ui_auth_challenge(&mut self, server_nonce: &str) -> bool {
        const CHALLENGE_TTL: Duration = Duration::from_secs(30);
        let trimmed = server_nonce.trim();
        let Some(issued_at) = self.ui_auth_challenges.remove(trimmed) else {
            return false;
        };
        issued_at.elapsed() <= CHALLENGE_TTL
    }

    pub fn rotate_tor_isolation_token(&mut self) {
        self.tor_isolation_token.zeroize();
        self.tor_isolation_token = crate::tor::generate_tor_isolation_token();
        self.cached_api_client = None;
    }

    pub fn invalidate_cached_api_client(&mut self) {
        self.cached_api_client = None;
    }

    pub fn reset_sync_tracking(&mut self) {
        self.rate_limited_until = None;
        self.retry_backoff_until = None;
        self.consecutive_sync_failures = 0;
        self.auth_expired = false;
        self.last_kt_verified_at = None;
        self.last_mail_state_token = None;
        self.last_mail_reconcile_at = None;
        self.last_soma_state_token = None;
        self.last_calendar_state_token = None;
        self.last_contacts_state_token = None;
        self.last_engram_state_token = None;
        self.last_full_dav_sweep_at = None;
        self.preview_retry_schedule.clear();
        self.cached_api_client = None;
    }

    pub fn record_preview_retry(&mut self, id: &str) {
        self.preview_only_ids.insert(id.to_string());
        let attempts = self
            .preview_retry_schedule
            .get(id)
            .map(|(a, _)| a.saturating_add(1))
            .unwrap_or(1);
        let delay = Duration::from_secs(preview_retry_backoff_secs(attempts));
        self.preview_retry_schedule
            .insert(id.to_string(), (attempts, Instant::now() + delay));
    }

    pub fn clear_preview_retry(&mut self, id: &str) {
        self.preview_only_ids.remove(id);
        self.preview_retry_schedule.remove(id);
    }

    pub fn next_preview_retry_delay(&self, now: Instant) -> Option<Duration> {
        let mut earliest: Option<Instant> = None;
        for id in &self.preview_only_ids {
            match self.preview_retry_schedule.get(id) {
                Some(&(attempts, next_at)) if attempts <= MAX_PREVIEW_RETRY_ATTEMPTS => {
                    earliest = Some(earliest.map_or(next_at, |e| e.min(next_at)));
                }
                Some(_) => {}
                None => {
                    let next_at = now + Duration::from_secs(preview_retry_backoff_secs(1));
                    earliest = Some(earliest.map_or(next_at, |e| e.min(next_at)));
                }
            }
        }
        earliest.map(|t| {
            if t > now {
                t - now
            } else {
                Duration::from_millis(100)
            }
        })
    }

    pub fn has_due_preview_retries(&self, now: Instant) -> bool {
        self.preview_only_ids
            .iter()
            .any(|id| match self.preview_retry_schedule.get(id) {
                Some(&(attempts, next_at)) => {
                    attempts <= MAX_PREVIEW_RETRY_ATTEMPTS && now >= next_at
                }
                None => true,
            })
    }

    pub fn clear_soma_sync_state(&mut self) {
        self.synced_soma_public_ids.clear();
        self.synced_soma_revisions.clear();
        self.soma_path_to_public_id.clear();
        self.soma_local_to_server_folder.clear();
        self.synced_soma_folders.clear();
        self.synced_calendar_event_ids.clear();
        self.synced_calendar_revisions.clear();
        self.calendar_path_to_event_id.clear();
        self.calendar_path_to_server_uid.clear();
        self.calendar_local_to_remote_id.clear();
        self.calendar_api_available = false;
        self.synced_contact_ids.clear();
        self.synced_contact_revisions.clear();
        self.contact_path_to_id.clear();
        self.contact_path_to_server_uid.clear();
        self.contacts_api_available = false;
        self.synced_engram_source_ids.clear();
        self.synced_engram_revisions.clear();
        self.engram_path_to_source_id.clear();
        self.engram_project_name_to_id.clear();
        self.engram_project_id_to_name.clear();
        self.mailbox_keys_checked = false;
        self.reset_sync_tracking();
    }
}

#[derive(Debug, Clone, Deserialize)]
struct DecryptedMailAttachment {
    #[serde(default)]
    pub filename: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub data: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct DecryptedMailEnvelope {
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub cc: Option<String>,
    #[serde(default)]
    pub bcc: Option<String>,
    #[serde(default)]
    pub message_id: Option<String>,
    #[serde(default)]
    pub in_reply_to: Option<String>,
    #[serde(default)]
    pub references: Option<String>,
    #[serde(default)]
    pub subject: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub text_body: Option<String>,
    #[serde(default)]
    pub html_body: Option<String>,
    #[serde(default)]
    pub snippet: Option<String>,
    #[serde(default)]
    pub date: Option<String>,
    #[serde(default)]
    pub attachments: Vec<DecryptedMailAttachment>,
}

fn parse_wrapped_dek_from_value(
    val: &serde_json::Value,
    default_salt_b64: &str,
) -> Option<WrappedDek> {
    if let Ok(mut w) = serde_json::from_value::<WrappedDek>(val.clone()) {
        if w.salt.is_empty() && !w.kdf.eq_ignore_ascii_case("opaque-export") {
            w.salt = default_salt_b64.to_string();
        }
        return Some(w);
    }

    if let Some(s) = val.as_str()
        && let Ok(mut w) = serde_json::from_str::<WrappedDek>(s)
    {
        if w.salt.is_empty() && !w.kdf.eq_ignore_ascii_case("opaque-export") {
            w.salt = default_salt_b64.to_string();
        }
        return Some(w);
    }

    if let Some(inner) = val.get("wrapped_dek") {
        return parse_wrapped_dek_from_value(inner, default_salt_b64);
    }
    if let Some(vault_obj) = val.get("vault") {
        return parse_wrapped_dek_from_value(vault_obj, default_salt_b64);
    }

    let obj = val.as_object()?;
    let iv = obj.get("iv")?.as_str()?.to_string();
    let ciphertext = obj.get("ciphertext")?.as_str()?.to_string();
    let version = obj.get("version").and_then(|v| v.as_u64()).unwrap_or(3) as u8;
    let algorithm = obj
        .get("algorithm")
        .and_then(|v| v.as_str())
        .unwrap_or("AES-GCM")
        .to_string();
    let kdf = obj
        .get("kdf")
        .and_then(|v| v.as_str())
        .unwrap_or("account-key")
        .to_string();
    let salt = if kdf.eq_ignore_ascii_case("opaque-export") {
        obj.get("salt")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else {
        obj.get("salt")
            .and_then(|v| v.as_str())
            .unwrap_or(default_salt_b64)
            .to_string()
    };
    let opaque_version = obj
        .get("opaque_version")
        .and_then(|v| v.as_u64())
        .map(|v| v as u8);

    Some(WrappedDek {
        version,
        algorithm,
        kdf,
        salt,
        opaque_version,
        iv,
        ciphertext,
    })
}
use crate::client::{ParsedRecipientPubKey, parse_recipient_pubkey_entry};

mod auth;
mod caldav;
mod carddav;
mod engram;
#[cfg(test)]
#[path = "tests.rs"]
mod engram_webdav_tests;
mod loop_sync;
mod omr_sync;
mod outbound_dav;
mod outbound_mail;
mod soma;

use caldav::*;
use carddav::*;
use engram::*;
use loop_sync::*;
use outbound_dav::*;
use outbound_mail::*;
use soma::*;

pub use auth::{
    BrowserPairingStartRequest, PairingCompletionOutcome, SrpLoginRequest, StartedBrowserPairing,
    authenticate_remote_srp_bundle, cancel_browser_pairing, poll_and_complete_browser_pairing,
    poll_and_complete_browser_pairing_opts, start_browser_pairing, try_restore_saved_session,
    try_restore_saved_session_with_opts,
};
pub use engram::{
    engram_format_md_with_frontmatter, engram_open_note_envelope, engram_parse_md_frontmatter,
    engram_seal_note_envelope,
};
pub use loop_sync::{
    is_permanent_mail_send_error, is_placeholder_monarch_username, run_autosync_loop,
    sync_daemon_background_tick, sync_daemon_once,
};
pub use outbound_dav::derive_opaque_zk_uid;
pub use outbound_mail::{
    build_outbound_email_payload, build_outbound_email_payload_with_mailbox_key,
    build_outbound_email_payload_with_pins,
};

struct SyncInProgressGuard {
    state: SharedDaemonState,
    cleared: bool,
}

impl SyncInProgressGuard {
    fn new(state: SharedDaemonState) -> Self {
        Self {
            state,
            cleared: false,
        }
    }

    async fn clear(mut self) {
        self.state.write().await.sync_in_progress = false;
        self.cleared = true;
    }
}

impl Drop for SyncInProgressGuard {
    fn drop(&mut self) {
        if !self.cleared {
            if let Ok(mut st) = self.state.try_write() {
                st.sync_in_progress = false;
            } else {
                let state = Arc::clone(&self.state);
                tokio::spawn(async move {
                    state.write().await.sync_in_progress = false;
                });
            }
        }
    }
}
