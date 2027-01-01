use super::*;

#[derive(Debug, Clone, Deserialize)]
pub struct SrpKdfParams {
    #[serde(default)]
    pub algorithm: Option<String>,
    #[serde(default)]
    pub t: Option<u32>,
    #[serde(default)]
    pub m: Option<u32>,
    #[serde(default)]
    pub p: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SrpChallengeResponse {
    pub challenge_id: String,
    pub salt: String,
    #[serde(rename = "B")]
    pub b_pub_hex: String,
    pub identity: String,
    pub version: u8,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub kdf: Option<SrpKdfParams>,
}

#[derive(Clone, Deserialize)]
pub struct SrpVerifyResponse {
    pub token: String,
    pub token_type: Option<String>,
    pub user: Option<serde_json::Value>,
    pub vault: Option<serde_json::Value>,
    #[serde(rename = "M2")]
    pub m2_hex: Option<String>,
}

impl std::fmt::Debug for SrpVerifyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SrpVerifyResponse")
            .field("token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("has_user", &self.user.is_some())
            .field("has_vault", &self.vault.is_some())
            .field("m2_hex", &self.m2_hex.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

pub(super) fn deserialize_null_string<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(Option::<String>::deserialize(deserializer)?.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEmailSummary {
    pub id: String,
    #[serde(default)]
    pub message_id: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_string")]
    pub from: String,
    #[serde(default, deserialize_with = "deserialize_null_string")]
    pub to: String,
    #[serde(default)]
    pub cc: Option<String>,
    #[serde(default, deserialize_with = "deserialize_null_string")]
    pub subject: String,
    #[serde(default)]
    pub text_body: Option<String>,
    #[serde(default)]
    pub html_body: Option<String>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub read: Option<bool>,
    #[serde(default)]
    pub flagged: Option<bool>,
    #[serde(default)]
    pub answered: Option<bool>,
    #[serde(default)]
    pub deleted: Option<bool>,
    #[serde(default)]
    pub spam: Option<bool>,
    #[serde(default)]
    pub archived: Option<bool>,
    #[serde(default)]
    pub folder_id: Option<u64>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub has_attachments: Option<bool>,
    #[serde(default)]
    pub inserted_at: Option<String>,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub client_encrypted_payload: Option<serde_json::Value>,
    #[serde(default)]
    pub client_encrypted_preview: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteCustomFolder {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RemoteEmailFoldersResponse {
    #[serde(default)]
    pub folders: Vec<RemoteCustomFolder>,
    #[serde(default)]
    pub categories: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteEmailListResponse {
    pub emails: Vec<RemoteEmailSummary>,
    #[serde(default)]
    pub page: u32,
    #[serde(default)]
    pub limit: u32,
    #[serde(default)]
    pub total_count: u64,
    #[serde(default)]
    pub total_pages: u32,
    #[serde(default)]
    pub has_next: bool,
    #[serde(default)]
    pub has_prev: bool,
    #[serde(default)]
    pub folder: Option<String>,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct UnlockedKeys {
    pub mdk: [u8; 32],
    pub email_key: [u8; 32],
    pub cal_key: [u8; 32],
    pub contacts_key: [u8; 32],
    pub soma_key: [u8; 32],
    pub drive_key: [u8; 32],
    pub engram_key: [u8; 32],
}

pub const THEME_OVERRIDE_KEYS: [&str; 11] = [
    "color_primary",
    "color_secondary",
    "color_accent",
    "color_base_100",
    "color_base_200",
    "color_base_300",
    "color_base_content",
    "color_info",
    "color_success",
    "color_warning",
    "color_error",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTheme {
    #[serde(default = "default_theme_mode")]
    pub mode: String,
    #[serde(default)]
    pub overrides: BTreeMap<String, String>,
    #[serde(default)]
    pub values: BTreeMap<String, String>,
}

pub(super) fn default_theme_mode() -> String {
    "system".to_string()
}

pub fn normalize_theme_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 7 || bytes[0] != b'#' || !bytes[1..].iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

pub(super) fn parse_theme_rgb(hex: &str) -> Option<(f64, f64, f64)> {
    let norm = normalize_theme_hex(hex)?;
    let r = u8::from_str_radix(&norm[1..3], 16).ok()? as f64;
    let g = u8::from_str_radix(&norm[3..5], 16).ok()? as f64;
    let b = u8::from_str_radix(&norm[5..7], 16).ok()? as f64;
    Some((r, g, b))
}

pub(super) fn sanitize_theme_map(map: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (k, v) in map {
        if THEME_OVERRIDE_KEYS.contains(&k.as_str())
            && let Some(hex) = normalize_theme_hex(v)
        {
            out.insert(k.clone(), hex);
        }
    }
    out
}

impl AccountTheme {
    pub fn sanitized(&self) -> Self {
        let mode = match self.mode.trim().to_ascii_lowercase().as_str() {
            "system" => "system",
            "light" => "light",
            "dark" => "dark",
            "custom" => "custom",
            _ => "system",
        }
        .to_string();
        Self {
            mode,
            overrides: sanitize_theme_map(&self.overrides),
            values: sanitize_theme_map(&self.values),
        }
    }

    pub fn from_json_value(val: &serde_json::Value) -> Option<Self> {
        let candidates = [
            val.pointer("/user/theme"),
            val.pointer("/theme"),
            val.pointer("/mailbox/theme"),
            if val.get("mode").is_some()
                || val.get("values").is_some()
                || val.get("overrides").is_some()
            {
                Some(val)
            } else {
                None
            },
        ];
        for cand in candidates.into_iter().flatten() {
            if let Ok(parsed) = serde_json::from_value::<AccountTheme>(cand.clone()) {
                return Some(parsed.sanitized());
            }
        }
        None
    }

    pub fn effective_custom_values(&self) -> BTreeMap<String, String> {
        let mut merged = sanitize_theme_map(&self.values);
        for (k, v) in sanitize_theme_map(&self.overrides) {
            merged.insert(k, v);
        }
        merged
    }

    pub fn custom_scheme(&self) -> &'static str {
        let vals = self.effective_custom_values();
        let bg = vals
            .get("color_base_100")
            .map(String::as_str)
            .unwrap_or("#0c0f14");
        let (r, g, b) = parse_theme_rgb(bg).unwrap_or((12.0, 15.0, 20.0));
        let luminance = (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255.0;
        if luminance >= 0.55 { "light" } else { "dark" }
    }

    pub fn action_text_color(hex: &str) -> &'static str {
        let (r, g, b) = parse_theme_rgb(hex).unwrap_or((12.0, 15.0, 20.0));
        let linear = |v: f64| {
            let c = v / 255.0;
            if c <= 0.03928 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        let lum = 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b);
        // Relative luminance of #101317 is ~0.0056; #ffffff is 1.0.
        let contrast_dark = (lum + 0.05) / 0.0556;
        let contrast_light = 1.05 / (lum + 0.05);
        if contrast_dark >= contrast_light {
            "#101317"
        } else {
            "#ffffff"
        }
    }

    pub fn meta_theme_color(&self) -> String {
        match self.mode.as_str() {
            "custom" => self
                .effective_custom_values()
                .get("color_base_100")
                .cloned()
                .unwrap_or_else(|| "#0c0f14".to_string()),
            "light" => "#f5f7fa".to_string(),
            _ => "#0c0f14".to_string(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct PairedUserSummary {
    pub id: Option<u64>,
    pub username: String,
    #[serde(default)]
    pub monarch_mode: bool,
    #[serde(default)]
    pub primary_domain: Option<String>,
    #[serde(default)]
    pub encrypted_identity: Option<serde_json::Value>,
    #[serde(default)]
    pub theme: Option<AccountTheme>,
}

#[derive(Clone, Deserialize)]
pub struct ApprovedBrowserPairing {
    pub token: String,
    pub user: PairedUserSummary,
    pub sealed: SealedBrowserPayload,
}

impl std::fmt::Debug for ApprovedBrowserPairing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovedBrowserPairing")
            .field("token", &"[REDACTED]")
            .field("user", &self.user)
            .field("sealed", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct DownloadedSomaFile {
    pub bytes: Vec<u8>,
    pub encrypted_meta: Option<serde_json::Value>,
    pub content_type: Option<String>,
    pub is_encrypted: bool,
}

#[derive(Debug, Clone)]
pub enum BrowserPairingStatus {
    Pending,
    RateLimited { retry_after_secs: u64 },
    Approved(Box<ApprovedBrowserPairing>),
}

pub struct RemoteSrpAuth {
    pub token: String,
    pub account_key: [u8; 32],
    pub opaque_kek: Option<[u8; 32]>,
    pub salt_b64: String,
    pub verify_json: serde_json::Value,
    pub user_id: Option<u64>,
    pub srp_version: u8,
    pub kt_verified: bool,
    pub kt_tree_size: Option<u64>,
    pub kt_root_hash: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OutboundSealKeyEntry {
    pub key_id: String,
    pub xwing_public_key: [u8; XWING_PUBLIC_KEY_LEN],
    pub xwing_public_key_b64: String,
    pub public_key_b64: Option<String>,
    pub ed25519_pub_b64: Option<String>,
    pub seal_key_sha256: Option<String>,
    pub attestation: Option<serde_json::Value>,
    pub sev_snp_certs: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Default)]
pub struct OutboundSealKeysResponse {
    pub keys: Vec<OutboundSealKeyEntry>,
    pub hosted_domains: Vec<String>,
    pub hosted_domains_signature: Option<String>,
    pub hosted_domains_pubkey: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SrpAuthOptions<'a> {
    pub two_factor_code: Option<&'a str>,
    pub trusted_kt_pubkey_b64: Option<&'a str>,
    pub expected_kt_origin: &'a str,
    pub min_srp_version: u8,
    pub has_account_key_dek: bool,
    pub require_opaque: bool,
    pub allow_legacy_srp_upgrade: bool,
    pub prev_kt_checkpoint: Option<(u64, &'a str)>,
}

impl std::fmt::Debug for RemoteSrpAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteSrpAuth")
            .field("user_id", &self.user_id)
            .field("srp_version", &self.srp_version)
            .field("kt_verified", &self.kt_verified)
            .field("kt_tree_size", &self.kt_tree_size)
            .finish_non_exhaustive()
    }
}

impl Drop for RemoteSrpAuth {
    fn drop(&mut self) {
        self.token.zeroize();
        self.account_key.zeroize();
        if let Some(kek) = self.opaque_kek.as_mut() {
            kek.zeroize();
        }
    }
}
