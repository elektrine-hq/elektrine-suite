use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

pub const DEFAULT_ARGON2_M_KIB: u32 = 32_768;
pub const DEFAULT_ARGON2_T: u32 = 3;
pub const DEFAULT_ARGON2_P: u32 = 1;

pub const MIN_ARGON2_M_KIB: u32 = 19_456;
pub const MAX_ARGON2_M_KIB: u32 = 262_144;
pub const MIN_ARGON2_T: u32 = 2;
pub const MAX_ARGON2_T: u32 = 10;
pub const MIN_ARGON2_P: u32 = 1;
pub const MAX_ARGON2_P: u32 = 4;

pub fn derive_account_key(password: &str, salt: &[u8]) -> Result<[u8; 32], &'static str> {
    derive_account_key_with_params(
        password,
        salt,
        DEFAULT_ARGON2_M_KIB,
        DEFAULT_ARGON2_T,
        DEFAULT_ARGON2_P,
    )
}

pub fn derive_account_key_with_params(
    password: &str,
    salt: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], &'static str> {
    if !(MIN_ARGON2_M_KIB..=MAX_ARGON2_M_KIB).contains(&m_cost_kib)
        || !(MIN_ARGON2_T..=MAX_ARGON2_T).contains(&t_cost)
        || !(MIN_ARGON2_P..=MAX_ARGON2_P).contains(&p_cost)
    {
        return Err("invalid_argon2_params");
    }
    let params =
        Params::new(m_cost_kib, t_cost, p_cost, Some(32)).map_err(|_| "invalid_argon2_params")?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut account_key = [0u8; 32];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut account_key)
        .map_err(|_| "argon2_hash_failed")?;

    Ok(account_key)
}

pub fn derive_srp_secret(account_key: &[u8; 32]) -> String {
    let hk = Hkdf::<Sha256>::new(None, account_key);
    let mut okm = [0u8; 32];
    hk.expand(b"elektrine:srp:v2", &mut okm)
        .expect("32-byte HKDF output");

    let hex_str = okm.iter().map(|b| format!("{b:02x}")).collect();
    okm.zeroize();
    hex_str
}

pub fn derive_vault_kek(account_key: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, account_key);
    let mut kek = [0u8; 32];
    hk.expand(b"elektrine:vault-kek:v1", &mut kek)
        .expect("32-byte HKDF output");
    kek
}

pub fn derive_feature_subkey(mdk: &[u8; 32], feature: &str) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, mdk);
    let info = format!("elektrine-vault:{feature}");
    let mut subkey = [0u8; 32];
    hk.expand(info.as_bytes(), &mut subkey)
        .expect("32-byte HKDF output");
    subkey
}
