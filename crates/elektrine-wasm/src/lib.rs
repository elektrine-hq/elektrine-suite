use core::fmt;
use elektrine_core::{
    CoreError, KeyEpoch, MLKEM768_EK_LEN, Zeroizing, seal_mailbox_hybrid_v4,
    unseal_mailbox_hybrid_v4_with_raw_keys, zeroize_with_fence,
};
#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

pub mod crypto_bridge;
pub mod fts5;
pub mod openmls_engine;
pub mod session;
pub mod worker;

pub use session::{UnlockedSession, WasmWorkerSession, WorkerSession, WorkerSessionState};
pub use worker::{
    dispatch_worker_rpc, dispatch_worker_rpc_owned, dispatch_worker_rpc_with, zeroize_string,
};

#[cfg(target_arch = "wasm32")]
mod wasm_zeroize_alloc {
    use core::alloc::{GlobalAlloc, Layout};
    use core::sync::atomic::{Ordering, compiler_fence};
    use std::alloc::System;

    /// Global allocator wrapper for wasm32 linear memory that overwrites every freed
    /// or reallocated block with zeros + compiler fence so transient `serde_json`
    /// buffers and `wasm-bindgen` FFI transfer allocations never leave plaintext or
    /// key bytes behind in linear memory.
    pub struct ZeroizingWasmAllocator;

    unsafe impl GlobalAlloc for ZeroizingWasmAllocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc(layout) }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            unsafe { System.alloc_zeroed(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if !ptr.is_null() && layout.size() > 0 {
                unsafe {
                    core::ptr::write_bytes(ptr, 0, layout.size());
                }
                compiler_fence(Ordering::SeqCst);
            }
            unsafe { System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            if new_size == 0 {
                unsafe { self.dealloc(ptr, layout) };
                return core::ptr::null_mut();
            }
            let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
                return core::ptr::null_mut();
            };
            let new_ptr = unsafe { System.alloc(new_layout) };
            if new_ptr.is_null() {
                return core::ptr::null_mut();
            }
            if !ptr.is_null() && layout.size() > 0 {
                let copy_len = layout.size().min(new_size);
                unsafe {
                    core::ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
                    core::ptr::write_bytes(ptr, 0, layout.size());
                }
                compiler_fence(Ordering::SeqCst);
                unsafe { System.dealloc(ptr, layout) };
            }
            new_ptr
        }
    }

    #[global_allocator]
    static GLOBAL_ZEROIZING_ALLOCATOR: ZeroizingWasmAllocator = ZeroizingWasmAllocator;
}

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn init_worker() {}

/// Dispatches an RPC request from JS while explicitly zeroizing both the owned
/// `request_json` input buffer and the serialized UTF-8 response buffer inside
/// WASM linear memory before returning the JS string.
#[cfg(target_arch = "wasm32")]
#[wasm_bindgen(unchecked_return_type = "string")]
pub fn dispatch_worker_rpc_wasm(request_json: String) -> JsValue {
    worker::dispatch_worker_rpc_with(request_json, JsValue::from_str)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn dispatch_worker_rpc_wasm(request_json: String) -> String {
    worker::dispatch_worker_rpc_owned(request_json)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn seal_cas_chunk_binary_wasm(
    epoch: u8,
    mut cas_master_seed: Vec<u8>,
    account_uuid: &[u8],
    chunk_id: &[u8],
    chunk_index: u32,
    mut plaintext: Vec<u8>,
) -> Vec<u8> {
    if cas_master_seed.len() != 32 || account_uuid.len() != 16 || chunk_id.len() != 16 {
        zeroize_with_fence(&mut cas_master_seed);
        zeroize_with_fence(&mut plaintext);
        let mut err = vec![0u8];
        err.extend_from_slice(b"InvalidPayload");
        return err;
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&cas_master_seed);
    zeroize_with_fence(&mut cas_master_seed);
    let mut acct = [0u8; 16];
    acct.copy_from_slice(account_uuid);
    let mut cid = [0u8; 16];
    cid.copy_from_slice(chunk_id);

    let res =
        crypto_bridge::seal_cas_chunk_binary(epoch, &seed, &acct, &cid, chunk_index, &plaintext);
    zeroize_with_fence(&mut plaintext);

    match res {
        Ok((chunk_bytes, blake3_hash)) => {
            let mut out = Vec::with_capacity(1 + 32 + chunk_bytes.len());
            out.push(1u8);
            out.extend_from_slice(&blake3_hash);
            out.extend_from_slice(&chunk_bytes);
            out
        }
        Err(e) => {
            let mut err = vec![0u8];
            err.extend_from_slice(e.error_code().as_bytes());
            err
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn unseal_cas_chunk_binary_wasm(
    mut cas_master_seed: Vec<u8>,
    account_uuid: &[u8],
    chunk_id: &[u8],
    chunk_index: u32,
    chunk_bytes: &[u8],
) -> Vec<u8> {
    if cas_master_seed.len() != 32 || account_uuid.len() != 16 || chunk_id.len() != 16 {
        zeroize_with_fence(&mut cas_master_seed);
        let mut err = vec![0u8];
        err.extend_from_slice(b"InvalidPayload");
        return err;
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&cas_master_seed);
    zeroize_with_fence(&mut cas_master_seed);
    let mut acct = [0u8; 16];
    acct.copy_from_slice(account_uuid);
    let mut cid = [0u8; 16];
    cid.copy_from_slice(chunk_id);

    match crypto_bridge::unseal_cas_chunk_binary(&seed, &acct, &cid, chunk_index, chunk_bytes) {
        Ok(mut plain) => {
            let mut out = Vec::with_capacity(1 + plain.len());
            out.push(1u8);
            out.extend_from_slice(&plain);
            zeroize_with_fence(&mut *plain);
            out
        }
        Err(e) => {
            let mut err = vec![0u8];
            err.extend_from_slice(e.error_code().as_bytes());
            err
        }
    }
}

pub const MAX_HYBRID_SEAL_FLOOR: usize = 16 * 1024 * 1024;

pub fn validate_mailbox_kind(kind: &str) -> Result<&str, WorkerError> {
    if kind.is_empty() || kind.len() > 64 {
        return Err(WorkerError::InvalidPayload(
            "Mailbox kind must be 1..=64 ASCII characters".to_string(),
        ));
    }
    if !kind
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    {
        return Err(WorkerError::InvalidPayload(
            "Mailbox kind contains forbidden characters".to_string(),
        ));
    }
    Ok(kind)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn seal_mailbox_hybrid_v4_binary_wasm(
    epoch: u8,
    x25519_pk: &[u8],
    mlkem768_ek: &[u8],
    kind: &str,
    floor: u32,
    mut plaintext: Vec<u8>,
) -> Vec<u8> {
    if x25519_pk.len() != 32
        || mlkem768_ek.len() != MLKEM768_EK_LEN
        || (floor as usize) > MAX_HYBRID_SEAL_FLOOR
        || validate_mailbox_kind(kind).is_err()
    {
        zeroize_with_fence(&mut plaintext);
        let mut err = vec![0u8];
        err.extend_from_slice(b"InvalidPayload");
        return err;
    }
    let key_epoch = match KeyEpoch::new(epoch) {
        Ok(e) => e,
        Err(e) => {
            zeroize_with_fence(&mut plaintext);
            let mut err = vec![0u8];
            err.extend_from_slice(WorkerError::from(e).error_code().as_bytes());
            return err;
        }
    };
    let mut x_arr = [0u8; 32];
    x_arr.copy_from_slice(x25519_pk);
    let mut m_arr = [0u8; MLKEM768_EK_LEN];
    m_arr.copy_from_slice(mlkem768_ek);

    let res = seal_mailbox_hybrid_v4(key_epoch, &x_arr, &m_arr, &plaintext, kind, floor as usize);
    zeroize_with_fence(&mut plaintext);

    match res {
        Ok(sealed) => {
            let mut out = Vec::with_capacity(1 + sealed.blob.len());
            out.push(1u8);
            out.extend_from_slice(&sealed.blob);
            out
        }
        Err(e) => {
            let mut err = vec![0u8];
            err.extend_from_slice(WorkerError::from(e).error_code().as_bytes());
            err
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub fn unseal_mailbox_hybrid_v4_binary_wasm(
    mut x25519_sk: Vec<u8>,
    mut mlkem768_sk: Vec<u8>,
    blob: &[u8],
    kind: &str,
) -> Vec<u8> {
    if validate_mailbox_kind(kind).is_err() {
        zeroize_with_fence(&mut x25519_sk);
        zeroize_with_fence(&mut mlkem768_sk);
        let mut err = vec![0u8];
        err.extend_from_slice(b"InvalidPayload");
        return err;
    }
    let res = unseal_mailbox_hybrid_v4_with_raw_keys(&x25519_sk, &mlkem768_sk, blob, kind);
    zeroize_with_fence(&mut x25519_sk);
    zeroize_with_fence(&mut mlkem768_sk);

    match res {
        Ok(mut plain) => {
            let mut out = Vec::with_capacity(1 + plain.len());
            out.push(1u8);
            out.extend_from_slice(&plain);
            zeroize_with_fence(&mut *plain);
            out
        }
        Err(e) => {
            let mut err = vec![0u8];
            err.extend_from_slice(WorkerError::from(e).error_code().as_bytes());
            err
        }
    }
}

#[derive(Debug)]
pub enum WorkerError {
    WorkerLocked,
    AlreadyUnlocked,
    AutoLockTimeout,
    InvalidPayload(String),
    InvalidJson(String),
    UnknownCommand(String),
    BlindingStateNotFound(String),
    InternalError(String),
    Core(CoreError),
}

impl fmt::Display for WorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WorkerLocked => write!(f, "Crypto worker session is locked"),
            Self::AlreadyUnlocked => write!(f, "Crypto worker session is already unlocked"),
            Self::AutoLockTimeout => {
                write!(f, "Crypto worker session locked due to inactivity timeout")
            }
            Self::InvalidPayload(msg) => write!(f, "Invalid payload: {msg}"),
            Self::InvalidJson(msg) => write!(f, "Invalid JSON: {msg}"),
            Self::UnknownCommand(cmd) => write!(f, "Unknown worker command: '{cmd}'"),
            Self::BlindingStateNotFound(id) => write!(f, "Blinding state '{id}' not found"),
            Self::InternalError(msg) => write!(f, "Internal error: {msg}"),
            Self::Core(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WorkerError {}

impl From<CoreError> for WorkerError {
    fn from(e: CoreError) -> Self {
        Self::Core(e)
    }
}

impl WorkerError {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::WorkerLocked => "WorkerLocked",
            Self::AlreadyUnlocked => "AlreadyUnlocked",
            Self::AutoLockTimeout => "AutoLockTimeout",
            Self::InvalidPayload(_) => "InvalidPayload",
            Self::InvalidJson(_) => "InvalidJson",
            Self::UnknownCommand(_) => "UnknownCommand",
            Self::BlindingStateNotFound(_) => "BlindingStateNotFound",
            Self::InternalError(_) => "InternalError",
            Self::Core(core) => match core {
                CoreError::EntropyUnavailable => "EntropyUnavailable",
                CoreError::InvalidKeyEpoch => "InvalidKeyEpoch",
                CoreError::InvalidCustodyMode => "InvalidCustodyMode",
                CoreError::InvalidRecoverySeedWordCount { .. } => "InvalidRecoverySeedWordCount",
                CoreError::KmsCustodyForbiddenInSovereignMode => {
                    "KmsCustodyForbiddenInSovereignMode"
                }
                CoreError::MissingRecoveryWrapForSovereignMode => {
                    "MissingRecoveryWrapForSovereignMode"
                }
                CoreError::MissingKmsWrapInStandardMode => "MissingKmsWrapInStandardMode",
                CoreError::KeyWrapFailed => "KeyWrapFailed",
                CoreError::KeyUnwrapFailed => "KeyUnwrapFailed",
                CoreError::Argon2DerivationFailed => "Argon2DerivationFailed",
                CoreError::InvalidPublicKeyBundle => "InvalidPublicKeyBundle",
                CoreError::PubkeyMerkleSignatureInvalid => "PubkeyMerkleSignatureInvalid",
                CoreError::LowOrderSharedSecret => "LowOrderSharedSecret",
                CoreError::PayloadTooLarge { .. } => "PayloadTooLarge",
                CoreError::MalformedEnvelope => "MalformedEnvelope",
                CoreError::EpochMismatch { .. } => "EpochMismatch",
                CoreError::UnsupportedSuite { .. } => "UnsupportedSuite",
                CoreError::AeadSealFailed => "AeadSealFailed",
                CoreError::AeadOpenFailed => "AeadOpenFailed",
                CoreError::InvalidCanonicalEmail => "InvalidCanonicalEmail",
                CoreError::InvalidPublicHandle(_) => "InvalidPublicHandle",
                CoreError::ReservedRouteCollision => "ReservedRouteCollision",
                CoreError::BurnerAliasEncodingFailed => "BurnerAliasEncodingFailed",
                CoreError::BurnerAliasInvalidToken => "BurnerAliasInvalidToken",
                CoreError::BurnerAliasRevoked { .. } => "BurnerAliasRevoked",
                CoreError::BlindSignatureMathError => "BlindSignatureMathError",
                CoreError::PrivacyPassVerificationFailed => "PrivacyPassVerificationFailed",
                CoreError::VoucherEpochMismatch { .. } => "VoucherEpochMismatch",
                CoreError::VoucherPurposeMismatch => "VoucherPurposeMismatch",
                CoreError::EmptySearchQuery => "InvalidPayload",
                CoreError::SerializationError => "InternalError",
                CoreError::InvalidVoprfElement
                | CoreError::InvalidVoprfScalar
                | CoreError::ShamirSplitError
                | CoreError::InvalidShamirShard
                | CoreError::FrostError(_) => "InvalidPayload",
            },
        }
    }
}

#[cfg(test)]
mod p13_tests {
    use super::*;
    use elektrine_core::{BODY_BLOB_LEN, HybridSecretKeyBundle};

    #[test]
    fn p13_binary_mailbox_v4_seal_and_unseal_roundtrip_and_rejects_bad_keys() {
        let epoch1 = KeyEpoch::new(1).unwrap();
        let sk =
            HybridSecretKeyBundle::from_raw_keys(epoch1, &[0x21u8; 32], &[0x31u8; 64]).unwrap();
        let pt = b"{\"subject\":\"Binary FFI test\"}".to_vec();

        let sealed_out = seal_mailbox_hybrid_v4_binary_wasm(
            1,
            sk.x25519_public_key(),
            sk.mlkem768_encapsulation_key(),
            "message",
            BODY_BLOB_LEN as u32,
            pt.clone(),
        );
        assert_eq!(sealed_out[0], 1u8);
        let blob = &sealed_out[1..];

        let unsealed_out = unseal_mailbox_hybrid_v4_binary_wasm(
            vec![0x21u8; 32],
            vec![0x31u8; 64],
            blob,
            "message",
        );
        assert_eq!(unsealed_out[0], 1u8);
        assert_eq!(&unsealed_out[1..], pt.as_slice());

        let bad_key =
            seal_mailbox_hybrid_v4_binary_wasm(1, &[1u8; 31], &[0u8; 1184], "message", 2048, pt);
        assert_eq!(bad_key[0], 0u8);
        assert_eq!(&bad_key[1..], b"InvalidPayload");
    }
}
