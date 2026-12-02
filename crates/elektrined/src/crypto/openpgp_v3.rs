use crate::crypto::b64::*;
use aes_gcm::aes::{
    Aes128, Aes192, Aes256,
    cipher::{Array, BlockCipherDecrypt, BlockCipherEncrypt, KeyInit},
};
use ring::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest as ring_digest};
use sha2::{Digest, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const CV25519_OID: [u8; 10] = [0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01];

const ALGO_ECDH: u8 = 18;
const SYM_AES128: u8 = 7;
const SYM_AES192: u8 = 8;
const SYM_AES256: u8 = 9;
const TAG_PKESK: u8 = 1;
const TAG_SECRET_KEY: u8 = 5;
const TAG_PUBLIC_KEY: u8 = 6;
const TAG_SECRET_SUBKEY: u8 = 7;
const TAG_COMPRESSED: u8 = 8;
const TAG_LITERAL: u8 = 11;
const TAG_PUBLIC_SUBKEY: u8 = 14;
const TAG_SEIPD: u8 = 18;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Curve25519SecretSubkey {
    pub fingerprint: [u8; 20],
    pub key_id: [u8; 8],
    pub pub_u: [u8; 32],
    scalar: [u8; 32],
    pub kdf_hash: u8,
    pub kdf_cipher: u8,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OpenPgpCurve25519SecretKey {
    subkeys: Vec<Curve25519SecretSubkey>,
}

impl std::fmt::Debug for OpenPgpCurve25519SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenPgpCurve25519SecretKey")
            .field("subkey_count", &self.subkeys.len())
            .finish_non_exhaustive()
    }
}

impl OpenPgpCurve25519SecretKey {
    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        let binary = Zeroizing::new(maybe_dearmor(raw, "PGP PRIVATE KEY BLOCK")?);
        let mut packets = parse_packets(&binary)?;

        let mut subkeys = Vec::new();
        for &target_tag in &[TAG_SECRET_SUBKEY, TAG_SECRET_KEY] {
            for (tag, body) in &packets {
                if *tag == target_tag
                    && let Some(sk) = parse_secret_ecdh_packet(body)
                {
                    subkeys.push(sk);
                }
            }
        }
        for (_, body) in &mut packets {
            body.zeroize();
        }

        if subkeys.is_empty() {
            return Err("No supported v4 Curve25519 ECDH OpenPGP secret key found".to_string());
        }

        Ok(Self { subkeys })
    }

    pub fn subkeys(&self) -> &[Curve25519SecretSubkey] {
        &self.subkeys
    }

    pub fn decrypt_message(&self, message_raw: &[u8]) -> Result<Vec<u8>, String> {
        let binary = maybe_dearmor(message_raw, "PGP MESSAGE")?;
        let packets = parse_packets(&binary)?;

        let mut pkesk_bodies = Vec::new();
        let mut seipd_body: Option<&[u8]> = None;

        for (tag, body) in &packets {
            match *tag {
                TAG_PKESK => pkesk_bodies.push(body.as_slice()),
                TAG_SEIPD if seipd_body.is_none() => seipd_body = Some(body.as_slice()),
                _ => {}
            }
        }

        let seipd = seipd_body.ok_or_else(|| "Missing OpenPGP SEIPD v1 packet".to_string())?;
        if pkesk_bodies.is_empty() {
            return Err("Missing OpenPGP PKESK v3 packet".to_string());
        }

        let mut session_key: Option<Vec<u8>> = None;
        for pkesk in &pkesk_bodies {
            if let Ok(sk) = self.unwrap_pkesk_session_key(pkesk) {
                session_key = Some(sk);
                break;
            }
        }

        let mut sess_key =
            session_key.ok_or_else(|| "OpenPGP PKESK key unwrap failed".to_string())?;
        let res = decrypt_seipd_v1(&sess_key, seipd);
        sess_key.zeroize();
        res
    }

    pub fn decrypt_mailbox_envelope(
        &self,
        message_raw: &[u8],
        expected_kind: &str,
    ) -> Result<Vec<u8>, String> {
        let mut literal_bytes = self.decrypt_message(message_raw)?;
        let parsed_res = serde_json::from_slice::<serde_json::Value>(&literal_bytes);
        literal_bytes.zeroize();

        let mut payload = parsed_res.map_err(|e| format!("Invalid OpenPGP JSON payload: {e}"))?;
        let ctx = payload
            .get("elektrine")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "Missing elektrine envelope context".to_string())?;

        let purpose = ctx.get("purpose").and_then(|v| v.as_str()).unwrap_or("");
        let version = ctx.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
        let kind = ctx.get("kind").and_then(|v| v.as_str()).unwrap_or("");

        if purpose != "elektrine-private-mailbox" || version != 3 || kind != expected_kind {
            return Err("OpenPGP envelope context mismatch".to_string());
        }

        if let Some(obj) = payload.as_object_mut() {
            obj.remove("elektrine");
        }

        serde_json::to_vec(&payload).map_err(|e| format!("Failed to serialize payload: {e}"))
    }

    fn unwrap_pkesk_session_key(&self, pkesk: &[u8]) -> Result<Vec<u8>, String> {
        if pkesk.len() < 14 || pkesk[0] != 3 || pkesk[9] != ALGO_ECDH {
            return Err("Unsupported PKESK packet".to_string());
        }
        let target_key_id = &pkesk[1..9];
        let is_wildcard = target_key_id == [0u8; 8];

        let (ephem_point, pos) =
            read_mpi(pkesk, 10).ok_or_else(|| "Malformed PKESK ephemeral MPI".to_string())?;
        if ephem_point.len() != 33 || ephem_point[0] != 0x40 {
            return Err("Invalid Curve25519 ephemeral point".to_string());
        }
        let mut ephem_u = [0u8; 32];
        ephem_u.copy_from_slice(&ephem_point[1..33]);

        if pos >= pkesk.len() {
            return Err("Truncated PKESK wrapped session key".to_string());
        }
        let wrapped_len = pkesk[pos] as usize;
        if pos + 1 + wrapped_len > pkesk.len() || wrapped_len < 16 {
            return Err("Invalid PKESK wrapped session key length".to_string());
        }
        let wrapped = &pkesk[pos + 1..pos + 1 + wrapped_len];

        for pass in 0..2 {
            for subkey in &self.subkeys {
                let id_matches = is_wildcard || subkey.key_id == target_key_id;
                if (pass == 0 && !id_matches) || (pass == 1 && id_matches) {
                    continue;
                }
                if let Ok(sk) = unwrap_with_subkey(subkey, &ephem_u, wrapped) {
                    return Ok(sk);
                }
            }
        }

        Err("No matching Curve25519 subkey unwrapped PKESK".to_string())
    }
}

fn unwrap_with_subkey(
    subkey: &Curve25519SecretSubkey,
    ephem_u: &[u8; 32],
    wrapped: &[u8],
) -> Result<Vec<u8>, String> {
    let sk = X25519Secret::from(subkey.scalar);
    let ephem_pk = X25519PublicKey::from(*ephem_u);
    let shared = sk.diffie_hellman(&ephem_pk);
    let mut shared_bytes = *shared.as_bytes();
    if bool::from(shared_bytes.ct_eq(&[0u8; 32])) {
        shared_bytes.zeroize();
        return Err("Low-order X25519 point rejected".to_string());
    }

    let mut kek = rfc6637_kdf(
        &shared_bytes,
        subkey.kdf_hash,
        subkey.kdf_cipher,
        &subkey.fingerprint,
    )?;
    shared_bytes.zeroize();

    let unwrapped_res = aes_key_unwrap(&kek, wrapped);
    kek.zeroize();
    let mut padded = unwrapped_res?;

    let unpadded = pkcs5_unpad(&padded).map(|s| s.to_vec());
    padded.zeroize();
    let mut frame = unpadded?;

    if frame.len() < 19 {
        frame.zeroize();
        return Err("Unexpected OpenPGP session key frame length".to_string());
    }
    let key_len = match frame[0] {
        SYM_AES128 => 16usize,
        SYM_AES192 => 24usize,
        SYM_AES256 => 32usize,
        _ => {
            frame.zeroize();
            return Err("Unexpected OpenPGP session key algorithm".to_string());
        }
    };
    if frame.len() != 1 + key_len + 2 {
        frame.zeroize();
        return Err("Unexpected OpenPGP session key length".to_string());
    }

    let mut session_key = frame[1..1 + key_len].to_vec();
    let expected_csum = u16::from_be_bytes([frame[1 + key_len], frame[2 + key_len]]);
    frame.zeroize();

    let actual_csum = session_key
        .iter()
        .fold(0u16, |acc, &b| acc.wrapping_add(b as u16));
    if !bool::from(
        actual_csum
            .to_be_bytes()
            .ct_eq(&expected_csum.to_be_bytes()),
    ) {
        session_key.zeroize();
        return Err("OpenPGP session key checksum mismatch".to_string());
    }

    Ok(session_key)
}

fn rfc6637_kdf(
    shared: &[u8; 32],
    kdf_hash: u8,
    kdf_cipher: u8,
    fingerprint: &[u8; 20],
) -> Result<Vec<u8>, String> {
    let key_len = match kdf_cipher {
        7 => 16,
        8 => 24,
        9 => 32,
        _ => return Err("Unsupported OpenPGP KDF cipher".to_string()),
    };

    let mut input = Vec::with_capacity(4 + 32 + 1 + CV25519_OID.len() + 5 + 20 + 20);
    input.extend_from_slice(&[0, 0, 0, 1]);
    input.extend_from_slice(shared);
    input.push(CV25519_OID.len() as u8);
    input.extend_from_slice(&CV25519_OID);
    input.extend_from_slice(&[ALGO_ECDH, 3, 1, kdf_hash, kdf_cipher]);
    input.extend_from_slice(b"Anonymous Sender    ");
    input.extend_from_slice(fingerprint);

    let mut digest_bytes: Vec<u8> = match kdf_hash {
        8 => Sha256::digest(&input).to_vec(),
        9 => Sha384::digest(&input).to_vec(),
        10 => Sha512::digest(&input).to_vec(),
        _ => {
            input.zeroize();
            return Err("Unsupported OpenPGP KDF hash".to_string());
        }
    };
    input.zeroize();

    digest_bytes.truncate(key_len);
    Ok(digest_bytes)
}

fn aes_ecb_decrypt_block(kek: &[u8], block: &mut [u8; 16]) -> Result<(), String> {
    let mut arr = Array::from(*block);
    match kek.len() {
        16 => Aes128::new_from_slice(kek)
            .map_err(|_| "Invalid AES-128 KEK".to_string())?
            .decrypt_block(&mut arr),
        24 => Aes192::new_from_slice(kek)
            .map_err(|_| "Invalid AES-192 KEK".to_string())?
            .decrypt_block(&mut arr),
        32 => Aes256::new_from_slice(kek)
            .map_err(|_| "Invalid AES-256 KEK".to_string())?
            .decrypt_block(&mut arr),
        _ => return Err("Invalid AES KEK length".to_string()),
    }
    block.copy_from_slice(arr.as_slice());
    arr.as_mut_slice().zeroize();
    Ok(())
}

fn aes_ecb_encrypt_block(kek: &[u8], block: &mut [u8; 16]) -> Result<(), String> {
    let mut arr = Array::from(*block);
    match kek.len() {
        16 => Aes128::new_from_slice(kek)
            .map_err(|_| "Invalid AES-128 KEK".to_string())?
            .encrypt_block(&mut arr),
        24 => Aes192::new_from_slice(kek)
            .map_err(|_| "Invalid AES-192 KEK".to_string())?
            .encrypt_block(&mut arr),
        32 => Aes256::new_from_slice(kek)
            .map_err(|_| "Invalid AES-256 KEK".to_string())?
            .encrypt_block(&mut arr),
        _ => return Err("Invalid AES KEK length".to_string()),
    }
    block.copy_from_slice(arr.as_slice());
    arr.as_mut_slice().zeroize();
    Ok(())
}

fn aes_key_unwrap(kek: &[u8], wrapped: &[u8]) -> Result<Vec<u8>, String> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return Err("Invalid RFC 3394 wrapped key length".to_string());
    }
    let n = (wrapped.len() / 8) - 1;
    let mut a = [0u8; 8];
    a.copy_from_slice(&wrapped[0..8]);

    let mut r = vec![[0u8; 8]; n];
    for (idx, chunk) in wrapped[8..].as_chunks::<8>().0.iter().enumerate() {
        r[idx] = *chunk;
    }

    let mut block = [0u8; 16];
    for j in (0..=5usize).rev() {
        for i in (1..=n).rev() {
            let t = ((n * j) + i) as u64;
            let a_xor_t = (u64::from_be_bytes(a) ^ t).to_be_bytes();
            block[0..8].copy_from_slice(&a_xor_t);
            block[8..16].copy_from_slice(&r[i - 1]);
            aes_ecb_decrypt_block(kek, &mut block)?;
            a.copy_from_slice(&block[0..8]);
            r[i - 1].copy_from_slice(&block[8..16]);
        }
    }
    block.zeroize();

    if !bool::from(a.ct_eq(&[0xA6u8; 8])) {
        for blk in &mut r {
            blk.zeroize();
        }
        return Err("RFC 3394 key unwrap integrity check failed".to_string());
    }

    let mut out = Vec::with_capacity(n * 8);
    for mut blk in r {
        out.extend_from_slice(&blk);
        blk.zeroize();
    }
    Ok(out)
}

pub fn aes_key_wrap(kek: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.len() < 16 || !plaintext.len().is_multiple_of(8) {
        return Err("Invalid RFC 3394 plaintext length".to_string());
    }
    let n = plaintext.len() / 8;
    let mut a = [0xA6u8; 8];
    let mut r = vec![[0u8; 8]; n];
    for (idx, chunk) in plaintext.as_chunks::<8>().0.iter().enumerate() {
        r[idx] = *chunk;
    }

    let mut block = [0u8; 16];
    for j in 0..=5usize {
        for i in 1..=n {
            block[0..8].copy_from_slice(&a);
            block[8..16].copy_from_slice(&r[i - 1]);
            aes_ecb_encrypt_block(kek, &mut block)?;
            let t = ((n * j) + i) as u64;
            let msb = u64::from_be_bytes(block[0..8].try_into().expect("8B"));
            a = (msb ^ t).to_be_bytes();
            r[i - 1].copy_from_slice(&block[8..16]);
        }
    }
    block.zeroize();

    let mut out = Vec::with_capacity((n + 1) * 8);
    out.extend_from_slice(&a);
    for blk in r {
        out.extend_from_slice(&blk);
    }
    Ok(out)
}

fn pkcs5_unpad(data: &[u8]) -> Result<&[u8], String> {
    let Some(&pad_byte) = data.last() else {
        return Err("Empty padded key frame".to_string());
    };
    let pad = pad_byte as usize;
    if !(1..=8).contains(&pad) || pad > data.len() {
        return Err("Invalid PKCS#5 padding length".to_string());
    }
    let mut bad = 0u8;
    for &b in &data[data.len() - pad..] {
        bad |= b ^ pad_byte;
    }
    if bad != 0 {
        return Err("Invalid PKCS#5 padding bytes".to_string());
    }
    Ok(&data[..data.len() - pad])
}

fn decrypt_seipd_v1(session_key: &[u8], seipd: &[u8]) -> Result<Vec<u8>, String> {
    if seipd.len() < 42 || seipd[0] != 1 {
        return Err("Invalid SEIPD v1 packet".to_string());
    }
    let ciphertext = &seipd[1..];
    let mut plain = aes_cfb128_decrypt(session_key, ciphertext)?;

    let mdc_hdr_pos = plain.len() - 22;
    let mdc_input = &plain[..plain.len() - 20];
    let expected_mdc = ring_digest(&SHA1_FOR_LEGACY_USE_ONLY, mdc_input);
    let actual_mdc = &plain[plain.len() - 20..];

    let prefix_ok = plain[14].ct_eq(&plain[16]) & plain[15].ct_eq(&plain[17]);
    let mdc_hdr_ok = plain[mdc_hdr_pos].ct_eq(&0xD3u8) & plain[mdc_hdr_pos + 1].ct_eq(&0x14u8);
    let mdc_ok = expected_mdc.as_ref().ct_eq(actual_mdc);

    if !bool::from(prefix_ok & mdc_hdr_ok & mdc_ok) {
        plain.zeroize();
        return Err("SEIPD v1 decryption verification failed".to_string());
    }

    let inner_packets_res = parse_packets(&plain[18..mdc_hdr_pos]);
    plain.zeroize();
    let inner_packets = inner_packets_res?;

    extract_literal_from_packets(inner_packets)
}

const MAX_OPENPGP_COMPRESSED_DEPTH: usize = 8;

fn extract_literal_from_packets(packets: Vec<(u8, Vec<u8>)>) -> Result<Vec<u8>, String> {
    extract_literal_from_packets_depth(packets, 0)
}

fn extract_literal_from_packets_depth(
    mut packets: Vec<(u8, Vec<u8>)>,
    depth: usize,
) -> Result<Vec<u8>, String> {
    if depth > MAX_OPENPGP_COMPRESSED_DEPTH {
        for (_, mut body) in packets {
            body.zeroize();
        }
        return Err("OpenPGP compressed packet nesting exceeds maximum depth".to_string());
    }
    let mut drain = packets.drain(..);
    while let Some((tag, mut body)) = drain.next() {
        if tag == TAG_COMPRESSED {
            if body.first().copied() == Some(0) && body.len() > 1 {
                if depth >= MAX_OPENPGP_COMPRESSED_DEPTH {
                    body.zeroize();
                    for (_, mut rem) in drain {
                        rem.zeroize();
                    }
                    return Err(
                        "OpenPGP compressed packet nesting exceeds maximum depth".to_string()
                    );
                }
                let nested_res = parse_packets(&body[1..]);
                body.zeroize();
                if let Ok(nested) = nested_res {
                    match extract_literal_from_packets_depth(nested, depth + 1) {
                        Ok(found) => {
                            for (_, mut rem) in drain {
                                rem.zeroize();
                            }
                            return Ok(found);
                        }
                        Err(err) if err.contains("maximum depth") => {
                            for (_, mut rem) in drain {
                                rem.zeroize();
                            }
                            return Err(err);
                        }
                        Err(_) => {}
                    }
                }
                continue;
            }
            body.zeroize();
            continue;
        }
        if tag == TAG_LITERAL {
            if body.len() < 6 {
                body.zeroize();
                for (_, mut rem) in drain {
                    rem.zeroize();
                }
                return Err("Malformed OpenPGP literal packet".to_string());
            }
            let fname_len = body[1] as usize;
            let header_len = 2usize.saturating_add(fname_len).saturating_add(4);
            if body.len() < header_len {
                body.zeroize();
                for (_, mut rem) in drain {
                    rem.zeroize();
                }
                return Err("Truncated OpenPGP literal packet header".to_string());
            }
            let literal_payload = body[header_len..].to_vec();
            body.zeroize();
            for (_, mut rem) in drain {
                rem.zeroize();
            }
            return Ok(literal_payload);
        }
        body.zeroize();
    }

    Err("Missing OpenPGP literal data packet inside SEIPD v1".to_string())
}

fn aes_cfb128_decrypt(key: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    let mut prev = [0u8; 16];
    let mut out = Vec::with_capacity(ciphertext.len());

    for chunk in ciphertext.chunks(16) {
        let mut ks = prev;
        aes_ecb_encrypt_block(key, &mut ks)?;
        for (i, &c) in chunk.iter().enumerate() {
            out.push(c ^ ks[i]);
        }
        if chunk.len() == 16 {
            prev.copy_from_slice(chunk);
        }
        ks.zeroize();
    }
    prev.zeroize();
    Ok(out)
}

fn aes256_cfb128_encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new(&Array::from(*key));
    let mut prev = [0u8; 16];
    let mut out = Vec::with_capacity(plaintext.len());

    for chunk in plaintext.chunks(16) {
        let mut ks = Array::from(prev);
        cipher.encrypt_block(&mut ks);
        let start = out.len();
        for (i, &p) in chunk.iter().enumerate() {
            out.push(p ^ ks[i]);
        }
        if chunk.len() == 16 {
            prev.copy_from_slice(&out[start..start + 16]);
        }
        ks.as_mut_slice().zeroize();
    }
    prev.zeroize();
    out
}

fn v4_fingerprint(pub_body: &[u8]) -> [u8; 20] {
    let len_u16 = (pub_body.len() as u16).to_be_bytes();
    let mut buf = Vec::with_capacity(3 + pub_body.len());
    buf.push(0x99);
    buf.extend_from_slice(&len_u16);
    buf.extend_from_slice(pub_body);
    let dig = ring_digest(&SHA1_FOR_LEGACY_USE_ONLY, &buf);
    let mut fp = [0u8; 20];
    fp.copy_from_slice(dig.as_ref());
    fp
}

fn parse_secret_ecdh_packet(body: &[u8]) -> Option<Curve25519SecretSubkey> {
    if body.len() < 24 || body[0] != 4 || body[5] != ALGO_ECDH {
        return None;
    }
    let oid_len = body[6] as usize;
    if body.len() < 7 + oid_len + 2 {
        return None;
    }
    if body[7..7 + oid_len] != CV25519_OID {
        return None;
    }

    let (point, after_point) = read_mpi(body, 7 + oid_len)?;
    if point.len() != 33 || point[0] != 0x40 {
        return None;
    }
    let mut pub_u = [0u8; 32];
    pub_u.copy_from_slice(&point[1..33]);

    if after_point >= body.len() {
        return None;
    }
    let kdf_len = body[after_point] as usize;
    if kdf_len < 3 || after_point + 1 + kdf_len > body.len() {
        return None;
    }
    if body[after_point + 1] != 1 {
        return None;
    }
    let kdf_hash = body[after_point + 2];
    let kdf_cipher = body[after_point + 3];
    if !(8..=10).contains(&kdf_hash) || !(7..=9).contains(&kdf_cipher) {
        return None;
    }

    let pub_end = after_point + 1 + kdf_len;
    if pub_end >= body.len() {
        return None;
    }
    let s2k_usage = body[pub_end];
    if s2k_usage != 0 {
        return None;
    }

    let (scalar_mpi, _after_scalar) = read_mpi(body, pub_end + 1)?;
    if scalar_mpi.is_empty() || scalar_mpi.len() > 32 {
        return None;
    }

    let scalar = resolve_verified_x25519_scalar(scalar_mpi, &pub_u)?;
    let fingerprint = v4_fingerprint(&body[..pub_end]);
    let mut key_id = [0u8; 8];
    key_id.copy_from_slice(&fingerprint[12..20]);

    Some(Curve25519SecretSubkey {
        fingerprint,
        key_id,
        pub_u,
        scalar,
        kdf_hash,
        kdf_cipher,
    })
}

fn resolve_verified_x25519_scalar(
    scalar_mpi: &[u8],
    expected_pub_u: &[u8; 32],
) -> Option<[u8; 32]> {
    let n = scalar_mpi.len();
    let mut left_padded = [0u8; 32];
    left_padded[32 - n..].copy_from_slice(scalar_mpi);

    let mut be_reversed = left_padded;
    be_reversed.reverse();

    let mut right_padded = [0u8; 32];
    right_padded[..n].copy_from_slice(scalar_mpi);

    let mut right_reversed = right_padded;
    right_reversed.reverse();

    let mut candidates = [be_reversed, left_padded, right_padded, right_reversed];
    let mut matched: Option<[u8; 32]> = None;

    for cand in &candidates {
        let sk = X25519Secret::from(*cand);
        let pk = X25519PublicKey::from(&sk);
        if bool::from(pk.as_bytes().ct_eq(expected_pub_u)) {
            matched = Some(*cand);
            break;
        }
    }

    for cand in &mut candidates {
        cand.zeroize();
    }
    left_padded.zeroize();
    be_reversed.zeroize();
    right_padded.zeroize();
    right_reversed.zeroize();

    matched
}

fn read_mpi(buf: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    if pos + 2 > buf.len() {
        return None;
    }
    let bits = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    let byte_len = bits.div_ceil(8);
    let end = pos.checked_add(2)?.checked_add(byte_len)?;
    if end > buf.len() {
        return None;
    }
    Some((&buf[pos + 2..end], end))
}

fn maybe_dearmor(raw: &[u8], label: &str) -> Result<Vec<u8>, String> {
    let trimmed_ascii = {
        let mut idx = 0;
        while idx < raw.len() && raw[idx].is_ascii_whitespace() {
            idx += 1;
        }
        &raw[idx..]
    };

    if !trimmed_ascii.starts_with(b"-----BEGIN ") {
        return Ok(raw.to_vec());
    }

    let text = std::str::from_utf8(raw).map_err(|_| "Invalid UTF-8 in armored PGP block")?;
    let begin_marker = format!("-----BEGIN {label}-----");
    let end_marker = format!("-----END {label}-----");

    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let start_idx = lines
        .iter()
        .position(|&l| l == begin_marker)
        .ok_or_else(|| format!("Missing {begin_marker}"))?;
    let after_begin = &lines[start_idx + 1..];
    let end_idx = after_begin
        .iter()
        .position(|&l| l == end_marker)
        .ok_or_else(|| format!("Missing {end_marker}"))?;
    let body_lines = &after_begin[..end_idx];

    let start_b64 = if body_lines.iter().any(|l| l.contains(": ")) {
        body_lines
            .iter()
            .position(|&l| l.is_empty())
            .map(|i| i + 1)
            .unwrap_or(0)
    } else {
        0
    };

    let mut b64_joined = String::new();
    for &line in &body_lines[start_b64..] {
        if !line.is_empty() && !line.starts_with('=') {
            b64_joined.push_str(line);
        }
    }

    BASE64_STANDARD
        .decode(b64_joined)
        .map_err(|e| format!("Invalid armored PGP base64: {e}"))
}

fn parse_packets(data: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos < data.len() {
        let ctb = data[pos];
        pos += 1;
        if (ctb & 0x80) == 0 {
            return Err("Invalid OpenPGP packet header bit".to_string());
        }

        if (ctb & 0x40) != 0 {
            let tag = ctb & 0x3F;
            let mut body = Vec::new();
            loop {
                if pos >= data.len() {
                    return Err("Truncated OpenPGP new-format length".to_string());
                }
                let first = data[pos];
                pos += 1;
                if first < 192 {
                    let len = first as usize;
                    if pos + len > data.len() {
                        return Err("Truncated OpenPGP packet body".to_string());
                    }
                    body.extend_from_slice(&data[pos..pos + len]);
                    pos += len;
                    break;
                } else if (192..=223).contains(&first) {
                    if pos >= data.len() {
                        return Err("Truncated 2-byte OpenPGP length".to_string());
                    }
                    let second = data[pos] as usize;
                    pos += 1;
                    let len = (((first as usize) - 192) << 8) + second + 192;
                    if pos + len > data.len() {
                        return Err("Truncated OpenPGP packet body".to_string());
                    }
                    body.extend_from_slice(&data[pos..pos + len]);
                    pos += len;
                    break;
                } else if first == 255 {
                    if pos + 4 > data.len() {
                        return Err("Truncated 5-byte OpenPGP length".to_string());
                    }
                    let len = u32::from_be_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]) as usize;
                    pos += 4;
                    let end = pos
                        .checked_add(len)
                        .filter(|&e| e <= data.len())
                        .ok_or_else(|| "Truncated OpenPGP packet body".to_string())?;
                    body.extend_from_slice(&data[pos..end]);
                    pos = end;
                    break;
                } else {
                    let chunk_len = 1usize << (first & 0x1F);
                    let end = pos
                        .checked_add(chunk_len)
                        .filter(|&e| e <= data.len())
                        .ok_or_else(|| "Truncated OpenPGP partial packet body".to_string())?;
                    body.extend_from_slice(&data[pos..end]);
                    pos = end;
                }
            }
            out.push((tag, body));
        } else {
            let tag = (ctb >> 2) & 0x0F;
            let len_type = ctb & 0x03;
            let len = match len_type {
                0 => {
                    if pos >= data.len() {
                        return Err("Truncated old-format 1B length".to_string());
                    }
                    let l = data[pos] as usize;
                    pos += 1;
                    l
                }
                1 => {
                    if pos + 2 > data.len() {
                        return Err("Truncated old-format 2B length".to_string());
                    }
                    let l = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
                    pos += 2;
                    l
                }
                2 => {
                    if pos + 4 > data.len() {
                        return Err("Truncated old-format 4B length".to_string());
                    }
                    let l = u32::from_be_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]) as usize;
                    pos += 4;
                    l
                }
                _ => data.len() - pos,
            };
            let end = pos
                .checked_add(len)
                .filter(|&e| e <= data.len())
                .ok_or_else(|| "Truncated OpenPGP old-format packet body".to_string())?;
            out.push((tag, data[pos..end].to_vec()));
            pos = end;
        }
    }

    Ok(out)
}

fn encode_new_packet(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(0xC0 | (tag & 0x3F));
    let len = body.len();
    if len < 192 {
        out.push(len as u8);
    } else if len < 8384 {
        let adj = len - 192;
        out.push(((adj >> 8) as u8) + 192);
        out.push((adj & 0xFF) as u8);
    } else {
        out.push(255);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn encode_mpi(bytes: &[u8]) -> Vec<u8> {
    let stripped = match bytes.iter().position(|&b| b != 0) {
        Some(idx) => &bytes[idx..],
        None => &[][..],
    };
    if stripped.is_empty() {
        return vec![0, 0];
    }
    let lead_bits = 8 - (stripped[0].leading_zeros() as usize);
    let total_bits = ((stripped.len() - 1) * 8 + lead_bits) as u16;
    let mut out = Vec::with_capacity(2 + stripped.len());
    out.extend_from_slice(&total_bits.to_be_bytes());
    out.extend_from_slice(stripped);
    out
}

pub fn build_openpgp_cv25519_secret_key_packet(
    x25519_seed: &[u8; 32],
    created_unix: u32,
    big_endian_mpi: bool,
) -> (Vec<u8>, [u8; 20], [u8; 32]) {
    let sk = X25519Secret::from(*x25519_seed);
    let pub_u = *X25519PublicKey::from(&sk).as_bytes();

    let mut point = [0u8; 33];
    point[0] = 0x40;
    point[1..33].copy_from_slice(&pub_u);

    let mut pub_body = Vec::new();
    pub_body.push(4);
    pub_body.extend_from_slice(&created_unix.to_be_bytes());
    pub_body.push(ALGO_ECDH);
    pub_body.push(CV25519_OID.len() as u8);
    pub_body.extend_from_slice(&CV25519_OID);
    pub_body.extend_from_slice(&encode_mpi(&point));
    pub_body.extend_from_slice(&[3, 1, 8, 9]);

    let fp = v4_fingerprint(&pub_body);

    let mut clamped = Zeroizing::new(sk.to_bytes());
    if big_endian_mpi {
        clamped.reverse();
    }
    let scalar_mpi = Zeroizing::new(encode_mpi(&*clamped));

    let csum: u16 = scalar_mpi
        .iter()
        .fold(0u16, |acc, &b| acc.wrapping_add(b as u16));

    let mut sec_body = Zeroizing::new(pub_body);
    sec_body.push(0);
    sec_body.extend_from_slice(&scalar_mpi);
    sec_body.extend_from_slice(&csum.to_be_bytes());

    let _ = (TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY);
    (encode_new_packet(TAG_SECRET_SUBKEY, &sec_body), fp, pub_u)
}

pub fn encrypt_openpgp_v3_message(
    recipient_fingerprint: &[u8; 20],
    recipient_pub_u: &[u8; 32],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let mut esk_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *esk_bytes).map_err(|_| "Entropy unavailable".to_string())?;
    let esk = X25519Secret::from(*esk_bytes);
    let epk_u = *X25519PublicKey::from(&esk).as_bytes();

    let shared = esk.diffie_hellman(&X25519PublicKey::from(*recipient_pub_u));
    if !shared.was_contributory() {
        return Err("Invalid low-order X25519 recipient public key".to_string());
    }
    let shared_bytes = Zeroizing::new(*shared.as_bytes());
    let kek = Zeroizing::new(rfc6637_kdf(&shared_bytes, 8, 9, recipient_fingerprint)?);

    let mut session_key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *session_key).map_err(|_| "Entropy unavailable".to_string())?;
    let csum: u16 = session_key
        .iter()
        .fold(0u16, |acc, &b| acc.wrapping_add(b as u16));

    let mut key_frame = Zeroizing::new(Vec::with_capacity(40));
    key_frame.push(SYM_AES256);
    key_frame.extend_from_slice(&*session_key);
    key_frame.extend_from_slice(&csum.to_be_bytes());
    let pad = 8 - (key_frame.len() % 8);
    key_frame.extend(std::iter::repeat_n(pad as u8, pad));

    let wrapped = aes_key_wrap(&kek, &key_frame)?;

    let mut ephem_point = [0u8; 33];
    ephem_point[0] = 0x40;
    ephem_point[1..33].copy_from_slice(&epk_u);

    let mut pkesk_body = Vec::new();
    pkesk_body.push(3);
    pkesk_body.extend_from_slice(&recipient_fingerprint[12..20]);
    pkesk_body.push(ALGO_ECDH);
    pkesk_body.extend_from_slice(&encode_mpi(&ephem_point));
    pkesk_body.push(wrapped.len() as u8);
    pkesk_body.extend_from_slice(&wrapped);

    let mut prefix = Zeroizing::new([0u8; 16]);
    getrandom::fill(&mut *prefix).map_err(|_| "Entropy unavailable".to_string())?;
    let mut lit_body = Zeroizing::new(Vec::with_capacity(6 + plaintext.len()));
    lit_body.extend_from_slice(&[b'b', 0, 0, 0, 0, 0]);
    lit_body.extend_from_slice(plaintext);
    let literal_pkt = Zeroizing::new(encode_new_packet(TAG_LITERAL, &lit_body));

    let mut mdc_input = Zeroizing::new(Vec::with_capacity(18 + literal_pkt.len() + 22));
    mdc_input.extend_from_slice(&*prefix);
    mdc_input.extend_from_slice(&prefix[14..16]);
    mdc_input.extend_from_slice(&literal_pkt);
    mdc_input.extend_from_slice(&[0xD3, 0x14]);
    let mdc = ring_digest(&SHA1_FOR_LEGACY_USE_ONLY, &mdc_input);
    mdc_input.extend_from_slice(mdc.as_ref());

    let encrypted_data = aes256_cfb128_encrypt(&session_key, &mdc_input);

    let mut seipd_body = Vec::with_capacity(1 + encrypted_data.len());
    seipd_body.push(1);
    seipd_body.extend_from_slice(&encrypted_data);

    let mut msg = encode_new_packet(TAG_PKESK, &pkesk_body);
    msg.extend_from_slice(&encode_new_packet(TAG_SEIPD, &seipd_body));
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_uncompressed(inner: &[u8], depth: usize) -> Vec<u8> {
        let mut cur = inner.to_vec();
        for _ in 0..depth {
            let mut body = Vec::with_capacity(1 + cur.len());
            body.push(0);
            body.extend_from_slice(&cur);
            cur = encode_new_packet(TAG_COMPRESSED, &body);
        }
        cur
    }

    #[test]
    fn extract_literal_enforces_compressed_recursion_depth_cap() {
        let mut lit_body = vec![b'b', 0, 0, 0, 0, 0];
        lit_body.extend_from_slice(b"deep-payload");
        let literal_pkt = encode_new_packet(TAG_LITERAL, &lit_body);

        let at_limit = wrap_uncompressed(&literal_pkt, MAX_OPENPGP_COMPRESSED_DEPTH);
        let parsed_ok = parse_packets(&at_limit).unwrap();
        assert_eq!(
            extract_literal_from_packets(parsed_ok).unwrap(),
            b"deep-payload"
        );

        let over_limit = wrap_uncompressed(&literal_pkt, MAX_OPENPGP_COMPRESSED_DEPTH + 1);
        let parsed_deep = parse_packets(&over_limit).unwrap();
        let err = extract_literal_from_packets(parsed_deep).unwrap_err();
        assert!(
            err.contains("maximum depth"),
            "expected recursion depth error, got: {err}"
        );
    }
}
