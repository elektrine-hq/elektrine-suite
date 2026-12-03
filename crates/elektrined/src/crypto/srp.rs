use num_bigint::BigUint;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub fn zeroize_biguint(val: &mut BigUint) {
    let bits = val.bits();
    for b in 0..bits {
        val.set_bit(b, false);
    }
    std::hint::black_box(&*val);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub const RFC5054_4096_N_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E08",
    "8A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B",
    "302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9",
    "A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE6",
    "49286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8",
    "FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D",
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C",
    "180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D",
    "04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7D",
    "B3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D226",
    "1AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C",
    "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFC",
    "E0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B26",
    "99C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB",
    "04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2",
    "233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127",
    "D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199",
    "FFFFFFFFFFFFFFFF"
);

pub const G: u32 = 5;
pub const N_LEN: usize = 512;

pub const LEGACY_N_HEX: &str = concat!(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
    "3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
    "A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
    "ABF5AE8CDB0933D71E8C94E74A9561E6B3EEBBC3636A4A13F1EFDC6C551302AE",
    "98DF19969DDBD406D197E950B1E9855909E36AB41C46043429DC647AD4F96FB3",
    "1A113CDD760C2C7E71558C1D4B6E0C6473190E874AD7C66B2BB7DFEFC6006E8C",
    "000000000000000000000001"
);

pub fn get_rfc_n() -> BigUint {
    BigUint::parse_bytes(RFC5054_4096_N_HEX.as_bytes(), 16).expect("valid RFC 5054 prime")
}

pub fn get_legacy_n() -> BigUint {
    BigUint::parse_bytes(LEGACY_N_HEX.as_bytes(), 16).expect("valid legacy group modulus")
}

pub fn i2osp(val: &BigUint, len: usize) -> Vec<u8> {
    let bytes = Zeroizing::new(val.to_bytes_be());
    if bytes.len() >= len {
        bytes[bytes.len() - len..].to_vec()
    } else {
        let mut padded = vec![0u8; len - bytes.len()];
        padded.extend_from_slice(&bytes);
        padded
    }
}

pub fn srp_k(n: &BigUint) -> BigUint {
    let mut hasher = Sha256::new();
    hasher.update(i2osp(n, N_LEN));
    hasher.update(i2osp(&BigUint::from(G), N_LEN));
    BigUint::from_bytes_be(&hasher.finalize())
}

pub fn srp_u(a_pub: &BigUint, b_pub: &BigUint) -> BigUint {
    let mut hasher = Sha256::new();
    hasher.update(i2osp(a_pub, N_LEN));
    hasher.update(i2osp(b_pub, N_LEN));
    BigUint::from_bytes_be(&hasher.finalize())
}

pub fn srp_x(identity: &str, password_secret: &str, salt: &[u8]) -> BigUint {
    let mut inner = Sha256::new();
    inner.update(identity.as_bytes());
    inner.update(b":");
    inner.update(password_secret.as_bytes());
    let mut inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(salt);
    outer.update(inner_hash);
    inner_hash.as_mut_slice().zeroize();
    let mut outer_hash = outer.finalize();
    let res = BigUint::from_bytes_be(&outer_hash);
    outer_hash.as_mut_slice().zeroize();
    res
}

pub fn srp_verifier(x: &BigUint, n: &BigUint) -> BigUint {
    BigUint::from(G).modpow(x, n)
}

pub struct SrpClientSession {
    a_priv: BigUint,
    pub a_pub: BigUint,
}

impl Zeroize for SrpClientSession {
    fn zeroize(&mut self) {
        zeroize_biguint(&mut self.a_priv);
    }
}

impl Drop for SrpClientSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl SrpClientSession {
    pub fn new(n: &BigUint) -> Self {
        let g = BigUint::from(G);
        let mut a_bytes = Zeroizing::new([0u8; 32]);
        loop {
            crate::crypto::b64::fill_csprng(&mut *a_bytes);
            let mut a_priv = BigUint::from_bytes_be(&*a_bytes);
            if a_priv == BigUint::from(0u32) {
                zeroize_biguint(&mut a_priv);
                continue;
            }
            let a_pub = g.modpow(&a_priv, n);
            if &a_pub % n != BigUint::from(0u32) {
                return Self { a_priv, a_pub };
            }
            zeroize_biguint(&mut a_priv);
        }
    }

    pub fn compute_proof(
        &self,
        identity: &str,
        password_secret: &str,
        salt: &[u8],
        b_pub: &BigUint,
        n: &BigUint,
    ) -> Result<([u8; 32], [u8; 32]), &'static str> {
        let zero = BigUint::from(0u32);
        if b_pub % n == zero {
            return Err("invalid_server_public_key");
        }

        let u = srp_u(&self.a_pub, b_pub);
        if u == zero {
            return Err("invalid_scrambling_parameter");
        }

        let k = srp_k(n);
        let mut x = srp_x(identity, password_secret, salt);
        let g = BigUint::from(G);

        let gx = g.modpow(&x, n);
        let kgx = (&k * &gx) % n;
        let base = if b_pub >= &kgx {
            (b_pub - &kgx) % n
        } else {
            (b_pub + n - &kgx) % n
        };

        let mut ux = &u * &x;
        zeroize_biguint(&mut x);
        let mut exp = &self.a_priv + &ux;
        zeroize_biguint(&mut ux);
        let mut s_secret = base.modpow(&exp, n);
        zeroize_biguint(&mut exp);
        if s_secret == zero {
            zeroize_biguint(&mut s_secret);
            return Err("invalid_shared_secret");
        }

        let s_bytes = Zeroizing::new(i2osp(&s_secret, N_LEN));
        zeroize_biguint(&mut s_secret);
        let mut k_sess_digest = Sha256::digest(&*s_bytes);
        let mut k_sess = [0u8; 32];
        k_sess.copy_from_slice(&k_sess_digest);
        k_sess_digest.as_mut_slice().zeroize();

        let m1 = srp_m1(identity, salt, &self.a_pub, b_pub, &k_sess, n);
        Ok((m1, k_sess))
    }
}

pub fn srp_m1(
    identity: &str,
    salt: &[u8],
    a_pub: &BigUint,
    b_pub: &BigUint,
    k_sess: &[u8; 32],
    n: &BigUint,
) -> [u8; 32] {
    let hn = Sha256::digest(i2osp(n, N_LEN));
    let hg = Sha256::digest(i2osp(&BigUint::from(G), N_LEN));

    let mut hn_xor_hg = [0u8; 32];
    for i in 0..32 {
        hn_xor_hg[i] = hn[i] ^ hg[i];
    }

    let hi = Sha256::digest(identity.as_bytes());

    let mut m1_hasher = Sha256::new();
    m1_hasher.update(hn_xor_hg);
    m1_hasher.update(hi);
    m1_hasher.update(salt);
    m1_hasher.update(i2osp(a_pub, N_LEN));
    m1_hasher.update(i2osp(b_pub, N_LEN));
    m1_hasher.update(k_sess);

    let res = m1_hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}

pub fn srp_m2(a_pub: &BigUint, m1: &[u8; 32], k_sess: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(i2osp(a_pub, N_LEN));
    hasher.update(m1);
    hasher.update(k_sess);
    let res = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    out
}
