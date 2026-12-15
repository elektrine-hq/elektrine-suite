//! Self-contained Goldilocks-field (`p = 2^64 - 2^32 + 1`) Poseidon2-GL12
//! DEEP-ALI + FRI STARK prover and verifier for Key Transparency append-only
//! consistency transitions with >= 128-bit cryptographic soundness.
//!
//! Cryptographic architecture (`elektrine-kt-stark-goldilocks-v2`):
//! - Real **Poseidon2-GL12** Goldilocks sponge (`t = 12`, S-box `x^7` via cubic
//!   auxiliary columns `U_i = (x_i)^3`, external MDS `M_E`, internal MDS `M_I`)
//!   arithmetized directly inside the 128-row × 32-column AIR trace:
//!   - Rows `0..63`: every RFC 6962 step absorbs `[bit, delta_acc, active,
//!     fr_fe, sr_fe, dir_flag, step_count, c_node_fe]` into the 12-lane sponge
//!     state and applies a full Poseidon2-GL12 external round (`x^7` + `M_E`),
//!     while enforcing bit decomposition of `delta = new_size - old_size` and
//!     RFC 6962 consistency invariants.
//!   - Row `63 -> 64`: absorbs the 8 injective 32-bit limbs of `old_root`.
//!   - Rows `64..95`: full 31-round Poseidon2-GL12 permutation A (`R_F = 8`,
//!     `R_P = 23`).
//!   - Row `95 -> 96`: absorbs the 8 injective 32-bit limbs of `new_root`.
//!   - Rows `96..127`: full 31-round Poseidon2-GL12 permutation B, outputting
//!     the public 256-bit `sponge_digest` at row `127`.
//! - Quadratic extension field `F_{p^2} = F_p[w]/(w^2 - 7)` (`7` is a quadratic
//!   non-residue mod `p`) for all Fiat-Shamir challenges (`alpha`, OOD point
//!   `z ∈ F_{p^2} \ F_p`, `beta`, `fri_alpha[0..7]`) and FRI folding layers
//!   (~128-bit algebraic / DEEP-ALI soundness).
//! - `NUM_QUERIES = 40` distinct LDE queries at `BLOWUP = 8` (`40 * 3 = 120`
//!   bits) plus `FRI_POW_BITS = 12` Fiat-Shamir PoW grinding = **132-bit**
//!   query soundness, with canonical deduplicated SHA-256 Merkle multiproofs.
//!
//! Bit-compatible with:
//! - Elixir: `Elektrine.KeyTransparency.StarkProof`
//! - JavaScript: `apps/elektrine/assets/js/kt_stark_verifier.js`

use std::sync::OnceLock;

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::EnclaveError;

pub const PROTOCOL_VERSION: &str = "elektrine-kt-stark-goldilocks-v2";
pub const GOLDILOCKS_PRIME: u64 = 0xFFFF_FFFF_0000_0001; // 2^64 - 2^32 + 1 = 18446744069414584321
pub const GOLDILOCKS_PRIME_STR: &str = "18446744069414584321";
pub const COSET_SHIFT: u64 = 7;
/// Quadratic non-residue modulo `p = 2^64 - 2^32 + 1`: `7^((p-1)/2) ≡ p - 1 (mod p)`.
pub const FP2_NON_RESIDUE: u64 = 7;
pub const TWO_ADIC_ROOT_32: u64 = 0x1856_29DC_DA58_878C; // 7^((p-1)/2^32) mod p
pub const INV_2: u64 = 0x7FFF_FFFF_8000_0001; // 2^(p-2) mod p

pub const POSEIDON_WIDTH: usize = 12;
pub const POSEIDON_ROUNDS: usize = 31;
pub const POSEIDON_PARTIAL_START: usize = 4;
pub const POSEIDON_PARTIAL_END: usize = 27;

pub const TRACE_LEN: usize = 128;
pub const TRACE_WIDTH: usize = 32;
pub const QUOTIENT_CHUNKS: usize = 3;
pub const BLOWUP: usize = 8;
pub const LDE_LEN: usize = TRACE_LEN * BLOWUP; // 1024
pub const COMP_LEN: usize = TRACE_LEN * 4; // 512 (max constraint degree = 4 => deg(Q) < 3N = 384)
pub const FRI_ROUNDS: usize = 7; // log2(TRACE_LEN) = 7: 1024 -> 8
pub const NUM_QUERIES: usize = 40; // 40 * log2(8) = 120 bits + 12-bit PoW = 132-bit query soundness
pub const FRI_POW_BITS: u32 = 12;
pub const NUM_DEEP_TERMS: usize = TRACE_WIDTH * 2 + QUOTIENT_CHUNKS; // 67

pub const MAX_TREE_SIZE: u64 = (1u64 << 60) - 1;
pub const MAX_CONSISTENCY_PATH_LEN: usize = 62;
pub const MAX_ORIGIN_LEN: usize = 256;
pub const MAX_TRACE_PROOF_HASHES: usize = NUM_QUERIES * (LDE_LEN.trailing_zeros() as usize);
pub const MAX_QUOTIENT_PROOF_HASHES: usize = NUM_QUERIES * (LDE_LEN.trailing_zeros() as usize);

pub const DOMAIN_KT_SPONGE: u64 = 0x4B54_5350_4F4E_4745; // "KTSPONGE"

const P128: u128 = GOLDILOCKS_PRIME as u128;
const TWO64_MOD_P: u128 = 0xFFFF_FFFF; // 2^64 mod p = 2^32 - 1
const DIAG_INTERNAL: [u64; POSEIDON_WIDTH] = [3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41];

/// Element of `F_{p^2} = F_p[w] / (w^2 - 7)` represented as `[c0, c1] = c0 + c1*w`.
pub type Fp2 = [u64; 2];
pub const FP2_ZERO: Fp2 = [0, 0];
pub const FP2_ONE: Fp2 = [1, 0];

/// Four Goldilocks field elements (~256 bits) for the Poseidon2-GL12 sponge digest.
pub type Fe4 = [u64; 4];

// ---------------------------------------------------------------------------
// Goldilocks Base Field Arithmetic (F_p, p = 2^64 - 2^32 + 1)
// ---------------------------------------------------------------------------

#[inline]
pub fn gf_add(a: u64, b: u64) -> u64 {
    ((a as u128 + b as u128) % P128) as u64
}

#[inline]
pub fn gf_sub(a: u64, b: u64) -> u64 {
    if a >= b {
        a - b
    } else {
        a + (GOLDILOCKS_PRIME - b)
    }
}

#[inline]
pub fn gf_mul(a: u64, b: u64) -> u64 {
    ((a as u128 * b as u128) % P128) as u64
}

pub fn gf_pow(mut base: u64, mut exp: u64) -> u64 {
    let mut acc = 1u64;
    base %= GOLDILOCKS_PRIME;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

pub fn gf_inv(a: u64) -> Option<u64> {
    if a == 0 {
        None
    } else {
        Some(gf_pow(a, GOLDILOCKS_PRIME - 2))
    }
}

pub fn gf_root_of_unity(n: usize) -> u64 {
    debug_assert!(n.is_power_of_two() && n >= 1);
    let k = n.trailing_zeros();
    debug_assert!(k <= 32);
    gf_pow(TWO_ADIC_ROOT_32, 1u64 << (32 - k))
}

fn batch_inv(values: &[u64]) -> Option<Vec<u64>> {
    let n = values.len();
    if n == 0 {
        return Some(Vec::new());
    }
    let mut prefix = Vec::with_capacity(n);
    let mut acc = 1u64;
    for &v in values {
        if v == 0 {
            return None;
        }
        prefix.push(acc);
        acc = gf_mul(acc, v);
    }
    let mut inv_acc = gf_inv(acc)?;
    let mut out = vec![0u64; n];
    for i in (0..n).rev() {
        out[i] = gf_mul(prefix[i], inv_acc);
        inv_acc = gf_mul(inv_acc, values[i]);
    }
    Some(out)
}

/// Reduces a 32-byte digest interpreted as an unsigned 256-bit little-endian
/// integer modulo the Goldilocks prime `p`.
pub fn digest_to_fe(bytes: &[u8; 32]) -> u64 {
    let w0 = u64::from_le_bytes(bytes[0..8].try_into().expect("8 bytes"));
    let w1 = u64::from_le_bytes(bytes[8..16].try_into().expect("8 bytes"));
    let w2 = u64::from_le_bytes(bytes[16..24].try_into().expect("8 bytes"));
    let w3 = u64::from_le_bytes(bytes[24..32].try_into().expect("8 bytes"));

    let mut acc = (w3 as u128) % P128;
    acc = (acc * TWO64_MOD_P + w2 as u128) % P128;
    acc = (acc * TWO64_MOD_P + w1 as u128) % P128;
    acc = (acc * TWO64_MOD_P + w0 as u128) % P128;
    acc as u64
}

/// Injective decomposition of a 32-byte digest into eight 32-bit little-endian
/// Goldilocks field elements (preserves all 256 bits with zero modular reduction).
pub fn bytes32_to_u32_limbs(bytes: &[u8; 32]) -> [u64; 8] {
    core::array::from_fn(|i| {
        u32::from_le_bytes(bytes[i * 4..(i + 1) * 4].try_into().expect("4 bytes")) as u64
    })
}

// ---------------------------------------------------------------------------
// Quadratic Extension Field Arithmetic F_{p^2} = F_p[w] / (w^2 - 7)
// ---------------------------------------------------------------------------

#[inline]
pub fn fp2_from_base(x: u64) -> Fp2 {
    [x, 0]
}

#[inline]
pub fn fp2_add(a: Fp2, b: Fp2) -> Fp2 {
    [gf_add(a[0], b[0]), gf_add(a[1], b[1])]
}

#[inline]
pub fn fp2_add_base(a: Fp2, b: u64) -> Fp2 {
    [gf_add(a[0], b), a[1]]
}

#[inline]
pub fn fp2_sub(a: Fp2, b: Fp2) -> Fp2 {
    [gf_sub(a[0], b[0]), gf_sub(a[1], b[1])]
}

#[inline]
pub fn fp2_sub_base(a: Fp2, b: u64) -> Fp2 {
    [gf_sub(a[0], b), a[1]]
}

#[inline]
pub fn fp2_scale(a: Fp2, s: u64) -> Fp2 {
    [gf_mul(a[0], s), gf_mul(a[1], s)]
}

#[inline]
pub fn fp2_mul(a: Fp2, b: Fp2) -> Fp2 {
    let c0 = gf_add(
        gf_mul(a[0], b[0]),
        gf_mul(FP2_NON_RESIDUE, gf_mul(a[1], b[1])),
    );
    let c1 = gf_add(gf_mul(a[0], b[1]), gf_mul(a[1], b[0]));
    [c0, c1]
}

pub fn fp2_pow(mut base: Fp2, mut exp: u64) -> Fp2 {
    let mut acc = FP2_ONE;
    while exp > 0 {
        if (exp & 1) == 1 {
            acc = fp2_mul(acc, base);
        }
        base = fp2_mul(base, base);
        exp >>= 1;
    }
    acc
}

pub fn fp2_inv(a: Fp2) -> Option<Fp2> {
    let norm = gf_sub(gf_mul(a[0], a[0]), gf_mul(FP2_NON_RESIDUE, gf_mul(a[1], a[1])));
    let inv_norm = gf_inv(norm)?;
    Some([gf_mul(a[0], inv_norm), gf_mul(gf_sub(0, a[1]), inv_norm)])
}

fn fp2_batch_inv(values: &[Fp2]) -> Option<Vec<Fp2>> {
    let n = values.len();
    if n == 0 {
        return Some(Vec::new());
    }
    let mut prefix = Vec::with_capacity(n);
    let mut acc = FP2_ONE;
    for &v in values {
        if v == FP2_ZERO {
            return None;
        }
        prefix.push(acc);
        acc = fp2_mul(acc, v);
    }
    let mut inv_acc = fp2_inv(acc)?;
    let mut out = vec![FP2_ZERO; n];
    for i in (0..n).rev() {
        out[i] = fp2_mul(prefix[i], inv_acc);
        inv_acc = fp2_mul(inv_acc, values[i]);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// NTT & Polynomial Helpers
// ---------------------------------------------------------------------------

fn ntt(values: &mut [u64], invert: bool) {
    let n = values.len();
    debug_assert!(n.is_power_of_two());

    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            values.swap(i, j);
        }
    }

    let mut w_n = gf_root_of_unity(n);
    if invert {
        w_n = gf_inv(w_n).expect("root of unity is nonzero");
    }

    let mut len = 2usize;
    while len <= n {
        let wlen = gf_pow(w_n, (n / len) as u64);
        let half = len / 2;
        for start in (0..n).step_by(len) {
            let mut w = 1u64;
            for k in 0..half {
                let u = values[start + k];
                let v = gf_mul(values[start + k + half], w);
                values[start + k] = gf_add(u, v);
                values[start + k + half] = gf_sub(u, v);
                w = gf_mul(w, wlen);
            }
        }
        len <<= 1;
    }

    if invert {
        let inv_n = gf_inv(n as u64).expect("n is nonzero");
        for v in values.iter_mut() {
            *v = gf_mul(*v, inv_n);
        }
    }
}

fn interpolate_column(col: &[u64; TRACE_LEN]) -> [u64; TRACE_LEN] {
    let mut coeffs = *col;
    ntt(&mut coeffs, true);
    coeffs
}

fn evaluate_coset(coeffs: &[u64], out_len: usize, shift: u64) -> Vec<u64> {
    let mut evals = vec![0u64; out_len];
    let mut s_pow = 1u64;
    for (i, &c) in coeffs.iter().enumerate() {
        evals[i] = gf_mul(c, s_pow);
        s_pow = gf_mul(s_pow, shift);
    }
    ntt(&mut evals, false);
    evals
}

fn interpolate_coset(evals: &[u64], shift: u64) -> Vec<u64> {
    let mut coeffs = evals.to_vec();
    ntt(&mut coeffs, true);
    let inv_shift = gf_inv(shift).expect("coset shift is nonzero");
    let mut inv_pow = 1u64;
    for c in coeffs.iter_mut() {
        *c = gf_mul(*c, inv_pow);
        inv_pow = gf_mul(inv_pow, inv_shift);
    }
    coeffs
}

fn eval_poly_fp2(coeffs: &[u64], x: Fp2) -> Fp2 {
    let mut acc = FP2_ZERO;
    for &c in coeffs.iter().rev() {
        acc = fp2_add_base(fp2_mul(acc, x), c);
    }
    acc
}

// ---------------------------------------------------------------------------
// Poseidon2-GL12 Permutation & Sponge Constants (Base & F_{p^2})
// ---------------------------------------------------------------------------

#[inline]
fn sbox_cube(x: u64) -> u64 {
    gf_mul(gf_mul(x, x), x)
}

#[inline]
fn sbox_pow7_from_cube(x: u64, u: u64) -> u64 {
    gf_mul(gf_mul(u, u), x)
}

#[inline]
fn fp2_sbox_cube(x: Fp2) -> Fp2 {
    fp2_mul(fp2_mul(x, x), x)
}

#[inline]
fn fp2_sbox_pow7_from_cube(x: Fp2, u: Fp2) -> Fp2 {
    fp2_mul(fp2_mul(u, u), x)
}

#[inline]
fn apply_m4(x: [u64; 4]) -> [u64; 4] {
    let x0 = x[0] as u128;
    let x1 = x[1] as u128;
    let x2 = x[2] as u128;
    let x3 = x[3] as u128;
    [
        ((5 * x0 + 7 * x1 + x2 + 3 * x3) % P128) as u64,
        ((4 * x0 + 6 * x1 + x2 + x3) % P128) as u64,
        ((x0 + 3 * x1 + 5 * x2 + 7 * x3) % P128) as u64,
        ((x0 + x1 + 4 * x2 + 6 * x3) % P128) as u64,
    ]
}

fn apply_external_mds(state: &[u64; POSEIDON_WIDTH]) -> [u64; POSEIDON_WIDTH] {
    let mut y = [0u64; POSEIDON_WIDTH];
    for blk in 0..3 {
        let m = apply_m4([
            state[blk * 4],
            state[blk * 4 + 1],
            state[blk * 4 + 2],
            state[blk * 4 + 3],
        ]);
        y[blk * 4..blk * 4 + 4].copy_from_slice(&m);
    }
    let mut s = [0u64; 4];
    for r in 0..4 {
        s[r] = gf_add(gf_add(y[r], y[r + 4]), y[r + 8]);
    }
    let mut out = [0u64; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        out[i] = gf_add(y[i], s[i & 3]);
    }
    out
}

fn apply_internal_mds(state: &[u64; POSEIDON_WIDTH]) -> [u64; POSEIDON_WIDTH] {
    let mut sum: u128 = 0;
    for &v in state {
        sum += v as u128;
    }
    let sum_mod = sum % P128;
    let mut out = [0u64; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        out[i] = (((DIAG_INTERNAL[i] as u128) * (state[i] as u128) + sum_mod) % P128) as u64;
    }
    out
}

#[inline]
fn fp2_apply_m4(x: [Fp2; 4]) -> [Fp2; 4] {
    let y0 = fp2_add(
        fp2_add(fp2_scale(x[0], 5), fp2_scale(x[1], 7)),
        fp2_add(x[2], fp2_scale(x[3], 3)),
    );
    let y1 = fp2_add(
        fp2_add(fp2_scale(x[0], 4), fp2_scale(x[1], 6)),
        fp2_add(x[2], x[3]),
    );
    let y2 = fp2_add(
        fp2_add(x[0], fp2_scale(x[1], 3)),
        fp2_add(fp2_scale(x[2], 5), fp2_scale(x[3], 7)),
    );
    let y3 = fp2_add(
        fp2_add(x[0], x[1]),
        fp2_add(fp2_scale(x[2], 4), fp2_scale(x[3], 6)),
    );
    [y0, y1, y2, y3]
}

fn fp2_apply_external_mds(state: &[Fp2; POSEIDON_WIDTH]) -> [Fp2; POSEIDON_WIDTH] {
    let mut y = [FP2_ZERO; POSEIDON_WIDTH];
    for blk in 0..3 {
        let m = fp2_apply_m4([
            state[blk * 4],
            state[blk * 4 + 1],
            state[blk * 4 + 2],
            state[blk * 4 + 3],
        ]);
        y[blk * 4..blk * 4 + 4].copy_from_slice(&m);
    }
    let mut s = [FP2_ZERO; 4];
    for r in 0..4 {
        s[r] = fp2_add(fp2_add(y[r], y[r + 4]), y[r + 8]);
    }
    let mut out = [FP2_ZERO; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        out[i] = fp2_add(y[i], s[i & 3]);
    }
    out
}

fn fp2_apply_internal_mds(state: &[Fp2; POSEIDON_WIDTH]) -> [Fp2; POSEIDON_WIDTH] {
    let mut sum = FP2_ZERO;
    for &v in state {
        sum = fp2_add(sum, v);
    }
    let mut out = [FP2_ZERO; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        out[i] = fp2_add(fp2_scale(state[i], DIAG_INTERNAL[i]), sum);
    }
    out
}

fn derive_kt_rc(tag: u8, idx: u8, lane: u8) -> u64 {
    let mut h = Sha256::new();
    h.update(b"elektrine-kt-p2-rc-v2\0");
    h.update([tag, idx, lane]);
    let d: [u8; 32] = h.finalize().into();
    digest_to_fe(&d)
}

struct KtPoseidonRc {
    absorb: [[u64; POSEIDON_WIDTH]; 63],
    perm: [[u64; POSEIDON_WIDTH]; POSEIDON_ROUNDS],
}

fn kt_poseidon_rc() -> &'static KtPoseidonRc {
    static RC: OnceLock<KtPoseidonRc> = OnceLock::new();
    RC.get_or_init(|| {
        let mut absorb = [[0u64; POSEIDON_WIDTH]; 63];
        for (row, rc_row) in absorb.iter_mut().enumerate() {
            for (lane, slot) in rc_row.iter_mut().enumerate() {
                *slot = derive_kt_rc(0, row as u8, lane as u8);
            }
        }
        let mut perm = [[0u64; POSEIDON_WIDTH]; POSEIDON_ROUNDS];
        for (step, rc_step) in perm.iter_mut().enumerate() {
            let is_partial = (POSEIDON_PARTIAL_START..POSEIDON_PARTIAL_END).contains(&step);
            if is_partial {
                rc_step[0] = derive_kt_rc(1, step as u8, 0);
            } else {
                for (lane, slot) in rc_step.iter_mut().enumerate() {
                    *slot = derive_kt_rc(1, step as u8, lane as u8);
                }
            }
        }
        KtPoseidonRc { absorb, perm }
    })
}

struct PreprocessedAir {
    sel_absorb: [u64; TRACE_LEN],
    sel_step_dom: [u64; TRACE_LEN],
    sel_full: [u64; TRACE_LEN],
    sel_partial: [u64; TRACE_LEN],
    rc: [[u64; TRACE_LEN]; POSEIDON_WIDTH],
    row_points: [u64; 4], // [w^0, w^63, w^95, w^127]
    lde_xs: [u64; LDE_LEN],
    fri_round_inv_xs: Vec<Vec<u64>>,
}

struct PreprocessedPoint {
    sel_absorb: u64,
    sel_step_dom: u64,
    sel_full: u64,
    sel_partial: u64,
    rc: [u64; POSEIDON_WIDTH],
}

struct PreprocessedPointFp2 {
    sel_absorb: Fp2,
    sel_step_dom: Fp2,
    sel_full: Fp2,
    sel_partial: Fp2,
    rc: [Fp2; POSEIDON_WIDTH],
}

fn preprocessed_air() -> &'static PreprocessedAir {
    static PREP: OnceLock<PreprocessedAir> = OnceLock::new();
    PREP.get_or_init(|| {
        let rc_table = kt_poseidon_rc();
        let mut sel_absorb = [0u64; TRACE_LEN];
        let mut sel_step_dom = [0u64; TRACE_LEN];
        let mut sel_full = [0u64; TRACE_LEN];
        let mut sel_partial = [0u64; TRACE_LEN];
        let mut rc = [[0u64; TRACE_LEN]; POSEIDON_WIDTH];

        for row in 0..64 {
            sel_step_dom[row] = 1;
            if row < 63 {
                sel_absorb[row] = 1;
                for (i, rc_col) in rc.iter_mut().enumerate() {
                    rc_col[row] = rc_table.absorb[row][i];
                }
            }
        }

        for base in [64usize, 96usize] {
            for step in 0..POSEIDON_ROUNDS {
                let row = base + step;
                let is_partial = (POSEIDON_PARTIAL_START..POSEIDON_PARTIAL_END).contains(&step);
                if is_partial {
                    sel_partial[row] = 1;
                    rc[0][row] = rc_table.perm[step][0];
                } else {
                    sel_full[row] = 1;
                    for (i, rc_col) in rc.iter_mut().enumerate() {
                        rc_col[row] = rc_table.perm[step][i];
                    }
                }
            }
        }

        let w = gf_root_of_unity(TRACE_LEN);
        let row_points = [1, gf_pow(w, 63), gf_pow(w, 95), gf_pow(w, 127)];

        let w_lde = gf_root_of_unity(LDE_LEN);
        let mut lde_xs = [0u64; LDE_LEN];
        let mut x = COSET_SHIFT;
        for slot in lde_xs.iter_mut() {
            *slot = x;
            x = gf_mul(x, w_lde);
        }

        let mut fri_round_inv_xs = Vec::with_capacity(FRI_ROUNDS);
        let mut offset = COSET_SHIFT;
        let mut layer_len = LDE_LEN;
        for _ in 0..FRI_ROUNDS {
            let half = layer_len / 2;
            let w_r = gf_root_of_unity(layer_len);
            let mut rx = Vec::with_capacity(half);
            let mut x_i = offset;
            for _ in 0..half {
                rx.push(x_i);
                x_i = gf_mul(x_i, w_r);
            }
            fri_round_inv_xs.push(batch_inv(&rx).expect("nonzero coset coordinates"));
            offset = gf_mul(offset, offset);
            layer_len = half;
        }

        PreprocessedAir {
            sel_absorb: interpolate_column(&sel_absorb),
            sel_step_dom: interpolate_column(&sel_step_dom),
            sel_full: interpolate_column(&sel_full),
            sel_partial: interpolate_column(&sel_partial),
            rc: core::array::from_fn(|i| interpolate_column(&rc[i])),
            row_points,
            lde_xs,
            fri_round_inv_xs,
        }
    })
}

impl PreprocessedAir {
    fn eval_at_fp2(&self, x: Fp2) -> PreprocessedPointFp2 {
        PreprocessedPointFp2 {
            sel_absorb: eval_poly_fp2(&self.sel_absorb, x),
            sel_step_dom: eval_poly_fp2(&self.sel_step_dom, x),
            sel_full: eval_poly_fp2(&self.sel_full, x),
            sel_partial: eval_poly_fp2(&self.sel_partial, x),
            rc: core::array::from_fn(|i| eval_poly_fp2(&self.rc[i], x)),
        }
    }
}

// ---------------------------------------------------------------------------
// SHA-256 Domain-Separated Hashing & Deduplicated Merkle Batch Multiproofs
// ---------------------------------------------------------------------------

fn empty_tree_root() -> [u8; 32] {
    Sha256::digest(b"").into()
}

fn rfc6962_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn hash_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kt-stark-node\0");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn hash_u64_slice_leaf(prefix: &[u8], values: &[u64]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prefix);
    for &v in values {
        h.update(v.to_le_bytes());
    }
    h.finalize().into()
}

struct StarkMerkleTree {
    nodes: Vec<[u8; 32]>,
    leaf_count: usize,
}

impl StarkMerkleTree {
    fn from_leaves(leaves: Vec<[u8; 32]>) -> Self {
        let n = leaves.len();
        debug_assert!(n.is_power_of_two() && n > 0);
        let mut nodes = vec![[0u8; 32]; 2 * n];
        nodes[n..2 * n].copy_from_slice(&leaves);
        for i in (1..n).rev() {
            nodes[i] = hash_merkle_node(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self {
            nodes,
            leaf_count: n,
        }
    }

    fn root(&self) -> [u8; 32] {
        self.nodes[1]
    }

    fn open_batch(&self, sorted_indices: &[usize]) -> Vec<[u8; 32]> {
        let depth = self.leaf_count.trailing_zeros() as usize;
        let mut cur_nodes: Vec<usize> = sorted_indices
            .iter()
            .map(|&idx| self.leaf_count + idx)
            .collect();
        let mut siblings = Vec::new();
        for _ in 0..depth {
            let mut next_nodes = Vec::with_capacity(cur_nodes.len());
            let mut i = 0;
            while i < cur_nodes.len() {
                let node = cur_nodes[i];
                if i + 1 < cur_nodes.len() && cur_nodes[i + 1] == (node ^ 1) {
                    next_nodes.push(node >> 1);
                    i += 2;
                } else {
                    siblings.push(self.nodes[node ^ 1]);
                    next_nodes.push(node >> 1);
                    i += 1;
                }
            }
            cur_nodes = next_nodes;
        }
        siblings
    }
}

fn verify_stark_merkle_batch(
    root: &[u8; 32],
    leaf_count: usize,
    sorted_leaves: &[(usize, [u8; 32])],
    siblings: &[[u8; 32]],
) -> bool {
    if sorted_leaves.is_empty() || !leaf_count.is_power_of_two() {
        return false;
    }
    let depth = leaf_count.trailing_zeros() as usize;
    let mut cur: Vec<(usize, [u8; 32])> = sorted_leaves
        .iter()
        .map(|&(idx, hash)| (leaf_count + idx, hash))
        .collect();
    let mut sib_cursor = 0usize;
    for _ in 0..depth {
        let mut next = Vec::with_capacity(cur.len());
        let mut i = 0;
        while i < cur.len() {
            let (node, h) = cur[i];
            if i + 1 < cur.len() && cur[i + 1].0 == (node ^ 1) {
                next.push((node >> 1, hash_merkle_node(&h, &cur[i + 1].1)));
                i += 2;
            } else {
                let Some(sib_h) = siblings.get(sib_cursor) else {
                    return false;
                };
                sib_cursor += 1;
                let parent = if (node & 1) == 0 {
                    hash_merkle_node(&h, sib_h)
                } else {
                    hash_merkle_node(sib_h, &h)
                };
                next.push((node >> 1, parent));
                i += 1;
            }
        }
        cur = next;
    }
    sib_cursor == siblings.len() && cur.len() == 1 && cur[0].0 == 1 && cur[0].1 == *root
}

fn encode_hashes_b64(hashes: &[[u8; 32]]) -> String {
    let mut buf = Vec::with_capacity(hashes.len() * 32);
    for h in hashes {
        buf.extend_from_slice(h);
    }
    BASE64.encode(&buf)
}

fn max_b64_len_for_bytes(max_raw_bytes: usize) -> usize {
    max_raw_bytes.div_ceil(3).saturating_mul(4)
}

fn decode_hashes_b64(s: &str, max_hashes: usize) -> Result<Vec<[u8; 32]>, &'static str> {
    let trimmed = s.trim();
    let max_raw_bytes = max_hashes.saturating_mul(32);
    if trimmed.len() > max_b64_len_for_bytes(max_raw_bytes) {
        return Err("merkle_proof_too_large");
    }
    let raw = BASE64
        .decode(trimmed.as_bytes())
        .map_err(|_| "invalid_base64")?;
    if !raw.len().is_multiple_of(32) {
        return Err("invalid_hash_batch_length");
    }
    let count = raw.len() / 32;
    if count > max_hashes {
        return Err("merkle_proof_too_large");
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let mut h = [0u8; 32];
        h.copy_from_slice(&raw[i * 32..(i + 1) * 32]);
        out.push(h);
    }
    Ok(out)
}

fn encode_u64s_b64(vals: &[u64]) -> String {
    let mut buf = Vec::with_capacity(vals.len() * 8);
    for &v in vals {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    BASE64.encode(&buf)
}

fn decode_u64s_b64(s: &str, expected_count: usize) -> Result<Vec<u64>, &'static str> {
    let trimmed = s.trim();
    let expected_raw_bytes = expected_count.saturating_mul(8);
    if trimmed.len() > max_b64_len_for_bytes(expected_raw_bytes) {
        return Err("invalid_fe_batch_length");
    }
    let raw = BASE64
        .decode(trimmed.as_bytes())
        .map_err(|_| "invalid_base64")?;
    if raw.len() != expected_raw_bytes {
        return Err("invalid_fe_batch_length");
    }
    let mut out = Vec::with_capacity(expected_count);
    for i in 0..expected_count {
        let v = u64::from_le_bytes(raw[i * 8..(i + 1) * 8].try_into().expect("8 bytes"));
        if v >= GOLDILOCKS_PRIME {
            return Err("field_element_out_of_range");
        }
        out.push(v);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Deterministic Fiat-Shamir Transcript (F_{p^2} + 12-bit FRI PoW)
// ---------------------------------------------------------------------------

struct FiatShamirTranscript {
    state: [u8; 32],
}

impl FiatShamirTranscript {
    fn new(transition_digest: &[u8; 32], sponge_digest: &Fe4) -> Self {
        let mut h = Sha256::new();
        h.update(b"elektrine-kt-stark-goldilocks-v2\0");
        h.update(transition_digest);
        for &lane in sponge_digest {
            h.update(lane.to_le_bytes());
        }
        Self {
            state: h.finalize().into(),
        }
    }

    fn absorb(&mut self, label: &[u8], data: &[u8]) {
        let mut h = Sha256::new();
        h.update(b"absorb\0");
        h.update(self.state);
        h.update(label);
        h.update((data.len() as u64).to_le_bytes());
        h.update(data);
        self.state = h.finalize().into();
    }

    fn absorb_fe(&mut self, label: &[u8], fe: u64) {
        self.absorb(label, &fe.to_le_bytes());
    }

    fn absorb_fp2(&mut self, label: &[u8], val: Fp2) {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&val[0].to_le_bytes());
        buf[8..16].copy_from_slice(&val[1].to_le_bytes());
        self.absorb(label, &buf);
    }

    fn squeeze_fe(&mut self, label: &[u8]) -> u64 {
        let mut h = Sha256::new();
        h.update(b"challenge\0");
        h.update(self.state);
        h.update(label);
        let d: [u8; 32] = h.finalize().into();
        self.state = d;
        digest_to_fe(&d)
    }

    fn squeeze_fp2(&mut self, label: &[u8]) -> Fp2 {
        let mut l0 = Vec::with_capacity(label.len() + 2);
        l0.extend_from_slice(label);
        l0.extend_from_slice(b":0");
        let c0 = self.squeeze_fe(&l0);
        let mut l1 = Vec::with_capacity(label.len() + 2);
        l1.extend_from_slice(label);
        l1.extend_from_slice(b":1");
        let c1 = self.squeeze_fe(&l1);
        [c0, c1]
    }

    fn squeeze_ood_point_fp2(&mut self) -> Fp2 {
        let mut counter = 0u32;
        loop {
            let mut label = Vec::with_capacity(8);
            label.extend_from_slice(b"ood:");
            label.extend_from_slice(&counter.to_le_bytes());
            let z = self.squeeze_fp2(&label);
            if z[1] != 0 {
                return z;
            }
            counter = counter.wrapping_add(1);
        }
    }

    fn pow_check(state: &[u8; 32], nonce: u64) -> bool {
        let mut h = Sha256::new();
        h.update(b"kt-fri-pow\0");
        h.update(state);
        h.update(nonce.to_le_bytes());
        let d: [u8; 32] = h.finalize().into();
        let top = u32::from_be_bytes([d[0], d[1], d[2], d[3]]);
        top.leading_zeros() >= FRI_POW_BITS
    }

    fn grind_pow(&mut self) -> u64 {
        let mut nonce = 0u64;
        while !Self::pow_check(&self.state, nonce) {
            nonce = nonce.wrapping_add(1);
        }
        self.absorb_fe(b"pow_nonce", nonce);
        nonce
    }

    fn verify_pow(&mut self, nonce: u64) -> bool {
        if !Self::pow_check(&self.state, nonce) {
            return false;
        }
        self.absorb_fe(b"pow_nonce", nonce);
        true
    }

    fn squeeze_query_indices(&mut self) -> Vec<usize> {
        let mut out = Vec::with_capacity(NUM_QUERIES);
        let mut counter = 0u32;
        while out.len() < NUM_QUERIES {
            let mut h = Sha256::new();
            h.update(b"query\0");
            h.update(self.state);
            h.update(counter.to_le_bytes());
            let d: [u8; 32] = h.finalize().into();
            self.state = d;
            let raw = u32::from_le_bytes([d[0], d[1], d[2], d[3]]) as usize;
            let idx = raw & (LDE_LEN - 1);
            if !out.contains(&idx) {
                out.push(idx);
            }
            counter = counter.wrapping_add(1);
        }
        out
    }
}

// ---------------------------------------------------------------------------
// Public Input & Transition Digest Binding
// ---------------------------------------------------------------------------

pub fn compute_transition_digest(
    origin: &str,
    old_size: u64,
    old_root: &[u8; 32],
    new_size: u64,
    new_root: &[u8; 32],
    consistency_path: &[[u8; 32]],
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"elektrine-kt-stark-transition-v2\0");
    h.update((origin.len() as u32).to_be_bytes());
    h.update(origin.as_bytes());
    h.update(old_size.to_be_bytes());
    h.update(old_root);
    h.update(new_size.to_be_bytes());
    h.update(new_root);
    h.update((consistency_path.len() as u32).to_be_bytes());
    for node in consistency_path {
        h.update(node);
    }
    h.finalize().into()
}

// ---------------------------------------------------------------------------
// RFC 6962 Consistency Walk & Poseidon2-GL12 Sponge Execution Trace
// ---------------------------------------------------------------------------

fn drop_trailing_ones(mut fn_val: u64, mut sn_val: u64) -> (u64, u64) {
    while (fn_val & 1) == 1 {
        fn_val >>= 1;
        sn_val >>= 1;
    }
    (fn_val, sn_val)
}

fn drop_consistency_zeros(mut fn_val: u64, mut sn_val: u64) -> (u64, u64) {
    while (fn_val & 1) == 0 && fn_val != 0 {
        fn_val >>= 1;
        sn_val >>= 1;
    }
    (fn_val, sn_val)
}

struct ConsistencyStep {
    fr_before: [u8; 32],
    sr_before: [u8; 32],
    dir_flag: u64,
    c_node: [u8; 32],
}

struct PublicBoundaries {
    tx_u32: [u64; 8],
    old_root_u32: [u64; 8],
    new_root_u32: [u64; 8],
    old_size: u64,
    new_size: u64,
    delta: u64,
    num_steps: u64,
    fr_init_fe: u64,
    sr_init_fe: u64,
    old_root_fe: u64,
    new_root_fe: u64,
    sponge_digest: Fe4,
}

struct ConsistencySummary {
    bounds: PublicBoundaries,
    trace_cols: Option<[[u64; TRACE_LEN]; TRACE_WIDTH]>,
}

fn run_poseidon2_perm_in_trace(
    trace: Option<&mut [[u64; TRACE_LEN]; TRACE_WIDTH]>,
    base_row: usize,
    mut state: [u64; POSEIDON_WIDTH],
    rc: &[[u64; POSEIDON_WIDTH]; POSEIDON_ROUNDS],
) -> [u64; POSEIDON_WIDTH] {
    let mut trace_opt = trace;
    for (step, rc_step) in rc.iter().enumerate() {
        let row = base_row + step;
        if let Some(t) = trace_opt.as_deref_mut() {
            for i in 0..POSEIDON_WIDTH {
                t[i][row] = state[i];
            }
        }
        let is_partial = (POSEIDON_PARTIAL_START..POSEIDON_PARTIAL_END).contains(&step);
        if is_partial {
            let mut sboxed = state;
            let x0 = gf_add(state[0], rc_step[0]);
            let u0 = sbox_cube(x0);
            if let Some(t) = trace_opt.as_deref_mut() {
                t[12][row] = u0;
            }
            sboxed[0] = sbox_pow7_from_cube(x0, u0);
            state = apply_internal_mds(&sboxed);
        } else {
            let mut sboxed = [0u64; POSEIDON_WIDTH];
            for i in 0..POSEIDON_WIDTH {
                let x = gf_add(state[i], rc_step[i]);
                let u = sbox_cube(x);
                if let Some(t) = trace_opt.as_deref_mut() {
                    t[12 + i][row] = u;
                }
                sboxed[i] = sbox_pow7_from_cube(x, u);
            }
            state = apply_external_mds(&sboxed);
        }
    }
    let out_row = base_row + POSEIDON_ROUNDS;
    if let Some(t) = trace_opt {
        for i in 0..POSEIDON_WIDTH {
            t[i][out_row] = state[i];
        }
    }
    state
}

#[allow(clippy::too_many_arguments)]
fn evaluate_consistency_and_sponge(
    origin: &str,
    old_size: u64,
    old_root: &[u8; 32],
    new_size: u64,
    new_root: &[u8; 32],
    consistency_path: &[[u8; 32]],
    tx_digest: &[u8; 32],
    build_trace: bool,
) -> Result<ConsistencySummary, &'static str> {
    if origin.is_empty() || origin.len() > MAX_ORIGIN_LEN {
        return Err("invalid_origin");
    }
    if old_size > MAX_TREE_SIZE || new_size > MAX_TREE_SIZE {
        return Err("tree_size_out_of_range");
    }
    if new_size < old_size {
        return Err("non_monotonic_tree_size");
    }
    if consistency_path.len() > MAX_CONSISTENCY_PATH_LEN {
        return Err("consistency_path_too_long");
    }

    let empty = empty_tree_root();
    let mut steps: Vec<ConsistencyStep> = Vec::new();
    let (fr_init, sr_init) = if old_size == 0 && new_size == 0 {
        if !consistency_path.is_empty() || *old_root != empty || *new_root != empty {
            return Err("invalid_empty_tree_transition");
        }
        (*old_root, *new_root)
    } else if old_size == 0 {
        if !consistency_path.is_empty() || *old_root != empty {
            return Err("invalid_genesis_transition");
        }
        (*old_root, *new_root)
    } else if old_size == new_size {
        if !consistency_path.is_empty() || *old_root != *new_root {
            return Err("invalid_identity_transition");
        }
        (*old_root, *new_root)
    } else {
        if consistency_path.is_empty() {
            return Err("missing_consistency_path");
        }
        let mut path: Vec<[u8; 32]> = Vec::with_capacity(consistency_path.len() + 1);
        if (old_size & (old_size - 1)) == 0 {
            path.push(*old_root);
        }
        path.extend_from_slice(consistency_path);

        let (mut fn_val, mut sn_val) = drop_trailing_ones(old_size - 1, new_size - 1);
        let mut fr = path[0];
        let mut sr = path[0];
        let init_hash = fr;

        for c in &path[1..] {
            if sn_val == 0 {
                return Err("invalid_consistency_proof_length");
            }
            let is_left = (fn_val & 1) == 1 || fn_val == sn_val;
            let (next_fr, next_sr, dir) = if is_left {
                let nfr = rfc6962_node_hash(c, &fr);
                let nsr = rfc6962_node_hash(c, &sr);
                let (sfn, ssn) = drop_consistency_zeros(fn_val, sn_val);
                fn_val = sfn >> 1;
                sn_val = ssn >> 1;
                (nfr, nsr, 1u64)
            } else {
                let nsr = rfc6962_node_hash(&sr, c);
                fn_val >>= 1;
                sn_val >>= 1;
                (fr, nsr, 0u64)
            };
            steps.push(ConsistencyStep {
                fr_before: fr,
                sr_before: sr,
                dir_flag: dir,
                c_node: *c,
            });
            fr = next_fr;
            sr = next_sr;
        }

        if sn_val != 0 || fr != *old_root || sr != *new_root {
            return Err("consistency_proof_root_mismatch");
        }
        (init_hash, init_hash)
    };

    let num_steps = steps.len();
    if num_steps >= 63 {
        return Err("consistency_steps_exceed_trace");
    }

    let delta = new_size - old_size;
    let old_root_fe = digest_to_fe(old_root);
    let new_root_fe = digest_to_fe(new_root);
    let fr_init_fe = digest_to_fe(&fr_init);
    let sr_init_fe = digest_to_fe(&sr_init);
    let tx_u32 = bytes32_to_u32_limbs(tx_digest);
    let old_root_u32 = bytes32_to_u32_limbs(old_root);
    let new_root_u32 = bytes32_to_u32_limbs(new_root);

    let rc = kt_poseidon_rc();
    let mut trace = if build_trace {
        Some([[0u64; TRACE_LEN]; TRACE_WIDTH])
    } else {
        None
    };

    // Initialize Poseidon2-GL12 sponge state at row 0
    let mut state = [0u64; POSEIDON_WIDTH];
    state[0..8].copy_from_slice(&tx_u32);
    state[8] = DOMAIN_KT_SPONGE;
    state[9] = old_size;
    state[10] = new_size;
    state[11] = num_steps as u64;

    let mut delta_acc = 0u64;
    let mut step_count = 0u64;

    for r in 0..64 {
        let bit = if r < 63 { (delta >> (62 - r)) & 1 } else { 0 };
        let active = if r < num_steps { 1u64 } else { 0u64 };
        let (fr_fe, sr_fe, dir_flag, c_node_fe) = if r < num_steps {
            (
                digest_to_fe(&steps[r].fr_before),
                digest_to_fe(&steps[r].sr_before),
                steps[r].dir_flag,
                digest_to_fe(&steps[r].c_node),
            )
        } else {
            (old_root_fe, new_root_fe, 0u64, 0u64)
        };

        let row_inputs = [
            bit, delta_acc, active, fr_fe, sr_fe, dir_flag, step_count, c_node_fe,
        ];

        if let Some(t) = trace.as_mut() {
            for i in 0..POSEIDON_WIDTH {
                t[i][r] = state[i];
            }
            for j in 0..8 {
                t[24 + j][r] = row_inputs[j];
            }
        }

        if r < 63 {
            let mut sboxed = [0u64; POSEIDON_WIDTH];
            for i in 0..POSEIDON_WIDTH {
                let absorbed = if i < 8 {
                    gf_add(state[i], row_inputs[i])
                } else {
                    state[i]
                };
                let x = gf_add(absorbed, rc.absorb[r][i]);
                let u = sbox_cube(x);
                if let Some(t) = trace.as_mut() {
                    t[12 + i][r] = u;
                }
                sboxed[i] = sbox_pow7_from_cube(x, u);
            }
            state = apply_external_mds(&sboxed);
            delta_acc = gf_add(gf_mul(2, delta_acc), bit);
            step_count = gf_add(step_count, active);
        }
    }

    // Row 63 -> Row 64: absorb 8 injective 32-bit limbs of old_root
    for i in 0..8 {
        state[i] = gf_add(state[i], old_root_u32[i]);
    }
    // Rows 64..95: full 31-round Poseidon2-GL12 Permutation A
    state = run_poseidon2_perm_in_trace(trace.as_mut(), 64, state, &rc.perm);

    // Row 95 -> Row 96: absorb 8 injective 32-bit limbs of new_root
    for i in 0..8 {
        state[i] = gf_add(state[i], new_root_u32[i]);
    }
    // Rows 96..127: full 31-round Poseidon2-GL12 Permutation B
    state = run_poseidon2_perm_in_trace(trace.as_mut(), 96, state, &rc.perm);

    let sponge_digest: Fe4 = [state[0], state[1], state[2], state[3]];

    Ok(ConsistencySummary {
        bounds: PublicBoundaries {
            tx_u32,
            old_root_u32,
            new_root_u32,
            old_size,
            new_size,
            delta,
            num_steps: num_steps as u64,
            fr_init_fe,
            sr_init_fe,
            old_root_fe,
            new_root_fe,
            sponge_digest,
        },
        trace_cols: trace,
    })
}

// ---------------------------------------------------------------------------
// AIR Composition Quotient Evaluator (Base for Prover, F_{p^2} for Verifier)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn evaluate_composition_point_base(
    x: u64,
    cur: &[u64; TRACE_WIDTH],
    next: &[u64; TRACE_WIDTH],
    prep: &PreprocessedPoint,
    bounds: &PublicBoundaries,
    alpha: Fp2,
    row_points: &[u64; 4], // [w^0, w^63, w^95, w^127]
) -> Option<Fp2> {
    let zh = gf_sub(gf_pow(x, TRACE_LEN as u64), 1);
    let inv_zh = gf_inv(zh)?;
    let mut inv_bounds = [0u64; 4];
    for i in 0..4 {
        inv_bounds[i] = gf_inv(gf_sub(x, row_points[i]))?;
    }

    let mut trans_acc = FP2_ZERO;
    let mut alpha_pow = FP2_ONE;
    let mut push_trans = |val: u64| {
        trans_acc = fp2_add(trans_acc, fp2_scale(alpha_pow, val));
        alpha_pow = fp2_mul(alpha_pow, alpha);
    };

    // 1. Absorb + Full Poseidon2-GL12 external round (sel_absorb, 24 constraints)
    let mut abs_sbox = [0u64; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        let inp = if i < 8 {
            gf_add(cur[i], cur[24 + i])
        } else {
            cur[i]
        };
        let s_rc = gf_add(inp, prep.rc[i]);
        let u_i = cur[12 + i];
        push_trans(gf_mul(prep.sel_absorb, gf_sub(u_i, sbox_cube(s_rc))));
        abs_sbox[i] = sbox_pow7_from_cube(s_rc, u_i);
    }
    let abs_exp = apply_external_mds(&abs_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(gf_mul(prep.sel_absorb, gf_sub(next[i], abs_exp[i])));
    }

    // 2. Full Poseidon2-GL12 external round (sel_full, 24 constraints)
    let mut full_sbox = [0u64; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        let s_rc = gf_add(cur[i], prep.rc[i]);
        let u_i = cur[12 + i];
        push_trans(gf_mul(prep.sel_full, gf_sub(u_i, sbox_cube(s_rc))));
        full_sbox[i] = sbox_pow7_from_cube(s_rc, u_i);
    }
    let full_exp = apply_external_mds(&full_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(gf_mul(prep.sel_full, gf_sub(next[i], full_exp[i])));
    }

    // 3. Partial Poseidon2-GL12 internal round (sel_partial, 13 constraints)
    let s0_rc = gf_add(cur[0], prep.rc[0]);
    let u0 = cur[12];
    push_trans(gf_mul(prep.sel_partial, gf_sub(u0, sbox_cube(s0_rc))));
    let mut part_sbox = [0u64; POSEIDON_WIDTH];
    part_sbox[0] = sbox_pow7_from_cube(s0_rc, u0);
    part_sbox[1..POSEIDON_WIDTH].copy_from_slice(&cur[1..POSEIDON_WIDTH]);
    let part_exp = apply_internal_mds(&part_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(gf_mul(prep.sel_partial, gf_sub(next[i], part_exp[i])));
    }

    // 4. RFC 6962 + monotonicity step transitions (sel_absorb, 5 constraints)
    let bit = cur[24];
    let delta_acc = cur[25];
    let active = cur[26];
    let fr = cur[27];
    let sr = cur[28];
    let dir = cur[29];
    let step_cnt = cur[30];
    let c_node = cur[31];
    let one_m_act = gf_sub(1, active);
    let one_m_dir = gf_sub(1, dir);

    push_trans(gf_mul(
        prep.sel_absorb,
        gf_sub(next[25], gf_add(gf_mul(2, delta_acc), bit)),
    ));
    push_trans(gf_mul(prep.sel_absorb, gf_mul(next[26], one_m_act)));
    push_trans(gf_mul(
        prep.sel_absorb,
        gf_sub(next[30], gf_add(step_cnt, active)),
    ));
    push_trans(gf_mul(
        prep.sel_absorb,
        gf_mul(one_m_dir, gf_sub(next[27], fr)),
    ));
    push_trans(gf_mul(
        prep.sel_absorb,
        gf_mul(one_m_act, gf_sub(next[28], sr)),
    ));

    // 5. Boolean & inactive-guard constraints (sel_step_dom, 5 constraints)
    push_trans(gf_mul(prep.sel_step_dom, gf_mul(bit, gf_sub(bit, 1))));
    push_trans(gf_mul(prep.sel_step_dom, gf_mul(active, gf_sub(active, 1))));
    push_trans(gf_mul(prep.sel_step_dom, gf_mul(dir, gf_sub(dir, 1))));
    push_trans(gf_mul(prep.sel_step_dom, gf_mul(one_m_act, dir)));
    push_trans(gf_mul(prep.sel_step_dom, gf_mul(one_m_act, c_node)));

    let mut total = fp2_scale(trans_acc, inv_zh);

    // 6. Single-point boundary constraints (49 constraints)
    let mut push_bound = |b_idx: usize, val: u64| {
        total = fp2_add(total, fp2_scale(alpha_pow, gf_mul(val, inv_bounds[b_idx])));
        alpha_pow = fp2_mul(alpha_pow, alpha);
    };

    // Row 0 (idx 0)
    for (i, &c_val) in cur.iter().enumerate().take(8) {
        push_bound(0, gf_sub(c_val, bounds.tx_u32[i]));
    }
    push_bound(0, gf_sub(cur[8], DOMAIN_KT_SPONGE));
    push_bound(0, gf_sub(cur[9], bounds.old_size));
    push_bound(0, gf_sub(cur[10], bounds.new_size));
    push_bound(0, gf_sub(cur[11], bounds.num_steps));
    push_bound(0, delta_acc);
    push_bound(0, gf_sub(fr, bounds.fr_init_fe));
    push_bound(0, gf_sub(sr, bounds.sr_init_fe));
    push_bound(0, step_cnt);

    // Row 63 (idx 1)
    push_bound(1, gf_sub(delta_acc, bounds.delta));
    push_bound(1, active);
    push_bound(1, gf_sub(fr, bounds.old_root_fe));
    push_bound(1, gf_sub(sr, bounds.new_root_fe));
    push_bound(1, gf_sub(step_cnt, bounds.num_steps));
    for i in 0..8 {
        push_bound(1, gf_sub(next[i], gf_add(cur[i], bounds.old_root_u32[i])));
    }
    for i in 8..POSEIDON_WIDTH {
        push_bound(1, gf_sub(next[i], cur[i]));
    }

    // Row 95 (idx 2)
    for i in 0..8 {
        push_bound(2, gf_sub(next[i], gf_add(cur[i], bounds.new_root_u32[i])));
    }
    for i in 8..POSEIDON_WIDTH {
        push_bound(2, gf_sub(next[i], cur[i]));
    }

    // Row 127 (idx 3)
    for (j, &c_val) in cur.iter().enumerate().take(4) {
        push_bound(3, gf_sub(c_val, bounds.sponge_digest[j]));
    }

    Some(total)
}

#[allow(clippy::too_many_arguments)]
fn evaluate_composition_point_fp2(
    x: Fp2,
    cur: &[Fp2; TRACE_WIDTH],
    next: &[Fp2; TRACE_WIDTH],
    prep: &PreprocessedPointFp2,
    bounds: &PublicBoundaries,
    alpha: Fp2,
    row_points: &[u64; 4],
) -> Option<Fp2> {
    let zh = fp2_sub_base(fp2_pow(x, TRACE_LEN as u64), 1);
    let inv_zh = fp2_inv(zh)?;
    let mut inv_bounds = [FP2_ZERO; 4];
    for i in 0..4 {
        inv_bounds[i] = fp2_inv(fp2_sub_base(x, row_points[i]))?;
    }

    let mut trans_acc = FP2_ZERO;
    let mut alpha_pow = FP2_ONE;
    let mut push_trans = |val: Fp2| {
        trans_acc = fp2_add(trans_acc, fp2_mul(alpha_pow, val));
        alpha_pow = fp2_mul(alpha_pow, alpha);
    };

    // 1. Absorb + Full Poseidon2-GL12 external round
    let mut abs_sbox = [FP2_ZERO; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        let inp = if i < 8 {
            fp2_add(cur[i], cur[24 + i])
        } else {
            cur[i]
        };
        let s_rc = fp2_add(inp, prep.rc[i]);
        let u_i = cur[12 + i];
        push_trans(fp2_mul(prep.sel_absorb, fp2_sub(u_i, fp2_sbox_cube(s_rc))));
        abs_sbox[i] = fp2_sbox_pow7_from_cube(s_rc, u_i);
    }
    let abs_exp = fp2_apply_external_mds(&abs_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(fp2_mul(prep.sel_absorb, fp2_sub(next[i], abs_exp[i])));
    }

    // 2. Full Poseidon2-GL12 external round
    let mut full_sbox = [FP2_ZERO; POSEIDON_WIDTH];
    for i in 0..POSEIDON_WIDTH {
        let s_rc = fp2_add(cur[i], prep.rc[i]);
        let u_i = cur[12 + i];
        push_trans(fp2_mul(prep.sel_full, fp2_sub(u_i, fp2_sbox_cube(s_rc))));
        full_sbox[i] = fp2_sbox_pow7_from_cube(s_rc, u_i);
    }
    let full_exp = fp2_apply_external_mds(&full_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(fp2_mul(prep.sel_full, fp2_sub(next[i], full_exp[i])));
    }

    // 3. Partial Poseidon2-GL12 internal round
    let s0_rc = fp2_add(cur[0], prep.rc[0]);
    let u0 = cur[12];
    push_trans(fp2_mul(prep.sel_partial, fp2_sub(u0, fp2_sbox_cube(s0_rc))));
    let mut part_sbox = [FP2_ZERO; POSEIDON_WIDTH];
    part_sbox[0] = fp2_sbox_pow7_from_cube(s0_rc, u0);
    part_sbox[1..POSEIDON_WIDTH].copy_from_slice(&cur[1..POSEIDON_WIDTH]);
    let part_exp = fp2_apply_internal_mds(&part_sbox);
    for i in 0..POSEIDON_WIDTH {
        push_trans(fp2_mul(prep.sel_partial, fp2_sub(next[i], part_exp[i])));
    }

    // 4. RFC 6962 + monotonicity step transitions
    let bit = cur[24];
    let delta_acc = cur[25];
    let active = cur[26];
    let fr = cur[27];
    let sr = cur[28];
    let dir = cur[29];
    let step_cnt = cur[30];
    let c_node = cur[31];
    let one_m_act = fp2_sub(FP2_ONE, active);
    let one_m_dir = fp2_sub(FP2_ONE, dir);

    push_trans(fp2_mul(
        prep.sel_absorb,
        fp2_sub(next[25], fp2_add(fp2_scale(delta_acc, 2), bit)),
    ));
    push_trans(fp2_mul(prep.sel_absorb, fp2_mul(next[26], one_m_act)));
    push_trans(fp2_mul(
        prep.sel_absorb,
        fp2_sub(next[30], fp2_add(step_cnt, active)),
    ));
    push_trans(fp2_mul(
        prep.sel_absorb,
        fp2_mul(one_m_dir, fp2_sub(next[27], fr)),
    ));
    push_trans(fp2_mul(
        prep.sel_absorb,
        fp2_mul(one_m_act, fp2_sub(next[28], sr)),
    ));

    // 5. Boolean & inactive-guard constraints
    push_trans(fp2_mul(
        prep.sel_step_dom,
        fp2_mul(bit, fp2_sub_base(bit, 1)),
    ));
    push_trans(fp2_mul(
        prep.sel_step_dom,
        fp2_mul(active, fp2_sub_base(active, 1)),
    ));
    push_trans(fp2_mul(
        prep.sel_step_dom,
        fp2_mul(dir, fp2_sub_base(dir, 1)),
    ));
    push_trans(fp2_mul(prep.sel_step_dom, fp2_mul(one_m_act, dir)));
    push_trans(fp2_mul(prep.sel_step_dom, fp2_mul(one_m_act, c_node)));

    let mut total = fp2_mul(trans_acc, inv_zh);

    // 6. Single-point boundary constraints
    let mut push_bound = |b_idx: usize, val: Fp2| {
        total = fp2_add(total, fp2_mul(fp2_mul(alpha_pow, val), inv_bounds[b_idx]));
        alpha_pow = fp2_mul(alpha_pow, alpha);
    };

    // Row 0
    for (i, &c_val) in cur.iter().enumerate().take(8) {
        push_bound(0, fp2_sub_base(c_val, bounds.tx_u32[i]));
    }
    push_bound(0, fp2_sub_base(cur[8], DOMAIN_KT_SPONGE));
    push_bound(0, fp2_sub_base(cur[9], bounds.old_size));
    push_bound(0, fp2_sub_base(cur[10], bounds.new_size));
    push_bound(0, fp2_sub_base(cur[11], bounds.num_steps));
    push_bound(0, delta_acc);
    push_bound(0, fp2_sub_base(fr, bounds.fr_init_fe));
    push_bound(0, fp2_sub_base(sr, bounds.sr_init_fe));
    push_bound(0, step_cnt);

    // Row 63
    push_bound(1, fp2_sub_base(delta_acc, bounds.delta));
    push_bound(1, active);
    push_bound(1, fp2_sub_base(fr, bounds.old_root_fe));
    push_bound(1, fp2_sub_base(sr, bounds.new_root_fe));
    push_bound(1, fp2_sub_base(step_cnt, bounds.num_steps));
    for i in 0..8 {
        push_bound(1, fp2_sub(next[i], fp2_add_base(cur[i], bounds.old_root_u32[i])));
    }
    for i in 8..POSEIDON_WIDTH {
        push_bound(1, fp2_sub(next[i], cur[i]));
    }

    // Row 95
    for i in 0..8 {
        push_bound(2, fp2_sub(next[i], fp2_add_base(cur[i], bounds.new_root_u32[i])));
    }
    for i in 8..POSEIDON_WIDTH {
        push_bound(2, fp2_sub(next[i], cur[i]));
    }

    // Row 127
    for (j, &c_val) in cur.iter().enumerate().take(4) {
        push_bound(3, fp2_sub_base(c_val, bounds.sponge_digest[j]));
    }

    Some(total)
}

// ---------------------------------------------------------------------------
// Wire Types & Strict Parsing Helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KtTransitionInput {
    pub origin: String,
    pub old_size: u64,
    pub old_root: String,
    pub new_size: u64,
    pub new_root: String,
    #[serde(default)]
    pub consistency_path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KtStarkFriBatchOpening {
    pub pairs_b64: String,
    pub proof: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KtStarkProof {
    pub version: String,
    pub field_prime: String,
    pub extension_degree: usize,
    pub trace_len: usize,
    pub blowup: usize,
    pub fri_rounds: usize,
    pub num_queries: usize,
    pub fri_pow_bits: u32,
    pub origin: String,
    pub old_size: u64,
    pub old_root: String,
    pub new_size: u64,
    pub new_root: String,
    pub consistency_path: Vec<String>,
    pub transition_digest: String,
    pub sponge_digest: Vec<String>,
    pub trace_root: String,
    pub quotient_root: String,
    pub ood_trace_cur: Vec<Vec<String>>,
    pub ood_trace_next: Vec<Vec<String>>,
    pub ood_quotient: Vec<Vec<String>>,
    pub fri_roots: Vec<String>,
    pub fri_final: Vec<String>,
    pub pow_nonce: String,
    pub trace_values_b64: String,
    pub trace_proof: String,
    pub quotient_values_b64: String,
    pub quotient_proof: String,
    pub fri_openings: Vec<KtStarkFriBatchOpening>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KtStarkVerificationResult {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub version: String,
    pub origin: String,
    pub old_size: u64,
    pub new_size: u64,
    pub transition_digest: String,
    pub queries_checked: usize,
    pub fri_rounds_checked: usize,
}

fn decode_b64_32(s: &str) -> Result<[u8; 32], &'static str> {
    let trimmed = s.trim();
    if trimmed.len() > max_b64_len_for_bytes(32) {
        return Err("invalid_digest_length");
    }
    let raw = BASE64
        .decode(trimmed.as_bytes())
        .map_err(|_| "invalid_base64")?;
    if raw.len() != 32 {
        return Err("invalid_digest_length");
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn parse_fe_decimal(s: &str) -> Result<u64, &'static str> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_field_element_format");
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err("non_canonical_field_element");
    }
    let val = s.parse::<u64>().map_err(|_| "field_element_overflow")?;
    if val >= GOLDILOCKS_PRIME {
        return Err("field_element_out_of_range");
    }
    Ok(val)
}

fn parse_u64_decimal(s: &str) -> Result<u64, &'static str> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_u64_format");
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err("non_canonical_u64");
    }
    s.parse::<u64>().map_err(|_| "u64_overflow")
}

fn parse_fp2_strings(pair: &[String]) -> Result<Fp2, &'static str> {
    if pair.len() != 2 {
        return Err("invalid_fp2_length");
    }
    Ok([parse_fe_decimal(&pair[0])?, parse_fe_decimal(&pair[1])?])
}

fn parse_fp2_array<const N: usize>(items: &[Vec<String>]) -> Result<[Fp2; N], &'static str> {
    if items.len() != N {
        return Err("invalid_ood_dimension");
    }
    let mut out = [FP2_ZERO; N];
    for (i, item) in items.iter().enumerate() {
        out[i] = parse_fp2_strings(item)?;
    }
    Ok(out)
}

fn parse_fe4_strings(items: &[String]) -> Result<Fe4, &'static str> {
    if items.len() != 4 {
        return Err("invalid_sponge_digest_length");
    }
    Ok([
        parse_fe_decimal(&items[0])?,
        parse_fe_decimal(&items[1])?,
        parse_fe_decimal(&items[2])?,
        parse_fe_decimal(&items[3])?,
    ])
}

// ---------------------------------------------------------------------------
// Prover (100% deterministic across Rust, Elixir, and JS)
// ---------------------------------------------------------------------------

pub fn prove_kt_stark_transition(input: &KtTransitionInput) -> Result<KtStarkProof, EnclaveError> {
    if input.consistency_path.len() > MAX_CONSISTENCY_PATH_LEN {
        return Err(EnclaveError::InvalidPayload(format!(
            "consistency_path exceeds maximum length ({MAX_CONSISTENCY_PATH_LEN})"
        )));
    }
    let old_root = decode_b64_32(&input.old_root)
        .map_err(|e| EnclaveError::InvalidPayload(format!("old_root: {e}")))?;
    let new_root = decode_b64_32(&input.new_root)
        .map_err(|e| EnclaveError::InvalidPayload(format!("new_root: {e}")))?;

    let mut consistency_path = Vec::with_capacity(input.consistency_path.len());
    for item in &input.consistency_path {
        consistency_path.push(
            decode_b64_32(item)
                .map_err(|e| EnclaveError::InvalidPayload(format!("consistency_path: {e}")))?,
        );
    }

    let tx_digest = compute_transition_digest(
        &input.origin,
        input.old_size,
        &old_root,
        input.new_size,
        &new_root,
        &consistency_path,
    );

    let summary = evaluate_consistency_and_sponge(
        &input.origin,
        input.old_size,
        &old_root,
        input.new_size,
        &new_root,
        &consistency_path,
        &tx_digest,
        true,
    )
    .map_err(|e| EnclaveError::InvalidPayload(format!("Invalid KT consistency transition: {e}")))?;

    let trace = summary.trace_cols.expect("trace built");
    let bounds = summary.bounds;

    // Interpolate all 32 trace columns & evaluate on LDE coset (size 1024)
    let trace_coeffs: [[u64; TRACE_LEN]; TRACE_WIDTH] =
        core::array::from_fn(|c| interpolate_column(&trace[c]));
    let trace_lde: [Vec<u64>; TRACE_WIDTH] =
        core::array::from_fn(|c| evaluate_coset(&trace_coeffs[c], LDE_LEN, COSET_SHIFT));

    let trace_leaves: Vec<[u8; 32]> = (0..LDE_LEN)
        .map(|pos| {
            let row_vals: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][pos]);
            hash_u64_slice_leaf(b"kt-stark-trace-leaf-v2\0", &row_vals)
        })
        .collect();
    let trace_tree = StarkMerkleTree::from_leaves(trace_leaves);
    let trace_root = trace_tree.root();

    let mut transcript = FiatShamirTranscript::new(&tx_digest, &bounds.sponge_digest);
    transcript.absorb(b"trace_root", &trace_root);
    let alpha = transcript.squeeze_fp2(b"alpha");

    // Evaluate composition quotient Q(X) ∈ F_{p^2}[X] on coset g * H_{512}
    let prep = preprocessed_air();
    let prep_sa = evaluate_coset(&prep.sel_absorb, COMP_LEN, COSET_SHIFT);
    let prep_sd = evaluate_coset(&prep.sel_step_dom, COMP_LEN, COSET_SHIFT);
    let prep_sf = evaluate_coset(&prep.sel_full, COMP_LEN, COSET_SHIFT);
    let prep_sp = evaluate_coset(&prep.sel_partial, COMP_LEN, COSET_SHIFT);
    let prep_rc: [Vec<u64>; POSEIDON_WIDTH] =
        core::array::from_fn(|i| evaluate_coset(&prep.rc[i], COMP_LEN, COSET_SHIFT));

    let w_comp = gf_root_of_unity(COMP_LEN);
    let mut comp_c0 = vec![0u64; COMP_LEN];
    let mut comp_c1 = vec![0u64; COMP_LEN];
    let mut x = COSET_SHIFT;
    for pos in 0..COMP_LEN {
        let lde_cur = pos * 2;
        let lde_next = (lde_cur + BLOWUP) & (LDE_LEN - 1);
        let cur_vals: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][lde_cur]);
        let next_vals: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][lde_next]);
        let prep_pt = PreprocessedPoint {
            sel_absorb: prep_sa[pos],
            sel_step_dom: prep_sd[pos],
            sel_full: prep_sf[pos],
            sel_partial: prep_sp[pos],
            rc: core::array::from_fn(|i| prep_rc[i][pos]),
        };
        let val = evaluate_composition_point_base(
            x,
            &cur_vals,
            &next_vals,
            &prep_pt,
            &bounds,
            alpha,
            &prep.row_points,
        )
        .ok_or_else(|| {
            EnclaveError::InternalError("Unexpected zero denominator on coset domain".to_string())
        })?;
        comp_c0[pos] = val[0];
        comp_c1[pos] = val[1];
        x = gf_mul(x, w_comp);
    }

    let q_coeffs_c0 = interpolate_coset(&comp_c0, COSET_SHIFT);
    let q_coeffs_c1 = interpolate_coset(&comp_c1, COSET_SHIFT);
    if q_coeffs_c0[QUOTIENT_CHUNKS * TRACE_LEN..]
        .iter()
        .any(|&c| c != 0)
        || q_coeffs_c1[QUOTIENT_CHUNKS * TRACE_LEN..]
            .iter()
            .any(|&c| c != 0)
    {
        return Err(EnclaveError::InternalError(
            "KT STARK composition quotient exceeded degree bound".to_string(),
        ));
    }

    let q_c0_chunks: [[u64; TRACE_LEN]; QUOTIENT_CHUNKS] = core::array::from_fn(|c| {
        let mut arr = [0u64; TRACE_LEN];
        arr.copy_from_slice(&q_coeffs_c0[c * TRACE_LEN..(c + 1) * TRACE_LEN]);
        arr
    });
    let q_c1_chunks: [[u64; TRACE_LEN]; QUOTIENT_CHUNKS] = core::array::from_fn(|c| {
        let mut arr = [0u64; TRACE_LEN];
        arr.copy_from_slice(&q_coeffs_c1[c * TRACE_LEN..(c + 1) * TRACE_LEN]);
        arr
    });
    let q_lde_c0: [Vec<u64>; QUOTIENT_CHUNKS] =
        core::array::from_fn(|c| evaluate_coset(&q_c0_chunks[c], LDE_LEN, COSET_SHIFT));
    let q_lde_c1: [Vec<u64>; QUOTIENT_CHUNKS] =
        core::array::from_fn(|c| evaluate_coset(&q_c1_chunks[c], LDE_LEN, COSET_SHIFT));

    let q_leaves: Vec<[u8; 32]> = (0..LDE_LEN)
        .map(|pos| {
            let vals: [u64; QUOTIENT_CHUNKS * 2] = [
                q_lde_c0[0][pos],
                q_lde_c1[0][pos],
                q_lde_c0[1][pos],
                q_lde_c1[1][pos],
                q_lde_c0[2][pos],
                q_lde_c1[2][pos],
            ];
            hash_u64_slice_leaf(b"kt-stark-quotient-leaf-v2\0", &vals)
        })
        .collect();
    let q_tree = StarkMerkleTree::from_leaves(q_leaves);
    let quotient_root = q_tree.root();

    transcript.absorb(b"quotient_root", &quotient_root);
    let z = transcript.squeeze_ood_point_fp2();
    let w_trace = gf_root_of_unity(TRACE_LEN);
    let z_next = fp2_scale(z, w_trace);

    let ood_trace_cur: [Fp2; TRACE_WIDTH] =
        core::array::from_fn(|c| eval_poly_fp2(&trace_coeffs[c], z));
    let ood_trace_next: [Fp2; TRACE_WIDTH] =
        core::array::from_fn(|c| eval_poly_fp2(&trace_coeffs[c], z_next));
    let ood_quotient: [Fp2; QUOTIENT_CHUNKS] = core::array::from_fn(|c| {
        let e0 = eval_poly_fp2(&q_c0_chunks[c], z);
        let e1 = eval_poly_fp2(&q_c1_chunks[c], z);
        fp2_add(e0, fp2_mul([0, 1], e1))
    });

    let mut ood_bytes = Vec::with_capacity(NUM_DEEP_TERMS * 16);
    for &v in &ood_trace_cur {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    for &v in &ood_trace_next {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    for &v in &ood_quotient {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    transcript.absorb(b"ood_evals", &ood_bytes);
    let beta = transcript.squeeze_fp2(b"beta");

    let mut beta_pows = [FP2_ZERO; NUM_DEEP_TERMS];
    let mut bp = FP2_ONE;
    for slot in beta_pows.iter_mut() {
        *slot = bp;
        bp = fp2_mul(bp, beta);
    }

    // Build DEEP polynomial evaluations on LDE_LEN = 1024 in F_{p^2}
    let denom_z: Vec<Fp2> = prep
        .lde_xs
        .iter()
        .map(|&x_i| fp2_sub(fp2_from_base(x_i), z))
        .collect();
    let denom_zn: Vec<Fp2> = prep
        .lde_xs
        .iter()
        .map(|&x_i| fp2_sub(fp2_from_base(x_i), z_next))
        .collect();
    let inv_z = fp2_batch_inv(&denom_z).expect("z outside LDE");
    let inv_zn = fp2_batch_inv(&denom_zn).expect("z*w outside LDE");

    let mut fri_layer = vec![FP2_ZERO; LDE_LEN];
    for pos in 0..LDE_LEN {
        let mut nz = FP2_ZERO;
        let mut nzn = FP2_ZERO;
        for c in 0..TRACE_WIDTH {
            let tv = fp2_from_base(trace_lde[c][pos]);
            nz = fp2_add(nz, fp2_mul(beta_pows[c], fp2_sub(tv, ood_trace_cur[c])));
            nzn = fp2_add(
                nzn,
                fp2_mul(beta_pows[TRACE_WIDTH + c], fp2_sub(tv, ood_trace_next[c])),
            );
        }
        for c in 0..QUOTIENT_CHUNKS {
            let qv: Fp2 = [q_lde_c0[c][pos], q_lde_c1[c][pos]];
            nz = fp2_add(
                nz,
                fp2_mul(beta_pows[TRACE_WIDTH * 2 + c], fp2_sub(qv, ood_quotient[c])),
            );
        }
        fri_layer[pos] = fp2_add(fp2_mul(nz, inv_z[pos]), fp2_mul(nzn, inv_zn[pos]));
    }

    // FRI commit phase over F_{p^2} (7 rounds: 1024 -> 8)
    let mut fri_layers_evals: Vec<Vec<Fp2>> = Vec::with_capacity(FRI_ROUNDS);
    let mut fri_trees: Vec<StarkMerkleTree> = Vec::with_capacity(FRI_ROUNDS);
    let mut fri_roots: Vec<[u8; 32]> = Vec::with_capacity(FRI_ROUNDS);

    for r in 0..FRI_ROUNDS {
        let half = fri_layer.len() / 2;
        let pair_leaves: Vec<[u8; 32]> = (0..half)
            .map(|i| {
                let v0 = fri_layer[i];
                let v1 = fri_layer[i + half];
                hash_u64_slice_leaf(b"kt-stark-fri-pair-v2\0", &[v0[0], v0[1], v1[0], v1[1]])
            })
            .collect();
        let tree = StarkMerkleTree::from_leaves(pair_leaves);
        let root = tree.root();
        transcript.absorb(format!("fri_root:{r}").as_bytes(), &root);
        let fri_alpha = transcript.squeeze_fp2(format!("fri_alpha:{r}").as_bytes());

        let inv_rx = &prep.fri_round_inv_xs[r];
        let mut next_layer = vec![FP2_ZERO; half];
        for i in 0..half {
            let v0 = fri_layer[i];
            let v1 = fri_layer[i + half];
            let f_even = fp2_scale(fp2_add(v0, v1), INV_2);
            let f_odd = fp2_scale(fp2_sub(v0, v1), gf_mul(INV_2, inv_rx[i]));
            next_layer[i] = fp2_add(f_even, fp2_mul(fri_alpha, f_odd));
        }

        fri_layers_evals.push(fri_layer);
        fri_trees.push(tree);
        fri_roots.push(root);
        fri_layer = next_layer;
    }

    let fri_final = fri_layer[0];
    if fri_layer.iter().any(|&v| v != fri_final) {
        return Err(EnclaveError::InternalError(
            "FRI final layer failed low-degree constant invariant".to_string(),
        ));
    }
    transcript.absorb_fp2(b"fri_final", fri_final);
    let pow_nonce = transcript.grind_pow();

    let mut sorted_positions = transcript.squeeze_query_indices();
    sorted_positions.sort_unstable();

    let mut trace_packed = Vec::with_capacity(NUM_QUERIES * TRACE_WIDTH);
    let mut quotient_packed = Vec::with_capacity(NUM_QUERIES * QUOTIENT_CHUNKS * 2);
    for &pos in &sorted_positions {
        for col in &trace_lde {
            trace_packed.push(col[pos]);
        }
        for c in 0..QUOTIENT_CHUNKS {
            quotient_packed.push(q_lde_c0[c][pos]);
            quotient_packed.push(q_lde_c1[c][pos]);
        }
    }

    let trace_proof = encode_hashes_b64(&trace_tree.open_batch(&sorted_positions));
    let quotient_proof = encode_hashes_b64(&q_tree.open_batch(&sorted_positions));

    let mut fri_openings = Vec::with_capacity(FRI_ROUNDS);
    let mut active_indices = sorted_positions;
    for r in 0..FRI_ROUNDS {
        let half = fri_layers_evals[r].len() / 2;
        let mut pair_indices: Vec<usize> = active_indices.iter().map(|&idx| idx % half).collect();
        pair_indices.sort_unstable();
        pair_indices.dedup();

        let mut pairs_packed = Vec::with_capacity(pair_indices.len() * 4);
        for &pidx in &pair_indices {
            let v0 = fri_layers_evals[r][pidx];
            let v1 = fri_layers_evals[r][pidx + half];
            pairs_packed.push(v0[0]);
            pairs_packed.push(v0[1]);
            pairs_packed.push(v1[0]);
            pairs_packed.push(v1[1]);
        }
        fri_openings.push(KtStarkFriBatchOpening {
            pairs_b64: encode_u64s_b64(&pairs_packed),
            proof: encode_hashes_b64(&fri_trees[r].open_batch(&pair_indices)),
        });
        active_indices = pair_indices;
    }

    Ok(KtStarkProof {
        version: PROTOCOL_VERSION.to_string(),
        field_prime: GOLDILOCKS_PRIME_STR.to_string(),
        extension_degree: 2,
        trace_len: TRACE_LEN,
        blowup: BLOWUP,
        fri_rounds: FRI_ROUNDS,
        num_queries: NUM_QUERIES,
        fri_pow_bits: FRI_POW_BITS,
        origin: input.origin.clone(),
        old_size: input.old_size,
        old_root: BASE64.encode(&old_root),
        new_size: input.new_size,
        new_root: BASE64.encode(&new_root),
        consistency_path: consistency_path.iter().map(|h| BASE64.encode(h)).collect(),
        transition_digest: BASE64.encode(&tx_digest),
        sponge_digest: bounds.sponge_digest.iter().map(|v| v.to_string()).collect(),
        trace_root: BASE64.encode(&trace_root),
        quotient_root: BASE64.encode(&quotient_root),
        ood_trace_cur: ood_trace_cur
            .iter()
            .map(|v| vec![v[0].to_string(), v[1].to_string()])
            .collect(),
        ood_trace_next: ood_trace_next
            .iter()
            .map(|v| vec![v[0].to_string(), v[1].to_string()])
            .collect(),
        ood_quotient: ood_quotient
            .iter()
            .map(|v| vec![v[0].to_string(), v[1].to_string()])
            .collect(),
        fri_roots: fri_roots.iter().map(|h| BASE64.encode(h)).collect(),
        fri_final: vec![fri_final[0].to_string(), fri_final[1].to_string()],
        pow_nonce: pow_nonce.to_string(),
        trace_values_b64: encode_u64s_b64(&trace_packed),
        trace_proof,
        quotient_values_b64: encode_u64s_b64(&quotient_packed),
        quotient_proof,
        fri_openings,
    })
}

// ---------------------------------------------------------------------------
// Verifier (< 1 ms in Rust/WASM, >= 128-bit F_{p^2} DEEP-ALI + FRI soundness)
// ---------------------------------------------------------------------------

fn fail_result(proof: &KtStarkProof, reason: &str) -> KtStarkVerificationResult {
    KtStarkVerificationResult {
        valid: false,
        reason: Some(reason.to_string()),
        version: proof.version.clone(),
        origin: proof.origin.clone(),
        old_size: proof.old_size,
        new_size: proof.new_size,
        transition_digest: proof.transition_digest.clone(),
        queries_checked: 0,
        fri_rounds_checked: 0,
    }
}

pub fn verify_kt_stark_transition(proof: &KtStarkProof) -> KtStarkVerificationResult {
    if proof.version != PROTOCOL_VERSION {
        return fail_result(proof, "unsupported_version");
    }
    if proof.field_prime != GOLDILOCKS_PRIME_STR {
        return fail_result(proof, "unsupported_field_prime");
    }
    if proof.extension_degree != 2
        || proof.trace_len != TRACE_LEN
        || proof.blowup != BLOWUP
        || proof.fri_rounds != FRI_ROUNDS
        || proof.num_queries != NUM_QUERIES
        || proof.fri_pow_bits != FRI_POW_BITS
    {
        return fail_result(proof, "invalid_stark_parameters");
    }
    if proof.fri_roots.len() != FRI_ROUNDS || proof.fri_openings.len() != FRI_ROUNDS {
        return fail_result(proof, "invalid_proof_structure");
    }

    let old_root = match decode_b64_32(&proof.old_root) {
        Ok(r) => r,
        Err(e) => return fail_result(proof, e),
    };
    let new_root = match decode_b64_32(&proof.new_root) {
        Ok(r) => r,
        Err(e) => return fail_result(proof, e),
    };
    let claimed_tx_digest = match decode_b64_32(&proof.transition_digest) {
        Ok(d) => d,
        Err(e) => return fail_result(proof, e),
    };
    let claimed_sponge = match parse_fe4_strings(&proof.sponge_digest) {
        Ok(s) => s,
        Err(e) => return fail_result(proof, e),
    };
    let trace_root = match decode_b64_32(&proof.trace_root) {
        Ok(r) => r,
        Err(e) => return fail_result(proof, e),
    };
    let quotient_root = match decode_b64_32(&proof.quotient_root) {
        Ok(r) => r,
        Err(e) => return fail_result(proof, e),
    };
    let ood_cur = match parse_fp2_array::<TRACE_WIDTH>(&proof.ood_trace_cur) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };
    let ood_next = match parse_fp2_array::<TRACE_WIDTH>(&proof.ood_trace_next) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };
    let ood_q = match parse_fp2_array::<QUOTIENT_CHUNKS>(&proof.ood_quotient) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };
    let fri_final = match parse_fp2_strings(&proof.fri_final) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };
    let pow_nonce = match parse_u64_decimal(&proof.pow_nonce) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };

    let mut fri_roots = [[0u8; 32]; FRI_ROUNDS];
    for (r, root_b64) in proof.fri_roots.iter().enumerate() {
        match decode_b64_32(root_b64) {
            Ok(h) => fri_roots[r] = h,
            Err(e) => return fail_result(proof, e),
        }
    }

    if proof.consistency_path.len() > MAX_CONSISTENCY_PATH_LEN {
        return fail_result(proof, "consistency_path_too_long");
    }

    let mut consistency_path = Vec::with_capacity(proof.consistency_path.len());
    for item in &proof.consistency_path {
        match decode_b64_32(item) {
            Ok(h) => consistency_path.push(h),
            Err(e) => return fail_result(proof, e),
        }
    }

    // 1. Recompute transition digest binding
    let expected_tx_digest = compute_transition_digest(
        &proof.origin,
        proof.old_size,
        &old_root,
        proof.new_size,
        &new_root,
        &consistency_path,
    );
    if expected_tx_digest != claimed_tx_digest {
        return fail_result(proof, "transition_digest_mismatch");
    }

    // 2. Verify monotonic size + RFC 6962 consistency proof + Poseidon2-GL12 sponge digest
    let summary = match evaluate_consistency_and_sponge(
        &proof.origin,
        proof.old_size,
        &old_root,
        proof.new_size,
        &new_root,
        &consistency_path,
        &expected_tx_digest,
        false,
    ) {
        Ok(s) => s,
        Err(e) => return fail_result(proof, e),
    };
    let bounds = summary.bounds;
    if bounds.sponge_digest != claimed_sponge {
        return fail_result(proof, "sponge_digest_mismatch");
    }

    // 3. Reconstruct Fiat-Shamir transcript over F_{p^2} and check DEEP-ALI OOD identity
    let mut transcript = FiatShamirTranscript::new(&expected_tx_digest, &bounds.sponge_digest);
    transcript.absorb(b"trace_root", &trace_root);
    let alpha = transcript.squeeze_fp2(b"alpha");
    transcript.absorb(b"quotient_root", &quotient_root);
    let z = transcript.squeeze_ood_point_fp2();
    let w_trace = gf_root_of_unity(TRACE_LEN);
    let z_next = fp2_scale(z, w_trace);

    let prep = preprocessed_air();
    let prep_z = prep.eval_at_fp2(z);
    let Some(expected_comp_z) = evaluate_composition_point_fp2(
        z,
        &ood_cur,
        &ood_next,
        &prep_z,
        &bounds,
        alpha,
        &prep.row_points,
    ) else {
        return fail_result(proof, "composition_eval_failed");
    };

    let z_n = fp2_pow(z, TRACE_LEN as u64);
    let z_2n = fp2_mul(z_n, z_n);
    let claimed_comp_z = fp2_add(
        fp2_add(ood_q[0], fp2_mul(z_n, ood_q[1])),
        fp2_mul(z_2n, ood_q[2]),
    );
    if expected_comp_z != claimed_comp_z {
        return fail_result(proof, "ood_composition_mismatch");
    }

    let mut ood_bytes = Vec::with_capacity(NUM_DEEP_TERMS * 16);
    for &v in &ood_cur {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    for &v in &ood_next {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    for &v in &ood_q {
        ood_bytes.extend_from_slice(&v[0].to_le_bytes());
        ood_bytes.extend_from_slice(&v[1].to_le_bytes());
    }
    transcript.absorb(b"ood_evals", &ood_bytes);
    let beta = transcript.squeeze_fp2(b"beta");

    let mut beta_pows = [FP2_ZERO; NUM_DEEP_TERMS];
    let mut bp = FP2_ONE;
    for slot in beta_pows.iter_mut() {
        *slot = bp;
        bp = fp2_mul(bp, beta);
    }

    let mut fri_alphas = [FP2_ZERO; FRI_ROUNDS];
    for (r, root) in fri_roots.iter().enumerate() {
        transcript.absorb(format!("fri_root:{r}").as_bytes(), root);
        fri_alphas[r] = transcript.squeeze_fp2(format!("fri_alpha:{r}").as_bytes());
    }
    transcript.absorb_fp2(b"fri_final", fri_final);

    if !transcript.verify_pow(pow_nonce) {
        return fail_result(proof, "invalid_pow_nonce");
    }

    let mut sorted_positions = transcript.squeeze_query_indices();
    sorted_positions.sort_unstable();

    // 4. Verify deduplicated trace & quotient Merkle multiproofs
    let trace_packed = match decode_u64s_b64(&proof.trace_values_b64, NUM_QUERIES * TRACE_WIDTH) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };
    let trace_siblings = match decode_hashes_b64(&proof.trace_proof, MAX_TRACE_PROOF_HASHES) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };
    let trace_leaves: Vec<(usize, [u8; 32])> = sorted_positions
        .iter()
        .enumerate()
        .map(|(i, &pos)| {
            let row = &trace_packed[i * TRACE_WIDTH..(i + 1) * TRACE_WIDTH];
            (pos, hash_u64_slice_leaf(b"kt-stark-trace-leaf-v2\0", row))
        })
        .collect();
    if !verify_stark_merkle_batch(&trace_root, LDE_LEN, &trace_leaves, &trace_siblings) {
        return fail_result(proof, "trace_merkle_path_invalid");
    }

    let q_width = QUOTIENT_CHUNKS * 2;
    let quotient_packed = match decode_u64s_b64(&proof.quotient_values_b64, NUM_QUERIES * q_width) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };
    let quotient_siblings = match decode_hashes_b64(&proof.quotient_proof, MAX_QUOTIENT_PROOF_HASHES)
    {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };
    let quotient_leaves: Vec<(usize, [u8; 32])> = sorted_positions
        .iter()
        .enumerate()
        .map(|(i, &pos)| {
            let row = &quotient_packed[i * q_width..(i + 1) * q_width];
            (
                pos,
                hash_u64_slice_leaf(b"kt-stark-quotient-leaf-v2\0", row),
            )
        })
        .collect();
    if !verify_stark_merkle_batch(&quotient_root, LDE_LEN, &quotient_leaves, &quotient_siblings) {
        return fail_result(proof, "quotient_merkle_path_invalid");
    }

    // 5. Compute DEEP evaluations at all 40 sorted query positions in F_{p^2}
    let denom_z: Vec<Fp2> = sorted_positions
        .iter()
        .map(|&pos| fp2_sub(fp2_from_base(prep.lde_xs[pos]), z))
        .collect();
    let denom_zn: Vec<Fp2> = sorted_positions
        .iter()
        .map(|&pos| fp2_sub(fp2_from_base(prep.lde_xs[pos]), z_next))
        .collect();
    let Some(inv_z) = fp2_batch_inv(&denom_z) else {
        return fail_result(proof, "query_point_collided_with_z");
    };
    let Some(inv_zn) = fp2_batch_inv(&denom_zn) else {
        return fail_result(proof, "query_point_collided_with_z_next");
    };

    let mut active_map: Vec<(usize, Fp2)> = Vec::with_capacity(NUM_QUERIES);
    for (i, &pos) in sorted_positions.iter().enumerate() {
        let t_row = &trace_packed[i * TRACE_WIDTH..(i + 1) * TRACE_WIDTH];
        let q_row = &quotient_packed[i * q_width..(i + 1) * q_width];
        let mut nz = FP2_ZERO;
        let mut nzn = FP2_ZERO;
        for c in 0..TRACE_WIDTH {
            let tv = fp2_from_base(t_row[c]);
            nz = fp2_add(nz, fp2_mul(beta_pows[c], fp2_sub(tv, ood_cur[c])));
            nzn = fp2_add(
                nzn,
                fp2_mul(beta_pows[TRACE_WIDTH + c], fp2_sub(tv, ood_next[c])),
            );
        }
        for c in 0..QUOTIENT_CHUNKS {
            let qv: Fp2 = [q_row[c * 2], q_row[c * 2 + 1]];
            nz = fp2_add(
                nz,
                fp2_mul(beta_pows[TRACE_WIDTH * 2 + c], fp2_sub(qv, ood_q[c])),
            );
        }
        active_map.push((pos, fp2_add(fp2_mul(nz, inv_z[i]), fp2_mul(nzn, inv_zn[i]))));
    }

    // 6. Verify all 7 FRI folding rounds over F_{p^2} down to fri_final
    let mut layer_len = LDE_LEN;
    for r in 0..FRI_ROUNDS {
        let half = layer_len / 2;
        let mut pair_indices: Vec<usize> = active_map.iter().map(|&(idx, _)| idx % half).collect();
        pair_indices.sort_unstable();
        pair_indices.dedup();

        let opening = &proof.fri_openings[r];
        let pairs_packed = match decode_u64s_b64(&opening.pairs_b64, pair_indices.len() * 4) {
            Ok(v) => v,
            Err(e) => return fail_result(proof, e),
        };
        let max_fri_hashes = pair_indices
            .len()
            .saturating_mul(half.trailing_zeros() as usize)
            .min(half);
        let fri_siblings = match decode_hashes_b64(&opening.proof, max_fri_hashes) {
            Ok(v) => v,
            Err(e) => return fail_result(proof, e),
        };

        let fri_leaves: Vec<(usize, [u8; 32])> = pair_indices
            .iter()
            .enumerate()
            .map(|(k, &pidx)| {
                let slice = &pairs_packed[k * 4..(k + 1) * 4];
                (pidx, hash_u64_slice_leaf(b"kt-stark-fri-pair-v2\0", slice))
            })
            .collect();
        if !verify_stark_merkle_batch(&fri_roots[r], half, &fri_leaves, &fri_siblings) {
            return fail_result(proof, "fri_merkle_path_invalid");
        }

        for &(idx, exp_val) in &active_map {
            let pidx = idx % half;
            let Ok(k) = pair_indices.binary_search(&pidx) else {
                return fail_result(proof, "missing_fri_pair_opening");
            };
            let actual_val: Fp2 = if idx >= half {
                [pairs_packed[k * 4 + 2], pairs_packed[k * 4 + 3]]
            } else {
                [pairs_packed[k * 4], pairs_packed[k * 4 + 1]]
            };
            if actual_val != exp_val {
                return fail_result(
                    proof,
                    if r == 0 {
                        "air_composition_mismatch"
                    } else {
                        "fri_fold_consistency_mismatch"
                    },
                );
            }
        }

        let inv_rx = &prep.fri_round_inv_xs[r];
        let mut next_active = Vec::with_capacity(pair_indices.len());
        for (k, &pidx) in pair_indices.iter().enumerate() {
            let v0: Fp2 = [pairs_packed[k * 4], pairs_packed[k * 4 + 1]];
            let v1: Fp2 = [pairs_packed[k * 4 + 2], pairs_packed[k * 4 + 3]];
            let f_even = fp2_scale(fp2_add(v0, v1), INV_2);
            let f_odd = fp2_scale(fp2_sub(v0, v1), gf_mul(INV_2, inv_rx[pidx]));
            next_active.push((pidx, fp2_add(f_even, fp2_mul(fri_alphas[r], f_odd))));
        }

        active_map = next_active;
        layer_len = half;
    }

    if active_map.iter().any(|&(_, val)| val != fri_final) {
        return fail_result(proof, "fri_final_constant_mismatch");
    }

    KtStarkVerificationResult {
        valid: true,
        reason: None,
        version: proof.version.clone(),
        origin: proof.origin.clone(),
        old_size: proof.old_size,
        new_size: proof.new_size,
        transition_digest: proof.transition_digest.clone(),
        queries_checked: NUM_QUERIES,
        fri_rounds_checked: FRI_ROUNDS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    fn leaf_hash(i: u64) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update([0x00u8]);
        h.update(format!("elektrine-test-leaf-{i}").as_bytes());
        h.finalize().into()
    }

    fn split_point(n: usize) -> usize {
        let mut k = 1usize;
        while k * 2 < n {
            k *= 2;
        }
        k
    }

    fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
        match leaves.len() {
            0 => empty_tree_root(),
            1 => leaves[0],
            n => {
                let k = split_point(n);
                rfc6962_node_hash(&merkle_root(&leaves[..k]), &merkle_root(&leaves[k..]))
            }
        }
    }

    fn consistency_subproof(leaves: &[[u8; 32]], m: usize, start_from_old: bool) -> Vec<[u8; 32]> {
        let n = leaves.len();
        if m == n {
            if start_from_old {
                return Vec::new();
            } else {
                return vec![merkle_root(leaves)];
            }
        }
        let k = split_point(n);
        if m <= k {
            let mut out = consistency_subproof(&leaves[..k], m, start_from_old);
            out.push(merkle_root(&leaves[k..]));
            out
        } else {
            let mut out = consistency_subproof(&leaves[k..], m - k, false);
            out.push(merkle_root(&leaves[..k]));
            out
        }
    }

    fn build_transition(old_size: usize, new_size: usize) -> KtTransitionInput {
        let all_leaves: Vec<[u8; 32]> = (0..new_size as u64).map(leaf_hash).collect();
        let old_root = merkle_root(&all_leaves[..old_size]);
        let new_root = merkle_root(&all_leaves[..new_size]);
        let path = if old_size == 0 || old_size == new_size {
            Vec::new()
        } else {
            consistency_subproof(&all_leaves[..new_size], old_size, true)
        };
        KtTransitionInput {
            origin: "elektrine.com/kt/v1".to_string(),
            old_size: old_size as u64,
            old_root: BASE64.encode(&old_root),
            new_size: new_size as u64,
            new_root: BASE64.encode(&new_root),
            consistency_path: path.iter().map(|h| BASE64.encode(h)).collect(),
        }
    }

    #[test]
    fn goldilocks_field_and_fp2_invariants() {
        assert_eq!(
            GOLDILOCKS_PRIME as u128,
            (1u128 << 64) - (1u128 << 32) + 1
        );
        assert_eq!(gf_mul(2, INV_2), 1);
        // Verify 7 is a quadratic non-residue mod p => F_p[w]/(w^2 - 7) is a field
        assert_eq!(
            gf_pow(FP2_NON_RESIDUE, (GOLDILOCKS_PRIME - 1) / 2),
            GOLDILOCKS_PRIME - 1
        );
        let a: Fp2 = [12345678901234567, 98765432109876543];
        let inv_a = fp2_inv(a).expect("invertible");
        assert_eq!(fp2_mul(a, inv_a), FP2_ONE);

        let w = gf_root_of_unity(LDE_LEN);
        assert_eq!(gf_pow(w, LDE_LEN as u64), 1);
        assert_eq!(gf_pow(w, (LDE_LEN / 2) as u64), GOLDILOCKS_PRIME - 1);
        assert_eq!(gf_pow(w, BLOWUP as u64), gf_root_of_unity(TRACE_LEN));

        let mut vec: Vec<u64> = (0..128)
            .map(|i| (i * 123456789 + 42) % GOLDILOCKS_PRIME)
            .collect();
        let orig = vec.clone();
        ntt(&mut vec, false);
        ntt(&mut vec, true);
        assert_eq!(vec, orig);
    }

    #[test]
    fn proves_and_verifies_valid_transitions_zero_identity_and_append() {
        for &(old_sz, new_sz) in &[
            (0usize, 0usize),
            (0, 1),
            (0, 13),
            (1, 1),
            (7, 7),
            (1, 5),
            (2, 9),
            (4, 15),
            (5, 19),
            (8, 27),
            (13, 37),
        ] {
            let input = build_transition(old_sz, new_sz);
            let proof = prove_kt_stark_transition(&input)
                .unwrap_or_else(|e| panic!("prove failed for {old_sz}->{new_sz}: {e}"));
            let result = verify_kt_stark_transition(&proof);
            assert!(
                result.valid,
                "verify failed for {old_sz}->{new_sz}: {:?}",
                result.reason
            );
            assert_eq!(result.queries_checked, NUM_QUERIES);
            assert_eq!(result.fri_rounds_checked, FRI_ROUNDS);
            assert_eq!(proof.extension_degree, 2);
            assert_eq!(proof.fri_pow_bits, FRI_POW_BITS);
        }
    }

    #[test]
    fn rejects_forged_new_root() {
        let mut input = build_transition(5, 19);
        let mut bad_root = decode_b64_32(&input.new_root).unwrap();
        bad_root[0] ^= 0xFF;
        input.new_root = BASE64.encode(&bad_root);

        assert!(prove_kt_stark_transition(&input).is_err());

        let valid_input = build_transition(5, 19);
        let mut proof = prove_kt_stark_transition(&valid_input).unwrap();
        proof.new_root = BASE64.encode(&bad_root);
        let res = verify_kt_stark_transition(&proof);
        assert!(!res.valid);
        assert_eq!(res.reason.as_deref(), Some("transition_digest_mismatch"));
    }

    #[test]
    fn rejects_non_monotonic_size_shrink() {
        let valid = build_transition(5, 19);
        let shrunk = KtTransitionInput {
            origin: valid.origin.clone(),
            old_size: 19,
            old_root: valid.new_root.clone(),
            new_size: 5,
            new_root: valid.old_root.clone(),
            consistency_path: valid.consistency_path.clone(),
        };
        assert!(prove_kt_stark_transition(&shrunk).is_err());

        let mut proof = prove_kt_stark_transition(&valid).unwrap();
        proof.old_size = 19;
        proof.new_size = 5;
        let old_r = decode_b64_32(&proof.old_root).unwrap();
        let new_r = decode_b64_32(&proof.new_root).unwrap();
        let cpath: Vec<[u8; 32]> = proof
            .consistency_path
            .iter()
            .map(|h| decode_b64_32(h).unwrap())
            .collect();
        let new_digest =
            compute_transition_digest(&proof.origin, 19, &old_r, 5, &new_r, &cpath);
        proof.transition_digest = BASE64.encode(&new_digest);
        let res = verify_kt_stark_transition(&proof);
        assert!(!res.valid);
        assert_eq!(res.reason.as_deref(), Some("non_monotonic_tree_size"));
    }

    #[test]
    fn rejects_tampered_sponge_ood_pow_fri_and_merkle_paths() {
        let input = build_transition(5, 19);
        let base_proof = prove_kt_stark_transition(&input).unwrap();

        // 1. Tamper Poseidon2-GL12 sponge digest
        let mut bad_sponge = base_proof.clone();
        let s0: u64 = bad_sponge.sponge_digest[0].parse().unwrap();
        bad_sponge.sponge_digest[0] = gf_add(s0, 1).to_string();
        let r0 = verify_kt_stark_transition(&bad_sponge);
        assert!(!r0.valid);
        assert_eq!(r0.reason.as_deref(), Some("sponge_digest_mismatch"));

        // 2. Tamper OOD evaluation (imaginary F_{p^2} limb)
        let mut bad_ood = base_proof.clone();
        let o1: u64 = bad_ood.ood_trace_cur[0][1].parse().unwrap();
        bad_ood.ood_trace_cur[0][1] = gf_add(o1, 1).to_string();
        let r1 = verify_kt_stark_transition(&bad_ood);
        assert!(!r1.valid);
        assert_eq!(r1.reason.as_deref(), Some("ood_composition_mismatch"));

        // 3. Tamper FRI final F_{p^2} constant
        let mut bad_final = base_proof.clone();
        let f1: u64 = bad_final.fri_final[1].parse().unwrap();
        bad_final.fri_final[1] = gf_add(f1, 1).to_string();
        let r2 = verify_kt_stark_transition(&bad_final);
        assert!(!r2.valid);

        // 4. Tamper PoW nonce
        let mut bad_pow = base_proof.clone();
        let n: u64 = bad_pow.pow_nonce.parse().unwrap();
        bad_pow.pow_nonce = (n + 1).to_string();
        let r3 = verify_kt_stark_transition(&bad_pow);
        assert!(!r3.valid);
        assert_eq!(r3.reason.as_deref(), Some("invalid_pow_nonce"));

        // 5. Tamper trace Merkle multiproof
        let mut bad_trace_proof = base_proof.clone();
        let mut raw = BASE64.decode(bad_trace_proof.trace_proof.as_bytes()).unwrap();
        raw[0] ^= 0x01;
        bad_trace_proof.trace_proof = BASE64.encode(&raw);
        let r4 = verify_kt_stark_transition(&bad_trace_proof);
        assert!(!r4.valid);
        assert_eq!(r4.reason.as_deref(), Some("trace_merkle_path_invalid"));

        // 6. Tamper packed trace values
        let mut bad_trace_vals = base_proof.clone();
        let mut vals = decode_u64s_b64(&bad_trace_vals.trace_values_b64, NUM_QUERIES * TRACE_WIDTH)
            .unwrap();
        vals[0] = gf_add(vals[0], 1);
        bad_trace_vals.trace_values_b64 = encode_u64s_b64(&vals);
        let r5 = verify_kt_stark_transition(&bad_trace_vals);
        assert!(!r5.valid);
        assert_eq!(r5.reason.as_deref(), Some("trace_merkle_path_invalid"));

        // 7. Tamper FRI round 2 Merkle multiproof
        let mut bad_fri = base_proof.clone();
        let mut fraw = BASE64
            .decode(bad_fri.fri_openings[2].proof.as_bytes())
            .unwrap();
        fraw[0] ^= 0x01;
        bad_fri.fri_openings[2].proof = BASE64.encode(&fraw);
        let r6 = verify_kt_stark_transition(&bad_fri);
        assert!(!r6.valid);
        assert_eq!(r6.reason.as_deref(), Some("fri_merkle_path_invalid"));
    }

    #[test]
    fn verifies_under_10ms_budget() {
        let input = build_transition(13, 47);
        let proof = prove_kt_stark_transition(&input).unwrap();

        // Warm up once, then measure
        assert!(verify_kt_stark_transition(&proof).valid);
        let start = Instant::now();
        let iterations = 10;
        for _ in 0..iterations {
            assert!(verify_kt_stark_transition(&proof).valid);
        }
        let avg_ms = start.elapsed().as_secs_f64() * 1000.0 / iterations as f64;
        // Release builds enforce the strict < 10 ms verification budget; unoptimized
        // debug test binaries on shared CI runners allow 50 ms to avoid load flakes.
        let budget_ms = if cfg!(debug_assertions) { 50.0 } else { 10.0 };
        assert!(
            avg_ms < budget_ms,
            "STARK verification averaged {avg_ms:.2} ms (must be < {budget_ms:.0} ms)"
        );
    }

    #[test]
    fn rejects_merkle_valid_forged_fri_fold_relation() {
        // Forge a proof whose FRI layer 1 Merkle tree is valid, but whose
        // evaluations violate the F_{p^2} FRI folding relation.
        let input = build_transition(4, 15);
        let base = prove_kt_stark_transition(&input).unwrap();

        // Replace round-1 FRI pair leaves with tampered F_{p^2} values and recompute
        // a valid Merkle batch root for round 1, leaving round 0 untouched -> must fail
        // with fri_fold_consistency_mismatch (or invalid_pow_nonce/ood if root changed).
        // Even cleaner: rebuild from the valid trace + quotient commitments while corrupting
        // layer 1 before building its Merkle tree, then grinding valid PoW and valid openings.
        let old_root = decode_b64_32(&input.old_root).unwrap();
        let new_root = decode_b64_32(&input.new_root).unwrap();
        let cpath: Vec<[u8; 32]> = input
            .consistency_path
            .iter()
            .map(|h| decode_b64_32(h).unwrap())
            .collect();
        let tx_digest = compute_transition_digest(
            &input.origin,
            input.old_size,
            &old_root,
            input.new_size,
            &new_root,
            &cpath,
        );
        let summary = evaluate_consistency_and_sponge(
            &input.origin,
            input.old_size,
            &old_root,
            input.new_size,
            &new_root,
            &cpath,
            &tx_digest,
            true,
        )
        .unwrap();
        let trace = summary.trace_cols.unwrap();
        let bounds = summary.bounds;
        let prep = preprocessed_air();

        let trace_coeffs: [[u64; TRACE_LEN]; TRACE_WIDTH] =
            core::array::from_fn(|c| interpolate_column(&trace[c]));
        let trace_lde: [Vec<u64>; TRACE_WIDTH] =
            core::array::from_fn(|c| evaluate_coset(&trace_coeffs[c], LDE_LEN, COSET_SHIFT));
        let trace_tree = StarkMerkleTree::from_leaves(
            (0..LDE_LEN)
                .map(|pos| {
                    let row: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][pos]);
                    hash_u64_slice_leaf(b"kt-stark-trace-leaf-v2\0", &row)
                })
                .collect(),
        );
        let trace_root = trace_tree.root();

        let mut transcript = FiatShamirTranscript::new(&tx_digest, &bounds.sponge_digest);
        transcript.absorb(b"trace_root", &trace_root);
        let alpha = transcript.squeeze_fp2(b"alpha");

        let prep_sa = evaluate_coset(&prep.sel_absorb, COMP_LEN, COSET_SHIFT);
        let prep_sd = evaluate_coset(&prep.sel_step_dom, COMP_LEN, COSET_SHIFT);
        let prep_sf = evaluate_coset(&prep.sel_full, COMP_LEN, COSET_SHIFT);
        let prep_sp = evaluate_coset(&prep.sel_partial, COMP_LEN, COSET_SHIFT);
        let prep_rc: [Vec<u64>; POSEIDON_WIDTH] =
            core::array::from_fn(|i| evaluate_coset(&prep.rc[i], COMP_LEN, COSET_SHIFT));
        let w_comp = gf_root_of_unity(COMP_LEN);
        let mut comp_c0 = vec![0u64; COMP_LEN];
        let mut comp_c1 = vec![0u64; COMP_LEN];
        let mut x = COSET_SHIFT;
        for pos in 0..COMP_LEN {
            let lde_cur = pos * 2;
            let lde_next = (lde_cur + BLOWUP) & (LDE_LEN - 1);
            let cur_vals: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][lde_cur]);
            let next_vals: [u64; TRACE_WIDTH] = core::array::from_fn(|c| trace_lde[c][lde_next]);
            let prep_pt = PreprocessedPoint {
                sel_absorb: prep_sa[pos],
                sel_step_dom: prep_sd[pos],
                sel_full: prep_sf[pos],
                sel_partial: prep_sp[pos],
                rc: core::array::from_fn(|i| prep_rc[i][pos]),
            };
            let val = evaluate_composition_point_base(
                x,
                &cur_vals,
                &next_vals,
                &prep_pt,
                &bounds,
                alpha,
                &prep.row_points,
            )
            .unwrap();
            comp_c0[pos] = val[0];
            comp_c1[pos] = val[1];
            x = gf_mul(x, w_comp);
        }
        let q_coeffs_c0 = interpolate_coset(&comp_c0, COSET_SHIFT);
        let q_coeffs_c1 = interpolate_coset(&comp_c1, COSET_SHIFT);
        let q_c0_chunks: [[u64; TRACE_LEN]; QUOTIENT_CHUNKS] =
            core::array::from_fn(|c| q_coeffs_c0[c * TRACE_LEN..(c + 1) * TRACE_LEN].try_into().unwrap());
        let q_c1_chunks: [[u64; TRACE_LEN]; QUOTIENT_CHUNKS] =
            core::array::from_fn(|c| q_coeffs_c1[c * TRACE_LEN..(c + 1) * TRACE_LEN].try_into().unwrap());
        let q_lde_c0: [Vec<u64>; QUOTIENT_CHUNKS] =
            core::array::from_fn(|c| evaluate_coset(&q_c0_chunks[c], LDE_LEN, COSET_SHIFT));
        let q_lde_c1: [Vec<u64>; QUOTIENT_CHUNKS] =
            core::array::from_fn(|c| evaluate_coset(&q_c1_chunks[c], LDE_LEN, COSET_SHIFT));
        let q_tree = StarkMerkleTree::from_leaves(
            (0..LDE_LEN)
                .map(|pos| {
                    hash_u64_slice_leaf(
                        b"kt-stark-quotient-leaf-v2\0",
                        &[
                            q_lde_c0[0][pos],
                            q_lde_c1[0][pos],
                            q_lde_c0[1][pos],
                            q_lde_c1[1][pos],
                            q_lde_c0[2][pos],
                            q_lde_c1[2][pos],
                        ],
                    )
                })
                .collect(),
        );
        transcript.absorb(b"quotient_root", &q_tree.root());
        let z = transcript.squeeze_ood_point_fp2();
        let z_next = fp2_scale(z, gf_root_of_unity(TRACE_LEN));
        let ood_cur: [Fp2; TRACE_WIDTH] =
            core::array::from_fn(|c| eval_poly_fp2(&trace_coeffs[c], z));
        let ood_next: [Fp2; TRACE_WIDTH] =
            core::array::from_fn(|c| eval_poly_fp2(&trace_coeffs[c], z_next));
        let ood_q: [Fp2; QUOTIENT_CHUNKS] = core::array::from_fn(|c| {
            fp2_add(
                eval_poly_fp2(&q_c0_chunks[c], z),
                fp2_mul([0, 1], eval_poly_fp2(&q_c1_chunks[c], z)),
            )
        });
        let mut ood_bytes = Vec::with_capacity(NUM_DEEP_TERMS * 16);
        for &v in ood_cur.iter().chain(ood_next.iter()).chain(ood_q.iter()) {
            ood_bytes.extend_from_slice(&v[0].to_le_bytes());
            ood_bytes.extend_from_slice(&v[1].to_le_bytes());
        }
        transcript.absorb(b"ood_evals", &ood_bytes);
        let beta = transcript.squeeze_fp2(b"beta");
        let mut beta_pows = [FP2_ZERO; NUM_DEEP_TERMS];
        let mut bp = FP2_ONE;
        for slot in beta_pows.iter_mut() {
            *slot = bp;
            bp = fp2_mul(bp, beta);
        }
        let inv_z = fp2_batch_inv(
            &prep
                .lde_xs
                .iter()
                .map(|&xi| fp2_sub(fp2_from_base(xi), z))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let inv_zn = fp2_batch_inv(
            &prep
                .lde_xs
                .iter()
                .map(|&xi| fp2_sub(fp2_from_base(xi), z_next))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let mut fri_layer = vec![FP2_ZERO; LDE_LEN];
        for pos in 0..LDE_LEN {
            let mut nz = FP2_ZERO;
            let mut nzn = FP2_ZERO;
            for c in 0..TRACE_WIDTH {
                let tv = fp2_from_base(trace_lde[c][pos]);
                nz = fp2_add(nz, fp2_mul(beta_pows[c], fp2_sub(tv, ood_cur[c])));
                nzn = fp2_add(nzn, fp2_mul(beta_pows[TRACE_WIDTH + c], fp2_sub(tv, ood_next[c])));
            }
            for c in 0..QUOTIENT_CHUNKS {
                nz = fp2_add(
                    nz,
                    fp2_mul(
                        beta_pows[TRACE_WIDTH * 2 + c],
                        fp2_sub([q_lde_c0[c][pos], q_lde_c1[c][pos]], ood_q[c]),
                    ),
                );
            }
            fri_layer[pos] = fp2_add(fp2_mul(nz, inv_z[pos]), fp2_mul(nzn, inv_zn[pos]));
        }

        let mut fri_layers_evals = Vec::with_capacity(FRI_ROUNDS);
        let mut fri_trees = Vec::with_capacity(FRI_ROUNDS);
        let mut fri_roots = Vec::with_capacity(FRI_ROUNDS);
        for r in 0..FRI_ROUNDS {
            if r == 1 {
                for v in fri_layer.iter_mut() {
                    *v = fp2_add_base(*v, 777);
                }
            }
            let half = fri_layer.len() / 2;
            let tree = StarkMerkleTree::from_leaves(
                (0..half)
                    .map(|i| {
                        let v0 = fri_layer[i];
                        let v1 = fri_layer[i + half];
                        hash_u64_slice_leaf(
                            b"kt-stark-fri-pair-v2\0",
                            &[v0[0], v0[1], v1[0], v1[1]],
                        )
                    })
                    .collect(),
            );
            let root = tree.root();
            transcript.absorb(format!("fri_root:{r}").as_bytes(), &root);
            let fri_alpha = transcript.squeeze_fp2(format!("fri_alpha:{r}").as_bytes());
            let inv_rx = &prep.fri_round_inv_xs[r];
            let next_layer: Vec<Fp2> = (0..half)
                .map(|i| {
                    let v0 = fri_layer[i];
                    let v1 = fri_layer[i + half];
                    let f_even = fp2_scale(fp2_add(v0, v1), INV_2);
                    let f_odd = fp2_scale(fp2_sub(v0, v1), gf_mul(INV_2, inv_rx[i]));
                    fp2_add(f_even, fp2_mul(fri_alpha, f_odd))
                })
                .collect();
            fri_layers_evals.push(fri_layer);
            fri_trees.push(tree);
            fri_roots.push(root);
            fri_layer = next_layer;
        }

        let fri_final = fri_layer[0];
        transcript.absorb_fp2(b"fri_final", fri_final);
        let pow_nonce = transcript.grind_pow();
        let mut sorted_positions = transcript.squeeze_query_indices();
        sorted_positions.sort_unstable();

        let mut trace_packed = Vec::new();
        let mut quotient_packed = Vec::new();
        for &pos in &sorted_positions {
            for col in &trace_lde {
                trace_packed.push(col[pos]);
            }
            for c in 0..QUOTIENT_CHUNKS {
                quotient_packed.push(q_lde_c0[c][pos]);
                quotient_packed.push(q_lde_c1[c][pos]);
            }
        }
        let mut fri_openings = Vec::with_capacity(FRI_ROUNDS);
        let mut active = sorted_positions.clone();
        for r in 0..FRI_ROUNDS {
            let half = fri_layers_evals[r].len() / 2;
            let mut pidxs: Vec<usize> = active.iter().map(|&idx| idx % half).collect();
            pidxs.sort_unstable();
            pidxs.dedup();
            let mut packed = Vec::new();
            for &pidx in &pidxs {
                let v0 = fri_layers_evals[r][pidx];
                let v1 = fri_layers_evals[r][pidx + half];
                packed.extend_from_slice(&[v0[0], v0[1], v1[0], v1[1]]);
            }
            fri_openings.push(KtStarkFriBatchOpening {
                pairs_b64: encode_u64s_b64(&packed),
                proof: encode_hashes_b64(&fri_trees[r].open_batch(&pidxs)),
            });
            active = pidxs;
        }

        let mut forged = base;
        forged.fri_roots = fri_roots.iter().map(|h| BASE64.encode(h)).collect();
        forged.fri_final = vec![fri_final[0].to_string(), fri_final[1].to_string()];
        forged.pow_nonce = pow_nonce.to_string();
        forged.trace_values_b64 = encode_u64s_b64(&trace_packed);
        forged.trace_proof = encode_hashes_b64(&trace_tree.open_batch(&sorted_positions));
        forged.quotient_values_b64 = encode_u64s_b64(&quotient_packed);
        forged.quotient_proof = encode_hashes_b64(&q_tree.open_batch(&sorted_positions));
        forged.fri_openings = fri_openings;

        let res = verify_kt_stark_transition(&forged);
        assert!(!res.valid);
        assert_eq!(res.reason.as_deref(), Some("fri_fold_consistency_mismatch"));
    }

    #[test]
    fn matches_elixir_stark_prover_bit_for_bit() {
        let input_5_19 = build_transition(5, 19);
        let proof_a = prove_kt_stark_transition(&input_5_19).unwrap();
        let proof_b = prove_kt_stark_transition(&input_5_19).unwrap();
        assert_eq!(proof_a, proof_b, "KT STARK v2 prover must be 100% deterministic");
        assert_eq!(
            proof_a.transition_digest,
            "AMW7WGDInY5/wrTZvrZ0SOv5CbVrW86A4pjohIVa9L8="
        );
        assert_eq!(
            proof_a.sponge_digest,
            vec![
                "239994567674830437",
                "13516924730669551794",
                "5246855944521284974",
                "6541939504234055432",
            ]
        );
        assert_eq!(
            proof_a.trace_root,
            "l2ebk+cUd2LKgVrC6DyjHbfrVMgpCPws33l3aQ01u/g="
        );
        assert_eq!(
            proof_a.quotient_root,
            "VrjXS+5qCi2KZuXLnF2nBFszdZ/J8mH2J1hP4y6bZ58="
        );
        assert_eq!(
            proof_a.fri_roots[0],
            "DNc8U/LxlU4yLpMi1K17ISpWdsTs7zN/4RY+RfMmQqI="
        );
        assert_eq!(
            proof_a.fri_final,
            vec!["6953297532971490065", "2837925135208038859"]
        );
        assert_eq!(proof_a.pow_nonce, "1555");
        assert!(verify_kt_stark_transition(&proof_a).valid);
    }

    #[test]
    fn l3_rejects_oversized_consistency_path_and_merkle_proofs_before_decoding() {
        let input = build_transition(5, 19);
        let valid_proof = prove_kt_stark_transition(&input).unwrap();

        // 1. Oversized consistency_path in prover & verifier
        let mut bad_input = input.clone();
        bad_input.consistency_path = vec!["not-even-valid-base64!!!".to_string(); MAX_CONSISTENCY_PATH_LEN + 1];
        assert!(prove_kt_stark_transition(&bad_input).is_err());

        let mut bad_cp = valid_proof.clone();
        bad_cp.consistency_path = vec!["not-even-valid-base64!!!".to_string(); MAX_CONSISTENCY_PATH_LEN + 1];
        let cp_res = verify_kt_stark_transition(&bad_cp);
        assert!(!cp_res.valid);
        assert_eq!(cp_res.reason.as_deref(), Some("consistency_path_too_long"));

        // 2. Oversized trace_proof rejected before decoding (even with invalid base64 chars)
        let mut bad_trace = valid_proof.clone();
        bad_trace.trace_proof = "!".repeat(max_b64_len_for_bytes(MAX_TRACE_PROOF_HASHES * 32) + 4);
        let tr_res = verify_kt_stark_transition(&bad_trace);
        assert!(!tr_res.valid);
        assert_eq!(tr_res.reason.as_deref(), Some("merkle_proof_too_large"));

        // 3. Oversized quotient_proof rejected before decoding
        let mut bad_q = valid_proof.clone();
        bad_q.quotient_proof = "!".repeat(max_b64_len_for_bytes(MAX_QUOTIENT_PROOF_HASHES * 32) + 4);
        let q_res = verify_kt_stark_transition(&bad_q);
        assert!(!q_res.valid);
        assert_eq!(q_res.reason.as_deref(), Some("merkle_proof_too_large"));

        // 4. Oversized fri_openings[0].proof rejected before decoding
        let mut bad_fri = valid_proof.clone();
        bad_fri.fri_openings[0].proof = "!".repeat(max_b64_len_for_bytes(LDE_LEN * 32) + 4);
        let fri_res = verify_kt_stark_transition(&bad_fri);
        assert!(!fri_res.valid);
        assert_eq!(fri_res.reason.as_deref(), Some("merkle_proof_too_large"));
    }
}
