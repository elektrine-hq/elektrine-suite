//! Self-contained Goldilocks-field (p = 2^64 - 2^32 + 1) AIR + FRI STARK
//! prover and verifier for Key Transparency append-only consistency transitions.
//!
//! Bit-compatible with:
//! - Elixir: `Elektrine.KeyTransparency.StarkProof`
//! - JavaScript: `apps/elektrine/assets/js/kt_stark_verifier.js`

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::EnclaveError;

pub const PROTOCOL_VERSION: &str = "elektrine-kt-stark-goldilocks-v1";
pub const GOLDILOCKS_PRIME: u64 = 0xFFFF_FFFF_0000_0001; // 2^64 - 2^32 + 1 = 18446744069414584321
pub const GOLDILOCKS_PRIME_STR: &str = "18446744069414584321";
pub const COSET_SHIFT: u64 = 7;
pub const TWO_ADIC_ROOT_32: u64 = 0x1856_29DC_DA58_878C; // 7^((p-1)/2^32) mod p
pub const INV_2: u64 = 0x7FFF_FFFF_8000_0001; // 2^(p-2) mod p

pub const TRACE_LEN: usize = 64;
pub const TRACE_WIDTH: usize = 8;
pub const BLOWUP: usize = 8;
pub const LDE_LEN: usize = TRACE_LEN * BLOWUP; // 512
pub const FRI_ROUNDS: usize = 6; // log2(TRACE_LEN)
pub const NUM_QUERIES: usize = 16;
pub const NUM_GAMMAS: usize = 29; // 21 AIR constraints + 8 trace columns
pub const MAX_TREE_SIZE: u64 = (1u64 << 60) - 1;
pub const MAX_CONSISTENCY_PATH_LEN: usize = 62;
pub const MAX_ORIGIN_LEN: usize = 256;

const P128: u128 = GOLDILOCKS_PRIME as u128;
const TWO64_MOD_P: u128 = 0xFFFF_FFFF; // 2^64 mod p = 2^32 - 1

// ---------------------------------------------------------------------------
// Goldilocks Field Arithmetic (F_p, p = 2^64 - 2^32 + 1)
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

/// Reduces a 32-byte digest interpreted as an unsigned 256-bit little-endian
/// integer modulo the Goldilocks prime p.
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

fn ntt(values: &mut [u64], invert: bool) {
    let n = values.len();
    debug_assert!(n.is_power_of_two());

    // Bit-reversal permutation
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

fn lde_evaluate_column(col: &[u64; TRACE_LEN]) -> [u64; LDE_LEN] {
    let mut coeffs = *col;
    ntt(&mut coeffs, true);

    let mut evals = [0u64; LDE_LEN];
    let mut s_pow = 1u64;
    for i in 0..TRACE_LEN {
        evals[i] = gf_mul(coeffs[i], s_pow);
        s_pow = gf_mul(s_pow, COSET_SHIFT);
    }
    ntt(&mut evals, false);
    evals
}

// ---------------------------------------------------------------------------
// SHA-256 Domain-Separated Hashing & Complete Binary Merkle Tree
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

fn hash_trace_leaf(row: &[u64; TRACE_WIDTH]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kt-stark-trace-leaf\0");
    for &fe in row {
        h.update(fe.to_le_bytes());
    }
    h.finalize().into()
}

fn hash_fri_pair_leaf(left: u64, right: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kt-stark-fri-leaf\0");
    h.update(left.to_le_bytes());
    h.update(right.to_le_bytes());
    h.finalize().into()
}

fn hash_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"kt-stark-node\0");
    h.update(left);
    h.update(right);
    h.finalize().into()
}

struct MerkleTree {
    levels: Vec<Vec<[u8; 32]>>,
}

impl MerkleTree {
    fn build(leaves: Vec<[u8; 32]>) -> Self {
        debug_assert!(!leaves.is_empty() && leaves.len().is_power_of_two());
        let mut levels = Vec::new();
        levels.push(leaves);
        while levels.last().expect("non-empty").len() > 1 {
            let prev = levels.last().expect("non-empty");
            let mut next = Vec::with_capacity(prev.len() / 2);
            for [left, right] in prev.as_chunks::<2>().0 {
                next.push(hash_merkle_node(left, right));
            }
            levels.push(next);
        }
        Self { levels }
    }

    fn root(&self) -> [u8; 32] {
        self.levels.last().expect("root level")[0]
    }

    fn open(&self, mut index: usize) -> Vec<[u8; 32]> {
        let depth = self.levels.len() - 1;
        let mut path = Vec::with_capacity(depth);
        for level in 0..depth {
            path.push(self.levels[level][index ^ 1]);
            index >>= 1;
        }
        path
    }
}

fn verify_merkle_path(
    leaf: &[u8; 32],
    mut index: usize,
    path: &[[u8; 32]],
    expected_root: &[u8; 32],
) -> bool {
    let mut cur = *leaf;
    for sibling in path {
        if (index & 1) == 0 {
            cur = hash_merkle_node(&cur, sibling);
        } else {
            cur = hash_merkle_node(sibling, &cur);
        }
        index >>= 1;
    }
    cur == *expected_root
}

// ---------------------------------------------------------------------------
// Fiat-Shamir SHA-256 Transcript
// ---------------------------------------------------------------------------

struct FiatShamirTranscript {
    state: [u8; 32],
}

impl FiatShamirTranscript {
    fn new(transition_digest: &[u8; 32]) -> Self {
        let mut h = Sha256::new();
        h.update(b"elektrine-kt-stark-goldilocks-v1\0");
        h.update(transition_digest);
        Self {
            state: h.finalize().into(),
        }
    }

    fn absorb(&mut self, label: &str, data: &[u8]) {
        let mut h = Sha256::new();
        h.update(b"absorb\0");
        h.update(self.state);
        h.update((label.len() as u32).to_be_bytes());
        h.update(label.as_bytes());
        h.update((data.len() as u32).to_be_bytes());
        h.update(data);
        self.state = h.finalize().into();
    }

    fn squeeze_fe(&mut self, label: &str) -> u64 {
        let mut h = Sha256::new();
        h.update(b"challenge\0");
        h.update(self.state);
        h.update((label.len() as u32).to_be_bytes());
        h.update(label.as_bytes());
        let digest: [u8; 32] = h.finalize().into();
        self.state = digest;
        digest_to_fe(&digest)
    }

    fn squeeze_query_indices(&mut self, count: usize, domain_size: usize) -> Vec<usize> {
        let mut indices = Vec::with_capacity(count);
        let mut counter = 0u32;
        while indices.len() < count {
            let mut h = Sha256::new();
            h.update(b"query\0");
            h.update(self.state);
            h.update(counter.to_be_bytes());
            let digest: [u8; 32] = h.finalize().into();
            self.state = digest;
            let raw = u64::from_le_bytes(digest[0..8].try_into().expect("8 bytes"));
            let idx = (raw % domain_size as u64) as usize;
            if !indices.contains(&idx) {
                indices.push(idx);
            }
            counter = counter.wrapping_add(1);
        }
        indices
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
    h.update(b"elektrine-kt-stark-transition-v1\0");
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

#[derive(Clone, Copy)]
struct AirConstants {
    tx_fe: u64,
    mu: u64,
    mu2: u64,
    mu3: u64,
    mu4: u64,
    mu5: u64,
    mu6: u64,
    c_step: u64,
}

fn derive_air_constants(transition_digest: &[u8; 32]) -> AirConstants {
    let mut vals = [0u64; 7];
    for (k, slot) in vals.iter_mut().enumerate() {
        let mut h = Sha256::new();
        h.update(b"elektrine-kt-stark-air-const-v1\0");
        h.update(transition_digest);
        h.update([k as u8]);
        let d: [u8; 32] = h.finalize().into();
        *slot = digest_to_fe(&d);
    }
    AirConstants {
        tx_fe: digest_to_fe(transition_digest),
        mu: vals[0],
        mu2: vals[1],
        mu3: vals[2],
        mu4: vals[3],
        mu5: vals[4],
        mu6: vals[5],
        c_step: vals[6],
    }
}

// ---------------------------------------------------------------------------
// RFC 6962 Consistency Walk & Execution Trace Synthesis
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
}

struct ConsistencySummary {
    num_steps: usize,
    fr_init_fe: u64,
    sr_init_fe: u64,
    old_root_fe: u64,
    new_root_fe: u64,
    delta: u64,
    chain_acc_final: u64,
    trace_cols: [[u64; TRACE_LEN]; TRACE_WIDTH],
}

fn evaluate_consistency_and_trace(
    origin: &str,
    old_size: u64,
    old_root: &[u8; 32],
    new_size: u64,
    new_root: &[u8; 32],
    consistency_path: &[[u8; 32]],
    air: &AirConstants,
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
    if num_steps >= TRACE_LEN {
        return Err("consistency_steps_exceed_trace");
    }

    let delta = new_size - old_size;
    let old_root_fe = digest_to_fe(old_root);
    let new_root_fe = digest_to_fe(new_root);
    let fr_init_fe = digest_to_fe(&fr_init);
    let sr_init_fe = digest_to_fe(&sr_init);

    let mut cols = [[0u64; TRACE_LEN]; TRACE_WIDTH];

    // Col 0: bit decomposition of delta (63 bits MSB-first across rows 0..63, row 63 = 0)
    // Col 1: delta_acc (starts at 0, doubles + adds bit each row, ends at delta)
    cols[1][0] = 0;
    for r in 0..TRACE_LEN {
        let bit = if r < TRACE_LEN - 1 {
            (delta >> ((TRACE_LEN - 2) - r)) & 1
        } else {
            0
        };
        cols[0][r] = bit;
        if r + 1 < TRACE_LEN {
            cols[1][r + 1] = gf_add(gf_mul(2, cols[1][r]), bit);
        }
    }

    // Col 2: active flag (1 for r < num_steps, 0 for r >= num_steps)
    // Col 3: fr_fe
    // Col 4: sr_fe
    // Col 5: dir_flag (1 for left-sibling RFC 6962 combine, 0 otherwise)
    // Col 6: step_count (running sum of active)
    cols[6][0] = 0;
    for r in 0..TRACE_LEN {
        let active = if r < num_steps { 1u64 } else { 0u64 };
        cols[2][r] = active;
        if r < num_steps {
            cols[3][r] = digest_to_fe(&steps[r].fr_before);
            cols[4][r] = digest_to_fe(&steps[r].sr_before);
            cols[5][r] = steps[r].dir_flag;
        } else {
            cols[3][r] = old_root_fe;
            cols[4][r] = new_root_fe;
            cols[5][r] = 0;
        }
        if r + 1 < TRACE_LEN {
            cols[6][r + 1] = gf_add(cols[6][r], active);
        }
    }

    // Col 7: algebraic Goldilocks hash-chain running accumulator binding
    // transition_digest and every row of the execution trace.
    cols[7][0] = air.tx_fe;
    for r in 0..(TRACE_LEN - 1) {
        let mut next = gf_mul(air.mu, cols[7][r]);
        next = gf_add(next, gf_mul(cols[3][r], cols[4][r]));
        next = gf_add(next, gf_mul(air.mu2, cols[3][r]));
        next = gf_add(next, gf_mul(air.mu3, cols[4][r]));
        next = gf_add(next, gf_mul(air.mu4, cols[5][r]));
        next = gf_add(next, gf_mul(air.mu5, cols[0][r]));
        next = gf_add(next, gf_mul(air.mu6, cols[2][r]));
        next = gf_add(next, air.c_step);
        cols[7][r + 1] = next;
    }

    Ok(ConsistencySummary {
        num_steps,
        fr_init_fe,
        sr_init_fe,
        old_root_fe,
        new_root_fe,
        delta,
        chain_acc_final: cols[7][TRACE_LEN - 1],
        trace_cols: cols,
    })
}

struct PublicBoundaries {
    delta: u64,
    num_steps: u64,
    fr_init_fe: u64,
    sr_init_fe: u64,
    old_root_fe: u64,
    new_root_fe: u64,
    chain_acc_final: u64,
}

/// Evaluates the AIR composition + batched trace polynomial f_0(x) at domain
/// point `x` given `cur = trace(x)` and `nxt = trace(g * x)`.
fn eval_composition_at_point(
    x: u64,
    g_last: u64,
    cur: &[u64; TRACE_WIDTH],
    nxt: &[u64; TRACE_WIDTH],
    air: &AirConstants,
    bounds: &PublicBoundaries,
    gammas: &[u64; NUM_GAMMAS],
) -> Option<u64> {
    let one = 1u64;

    // 1. Whole-domain constraints (vanish on Z_H(x) = x^N - 1)
    let c0 = gf_mul(cur[0], gf_sub(cur[0], one)); // bit * (bit - 1)
    let c1 = gf_mul(cur[2], gf_sub(cur[2], one)); // active * (active - 1)
    let c2 = gf_mul(cur[5], gf_sub(cur[5], one)); // dir * (dir - 1)
    let c3 = gf_mul(gf_sub(one, cur[2]), cur[5]); // (1 - active) * dir

    let mut n_h = gf_mul(gammas[0], c0);
    n_h = gf_add(n_h, gf_mul(gammas[1], c1));
    n_h = gf_add(n_h, gf_mul(gammas[2], c2));
    n_h = gf_add(n_h, gf_mul(gammas[3], c3));

    // 2. Transition constraints (vanish on Z_trans(x) = (x^N - 1) / (x - g^{N-1}))
    let c4 = gf_sub(nxt[1], gf_add(gf_mul(2, cur[1]), cur[0])); // delta_acc' - 2*delta_acc - bit
    let c5 = gf_mul(nxt[2], gf_sub(one, cur[2])); // active' * (1 - active)
    let c6 = gf_sub(nxt[6], gf_add(cur[6], cur[2])); // step_count' - step_count - active
    let c7 = gf_mul(gf_sub(one, cur[5]), gf_sub(nxt[3], cur[3])); // (1 - dir) * (fr' - fr)
    let c8 = gf_mul(gf_sub(one, cur[2]), gf_sub(nxt[4], cur[4])); // (1 - active) * (sr' - sr)

    let mut chain_rhs = gf_mul(air.mu, cur[7]);
    chain_rhs = gf_add(chain_rhs, gf_mul(cur[3], cur[4]));
    chain_rhs = gf_add(chain_rhs, gf_mul(air.mu2, cur[3]));
    chain_rhs = gf_add(chain_rhs, gf_mul(air.mu3, cur[4]));
    chain_rhs = gf_add(chain_rhs, gf_mul(air.mu4, cur[5]));
    chain_rhs = gf_add(chain_rhs, gf_mul(air.mu5, cur[0]));
    chain_rhs = gf_add(chain_rhs, gf_mul(air.mu6, cur[2]));
    chain_rhs = gf_add(chain_rhs, air.c_step);
    let c9 = gf_sub(nxt[7], chain_rhs);

    let mut n_trans = gf_mul(gammas[4], c4);
    n_trans = gf_add(n_trans, gf_mul(gammas[5], c5));
    n_trans = gf_add(n_trans, gf_mul(gammas[6], c6));
    n_trans = gf_add(n_trans, gf_mul(gammas[7], c7));
    n_trans = gf_add(n_trans, gf_mul(gammas[8], c8));
    n_trans = gf_add(n_trans, gf_mul(gammas[9], c9));

    // 3. Start boundary constraints at row 0 (vanish on x - 1)
    let b0_0 = cur[1]; // delta_acc[0] == 0
    let b0_1 = gf_sub(cur[3], bounds.fr_init_fe);
    let b0_2 = gf_sub(cur[4], bounds.sr_init_fe);
    let b0_3 = cur[6]; // step_count[0] == 0
    let b0_4 = gf_sub(cur[7], air.tx_fe);

    let mut n_b0 = gf_mul(gammas[10], b0_0);
    n_b0 = gf_add(n_b0, gf_mul(gammas[11], b0_1));
    n_b0 = gf_add(n_b0, gf_mul(gammas[12], b0_2));
    n_b0 = gf_add(n_b0, gf_mul(gammas[13], b0_3));
    n_b0 = gf_add(n_b0, gf_mul(gammas[14], b0_4));

    // 4. End boundary constraints at row 63 (vanish on x - g^{63})
    let b1_0 = gf_sub(cur[1], bounds.delta);
    let b1_1 = cur[2]; // active[63] == 0
    let b1_2 = gf_sub(cur[3], bounds.old_root_fe);
    let b1_3 = gf_sub(cur[4], bounds.new_root_fe);
    let b1_4 = gf_sub(cur[6], bounds.num_steps);
    let b1_5 = gf_sub(cur[7], bounds.chain_acc_final);

    let mut n_b1 = gf_mul(gammas[15], b1_0);
    n_b1 = gf_add(n_b1, gf_mul(gammas[16], b1_1));
    n_b1 = gf_add(n_b1, gf_mul(gammas[17], b1_2));
    n_b1 = gf_add(n_b1, gf_mul(gammas[18], b1_3));
    n_b1 = gf_add(n_b1, gf_mul(gammas[19], b1_4));
    n_b1 = gf_add(n_b1, gf_mul(gammas[20], b1_5));

    // Denominators on the coset domain (guaranteed non-zero on s * <w_D>)
    let x_m_1 = gf_sub(x, one);
    let x_m_glast = gf_sub(x, g_last);
    let zh = gf_sub(gf_pow(x, TRACE_LEN as u64), one);

    let inv_zh = gf_inv(zh)?;
    let inv_b0 = gf_inv(x_m_1)?;
    let inv_b1 = gf_inv(x_m_glast)?;

    // Combine: (N_H + (x - g_last) * N_trans) / Z_H + N_b0 / (x - 1) + N_b1 / (x - g_last)
    let combined_num = gf_add(n_h, gf_mul(x_m_glast, n_trans));
    let mut total = gf_mul(combined_num, inv_zh);
    total = gf_add(total, gf_mul(n_b0, inv_b0));
    total = gf_add(total, gf_mul(n_b1, inv_b1));

    // 5. Batch all 8 trace polynomials directly into f_0 to prove trace degree < N
    for c in 0..TRACE_WIDTH {
        total = gf_add(total, gf_mul(gammas[21 + c], cur[c]));
    }

    Some(total)
}

/// FRI folding relation:
///   f_{i+1}(x^2) = (f_i(x) + f_i(-x)) / 2 + alpha * (f_i(x) - f_i(-x)) / (2 * x)
#[inline]
fn fri_fold_pair(y_pos: u64, y_neg: u64, x: u64, alpha: u64) -> Option<u64> {
    let inv_x = gf_inv(x)?;
    let even = gf_mul(gf_add(y_pos, y_neg), INV_2);
    let odd = gf_mul(gf_mul(gf_sub(y_pos, y_neg), INV_2), inv_x);
    Some(gf_add(even, gf_mul(alpha, odd)))
}

// ---------------------------------------------------------------------------
// Wire Types & Serialization Helpers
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
pub struct KtStarkFriLayerOpening {
    pub left: String,
    pub right: String,
    pub path: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KtStarkQueryOpening {
    pub index: usize,
    pub trace_row: Vec<String>,
    pub trace_path: Vec<String>,
    pub next_trace_row: Vec<String>,
    pub next_trace_path: Vec<String>,
    pub fri_layers: Vec<KtStarkFriLayerOpening>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KtStarkProof {
    pub version: String,
    pub field_prime: String,
    pub trace_len: usize,
    pub blowup: usize,
    pub fri_rounds: usize,
    pub num_queries: usize,
    pub origin: String,
    pub old_size: u64,
    pub old_root: String,
    pub new_size: u64,
    pub new_root: String,
    pub consistency_path: Vec<String>,
    pub transition_digest: String,
    pub trace_root: String,
    pub fri_roots: Vec<String>,
    pub fri_final: String,
    pub queries: Vec<KtStarkQueryOpening>,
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
    let raw = BASE64
        .decode(s.trim().as_bytes())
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

fn parse_trace_row(row: &[String]) -> Result<[u64; TRACE_WIDTH], &'static str> {
    if row.len() != TRACE_WIDTH {
        return Err("invalid_trace_row_width");
    }
    let mut out = [0u64; TRACE_WIDTH];
    for (i, item) in row.iter().enumerate() {
        out[i] = parse_fe_decimal(item)?;
    }
    Ok(out)
}

fn decode_path_hashes(path: &[String], expected_len: usize) -> Result<Vec<[u8; 32]>, &'static str> {
    if path.len() != expected_len {
        return Err("invalid_merkle_path_length");
    }
    let mut out = Vec::with_capacity(expected_len);
    for item in path {
        out.push(decode_b64_32(item)?);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Prover
// ---------------------------------------------------------------------------

pub fn prove_kt_stark_transition(input: &KtTransitionInput) -> Result<KtStarkProof, EnclaveError> {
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

    let transition_digest = compute_transition_digest(
        &input.origin,
        input.old_size,
        &old_root,
        input.new_size,
        &new_root,
        &consistency_path,
    );
    let air = derive_air_constants(&transition_digest);

    let summary = evaluate_consistency_and_trace(
        &input.origin,
        input.old_size,
        &old_root,
        input.new_size,
        &new_root,
        &consistency_path,
        &air,
    )
    .map_err(|e| EnclaveError::InvalidPayload(format!("Invalid KT consistency transition: {e}")))?;

    // Low-Degree Extension (LDE) of all 8 trace columns over coset s * <w_D>
    let lde_cols: [[u64; LDE_LEN]; TRACE_WIDTH] =
        core::array::from_fn(|c| lde_evaluate_column(&summary.trace_cols[c]));

    let trace_rows: Vec<[u64; TRACE_WIDTH]> = (0..LDE_LEN)
        .map(|j| core::array::from_fn(|c| lde_cols[c][j]))
        .collect();
    let trace_leaves: Vec<[u8; 32]> = trace_rows.iter().map(hash_trace_leaf).collect();

    let trace_tree = MerkleTree::build(trace_leaves);
    let trace_root = trace_tree.root();

    // Fiat-Shamir transcript
    let mut transcript = FiatShamirTranscript::new(&transition_digest);
    transcript.absorb("trace_root", &trace_root);

    let mut gammas = [0u64; NUM_GAMMAS];
    for (k, slot) in gammas.iter_mut().enumerate() {
        *slot = transcript.squeeze_fe(&format!("gamma:{k}"));
    }

    // Evaluate AIR composition + trace batch polynomial f_0 on the LDE coset
    let g_trace = gf_root_of_unity(TRACE_LEN);
    let g_last = gf_pow(g_trace, (TRACE_LEN - 1) as u64);
    let w_lde = gf_root_of_unity(LDE_LEN);

    let bounds = PublicBoundaries {
        delta: summary.delta,
        num_steps: summary.num_steps as u64,
        fr_init_fe: summary.fr_init_fe,
        sr_init_fe: summary.sr_init_fe,
        old_root_fe: summary.old_root_fe,
        new_root_fe: summary.new_root_fe,
        chain_acc_final: summary.chain_acc_final,
    };

    let mut cur_layer = Vec::with_capacity(LDE_LEN);
    let mut x = COSET_SHIFT;
    for j in 0..LDE_LEN {
        let j_next = (j + BLOWUP) % LDE_LEN;
        let val = eval_composition_at_point(
            x,
            g_last,
            &trace_rows[j],
            &trace_rows[j_next],
            &air,
            &bounds,
            &gammas,
        )
        .ok_or_else(|| {
            EnclaveError::InternalError("Unexpected zero denominator on coset domain".to_string())
        })?;
        cur_layer.push(val);
        x = gf_mul(x, w_lde);
    }

    // FRI low-degree folding layers (6 rounds: 512 -> 256 -> 128 -> 64 -> 32 -> 16 -> 8 constant)
    let mut fri_layers_values: Vec<Vec<u64>> = Vec::with_capacity(FRI_ROUNDS);
    let mut fri_trees: Vec<MerkleTree> = Vec::with_capacity(FRI_ROUNDS);
    let mut fri_roots: Vec<[u8; 32]> = Vec::with_capacity(FRI_ROUNDS);

    let mut cur_shift = COSET_SHIFT;
    let mut cur_w = w_lde;

    for r in 0..FRI_ROUNDS {
        let half = cur_layer.len() / 2;
        let mut pair_leaves = Vec::with_capacity(half);
        for j in 0..half {
            pair_leaves.push(hash_fri_pair_leaf(cur_layer[j], cur_layer[j + half]));
        }
        let tree = MerkleTree::build(pair_leaves);
        let root = tree.root();
        transcript.absorb(&format!("fri_root:{r}"), &root);
        let alpha = transcript.squeeze_fe(&format!("fri_alpha:{r}"));

        let mut next_layer = Vec::with_capacity(half);
        let mut x_j = cur_shift;
        for j in 0..half {
            let folded = fri_fold_pair(cur_layer[j], cur_layer[j + half], x_j, alpha)
                .ok_or_else(|| {
                    EnclaveError::InternalError("Zero FRI domain coordinate".to_string())
                })?;
            next_layer.push(folded);
            x_j = gf_mul(x_j, cur_w);
        }

        fri_layers_values.push(cur_layer);
        fri_trees.push(tree);
        fri_roots.push(root);

        cur_layer = next_layer;
        cur_shift = gf_mul(cur_shift, cur_shift);
        cur_w = gf_mul(cur_w, cur_w);
    }

    // After FRI_ROUNDS folds of a degree < 64 polynomial, all remaining evaluations must be identical.
    let fri_final = cur_layer[0];
    if !cur_layer.iter().all(|&v| v == fri_final) {
        return Err(EnclaveError::InternalError(
            "FRI final layer failed low-degree constant invariant".to_string(),
        ));
    }

    transcript.absorb("fri_final", &fri_final.to_le_bytes());

    // Open NUM_QUERIES = 16 distinct Fiat-Shamir query positions
    let query_indices = transcript.squeeze_query_indices(NUM_QUERIES, LDE_LEN);
    let mut queries = Vec::with_capacity(NUM_QUERIES);

    for &j0 in &query_indices {
        let j_next = (j0 + BLOWUP) % LDE_LEN;
        let trace_row = trace_rows[j0].iter().map(|v| v.to_string()).collect();
        let trace_path = trace_tree
            .open(j0)
            .iter()
            .map(|h| BASE64.encode(h))
            .collect();
        let next_trace_row = trace_rows[j_next].iter().map(|v| v.to_string()).collect();
        let next_trace_path = trace_tree
            .open(j_next)
            .iter()
            .map(|h| BASE64.encode(h))
            .collect();

        let mut fri_openings = Vec::with_capacity(FRI_ROUNDS);
        let mut pos = j0;
        for r in 0..FRI_ROUNDS {
            let layer = &fri_layers_values[r];
            let half = layer.len() / 2;
            let pair_idx = pos % half;
            fri_openings.push(KtStarkFriLayerOpening {
                left: layer[pair_idx].to_string(),
                right: layer[pair_idx + half].to_string(),
                path: fri_trees[r]
                    .open(pair_idx)
                    .iter()
                    .map(|h| BASE64.encode(h))
                    .collect(),
            });
            pos = pair_idx;
        }

        queries.push(KtStarkQueryOpening {
            index: j0,
            trace_row,
            trace_path,
            next_trace_row,
            next_trace_path,
            fri_layers: fri_openings,
        });
    }

    Ok(KtStarkProof {
        version: PROTOCOL_VERSION.to_string(),
        field_prime: GOLDILOCKS_PRIME_STR.to_string(),
        trace_len: TRACE_LEN,
        blowup: BLOWUP,
        fri_rounds: FRI_ROUNDS,
        num_queries: NUM_QUERIES,
        origin: input.origin.clone(),
        old_size: input.old_size,
        old_root: BASE64.encode(&old_root),
        new_size: input.new_size,
        new_root: BASE64.encode(&new_root),
        consistency_path: consistency_path.iter().map(|h| BASE64.encode(h)).collect(),
        transition_digest: BASE64.encode(&transition_digest),
        trace_root: BASE64.encode(&trace_root),
        fri_roots: fri_roots.iter().map(|h| BASE64.encode(h)).collect(),
        fri_final: fri_final.to_string(),
        queries,
    })
}

// ---------------------------------------------------------------------------
// Verifier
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
    if proof.trace_len != TRACE_LEN
        || proof.blowup != BLOWUP
        || proof.fri_rounds != FRI_ROUNDS
        || proof.num_queries != NUM_QUERIES
    {
        return fail_result(proof, "invalid_stark_parameters");
    }
    if proof.fri_roots.len() != FRI_ROUNDS || proof.queries.len() != NUM_QUERIES {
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
    let trace_root = match decode_b64_32(&proof.trace_root) {
        Ok(r) => r,
        Err(e) => return fail_result(proof, e),
    };

    let mut consistency_path = Vec::with_capacity(proof.consistency_path.len());
    for item in &proof.consistency_path {
        match decode_b64_32(item) {
            Ok(h) => consistency_path.push(h),
            Err(e) => return fail_result(proof, e),
        }
    }

    // 1. Recompute deterministic transition digest binding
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

    // 2. Verify monotonic size + RFC 6962 consistency chain & compute public boundary digests
    let air = derive_air_constants(&expected_tx_digest);
    let summary = match evaluate_consistency_and_trace(
        &proof.origin,
        proof.old_size,
        &old_root,
        proof.new_size,
        &new_root,
        &consistency_path,
        &air,
    ) {
        Ok(s) => s,
        Err(e) => return fail_result(proof, e),
    };

    let mut fri_roots = [[0u8; 32]; FRI_ROUNDS];
    for (r, root_b64) in proof.fri_roots.iter().enumerate() {
        match decode_b64_32(root_b64) {
            Ok(h) => fri_roots[r] = h,
            Err(e) => return fail_result(proof, e),
        }
    }

    let fri_final = match parse_fe_decimal(&proof.fri_final) {
        Ok(v) => v,
        Err(e) => return fail_result(proof, e),
    };

    // 3. Reconstruct Fiat-Shamir transcript challenges
    let mut transcript = FiatShamirTranscript::new(&expected_tx_digest);
    transcript.absorb("trace_root", &trace_root);

    let mut gammas = [0u64; NUM_GAMMAS];
    for (k, slot) in gammas.iter_mut().enumerate() {
        *slot = transcript.squeeze_fe(&format!("gamma:{k}"));
    }

    let mut alphas = [0u64; FRI_ROUNDS];
    for (r, slot) in alphas.iter_mut().enumerate() {
        transcript.absorb(&format!("fri_root:{r}"), &fri_roots[r]);
        *slot = transcript.squeeze_fe(&format!("fri_alpha:{r}"));
    }

    transcript.absorb("fri_final", &fri_final.to_le_bytes());
    let expected_indices = transcript.squeeze_query_indices(NUM_QUERIES, LDE_LEN);

    // Precompute FRI domain shifts & generators for each round
    let g_trace = gf_root_of_unity(TRACE_LEN);
    let g_last = gf_pow(g_trace, (TRACE_LEN - 1) as u64);
    let w_lde = gf_root_of_unity(LDE_LEN);

    let mut round_shifts = [0u64; FRI_ROUNDS];
    let mut round_ws = [0u64; FRI_ROUNDS];
    let mut cur_s = COSET_SHIFT;
    let mut cur_w = w_lde;
    for r in 0..FRI_ROUNDS {
        round_shifts[r] = cur_s;
        round_ws[r] = cur_w;
        cur_s = gf_mul(cur_s, cur_s);
        cur_w = gf_mul(cur_w, cur_w);
    }

    let bounds = PublicBoundaries {
        delta: summary.delta,
        num_steps: summary.num_steps as u64,
        fr_init_fe: summary.fr_init_fe,
        sr_init_fe: summary.sr_init_fe,
        old_root_fe: summary.old_root_fe,
        new_root_fe: summary.new_root_fe,
        chain_acc_final: summary.chain_acc_final,
    };

    let trace_tree_depth = LDE_LEN.trailing_zeros() as usize; // 9

    // 4. Verify all k = 16 Fiat-Shamir queries
    for (q_idx, query) in proof.queries.iter().enumerate() {
        let j0 = expected_indices[q_idx];
        if query.index != j0 {
            return fail_result(proof, "query_index_mismatch");
        }
        let j_next = (j0 + BLOWUP) % LDE_LEN;

        let cur_row = match parse_trace_row(&query.trace_row) {
            Ok(r) => r,
            Err(e) => return fail_result(proof, e),
        };
        let nxt_row = match parse_trace_row(&query.next_trace_row) {
            Ok(r) => r,
            Err(e) => return fail_result(proof, e),
        };
        let trace_path = match decode_path_hashes(&query.trace_path, trace_tree_depth) {
            Ok(p) => p,
            Err(e) => return fail_result(proof, e),
        };
        let next_trace_path = match decode_path_hashes(&query.next_trace_path, trace_tree_depth) {
            Ok(p) => p,
            Err(e) => return fail_result(proof, e),
        };

        if !verify_merkle_path(&hash_trace_leaf(&cur_row), j0, &trace_path, &trace_root) {
            return fail_result(proof, "trace_merkle_path_invalid");
        }
        if !verify_merkle_path(
            &hash_trace_leaf(&nxt_row),
            j_next,
            &next_trace_path,
            &trace_root,
        ) {
            return fail_result(proof, "next_trace_merkle_path_invalid");
        }

        // Evaluate AIR composition + trace batch at x = s * w_lde^{j0}
        let x0 = gf_mul(COSET_SHIFT, gf_pow(w_lde, j0 as u64));
        let mut expected_val = match eval_composition_at_point(
            x0, g_last, &cur_row, &nxt_row, &air, &bounds, &gammas,
        ) {
            Some(v) => v,
            None => return fail_result(proof, "composition_eval_failed"),
        };

        if query.fri_layers.len() != FRI_ROUNDS {
            return fail_result(proof, "invalid_fri_layer_count");
        }

        let mut pos = j0;
        let mut cur_domain_len = LDE_LEN;

        for r in 0..FRI_ROUNDS {
            let half = cur_domain_len / 2;
            let pair_idx = pos % half;
            let expected_depth = half.trailing_zeros() as usize;
            let opening = &query.fri_layers[r];

            let left = match parse_fe_decimal(&opening.left) {
                Ok(v) => v,
                Err(e) => return fail_result(proof, e),
            };
            let right = match parse_fe_decimal(&opening.right) {
                Ok(v) => v,
                Err(e) => return fail_result(proof, e),
            };
            let path = match decode_path_hashes(&opening.path, expected_depth) {
                Ok(p) => p,
                Err(e) => return fail_result(proof, e),
            };

            if !verify_merkle_path(&hash_fri_pair_leaf(left, right), pair_idx, &path, &fri_roots[r])
            {
                return fail_result(proof, "fri_merkle_path_invalid");
            }

            let opened_val = if pos < half { left } else { right };
            if opened_val != expected_val {
                return fail_result(
                    proof,
                    if r == 0 {
                        "air_composition_mismatch"
                    } else {
                        "fri_fold_consistency_mismatch"
                    },
                );
            }

            let x_pair = gf_mul(round_shifts[r], gf_pow(round_ws[r], pair_idx as u64));
            expected_val = match fri_fold_pair(left, right, x_pair, alphas[r]) {
                Some(v) => v,
                None => return fail_result(proof, "fri_fold_zero_domain"),
            };

            pos = pair_idx;
            cur_domain_len = half;
        }

        if expected_val != fri_final {
            return fail_result(proof, "fri_final_constant_mismatch");
        }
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
    fn goldilocks_field_invariants() {
        assert_eq!(
            GOLDILOCKS_PRIME as u128,
            (1u128 << 64) - (1u128 << 32) + 1
        );
        assert_eq!(gf_mul(2, INV_2), 1);
        let w = gf_root_of_unity(LDE_LEN);
        assert_eq!(gf_pow(w, LDE_LEN as u64), 1);
        assert_eq!(gf_pow(w, (LDE_LEN / 2) as u64), GOLDILOCKS_PRIME - 1);
        assert_eq!(gf_pow(w, BLOWUP as u64), gf_root_of_unity(TRACE_LEN));

        let mut vec: Vec<u64> = (0..64).map(|i| (i * 123456789 + 42) % GOLDILOCKS_PRIME).collect();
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
        }
    }

    #[test]
    fn rejects_forged_new_root() {
        let mut input = build_transition(5, 19);
        let mut bad_root = decode_b64_32(&input.new_root).unwrap();
        bad_root[0] ^= 0xFF;
        input.new_root = BASE64.encode(&bad_root);

        assert!(prove_kt_stark_transition(&input).is_err());

        // Also test forging new_root on an already-generated proof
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

        // Also test tampering a valid proof to claim new_size < old_size with recomputed digest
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
    fn rejects_tampered_fri_fold_and_merkle_path() {
        let input = build_transition(5, 19);
        let base_proof = prove_kt_stark_transition(&input).unwrap();

        // 1. Tamper FRI final constant
        let mut bad_final = base_proof.clone();
        let orig_final: u64 = bad_final.fri_final.parse().unwrap();
        bad_final.fri_final = gf_add(orig_final, 1).to_string();
        let res = verify_kt_stark_transition(&bad_final);
        assert!(!res.valid);

        // 2. Tamper FRI fold value inside query 0, layer 2
        let mut bad_fold = base_proof.clone();
        let v: u64 = bad_fold.queries[0].fri_layers[2].left.parse().unwrap();
        bad_fold.queries[0].fri_layers[2].left = gf_add(v, 1).to_string();
        let res2 = verify_kt_stark_transition(&bad_fold);
        assert!(!res2.valid);
        assert_eq!(res2.reason.as_deref(), Some("fri_merkle_path_invalid"));

        // 3. Tamper Merkle authentication path in trace opening
        let mut bad_trace_path = base_proof.clone();
        let mut h = decode_b64_32(&bad_trace_path.queries[0].trace_path[0]).unwrap();
        h[3] ^= 0x01;
        bad_trace_path.queries[0].trace_path[0] = BASE64.encode(&h);
        let res3 = verify_kt_stark_transition(&bad_trace_path);
        assert!(!res3.valid);
        assert_eq!(res3.reason.as_deref(), Some("trace_merkle_path_invalid"));

        // 4. Tamper trace row element directly
        let mut bad_trace_row = base_proof.clone();
        let tv: u64 = bad_trace_row.queries[0].trace_row[1].parse().unwrap();
        bad_trace_row.queries[0].trace_row[1] = gf_add(tv, 1).to_string();
        let res4 = verify_kt_stark_transition(&bad_trace_row);
        assert!(!res4.valid);
        assert_eq!(res4.reason.as_deref(), Some("trace_merkle_path_invalid"));

        // 5. Tamper query index
        let mut bad_idx = base_proof.clone();
        bad_idx.queries[0].index = (bad_idx.queries[0].index + 1) % LDE_LEN;
        let res5 = verify_kt_stark_transition(&bad_idx);
        assert!(!res5.valid);
        assert_eq!(res5.reason.as_deref(), Some("query_index_mismatch"));
    }

    #[test]
    fn rejects_merkle_valid_forged_fri_fold_relation() {
        // Forge a proof whose FRI layer 1 Merkle tree is valid, but whose values
        // violate f_1(x^2) = (f_0(x) + f_0(-x))/2 + alpha_0 * (f_0(x) - f_0(-x))/(2x).
        let input = build_transition(4, 15);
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
        let air = derive_air_constants(&tx_digest);
        let summary = evaluate_consistency_and_trace(
            &input.origin,
            input.old_size,
            &old_root,
            input.new_size,
            &new_root,
            &cpath,
            &air,
        )
        .unwrap();

        let lde_cols: [[u64; LDE_LEN]; TRACE_WIDTH] =
            core::array::from_fn(|c| lde_evaluate_column(&summary.trace_cols[c]));
        let trace_rows: Vec<[u64; TRACE_WIDTH]> = (0..LDE_LEN)
            .map(|j| core::array::from_fn(|c| lde_cols[c][j]))
            .collect();
        let trace_leaves: Vec<[u8; 32]> = trace_rows.iter().map(hash_trace_leaf).collect();
        let trace_tree = MerkleTree::build(trace_leaves);
        let trace_root = trace_tree.root();

        let mut transcript = FiatShamirTranscript::new(&tx_digest);
        transcript.absorb("trace_root", &trace_root);
        let mut gammas = [0u64; NUM_GAMMAS];
        for (k, slot) in gammas.iter_mut().enumerate() {
            *slot = transcript.squeeze_fe(&format!("gamma:{k}"));
        }

        let g_trace = gf_root_of_unity(TRACE_LEN);
        let g_last = gf_pow(g_trace, (TRACE_LEN - 1) as u64);
        let w_lde = gf_root_of_unity(LDE_LEN);
        let bounds = PublicBoundaries {
            delta: summary.delta,
            num_steps: summary.num_steps as u64,
            fr_init_fe: summary.fr_init_fe,
            sr_init_fe: summary.sr_init_fe,
            old_root_fe: summary.old_root_fe,
            new_root_fe: summary.new_root_fe,
            chain_acc_final: summary.chain_acc_final,
        };

        let mut cur_layer = Vec::with_capacity(LDE_LEN);
        let mut x = COSET_SHIFT;
        for j in 0..LDE_LEN {
            let j_next = (j + BLOWUP) % LDE_LEN;
            cur_layer.push(
                eval_composition_at_point(
                    x,
                    g_last,
                    &trace_rows[j],
                    &trace_rows[j_next],
                    &air,
                    &bounds,
                    &gammas,
                )
                .unwrap(),
            );
            x = gf_mul(x, w_lde);
        }

        let mut fri_layers_values = Vec::with_capacity(FRI_ROUNDS);
        let mut fri_trees = Vec::with_capacity(FRI_ROUNDS);
        let mut fri_roots = Vec::with_capacity(FRI_ROUNDS);
        let mut cur_shift = COSET_SHIFT;
        let mut cur_w = w_lde;

        for r in 0..FRI_ROUNDS {
            // Corrupt every element of layer 1 before building its Merkle tree
            if r == 1 {
                for v in cur_layer.iter_mut() {
                    *v = gf_add(*v, 777);
                }
            }
            let half = cur_layer.len() / 2;
            let pair_leaves: Vec<[u8; 32]> = (0..half)
                .map(|j| hash_fri_pair_leaf(cur_layer[j], cur_layer[j + half]))
                .collect();
            let tree = MerkleTree::build(pair_leaves);
            let root = tree.root();
            transcript.absorb(&format!("fri_root:{r}"), &root);
            let alpha = transcript.squeeze_fe(&format!("fri_alpha:{r}"));

            let mut next_layer = Vec::with_capacity(half);
            let mut x_j = cur_shift;
            for j in 0..half {
                next_layer
                    .push(fri_fold_pair(cur_layer[j], cur_layer[j + half], x_j, alpha).unwrap());
                x_j = gf_mul(x_j, cur_w);
            }
            fri_layers_values.push(cur_layer);
            fri_trees.push(tree);
            fri_roots.push(root);
            cur_layer = next_layer;
            cur_shift = gf_mul(cur_shift, cur_shift);
            cur_w = gf_mul(cur_w, cur_w);
        }

        let fri_final = cur_layer[0];
        transcript.absorb("fri_final", &fri_final.to_le_bytes());
        let query_indices = transcript.squeeze_query_indices(NUM_QUERIES, LDE_LEN);
        let mut queries = Vec::with_capacity(NUM_QUERIES);
        for &j0 in &query_indices {
            let j_next = (j0 + BLOWUP) % LDE_LEN;
            let mut fri_openings = Vec::with_capacity(FRI_ROUNDS);
            let mut pos = j0;
            for r in 0..FRI_ROUNDS {
                let layer = &fri_layers_values[r];
                let half = layer.len() / 2;
                let pair_idx = pos % half;
                fri_openings.push(KtStarkFriLayerOpening {
                    left: layer[pair_idx].to_string(),
                    right: layer[pair_idx + half].to_string(),
                    path: fri_trees[r]
                        .open(pair_idx)
                        .iter()
                        .map(|h| BASE64.encode(h))
                        .collect(),
                });
                pos = pair_idx;
            }
            queries.push(KtStarkQueryOpening {
                index: j0,
                trace_row: trace_rows[j0].iter().map(|v| v.to_string()).collect(),
                trace_path: trace_tree.open(j0).iter().map(|h| BASE64.encode(h)).collect(),
                next_trace_row: trace_rows[j_next].iter().map(|v| v.to_string()).collect(),
                next_trace_path: trace_tree
                    .open(j_next)
                    .iter()
                    .map(|h| BASE64.encode(h))
                    .collect(),
                fri_layers: fri_openings,
            });
        }

        let forged = KtStarkProof {
            version: PROTOCOL_VERSION.to_string(),
            field_prime: GOLDILOCKS_PRIME_STR.to_string(),
            trace_len: TRACE_LEN,
            blowup: BLOWUP,
            fri_rounds: FRI_ROUNDS,
            num_queries: NUM_QUERIES,
            origin: input.origin,
            old_size: input.old_size,
            old_root: BASE64.encode(&old_root),
            new_size: input.new_size,
            new_root: BASE64.encode(&new_root),
            consistency_path: cpath.iter().map(|h| BASE64.encode(h)).collect(),
            transition_digest: BASE64.encode(&tx_digest),
            trace_root: BASE64.encode(&trace_root),
            fri_roots: fri_roots.iter().map(|h| BASE64.encode(h)).collect(),
            fri_final: fri_final.to_string(),
            queries,
        };

        let res = verify_kt_stark_transition(&forged);
        assert!(!res.valid);
        assert_eq!(res.reason.as_deref(), Some("fri_fold_consistency_mismatch"));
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
        assert!(
            avg_ms < 10.0,
            "STARK verification averaged {avg_ms:.2} ms (must be < 10 ms)"
        );
    }

    #[test]
    fn matches_elixir_stark_prover_bit_for_bit() {
        let input = build_transition(5, 19);
        let proof = prove_kt_stark_transition(&input).unwrap();
        assert_eq!(
            proof.transition_digest,
            "r5Jflm5owoOvjx6SrQwEOczz18Ab+EVXyJGEz5gI1wQ="
        );
        assert_eq!(
            proof.trace_root,
            "Iyh4x1EE4OHeSaPQki1atm0hDA1BRMAXiQ/xIFQDof8="
        );
        assert_eq!(
            proof.fri_roots[0],
            "2VdirnQD95oE3xslld4jlznvVEku7+Qe8Pn2JodJQDg="
        );
        assert_eq!(proof.fri_final, "18367837435348686067");
        assert_eq!(proof.queries[0].index, 310);
        assert!(verify_kt_stark_transition(&proof).valid);
    }
}
