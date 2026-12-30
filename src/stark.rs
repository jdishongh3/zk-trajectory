//! Transparent Post-Quantum zk-STARK Prover, Verifier, FRI Low-Degree Protocol & Binary Codec.
//!
//! Parameters:
//! - Field: Goldilocks F_p (p = 2^64 - 2^32 + 1) + Quadratic Extension F_{p^2} = F_p[u]/(u^2 - 7)
//! - Blowup factor B = 8 (Reed-Solomon rate rho = 1/8, coset shift g = 7)
//! - Full Information-Theoretic Zero-Knowledge blinding:
//!   - Trace columns: `T~(X) = T(X) + R_c(X) * (X^N - 1)` with `deg(R_c) = 33` (34 F_p coeffs) for
//!     non-transition columns and `deg(R_c) = 67` (68 F_p coeffs) for shifted transition columns
//!     (`cost`, `cum_spend`) to cover all 32 direct queries, 32 shifted composition extractions,
//!     and OOD openings at `z` and `z*w`.
//!   - Composition chunks: telescoping `deg = 32` (33 F_{p^2} coeffs) blinding polynomials
//!     `S_0, S_1, S_2` across the 4 chunks at stride `M = D - 33`.
//!   - FRI layer masking: full-degree (`< D`) uniform random polynomial `M_fri(X)` in F_{p^2}[X]
//!     committed inside `comp_root` and combined via `f_0(X) = M_fri(X) + gamma * DEEP(X)`,
//!     blocking all statistical leakage from FRI sibling openings.
//!   - 256-bit salted SHA-256 Merkle leaves for trace and composition commitments.
//! - Queries Q = 32 + 16-bit PoW grinding:
//!   - Classical conjectured soundness: 32 * log2(8) + 16 = 112 bits (64-bit provable BCIKS bound)
//!   - Post-quantum conjectured soundness: 96 + 8 (Grover on PoW) = 104 bits (56-bit provable PQ)
//!   - 128-bit F_{p^2} challenge field and FIPS 180-4 SHA-256 (128-bit quantum collision).

use crate::air::{
    eval_composition_ood_fp2, eval_constraints_fp, ExecutionTrace, PublicStatement, COL_COST,
    COL_CUM_SPEND, NUM_COLS, NUM_COMPOSITION_CHUNKS, NUM_CONSTRAINTS,
};
use crate::ext::Fp2;
use crate::field::Fp;
use crate::ntt::NttPlan;
use crate::sha256::{hash_leaf, BlindingRng, Digest, MerkleTree, Transcript};

pub const BLOWUP_FACTOR: usize = 8;
pub const NUM_QUERIES: usize = 32;
pub const POW_BITS: u32 = 16;

/// Number of independent uniform F_p blinding coefficients in `R_c(X)` for non-transition columns:
/// covers `NUM_QUERIES` LDE openings + 2 F_p equations from `T~(z)` in F_{p^2}.
pub const TRACE_BLIND_COEFFS_BASE: usize = NUM_QUERIES + 2;

/// Number of independent uniform F_p blinding coefficients in `R_c(X)` for transition columns
/// (`COL_COST`, `COL_CUM_SPEND`): covers `NUM_QUERIES` direct LDE openings + up to `NUM_QUERIES`
/// shifted evaluations implied by `Q(x_q)` + 4 F_p equations from `T~(z)` and `T~(z*w)`.
pub const TRACE_BLIND_COEFFS_TRANS: usize = 2 * NUM_QUERIES + 4;

/// Number of independent uniform F_{p^2} blinding coefficients in each telescoping polynomial
/// `S_0, S_1, S_2`: covers `NUM_QUERIES` LDE openings + 1 F_{p^2} OOD opening at `z`.
pub const COMP_BLIND_COEFFS: usize = NUM_QUERIES + 1;

pub const PROOF_CODEC_VERSION: u32 = 2;

/// Power-of-2 FRI polynomial degree bound `D` accommodating all ZK-blinded trace polynomials,
/// composition chunks (with telescoping blinding), and full-degree FRI mask.
pub fn fri_degree_bound(trace_len: usize) -> usize {
    assert!(
        trace_len.is_power_of_two() && (8..=4096).contains(&trace_len),
        "trace_len must be a power of 2 in [8, 4096]"
    );
    let min_trace_d = trace_len + TRACE_BLIND_COEFFS_TRANS;
    let max_q_deg = 3 * trace_len + 4 * (TRACE_BLIND_COEFFS_BASE - 1);
    let min_comp_d = (max_q_deg + 1 + 3 * COMP_BLIND_COEFFS).div_ceil(4);
    let min_d = min_trace_d.max(2 * COMP_BLIND_COEFFS).max(min_comp_d);
    min_d.next_power_of_two()
}

/// Coefficient stride `M` between composition chunks `Q'_0..Q'_3` (`Q(X) = sum Q'_k(X) * X^(k*M)`).
pub fn comp_chunk_stride(trace_len: usize) -> usize {
    fri_degree_bound(trace_len) - COMP_BLIND_COEFFS
}

#[derive(Clone, Debug)]
pub struct TraceQueryOpening {
    pub index: usize,
    pub trace_row: [Fp; NUM_COLS],
    pub trace_salt: Digest,
    pub trace_path: Vec<Digest>,
    pub comp_row: [Fp2; NUM_COMPOSITION_CHUNKS],
    pub fri_mask: Fp2,
    pub comp_salt: Digest,
    pub comp_path: Vec<Digest>,
}

#[derive(Clone, Debug)]
pub struct FriLayerOpening {
    pub pair_left: Fp2,
    pub pair_right: Fp2,
    pub path: Vec<Digest>,
}

#[derive(Clone, Debug)]
pub struct QueryProof {
    pub opening: TraceQueryOpening,
    pub fri_layers: Vec<FriLayerOpening>,
}

#[derive(Clone, Debug)]
pub struct StarkProof {
    pub statement: PublicStatement,
    pub trace_root: Digest,
    pub comp_root: Digest,
    pub ood_trace_z: [Fp2; NUM_COLS],
    pub ood_cost_zw: Fp2,
    pub ood_spend_zw: Fp2,
    pub ood_comp_z: [Fp2; NUM_COMPOSITION_CHUNKS],
    pub fri_roots: Vec<Digest>,
    pub fri_final_constant: Fp2,
    pub pow_nonce: u64,
    pub queries: Vec<QueryProof>,
}

#[inline]
fn hash_trace_row(row: &[Fp; NUM_COLS], salt: &Digest) -> Digest {
    let mut buf = [0u8; NUM_COLS * 8 + 32];
    for (i, &v) in row.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&v.as_u64().to_le_bytes());
    }
    buf[NUM_COLS * 8..].copy_from_slice(salt);
    hash_leaf(&buf)
}

#[inline]
fn hash_comp_row(row: &[Fp2; NUM_COMPOSITION_CHUNKS], fri_mask: Fp2, salt: &Digest) -> Digest {
    let mut buf = [0u8; (NUM_COMPOSITION_CHUNKS + 1) * 16 + 32];
    for (i, &v) in row.iter().enumerate() {
        let off = i * 16;
        buf[off..off + 8].copy_from_slice(&v.c0.as_u64().to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&v.c1.as_u64().to_le_bytes());
    }
    let mask_off = NUM_COMPOSITION_CHUNKS * 16;
    buf[mask_off..mask_off + 8].copy_from_slice(&fri_mask.c0.as_u64().to_le_bytes());
    buf[mask_off + 8..mask_off + 16].copy_from_slice(&fri_mask.c1.as_u64().to_le_bytes());
    buf[mask_off + 16..].copy_from_slice(salt);
    hash_leaf(&buf)
}

#[inline]
fn hash_fri_pair(left: Fp2, right: Fp2) -> Digest {
    let mut buf = [0u8; 32];
    buf[0..8].copy_from_slice(&left.c0.as_u64().to_le_bytes());
    buf[8..16].copy_from_slice(&left.c1.as_u64().to_le_bytes());
    buf[16..24].copy_from_slice(&right.c0.as_u64().to_le_bytes());
    buf[24..32].copy_from_slice(&right.c1.as_u64().to_le_bytes());
    hash_leaf(&buf)
}

fn alpha_powers(alpha: Fp2) -> [Fp2; NUM_CONSTRAINTS] {
    let mut pows = [Fp2::ONE; NUM_CONSTRAINTS];
    let mut cur = Fp2::ONE;
    for slot in &mut pows {
        *slot = cur;
        cur *= alpha;
    }
    pows
}

fn deep_weights(gamma: Fp2) -> [Fp2; NUM_COLS + 2 + NUM_COMPOSITION_CHUNKS] {
    let mut w = [Fp2::ONE; NUM_COLS + 2 + NUM_COMPOSITION_CHUNKS];
    let mut cur = Fp2::ONE;
    for slot in &mut w {
        *slot = cur;
        cur *= gamma;
    }
    w
}

fn init_transcript(stmt: &PublicStatement, d_bound: usize, comp_stride: usize) -> Transcript {
    let mut tr = Transcript::new(b"AGENTIC-TRAJECTORY-STARK-GOLDILOCKS-V2");
    tr.absorb_u64(b"trace_len", stmt.trace_len as u64);
    tr.absorb_u64(b"budget_cap", stmt.budget_cap);
    tr.absorb_u64(b"policy_id", stmt.policy_id);
    tr.absorb_u64(b"blowup", BLOWUP_FACTOR as u64);
    tr.absorb_u64(b"queries", NUM_QUERIES as u64);
    tr.absorb_u64(b"pow_bits", POW_BITS as u64);
    tr.absorb_u64(b"fri_degree_bound", d_bound as u64);
    tr.absorb_u64(b"comp_stride", comp_stride as u64);
    tr
}

/// Generate a transparent, post-quantum zk-STARK proof for a private `ExecutionTrace`.
/// Pass `allow_unsound_prover = true` ONLY in red-team soundness tests to attempt forging proofs
/// for invalid traces (which the verifier must cryptographically reject).
pub fn prove_with_seed(
    trace: &ExecutionTrace,
    statement: PublicStatement,
    blinding_seed: [u8; 32],
    allow_unsound_prover: bool,
) -> Result<StarkProof, String> {
    statement.validate().map_err(|e| e.to_string())?;
    if trace.trace_len != statement.trace_len
        || trace.cols.len() != NUM_COLS
        || trace.cols.iter().any(|c| c.len() != statement.trace_len)
    {
        return Err("trace dimensions mismatch public statement".to_string());
    }

    let n = statement.trace_len;
    let log_n = n.trailing_zeros();
    let d_bound = fri_degree_bound(n);
    let log_d = d_bound.trailing_zeros();
    let comp_stride = comp_chunk_stride(n);
    let lde_size = d_bound * BLOWUP_FACTOR;
    let log_lde = lde_size.trailing_zeros();
    let next_step_stride = lde_size / n;
    let shift = Fp::COSET_GEN;

    let trace_plan = NttPlan::new(n, Fp::ONE);
    let lde_plan = NttPlan::new(lde_size, shift);

    let mut rng = BlindingRng::from_seed(blinding_seed);
    let mut transcript = init_transcript(&statement, d_bound, comp_stride);

    // 1. Interpolate every trace column and apply full ZK polynomial blinding:
    //    T~(X) = T(X) + R_c(X) * (X^N - 1), where deg(R_c) = 33 (base) or 67 (transition cols).
    let mut blind_polys: Vec<Vec<Fp>> = Vec::with_capacity(NUM_COLS);
    let mut trace_lde: Vec<Vec<Fp>> = Vec::with_capacity(NUM_COLS);
    for (col_idx, col_vals) in trace.cols.iter().enumerate() {
        let mut coeffs = col_vals.clone();
        trace_plan.intt_fp(&mut coeffs);
        let blind_len = if col_idx == COL_COST || col_idx == COL_CUM_SPEND {
            TRACE_BLIND_COEFFS_TRANS
        } else {
            TRACE_BLIND_COEFFS_BASE
        };
        let mut blinded = vec![Fp::ZERO; n + blind_len];
        blinded[..n].copy_from_slice(&coeffs);
        for j in 0..blind_len {
            let r_j = rng.next_fp();
            blinded[j] -= r_j;
            blinded[j + n] += r_j;
        }
        let lde = lde_plan.coset_lde_fp(&blinded);
        blind_polys.push(blinded);
        trace_lde.push(lde);
    }

    // 2. Commit to salted Trace LDE Merkle Tree
    let mut trace_salts: Vec<Digest> = Vec::with_capacity(lde_size);
    let mut trace_leaves: Vec<Digest> = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let mut row = [Fp::ZERO; NUM_COLS];
        for (slot, col_lde) in row.iter_mut().zip(trace_lde.iter()) {
            *slot = col_lde[i];
        }
        let salt = rng.next_bytes32();
        trace_leaves.push(hash_trace_row(&row, &salt));
        trace_salts.push(salt);
    }
    let trace_tree = MerkleTree::build(&trace_leaves);
    let trace_root = trace_tree.root();
    transcript.absorb_digest(b"trace_root", &trace_root);

    // 3. Draw F_{p^2} AIR constraint-folding challenge alpha
    let alpha = transcript.challenge_fp2(b"air_alpha");
    let a_pows = alpha_powers(alpha);

    // Precompute coset domain points x_i = shift * w_lde^i, Z_H(x_i)^-1 (period = next_step_stride),
    // and (x_i - 1)^-1 via Montgomery batch inversion (2 F_p inversions total!).
    let w_trace = Fp::root_of_unity(log_n);
    let last_domain_x = w_trace.pow((n - 1) as u64);
    let w_lde = Fp::root_of_unity(log_lde);

    let mut lde_x = Vec::with_capacity(lde_size);
    let mut cur_x = shift;
    for _ in 0..lde_size {
        lde_x.push(cur_x);
        cur_x *= w_lde;
    }

    let zh_vals: Vec<Fp> = (0..next_step_stride)
        .map(|r| lde_x[r].pow(n as u64) - Fp::ONE)
        .collect();
    let zh_inv_table = Fp::batch_inv(&zh_vals);

    let x_minus_one: Vec<Fp> = lde_x.iter().map(|&x| x - Fp::ONE).collect();
    let x_minus_one_inv = Fp::batch_inv(&x_minus_one);

    // 4. Evaluate combined AIR composition quotient Q(X) on the coset LDE
    let cap_fp = Fp::from_u64(statement.budget_cap);
    let mut q_evals = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let mut row = [Fp::ZERO; NUM_COLS];
        for c in 0..NUM_COLS {
            row[c] = trace_lde[c][i];
        }
        let next_idx = (i + next_step_stride) & (lde_size - 1);
        let next_cost = trace_lde[COL_COST][next_idx];
        let next_spend = trace_lde[COL_CUM_SPEND][next_idx];
        let (dom_num, bnd_num) = eval_constraints_fp(
            &row,
            next_cost,
            next_spend,
            lde_x[i],
            last_domain_x,
            cap_fp,
            &a_pows,
        );
        let q_dom = dom_num.mul_base(zh_inv_table[i & (next_step_stride - 1)]);
        let q_bnd = bnd_num.mul_base(x_minus_one_inv[i]);
        q_evals.push(q_dom + q_bnd);
    }

    // Interpolate Q(X) from coset LDE and split into 4 chunks at stride M = comp_stride
    let q_coeffs = lde_plan.coset_intt_fp2(&q_evals);
    let max_comp_len = 3 * comp_stride + d_bound;
    if !allow_unsound_prover {
        for (idx, &coeff) in q_coeffs.iter().enumerate().skip(max_comp_len) {
            if coeff != Fp2::ZERO {
                return Err(format!(
                    "AIR constraint violation detected: non-zero high-degree quotient coeff at degree {}",
                    idx
                ));
            }
        }
    }

    // Apply telescoping degree-(COMP_BLIND_COEFFS - 1) F_{p^2} blinding S_0, S_1, S_2:
    //   Q'_0 = Q_0 + X^M * S_0
    //   Q'_1 = Q_1 - S_0 + X^M * S_1
    //   Q'_2 = Q_2 - S_1 + X^M * S_2
    //   Q'_3 = Q_3 - S_2
    // Preserves sum_{k=0..3} Q'_k(X) * X^(k*M) == Q(X) identically while blinding every chunk!
    let mut blind_s: [Vec<Fp2>; NUM_COMPOSITION_CHUNKS - 1] =
        core::array::from_fn(|_| (0..COMP_BLIND_COEFFS).map(|_| rng.next_fp2()).collect());
    let mut comp_chunks_coeffs: Vec<Vec<Fp2>> = Vec::with_capacity(NUM_COMPOSITION_CHUNKS);
    let mut comp_chunks_lde: Vec<Vec<Fp2>> = Vec::with_capacity(NUM_COMPOSITION_CHUNKS);
    for k in 0..NUM_COMPOSITION_CHUNKS {
        let mut chunk = vec![Fp2::ZERO; d_bound];
        let src_start = k * comp_stride;
        let copy_len = if k + 1 < NUM_COMPOSITION_CHUNKS {
            comp_stride
        } else {
            d_bound
        };
        chunk[..copy_len].copy_from_slice(&q_coeffs[src_start..src_start + copy_len]);
        if k > 0 {
            for (dst, &s_val) in chunk[..COMP_BLIND_COEFFS]
                .iter_mut()
                .zip(blind_s[k - 1].iter())
            {
                *dst -= s_val;
            }
        }
        if k + 1 < NUM_COMPOSITION_CHUNKS {
            for (dst, &s_val) in chunk[comp_stride..d_bound]
                .iter_mut()
                .zip(blind_s[k].iter())
            {
                *dst += s_val;
            }
        }
        let lde = lde_plan.coset_lde_fp2(&chunk);
        comp_chunks_coeffs.push(chunk);
        comp_chunks_lde.push(lde);
    }
    // Zero out temporary blinding secrets in memory after use
    for s_poly in &mut blind_s {
        for slot in s_poly.iter_mut() {
            *slot = Fp2::ZERO;
        }
    }

    // Sample full-degree (< D) uniform random FRI mask polynomial M_fri(X) in F_{p^2}[X]
    let fri_mask_coeffs: Vec<Fp2> = (0..d_bound).map(|_| rng.next_fp2()).collect();
    let fri_mask_lde = lde_plan.coset_lde_fp2(&fri_mask_coeffs);

    // 5. Commit to salted Composition + FRI-Mask LDE Merkle Tree
    let mut comp_salts: Vec<Digest> = Vec::with_capacity(lde_size);
    let mut comp_leaves: Vec<Digest> = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let mut crow = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
        for (slot, chunk_lde) in crow.iter_mut().zip(comp_chunks_lde.iter()) {
            *slot = chunk_lde[i];
        }
        let salt = rng.next_bytes32();
        comp_leaves.push(hash_comp_row(&crow, fri_mask_lde[i], &salt));
        comp_salts.push(salt);
    }
    let comp_tree = MerkleTree::build(&comp_leaves);
    let comp_root = comp_tree.root();
    transcript.absorb_digest(b"comp_root", &comp_root);

    // 6. DEEP-ALI Out-of-Domain Sampling at z in F_{p^2} (guaranteed off H and D_LDE since c1 != 0)
    let mut z = transcript.challenge_fp2(b"deep_z");
    if z.c1 == Fp::ZERO {
        z.c1 = Fp::ONE;
    }
    let zw = z.mul_base(w_trace);

    let mut ood_trace_z = [Fp2::ZERO; NUM_COLS];
    for c in 0..NUM_COLS {
        ood_trace_z[c] = Fp2::eval_base_poly(&blind_polys[c], z);
    }
    let ood_cost_zw = Fp2::eval_base_poly(&blind_polys[COL_COST], zw);
    let ood_spend_zw = Fp2::eval_base_poly(&blind_polys[COL_CUM_SPEND], zw);

    let mut ood_comp_z = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
    for k in 0..NUM_COMPOSITION_CHUNKS {
        ood_comp_z[k] = Fp2::eval_poly(&comp_chunks_coeffs[k], z);
    }

    // Absorb all OOD evaluations into transcript
    for &v in &ood_trace_z {
        transcript.absorb_fp2(b"ood_t", v);
    }
    transcript.absorb_fp2(b"ood_cost_zw", ood_cost_zw);
    transcript.absorb_fp2(b"ood_spend_zw", ood_spend_zw);
    for &v in &ood_comp_z {
        transcript.absorb_fp2(b"ood_q", v);
    }

    // 7. Build ZK-masked DEEP Combined Quotient Polynomial f_0(x) = M_fri(x) + gamma * DEEP(x)
    //    of degree <= D - 1 on D_LDE using Montgomery batch inversions (2 F_p invs total!).
    let mut deep_gamma = transcript.challenge_fp2(b"deep_gamma");
    if deep_gamma == Fp2::ZERO {
        deep_gamma = Fp2::ONE;
    }
    let dw = deep_weights(deep_gamma);

    let xz_diffs: Vec<Fp2> = lde_x.iter().map(|&x| Fp2::from_base(x) - z).collect();
    let xzw_diffs: Vec<Fp2> = lde_x.iter().map(|&x| Fp2::from_base(x) - zw).collect();
    let inv_xz_all = Fp2::batch_inv(&xz_diffs);
    let inv_xzw_all = Fp2::batch_inv(&xzw_diffs);

    let mut f_layer: Vec<Fp2> = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let mut num_z = Fp2::ZERO;
        for c in 0..NUM_COLS {
            num_z += dw[c] * (Fp2::from_base(trace_lde[c][i]) - ood_trace_z[c]);
        }
        for k in 0..NUM_COMPOSITION_CHUNKS {
            num_z += dw[NUM_COLS + 2 + k] * (comp_chunks_lde[k][i] - ood_comp_z[k]);
        }

        let num_zw = dw[NUM_COLS] * (Fp2::from_base(trace_lde[COL_CUM_SPEND][i]) - ood_spend_zw)
            + dw[NUM_COLS + 1] * (Fp2::from_base(trace_lde[COL_COST][i]) - ood_cost_zw);

        let deep_val = num_z * inv_xz_all[i] + num_zw * inv_xzw_all[i];
        f_layer.push(fri_mask_lde[i] + deep_gamma * deep_val);
    }

    // 8. Multi-Round FRI Commit Phase (log2(D) folding rounds down to constant polynomial)
    let mut fri_layer_evals: Vec<Vec<Fp2>> = Vec::with_capacity(log_d as usize);
    let mut fri_trees: Vec<MerkleTree> = Vec::with_capacity(log_d as usize);
    let mut fri_roots: Vec<Digest> = Vec::with_capacity(log_d as usize);

    let inv_two = Fp::TWO.inv();
    let mut cur_shift = shift;
    let mut cur_w = w_lde;

    for _round in 0..log_d {
        let m = f_layer.len();
        let half = m / 2;

        // Commit paired leaves (f[lo], f[lo + half]) for every lo in 0..half
        let mut pair_leaves = Vec::with_capacity(half);
        for lo in 0..half {
            pair_leaves.push(hash_fri_pair(f_layer[lo], f_layer[lo + half]));
        }
        let tree = MerkleTree::build(&pair_leaves);
        let root = tree.root();
        transcript.absorb_digest(b"fri_root", &root);

        let beta = transcript.challenge_fp2(b"fri_beta");

        // Step inv_2x multiplicatively: (2 * shift * w^lo)^-1 = (2 * shift)^-1 * (w^-1)^lo
        let mut next_layer = Vec::with_capacity(half);
        let mut inv_2x = (Fp::TWO * cur_shift).inv();
        let cur_w_inv = cur_w.inv();
        for lo in 0..half {
            let y0 = f_layer[lo];
            let y1 = f_layer[lo + half];
            let even = (y0 + y1).mul_base(inv_two);
            let odd = (y0 - y1).mul_base(inv_2x);
            next_layer.push(even + beta * odd);
            inv_2x *= cur_w_inv;
        }

        fri_layer_evals.push(f_layer);
        fri_trees.push(tree);
        fri_roots.push(root);
        f_layer = next_layer;
        cur_shift = cur_shift.square();
        cur_w = cur_w.square();
    }

    let fri_final_constant = f_layer[0];
    if !allow_unsound_prover && f_layer.iter().any(|&v| v != fri_final_constant) {
        return Err("honest prover invariant failed: final FRI layer is not constant".to_string());
    }
    transcript.absorb_fp2(b"fri_final", fri_final_constant);

    // 9. Proof-of-Work Grinding + 32-Query FRI Opening Phase
    let pow_nonce = transcript.grind_pow(POW_BITS);
    let query_indices = transcript.sample_indices(lde_size, NUM_QUERIES);

    let mut queries = Vec::with_capacity(NUM_QUERIES);
    for &idx0 in &query_indices {
        let mut trace_row = [Fp::ZERO; NUM_COLS];
        for c in 0..NUM_COLS {
            trace_row[c] = trace_lde[c][idx0];
        }
        let mut comp_row = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
        for k in 0..NUM_COMPOSITION_CHUNKS {
            comp_row[k] = comp_chunks_lde[k][idx0];
        }

        let opening = TraceQueryOpening {
            index: idx0,
            trace_row,
            trace_salt: trace_salts[idx0],
            trace_path: trace_tree.prove(idx0),
            comp_row,
            fri_mask: fri_mask_lde[idx0],
            comp_salt: comp_salts[idx0],
            comp_path: comp_tree.prove(idx0),
        };

        let mut fri_layers = Vec::with_capacity(log_d as usize);
        let mut cur_idx = idx0;
        let mut cur_m = lde_size;
        for r in 0..(log_d as usize) {
            let half = cur_m / 2;
            let lo = cur_idx % half;
            fri_layers.push(FriLayerOpening {
                pair_left: fri_layer_evals[r][lo],
                pair_right: fri_layer_evals[r][lo + half],
                path: fri_trees[r].prove(lo),
            });
            cur_idx = lo;
            cur_m = half;
        }

        queries.push(QueryProof {
            opening,
            fri_layers,
        });
    }

    Ok(StarkProof {
        statement,
        trace_root,
        comp_root,
        ood_trace_z,
        ood_cost_zw,
        ood_spend_zw,
        ood_comp_z,
        fri_roots,
        fri_final_constant,
        pow_nonce,
        queries,
    })
}

/// Public Verifier: cryptographically checks a `StarkProof` against `statement` in ~1 ms
/// without ever seeing any private agent prompt, cost, or trace step.
pub fn verify(proof: &StarkProof) -> Result<(), String> {
    proof.statement.validate().map_err(|e| e.to_string())?;
    let n = proof.statement.trace_len;
    let log_n = n.trailing_zeros();
    let d_bound = fri_degree_bound(n);
    let log_d = d_bound.trailing_zeros() as usize;
    let comp_stride = comp_chunk_stride(n);
    let lde_size = d_bound * BLOWUP_FACTOR;
    let log_lde = lde_size.trailing_zeros();

    if proof.fri_roots.len() != log_d {
        return Err(format!(
            "FRI root count mismatch: expected {}, got {}",
            log_d,
            proof.fri_roots.len()
        ));
    }
    if proof.queries.len() != NUM_QUERIES {
        return Err(format!(
            "Query count mismatch: expected {}, got {}",
            NUM_QUERIES,
            proof.queries.len()
        ));
    }

    // 1. Replay Fiat-Shamir Transcript deterministically
    let mut transcript = init_transcript(&proof.statement, d_bound, comp_stride);
    transcript.absorb_digest(b"trace_root", &proof.trace_root);
    let alpha = transcript.challenge_fp2(b"air_alpha");
    let a_pows = alpha_powers(alpha);

    transcript.absorb_digest(b"comp_root", &proof.comp_root);
    let mut z = transcript.challenge_fp2(b"deep_z");
    if z.c1 == Fp::ZERO {
        z.c1 = Fp::ONE;
    }

    // 2. Verify DEEP-ALI Out-of-Domain Algebraic Identity at z
    let w_trace = Fp::root_of_unity(log_n);
    let last_domain_x = w_trace.pow((n - 1) as u64);
    let zw = z.mul_base(w_trace);

    let lhs = eval_composition_ood_fp2(
        &proof.ood_trace_z,
        proof.ood_cost_zw,
        proof.ood_spend_zw,
        z,
        n,
        last_domain_x,
        Fp::from_u64(proof.statement.budget_cap),
        &a_pows,
    );

    let z_stride = z.pow(comp_stride as u64);
    let mut rhs = Fp2::ZERO;
    let mut z_pow = Fp2::ONE;
    for &c_val in &proof.ood_comp_z {
        rhs += c_val * z_pow;
        z_pow *= z_stride;
    }

    if lhs != rhs {
        return Err("DEEP-ALI out-of-domain AIR constraint identity failed".to_string());
    }

    // 3. Absorb OOD values and derive DEEP + FRI challenges
    for &v in &proof.ood_trace_z {
        transcript.absorb_fp2(b"ood_t", v);
    }
    transcript.absorb_fp2(b"ood_cost_zw", proof.ood_cost_zw);
    transcript.absorb_fp2(b"ood_spend_zw", proof.ood_spend_zw);
    for &v in &proof.ood_comp_z {
        transcript.absorb_fp2(b"ood_q", v);
    }

    let mut deep_gamma = transcript.challenge_fp2(b"deep_gamma");
    if deep_gamma == Fp2::ZERO {
        deep_gamma = Fp2::ONE;
    }
    let dw = deep_weights(deep_gamma);

    let mut fri_betas = Vec::with_capacity(log_d);
    for root in &proof.fri_roots {
        transcript.absorb_digest(b"fri_root", root);
        fri_betas.push(transcript.challenge_fp2(b"fri_beta"));
    }
    transcript.absorb_fp2(b"fri_final", proof.fri_final_constant);

    // 4. Verify Proof-of-Work grinding nonce and replay query indices
    if !transcript.verify_pow(proof.pow_nonce, POW_BITS) {
        return Err("Proof-of-Work grinding nonce invalid".to_string());
    }
    let expected_indices = transcript.sample_indices(lde_size, NUM_QUERIES);

    // 5. Verify all 32 Merkle openings, ZK-masked DEEP quotients, and FRI folding chains
    let shift = Fp::COSET_GEN;
    let w_lde = Fp::root_of_unity(log_lde);
    let inv_two = Fp::TWO.inv();

    // Precompute round shifts & generators once across all queries
    let mut round_shifts = Vec::with_capacity(log_d);
    let mut round_ws = Vec::with_capacity(log_d);
    {
        let mut s = shift;
        let mut w = w_lde;
        for _ in 0..log_d {
            round_shifts.push(s);
            round_ws.push(w);
            s = s.square();
            w = w.square();
        }
    }

    // Batch-invert (x0 - z), (x0 - zw), and ALL (2 * x_lo) FRI folding denominators in 3 total invs
    let query_x0: Vec<Fp> = expected_indices
        .iter()
        .map(|&idx| shift * w_lde.pow(idx as u64))
        .collect();
    let q_xz_diffs: Vec<Fp2> = query_x0.iter().map(|&x| Fp2::from_base(x) - z).collect();
    let q_xzw_diffs: Vec<Fp2> = query_x0.iter().map(|&x| Fp2::from_base(x) - zw).collect();
    let q_inv_xz = Fp2::batch_inv(&q_xz_diffs);
    let q_inv_xzw = Fp2::batch_inv(&q_xzw_diffs);

    let mut fri_2x_denoms = Vec::with_capacity(NUM_QUERIES * log_d);
    for &exp_idx in &expected_indices {
        let mut cur_idx = exp_idx;
        let mut cur_m = lde_size;
        for r in 0..log_d {
            let half = cur_m / 2;
            let lo = cur_idx % half;
            let x_lo = round_shifts[r] * round_ws[r].pow(lo as u64);
            fri_2x_denoms.push(Fp::TWO * x_lo);
            cur_idx = lo;
            cur_m = half;
        }
    }
    let fri_inv_2x = Fp::batch_inv(&fri_2x_denoms);

    for (q_idx, (qp, &exp_idx)) in proof
        .queries
        .iter()
        .zip(expected_indices.iter())
        .enumerate()
    {
        if qp.opening.index != exp_idx {
            return Err(format!("Query {}: index mismatch", q_idx));
        }
        if qp.opening.trace_path.len() != log_lde as usize
            || qp.opening.comp_path.len() != log_lde as usize
        {
            return Err(format!("Query {}: invalid Merkle path depth", q_idx));
        }
        if qp.fri_layers.len() != log_d {
            return Err(format!("Query {}: FRI layer count mismatch", q_idx));
        }

        // Verify Trace & Composition Merkle authentication paths
        let trace_leaf = hash_trace_row(&qp.opening.trace_row, &qp.opening.trace_salt);
        if !MerkleTree::verify(
            &proof.trace_root,
            exp_idx,
            &trace_leaf,
            &qp.opening.trace_path,
        ) {
            return Err(format!("Query {}: Trace Merkle proof invalid", q_idx));
        }
        let comp_leaf = hash_comp_row(
            &qp.opening.comp_row,
            qp.opening.fri_mask,
            &qp.opening.comp_salt,
        );
        if !MerkleTree::verify(&proof.comp_root, exp_idx, &comp_leaf, &qp.opening.comp_path) {
            return Err(format!(
                "Query {}: Composition Merkle proof invalid",
                q_idx
            ));
        }

        // Recompute ZK-masked DEEP quotient f_0(x) at queried coset point
        let mut num_z = Fp2::ZERO;
        for c in 0..NUM_COLS {
            num_z += dw[c] * (Fp2::from_base(qp.opening.trace_row[c]) - proof.ood_trace_z[c]);
        }
        for k in 0..NUM_COMPOSITION_CHUNKS {
            num_z += dw[NUM_COLS + 2 + k] * (qp.opening.comp_row[k] - proof.ood_comp_z[k]);
        }
        let num_zw =
            dw[NUM_COLS] * (Fp2::from_base(qp.opening.trace_row[COL_CUM_SPEND]) - proof.ood_spend_zw)
                + dw[NUM_COLS + 1]
                    * (Fp2::from_base(qp.opening.trace_row[COL_COST]) - proof.ood_cost_zw);
        let deep_val = num_z * q_inv_xz[q_idx] + num_zw * q_inv_xzw[q_idx];
        let mut expected_val = qp.opening.fri_mask + deep_gamma * deep_val;

        // Walk all log2(D) FRI layers verifying paired Merkle leaves & folding consistency
        let mut cur_idx = exp_idx;
        let mut cur_m = lde_size;
        let fri_inv_base = q_idx * log_d;

        for r in 0..log_d {
            let half = cur_m / 2;
            let lo = cur_idx % half;
            let expected_depth = half.trailing_zeros() as usize;
            let layer = &qp.fri_layers[r];

            if layer.path.len() != expected_depth {
                return Err(format!(
                    "Query {} FRI round {}: Merkle depth mismatch",
                    q_idx, r
                ));
            }

            let pair_leaf = hash_fri_pair(layer.pair_left, layer.pair_right);
            if !MerkleTree::verify(&proof.fri_roots[r], lo, &pair_leaf, &layer.path) {
                return Err(format!(
                    "Query {} FRI round {}: Merkle proof invalid",
                    q_idx, r
                ));
            }

            let opened_val = if cur_idx < half {
                layer.pair_left
            } else {
                layer.pair_right
            };
            if opened_val != expected_val {
                return Err(format!(
                    "Query {} FRI round {}: folding consistency failed (high-degree forgery detected)",
                    q_idx, r
                ));
            }

            let even = (layer.pair_left + layer.pair_right).mul_base(inv_two);
            let odd = (layer.pair_left - layer.pair_right).mul_base(fri_inv_2x[fri_inv_base + r]);
            expected_val = even + fri_betas[r] * odd;

            cur_idx = lo;
            cur_m = half;
        }

        if expected_val != proof.fri_final_constant {
            return Err(format!(
                "Query {}: final FRI folded value != committed constant",
                q_idx
            ));
        }
    }

    Ok(())
}

// ============================================================================
// Deterministic Binary Proof Codec (`ZKTR` v2 canonical wire format)
// ============================================================================

impl StarkProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(96 * 1024);
        out.extend_from_slice(b"ZKTR");
        out.extend_from_slice(&PROOF_CODEC_VERSION.to_le_bytes());
        out.extend_from_slice(&(self.statement.trace_len as u32).to_le_bytes());
        out.extend_from_slice(&self.statement.budget_cap.to_le_bytes());
        out.extend_from_slice(&self.statement.policy_id.to_le_bytes());
        out.extend_from_slice(&self.trace_root);
        out.extend_from_slice(&self.comp_root);
        for &v in &self.ood_trace_z {
            write_fp2(&mut out, v);
        }
        write_fp2(&mut out, self.ood_cost_zw);
        write_fp2(&mut out, self.ood_spend_zw);
        for &v in &self.ood_comp_z {
            write_fp2(&mut out, v);
        }
        out.extend_from_slice(&(self.fri_roots.len() as u32).to_le_bytes());
        for r in &self.fri_roots {
            out.extend_from_slice(r);
        }
        write_fp2(&mut out, self.fri_final_constant);
        out.extend_from_slice(&self.pow_nonce.to_le_bytes());
        out.extend_from_slice(&(self.queries.len() as u32).to_le_bytes());
        for q in &self.queries {
            out.extend_from_slice(&(q.opening.index as u32).to_le_bytes());
            for &v in &q.opening.trace_row {
                out.extend_from_slice(&v.as_u64().to_le_bytes());
            }
            out.extend_from_slice(&q.opening.trace_salt);
            out.extend_from_slice(&(q.opening.trace_path.len() as u32).to_le_bytes());
            for d in &q.opening.trace_path {
                out.extend_from_slice(d);
            }
            for &v in &q.opening.comp_row {
                write_fp2(&mut out, v);
            }
            write_fp2(&mut out, q.opening.fri_mask);
            out.extend_from_slice(&q.opening.comp_salt);
            out.extend_from_slice(&(q.opening.comp_path.len() as u32).to_le_bytes());
            for d in &q.opening.comp_path {
                out.extend_from_slice(d);
            }
            out.extend_from_slice(&(q.fri_layers.len() as u32).to_le_bytes());
            for l in &q.fri_layers {
                write_fp2(&mut out, l.pair_left);
                write_fp2(&mut out, l.pair_right);
                out.extend_from_slice(&(l.path.len() as u32).to_le_bytes());
                for d in &l.path {
                    out.extend_from_slice(d);
                }
            }
        }
        out
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        let mut r = Reader::new(data);
        let magic = r.take(4)?;
        if magic != b"ZKTR" {
            return Err("invalid proof magic".to_string());
        }
        let ver = r.u32()?;
        if ver != PROOF_CODEC_VERSION {
            return Err(format!("unsupported proof version {}", ver));
        }
        let trace_len = r.u32()? as usize;
        let budget_cap = r.u64()?;
        let policy_id = r.u64()?;
        let statement = PublicStatement {
            trace_len,
            budget_cap,
            policy_id,
        };
        let trace_root = r.digest()?;
        let comp_root = r.digest()?;
        let mut ood_trace_z = [Fp2::ZERO; NUM_COLS];
        for slot in &mut ood_trace_z {
            *slot = r.fp2()?;
        }
        let ood_cost_zw = r.fp2()?;
        let ood_spend_zw = r.fp2()?;
        let mut ood_comp_z = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
        for slot in &mut ood_comp_z {
            *slot = r.fp2()?;
        }
        let fri_count = r.u32()? as usize;
        if fri_count > 32 {
            return Err("excessive fri_roots length".to_string());
        }
        let mut fri_roots = Vec::with_capacity(fri_count);
        for _ in 0..fri_count {
            fri_roots.push(r.digest()?);
        }
        let fri_final_constant = r.fp2()?;
        let pow_nonce = r.u64()?;
        let q_count = r.u32()? as usize;
        if q_count > 128 {
            return Err("excessive query count".to_string());
        }
        let mut queries = Vec::with_capacity(q_count);
        for _ in 0..q_count {
            let index = r.u32()? as usize;
            let mut trace_row = [Fp::ZERO; NUM_COLS];
            for slot in &mut trace_row {
                *slot = r.fp()?;
            }
            let trace_salt = r.digest()?;
            let tp_len = r.u32()? as usize;
            if tp_len > 32 {
                return Err("excessive trace_path length".to_string());
            }
            let mut trace_path = Vec::with_capacity(tp_len);
            for _ in 0..tp_len {
                trace_path.push(r.digest()?);
            }
            let mut comp_row = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
            for slot in &mut comp_row {
                *slot = r.fp2()?;
            }
            let fri_mask = r.fp2()?;
            let comp_salt = r.digest()?;
            let cp_len = r.u32()? as usize;
            if cp_len > 32 {
                return Err("excessive comp_path length".to_string());
            }
            let mut comp_path = Vec::with_capacity(cp_len);
            for _ in 0..cp_len {
                comp_path.push(r.digest()?);
            }
            let fl_len = r.u32()? as usize;
            if fl_len > 32 {
                return Err("excessive fri_layers length".to_string());
            }
            let mut fri_layers = Vec::with_capacity(fl_len);
            for _ in 0..fl_len {
                let pair_left = r.fp2()?;
                let pair_right = r.fp2()?;
                let lp_len = r.u32()? as usize;
                if lp_len > 32 {
                    return Err("excessive fri path length".to_string());
                }
                let mut path = Vec::with_capacity(lp_len);
                for _ in 0..lp_len {
                    path.push(r.digest()?);
                }
                fri_layers.push(FriLayerOpening {
                    pair_left,
                    pair_right,
                    path,
                });
            }
            queries.push(QueryProof {
                opening: TraceQueryOpening {
                    index,
                    trace_row,
                    trace_salt,
                    trace_path,
                    comp_row,
                    fri_mask,
                    comp_salt,
                    comp_path,
                },
                fri_layers,
            });
        }
        if r.pos != data.len() {
            return Err("trailing bytes in proof".to_string());
        }
        Ok(Self {
            statement,
            trace_root,
            comp_root,
            ood_trace_z,
            ood_cost_zw,
            ood_spend_zw,
            ood_comp_z,
            fri_roots,
            fri_final_constant,
            pow_nonce,
            queries,
        })
    }
}

fn write_fp2(out: &mut Vec<u8>, v: Fp2) {
    out.extend_from_slice(&v.c0.as_u64().to_le_bytes());
    out.extend_from_slice(&v.c1.as_u64().to_le_bytes());
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.pos.saturating_add(n) > self.data.len() {
            return Err("unexpected EOF while decoding proof".to_string());
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, String> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, String> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
    fn digest(&mut self) -> Result<Digest, String> {
        let b = self.take(32)?;
        let mut d = [0u8; 32];
        d.copy_from_slice(b);
        Ok(d)
    }
    fn fp(&mut self) -> Result<Fp, String> {
        let raw = self.u64()?;
        Fp::try_from_canonical(raw)
            .ok_or_else(|| "non-canonical Goldilocks field element (>= p)".to_string())
    }
    fn fp2(&mut self) -> Result<Fp2, String> {
        let c0 = self.fp()?;
        let c1 = self.fp()?;
        Ok(Fp2::new(c0, c1))
    }
}

#[cfg(test)]
mod stark_gate_tests {
    use super::*;
    use crate::air::sample_compliant_trajectory;

    #[test]
    fn test_fri_final_constant_gate_with_valid_pow_and_merkle() {
        // Build a valid trace and honestly construct all Merkle trees & FRI layers,
        // then tamper ONLY `fri_final_constant` BEFORE PoW grinding & query sampling so
        // DEEP-ALI, PoW, Trace/Comp/FRI Merkle proofs, and all FRI folding rounds PASS,
        // isolating the exact final FRI constant check in verify().
        let (steps, statement) = sample_compliant_trajectory(8);
        let trace = ExecutionTrace::build(&steps, statement.budget_cap, false).unwrap();
        let n = statement.trace_len;
        let d_bound = fri_degree_bound(n);
        let log_d = d_bound.trailing_zeros();
        let comp_stride = comp_chunk_stride(n);
        let lde_size = d_bound * BLOWUP_FACTOR;
        let log_lde = lde_size.trailing_zeros();
        let next_step_stride = lde_size / n;
        let shift = Fp::COSET_GEN;

        let trace_plan = NttPlan::new(n, Fp::ONE);
        let lde_plan = NttPlan::new(lde_size, shift);
        let mut rng = BlindingRng::from_seed([0xCDu8; 32]);
        let mut transcript = init_transcript(&statement, d_bound, comp_stride);

        let mut blind_polys = Vec::with_capacity(NUM_COLS);
        let mut trace_lde = Vec::with_capacity(NUM_COLS);
        for (col_idx, col_vals) in trace.cols.iter().enumerate() {
            let mut coeffs = col_vals.clone();
            trace_plan.intt_fp(&mut coeffs);
            let blind_len = if col_idx == COL_COST || col_idx == COL_CUM_SPEND {
                TRACE_BLIND_COEFFS_TRANS
            } else {
                TRACE_BLIND_COEFFS_BASE
            };
            let mut blinded = vec![Fp::ZERO; n + blind_len];
            blinded[..n].copy_from_slice(&coeffs);
            for j in 0..blind_len {
                let r_j = rng.next_fp();
                blinded[j] -= r_j;
                blinded[j + n] += r_j;
            }
            trace_lde.push(lde_plan.coset_lde_fp(&blinded));
            blind_polys.push(blinded);
        }

        let mut trace_salts = Vec::with_capacity(lde_size);
        let mut trace_leaves = Vec::with_capacity(lde_size);
        for i in 0..lde_size {
            let mut row = [Fp::ZERO; NUM_COLS];
            for (slot, col_lde) in row.iter_mut().zip(trace_lde.iter()) {
                *slot = col_lde[i];
            }
            let salt = rng.next_bytes32();
            trace_leaves.push(hash_trace_row(&row, &salt));
            trace_salts.push(salt);
        }
        let trace_tree = MerkleTree::build(&trace_leaves);
        let trace_root = trace_tree.root();
        transcript.absorb_digest(b"trace_root", &trace_root);
        let alpha = transcript.challenge_fp2(b"air_alpha");
        let a_pows = alpha_powers(alpha);

        let w_trace = Fp::root_of_unity(n.trailing_zeros());
        let last_domain_x = w_trace.pow((n - 1) as u64);
        let w_lde = Fp::root_of_unity(log_lde);
        let mut lde_x = Vec::with_capacity(lde_size);
        let mut cur_x = shift;
        for _ in 0..lde_size {
            lde_x.push(cur_x);
            cur_x *= w_lde;
        }
        let zh_inv = Fp::batch_inv(
            &(0..next_step_stride)
                .map(|r| lde_x[r].pow(n as u64) - Fp::ONE)
                .collect::<Vec<_>>(),
        );
        let xm1_inv = Fp::batch_inv(&lde_x.iter().map(|&x| x - Fp::ONE).collect::<Vec<_>>());
        let cap_fp = Fp::from_u64(statement.budget_cap);
        let mut q_evals = Vec::with_capacity(lde_size);
        for i in 0..lde_size {
            let mut row = [Fp::ZERO; NUM_COLS];
            for (slot, col_lde) in row.iter_mut().zip(trace_lde.iter()) {
                *slot = col_lde[i];
            }
            let next_idx = (i + next_step_stride) & (lde_size - 1);
            let (dom_num, bnd_num) = eval_constraints_fp(
                &row,
                trace_lde[COL_COST][next_idx],
                trace_lde[COL_CUM_SPEND][next_idx],
                lde_x[i],
                last_domain_x,
                cap_fp,
                &a_pows,
            );
            q_evals.push(
                dom_num.mul_base(zh_inv[i & (next_step_stride - 1)])
                    + bnd_num.mul_base(xm1_inv[i]),
            );
        }
        let q_coeffs = lde_plan.coset_intt_fp2(&q_evals);
        let mut comp_chunks_coeffs = Vec::with_capacity(NUM_COMPOSITION_CHUNKS);
        let mut comp_chunks_lde = Vec::with_capacity(NUM_COMPOSITION_CHUNKS);
        for k in 0..NUM_COMPOSITION_CHUNKS {
            let mut chunk = vec![Fp2::ZERO; d_bound];
            let copy_len = if k + 1 < NUM_COMPOSITION_CHUNKS {
                comp_stride
            } else {
                d_bound
            };
            chunk[..copy_len].copy_from_slice(&q_coeffs[k * comp_stride..k * comp_stride + copy_len]);
            comp_chunks_lde.push(lde_plan.coset_lde_fp2(&chunk));
            comp_chunks_coeffs.push(chunk);
        }
        let fri_mask_coeffs: Vec<Fp2> = (0..d_bound).map(|_| rng.next_fp2()).collect();
        let fri_mask_lde = lde_plan.coset_lde_fp2(&fri_mask_coeffs);
        let mut comp_salts = Vec::with_capacity(lde_size);
        let mut comp_leaves = Vec::with_capacity(lde_size);
        for i in 0..lde_size {
            let mut crow = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
            for k in 0..NUM_COMPOSITION_CHUNKS {
                crow[k] = comp_chunks_lde[k][i];
            }
            let salt = rng.next_bytes32();
            comp_leaves.push(hash_comp_row(&crow, fri_mask_lde[i], &salt));
            comp_salts.push(salt);
        }
        let comp_tree = MerkleTree::build(&comp_leaves);
        let comp_root = comp_tree.root();
        transcript.absorb_digest(b"comp_root", &comp_root);

        let mut z = transcript.challenge_fp2(b"deep_z");
        if z.c1 == Fp::ZERO {
            z.c1 = Fp::ONE;
        }
        let zw = z.mul_base(w_trace);
        let mut ood_trace_z = [Fp2::ZERO; NUM_COLS];
        for c in 0..NUM_COLS {
            ood_trace_z[c] = Fp2::eval_base_poly(&blind_polys[c], z);
        }
        let ood_cost_zw = Fp2::eval_base_poly(&blind_polys[COL_COST], zw);
        let ood_spend_zw = Fp2::eval_base_poly(&blind_polys[COL_CUM_SPEND], zw);
        let mut ood_comp_z = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
        for k in 0..NUM_COMPOSITION_CHUNKS {
            ood_comp_z[k] = Fp2::eval_poly(&comp_chunks_coeffs[k], z);
        }
        for &v in &ood_trace_z {
            transcript.absorb_fp2(b"ood_t", v);
        }
        transcript.absorb_fp2(b"ood_cost_zw", ood_cost_zw);
        transcript.absorb_fp2(b"ood_spend_zw", ood_spend_zw);
        for &v in &ood_comp_z {
            transcript.absorb_fp2(b"ood_q", v);
        }
        let mut deep_gamma = transcript.challenge_fp2(b"deep_gamma");
        if deep_gamma == Fp2::ZERO {
            deep_gamma = Fp2::ONE;
        }
        let dw = deep_weights(deep_gamma);
        let inv_xz = Fp2::batch_inv(
            &lde_x
                .iter()
                .map(|&x| Fp2::from_base(x) - z)
                .collect::<Vec<_>>(),
        );
        let inv_xzw = Fp2::batch_inv(
            &lde_x
                .iter()
                .map(|&x| Fp2::from_base(x) - zw)
                .collect::<Vec<_>>(),
        );
        let mut f_layer = Vec::with_capacity(lde_size);
        for i in 0..lde_size {
            let mut num_z = Fp2::ZERO;
            for c in 0..NUM_COLS {
                num_z += dw[c] * (Fp2::from_base(trace_lde[c][i]) - ood_trace_z[c]);
            }
            for k in 0..NUM_COMPOSITION_CHUNKS {
                num_z += dw[NUM_COLS + 2 + k] * (comp_chunks_lde[k][i] - ood_comp_z[k]);
            }
            let num_zw = dw[NUM_COLS]
                * (Fp2::from_base(trace_lde[COL_CUM_SPEND][i]) - ood_spend_zw)
                + dw[NUM_COLS + 1] * (Fp2::from_base(trace_lde[COL_COST][i]) - ood_cost_zw);
            f_layer.push(fri_mask_lde[i] + deep_gamma * (num_z * inv_xz[i] + num_zw * inv_xzw[i]));
        }

        // Helper closure to commit FRI layers from a given f_0 and optional final-const tamper
        let build_from_f0 = |mut cur_layer: Vec<Fp2>,
                             mut tr: Transcript,
                             tamper_final: bool|
         -> StarkProof {
            let mut fri_layer_evals = Vec::new();
            let mut fri_trees = Vec::new();
            let mut fri_roots = Vec::new();
            let inv_two = Fp::TWO.inv();
            let mut cur_shift = shift;
            let mut cur_w = w_lde;
            for _ in 0..log_d {
                let half = cur_layer.len() / 2;
                let pair_leaves: Vec<Digest> = (0..half)
                    .map(|lo| hash_fri_pair(cur_layer[lo], cur_layer[lo + half]))
                    .collect();
                let tree = MerkleTree::build(&pair_leaves);
                let root = tree.root();
                tr.absorb_digest(b"fri_root", &root);
                let beta = tr.challenge_fp2(b"fri_beta");
                let mut next_layer = Vec::with_capacity(half);
                let mut inv_2x = (Fp::TWO * cur_shift).inv();
                let cur_w_inv = cur_w.inv();
                for lo in 0..half {
                    let even = (cur_layer[lo] + cur_layer[lo + half]).mul_base(inv_two);
                    let odd = (cur_layer[lo] - cur_layer[lo + half]).mul_base(inv_2x);
                    next_layer.push(even + beta * odd);
                    inv_2x *= cur_w_inv;
                }
                fri_layer_evals.push(cur_layer);
                fri_trees.push(tree);
                fri_roots.push(root);
                cur_layer = next_layer;
                cur_shift = cur_shift.square();
                cur_w = cur_w.square();
            }
            let fri_final_constant = if tamper_final {
                cur_layer[0] + Fp2::ONE
            } else {
                cur_layer[0]
            };
            tr.absorb_fp2(b"fri_final", fri_final_constant);
            let pow_nonce = tr.grind_pow(POW_BITS);
            let q_indices = tr.sample_indices(lde_size, NUM_QUERIES);
            let mut queries = Vec::with_capacity(NUM_QUERIES);
            for &idx0 in &q_indices {
                let mut trace_row = [Fp::ZERO; NUM_COLS];
                for c in 0..NUM_COLS {
                    trace_row[c] = trace_lde[c][idx0];
                }
                let mut comp_row = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
                for k in 0..NUM_COMPOSITION_CHUNKS {
                    comp_row[k] = comp_chunks_lde[k][idx0];
                }
                let mut fri_layers = Vec::with_capacity(log_d as usize);
                let mut cur_idx = idx0;
                let mut cur_m = lde_size;
                for r in 0..(log_d as usize) {
                    let half = cur_m / 2;
                    let lo = cur_idx % half;
                    fri_layers.push(FriLayerOpening {
                        pair_left: fri_layer_evals[r][lo],
                        pair_right: fri_layer_evals[r][lo + half],
                        path: fri_trees[r].prove(lo),
                    });
                    cur_idx = lo;
                    cur_m = half;
                }
                queries.push(QueryProof {
                    opening: TraceQueryOpening {
                        index: idx0,
                        trace_row,
                        trace_salt: trace_salts[idx0],
                        trace_path: trace_tree.prove(idx0),
                        comp_row,
                        fri_mask: fri_mask_lde[idx0],
                        comp_salt: comp_salts[idx0],
                        comp_path: comp_tree.prove(idx0),
                    },
                    fri_layers,
                });
            }
            StarkProof {
                statement,
                trace_root,
                comp_root,
                ood_trace_z,
                ood_cost_zw,
                ood_spend_zw,
                ood_comp_z,
                fri_roots,
                fri_final_constant,
                pow_nonce,
                queries,
            }
        };

        // Case A: Tamper final FRI constant with valid PoW + valid Merkle proofs + valid folding
        let bad_final = build_from_f0(f_layer.clone(), transcript.clone(), true);
        let err_final = verify(&bad_final).unwrap_err();
        assert!(
            err_final.contains("final FRI folded value != committed constant"),
            "expected final FRI constant rejection, got: {}",
            err_final
        );

        // Case B: Tamper ALL entries of f_0 before committing FRI (valid Merkle + valid PoW,
        // breaks round-0 folding consistency against recomputed DEEP quotient)
        let poisoned_f0: Vec<Fp2> = f_layer.into_iter().map(|v| v + Fp2::ONE).collect();
        let bad_fold = build_from_f0(poisoned_f0, transcript, false);
        let err_fold = verify(&bad_fold).unwrap_err();
        assert!(
            err_fold.contains("folding consistency failed"),
            "expected FRI folding consistency rejection, got: {}",
            err_fold
        );
    }
}
