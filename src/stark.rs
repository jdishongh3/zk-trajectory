//! Transparent Post-Quantum zk-STARK Prover, Verifier, FRI Low-Degree Protocol & Binary Codec.
//!
//! Parameters:
//! - Field: Goldilocks F_p (p = 2^64 - 2^32 + 1) + Quadratic Extension F_{p^2} = F_p[u]/(u^2 - 7)
//! - Blowup factor B = 8 (Reed-Solomon rate rho = 1/8, coset shift g = 7)
//! - Zero-Knowledge blinding: per-column polynomial blind r_j*(X^N - 1) + 32-byte Merkle leaf salt
//! - Queries Q = 32 + 16-bit Proof-of-Work grinding => >112 bits conjectured STARK soundness
//! - Zero trusted setup, post-quantum hash-based security (FIPS 180-4 SHA-256).

use crate::air::{
    eval_composition_ood_fp2, eval_constraints_fp, ExecutionTrace, PublicStatement, COL_COST,
    COL_CUM_SPEND, NUM_COLS, NUM_COMPOSITION_CHUNKS, NUM_CONSTRAINTS,
};
use crate::ext::Fp2;
use crate::field::Fp;
use crate::ntt::{coset_intt_fp2, coset_lde_fp, coset_lde_fp2, intt_fp};
use crate::sha256::{hash_leaf, BlindingRng, Digest, MerkleTree, Transcript};

pub const BLOWUP_FACTOR: usize = 8;
pub const NUM_QUERIES: usize = 32;
pub const POW_BITS: u32 = 16;

#[derive(Clone, Debug)]
pub struct TraceQueryOpening {
    pub index: usize,
    pub trace_row: [Fp; NUM_COLS],
    pub trace_salt: Digest,
    pub trace_path: Vec<Digest>,
    pub comp_row: [Fp2; NUM_COMPOSITION_CHUNKS],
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

fn hash_trace_row(row: &[Fp; NUM_COLS], salt: &Digest) -> Digest {
    let mut buf = Vec::with_capacity(NUM_COLS * 8 + 32);
    for &v in row {
        buf.extend_from_slice(&v.as_u64().to_le_bytes());
    }
    buf.extend_from_slice(salt);
    hash_leaf(&buf)
}

fn hash_comp_row(row: &[Fp2; NUM_COMPOSITION_CHUNKS], salt: &Digest) -> Digest {
    let mut buf = Vec::with_capacity(NUM_COMPOSITION_CHUNKS * 16 + 32);
    for &v in row {
        buf.extend_from_slice(&v.c0.as_u64().to_le_bytes());
        buf.extend_from_slice(&v.c1.as_u64().to_le_bytes());
    }
    buf.extend_from_slice(salt);
    hash_leaf(&buf)
}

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

fn init_transcript(stmt: &PublicStatement) -> Transcript {
    let mut tr = Transcript::new(b"AGENTIC-TRAJECTORY-STARK-GOLDILOCKS-V1");
    tr.absorb_u64(b"trace_len", stmt.trace_len as u64);
    tr.absorb_u64(b"budget_cap", stmt.budget_cap);
    tr.absorb_u64(b"policy_id", stmt.policy_id);
    tr.absorb_u64(b"blowup", BLOWUP_FACTOR as u64);
    tr.absorb_u64(b"queries", NUM_QUERIES as u64);
    tr.absorb_u64(b"pow_bits", POW_BITS as u64);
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
    if trace.trace_len != statement.trace_len || trace.cols.len() != NUM_COLS {
        return Err("trace dimensions mismatch public statement".to_string());
    }

    let n = statement.trace_len;
    let log_n = n.trailing_zeros();
    let lde_size = n * BLOWUP_FACTOR;
    let log_lde = lde_size.trailing_zeros();
    let shift = Fp::COSET_GEN;

    let mut rng = BlindingRng::from_seed(blinding_seed);
    let mut transcript = init_transcript(&statement);

    // 1. Interpolate every trace column and apply exact degree-N ZK blinding: T~(X) = T(X) + r*(X^N - 1)
    let mut blind_polys: Vec<Vec<Fp>> = Vec::with_capacity(NUM_COLS);
    let mut trace_lde: Vec<Vec<Fp>> = Vec::with_capacity(NUM_COLS);
    for col_vals in &trace.cols {
        let mut coeffs = col_vals.clone();
        intt_fp(&mut coeffs);
        let r = rng.next_fp();
        let mut blinded = Vec::with_capacity(n + 1);
        blinded.push(coeffs[0] - r);
        blinded.extend_from_slice(&coeffs[1..]);
        blinded.push(r);
        let lde = coset_lde_fp(&blinded, lde_size, shift);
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

    // Precompute coset domain points x_i = shift * w_lde^i and Z_H(x_i)^-1 (8 repeating values!)
    let w_trace = Fp::root_of_unity(log_n);
    let last_domain_x = w_trace.pow((n - 1) as u64);
    let w_lde = Fp::root_of_unity(log_lde);

    let mut lde_x = Vec::with_capacity(lde_size);
    let mut cur_x = shift;
    for _ in 0..lde_size {
        lde_x.push(cur_x);
        cur_x *= w_lde;
    }

    let mut zh_inv_mod8 = [Fp::ZERO; BLOWUP_FACTOR];
    for r in 0..BLOWUP_FACTOR {
        let zh = lde_x[r].pow(n as u64) - Fp::ONE;
        zh_inv_mod8[r] = zh.inv();
    }

    // 4. Evaluate combined AIR composition quotient Q(X) on the coset LDE
    let cap_fp = Fp::from_u64(statement.budget_cap);
    let mut q_evals = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let mut row = [Fp::ZERO; NUM_COLS];
        for c in 0..NUM_COLS {
            row[c] = trace_lde[c][i];
        }
        let next_idx = (i + BLOWUP_FACTOR) & (lde_size - 1);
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
        let q_dom = dom_num.mul_base(zh_inv_mod8[i & (BLOWUP_FACTOR - 1)]);
        let q_bnd = bnd_num.mul_base((lde_x[i] - Fp::ONE).inv());
        q_evals.push(q_dom + q_bnd);
    }

    // Interpolate Q(X) from coset LDE and split into 4 degree-(< N) chunks Q_0..Q_3
    let q_coeffs = coset_intt_fp2(&q_evals, shift);
    let max_comp_deg = NUM_COMPOSITION_CHUNKS * n;
    if !allow_unsound_prover {
        for (idx, &coeff) in q_coeffs.iter().enumerate().skip(max_comp_deg) {
            if coeff != Fp2::ZERO {
                return Err(format!(
                    "AIR constraint violation detected: non-zero high-degree quotient coeff at degree {}",
                    idx
                ));
            }
        }
    }

    let mut comp_chunks_coeffs: Vec<Vec<Fp2>> = Vec::with_capacity(NUM_COMPOSITION_CHUNKS);
    let mut comp_chunks_lde: Vec<Vec<Fp2>> = Vec::with_capacity(NUM_COMPOSITION_CHUNKS);
    for k in 0..NUM_COMPOSITION_CHUNKS {
        let chunk = q_coeffs[k * n..(k + 1) * n].to_vec();
        let lde = coset_lde_fp2(&chunk, lde_size, shift);
        comp_chunks_coeffs.push(chunk);
        comp_chunks_lde.push(lde);
    }

    // 5. Commit to salted Composition LDE Merkle Tree
    let mut comp_salts: Vec<Digest> = Vec::with_capacity(lde_size);
    let mut comp_leaves: Vec<Digest> = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let mut crow = [Fp2::ZERO; NUM_COMPOSITION_CHUNKS];
        for (slot, chunk_lde) in crow.iter_mut().zip(comp_chunks_lde.iter()) {
            *slot = chunk_lde[i];
        }
        let salt = rng.next_bytes32();
        comp_leaves.push(hash_comp_row(&crow, &salt));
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
        let mut acc = Fp2::ZERO;
        for &coeff in comp_chunks_coeffs[k].iter().rev() {
            acc = acc * z + coeff;
        }
        ood_comp_z[k] = acc;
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

    // 7. Build DEEP Combined Quotient Polynomial f_0(x) of degree <= N - 1 on D_LDE
    let deep_gamma = transcript.challenge_fp2(b"deep_gamma");
    let dw = deep_weights(deep_gamma);

    let mut f_layer: Vec<Fp2> = Vec::with_capacity(lde_size);
    for i in 0..lde_size {
        let x2 = Fp2::from_base(lde_x[i]);
        let inv_xz = (x2 - z).inv();
        let inv_xzw = (x2 - zw).inv();

        let mut num_z = Fp2::ZERO;
        for c in 0..NUM_COLS {
            num_z += dw[c] * (Fp2::from_base(trace_lde[c][i]) - ood_trace_z[c]);
        }
        for k in 0..NUM_COMPOSITION_CHUNKS {
            num_z += dw[NUM_COLS + 2 + k] * (comp_chunks_lde[k][i] - ood_comp_z[k]);
        }

        let num_zw = dw[NUM_COLS] * (Fp2::from_base(trace_lde[COL_CUM_SPEND][i]) - ood_spend_zw)
            + dw[NUM_COLS + 1] * (Fp2::from_base(trace_lde[COL_COST][i]) - ood_cost_zw);

        f_layer.push(num_z * inv_xz + num_zw * inv_xzw);
    }

    // 8. Multi-Round FRI Commit Phase (log2(N) folding rounds down to constant polynomial)
    let mut fri_layer_evals: Vec<Vec<Fp2>> = Vec::with_capacity(log_n as usize);
    let mut fri_trees: Vec<MerkleTree> = Vec::with_capacity(log_n as usize);
    let mut fri_roots: Vec<Digest> = Vec::with_capacity(log_n as usize);

    let inv_two = Fp::TWO.inv();
    let mut cur_shift = shift;
    let mut cur_w = w_lde;

    for _round in 0..log_n {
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

        let mut next_layer = Vec::with_capacity(half);
        let mut x_lo = cur_shift;
        for lo in 0..half {
            let y0 = f_layer[lo];
            let y1 = f_layer[lo + half];
            let even = (y0 + y1).mul_base(inv_two);
            let odd = (y0 - y1).mul_base((Fp::TWO * x_lo).inv());
            next_layer.push(even + beta * odd);
            x_lo *= cur_w;
        }

        fri_layer_evals.push(f_layer);
        fri_trees.push(tree);
        fri_roots.push(root);
        f_layer = next_layer;
        cur_shift = cur_shift.square();
        cur_w = cur_w.square();
    }

    let fri_final_constant = f_layer[0];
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
            comp_salt: comp_salts[idx0],
            comp_path: comp_tree.prove(idx0),
        };

        let mut fri_layers = Vec::with_capacity(log_n as usize);
        let mut cur_idx = idx0;
        let mut cur_m = lde_size;
        for r in 0..(log_n as usize) {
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

/// Public Verifier: cryptographically checks a `StarkProof` against `statement` in < 2 ms
/// without ever seeing any private agent prompt, cost, or trace step.
pub fn verify(proof: &StarkProof) -> Result<(), String> {
    proof.statement.validate().map_err(|e| e.to_string())?;
    let n = proof.statement.trace_len;
    let log_n = n.trailing_zeros() as usize;
    let lde_size = n * BLOWUP_FACTOR;
    let log_lde = lde_size.trailing_zeros();

    if proof.fri_roots.len() != log_n {
        return Err(format!(
            "FRI root count mismatch: expected {}, got {}",
            log_n,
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
    let mut transcript = init_transcript(&proof.statement);
    transcript.absorb_digest(b"trace_root", &proof.trace_root);
    let alpha = transcript.challenge_fp2(b"air_alpha");
    let a_pows = alpha_powers(alpha);

    transcript.absorb_digest(b"comp_root", &proof.comp_root);
    let mut z = transcript.challenge_fp2(b"deep_z");
    if z.c1 == Fp::ZERO {
        z.c1 = Fp::ONE;
    }

    // 2. Verify DEEP-ALI Out-of-Domain Algebraic Identity at z
    let w_trace = Fp::root_of_unity(log_n as u32);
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

    let z_n = z.pow(n as u64);
    let mut rhs = Fp2::ZERO;
    let mut z_pow = Fp2::ONE;
    for &c_val in &proof.ood_comp_z {
        rhs += c_val * z_pow;
        z_pow *= z_n;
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

    let deep_gamma = transcript.challenge_fp2(b"deep_gamma");
    let dw = deep_weights(deep_gamma);

    let mut fri_betas = Vec::with_capacity(log_n);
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

    // 5. Verify all 32 Merkle openings, DEEP quotients, and FRI folding chains
    let shift = Fp::COSET_GEN;
    let w_lde = Fp::root_of_unity(log_lde);
    let inv_two = Fp::TWO.inv();

    for (q_idx, (qp, &exp_idx)) in proof.queries.iter().zip(expected_indices.iter()).enumerate() {
        if qp.opening.index != exp_idx {
            return Err(format!("Query {}: index mismatch", q_idx));
        }
        if qp.opening.trace_path.len() != log_lde as usize
            || qp.opening.comp_path.len() != log_lde as usize
        {
            return Err(format!("Query {}: invalid Merkle path depth", q_idx));
        }
        if qp.fri_layers.len() != log_n {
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
        let comp_leaf = hash_comp_row(&qp.opening.comp_row, &qp.opening.comp_salt);
        if !MerkleTree::verify(&proof.comp_root, exp_idx, &comp_leaf, &qp.opening.comp_path) {
            return Err(format!(
                "Query {}: Composition Merkle proof invalid",
                q_idx
            ));
        }

        // Recompute DEEP quotient f_0(x) at queried coset point
        let x0 = shift * w_lde.pow(exp_idx as u64);
        let x0_ext = Fp2::from_base(x0);
        let inv_xz = (x0_ext - z).inv();
        let inv_xzw = (x0_ext - zw).inv();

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
        let mut expected_val = num_z * inv_xz + num_zw * inv_xzw;

        // Walk all log2(N) FRI layers verifying paired Merkle leaves & folding consistency
        let mut cur_idx = exp_idx;
        let mut cur_m = lde_size;
        let mut cur_shift = shift;
        let mut cur_w = w_lde;

        for r in 0..log_n {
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

            let x_lo = cur_shift * cur_w.pow(lo as u64);
            let even = (layer.pair_left + layer.pair_right).mul_base(inv_two);
            let odd = (layer.pair_left - layer.pair_right).mul_base((Fp::TWO * x_lo).inv());
            expected_val = even + fri_betas[r] * odd;

            cur_idx = lo;
            cur_m = half;
            cur_shift = cur_shift.square();
            cur_w = cur_w.square();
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
// Deterministic Binary Proof Codec (`ZKTR` v1 wire format)
// ============================================================================

impl StarkProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 * 1024);
        out.extend_from_slice(b"ZKTR");
        out.extend_from_slice(&1u32.to_le_bytes());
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
        if ver != 1 {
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
                *slot = Fp::from_u64(r.u64()?);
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
    fn fp2(&mut self) -> Result<Fp2, String> {
        let c0 = Fp::from_u64(self.u64()?);
        let c1 = Fp::from_u64(self.u64()?);
        Ok(Fp2::new(c0, c1))
    }
}
