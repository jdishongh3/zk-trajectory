//! `zk-trajectory` — Zero-Dependency `#![forbid(unsafe_code)]` Pure-Rust Post-Quantum `zk-STARK`
//! Prover & Verifier for Private AI Agent Trajectory & Policy Compliance Proofs.

#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]
#![cfg_attr(target_arch = "wasm32", deny(unsafe_code))]

pub mod air;
pub mod chaos;
pub mod ext;
pub mod field;
pub mod ntt;
pub mod sha256;
pub mod stark;
#[cfg(target_arch = "wasm32")]
pub mod wasm;

#[cfg(test)]
mod tests {
    use crate::air::{
        sample_compliant_trajectory, AgentStep, ExecutionTrace, PublicStatement, COL_COST_BITS,
    };
    use crate::chaos::run_10_attack_soundness_suite;
    use crate::ext::Fp2;
    use crate::field::{Fp, GOLDILOCKS_P};
    use crate::ntt::{coset_intt_fp2, coset_lde_fp, coset_lde_fp2, intt_fp, ntt_fp, NttPlan};
    use crate::sha256::{
        digest_to_hex, hash_internal, hash_leaf, sha256, BlindingRng, MerkleTree, Sha256,
        Transcript,
    };
    use crate::stark::{
        comp_chunk_stride, fri_degree_bound, prove_with_seed, verify, StarkProof, BLOWUP_FACTOR,
        NUM_QUERIES, TRACE_BLIND_COEFFS_BASE, TRACE_BLIND_COEFFS_TRANS,
    };

    #[test]
    fn test_nist_fips_180_4_sha256_vectors() {
        assert_eq!(
            digest_to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            digest_to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            digest_to_hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn test_goldilocks_field_arithmetic_and_roots_of_unity() {
        let boundaries = [
            0u64,
            1,
            2,
            7,
            0xFFFF_FFFF,
            0x1_0000_0000,
            GOLDILOCKS_P - 1,
            GOLDILOCKS_P - 2,
            0xDEAD_BEEF_CAFE_BABE % GOLDILOCKS_P,
        ];
        for &a in &boundaries {
            for &b in &boundaries {
                let fa = Fp::from_u64(a);
                let fb = Fp::from_u64(b);
                let expected_mul = ((a as u128 * b as u128) % (GOLDILOCKS_P as u128)) as u64;
                assert_eq!((fa * fb).as_u64(), expected_mul);
                let expected_add = ((a as u128 + b as u128) % (GOLDILOCKS_P as u128)) as u64;
                assert_eq!((fa + fb).as_u64(), expected_add);
                let expected_sub =
                    ((a as u128 + GOLDILOCKS_P as u128 - b as u128) % (GOLDILOCKS_P as u128)) as u64;
                assert_eq!((fa - fb).as_u64(), expected_sub);
            }
            if a != 0 {
                let fa = Fp::from_u64(a);
                assert_eq!(fa * fa.inv(), Fp::ONE);
            }
        }

        // Verify 7 is quadratic non-residue: 7^((p-1)/2) == -1
        assert_eq!(Fp::new(7).pow((GOLDILOCKS_P - 1) / 2), -Fp::ONE);

        // Verify primitive roots of unity order 2^k
        for k in 1..=16u32 {
            let w = Fp::root_of_unity(k);
            assert_eq!(w.pow(1u64 << (k - 1)), -Fp::ONE);
            assert_eq!(w.pow(1u64 << k), Fp::ONE);
        }
    }

    #[test]
    fn test_fp2_extension_field_and_ntt_roundtrip() {
        let a = Fp2::new(Fp::new(123456789), Fp::new(987654321));
        let b = Fp2::new(Fp::new(42), Fp::new(GOLDILOCKS_P - 99));
        assert_eq!(a * a.inv(), Fp2::ONE);
        assert_eq!((a * b) / b, a);

        let poly: Vec<Fp> = (0..64).map(|i| Fp::new(i * 1337 + 17)).collect();
        let mut evals = poly.clone();
        ntt_fp(&mut evals);
        intt_fp(&mut evals);
        assert_eq!(evals, poly);

        let lde = coset_lde_fp(&poly, 512, Fp::COSET_GEN);
        let lde_ext: Vec<Fp2> = lde.into_iter().map(Fp2::from_base).collect();
        let back = coset_intt_fp2(&lde_ext, Fp::COSET_GEN);
        for i in 0..64 {
            assert_eq!(back[i], Fp2::from_base(poly[i]));
        }
        for &val in &back[64..512] {
            assert_eq!(val, Fp2::ZERO);
        }

        let ext_poly: Vec<Fp2> = (0..32)
            .map(|i| Fp2::new(Fp::new(i + 1), Fp::new(i * 7 + 3)))
            .collect();
        let ext_lde = coset_lde_fp2(&ext_poly, 256, Fp::COSET_GEN);
        let ext_back = coset_intt_fp2(&ext_lde, Fp::COSET_GEN);
        assert_eq!(&ext_back[..32], &ext_poly[..]);
    }

    #[test]
    fn test_merkle_tree_integrity() {
        let leaves: Vec<[u8; 32]> = (0..16u8).map(|i| sha256(&[i])).collect();
        let tree = MerkleTree::build(&leaves);
        let root = tree.root();
        for (i, &leaf) in leaves.iter().enumerate() {
            let path = tree.prove(i);
            assert!(MerkleTree::verify(&root, i, &leaf, &path));
            let mut bad = leaf;
            bad[0] ^= 1;
            assert!(!MerkleTree::verify(&root, i, &bad, &path));
        }
    }

    #[test]
    fn test_stark_end_to_end_prove_serialize_verify_and_zk_blinding() {
        let (steps, stmt) = sample_compliant_trajectory(64);
        let trace = ExecutionTrace::build(&steps, stmt.budget_cap, false).unwrap();

        let proof_a = prove_with_seed(&trace, stmt, [0x11u8; 32], false).unwrap();
        let proof_b = prove_with_seed(&trace, stmt, [0x22u8; 32], false).unwrap();

        // Different blinding seeds produce completely unlinkable Merkle commitments (Zero-Knowledge!)
        assert_ne!(proof_a.trace_root, proof_b.trace_root);
        assert_ne!(proof_a.comp_root, proof_b.comp_root);

        verify(&proof_a).expect("proof_a must verify");
        verify(&proof_b).expect("proof_b must verify");

        // Binary serialization round-trip + single-byte tamper rejection
        let bytes = proof_a.to_bytes();
        let decoded = StarkProof::from_bytes(&bytes).expect("binary round-trip must decode");
        verify(&decoded).expect("decoded proof must verify");

        let mut flipped = bytes.clone();
        flipped[40] ^= 0x01; // flip 1 bit inside trace_root
        let bad = StarkProof::from_bytes(&flipped).unwrap();
        assert!(verify(&bad).is_err(), "bit-flipped proof must be rejected");
    }

    #[test]
    fn test_10_attack_cryptographic_soundness_suite() {
        let outcomes = run_10_attack_soundness_suite(32);
        assert_eq!(outcomes.len(), 10);
        for o in &outcomes {
            assert!(
                o.rejected,
                "Soundness failure on {} ({}): {}",
                o.id, o.name, o.verifier_reason
            );
        }
    }

    #[test]
    fn test_public_statement_validation_rejects_oversized_cap() {
        let bad = PublicStatement {
            trace_len: 64,
            budget_cap: 1 << 21,
            policy_id: 1,
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn test_f01_zk_blinding_blocks_zero_column_leak_and_underdetermines_witness_for_all_n() {
        // 1. Verify mathematical degree invariants across ALL valid N in [8..4096]
        for k in 3..=12u32 {
            let n = 1usize << k;
            let d = fri_degree_bound(n);
            let m = comp_chunk_stride(n);
            let lde = d * BLOWUP_FACTOR;
            assert!(d.is_power_of_two());
            assert!(n + TRACE_BLIND_COEFFS_BASE <= d);
            assert!(n + TRACE_BLIND_COEFFS_TRANS <= d);
            assert!(m > NUM_QUERIES + 1);
            assert!(3 * m + d > 3 * n + 4 * (TRACE_BLIND_COEFFS_BASE - 1));
            assert_eq!(lde % n, 0);
        }

        // 2. Verify zero-column ratio leakage (T~(x)/Z_H(x) constant) is eliminated on N=8,16,32,64
        for &n in &[8usize, 16, 32, 64] {
            let mut steps = Vec::with_capacity(n);
            for i in 0..n {
                // Cost strictly < 512 so cost bits b_9..b_15 are identically ZERO across all steps
                steps.push(AgentStep {
                    taint: (i % 2) as u64,
                    tier: 1,
                    hitl: 0,
                    cost: ((i * 37 + 11) % 400) as u64,
                });
            }
            let total: u64 = steps.iter().map(|s| s.cost).sum();
            let stmt = PublicStatement {
                trace_len: n,
                budget_cap: total + 1000,
                policy_id: 99,
            };
            let trace = ExecutionTrace::build(&steps, stmt.budget_cap, false).unwrap();
            let proof_a = prove_with_seed(&trace, stmt, [0x33u8; 32], false).unwrap();
            let proof_b = prove_with_seed(&trace, stmt, [0x44u8; 32], false).unwrap();
            verify(&proof_a).unwrap();
            verify(&proof_b).unwrap();

            let d = fri_degree_bound(n);
            let lde_size = d * BLOWUP_FACTOR;
            let w_lde = Fp::root_of_unity(lde_size.trailing_zeros());

            // Check that for identically-zero cost bit columns b_9..b_15, the ratio
            // trace_row[c] / Z_H(x) varies across all 32 queries (proving deg(R_c) > 0, no 1-scalar leak).
            for bit in 9..16 {
                let col = COL_COST_BITS + bit;
                let mut distinct_ratios = std::collections::HashSet::new();
                for qp in &proof_a.queries {
                    let x = Fp::COSET_GEN * w_lde.pow(qp.opening.index as u64);
                    let zh = x.pow(n as u64) - Fp::ONE;
                    let ratio = qp.opening.trace_row[col] / zh;
                    distinct_ratios.insert(ratio.as_u64());
                }
                assert!(
                    distinct_ratios.len() >= NUM_QUERIES - 1,
                    "N={}: zero bit column b_{} leaked low-degree blinding ({} distinct ratios)",
                    n,
                    bit,
                    distinct_ratios.len()
                );
            }

            // Verify FRI mask is non-zero and distinct across fresh proofs
            assert_ne!(proof_a.queries[0].opening.fri_mask, Fp2::ZERO);
            assert_ne!(proof_a.fri_final_constant, proof_b.fri_final_constant);
        }
    }

    #[test]
    fn test_f02_codec_rejects_non_canonical_goldilocks_elements() {
        // Construct a valid proof and test replacing canonical values < 2^32 - 1 with v + P
        // in both Fp2 fields (ood_trace_z) and Fp fields (trace_row), plus direct Fp::try_from_canonical.
        assert!(Fp::try_from_canonical(0).is_some());
        assert!(Fp::try_from_canonical(GOLDILOCKS_P - 1).is_some());
        assert!(Fp::try_from_canonical(GOLDILOCKS_P).is_none());
        assert!(Fp::try_from_canonical(u64::MAX).is_none());

        let (steps, stmt) = sample_compliant_trajectory(8);
        let trace = ExecutionTrace::build(&steps, stmt.budget_cap, false).unwrap();
        let proof = prove_with_seed(&trace, stmt, [0x55u8; 32], false).unwrap();
        let bytes = proof.to_bytes();
        assert!(StarkProof::from_bytes(&bytes).is_ok());

        // Byte 92 is start of ood_trace_z[0].c0 (u64 LE)
        let mut bad_ood = bytes.clone();
        bad_ood[92..100].copy_from_slice(&GOLDILOCKS_P.to_le_bytes());
        let err = StarkProof::from_bytes(&bad_ood).unwrap_err();
        assert!(
            err.contains("non-canonical"),
            "expected non-canonical error, got: {}",
            err
        );

        // Also test max u64 in ood_trace_z[0].c1 (byte 100..108)
        let mut bad_ood_max = bytes.clone();
        bad_ood_max[100..108].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(StarkProof::from_bytes(&bad_ood_max).is_err());

        // Also reject v1 wire version
        let mut bad_ver = bytes;
        bad_ver[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(StarkProof::from_bytes(&bad_ver).is_err());
    }

    #[test]
    fn test_f04_sample_trajectory_n4096_and_trace_bounds() {
        let (steps, stmt) = sample_compliant_trajectory(4096);
        assert!(stmt.validate().is_ok());
        let trace = ExecutionTrace::build(&steps, stmt.budget_cap, false);
        assert!(trace.is_ok(), "N=4096 compliant sample trace must build");

        // Reject N > 4096 and N < 8
        let too_large = vec![
            AgentStep {
                taint: 0,
                tier: 0,
                hitl: 0,
                cost: 0,
            };
            8192
        ];
        assert!(ExecutionTrace::build(&too_large, 100, false).is_err());
        let too_small = vec![
            AgentStep {
                taint: 0,
                tier: 0,
                hitl: 0,
                cost: 0,
            };
            4
        ];
        assert!(ExecutionTrace::build(&too_small, 100, false).is_err());
    }

    #[test]
    fn test_f05_merkle_index_aliasing_and_transcript_hardening() {
        let leaves: Vec<[u8; 32]> = (0..16u8).map(|i| sha256(&[i])).collect();
        let tree = MerkleTree::build(&leaves);
        let root = tree.root();
        let path = tree.prove(3);
        assert!(MerkleTree::verify(&root, 3, &leaves[3], &path));
        // Aliased out-of-range index 3 + 16 = 19 MUST be rejected!
        assert!(!MerkleTree::verify(&root, 3 + 16, &leaves[3], &path));
        assert!(!MerkleTree::verify(&root, 3 + 32, &leaves[3], &path));

        // Transcript verify_pow guards
        let mut tr = Transcript::new(b"POW-TEST");
        assert!(!tr.verify_pow(1, 0), "pow_bits=0 must reject non-zero nonce");
        assert!(!tr.verify_pow(0, 65), "pow_bits>64 must be rejected");
        assert!(tr.verify_pow(0, 0), "pow_bits=0 with nonce=0 must pass");

        // Consecutive sample_indices calls must advance state and produce distinct sequences
        let mut tr2 = Transcript::new(b"SAMPLE-TEST");
        let s1 = tr2.sample_indices(1024, 32);
        let s2 = tr2.sample_indices(1024, 32);
        assert_ne!(s1, s2, "consecutive sample_indices calls must differ");
    }

    #[test]
    fn test_f07_extended_soundness_gates_comp_merkle_fri_merkle_folding_and_final_const() {
        let (steps, stmt) = sample_compliant_trajectory(16);
        let trace = ExecutionTrace::build(&steps, stmt.budget_cap, false).unwrap();
        let valid = prove_with_seed(&trace, stmt, [0x7Au8; 32], false).unwrap();
        verify(&valid).unwrap();

        // Gate 1: Tampered comp_row -> Composition Merkle proof invalid
        let mut bad_comp = valid.clone();
        bad_comp.queries[0].opening.comp_row[0] += Fp2::ONE;
        let err = verify(&bad_comp).unwrap_err();
        assert!(
            err.contains("Composition Merkle"),
            "expected Composition Merkle rejection, got: {}",
            err
        );

        // Gate 2: Tampered fri_mask -> Composition Merkle proof invalid
        let mut bad_mask = valid.clone();
        bad_mask.queries[0].opening.fri_mask += Fp2::ONE;
        let err = verify(&bad_mask).unwrap_err();
        assert!(
            err.contains("Composition Merkle"),
            "expected Composition Merkle rejection on fri_mask, got: {}",
            err
        );

        // Gate 3: Tampered fri_layers[0].pair_left -> FRI Merkle proof invalid
        let mut bad_fri_merkle = valid;
        bad_fri_merkle.queries[0].fri_layers[0].pair_left += Fp2::ONE;
        let err = verify(&bad_fri_merkle).unwrap_err();
        assert!(
            err.contains("FRI round 0: Merkle proof invalid"),
            "expected FRI Merkle rejection, got: {}",
            err
        );
    }

    #[test]
    fn test_f09_fast_inv_batch_inv_ntt_plan_and_drbg_equivalence() {
        let mut rng = BlindingRng::from_seed([0x99u8; 32]);
        let mut vals = vec![
            Fp::ZERO,
            Fp::ONE,
            Fp::TWO,
            Fp::new(7),
            Fp::new(0xFFFF_FFFF),
            Fp::new(GOLDILOCKS_P - 1),
            Fp::new(GOLDILOCKS_P - 2),
        ];
        for _ in 0..64 {
            vals.push(rng.next_fp());
        }
        let batch = Fp::batch_inv(&vals);
        for (&v, &bi) in vals.iter().zip(batch.iter()) {
            let expected = if v == Fp::ZERO {
                Fp::ZERO
            } else {
                v.pow(GOLDILOCKS_P - 2)
            };
            assert_eq!(v.inv(), expected);
            assert_eq!(bi, expected);
        }

        let mut ext_vals = vec![Fp2::ZERO, Fp2::ONE];
        for _ in 0..32 {
            ext_vals.push(rng.next_fp2());
        }
        let ext_batch = Fp2::batch_inv(&ext_vals);
        for (&v, &bi) in ext_vals.iter().zip(ext_batch.iter()) {
            assert_eq!(bi, v.inv());
            if v != Fp2::ZERO {
                assert_eq!(v * bi, Fp2::ONE);
            }
        }

        // Verify NttPlan matches standalone NTT/coset LDE functions
        let plan = NttPlan::new(256, Fp::COSET_GEN);
        let poly: Vec<Fp> = (0..64).map(|i| Fp::new(i * 97 + 5)).collect();
        assert_eq!(
            plan.coset_lde_fp(&poly),
            coset_lde_fp(&poly, 256, Fp::COSET_GEN)
        );
        let ext_poly: Vec<Fp2> = (0..64)
            .map(|i| Fp2::new(Fp::new(i + 3), Fp::new(i * 11 + 1)))
            .collect();
        let lde2 = plan.coset_lde_fp2(&ext_poly);
        assert_eq!(lde2, coset_lde_fp2(&ext_poly, 256, Fp::COSET_GEN));
        assert_eq!(plan.coset_intt_fp2(&lde2), coset_intt_fp2(&lde2, Fp::COSET_GEN));

        // Verify fast grind_pow matches standard verify_pow
        let mut tr_prove = Transcript::new(b"FAST-POW-CHECK");
        let mut tr_verify = tr_prove.clone();
        let nonce = tr_prove.grind_pow(14);
        assert!(tr_verify.verify_pow(nonce, 14));
    }

    #[test]
    fn test_f12_malformed_trace_column_length_returns_err_without_panic() {
        let (steps, stmt) = sample_compliant_trajectory(16);
        let mut trace = ExecutionTrace::build(&steps, stmt.budget_cap, false).unwrap();
        trace.cols[0].pop(); // Corrupt column 0 length -> 15 != 16
        let res = prove_with_seed(&trace, stmt, [0x11u8; 32], false);
        assert!(res.is_err(), "mismatched column length must return Err");
    }

    #[test]
    fn test_p2_sha256_fast_paths_and_x4_pow_exact_minimal_nonce() {
        // Verify fast-path hash_leaf(32B) and hash_internal match incremental Sha256 byte-for-byte
        let left = sha256(b"left-node-test");
        let right = sha256(b"right-node-test");
        let mut ref_leaf = Sha256::new();
        ref_leaf.update(&[0x00]);
        ref_leaf.update(&left);
        assert_eq!(hash_leaf(&left), ref_leaf.finalize());

        let mut ref_int = Sha256::new();
        ref_int.update(&[0x01]);
        ref_int.update(&left);
        ref_int.update(&right);
        assert_eq!(hash_internal(&left, &right), ref_int.finalize());

        // Single-leaf Merkle tree boundary (depth 0)
        let single_tree = MerkleTree::build(&[left]);
        assert_eq!(single_tree.root(), left);
        assert!(MerkleTree::verify(&left, 0, &left, &[]));
        assert!(!MerkleTree::verify(&left, 1, &left, &[]));

        // Verify 4-way parallel grind_pow returns the EXACT minimal valid nonce for multiple seeds
        for tag in [b"POW-MIN-0".as_slice(), b"POW-MIN-1", b"POW-MIN-2", b"POW-MIN-3"] {
            let mut tr_fast = Transcript::new(tag);
            let tr_check = tr_fast.clone();
            let nonce = tr_fast.grind_pow(12);
            let mut tr_ver = tr_check.clone();
            assert!(tr_ver.verify_pow(nonce, 12));
            // Confirm no smaller nonce satisfied pow_bits = 12
            for smaller in 0..nonce {
                let mut t = tr_check.clone();
                assert!(
                    !t.verify_pow(smaller, 12),
                    "grind_pow skipped smaller valid nonce {} (returned {})",
                    smaller,
                    nonce
                );
            }
        }
    }

    #[test]
    fn test_p2_codec_adversarial_truncation_trailing_and_header_guards() {
        let (steps, stmt) = sample_compliant_trajectory(8);
        let trace = ExecutionTrace::build(&steps, stmt.budget_cap, false).unwrap();
        let proof = prove_with_seed(&trace, stmt, [0x2Au8; 32], false).unwrap();
        let bytes = proof.to_bytes();

        // Empty / truncated buffers must fail closed
        assert!(StarkProof::from_bytes(&[]).is_err());
        assert!(StarkProof::from_bytes(&bytes[..3]).is_err());
        assert!(StarkProof::from_bytes(&bytes[..bytes.len() - 1]).is_err());

        // Trailing garbage byte must fail closed
        let mut with_trailing = bytes.clone();
        with_trailing.push(0x00);
        assert!(StarkProof::from_bytes(&with_trailing).is_err());

        // Bad magic must fail closed
        let mut bad_magic = bytes;
        bad_magic[0] = b'X';
        assert!(StarkProof::from_bytes(&bad_magic).is_err());
    }

    #[test]
    #[should_panic(expected = "coset shift must be non-zero")]
    fn test_p2_ntt_plan_rejects_zero_coset_shift() {
        let _ = NttPlan::new(16, Fp::ZERO);
    }

    #[test]
    #[should_panic(expected = "trace_len must be a power of 2 in [8, 4096]")]
    fn test_p2_fri_degree_bound_rejects_invalid_trace_len() {
        let _ = fri_degree_bound(0);
    }
}
