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
    use crate::air::{sample_compliant_trajectory, ExecutionTrace, PublicStatement};
    use crate::chaos::run_10_attack_soundness_suite;
    use crate::ext::Fp2;
    use crate::field::{Fp, GOLDILOCKS_P};
    use crate::ntt::{coset_intt_fp2, coset_lde_fp, coset_lde_fp2, intt_fp, ntt_fp};
    use crate::sha256::{digest_to_hex, sha256, MerkleTree};
    use crate::stark::{prove_with_seed, verify, StarkProof};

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
}
