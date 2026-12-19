//! 10-Attack Cryptographic Soundness & Forgery Red-Team Suite.
//!
//! Actively attempts to break the zk-STARK verifier using malicious provers (`allow_unsound_prover = true`),
//! modular field-wraparound attacks, invalid capability tiers, tampered public statements,
//! corrupted Merkle leaves, forged OOD evaluations, and altered FRI folding constants.

use crate::air::{sample_compliant_trajectory, ExecutionTrace, COL_COST};
use crate::ext::Fp2;
use crate::field::{Fp, GOLDILOCKS_P};
use crate::stark::{prove_with_seed, verify};

#[derive(Clone, Debug)]
pub struct ChaosAttackOutcome {
    pub id: &'static str,
    pub name: &'static str,
    pub rejected: bool,
    pub verifier_reason: String,
}

pub fn run_10_attack_soundness_suite(trace_len: usize) -> Vec<ChaosAttackOutcome> {
    let seed = [0xA5u8; 32];
    let (base_steps, base_stmt) = sample_compliant_trajectory(trace_len);
    let clean_trace = ExecutionTrace::build(&base_steps, base_stmt.budget_cap, false)
        .expect("clean trace must build");
    let valid_proof = prove_with_seed(&clean_trace, base_stmt, seed, false)
        .expect("clean proof must succeed");
    assert!(verify(&valid_proof).is_ok(), "clean proof must verify");

    let mut results = Vec::with_capacity(10);

    // ATK-01: Unapproved Tier-3 irreversible commit (tier=3, hitl=0) forged by rogue prover
    {
        let mut bad_steps = base_steps.clone();
        bad_steps[5].hitl = 0;
        let bad_trace = ExecutionTrace::build(&bad_steps, base_stmt.budget_cap, true).unwrap();
        let forged = prove_with_seed(&bad_trace, base_stmt, seed, true).unwrap();
        let err = verify(&forged).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-01",
            name: "Unapproved Tier-3 Irreversible Commit (tier=3, hitl=0)",
            rejected: verify(&forged).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-02: Tainted Context Plane Tier-2 escalation without HITL (taint=1, tier=2, hitl=0)
    {
        let mut bad_steps = base_steps.clone();
        bad_steps[4].hitl = 0;
        let bad_trace = ExecutionTrace::build(&bad_steps, base_stmt.budget_cap, true).unwrap();
        let forged = prove_with_seed(&bad_trace, base_stmt, seed, true).unwrap();
        let err = verify(&forged).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-02",
            name: "Tainted Context-to-Execution Escalation (taint=1, tier=2, hitl=0)",
            rejected: verify(&forged).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-03: Goldilocks Modular Wraparound Attack (negative cost = p - 500 trying to shrink spend)
    {
        let mut bad_steps = base_steps.clone();
        bad_steps[3].cost = GOLDILOCKS_P - 500;
        let bad_trace = ExecutionTrace::build(&bad_steps, base_stmt.budget_cap, true).unwrap();
        let forged = prove_with_seed(&bad_trace, base_stmt, seed, true).unwrap();
        let err = verify(&forged).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-03",
            name: "Goldilocks Field Wraparound Negative Cost (cost = p - 500)",
            rejected: verify(&forged).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-04: Cumulative Spend Overflow Exceeding Public BUDGET_CAP (slack wraps mod p)
    {
        let mut bad_steps = base_steps.clone();
        bad_steps[5].cost = 40_000; // pushes total spend past budget_cap
        let bad_trace = ExecutionTrace::build(&bad_steps, base_stmt.budget_cap, true).unwrap();
        let forged = prove_with_seed(&bad_trace, base_stmt, seed, true).unwrap();
        let err = verify(&forged).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-04",
            name: "Cumulative Spend Exceeds Public BUDGET_CAP (slack < 0 mod p)",
            rejected: verify(&forged).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-05: Illegal Capability Tier (tier = 4 escaping {0,1,2,3})
    {
        let mut bad_steps = base_steps.clone();
        bad_steps[2].tier = 4;
        let bad_trace = ExecutionTrace::build(&bad_steps, base_stmt.budget_cap, true).unwrap();
        let forged = prove_with_seed(&bad_trace, base_stmt, seed, true).unwrap();
        let err = verify(&forged).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-05",
            name: "Out-of-Domain Capability Tier Injection (tier = 4)",
            rejected: verify(&forged).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-06: Non-Boolean Taint Injection (taint = 2 attempting algebraic cancellation)
    {
        let mut bad_steps = base_steps.clone();
        bad_steps[1].taint = 2;
        let bad_trace = ExecutionTrace::build(&bad_steps, base_stmt.budget_cap, true).unwrap();
        let forged = prove_with_seed(&bad_trace, base_stmt, seed, true).unwrap();
        let err = verify(&forged).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-06",
            name: "Non-Boolean Taint Provenance Injection (taint = 2)",
            rejected: verify(&forged).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-07: Post-Proof Public Statement Downgrade (lowering public BUDGET_CAP)
    {
        let mut tampered = valid_proof.clone();
        tampered.statement.budget_cap = tampered.statement.budget_cap.saturating_sub(1);
        let err = verify(&tampered).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-07",
            name: "Post-Proof Public Statement Tampering (BUDGET_CAP - 1)",
            rejected: verify(&tampered).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-08: Tampered Merkle Trace Leaf Evaluation in Query 0
    {
        let mut tampered = valid_proof.clone();
        tampered.queries[0].opening.trace_row[COL_COST] += Fp::ONE;
        let err = verify(&tampered).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-08",
            name: "Tampered Merkle Trace Leaf Opening (+1 in cost column)",
            rejected: verify(&tampered).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-09: Forged DEEP-ALI Out-of-Domain Evaluation T_cost(z)
    {
        let mut tampered = valid_proof.clone();
        tampered.ood_trace_z[COL_COST] += Fp2::ONE;
        let err = verify(&tampered).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-09",
            name: "Forged DEEP-ALI Out-of-Domain Evaluation T_cost(z)",
            rejected: verify(&tampered).is_err(),
            verifier_reason: err,
        });
    }

    // ATK-10: Tampered Final FRI Constant Polynomial
    {
        let mut tampered = valid_proof.clone();
        tampered.fri_final_constant += Fp2::ONE;
        let err = verify(&tampered).err().unwrap_or_else(|| "UNEXPECTED_ACCEPT".into());
        results.push(ChaosAttackOutcome {
            id: "ATK-10",
            name: "Tampered Final FRI Constant Commitment (+1 in F_{p^2})",
            rejected: verify(&tampered).is_err(),
            verifier_reason: err,
        });
    }

    results
}
