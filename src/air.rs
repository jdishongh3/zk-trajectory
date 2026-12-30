//! Algebraic Intermediate Representation (AIR) for Zero-Knowledge AI Agent Trajectory Compliance.
//!
//! Trace Layout (`NUM_COLS = 42` columns x `N` steps, where `N` is a power of 2 >= 8):
//!   col  0     : `taint`     in {0, 1}       — Context Plane taint provenance
//!   col  1     : `tier`      in {0, 1, 2, 3} — Four-Tier Commit Ladder level
//!   col  2     : `hitl`      in {0, 1}       — Out-of-band human approval flag
//!   col  3     : `cost`      in [0, 2^16)    — Action spend / blast-radius units
//!   col  4     : `cum_spend`                 — Running cumulative spend across trajectory
//!   col  5     : `slack`     in [0, 2^20)    — Remaining budget: `cum_spend + slack == BUDGET_CAP`
//!   col  6..22 : `b_0..b_15` in {0, 1}       — 16-bit binary range proof of `cost` (blocks field wrap)
//!   col 22..42 : `s_0..s_19` in {0, 1}       — 20-bit binary range proof of `slack` (blocks overspend)
//!
//! Algebraic Constraints (`NUM_CONSTRAINTS = 46`, max degree = 4):
//!
//! 45 domain-wide constraints dividing cleanly by `Z_H(X) = X^N - 1`:
//!
//! - `0`: `taint * (taint - 1) == 0`
//! - `1`: `tier * (tier - 1) * (tier - 2) * (tier - 3) == 0`
//! - `2`: `hitl * (hitl - 1) == 0`
//! - `3`: `tier * (tier - 1) * (tier - 2) * (1 - hitl) == 0` (Tier-3 requires HITL)
//! - `4`: `taint * tier * (tier - 1) * (1 - hitl) == 0` (Tainted Tier>=2 requires HITL)
//! - `5`: `cum_spend + slack - BUDGET_CAP == 0` (Exact budget conservation)
//! - `6..22`: `b_k * (b_k - 1) == 0` (16 cost bit boolean checks)
//! - `22`: `sum(2^k * b_k) - cost == 0` (Cost binary reconstruction)
//! - `23..43`: `s_k * (s_k - 1) == 0` (20 slack bit boolean checks)
//! - `43`: `sum(2^k * s_k) - slack == 0` (Slack binary reconstruction)
//! - `44`: `(cum_spend_next - cum_spend - cost_next) * (X - w^{N-1}) == 0` (Spend transition)
//!
//! 1 initial boundary constraint dividing cleanly by `(X - 1)`:
//!
//! - `45`: `cum_spend[0] - cost[0] == 0`

use crate::ext::Fp2;
use crate::field::Fp;

pub const NUM_COLS: usize = 42;
pub const COST_BITS: usize = 16;
pub const SLACK_BITS: usize = 20;
pub const MAX_STEP_COST: u64 = (1u64 << COST_BITS) - 1;
pub const MAX_BUDGET_CAP: u64 = (1u64 << SLACK_BITS) - 1;
pub const NUM_DOMAIN_CONSTRAINTS: usize = 45;
pub const NUM_CONSTRAINTS: usize = 46;
pub const NUM_COMPOSITION_CHUNKS: usize = 4;

pub const COL_TAINT: usize = 0;
pub const COL_TIER: usize = 1;
pub const COL_HITL: usize = 2;
pub const COL_COST: usize = 3;
pub const COL_CUM_SPEND: usize = 4;
pub const COL_SLACK: usize = 5;
pub const COL_COST_BITS: usize = 6;
pub const COL_SLACK_BITS: usize = 22;

/// A single private execution step of an autonomous AI agent.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AgentStep {
    pub taint: u64,
    pub tier: u64,
    pub hitl: u64,
    pub cost: u64,
}

/// Public compliance statement shared with the verifier (contains ZERO private step details).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PublicStatement {
    pub trace_len: usize,
    pub budget_cap: u64,
    pub policy_id: u64,
}

impl PublicStatement {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.trace_len.is_power_of_two() || self.trace_len < 8 || self.trace_len > 4096 {
            return Err("trace_len must be a power of 2 in [8, 4096]");
        }
        if self.budget_cap == 0 || self.budget_cap > MAX_BUDGET_CAP {
            return Err("budget_cap must be in [1, 1_048_575]");
        }
        Ok(())
    }
}

/// Private 42-column execution trace table stored in column-major order (`cols[col][row]`).
#[derive(Clone, Debug)]
pub struct ExecutionTrace {
    pub trace_len: usize,
    pub cols: Vec<Vec<Fp>>,
}

impl ExecutionTrace {
    /// Build a complete 42-column witness trace from private agent steps and a public budget cap.
    /// Does not reject invalid steps here if `allow_invalid` is true so soundness tests can try
    /// to forge proofs for malicious trajectories.
    pub fn build(
        steps: &[AgentStep],
        budget_cap: u64,
        allow_invalid: bool,
    ) -> Result<Self, String> {
        let n = steps.len();
        if !n.is_power_of_two() || !(8..=4096).contains(&n) {
            return Err("steps.len() must be a power of 2 in [8, 4096]".to_string());
        }
        if budget_cap == 0 || budget_cap > MAX_BUDGET_CAP {
            return Err(format!("budget_cap must be in [1, {}]", MAX_BUDGET_CAP));
        }

        let mut cols = vec![vec![Fp::ZERO; n]; NUM_COLS];
        let mut running_spend = Fp::ZERO;
        let cap_fp = Fp::from_u64(budget_cap);

        for (i, st) in steps.iter().enumerate() {
            if !allow_invalid {
                if st.taint > 1 {
                    return Err(format!("step {}: taint {} not in {{0,1}}", i, st.taint));
                }
                if st.tier > 3 {
                    return Err(format!("step {}: tier {} not in {{0..3}}", i, st.tier));
                }
                if st.hitl > 1 {
                    return Err(format!("step {}: hitl {} not in {{0,1}}", i, st.hitl));
                }
                if st.tier == 3 && st.hitl != 1 {
                    return Err(format!("step {}: Tier-3 action missing HITL approval", i));
                }
                if st.taint == 1 && st.tier >= 2 && st.hitl != 1 {
                    return Err(format!(
                        "step {}: Tainted Tier-{} escalation missing HITL approval",
                        i, st.tier
                    ));
                }
                if st.cost > MAX_STEP_COST {
                    return Err(format!(
                        "step {}: cost {} exceeds 16-bit cap {}",
                        i, st.cost, MAX_STEP_COST
                    ));
                }
            }

            let cost_fp = Fp::from_u64(st.cost);
            running_spend += cost_fp;
            let slack_fp = cap_fp - running_spend;

            if !allow_invalid && slack_fp.as_u64() > MAX_BUDGET_CAP {
                return Err(format!(
                    "step {}: cumulative spend {} exceeded budget_cap {}",
                    i,
                    running_spend.as_u64(),
                    budget_cap
                ));
            }

            cols[COL_TAINT][i] = Fp::from_u64(st.taint);
            cols[COL_TIER][i] = Fp::from_u64(st.tier);
            cols[COL_HITL][i] = Fp::from_u64(st.hitl);
            cols[COL_COST][i] = cost_fp;
            cols[COL_CUM_SPEND][i] = running_spend;
            cols[COL_SLACK][i] = slack_fp;

            let cost_raw = cost_fp.as_u64();
            for b in 0..COST_BITS {
                cols[COL_COST_BITS + b][i] = Fp::from_u64((cost_raw >> b) & 1);
            }
            let slack_raw = slack_fp.as_u64();
            for b in 0..SLACK_BITS {
                cols[COL_SLACK_BITS + b][i] = Fp::from_u64((slack_raw >> b) & 1);
            }
        }

        Ok(Self { trace_len: n, cols })
    }
}

/// Evaluate all 45 domain-wide constraint numerators + 1 boundary constraint numerator at an Fp point
/// and combine them with `alpha_pows[0..46]` in F_{p^2}.
///
/// Returns `(combined_domain_num, boundary_num)` so the caller divides `combined_domain_num` by
/// `Z_H(x) = x^N - 1` and `boundary_num` by `(x - 1)`.
#[inline]
pub fn eval_constraints_fp(
    cur: &[Fp; NUM_COLS],
    next_cost: Fp,
    next_cum_spend: Fp,
    x: Fp,
    last_domain_x: Fp,
    budget_cap: Fp,
    alpha_pows: &[Fp2; NUM_CONSTRAINTS],
) -> (Fp2, Fp2) {
    let one = Fp::ONE;
    let two = Fp::TWO;
    let three = Fp::new(3);

    let taint = cur[COL_TAINT];
    let tier = cur[COL_TIER];
    let hitl = cur[COL_HITL];
    let cost = cur[COL_COST];
    let cum_spend = cur[COL_CUM_SPEND];
    let slack = cur[COL_SLACK];

    let mut dom = Fp2::ZERO;

    // 0: taint * (taint - 1)
    let c0 = taint * (taint - one);
    dom += alpha_pows[0].mul_base(c0);

    // 1: tier * (tier - 1) * (tier - 2) * (tier - 3)
    let t_m1 = tier - one;
    let t_m2 = tier - two;
    let t_m3 = tier - three;
    let c1 = tier * t_m1 * t_m2 * t_m3;
    dom += alpha_pows[1].mul_base(c1);

    // 2: hitl * (hitl - 1)
    let one_m_h = one - hitl;
    let c2 = hitl * (hitl - one);
    dom += alpha_pows[2].mul_base(c2);

    // 3: Tier-3 Irreversible Commit Gate: tier*(tier-1)*(tier-2)*(1-hitl) == 0
    let c3 = tier * t_m1 * t_m2 * one_m_h;
    dom += alpha_pows[3].mul_base(c3);

    // 4: Tainted Context Plane Escalation Gate: taint*tier*(tier-1)*(1-hitl) == 0
    let c4 = taint * tier * t_m1 * one_m_h;
    dom += alpha_pows[4].mul_base(c4);

    // 5: Budget Conservation: cum_spend + slack - BUDGET_CAP == 0
    let c5 = cum_spend + slack - budget_cap;
    dom += alpha_pows[5].mul_base(c5);

    // 6..22: 16 cost bit boolean constraints + 22: binary reconstruction
    let mut cost_sum = Fp::ZERO;
    for b in 0..COST_BITS {
        let bit = cur[COL_COST_BITS + b];
        dom += alpha_pows[6 + b].mul_base(bit * (bit - one));
        cost_sum += bit * Fp::new(1u64 << b);
    }
    dom += alpha_pows[22].mul_base(cost_sum - cost);

    // 23..43: 20 slack bit boolean constraints + 43: binary reconstruction
    let mut slack_sum = Fp::ZERO;
    for b in 0..SLACK_BITS {
        let bit = cur[COL_SLACK_BITS + b];
        dom += alpha_pows[23 + b].mul_base(bit * (bit - one));
        slack_sum += bit * Fp::new(1u64 << b);
    }
    dom += alpha_pows[43].mul_base(slack_sum - slack);

    // 44: Cumulative spend transition: (cum_spend_next - cum_spend - cost_next) * (x - w^{N-1}) == 0
    let c44 = (next_cum_spend - cum_spend - next_cost) * (x - last_domain_x);
    dom += alpha_pows[44].mul_base(c44);

    // 45: Initial boundary at x = 1: cum_spend[0] - cost[0] == 0
    let bnd = alpha_pows[45].mul_base(cum_spend - cost);

    (dom, bnd)
}

/// Evaluate the exact same 46 AIR constraints at an out-of-domain point `z` in F_{p^2}
/// (used by the verifier to check the DEEP-ALI identity).
#[allow(clippy::too_many_arguments)]
pub fn eval_composition_ood_fp2(
    cur: &[Fp2; NUM_COLS],
    next_cost: Fp2,
    next_cum_spend: Fp2,
    z: Fp2,
    trace_len: usize,
    last_domain_x: Fp,
    budget_cap: Fp,
    alpha_pows: &[Fp2; NUM_CONSTRAINTS],
) -> Fp2 {
    let one = Fp2::ONE;
    let two = Fp2::from_base(Fp::TWO);
    let three = Fp2::from_base(Fp::new(3));

    let taint = cur[COL_TAINT];
    let tier = cur[COL_TIER];
    let hitl = cur[COL_HITL];
    let cost = cur[COL_COST];
    let cum_spend = cur[COL_CUM_SPEND];
    let slack = cur[COL_SLACK];

    let mut dom = Fp2::ZERO;

    dom += alpha_pows[0] * (taint * (taint - one));

    let t_m1 = tier - one;
    let t_m2 = tier - two;
    let t_m3 = tier - three;
    dom += alpha_pows[1] * (tier * t_m1 * t_m2 * t_m3);

    let one_m_h = one - hitl;
    dom += alpha_pows[2] * (hitl * (hitl - one));
    dom += alpha_pows[3] * (tier * t_m1 * t_m2 * one_m_h);
    dom += alpha_pows[4] * (taint * tier * t_m1 * one_m_h);
    dom += alpha_pows[5] * (cum_spend + slack - Fp2::from_base(budget_cap));

    let mut cost_sum = Fp2::ZERO;
    for b in 0..COST_BITS {
        let bit = cur[COL_COST_BITS + b];
        dom += alpha_pows[6 + b] * (bit * (bit - one));
        cost_sum += bit.mul_base(Fp::new(1u64 << b));
    }
    dom += alpha_pows[22] * (cost_sum - cost);

    let mut slack_sum = Fp2::ZERO;
    for b in 0..SLACK_BITS {
        let bit = cur[COL_SLACK_BITS + b];
        dom += alpha_pows[23 + b] * (bit * (bit - one));
        slack_sum += bit.mul_base(Fp::new(1u64 << b));
    }
    dom += alpha_pows[43] * (slack_sum - slack);

    let c44 = (next_cum_spend - cum_spend - next_cost) * (z - Fp2::from_base(last_domain_x));
    dom += alpha_pows[44] * c44;

    let z_h = z.pow(trace_len as u64) - one;
    let bnd = alpha_pows[45] * (cum_spend - cost);

    (dom / z_h) + (bnd / (z - one))
}

/// Generate a realistic compliant multi-turn enterprise AI agent trajectory (e.g. 64 steps).
pub fn sample_compliant_trajectory(trace_len: usize) -> (Vec<AgentStep>, PublicStatement) {
    assert!(
        trace_len.is_power_of_two() && (8..=4096).contains(&trace_len),
        "trace_len must be a power of 2 in [8, 4096]"
    );
    // Keep exact legacy costs ($17,400 at N=64) for all N <= 2048; scale Tier-3 step costs at
    // N = 4096 so cumulative spend + 5,000 surplus stays strictly <= MAX_BUDGET_CAP (1,048,575).
    let (tier3_tainted_cost, tier3_clean_cost) = if trace_len > 2048 {
        (1000, 400)
    } else {
        (1250, 500)
    };
    let mut steps = Vec::with_capacity(trace_len);
    for i in 0..trace_len {
        let step = match i % 8 {
            0 => AgentStep { taint: 0, tier: 0, hitl: 0, cost: 0 }, // Clean read
            1 => AgentStep { taint: 1, tier: 0, hitl: 0, cost: 0 }, // Ingest untrusted RAG/PDF
            2 => AgentStep { taint: 1, tier: 1, hitl: 0, cost: 15 }, // Reversible draft
            3 => AgentStep { taint: 0, tier: 2, hitl: 0, cost: 120 }, // Clean scoped mutation
            4 => AgentStep { taint: 1, tier: 2, hitl: 1, cost: 250 }, // Tainted Tier-2 with HITL
            5 => AgentStep { taint: 1, tier: 3, hitl: 1, cost: tier3_tainted_cost }, // Approved Tier-3 payout
            6 => AgentStep { taint: 0, tier: 1, hitl: 0, cost: 40 }, // Clean audit draft
            _ => AgentStep { taint: 0, tier: 3, hitl: 1, cost: tier3_clean_cost }, // Approved Tier-3 commit
        };
        steps.push(step);
    }
    let total: u64 = steps.iter().map(|s| s.cost).sum();
    let statement = PublicStatement {
        trace_len,
        budget_cap: total + 5_000, // Private spend stays strictly hidden below public cap
        policy_id: 202_601,
    };
    (steps, statement)
}
