//! Zero-unsafe, zero-dependency WebAssembly (`wasm32-unknown-unknown`) bridge for the
//! live browser zk-STARK Prover & Verifier Studio (`docs/studio.html`).
//!
//! Uses safe `Mutex<Vec<u8>>` byte queues so the entire crate compiles under `#![forbid(unsafe_code)]`
//! without `wasm-bindgen` or any external dependencies!

use std::sync::Mutex;

use crate::air::{AgentStep, ExecutionTrace, PublicStatement};
use crate::chaos::run_10_attack_soundness_suite;
use crate::sha256::digest_to_hex;
use crate::stark::{prove_with_seed, verify, StarkProof};

static IN_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static OUT_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static PROOF_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn set_output(s: &str) -> u32 {
    let mut out = OUT_BUF.lock().unwrap();
    out.clear();
    out.extend_from_slice(s.as_bytes());
    out.len() as u32
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_in_clear() {
    IN_BUF.lock().unwrap().clear();
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_in_push(b: u8) {
    IN_BUF.lock().unwrap().push(b);
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_out_len() -> u32 {
    OUT_BUF.lock().unwrap().len() as u32
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_out_byte(idx: u32) -> u8 {
    let out = OUT_BUF.lock().unwrap();
    out.get(idx as usize).copied().unwrap_or(0)
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_proof_len() -> u32 {
    PROOF_BUF.lock().unwrap().len() as u32
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_proof_byte(idx: u32) -> u8 {
    let p = PROOF_BUF.lock().unwrap();
    p.get(idx as usize).copied().unwrap_or(0)
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_proof_flip_byte(idx: u32, xor_mask: u8) {
    let mut p = PROOF_BUF.lock().unwrap();
    if let Some(slot) = p.get_mut(idx as usize) {
        *slot ^= xor_mask;
    }
}

/// Input format in IN_BUF (UTF-8 lines):
///   Line 0: `<budget_cap>,<policy_id>,<allow_unsound:0|1>,<seed_u64>`
///   Line 1..N: `<taint>,<tier>,<hitl>,<cost>`
/// Returns UTF-8 JSON summary in OUT_BUF and stores serialized binary proof in PROOF_BUF.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_prove_csv() -> u32 {
    let raw = {
        let buf = IN_BUF.lock().unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    };
    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let header = match lines.next() {
        Some(h) => h,
        None => return set_output("{\"ok\":false,\"error\":\"empty input\"}"),
    };
    let hp: Vec<&str> = header.split(',').collect();
    if hp.len() < 4 {
        return set_output("{\"ok\":false,\"error\":\"invalid header\"}");
    }
    let budget_cap: u64 = hp[0].trim().parse().unwrap_or(0);
    let policy_id: u64 = hp[1].trim().parse().unwrap_or(1);
    let allow_unsound = hp[2].trim() == "1";
    let seed_val: u64 = hp[3].trim().parse().unwrap_or(42);

    let mut steps = Vec::new();
    for line in lines {
        let p: Vec<&str> = line.split(',').collect();
        if p.len() < 4 {
            continue;
        }
        steps.push(AgentStep {
            taint: p[0].trim().parse().unwrap_or(0),
            tier: p[1].trim().parse().unwrap_or(0),
            hitl: p[2].trim().parse().unwrap_or(0),
            cost: p[3].trim().parse().unwrap_or(0),
        });
    }

    let stmt = PublicStatement {
        trace_len: steps.len(),
        budget_cap,
        policy_id,
    };
    let trace = match ExecutionTrace::build(&steps, budget_cap, allow_unsound) {
        Ok(t) => t,
        Err(e) => {
            return set_output(&format!(
                "{{\"ok\":false,\"stage\":\"witness\",\"error\":\"{}\"}}",
                escape_json(&e)
            ));
        }
    };

    let mut seed = [0u8; 32];
    seed[0..8].copy_from_slice(&seed_val.to_le_bytes());
    seed[8..16].copy_from_slice(&budget_cap.to_le_bytes());
    seed[16..24].copy_from_slice(&policy_id.to_le_bytes());

    match prove_with_seed(&trace, stmt, seed, allow_unsound) {
        Ok(proof) => {
            let bytes = proof.to_bytes();
            let byte_len = bytes.len();
            {
                let mut pb = PROOF_BUF.lock().unwrap();
                *pb = bytes;
            }
            let verified = verify(&proof);
            let fri_roots_json: Vec<String> = proof
                .fri_roots
                .iter()
                .map(|r| format!("\"{}\"", digest_to_hex(r)))
                .collect();
            let (v_ok, v_err) = match verified {
                Ok(()) => (true, String::new()),
                Err(e) => (false, e),
            };
            let json = format!(
                "{{\"ok\":true,\"verified\":{},\"verify_error\":\"{}\",\"proof_bytes\":{},\"trace_len\":{},\"budget_cap\":{},\"trace_root\":\"{}\",\"comp_root\":\"{}\",\"pow_nonce\":{},\"fri_rounds\":{},\"fri_roots\":[{}],\"fri_final_c0\":\"{}\",\"fri_final_c1\":\"{}\"}}",
                v_ok,
                escape_json(&v_err),
                byte_len,
                stmt.trace_len,
                stmt.budget_cap,
                digest_to_hex(&proof.trace_root),
                digest_to_hex(&proof.comp_root),
                proof.pow_nonce,
                proof.fri_roots.len(),
                fri_roots_json.join(","),
                proof.fri_final_constant.c0.as_u64(),
                proof.fri_final_constant.c1.as_u64(),
            );
            set_output(&json)
        }
        Err(e) => set_output(&format!(
            "{{\"ok\":false,\"stage\":\"prover\",\"error\":\"{}\"}}",
            escape_json(&e)
        )),
    }
}

/// Re-decode and cryptographically verify whatever binary proof is currently stored in PROOF_BUF.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_verify_stored_proof() -> u32 {
    let bytes = PROOF_BUF.lock().unwrap().clone();
    match StarkProof::from_bytes(&bytes) {
        Ok(proof) => match verify(&proof) {
            Ok(()) => set_output(&format!(
                "{{\"verified\":true,\"proof_bytes\":{},\"trace_root\":\"{}\",\"comp_root\":\"{}\"}}",
                bytes.len(),
                digest_to_hex(&proof.trace_root),
                digest_to_hex(&proof.comp_root),
            )),
            Err(e) => set_output(&format!(
                "{{\"verified\":false,\"error\":\"{}\"}}",
                escape_json(&e)
            )),
        },
        Err(e) => set_output(&format!(
            "{{\"verified\":false,\"error\":\"codec: {}\"}}",
            escape_json(&e)
        )),
    }
}

/// Run the full 10-Attack Soundness Red-Team Suite directly inside Rust WASM!
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_run_chaos_suite(trace_len: u32) -> u32 {
    let n = if (trace_len as usize).is_power_of_two() && trace_len >= 8 {
        trace_len as usize
    } else {
        16
    };
    let outcomes = run_10_attack_soundness_suite(n);
    let items: Vec<String> = outcomes
        .iter()
        .map(|o| {
            format!(
                "{{\"id\":\"{}\",\"name\":\"{}\",\"rejected\":{},\"reason\":\"{}\"}}",
                o.id,
                escape_json(o.name),
                o.rejected,
                escape_json(&o.verifier_reason)
            )
        })
        .collect();
    let passed = outcomes.iter().filter(|o| o.rejected).count();
    let json = format!(
        "{{\"total\":{},\"blocked\":{},\"attacks\":[{}]}}",
        outcomes.len(),
        passed,
        items.join(",")
    );
    set_output(&json)
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
