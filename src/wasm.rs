//! Zero-unsafe, zero-dependency WebAssembly (`wasm32-unknown-unknown`) bridge for the
//! live browser zk-STARK Prover & Verifier Studio (`docs/studio.html`).
//!
//! Uses safe `Mutex` byte queues so the entire crate compiles without `wasm-bindgen` or any
//! external dependencies, with fail-closed CSV/UTF-8 parsing, bounded input buffering, and
//! unconditional proof-buffer epoch fencing across calls.

use std::sync::Mutex;

use crate::air::{AgentStep, ExecutionTrace, PublicStatement};
use crate::chaos::run_10_attack_soundness_suite;
use crate::sha256::{digest_to_hex, Sha256};
use crate::stark::{prove_with_seed, verify, StarkProof};

const MAX_WASM_IN_BYTES: usize = 1024 * 1024; // 1 MiB fail-closed input buffer cap
const MAX_WASM_ROWS: usize = 4096;
const MAX_WASM_CHAOS_TRACE_LEN: u32 = 256;

struct InputState {
    bytes: Vec<u8>,
    overflowed: bool,
}

static IN_BUF: Mutex<InputState> = Mutex::new(InputState {
    bytes: Vec::new(),
    overflowed: false,
});
static OUT_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static PROOF_BUF: Mutex<Vec<u8>> = Mutex::new(Vec::new());

fn set_output(s: &str) -> u32 {
    let mut out = OUT_BUF.lock().unwrap_or_else(|e| e.into_inner());
    out.clear();
    out.extend_from_slice(s.as_bytes());
    out.len() as u32
}

fn input_error(msg: &str) -> u32 {
    set_output(&format!(
        "{{\"ok\":false,\"stage\":\"input\",\"error\":\"{}\"}}",
        escape_json(msg)
    ))
}

fn parse_u64_strict(s: &str, field: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid unsigned integer for {}", field));
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| format!("unsigned integer overflow for {}", field))
}

fn parse_seed_strict(s: &str, budget_cap: u64, policy_id: u64) -> Result<[u8; 32], String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty seed".to_string());
    }
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"));
    if let Some(hex_str) = hex_part {
        return decode_hex_32(hex_str);
    }
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_hex_32(trimmed);
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid seed: expected u64 or 64-char hex".to_string());
    }
    let seed_val = trimmed
        .parse::<u64>()
        .map_err(|_| "invalid seed: u64 overflow".to_string())?;
    let mut h = Sha256::new();
    h.update(b"ZK-TRAJECTORY-WASM-SEED-V2:");
    h.update(&seed_val.to_le_bytes());
    h.update(&budget_cap.to_le_bytes());
    h.update(&policy_id.to_le_bytes());
    Ok(h.finalize())
}

fn decode_hex_32(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err("hex seed must be exactly 64 hex characters (32 bytes)".to_string());
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("invalid hex character in seed".to_string()),
    }
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_in_clear() {
    let mut st = IN_BUF.lock().unwrap_or_else(|e| e.into_inner());
    st.bytes.clear();
    st.overflowed = false;
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_in_push(b: u8) {
    let mut st = IN_BUF.lock().unwrap_or_else(|e| e.into_inner());
    if st.bytes.len() < MAX_WASM_IN_BYTES {
        st.bytes.push(b);
    } else {
        st.overflowed = true;
    }
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_out_len() -> u32 {
    OUT_BUF.lock().unwrap_or_else(|e| e.into_inner()).len() as u32
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_out_byte(idx: u32) -> u8 {
    let out = OUT_BUF.lock().unwrap_or_else(|e| e.into_inner());
    out.get(idx as usize).copied().unwrap_or(0)
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_proof_len() -> u32 {
    PROOF_BUF.lock().unwrap_or_else(|e| e.into_inner()).len() as u32
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_proof_byte(idx: u32) -> u8 {
    let p = PROOF_BUF.lock().unwrap_or_else(|e| e.into_inner());
    p.get(idx as usize).copied().unwrap_or(0)
}

#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_proof_flip_byte(idx: u32, xor_mask: u8) {
    let mut p = PROOF_BUF.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = p.get_mut(idx as usize) {
        *slot ^= xor_mask;
    }
}

/// Input format in IN_BUF (strict UTF-8 lines):
///   Line 0: `<budget_cap>,<policy_id>,<allow_unsound:0|1>,<seed_u64_or_64hex>`
///   Line 1..N: `<taint>,<tier>,<hitl>,<cost>`
/// Unconditionally clears `PROOF_BUF` on entry so failed calls never leave a stale valid proof.
/// Returns UTF-8 JSON summary in OUT_BUF and stores serialized binary proof in PROOF_BUF on success.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_prove_csv() -> u32 {
    // Epoch fence: clear any previously stored proof before parsing or proving.
    PROOF_BUF.lock().unwrap_or_else(|e| e.into_inner()).clear();

    let (raw_bytes, overflowed) = {
        let st = IN_BUF.lock().unwrap_or_else(|e| e.into_inner());
        (st.bytes.clone(), st.overflowed)
    };
    if overflowed {
        return input_error("input exceeds 1 MiB limit");
    }
    let raw = match std::str::from_utf8(&raw_bytes) {
        Ok(s) => s,
        Err(_) => return input_error("invalid UTF-8 input"),
    };

    let mut lines = raw.lines().filter(|l| !l.trim().is_empty());
    let header = match lines.next() {
        Some(h) => h,
        None => return input_error("empty input"),
    };
    let hp: Vec<&str> = header.split(',').collect();
    if hp.len() != 4 {
        return input_error("invalid header: expected exactly 4 comma-separated fields");
    }
    let budget_cap = match parse_u64_strict(hp[0], "budget_cap") {
        Ok(v) => v,
        Err(e) => return input_error(&e),
    };
    let policy_id = match parse_u64_strict(hp[1], "policy_id") {
        Ok(v) => v,
        Err(e) => return input_error(&e),
    };
    let allow_unsound = match hp[2].trim() {
        "0" => false,
        "1" => true,
        _ => return input_error("invalid allow_unsound flag: expected 0 or 1"),
    };
    let seed = match parse_seed_strict(hp[3], budget_cap, policy_id) {
        Ok(s) => s,
        Err(e) => return input_error(&e),
    };

    let mut steps = Vec::new();
    for (row_idx, line) in lines.enumerate() {
        if steps.len() >= MAX_WASM_ROWS {
            return input_error("row count exceeds maximum 4096 steps");
        }
        let p: Vec<&str> = line.split(',').collect();
        if p.len() != 4 {
            return input_error(&format!(
                "row {}: expected exactly 4 columns (got {})",
                row_idx,
                p.len()
            ));
        }
        let taint = match parse_u64_strict(p[0], "taint") {
            Ok(v) => v,
            Err(e) => return input_error(&format!("row {}: {}", row_idx, e)),
        };
        let tier = match parse_u64_strict(p[1], "tier") {
            Ok(v) => v,
            Err(e) => return input_error(&format!("row {}: {}", row_idx, e)),
        };
        let hitl = match parse_u64_strict(p[2], "hitl") {
            Ok(v) => v,
            Err(e) => return input_error(&format!("row {}: {}", row_idx, e)),
        };
        let cost = match parse_u64_strict(p[3], "cost") {
            Ok(v) => v,
            Err(e) => return input_error(&format!("row {}: {}", row_idx, e)),
        };
        steps.push(AgentStep {
            taint,
            tier,
            hitl,
            cost,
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

    match prove_with_seed(&trace, stmt, seed, allow_unsound) {
        Ok(proof) => {
            let bytes = proof.to_bytes();
            let byte_len = bytes.len();
            {
                let mut pb = PROOF_BUF.lock().unwrap_or_else(|e| e.into_inner());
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
    let bytes = PROOF_BUF.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if bytes.is_empty() {
        return set_output("{\"verified\":false,\"error\":\"no proof stored in buffer\"}");
    }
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

/// Run the full 10-Attack Soundness Red-Team Suite directly inside Rust WASM.
/// Fails closed with a structured JSON error instead of trapping if `trace_len` is out of range.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn wasm_run_chaos_suite(trace_len: u32) -> u32 {
    if !trace_len.is_power_of_two() || !(8..=MAX_WASM_CHAOS_TRACE_LEN).contains(&trace_len) {
        return set_output(&format!(
            "{{\"ok\":false,\"total\":0,\"blocked\":0,\"error\":\"trace_len must be a power of 2 in [8, {}]\",\"attacks\":[]}}",
            MAX_WASM_CHAOS_TRACE_LEN
        ));
    }
    let outcomes = run_10_attack_soundness_suite(trace_len as usize);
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
        "{{\"ok\":true,\"total\":{},\"blocked\":{},\"attacks\":[{}]}}",
        outcomes.len(),
        passed,
        items.join(",")
    );
    set_output(&json)
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}
