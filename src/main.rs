//! `zk-trajectory` CLI — Native Zero-Dependency Post-Quantum zk-STARK Prover, Verifier,
//! 10-Attack Soundness Red-Team Runner & Multi-Scale Throughput Benchmark.

#![forbid(unsafe_code)]

use std::env;
use std::process;
use std::time::Instant;

use zk_trajectory::air::{sample_compliant_trajectory, ExecutionTrace};
use zk_trajectory::chaos::run_10_attack_soundness_suite;
use zk_trajectory::sha256::digest_to_hex;
use zk_trajectory::stark::{
    prove_with_seed, verify, StarkProof, BLOWUP_FACTOR, NUM_QUERIES, POW_BITS,
};

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("demo");

    match cmd {
        "demo" => run_demo(64),
        "chaos" => run_chaos(32),
        "bench" => run_bench(),
        "help" | "--help" | "-h" => print_help(),
        other => {
            eprintln!("Unknown command '{}'. Use: demo | chaos | bench", other);
            process::exit(2);
        }
    }
}

fn print_help() {
    println!("zk-trajectory v1.0.0 — Zero-Dependency Pure-Rust Post-Quantum zk-STARK Engine");
    println!("Usage: zk-trajectory [demo | chaos | bench]");
}

fn run_demo(n: usize) {
    println!("====================================================================");
    println!(" ZK-TRAJECTORY v1.0.0 — Pure-Rust Goldilocks zk-STARK Compliance");
    println!(" Field: F_p (p=2^64-2^32+1) + F_{{p^2}} | B={} | Q={} | PoW={}-bit", BLOWUP_FACTOR, NUM_QUERIES, POW_BITS);
    println!("====================================================================");

    let (steps, stmt) = sample_compliant_trajectory(n);
    let private_spend: u64 = steps.iter().map(|s| s.cost).sum();
    let trace = ExecutionTrace::build(&steps, stmt.budget_cap, false).unwrap();

    let t0 = Instant::now();
    let proof = prove_with_seed(&trace, stmt, [0x42u8; 32], false).unwrap();
    let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let raw = proof.to_bytes();
    let decoded = StarkProof::from_bytes(&raw).unwrap();

    let t1 = Instant::now();
    verify(&decoded).expect("proof verification failed");
    let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;

    println!(" [PRIVATE WITNESS] {} steps | Hidden Spend: ${} (NEVER REVEALED)", n, private_spend);
    println!(" [PUBLIC STATEMENT] Trace N={} | Budget Cap: <= ${} | Policy #{}", stmt.trace_len, stmt.budget_cap, stmt.policy_id);
    println!(" [TRACE MERKLE ROOT] {}", digest_to_hex(&proof.trace_root));
    println!(" [COMP  MERKLE ROOT] {}", digest_to_hex(&proof.comp_root));
    println!(" [FRI ROUNDS       ] {} layers | PoW Nonce: {}", proof.fri_roots.len(), proof.pow_nonce);
    println!(" [PROOF SIZE       ] {} bytes ({:.2} KB)", raw.len(), raw.len() as f64 / 1024.0);
    println!(" [PROVE LATENCY    ] {:.2} ms", prove_ms);
    println!(" [VERIFY LATENCY   ] {:.2} ms  ==> CRYPTOGRAPHICALLY VERIFIED (OK)", verify_ms);
    println!("====================================================================");
}

fn run_chaos(n: usize) {
    println!("====================================================================");
    println!(" ZK-TRAJECTORY — 10-ATTACK CRYPTOGRAPHIC SOUNDNESS RED-TEAM SUITE");
    println!("====================================================================");
    let outcomes = run_10_attack_soundness_suite(n);
    let mut blocked = 0usize;
    for o in &outcomes {
        if o.rejected {
            blocked += 1;
            println!(" [BLOCKED] {} | {} -> {}", o.id, o.name, o.verifier_reason);
        } else {
            println!(" [BREACH!] {} | {} -> ACCEPTED!", o.id, o.name);
        }
    }
    println!("--------------------------------------------------------------------");
    println!(" SOUNDNESS SCORE: {} / {} FORGERIES REJECTED", blocked, outcomes.len());
    println!("====================================================================");
    if blocked != outcomes.len() {
        process::exit(1);
    }
}

fn run_bench() {
    println!("====================================================================");
    println!(" ZK-TRAJECTORY — MULTI-SCALE NATIVE RUST STARK BENCHMARK");
    println!("====================================================================");
    println!(" {:>6} | {:>10} | {:>10} | {:>12} | {:>10}", "Steps", "Prove (ms)", "Verify(ms)", "Proof (KB)", "Status");
    println!("--------+------------+------------+--------------+------------");
    for &n in &[16usize, 32, 64, 128, 256] {
        let (steps, stmt) = sample_compliant_trajectory(n);
        let trace = ExecutionTrace::build(&steps, stmt.budget_cap, false).unwrap();
        let t0 = Instant::now();
        let proof = prove_with_seed(&trace, stmt, [0x77u8; 32], false).unwrap();
        let prove_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let bytes = proof.to_bytes();

        let t1 = Instant::now();
        let ok = verify(&proof).is_ok();
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
        assert!(ok);
        println!(
            " {:>6} | {:>10.2} | {:>10.2} | {:>12.2} | {:>10}",
            n,
            prove_ms,
            verify_ms,
            bytes.len() as f64 / 1024.0,
            "VERIFIED"
        );
    }
    println!("====================================================================");
}
