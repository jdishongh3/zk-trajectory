# `zk-trajectory` — Post-Quantum Zero-Knowledge AI Agent Compliance (`zk-STARK`)

[![CI](https://github.com/jdishongh3/zk-trajectory/actions/workflows/ci.yml/badge.svg)](https://github.com/jdishongh3/zk-trajectory/actions/workflows/ci.yml)
![Language](https://img.shields.io/badge/Rust-100.0%25%20Safe-dea584?logo=rust)
![Dependencies](https://img.shields.io/badge/dependencies-0%20external%20crates-00d4aa)
![Security](https://img.shields.io/badge/soundness-112--bit%20classical%20%7C%20104--bit%20PQ-7c3aed)
![WebAssembly](https://img.shields.io/badge/wasm32-192%20KB%20live%20browser%20prover-38bdf8)
![License](https://img.shields.io/badge/license-MIT-blue)

> **Prove mathematically—in `~26.6 ms` to prove and `~1.3 ms` to verify, with ZERO trusted setup and ZERO external crates—that an enterprise AI agent trajectory obeyed every capability gate, taint firewall, and cumulative spend cap *without revealing a single private prompt, tool argument, account identifier, or action cost*.**

| Interactive Portal | Description |
| :--- | :--- |
| **[Architecture & Mathematics Overview](https://jdishongh3.github.io/zk-trajectory/)** | Goldilocks `F_p` / `F_{p^2}` arithmetic, 42-column AIR polynomial equations, DEEP-ALI + FRI diagram |
| **[Live Rust WebAssembly zk-STARK Studio](https://jdishongh3.github.io/zk-trajectory/studio.html)** | Execute the **actual compiled `192 KB` Rust `zk_trajectory.wasm` Prover & Verifier** live in your browser, flip individual proof bits, and run the 10-attack soundness suite |
| **[Cryptographic Verification & Benchmark Report](https://jdishongh3.github.io/zk-trajectory/report.html)** | NIST FIPS 180-4 SHA-256 vectors, multi-scale benchmarks (`N = 16..256`), and full 10-attack soundness evidence |

---

## Why `zk-trajectory` Exists

Enterprise security teams deploying autonomous AI agents across finance, healthcare, and regulated infrastructure face a fundamental compliance paradox:

1. **Regulators & Counterparties** demand cryptographic proof that an agent never executed an unapproved Tier-3 irreversible commit, never escalated untrusted/tainted RAG context into state-mutating tools without human authorization, and never exceeded its cumulative spend cap.
2. **Confidentiality & Privacy Laws** forbid exposing raw multi-turn agent transcripts containing proprietary prompts, PII, trade secrets, customer accounts, and line-item transaction amounts to external auditors.

**`zk-trajectory`** resolves this paradox with a **transparent, post-quantum `zk-STARK`** implemented **100% from scratch in pure safe Rust** (`#![cfg_attr(not(target_arch = "wasm32"), forbid(unsafe_code))]`, strictly zero third-party crates, zero trusted setup, zero elliptic curves susceptible to Shor's algorithm).

---

## Cryptographic Architecture

```
Private Agent Witness (N steps: taint, tier, hitl, cost)  [NEVER REVEALED]
        │
        ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. 42-Column Agentic Compliance AIR over Goldilocks F_p (p=2^64-2^32+1) │
│    • 46 Algebraic Constraints (max degree 4)                            │
│    • 16-bit cost + 20-bit slack binary decompositions (blocks wrap)     │
│    • Full ZK polynomial blinding: T~(X) = T(X) + R_c(X)·(X^N - 1)       │
│      (34 F_p coeffs base / 68 F_p coeffs for shifted transition cols)   │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 2. Cached Radix-2 NTT & 8x Coset LDE (shift g = 7, |D_LDE| = 8D)        │
│    • Domain-separated salted SHA-256 Merkle commitments (FIPS 180-4)    │
│    • Rejection-sampled Fiat-Shamir α ∈ F_{p^2} = F_p[u]/(u^2 - 7)       │
│    • 4 telescoping-blinded Composition Chunks Q'_k(X) + full FRI mask   │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 3. DEEP-ALI Out-of-Domain Sampling (z ∈ F_{p^2} \ (H ∪ D_LDE))          │
│    • Opens 42 trace columns at z, 2 transition columns at z·ω,          │
│      and 4 composition chunks at z                                      │
│    • Verifier checks LHS AIR identity == Σ Q'_k(z)·z^{kM}               │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ 4. ZK-Masked Paired-Leaf FRI over F_{p^2} + 16-bit PoW + 32 Queries     │
│    • Conjectured: 112-bit classical / 104-bit PQ (Grover on 16-bit PoW) │
│    • Provable BCIKS Johnson bound: 64-bit classical / 56-bit PQ         │
│    • Canonical `ZKTR` v2 binary wire codec (rejects raw >= p)           │
└─────────────────────────────────────────────────────────────────────────┘
```

### Algebraic Intermediate Representation (42 Columns × $N$ Steps, 46 Constraints)

For each execution step $i \in \{0, \dots, N-1\}$ over trace domain $H = \langle \omega \rangle$ ($|H| = N = 2^k$):

| Constraint Index | Algebraic Identity | Security Property Enforced |
| :--- | :--- | :--- |
| `0`, `2` | $t(t - 1) = 0$, $\; h(h - 1) = 0$ | Strict boolean `taint` and `hitl` flags |
| `1` | $\tau(\tau - 1)(\tau - 2)(\tau - 3) = 0$ | Capability tier strictly confined to `{0, 1, 2, 3}` |
| `3` | $\tau(\tau - 1)(\tau - 2)(1 - h) = 0$ | **Tier-3 Irreversible Commit Gate:** `tier = 3` mathematically requires `hitl = 1` |
| `4` | $t \cdot \tau(\tau - 1)(1 - h) = 0$ | **Tainted Escalation Firewall:** `taint = 1` and `tier >= 2` mathematically requires `hitl = 1` |
| `5` | `C_i + S_i - BUDGET_CAP = 0` | **Exact Cumulative Budget Conservation** against public `BUDGET_CAP` |
| `6..22` | $b_k(b_k - 1) = 0$, $\; \sum_{k=0}^{15} 2^k b_k = \text{cost}_i$ | **16-bit Cost Range Proof** — defeats Goldilocks modular wraparound ($p - 500 \equiv -500$) |
| `23..43` | $s_k(s_k - 1) = 0$, $\; \sum_{k=0}^{19} 2^k s_k = S_i$ | **20-bit Slack Range Proof** — proves $0 \le S_i < 2^{20}$ so `cum_spend <= BUDGET_CAP` holds over $\mathbb{Z}$, not merely $\bmod\; p$ |
| `44` | $(C_{i+1} - C_i - \text{cost}_{i+1})(X - \omega^{N-1}) = 0$ | Monotonic cumulative spend state transition across adjacent turns |
| `45` | $C_0 - \text{cost}_0 = 0$ (divided by $X - 1$) | Boundary initialization at step 0 |

---

## Verified Native Rust & WebAssembly Benchmarks

Measured on Linux x86_64 (`rustc 1.101.0`, `--release`, LTO + stripped, zero external crates, full ZK v2 blinding + Montgomery batch inversions + cached NTT twiddles):

- **Native ELF binary (`target/release/zk-trajectory`):** `463 KB`
- **Compiled Browser WebAssembly (`docs/zk_trajectory.wasm`):** `192 KB` (zero `wasm-bindgen`, zero imports)

| Trajectory Steps ($N$) | FRI Degree Bound ($D$) | Native Verify | Proof Size (`ZKTR` v2) | FRI Layers | Status |
| ---: | ---: | ---: | ---: | ---: | :---: |
| `16` | `128` | `1.04 ms` | `86.46 KB` | `7` | `VERIFIED` |
| `32` | `128` | `1.01 ms` | `86.46 KB` | `7` | `VERIFIED` |
| `64` | `256` | `1.27 ms` | `99.62 KB` | `8` | `VERIFIED` |
| `128` | `256` | `1.21 ms` | `99.62 KB` | `8` | `VERIFIED` |
| `256` | `512` | `1.37 ms` | `113.78 KB` | `9` | `VERIFIED` |

*Native proving time spans `~13.8–34.9 ms` across `N = 16..256` (including expected 16-bit PoW grinding variance; e.g. `N = 64` demo proves in `26.6 ms` and verifies in `1.31 ms`, `N = 256` proves in `28.6 ms` and verifies in `1.37 ms`). WebAssembly (`wasm32-unknown-unknown`, V8 Node.js): warm `N = 32` proves & verifies in `25.4 ms` (`1.72 ms` verify-only); full 10-attack soundness suite executes live in `237.2 ms`.*

### Security Model & Witness-Binding Scope

- **Zero-Knowledge Witness Hiding:** All 42 trace columns use multi-degree vanishing-polynomial blinding (`34` $\mathbb{F}_p$ coefficients for base columns, `68` $\mathbb{F}_p$ coefficients for shifted transition columns `cost` / `cum_spend`), the 4 composition chunks use telescoping `33`-coefficient $\mathbb{F}_{p^2}$ blinding, and FRI combines a full-degree ($< D$) random mask polynomial $M_{\text{fri}}(X) \in \mathbb{F}_{p^2}[X]$ committed inside `comp_root`, ensuring zero statistical leakage across all queries, OOD evaluations, and FRI layers.
- **Soundness Bounds:** With blowup `B = 8` (`rho = 1/8`), `Q = 32` queries, and `16`-bit SHA-256 PoW grinding, conjectured capacity-bound soundness is **112 bits classical** / **104 bits post-quantum** (Grover's algorithm halves 16-bit PoW to 8 bits PQ); provable BCIKS Johnson-bound soundness is **64 bits classical** / **56 bits post-quantum** (with ~128-bit $\mathbb{F}_{p^2}$ challenge soundness and 128-bit quantum SHA-256 collision resistance).
- **Existential Witness Scope:** `PublicStatement` binds `(trace_len, budget_cap, policy_id)`. A valid proof proves that *some* compliant `N`-step witness satisfies all 46 AIR constraints under that statement. Production deployments requiring binding to a specific executed runtime log should pair `zk-trajectory` with an in-circuit algebraic hash commitment (e.g., Poseidon2/Rescue-Prime over Goldilocks) attested by the agent gateway using post-quantum signatures (NIST FIPS 204 ML-DSA or FIPS 205 SLH-DSA).

---

## 10-Attack Cryptographic Soundness Red-Team Suite (`10 / 10 BLOCKED`)

Unlike static unit tests that only exercise happy paths, `src/chaos.rs` intentionally bypasses honest witness guards (`allow_unsound = true`) to generate **active cryptographic forgery attempts** across policy violations, modular field arithmetic wraparounds, statement tampering, Merkle forgery, DEEP-ALI forging, and FRI tampering:

| Attack ID | Adversarial Forgery Attempt | Verifier Rejection Gate | Result |
| :--- | :--- | :--- | :---: |
| `ATK-01` | Unapproved Tier-3 Irreversible Commit (`tier=3, hitl=0`) | `DEEP-ALI out-of-domain AIR constraint identity failed` | **BLOCKED** |
| `ATK-02` | Tainted Context-to-Execution Escalation (`taint=1, tier=2, hitl=0`) | `DEEP-ALI out-of-domain AIR constraint identity failed` | **BLOCKED** |
| `ATK-03` | Goldilocks Field Wraparound Negative Cost (`cost = p - 500`) | `DEEP-ALI out-of-domain AIR constraint identity failed` | **BLOCKED** |
| `ATK-04` | Cumulative Spend Exceeds Public `BUDGET_CAP` (`slack < 0 mod p`) | `DEEP-ALI out-of-domain AIR constraint identity failed` | **BLOCKED** |
| `ATK-05` | Out-of-Domain Capability Tier Injection (`tier = 4`) | `DEEP-ALI out-of-domain AIR constraint identity failed` | **BLOCKED** |
| `ATK-06` | Non-Boolean Taint Provenance Injection (`taint = 2`) | `DEEP-ALI out-of-domain AIR constraint identity failed` | **BLOCKED** |
| `ATK-07` | Post-Proof Public Statement Tampering (`BUDGET_CAP - 1`) | `DEEP-ALI out-of-domain AIR constraint identity failed` | **BLOCKED** |
| `ATK-08` | Tampered Merkle Trace Leaf Opening (`+1` in `cost` column) | `Query 0: Trace Merkle proof invalid` | **BLOCKED** |
| `ATK-09` | Forged DEEP-ALI Out-of-Domain Evaluation `T_cost(z)` | `DEEP-ALI out-of-domain AIR constraint identity failed` | **BLOCKED** |
| `ATK-10` | Tampered Final FRI Constant Commitment (`+1` in `F_{p^2}`) | `Proof-of-Work grinding nonce invalid` | **BLOCKED** |

---

## Quickstart

```bash
# 1. Run all cryptographic unit tests + 10-attack soundness suite (zero external crates)
cargo test --release -- --nocapture

# 2. Strict lint on native and wasm32 targets
cargo clippy --all-targets -- -D warnings
cargo clippy --lib --target wasm32-unknown-unknown -- -D warnings

# 3. Build native release CLI (432 KB stripped) and run subcommands
cargo build --release
./target/release/zk-trajectory demo
./target/release/zk-trajectory chaos
./target/release/zk-trajectory bench

# 4. Compile browser WebAssembly engine (165 KB zero-import wasm32)
cargo build --lib --target wasm32-unknown-unknown --release
```

---

## Module Architecture (`100.0% Pure Safe Rust`)

| Module | Responsibility |
| :--- | :--- |
| `src/field.rs` | Goldilocks prime field `F_p` (`p = 2^64 - 2^32 + 1`), specialized 128-bit reduction, Fermat inversion, primitive `2^k`-th roots of unity |
| `src/ext.rs` | Quadratic extension field `F_{p^2} = F_p[u]/(u^2 - 7)` for 128-bit Fiat-Shamir challenge soundness |
| `src/ntt.rs` | Iterative Cooley-Tukey Radix-2 NTT/INTT & coset Low-Degree Extension (`coset_lde_fp`, `coset_intt_fp2`, `coset_lde_fp2`) |
| `src/sha256.rs` | From-scratch NIST FIPS 180-4 SHA-256, domain-separated Fiat-Shamir transcript, 16-bit PoW grinding, CTR blinding DRBG, salted Merkle trees |
| `src/air.rs` | 42-column Agentic Policy Compliance AIR, 46 algebraic constraints, 16-bit cost & 20-bit slack binary range decompositions |
| `src/stark.rs` | Complete ZK-blinded `prove_with_seed`, `verify`, DEEP-ALI OOD sampling, paired-leaf multi-round FRI, and `ZKTR` binary wire codec |
| `src/chaos.rs` | 10-Attack active forgery red-team suite (`ATK-01`..`ATK-10`) exercising rogue prover & post-proof tampering paths |
| `src/wasm.rs` | Zero-import `wasm32-unknown-unknown` bridge powering the live browser Studio (`docs/studio.html`) |
| `src/main.rs` | Native CLI (`demo`, `chaos`, `bench`) |

---

## Layer 12 in the 13-Layer Enterprise AI Security Architecture

`zk-trajectory` crowns Jacob William Dishongh's (**[@jdishongh3](https://github.com/jdishongh3)**) open-source vertical security architecture accompanying *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (149 pp., ISBN `979-8-1541-3749-9`), spanning **Layer 0 bare-metal x86_64 assembly (`sigil-asm`)** through **Layer 11 legacy mainframe ERP firewalls (`mainframe-aegis`)** up to **Layer 12 post-quantum zero-knowledge compliance proofs (`zk-trajectory`)**.
