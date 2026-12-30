# Security Policy & Responsible Disclosure

## Scope (`zk-trajectory`)

**`zk-trajectory`** ([https://github.com/jdishongh3/zk-trajectory](https://github.com/jdishongh3/zk-trajectory)) is part of the `@jdishongh3` Sovereign Security Architecture, implementing a zero-dependency `#![forbid(unsafe_code)]` Rust post-quantum `zk-STARK` prover & verifier over the Goldilocks field `F_p` / `F_{p^2}` with ZK-masked FRI, DEEP-ALI, canonical `ZKTR` v2 serialization, and a 42-column Agentic Policy AIR.

### Cryptographic Scope & Assumptions

- **Post-Quantum Hash-Only Design:** Uses exclusively NIST FIPS 180-4 SHA-256 and Reed-Solomon FRI over Goldilocks `F_p` / `F_{p^2}` (zero elliptic curves, pairings, or trusted setup). With `B = 8`, `Q = 32`, and `16`-bit PoW grinding, conjectured soundness is **112-bit classical / 104-bit post-quantum** (Grover reduces 16-bit PoW to 8-bit PQ) and provable BCIKS Johnson-bound soundness is **64-bit classical / 56-bit post-quantum**.
- **Existential Witness-to-Execution Binding:** `PublicStatement` binds `(trace_len, budget_cap, policy_id)`. A verified proof establishes existential compliance of a private trace without binding that trace to an external runtime transcript; production deployments enforcing log provenance should bind an attested trace commitment signed at the runtime gateway with FIPS 204 ML-DSA or FIPS 205 SLH-DSA.

## Reporting a Vulnerability

If you discover a soundness defect, AIR under-constraint, Fiat-Shamir transcript weakness, or verifier bypass, please report it privately via GitHub Security Advisories:

- **Preferred Channel:** [https://github.com/jdishongh3/zk-trajectory/security/advisories/new](https://github.com/jdishongh3/zk-trajectory/security/advisories/new)
- **Target Response:** Initial acknowledgment within **48 hours** and coordinated disclosure upon verified fix.
