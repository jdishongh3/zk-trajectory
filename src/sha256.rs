//! From-scratch FIPS 180-4 SHA-256, domain-separated Fiat-Shamir Sponge Transcript,
//! SHA-256 CTR DRBG blinding generator, and RFC 6962-style Binary Merkle Tree.
//! Zero external crates, `#![forbid(unsafe_code)]`.

use crate::ext::Fp2;
use crate::field::Fp;

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

pub type Digest = [u8; 32];

/// Incremental FIPS 180-4 SHA-256 hasher.
#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        let mut offset = 0;
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            offset = need;
        }
        while offset + 64 <= data.len() {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            self.compress(&block);
            offset += 64;
        }
        if offset < data.len() {
            let rem = data.len() - offset;
            self.buf[..rem].copy_from_slice(&data[offset..]);
            self.buf_len = rem;
        }
    }

    pub fn finalize(mut self) -> Digest {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..64] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[inline]
    fn compress(&mut self, block: &[u8; 64]) {
        compress_block(&mut self.state, block);
    }
}

fn compress_block(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 16];
    for (dst, &chunk) in w.iter_mut().zip(block.as_chunks::<4>().0) {
        *dst = u32::from_be_bytes(chunk);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $w:expr) => {{
            let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
            let ch = $g ^ ($e & ($f ^ $g));
            let t1 = $h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add($k)
                .wrapping_add($w);
            let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
            let maj = ($a & $b) | ($c & ($a | $b));
            let t2 = s0.wrapping_add(maj);
            $d = $d.wrapping_add(t1);
            $h = t1.wrapping_add(t2);
        }};
    }

    macro_rules! sched {
        ($idx:expr) => {{
            let i = $idx & 15;
            let w15 = w[(i + 1) & 15];
            let w2 = w[(i + 14) & 15];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            w[i] = w[i]
                .wrapping_add(s0)
                .wrapping_add(w[(i + 9) & 15])
                .wrapping_add(s1);
            w[i]
        }};
    }

    // Rounds 0..16 (direct message words, zero register copies)
    round!(a, b, c, d, e, f, g, h, K[0], w[0]);
    round!(h, a, b, c, d, e, f, g, K[1], w[1]);
    round!(g, h, a, b, c, d, e, f, K[2], w[2]);
    round!(f, g, h, a, b, c, d, e, K[3], w[3]);
    round!(e, f, g, h, a, b, c, d, K[4], w[4]);
    round!(d, e, f, g, h, a, b, c, K[5], w[5]);
    round!(c, d, e, f, g, h, a, b, K[6], w[6]);
    round!(b, c, d, e, f, g, h, a, K[7], w[7]);

    round!(a, b, c, d, e, f, g, h, K[8], w[8]);
    round!(h, a, b, c, d, e, f, g, K[9], w[9]);
    round!(g, h, a, b, c, d, e, f, K[10], w[10]);
    round!(f, g, h, a, b, c, d, e, K[11], w[11]);
    round!(e, f, g, h, a, b, c, d, K[12], w[12]);
    round!(d, e, f, g, h, a, b, c, K[13], w[13]);
    round!(c, d, e, f, g, h, a, b, K[14], w[14]);
    round!(b, c, d, e, f, g, h, a, K[15], w[15]);

    // Rounds 16..64 (rolling 16-word message schedule + 8-way unrolled rounds)
    let mut base = 16usize;
    while base < 64 {
        let w0 = sched!(base);
        round!(a, b, c, d, e, f, g, h, K[base], w0);
        let w1 = sched!(base + 1);
        round!(h, a, b, c, d, e, f, g, K[base + 1], w1);
        let w2 = sched!(base + 2);
        round!(g, h, a, b, c, d, e, f, K[base + 2], w2);
        let w3 = sched!(base + 3);
        round!(f, g, h, a, b, c, d, e, K[base + 3], w3);
        let w4 = sched!(base + 4);
        round!(e, f, g, h, a, b, c, d, K[base + 4], w4);
        let w5 = sched!(base + 5);
        round!(d, e, f, g, h, a, b, c, K[base + 5], w5);
        let w6 = sched!(base + 6);
        round!(c, d, e, f, g, h, a, b, K[base + 6], w6);
        let w7 = sched!(base + 7);
        round!(b, c, d, e, f, g, h, a, K[base + 7], w7);
        base += 8;
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Evaluate a single PoW nonce starting from precomputed post-round-9 state `st9`
/// (rounds 0..9 depend only on `"POW:" || self.state` and run once per `grind_pow` call).
/// Fits entirely in CPU registers with zero stack spills and minimal WASM code size.
fn pow_sha256_from_r9(st9: [u32; 8], base_w: &[u32; 16], w9: u32, w10: u32) -> (u32, u32) {
    let mut w = *base_w;
    w[9] = w9;
    w[10] = w10;

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = st9;

    macro_rules! round {
        ($a:ident, $b:ident, $c:ident, $d:ident, $e:ident, $f:ident, $g:ident, $h:ident, $k:expr, $wv:expr) => {{
            let s1 = $e.rotate_right(6) ^ $e.rotate_right(11) ^ $e.rotate_right(25);
            let ch = $g ^ ($e & ($f ^ $g));
            let t1 = $h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add($k)
                .wrapping_add($wv);
            let s0 = $a.rotate_right(2) ^ $a.rotate_right(13) ^ $a.rotate_right(22);
            let maj = ($a & $b) | ($c & ($a | $b));
            let t2 = s0.wrapping_add(maj);
            $d = $d.wrapping_add(t1);
            $h = t1.wrapping_add(t2);
        }};
    }

    macro_rules! sched {
        ($idx:expr) => {{
            let i = $idx & 15;
            let w15 = w[(i + 1) & 15];
            let w2 = w[(i + 14) & 15];
            let s0 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
            let s1 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
            w[i] = w[i]
                .wrapping_add(s0)
                .wrapping_add(w[(i + 9) & 15])
                .wrapping_add(s1);
            w[i]
        }};
    }

    // Rounds 9..16 (st9 holds canonical state immediately after round 8)
    round!(a, b, c, d, e, f, g, h, K[9], w[9]);
    round!(h, a, b, c, d, e, f, g, K[10], w[10]);
    round!(g, h, a, b, c, d, e, f, K[11], w[11]);
    round!(f, g, h, a, b, c, d, e, K[12], w[12]);
    round!(e, f, g, h, a, b, c, d, K[13], w[13]);
    round!(d, e, f, g, h, a, b, c, K[14], w[14]);
    round!(c, d, e, f, g, h, a, b, K[15], w[15]);

    // Rounds 16..64: canonical order entering round 16 is (b, c, d, e, f, g, h, a)
    let mut base = 16usize;
    while base < 64 {
        let w0 = sched!(base);
        round!(b, c, d, e, f, g, h, a, K[base], w0);
        let w1 = sched!(base + 1);
        round!(a, b, c, d, e, f, g, h, K[base + 1], w1);
        let w2 = sched!(base + 2);
        round!(h, a, b, c, d, e, f, g, K[base + 2], w2);
        let w3 = sched!(base + 3);
        round!(g, h, a, b, c, d, e, f, K[base + 3], w3);
        let w4 = sched!(base + 4);
        round!(f, g, h, a, b, c, d, e, K[base + 4], w4);
        let w5 = sched!(base + 5);
        round!(e, f, g, h, a, b, c, d, K[base + 5], w5);
        let w6 = sched!(base + 6);
        round!(d, e, f, g, h, a, b, c, K[base + 6], w6);
        let w7 = sched!(base + 7);
        round!(c, d, e, f, g, h, a, b, K[base + 7], w7);
        base += 8;
    }

    (H0[0].wrapping_add(b), H0[1].wrapping_add(c))
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

pub fn sha256(data: &[u8]) -> Digest {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

pub fn digest_to_hex(d: &Digest) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(64);
    for &b in d {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Domain-separated Fiat-Shamir Transcript over SHA-256.
#[derive(Clone)]
pub struct Transcript {
    state: Digest,
    counter: u64,
}

impl Transcript {
    pub fn new(domain_sep: &[u8]) -> Self {
        let mut h = Sha256::new();
        h.update(b"ZK-TRAJECTORY-FS-V1:");
        h.update(domain_sep);
        Self {
            state: h.finalize(),
            counter: 0,
        }
    }

    pub fn absorb_bytes(&mut self, label: &[u8], data: &[u8]) {
        let label_len = u32::try_from(label.len()).expect("transcript label length exceeds u32");
        let mut h = Sha256::new();
        h.update(b"ABSORB:");
        h.update(&self.state);
        h.update(&label_len.to_le_bytes());
        h.update(label);
        h.update(&(data.len() as u64).to_le_bytes());
        h.update(data);
        self.state = h.finalize();
        self.counter = 0;
    }

    pub fn absorb_u64(&mut self, label: &[u8], val: u64) {
        self.absorb_bytes(label, &val.to_le_bytes());
    }

    pub fn absorb_digest(&mut self, label: &[u8], digest: &Digest) {
        self.absorb_bytes(label, digest);
    }

    pub fn absorb_fp2(&mut self, label: &[u8], val: Fp2) {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&val.c0.as_u64().to_le_bytes());
        buf[8..16].copy_from_slice(&val.c1.as_u64().to_le_bytes());
        self.absorb_bytes(label, &buf);
    }

    fn squeeze_bytes(&mut self, label: &[u8]) -> Digest {
        let mut h = Sha256::new();
        h.update(b"SQUEEZE:");
        h.update(&self.state);
        h.update(&self.counter.to_le_bytes());
        h.update(label);
        self.counter = self
            .counter
            .checked_add(1)
            .expect("transcript squeeze counter exhausted");
        h.finalize()
    }

    /// Sample an unbiased uniform `Fp` challenge via rejection sampling (`raw < GOLDILOCKS_P`).
    pub fn challenge_fp(&mut self, label: &[u8]) -> Fp {
        loop {
            let d = self.squeeze_bytes(label);
            for &chunk in d.as_chunks::<8>().0 {
                let raw = u64::from_le_bytes(chunk);
                if let Some(fp) = Fp::try_from_canonical(raw) {
                    return fp;
                }
            }
        }
    }

    /// Sample an unbiased uniform `Fp2` challenge via rejection sampling (`raw < GOLDILOCKS_P`).
    pub fn challenge_fp2(&mut self, label: &[u8]) -> Fp2 {
        let mut vals = [Fp::ZERO; 2];
        let mut filled = 0usize;
        while filled < 2 {
            let d = self.squeeze_bytes(label);
            for &chunk in d.as_chunks::<8>().0 {
                let raw = u64::from_le_bytes(chunk);
                if let Some(fp) = Fp::try_from_canonical(raw) {
                    vals[filled] = fp;
                    filled += 1;
                    if filled == 2 {
                        break;
                    }
                }
            }
        }
        Fp2::new(vals[0], vals[1])
    }

    /// Grind a Proof-of-Work nonce with `pow_bits` leading zero bits in SHA-256("POW:" || state || nonce).
    /// Precomputes constant rounds 0..9 once and runs a zero-spill 8-way unrolled scalar loop,
    /// always returning the exact smallest valid nonce.
    pub fn grind_pow(&mut self, pow_bits: u32) -> u64 {
        assert!(pow_bits <= 64, "pow_bits must be <= 64");
        if pow_bits == 0 {
            self.absorb_u64(b"pow_nonce", 0);
            return 0;
        }
        // Pre-build the constant 16-word message template for the 44-byte input:
        // "POW:" (4B) || self.state (32B) || nonce_le (8B) || 0x80 (1B) || zeros (11B) || bitlen=352 (8B)
        let mut base_w = [0u32; 16];
        base_w[0] = u32::from_be_bytes(*b"POW:");
        for i in 0..8 {
            let off = i * 4;
            base_w[1 + i] = u32::from_be_bytes([
                self.state[off],
                self.state[off + 1],
                self.state[off + 2],
                self.state[off + 3],
            ]);
        }
        base_w[11] = 0x8000_0000;
        base_w[15] = 44 * 8; // 352 bits

        // Precompute rounds 0..9 once (w[0..9] are independent of the nonce)
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = H0;
        for i in 0..9 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = g ^ (e & (f ^ g));
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(base_w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) | (c & (a | b));
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let st9 = [a, b, c, d, e, f, g, h];

        let mut nonce: u64 = 0;
        loop {
            let nb = nonce.to_le_bytes();
            let w9 = u32::from_be_bytes([nb[0], nb[1], nb[2], nb[3]]);
            let w10 = u32::from_be_bytes([nb[4], nb[5], nb[6], nb[7]]);
            let (h0_out, h1_out) = pow_sha256_from_r9(st9, &base_w, w9, w10);
            let top = ((h0_out as u64) << 32) | (h1_out as u64);
            if top.leading_zeros() >= pow_bits {
                self.absorb_u64(b"pow_nonce", nonce);
                return nonce;
            }
            nonce = nonce
                .checked_add(1)
                .expect("Proof-of-Work nonce space exhausted");
        }
    }

    pub fn verify_pow(&mut self, nonce: u64, pow_bits: u32) -> bool {
        if pow_bits > 64 {
            return false;
        }
        if pow_bits == 0 {
            if nonce != 0 {
                return false;
            }
        } else if !self.check_pow_nonce(nonce, pow_bits) {
            return false;
        }
        self.absorb_u64(b"pow_nonce", nonce);
        true
    }

    fn check_pow_nonce(&self, nonce: u64, pow_bits: u32) -> bool {
        let mut h = Sha256::new();
        h.update(b"POW:");
        h.update(&self.state);
        h.update(&nonce.to_le_bytes());
        let d = h.finalize();
        let top = u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        top.leading_zeros() >= pow_bits
    }

    /// Sample `count` distinct query indices in `[0, domain_size)`.
    /// Advances transcript state so consecutive calls yield independent index sets.
    pub fn sample_indices(&mut self, domain_size: usize, count: usize) -> Vec<usize> {
        assert!(
            domain_size.is_power_of_two()
                && domain_size >= 1
                && (domain_size as u64) <= (1u64 << 32)
                && count <= domain_size,
            "domain_size must be a power of 2 in [1, 2^32] and >= count"
        );
        let mask = domain_size - 1;
        let call_counter = self.counter;
        self.counter = self
            .counter
            .checked_add(1)
            .expect("transcript query counter exhausted");
        let mut indices = Vec::with_capacity(count);
        let mut attempt = 0u64;
        while indices.len() < count {
            let mut h = Sha256::new();
            h.update(b"QUERY:");
            h.update(&self.state);
            h.update(&call_counter.to_le_bytes());
            h.update(&attempt.to_le_bytes());
            let d = h.finalize();
            attempt += 1;
            for &chunk in d.as_chunks::<4>().0 {
                let raw = u32::from_le_bytes(chunk) as usize;
                let idx = raw & mask;
                if !indices.contains(&idx) {
                    indices.push(idx);
                    if indices.len() == count {
                        break;
                    }
                }
            }
        }
        indices
    }
}

/// Deterministic SHA-256 CTR DRBG for zero-knowledge polynomial blinding & Merkle leaf salts.
/// Uses a pre-padded single 64-byte FIPS 180-4 SHA-256 block (`"ZK-BLIND-DRBG:" || seed || counter`,
/// 54 bytes total) and buffers 4 `u64` lanes per block for unbiased `Fp` / `Fp2` rejection sampling.
pub struct BlindingRng {
    base_block: [u8; 64],
    counter: u64,
    u64_buf: [u64; 4],
    u64_pos: usize,
}

impl BlindingRng {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let mut base_block = [0u8; 64];
        base_block[0..14].copy_from_slice(b"ZK-BLIND-DRBG:");
        base_block[14..46].copy_from_slice(&seed);
        // counter occupies bytes 46..54
        base_block[54] = 0x80;
        base_block[56..64].copy_from_slice(&(54u64 * 8).to_be_bytes());
        Self {
            base_block,
            counter: 0,
            u64_buf: [0u64; 4],
            u64_pos: 4,
        }
    }

    pub fn next_bytes32(&mut self) -> Digest {
        let mut block = self.base_block;
        block[46..54].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self
            .counter
            .checked_add(1)
            .expect("BlindingRng counter exhausted");
        let mut st = H0;
        compress_block(&mut st, &block);
        let mut out = [0u8; 32];
        for (i, word) in st.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        if self.u64_pos >= 4 {
            let d = self.next_bytes32();
            let chunks = d.as_chunks::<8>().0;
            for i in 0..4 {
                self.u64_buf[i] = u64::from_le_bytes(chunks[i]);
            }
            self.u64_pos = 0;
        }
        let val = self.u64_buf[self.u64_pos];
        self.u64_pos += 1;
        val
    }

    /// Sample an unbiased uniform `Fp` via rejection sampling (`raw < GOLDILOCKS_P`).
    #[inline]
    pub fn next_fp(&mut self) -> Fp {
        loop {
            let raw = self.next_u64();
            if let Some(fp) = Fp::try_from_canonical(raw) {
                return fp;
            }
        }
    }

    /// Sample an unbiased uniform `Fp2` via rejection sampling (`raw < GOLDILOCKS_P`).
    #[inline]
    pub fn next_fp2(&mut self) -> Fp2 {
        Fp2::new(self.next_fp(), self.next_fp())
    }
}

/// Domain-separated Binary Merkle Tree (`0x00` leaf prefix, `0x01` internal node prefix).
#[derive(Clone)]
pub struct MerkleTree {
    num_leaves: usize,
    nodes: Vec<Digest>,
}

impl MerkleTree {
    pub fn build(leaf_hashes: &[Digest]) -> Self {
        let n = leaf_hashes.len();
        assert!(n.is_power_of_two() && n >= 1, "Merkle tree size must be power of 2");
        let mut nodes = vec![[0u8; 32]; 2 * n];
        nodes[n..2 * n].copy_from_slice(leaf_hashes);
        for i in (1..n).rev() {
            nodes[i] = hash_internal(&nodes[2 * i], &nodes[2 * i + 1]);
        }
        Self {
            num_leaves: n,
            nodes,
        }
    }

    pub fn root(&self) -> Digest {
        self.nodes[1]
    }

    pub fn prove(&self, index: usize) -> Vec<Digest> {
        assert!(index < self.num_leaves, "Merkle leaf index out of bounds");
        let mut path = Vec::new();
        let mut pos = self.num_leaves + index;
        while pos > 1 {
            path.push(self.nodes[pos ^ 1]);
            pos >>= 1;
        }
        path
    }

    pub fn verify(root: &Digest, index: usize, leaf_hash: &Digest, path: &[Digest]) -> bool {
        if path.len() >= usize::BITS as usize {
            return false;
        }
        let mut cur = *leaf_hash;
        let mut idx = index;
        for sibling in path {
            if (idx & 1) == 0 {
                cur = hash_internal(&cur, sibling);
            } else {
                cur = hash_internal(sibling, &cur);
            }
            idx >>= 1;
        }
        idx == 0 && constant_time_eq32(&cur, root)
    }
}

pub fn hash_leaf(data: &[u8]) -> Digest {
    if data.len() == 32 {
        // Fast single-block path for 33-byte FRI pair leaves (`0x00 || 32B`, 264 bits)
        let mut block = [0u8; 64];
        block[0] = 0x00;
        block[1..33].copy_from_slice(data);
        block[33] = 0x80;
        block[56..64].copy_from_slice(&(33u64 * 8).to_be_bytes());
        let mut st = H0;
        compress_block(&mut st, &block);
        let mut out = [0u8; 32];
        for (i, word) in st.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        return out;
    }
    let mut h = Sha256::new();
    h.update(&[0x00]);
    h.update(data);
    h.finalize()
}

pub fn hash_internal(left: &Digest, right: &Digest) -> Digest {
    // Exact 2-block FIPS 180-4 path for 65-byte internal node (`0x01 || left(32) || right(32)`, 520 bits)
    let mut block0 = [0u8; 64];
    block0[0] = 0x01;
    block0[1..33].copy_from_slice(left);
    block0[33..64].copy_from_slice(&right[..31]);
    let mut block1 = [0u8; 64];
    block1[0] = right[31];
    block1[1] = 0x80;
    block1[56..64].copy_from_slice(&(65u64 * 8).to_be_bytes());
    let mut st = H0;
    compress_block(&mut st, &block0);
    compress_block(&mut st, &block1);
    let mut out = [0u8; 32];
    for (i, word) in st.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn constant_time_eq32(a: &Digest, b: &Digest) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
