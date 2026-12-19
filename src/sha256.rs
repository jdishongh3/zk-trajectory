//! From-scratch FIPS 180-4 SHA-256, domain-separated Fiat-Shamir Sponge Transcript,
//! ChaCha20 CSPRNG blinding generator, and RFC 6962-style Binary Merkle Tree.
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
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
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

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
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
        let mut h = Sha256::new();
        h.update(b"ABSORB:");
        h.update(&self.state);
        h.update(&(label.len() as u32).to_le_bytes());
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
        self.counter += 1;
        h.finalize()
    }

    pub fn challenge_fp(&mut self, label: &[u8]) -> Fp {
        let d = self.squeeze_bytes(label);
        let raw = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        Fp::from_u64(raw)
    }

    pub fn challenge_fp2(&mut self, label: &[u8]) -> Fp2 {
        let d = self.squeeze_bytes(label);
        let a = u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]);
        let b = u64::from_le_bytes([d[8], d[9], d[10], d[11], d[12], d[13], d[14], d[15]]);
        Fp2::new(Fp::from_u64(a), Fp::from_u64(b))
    }

    /// Grind a Proof-of-Work nonce with `pow_bits` leading zero bits in SHA-256(state || nonce).
    pub fn grind_pow(&mut self, pow_bits: u32) -> u64 {
        if pow_bits == 0 {
            self.absorb_u64(b"pow_nonce", 0);
            return 0;
        }
        let mut nonce: u64 = 0;
        loop {
            if self.check_pow_nonce(nonce, pow_bits) {
                self.absorb_u64(b"pow_nonce", nonce);
                return nonce;
            }
            nonce = nonce.wrapping_add(1);
        }
    }

    pub fn verify_pow(&mut self, nonce: u64, pow_bits: u32) -> bool {
        if pow_bits > 0 && !self.check_pow_nonce(nonce, pow_bits) {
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
    pub fn sample_indices(&mut self, domain_size: usize, count: usize) -> Vec<usize> {
        let mask = domain_size - 1;
        let mut indices = Vec::with_capacity(count);
        let mut attempt = 0u64;
        while indices.len() < count {
            let mut h = Sha256::new();
            h.update(b"QUERY:");
            h.update(&self.state);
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

/// Deterministic ChaCha-like SHA-256 CTR DRBG for zero-knowledge polynomial blinding & leaf salts.
pub struct BlindingRng {
    seed: Digest,
    counter: u64,
}

impl BlindingRng {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self { seed, counter: 0 }
    }

    pub fn next_bytes32(&mut self) -> Digest {
        let mut h = Sha256::new();
        h.update(b"ZK-BLIND-DRBG:");
        h.update(&self.seed);
        h.update(&self.counter.to_le_bytes());
        self.counter += 1;
        h.finalize()
    }

    pub fn next_fp(&mut self) -> Fp {
        let d = self.next_bytes32();
        Fp::from_u64(u64::from_le_bytes([
            d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]))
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
        let mut path = Vec::new();
        let mut pos = self.num_leaves + index;
        while pos > 1 {
            path.push(self.nodes[pos ^ 1]);
            pos >>= 1;
        }
        path
    }

    pub fn verify(root: &Digest, index: usize, leaf_hash: &Digest, path: &[Digest]) -> bool {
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
        constant_time_eq32(&cur, root)
    }
}

pub fn hash_leaf(data: &[u8]) -> Digest {
    let mut h = Sha256::new();
    h.update(&[0x00]);
    h.update(data);
    h.finalize()
}

pub fn hash_internal(left: &Digest, right: &Digest) -> Digest {
    let mut h = Sha256::new();
    h.update(&[0x01]);
    h.update(left);
    h.update(right);
    h.finalize()
}

pub fn constant_time_eq32(a: &Digest, b: &Digest) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}
