//! In-Place Iterative Cooley-Tukey Radix-2 Number Theoretic Transform (NTT/INTT)
//! and Coset Low-Degree Extension (LDE) over Goldilocks F_p and F_{p^2}.

use crate::ext::Fp2;
use crate::field::Fp;

fn bit_reverse_permute<T>(buf: &mut [T]) {
    let n = buf.len();
    assert!(
        n.is_power_of_two() && (n as u64) <= (1u64 << 32),
        "NTT size must be a power of 2 <= 2^32"
    );
    if n <= 1 {
        return;
    }
    let log_n = n.trailing_zeros();
    for i in 0..n {
        let j = (i as u32).reverse_bits() >> (32 - log_n);
        if i < j as usize {
            buf.swap(i, j as usize);
        }
    }
}

/// Reusable precomputed Radix-2 NTT & Coset LDE plan caching twiddles and shift powers.
#[derive(Clone, Debug)]
pub struct NttPlan {
    size: usize,
    stage_twiddles: Vec<Vec<Fp>>,
    inv_size: Fp,
    shift_pows: Vec<Fp>,
    inv_shift_pows: Vec<Fp>,
}

impl NttPlan {
    pub fn new(size: usize, shift: Fp) -> Self {
        assert!(
            size.is_power_of_two() && size >= 1 && (size as u64) <= (1u64 << 32),
            "NTT plan size must be a power of 2 in [1, 2^32]"
        );
        assert!(shift != Fp::ZERO, "coset shift must be non-zero");
        let mut stage_twiddles = Vec::with_capacity(size.trailing_zeros() as usize);
        let mut len = 2usize;
        let mut log_len = 1u32;
        while len <= size {
            let half = len / 2;
            let w_len = Fp::root_of_unity(log_len);
            let mut tw = Vec::with_capacity(half);
            let mut w = Fp::ONE;
            for _ in 0..half {
                tw.push(w);
                w *= w_len;
            }
            stage_twiddles.push(tw);
            len <<= 1;
            log_len += 1;
        }
        let inv_size = Fp::from_u64(size as u64).inv();
        let mut shift_pows = Vec::with_capacity(size);
        let mut inv_shift_pows = Vec::with_capacity(size);
        let inv_shift = shift.inv();
        let mut sp = Fp::ONE;
        let mut isp = Fp::ONE;
        for _ in 0..size {
            shift_pows.push(sp);
            inv_shift_pows.push(isp);
            sp *= shift;
            isp *= inv_shift;
        }
        Self {
            size,
            stage_twiddles,
            inv_size,
            shift_pows,
            inv_shift_pows,
        }
    }

    pub fn ntt_fp(&self, a: &mut [Fp]) {
        assert_eq!(a.len(), self.size);
        if self.size <= 1 {
            return;
        }
        bit_reverse_permute(a);
        for tw in &self.stage_twiddles {
            let half = tw.len();
            let len = half << 1;
            for chunk in a.chunks_exact_mut(len) {
                for (j, &w) in tw.iter().enumerate() {
                    let u = chunk[j];
                    let v = chunk[j + half] * w;
                    chunk[j] = u + v;
                    chunk[j + half] = u - v;
                }
            }
        }
    }

    pub fn intt_fp(&self, a: &mut [Fp]) {
        assert_eq!(a.len(), self.size);
        if self.size <= 1 {
            return;
        }
        self.ntt_fp(a);
        a[1..].reverse();
        for x in a.iter_mut() {
            *x *= self.inv_size;
        }
    }

    pub fn ntt_fp2(&self, a: &mut [Fp2]) {
        assert_eq!(a.len(), self.size);
        if self.size <= 1 {
            return;
        }
        bit_reverse_permute(a);
        for tw in &self.stage_twiddles {
            let half = tw.len();
            let len = half << 1;
            for chunk in a.chunks_exact_mut(len) {
                for (j, &w) in tw.iter().enumerate() {
                    let u = chunk[j];
                    let v = chunk[j + half].mul_base(w);
                    chunk[j] = u + v;
                    chunk[j + half] = u - v;
                }
            }
        }
    }

    pub fn coset_lde_fp(&self, coeffs: &[Fp]) -> Vec<Fp> {
        assert!(coeffs.len() <= self.size);
        let mut evals = vec![Fp::ZERO; self.size];
        for (dst, (&c, &sp)) in evals
            .iter_mut()
            .zip(coeffs.iter().zip(self.shift_pows.iter()))
        {
            *dst = c * sp;
        }
        self.ntt_fp(&mut evals);
        evals
    }

    pub fn coset_lde_fp2(&self, coeffs: &[Fp2]) -> Vec<Fp2> {
        assert!(coeffs.len() <= self.size);
        let mut evals = vec![Fp2::ZERO; self.size];
        for (dst, (&c, &sp)) in evals
            .iter_mut()
            .zip(coeffs.iter().zip(self.shift_pows.iter()))
        {
            *dst = c.mul_base(sp);
        }
        self.ntt_fp2(&mut evals);
        evals
    }

    pub fn coset_intt_fp2(&self, evals: &[Fp2]) -> Vec<Fp2> {
        assert_eq!(evals.len(), self.size);
        let mut a = evals.to_vec();
        if self.size > 1 {
            self.ntt_fp2(&mut a);
            a[1..].reverse();
            for (c, &isp) in a.iter_mut().zip(self.inv_shift_pows.iter()) {
                *c = c.mul_base(self.inv_size * isp);
            }
        } else if self.size == 1 {
            a[0] = a[0].mul_base(self.inv_shift_pows[0]);
        }
        a
    }
}

/// Forward Radix-2 NTT in place over Goldilocks F_p.
pub fn ntt_fp(a: &mut [Fp]) {
    let n = a.len();
    assert!(n.is_power_of_two());
    if n <= 1 {
        return;
    }
    bit_reverse_permute(a);
    let mut len = 2;
    let mut log_len = 1u32;
    while len <= n {
        let w_len = Fp::root_of_unity(log_len);
        let half = len / 2;
        for chunk in a.chunks_exact_mut(len) {
            let mut w = Fp::ONE;
            for j in 0..half {
                let u = chunk[j];
                let v = chunk[j + half] * w;
                chunk[j] = u + v;
                chunk[j + half] = u - v;
                w *= w_len;
            }
        }
        len <<= 1;
        log_len += 1;
    }
}

/// Inverse Radix-2 NTT in place over Goldilocks F_p.
pub fn intt_fp(a: &mut [Fp]) {
    let n = a.len();
    assert!(n.is_power_of_two());
    if n <= 1 {
        return;
    }
    ntt_fp(a);
    a[1..].reverse();
    let inv_n = Fp::from_u64(n as u64).inv();
    for x in a.iter_mut() {
        *x *= inv_n;
    }
}

/// Evaluate polynomial `coeffs` on shifted coset `shift * H_m` where `m = lde_size`.
pub fn coset_lde_fp(coeffs: &[Fp], lde_size: usize, shift: Fp) -> Vec<Fp> {
    assert!(lde_size >= coeffs.len() && lde_size.is_power_of_two());
    assert!(shift != Fp::ZERO, "coset shift must be non-zero");
    let mut evals = vec![Fp::ZERO; lde_size];
    let mut shift_pow = Fp::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        evals[i] = c * shift_pow;
        shift_pow *= shift;
    }
    ntt_fp(&mut evals);
    evals
}

/// Interpolate a polynomial from its evaluations on shifted coset `shift * H_m` over F_{p^2}.
pub fn coset_intt_fp2(evals: &[Fp2], shift: Fp) -> Vec<Fp2> {
    let n = evals.len();
    assert!(n.is_power_of_two());
    assert!(shift != Fp::ZERO, "coset shift must be non-zero");
    let mut a = evals.to_vec();
    if n > 1 {
        bit_reverse_permute(&mut a);
        let mut len = 2;
        let mut log_len = 1u32;
        while len <= n {
            let w_len = Fp::root_of_unity(log_len);
            let half = len / 2;
            for chunk in a.chunks_exact_mut(len) {
                let mut w = Fp::ONE;
                for j in 0..half {
                    let u = chunk[j];
                    let v = chunk[j + half].mul_base(w);
                    chunk[j] = u + v;
                    chunk[j + half] = u - v;
                    w *= w_len;
                }
            }
            len <<= 1;
            log_len += 1;
        }
        a[1..].reverse();
        let inv_n = Fp::from_u64(n as u64).inv();
        for x in a.iter_mut() {
            *x = x.mul_base(inv_n);
        }
    }
    let inv_shift = shift.inv();
    let mut pow = Fp::ONE;
    for c in a.iter_mut() {
        *c = c.mul_base(pow);
        pow *= inv_shift;
    }
    a
}

/// Evaluate an F_{p^2} polynomial on shifted coset `shift * H_m`.
pub fn coset_lde_fp2(coeffs: &[Fp2], lde_size: usize, shift: Fp) -> Vec<Fp2> {
    assert!(lde_size >= coeffs.len() && lde_size.is_power_of_two());
    assert!(shift != Fp::ZERO, "coset shift must be non-zero");
    let mut a = vec![Fp2::ZERO; lde_size];
    let mut pow = Fp::ONE;
    for (i, &c) in coeffs.iter().enumerate() {
        a[i] = c.mul_base(pow);
        pow *= shift;
    }
    if lde_size > 1 {
        bit_reverse_permute(&mut a);
        let mut len = 2;
        let mut log_len = 1u32;
        while len <= lde_size {
            let w_len = Fp::root_of_unity(log_len);
            let half = len / 2;
            for chunk in a.chunks_exact_mut(len) {
                let mut w = Fp::ONE;
                for j in 0..half {
                    let u = chunk[j];
                    let v = chunk[j + half].mul_base(w);
                    chunk[j] = u + v;
                    chunk[j + half] = u - v;
                    w *= w_len;
                }
            }
            len <<= 1;
            log_len += 1;
        }
    }
    a
}
