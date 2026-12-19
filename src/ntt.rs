//! In-Place Iterative Cooley-Tukey Radix-2 Number Theoretic Transform (NTT/INTT)
//! and Coset Low-Degree Extension (LDE) over Goldilocks F_p and F_{p^2}.

use crate::ext::Fp2;
use crate::field::Fp;

fn bit_reverse_permute<T>(buf: &mut [T]) {
    let n = buf.len();
    let log_n = n.trailing_zeros();
    for i in 0..n {
        let j = (i as u32).reverse_bits() >> (32 - log_n);
        if i < j as usize {
            buf.swap(i, j as usize);
        }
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
