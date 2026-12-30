//! Quadratic Extension Field F_{p^2} = F_p[u] / (u^2 - 7) for 128-bit STARK Soundness.
//!
//! Because W = 7 is a quadratic non-residue in Goldilocks F_p (7^((p-1)/2) == -1 mod p),
//! X^2 - 7 is irreducible over F_p. Lifting out-of-domain DEEP-ALI challenges and FRI
//! folding betas to F_{p^2} provides ~128-bit verifier challenge soundness.

use core::ops::{Add, AddAssign, Div, Mul, MulAssign, Neg, Sub, SubAssign};

use crate::field::Fp;

const NON_RESIDUE: Fp = Fp::new(7);

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Fp2 {
    pub c0: Fp,
    pub c1: Fp,
}

impl Fp2 {
    pub const ZERO: Self = Self {
        c0: Fp::ZERO,
        c1: Fp::ZERO,
    };
    pub const ONE: Self = Self {
        c0: Fp::ONE,
        c1: Fp::ZERO,
    };

    #[inline]
    pub const fn new(c0: Fp, c1: Fp) -> Self {
        Self { c0, c1 }
    }

    #[inline]
    pub const fn from_base(c0: Fp) -> Self {
        Self { c0, c1: Fp::ZERO }
    }

    #[inline]
    pub fn mul_base(self, s: Fp) -> Self {
        Self {
            c0: self.c0 * s,
            c1: self.c1 * s,
        }
    }

    #[inline]
    pub fn square(self) -> Self {
        let a0_sq = self.c0.square();
        let a1_sq = self.c1.square();
        let cross = self.c0 * self.c1;
        Self {
            c0: a0_sq + NON_RESIDUE * a1_sq,
            c1: cross + cross,
        }
    }

    pub fn pow(self, mut exp: u64) -> Self {
        let mut base = self;
        let mut acc = Self::ONE;
        while exp > 0 {
            if (exp & 1) == 1 {
                acc *= base;
            }
            base = base.square();
            exp >>= 1;
        }
        acc
    }

    /// Inverse in F_{p^2}: (a0 + a1*u)^-1 = (a0 - a1*u) / (a0^2 - 7*a1^2).
    pub fn inv(self) -> Self {
        let norm = self.c0.square() - NON_RESIDUE * self.c1.square();
        let norm_inv = norm.inv();
        Self {
            c0: self.c0 * norm_inv,
            c1: -self.c1 * norm_inv,
        }
    }

    /// Montgomery batch inversion over F_{p^2}: computes all inverses using 1 F_p inversion.
    /// Zero entries map to `Fp2::ZERO` without affecting non-zero entries.
    pub fn batch_inv(values: &[Self]) -> Vec<Self> {
        let n = values.len();
        if n == 0 {
            return Vec::new();
        }
        let mut prefixes = Vec::with_capacity(n);
        let mut acc = Self::ONE;
        for &v in values {
            prefixes.push(acc);
            if v != Self::ZERO {
                acc *= v;
            }
        }
        let mut inv_acc = acc.inv();
        let mut out = vec![Self::ZERO; n];
        for i in (0..n).rev() {
            let v = values[i];
            if v != Self::ZERO {
                out[i] = prefixes[i] * inv_acc;
                inv_acc *= v;
            }
        }
        out
    }

    /// Evaluate a base-field polynomial P(X) = sum c_i X^i at an extension-field point z in F_{p^2}.
    pub fn eval_base_poly(coeffs: &[Fp], z: Fp2) -> Fp2 {
        let mut acc = Fp2::ZERO;
        for &c in coeffs.iter().rev() {
            acc = acc * z + Fp2::from_base(c);
        }
        acc
    }

    /// Evaluate an extension-field polynomial P(X) = sum c_i X^i at z in F_{p^2}.
    pub fn eval_poly(coeffs: &[Fp2], z: Fp2) -> Fp2 {
        let mut acc = Fp2::ZERO;
        for &c in coeffs.iter().rev() {
            acc = acc * z + c;
        }
        acc
    }
}

impl Add for Fp2 {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 + rhs.c0,
            c1: self.c1 + rhs.c1,
        }
    }
}

impl AddAssign for Fp2 {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sub for Fp2 {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self {
            c0: self.c0 - rhs.c0,
            c1: self.c1 - rhs.c1,
        }
    }
}

impl SubAssign for Fp2 {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl Neg for Fp2 {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        Self {
            c0: -self.c0,
            c1: -self.c1,
        }
    }
}

impl Mul for Fp2 {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        // Karatsuba over F_p[u]/(u^2 - 7): 3 F_p muls + 1 const mul-by-7
        let a0b0 = self.c0 * rhs.c0;
        let a1b1 = self.c1 * rhs.c1;
        let c0 = a0b0 + NON_RESIDUE * a1b1;
        let c1 = (self.c0 + self.c1) * (rhs.c0 + rhs.c1) - a0b0 - a1b1;
        Self { c0, c1 }
    }
}

impl MulAssign for Fp2 {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Div for Fp2 {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)]
    #[inline]
    fn div(self, rhs: Self) -> Self {
        self * rhs.inv()
    }
}
