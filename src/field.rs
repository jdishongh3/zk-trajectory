//! Goldilocks Prime Field F_p where p = 2^64 - 2^32 + 1 = 0xFFFFFFFF00000001.
//!
//! Algebraic properties ideal for transparent post-quantum zk-STARKs:
//! - 2-adicity = 32 (supports Radix-2 NTT up to 2^32 elements)
//! - Fast 128-bit reduction exploiting 2^64 == 2^32 - 1 (mod p) and 2^96 == -1 (mod p)
//! - Primitive root g = 7 is a quadratic non-residue, enabling F_{p^2} = F_p[u]/(u^2 - 7)

use core::ops::{Add, AddAssign, Div, Mul, MulAssign, Neg, Sub, SubAssign};

pub const GOLDILOCKS_P: u64 = 0xFFFF_FFFF_0000_0001;
pub const EPSILON: u64 = 0xFFFF_FFFF; // 2^32 - 1
/// Primitive 2^32-th root of unity: 7^((p-1)/2^32) mod p
pub const TWO_ADIC_ROOT: u64 = 1_753_635_133_440_165_772;
pub const COSET_SHIFT: u64 = 7;

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Fp(u64);

impl Fp {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self(1);
    pub const TWO: Self = Self(2);
    pub const COSET_GEN: Self = Self(COSET_SHIFT);

    #[inline]
    pub const fn new(v: u64) -> Self {
        if v >= GOLDILOCKS_P {
            Self(v - GOLDILOCKS_P)
        } else {
            Self(v)
        }
    }

    #[inline]
    pub const fn from_u64(v: u64) -> Self {
        Self::new(v)
    }

    /// Strict canonical constructor rejecting values `>= GOLDILOCKS_P` (prevents wire malleability).
    #[inline]
    pub const fn try_from_canonical(v: u64) -> Option<Self> {
        if v < GOLDILOCKS_P {
            Some(Self(v))
        } else {
            None
        }
    }

    #[inline]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Specialized 128-bit Goldilocks reduction using 2^64 ≡ ε and 2^96 ≡ -1 (mod p).
    #[inline]
    pub const fn reduce128(x: u128) -> Self {
        let x_lo = x as u64;
        let x_hi_64 = (x >> 64) as u64;
        let x_mid = x_hi_64 & EPSILON; // bits 64..95
        let x_hi = x_hi_64 >> 32;      // bits 96..127

        let (mut t0, borrow) = x_lo.overflowing_sub(x_hi);
        if borrow {
            // t0 = x_lo - x_hi + 2^64 >= P > EPSILON, so subtracting EPSILON never underflows.
            t0 -= EPSILON;
        }

        let t1 = x_mid.wrapping_mul(EPSILON);
        let (mut res, carry) = t0.overflowing_add(t1);
        if carry {
            res = res.wrapping_add(EPSILON);
        }
        if res >= GOLDILOCKS_P {
            res -= GOLDILOCKS_P;
        }
        Self(res)
    }

    #[inline]
    pub fn square(self) -> Self {
        Self::reduce128((self.0 as u128) * (self.0 as u128))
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

    /// Multiplicative inverse via optimal Goldilocks addition chain for `a^(p-2) mod p`.
    /// `p - 2 = 0xFFFFFFFE_FFFFFFFF = (2^32 - 2) * 2^32 + (2^32 - 1)`: 63 squarings + 9 muls
    /// (72 field ops vs 127 in generic binary exponentiation).
    /// Returns ZERO for ZERO (caller guards against zero divisors).
    #[inline]
    pub fn inv(self) -> Self {
        if self.0 == 0 {
            return Self::ZERO;
        }
        #[inline]
        fn sq_n(mut x: Fp, n: u32) -> Fp {
            for _ in 0..n {
                x = x.square();
            }
            x
        }
        let t2 = self.square() * self; // 2^2 - 1   (1 sq, 1 mul)
        let t3 = t2.square() * self; // 2^3 - 1   (2 sq, 2 mul)
        let t6 = sq_n(t3, 3) * t3; // 2^6 - 1   (5 sq, 3 mul)
        let t12 = sq_n(t6, 6) * t6; // 2^12 - 1  (11 sq, 4 mul)
        let t24 = sq_n(t12, 12) * t12; // 2^24 - 1  (23 sq, 5 mul)
        let t30 = sq_n(t24, 6) * t6; // 2^30 - 1  (29 sq, 6 mul)
        let t31 = t30.square() * self; // 2^31 - 1  (30 sq, 7 mul)
        let t31_x2 = t31.square(); // 2^32 - 2  (31 sq, 7 mul)
        let t32 = t31_x2 * self; // 2^32 - 1  (31 sq, 8 mul)
        let hi = sq_n(t31_x2, 32); // 2^64 - 2^33 (63 sq, 8 mul)
        hi * t32 // 2^64 - 2^32 - 1 = p - 2 (63 sq, 9 mul)
    }

    /// Montgomery batch inversion: computes `values[i].inv()` for all entries using 1 inversion.
    /// Zero entries map to `Fp::ZERO` without affecting non-zero entries.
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

    /// Exact primitive 2^log_n-th root of unity in F_p.
    pub fn root_of_unity(log_n: u32) -> Self {
        assert!(log_n <= 32, "Goldilocks 2-adicity is 32");
        let mut r = Self(TWO_ADIC_ROOT);
        for _ in log_n..32 {
            r = r.square();
        }
        r
    }
}

impl Add for Fp {
    type Output = Self;
    #[inline]
    fn add(self, rhs: Self) -> Self {
        let (mut s, carry) = self.0.overflowing_add(rhs.0);
        if carry {
            s = s.wrapping_add(EPSILON);
        }
        if s >= GOLDILOCKS_P {
            s -= GOLDILOCKS_P;
        }
        Self(s)
    }
}

impl AddAssign for Fp {
    #[inline]
    fn add_assign(&mut self, rhs: Self) {
        *self = *self + rhs;
    }
}

impl Sub for Fp {
    type Output = Self;
    #[inline]
    fn sub(self, rhs: Self) -> Self {
        let (mut d, borrow) = self.0.overflowing_sub(rhs.0);
        if borrow {
            d = d.wrapping_sub(EPSILON);
        }
        Self(d)
    }
}

impl SubAssign for Fp {
    #[inline]
    fn sub_assign(&mut self, rhs: Self) {
        *self = *self - rhs;
    }
}

impl Neg for Fp {
    type Output = Self;
    #[inline]
    fn neg(self) -> Self {
        if self.0 == 0 {
            Self::ZERO
        } else {
            Self(GOLDILOCKS_P - self.0)
        }
    }
}

impl Mul for Fp {
    type Output = Self;
    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self::reduce128((self.0 as u128) * (rhs.0 as u128))
    }
}

impl MulAssign for Fp {
    #[inline]
    fn mul_assign(&mut self, rhs: Self) {
        *self = *self * rhs;
    }
}

impl Div for Fp {
    type Output = Self;
    #[allow(clippy::suspicious_arithmetic_impl)]
    #[inline]
    fn div(self, rhs: Self) -> Self {
        self * rhs.inv()
    }
}
