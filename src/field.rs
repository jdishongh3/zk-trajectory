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

    /// Multiplicative inverse via Fermat's Little Theorem: a^(p-2) mod p.
    /// Returns ZERO for ZERO (caller guards against zero divisors).
    pub fn inv(self) -> Self {
        if self.0 == 0 {
            return Self::ZERO;
        }
        self.pow(GOLDILOCKS_P - 2)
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
