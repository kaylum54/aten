//! The secure field QM31 = CM31[u] / (u^2 - 2 - i), CM31 = M31[i] / (i^2 + 1), M31 = Z / (2^31 - 1),
//! as upstream's `stwo::core::fields` defines it at the pinned commit. Every limb is kept in
//! [0, P), so equal elements have equal limbs. The equality gate (tools/gen-constraints) checks this
//! arithmetic against upstream's on every program.

use core::ops::{Add, Mul, Neg, Sub};

pub const P: u32 = (1 << 31) - 1;

fn add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= P {
        s - P
    } else {
        s
    }
}

fn neg(a: u32) -> u32 {
    if a == 0 {
        0
    } else {
        P - a
    }
}

fn sub(a: u32, b: u32) -> u32 {
    add(a, neg(b))
}

/// Upstream's `M31::reduce` of a product below 2^62.
fn mul(a: u32, b: u32) -> u32 {
    let v = u64::from(a) * u64::from(b);
    ((((v >> 31) + v + 1) >> 31) + v) as u32 & P
}

/// a^(P - 2); `None` for zero.
fn inverse(a: u32) -> Option<u32> {
    if a == 0 {
        return None;
    }
    let (mut base, mut exp, mut res) = (a, P - 2, 1);
    while exp > 0 {
        if exp & 1 == 1 {
            res = mul(res, base);
        }
        base = mul(base, base);
        exp >>= 1;
    }
    Some(res)
}

/// a + bi.
#[derive(Clone, Copy)]
struct CM31(u32, u32);

impl CM31 {
    fn add(self, o: Self) -> Self {
        CM31(add(self.0, o.0), add(self.1, o.1))
    }
    fn sub(self, o: Self) -> Self {
        CM31(sub(self.0, o.0), sub(self.1, o.1))
    }
    fn mul(self, o: Self) -> Self {
        CM31(sub(mul(self.0, o.0), mul(self.1, o.1)), add(mul(self.0, o.1), mul(self.1, o.0)))
    }
    fn neg(self) -> Self {
        CM31(neg(self.0), neg(self.1))
    }
    fn inverse(self) -> Option<Self> {
        let n = inverse(add(mul(self.0, self.0), mul(self.1, self.1)))?;
        Some(CM31(mul(self.0, n), mul(neg(self.1), n)))
    }
}

/// u^2 = 2 + i.
const R: CM31 = CM31(2, 1);

/// (a + bi) + (c + di)u, as upstream's `QM31::from_u32_unchecked(a, b, c, d)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QM31([u32; 4]);

impl QM31 {
    pub const ZERO: Self = QM31([0; 4]);
    pub const ONE: Self = QM31([1, 0, 0, 0]);

    /// `None` unless every limb is below P.
    pub fn from_u32s(limbs: [u32; 4]) -> Option<Self> {
        limbs.iter().all(|&x| x < P).then_some(QM31(limbs))
    }

    pub fn from_m31(x: u32) -> Option<Self> {
        Self::from_u32s([x, 0, 0, 0])
    }

    pub fn to_u32s(self) -> [u32; 4] {
        self.0
    }

    fn parts(self) -> (CM31, CM31) {
        (CM31(self.0[0], self.0[1]), CM31(self.0[2], self.0[3]))
    }

    fn from_parts(a: CM31, b: CM31) -> Self {
        QM31([a.0, a.1, b.0, b.1])
    }

    /// (a + bu)^-1 = (a - bu) / (a^2 - (2 + i)b^2); `None` for zero.
    pub fn inverse(self) -> Option<Self> {
        let (a, b) = self.parts();
        let denom = a.mul(a).sub(R.mul(b.mul(b)));
        let d = denom.inverse()?;
        Some(Self::from_parts(a.mul(d), b.neg().mul(d)))
    }

    /// Upstream's `SecureField::from_partial_evals`: e0 + e1 i + e2 u + e3 iu.
    pub fn from_partial_evals(e: [Self; 4]) -> Self {
        e[0] + e[1] * QM31([0, 1, 0, 0]) + e[2] * QM31([0, 0, 1, 0]) + e[3] * QM31([0, 0, 0, 1])
    }
}

impl Add for QM31 {
    type Output = Self;
    fn add(self, o: Self) -> Self {
        QM31([add(self.0[0], o.0[0]), add(self.0[1], o.0[1]), add(self.0[2], o.0[2]), add(self.0[3], o.0[3])])
    }
}

impl Sub for QM31 {
    type Output = Self;
    fn sub(self, o: Self) -> Self {
        QM31([sub(self.0[0], o.0[0]), sub(self.0[1], o.0[1]), sub(self.0[2], o.0[2]), sub(self.0[3], o.0[3])])
    }
}

impl Neg for QM31 {
    type Output = Self;
    fn neg(self) -> Self {
        QM31(self.0.map(neg))
    }
}

impl Mul for QM31 {
    type Output = Self;
    /// (a + bu)(c + du) = (ac + Rbd) + (ad + bc)u.
    fn mul(self, o: Self) -> Self {
        let ((a, b), (c, d)) = (self.parts(), o.parts());
        Self::from_parts(a.mul(c).add(R.mul(b.mul(d))), a.mul(d).add(b.mul(c)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverse_and_identities() {
        let x = QM31::from_u32s([3, P - 1, 12345, 7]).unwrap();
        assert_eq!(x * x.inverse().unwrap(), QM31::ONE);
        assert_eq!(QM31::ZERO.inverse(), None);
        assert_eq!(x - x, QM31::ZERO);
        assert_eq!(x + (-x), QM31::ZERO);
        // u^2 = 2 + i.
        let u = QM31([0, 0, 1, 0]);
        assert_eq!(u * u, QM31([2, 1, 0, 0]));
        assert_eq!(QM31::from_m31(P), None);
    }
}
