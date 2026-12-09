//! The secure field QM31 = CM31[u] / (u^2 - 2 - i), CM31 = M31[i] / (i^2 + 1), M31 = Z / (2^31 - 1),
//! as upstream's `stwo::core::fields` defines it at the pinned commit. Every limb is kept in
//! [0, P), so equal elements have equal limbs. The equality gate (tools/gen-constraints) checks this
//! arithmetic against upstream's on every program.

use core::ops::{Add, Mul, Neg, Sub};

pub const P: u32 = (1 << 31) - 1;

#[inline(always)]
fn add(a: u32, b: u32) -> u32 {
    let s = a + b;
    if s >= P {
        s - P
    } else {
        s
    }
}

#[inline(always)]
fn neg(a: u32) -> u32 {
    if a == 0 {
        0
    } else {
        P - a
    }
}

#[inline(always)]
fn sub(a: u32, b: u32) -> u32 {
    if a >= b {
        a - b
    } else {
        a + (P - b)
    }
}

/// Upstream's `M31::reduce` of a product below 2^62.
#[inline(always)]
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
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        CM31(add(self.0, o.0), add(self.1, o.1))
    }
    #[inline(always)]
    fn sub(self, o: Self) -> Self {
        CM31(sub(self.0, o.0), sub(self.1, o.1))
    }
    /// Karatsuba multiplication over M31: 3 M31 muls instead of 4.
    #[inline(always)]
    fn mul(self, o: Self) -> Self {
        let p0 = mul(self.0, o.0);
        let p1 = mul(self.1, o.1);
        let p2 = mul(add(self.0, self.1), add(o.0, o.1));
        CM31(sub(p0, p1), sub(p2, add(p0, p1)))
    }
    /// Multiply by `R = 2 + i`: `(2 + i)(x + yi) = (2x - y) + (x + 2y)i` (0 M31 muls).
    #[inline(always)]
    fn mul_r(self) -> Self {
        CM31(
            sub(add(self.0, self.0), self.1),
            add(self.0, add(self.1, self.1)),
        )
    }
    #[inline(always)]
    fn neg(self) -> Self {
        CM31(neg(self.0), neg(self.1))
    }
    fn inverse(self) -> Option<Self> {
        let n = inverse(add(mul(self.0, self.0), mul(self.1, self.1)))?;
        Some(CM31(mul(self.0, n), mul(neg(self.1), n)))
    }
}

/// (a + bi) + (c + di)u, as upstream's `QM31::from_u32_unchecked(a, b, c, d)`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QM31([u32; 4]);

impl QM31 {
    pub const ZERO: Self = QM31([0; 4]);
    pub const ONE: Self = QM31([1, 0, 0, 0]);

    /// `None` unless every limb is below P.
    #[inline(always)]
    pub fn from_u32s(limbs: [u32; 4]) -> Option<Self> {
        if limbs[0] < P && limbs[1] < P && limbs[2] < P && limbs[3] < P {
            Some(QM31(limbs))
        } else {
            None
        }
    }

    #[inline(always)]
    pub fn from_m31(x: u32) -> Option<Self> {
        Self::from_u32s([x, 0, 0, 0])
    }

    #[inline(always)]
    pub fn to_u32s(self) -> [u32; 4] {
        self.0
    }

    #[inline(always)]
    fn parts(self) -> (CM31, CM31) {
        (CM31(self.0[0], self.0[1]), CM31(self.0[2], self.0[3]))
    }

    #[inline(always)]
    fn from_parts(a: CM31, b: CM31) -> Self {
        QM31([a.0, a.1, b.0, b.1])
    }

    /// (a + bu)^-1 = (a - bu) / (a^2 - (2 + i)b^2); `None` for zero.
    pub fn inverse(self) -> Option<Self> {
        let (a, b) = self.parts();
        let denom = a.mul(a).sub(b.mul(b).mul_r());
        let d = denom.inverse()?;
        Some(Self::from_parts(a.mul(d), b.neg().mul(d)))
    }

    /// Upstream's `SecureField::from_partial_evals`: e0 + e1 i + e2 u + e3 iu.
    #[inline(always)]
    pub fn from_partial_evals(e: [Self; 4]) -> Self {
        let e1_i = QM31([neg(e[1].0[1]), e[1].0[0], neg(e[1].0[3]), e[1].0[2]]);
        let (c2, d2) = e[2].parts();
        let e2_u = Self::from_parts(d2.mul_r(), c2);
        let (c3, d3) = e[3].parts();
        let e3_iu = Self::from_parts(
            CM31(neg(d3.1), d3.0).mul_r(),
            CM31(neg(c3.1), c3.0),
        );
        e[0] + e1_i + e2_u + e3_iu
    }
}

impl Add for QM31 {
    type Output = Self;
    #[inline(always)]
    fn add(self, o: Self) -> Self {
        QM31([add(self.0[0], o.0[0]), add(self.0[1], o.0[1]), add(self.0[2], o.0[2]), add(self.0[3], o.0[3])])
    }
}

impl Sub for QM31 {
    type Output = Self;
    #[inline(always)]
    fn sub(self, o: Self) -> Self {
        QM31([sub(self.0[0], o.0[0]), sub(self.0[1], o.0[1]), sub(self.0[2], o.0[2]), sub(self.0[3], o.0[3])])
    }
}

impl Neg for QM31 {
    type Output = Self;
    #[inline(always)]
    fn neg(self) -> Self {
        QM31([neg(self.0[0]), neg(self.0[1]), neg(self.0[2]), neg(self.0[3])])
    }
}

impl Mul for QM31 {
    type Output = Self;
    /// Karatsuba over CM31 with zero-mul `R = 2 + i`: 9 M31 muls instead of 20.
    /// `(a + bu)(c + du) = (ac + R*bd) + ((a + b)(c + d) - ac - bd)u`.
    #[inline(always)]
    fn mul(self, o: Self) -> Self {
        let ((a, b), (c, d)) = (self.parts(), o.parts());
        let ac = a.mul(c);
        let bd = b.mul(d);
        let ad_bc = a.add(b).mul(c.add(d)).sub(ac).sub(bd);
        Self::from_parts(ac.add(bd.mul_r()), ad_bc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Original schoolbook implementation retained verbatim as the test reference.
    fn ref_add(a: u32, b: u32) -> u32 {
        let s = a + b;
        if s >= P { s - P } else { s }
    }
    fn ref_neg(a: u32) -> u32 {
        if a == 0 { 0 } else { P - a }
    }
    fn ref_sub(a: u32, b: u32) -> u32 {
        ref_add(a, ref_neg(b))
    }
    fn ref_mul(a: u32, b: u32) -> u32 {
        let v = u64::from(a) * u64::from(b);
        ((((v >> 31) + v + 1) >> 31) + v) as u32 & P
    }
    fn ref_cm31_add(a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
        (ref_add(a.0, b.0), ref_add(a.1, b.1))
    }
    fn ref_cm31_sub(a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
        (ref_sub(a.0, b.0), ref_sub(a.1, b.1))
    }
    fn ref_cm31_neg(a: (u32, u32)) -> (u32, u32) {
        (ref_neg(a.0), ref_neg(a.1))
    }
    fn ref_cm31_mul(a: (u32, u32), b: (u32, u32)) -> (u32, u32) {
        (
            ref_sub(ref_mul(a.0, b.0), ref_mul(a.1, b.1)),
            ref_add(ref_mul(a.0, b.1), ref_mul(a.1, b.0)),
        )
    }
    fn ref_qm31_add(x: [u32; 4], y: [u32; 4]) -> [u32; 4] {
        [ref_add(x[0], y[0]), ref_add(x[1], y[1]), ref_add(x[2], y[2]), ref_add(x[3], y[3])]
    }
    fn ref_qm31_sub(x: [u32; 4], y: [u32; 4]) -> [u32; 4] {
        [ref_sub(x[0], y[0]), ref_sub(x[1], y[1]), ref_sub(x[2], y[2]), ref_sub(x[3], y[3])]
    }
    fn ref_qm31_mul(x: [u32; 4], y: [u32; 4]) -> [u32; 4] {
        let (a, b) = ((x[0], x[1]), (x[2], x[3]));
        let (c, d) = ((y[0], y[1]), (y[2], y[3]));
        let r = (2u32, 1u32);
        let lo = ref_cm31_add(ref_cm31_mul(a, c), ref_cm31_mul(r, ref_cm31_mul(b, d)));
        let hi = ref_cm31_add(ref_cm31_mul(a, d), ref_cm31_mul(b, c));
        [lo.0, lo.1, hi.0, hi.1]
    }
    fn ref_qm31_from_partial_evals(e: [[u32; 4]; 4]) -> [u32; 4] {
        let t1 = ref_qm31_mul(e[1], [0, 1, 0, 0]);
        let t2 = ref_qm31_mul(e[2], [0, 0, 1, 0]);
        let t3 = ref_qm31_mul(e[3], [0, 0, 0, 1]);
        ref_qm31_add(ref_qm31_add(ref_qm31_add(e[0], t1), t2), t3)
    }
    fn ref_qm31_inverse(x: [u32; 4]) -> Option<[u32; 4]> {
        let (a, b) = ((x[0], x[1]), (x[2], x[3]));
        let denom = ref_cm31_sub(ref_cm31_mul(a, a), ref_cm31_mul((2, 1), ref_cm31_mul(b, b)));
        let n = inverse(ref_add(ref_mul(denom.0, denom.0), ref_mul(denom.1, denom.1)))?;
        let d = (ref_mul(denom.0, n), ref_mul(ref_neg(denom.1), n));
        let lo = ref_cm31_mul(a, d);
        let hi = ref_cm31_mul(ref_cm31_neg(b), d);
        Some([lo.0, lo.1, hi.0, hi.1])
    }

    fn next_u32_m31(state: &mut u64) -> u32 {
        let mut s = *state;
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *state = s;
        ((s as u32) & P) % P
    }

    fn next_qm31(state: &mut u64) -> [u32; 4] {
        [
            next_u32_m31(state),
            next_u32_m31(state),
            next_u32_m31(state),
            next_u32_m31(state),
        ]
    }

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

    #[test]
    fn optimized_ops_match_schoolbook_reference_on_edges_and_100k_random() {
        let edges: [u32; 8] = [0, 1, 2, (1 << 30) - 1, 1 << 30, P - 2, P - 1, 123456789];

        // All pairs of edge CM31 values.
        for &a0 in &edges {
            for &a1 in &edges {
                let ca = CM31(a0, a1);
                let mr = ca.mul_r();
                assert_eq!((mr.0, mr.1), ref_cm31_mul((2, 1), (a0, a1)));
                assert!(mr.0 < P && mr.1 < P);
                for &b0 in &edges {
                    for &b1 in &edges {
                        let cb = CM31(b0, b1);
                        let p = ca.mul(cb);
                        assert_eq!((p.0, p.1), ref_cm31_mul((a0, a1), (b0, b1)));
                        assert!(p.0 < P && p.1 < P);
                    }
                }
            }
        }

        // Edge QM31 vectors (single-limb and uniform/mixed edge patterns).
        let mut edge_qs = alloc::vec::Vec::new();
        for &e in &edges {
            edge_qs.push([e, 0, 0, 0]);
            edge_qs.push([0, e, 0, 0]);
            edge_qs.push([0, 0, e, 0]);
            edge_qs.push([0, 0, 0, e]);
            edge_qs.push([e, e, e, e]);
        }
        edge_qs.push([0, 1, P - 1, 1 << 30]);
        edge_qs.push([P - 1, 1 << 30, 0, 1]);
        edge_qs.push([1 << 30, P - 1, 1, 0]);
        for &xa in &edge_qs {
            let qa = QM31::from_u32s(xa).unwrap();
            assert_eq!(qa.inverse().map(QM31::to_u32s), ref_qm31_inverse(xa));
            for &xb in &edge_qs {
                let qb = QM31::from_u32s(xb).unwrap();
                let prod = (qa * qb).to_u32s();
                assert_eq!(prod, ref_qm31_mul(xa, xb));
                assert!(prod.iter().all(|&v| v < P));
                let diff = (qa - qb).to_u32s();
                assert_eq!(diff, ref_qm31_sub(xa, xb));
                assert!(diff.iter().all(|&v| v < P));
            }
        }

        // 100,000 deterministic random inputs covering mul, sub, CM31::mul, from_partial_evals, inverse.
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        for i in 0..100_000usize {
            let xa = next_qm31(&mut rng);
            let xb = next_qm31(&mut rng);
            let qa = QM31::from_u32s(xa).unwrap();
            let qb = QM31::from_u32s(xb).unwrap();

            let prod = (qa * qb).to_u32s();
            assert_eq!(prod, ref_qm31_mul(xa, xb), "QM31::mul mismatch at {i}");
            assert!(prod.iter().all(|&v| v < P));

            let diff = (qa - qb).to_u32s();
            assert_eq!(diff, ref_qm31_sub(xa, xb), "QM31::sub mismatch at {i}");
            assert!(diff.iter().all(|&v| v < P));

            let cp = CM31(xa[0], xa[1]).mul(CM31(xb[2], xb[3]));
            assert_eq!((cp.0, cp.1), ref_cm31_mul((xa[0], xa[1]), (xb[2], xb[3])), "CM31::mul mismatch at {i}");

            if i % 4 == 0 {
                let xc = next_qm31(&mut rng);
                let xd = next_qm31(&mut rng);
                let pe = QM31::from_partial_evals([
                    qa,
                    qb,
                    QM31::from_u32s(xc).unwrap(),
                    QM31::from_u32s(xd).unwrap(),
                ])
                .to_u32s();
                assert_eq!(pe, ref_qm31_from_partial_evals([xa, xb, xc, xd]), "from_partial_evals mismatch at {i}");
                assert!(pe.iter().all(|&v| v < P));
            }

            if i % 10 == 0 {
                assert_eq!(
                    qa.inverse().map(QM31::to_u32s),
                    ref_qm31_inverse(xa),
                    "QM31::inverse mismatch at {i}"
                );
            }
        }
    }
}
