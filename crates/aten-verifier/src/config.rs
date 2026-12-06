//! Pinned security configurations and compile-time parameter invariants (D1, D5).
//!
//! No public constructor exists for `SecurityConfig` and no public verifier
//! function accepts a caller-supplied configuration. Production programs only
//! have access to configurations that meet `MIN_PRODUCTION_SECURITY_BITS` (96).

use stwo::core::fri::FriParams;
use stwo::core::pcs::PcsConfig;
use stwo::core::proof_of_work::OODS_POW_BITS;

use crate::syscall_keccak::keccak256v;

pub const CONFIG_ID_DOMAIN_TAG: &[u8] = b"aten:config:v1";

/// Minimum conjectured security level (in bits) required for every production configuration.
pub const MIN_PRODUCTION_SECURITY_BITS: u32 = 96;

/// Pinned FRI security parameters. Fields are private and there is no public
/// constructor so callers cannot weaken parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecurityConfig {
    pow_bits: u32,
    log_blowup_factor: u32,
    log_last_layer_degree_bound: u32,
    n_queries: usize,
    fold_step: u32,
}

impl SecurityConfig {
    const fn new_const(
        pow_bits: u32,
        log_last_layer_degree_bound: u32,
        log_blowup_factor: u32,
        n_queries: usize,
        fold_step: u32,
    ) -> Self {
        Self {
            pow_bits,
            log_blowup_factor,
            log_last_layer_degree_bound,
            n_queries,
            fold_step,
        }
    }

    pub const fn pow_bits(&self) -> u32 {
        self.pow_bits
    }

    pub const fn log_blowup_factor(&self) -> u32 {
        self.log_blowup_factor
    }

    pub const fn log_last_layer_degree_bound(&self) -> u32 {
        self.log_last_layer_degree_bound
    }

    pub const fn n_queries(&self) -> usize {
        self.n_queries
    }

    pub const fn fold_step(&self) -> u32 {
        self.fold_step
    }

    /// Conjectured FRI security bits: `pow_bits + log_blowup_factor * n_queries`.
    pub const fn security_bits(&self) -> u32 {
        self.pow_bits + self.log_blowup_factor * (self.n_queries as u32)
    }

    pub(crate) fn fri_params(&self) -> FriParams {
        FriParams::new(
            self.pow_bits,
            self.log_last_layer_degree_bound,
            self.log_blowup_factor,
            self.n_queries,
            self.fold_step,
        )
    }

    pub(crate) fn pcs_config(
        &self,
        trace_lifting_log_size: u32,
        preprocessed_lifting_log_size: u32,
    ) -> PcsConfig {
        PcsConfig {
            fri_params: self.fri_params(),
            trace_lifting_log_size,
            preprocessed_lifting_log_size,
        }
    }
}

/// Upstream Cairo prover production FRI configuration:
/// 70 queries, 26 PoW bits, blowup factor 2 (`log_blowup_factor = 1`),
/// `log_last_layer_degree_bound = 0`, `fold_step = 1` (96 bits conjectured soundness).
pub const SECURITY_CAIRO_DEFAULT: SecurityConfig = SecurityConfig::new_const(26, 0, 1, 70, 1);

/// Test-only small configuration matching upstream `FriParams::test_params()`.
/// Available only under `#[cfg(test)]` or the `test-params` feature, which
/// production program crates never enable.
#[cfg(any(test, feature = "test-params"))]
pub const SECURITY_TEST_SMALL: SecurityConfig = SecurityConfig::new_const(10, 0, 1, 3, 1);

// Compile-time invariants for production security configuration (D1 row 6, D5).
const _: () = {
    assert!(SECURITY_CAIRO_DEFAULT.n_queries > 0);
    assert!(SECURITY_CAIRO_DEFAULT.log_blowup_factor >= 1);
    assert!(SECURITY_CAIRO_DEFAULT.log_blowup_factor <= 16);
    assert!(SECURITY_CAIRO_DEFAULT.log_last_layer_degree_bound <= 10);
    assert!(SECURITY_CAIRO_DEFAULT.fold_step >= 1);
    assert!(SECURITY_CAIRO_DEFAULT.security_bits() >= MIN_PRODUCTION_SECURITY_BITS);
    assert!(OODS_POW_BITS >= 16);
};

// Compile-time invariants for the test-only small configuration.
#[cfg(any(test, feature = "test-params"))]
const _: () = {
    assert!(SECURITY_TEST_SMALL.n_queries > 0);
    assert!(SECURITY_TEST_SMALL.log_blowup_factor >= 1);
    assert!(SECURITY_TEST_SMALL.log_blowup_factor <= 16);
    assert!(SECURITY_TEST_SMALL.log_last_layer_degree_bound <= 10);
    assert!(SECURITY_TEST_SMALL.fold_step >= 1);
};

/// Canonical 32-byte identifier of a full PCS configuration (D2).
///
/// Computed as Keccak-256 over a domain tag, all fields of `PcsConfig`, and
/// upstream's `OODS_POW_BITS`, encoded big-endian.
pub fn config_id(config: PcsConfig) -> [u8; 32] {
    let f = config.fri_params;
    keccak256v(&[
        CONFIG_ID_DOMAIN_TAG,
        b"\0",
        &f.pow_bits.to_be_bytes(),
        &f.log_blowup_factor.to_be_bytes(),
        &f.log_last_layer_degree_bound.to_be_bytes(),
        &(f.n_queries as u64).to_be_bytes(),
        &f.fold_step.to_be_bytes(),
        &config.trace_lifting_log_size.to_be_bytes(),
        &config.preprocessed_lifting_log_size.to_be_bytes(),
        &OODS_POW_BITS.to_be_bytes(),
    ])
    .0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_config_meets_96_bit_security() {
        assert_eq!(SECURITY_CAIRO_DEFAULT.n_queries(), 70);
        assert_eq!(SECURITY_CAIRO_DEFAULT.pow_bits(), 26);
        assert_eq!(SECURITY_CAIRO_DEFAULT.log_blowup_factor(), 1);
        assert_eq!(SECURITY_CAIRO_DEFAULT.security_bits(), 96);
        assert!(SECURITY_CAIRO_DEFAULT.security_bits() >= MIN_PRODUCTION_SECURITY_BITS);
    }

    #[test]
    fn config_id_changes_on_any_field() {
        let base = SECURITY_CAIRO_DEFAULT.pcs_config(11, 0);
        let id_base = config_id(base);

        let mut c1 = base;
        c1.fri_params.pow_bits -= 1;
        assert_ne!(id_base, config_id(c1));

        let mut c2 = base;
        c2.fri_params.n_queries -= 1;
        assert_ne!(id_base, config_id(c2));

        let mut c3 = base;
        c3.fri_params.log_blowup_factor += 1;
        assert_ne!(id_base, config_id(c3));

        let mut c4 = base;
        c4.trace_lifting_log_size += 1;
        assert_ne!(id_base, config_id(c4));

        let mut c5 = base;
        c5.preprocessed_lifting_log_size += 1;
        assert_ne!(id_base, config_id(c5));
    }
}
