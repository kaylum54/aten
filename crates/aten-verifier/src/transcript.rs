//! Fiat-Shamir transcript binding (D1, D2, D5).
//!
//! Both prover and verifier call `bind_transcript` on a fresh channel before
//! the first commitment so that the transcript commits to the domain tag,
//! every field of `PcsConfig`, and the 32-byte statement identifier.

use core::array;

use stwo::core::channel::Channel;
use stwo::core::pcs::PcsConfig;

/// Domain tag mixed first into every fresh Fiat-Shamir channel:
/// `"aten:transcript:v1\0\0"` as five big-endian `u32` words.
pub const TRANSCRIPT_DOMAIN_WORDS: [u32; 5] = [
    u32::from_be_bytes(*b"aten"),
    u32::from_be_bytes(*b":tra"),
    u32::from_be_bytes(*b"nscr"),
    u32::from_be_bytes(*b"ipt:"),
    u32::from_be_bytes(*b"v1\0\0"),
];

/// Mix domain tag, full `PcsConfig`, and 32-byte `statement_id` into `channel`
/// before the first commitment (D5).
pub fn bind_transcript<C: Channel>(channel: &mut C, statement_id: [u8; 32], config: PcsConfig) {
    channel.mix_u32s(&TRANSCRIPT_DOMAIN_WORDS);
    config.fri_params.mix_into(channel);
    channel.mix_u32s(&[
        config.trace_lifting_log_size,
        config.preprocessed_lifting_log_size,
    ]);
    let id_words: [u32; 8] = array::from_fn(|i| {
        u32::from_be_bytes([
            statement_id[i * 4],
            statement_id[i * 4 + 1],
            statement_id[i * 4 + 2],
            statement_id[i * 4 + 3],
        ])
    });
    channel.mix_u32s(&id_words);
}

#[cfg(test)]
mod tests {
    use stwo::core::channel::Keccak256Channel;

    use super::*;
    use crate::statement::{Statement, WideFibonacciStatement};
    use crate::syscall_keccak::SolanaKeccak256Channel;

    #[test]
    fn bind_transcript_identical_across_channels_and_sensitive_to_every_field() {
        let stmt = WideFibonacciStatement::new(10).unwrap();
        let cfg = stmt.pcs_config_default();
        let id = stmt.id();

        let mut up = Keccak256Channel::default();
        let mut sol = SolanaKeccak256Channel::default();
        bind_transcript(&mut up, id, cfg);
        bind_transcript(&mut sol, id, cfg);
        assert_eq!(up.digest(), sol.digest());
        assert_ne!(up.digest(), Keccak256Channel::default().digest());

        let base = up.digest();

        // Changing any bit of statement_id changes digest.
        let mut id2 = id;
        id2[31] ^= 1;
        let mut ch = Keccak256Channel::default();
        bind_transcript(&mut ch, id2, cfg);
        assert_ne!(base, ch.digest());

        // Changing any field of PcsConfig changes digest.
        let mutations: [fn(&mut PcsConfig); 7] = [
            |c| c.fri_params.pow_bits = 0,
            |c| c.fri_params.log_blowup_factor += 1,
            |c| c.fri_params.log_last_layer_degree_bound += 1,
            |c| c.fri_params.n_queries += 1,
            |c| c.fri_params.fold_step += 1,
            |c| c.trace_lifting_log_size += 1,
            |c| c.preprocessed_lifting_log_size += 1,
        ];
        for mutate in mutations {
            let mut mutated = cfg;
            mutate(&mut mutated);
            let mut ch = Keccak256Channel::default();
            bind_transcript(&mut ch, id, mutated);
            assert_ne!(base, ch.digest());
        }
    }
}
