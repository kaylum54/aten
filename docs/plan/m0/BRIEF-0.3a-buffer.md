# Brief 0.3a: the proof buffer, as pure logic

BRIEF FOR: sub builder (Opus)
Read first: `AGENTS.md`, `ROADMAP.md` (step 0.3), `docs/plan/m0/DECISIONS.md`.

## Goal

A proof is about 70 KB and a Solana transaction carries about 1 KB, so a proof is uploaded in chunks into an account before it is verified. Build the rules for that account as a small pure library with no Solana dependencies, tested hard on the host. The main builder wires it into the program later.

## Rules for this step

- You own `crates/aten-buffer/**`, `scripts/ci-buffer.sh`, `docs/plan/m0/NOTES-0.3a.md`. Touch nothing else. `crates/aten-buffer` is its own Cargo workspace for now (its `Cargo.toml` has an empty `[workspace]` table), on stable Rust, `#![no_std]` with `alloc` only if needed, and no dependencies outside `core` unless you justify one in the notes.
- Run nothing locally. Commit, report the hash, and the advisor runs CI, which executes `bash scripts/ci-buffer.sh` on a clean Ubuntu runner with stable Rust, and sends you the log. That script runs `cargo test --release` in the crate with overflow checks on.

## Design (decided; say so in your report if you find a hole in it)

The account's data is a fixed header followed by the proof bytes.

Header: an 8-byte tag, a version byte, a state byte (`Uninitialized`, `Open`, `Sealed`), the 32-byte authority, `total_len: u32`, and `proof_hash: [u8; 32]` (zero until sealed).

Operations, each a function over `&mut [u8]` (the account data) that returns `Result<_, BufferError>` and changes nothing on error:

- `init(data, authority, total_len)`: only when the whole account is zero (so it cannot re-initialise or adopt someone else's bytes); `data.len()` must equal header size plus `total_len`; `total_len` must be above zero and at most a constant `MAX_PROOF_LEN` (set it to 1 MiB).
- `write(data, signer, offset, chunk)`: state `Open`; `signer` equals the authority; `offset + chunk.len()` computed with checked arithmetic and at most `total_len`; an empty chunk is an error. Any order, and rewriting a range is allowed while `Open`.
- `seal(data, signer, hash_fn)`: state `Open`; signer is the authority; computes the hash of exactly the `total_len` proof bytes with the hasher passed in, stores it, sets `Sealed`. There is no declared hash to compare with: the sealed hash is the proof's identity, and a missing or wrong chunk simply gives a different identity.
- `sealed_proof(data) -> Result<(&[u8], &[u8; 32]), BufferError>`: the only way to read proof bytes for verification; fails unless `Sealed`, the tag and version match and the length is consistent.
- `can_close(data, signer)`: authority only, in any state. (The program returns the rent.)

After `Sealed`, nothing can change the proof bytes or the hash. Every function validates the tag, version and length first, so an account of another type or a truncated account is rejected.

## Tests

1. One test per rule above, each built to fail if the rule is removed. List them in `NOTES-0.3a.md` with the rule they guard.
2. A model test: a few-line reference model (a `Vec<u8>`, a state, an authority). Generate at least 200,000 random operation sequences from a seeded xorshift generator (no new dependency): interleaved inits, writes at random offsets and lengths including out-of-bounds and overflowing ones, wrong signers, seals, writes after sealing, reads. After every operation the library and the model must agree on the result and on every byte of the account. Print the number of sequences and operations.
3. Explicit cases: out-of-order chunks, repeated chunks, a truncated upload that is sealed (the hash differs from the full proof's), `offset = u32::MAX`, a chunk that ends exactly at `total_len`, one byte past it, an account one byte too short and one byte too long, an account whose tag is right and whose state byte is an unknown value.
4. A mutation check you can do without running anything: for each rule, name in the notes the single line whose removal the test in (1) detects. The advisor will run a scripted version later.

## Done when

- CI passes and the log shows the counts from the model test.
- `NOTES-0.3a.md` maps every rule to its test.

## Return

At most 12 lines: branch, commit hash, the public API (function signatures), and any hole you found in the design.
