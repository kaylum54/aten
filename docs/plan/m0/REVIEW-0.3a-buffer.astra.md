# Review C: the proof buffer library (GPT Astra, read-only)

Reviewed on 6 December 2026 by inspection only. Fixes are tracked in `NOTES-0.3a.md`.

Reviewed `t3/proof-upload-buffer`, commits `19c9c7d` and `e3a8e89`, including `git diff fd302e4..e3a8e89`. No severity-1 exploit found by inspection. Files changed: none; checkout remained on `main`.

- **Severity 2: malformed headers bypass proof-size limits** ([lib.rs:71](../../../crates/aten-buffer/src/lib.rs:71)). Steps: construct a correctly tagged Open account with matching data length but `total_len = 0` or `MAX_PROOF_LEN + 1`; call `seal` with its authority, then `sealed_proof`. Expected: reject lengths outside the buffer’s advertised limits. Actual: both succeed; `header` checks length consistency only. This requires forged/resized bytes, so it is unreachable through these five functions alone. The model never constructs this case.
- **Severity 2: tests can miss broken authority and account-type checks** ([common/mod.rs:3](../../../crates/aten-buffer/tests/common/mod.rs:3), [rules.rs:213](../../../crates/aten-buffer/tests/rules.rs:213), [bite-buffer.sh:16](../../../scripts/bite-buffer.sh:16)). Steps: weaken authority comparison to its first and last bytes, or tag comparison to its first and last bytes. Expected: tests fail. Actual by inspection: supplied keys differ only at their endpoints, and corrupt-tag tests change only endpoints, so these mutants survive. A key differing only in an interior byte would gain write/seal/close permission under the authority mutant. Add these mutants and interior-byte cases; the current implementation compares every byte correctly.

For accounts initialized through this library, I found no sequence that rewrites a sealed proof/hash, reads Open bytes as Sealed, or accepts a different authority value. All `Err` returns precede mutation. Bounds checks protect the slices on the target architecture. A supplied hasher can panic, but it runs before mutation; its implementation must be trusted.

The model’s arithmetic is independently expressed, but its input domain misses malformed initialized accounts: it starts zeroed, initializes normally, and never corrupts or resizes an initialized header ([model.rs:134](../../../crates/aten-buffer/tests/model.rs:134)). It therefore cannot expose the first finding. Its unconditional “close/reset” also does not test closure authorization or lifecycle handling.

Other surviving weakenings, by inspection: checking only the first and last account bytes during `init` still satisfies the existing prefilled-account cases; replacing the chunk-length conversion with `as u32` survives, as the notes acknowledge. The mutation script omits the former. These are coverage gaps, not current implementations.

Sealing without a declared hash and allowing Open rewrites are sound for recording the bytes actually sealed. They do not guarantee upload completion or the uploader’s intended identity: a delayed rewrite before seal wins. The brief’s statement that missing chunks necessarily change identity is false when the omitted bytes were already zero. Full verification remains mandatory.

The notes’ five holes: scan cost remains UNVERIFIED; uninitialized-account close failure is real; ownership checks are necessary; signer authentication is necessary for **write, seal and close as well as init**; zeroing on close invalidates old bytes but does not protect a later incarnation of the same address.

Additional wrapper requirements: authenticate account provenance and initialization entitlement, since all-zero bytes do not establish ownership by the caller; prevent other handlers from modifying buffer headers or sealed bytes; pin a cryptographic hasher. A fabricated Sealed header and arbitrary stored hash pass `sealed_proof`, which does not recompute the hash.

For races, bind each resumable verification step to the sealed proof identity and reject account replacement. Use a fresh upload address or an authenticated generation identifier to prevent delayed writes targeting a reused account. Closure must invalidate access and handle the rent recipient safely.

UNVERIFIED: runtime results, mutant survival, SBF compute limits and wrapper behavior; no tests, builds or mutations were run. Confirm the listed repros and mutants in isolated CI, then test account lifecycle and authorization in the Solana wrapper.
