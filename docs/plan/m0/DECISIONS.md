# Milestone 0 decisions

These override the briefs where they differ. Builders read this file first.

## D1. The caller binds what upstream leaves to the caller (6 December 2026)

The test kit's first mutation run found proofs that upstream's `verify` accepts after being altered. Reading the pinned source confirms why: upstream's `verify` is a building block, and several bindings are the caller's job.

| Finding | Source at the pinned commit | What Aten's verifier must do |
|---|---|---|
| The proof's own `config` field is never read. | `verify` reads only the configuration held by `CommitmentSchemeVerifier`; nothing compares it with `proof.config`. | Take the configuration from program constants only. Reject a proof whose `config` field differs from them, so one proof has one meaning. |
| A verifier built with `pow_bits = 0` accepts any proof. A verifier built with one more query than the prover used was accepted once (the extra query fell on a position already opened). Fewer queries were rejected, but only by an `assert_eq!` panic. | `FriParams::mix_into` exists (`core/fri.rs:75`) but `verify` does not call it. | Mix the full configuration into the channel before anything else, the way the caller is expected to. The prover side of every fixture must do the same. |
| An extra commitment root inserted before the last one is accepted. | `core/verifier.rs:75` reads `proof.commitments.last()`; the caller commits the earlier roots. | Require the exact number of commitment roots for the statement, and the exact shape of every other vector in the proof, before verifying. |
| Plain `bincode::deserialize` accepts trailing bytes. | bincode 1.x default behaviour. | Decode strictly: reject trailing bytes and any non-canonical encoding. |
| Upstream panics on some malformed inputs: `core/fields/m31.rs:82` and `:98` overflow when a field value in the proof is out of range (plain `+`, so a release build without overflow checks wraps and carries on), and an `assert_eq!` at `core/vcs_lifted/verifier.rs:119` fires in every build when the query count or blowup does not match the proof. | As listed. | A panic aborts the transaction, which rejects the proof, so it is safe on chain. It still must not be reachable in a way that wedges a multi-transaction verification: a failed step leaves the state rejected or unchanged, never half-advanced. Validate shapes up front, reject any field element that is not below the modulus at decode time, and build with `overflow-checks = true` in release. |
| With `n_queries = 0`, `draw_queries` loops forever while allocating. | `core/queries.rs:11`: the loop returns only when the count equals `n_queries`, after the first push. | The configuration is a program constant. Assert at compile time that `n_queries` is above 0 and that the configuration meets the pinned security level. |

Rows corrected on 6 December after the sub builder checked them against its run.

The test kit fixtures made before this decision do not mix the configuration into the channel. They are regenerated once D2 fixes the mixing rule and the statement identifier.

Each row gets a test in the rejection corpus that fails if the check is removed.

## D2. Statement binding

A verdict records: the hash of the proof bytes, an identifier of the statement (which AIR, which sizes, which public inputs) and an identifier of the configuration. The statement and configuration identifiers are also mixed into the channel. A verdict for one statement can never be read as a verdict for another.

## D3. Memory

WSL has 4 GB. Tests run under `prlimit --as=1800000000`. Corpus tests stream. See `AGENTS.md`.
