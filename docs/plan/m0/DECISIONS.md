# Milestone 0 decisions

These override the briefs where they differ. Builders read this file first.

## D1. The caller binds what upstream leaves to the caller (6 December 2026)

The test kit's first mutation run found proofs that upstream's `verify` accepts after being altered. Reading the pinned source confirms why: upstream's `verify` is a building block, and several bindings are the caller's job.

| Finding | Source at the pinned commit | What Aten's verifier must do |
|---|---|---|
| The proof's own `config` field is never read. | `core/proof.rs:75` destructures it as `config: _`. | Take the configuration from program constants only. Reject a proof whose `config` field differs from them, so one proof has one meaning. |
| A verifier built with `pow_bits = 0` accepts any proof; fewer queries are not noticed by the transcript. | `FriParams::mix_into` exists (`core/fri.rs:75`) but `verify` does not call it. | Mix the full configuration into the channel before anything else, the way the caller is expected to. The prover side of every fixture must do the same. |
| An extra commitment root inserted before the last one is accepted. | `core/verifier.rs:75` reads `proof.commitments.last()`; the caller commits the earlier roots. | Require the exact number of commitment roots for the statement, and the exact shape of every other vector in the proof, before verifying. |
| Plain `bincode::deserialize` accepts trailing bytes. | bincode 1.x default behaviour. | Decode strictly: reject trailing bytes and any non-canonical encoding. |
| Upstream panics on some malformed inputs (`core/fields/m31.rs:98` overflow in debug builds; `assert_eq` at `core/vcs_lifted/verifier.rs:119`). | As listed. | A panic aborts the transaction, which rejects the proof, so it is safe on chain. It still must not be reachable in a way that wedges a multi-transaction verification: a failed step leaves the state rejected or unchanged, never half-advanced. Validate shapes and field ranges up front so these paths are not reached. |

Each row gets a test in the rejection corpus that fails if the check is removed.

## D2. Statement binding

A verdict records: the hash of the proof bytes, an identifier of the statement (which AIR, which sizes, which public inputs) and an identifier of the configuration. The statement and configuration identifiers are also mixed into the channel. A verdict for one statement can never be read as a verdict for another.

## D3. Memory

WSL has 4 GB. Tests run under `prlimit --as=1800000000`. Corpus tests stream. See `AGENTS.md`.
