# Aten

A Solana program that verifies S-two proofs.

[S-two](https://github.com/starkware-libs/stwo) is StarkWare's Circle STARK prover over the M31 field, the one that proves Cairo programs. Aten checks those proofs on Solana with hash functions alone. There is no Groth16 wrapper and no trusted setup. A Solana program can then act on work that was done off chain in Cairo.

## Status

Early. The program takes a full-strength S-two proof in chunks, verifies it across many transactions and records the result in an account. This runs inside a real validator's limits: on a local `solana-test-validator` in CI the largest test proof (147,516 bytes) takes 181 transactions and 915,000 lamports in fees. The verification rules are tested against a quarter of a million altered proofs. The only statement it verifies so far is a test one (wide Fibonacci); proofs of Cairo programs are milestone 1. Nothing is deployed to a public cluster. See [ROADMAP.md](ROADMAP.md).

**Unaudited. Do not use it to protect anything of value.**

## Independence

Aten is an independent open-source project. It is not affiliated with or endorsed by StarkWare, the Starknet Foundation or the Solana Foundation. It builds on StarkWare's open-source `stwo` code under the Apache-2.0 licence; see [NOTICE](NOTICE).

## Security

See [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
