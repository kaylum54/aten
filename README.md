# Aten

A Solana program that verifies S-two proofs.

[S-two](https://github.com/starkware-libs/stwo) is StarkWare's Circle STARK prover over the M31 field, the one that proves Cairo programs. Aten checks those proofs on Solana with hash functions alone. There is no Groth16 wrapper and no trusted setup. A Solana program can then act on work that was done off chain in Cairo.

## Status

Early. A full-strength S-two proof verifies inside the Solana VM in tests (about 11.5M compute units, so it needs several transactions). The verification rules are in place and tested against a quarter of a million altered proofs. A proof can be uploaded in chunks and sealed. Splitting verification across transactions is being built, so no proof can be verified on a real cluster yet, and nothing is deployed. See [ROADMAP.md](ROADMAP.md).

**Unaudited. Do not use it to protect anything of value.**

## Independence

Aten is an independent open-source project. It is not affiliated with or endorsed by StarkWare, the Starknet Foundation or the Solana Foundation. It builds on StarkWare's open-source `stwo` code under the Apache-2.0 licence; see [NOTICE](NOTICE).

## Security

See [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0. See [LICENSE](LICENSE).
