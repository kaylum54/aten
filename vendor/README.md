# Vendored code

## `stwo/`

A modified copy of the `stwo` crate (`crates/stwo`) from https://github.com/starkware-libs/proving at commit `303c0167b2cfaab57d1e4eb9e22bb76b605a6e28`, Copyright StarkWare Industries Ltd., licensed under the Apache License, Version 2.0 (see `LICENSE` in the repository root).

Changes made by the Aten contributors, December 2026:

- `src/core/fri.rs` and `src/core/proof.rs`: 33 lines where a private item was made public. No other source line differs.
- `Cargo.toml`: 29 lines where a value inherited from upstream's workspace was written out, so the crate builds outside that workspace.

The whole difference is `patches/stwo-visibility.patch`. `scripts/check-upstream-patch.sh` runs in CI and fails unless upstream at the pinned commit plus that patch equals this folder byte for byte. The reason for the copy is in `docs/UPSTREAM-PATCHES.md` and `docs/plan/m0/DECISIONS.md` D6.

This notice sits outside `stwo/` because the check allows no added file inside it.
