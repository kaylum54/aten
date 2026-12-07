# Aten CLI (`aten-cli`)

`aten-cli` uploads a S-two STARK proof to Solana, runs split verification across transactions that fit Solana's 1,400,000 CU and 256 KiB heap limits, reads the resulting on-chain verification state account, and reclaims rent when finished.

## Build

```bash
cd tools/aten-cli
cargo build --locked --release
```

The binary is `tools/aten-cli/target/release/aten-cli`.

## Verify a proof

```bash
aten-cli verify \
  --url http://127.0.0.1:8899 \
  --keypair /path/to/payer.json \
  --program <PROGRAM_ID> \
  --proof tests/fixtures/wide_fib_cairo_defaults.bincode \
  --log-n-rows 10
```

Options:

- `--url <rpc>` (required): RPC endpoint URL. `aten-cli` has no default cluster.
- `--keypair <path>` (required for live runs): Solana JSON keypair file (64-byte array). `aten-cli` reads only this file, never searches default wallet paths, and never prints key material.
- `--program <id>` (required): deployed Aten program address.
- `--proof <file>` (required): bincode proof bytes.
- `--log-n-rows <n>` (required): `WideFibonacci<100>` statement size (`4..=14`).
- `--keep`: keep the sealed buffer and Accepted state accounts open instead of closing them and reclaiming rent.
- `--force`: skip native host split verification before sending transactions. By default `aten-cli` runs every step of `aten_verifier::split` locally and refuses to spend fees on an invalid proof.
- `--priority-micro-lamports <u64>`: attach a `SetComputeUnitPrice` instruction to each transaction (default `0`, no priority fee). When non-zero, `Write` chunks shrink automatically from `1,023` bytes to `979` bytes so every transaction stays at or below Solana's `1,232`-byte packet limit.
- `--concurrency <n>`: maximum concurrent in-flight `Write` chunk transactions (default `8`). Lost or expired chunk confirmations are retried automatically.
- `--max-steps <n>`: stop after submitting `<n>` `VerifyStep` transactions without closing accounts (useful for testing interruption and resume).
- `--dry-run`: run native preflight, build every transaction using throwaway in-memory keypairs, verify every wire size against `1,232` bytes, and print sizes and base fee totals without touching the network or any keypair file.

## Check a state account as a third party

Anyone can inspect a verification state account without a keypair:

```bash
aten-cli status \
  --url http://127.0.0.1:8899 \
  --program <PROGRAM_ID> \
  --state <STATE_ADDRESS>
```

`status` fetches the account, verifies that `account.owner == <PROGRAM_ID>`, decodes the 174-byte `ATENVST` header, and prints `status` (`InProgress` or `Accepted`), `next_step`, `n_steps`, `creator`, `buffer`, `proof_hash`, `statement_id`, and `config_id`. If the account is owned by any other program, `status` fails.

## Resume an interrupted run

If a run stops mid-upload or mid-verification, or if a second keypair wants to submit steps permissionlessly:

```bash
aten-cli resume \
  --url http://127.0.0.1:8899 \
  --keypair /path/to/payer.json \
  --program <PROGRAM_ID> \
  --buffer <BUFFER_ADDRESS> \
  --state <STATE_ADDRESS> \
  --log-n-rows 10
```

`resume` inspects the on-chain accounts and continues from whatever state they hold:

- If the buffer is still `Open`, pass `--proof <file>` to re-upload chunks idempotently and seal it.
- If `--state` is omitted on a `Sealed` buffer, `resume` creates a fresh state account and sends `BeginVerify`.
- During `VerifyStep`, `aten-cli` reads `next_step` before every transaction. If a submission fails because another payer already advanced the counter, `aten-cli` treats that advance as progress and continues. Any verifier, buffer, or binding error stops the run immediately and prints the custom error code and name.
- When `Accepted` is reached and `--keep` is absent, `resume` closes the state and buffer only if the given keypair matches `state.creator` / `buffer.authority`.

## Fresh-address rule (D10)

`aten-cli` generates a fresh random keypair for every proof buffer and every verification state account. Reusing an old buffer address with the same authority is unsafe while a previous blockhash is still valid, because any signed `Write` or `CloseBuffer` transaction from the earlier upload remains valid until its blockhash expires and could overwrite or close the new buffer.

## What `Accepted` means and does not mean

An account owned by the Aten program whose `ATENVST` header decodes with `status=Accepted` means the on-chain program ran every step of the split S-two verifier over the sealed proof bytes whose Keccak-256 digest equals `proof_hash`, for the statement `statement_id` and pinned 96-bit configuration `config_id`, and the native verifier accepts those exact bytes for that statement and configuration. Once `Accepted`, closing the proof buffer leaves the state account intact and readable as `Accepted`.

What `Accepted` does not mean:

- **Unaudited software.** Aten has not had an independent security audit. Treat it as experimental software.
- **Owner check is mandatory.** Another program can write bytes starting with `ATENVST\0` into its own account. Only an account owned by the expected Aten program address carries any claim.
- **No liveness guarantee.** Verification completes only if all steps are submitted while the proof buffer remains open. Any third party may submit steps, and only the creator may close the state account.

## Measured costs

Figures below were measured against a real `solana-test-validator` on a clean Ubuntu GitHub runner (CI run `47732521981`, branch `t3/e2e-try`, `aten.so` `563,400` B, SHA-256 `8803ddcb5c09423058aed73525cae8133457439b593d268ab9f91c99e36bc4c3`, `priority=0`, `--keep` off, all 6 scenarios passing). These measurements come from the split library before the Review I step-order fix (`+2` bytes for `next_step` in the state payload); post-fix validator rent and CU figures will be updated from the post-fix CI run (only rent and step CU move slightly; transaction counts and base fees stay identical).

| Fixture | Proof (B) | Write txs (1,023 B) | VerifyStep txs | Total txs | Base fee (lamports) | Rent locked (lamports, returned on close) | Validator wall (s) | Largest step CU |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_cairo_log5` (`log 5`) | 23,788 | 24 | 14 | 43 | 225,000 | 218,042,880 | 8.33 | 1,038,168 |
| `wide_fib_cairo_defaults` (`log 10`) | 72,220 | 71 | 23 | 99 | 505,000 | 555,268,800 | 14.66 | 1,035,747 |
| `wide_fib_cairo_log14` (`log 14`) | 147,516 | 145 | 31 | 181 | 915,000 | 1,079,440,320 | 22.18 | 1,034,965 |

Every step transaction requests `1,400,000` CU and a `256 KiB` heap frame. Rent locked in the buffer and state accounts is returned in full when closed (default behavior without `--keep`).
