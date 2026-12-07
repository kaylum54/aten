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
- `--concurrency <n>`: how many `sendTransaction` requests for `Write` chunks run at once (default `8`). When the RPC answers 429 (rate limit) the client waits and asks again; on the public devnet RPC use `--concurrency 2`.
- `--max-steps <n>`: stop after submitting `<n>` `VerifyStep` transactions without closing accounts (useful for testing interruption and resume).
- `--dry-run`: run native preflight, build every transaction using throwaway in-memory keypairs, verify every wire size against `1,232` bytes, and print sizes and base fee totals without touching the network or any keypair file.

## How the upload is sent

`Write` chunks go out in windows of 128. Each window uses one blockhash (one `getLatestBlockhash`), sends its 128 transactions, then reads their statuses with one `getSignatureStatuses` request a second until each is `confirmed`. The RPC node resends each transaction until its blockhash expires. Once the blockhash has expired, a status the node no longer reports may belong to a `Write` that landed and dropped out of its cache, so the client reads the buffer: a chunk whose bytes are already there counts as landed, and only the others go into a later window. Writing the same bytes twice leaves the buffer unchanged. A chunk refused at preflight or failed on chain stops the upload with its error code. The fee of one `Write` is read once with `getTransaction` and counted for every confirmed `Write`, since all of them have the same signer and instructions.

As soon as `InitBuffer` lands, the client prints `buffer=<address>` and, on stderr, the `resume` command that finishes the upload, so the address of a funded buffer is known even if the run stops before `Seal`.

At the end every command prints `total_fee_lamports` and `fee_unknown_txs`: the number of transactions that landed but whose fee the RPC could not report (no `getTransaction` record, or a `Write` found in the buffer rather than by its status). Those fees are not in `total_fee_lamports`. It also prints `rpc_requests`, the number of HTTP requests it made, and one `rpc.<method>` line per method. A request repeated after a 429 answer counts again.

`InitBuffer` and `Seal` each request `1,400,000` CU: at a megabyte they need about `426,000` and `567,000`.

## Upload any file

```bash
aten-cli upload \
  --url http://127.0.0.1:8899 \
  --keypair /path/to/payer.json \
  --program <PROGRAM_ID> \
  --file blob.bin
```

`upload` puts the bytes of `--file` (up to `2,097,152` bytes) in a fresh buffer and seals it, with no proof check. It prints `buffer`, the `sealed_hash` read from the account and the `client_hash` it computed with Keccak-256 over the same bytes, and fails if they differ. It then closes the buffer unless `--keep` is given. It takes `--priority-micro-lamports` and `--concurrency` as above.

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

- If the buffer is still `Open`, pass `--proof <file>`: `resume` reads the buffer, writes only the chunks whose bytes on chain differ from the file, and seals it.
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

These figures predate step 1.3 (the windowed `Write` sender); the megabyte upload's figures are in `docs/plan/m1/NOTES-1.3.md`. Figures below were measured against a real `solana-test-validator` (Agave 4.4.2) on a clean Ubuntu GitHub runner: CI run `47751639940`, branch `t3/sbpf-v3`, the SBPF v3 build of `aten.so` (`527,632` B, SHA-256 `ef85b353fd4c33af06c6f9b4c049b72cb49093737566e7a2a78281a3399957f5`), `priority=0`, all 6 scenarios passing. Totals include closing both accounts.

| Fixture | Proof (B) | Write txs (1,023 B) | VerifyStep txs | Total txs | Base fee (lamports) | Rent locked (lamports, returned on close) | Validator wall (s) | Largest step CU |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `wide_fib_cairo_log5` (`log 5`) | 23,788 | 24 | 14 | 43 | 225,000 | 218,056,800 | 8.32 | 1,008,235 |
| `wide_fib_cairo_defaults` (`log 10`) | 72,220 | 71 | 23 | 99 | 505,000 | 555,282,720 | 14.66 | 1,006,081 |
| `wide_fib_cairo_log14` (`log 14`) | 147,516 | 145 | 31 | 181 | 915,000 | 1,079,454,240 | 22.21 | 1,005,117 |

Every step transaction requests `1,400,000` CU and a `256 KiB` heap frame. Since step 1.3 `Seal` also requests `1,400,000` CU, like `InitBuffer`. With `--priority-micro-lamports` set, the priority fee is charged on the requested units whatever the transaction uses: at `1,000,000` micro-lamports a unit, `Seal` pays `1,400,000` lamports of priority fee, against `200,000` before step 1.3. Rent locked in the buffer and state accounts is returned in full when closed (default behavior without `--keep`).
