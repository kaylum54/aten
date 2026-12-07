# Brief 0.5a: a client and a real-validator test

BRIEF FOR: main builder (Neon)
Read first: `ROADMAP.md` step 0.5, `docs/plan/m0/DECISIONS.md` D6 (steps are permissionless, client reconciliation), D9, D10, `docs/plan/m0/BRIEF-0.3b-upload.md` and `docs/plan/m0/BRIEF-0.4d-wiring.md` (the instruction tables are the wire format), `programs/aten/src/lib.rs`, `docs/plan/m0/NOTES-0.3b.md`.

## Goal

One command that takes a proof file and gets it verified by the program on any cluster, and a CI job that proves the whole path on a real `solana-test-validator`, which enforces the real transaction size, compute and heap limits. LiteSVM tests show the program logic; this shows it on the actual runtime. It is also the tool the maintainer will run on devnet.

The sub builder is writing instructions 6 to 8 (BeginVerify, VerifyStep, CloseState) on branch `t3/split-wiring` now. Build against the tables in its brief. The end-to-end run cannot pass until that branch is merged; the upload half can.

## Ownership

You own a new `tools/aten-cli/**` (its own Cargo workspace, like `tools/gen-fixture`), `scripts/e2e-validator.sh`, `docs/CLIENT.md`, `docs/plan/m0/NOTES-0.5a.md`. You may add `tools/aten-cli` to `exclude` in the root `Cargo.toml` if Cargo needs it. Touch nothing else. The advisor adds the CI job.

## The client (`aten-cli`)

- `aten-cli verify --url <rpc> --keypair <path> --program <id> --proof <file> --log-n-rows <n> [--keep]`: create a buffer at a fresh address (D10), upload in 1,023-byte chunks, seal, create the state account, begin, run every step, read the state account and print the accepted verdict's three ids and both account addresses. Then, unless `--keep`, close the buffer and the state and report the lamports returned.
- `aten-cli status --url <rpc> --program <id> --state <address>`: decode a state account and print its status, step counter, step count and binding. This is what a third party runs to check a claim.
- `aten-cli resume ... --buffer <address> --state <address>`: continue an interrupted run from whatever the accounts show.
- Uploads may be sent concurrently (bounded, default 8 in flight), each confirmed; a chunk whose confirmation is lost is re-sent, which is safe because a write is idempotent. Steps are sent one at a time: read the counter, send that index, confirm. A failure because the counter already moved counts as progress (someone else sent it); any other failure stops the run and prints the error code with its name.
- Every step transaction asks for 1,400,000 compute units and a 256 KiB heap. No priority fee by default; `--priority-micro-lamports` sets one.
- Before sending anything, verify the proof natively with `aten_verifier::split` (all steps on the host) and refuse to spend fees on a proof that fails, unless `--force`.
- Print at the end: transactions sent, total fee paid, rent locked and returned, wall time, the largest step's compute units as reported by the cluster.
- The keypair path is passed by the user. The tool reads only that file, never searches for keys, never prints key material. No default cluster: `--url` is required.
- Keep dependencies to the Solana client crates and a small argument parser. Pin them in a lockfile.

## The real-validator test (`scripts/e2e-validator.sh`)

For a clean Linux runner with the Solana CLI installed (the CI image; do not run a validator in WSL, it will exhaust the 4 GB): build `aten.so` as `scripts/ci-program.sh` does, start `solana-test-validator` with a fresh ledger in a temporary directory, generate a throwaway keypair in that directory, fund it from the validator's faucet, deploy the program, then:

1. `aten-cli verify` on `wide_fib_cairo_log5`, `wide_fib_cairo_defaults` and `wide_fib_cairo_log14`: each ends Accepted with the ids the native verifier gives.
2. `aten-cli verify` on `wide_fib_cairo_log5_false` with `--force`: the run stops at the out-of-domain step with the verifier's error code, and `aten-cli status` shows the state not Accepted.
3. One flipped byte in a Merkle witness of the log 5 proof, with `--force`: stops at a later step with a verifier code.
4. An interrupted run (stop after 5 steps), then `resume`: ends Accepted.
5. A second keypair sends some of the steps of another run: ends Accepted.
6. `aten-cli status` on each state from a process that holds no keypair.

The script prints a table (fixture, transactions, fees in lamports, wall seconds, largest step CU) and fails on any deviation. Shut the validator down and remove the temporary directory on exit.

## `docs/CLIENT.md`

How to verify a proof with the tool, how a third party checks a state account, the fresh-address rule (D10), what an Accepted state does and does not mean (it means the native verifier accepts those bytes for that statement and configuration; the program is unaudited), and the costs measured by the script.

## Do not

- No deploy to any public cluster, no airdrop requests to public faucets, no reading of any existing keypair. The script's validator and keypair live and die in its temporary directory.
- No change to the program or the libraries. If the wire format in the briefs is awkward for a client, say so in the report.

## Time box

Four hours. Order: the client's upload half with a host-side dry run mode you can test in WSL without a validator (build the transactions, check sizes against 1,232 bytes); the step half; the script; the document.

## Return

At most 15 lines: branch, commits, what you ran locally and its output, what waits for the wiring branch, the transaction and fee totals you expect per fixture, anything in the wire format that should change before it is deployed.
