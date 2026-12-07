# Rules for every agent working on Aten

Aten is a Solana program that verifies S-two proofs. It is soundness-critical: a bug that accepts a false proof is the worst outcome. Read `ROADMAP.md`, then the `BRIEF.md`, `FACTS.md` and `DECISIONS.md` (if present) of the current milestone folder under `docs/plan/`.

## Team

| Role | Model | Does |
|---|---|---|
| Advisor | Fable | Writes briefs and facts, decides between options, merges. |
| Main builder | Gemini Neon | Plans and builds the main line of each step in a worktree. |
| Sub builder | Opus | Builds slices with their own files, in their own worktrees. |
| Reviewer | GPT Astra | Reads every change to verifier code. Read-only. Reports, never fixes. |

The maintainer (Kay) is the human and owns deployments, keys, mainnet, public posts and contact with other teams.

## Hard rules

- Never weaken, skip or delete a check to make something pass. If a check looks wrong, say so in your report.
- Never accept a proof on a path that has not run the full verification. No test-only bypass, feature flag or debug shortcut in program code.
- Upstream `stwo` is pinned by commit. Do not change the pin, and do not edit upstream verifier logic, without a decision recorded in `DECISIONS.md`. Any patch to upstream code is kept minimal and listed in `docs/UPSTREAM-PATCHES.md` with the reason.
- Touch only the files your task owns. Ask for other changes in your report.
- Never read or edit `.env` files, keys or wallets. Never push, deploy, publish or merge to `main`.
- Mark anything you did not confirm as UNVERIFIED and say how to check it. Compute every figure from a command's real output.

## Building and testing

- The host is Windows. Solana builds and tests run in WSL Ubuntu, which has Rust and two Solana releases. Programs are built as SBPF v3 with `cargo-build-sbf --arch v3 --tools-version v1.56`, because devnet (Agave 4.5) refuses to deploy older program versions. Solana CLI 3.1.10 is the default on the path and cannot deploy a v3 program; Agave 4.4.2 lives in `~/.cache/aten/solana-4.4.2/solana-release/bin` and is what CI installs.
- Run WSL commands by piping a script on stdin: `cat script.sh | wsl -d Ubuntu -- bash -l -s`. Reach the checkout through `/mnt/c/...`.
- Set `CARGO_TARGET_DIR` to a folder inside WSL's own filesystem (for example `~/.cache/aten/target-<branch>`). Builds on `/mnt/c` are slow.
- WSL has 4 GB of memory. Build with `-j 2`. Run one heavy build at a time: wrap it in `flock -w 7200 ~/.cache/aten/build.lock`.
- Put a memory cap in front of every test and fuzz run: `prlimit --as=1800000000 --`. A test that passes 3 GB hangs the whole WSL VM and kills every other builder's work (it happened on 6 December). Tests over large corpora must stream: check one item, keep its verdict, drop its bytes.
- Commit work in progress before any heavy command.
- Each new test must be shown to bite. Break the code it guards, record the failing output in your notes file, then restore the code.

## Reports

End with at most 20 lines: branch, files changed, the test commands with their real output summary, measurements, and anything left undone or found to be false in the brief.

## Prose

Plain and candid. No hype, no em dashes. Nothing that reads as official or endorsed by StarkWare, the Starknet Foundation or the Solana Foundation.
