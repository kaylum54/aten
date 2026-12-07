mod rpc;
mod wire;

use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use aten_buffer::HEADER_LEN as BUF_HEADER_LEN;
use aten_verifier::split::{plan as split_plan, step as split_step};
use aten_verifier::{Verdict, WideFibonacciStatement};
use aten_vstate::HEADER_LEN as ST_HEADER_LEN;
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

use crate::rpc::{ConfirmedTx, RpcClient, TxFailure, extract_custom_code, format_address, parse_address};
use crate::wire::{
    BufferStateKind, DecodedStateHeader, MAX_TX_BYTES, StateStatusKind, build_close_buffer_tx,
    build_close_state_tx, build_create_and_begin_verify_tx, build_create_and_init_buffer_tx,
    build_seal_tx, build_verify_step_tx, build_write_chunk_tx, custom_error_name, decode_buffer_header,
    decode_state_header, dry_run_build_all, write_chunk_size,
};

const DEFAULT_CONCURRENCY: usize = 8;
const MAX_UPLOAD_RETRIES: usize = 5;
/// Writes per blockhash and per status request (`getSignatureStatuses` takes at most 256).
const WRITE_WINDOW: usize = 128;
const MAX_STEP_DROPPED_RETRIES: usize = 8;
const MAX_COUNTER_RACE_PROGRESS: usize = 64;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         aten-cli verify --url <rpc> --keypair <path> --program <id> --proof <file> --log-n-rows <n> [--keep] [--force] [--priority-micro-lamports <u64>] [--concurrency <n>] [--max-steps <n>]\n  \
         aten-cli verify --dry-run --program <id> --proof <file> --log-n-rows <n> [--keep] [--force] [--priority-micro-lamports <u64>]\n  \
         aten-cli status --url <rpc> --program <id> --state <address>\n  \
         aten-cli resume --url <rpc> --keypair <path> --program <id> --buffer <address> [--state <address>] --log-n-rows <n> [--proof <file>] [--keep] [--priority-micro-lamports <u64>] [--concurrency <n>] [--max-steps <n>]\n  \
         aten-cli upload --url <rpc> --keypair <path> --program <id> --file <file> [--keep] [--priority-micro-lamports <u64>] [--concurrency <n>]"
    );
}

/// Loads a Solana JSON keypair file (array of 64 bytes) from the exact path passed by the user.
/// Never searches default locations and never prints key material.
fn load_keypair(path: &Path) -> Result<Keypair, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read keypair file {}: {e}", path.display()))?;
    let bytes: Vec<u8> = serde_json::from_str(&raw)
        .map_err(|_| format!("keypair file {} is not a valid JSON byte array", path.display()))?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| format!("keypair file {} must contain exactly 64 bytes", path.display()))?;
    Keypair::try_from(&arr[..])
        .map_err(|_| format!("keypair file {} does not hold a valid Ed25519 keypair", path.display()))
}

/// Runs the full split verifier natively on the host before spending any fees.
fn native_preflight_verify(proof_bytes: &[u8], log_n_rows: u8) -> Result<Verdict, String> {
    let stmt = WideFibonacciStatement::new(u32::from(log_n_rows))
        .map_err(|e| format!("invalid statement log_n_rows={log_n_rows}: {e}"))?;
    let plan = split_plan(&stmt).map_err(|e| format!("failed to construct split plan: {e}"))?;
    let mut payload = vec![0u8; plan.payload_len()];
    let mut verdict = None;
    for idx in 0..plan.n_steps() {
        let out = split_step(&plan, idx, proof_bytes, &mut payload).map_err(|e| {
            format!(
                "native split verification failed at step {idx}/{} ({:?}): code {} ({})",
                plan.n_steps(),
                plan.step_kind(idx),
                e.error_code(),
                e
            )
        })?;
        if idx + 1 == plan.n_steps() {
            verdict = out;
        }
    }
    verdict.ok_or_else(|| "native split verification produced no verdict".to_string())
}

/// Metrics accumulated across all transactions of a run.
#[derive(Clone, Debug, Default)]
pub struct RunMetrics {
    pub txs_sent: usize,
    pub total_fee_lamports: u64,
    /// Transactions that landed but whose fee the RPC could not report: not in `total_fee_lamports`.
    pub fee_unknown_txs: usize,
    pub rent_locked_lamports: u64,
    pub rent_returned_lamports: u64,
    pub max_step_cu: u64,
    pub max_step_index: Option<u16>,
}

impl RunMetrics {
    pub fn record_tx(&mut self, tx: &ConfirmedTx, step_index: Option<u16>) {
        self.txs_sent += 1;
        match tx.fee {
            Some(fee) => self.total_fee_lamports = self.total_fee_lamports.saturating_add(fee),
            None => self.fee_unknown_txs += 1,
        }
        if let (Some(idx), Some(cu)) = (step_index, tx.compute_units)
            && cu > self.max_step_cu
        {
            self.max_step_cu = cu;
            self.max_step_index = Some(idx);
        }
    }

    pub fn print_summary(&self, rpc: &RpcClient, elapsed_secs: f64) {
        let step_cu_str = match self.max_step_index {
            Some(idx) => format!("{} (step {idx})", self.max_step_cu),
            None => "0 (none)".to_string(),
        };
        println!("summary:");
        println!("  transactions_sent      = {}", self.txs_sent);
        println!("  total_fee_lamports     = {}", self.total_fee_lamports);
        println!("  fee_unknown_txs        = {}", self.fee_unknown_txs);
        println!("  rent_locked_lamports   = {}", self.rent_locked_lamports);
        println!("  rent_returned_lamports = {}", self.rent_returned_lamports);
        println!("  wall_seconds           = {:.2}", elapsed_secs);
        println!("  largest_step_cu        = {step_cu_str}");
        let counts = rpc.request_counts();
        println!("  rpc_requests           = {}", counts.values().sum::<u64>());
        for (method, n) in counts {
            println!("  rpc.{method} = {n}");
        }
    }
}

/// Retries a single idempotent transaction build+send on lost/expired blockhash.
fn send_with_blockhash_retry(
    rpc: &RpcClient,
    label: &str,
    build: impl Fn(solana_hash::Hash) -> Result<solana_transaction::Transaction, String>,
) -> Result<ConfirmedTx, TxFailure> {
    for attempt in 1..=MAX_UPLOAD_RETRIES {
        let (bh, last_valid) = rpc.get_latest_blockhash().map_err(|e| TxFailure {
            custom_code: None,
            summary: format!("{label}: {e}"),
            logs: Vec::new(),
            expired_or_dropped: true,
        })?;
        let tx = build(bh).map_err(|e| TxFailure {
            custom_code: None,
            summary: format!("{label}: {e}"),
            logs: Vec::new(),
            expired_or_dropped: false,
        })?;
        match rpc.send_and_confirm(&tx, last_valid) {
            Ok(confirmed) => return Ok(confirmed),
            Err(err) if err.expired_or_dropped && attempt < MAX_UPLOAD_RETRIES => {
                eprintln!(
                    "warn: {label} confirmation lost/expired (attempt {attempt}/{MAX_UPLOAD_RETRIES}), retrying..."
                );
                thread::sleep(Duration::from_millis(250));
            }
            Err(err) => return Err(err),
        }
    }
    unreachable!()
}

/// The `(offset, bytes)` chunks of `proof_bytes` still to write: all of them, or with the buffer's
/// current body `on_chain` (resume), those whose bytes differ from it.
fn chunks_to_write<'a>(
    proof_bytes: &'a [u8],
    chunk_size: usize,
    on_chain: Option<&[u8]>,
) -> Vec<(u32, &'a [u8])> {
    proof_bytes
        .chunks(chunk_size)
        .enumerate()
        .map(|(i, c)| ((i * chunk_size) as u32, c))
        .filter(|&(off, c)| on_chain.is_none_or(|b| b.get(off as usize..off as usize + c.len()) != Some(c)))
        .collect()
}

/// Writes `proof_bytes` into an `Open` buffer, then seals it. Writes go out in windows of
/// `WRITE_WINDOW`: one blockhash per window, sent by `concurrency` threads, then confirmed with one
/// `getSignatureStatuses` request a second for the whole window. A Write the cluster has not seen
/// once its blockhash has expired goes into a later window; writing the same bytes twice is harmless.
fn write_chunks_and_seal(
    rpc: &RpcClient,
    program_id: &Address,
    payer: &Keypair,
    buffer_addr: &Address,
    proof_bytes: &[u8],
    on_chain: Option<&[u8]>,
    priority_micro_lamports: u64,
    concurrency: usize,
    metrics: &mut RunMetrics,
) -> Result<(), String> {
    let mut pending = chunks_to_write(proof_bytes, write_chunk_size(priority_micro_lamports), on_chain);
    // Read once: `Some(None)` when the RPC had no record of the first confirmed Write.
    let mut write_fee: Option<Option<u64>> = None;
    let mut empty_windows = 0;
    while !pending.is_empty() {
        let window: Vec<(u32, &[u8])> = pending.drain(..pending.len().min(WRITE_WINDOW)).collect();
        let (bh, last_valid) = rpc.get_latest_blockhash()?;
        let txs = window
            .iter()
            .map(|&(off, c)| build_write_chunk_tx(program_id, payer, buffer_addr, off, c, priority_micro_lamports, bh.clone()))
            .collect::<Result<Vec<_>, _>>()?;
        let sigs: Vec<String> = txs.iter().map(|tx| tx.signatures[0].to_string()).collect();

        let next = AtomicUsize::new(0);
        let refused: Mutex<Option<String>> = Mutex::new(None);
        thread::scope(|scope| {
            for _ in 0..concurrency.max(1).min(txs.len()) {
                scope.spawn(|| loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= txs.len() {
                        break;
                    }
                    // A send lost on the way (expired_or_dropped) is settled by the status reads below.
                    if let Err(e) = rpc.send_transaction(&txs[i], true)
                        && !e.expired_or_dropped
                    {
                        for line in &e.logs {
                            eprintln!("  log: {line}");
                        }
                        refused.lock().unwrap().get_or_insert(format!("Write(offset={}) refused: {}", window[i].0, e.format_human()));
                    }
                });
            }
        });
        if let Some(e) = refused.into_inner().unwrap() {
            return Err(e);
        }

        let mut open: Vec<usize> = (0..txs.len()).collect();
        let mut confirmed = 0;
        for poll in 1.. {
            if open.is_empty() {
                break;
            }
            if poll > 180 {
                return Err(format!("{} Writes still unconfirmed after 180 s", open.len()));
            }
            thread::sleep(Duration::from_secs(1));
            // Read the height before the statuses: once it is past `last_valid`, a Write still unseen never lands.
            let expired = poll % 3 == 0 && rpc.get_block_height().is_ok_and(|h| h > last_valid);
            let want: Vec<&str> = open.iter().map(|&i| sigs[i].as_str()).collect();
            let Ok(statuses) = rpc.get_signature_statuses(&want) else { continue };
            let mut still_open = Vec::new();
            let mut unseen = Vec::new();
            for (&i, st) in open.iter().zip(&statuses) {
                if st.is_null() {
                    if expired {
                        unseen.push(i);
                    } else {
                        still_open.push(i);
                    }
                } else if let Some(err) = st.get("err").filter(|e| !e.is_null()) {
                    let (logs, _, _) = rpc.fetch_tx_meta_with_retry(&sigs[i]).unwrap_or_default();
                    for line in &logs {
                        eprintln!("  log: {line}");
                    }
                    let code = extract_custom_code(err);
                    return Err(format!(
                        "Write(offset={}) failed on chain: {err}{}",
                        window[i].0,
                        code.map(|c| format!(" Custom({c}) ({})", custom_error_name(c))).unwrap_or_default()
                    ));
                } else if matches!(st.get("confirmationStatus").and_then(|v| v.as_str()), Some("confirmed" | "finalized")) {
                    // Every Write has the same signer and instructions, so the same fee: read it once.
                    let fee = *write_fee.get_or_insert_with(|| rpc.fetch_tx_meta_with_retry(&sigs[i]).ok().map(|m| m.1));
                    metrics.record_tx(&ConfirmedTx { fee, ..ConfirmedTx::default() }, None);
                    confirmed += 1;
                } else {
                    still_open.push(i);
                }
            }
            if !unseen.is_empty() {
                // A status can leave the node's cache before it is read, so ask the buffer which of these
                // Writes landed. Their fee is unknown. If the buffer cannot be read, send them all again.
                let body = rpc.get_account_info(buffer_addr).ok().flatten().map(|a| a.data);
                for i in unseen {
                    let (off, c) = window[i];
                    let at = BUF_HEADER_LEN + off as usize;
                    if body.as_ref().and_then(|b| b.get(at..at + c.len())) == Some(c) {
                        metrics.record_tx(&ConfirmedTx::default(), None);
                        confirmed += 1;
                    } else {
                        pending.push(window[i]);
                    }
                }
            }
            open = still_open;
        }
        empty_windows = if confirmed == 0 { empty_windows + 1 } else { 0 };
        if empty_windows >= MAX_UPLOAD_RETRIES {
            return Err(format!("{MAX_UPLOAD_RETRIES} windows in a row confirmed no Write; {} chunks left", pending.len()));
        }
        if !pending.is_empty() {
            eprintln!("info: {confirmed}/{} Writes confirmed in this window; {} chunks left", txs.len(), pending.len());
        }
    }

    let seal_confirmed = send_with_blockhash_retry(rpc, "Seal", |bh| {
        build_seal_tx(program_id, payer, buffer_addr, priority_micro_lamports, bh)
    })
    .map_err(|e| format!("Seal failed: {}", e.format_human()))?;
    metrics.record_tx(&seal_confirmed, None);
    Ok(())
}

/// Upload half: creates a buffer at a fresh random address (D10), uploads every chunk with
/// bounded concurrency, and seals the buffer.
pub fn upload_and_seal_buffer(
    rpc: &RpcClient,
    program_id: &Address,
    payer: &Keypair,
    proof_bytes: &[u8],
    priority_micro_lamports: u64,
    concurrency: usize,
    metrics: &mut RunMetrics,
) -> Result<Address, String> {
    let proof_len = u32::try_from(proof_bytes.len())
        .map_err(|_| format!("proof length {} overflows u32", proof_bytes.len()))?;
    let buffer_space = BUF_HEADER_LEN + proof_bytes.len();
    let buffer_rent = rpc.get_minimum_balance_for_rent_exemption(buffer_space)?;

    // Fresh address for every upload (D10).
    let buffer_kp = Keypair::new();
    let buffer_addr = buffer_kp.pubkey();

    let init_confirmed = send_with_blockhash_retry(rpc, "CreateAccount+InitBuffer", |bh| {
        build_create_and_init_buffer_tx(
            program_id,
            payer,
            &buffer_kp,
            buffer_rent,
            proof_len,
            priority_micro_lamports,
            bh,
        )
    })
    .map_err(|e| format!("CreateAccount+InitBuffer failed: {}", e.format_human()))?;
    metrics.record_tx(&init_confirmed, None);
    metrics.rent_locked_lamports = metrics.rent_locked_lamports.saturating_add(buffer_rent);
    // The buffer now holds rent: name it before the first Write, so a stopped upload can be finished.
    println!("buffer={}", format_address(&buffer_addr));
    eprintln!(
        "info: if the upload stops, finish it with: aten-cli resume --url <rpc> --keypair <path> --program {} --buffer {} --proof <file> --log-n-rows <n>",
        format_address(program_id),
        format_address(&buffer_addr)
    );

    write_chunks_and_seal(
        rpc,
        program_id,
        payer,
        &buffer_addr,
        proof_bytes,
        None,
        priority_micro_lamports,
        concurrency,
        metrics,
    )?;

    Ok(buffer_addr)
}

/// Creates a fresh state account and runs `BeginVerify` (tag 6) bound to `buffer_addr`.
fn create_and_begin_state(
    rpc: &RpcClient,
    program_id: &Address,
    payer: &Keypair,
    buffer_addr: &Address,
    log_n_rows: u8,
    priority_micro_lamports: u64,
    metrics: &mut RunMetrics,
) -> Result<Address, String> {
    let stmt = WideFibonacciStatement::new(u32::from(log_n_rows))
        .map_err(|e| format!("invalid statement log_n_rows={log_n_rows}: {e}"))?;
    let plan = split_plan(&stmt).map_err(|e| format!("failed to build split plan: {e}"))?;
    let state_space = ST_HEADER_LEN + plan.payload_len();
    let state_rent = rpc.get_minimum_balance_for_rent_exemption(state_space)?;

    let state_kp = Keypair::new();
    let state_addr = state_kp.pubkey();

    let tx = send_with_blockhash_retry(rpc, "CreateAccount+BeginVerify", |bh| {
        build_create_and_begin_verify_tx(
            program_id,
            payer,
            &state_kp,
            buffer_addr,
            state_rent,
            state_space,
            log_n_rows,
            priority_micro_lamports,
            bh,
        )
    })
    .map_err(|e| format!("CreateAccount+BeginVerify failed: {}", e.format_human()))?;
    metrics.record_tx(&tx, None);
    metrics.rent_locked_lamports = metrics.rent_locked_lamports.saturating_add(state_rent);
    Ok(state_addr)
}

/// Fetches and validates an `aten-vstate` account, requiring `owner == program_id`.
fn fetch_state_account(
    rpc: &RpcClient,
    program_id: &Address,
    state_addr: &Address,
) -> Result<(u64, DecodedStateHeader), String> {
    let acc = rpc
        .get_account_info(state_addr)?
        .ok_or_else(|| format!("state account {} does not exist", format_address(state_addr)))?;
    if acc.owner != *program_id {
        return Err(format!(
            "state account {} is owned by {}, expected program {}",
            format_address(state_addr),
            format_address(&acc.owner),
            format_address(program_id)
        ));
    }
    let decoded = decode_state_header(&acc.data)?;
    Ok((acc.lamports, decoded))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepRetryAction {
    /// Another submitter advanced the counter (or reached Accepted): treat as progress.
    ProgressByOther,
    /// Blockhash expired or confirmation timed out without counter moving: retry same step.
    RetrySameStep,
    /// Deterministic failure (e.g. VerifierError / BufferError / WrongBinding): stop immediately.
    Fatal,
}

/// Classifies a `VerifyStep` failure after re-reading the on-chain state account (D6).
fn classify_step_failure(
    sent_step: u16,
    fail: &TxFailure,
    refreshed: Option<&DecodedStateHeader>,
) -> StepRetryAction {
    // Verifier errors (1..=20), buffer errors (100..=110), and binding/program errors (200..=299)
    // are always fatal and never masked as progress.
    if let Some(code) = fail.custom_code
        && code < 300
    {
        return StepRetryAction::Fatal;
    }

    if let Some(st) = refreshed
        && (st.status == StateStatusKind::Accepted || st.next_step > sent_step)
    {
        return StepRetryAction::ProgressByOther;
    }

    if fail.expired_or_dropped {
        return StepRetryAction::RetrySameStep;
    }

    StepRetryAction::Fatal
}

#[derive(Clone, Debug)]
enum StepLoopOutcome {
    Accepted(DecodedStateHeader),
    StoppedEarly {
        steps_submitted: u16,
        state: DecodedStateHeader,
    },
}

/// Runs `VerifyStep` transactions sequentially until the state reaches `Accepted` or `max_steps`
/// steps have been submitted by this process. Re-reads `next_step` before every transaction and
/// reconciles permissionless concurrent submissions (D6).
fn run_step_loop(
    rpc: &RpcClient,
    program_id: &Address,
    payer: &Keypair,
    state_addr: &Address,
    buffer_addr: &Address,
    log_n_rows: u8,
    priority_micro_lamports: u64,
    max_steps: Option<u16>,
    metrics: &mut RunMetrics,
) -> Result<StepLoopOutcome, String> {
    let mut submitted_by_us: u16 = 0;
    let mut dropped_retries: usize = 0;
    let mut counter_races: usize = 0;

    loop {
        let (_lamports, st) = fetch_state_account(rpc, program_id, state_addr)?;
        if st.status == StateStatusKind::Accepted {
            return Ok(StepLoopOutcome::Accepted(st));
        }
        if st.buffer != *buffer_addr {
            return Err(format!(
                "state {} is bound to buffer {}, not {}",
                format_address(state_addr),
                format_address(&st.buffer),
                format_address(buffer_addr)
            ));
        }
        if let Some(limit) = max_steps
            && submitted_by_us >= limit
        {
            return Ok(StepLoopOutcome::StoppedEarly {
                steps_submitted: submitted_by_us,
                state: st,
            });
        }

        let step_index = st.next_step;
        let (bh, last_valid) = rpc.get_latest_blockhash()?;
        let tx = build_verify_step_tx(
            program_id,
            payer,
            state_addr,
            buffer_addr,
            log_n_rows,
            step_index,
            priority_micro_lamports,
            bh,
        )?;

        match rpc.send_and_confirm(&tx, last_valid) {
            Ok(confirmed) => {
                metrics.record_tx(&confirmed, Some(step_index));
                submitted_by_us = submitted_by_us.saturating_add(1);
                dropped_retries = 0;
                counter_races = 0;
            }
            Err(fail) => {
                let refreshed = fetch_state_account(rpc, program_id, state_addr)
                    .ok()
                    .map(|(_, s)| s);
                match classify_step_failure(step_index, &fail, refreshed.as_ref()) {
                    StepRetryAction::ProgressByOther => {
                        counter_races += 1;
                        if counter_races > MAX_COUNTER_RACE_PROGRESS {
                            return Err(format!(
                                "exceeded {MAX_COUNTER_RACE_PROGRESS} counter-race reconciliations"
                            ));
                        }
                        eprintln!(
                            "info: step {step_index}/{} already advanced by another submitter ({}), continuing",
                            st.n_steps,
                            fail.format_human()
                        );
                        dropped_retries = 0;
                    }
                    StepRetryAction::RetrySameStep => {
                        dropped_retries += 1;
                        if dropped_retries > MAX_STEP_DROPPED_RETRIES {
                            return Err(format!(
                                "step {step_index}/{} failed after {MAX_STEP_DROPPED_RETRIES} dropped-tx retries: {}",
                                st.n_steps,
                                fail.format_human()
                            ));
                        }
                        eprintln!(
                            "warn: step {step_index}/{} confirmation lost/expired (retry {dropped_retries}/{MAX_STEP_DROPPED_RETRIES})",
                            st.n_steps
                        );
                        thread::sleep(Duration::from_millis(250));
                    }
                    StepRetryAction::Fatal => {
                        eprintln!(
                            "step {step_index}/{} rejected: {}",
                            st.n_steps,
                            fail.format_human()
                        );
                        for line in &fail.logs {
                            eprintln!("  log: {line}");
                        }
                        return Err(format!(
                            "VerifyStep({step_index}/{}) failed with {}",
                            st.n_steps,
                            fail.format_human()
                        ));
                    }
                }
            }
        }
    }
}

fn close_state_if_owned_creator(
    rpc: &RpcClient,
    program_id: &Address,
    payer: &Keypair,
    state_addr: &Address,
    priority_micro_lamports: u64,
    metrics: &mut RunMetrics,
) -> Result<u64, String> {
    let Some(acc) = rpc.get_account_info(state_addr)? else {
        return Ok(0);
    };
    if acc.owner != *program_id {
        return Ok(0);
    }
    let dec = decode_state_header(&acc.data)?;
    if dec.creator != payer.pubkey() {
        eprintln!(
            "note: skipping CloseState for {} (creator is {}, keypair is {})",
            format_address(state_addr),
            format_address(&dec.creator),
            format_address(&payer.pubkey())
        );
        return Ok(0);
    }
    let tx = send_with_blockhash_retry(rpc, "CloseState", |bh| {
        build_close_state_tx(
            program_id,
            payer,
            state_addr,
            &payer.pubkey(),
            priority_micro_lamports,
            bh,
        )
    })
    .map_err(|e| format!("CloseState failed: {}", e.format_human()))?;
    metrics.record_tx(&tx, None);
    metrics.rent_returned_lamports = metrics.rent_returned_lamports.saturating_add(acc.lamports);
    Ok(acc.lamports)
}

fn close_buffer_if_owned_authority(
    rpc: &RpcClient,
    program_id: &Address,
    payer: &Keypair,
    buffer_addr: &Address,
    priority_micro_lamports: u64,
    metrics: &mut RunMetrics,
) -> Result<u64, String> {
    let Some(acc) = rpc.get_account_info(buffer_addr)? else {
        return Ok(0);
    };
    if acc.owner != *program_id {
        return Ok(0);
    }
    let dec = decode_buffer_header(&acc.data)?;
    if dec.authority != payer.pubkey() {
        eprintln!(
            "note: skipping CloseBuffer for {} (authority is {}, keypair is {})",
            format_address(buffer_addr),
            format_address(&dec.authority),
            format_address(&payer.pubkey())
        );
        return Ok(0);
    }
    let tx = send_with_blockhash_retry(rpc, "CloseBuffer", |bh| {
        build_close_buffer_tx(
            program_id,
            payer,
            buffer_addr,
            &payer.pubkey(),
            priority_micro_lamports,
            bh,
        )
    })
    .map_err(|e| format!("CloseBuffer failed: {}", e.format_human()))?;
    metrics.record_tx(&tx, None);
    metrics.rent_returned_lamports = metrics.rent_returned_lamports.saturating_add(acc.lamports);
    Ok(acc.lamports)
}

fn print_accepted_verdict(state_addr: &Address, st: &DecodedStateHeader) {
    println!("verdict: Accepted");
    println!("  state        = {}", format_address(state_addr));
    println!("  buffer       = {}", format_address(&st.buffer));
    println!("  proof_hash   = {}", hex::encode(st.proof_hash));
    println!("  statement_id = {}", hex::encode(st.statement_id));
    println!("  config_id    = {}", hex::encode(st.config_id));
    println!("  steps        = {}/{}", st.next_step, st.n_steps);
}

fn cmd_verify(mut args: pico_args::Arguments) -> Result<(), String> {
    let dry_run = args.contains("--dry-run");
    let keep = args.contains("--keep");
    let force = args.contains("--force");
    let url: Option<String> = args
        .opt_value_from_str("--url")
        .map_err(|e| format!("--url: {e}"))?;
    let keypair_path: Option<String> = args
        .opt_value_from_str("--keypair")
        .map_err(|e| format!("--keypair: {e}"))?;
    let program_str: String = args
        .value_from_str("--program")
        .map_err(|e| format!("--program required: {e}"))?;
    let proof_path: String = args
        .value_from_str("--proof")
        .map_err(|e| format!("--proof required: {e}"))?;
    let log_n_rows: u8 = args
        .value_from_str("--log-n-rows")
        .map_err(|e| format!("--log-n-rows required: {e}"))?;
    let priority_micro_lamports: u64 = args
        .opt_value_from_str("--priority-micro-lamports")
        .map_err(|e| format!("--priority-micro-lamports: {e}"))?
        .unwrap_or(0);
    let concurrency: usize = args
        .opt_value_from_str("--concurrency")
        .map_err(|e| format!("--concurrency: {e}"))?
        .unwrap_or(DEFAULT_CONCURRENCY);
    let max_steps: Option<u16> = args
        .opt_value_from_str("--max-steps")
        .map_err(|e| format!("--max-steps: {e}"))?;

    let remaining = args.finish();
    if !remaining.is_empty() {
        return Err(format!("unexpected arguments: {remaining:?}"));
    }

    let program_id = parse_address(&program_str)?;
    let proof_bytes = fs::read(&proof_path)
        .map_err(|e| format!("failed to read proof file {proof_path}: {e}"))?;

    // Native preflight verification (refuse to spend fees on an invalid proof unless --force).
    if !force {
        let v = native_preflight_verify(&proof_bytes, log_n_rows)?;
        println!(
            "native preflight: OK (proof_hash={} statement_id={} config_id={})",
            hex::encode(v.proof_hash()),
            hex::encode(v.statement_id()),
            hex::encode(v.config_id())
        );
    } else {
        println!("native preflight: skipped (--force)");
    }

    if dry_run {
        let s = dry_run_build_all(
            &program_id,
            &proof_bytes,
            log_n_rows,
            priority_micro_lamports,
            keep,
        )?;
        println!(
            "dry-run summary (limit={MAX_TX_BYTES} B, priority={priority_micro_lamports} micro-lamports/CU):"
        );
        println!(
            "  proof_bytes              = {} B (buffer account = {} B)",
            s.proof_bytes, s.buffer_account_bytes
        );
        println!(
            "  log_n_rows               = {} (state account = {} B, steps = {})",
            s.log_n_rows, s.state_account_bytes, s.n_steps
        );
        println!(
            "  write_chunk_size         = {} B ({} Write txs)",
            s.chunk_size, s.n_write_txs
        );
        println!("  CreateAccount+InitBuffer = {} B", s.create_init_buffer_bytes);
        println!(
            "  Write (max / last)       = {} B / {} B",
            s.max_write_bytes, s.last_write_bytes
        );
        println!("  Seal                     = {} B", s.seal_bytes);
        println!("  CreateAccount+Begin      = {} B", s.create_begin_verify_bytes);
        println!("  VerifyStep               = {} B", s.verify_step_bytes);
        println!(
            "  CloseState / CloseBuffer = {} B / {} B",
            s.close_state_bytes, s.close_buffer_bytes
        );
        println!(
            "  totals                   = {} txs, {} signatures, {} lamports base fee (keep={keep})",
            s.total_txs, s.total_signatures, s.expected_base_fee_lamports
        );
        return Ok(());
    }

    let url = url.ok_or_else(|| "--url is required (no default cluster)".to_string())?;
    let kp_path = keypair_path.ok_or_else(|| "--keypair is required".to_string())?;
    let payer = load_keypair(Path::new(&kp_path))?;
    let rpc = RpcClient::new(url);

    let started = Instant::now();
    let mut metrics = RunMetrics::default();

    let buffer_addr = upload_and_seal_buffer(
        &rpc,
        &program_id,
        &payer,
        &proof_bytes,
        priority_micro_lamports,
        concurrency,
        &mut metrics,
    )?;

    let state_addr = create_and_begin_state(
        &rpc,
        &program_id,
        &payer,
        &buffer_addr,
        log_n_rows,
        priority_micro_lamports,
        &mut metrics,
    )?;
    println!("state={}", format_address(&state_addr));

    let outcome = run_step_loop(
        &rpc,
        &program_id,
        &payer,
        &state_addr,
        &buffer_addr,
        log_n_rows,
        priority_micro_lamports,
        max_steps,
        &mut metrics,
    )?;

    match outcome {
        StepLoopOutcome::StoppedEarly {
            steps_submitted,
            state,
        } => {
            println!(
                "paused: submitted {steps_submitted} step(s); status={} next_step={}/{} state={} buffer={}",
                state.status,
                state.next_step,
                state.n_steps,
                format_address(&state_addr),
                format_address(&buffer_addr)
            );
            metrics.print_summary(&rpc, started.elapsed().as_secs_f64());
            Ok(())
        }
        StepLoopOutcome::Accepted(st) => {
            print_accepted_verdict(&state_addr, &st);
            if !keep {
                close_state_if_owned_creator(
                    &rpc,
                    &program_id,
                    &payer,
                    &state_addr,
                    priority_micro_lamports,
                    &mut metrics,
                )?;
                close_buffer_if_owned_authority(
                    &rpc,
                    &program_id,
                    &payer,
                    &buffer_addr,
                    priority_micro_lamports,
                    &mut metrics,
                )?;
            }
            metrics.print_summary(&rpc, started.elapsed().as_secs_f64());
            Ok(())
        }
    }
}

fn cmd_status(mut args: pico_args::Arguments) -> Result<(), String> {
    let url: String = args
        .value_from_str("--url")
        .map_err(|e| format!("--url required (no default cluster): {e}"))?;
    let program_str: String = args
        .value_from_str("--program")
        .map_err(|e| format!("--program required: {e}"))?;
    let state_str: String = args
        .value_from_str("--state")
        .map_err(|e| format!("--state required: {e}"))?;

    let remaining = args.finish();
    if !remaining.is_empty() {
        return Err(format!("unexpected arguments: {remaining:?}"));
    }

    let program_id = parse_address(&program_str)?;
    let state_addr = parse_address(&state_str)?;
    let rpc = RpcClient::new(url);

    let (lamports, st) = fetch_state_account(&rpc, &program_id, &state_addr)?;
    println!("state={}", format_address(&state_addr));
    println!("owner={}", format_address(&program_id));
    println!("version={}", st.version);
    println!("status={}", st.status);
    println!("next_step={}", st.next_step);
    println!("n_steps={}", st.n_steps);
    println!("creator={}", format_address(&st.creator));
    println!("buffer={}", format_address(&st.buffer));
    println!("proof_hash={}", hex::encode(st.proof_hash));
    println!("statement_id={}", hex::encode(st.statement_id));
    println!("config_id={}", hex::encode(st.config_id));
    println!("body_bytes={}", st.body_len);
    println!("lamports={lamports}");
    Ok(())
}

fn cmd_resume(mut args: pico_args::Arguments) -> Result<(), String> {
    let keep = args.contains("--keep");
    let url: String = args
        .value_from_str("--url")
        .map_err(|e| format!("--url required (no default cluster): {e}"))?;
    let keypair_path: String = args
        .value_from_str("--keypair")
        .map_err(|e| format!("--keypair required: {e}"))?;
    let program_str: String = args
        .value_from_str("--program")
        .map_err(|e| format!("--program required: {e}"))?;
    let buffer_str: String = args
        .value_from_str("--buffer")
        .map_err(|e| format!("--buffer required: {e}"))?;
    let state_str: Option<String> = args
        .opt_value_from_str("--state")
        .map_err(|e| format!("--state: {e}"))?;
    let log_n_rows: u8 = args
        .value_from_str("--log-n-rows")
        .map_err(|e| format!("--log-n-rows required: {e}"))?;
    let proof_path: Option<String> = args
        .opt_value_from_str("--proof")
        .map_err(|e| format!("--proof: {e}"))?;
    let priority_micro_lamports: u64 = args
        .opt_value_from_str("--priority-micro-lamports")
        .map_err(|e| format!("--priority-micro-lamports: {e}"))?
        .unwrap_or(0);
    let concurrency: usize = args
        .opt_value_from_str("--concurrency")
        .map_err(|e| format!("--concurrency: {e}"))?
        .unwrap_or(DEFAULT_CONCURRENCY);
    let max_steps: Option<u16> = args
        .opt_value_from_str("--max-steps")
        .map_err(|e| format!("--max-steps: {e}"))?;

    let remaining = args.finish();
    if !remaining.is_empty() {
        return Err(format!("unexpected arguments: {remaining:?}"));
    }

    let program_id = parse_address(&program_str)?;
    let buffer_addr = parse_address(&buffer_str)?;
    let payer = load_keypair(Path::new(&keypair_path))?;
    let rpc = RpcClient::new(url);

    let started = Instant::now();
    let mut metrics = RunMetrics::default();

    // Check existing state first: if already Accepted, no buffer access is required.
    let existing_state_addr = match state_str {
        Some(s) => Some(parse_address(&s)?),
        None => None,
    };

    if let Some(st_addr) = existing_state_addr
        && let Some(acc) = rpc.get_account_info(&st_addr)?
    {
        if acc.owner != program_id {
            return Err(format!(
                "state account {} is owned by {}, expected program {}",
                format_address(&st_addr),
                format_address(&acc.owner),
                format_address(&program_id)
            ));
        }
        let st = decode_state_header(&acc.data)?;
        if st.status == StateStatusKind::Accepted {
            print_accepted_verdict(&st_addr, &st);
            if !keep {
                close_state_if_owned_creator(
                    &rpc,
                    &program_id,
                    &payer,
                    &st_addr,
                    priority_micro_lamports,
                    &mut metrics,
                )?;
                close_buffer_if_owned_authority(
                    &rpc,
                    &program_id,
                    &payer,
                    &buffer_addr,
                    priority_micro_lamports,
                    &mut metrics,
                )?;
            }
            metrics.print_summary(&rpc, started.elapsed().as_secs_f64());
            return Ok(());
        }
    }

    // Inspect buffer account: finish uploading/sealing if still Open.
    let buf_acc = rpc
        .get_account_info(&buffer_addr)?
        .ok_or_else(|| format!("buffer account {} does not exist", format_address(&buffer_addr)))?;
    if buf_acc.owner != program_id {
        return Err(format!(
            "buffer account {} is owned by {}, expected program {}",
            format_address(&buffer_addr),
            format_address(&buf_acc.owner),
            format_address(&program_id)
        ));
    }
    let buf_hdr = decode_buffer_header(&buf_acc.data)?;
    match buf_hdr.state {
        BufferStateKind::Open => {
            let p_path = proof_path.ok_or_else(|| {
                "buffer is still Open; pass --proof <file> to finish uploading and sealing"
                    .to_string()
            })?;
            let proof_bytes = fs::read(&p_path)
                .map_err(|e| format!("failed to read proof file {p_path}: {e}"))?;
            if proof_bytes.len() != buf_hdr.total_len as usize {
                return Err(format!(
                    "proof file length ({} B) does not match Open buffer total_len ({} B)",
                    proof_bytes.len(),
                    buf_hdr.total_len
                ));
            }
            write_chunks_and_seal(
                &rpc,
                &program_id,
                &payer,
                &buffer_addr,
                &proof_bytes,
                Some(&buf_acc.data[BUF_HEADER_LEN..]),
                priority_micro_lamports,
                concurrency,
                &mut metrics,
            )?;
        }
        BufferStateKind::Sealed => {}
    }

    // Ensure state account exists and is begun.
    let state_addr = match existing_state_addr {
        Some(st_addr) => {
            if rpc.get_account_info(&st_addr)?.is_none() {
                return Err(format!(
                    "state account {} does not exist on chain; omit --state to begin a fresh state account on buffer {}",
                    format_address(&st_addr),
                    format_address(&buffer_addr)
                ));
            }
            st_addr
        }
        None => {
            let st_addr = create_and_begin_state(
                &rpc,
                &program_id,
                &payer,
                &buffer_addr,
                log_n_rows,
                priority_micro_lamports,
                &mut metrics,
            )?;
            println!("state={}", format_address(&st_addr));
            st_addr
        }
    };

    let outcome = run_step_loop(
        &rpc,
        &program_id,
        &payer,
        &state_addr,
        &buffer_addr,
        log_n_rows,
        priority_micro_lamports,
        max_steps,
        &mut metrics,
    )?;

    match outcome {
        StepLoopOutcome::StoppedEarly {
            steps_submitted,
            state,
        } => {
            println!(
                "paused: submitted {steps_submitted} step(s); status={} next_step={}/{} state={} buffer={}",
                state.status,
                state.next_step,
                state.n_steps,
                format_address(&state_addr),
                format_address(&buffer_addr)
            );
            metrics.print_summary(&rpc, started.elapsed().as_secs_f64());
            Ok(())
        }
        StepLoopOutcome::Accepted(st) => {
            print_accepted_verdict(&state_addr, &st);
            if !keep {
                close_state_if_owned_creator(
                    &rpc,
                    &program_id,
                    &payer,
                    &state_addr,
                    priority_micro_lamports,
                    &mut metrics,
                )?;
                close_buffer_if_owned_authority(
                    &rpc,
                    &program_id,
                    &payer,
                    &buffer_addr,
                    priority_micro_lamports,
                    &mut metrics,
                )?;
            }
            metrics.print_summary(&rpc, started.elapsed().as_secs_f64());
            Ok(())
        }
    }
}

/// Uploads any file into a fresh buffer and seals it, then checks the hash the program sealed
/// against the client's own Keccak-256 of the same bytes. Closes the buffer unless `--keep`.
/// No proof check: the bytes need not be a proof.
fn cmd_upload(mut args: pico_args::Arguments) -> Result<(), String> {
    let keep = args.contains("--keep");
    let url: String = args
        .value_from_str("--url")
        .map_err(|e| format!("--url required (no default cluster): {e}"))?;
    let keypair_path: String = args
        .value_from_str("--keypair")
        .map_err(|e| format!("--keypair required: {e}"))?;
    let program_str: String = args
        .value_from_str("--program")
        .map_err(|e| format!("--program required: {e}"))?;
    let file: String = args
        .value_from_str("--file")
        .map_err(|e| format!("--file required: {e}"))?;
    let priority_micro_lamports: u64 = args
        .opt_value_from_str("--priority-micro-lamports")
        .map_err(|e| format!("--priority-micro-lamports: {e}"))?
        .unwrap_or(0);
    let concurrency: usize = args
        .opt_value_from_str("--concurrency")
        .map_err(|e| format!("--concurrency: {e}"))?
        .unwrap_or(DEFAULT_CONCURRENCY);
    let remaining = args.finish();
    if !remaining.is_empty() {
        return Err(format!("unexpected arguments: {remaining:?}"));
    }

    let program_id = parse_address(&program_str)?;
    let bytes = fs::read(&file).map_err(|e| format!("failed to read {file}: {e}"))?;
    let payer = load_keypair(Path::new(&keypair_path))?;
    let rpc = RpcClient::new(url);
    let started = Instant::now();
    let mut metrics = RunMetrics::default();

    let buffer_addr = upload_and_seal_buffer(
        &rpc,
        &program_id,
        &payer,
        &bytes,
        priority_micro_lamports,
        concurrency,
        &mut metrics,
    )?;
    let acc = rpc
        .get_account_info(&buffer_addr)?
        .ok_or_else(|| format!("buffer {} not found after Seal", format_address(&buffer_addr)))?;
    let hdr = decode_buffer_header(&acc.data)?;
    let client_hash = aten_verifier::proof_hash(&bytes);
    println!("sealed_hash={}", hex::encode(hdr.proof_hash));
    println!("client_hash={}", hex::encode(client_hash));
    if hdr.state != BufferStateKind::Sealed || hdr.proof_hash != client_hash {
        return Err(format!("buffer is {} with a hash other than the client's", hdr.state));
    }
    if !keep {
        close_buffer_if_owned_authority(
            &rpc,
            &program_id,
            &payer,
            &buffer_addr,
            priority_micro_lamports,
            &mut metrics,
        )?;
    }
    metrics.print_summary(&rpc, started.elapsed().as_secs_f64());
    Ok(())
}

fn run() -> Result<(), String> {
    let mut args = pico_args::Arguments::from_env();
    let Some(sub) = args
        .subcommand()
        .map_err(|e| format!("subcommand parse error: {e}"))?
    else {
        print_usage();
        return Err("missing subcommand".into());
    };
    match sub.as_str() {
        "verify" => cmd_verify(args),
        "status" => cmd_status(args),
        "resume" => cmd_resume(args),
        "upload" => cmd_upload(args),
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand `{other}`"))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_to_write_covers_every_byte_and_skips_only_chunks_already_on_chain() {
        let proof: Vec<u8> = (0..2_500u32).map(|i| (i % 251) as u8 + 1).collect();
        let all = chunks_to_write(&proof, 1_023, None);
        assert_eq!(all.iter().map(|&(o, c)| (o, c.len())).collect::<Vec<_>>(), [(0, 1_023), (1_023, 1_023), (2_046, 454)]);
        assert_eq!(all.iter().flat_map(|c| c.1).copied().collect::<Vec<u8>>(), proof);

        // An interrupted upload: the first chunk landed, the second has one byte missing, the last none.
        let mut body = vec![0u8; proof.len()];
        body[..2_045].copy_from_slice(&proof[..2_045]);
        assert_eq!(chunks_to_write(&proof, 1_023, Some(&body)), [all[1], all[2]]);
        body.copy_from_slice(&proof);
        assert!(chunks_to_write(&proof, 1_023, Some(&body)).is_empty());
    }

    fn sample_state(status: StateStatusKind, next_step: u16, n_steps: u16) -> DecodedStateHeader {
        DecodedStateHeader {
            version: 1,
            status,
            next_step,
            n_steps,
            creator: Address::new_from_array([1; 32]),
            buffer: Address::new_from_array([2; 32]),
            proof_hash: [3; 32],
            statement_id: [4; 32],
            config_id: [5; 32],
            body_len: 7_052,
        }
    }

    #[test]
    fn step_reconciliation_treats_advanced_counter_as_progress_and_verifier_errors_as_fatal() {
        let wrong_step = TxFailure {
            custom_code: Some(310),
            summary: "WrongStep".into(),
            logs: Vec::new(),
            expired_or_dropped: false,
        };
        let advanced = sample_state(StateStatusKind::InProgress, 6, 14);
        assert_eq!(
            classify_step_failure(5, &wrong_step, Some(&advanced)),
            StepRetryAction::ProgressByOther
        );

        let accepted = sample_state(StateStatusKind::Accepted, 14, 14);
        assert_eq!(
            classify_step_failure(13, &wrong_step, Some(&accepted)),
            StepRetryAction::ProgressByOther
        );

        // Unchanged counter with WrongStep is fatal (not a concurrent advance).
        let unchanged = sample_state(StateStatusKind::InProgress, 5, 14);
        assert_eq!(
            classify_step_failure(5, &wrong_step, Some(&unchanged)),
            StepRetryAction::Fatal
        );

        // Verifier error (Custom 4) is ALWAYS fatal even if refreshed state exists.
        let oods_fail = TxFailure {
            custom_code: Some(4),
            summary: "OodsNotMatching".into(),
            logs: Vec::new(),
            expired_or_dropped: false,
        };
        assert_eq!(
            classify_step_failure(1, &oods_fail, Some(&advanced)),
            StepRetryAction::Fatal
        );

        // Expired blockhash with unchanged counter retries the same step.
        let expired = TxFailure {
            custom_code: None,
            summary: "Blockhash not found".into(),
            logs: Vec::new(),
            expired_or_dropped: true,
        };
        assert_eq!(
            classify_step_failure(5, &expired, Some(&unchanged)),
            StepRetryAction::RetrySameStep
        );
    }
}
