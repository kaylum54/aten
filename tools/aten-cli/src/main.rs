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
use solana_address::Address;
use solana_keypair::Keypair;
use solana_signer::Signer;

use crate::rpc::{ConfirmedTx, RpcClient, TxFailure, format_address, parse_address};
use crate::wire::{
    MAX_TX_BYTES, build_close_buffer_tx, build_create_and_init_buffer_tx, build_seal_tx,
    build_write_chunk_tx, dry_run_build_all, write_chunk_size,
};

const DEFAULT_CONCURRENCY: usize = 8;
const MAX_UPLOAD_RETRIES: usize = 5;

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         aten-cli verify --url <rpc> --keypair <path> --program <id> --proof <file> --log-n-rows <n> [--keep] [--force] [--priority-micro-lamports <u64>] [--concurrency <n>] [--max-steps <n>]\n  \
         aten-cli verify --dry-run --program <id> --proof <file> --log-n-rows <n> [--keep] [--force] [--priority-micro-lamports <u64>]\n  \
         aten-cli status --url <rpc> --program <id> --state <address>\n  \
         aten-cli resume --url <rpc> --keypair <path> --program <id> --buffer <address> --state <address> --log-n-rows <n> [--keep] [--priority-micro-lamports <u64>] [--max-steps <n>]"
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
    pub rent_locked_lamports: u64,
    pub rent_returned_lamports: u64,
    pub max_step_cu: u64,
    pub max_step_index: Option<u16>,
}

impl RunMetrics {
    pub fn record_tx(&mut self, tx: &ConfirmedTx, step_index: Option<u16>) {
        self.txs_sent += 1;
        self.total_fee_lamports = self.total_fee_lamports.saturating_add(tx.fee);
        if let (Some(idx), Some(cu)) = (step_index, tx.compute_units)
            && cu > self.max_step_cu
        {
            self.max_step_cu = cu;
            self.max_step_index = Some(idx);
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

/// Upload half: creates a buffer at a fresh random address (D10), uploads every chunk with
/// bounded concurrency (retrying lost confirmations), and seals the buffer.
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

    // Prepare chunk ranges.
    let chunk_size = write_chunk_size(priority_micro_lamports);
    let mut chunks: Vec<(u32, &[u8])> = Vec::new();
    let mut off = 0usize;
    while off < proof_bytes.len() {
        let end = (off + chunk_size).min(proof_bytes.len());
        chunks.push((off as u32, &proof_bytes[off..end]));
        off = end;
    }

    // Bounded concurrent Write uploads (default 8 in flight).
    let workers = concurrency.max(1).min(chunks.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let confirmed_writes: Mutex<Vec<ConfirmedTx>> = Mutex::new(Vec::with_capacity(chunks.len()));

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                if first_err.lock().unwrap().is_some() {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= chunks.len() {
                    break;
                }
                let (offset, slice) = chunks[idx];
                let label = format!("Write(chunk {}/{}, offset={offset})", idx + 1, chunks.len());
                match send_with_blockhash_retry(rpc, &label, |bh| {
                    build_write_chunk_tx(
                        program_id,
                        payer,
                        &buffer_addr,
                        offset,
                        slice,
                        priority_micro_lamports,
                        bh,
                    )
                }) {
                    Ok(tx) => {
                        confirmed_writes.lock().unwrap().push(tx);
                    }
                    Err(e) => {
                        let mut guard = first_err.lock().unwrap();
                        if guard.is_none() {
                            *guard = Some(format!("{label} failed: {}", e.format_human()));
                        }
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }
    for tx in confirmed_writes.into_inner().unwrap() {
        metrics.record_tx(&tx, None);
    }

    // Seal buffer.
    let seal_confirmed = send_with_blockhash_retry(rpc, "Seal", |bh| {
        build_seal_tx(program_id, payer, &buffer_addr, priority_micro_lamports, bh)
    })
    .map_err(|e| format!("Seal failed: {}", e.format_human()))?;
    metrics.record_tx(&seal_confirmed, None);

    Ok(buffer_addr)
}

#[allow(dead_code)]
fn close_buffer_and_reclaim(
    rpc: &RpcClient,
    program_id: &Address,
    payer: &Keypair,
    buffer: &Address,
    priority_micro_lamports: u64,
    metrics: &mut RunMetrics,
) -> Result<u64, String> {
    let lamports = rpc
        .get_account_info(buffer)?
        .map(|a| a.lamports)
        .unwrap_or(0);
    if lamports == 0 {
        return Ok(0);
    }
    let tx = send_with_blockhash_retry(rpc, "CloseBuffer", |bh| {
        build_close_buffer_tx(
            program_id,
            payer,
            buffer,
            &payer.pubkey(),
            priority_micro_lamports,
            bh,
        )
    })
    .map_err(|e| format!("CloseBuffer failed: {}", e.format_human()))?;
    metrics.record_tx(&tx, None);
    metrics.rent_returned_lamports = metrics.rent_returned_lamports.saturating_add(lamports);
    Ok(lamports)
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
    let _max_steps: Option<u16> = args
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
        println!("dry-run summary (limit={MAX_TX_BYTES} B, priority={priority_micro_lamports} micro-lamports/CU):");
        println!("  proof_bytes              = {} B (buffer account = {} B)", s.proof_bytes, s.buffer_account_bytes);
        println!("  log_n_rows               = {} (state account = {} B, steps = {})", s.log_n_rows, s.state_account_bytes, s.n_steps);
        println!("  write_chunk_size         = {} B ({} Write txs)", s.chunk_size, s.n_write_txs);
        println!("  CreateAccount+InitBuffer = {} B", s.create_init_buffer_bytes);
        println!("  Write (max / last)       = {} B / {} B", s.max_write_bytes, s.last_write_bytes);
        println!("  Seal                     = {} B", s.seal_bytes);
        println!("  CreateAccount+Begin      = {} B", s.create_begin_verify_bytes);
        println!("  VerifyStep               = {} B", s.verify_step_bytes);
        println!("  CloseState / CloseBuffer = {} B / {} B", s.close_state_bytes, s.close_buffer_bytes);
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
    println!(
        "buffer sealed: {} (txs={}, fee={} lamports, rent_locked={} lamports, elapsed={:.2}s)",
        format_address(&buffer_addr),
        metrics.txs_sent,
        metrics.total_fee_lamports,
        metrics.rent_locked_lamports,
        started.elapsed().as_secs_f64()
    );
    Err("step half (BeginVerify / VerifyStep / CloseState) not yet wired in this commit".into())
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
        "status" => Err("status subcommand not yet wired in this commit".into()),
        "resume" => Err("resume subcommand not yet wired in this commit".into()),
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
