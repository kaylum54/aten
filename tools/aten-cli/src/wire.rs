//! Instruction builders, legacy wire encoding, size checks, account decoders, and error names
//! for the Aten Solana program (tags 1..=4 from step 0.3b, tags 6..=8 from step 0.4d).

use aten_buffer::{
    AUTHORITY_AT as BUF_AUTHORITY_AT, HASH_AT as BUF_HASH_AT, HEADER_LEN as BUF_HEADER_LEN,
    MAX_PROOF_LEN, STATE_AT as BUF_STATE_AT, TAG as BUF_TAG, TAG_AT as BUF_TAG_AT,
    TOTAL_LEN_AT as BUF_TOTAL_LEN_AT, VERSION as BUF_VERSION, VERSION_AT as BUF_VERSION_AT,
};
use aten_vstate::{
    BUFFER_AT as ST_BUFFER_AT, CONFIG_AT as ST_CONFIG_AT, CREATOR_AT as ST_CREATOR_AT,
    HEADER_LEN as ST_HEADER_LEN, N_STEPS_AT as ST_N_STEPS_AT, NEXT_STEP_AT as ST_NEXT_STEP_AT,
    PROOF_HASH_AT as ST_PROOF_HASH_AT, STATEMENT_AT as ST_STATEMENT_AT, STATUS_AT as ST_STATUS_AT,
    TAG as ST_TAG, TAG_AT as ST_TAG_AT, VERSION as ST_VERSION, VERSION_AT as ST_VERSION_AT,
};
use solana_address::Address;
use solana_compute_budget_interface::ComputeBudgetInstruction;
use solana_hash::Hash;
use solana_instruction::{AccountMeta, Instruction};
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;

/// Maximum serialized Solana legacy transaction size on the wire (IPv6 MTU packet limit).
pub const MAX_TX_BYTES: usize = 1_232;

/// Maximum Write chunk payload when no priority-fee instruction is attached (`1,232` B exact).
pub const WRITE_CHUNK_NO_PRIORITY: usize = 1_023;

/// Maximum Write chunk payload when `SetComputeUnitPrice` is attached (`+44` B -> `1,232` B exact).
pub const WRITE_CHUNK_WITH_PRIORITY: usize = 979;

/// Per-step compute unit limit requested on every `VerifyStep` (and `InitBuffer`) transaction.
pub const STEP_CU_LIMIT: u32 = 1_400_000;

/// Per-step heap frame size requested on every `VerifyStep` transaction (256 KiB).
pub const STEP_HEAP_BYTES: u32 = 256 * 1024;

/// System Program address (`11111111111111111111111111111111`).
pub const SYSTEM_PROGRAM_ID: Address = Address::new_from_array([0u8; 32]);

// Program instruction tags (first byte of instruction data).
pub const TAG_INIT_BUFFER: u8 = 1;
pub const TAG_WRITE: u8 = 2;
pub const TAG_SEAL: u8 = 3;
pub const TAG_CLOSE_BUFFER: u8 = 4;
pub const TAG_BEGIN_VERIFY: u8 = 6;
pub const TAG_VERIFY_STEP: u8 = 7;
pub const TAG_CLOSE_STATE: u8 = 8;

/// Returns the largest Write chunk size that fits inside [`MAX_TX_BYTES`] for the given priority fee.
pub const fn write_chunk_size(priority_micro_lamports: u64) -> usize {
    if priority_micro_lamports > 0 {
        WRITE_CHUNK_WITH_PRIORITY
    } else {
        WRITE_CHUNK_NO_PRIORITY
    }
}

/// Top-level System Program `CreateAccount` instruction (52-byte payload).
pub fn ix_create_account(
    payer: &Address,
    new_account: &Address,
    lamports: u64,
    space: u64,
    owner: &Address,
) -> Instruction {
    let mut data = Vec::with_capacity(52);
    data.extend_from_slice(&0u32.to_le_bytes()); // SystemInstruction::CreateAccount = 0
    data.extend_from_slice(&lamports.to_le_bytes());
    data.extend_from_slice(&space.to_le_bytes());
    data.extend_from_slice(owner.as_array());
    Instruction {
        program_id: SYSTEM_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(*new_account, true),
        ],
        data,
    }
}

/// Tag 1 (`InitBuffer`): `[1, total_len_le4]`, accounts: `[buffer (w,s), authority (s)]`.
pub fn ix_init_buffer(
    program_id: &Address,
    buffer: &Address,
    authority: &Address,
    total_len: u32,
) -> Instruction {
    let mut data = Vec::with_capacity(5);
    data.push(TAG_INIT_BUFFER);
    data.extend_from_slice(&total_len.to_le_bytes());
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*buffer, true),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

/// Tag 2 (`Write`): `[2, offset_le4, chunk..]`, accounts: `[buffer (w), authority (s)]`.
pub fn ix_write(
    program_id: &Address,
    buffer: &Address,
    authority: &Address,
    offset: u32,
    chunk: &[u8],
) -> Instruction {
    let mut data = Vec::with_capacity(5 + chunk.len());
    data.push(TAG_WRITE);
    data.extend_from_slice(&offset.to_le_bytes());
    data.extend_from_slice(chunk);
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

/// Tag 3 (`Seal`): `[3]`, accounts: `[buffer (w), authority (s)]`.
pub fn ix_seal(program_id: &Address, buffer: &Address, authority: &Address) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data: vec![TAG_SEAL],
    }
}

/// Tag 4 (`CloseBuffer`): `[4]`, accounts: `[buffer (w), authority (s), recipient (w)]`.
pub fn ix_close_buffer(
    program_id: &Address,
    buffer: &Address,
    authority: &Address,
    recipient: &Address,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*buffer, false),
            AccountMeta::new_readonly(*authority, true),
            AccountMeta::new(*recipient, false),
        ],
        data: vec![TAG_CLOSE_BUFFER],
    }
}

/// Tag 6 (`BeginVerify`): `[6, log_n_rows]`, accounts: `[state (w,s), buffer (r), creator (s)]`.
pub fn ix_begin_verify(
    program_id: &Address,
    state: &Address,
    buffer: &Address,
    creator: &Address,
    log_n_rows: u8,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*state, true),
            AccountMeta::new_readonly(*buffer, false),
            AccountMeta::new_readonly(*creator, true),
        ],
        data: vec![TAG_BEGIN_VERIFY, log_n_rows],
    }
}

/// Tag 7 (`VerifyStep`): `[7, log_n_rows, index_le2]`, accounts: `[state (w), buffer (r)]`.
/// Permissionless: requires no program-level signer; only the transaction fee payer signs.
pub fn ix_verify_step(
    program_id: &Address,
    state: &Address,
    buffer: &Address,
    log_n_rows: u8,
    step_index: u16,
) -> Instruction {
    let [lo, hi] = step_index.to_le_bytes();
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*state, false),
            AccountMeta::new_readonly(*buffer, false),
        ],
        data: vec![TAG_VERIFY_STEP, log_n_rows, lo, hi],
    }
}

/// Tag 8 (`CloseState`): `[8]`, accounts: `[state (w), creator (s), recipient (w)]`.
pub fn ix_close_state(
    program_id: &Address,
    state: &Address,
    creator: &Address,
    recipient: &Address,
) -> Instruction {
    Instruction {
        program_id: *program_id,
        accounts: vec![
            AccountMeta::new(*state, false),
            AccountMeta::new_readonly(*creator, true),
            AccountMeta::new(*recipient, false),
        ],
        data: vec![TAG_CLOSE_STATE],
    }
}

fn push_priority_ix(ixs: &mut Vec<Instruction>, priority_micro_lamports: u64) {
    if priority_micro_lamports > 0 {
        ixs.push(ComputeBudgetInstruction::set_compute_unit_price(
            priority_micro_lamports,
        ));
    }
}

/// Encodes a Solana `short_u16` length prefix (1..=3 bytes).
fn write_short_u16(out: &mut Vec<u8>, mut val: usize) {
    loop {
        let mut byte = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            out.push(byte);
            break;
        }
        byte |= 0x80;
        out.push(byte);
    }
}

/// Serializes a signed legacy `Transaction` into its exact Solana wire bytes.
pub fn encode_legacy_tx(tx: &Transaction) -> Vec<u8> {
    let msg = tx.message_data();
    let mut out = Vec::with_capacity(3 + tx.signatures.len() * 64 + msg.len());
    write_short_u16(&mut out, tx.signatures.len());
    for sig in &tx.signatures {
        out.extend_from_slice(sig.as_ref());
    }
    out.extend_from_slice(&msg);
    out
}

/// Exact serialized legacy wire length of `tx` in bytes.
pub fn wire_len(tx: &Transaction) -> usize {
    encode_legacy_tx(tx).len()
}

/// Builds and signs the `CreateAccount + InitBuffer` transaction (with 1.4M CU limit because
/// `InitBuffer` scans the account for zero at about 0.38 CU a byte, above the 200k default past ~520 KB).
pub fn build_create_and_init_buffer_tx(
    program_id: &Address,
    payer: &Keypair,
    buffer: &Keypair,
    rent_lamports: u64,
    proof_len: u32,
    priority_micro_lamports: u64,
    recent_blockhash: Hash,
) -> Result<Transaction, String> {
    if proof_len == 0 || proof_len > MAX_PROOF_LEN {
        return Err(format!(
            "proof length {proof_len} out of buffer bounds (1..={MAX_PROOF_LEN})"
        ));
    }
    let account_space = (BUF_HEADER_LEN + proof_len as usize) as u64;
    let mut ixs = Vec::with_capacity(4);
    ixs.push(ComputeBudgetInstruction::set_compute_unit_limit(
        STEP_CU_LIMIT,
    ));
    push_priority_ix(&mut ixs, priority_micro_lamports);
    ixs.push(ix_create_account(
        &payer.pubkey(),
        &buffer.pubkey(),
        rent_lamports,
        account_space,
        program_id,
    ));
    ixs.push(ix_init_buffer(
        program_id,
        &buffer.pubkey(),
        &payer.pubkey(),
        proof_len,
    ));
    let tx = Transaction::new(
        &[payer, buffer],
        Message::new(&ixs, Some(&payer.pubkey())),
        recent_blockhash,
    );
    check_tx_size("CreateAccount+InitBuffer", &tx)?;
    Ok(tx)
}

/// Builds and signs a single `Write` chunk transaction.
pub fn build_write_chunk_tx(
    program_id: &Address,
    payer: &Keypair,
    buffer: &Address,
    offset: u32,
    chunk: &[u8],
    priority_micro_lamports: u64,
    recent_blockhash: Hash,
) -> Result<Transaction, String> {
    let mut ixs = Vec::with_capacity(2);
    push_priority_ix(&mut ixs, priority_micro_lamports);
    ixs.push(ix_write(program_id, buffer, &payer.pubkey(), offset, chunk));
    let tx = Transaction::new(
        &[payer],
        Message::new(&ixs, Some(&payer.pubkey())),
        recent_blockhash,
    );
    check_tx_size(&format!("Write(offset={offset}, len={})", chunk.len()), &tx)?;
    Ok(tx)
}

/// Builds and signs the `Seal` transaction.
pub fn build_seal_tx(
    program_id: &Address,
    payer: &Keypair,
    buffer: &Address,
    priority_micro_lamports: u64,
    recent_blockhash: Hash,
) -> Result<Transaction, String> {
    // Seal hashes the whole proof at about 0.5 CU a byte: above the 200k default past ~390 KB.
    let mut ixs = Vec::with_capacity(3);
    ixs.push(ComputeBudgetInstruction::set_compute_unit_limit(
        STEP_CU_LIMIT,
    ));
    push_priority_ix(&mut ixs, priority_micro_lamports);
    ixs.push(ix_seal(program_id, buffer, &payer.pubkey()));
    let tx = Transaction::new(
        &[payer],
        Message::new(&ixs, Some(&payer.pubkey())),
        recent_blockhash,
    );
    check_tx_size("Seal", &tx)?;
    Ok(tx)
}

/// Builds and signs the `CloseBuffer` transaction.
pub fn build_close_buffer_tx(
    program_id: &Address,
    payer: &Keypair,
    buffer: &Address,
    recipient: &Address,
    priority_micro_lamports: u64,
    recent_blockhash: Hash,
) -> Result<Transaction, String> {
    let mut ixs = Vec::with_capacity(2);
    push_priority_ix(&mut ixs, priority_micro_lamports);
    ixs.push(ix_close_buffer(program_id, buffer, &payer.pubkey(), recipient));
    let tx = Transaction::new(
        &[payer],
        Message::new(&ixs, Some(&payer.pubkey())),
        recent_blockhash,
    );
    check_tx_size("CloseBuffer", &tx)?;
    Ok(tx)
}

/// Builds and signs the `CreateAccount + BeginVerify` transaction.
pub fn build_create_and_begin_verify_tx(
    program_id: &Address,
    payer: &Keypair,
    state: &Keypair,
    buffer: &Address,
    rent_lamports: u64,
    state_space: usize,
    log_n_rows: u8,
    priority_micro_lamports: u64,
    recent_blockhash: Hash,
) -> Result<Transaction, String> {
    let mut ixs = Vec::with_capacity(3);
    push_priority_ix(&mut ixs, priority_micro_lamports);
    ixs.push(ix_create_account(
        &payer.pubkey(),
        &state.pubkey(),
        rent_lamports,
        state_space as u64,
        program_id,
    ));
    ixs.push(ix_begin_verify(
        program_id,
        &state.pubkey(),
        buffer,
        &payer.pubkey(),
        log_n_rows,
    ));
    let tx = Transaction::new(
        &[payer, state],
        Message::new(&ixs, Some(&payer.pubkey())),
        recent_blockhash,
    );
    check_tx_size("CreateAccount+BeginVerify", &tx)?;
    Ok(tx)
}

/// Builds and signs a permissionless `VerifyStep` transaction requesting 1,400,000 CU and a
/// 256 KiB heap frame.
pub fn build_verify_step_tx(
    program_id: &Address,
    payer: &Keypair,
    state: &Address,
    buffer: &Address,
    log_n_rows: u8,
    step_index: u16,
    priority_micro_lamports: u64,
    recent_blockhash: Hash,
) -> Result<Transaction, String> {
    let mut ixs = Vec::with_capacity(4);
    ixs.push(ComputeBudgetInstruction::set_compute_unit_limit(
        STEP_CU_LIMIT,
    ));
    ixs.push(ComputeBudgetInstruction::request_heap_frame(
        STEP_HEAP_BYTES,
    ));
    push_priority_ix(&mut ixs, priority_micro_lamports);
    ixs.push(ix_verify_step(
        program_id,
        state,
        buffer,
        log_n_rows,
        step_index,
    ));
    let tx = Transaction::new(
        &[payer],
        Message::new(&ixs, Some(&payer.pubkey())),
        recent_blockhash,
    );
    check_tx_size(&format!("VerifyStep({step_index})"), &tx)?;
    Ok(tx)
}

/// Builds and signs the `CloseState` transaction.
pub fn build_close_state_tx(
    program_id: &Address,
    payer: &Keypair,
    state: &Address,
    recipient: &Address,
    priority_micro_lamports: u64,
    recent_blockhash: Hash,
) -> Result<Transaction, String> {
    let mut ixs = Vec::with_capacity(2);
    push_priority_ix(&mut ixs, priority_micro_lamports);
    ixs.push(ix_close_state(program_id, state, &payer.pubkey(), recipient));
    let tx = Transaction::new(
        &[payer],
        Message::new(&ixs, Some(&payer.pubkey())),
        recent_blockhash,
    );
    check_tx_size("CloseState", &tx)?;
    Ok(tx)
}

fn check_tx_size(label: &str, tx: &Transaction) -> Result<(), String> {
    let len = wire_len(tx);
    if len > MAX_TX_BYTES {
        return Err(format!(
            "{label} transaction is {len} bytes, exceeding Solana's {MAX_TX_BYTES}-byte limit"
        ));
    }
    Ok(())
}

/// Decoded header of an `aten-buffer` account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedBufferHeader {
    pub version: u8,
    pub state: BufferStateKind,
    pub authority: Address,
    pub total_len: u32,
    pub proof_hash: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BufferStateKind {
    Open,
    Sealed,
}

impl core::fmt::Display for BufferStateKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            BufferStateKind::Open => write!(f, "Open"),
            BufferStateKind::Sealed => write!(f, "Sealed"),
        }
    }
}

pub fn decode_buffer_header(data: &[u8]) -> Result<DecodedBufferHeader, String> {
    if data.len() < BUF_HEADER_LEN {
        return Err(format!(
            "buffer account too short ({} B < {BUF_HEADER_LEN} B header)",
            data.len()
        ));
    }
    if data[BUF_TAG_AT..BUF_VERSION_AT] != BUF_TAG {
        return Err("account does not carry the ATENBUF tag".into());
    }
    let version = data[BUF_VERSION_AT];
    if version != BUF_VERSION {
        return Err(format!("unsupported buffer version {version} (expected {BUF_VERSION})"));
    }
    let state = match data[BUF_STATE_AT] {
        1 => BufferStateKind::Open,
        2 => BufferStateKind::Sealed,
        other => return Err(format!("invalid buffer state byte {other}")),
    };
    let authority = Address::new_from_array(
        data[BUF_AUTHORITY_AT..BUF_TOTAL_LEN_AT].try_into().unwrap(),
    );
    let total_len = u32::from_le_bytes(data[BUF_TOTAL_LEN_AT..BUF_HASH_AT].try_into().unwrap());
    if data.len() - BUF_HEADER_LEN != total_len as usize {
        return Err(format!(
            "buffer length mismatch: account body is {} B, header says {total_len} B",
            data.len() - BUF_HEADER_LEN
        ));
    }
    let proof_hash: [u8; 32] = data[BUF_HASH_AT..BUF_HEADER_LEN].try_into().unwrap();
    Ok(DecodedBufferHeader {
        version,
        state,
        authority,
        total_len,
        proof_hash,
    })
}

/// Decoded header of an `aten-vstate` account (third-party readable without any keypair).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedStateHeader {
    pub version: u8,
    pub status: StateStatusKind,
    pub next_step: u16,
    pub n_steps: u16,
    pub creator: Address,
    pub buffer: Address,
    pub proof_hash: [u8; 32],
    pub statement_id: [u8; 32],
    pub config_id: [u8; 32],
    pub body_len: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StateStatusKind {
    InProgress,
    Accepted,
}

impl core::fmt::Display for StateStatusKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StateStatusKind::InProgress => write!(f, "InProgress"),
            StateStatusKind::Accepted => write!(f, "Accepted"),
        }
    }
}

pub fn decode_state_header(data: &[u8]) -> Result<DecodedStateHeader, String> {
    if data.len() <= ST_HEADER_LEN {
        return Err(format!(
            "state account too short ({} B <= {ST_HEADER_LEN} B header)",
            data.len()
        ));
    }
    if data[ST_TAG_AT..ST_VERSION_AT] != ST_TAG {
        return Err("account does not carry the ATENVST tag".into());
    }
    let version = data[ST_VERSION_AT];
    if version != ST_VERSION {
        return Err(format!("unsupported state version {version} (expected {ST_VERSION})"));
    }
    let status = match data[ST_STATUS_AT] {
        1 => StateStatusKind::InProgress,
        2 => StateStatusKind::Accepted,
        other => return Err(format!("invalid state status byte {other}")),
    };
    let next_step = u16::from_le_bytes([data[ST_NEXT_STEP_AT], data[ST_NEXT_STEP_AT + 1]]);
    let n_steps = u16::from_le_bytes([data[ST_N_STEPS_AT], data[ST_N_STEPS_AT + 1]]);
    if n_steps == 0 {
        return Err("invalid state header: n_steps == 0".into());
    }
    if status == StateStatusKind::InProgress && next_step >= n_steps {
        return Err(format!(
            "corrupt state header: InProgress with next_step={next_step} >= n_steps={n_steps}"
        ));
    }
    if status == StateStatusKind::Accepted && next_step != n_steps {
        return Err(format!(
            "corrupt state header: Accepted with next_step={next_step} != n_steps={n_steps}"
        ));
    }
    let creator = Address::new_from_array(data[ST_CREATOR_AT..ST_BUFFER_AT].try_into().unwrap());
    let buffer = Address::new_from_array(data[ST_BUFFER_AT..ST_PROOF_HASH_AT].try_into().unwrap());
    let proof_hash: [u8; 32] = data[ST_PROOF_HASH_AT..ST_STATEMENT_AT].try_into().unwrap();
    let statement_id: [u8; 32] = data[ST_STATEMENT_AT..ST_CONFIG_AT].try_into().unwrap();
    let config_id: [u8; 32] = data[ST_CONFIG_AT..ST_HEADER_LEN].try_into().unwrap();
    Ok(DecodedStateHeader {
        version,
        status,
        next_step,
        n_steps,
        creator,
        buffer,
        proof_hash,
        statement_id,
        config_id,
        body_len: data.len() - ST_HEADER_LEN,
    })
}

/// Human-readable error name for every Aten program `Custom(code)` error.
pub fn custom_error_name(code: u32) -> &'static str {
    match code {
        // VerifierError (crates/aten-verifier/src/lib.rs)
        1 => "VerifierError::Decode",
        2 => "VerifierError::ConfigMismatch",
        3 => "VerifierError::CommitmentCountMismatch",
        4 => "VerifierError::Verify",
        5 => "VerifierError::InvalidStatement",
        6 => "VerifierError::ProofTooLarge",
        7 => "VerifierError::SampledValuesShapeMismatch",
        8 => "VerifierError::DecommitmentShapeMismatch",
        9 => "VerifierError::QueriedValuesShapeMismatch",
        10 => "VerifierError::PreprocessedNotEmpty",
        11 => "VerifierError::FriInnerLayerCountMismatch",
        12 => "VerifierError::LastLayerPolyShapeMismatch",
        13 => "VerifierError::QueryDependentLengthExceeded",
        14 => "VerifierError::NonCanonicalFieldElement",
        15 => "VerifierError::QueriedValuesCountMismatch",
        16 => "VerifierError::AllocBudgetExceeded",
        17 => "VerifierError::InvalidStepIndex",
        18 => "VerifierError::InvalidPayloadLength",
        19 => "VerifierError::CarriedLengthMismatch",
        20 => "VerifierError::SplitStateCorrupt",
        21 => "VerifierError::StepOutOfOrder",
        // BufferError (programs/aten/src/lib.rs)
        100 => "BufferError::NotZeroed",
        101 => "BufferError::BadTotalLen",
        102 => "BufferError::BadLength",
        103 => "BufferError::BadTag",
        104 => "BufferError::BadVersion",
        105 => "BufferError::BadState",
        106 => "BufferError::NotOpen",
        107 => "BufferError::NotSealed",
        108 => "BufferError::WrongSigner",
        109 => "BufferError::EmptyChunk",
        110 => "BufferError::OutOfBounds",
        // Program-level errors (programs/aten/src/lib.rs + 0.4d 220+)
        200 => "Program::NotOwned",
        201 => "Program::MissingSigner",
        202 => "Program::BadRecipient",
        203 => "Program::HashMismatch",
        204 => "Program::BadInstructionData",
        205 => "Program::BadAccountCount",
        220 => "Program::VerdictBindingMismatch",
        // StateError (crates/aten-vstate/src/lib.rs, mapped from 300 up per Brief 0.4d)
        300 => "StateError::NotZeroed",
        301 => "StateError::BadLength",
        302 => "StateError::BadTag",
        303 => "StateError::BadVersion",
        304 => "StateError::BadStatus",
        305 => "StateError::BadStepCount",
        306 => "StateError::WrongStepCount",
        307 => "StateError::BadNextStep",
        308 => "StateError::NotInProgress",
        309 => "StateError::NotAccepted",
        310 => "StateError::WrongStep",
        311 => "StateError::WrongBinding",
        312 => "StateError::WrongSigner",
        _ => "UnknownCustomError",
    }
}

/// Summary of every transaction size produced for a proof in dry-run mode.
#[derive(Clone, Debug)]
pub struct DryRunSummary {
    pub proof_bytes: usize,
    pub log_n_rows: u8,
    pub chunk_size: usize,
    pub n_write_txs: usize,
    pub n_steps: u16,
    pub state_account_bytes: usize,
    pub buffer_account_bytes: usize,
    pub create_init_buffer_bytes: usize,
    pub max_write_bytes: usize,
    pub last_write_bytes: usize,
    pub seal_bytes: usize,
    pub create_begin_verify_bytes: usize,
    pub verify_step_bytes: usize,
    pub close_state_bytes: usize,
    pub close_buffer_bytes: usize,
    pub total_txs: usize,
    pub total_signatures: usize,
    pub expected_base_fee_lamports: u64,
}

/// Builds every transaction of the full upload + split-verify + close lifecycle using fresh
/// throwaway in-memory keypairs, checks every transaction against `MAX_TX_BYTES` (1,232 B),
/// and returns the measured sizes. Never reads disk keys and never touches the network.
pub fn dry_run_build_all(
    program_id: &Address,
    proof_bytes: &[u8],
    log_n_rows: u8,
    priority_micro_lamports: u64,
    keep: bool,
) -> Result<DryRunSummary, String> {
    let stmt = aten_verifier::WideFibonacciStatement::new(u32::from(log_n_rows))
        .map_err(|e| format!("invalid statement log_n_rows={log_n_rows}: {e}"))?;
    let plan = aten_verifier::split::plan(&stmt)
        .map_err(|e| format!("failed to build split plan: {e}"))?;

    let proof_len = u32::try_from(proof_bytes.len())
        .map_err(|_| format!("proof length {} overflows u32", proof_bytes.len()))?;
    if proof_len == 0 || proof_len > MAX_PROOF_LEN {
        return Err(format!(
            "proof length {proof_len} exceeds buffer MAX_PROOF_LEN ({MAX_PROOF_LEN})"
        ));
    }

    let payer = Keypair::new();
    let buffer = Keypair::new();
    let state = Keypair::new();
    let bh = Hash::new_from_array([0x11; 32]);

    // Upload half: Create+InitBuffer, Write chunks, Seal.
    let tx_init = build_create_and_init_buffer_tx(
        program_id,
        &payer,
        &buffer,
        1_000_000_000,
        proof_len,
        priority_micro_lamports,
        bh.clone(),
    )?;
    let create_init_buffer_bytes = wire_len(&tx_init);

    let chunk_size = write_chunk_size(priority_micro_lamports);
    let mut n_write_txs = 0usize;
    let mut max_write_bytes = 0usize;
    let mut last_write_bytes = 0usize;
    let mut offset = 0usize;
    while offset < proof_bytes.len() {
        let end = (offset + chunk_size).min(proof_bytes.len());
        let tx_w = build_write_chunk_tx(
            program_id,
            &payer,
            &buffer.pubkey(),
            offset as u32,
            &proof_bytes[offset..end],
            priority_micro_lamports,
            bh.clone(),
        )?;
        let len = wire_len(&tx_w);
        max_write_bytes = max_write_bytes.max(len);
        last_write_bytes = len;
        n_write_txs += 1;
        offset = end;
    }

    let tx_seal = build_seal_tx(
        program_id,
        &payer,
        &buffer.pubkey(),
        priority_micro_lamports,
        bh.clone(),
    )?;
    let seal_bytes = wire_len(&tx_seal);

    // Step half: Create+BeginVerify, VerifyStep[0..n_steps], CloseState, CloseBuffer.
    let state_account_bytes = ST_HEADER_LEN + plan.payload_len();
    let tx_begin = build_create_and_begin_verify_tx(
        program_id,
        &payer,
        &state,
        &buffer.pubkey(),
        100_000_000,
        state_account_bytes,
        log_n_rows,
        priority_micro_lamports,
        bh.clone(),
    )?;
    let create_begin_verify_bytes = wire_len(&tx_begin);

    let mut verify_step_bytes = 0usize;
    for idx in 0..plan.n_steps() {
        let tx_s = build_verify_step_tx(
            program_id,
            &payer,
            &state.pubkey(),
            &buffer.pubkey(),
            log_n_rows,
            idx,
            priority_micro_lamports,
            bh.clone(),
        )?;
        verify_step_bytes = verify_step_bytes.max(wire_len(&tx_s));
    }

    let tx_close_state = build_close_state_tx(
        program_id,
        &payer,
        &state.pubkey(),
        &payer.pubkey(),
        priority_micro_lamports,
        bh.clone(),
    )?;
    let close_state_bytes = wire_len(&tx_close_state);

    let tx_close_buf = build_close_buffer_tx(
        program_id,
        &payer,
        &buffer.pubkey(),
        &payer.pubkey(),
        priority_micro_lamports,
        bh,
    )?;
    let close_buffer_bytes = wire_len(&tx_close_buf);

    let close_txs = if keep { 0 } else { 2 };
    let total_txs = 1 + n_write_txs + 1 + 1 + usize::from(plan.n_steps()) + close_txs;
    // Two 2-signature transactions (`Create+InitBuffer` and `Create+BeginVerify`); every other tx has 1 signature.
    let total_signatures = total_txs + 2;
    let expected_base_fee_lamports = (total_signatures as u64) * 5_000;

    Ok(DryRunSummary {
        proof_bytes: proof_bytes.len(),
        log_n_rows,
        chunk_size,
        n_write_txs,
        n_steps: plan.n_steps(),
        state_account_bytes,
        buffer_account_bytes: BUF_HEADER_LEN + proof_bytes.len(),
        create_init_buffer_bytes,
        max_write_bytes,
        last_write_bytes,
        seal_bytes,
        create_begin_verify_bytes,
        verify_step_bytes,
        close_state_bytes,
        close_buffer_bytes,
        total_txs,
        total_signatures,
        expected_base_fee_lamports,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_bytes(name: &str) -> Vec<u8> {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures")
            .join(name);
        std::fs::read(&p).unwrap_or_else(|e| panic!("read {}: {e}", p.display()))
    }

    #[test]
    fn dry_run_tx_sizes_all_fit_1232_for_all_three_cairo_fixtures() {
        let program_id = Keypair::new().pubkey();
        let cases = [
            ("wide_fib_cairo_log5.bincode", 5u8, 24usize, 14u16),
            ("wide_fib_cairo_defaults.bincode", 10u8, 71usize, 23u16),
            ("wide_fib_cairo_log14.bincode", 14u8, 145usize, 31u16),
        ];

        for (file, log_n, expected_writes, expected_steps) in cases {
            let proof = fixture_bytes(file);
            let s = dry_run_build_all(&program_id, &proof, log_n, 0, false).unwrap();
            assert_eq!(s.n_write_txs, expected_writes, "{file} write count");
            assert_eq!(s.n_steps, expected_steps, "{file} step count");
            assert_eq!(s.max_write_bytes, MAX_TX_BYTES, "{file} full chunk must hit exact 1232 B");
            assert!(s.create_init_buffer_bytes <= MAX_TX_BYTES);
            assert!(s.seal_bytes <= MAX_TX_BYTES);
            assert!(s.create_begin_verify_bytes <= MAX_TX_BYTES);
            assert!(s.verify_step_bytes <= MAX_TX_BYTES);
            assert!(s.close_state_bytes <= MAX_TX_BYTES);
            assert!(s.close_buffer_bytes <= MAX_TX_BYTES);

            // With priority fee > 0, chunk size automatically shrinks to 979 B so every tx still fits 1232 B.
            let sp = dry_run_build_all(&program_id, &proof, log_n, 1_000, false).unwrap();
            assert_eq!(sp.chunk_size, WRITE_CHUNK_WITH_PRIORITY);
            assert_eq!(sp.max_write_bytes, MAX_TX_BYTES, "{file} priority chunk must hit exact 1232 B");
            assert!(sp.create_init_buffer_bytes <= MAX_TX_BYTES);
            assert!(sp.verify_step_bytes <= MAX_TX_BYTES);
        }
    }

    #[test]
    fn write_chunk_over_limit_is_rejected() {
        let program_id = Keypair::new().pubkey();
        let payer = Keypair::new();
        let buffer = Keypair::new().pubkey();
        let bh = Hash::new_from_array([0x22; 32]);

        // 1,024 bytes without priority fee -> 1,233 bytes > 1,232 -> error.
        let err = build_write_chunk_tx(&program_id, &payer, &buffer, 0, &[0u8; 1024], 0, bh.clone())
            .unwrap_err();
        assert!(err.contains("1233"), "unexpected err: {err}");

        // 1,023 bytes WITH priority fee -> 1,276 bytes > 1,232 -> error.
        let err_p = build_write_chunk_tx(&program_id, &payer, &buffer, 0, &[0u8; 1023], 500, bh)
            .unwrap_err();
        assert!(err_p.contains("1276"), "unexpected err: {err_p}");
    }

    #[test]
    fn state_and_buffer_header_decoders_round_trip() {
        let authority = Keypair::new().pubkey();
        let mut buf = vec![0u8; BUF_HEADER_LEN + 128];
        aten_buffer::init(&mut buf, authority.as_array(), 128).unwrap();
        let dec_open = decode_buffer_header(&buf).unwrap();
        assert_eq!(dec_open.state, BufferStateKind::Open);
        assert_eq!(dec_open.authority, authority);
        assert_eq!(dec_open.total_len, 128);

        aten_buffer::seal(&mut buf, authority.as_array(), aten_verifier::proof_hash).unwrap();
        let dec_sealed = decode_buffer_header(&buf).unwrap();
        assert_eq!(dec_sealed.state, BufferStateKind::Sealed);
        assert_eq!(dec_sealed.proof_hash, aten_verifier::proof_hash(&buf[BUF_HEADER_LEN..]));

        let buffer_addr = Keypair::new().pubkey();
        let binding = aten_vstate::Binding {
            buffer: *buffer_addr.as_array(),
            proof_hash: dec_sealed.proof_hash,
            statement_id: [0x11; 32],
            config_id: [0x22; 32],
        };
        let mut st = vec![0u8; ST_HEADER_LEN + 64];
        aten_vstate::begin(&mut st, ST_HEADER_LEN + 64, 2, authority.as_array(), &binding).unwrap();
        let s0 = decode_state_header(&st).unwrap();
        assert_eq!(s0.status, StateStatusKind::InProgress);
        assert_eq!(s0.next_step, 0);
        assert_eq!(s0.n_steps, 2);
        assert_eq!(s0.creator, authority);
        assert_eq!(s0.buffer, buffer_addr);

        aten_vstate::step::<aten_vstate::StateError>(&mut st, ST_HEADER_LEN + 64, 2, 0, &binding, |_| Ok(())).unwrap();
        aten_vstate::step::<aten_vstate::StateError>(&mut st, ST_HEADER_LEN + 64, 2, 1, &binding, |_| Ok(())).unwrap();
        let s2 = decode_state_header(&st).unwrap();
        assert_eq!(s2.status, StateStatusKind::Accepted);
        assert_eq!(s2.next_step, 2);
        assert_eq!(s2.statement_id, [0x11; 32]);
        assert_eq!(s2.config_id, [0x22; 32]);
    }
}
