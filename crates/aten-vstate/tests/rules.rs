//! One test per rule, plus the explicit cases from the brief. NOTES-0.4b.md maps
//! each test to the line it guards.

mod common;

use aten_vstate::StateError::*;
use aten_vstate::*;
use common::{bind_with, TestErr, A, B, BIND, C, D, R};

const BODY: usize = 16;
const LEN: usize = HEADER_LEN + BODY;
const N: u16 = 3;
/// The first, an interior and the last byte of a 32-byte field.
const BYTES: [usize; 3] = [0, 15, 31];

fn ok(_: &mut [u8]) -> R {
    Ok(())
}

/// Work for steps that must be rejected before `work` runs.
fn never(_: &mut [u8]) -> R {
    panic!("work ran on a rejected step")
}

/// A fresh state of `len` bytes begun with `n` steps.
fn begun(len: usize, n: u16) -> Vec<u8> {
    let mut d = vec![0; len];
    begin(&mut d, len, n, &A, &BIND).unwrap();
    d
}

/// A state of `n` steps after its first `k` steps succeeded.
fn after(n: u16, k: u16) -> Vec<u8> {
    let mut d = begun(LEN, n);
    for i in 0..k {
        step(&mut d, LEN, n, i, &BIND, ok).unwrap();
    }
    d
}

fn next_step(d: &[u8]) -> u16 {
    u16::from_le_bytes([d[NEXT_STEP_AT], d[NEXT_STEP_AT + 1]])
}

fn set_next_step(d: &mut [u8], v: u16) {
    d[NEXT_STEP_AT..N_STEPS_AT].copy_from_slice(&v.to_le_bytes());
}

fn set_n_steps(d: &mut [u8], v: u16) {
    d[N_STEPS_AT..CREATOR_AT].copy_from_slice(&v.to_le_bytes());
}

/// `op` must fail with `want` and leave every byte of the account as it was.
fn rejects(d: &mut [u8], want: StateError, op: impl FnOnce(&mut [u8]) -> R) {
    let before = d.to_vec();
    assert_eq!(op(&mut *d), Err(TestErr::State(want)));
    assert!(*d == before[..], "account changed on error");
}

/// step and accepted must both fail with `want`. The step uses the stored
/// `next_step` and the right binding, so only the header can reject it.
fn all_reject(d: &mut [u8], len: usize, n: u16, want: StateError) {
    let i = d.get(NEXT_STEP_AT..N_STEPS_AT).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
    rejects(d, want, |d| step(d, len, n, i, &BIND, never));
    rejects(d, want, |d| accepted(d, len, n).map(|_| ()).map_err(TestErr::from));
}

fn close(d: &[u8], signer: &[u8; 32]) -> R {
    can_close(d, signer).map_err(TestErr::from)
}

#[test]
fn overflow_checks_are_on() {
    let x = std::hint::black_box(u16::MAX);
    assert!(std::panic::catch_unwind(|| x + 1).is_err(), "build without overflow checks");
}

// begin

#[test]
fn begin_writes_the_header() {
    let d = begun(LEN, 0x0102);
    let mut want = Vec::new();
    want.extend_from_slice(b"ATENVST\0");
    want.push(1); // version
    want.push(1); // InProgress
    want.extend_from_slice(&[0, 0]); // next_step
    want.extend_from_slice(&[2, 1]); // n_steps
    want.extend_from_slice(&A);
    want.extend_from_slice(&BIND.buffer);
    want.extend_from_slice(&BIND.proof_hash);
    want.extend_from_slice(&BIND.statement_id);
    want.extend_from_slice(&BIND.config_id);
    assert_eq!(want.len(), 174);
    want.extend_from_slice(&[0; BODY]);
    assert_eq!(d, want);
    assert_eq!(HEADER_LEN, 174);
}

#[test]
fn begin_rejects_nonzero_account() {
    let mut d = after(N, 1);
    rejects(&mut d, NotZeroed, |d| begin(d, LEN, N, &B, &BIND).map_err(TestErr::from));
    // Someone else's bytes: the only non-zero byte is the first, either next_step byte,
    // either n_steps byte, in the middle of the header, in the middle of the body, or the last.
    for at in [0, 10, 11, 12, 13, HEADER_LEN / 2, HEADER_LEN + BODY / 2, LEN - 1] {
        let mut d = vec![0; LEN];
        d[at] = 1;
        rejects(&mut d, NotZeroed, |d| begin(d, LEN, N, &A, &BIND).map_err(TestErr::from));
    }
}

#[test]
fn begin_rejects_wrong_account_length() {
    // One byte short, one byte long.
    for len in [LEN - 1, LEN + 1] {
        let mut d = vec![0; len];
        rejects(&mut d, BadLength, |d| begin(d, LEN, N, &A, &BIND).map_err(TestErr::from));
    }
}

#[test]
fn begin_rejects_account_without_body() {
    // Exactly a header, shorter than a header, empty; expected_len agrees each time.
    for len in [HEADER_LEN, HEADER_LEN - 1, 0] {
        let mut d = vec![0; len];
        rejects(&mut d, BadLength, |d| begin(d, len, N, &A, &BIND).map_err(TestErr::from));
    }
    // One body byte is enough.
    assert_eq!(next_step(&begun(HEADER_LEN + 1, N)), 0);
}

#[test]
fn begin_rejects_zero_n_steps() {
    let mut d = vec![0; LEN];
    rejects(&mut d, BadStepCount, |d| begin(d, LEN, 0, &A, &BIND).map_err(TestErr::from));
}

// step

#[test]
fn step_requires_in_progress() {
    let mut d = after(N, N);
    for i in [0, N - 1, N, N + 1] {
        rejects(&mut d, NotInProgress, |d| step(d, LEN, N, i, &BIND, never));
    }
}

#[test]
fn steps_out_of_order() {
    let mut d = after(N, 0);
    for i in [1, 2] {
        rejects(&mut d, WrongStep, |d| step(d, LEN, N, i, &BIND, never));
    }
}

#[test]
fn repeated_step() {
    let mut d = after(N, 2);
    for i in [0, 1] {
        rejects(&mut d, WrongStep, |d| step(d, LEN, N, i, &BIND, never));
    }
}

#[test]
fn skipped_step() {
    let mut d = after(N, 1);
    rejects(&mut d, WrongStep, |d| step(d, LEN, N, 2, &BIND, never));
}

#[test]
fn index_equal_to_n_steps() {
    for k in [0, N - 1] {
        let mut d = after(N, k);
        rejects(&mut d, WrongStep, |d| step(d, LEN, N, N, &BIND, never));
    }
}

#[test]
fn index_u16_max() {
    for k in [0, 1, N - 1] {
        let mut d = after(N, k);
        rejects(&mut d, WrongStep, |d| step(d, LEN, N, u16::MAX, &BIND, never));
    }
}

#[test]
fn step_requires_every_binding_field() {
    for which in 0..4 {
        for at in BYTES {
            let mut d = after(N, 1);
            rejects(&mut d, WrongBinding, |d| step(d, LEN, N, 1, &bind_with(which, at), never));
        }
    }
    // The right binding still works afterwards.
    let mut d = after(N, 1);
    step(&mut d, LEN, N, 1, &BIND, ok).unwrap();
}

#[test]
fn step_gives_work_exactly_the_body() {
    let mut d = after(N, 0);
    let before = d.clone();
    step(&mut d, LEN, N, 0, &BIND, |body: &mut [u8]| -> R {
        assert_eq!(body.len(), BODY);
        assert!(body.iter().all(|&b| b == 0));
        body.fill(0xab);
        Ok(())
    })
    .unwrap();
    assert_eq!(d[..NEXT_STEP_AT], before[..NEXT_STEP_AT]);
    assert_eq!(next_step(&d), 1);
    assert_eq!(d[N_STEPS_AT..HEADER_LEN], before[N_STEPS_AT..HEADER_LEN]);
    assert!(d[HEADER_LEN..].iter().all(|&b| b == 0xab));
}

#[test]
fn step_advances_next_step_and_accepts_at_n_steps() {
    let mut d = after(N, 0);
    for i in 0..N {
        assert_eq!(d[STATUS_AT], 1);
        step(&mut d, LEN, N, i, &BIND, ok).unwrap();
        assert_eq!(next_step(&d), i + 1);
        assert_eq!(d[STATUS_AT], if i + 1 == N { 2 } else { 1 });
    }
}

#[test]
fn one_step_state() {
    let mut d = after(1, 0);
    step(&mut d, LEN, 1, 0, &BIND, ok).unwrap();
    assert_eq!(d[STATUS_AT], 2);
    assert_eq!(next_step(&d), 1);
    assert!(accepted(&d, LEN, 1).is_ok());
    for i in [0, 1] {
        rejects(&mut d, NotInProgress, |d| step(d, LEN, 1, i, &BIND, never));
    }
}

#[test]
fn work_failure_at_every_index_leaves_the_header_and_can_be_retried() {
    let n = 4;
    let mut d = after(n, 0);
    for i in 0..n {
        let header = d[..HEADER_LEN].to_vec();
        let got = step(&mut d, LEN, n, i, &BIND, |body: &mut [u8]| -> R {
            body[0] = 0x5a;
            Err(TestErr::Work)
        });
        assert_eq!(got, Err(TestErr::Work));
        assert_eq!(d[..HEADER_LEN], header[..]);
        // The body write stays; only the transaction's revert removes it.
        assert_eq!(d[HEADER_LEN], 0x5a);
        assert_eq!(accepted(&d, LEN, n), Err(NotAccepted));
        step(&mut d, LEN, n, i, &BIND, ok).unwrap();
        assert_eq!(next_step(&d), i + 1);
    }
    assert!(accepted(&d, LEN, n).is_ok());
}

#[test]
fn next_step_uses_both_bytes() {
    // 300 steps: next_step crosses 255.
    let n = 300;
    let mut d = after(n, 0);
    for i in 0..n {
        step(&mut d, LEN, n, i, &BIND, ok).unwrap();
        assert_eq!(d[NEXT_STEP_AT..N_STEPS_AT], (i + 1).to_le_bytes());
    }
    assert_eq!(d[STATUS_AT], 2);
}

#[test]
fn full_run_of_u16_max_steps() {
    let n = u16::MAX;
    let mut d = after(n, n - 1);
    rejects(&mut d, WrongStep, |d| step(d, LEN, n, u16::MAX, &BIND, never));
    step(&mut d, LEN, n, n - 1, &BIND, ok).unwrap();
    assert_eq!(next_step(&d), u16::MAX);
    assert_eq!(d[STATUS_AT], 2);
    rejects(&mut d, NotInProgress, |d| step(d, LEN, n, u16::MAX, &BIND, never));
    assert!(accepted(&d, LEN, n).is_ok());
}

#[test]
fn schedule_change_is_rejected() {
    // Steps 0..3 under n_steps = 10, then the program passes 4: step 3 would accept.
    let mut d = after(10, 3);
    rejects(&mut d, WrongStepCount, |d| step(d, LEN, 4, 3, &BIND, never));
    // Accepted under 3 is not Accepted under 4, nor InProgress under 4.
    let mut d = after(N, N);
    all_reject(&mut d, LEN, N + 1, WrongStepCount);
}

// accepted

#[test]
fn accepted_requires_accepted() {
    for k in 0..N {
        let mut d = after(N, k);
        rejects(&mut d, NotAccepted, |d| accepted(d, LEN, N).map(|_| ()).map_err(TestErr::from));
    }
}

#[test]
fn accepted_returns_the_bound_values() {
    let v = accepted(&after(N, N), LEN, N).unwrap();
    assert_eq!(v.proof_hash(), BIND.proof_hash);
    assert_eq!(v.statement_id(), BIND.statement_id);
    assert_eq!(v.config_id(), BIND.config_id);
}

// can_close

#[test]
fn can_close_requires_the_creator_in_any_state() {
    for k in [0, 1, N] {
        let mut d = after(N, k);
        assert_eq!(close(&d, &A), Ok(()));
        for s in [B, C, D] {
            rejects(&mut d, WrongSigner, |d| close(d, &s));
        }
    }
}

#[test]
fn can_close_ignores_version_status_and_progress() {
    // What an upgrade or a changed constant leaves behind: the creator can still close.
    let mut cases: Vec<Vec<u8>> = Vec::new();
    for (at, v) in [(VERSION_AT, 2), (VERSION_AT, 0), (STATUS_AT, 0), (STATUS_AT, 9)] {
        let mut d = after(N, 1);
        d[at] = v;
        cases.push(d);
    }
    let mut d = after(N, 1);
    set_next_step(&mut d, u16::MAX);
    cases.push(d);
    let mut d = after(N, 1);
    set_n_steps(&mut d, 0);
    cases.push(d);
    // Any length from a header up: exactly a header, and longer than expected.
    cases.push(after(N, 1)[..HEADER_LEN].to_vec());
    let mut d = after(N, N);
    d.extend_from_slice(&[0; 40]);
    cases.push(d);
    for mut d in cases {
        assert_eq!(close(&d, &A), Ok(()));
        rejects(&mut d, WrongSigner, |d| close(d, &D));
    }
}

#[test]
fn can_close_rejects_wrong_tag() {
    for at in [0, 3, 7] {
        let mut d = after(N, 1);
        d[TAG_AT + at] ^= 1;
        rejects(&mut d, BadTag, |d| close(d, &A));
    }
    // An account never begun.
    rejects(&mut vec![0; LEN], BadTag, |d| close(d, &[0; 32]));
}

#[test]
fn can_close_rejects_account_shorter_than_header() {
    for len in [HEADER_LEN - 1, BUFFER_AT, 0] {
        let mut d = after(N, 1);
        d.truncate(len);
        rejects(&mut d, BadLength, |d| close(d, &A));
    }
}

// Header checks, run by step and accepted

#[test]
fn every_op_rejects_wrong_length() {
    for k in [0, N] {
        // One byte short, one byte long.
        let mut d = after(N, k);
        d.pop();
        all_reject(&mut d, LEN, N, BadLength);
        let mut d = after(N, k);
        d.push(0);
        all_reject(&mut d, LEN, N, BadLength);
        // The account is right but the program passes another expected_len.
        let mut d = after(N, k);
        all_reject(&mut d, LEN + 1, N, BadLength);
        all_reject(&mut d, LEN - 1, N, BadLength);
    }
}

#[test]
fn every_op_rejects_account_without_body() {
    // A valid header and no body, then cut inside the header; expected_len agrees.
    for len in [HEADER_LEN, HEADER_LEN - 1] {
        let mut d = after(N, 0);
        d.truncate(len);
        all_reject(&mut d, len, N, BadLength);
    }
}

#[test]
fn every_op_rejects_wrong_tag() {
    // The first, an interior and the last tag byte.
    for at in [0, 3, 7] {
        for k in [0, N] {
            let mut d = after(N, k);
            d[TAG_AT + at] ^= 1;
            all_reject(&mut d, LEN, N, BadTag);
        }
    }
    // An account never begun.
    all_reject(&mut vec![0; LEN], LEN, N, BadTag);
}

#[test]
fn every_op_rejects_wrong_version() {
    for v in [0, 2, 255] {
        let mut d = after(N, 1);
        d[VERSION_AT] = v;
        all_reject(&mut d, LEN, N, BadVersion);
    }
}

#[test]
fn every_op_rejects_unknown_status() {
    for s in [0, 3, 255] {
        let mut d = after(N, 1);
        d[STATUS_AT] = s;
        all_reject(&mut d, LEN, N, BadStatus);
    }
}

#[test]
fn every_op_rejects_zero_n_steps() {
    for k in [0, 1, N] {
        let mut d = after(N, k);
        all_reject(&mut d, LEN, 0, BadStepCount);
    }
    // The forged header that passes every other check at n_steps = 0: stored 0,
    // Accepted at next_step 0.
    let mut d = after(N, 0);
    set_n_steps(&mut d, 0);
    d[STATUS_AT] = 2;
    all_reject(&mut d, LEN, 0, BadStepCount);
}

#[test]
fn every_op_rejects_wrong_step_count() {
    // Begun with N. N + 1 differs only in the low byte, N + 256 only in the high byte.
    for k in [0, 1, N] {
        for n in [1, N - 1, N + 1, N + 256, u16::MAX] {
            let mut d = after(N, k);
            all_reject(&mut d, LEN, n, WrongStepCount);
        }
    }
    // Stored N + 256, passed N: equal in the low byte only.
    let mut d = begun(LEN, N + 256);
    all_reject(&mut d, LEN, N, WrongStepCount);
}

#[test]
fn every_op_rejects_inconsistent_next_step() {
    // InProgress needs next_step < n_steps.
    for v in [N, N + 1, N + 256, u16::MAX] {
        let mut d = after(N, 1);
        set_next_step(&mut d, v);
        all_reject(&mut d, LEN, N, BadNextStep);
    }
    // Accepted needs next_step == n_steps. N + 256 differs from N only in the high byte.
    for v in [0, N - 1, N + 1, N + 256, u16::MAX] {
        let mut d = after(N, N);
        set_next_step(&mut d, v);
        all_reject(&mut d, LEN, N, BadNextStep);
    }
}

// No way back: once Accepted nothing changes the header.

#[test]
fn accepted_state_is_frozen() {
    let mut d = after(N, N);
    for i in [0, N - 1, N] {
        rejects(&mut d, NotInProgress, |d| step(d, LEN, N, i, &BIND, never));
    }
    rejects(&mut d, NotZeroed, |d| begin(d, LEN, N, &A, &bind_with(1, 15)).map_err(TestErr::from));
    assert_eq!(accepted(&d, LEN, N).unwrap().proof_hash(), BIND.proof_hash);
}
