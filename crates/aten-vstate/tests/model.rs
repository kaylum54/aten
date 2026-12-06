//! Random operation sequences against a reference model. After every operation the
//! library and the model must agree on the result and on every byte of the account,
//! body included, and Accepted must hold exactly when steps 0..n_steps each succeeded
//! once, in order.

mod common;

use aten_vstate::StateError::*;
use aten_vstate::*;
use common::{bind_with, TestErr, A, B, BIND, C, D, R};

const SEQUENCES: u64 = 200_000;
const KEYS: [[u8; 32]; 4] = [A, B, C, D];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// BIND half the time, otherwise BIND with one byte of one field changed.
fn pick_binding(rng: &mut Rng) -> Binding {
    if rng.below(2) == 0 {
        return BIND;
    }
    bind_with(rng.below(4) as usize, [0, 15, 31][rng.below(3) as usize])
}

/// The reference model: `None` is the all-zero account.
struct Model {
    creator: [u8; 32],
    binding: Binding,
    accepted: bool,
    next: u16,
    body: Vec<u8>,
}

/// The bytes the account must hold. The layout is written out here on its own.
fn render(m: &Option<Model>, len: usize) -> Vec<u8> {
    let Some(m) = m else { return vec![0; len] };
    let mut d = b"ATENVST\0".to_vec();
    d.push(1);
    d.push(if m.accepted { 2 } else { 1 });
    d.extend_from_slice(&m.next.to_le_bytes());
    d.extend_from_slice(&m.creator);
    let b = &m.binding;
    for f in [b.buffer, b.proof_hash, b.statement_id, b.config_id] {
        d.extend_from_slice(&f);
    }
    d.extend_from_slice(&m.body);
    d
}

fn m_header(m: &Option<Model>, len: usize, expected: usize, n: u16) -> Result<&Model, StateError> {
    if len != expected || len <= 172 {
        return Err(BadLength);
    }
    let Some(m) = m else { return Err(BadTag) };
    if n == 0 {
        return Err(BadStepCount);
    }
    let consistent = if m.accepted { m.next == n } else { m.next < n };
    if !consistent {
        return Err(BadNextStep);
    }
    Ok(m)
}

fn m_begin(m: &mut Option<Model>, len: usize, expected: usize, creator: [u8; 32], binding: Binding) -> Result<(), StateError> {
    if m.is_some() {
        return Err(NotZeroed);
    }
    if len != expected || expected <= 172 {
        return Err(BadLength);
    }
    *m = Some(Model { creator, binding, accepted: false, next: 0, body: vec![0; len - 172] });
    Ok(())
}

/// The result, and whether `work` runs.
#[allow(clippy::too_many_arguments)]
fn m_step(
    m: &mut Option<Model>,
    len: usize,
    expected: usize,
    n: u16,
    index: u16,
    binding: Binding,
    writes: &[(usize, u8)],
    work_ok: bool,
) -> (R, bool) {
    if let Err(e) = m_header(m, len, expected, n) {
        return (Err(e.into()), false);
    }
    let m = m.as_mut().unwrap();
    if m.accepted {
        return (Err(NotInProgress.into()), false);
    }
    if index != m.next {
        return (Err(WrongStep.into()), false);
    }
    if binding != m.binding {
        return (Err(WrongBinding.into()), false);
    }
    let size = m.body.len();
    for &(at, v) in writes {
        m.body[at % size] = v;
    }
    if !work_ok {
        return (Err(TestErr::Work), true);
    }
    m.next += 1;
    m.accepted = m.next == n;
    (Ok(()), true)
}

fn m_accepted(m: &Option<Model>, len: usize, expected: usize, n: u16) -> Result<Verdict, StateError> {
    let m = m_header(m, len, expected, n)?;
    if !m.accepted {
        return Err(NotAccepted);
    }
    let b = m.binding;
    Ok(Verdict { proof_hash: b.proof_hash, statement_id: b.statement_id, config_id: b.config_id })
}

fn m_can_close(m: &Option<Model>, len: usize, expected: usize, n: u16, signer: [u8; 32]) -> Result<(), StateError> {
    let m = m_header(m, len, expected, n)?;
    if m.creator != signer {
        return Err(WrongSigner);
    }
    Ok(())
}

#[test]
fn library_matches_model() {
    assert_eq!(HEADER_LEN, 172);
    let names = ["begin", "step", "accepted", "can_close", "close", "corrupt"];
    let mut ok = [0u64; 6];
    let mut err = [0u64; 6];
    let mut acceptances = 0u64;
    let mut work_failures = 0u64;
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut ops = 0u64;

    for seq in 0..SEQUENCES {
        let n_steps = 1 + rng.below(5) as u16;
        let expected = match rng.below(25) {
            0 => rng.below(HEADER_LEN as u64 + 1) as usize,
            _ => HEADER_LEN + 1 + rng.below(24) as usize,
        };
        let len = match rng.below(12) {
            0 => expected.saturating_sub(1),
            1 => expected + 1,
            _ => expected,
        };
        let mut data = vec![0u8; len];
        let mut model: Option<Model> = None;
        // Indices of the steps that succeeded since the last begin, in order.
        let mut done: Vec<u16> = Vec::new();

        for op in 0..1 + rng.below(40) {
            ops += 1;
            let kind = match rng.below(20) {
                0..=2 => 0,
                3..=12 => 1,
                13..=14 => 2,
                15..=16 => 3,
                17 => 4,
                // Corruption needs a header; on the zero account step instead.
                _ if model.is_none() => 1,
                _ => 5,
            };
            let at = format!("sequence {seq} op {op} {}", names[kind]);
            // The constant the program passes: almost always the right one.
            let exp = match rng.below(30) {
                0 => expected + 1,
                1 => expected.saturating_sub(1),
                _ => expected,
            };
            let good = match kind {
                0 => {
                    let creator = KEYS[rng.below(4) as usize];
                    let binding = pick_binding(&mut rng);
                    let got = begin(&mut data, exp, &creator, &binding);
                    assert_eq!(got, m_begin(&mut model, len, exp, creator, binding), "{at}");
                    if got.is_ok() {
                        done.clear();
                    }
                    got.is_ok()
                }
                1 => {
                    let next = model.as_ref().map_or(0, |m| m.next);
                    let index = match rng.below(10) {
                        0 => next.wrapping_add(1),
                        1 => next.wrapping_sub(1),
                        2 => n_steps,
                        3 => u16::MAX,
                        4 => rng.next() as u16,
                        _ => next,
                    };
                    let binding = match rng.below(6) {
                        0 => pick_binding(&mut rng),
                        _ => model.as_ref().map_or(BIND, |m| m.binding),
                    };
                    // A wrong n_steps on a mutating call would be a program bug the
                    // library cannot see; only 0, which is always rejected, is tried.
                    let n = if rng.below(30) == 0 { 0 } else { n_steps };
                    let work_ok = rng.below(5) != 0;
                    let writes: Vec<(usize, u8)> =
                        (0..rng.below(4)).map(|_| (rng.next() as usize, rng.next() as u8)).collect();
                    let mut called = false;
                    let got = step(&mut data, exp, n, index, &binding, |body: &mut [u8]| -> R {
                        called = true;
                        let size = body.len();
                        for &(o, v) in &writes {
                            body[o % size] = v;
                        }
                        if work_ok { Ok(()) } else { Err(TestErr::Work) }
                    });
                    let (want, want_called) = m_step(&mut model, len, exp, n, index, binding, &writes, work_ok);
                    assert_eq!(got, want, "{at}");
                    assert_eq!(called, want_called, "{at}: work ran when it should not have, or the reverse");
                    if got.is_ok() {
                        done.push(index);
                        if model.as_ref().is_some_and(|m| m.accepted) {
                            acceptances += 1;
                        }
                    }
                    if got == Err(TestErr::Work) {
                        work_failures += 1;
                    }
                    got.is_ok()
                }
                2 | 3 => {
                    // Read-only calls also see wrong n_steps values.
                    let n = match rng.below(10) {
                        0 => 0,
                        1 => n_steps - 1,
                        2 => n_steps + 1,
                        3 => rng.next() as u16,
                        _ => n_steps,
                    };
                    if kind == 2 {
                        let got = accepted(&data, exp, n);
                        assert_eq!(got, m_accepted(&model, len, exp, n), "{at}");
                        got.is_ok()
                    } else {
                        let signer = KEYS[rng.below(4) as usize];
                        let got = can_close(&data, exp, n, &signer);
                        assert_eq!(got, m_can_close(&model, len, exp, n, signer), "{at}");
                        got.is_ok()
                    }
                }
                4 => {
                    // Close, then the same address is created again: all zero.
                    data.fill(0);
                    model = None;
                    done.clear();
                    true
                }
                _ => {
                    // Corrupt one header field in place: every operation must fail with
                    // that field's error, change nothing and not run work. Then restore.
                    let m = model.as_ref().unwrap();
                    let saved = data.clone();
                    let want = match rng.below(4) {
                        0 => {
                            data[rng.below(8) as usize] ^= 1 + rng.below(255) as u8;
                            BadTag
                        }
                        1 => {
                            data[8] ^= 1 + rng.below(255) as u8;
                            BadVersion
                        }
                        2 => {
                            data[9] = if rng.below(4) == 0 { 0 } else { 3 + rng.below(253) as u8 };
                            BadStatus
                        }
                        _ => {
                            let v = if m.accepted {
                                n_steps ^ (1 + rng.below(u16::MAX as u64) as u16)
                            } else {
                                n_steps + rng.below(u16::MAX as u64 - n_steps as u64 + 1) as u16
                            };
                            data[10..12].copy_from_slice(&v.to_le_bytes());
                            BadNextStep
                        }
                    };
                    let corrupt = data.clone();
                    // begin succeeded, so the account length is the expected_len it was given.
                    assert_eq!(begin(&mut data, len, &m.creator, &m.binding), Err(NotZeroed), "{at}");
                    let mut called = false;
                    let got = step(&mut data, len, n_steps, m.next, &m.binding, |_: &mut [u8]| -> R {
                        called = true;
                        Ok(())
                    });
                    assert_eq!(got, Err(TestErr::State(want)), "{at}");
                    assert!(!called, "{at}: work ran on a corrupt header");
                    assert_eq!(accepted(&data, len, n_steps), Err(want), "{at}");
                    assert_eq!(can_close(&data, len, n_steps, &m.creator), Err(want), "{at}");
                    assert!(data == corrupt, "{at}: a corrupted account changed");
                    data = saved;
                    true
                }
            };
            if good { ok[kind] += 1 } else { err[kind] += 1 }
            assert!(data == render(&model, len), "{at}: account bytes differ from the model");
            let full = done.iter().copied().eq(0..n_steps);
            assert_eq!(data.get(STATUS_AT) == Some(&2), full, "{at}: Accepted without exactly steps 0..n_steps, or the reverse");
        }
    }

    println!("model: {SEQUENCES} sequences, {ops} operations");
    for k in 0..6 {
        println!("model: {:<9} ok {:>8}  rejected {:>8}", names[k], ok[k], err[k]);
    }
    println!("model: Accepted reached {acceptances} times, work failed {work_failures} times");
    // The generator must reach both outcomes of every operation.
    for k in 0..4 {
        assert!(ok[k] > 0 && err[k] > 0, "{} never reached both outcomes", names[k]);
    }
    assert!(acceptances > 0 && work_failures > 0 && ok[5] > 0);
}
