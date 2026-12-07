//! Random operation sequences against a reference model. After every operation the
//! library and the model must agree on the result and on every byte of the account.

mod common;

use aten_buffer::BufferError::*;
use aten_buffer::*;
use common::{hash, A, B, C, D};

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

#[derive(Clone, Copy, PartialEq)]
enum St {
    Open,
    Sealed,
}

/// The reference model: `None` is the all-zero account.
struct Model {
    authority: [u8; 32],
    state: St,
    proof: Vec<u8>,
    hash: [u8; 32],
}

/// The bytes the account must hold. The layout is written out here on its own.
fn render(m: &Option<Model>, len: usize) -> Vec<u8> {
    let Some(m) = m else { return vec![0; len] };
    let mut d = TAG.to_vec();
    d.push(VERSION);
    d.push(if m.state == St::Open { 1 } else { 2 });
    d.extend_from_slice(&m.authority);
    d.extend_from_slice(&(m.proof.len() as u32).to_le_bytes());
    d.extend_from_slice(&m.hash);
    d.extend_from_slice(&m.proof);
    d
}

/// What every operation but `init` returns on an all-zero account.
fn zero_err(len: usize) -> BufferError {
    if len < 78 { BadLength } else { BadTag }
}

fn m_init(m: &mut Option<Model>, len: usize, authority: [u8; 32], total_len: u32) -> Result<(), BufferError> {
    if m.is_some() {
        return Err(NotZeroed);
    }
    if total_len == 0 || total_len > 2_097_152 {
        return Err(BadTotalLen);
    }
    if len as u64 != 78 + total_len as u64 {
        return Err(BadLength);
    }
    *m = Some(Model { authority, state: St::Open, proof: vec![0; total_len as usize], hash: [0; 32] });
    Ok(())
}

fn m_write(m: &mut Option<Model>, len: usize, signer: [u8; 32], offset: u32, chunk: &[u8]) -> Result<(), BufferError> {
    let Some(m) = m else { return Err(zero_err(len)) };
    if m.state != St::Open {
        return Err(NotOpen);
    }
    if m.authority != signer {
        return Err(WrongSigner);
    }
    if chunk.is_empty() {
        return Err(EmptyChunk);
    }
    let end = offset as u64 + chunk.len() as u64;
    if end > m.proof.len() as u64 {
        return Err(OutOfBounds);
    }
    m.proof[offset as usize..end as usize].copy_from_slice(chunk);
    Ok(())
}

fn m_seal(m: &mut Option<Model>, len: usize, signer: [u8; 32]) -> Result<(), BufferError> {
    let Some(m) = m else { return Err(zero_err(len)) };
    if m.state != St::Open {
        return Err(NotOpen);
    }
    if m.authority != signer {
        return Err(WrongSigner);
    }
    m.hash = hash(&m.proof);
    m.state = St::Sealed;
    Ok(())
}

fn m_read(m: &Option<Model>, len: usize) -> Result<(Vec<u8>, [u8; 32]), BufferError> {
    let Some(m) = m else { return Err(zero_err(len)) };
    if m.state != St::Sealed {
        return Err(NotSealed);
    }
    Ok((m.proof.clone(), m.hash))
}

fn m_can_close(m: &Option<Model>, len: usize, signer: [u8; 32]) -> Result<(), BufferError> {
    let Some(m) = m else { return Err(zero_err(len)) };
    if m.authority != signer {
        return Err(WrongSigner);
    }
    Ok(())
}

#[test]
fn library_matches_model() {
    assert_eq!(HEADER_LEN, 78);
    assert_eq!(MAX_PROOF_LEN, 2_097_152);
    let names = ["init", "write", "seal", "read", "can_close", "reset", "corrupt"];
    let mut ok = [0u64; 7];
    let mut err = [0u64; 7];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut ops = 0u64;

    for seq in 0..SEQUENCES {
        let total = 1 + rng.below(48) as usize;
        let len = match rng.below(10) {
            0 => HEADER_LEN + total - 1,
            1 => HEADER_LEN + total + 1,
            2 => rng.below(HEADER_LEN as u64 + 1) as usize,
            _ => HEADER_LEN + total,
        };
        let mut data = vec![0u8; len];
        let mut model: Option<Model> = None;

        for step in 0..1 + rng.below(40) {
            ops += 1;
            let signer = KEYS[rng.below(4) as usize];
            let kind = match rng.below(22) {
                0..=2 => 0,
                3..=11 => 1,
                12..=14 => 2,
                15..=16 => 3,
                17..=18 => 4,
                19 => 5,
                // Corruption needs a header; on the zero account write instead.
                _ if model.is_none() => 1,
                _ => 6,
            };
            let at = format!("sequence {seq} step {step} {}", names[kind]);
            let good = match kind {
                0 => {
                    let fits = len.saturating_sub(HEADER_LEN) as u32;
                    let total_len = match rng.below(8) {
                        0 => 0,
                        1 => MAX_PROOF_LEN + 1 + rng.below(3) as u32,
                        2 => rng.next() as u32,
                        3 => fits.wrapping_sub(1),
                        4 => fits + 1,
                        _ => fits,
                    };
                    let got = init(&mut data, &signer, total_len);
                    assert_eq!(got, m_init(&mut model, len, signer, total_len), "{at}");
                    got.is_ok()
                }
                1 => {
                    let room = model.as_ref().map_or(total, |m| m.proof.len()) as u64;
                    let offset = match rng.below(10) {
                        0 => u32::MAX - rng.below(4) as u32,
                        1 => rng.next() as u32,
                        _ => rng.below(room + 2) as u32,
                    };
                    let chunk_len = match rng.below(10) {
                        0 => 0,
                        _ => rng.below(room + 3) as usize,
                    };
                    let chunk: Vec<u8> = (0..chunk_len).map(|_| rng.next() as u8).collect();
                    let got = write(&mut data, &signer, offset, &chunk);
                    assert_eq!(got, m_write(&mut model, len, signer, offset, &chunk), "{at}");
                    got.is_ok()
                }
                2 => {
                    let got = seal(&mut data, &signer, hash);
                    assert_eq!(got, m_seal(&mut model, len, signer), "{at}");
                    got.is_ok()
                }
                3 => {
                    let got = sealed_proof(&data).map(|(p, h)| (p.to_vec(), *h));
                    assert_eq!(got, m_read(&model, len), "{at}");
                    got.is_ok()
                }
                4 => {
                    let got = can_close(&data, &signer);
                    assert_eq!(got, m_can_close(&model, len, signer), "{at}");
                    got.is_ok()
                }
                5 => {
                    // Close, then the same address is created again: all zero.
                    data.fill(0);
                    model = None;
                    true
                }
                _ => {
                    // Corrupt the header in place: every operation must fail and change nothing.
                    let m = model.as_ref().unwrap();
                    let saved = data.clone();
                    match rng.below(4) {
                        0 => data[rng.below(8) as usize] ^= 1 + rng.below(255) as u8,
                        1 => data[8] ^= 1 + rng.below(255) as u8,
                        2 => data[9] = if rng.below(4) == 0 { 0 } else { 3 + rng.below(253) as u8 },
                        _ => {
                            let old = m.proof.len() as u32;
                            let new = match rng.below(4) {
                                0 => 0,
                                1 => MAX_PROOF_LEN + 1,
                                2 => old + 1,
                                _ => old ^ (rng.next() as u32 | 1),
                            };
                            data[42..46].copy_from_slice(&new.to_le_bytes());
                        }
                    }
                    let corrupt = data.clone();
                    let a = m.authority;
                    assert!(init(&mut data, &a, 1).is_err(), "{at}");
                    assert!(write(&mut data, &a, 0, &[1]).is_err(), "{at}");
                    assert!(seal(&mut data, &a, hash).is_err(), "{at}");
                    assert!(sealed_proof(&data).is_err(), "{at}");
                    assert!(can_close(&data, &a).is_err(), "{at}");
                    assert!(data == corrupt, "{at}: a corrupted account changed");
                    data = saved;
                    true
                }
            };
            if good { ok[kind] += 1 } else { err[kind] += 1 }
            assert!(data == render(&model, len), "{at}: account bytes differ from the model");
        }
    }

    println!("model: {SEQUENCES} sequences, {ops} operations");
    for k in 0..7 {
        println!("model: {:<9} ok {:>8}  rejected {:>8}", names[k], ok[k], err[k]);
    }
    // The generator must reach both outcomes of every operation.
    for k in 0..5 {
        assert!(ok[k] > 0 && err[k] > 0, "{} never reached both outcomes", names[k]);
    }
}
