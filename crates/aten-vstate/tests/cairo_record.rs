//! Rule, cross-version, and property tests for version 2 (Cairo) verdict accounts.

mod common;

use aten_vstate::ReadError::*;
use aten_vstate::StateError;
use aten_vstate::*;
use common::{A, B, BIND, C, D, bind_with};

const PROGRAM_ID: [u8; 32] = [0x11; 32];
const PROGRAM_HASH: [u8; 32] = {
    let mut f = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        f[i] = 200 + i as u8;
        i += 1;
    }
    f
};
const OUTPUT_HASH: [u8; 32] = {
    let mut f = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        f[i] = 224 + i as u8;
        i += 1;
    }
    f
};

const BYTES: [usize; 3] = [0, 15, 31];

fn accepted_v1_with(n_steps: u16, binding: &Binding) -> Vec<u8> {
    let len = HEADER_LEN + 16;
    let mut d = vec![0u8; len];
    begin(&mut d, len, n_steps, &A, binding).unwrap();
    for i in 0..n_steps {
        step::<StateError>(&mut d, len, n_steps, i, binding, |_| Ok(())).unwrap();
    }
    d
}

fn verdict_from_v1(binding: &Binding) -> Verdict {
    let d = accepted_v1_with(1, binding);
    accepted(&d, d.len(), 1).unwrap()
}

fn accepted_v2(n_steps: u16) -> Vec<u8> {
    let verdict = verdict_from_v1(&BIND);
    let mut d = vec![0u8; HEADER_LEN_V2];
    write_accepted_cairo(
        &mut d,
        n_steps,
        &A,
        &verdict,
        &BIND.buffer,
        &PROGRAM_HASH,
        &OUTPUT_HASH,
    )
    .unwrap();
    d
}

fn accepted_v1(n_steps: u16) -> Vec<u8> {
    accepted_v1_with(n_steps, &BIND)
}

fn owner_with_flipped_byte(at: usize) -> [u8; 32] {
    let mut k = PROGRAM_ID;
    k[at] ^= 1;
    k
}

// ---------------------------------------------------------------------------
// Layout and write_accepted_cairo
// ---------------------------------------------------------------------------

#[test]
fn v2_layout_constants_and_byte_for_byte_write() {
    assert_eq!(VERSION_CAIRO, 2);
    assert_eq!(HEADER_LEN, 174);
    assert_eq!(PROGRAM_HASH_AT, 174);
    assert_eq!(OUTPUT_HASH_AT, 206);
    assert_eq!(HEADER_LEN_V2, 238);

    let d = accepted_v2(0x0102);
    let mut want = Vec::with_capacity(HEADER_LEN_V2);
    want.extend_from_slice(b"ATENVST\0");
    want.push(2); // version
    want.push(2); // Accepted
    want.extend_from_slice(&[2, 1]); // next_step == n_steps == 0x0102 LE
    want.extend_from_slice(&[2, 1]); // n_steps == 0x0102 LE
    want.extend_from_slice(&A);
    want.extend_from_slice(&BIND.buffer);
    want.extend_from_slice(&BIND.proof_hash);
    want.extend_from_slice(&BIND.statement_id);
    want.extend_from_slice(&BIND.config_id);
    want.extend_from_slice(&PROGRAM_HASH);
    want.extend_from_slice(&OUTPUT_HASH);
    assert_eq!(want.len(), 238);
    assert_eq!(d, want);
}

#[test]
fn write_accepted_cairo_writes_verdict_fields_and_buffer() {
    // An InProgress v1 account cannot yield a Verdict.
    let len = HEADER_LEN + 16;
    let mut in_prog = vec![0u8; len];
    begin(&mut in_prog, len, 2, &A, &BIND).unwrap();
    assert_eq!(accepted(&in_prog, len, 2), Err(StateError::NotAccepted));

    // A Verdict produced by accepted() on a real accepted v1 account supplies
    // proof_hash, statement_id, and config_id; buffer comes from the buffer argument.
    let alt_buffer = [0x55; 32];
    for which in [1usize, 2, 3] {
        let b = bind_with(which, 15);
        let verdict = verdict_from_v1(&b);
        let mut d = vec![0u8; HEADER_LEN_V2];
        write_accepted_cairo(
            &mut d,
            4,
            &B,
            &verdict,
            &alt_buffer,
            &PROGRAM_HASH,
            &OUTPUT_HASH,
        )
        .unwrap();

        assert_eq!(&d[BUFFER_AT..PROOF_HASH_AT], &alt_buffer);
        assert_eq!(&d[PROOF_HASH_AT..STATEMENT_AT], &verdict.proof_hash());
        assert_eq!(&d[STATEMENT_AT..CONFIG_AT], &verdict.statement_id());
        assert_eq!(&d[CONFIG_AT..PROGRAM_HASH_AT], &verdict.config_id());

        let rec = read_accepted_cairo(&PROGRAM_ID, &d, &PROGRAM_ID).unwrap();
        assert_eq!(rec.proof_hash(), verdict.proof_hash());
        assert_eq!(rec.statement_id(), verdict.statement_id());
        assert_eq!(rec.config_id(), verdict.config_id());
        assert_eq!(rec.program_hash(), PROGRAM_HASH);
        assert_eq!(rec.output_hash(), OUTPUT_HASH);
    }
}

#[test]
fn write_accepted_cairo_rejects_nonzero_and_never_writes_twice() {
    let verdict = verdict_from_v1(&BIND);
    // Already written: second call must fail with NotZeroed and leave bytes unchanged.
    let mut d = accepted_v2(3);
    let before = d.clone();
    assert_eq!(
        write_accepted_cairo(&mut d, 3, &B, &verdict, &BIND.buffer, &[0xaa; 32], &[0xbb; 32]),
        Err(StateError::NotZeroed)
    );
    assert_eq!(d, before);

    // Single non-zero byte at start, tag, version, status, counter bytes, v1 fields,
    // program_hash, output_hash, or last byte.
    for at in [
        0,
        7,
        8,
        9,
        10,
        11,
        12,
        13,
        CREATOR_AT,
        CONFIG_AT,
        PROGRAM_HASH_AT,
        OUTPUT_HASH_AT,
        HEADER_LEN_V2 - 1,
    ] {
        let mut buf = vec![0u8; HEADER_LEN_V2];
        buf[at] = 1;
        let snap = buf.clone();
        assert_eq!(
            write_accepted_cairo(
                &mut buf,
                3,
                &A,
                &verdict,
                &BIND.buffer,
                &PROGRAM_HASH,
                &OUTPUT_HASH,
            ),
            Err(StateError::NotZeroed),
            "byte {at}"
        );
        assert_eq!(buf, snap);
    }
}

#[test]
fn write_accepted_cairo_rejects_wrong_length_and_zero_steps() {
    let verdict = verdict_from_v1(&BIND);
    for len in [0, 8, 9, HEADER_LEN, HEADER_LEN_V2 - 1, HEADER_LEN_V2 + 1, 300] {
        let mut buf = vec![0u8; len];
        assert_eq!(
            write_accepted_cairo(
                &mut buf,
                3,
                &A,
                &verdict,
                &BIND.buffer,
                &PROGRAM_HASH,
                &OUTPUT_HASH,
            ),
            Err(StateError::BadLength),
            "len {len}"
        );
        assert!(buf.iter().all(|&b| b == 0));
    }

    let mut buf = vec![0u8; HEADER_LEN_V2];
    assert_eq!(
        write_accepted_cairo(
            &mut buf,
            0,
            &A,
            &verdict,
            &BIND.buffer,
            &PROGRAM_HASH,
            &OUTPUT_HASH,
        ),
        Err(StateError::BadStepCount)
    );
    assert!(buf.iter().all(|&b| b == 0));
}

// ---------------------------------------------------------------------------
// read_accepted_cairo: valid read and every refusal
// ---------------------------------------------------------------------------

#[test]
fn read_accepted_cairo_returns_all_five_fields() {
    let d = accepted_v2(0x0203);
    let rec = read_accepted_cairo(&PROGRAM_ID, &d, &PROGRAM_ID).unwrap();
    assert_eq!(rec.proof_hash(), BIND.proof_hash);
    assert_eq!(rec.config_id(), BIND.config_id);
    assert_eq!(rec.statement_id(), BIND.statement_id);
    assert_eq!(rec.program_hash(), PROGRAM_HASH);
    assert_eq!(rec.output_hash(), OUTPUT_HASH);
}

#[test]
fn read_accepted_cairo_rejects_wrong_owner() {
    let d = accepted_v2(3);
    for at in BYTES {
        let bad_owner = owner_with_flipped_byte(at);
        assert_eq!(
            read_accepted_cairo(&bad_owner, &d, &PROGRAM_ID),
            Err(WrongOwner),
            "owner byte {at}"
        );
    }
    // Wrong owner is refused even before inspecting empty or malformed data.
    assert_eq!(read_accepted_cairo(&A, &[], &PROGRAM_ID), Err(WrongOwner));
}

#[test]
fn read_accepted_cairo_rejects_wrong_tag() {
    for at in [0, 3, 7] {
        let mut d = accepted_v2(3);
        d[TAG_AT + at] ^= 1;
        assert_eq!(
            read_accepted_cairo(&PROGRAM_ID, &d, &PROGRAM_ID),
            Err(BadTag),
            "tag byte {at}"
        );
    }
    // All-zero 238-byte account (never initialized).
    assert_eq!(
        read_accepted_cairo(&PROGRAM_ID, &[0u8; HEADER_LEN_V2], &PROGRAM_ID),
        Err(BadTag)
    );
}

#[test]
fn read_accepted_cairo_rejects_wrong_version() {
    for v in [0, 1, 3, 255] {
        let mut d = accepted_v2(3);
        d[VERSION_AT] = v;
        assert_eq!(
            read_accepted_cairo(&PROGRAM_ID, &d, &PROGRAM_ID),
            Err(BadVersion),
            "version {v}"
        );
    }
    // Version byte decides the layout before length: a 9-byte v1 prefix still returns BadVersion.
    let mut short_v1 = Vec::new();
    short_v1.extend_from_slice(&TAG);
    short_v1.push(VERSION);
    assert_eq!(read_accepted_cairo(&PROGRAM_ID, &short_v1, &PROGRAM_ID), Err(BadVersion));
}

#[test]
fn read_accepted_cairo_rejects_wrong_length() {
    // Too short to hold tag or version.
    for len in [0, 1, 7, 8] {
        let d = accepted_v2(3);
        assert_eq!(
            read_accepted_cairo(&PROGRAM_ID, &d[..len], &PROGRAM_ID),
            Err(BadLength),
            "prefix len {len}"
        );
    }
    // Valid v2 tag and version, wrong total length (short and long).
    for len in [9, 10, HEADER_LEN, HEADER_LEN_V2 - 1] {
        let d = accepted_v2(3);
        assert_eq!(
            read_accepted_cairo(&PROGRAM_ID, &d[..len], &PROGRAM_ID),
            Err(BadLength),
            "truncated v2 len {len}"
        );
    }
    for extra in [1, 16, 64] {
        let mut d = accepted_v2(3);
        d.resize(HEADER_LEN_V2 + extra, 0);
        assert_eq!(
            read_accepted_cairo(&PROGRAM_ID, &d, &PROGRAM_ID),
            Err(BadLength),
            "extended v2 +{extra}"
        );
    }
}

#[test]
fn read_accepted_cairo_rejects_non_accepted_status() {
    let mut in_prog = accepted_v2(3);
    in_prog[STATUS_AT] = 1; // InProgress
    assert_eq!(read_accepted_cairo(&PROGRAM_ID, &in_prog, &PROGRAM_ID), Err(NotAccepted));

    for bad in [0, 3, 255] {
        let mut d = accepted_v2(3);
        d[STATUS_AT] = bad;
        assert_eq!(
            read_accepted_cairo(&PROGRAM_ID, &d, &PROGRAM_ID),
            Err(BadStatus),
            "status {bad}"
        );
    }
}

#[test]
fn read_accepted_cairo_rejects_bad_step_count_and_next_step() {
    // n_steps == 0, even if next_step == 0 and status == Accepted.
    let mut zero_steps = accepted_v2(3);
    zero_steps[N_STEPS_AT..CREATOR_AT].copy_from_slice(&0u16.to_le_bytes());
    zero_steps[NEXT_STEP_AT..N_STEPS_AT].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(read_accepted_cairo(&PROGRAM_ID, &zero_steps, &PROGRAM_ID), Err(BadStepCount));

    // next_step != n_steps differing in low byte and in high byte.
    for bad_next in [0u16, 2, 4, 3 + 256, u16::MAX] {
        let mut d = accepted_v2(3);
        d[NEXT_STEP_AT..N_STEPS_AT].copy_from_slice(&bad_next.to_le_bytes());
        assert_eq!(
            read_accepted_cairo(&PROGRAM_ID, &d, &PROGRAM_ID),
            Err(BadNextStep),
            "next_step {bad_next}"
        );
    }
    // Stored n_steps = 3 + 256, next_step = 3 (equal in low byte only).
    let mut hi = accepted_v2(3 + 256);
    hi[NEXT_STEP_AT..N_STEPS_AT].copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(read_accepted_cairo(&PROGRAM_ID, &hi, &PROGRAM_ID), Err(BadNextStep));
}

// ---------------------------------------------------------------------------
// Version 1 / Version 2 isolation and can_close compatibility
// ---------------------------------------------------------------------------

#[test]
fn v1_account_is_refused_by_cairo_reader_and_still_read_by_v1_accepted() {
    let v1 = accepted_v1(3);
    assert_eq!(read_accepted_cairo(&PROGRAM_ID, &v1, &PROGRAM_ID), Err(BadVersion));

    let v1_verdict = accepted(&v1, v1.len(), 3).unwrap();
    assert_eq!(v1_verdict.proof_hash(), BIND.proof_hash);
    assert_eq!(v1_verdict.statement_id(), BIND.statement_id);
    assert_eq!(v1_verdict.config_id(), BIND.config_id);
}

#[test]
fn v2_account_is_refused_by_v1_accepted_and_closeable_by_creator() {
    let v2 = accepted_v2(3);
    // v1 `accepted` rejects a v2 account with BadVersion.
    assert_eq!(accepted(&v2, HEADER_LEN_V2, 3), Err(StateError::BadVersion));
    // `can_close` works across versions because TAG_AT and CREATOR_AT are frozen.
    assert_eq!(can_close(&v2, &A), Ok(()));
    for other in [B, C, D] {
        assert_eq!(can_close(&v2, &other), Err(StateError::WrongSigner));
    }
}

// ---------------------------------------------------------------------------
// Property test: arbitrary bytes never panic and match the layout specification
// ---------------------------------------------------------------------------

struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let w = self.next().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }
}

fn spec_is_valid_v2(owner: &[u8; 32], data: &[u8], program_id: &[u8; 32]) -> bool {
    if owner != program_id {
        return false;
    }
    if data.len() != HEADER_LEN_V2 {
        return false;
    }
    if &data[TAG_AT..VERSION_AT] != &TAG {
        return false;
    }
    if data[VERSION_AT] != VERSION_CAIRO {
        return false;
    }
    if data[STATUS_AT] != 2 {
        return false;
    }
    let n_steps = u16::from_le_bytes([data[N_STEPS_AT], data[N_STEPS_AT + 1]]);
    let next_step = u16::from_le_bytes([data[NEXT_STEP_AT], data[NEXT_STEP_AT + 1]]);
    n_steps != 0 && next_step == n_steps
}

#[test]
fn property_read_accepted_cairo_matches_spec_and_never_panics() {
    let mut rng = SplitMix64(0xA7E4_0001_0005_A001);
    let mut accepted_count = 0usize;
    let mut rejected_count = 0usize;

    for case in 0..50_000usize {
        let mut program_id = [0u8; 32];
        rng.fill(&mut program_id);
        let mut owner = program_id;
        if case % 5 == 0 {
            let idx = (rng.next() as usize) % 32;
            owner[idx] ^= 1;
        }

        let data: Vec<u8> = match case % 4 {
            // 0: completely random bytes of length 0..=300
            0 => {
                let len = (rng.next() as usize) % 301;
                let mut d = vec![0u8; len];
                rng.fill(&mut d);
                d
            }
            // 1: valid v2 account with random 32-byte fields and random n_steps >= 1
            1 => {
                let mut d = vec![0u8; HEADER_LEN_V2];
                let n = ((rng.next() as u16) % u16::MAX).saturating_add(1);
                let mut creator = [0u8; 32];
                let mut buffer = [0u8; 32];
                let mut proof_hash = [0u8; 32];
                let mut statement_id = [0u8; 32];
                let mut config_id = [0u8; 32];
                let mut prog_hash = [0u8; 32];
                let mut out_hash = [0u8; 32];
                rng.fill(&mut creator);
                rng.fill(&mut buffer);
                rng.fill(&mut proof_hash);
                rng.fill(&mut statement_id);
                rng.fill(&mut config_id);
                rng.fill(&mut prog_hash);
                rng.fill(&mut out_hash);
                let bind = Binding { buffer, proof_hash, statement_id, config_id };
                let verdict = verdict_from_v1(&bind);
                write_accepted_cairo(&mut d, n, &creator, &verdict, &buffer, &prog_hash, &out_hash)
                    .unwrap();
                d
            }
            // 2: valid v2 account with a random byte mutation in header or random resize
            2 => {
                let mut d = accepted_v2(((rng.next() as u16) % 500) + 1);
                match (rng.next() % 3) as u8 {
                    0 => {
                        let pos = (rng.next() as usize) % 14;
                        d[pos] ^= (rng.next() as u8) | 1;
                    }
                    1 => {
                        let new_len = (rng.next() as usize) % 301;
                        d.resize(new_len, 0xaa);
                    }
                    _ => {
                        let pos = (rng.next() as usize) % HEADER_LEN_V2;
                        d[pos] ^= 1;
                    }
                }
                d
            }
            // 3: random buffer with ATENVST\0 prefix and random version/status/counters/len
            _ => {
                let len = (rng.next() as usize) % 301;
                let mut d = vec![0u8; len];
                rng.fill(&mut d);
                if len >= 8 {
                    d[..8].copy_from_slice(&TAG);
                }
                if len >= 9 && (rng.next() & 1) == 0 {
                    d[VERSION_AT] = VERSION_CAIRO;
                }
                if len >= 10 && (rng.next() & 1) == 0 {
                    d[STATUS_AT] = 2;
                }
                d
            }
        };

        let expected_ok = spec_is_valid_v2(&owner, &data, &program_id);
        match read_accepted_cairo(&owner, &data, &program_id) {
            Ok(rec) => {
                assert!(expected_ok, "case {case}: reader accepted invalid buffer");
                assert_eq!(rec.proof_hash(), &data[PROOF_HASH_AT..STATEMENT_AT]);
                assert_eq!(rec.statement_id(), &data[STATEMENT_AT..CONFIG_AT]);
                assert_eq!(rec.config_id(), &data[CONFIG_AT..PROGRAM_HASH_AT]);
                assert_eq!(rec.program_hash(), &data[PROGRAM_HASH_AT..OUTPUT_HASH_AT]);
                assert_eq!(rec.output_hash(), &data[OUTPUT_HASH_AT..HEADER_LEN_V2]);
                accepted_count += 1;
            }
            Err(_) => {
                assert!(!expected_ok, "case {case}: reader rejected valid buffer");
                rejected_count += 1;
            }
        }
    }

    assert!(accepted_count > 5_000, "property test exercised too few valid records: {accepted_count}");
    assert!(rejected_count > 20_000, "property test exercised too few invalid records: {rejected_count}");
    println!("property_read_accepted_cairo: 50000 cases, accepted={accepted_count}, rejected={rejected_count}");
}
