//! `aten-cli upload` against a fake RPC that keeps the buffer with `aten_buffer`'s own functions.
//! Each test is one failure a real RPC can produce during an upload (review M on step 1.3).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use solana_keypair::Keypair;

const PROGRAM: [u8; 32] = [7; 32];

#[derive(Default)]
struct Chain {
    /// `getTransaction` answers null.
    no_meta: bool,
    /// Every Write is refused at preflight with Custom(110).
    refuse_writes: bool,
    /// Writes land, but their statuses read as null and the blockhash has expired.
    lose_write_statuses: bool,
    buffer: Option<([u8; 32], Vec<u8>)>,
    /// Signature of every transaction that landed, and whether it was a Write.
    landed: HashMap<String, bool>,
    write_sends: usize,
}

fn short(b: &[u8], at: &mut usize) -> usize {
    let (mut v, mut shift) = (0, 0);
    loop {
        let x = b[*at];
        *at += 1;
        v |= ((x & 0x7f) as usize) << shift;
        if x & 0x80 == 0 {
            return v;
        }
        shift += 7;
    }
}

/// The first signature, and the accounts and data of the instruction for `PROGRAM`.
fn program_ix(wire: &[u8]) -> (String, Vec<[u8; 32]>, Vec<u8>) {
    let mut at = 0;
    let n_sigs = short(wire, &mut at);
    let sig = bs58::encode(&wire[at..at + 64]).into_string();
    at += 64 * n_sigs + 3;
    let n_keys = short(wire, &mut at);
    let keys: Vec<[u8; 32]> = (0..n_keys).map(|k| wire[at + 32 * k..at + 32 * k + 32].try_into().unwrap()).collect();
    at += 32 * n_keys + 32;
    for _ in 0..short(wire, &mut at) {
        let program = keys[wire[at] as usize];
        at += 1;
        let n_accs = short(wire, &mut at);
        let accs: Vec<[u8; 32]> = wire[at..at + n_accs].iter().map(|&i| keys[i as usize]).collect();
        at += n_accs;
        let len = short(wire, &mut at);
        let data = wire[at..at + len].to_vec();
        at += len;
        if program == PROGRAM {
            return (sig, accs, data);
        }
    }
    panic!("no instruction for the program");
}

fn answer(c: &mut Chain, method: &str, params: &Value) -> Result<Value, Value> {
    let confirmed = json!({ "slot": 1, "confirmations": null, "err": null, "confirmationStatus": "confirmed" });
    Ok(match method {
        "getMinimumBalanceForRentExemption" => json!(1_000_000),
        "getLatestBlockhash" => json!({ "context": { "slot": 1 }, "value": {
            "blockhash": bs58::encode([9u8; 32]).into_string(), "lastValidBlockHeight": 100 } }),
        "getBlockHeight" => json!(if c.lose_write_statuses { 10_000 } else { 1 }),
        "getTransaction" if c.no_meta => Value::Null,
        "getTransaction" => json!({ "meta": { "fee": 5_000, "computeUnitsConsumed": 1_000, "logMessages": [] } }),
        "getSignatureStatuses" => {
            let statuses: Vec<Value> = params[0]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| match c.landed.get(s.as_str().unwrap()) {
                    Some(&is_write) if !(is_write && c.lose_write_statuses) => confirmed.clone(),
                    _ => Value::Null,
                })
                .collect();
            json!({ "context": { "slot": 1 }, "value": statuses })
        }
        "getAccountInfo" => {
            let addr = bs58::decode(params[0].as_str().unwrap()).into_vec().unwrap();
            match &c.buffer {
                Some((a, data)) if a[..] == addr[..] => json!({ "context": { "slot": 1 }, "value": {
                    "lamports": 1_000_000, "owner": bs58::encode(PROGRAM).into_string(),
                    "data": [BASE64.encode(data), "base64"], "executable": false, "rentEpoch": 0 } }),
                _ => json!({ "context": { "slot": 1 }, "value": null }),
            }
        }
        "sendTransaction" => {
            let wire = BASE64.decode(params[0].as_str().unwrap()).unwrap();
            let (sig, accs, data) = program_ix(&wire);
            if c.landed.contains_key(&sig) {
                return Ok(json!(sig));
            }
            let authority = accs[1];
            match data[0] {
                1 => {
                    let len = u32::from_le_bytes(data[1..5].try_into().unwrap());
                    let mut d = vec![0; aten_buffer::HEADER_LEN + len as usize];
                    aten_buffer::init(&mut d, &authority, len).unwrap();
                    c.buffer = Some((accs[0], d));
                }
                2 => {
                    c.write_sends += 1;
                    if c.refuse_writes {
                        return Err(json!({ "code": -32002, "message": "Transaction simulation failed",
                            "data": { "err": { "InstructionError": [0, { "Custom": 110 }] }, "logs": [] } }));
                    }
                    let offset = u32::from_le_bytes(data[1..5].try_into().unwrap());
                    aten_buffer::write(&mut c.buffer.as_mut().unwrap().1, &authority, offset, &data[5..]).unwrap();
                }
                3 => aten_buffer::seal(&mut c.buffer.as_mut().unwrap().1, &authority, aten_verifier::proof_hash).unwrap(),
                4 => c.buffer = None,
                t => panic!("unexpected tag {t}"),
            }
            c.landed.insert(sig.clone(), data[0] == 2);
            json!(sig)
        }
        m => panic!("unexpected method {m}"),
    })
}

fn handle(mut s: TcpStream, chain: &Mutex<Chain>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 16_384];
    let body = loop {
        let n = s.read(&mut tmp).unwrap();
        assert!(n > 0, "request cut short");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(h) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..h]).to_lowercase();
            let len: usize = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .map(|v| v.trim().parse().unwrap())
                .unwrap_or(0);
            if buf.len() >= h + 4 + len {
                break buf[h + 4..h + 4 + len].to_vec();
            }
        }
    };
    let req: Value = serde_json::from_slice(&body).unwrap();
    let out = match answer(&mut chain.lock().unwrap(), req["method"].as_str().unwrap(), &req["params"]) {
        Ok(r) => json!({ "jsonrpc": "2.0", "id": req["id"], "result": r }),
        Err(e) => json!({ "jsonrpc": "2.0", "id": req["id"], "error": e }),
    }
    .to_string();
    let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
}

/// Runs `aten-cli upload --keep` on 2,500 bytes (three Writes) against a fake RPC set up as `chain`.
fn upload(name: &str, chain: Chain) -> (bool, String, String, Arc<Mutex<Chain>>) {
    let chain = Arc::new(Mutex::new(chain));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let served = chain.clone();
    thread::spawn(move || {
        for s in listener.incoming() {
            let c = served.clone();
            thread::spawn(move || handle(s.unwrap(), &c));
        }
    });

    let dir = std::env::temp_dir().join(format!("aten-cli-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keypair = dir.join("payer.json");
    std::fs::write(&keypair, serde_json::to_string(&Keypair::new().to_bytes().to_vec()).unwrap()).unwrap();
    let file = dir.join("blob.bin");
    std::fs::write(&file, (0..2_500u32).map(|i| (i % 251) as u8 + 1).collect::<Vec<u8>>()).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_aten-cli"))
        .args(["upload", "--url", &url, "--program", &bs58::encode(PROGRAM).into_string(), "--keep", "--concurrency", "2"])
        .arg("--keypair")
        .arg(&keypair)
        .arg("--file")
        .arg(&file)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let (stdout, stderr) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
    (out.status.success(), stdout, stderr, chain)
}

fn field(stdout: &str, key: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.trim().strip_prefix(key).and_then(|r| r.trim_start().strip_prefix('=')))
        .unwrap_or_else(|| panic!("no `{key}` in:\n{stdout}"))
        .trim()
        .to_string()
}

#[test]
fn a_fee_lookup_that_finds_nothing_does_not_stop_the_upload() {
    let (ok, stdout, stderr, _) = upload("no-meta", Chain { no_meta: true, ..Chain::default() });
    assert!(ok, "upload failed\nstdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(field(&stdout, "sealed_hash"), field(&stdout, "client_hash"));
    // InitBuffer, three Writes and Seal all landed, none with a known fee.
    assert_eq!(field(&stdout, "transactions_sent"), "5");
    assert_eq!(field(&stdout, "fee_unknown_txs"), "5");
    assert_eq!(field(&stdout, "total_fee_lamports"), "0");
}

#[test]
fn the_buffer_address_is_printed_before_the_first_write() {
    let (ok, stdout, stderr, chain) = upload("refused", Chain { refuse_writes: true, ..Chain::default() });
    assert!(!ok, "a refused Write must fail the upload\nstdout:\n{stdout}");
    let buffer = bs58::encode(chain.lock().unwrap().buffer.as_ref().expect("InitBuffer landed").0).into_string();
    assert_eq!(field(&stdout, "buffer"), buffer, "stderr:\n{stderr}");
    assert!(stderr.contains("aten-cli resume") && stderr.contains(&format!("--buffer {buffer}")), "stderr:\n{stderr}");
}

#[test]
fn writes_whose_status_was_lost_are_not_sent_again() {
    let (ok, stdout, stderr, chain) = upload("lost-status", Chain { lose_write_statuses: true, ..Chain::default() });
    assert!(ok, "upload failed\nstdout:\n{stdout}\nstderr:\n{stderr}");
    assert_eq!(chain.lock().unwrap().write_sends, 3, "every Write landed the first time\nstderr:\n{stderr}");
    assert_eq!(field(&stdout, "transactions_sent"), "5");
    // The three Writes were found in the buffer, not by status, so their fee is not known.
    assert_eq!(field(&stdout, "fee_unknown_txs"), "3");
    assert_eq!(field(&stdout, "total_fee_lamports"), "10000");
}
