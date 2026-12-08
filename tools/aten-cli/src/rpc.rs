//! Minimal blocking Solana JSON-RPC client over `ureq`.
//!
//! Covers only the RPC methods needed by `aten-cli`:
//! `getMinimumBalanceForRentExemption`, `getLatestBlockhash`, `getBlockHeight`,
//! `getAccountInfo`, `sendTransaction`, `getSignatureStatuses`, and `getTransaction`.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use solana_address::Address;
use solana_hash::Hash;
use solana_transaction::Transaction;

use crate::wire::{custom_error_name, encode_legacy_tx};

/// Parsed account returned by `getAccountInfo`.
#[derive(Clone, Debug)]
pub struct RpcAccount {
    pub lamports: u64,
    pub owner: Address,
    pub data: Vec<u8>,
}

/// Metadata extracted from a confirmed transaction (`getTransaction`).
#[derive(Clone, Debug, Default)]
pub struct ConfirmedTx {
    pub signature: String,
    /// `None` when the RPC had no record of the transaction to read its fee from.
    pub fee: Option<u64>,
    pub compute_units: Option<u64>,
    pub logs: Vec<String>,
}

/// Structured transaction failure (from either RPC preflight or on-chain execution).
#[derive(Clone, Debug)]
pub struct TxFailure {
    pub custom_code: Option<u32>,
    pub summary: String,
    pub logs: Vec<String>,
    /// True if the blockhash expired or confirmation timed out without landing.
    pub expired_or_dropped: bool,
}

impl TxFailure {
    pub fn format_human(&self) -> String {
        if let Some(code) = self.custom_code {
            format!("Custom({code}) ({}): {}", custom_error_name(code), self.summary)
        } else {
            self.summary.clone()
        }
    }
}

pub struct RpcClient {
    url: String,
    agent: ureq::Agent,
    next_id: AtomicU64,
    /// HTTP requests made, by method, counting each retry after a 429.
    requests: Mutex<BTreeMap<String, u64>>,
}

impl RpcClient {
    pub fn new(url: String) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(30))
            .build();
        Self {
            url,
            agent,
            next_id: AtomicU64::new(1),
            requests: Mutex::new(BTreeMap::new()),
        }
    }

    /// HTTP requests made so far, by method.
    pub fn request_counts(&self) -> BTreeMap<String, u64> {
        self.requests.lock().unwrap().clone()
    }

    fn call_raw(&self, method: &str, params: Value) -> Result<Value, String> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        // A public RPC answers 429 when it is rate limiting. Wait and ask again: a request refused
        // this way was not processed, and a resent transaction is deduplicated by its signature.
        let mut waits = 0u64;
        let resp = loop {
            *self.requests.lock().unwrap().entry(method.to_string()).or_default() += 1;
            match self.agent.post(&self.url).send_json(&body) {
                Err(ureq::Error::Status(429, _)) if waits < 20 => {
                    waits += 1;
                    thread::sleep(Duration::from_millis(500 * waits));
                }
                r => break r.map_err(|e| format!("RPC {method} HTTP error: {e}"))?,
            }
        };
        let val: Value = resp
            .into_json()
            .map_err(|e| format!("RPC {method} JSON decode error: {e}"))?;
        Ok(val)
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let val = self.call_raw(method, params)?;
        if let Some(err) = val.get("error") {
            return Err(format!("RPC {method} error: {err}"));
        }
        val.get("result")
            .cloned()
            .ok_or_else(|| format!("RPC {method} missing result field"))
    }

    pub fn get_minimum_balance_for_rent_exemption(&self, data_len: usize) -> Result<u64, String> {
        let res = self.call(
            "getMinimumBalanceForRentExemption",
            json!([data_len, { "commitment": "confirmed" }]),
        )?;
        res.as_u64()
            .ok_or_else(|| format!("unexpected rent response: {res}"))
    }

    pub fn get_latest_blockhash(&self) -> Result<(Hash, u64), String> {
        let res = self.call(
            "getLatestBlockhash",
            json!([{ "commitment": "confirmed" }]),
        )?;
        let value = res
            .get("value")
            .ok_or_else(|| format!("getLatestBlockhash missing value: {res}"))?;
        let bh_str = value
            .get("blockhash")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("getLatestBlockhash missing blockhash: {res}"))?;
        let last_valid = value
            .get("lastValidBlockHeight")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("getLatestBlockhash missing lastValidBlockHeight: {res}"))?;
        let bh_bytes = bs58::decode(bh_str)
            .into_vec()
            .map_err(|e| format!("invalid base58 blockhash {bh_str}: {e}"))?;
        let arr: [u8; 32] = bh_bytes
            .try_into()
            .map_err(|_| format!("blockhash {bh_str} is not 32 bytes"))?;
        Ok((Hash::new_from_array(arr), last_valid))
    }

    pub fn get_block_height(&self) -> Result<u64, String> {
        let res = self.call("getBlockHeight", json!([{ "commitment": "confirmed" }]))?;
        res.as_u64()
            .ok_or_else(|| format!("unexpected getBlockHeight response: {res}"))
    }

    pub fn get_account_info(&self, address: &Address) -> Result<Option<RpcAccount>, String> {
        let addr_str = bs58::encode(address.as_array()).into_string();
        let res = self.call(
            "getAccountInfo",
            json!([addr_str, { "encoding": "base64", "commitment": "confirmed" }]),
        )?;
        let Some(value) = res.get("value") else {
            return Err(format!("getAccountInfo missing value: {res}"));
        };
        if value.is_null() {
            return Ok(None);
        }
        let lamports = value
            .get("lamports")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| format!("getAccountInfo missing lamports: {value}"))?;
        let owner_str = value
            .get("owner")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("getAccountInfo missing owner: {value}"))?;
        let owner = parse_address(owner_str)?;
        let data_b64 = value
            .get("data")
            .and_then(|d| d.as_array())
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("getAccountInfo missing base64 data: {value}"))?;
        let data = BASE64
            .decode(data_b64)
            .map_err(|e| format!("base64 decode account data failed: {e}"))?;
        Ok(Some(RpcAccount {
            lamports,
            owner,
            data,
        }))
    }

    /// Sends a signed legacy transaction once, with preflight, and returns its signature.
    /// `rpc_resends` lets the RPC node resend it until its blockhash expires; without it the
    /// caller rebroadcasts.
    pub fn send_transaction(&self, tx: &Transaction, rpc_resends: bool) -> Result<String, TxFailure> {
        let b64 = BASE64.encode(encode_legacy_tx(tx));
        let mut config = json!({
            "encoding": "base64",
            "skipPreflight": false,
            "preflightCommitment": "confirmed",
        });
        if !rpc_resends {
            config["maxRetries"] = json!(0);
        }
        let resp = self
            .call_raw("sendTransaction", json!([b64, config]))
            .map_err(|e| TxFailure {
                custom_code: None,
                summary: e,
                logs: Vec::new(),
                expired_or_dropped: true,
            })?;

        if let Some(err_obj) = resp.get("error") {
            let msg = err_obj
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("RPC sendTransaction error")
                .to_string();
            let data = err_obj.get("data");
            let err_val = data.and_then(|d| d.get("err"));
            let custom_code = err_val.and_then(extract_custom_code);
            let logs = data
                .and_then(|d| d.get("logs"))
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|s| s.as_str().map(ToString::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let expired = msg.contains("Blockhash not found")
                || err_val.is_some_and(|e| e == "BlockhashNotFound");
            return Err(TxFailure {
                custom_code,
                summary: match err_val {
                    Some(ev) => format!("{msg}: {ev}"),
                    None => msg,
                },
                logs,
                expired_or_dropped: expired,
            });
        }

        resp.get("result")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(|| TxFailure {
                custom_code: None,
                summary: format!("sendTransaction missing signature: {resp}"),
                logs: Vec::new(),
                expired_or_dropped: true,
            })
    }

    /// Statuses of up to 256 signatures in one request: `null` for one the node has not seen.
    pub fn get_signature_statuses(&self, sigs: &[&str]) -> Result<Vec<Value>, String> {
        let res = self.call(
            "getSignatureStatuses",
            json!([sigs, { "searchTransactionHistory": false }]),
        )?;
        let statuses = res
            .get("value")
            .and_then(|v| v.as_array())
            .filter(|a| a.len() == sigs.len())
            .ok_or_else(|| format!("getSignatureStatuses: not one status per signature: {res}"))?;
        Ok(statuses.clone())
    }

    /// Sends a signed legacy transaction and polls until it reaches `confirmed` or `finalized`,
    /// or until its blockhash expires / preflight fails.
    pub fn send_and_confirm(
        &self,
        tx: &Transaction,
        last_valid_block_height: u64,
    ) -> Result<ConfirmedTx, TxFailure> {
        let b64 = BASE64.encode(encode_legacy_tx(tx));
        let sig = self.send_transaction(tx, false)?;

        // Poll getSignatureStatuses until confirmed/finalized or blockhash expires.
        let started = Instant::now();
        let mut last_height_check = Instant::now();
        let mut last_rebroadcast = Instant::now();
        loop {
            let status_res = self.call(
                "getSignatureStatuses",
                json!([[&sig], { "searchTransactionHistory": false }]),
            );
            if let Ok(res) = status_res
                && let Some(status) = res
                    .get("value")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                && !status.is_null()
            {
                if let Some(err_val) = status.get("err")
                    && !err_val.is_null()
                {
                    let (logs, _fee, _cu) = self.fetch_tx_meta(&sig).unwrap_or_default();
                    return Err(TxFailure {
                        custom_code: extract_custom_code(err_val),
                        summary: format!("transaction {sig} failed on chain: {err_val}"),
                        logs,
                        expired_or_dropped: false,
                    });
                }
                let conf = status
                    .get("confirmationStatus")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if conf == "confirmed" || conf == "finalized" {
                    let (logs, fee, compute_units) = self
                        .fetch_tx_meta_with_retry(&sig)
                        .map_or((Vec::new(), None, None), |(l, f, c)| (l, Some(f), c));
                    return Ok(ConfirmedTx {
                        signature: sig,
                        fee,
                        compute_units,
                        logs,
                    });
                }
            }

            if last_height_check.elapsed() >= Duration::from_secs(2) {
                last_height_check = Instant::now();
                if let Ok(h) = self.get_block_height()
                    && h > last_valid_block_height
                {
                    return Err(TxFailure {
                        custom_code: None,
                        summary: format!(
                            "transaction {sig} expired (block height {h} > {last_valid_block_height})"
                        ),
                        logs: Vec::new(),
                        expired_or_dropped: true,
                    });
                }
            }

            if started.elapsed() >= Duration::from_secs(60) {
                return Err(TxFailure {
                    custom_code: None,
                    summary: format!("transaction {sig} confirmation timed out after 60s"),
                    logs: Vec::new(),
                    expired_or_dropped: true,
                });
            }

            // Re-broadcast periodically while blockhash is still valid (safe: Solana deduplicates by signature).
            if last_rebroadcast.elapsed() >= Duration::from_secs(2) {
                last_rebroadcast = Instant::now();
                let _ = self.call_raw(
                    "sendTransaction",
                    json!([
                        &b64,
                        {
                            "encoding": "base64",
                            "skipPreflight": true,
                            "maxRetries": 0
                        }
                    ]),
                );
            }

            thread::sleep(Duration::from_millis(250));
        }
    }

    fn fetch_tx_meta(&self, sig: &str) -> Result<(Vec<String>, u64, Option<u64>), String> {
        let res = self.call(
            "getTransaction",
            json!([
                sig,
                {
                    "encoding": "json",
                    "commitment": "confirmed",
                    "maxSupportedTransactionVersion": 0
                }
            ]),
        )?;
        if res.is_null() {
            return Err("transaction not yet indexed".into());
        }
        let meta = res
            .get("meta")
            .ok_or_else(|| "getTransaction missing meta".to_string())?;
        let fee = meta.get("fee").and_then(|v| v.as_u64()).unwrap_or(5_000);
        let cu = meta.get("computeUnitsConsumed").and_then(|v| v.as_u64());
        let logs = meta
            .get("logMessages")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|s| s.as_str().map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Ok((logs, fee, cu))
    }

    pub fn fetch_tx_meta_with_retry(&self, sig: &str) -> Result<(Vec<String>, u64, Option<u64>), String> {
        for _ in 0..10 {
            if let Ok(meta) = self.fetch_tx_meta(sig) {
                return Ok(meta);
            }
            thread::sleep(Duration::from_millis(150));
        }
        self.fetch_tx_meta(sig)
    }
}

/// Extracts `Custom(code)` from a Solana JSON-RPC `TransactionError` object, e.g.
/// `{"InstructionError": [2, {"Custom": 4}]}`.
pub fn extract_custom_code(err: &Value) -> Option<u32> {
    let arr = err.get("InstructionError")?.as_array()?;
    let ix_err = arr.get(1)?;
    let code = ix_err.get("Custom")?.as_u64()?;
    u32::try_from(code).ok()
}

/// Parses a base58 Solana address string into an [`Address`].
pub fn parse_address(s: &str) -> Result<Address, String> {
    let bytes = bs58::decode(s)
        .into_vec()
        .map_err(|e| format!("invalid base58 address `{s}`: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("address `{s}` is not 32 bytes"))?;
    Ok(Address::new_from_array(arr))
}

/// Formats an [`Address`] as base58.
pub fn format_address(addr: &Address) -> String {
    bs58::encode(addr.as_array()).into_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_429_answer_is_retried() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = thread::spawn(move || {
            for answer in [
                "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 38\r\nConnection: close\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":7654}",
            ] {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                stream.write_all(answer.as_bytes()).unwrap();
            }
        });
        let rpc = RpcClient::new(url);
        assert_eq!(rpc.get_block_height(), Ok(7654));
        assert_eq!(rpc.request_counts(), BTreeMap::from([("getBlockHeight".to_string(), 2)]));
        server.join().unwrap();
    }

    #[test]
    fn extract_custom_code_parses_solana_json_error() {
        let e = json!({"InstructionError": [2, {"Custom": 4}]});
        assert_eq!(extract_custom_code(&e), Some(4));

        let e310 = json!({"InstructionError": [2, {"Custom": 310}]});
        assert_eq!(extract_custom_code(&e310), Some(310));

        let non_custom = json!({"InstructionError": [0, "InvalidInstructionData"]});
        assert_eq!(extract_custom_code(&non_custom), None);
    }
}
