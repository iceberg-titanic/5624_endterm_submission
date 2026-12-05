//! Test-only export of a reviewed execution for an independent client (see `scripts/geth_replay.py`).
//!
//! Active only when `REPLAY_EXPORT_DIR` is set. Writes, per case, the exact pre-state (`alloc.json`),
//! the block environment (`env.json`), the transaction (`txs.json` with a public fixture key, or
//! `txs.rlp.json` for already signed bytes) and what this crawler computed (`crawler.json`).
use super::*;
use std::path::Path;

pub(crate) enum Tx<'a> {
    /// Signed bytes, replayed as they are.
    Raw(&'a [u8]),
    /// A draft signed by `t8n` with this public fixture key, so the gas limit can be varied for estimates.
    Keyed { draft: &'a alloy_consensus::TxEip1559, secret: &'a str },
}

pub(crate) struct Expected {
    pub status: u8,
    pub gas_used: u64,
    pub estimate: Option<u64>,
    /// Post-state balances this crawler computed.
    pub balances: Vec<(Address, U256)>,
    /// Post-state storage values this crawler computed.
    pub slots: Vec<(Address, U256, U256)>,
}

fn quantity(value: U256) -> String {
    format!("{value:#x}")
}

pub(crate) fn directory() -> Option<std::path::PathBuf> {
    std::env::var("REPLAY_EXPORT_DIR").ok().map(Into::into)
}

pub(crate) fn export(
    dir: &Path,
    name: &str,
    state: &super::operations::PreparedState,
    header: &Header,
    tx: Tx<'_>,
    expected: &Expected,
) {
    let hex = |value: &[u8]| format!("0x{}", hex::encode(value));
    let mut alloc = serde_json::Map::new();
    for (address, account) in &state.accounts {
        let Some(account) = account else { continue };
        let mut storage = serde_json::Map::new();
        for ((owner, slot), value) in &state.storage {
            if owner == address {
                storage.insert(format!("0x{slot:064x}"), json!(format!("0x{value:064x}")));
            }
        }
        alloc.insert(
            format!("{address:#x}"),
            json!({"balance": quantity(account.balance), "nonce": format!("{:#x}", account.nonce),
                "code": hex(account.code.as_ref().map_or(&[][..], |code| code.original_byte_slice())),
                "storage": storage}),
        );
    }
    let env = json!({
        "currentCoinbase": format!("{:#x}", header.beneficiary),
        "currentGasLimit": format!("{:#x}", header.gas_limit),
        "currentNumber": format!("{:#x}", header.number),
        "currentTimestamp": format!("{:#x}", header.timestamp),
        "currentBaseFee": format!("{:#x}", header.base_fee_per_gas.unwrap_or_default()),
        "currentRandom": format!("{:#x}", header.mix_hash),
        "parentBeaconBlockRoot": format!("{:#x}", header.parent_beacon_block_root.unwrap_or_default()),
        "currentExcessBlobGas": format!("{:#x}", header.excess_blob_gas.unwrap_or_default()),
        "parentTimestamp": format!("{:#x}", header.timestamp.saturating_sub(12)),
        "blockHashes": {},
    });
    let out = dir.join(name);
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("alloc.json"), serde_json::to_vec_pretty(&alloc).unwrap()).unwrap();
    std::fs::write(out.join("env.json"), serde_json::to_vec_pretty(&env).unwrap()).unwrap();
    match tx {
        Tx::Raw(raw) => std::fs::write(out.join("txs.rlp.json"), serde_json::to_vec(&json!(hex(raw))).unwrap()).unwrap(),
        Tx::Keyed { draft, secret } => {
            let tx = json!([{
                "type": "0x2", "chainId": format!("{:#x}", draft.chain_id), "nonce": format!("{:#x}", draft.nonce),
                "gas": format!("{:#x}", draft.gas_limit), "maxFeePerGas": format!("{:#x}", draft.max_fee_per_gas),
                "maxPriorityFeePerGas": format!("{:#x}", draft.max_priority_fee_per_gas),
                "to": draft.to.to().map(|to| format!("{to:#x}")), "value": quantity(draft.value),
                "input": hex(&draft.input), "accessList": [], "secretKey": secret,
            }]);
            std::fs::write(out.join("txs.json"), tx.to_string()).unwrap();
        }
    }
    let balances: serde_json::Map<String, serde_json::Value> =
        expected.balances.iter().map(|(a, v)| (format!("{a:#x}"), json!(quantity(*v)))).collect();
    let slots: serde_json::Map<String, serde_json::Value> = expected
        .slots
        .iter()
        .map(|(a, slot, v)| (format!("{a:#x}:{slot:#x}"), json!(format!("0x{v:064x}"))))
        .collect();
    let result = json!({"status": expected.status, "gasUsed": expected.gas_used, "estimate": expected.estimate,
        "balances": balances, "slots": slots});
    std::fs::write(out.join("crawler.json"), result.to_string()).unwrap();
}
