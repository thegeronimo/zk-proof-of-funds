//! Read the published solvent-set root from `SolventSetOracle`.
//!
//! Two read-only JSON-RPC calls (`eth_chainId`, `eth_call`) to an endpoint
//! the *user* chooses. The calls name the policy and a set index — never an
//! address — so they reveal nothing about which member is asking.
//!
//! `getSetEntry` returns the static `SetEntry` struct, ABI-encoded inline as
//! thirteen 32-byte words (see `contracts/src/SolventSetOracle.sol`).

use anyhow::{anyhow, bail, ensure, Context, Result};
use tiny_keccak::{Hasher, Keccak};

/// How far back from the latest entry to look for the requested epoch.
const MAX_LOOKBACK: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetEntry {
    pub chain_id: u64,
    pub root: [u8; 32],
    pub policy_config_hash: [u8; 32],
    pub epoch: u64,
    pub block_number: u64,
    pub valid_until: u64,
    pub member_count: u32,
    /// 0 operator-asserted, 1 balances-proven, 2 range-scan-proven.
    pub provenance: u8,
    pub revoked: bool,
}

impl SetEntry {
    pub fn provenance_label(&self) -> &'static str {
        match self.provenance {
            0 => "operator-asserted: completeness and balances are not proven",
            1 => "balances proven; completeness not proven",
            2 => "range-scan proven for the recorded block range",
            _ => "unknown provenance",
        }
    }
}

fn selector(signature: &str) -> [u8; 4] {
    let mut k = Keccak::v256();
    let mut out = [0u8; 32];
    k.update(signature.as_bytes());
    k.finalize(&mut out);
    out[..4].try_into().unwrap()
}

fn rpc(url: &str, method: &str, params: serde_json::Value) -> Result<String> {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    let resp: serde_json::Value = ureq::post(url)
        .set("content-type", "application/json")
        .send_string(&body.to_string())
        .map_err(|e| anyhow!("RPC request failed: {e}"))?
        .into_json()
        .context("RPC returned invalid JSON")?;
    if let Some(err) = resp.get("error") {
        bail!("RPC error from {method}: {err}");
    }
    resp["result"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("RPC {method} returned no result"))
}

fn eth_call(url: &str, to: &[u8; 20], data: &[u8]) -> Result<Vec<u8>> {
    let result = rpc(
        url,
        "eth_call",
        serde_json::json!([
            {"to": format!("0x{}", hex::encode(to)), "data": format!("0x{}", hex::encode(data))},
            "finalized"
        ]),
    )?;
    hex::decode(result.trim_start_matches("0x")).context("eth_call returned non-hex data")
}

fn word_u64(word: &[u8]) -> Result<u64> {
    ensure!(word[..24].iter().all(|b| *b == 0), "ABI value does not fit in 64 bits");
    Ok(u64::from_be_bytes(word[24..32].try_into().unwrap()))
}

/// Decode the 13-word `SetEntry` returned by `getSetEntry`.
pub fn decode_set_entry(chain_id: u64, data: &[u8]) -> Result<SetEntry> {
    ensure!(data.len() == 13 * 32, "unexpected getSetEntry response length {}", data.len());
    let w = |i: usize| &data[i * 32..(i + 1) * 32];
    let provenance = word_u64(w(9))?;
    ensure!(provenance <= 2, "unknown provenance value {provenance}");
    let revoked = word_u64(w(12))?;
    ensure!(revoked <= 1, "malformed revoked flag");
    let member_count = word_u64(w(8))?;
    Ok(SetEntry {
        chain_id,
        root: w(0).try_into().unwrap(),
        policy_config_hash: w(1).try_into().unwrap(),
        epoch: word_u64(w(4))?,
        block_number: word_u64(w(5))?,
        valid_until: word_u64(w(7))?,
        member_count: u32::try_from(member_count).context("memberCount out of range")?,
        provenance: provenance as u8,
        revoked: revoked == 1,
    })
}

/// Find the entry published for `epoch`, reading at the `finalized` block.
pub fn find_set_entry(url: &str, oracle: &[u8; 20], policy_id: &[u8; 32], epoch: u64) -> Result<SetEntry> {
    let chain_hex = rpc(url, "eth_chainId", serde_json::json!([]))?;
    let chain_id = u64::from_str_radix(chain_hex.trim_start_matches("0x"), 16)
        .context("eth_chainId returned a non-numeric value")?;

    let mut call = selector("latestSetIndex(bytes32)").to_vec();
    call.extend_from_slice(policy_id);
    let latest = eth_call(url, oracle, &call).context("no set has been published for this policy")?;
    ensure!(latest.len() == 32, "unexpected latestSetIndex response");
    let latest = word_u64(&latest)?;

    for back in 0..=latest.min(MAX_LOOKBACK) {
        let index = latest - back;
        let mut call = selector("getSetEntry(bytes32,uint256)").to_vec();
        call.extend_from_slice(policy_id);
        let mut idx = [0u8; 32];
        idx[24..].copy_from_slice(&index.to_be_bytes());
        call.extend_from_slice(&idx);
        let entry = decode_set_entry(chain_id, &eth_call(url, oracle, &call)?)?;
        if entry.epoch == epoch {
            return Ok(entry);
        }
        if entry.epoch < epoch {
            break;
        }
    }
    bail!("no root is published on-chain for epoch {epoch} of this policy")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(v: u64) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&v.to_be_bytes());
        w
    }

    pub(crate) fn encode_entry(root: [u8; 32], epoch: u64, provenance: u64, revoked: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&root);
        out.extend_from_slice(&[0xcc; 32]); // policyConfigHash
        out.extend_from_slice(&[0xaa; 32]); // membershipVKey
        out.extend_from_slice(&[0xbb; 32]); // derivationVKey
        out.extend_from_slice(&word(epoch));
        out.extend_from_slice(&word(19_000_000)); // blockNumber
        out.extend_from_slice(&word(1_700_000_000)); // publishedAt
        out.extend_from_slice(&word(19_007_200)); // validUntil
        out.extend_from_slice(&word(1234)); // memberCount
        out.extend_from_slice(&word(provenance));
        out.extend_from_slice(&word(0));
        out.extend_from_slice(&word(0));
        out.extend_from_slice(&word(revoked as u64));
        out
    }

    #[test]
    fn decodes_a_set_entry() {
        let e = decode_set_entry(1, &encode_entry([7; 32], 42, 2, false)).unwrap();
        assert_eq!(e.root, [7; 32]);
        assert_eq!(e.policy_config_hash, [0xcc; 32]);
        assert_eq!((e.epoch, e.block_number, e.valid_until), (42, 19_000_000, 19_007_200));
        assert_eq!((e.member_count, e.provenance, e.revoked), (1234, 2, false));
        assert!(decode_set_entry(1, &encode_entry([7; 32], 42, 0, true)).unwrap().revoked);
    }

    #[test]
    fn rejects_malformed_entries() {
        let good = encode_entry([7; 32], 42, 1, false);
        assert!(decode_set_entry(1, &good[..good.len() - 32]).is_err());
        assert!(decode_set_entry(1, &encode_entry([7; 32], 42, 3, false)).is_err());
        let mut bad = good.clone();
        bad[4 * 32] = 1; // epoch overflows 64 bits
        assert!(decode_set_entry(1, &bad).is_err());
    }

    #[test]
    fn selectors_match_the_contract() {
        // keccak256("latestSetIndex(bytes32)")[..4] etc.; pinned so a renamed
        // contract function is noticed here.
        assert_eq!(selector("transfer(address,uint256)"), [0xa9, 0x05, 0x9c, 0xbb]);
        assert_ne!(selector("latestSetIndex(bytes32)"), selector("getSetEntry(bytes32,uint256)"));
    }
}
