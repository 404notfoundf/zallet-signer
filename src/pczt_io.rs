use anyhow::{Context, Result};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use pczt::Pczt;
use serde::Serialize;
use std::{fs, path::Path};

use crate::policy;

#[derive(Serialize)]
pub(crate) struct Summary {
    tx_version: u32,
    consensus_branch_id: u32,
    consensus_branch_id_hex: String,
    expiry_height: u32,
    inputs: Vec<InputSummary>,
    outputs: Vec<OutputSummary>,
    fee_zat: Option<i128>,
    zip317_fee: Option<Zip317FeeSummary>,
    sapling_spends: usize,
    sapling_outputs: Vec<SaplingOutputSummary>,
    orchard_actions: usize,
    ironwood_actions: Vec<IronwoodActionSummary>,
    ironwood_value_sum_zat: i128,
}

#[derive(Serialize)]
struct Zip317FeeSummary {
    transparent_actions: usize,
    logical_actions: usize,
    fee_zat: u64,
}

#[derive(Serialize)]
struct SaplingOutputSummary {
    value_zat: Option<u64>,
    recipient_hex: Option<String>,
    user_address: Option<String>,
}

#[derive(Serialize)]
struct IronwoodActionSummary {
    output_value_zat: Option<u64>,
    recipient_hex: Option<String>,
    user_address: Option<String>,
}

#[derive(Serialize)]
struct InputSummary {
    prevout_txid_raw_hex: String,
    prevout_index: u32,
    value_zat: u64,
    script_pubkey_hex: String,
}

#[derive(Serialize)]
struct OutputSummary {
    value_zat: u64,
    script_pubkey_hex: String,
    user_address: Option<String>,
}

pub(crate) fn read_pczt(path: &Path) -> Result<Pczt> {
    let text =
        fs::read_to_string(path).with_context(|| format!("reading PCZT {}", path.display()))?;
    let payload = extract_pczt_payload(&text)?;
    let bytes = BASE64.decode(payload).context("PCZT is not valid base64")?;
    Pczt::parse(&bytes).context("invalid or unsupported PCZT encoding")
}

fn extract_pczt_payload(text: &str) -> Result<String> {
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        let value: serde_json::Value =
            serde_json::from_str(trimmed).context("parsing Zallet RPC JSON")?;
        let payload = value
            .get("pczt")
            .and_then(serde_json::Value::as_str)
            .context("RPC JSON must contain a string field named `pczt`")?;
        return Ok(payload.to_owned());
    }
    if trimmed.starts_with('"') {
        return serde_json::from_str(trimmed).context("parsing quoted base64 PCZT string");
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn summarize(pczt: &Pczt) -> Summary {
    let inputs = pczt
        .transparent()
        .inputs()
        .iter()
        .map(|input| InputSummary {
            prevout_txid_raw_hex: hex::encode(input.prevout_txid()),
            prevout_index: *input.prevout_index(),
            value_zat: *input.value(),
            script_pubkey_hex: hex::encode(input.script_pubkey()),
        })
        .collect::<Vec<_>>();
    let outputs = pczt
        .transparent()
        .outputs()
        .iter()
        .map(|output| OutputSummary {
            value_zat: *output.value(),
            script_pubkey_hex: hex::encode(output.script_pubkey()),
            user_address: output.user_address().clone(),
        })
        .collect::<Vec<_>>();
    let input_total = inputs
        .iter()
        .map(|input| input.value_zat as u128)
        .sum::<u128>();
    let output_total = outputs
        .iter()
        .map(|output| output.value_zat as u128)
        .sum::<u128>();
    let ironwood_value_sum = policy::signed_value_sum(*pczt.ironwood().value_sum());
    let shielded_value_sum = pczt.sapling().value_sum().checked_add(ironwood_value_sum);
    let fee = shielded_value_sum
        .and_then(|value_sum| policy::calculate_fee(input_total, output_total, value_sum))
        .filter(|fee| *fee >= 0);
    let zip317_fee = policy::calculate_zip317_fee(pczt).map(|fee| Zip317FeeSummary {
        transparent_actions: fee.transparent_actions,
        logical_actions: fee.logical_actions,
        fee_zat: fee.fee_zat,
    });
    let sapling_outputs = pczt
        .sapling()
        .outputs()
        .iter()
        .map(|output| SaplingOutputSummary {
            value_zat: output.value().as_ref().copied(),
            recipient_hex: output.recipient().map(hex::encode),
            user_address: output.user_address().clone(),
        })
        .collect();
    let ironwood_actions = pczt
        .ironwood()
        .actions()
        .iter()
        .map(|action| IronwoodActionSummary {
            output_value_zat: action.output().value().as_ref().copied(),
            recipient_hex: action.output().recipient().as_ref().map(hex::encode),
            user_address: action.output().user_address().clone(),
        })
        .collect();
    let branch_id = *pczt.global().consensus_branch_id();

    Summary {
        tx_version: *pczt.global().tx_version(),
        consensus_branch_id: branch_id,
        consensus_branch_id_hex: format!("{branch_id:08x}"),
        expiry_height: *pczt.global().expiry_height(),
        inputs,
        outputs,
        fee_zat: fee,
        zip317_fee,
        sapling_spends: pczt.sapling().spends().len(),
        sapling_outputs,
        orchard_actions: pczt.orchard().actions().len(),
        ironwood_actions,
        ironwood_value_sum_zat: ironwood_value_sum,
    }
}
