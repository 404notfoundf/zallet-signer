use anyhow::{Context, Result, ensure};
use pczt::Pczt;
use ripemd::Ripemd160;
use sapling_crypto::PaymentAddress;
use secp256k1::{PublicKey, SecretKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zcash_address::{
    ConversionError, TryFromAddress, ZcashAddress, unified,
    unified::{Container, Receiver},
};
use zcash_protocol::consensus::NetworkType;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    tx_version: u32,
    consensus_branch_id: u32,
    expiry_height: u32,
    inputs: Vec<ExpectedInput>,
    outputs: Vec<ExpectedOutput>,
    #[serde(default)]
    sapling_outputs: Vec<ExpectedSaplingOutput>,
    #[serde(default)]
    ironwood_outputs: Vec<ExpectedIronwoodOutput>,
    max_fee_zat: u64,
}

impl Policy {
    pub(crate) fn input_count(&self) -> usize {
        self.inputs.len()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedInput {
    /// Bytes as encoded in the PCZT, emitted by this tool's `inspect` command.
    prevout_txid_raw_hex: String,
    prevout_index: u32,
    value_zat: u64,
    script_pubkey_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedOutput {
    value_zat: u64,
    script_pubkey_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedSaplingOutput {
    value_zat: u64,
    recipient_hex: String,
    user_address: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExpectedIronwoodOutput {
    value_zat: u64,
    recipient_hex: String,
    user_address: String,
}

pub(crate) fn validate_policy(pczt: &Pczt, policy: &Policy, secret_key: &SecretKey) -> Result<()> {
    ensure!(
        pczt.sapling().spends().is_empty(),
        "Sapling inputs are not supported"
    );
    ensure!(
        pczt.orchard().actions().is_empty(),
        "Orchard actions are not supported"
    );
    ensure!(
        !policy.inputs.is_empty(),
        "policy must authorize at least one input"
    );
    ensure!(
        !policy.outputs.is_empty(),
        "policy must authorize at least one output"
    );
    ensure!(
        pczt.transparent().inputs().len() == policy.inputs.len(),
        "transparent input count does not match policy"
    );
    ensure!(
        pczt.transparent().outputs().len() == policy.outputs.len(),
        "transparent output count does not match policy"
    );
    ensure!(
        pczt.sapling().outputs().len() == policy.sapling_outputs.len(),
        "Sapling output count does not match policy"
    );
    if !pczt.sapling().outputs().is_empty() {
        verify_sapling_outputs(pczt)?;
    }
    let ironwood_value_sum = verify_ironwood_outputs(pczt, &policy.ironwood_outputs)?;
    ensure!(
        *pczt.global().tx_version() == policy.tx_version,
        "transaction version does not match policy"
    );
    ensure!(
        *pczt.global().consensus_branch_id() == policy.consensus_branch_id,
        "consensus branch ID does not match policy"
    );
    ensure!(
        *pczt.global().expiry_height() == policy.expiry_height,
        "expiry height does not match policy"
    );

    let expected_key_script = p2pkh_script(secret_key);
    let mut input_total = 0u128;
    for (index, (input, expected)) in pczt
        .transparent()
        .inputs()
        .iter()
        .zip(&policy.inputs)
        .enumerate()
    {
        let txid = hex::decode(&expected.prevout_txid_raw_hex)
            .with_context(|| format!("policy input {index} has invalid txid hex"))?;
        let script = hex::decode(&expected.script_pubkey_hex)
            .with_context(|| format!("policy input {index} has invalid script hex"))?;
        ensure!(
            txid.len() == 32,
            "policy input {index} txid must be 32 bytes"
        );
        ensure!(
            input.prevout_txid().as_slice() == txid,
            "input {index} outpoint txid does not match policy"
        );
        ensure!(
            *input.prevout_index() == expected.prevout_index,
            "input {index} outpoint index does not match policy"
        );
        ensure!(
            *input.value() == expected.value_zat,
            "input {index} value does not match policy"
        );
        ensure!(
            input.script_pubkey().as_slice() == script,
            "input {index} script does not match policy"
        );
        ensure!(
            input.script_pubkey().as_slice() == expected_key_script,
            "input {index} is not a P2PKH output controlled by this PEM key"
        );
        input_total = input_total
            .checked_add(*input.value() as u128)
            .context("input value sum overflow")?;
    }

    let mut output_total = 0u128;
    for (index, (output, expected)) in pczt
        .transparent()
        .outputs()
        .iter()
        .zip(&policy.outputs)
        .enumerate()
    {
        let script = hex::decode(&expected.script_pubkey_hex)
            .with_context(|| format!("policy output {index} has invalid script hex"))?;
        ensure!(
            *output.value() == expected.value_zat,
            "output {index} amount does not match policy"
        );
        ensure!(
            output.script_pubkey().as_slice() == script,
            "output {index} script does not match policy"
        );
        output_total = output_total
            .checked_add(*output.value() as u128)
            .context("output value sum overflow")?;
    }

    let sapling_output_total =
        pczt.sapling()
            .outputs()
            .iter()
            .try_fold(0i128, |total, output| {
                let value = output
                    .value()
                    .as_ref()
                    .copied()
                    .context("Sapling output value is missing")?;
                total
                    .checked_add(i128::from(value))
                    .context("Sapling output total overflow")
            })?;
    ensure!(
        *pczt.sapling().value_sum() == -sapling_output_total,
        "Sapling value_sum does not match the Sapling output values"
    );

    let shielded_value_sum = pczt
        .sapling()
        .value_sum()
        .checked_add(ironwood_value_sum)
        .context("shielded value sum overflow")?;
    let net_fee = calculate_fee(input_total, output_total, shielded_value_sum)
        .context("transaction value balance overflow")?;
    ensure!(net_fee >= 0, "outputs exceed inputs");
    ensure!(
        net_fee <= policy.max_fee_zat as i128,
        "fee exceeds policy maximum"
    );
    let zip317_fee = calculate_zip317_fee(pczt)
        .context("cannot calculate ZIP-317 fee for unsupported transparent input script")?;
    ensure!(
        net_fee == i128::from(zip317_fee.fee_zat),
        "fee does not match the ZIP-317 fee for this transaction"
    );

    for (index, (output, expected)) in pczt
        .sapling()
        .outputs()
        .iter()
        .zip(&policy.sapling_outputs)
        .enumerate()
    {
        let recipient = hex::decode(&expected.recipient_hex)
            .with_context(|| format!("policy Sapling output {index} has invalid recipient hex"))?;
        let recipient: [u8; 43] = recipient
            .as_slice()
            .try_into()
            .with_context(|| format!("policy Sapling output {index} recipient must be 43 bytes"))?;
        ensure!(
            output.value().as_ref() == Some(&expected.value_zat),
            "Sapling output {index} amount does not match policy"
        );
        ensure!(
            output.recipient().as_ref() == Some(&recipient),
            "Sapling output {index} recipient does not match policy"
        );
        ensure!(
            output.user_address().as_deref() == expected.user_address.as_deref(),
            "Sapling output {index} address does not match policy"
        );
        if let Some(address) = &expected.user_address {
            ensure_address_contains_sapling(address, &recipient).with_context(|| {
                format!(
                    "policy Sapling output {index} address is invalid or does not contain the authorized receiver"
                )
            })?;
        } else {
            ensure!(
                expected.value_zat == 0,
                "Sapling output {index} with nonzero value requires an authorized address"
            );
        }
    }
    Ok(())
}

pub(crate) fn calculate_fee(
    input_total: u128,
    transparent_output_total: u128,
    sapling_value_sum: i128,
) -> Option<i128> {
    i128::try_from(input_total)
        .ok()?
        .checked_sub(i128::try_from(transparent_output_total).ok()?)?
        .checked_add(sapling_value_sum)
}

#[derive(Clone, Copy)]
pub(crate) struct Zip317Fee {
    pub(crate) transparent_actions: usize,
    pub(crate) logical_actions: usize,
    pub(crate) fee_zat: u64,
}

pub(crate) fn calculate_zip317_fee(pczt: &Pczt) -> Option<Zip317Fee> {
    const MARGINAL_FEE_ZAT: u64 = 5_000;
    const GRACE_ACTIONS: usize = 2;
    const P2PKH_INPUT_SIZE: usize = 150;
    const P2PKH_OUTPUT_SIZE: usize = 34;

    let inputs = pczt.transparent().inputs();
    if inputs
        .iter()
        .any(|input| !is_p2pkh_script(input.script_pubkey()))
    {
        return None;
    }
    let transparent_input_size = inputs.len().checked_mul(P2PKH_INPUT_SIZE)?;
    let transparent_output_size =
        pczt.transparent()
            .outputs()
            .iter()
            .try_fold(0usize, |total, output| {
                let script_len = output.script_pubkey().len();
                total
                    .checked_add(8)?
                    .checked_add(compact_size_len(script_len))?
                    .checked_add(script_len)
            })?;
    let transparent_actions = (transparent_input_size.div_ceil(P2PKH_INPUT_SIZE))
        .max(transparent_output_size.div_ceil(P2PKH_OUTPUT_SIZE));
    let sapling_actions = pczt
        .sapling()
        .spends()
        .len()
        .max(pczt.sapling().outputs().len());
    let logical_actions = transparent_actions
        .checked_add(sapling_actions)?
        .checked_add(pczt.orchard().actions().len())?
        .checked_add(pczt.ironwood().actions().len())?;
    let fee_zat = u64::try_from(logical_actions.max(GRACE_ACTIONS))
        .ok()?
        .checked_mul(MARGINAL_FEE_ZAT)?;

    Some(Zip317Fee {
        transparent_actions,
        logical_actions,
        fee_zat,
    })
}

fn is_p2pkh_script(script: &[u8]) -> bool {
    script.len() == 25 && script[..3] == [0x76, 0xa9, 0x14] && script[23..] == [0x88, 0xac]
}

fn compact_size_len(value: usize) -> usize {
    match value {
        0..=252 => 1,
        253..=65_535 => 3,
        65_536..=4_294_967_295 => 5,
        _ => 9,
    }
}

fn verify_sapling_outputs(pczt: &Pczt) -> Result<()> {
    pczt::roles::verifier::Verifier::new(pczt.clone())
        .with_sapling(|bundle| {
            for (index, output) in bundle.outputs().iter().enumerate() {
                if output.zkproof().is_none() {
                    return Err(pczt::roles::verifier::SaplingError::Custom(
                        anyhow::anyhow!(
                            "Sapling output {index} is missing its proof; run pczt_prove first"
                        ),
                    ));
                }
                output.verify_cv().map_err(|e| {
                    pczt::roles::verifier::SaplingError::Custom(anyhow::anyhow!(
                        "Sapling output {index} value commitment invalid: {e}"
                    ))
                })?;
                output.verify_note_commitment().map_err(|e| {
                    pczt::roles::verifier::SaplingError::Custom(anyhow::anyhow!(
                        "Sapling output {index} note commitment invalid: {e}"
                    ))
                })?;
            }
            Ok(())
        })
        .map_err(|e| anyhow::anyhow!("invalid Sapling PCZT bundle: {e:?}"))?;
    Ok(())
}

fn verify_ironwood_outputs(
    pczt: &Pczt,
    expected_outputs: &[ExpectedIronwoodOutput],
) -> Result<i128> {
    let bundle = pczt.ironwood();
    if bundle.actions().is_empty() {
        ensure!(
            expected_outputs.is_empty(),
            "policy authorizes Ironwood outputs but PCZT has no Ironwood actions"
        );
        ensure!(
            signed_value_sum(*bundle.value_sum()) == 0,
            "empty Ironwood bundle has a nonzero value sum"
        );
        return Ok(0);
    }

    ensure!(
        bundle.zkproof().is_some(),
        "Ironwood proof is missing; run pczt_prove first"
    );

    let mut action_value_sum = 0i128;
    let mut expected_index = 0usize;
    for (index, action) in bundle.actions().iter().enumerate() {
        let value = action
            .output()
            .value()
            .as_ref()
            .copied()
            .with_context(|| format!("Ironwood action {index} output value is missing"))?;
        let recipient = action
            .output()
            .recipient()
            .as_ref()
            .with_context(|| format!("Ironwood action {index} output recipient is missing"))?;
        action_value_sum = action_value_sum
            .checked_sub(i128::from(value))
            .context("Ironwood action value sum overflow")?;

        if value == 0 {
            continue;
        }

        let expected = expected_outputs.get(expected_index).with_context(|| {
            format!("Ironwood action {index} output is not authorized by policy")
        })?;
        let expected_recipient = hex::decode(&expected.recipient_hex).with_context(|| {
            format!("policy Ironwood output {expected_index} has invalid receiver hex")
        })?;
        ensure!(
            expected_recipient.as_slice() == recipient,
            "Ironwood output {expected_index} recipient does not match policy"
        );
        ensure!(
            expected.value_zat == value,
            "Ironwood output {expected_index} amount does not match policy"
        );
        ensure!(
            action.output().user_address().as_deref() == Some(expected.user_address.as_str()),
            "Ironwood output {expected_index} address does not match policy"
        );
        ensure_address_contains_orchard(&expected.user_address, recipient).with_context(|| {
            format!(
                "policy Ironwood output {expected_index} address is invalid or does not contain the authorized receiver"
            )
        })?;
        expected_index += 1;
    }

    ensure!(
        expected_index == expected_outputs.len(),
        "Ironwood output count does not match policy"
    );

    let bundle_value_sum = signed_value_sum(*bundle.value_sum());
    ensure_no_ironwood_spends(action_value_sum, bundle_value_sum)?;

    pczt::roles::verifier::Verifier::new(pczt.clone())
        .with_ironwood(|parsed| {
            for (index, action) in parsed.actions().iter().enumerate() {
                if action.spend().dummy_sk().is_some() {
                    return Err(pczt::roles::verifier::OrchardError::Custom(
                        anyhow::anyhow!("Ironwood action {index} contains a dummy spending key"),
                    ));
                }
                action.verify_cv_net().map_err(|error| {
                    pczt::roles::verifier::OrchardError::Custom(anyhow::anyhow!(
                        "Ironwood action {index} value commitment invalid: {error}"
                    ))
                })?;
                action
                    .output()
                    .verify_note_commitment(action.spend())
                    .map_err(|error| {
                        pczt::roles::verifier::OrchardError::Custom(anyhow::anyhow!(
                            "Ironwood action {index} note commitment invalid: {error}"
                        ))
                    })?;
            }
            Ok(())
        })
        .map_err(|error| anyhow::anyhow!("invalid Ironwood PCZT bundle: {error:?}"))?;

    Ok(bundle_value_sum)
}

fn ensure_no_ironwood_spends(action_net: i128, bundle_net: i128) -> Result<()> {
    // Every action value is spend minus output; equality with negative output totals proves spends sum to zero.
    ensure!(
        action_net == bundle_net,
        "Ironwood value_sum does not match the action outputs; shielded spends are unsupported"
    );
    Ok(())
}

pub(crate) fn signed_value_sum((magnitude, negative): (u64, bool)) -> i128 {
    let magnitude = i128::from(magnitude);
    if negative { -magnitude } else { magnitude }
}

struct ParsedSaplingAddress {
    network: NetworkType,
    receiver: [u8; 43],
}

impl TryFromAddress for ParsedSaplingAddress {
    type Error = anyhow::Error;

    fn try_from_sapling(
        net: NetworkType,
        data: [u8; 43],
    ) -> Result<Self, ConversionError<Self::Error>> {
        if PaymentAddress::from_bytes(&data).is_none() {
            return Err(ConversionError::User(anyhow::anyhow!(
                "invalid Sapling receiver"
            )));
        }
        Ok(Self {
            network: net,
            receiver: data,
        })
    }

    fn try_from_unified(
        net: NetworkType,
        address: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        let receiver = address
            .items()
            .into_iter()
            .find_map(|receiver| match receiver {
                Receiver::Sapling(bytes) => Some(bytes),
                _ => None,
            })
            .ok_or_else(|| {
                ConversionError::User(anyhow::anyhow!("Unified Address has no Sapling receiver"))
            })?;
        if PaymentAddress::from_bytes(&receiver).is_none() {
            return Err(ConversionError::User(anyhow::anyhow!(
                "invalid Sapling receiver"
            )));
        }
        Ok(Self {
            network: net,
            receiver,
        })
    }
}

fn ensure_address_contains_sapling(address: &str, expected: &[u8]) -> Result<()> {
    let parsed = ZcashAddress::try_from_encoded(address)?
        .convert_if_network::<ParsedSaplingAddress>(NetworkType::Regtest)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure!(
        parsed.receiver.as_slice() == expected,
        "address receiver differs from policy"
    );
    ensure!(
        parsed.network == NetworkType::Regtest,
        "address is not for regtest"
    );
    Ok(())
}

fn ensure_address_contains_orchard(address: &str, expected: &[u8]) -> Result<()> {
    let parsed = ZcashAddress::try_from_encoded(address)?
        .convert_if_network::<ParsedOrchardAddress>(NetworkType::Regtest)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    ensure!(
        parsed.receiver.as_slice() == expected,
        "address receiver differs from policy"
    );
    ensure!(
        parsed.network == NetworkType::Regtest,
        "address is not for regtest"
    );
    Ok(())
}

struct ParsedOrchardAddress {
    network: NetworkType,
    receiver: [u8; 43],
}

impl TryFromAddress for ParsedOrchardAddress {
    type Error = anyhow::Error;

    fn try_from_sapling(
        _net: NetworkType,
        _data: [u8; 43],
    ) -> Result<Self, ConversionError<Self::Error>> {
        Err(ConversionError::User(anyhow::anyhow!(
            "expected an Orchard receiver"
        )))
    }

    fn try_from_unified(
        net: NetworkType,
        address: unified::Address,
    ) -> Result<Self, ConversionError<Self::Error>> {
        let receiver = address
            .items()
            .into_iter()
            .find_map(|receiver| match receiver {
                Receiver::Orchard(bytes) => Some(bytes),
                _ => None,
            })
            .ok_or_else(|| {
                ConversionError::User(anyhow::anyhow!("Unified Address has no Orchard receiver"))
            })?;
        Ok(Self {
            network: net,
            receiver,
        })
    }
}

pub(crate) fn p2pkh_script(secret_key: &SecretKey) -> Vec<u8> {
    let public_key = PublicKey::from_secret_key(secret_key).serialize();
    let sha256 = Sha256::digest(public_key);
    let public_key_hash = Ripemd160::digest(sha256);
    let mut script = Vec::with_capacity(25);
    script.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script.extend_from_slice(&public_key_hash);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fee_includes_sapling_net_value() {
        assert_eq!(calculate_fee(1_000_000, 100_000, -890_000), Some(10_000));
        assert_eq!(calculate_fee(1_000_000, 100_000, -900_001), Some(-1));
    }

    #[test]
    fn fee_includes_ironwood_net_value() {
        assert_eq!(calculate_fee(2_045_000, 0, -2_030_000), Some(15_000));
        assert_eq!(signed_value_sum((2_030_000, true)), -2_030_000);
        assert_eq!(signed_value_sum((2_030_000, false)), 2_030_000);
    }

    #[test]
    fn ironwood_net_value_rejects_unapproved_shielded_spends() {
        assert!(ensure_no_ironwood_spends(-500_000, -500_000).is_ok());
        assert!(ensure_no_ironwood_spends(-500_000, 0).is_err());
    }

    #[test]
    fn fee_rejects_integer_overflow() {
        assert_eq!(calculate_fee(u128::MAX, 0, 0), None);
    }

    #[test]
    fn p2pkh_script_has_standard_shape() {
        let mut bytes = [0u8; 32];
        bytes[31] = 1;
        let secret_key = SecretKey::from_secret_bytes(bytes).unwrap();
        let script = p2pkh_script(&secret_key);
        assert_eq!(script.len(), 25);
        assert_eq!(&script[..3], &[0x76, 0xa9, 0x14]);
        assert_eq!(&script[23..], &[0x88, 0xac]);
    }
}
