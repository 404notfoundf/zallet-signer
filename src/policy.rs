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
        pczt.ironwood().actions().is_empty(),
        "Ironwood actions are not supported"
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

    let net_fee = calculate_fee(input_total, output_total, *pczt.sapling().value_sum())
        .context("transaction value balance overflow")?;
    ensure!(net_fee >= 0, "outputs exceed inputs");
    ensure!(
        net_fee <= policy.max_fee_zat as i128,
        "fee exceeds policy maximum"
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
