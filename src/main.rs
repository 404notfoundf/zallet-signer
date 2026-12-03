use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clap::{Parser, Subcommand};
use k256::SecretKey as K256SecretKey;
use pczt::{Pczt, roles::signer::Signer};
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use ripemd::Ripemd160;
use sapling_crypto::PaymentAddress;
use secp256k1::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zcash_address::{
    ConversionError, TryFromAddress, ZcashAddress, unified,
    unified::{Container, Receiver},
};
use zcash_protocol::consensus::NetworkType;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    about = "Sign a policy-approved transparent P2PKH input in a Zallet PCZT, optionally with Sapling outputs"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print transaction-relevant fields for preparing an independent signing policy.
    Inspect {
        #[arg(long)]
        pczt: PathBuf,
    },
    /// Generate a P2PKH signing key and save its encrypted PKCS#8 PEM in a config file.
    Keygen {
        #[arg(long)]
        config: PathBuf,
    },
    /// Sign a P2PKH PCZT with optional policy-approved Sapling outputs.
    Sign {
        #[arg(long)]
        pczt: PathBuf,
        #[arg(long, conflicts_with = "config", required_unless_present = "config")]
        key: Option<PathBuf>,
        #[arg(long)]
        config: Option<PathBuf>,
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    tx_version: u32,
    consensus_branch_id: u32,
    expiry_height: u32,
    inputs: Vec<ExpectedInput>,
    outputs: Vec<ExpectedOutput>,
    #[serde(default)]
    sapling_outputs: Vec<ExpectedSaplingOutput>,
    max_fee_zat: u64,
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
    user_address: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyConfig {
    format_version: u32,
    public_key_hex: String,
    encrypted_private_key_pem: String,
}

#[derive(Serialize)]
struct Summary {
    tx_version: u32,
    consensus_branch_id: u32,
    consensus_branch_id_hex: String,
    expiry_height: u32,
    inputs: Vec<InputSummary>,
    outputs: Vec<OutputSummary>,
    fee_zat: Option<i128>,
    sapling_spends: usize,
    sapling_outputs: Vec<SaplingOutputSummary>,
    orchard_actions: usize,
    ironwood_actions: usize,
}

#[derive(Serialize)]
struct SaplingOutputSummary {
    value_zat: Option<u64>,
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

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Inspect { pczt } => {
            let pczt = read_pczt(&pczt)?;
            let summary = summarize(&pczt);
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Keygen { config } => {
            generate_key_config(&config)?;
        }
        Command::Sign {
            pczt,
            key,
            config,
            policy,
            output,
        } => {
            let pczt = read_pczt(&pczt)?;
            let policy: Policy = serde_json::from_slice(
                &fs::read(&policy)
                    .with_context(|| format!("reading policy {}", policy.display()))?,
            )
            .context("parsing signing policy JSON")?;
            let secret_key = match (key, config) {
                (Some(path), None) => read_secp256k1_key(&path)?,
                (None, Some(path)) => read_key_config(&path)?,
                _ => bail!("provide exactly one of --key or --config"),
            };
            validate_policy(&pczt, &policy, &secret_key)?;

            let mut signer = Signer::new(pczt)
                .map_err(|error| anyhow::anyhow!("PCZT is not signable: {error:?}"))?;
            for index in 0..policy.inputs.len() {
                signer
                    .sign_transparent(index, &secret_key)
                    .map_err(|error| {
                        anyhow::anyhow!("signing transparent input {index}: {error:?}")
                    })?;
            }

            let encoded = BASE64.encode(
                signer
                    .finish()
                    .serialize()
                    .map_err(|error| anyhow::anyhow!("serializing signed PCZT: {error:?}"))?,
            );
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output)
                .with_context(|| {
                    format!(
                        "creating output file {} (existing files are never overwritten)",
                        output.display()
                    )
                })?;
            file.write_all(encoded.as_bytes())?;
            file.write_all(b"\n")?;
            println!("Signed PCZT written to {}", output.display());
        }
    }
    Ok(())
}

fn read_pczt(path: &PathBuf) -> Result<Pczt> {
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

fn summarize(pczt: &Pczt) -> Summary {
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
    let fee = calculate_fee(input_total, output_total, *pczt.sapling().value_sum())
        .filter(|fee| *fee >= 0);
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
    let branch_id = *pczt.global().consensus_branch_id();

    Summary {
        tx_version: *pczt.global().tx_version(),
        consensus_branch_id: branch_id,
        consensus_branch_id_hex: format!("{branch_id:08x}"),
        expiry_height: *pczt.global().expiry_height(),
        inputs,
        outputs,
        fee_zat: fee,
        sapling_spends: pczt.sapling().spends().len(),
        sapling_outputs,
        orchard_actions: pczt.orchard().actions().len(),
        ironwood_actions: pczt.ironwood().actions().len(),
    }
}

fn validate_policy(pczt: &Pczt, policy: &Policy, secret_key: &SecretKey) -> Result<()> {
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
            output.user_address().as_deref() == Some(expected.user_address.as_str()),
            "Sapling output {index} address does not match policy"
        );
        ensure_address_contains_sapling(&expected.user_address, &recipient)
            .with_context(|| format!("policy Sapling output {index} address is invalid or does not contain the authorized receiver"))?;
    }
    Ok(())
}

fn calculate_fee(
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

fn p2pkh_script(secret_key: &SecretKey) -> Vec<u8> {
    let public_key = PublicKey::from_secret_key(secret_key).serialize();
    let sha256 = Sha256::digest(public_key);
    let public_key_hash = Ripemd160::digest(sha256);
    let mut script = Vec::with_capacity(25);
    script.extend_from_slice(&[0x76, 0xa9, 0x14]);
    script.extend_from_slice(&public_key_hash);
    script.extend_from_slice(&[0x88, 0xac]);
    script
}

fn generate_key_config(path: &PathBuf) -> Result<()> {
    let password = Zeroizing::new(rpassword::prompt_password("New key passphrase: ")?);
    ensure!(!password.is_empty(), "passphrase must not be empty");
    let confirmation = Zeroizing::new(rpassword::prompt_password("Confirm passphrase: ")?);
    ensure!(*password == *confirmation, "passphrases do not match");

    let mut rng = rand_core::OsRng;
    let key = K256SecretKey::random(&mut rng);
    let encrypted_pem = key
        .to_pkcs8_encrypted_pem(&mut rng, password.as_bytes(), LineEnding::LF)
        .context("encrypting generated private key")?;
    let secret_bytes: [u8; 32] = key.to_bytes().into();
    let secret_key =
        SecretKey::from_secret_bytes(secret_bytes).context("converting generated secp256k1 key")?;
    let public_key = PublicKey::from_secret_key(&secret_key).serialize();
    let config = KeyConfig {
        format_version: 1,
        public_key_hex: hex::encode(public_key),
        encrypted_private_key_pem: encrypted_pem.to_string(),
    };

    let encoded = serde_json::to_vec_pretty(&config)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| {
            format!(
                "creating config {} (existing files are never overwritten)",
                path.display()
            )
        })?;
    file.write_all(&encoded)?;
    file.write_all(b"\n")?;

    println!("Encrypted key config written to {}", path.display());
    println!("public_key_hex: {}", config.public_key_hex);
    println!(
        "p2pkh_script_pubkey_hex: {}",
        hex::encode(p2pkh_script(&secret_key))
    );
    println!(
        "Import public_key_hex into Zallet with z_importaddress; keep the private key in this signer config."
    );
    Ok(())
}

fn read_key_config(path: &PathBuf) -> Result<SecretKey> {
    let config: KeyConfig = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("reading key config {}", path.display()))?,
    )
    .context("parsing key config JSON")?;
    ensure!(
        config.format_version == 1,
        "unsupported key config format version"
    );
    let secret_key = read_secp256k1_key_from_pem(&config.encrypted_private_key_pem)?;
    let expected_public_key =
        hex::decode(&config.public_key_hex).context("key config public_key_hex is invalid")?;
    ensure!(
        PublicKey::from_secret_key(&secret_key)
            .serialize()
            .as_slice()
            == expected_public_key,
        "key config public key does not match encrypted private key"
    );
    Ok(secret_key)
}

fn read_secp256k1_key(path: &PathBuf) -> Result<SecretKey> {
    let pem =
        fs::read_to_string(path).with_context(|| format!("reading key {}", path.display()))?;
    read_secp256k1_key_from_pem(&pem)
}

fn read_secp256k1_key_from_pem(pem: &str) -> Result<SecretKey> {
    let key = if pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        let passphrase = Zeroizing::new(rpassword::prompt_password("PEM passphrase: ")?);
        K256SecretKey::from_pkcs8_encrypted_pem(&pem, passphrase.as_bytes())
            .context("decrypting PKCS#8 PEM; check the passphrase and key format")?
    } else if pem.contains("-----BEGIN PRIVATE KEY-----") {
        K256SecretKey::from_pkcs8_pem(&pem).context("parsing unencrypted PKCS#8 PEM")?
    } else {
        bail!("expected PKCS#8 PEM from `openssl genpkey` (PRIVATE KEY or ENCRYPTED PRIVATE KEY)");
    };
    let bytes: [u8; 32] = key.to_bytes().into();
    SecretKey::from_secret_bytes(bytes).context("converting secp256k1 key")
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
