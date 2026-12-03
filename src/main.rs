use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use clap::{Parser, Subcommand};
use pczt::roles::signer::Signer;

mod key;
mod pczt_io;
mod policy;

#[derive(Parser)]
#[command(
    about = "Sign policy-approved transparent P2PKH inputs in a Zallet PCZT with optional Sapling or Ironwood outputs"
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
    /// Sign a P2PKH PCZT with policy-approved Sapling or Ironwood outputs.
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

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    match Cli::parse().command {
        Command::Inspect { pczt } => {
            let pczt = pczt_io::read_pczt(&pczt)?;
            let summary = pczt_io::summarize(&pczt);
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Keygen { config } => {
            key::generate_key_config(&config)?;
        }
        Command::Sign {
            pczt,
            key,
            config,
            policy,
            output,
        } => {
            let pczt = pczt_io::read_pczt(&pczt)?;
            let policy: policy::Policy = serde_json::from_slice(
                &fs::read(&policy)
                    .with_context(|| format!("reading policy {}", policy.display()))?,
            )
            .context("parsing signing policy JSON")?;
            let secret_key = match (key, config) {
                (Some(path), None) => key::read_secp256k1_key(&path)?,
                (None, Some(path)) => key::read_key_config(&path)?,
                _ => bail!("provide exactly one of --key or --config"),
            };
            policy::validate_policy(&pczt, &policy, &secret_key)?;

            let mut signer = Signer::new(pczt)
                .map_err(|error| anyhow::anyhow!("PCZT is not signable: {error:?}"))?;
            for index in 0..policy.input_count() {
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
