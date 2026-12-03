use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
};

use anyhow::{Context, Result, bail, ensure};
use k256::SecretKey as K256SecretKey;
use pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use secp256k1::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::policy::p2pkh_script;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyConfig {
    format_version: u32,
    public_key_hex: String,
    encrypted_private_key_pem: String,
}

pub(crate) fn generate_key_config(path: &PathBuf) -> Result<()> {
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

pub(crate) fn read_key_config(path: &PathBuf) -> Result<SecretKey> {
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

pub(crate) fn read_secp256k1_key(path: &PathBuf) -> Result<SecretKey> {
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
