use std::io;

use anyhow::Context;
use bip39::{Language, Mnemonic};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "mnemoni-key",
    version,
    about = "Converts hex seeds to BIP39 mnemonics and back."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Encode a raw hex seed into a BIP39 mnemonic phrase
    Encode {
        /// The raw hex seed (e.g., 40 or 64 hex characters)
        hex: String,
    },
    /// Decode a BIP39 mnemonic phrase back into a hex seed
    Decode {
        /// The space-separated BIP39 mnemonic words (wrap in quotes)
        words: String,
    },
}

fn encode(hex: &str) -> anyhow::Result<Mnemonic> {
    let bin = hex::decode(hex).context("Failed to decode hex string")?;
    Mnemonic::from_entropy(&bin).context("Failed to generate BIP39 mnemonic from entropy")
}

fn decode(words: &str) -> anyhow::Result<Box<str>> {
    let bin = Mnemonic::parse_in(Language::English, words)
        .context("Failed to parse BIP39 words")?
        .to_entropy();

    Ok(hex::encode(bin).into_boxed_str())
}

fn check_stdin(s: String) -> anyhow::Result<String> {
    if s == "-" {
        Ok(io::read_to_string(io::stdin())?)
    } else {
        Ok(s)
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Encode { hex } => {
            let hex = check_stdin(hex)?;

            let mnemonic = encode(hex.trim())?;
            eprintln!(
                "BIP39 Mnemonic Phrase ({} words):",
                mnemonic.words().count()
            );
            println!("{}", mnemonic);
        }
        Commands::Decode { words } => {
            let words = check_stdin(words)?;

            let hex_out = decode(words.trim())?;
            eprintln!("Recovered YubiKey Hex Key:");
            println!("{}", hex_out);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha1_roundtrip() {
        // A typical 160-bit YubiKey HMAC-SHA1 secret (40 hex characters)
        let original_hex = "1234567890abcdef1234567890abcdef12345678";

        // 1. Encode hex string to a BIP39 mnemonic
        let mnemonic = encode(original_hex).expect("Encoding HMAC-SHA1 failed");

        // Assert it generated exactly 15 words
        assert_eq!(mnemonic.words().count(), 15);

        // 2. Convert mnemonic to string and decode it back to hex
        let mnemonic_str = mnemonic.to_string();
        let recovered_hex = decode(&mnemonic_str).expect("Decoding HMAC-SHA1 failed");

        // 3. Verify the recovered hex matches the original input
        assert_eq!(original_hex, recovered_hex.as_ref());
    }

    #[test]
    fn test_hmac_sha256_roundtrip() {
        // A typical 256-bit YubiKey HMAC-SHA256 secret (64 hex characters)
        let original_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

        // 1. Encode hex string to a BIP39 mnemonic
        let mnemonic = encode(original_hex).expect("Encoding HMAC-SHA256 failed");

        // Assert it generated exactly 24 words
        assert_eq!(mnemonic.words().count(), 24);

        // 2. Convert mnemonic to string and decode it back to hex
        let mnemonic_str = mnemonic.to_string();
        let recovered_hex = decode(&mnemonic_str).expect("Decoding HMAC-SHA256 failed");

        // 3. Verify the recovered hex matches the original input
        assert_eq!(original_hex, recovered_hex.as_ref());
    }
}
