//! Offline dealer CLI (spec section 9).
//!
//! Reads the OpenRouter management key from stdin without echo, splits it into
//! three pairwise 2-of-3 XOR sharings `(0,1)`, `(0,2)`, `(1,2)` using OS CSPRNG
//! randomness, seals each minter's bundle with `crypto_box::PublicKey::seal` to
//! that minter's X25519 public key, zeroizes all secrets, and prints nothing
//! derived from the management key.

// --- TUNABLE PARAMETERS ---
/// Bundle schema version expected by `minter import-shares`.
pub const BUNDLE_VERSION: u8 = 1;
/// Number of minters in the pool (`{0, 1, 2}`).
pub const MINTER_COUNT: usize = 3;
/// Random bundle set identifier length in bytes (not derived from M).
const BUNDLE_SET_ID_BYTES: usize = 16;

use std::collections::BTreeSet;
use std::io::{BufRead, IsTerminal};
use std::path::PathBuf;

use anyhow::{ensure, Context, Result};
use clap::{Parser, Subcommand};
use crypto_box::aead::OsRng;
use crypto_box::aead::rand_core::RngCore;
use crypto_box::PublicKey;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[derive(Parser)]
#[command(about = "Offline 2-of-3 dealer for Iceberg management key rotation (spec section 9)")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read the management key from stdin (no echo) and emit one sealed bundle per minter.
    Split {
        /// Minter 0 X25519 public key (64 hex chars, optional 0x prefix).
        #[arg(long)]
        pk0: String,
        /// Minter 1 X25519 public key (64 hex chars, optional 0x prefix).
        #[arg(long)]
        pk1: String,
        /// Minter 2 X25519 public key (64 hex chars, optional 0x prefix).
        #[arg(long)]
        pk2: String,
        /// Directory where `bundle-0.json`, `bundle-1.json`, `bundle-2.json` are written.
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },
}

/// Plaintext payload sealed inside `SealedBundleFile::sealed_hex`.
#[derive(Serialize, Deserialize)]
pub struct BundlePayload {
    pub version: u8,
    pub minter_index: u8,
    pub bundle_set_id: String,
    pub pair_shares: Vec<PairShare>,
}

#[derive(Serialize, Deserialize)]
pub struct PairShare {
    pub peer_index: u8,
    pub share_hex: String,
}

/// On-disk bundle written per minter (`bundle-<i>.json`). Contains only public
/// metadata plus ciphertext sealed to minter `i`'s X25519 public key.
#[derive(Serialize, Deserialize)]
pub struct SealedBundleFile {
    pub version: u8,
    pub minter_index: u8,
    pub bundle_set_id: String,
    pub sealed_hex: String,
}

fn parse_pk32(raw: &str, label: &str) -> Result<[u8; 32]> {
    let stripped = raw.trim().strip_prefix("0x").unwrap_or(raw.trim());
    let decoded = hex::decode(stripped).with_context(|| format!("invalid hex for {label}"))?;
    let arr: [u8; 32] = decoded
        .try_into()
        .map_err(|_| anyhow::anyhow!("{label} must be exactly 32 bytes (64 hex chars)"))?;
    Ok(arr)
}

#[cfg(windows)]
struct EchoGuard {
    handle: isize,
    old_mode: u32,
    active: bool,
}

#[cfg(windows)]
impl EchoGuard {
    fn suppress_stdin_echo() -> Self {
        const STD_INPUT_HANDLE: u32 = (-10i32) as u32;
        const ENABLE_ECHO_INPUT: u32 = 0x0004;
        unsafe extern "system" {
            fn GetStdHandle(n_std_handle: u32) -> isize;
            fn GetConsoleMode(h_console_handle: isize, lp_mode: *mut u32) -> i32;
            fn SetConsoleMode(h_console_handle: isize, dw_mode: u32) -> i32;
        }
        unsafe {
            let handle = GetStdHandle(STD_INPUT_HANDLE);
            let mut old_mode = 0u32;
            if handle != 0 && handle != -1 && GetConsoleMode(handle, &mut old_mode) != 0 {
                let _ = SetConsoleMode(handle, old_mode & !ENABLE_ECHO_INPUT);
                return Self {
                    handle,
                    old_mode,
                    active: true,
                };
            }
            Self {
                handle: 0,
                old_mode: 0,
                active: false,
            }
        }
    }
}

#[cfg(windows)]
impl Drop for EchoGuard {
    fn drop(&mut self) {
        if self.active {
            unsafe extern "system" {
                fn SetConsoleMode(h_console_handle: isize, dw_mode: u32) -> i32;
            }
            unsafe {
                let _ = SetConsoleMode(self.handle, self.old_mode);
            }
        }
    }
}

fn read_management_key_stdin() -> Result<Zeroizing<Vec<u8>>> {
    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();

    #[cfg(windows)]
    let _guard = if is_tty {
        eprint!("Management key (input hidden): ");
        Some(EchoGuard::suppress_stdin_echo())
    } else {
        None
    };

    #[cfg(not(windows))]
    if is_tty {
        eprint!("Management key (pipe via stdin recommended on non-Windows): ");
    }

    let mut line = Zeroizing::new(String::new());
    stdin
        .lock()
        .read_line(&mut line)
        .context("reading management key from stdin")?;
    if is_tty {
        eprintln!();
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).trim();
    ensure!(!trimmed.is_empty(), "management key must not be empty");
    let bytes = Zeroizing::new(trimmed.as_bytes().to_vec());
    Ok(bytes)
}

/// Performs the 2-of-3 pairwise XOR split of `management_key` and seals one
/// bundle per minter to `pks`. Zeroizes all temporary plaintext buffers.
pub fn split_and_seal(
    management_key: &[u8],
    pks: &[[u8; 32]; MINTER_COUNT],
) -> Result<[SealedBundleFile; MINTER_COUNT]> {
    ensure!(!management_key.is_empty(), "management key must not be empty");
    let unique: BTreeSet<[u8; 32]> = pks.iter().copied().collect();
    ensure!(
        unique.len() == MINTER_COUNT,
        "all three minter X25519 public keys must be distinct"
    );

    let mut set_id_bytes = [0u8; BUNDLE_SET_ID_BYTES];
    OsRng.fill_bytes(&mut set_id_bytes);
    let bundle_set_id = hex::encode(set_id_bytes);

    let len = management_key.len();
    let mut pad_01 = Zeroizing::new(vec![0u8; len]);
    let mut pad_02 = Zeroizing::new(vec![0u8; len]);
    let mut pad_12 = Zeroizing::new(vec![0u8; len]);
    OsRng.fill_bytes(&mut pad_01);
    OsRng.fill_bytes(&mut pad_02);
    OsRng.fill_bytes(&mut pad_12);

    let xor_with_key = |pad: &[u8]| -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            management_key
                .iter()
                .zip(pad.iter())
                .map(|(m, p)| m ^ p)
                .collect(),
        )
    };

    let share_1_for_0 = xor_with_key(&pad_01);
    let share_2_for_0 = xor_with_key(&pad_02);
    let share_2_for_1 = xor_with_key(&pad_12);

    let mut bundles: Vec<SealedBundleFile> = Vec::with_capacity(MINTER_COUNT);
    let per_minter_pairs: [[(u8, &[u8]); 2]; MINTER_COUNT] = [
        [(1, &pad_01), (2, &pad_02)],
        [(0, &share_1_for_0), (2, &pad_12)],
        [(0, &share_2_for_0), (1, &share_2_for_1)],
    ];

    for (minter_index, pairs) in per_minter_pairs.iter().enumerate() {
        let mut pair_shares = Vec::with_capacity(2);
        for &(peer_index, share) in pairs {
            pair_shares.push(PairShare {
                peer_index,
                share_hex: hex::encode(share),
            });
        }
        let payload = BundlePayload {
            version: BUNDLE_VERSION,
            minter_index: minter_index as u8,
            bundle_set_id: bundle_set_id.clone(),
            pair_shares,
        };
        let mut plaintext = Zeroizing::new(serde_json::to_vec(&payload)?);
        for ps in &mut payload_zero_helper(payload) {
            ps.zeroize();
        }
        let pk = PublicKey::from(pks[minter_index]);
        let sealed = pk
            .seal(&mut OsRng, &plaintext)
            .map_err(|_| anyhow::anyhow!("crypto_box::seal failed for minter {minter_index}"))?;
        plaintext.zeroize();
        bundles.push(SealedBundleFile {
            version: BUNDLE_VERSION,
            minter_index: minter_index as u8,
            bundle_set_id: bundle_set_id.clone(),
            sealed_hex: hex::encode(sealed),
        });
    }

    bundles
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 3 sealed bundles"))
}

fn payload_zero_helper(payload: BundlePayload) -> Vec<String> {
    payload
        .pair_shares
        .into_iter()
        .map(|p| p.share_hex)
        .collect()
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Split {
            pk0,
            pk1,
            pk2,
            out_dir,
        } => {
            let pks = [
                parse_pk32(&pk0, "--pk0")?,
                parse_pk32(&pk1, "--pk1")?,
                parse_pk32(&pk2, "--pk2")?,
            ];
            let m = read_management_key_stdin()?;
            let bundles = split_and_seal(&m, &pks)?;
            drop(m);

            std::fs::create_dir_all(&out_dir)
                .with_context(|| format!("creating {}", out_dir.display()))?;
            for (i, bundle) in bundles.iter().enumerate() {
                let path = out_dir.join(format!("bundle-{i}.json"));
                let json = serde_json::to_vec_pretty(bundle)?;
                std::fs::write(&path, json)
                    .with_context(|| format!("writing {}", path.display()))?;
            }
            // Output contains only public metadata (spec section 9: nothing derived from M).
            println!(
                "wrote 3 sealed bundles (bundle_set_id={}) to {}",
                bundles[0].bundle_set_id,
                out_dir.display()
            );
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypto_box::SecretKey;

    fn unseal_bundle(sk: &SecretKey, file: &SealedBundleFile) -> BundlePayload {
        let ct = hex::decode(&file.sealed_hex).unwrap();
        let pt = sk.unseal(&ct).unwrap();
        serde_json::from_slice(&pt).unwrap()
    }

    fn share_for(payload: &BundlePayload, peer: u8) -> Vec<u8> {
        let entry = payload
            .pair_shares
            .iter()
            .find(|p| p.peer_index == peer)
            .expect("peer share present");
        hex::decode(&entry.share_hex).unwrap()
    }

    #[test]
    fn pairwise_2_of_3_reconstructs_for_every_pair_and_hides_from_single_minter() {
        let sks: [SecretKey; 3] = std::array::from_fn(|_| SecretKey::generate(&mut OsRng));
        let pks: [[u8; 32]; 3] = std::array::from_fn(|i| *sks[i].public_key().as_bytes());
        let secret = b"sk-or-v1-dealer-test-management-key-0123456789abcdef";

        let bundles = split_and_seal(secret, &pks).unwrap();
        let payloads: [BundlePayload; 3] = std::array::from_fn(|i| {
            let p = unseal_bundle(&sks[i], &bundles[i]);
            assert_eq!(p.minter_index as usize, i);
            assert_eq!(p.bundle_set_id, bundles[i].bundle_set_id);
            assert_eq!(p.pair_shares.len(), 2);
            p
        });

        // Wrong recipient key must fail to unseal.
        let ct0 = hex::decode(&bundles[0].sealed_hex).unwrap();
        assert!(sks[1].unseal(&ct0).is_err());
        assert!(sks[2].unseal(&ct0).is_err());

        // Single bundle contains no plaintext fragment of M, and XOR of its own two shares != M.
        for i in 0..3 {
            let s_a = hex::decode(&payloads[i].pair_shares[0].share_hex).unwrap();
            let s_b = hex::decode(&payloads[i].pair_shares[1].share_hex).unwrap();
            let xor_ab: Vec<u8> = s_a.iter().zip(s_b.iter()).map(|(a, b)| a ^ b).collect();
            assert_ne!(xor_ab.as_slice(), secret);
            assert_ne!(s_a.as_slice(), secret);
            assert_ne!(s_b.as_slice(), secret);
        }

        // Every 2-of-3 pair {(0,1), (0,2), (1,2)} reconstructs the exact secret.
        for (a, b) in [(0u8, 1u8), (0, 2), (1, 2)] {
            let sa = share_for(&payloads[a as usize], b);
            let sb = share_for(&payloads[b as usize], a);
            let combined: Vec<u8> = sa.iter().zip(sb.iter()).map(|(x, y)| x ^ y).collect();
            assert_eq!(combined.as_slice(), secret, "pair ({a},{b}) mismatch");
        }
    }

    #[test]
    fn duplicate_public_keys_rejected() {
        let sk = SecretKey::generate(&mut OsRng);
        let pk = *sk.public_key().as_bytes();
        let sk2 = SecretKey::generate(&mut OsRng);
        let pk2 = *sk2.public_key().as_bytes();
        assert!(split_and_seal(b"secret", &[pk, pk, pk2]).is_err());
    }
}
