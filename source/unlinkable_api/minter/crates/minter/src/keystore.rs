//! Encrypted at-rest keystore for a minter (`eth` signing key, X25519
//! identity/delivery key, and imported pairwise management-key shares).

// --- TUNABLE PARAMETERS ---
/// Keystore file schema version.
const KEYSTORE_VERSION: u8 = 1;
/// Iterated SHA-256 stretching rounds for the store password KDF.
const KDF_ITERATIONS: u32 = 100_000;
/// Environment variable supplying the store passphrase when non-interactive.
pub const ENV_STORE_PASSWORD: &str = "MINTER_STORE_PASSWORD";
/// Number of minters in the pool (`{0, 1, 2}`).
pub const MINTER_COUNT: u8 = 3;
/// Temporary suffix for atomic store writes.
const TEMP_SUFFIX: &str = ".tmp";

use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal};
use std::path::{Path, PathBuf};

use alloy::primitives::Address;
use alloy::signers::local::PrivateKeySigner;
use anyhow::{anyhow, ensure, Context, Result};
use crypto_box::aead::{Aead, AeadCore, OsRng};
use crypto_box::aead::rand_core::RngCore;
use crypto_box::{SalsaBox, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize)]
pub struct SealedBundleFile {
    pub version: u8,
    pub minter_index: u8,
    pub bundle_set_id: String,
    pub sealed_hex: String,
}

#[derive(Serialize, Deserialize)]
struct BundlePayload {
    version: u8,
    minter_index: u8,
    bundle_set_id: String,
    pair_shares: Vec<PairShareDto>,
}

#[derive(Serialize, Deserialize, Clone)]
struct PairShareDto {
    peer_index: u8,
    share_hex: String,
}

#[derive(Serialize, Deserialize)]
struct PlainStore {
    eth_secret_hex: String,
    x25519_secret_hex: String,
    shares: Option<ImportedSharesDto>,
}

#[derive(Serialize, Deserialize)]
struct ImportedSharesDto {
    bundle_set_id: String,
    pair_shares: Vec<PairShareDto>,
}

#[derive(Serialize, Deserialize)]
pub struct EncryptedStoreFile {
    pub version: u8,
    pub minter_index: u8,
    pub eth_address: String,
    pub x25519_public_key: String,
    pub kdf_iterations: u32,
    pub salt_hex: String,
    pub nonce_hex: String,
    pub sealed_hex: String,
}

#[derive(Serialize)]
pub struct PublicIdentity {
    pub index: u8,
    pub eth_address: String,
    pub x25519_public_key: String,
}

pub struct UnlockedStore {
    pub index: u8,
    pub eth_signer: PrivateKeySigner,
    pub x25519_secret: SecretKey,
    pub bundle_set_id: Option<String>,
    pair_shares: BTreeMap<u8, Zeroizing<Vec<u8>>>,
}

impl UnlockedStore {
    pub fn eth_address(&self) -> Address {
        self.eth_signer.address()
    }

    pub fn x25519_public_key(&self) -> [u8; 32] {
        *self.x25519_secret.public_key().as_bytes()
    }

    pub fn share_for_peer(&self, peer_index: u8) -> Result<&[u8]> {
        self.pair_shares
            .get(&peer_index)
            .map(|s| s.as_slice())
            .ok_or_else(|| {
                anyhow!(
                    "no management key share for peer {peer_index}; run `minter import-shares` first"
                )
            })
    }

    pub fn has_shares(&self) -> bool {
        !self.pair_shares.is_empty()
    }

    pub fn peer_indices(&self) -> Vec<u8> {
        self.pair_shares.keys().copied().collect()
    }

    pub fn public_identity(&self) -> PublicIdentity {
        PublicIdentity {
            index: self.index,
            eth_address: format!("{:#x}", self.eth_address()),
            x25519_public_key: hex::encode(self.x25519_public_key()),
        }
    }
}

#[cfg(windows)]
struct EchoGuard {
    handle: isize,
    old_mode: u32,
    active: bool,
}

#[cfg(windows)]
impl EchoGuard {
    fn suppress() -> Self {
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

pub fn read_store_password() -> Result<Zeroizing<String>> {
    if let Ok(pw) = std::env::var(ENV_STORE_PASSWORD) {
        ensure!(!pw.is_empty(), "{ENV_STORE_PASSWORD} must not be empty");
        return Ok(Zeroizing::new(pw));
    }
    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();
    #[cfg(windows)]
    let _guard = if is_tty {
        eprint!("Minter keystore password (hidden): ");
        Some(EchoGuard::suppress())
    } else {
        None
    };
    #[cfg(not(windows))]
    if is_tty {
        eprint!("Minter keystore password: ");
    }

    let mut line = Zeroizing::new(String::new());
    stdin
        .lock()
        .read_line(&mut line)
        .context("reading keystore password")?;
    if is_tty {
        eprintln!();
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
    ensure!(!trimmed.is_empty(), "keystore password must not be empty");
    Ok(Zeroizing::new(trimmed))
}

fn derive_store_key(password: &str, salt: &[u8; 16], iterations: u32) -> SecretKey {
    let mut state = Zeroizing::new([0u8; 32]);
    let mut h = Sha256::new();
    h.update(b"iceberg-minter-store-v1");
    h.update(salt);
    h.update(password.as_bytes());
    state.copy_from_slice(&h.finalize());

    for round in 0..iterations {
        let mut rh = Sha256::new();
        rh.update(&*state);
        rh.update(salt);
        rh.update(round.to_le_bytes());
        state.copy_from_slice(&rh.finalize());
    }
    SecretKey::from(*state)
}

fn encrypt_store(store: &UnlockedStore, password: &str) -> Result<EncryptedStoreFile> {
    let mut eth_hex = Zeroizing::new(hex::encode(store.eth_signer.to_bytes()));
    let mut x_hex = Zeroizing::new(hex::encode(store.x25519_secret.to_bytes()));
    let shares = store.bundle_set_id.as_ref().map(|id| ImportedSharesDto {
        bundle_set_id: id.clone(),
        pair_shares: store
            .pair_shares
            .iter()
            .map(|(&peer_index, share)| PairShareDto {
                peer_index,
                share_hex: hex::encode(share),
            })
            .collect(),
    });
    let mut plain = PlainStore {
        eth_secret_hex: eth_hex.to_string(),
        x25519_secret_hex: x_hex.to_string(),
        shares,
    };
    eth_hex.zeroize();
    x_hex.zeroize();

    let mut pt_bytes = Zeroizing::new(serde_json::to_vec(&plain)?);
    plain.eth_secret_hex.zeroize();
    plain.x25519_secret_hex.zeroize();
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let sym_sk = derive_store_key(password, &salt, KDF_ITERATIONS);
    let sym_box = SalsaBox::new(&sym_sk.public_key(), &sym_sk);
    let nonce = SalsaBox::generate_nonce(&mut OsRng);
    let sealed = sym_box
        .encrypt(&nonce, pt_bytes.as_slice())
        .map_err(|_| anyhow!("keystore encryption failed"))?;
    pt_bytes.zeroize();

    Ok(EncryptedStoreFile {
        version: KEYSTORE_VERSION,
        minter_index: store.index,
        eth_address: format!("{:#x}", store.eth_address()),
        x25519_public_key: hex::encode(store.x25519_public_key()),
        kdf_iterations: KDF_ITERATIONS,
        salt_hex: hex::encode(salt),
        nonce_hex: hex::encode(nonce),
        sealed_hex: hex::encode(sealed),
    })
}

fn save_encrypted_atomic(path: &Path, file: &EncryptedStoreFile) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(TEMP_SUFFIX);
    let tmp_path = PathBuf::from(tmp);
    std::fs::write(&tmp_path, serde_json::to_vec_pretty(file)?)
        .with_context(|| format!("writing {}", tmp_path.display()))?;
    std::fs::rename(&tmp_path, path)
        .with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

pub fn init_store(path: &Path, index: u8, password: &str) -> Result<UnlockedStore> {
    ensure!(index < MINTER_COUNT, "minter index must be 0, 1, or 2");
    ensure!(
        !path.exists(),
        "{} already exists; refusing to overwrite keystore",
        path.display()
    );
    let eth_signer = PrivateKeySigner::random();
    let x25519_secret = SecretKey::generate(&mut OsRng);
    let unlocked = UnlockedStore {
        index,
        eth_signer,
        x25519_secret,
        bundle_set_id: None,
        pair_shares: BTreeMap::new(),
    };
    let enc = encrypt_store(&unlocked, password)?;
    save_encrypted_atomic(path, &enc)?;
    Ok(unlocked)
}

pub fn load_store(path: &Path, password: &str) -> Result<UnlockedStore> {
    let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let enc: EncryptedStoreFile = serde_json::from_slice(&raw).context("parsing keystore")?;
    ensure!(
        enc.version == KEYSTORE_VERSION,
        "unsupported keystore version {}",
        enc.version
    );
    let salt: [u8; 16] = hex::decode(&enc.salt_hex)?
        .try_into()
        .map_err(|_| anyhow!("invalid salt in keystore"))?;
    let nonce_bytes: [u8; 24] = hex::decode(&enc.nonce_hex)?
        .try_into()
        .map_err(|_| anyhow!("invalid nonce in keystore"))?;
    let sealed = hex::decode(&enc.sealed_hex)?;

    let sym_sk = derive_store_key(password, &salt, enc.kdf_iterations);
    let sym_box = SalsaBox::new(&sym_sk.public_key(), &sym_sk);
    let pt = Zeroizing::new(
        sym_box
            .decrypt((&nonce_bytes).into(), sealed.as_slice())
            .map_err(|_| anyhow!("wrong keystore password or corrupted keystore"))?,
    );
    let mut plain: PlainStore = serde_json::from_slice(&pt)?;

    let eth_signer: PrivateKeySigner = plain
        .eth_secret_hex
        .parse()
        .map_err(|_| anyhow!("corrupted ethereum key in keystore"))?;
    plain.eth_secret_hex.zeroize();

    let x_bytes: [u8; 32] = Zeroizing::new(hex::decode(&plain.x25519_secret_hex)?)
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("corrupted X25519 key in keystore"))?;
    plain.x25519_secret_hex.zeroize();
    let x25519_secret = SecretKey::from(x_bytes);

    let mut bundle_set_id = None;
    let mut pair_shares = BTreeMap::new();
    if let Some(sh) = plain.shares.take() {
        bundle_set_id = Some(sh.bundle_set_id);
        for ps in sh.pair_shares {
            let bytes = Zeroizing::new(hex::decode(&ps.share_hex)?);
            pair_shares.insert(ps.peer_index, bytes);
        }
    }

    Ok(UnlockedStore {
        index: enc.minter_index,
        eth_signer,
        x25519_secret,
        bundle_set_id,
        pair_shares,
    })
}

pub fn import_shares(path: &Path, bundle_path: &Path, password: &str) -> Result<String> {
    let mut store = load_store(path, password)?;
    let raw = std::fs::read(bundle_path)
        .with_context(|| format!("reading {}", bundle_path.display()))?;
    let bundle: SealedBundleFile =
        serde_json::from_slice(&raw).context("parsing sealed dealer bundle")?;
    ensure!(
        bundle.minter_index == store.index,
        "bundle is for minter {}, but keystore belongs to minter {}",
        bundle.minter_index,
        store.index
    );

    let ct = hex::decode(&bundle.sealed_hex).context("decoding bundle ciphertext")?;
    let pt = Zeroizing::new(
        store
            .x25519_secret
            .unseal(&ct)
            .map_err(|_| anyhow!("failed to unseal dealer bundle with this minter's X25519 key"))?,
    );
    let payload: BundlePayload =
        serde_json::from_slice(&pt).context("parsing unsealed bundle payload")?;
    ensure!(
        payload.minter_index == store.index,
        "unsealed bundle index mismatch"
    );
    ensure!(
        payload.pair_shares.len() == (MINTER_COUNT as usize - 1),
        "expected shares for both peers"
    );

    let mut new_shares = BTreeMap::new();
    let mut share_len: Option<usize> = None;
    for entry in &payload.pair_shares {
        ensure!(
            entry.peer_index < MINTER_COUNT && entry.peer_index != store.index,
            "invalid peer_index {} in bundle",
            entry.peer_index
        );
        let decoded = Zeroizing::new(hex::decode(&entry.share_hex)?);
        ensure!(!decoded.is_empty(), "empty share in dealer bundle");
        if let Some(expected) = share_len {
            ensure!(decoded.len() == expected, "inconsistent share lengths in bundle");
        } else {
            share_len = Some(decoded.len());
        }
        ensure!(
            new_shares.insert(entry.peer_index, decoded).is_none(),
            "duplicate peer_index {} in bundle",
            entry.peer_index
        );
    }

    let set_id = payload.bundle_set_id.clone();
    store.bundle_set_id = Some(set_id.clone());
    store.pair_shares = new_shares;

    let enc = encrypt_store(&store, password)?;
    save_encrypted_atomic(path, &enc)?;
    Ok(set_id)
}

pub fn read_public_header(path: &Path) -> Result<EncryptedStoreFile> {
    let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let enc: EncryptedStoreFile = serde_json::from_slice(&raw).context("parsing keystore")?;
    Ok(enc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_and_wrong_password_rejection() {
        let dir = std::env::temp_dir().join(format!("iceberg_ks_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store.json");

        let unlocked = init_store(&store_path, 1, "correct-pw").unwrap();
        assert_eq!(unlocked.index, 1);
        assert!(!unlocked.has_shares());

        // Refuses overwrite.
        assert!(init_store(&store_path, 1, "correct-pw").is_err());

        // Wrong password fails cleanly.
        assert!(load_store(&store_path, "wrong-pw").is_err());

        // Correct password recovers identical identities.
        let reloaded = load_store(&store_path, "correct-pw").unwrap();
        assert_eq!(reloaded.eth_address(), unlocked.eth_address());
        assert_eq!(reloaded.x25519_public_key(), unlocked.x25519_public_key());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
