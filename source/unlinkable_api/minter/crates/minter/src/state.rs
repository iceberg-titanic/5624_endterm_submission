//! Minter progress persistence between runs (`next_block` and open session IDs).
//! Holds no secrets; the on-chain contract remains the source of truth.

// --- TUNABLE PARAMETERS ---
/// Suffix used for atomic state file replacement.
const TEMP_SUFFIX: &str = ".tmp";

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use alloy::primitives::B256;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    pub next_block: u64,
    pub open: BTreeSet<B256>,
}

#[derive(Serialize, Deserialize)]
struct StoredState {
    next_block: u64,
    open: Vec<String>,
}

impl State {
    pub fn load(path: &Path, start_block: u64) -> Result<Self> {
        if !path.exists() {
            return Ok(Self {
                next_block: start_block,
                open: BTreeSet::new(),
            });
        }
        let raw = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let stored: StoredState = serde_json::from_slice(&raw).context("parsing minter state")?;
        let open = stored
            .open
            .iter()
            .map(|id| id.parse::<B256>().context("session id in state file"))
            .collect::<Result<BTreeSet<_>>>()?;
        Ok(Self {
            next_block: stored.next_block,
            open,
        })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let stored = StoredState {
            next_block: self.next_block,
            open: self.open.iter().map(|id| format!("{id:#x}")).collect(),
        };
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(TEMP_SUFFIX);
        let tmp_path = PathBuf::from(tmp);
        std::fs::write(&tmp_path, serde_json::to_vec_pretty(&stored)?)
            .with_context(|| format!("writing {}", tmp_path.display()))?;
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    }
}
