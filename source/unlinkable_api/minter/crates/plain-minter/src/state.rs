//! Progress of the minter between runs: the next block to scan and the session
//! ids that still need work. Holds no secrets. The contract is the authority;
//! this file only saves a rescan of old blocks.

// --- TUNABLE PARAMETERS ---
/// Suffix of the temporary file used for atomic replacement.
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
struct Stored {
    next_block: u64,
    /// Session ids as hex.
    open: Vec<String>,
}

impl State {
    /// Reads the state file, or starts at `start_block` when there is none.
    pub fn load(path: &Path, start_block: u64) -> Result<Self> {
        if !path.exists() {
            return Ok(State { next_block: start_block, open: BTreeSet::new() });
        }
        let text = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        let stored: Stored = serde_json::from_slice(&text).context("parsing the state file")?;
        let open = stored
            .open
            .iter()
            .map(|id| id.parse::<B256>().context("session id in the state file"))
            .collect::<Result<_>>()?;
        Ok(State { next_block: stored.next_block, open })
    }

    /// Replaces the state file through a temporary file and a rename.
    pub fn save(&self, path: &Path) -> Result<()> {
        let stored = Stored {
            next_block: self.next_block,
            open: self.open.iter().map(|id| id.to_string()).collect(),
        };
        let mut temporary = path.as_os_str().to_owned();
        temporary.push(TEMP_SUFFIX);
        let temporary = PathBuf::from(temporary);
        std::fs::write(&temporary, serde_json::to_vec_pretty(&stored)?)
            .with_context(|| format!("writing {}", temporary.display()))?;
        std::fs::rename(&temporary, path).with_context(|| format!("replacing {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_file_starts_at_the_given_block() {
        let state = State::load(Path::new("no-such-state-file.json"), 42).unwrap();
        assert_eq!(state, State { next_block: 42, open: BTreeSet::new() });
    }

    #[test]
    fn save_then_load_round_trips_and_replaces() {
        let path = std::env::temp_dir().join(format!("plain-minter-state-{}.json", std::process::id()));
        let mut state = State { next_block: 7, open: BTreeSet::new() };
        state.open.insert(B256::repeat_byte(1));
        state.save(&path).unwrap();
        state.next_block = 9;
        state.open.insert(B256::repeat_byte(2));
        state.save(&path).unwrap();
        assert_eq!(State::load(&path, 0).unwrap(), state);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn corrupt_file_is_an_error() {
        let path = std::env::temp_dir().join(format!("plain-minter-bad-{}.json", std::process::id()));
        std::fs::write(&path, b"{").unwrap();
        assert!(State::load(&path, 0).is_err());
        std::fs::remove_file(&path).unwrap();
    }
}
