//! Physical disk use by component, with the peak seen while running.
//!
//! Counts every byte a component occupies on disk: the file, and for SQLite its
//! `-wal`, `-shm` and `-journal` companions. In-memory staging and retained
//! readers are not on disk and are not counted here.
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

/// The release target for the whole state directory.
pub const BUDGET_BYTES: u64 = 1 << 30;

fn file_size(path: &Path) -> u64 {
    std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)
}

/// The file plus SQLite's companions, which can exceed the main file under write load.
pub fn on_disk_bytes(path: &Path) -> u64 {
    let mut total = file_size(path);
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut companion = path.as_os_str().to_owned();
        companion.push(suffix);
        total += file_size(Path::new(&companion));
    }
    total
}

pub struct Footprint {
    components: Vec<(&'static str, PathBuf)>,
    peak: Mutex<(BTreeMap<&'static str, u64>, u64)>,
}

impl Footprint {
    pub fn new(components: Vec<(&'static str, PathBuf)>) -> Self {
        Self { components, peak: Default::default() }
    }

    /// Measures now and folds the result into the peaks.
    pub fn sample(&self) -> Value {
        let now: Vec<(&'static str, u64)> =
            self.components.iter().map(|(name, path)| (*name, on_disk_bytes(path))).collect();
        let total: u64 = now.iter().map(|(_, bytes)| bytes).sum();
        let mut peak = self.peak.lock().unwrap();
        for (name, bytes) in &now {
            let entry = peak.0.entry(name).or_default();
            *entry = (*entry).max(*bytes);
        }
        peak.1 = peak.1.max(total);
        let by_component: serde_json::Map<String, Value> =
            now.iter().map(|(name, bytes)| ((*name).to_owned(), json!(bytes))).collect();
        let peak_by_component: serde_json::Map<String, Value> =
            peak.0.iter().map(|(name, bytes)| ((*name).to_owned(), json!(bytes))).collect();
        json!({
            "budget_bytes": BUDGET_BYTES,
            "total_bytes": total,
            "peak_total_bytes": peak.1,
            "over_budget": total > BUDGET_BYTES,
            "by_component": by_component,
            "peak_by_component": peak_by_component,
            "not_counted": ["in-memory staging", "retained snapshot readers"],
        })
    }
}

static GLOBAL: OnceLock<Footprint> = OnceLock::new();

/// Registers the process-wide footprint once at startup.
pub fn install(footprint: Footprint) {
    let _ = GLOBAL.set(footprint);
}

pub fn sample() -> Option<Value> {
    GLOBAL.get().map(Footprint::sample)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_companions_and_peaks_are_counted() {
        let dir = std::env::temp_dir().join(format!("footprint-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let (db, journal) = (dir.join("state.sqlite3"), dir.join("layers.journal"));
        std::fs::write(&db, vec![0; 1000]).unwrap();
        std::fs::write(dir.join("state.sqlite3-wal"), vec![0; 500]).unwrap();
        std::fs::write(&journal, vec![0; 200]).unwrap();
        let footprint = Footprint::new(vec![("state", db.clone()), ("layers_journal", journal), ("missing", dir.join("absent"))]);
        let report = footprint.sample();
        assert_eq!(report["by_component"]["state"], 1500);
        assert_eq!(report["by_component"]["missing"], 0);
        assert_eq!(report["total_bytes"], 1700);
        assert_eq!(report["over_budget"], false);
        // The WAL shrinks after a checkpoint; the peak remembers it.
        std::fs::remove_file(dir.join("state.sqlite3-wal")).unwrap();
        let report = footprint.sample();
        assert_eq!(report["total_bytes"], 1200);
        assert_eq!(report["peak_total_bytes"], 1700);
        assert_eq!(report["peak_by_component"]["state"], 1500);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
