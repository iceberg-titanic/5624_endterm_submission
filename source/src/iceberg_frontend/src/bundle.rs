// TUNABLE PARAMETERS
/// Overrides where the payload is unpacked (default: per-user cache dir + "iceberg").
const ENV_CACHE_DIR: &str = "ICEBERG_CACHE_DIR";
/// Overrides where persistent state lives (default: per-user data dir + "iceberg").
const ENV_DATA_DIR: &str = "ICEBERG_DATA_DIR";
/// Repo-root folders the pipeline writes (or reads user-supplied files from). Each becomes a link into the
/// data dir, so state survives upgrades. Skipped when the payload ships the folder itself (e.g. models/).
const STATE_DIRS: &[&str] = &["runs", "signer_data", ".tokens", "models"];
/// Archive header written by packaging/pack_payload.py. Bump both together when the format changes.
const MAGIC: &[u8] = b"ICEBERG-PAYLOAD-1\n";

// Single-file build (`--features bundle`). The payload (engine host, Python runtime, site-packages, src/,
// fixtures/, wallet/, contracts/artifacts/) is compiled into this executable. On first run it is unpacked to
// <cache>/<payload id>/; later runs reuse it. Nothing is downloaded at runtime.

use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

static PAYLOAD: &[u8] = include_bytes!(env!("ICEBERG_PAYLOAD"));
const PAYLOAD_ID: &str = env!("ICEBERG_PAYLOAD_ID");
const MARKER: &str = ".complete";

/// Unpack (if needed) and point the engine environment at the unpacked tree. Must run before any thread starts.
pub fn install() -> Result<(), String> {
    let cache = base_dir(ENV_CACHE_DIR, cache_default())?;
    let data = base_dir(ENV_DATA_DIR, data_default())?;
    let root = cache.join(PAYLOAD_ID);
    if !root.join(MARKER).is_file() {
        eprintln!("iceberg: first run of this build, unpacking the engine to {} ...", root.display());
        unpack_atomically(&cache, &root)?;
        prune_old(&cache);
    }
    link_state(&root, &data)?;
    let python = root.join("python");
    let creds = data.join("credentials.json");
    // SAFETY: called first thing in main(), before iced or any other thread exists.
    unsafe {
        std::env::set_var(crate::engine::ENV_ENGINE, root.join("bin").join("iceberg-engine"));
        std::env::set_var(crate::engine::ENV_PYTHON_HOME, &python);
        std::env::set_var("PYTHONHOME", &python);
        std::env::set_var("PYTHONNOUSERSITE", "1");
        // A venv or PYTHONPATH from the user's shell must not mix foreign packages into the bundled runtime.
        for v in ["VIRTUAL_ENV", "ICEBERG_VENV", "PYTHONPATH"] {
            std::env::remove_var(v);
        }
        if std::env::var_os("GMAIL_CREDENTIALS_PATH").is_none() {
            std::env::set_var("GMAIL_CREDENTIALS_PATH", creds);
        }
    }
    Ok(())
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").filter(|h| !h.is_empty()).map(PathBuf::from)
}

fn cache_default() -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        return home().map(|h| h.join("Library/Caches/Iceberg"));
    }
    std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).filter(|p| p.is_absolute())
        .or_else(|| home().map(|h| h.join(".cache"))).map(|p| p.join("iceberg"))
}

fn data_default() -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        return home().map(|h| h.join("Library/Application Support/Iceberg"));
    }
    std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).filter(|p| p.is_absolute())
        .or_else(|| home().map(|h| h.join(".local/share"))).map(|p| p.join("iceberg"))
}

fn base_dir(env: &str, default: Option<PathBuf>) -> Result<PathBuf, String> {
    let dir = std::env::var_os(env).map(PathBuf::from).or(default).ok_or_else(|| format!("set {env} or HOME"))?;
    private_dir(&dir)?;
    Ok(dir)
}

/// Create (if missing) a directory only this user can read, write or enter: it holds code the engine runs.
fn private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| format!("chmod {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Unpack into a private temp dir, then rename into place, so a crash never leaves a half tree that looks done.
fn unpack_atomically(cache: &Path, root: &Path) -> Result<(), String> {
    let tmp = cache.join(format!(".{PAYLOAD_ID}.{}.tmp", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    private_dir(&tmp)?;
    let result = unpack(&tmp).and_then(|()| fs::write(tmp.join(MARKER), PAYLOAD_ID).map_err(|e| e.to_string()));
    if let Err(e) = result {
        let _ = fs::remove_dir_all(&tmp);
        return Err(format!("unpacking the engine failed: {e}"));
    }
    if root.exists() && !root.join(MARKER).is_file() {
        let _ = fs::remove_dir_all(root); // leftover from an older, interrupted layout
    }
    if let Err(e) = fs::rename(&tmp, root) {
        let _ = fs::remove_dir_all(&tmp);
        if !root.join(MARKER).is_file() {
            return Err(format!("cannot move unpacked engine to {}: {e}", root.display()));
        } // else: another instance finished first; use its copy
    }
    Ok(())
}

/// Remove unpacked trees of other builds (each is ~1 GB). A still-running older build keeps its open files,
/// but restarting its engine would fail; that only happens when two versions run side by side.
fn prune_old(cache: &Path) {
    let Ok(entries) = fs::read_dir(cache) else { return };
    for e in entries.flatten() {
        let (path, name) = (e.path(), e.file_name());
        let name = name.to_string_lossy();
        let stale_tmp = name.starts_with('.') && name.ends_with(".tmp") && !name.contains(&format!(".{}.", std::process::id()));
        let old_build = name != PAYLOAD_ID && path.join(MARKER).is_file();
        if (stale_tmp || old_build) && path.is_dir() && !path.is_symlink() {
            let _ = fs::remove_dir_all(&path);
        }
    }
}

/// Point each state folder of the unpacked tree at the data dir. Idempotent; re-pointed if the data dir moved.
fn link_state(root: &Path, data: &Path) -> Result<(), String> {
    for name in STATE_DIRS {
        let link = root.join(name);
        let target = data.join(name);
        match fs::symlink_metadata(&link) {
            Ok(m) if !m.file_type().is_symlink() => continue, // shipped inside the payload (e.g. models/)
            Ok(_) if fs::read_link(&link).ok().as_deref() == Some(target.as_path()) => {}
            Ok(_) => fs::remove_file(&link).map_err(|e| format!("cannot replace {}: {e}", link.display()))?,
            Err(_) => {}
        }
        private_dir(&target)?;
        if !link.is_symlink() {
            symlink(&target, &link).map_err(|e| format!("cannot link {} -> {}: {e}", link.display(), target.display()))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(target, link)
}

#[cfg(windows)]
fn symlink(target: &Path, link: &Path) -> io::Result<()> {
    std::os::windows::fs::symlink_dir(target, link)
}

// Archive format (packaging/pack_payload.py): MAGIC, then one gzip stream of records
//   kind u8 (0 end, 1 dir, 2 file, 3 symlink) | path_len u32 LE | path (UTF-8, '/'-separated, relative)
//   | mode u32 LE | data_len u64 LE | data (file bytes, or the symlink target)
fn unpack(dest: &Path) -> Result<(), String> {
    let body = PAYLOAD.strip_prefix(MAGIC).ok_or("payload header mismatch")?;
    let mut r = flate2::read::GzDecoder::new(body);
    loop {
        let kind = read_u8(&mut r)?;
        if kind == 0 {
            return Ok(());
        }
        let path = read_string(&mut r)?;
        let mode = read_u32(&mut r)?;
        let len = read_u64(&mut r)?;
        let rel = safe_rel(&path)?;
        let out = dest.join(&rel);
        match kind {
            1 => fs::create_dir_all(&out).map_err(|e| format!("{path}: {e}"))?,
            2 => {
                if let Some(parent) = out.parent() {
                    fs::create_dir_all(parent).map_err(|e| format!("{path}: {e}"))?;
                }
                let mut f = fs::File::create(&out).map_err(|e| format!("{path}: {e}"))?;
                let copied = io::copy(&mut (&mut r).take(len), &mut f).map_err(|e| format!("{path}: {e}"))?;
                if copied != len {
                    return Err(format!("{path}: payload truncated"));
                }
                set_mode(&out, mode).map_err(|e| format!("{path}: {e}"))?;
            }
            3 => {
                let mut target = vec![0; usize::try_from(len).map_err(|_| "symlink target too long")?];
                r.read_exact(&mut target).map_err(|e| format!("{path}: {e}"))?;
                let target = String::from_utf8(target).map_err(|_| format!("{path}: symlink target is not UTF-8"))?;
                // Only relative links that stay inside the tree (e.g. python/bin/python3 -> python3.12).
                let parent = rel.parent().unwrap_or(Path::new(""));
                safe_rel(&parent.join(&target).to_string_lossy())?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(&target, &out).map_err(|e| format!("{path}: {e}"))?;
                #[cfg(not(unix))]
                return Err(format!("{path}: symlinks in the payload are unsupported here"));
            }
            k => return Err(format!("unknown record kind {k}")),
        }
    }
}

/// Reject absolute paths and paths that climb out of the destination; resolves `..` lexically.
fn safe_rel(path: &str) -> Result<PathBuf, String> {
    let mut out = PathBuf::new();
    for c in Path::new(path).components() {
        match c {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir if out.pop() => {}
            _ => return Err(format!("unsafe path in payload: {path}")),
        }
    }
    if out.as_os_str().is_empty() { Err(format!("empty path in payload: {path:?}")) } else { Ok(out) }
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    // Owner-only: drop group/other bits so another local user cannot read or replace engine code.
    let owner = if mode & 0o100 != 0 { 0o700 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(owner))
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> io::Result<()> {
    Ok(())
}

fn read_u8(r: &mut impl Read) -> Result<u8, String> {
    let mut b = [0; 1];
    r.read_exact(&mut b).map_err(|e| format!("payload truncated: {e}"))?;
    Ok(b[0])
}

fn read_u32(r: &mut impl Read) -> Result<u32, String> {
    let mut b = [0; 4];
    r.read_exact(&mut b).map_err(|e| format!("payload truncated: {e}"))?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(r: &mut impl Read) -> Result<u64, String> {
    let mut b = [0; 8];
    r.read_exact(&mut b).map_err(|e| format!("payload truncated: {e}"))?;
    Ok(u64::from_le_bytes(b))
}

fn read_string(r: &mut impl Read) -> Result<String, String> {
    let len = read_u32(r)? as usize;
    if len > 4096 {
        return Err("path too long in payload".into());
    }
    let mut b = vec![0; len];
    r.read_exact(&mut b).map_err(|e| format!("payload truncated: {e}"))?;
    String::from_utf8(b).map_err(|_| "path is not UTF-8".into())
}
