// TUNABLE PARAMETERS
/// Every downloaded input, pinned by version and sha256.
const MANIFEST: &str = "deps/manifest.toml";
/// Downloads, named by their sha256, so a changed URL with the same file is not fetched twice. CACHE_DIR_ENV, when set,
/// names another folder (e.g. one the self-hosted CI runner keeps outside its workspace); the hashes still decide.
const CACHE_DIR: &str = "target/deps-cache";
const CACHE_DIR_ENV: &str = "ICEBERG_XTASK_CACHE";
/// Unpacked artifacts: target/deps/<target>/<name>/.
const DEPS_DIR: &str = "target/deps";
/// Assembled install trees: target/bundle/<target>/<flavour>/.
const BUNDLE_DIR: &str = "target/bundle";
/// Installers and release files: target/dist/.
const DIST_DIR: &str = "target/dist";
/// `cargo xtask modelpack` output: the model store subset and Prompt Guard, ready to bundle or upload.
const MODELPACK_DIR: &str = "target/modelpack";
/// Written in an unpacked artifact folder: the sha256 it was unpacked from.
const FETCH_MARKER: &str = ".iceberg-fetched";
/// Repository paths the installed app reads (tracked files only, via `git ls-files`: an untracked or ignored file,
/// such as a local key or token, is never shipped).
const APP_PATHS: &[&str] = &["src", "fixtures", "wallet", "contracts/artifacts", "rpc-handler/config.iceberg.sepolia.toml", "packaging/tor/torrc", "LICENSE",
    // The Verified RPC demo (verified_rpc/): its profile, its own torrc and the background-renewal scripts; its binary is bin/VERIFIED_RPC_BIN.
    "verified_rpc/config.verified.sepolia.toml", "verified_rpc/packaging/tor/torrc", "verified_rpc/packaging/checkpoint-renewal"];
/// The Verified RPC demo's handler in bin/: its own build of verified_rpc/, renamed (rpc-handler's is eth-p2p-crawler).
const VERIFIED_RPC_BIN: &str = "verified-rpc-handler";
/// Set to 1 (CI's Linux runners, short of disk): delete each handler's build tree once its binary is copied (~3 GB each).
const FREE_BUILDS_ENV: &str = "ICEBERG_XTASK_FREE_BUILDS";
/// Tracked paths under APP_PATHS that the app does not need (Rust sources of the UI and engine host, built separately).
const APP_EXCLUDE: &[&str] = &["src/iceberg_frontend/", "src/iceberg_engine_host/"];
/// The wheel index for CPU-only torch; must match [[tool.uv.index]] in pyproject.toml.
const PYTORCH_INDEX: &str = "https://download.pytorch.org/whl/cpu";
/// GitHub Releases refuses a file of 2 GiB or more; bigger release files are split into parts of this size.
const PART_SIZE: u64 = 1_900_000_000;
/// Downloads: tries per file, and the rate (bytes/s) below which a transfer that lasts CURL_STALL_S seconds is cut.
const CURL_ATTEMPTS: u32 = 5;
const CURL_MIN_RATE: u32 = 10_240;
const CURL_STALL_S: u32 = 60;
/// Environment variables holding a GitHub token. When one is set, release files of the private repositories below
/// (`https://github.com/<owner/repo>/releases/download/...`, the model pack) are fetched through the GitHub API with
/// it. The token is only ever sent to api.github.com, for these repositories, and reaches curl on stdin.
const TOKEN_ENV: &[&str] = &["GITHUB_TOKEN", "GH_TOKEN"];
const PRIVATE_RELEASE_REPOS: &[&str] = &["iceberg-titanic/5624_endterm_submission"];
/// Inno Setup splits the Windows installer into setup.exe + .bin slices of at most this many bytes (same limit).
const INNO_SLICE: u64 = 1_900_000_000;
/// The app name everywhere: install folder, .app, Start menu entry.
const APP_NAME: &str = "Iceberg";
/// Reverse-DNS id for the macOS bundle and the Windows installer's AppId.
const APP_ID: &str = "org.iceberg.wallet";
/// Inno Setup AppId (a fixed GUID: upgrades replace the same installation).
const INNO_APP_ID: &str = "{{6F1C2B4E-7A3D-4E59-9C1B-2D8E5F0A7C31}";
/// Build-machine folders that compilers write into binaries (Rust panic locations, C `__FILE__`) are rewritten to
/// these, so one commit gives the same bytes in any folder, under any user name. `bundle` fails if one is left.
const REMAP_WORKSPACE: &str = "/iceberg";
const REMAP_CARGO_HOME: &str = "/cargo";
const REMAP_RUSTUP_HOME: &str = "/rustup";
/// Build scripts that hand the C compiler 8.3 short paths on Windows (aws-lc-sys does, against MAX_PATH). Short names
/// depend on the machine's folder history (`AWS-LC~1` or `~2`), so these crates' short folders are remapped too.
const SHORT_PATH_CRATES: &[&str] = &["aws-lc-sys"];
/// Set for the UI's build script: an installed app finds Python next to itself, so no build path is compiled in.
const BUNDLE_BUILD_ENV: &str = "ICEBERG_BUNDLE_BUILD";
/// Build-machine toolchain parts that end up in Windows binaries but are pinned by neither rust-toolchain.toml nor the
/// manifest: the static C runtime (+crt-static copies libcmt/libvcruntime from MSVC and libucrt from the Windows SDK
/// into every .exe), the import libraries, and the C compiler and headers that build scripts use. BUILD_INFO.json
/// records a sha256 over each set, so two builds that differ for this reason say so. `{arch}`: x64 or arm64; `{host}`:
/// the build machine's (Hostx64, Hostarm64); `{sdk}`: the SDK version folder.
const MSVC_TOOL_DIRS: &[&str] = &["include", "lib/{arch}", "bin/{host}/{arch}"];
const WINDOWS_SDK_DIRS: &[&str] = &["Include/{sdk}/ucrt", "Include/{sdk}/um", "Include/{sdk}/shared", "Lib/{sdk}/ucrt/{arch}", "Lib/{sdk}/um/{arch}"];
/// Where Visual Studio's locator and the Windows 10/11 SDK are installed by default (used when the build does not run
/// in a developer prompt, which sets VCToolsInstallDir, WindowsSdkDir and WindowsSDKVersion).
const VSWHERE: &str = r"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe";
const WINDOWS_KITS: &str = r"C:\Program Files (x86)\Windows Kits\10";

// `cargo xtask <command>`. Everything the build downloads comes from deps/manifest.toml and is checked against its
// sha256 before use, so the same commit gives the same installer inputs on any machine, today or later.
//
//   fetch   [--target T] [name...]     download + verify + unpack into target/deps/<T>/<name>/
//   lock                                regenerate uv.lock from pyproject.toml (pinned uv and Python)
//   check                               manifest complete, uv.lock current
//   modelpack [--ollama-store DIR]      copy the pinned models out of an Ollama store + Prompt Guard into target/modelpack/
//   bundle  --target T --flavour F      assemble the install tree (F: full | small)
//   package --target T --flavour F      turn the bundle into the installer (.exe / .dmg / .tar.xz), split for upload
//   all     --target T --flavour F      bundle + package

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufWriter, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use serde::Deserialize;
use sha2::{Digest, Sha256};

type R<T> = Result<T, String>;

#[derive(Deserialize)]
struct Manifest {
    targets: BTreeMap<String, Target>,
    artifact: BTreeMap<String, Artifact>,
    #[serde(rename = "crate", default)]
    crates: BTreeMap<String, Crate>,
    models: Models,
}

#[derive(Deserialize)]
struct Target {
    rust: String,
}

#[derive(Deserialize)]
struct Artifact {
    role: String,
    version: String,
    licence: String,
    #[serde(default)]
    strip: usize,
    /// "archive" (default) or "exe" (a program that is run, not unpacked, e.g. the Inno Setup installer).
    #[serde(default)]
    kind: Option<String>,
    targets: BTreeMap<String, Entry>,
}

#[derive(Deserialize, Clone)]
struct Entry {
    url: Option<String>,
    sha256: Option<String>,
    same_as: Option<String>,
    strip: Option<usize>,
    /// A file too big for one release asset, stored as parts that are joined in order; `sha256` is the whole file's.
    #[serde(default)]
    parts: Vec<Part>,
    /// Extension that names the archive format when the URL does not end with it.
    format: Option<String>,
}

#[derive(Deserialize, Clone)]
struct Part {
    url: String,
    sha256: String,
    /// Bytes; lets the app show download progress.
    #[serde(default)]
    size: u64,
}

#[derive(Deserialize)]
struct Crate {
    version: String,
    #[serde(default)]
    features: Vec<String>,
    binary: String,
    licence: String,
}

#[derive(Deserialize)]
struct Models {
    ollama: Vec<OllamaModel>,
    prompt_guard: String,
}

#[derive(Deserialize)]
struct OllamaModel {
    name: String,
    tag: String,
    /// First 12 hex digits of the sha256 of the model's manifest (what `ollama list` shows as ID).
    id: String,
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("xtask: {e}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> R<()> {
    let root = repo_root()?;
    std::env::set_current_dir(&root).map_err(|e| e.to_string())?;
    let m = load_manifest()?;
    let opt = |name: &str| args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone());
    let free: Vec<&String> = args.iter().skip(1).filter(|a| !a.starts_with("--")).filter(|a| !args.windows(2).any(|w| w[0].starts_with("--") && &w[1] == *a)).collect();
    let target = opt("--target").unwrap_or_else(host_target);
    match args.first().map(String::as_str) {
        Some("fetch") => {
            let names: Vec<String> = if free.is_empty() {
                // Not the model pack (4.9 GB, needs a token): `bundle --flavour full` fetches it, or name it: `fetch models`.
                m.artifact.iter().filter(|(n, a)| *n != "models" && entry(a, n, &target).is_ok()).map(|(n, _)| n.clone()).collect()
            } else {
                free.iter().map(|s| s.to_string()).collect()
            };
            for n in names {
                fetch(&m, &target, &n)?;
            }
            Ok(())
        }
        Some("lock") => lock(&m),
        Some("check") => check(&m),
        Some("modelpack") => modelpack(&m, opt("--ollama-store").map(PathBuf::from)),
        Some("bundle") => bundle(&m, &target, &flavour(opt("--flavour"))?).map(|_| ()),
        Some("package") => package(&m, &target, &flavour(opt("--flavour"))?),
        Some("all") => {
            let f = flavour(opt("--flavour"))?;
            bundle(&m, &target, &f)?;
            package(&m, &target, &f)
        }
        _ => Err("usage: cargo xtask fetch|lock|check|modelpack|bundle|package|all [--target T] [--flavour full|small]".into()),
    }
}

fn flavour(f: Option<String>) -> R<String> {
    match f.as_deref() {
        Some("full") | None => Ok("full".into()),
        Some("small") => Ok("small".into()),
        Some(o) => Err(format!("unknown flavour {o} (full | small)")),
    }
}

fn repo_root() -> R<PathBuf> {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    here.parent().map(Path::to_path_buf).ok_or("no repo root".into())
}

fn load_manifest() -> R<Manifest> {
    let text = fs::read_to_string(MANIFEST).map_err(|e| format!("{MANIFEST}: {e}"))?;
    toml::from_str(&text).map_err(|e| format!("{MANIFEST}: {e}"))
}

/// The manifest target name of this machine.
fn host_target() -> String {
    let os = if cfg!(windows) { "windows" } else if cfg!(target_os = "macos") { "macos" } else { "linux" };
    format!("{os}-{}", std::env::consts::ARCH)
}

fn is_windows(target: &str) -> bool {
    target.starts_with("windows")
}

fn exe(target: &str, stem: &str) -> String {
    if is_windows(target) { format!("{stem}.exe") } else { stem.to_owned() }
}

// ------------------------------------------------------------------------------------------------------------ fetch

/// The entry for `target`, following `same_as`.
fn entry<'a>(a: &'a Artifact, name: &str, target: &str) -> R<(&'a Entry, String)> {
    let mut t = target.to_owned();
    for _ in 0..4 {
        let e = a.targets.get(&t).or_else(|| a.targets.get("any")).ok_or_else(|| format!("{name} has no entry for {target}"))?;
        match &e.same_as {
            Some(other) => t = other.clone(),
            None => return Ok((e, t)),
        }
    }
    Err(format!("{name}: same_as loop for {target}"))
}

/// Download (or reuse) and unpack one artifact for one target. Returns the unpacked folder (or the file, for kind exe).
fn fetch(m: &Manifest, target: &str, name: &str) -> R<PathBuf> {
    let a = m.artifact.get(name).ok_or_else(|| format!("{name} is not in {MANIFEST}"))?;
    let (e, _) = entry(a, name, target)?;
    let sha = e.sha256.clone().ok_or_else(|| format!("{name}/{target}: no sha256"))?;
    let url = e.url.clone().or_else(|| e.parts.first().map(|p| p.url.clone())).ok_or_else(|| format!("{name}/{target}: no url"))?;
    let file = download(name, e, &sha)?;
    if a.kind.as_deref() == Some("exe") {
        return Ok(file);
    }
    let dest = Path::new(DEPS_DIR).join(target).join(name);
    if fs::read_to_string(dest.join(FETCH_MARKER)).is_ok_and(|s| s.trim() == sha) {
        return Ok(dest);
    }
    let tmp = dest.with_extension("partial");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let format = e.format.clone().unwrap_or_else(|| url.clone());
    unpack(&file, &format, &tmp, e.strip.unwrap_or(a.strip))?;
    fs::write(tmp.join(FETCH_MARKER), &sha).map_err(|e| e.to_string())?;
    let _ = fs::remove_dir_all(&dest);
    fs::rename(&tmp, &dest).map_err(|e| format!("rename {}: {e}", dest.display()))?;
    eprintln!("  unpacked {name} {} for {target}", a.version);
    Ok(dest)
}

fn download(name: &str, e: &Entry, sha: &str) -> R<PathBuf> {
    let dir = std::env::var_os(CACHE_DIR_ENV).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(CACHE_DIR));
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let cached = dir.join(sha);
    if cached.is_file() && sha256_file(&cached)? == sha {
        return Ok(cached);
    }
    let sources: Vec<(String, Option<String>)> = match &e.url {
        Some(u) => vec![(u.clone(), None)],
        None => e.parts.iter().map(|p| (p.url.clone(), Some(p.sha256.clone()))).collect(),
    };
    let mut pieces = Vec::new();
    for (i, (url, part_sha)) in sources.iter().enumerate() {
        let piece = cached.with_extension(format!("part{i}"));
        eprintln!("  downloading {name}: {url}");
        curl(url, &piece)?;
        if let Some(want) = part_sha {
            let got = sha256_file(&piece)?;
            if &got != want {
                let _ = fs::remove_file(&piece);
                return Err(format!("{url}: sha256 {got}, manifest says {want}"));
            }
        }
        pieces.push(piece);
    }
    let tmp = cached.with_extension("partial");
    if pieces.len() == 1 {
        fs::rename(&pieces[0], &tmp).map_err(|e| e.to_string())?;
    } else {
        let mut out = BufWriter::new(fs::File::create(&tmp).map_err(|e| e.to_string())?);
        for p in &pieces {
            io::copy(&mut fs::File::open(p).map_err(|e| e.to_string())?, &mut out).map_err(|e| e.to_string())?;
        }
        out.flush().map_err(|e| e.to_string())?;
        drop(out);
        for p in &pieces {
            let _ = fs::remove_file(p);
        }
    }
    let got = sha256_file(&tmp)?;
    if got != sha {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{name}: downloaded file has sha256 {got}, {MANIFEST} says {sha}. Not used."));
    }
    fs::rename(&tmp, &cached).map_err(|e| e.to_string())?;
    Ok(cached)
}

/// curl (Windows 10+, macOS and Linux ship it): resumes a partial file, retries, and gives up on a stalled transfer
/// (below CURL_MIN_RATE bytes/s for CURL_STALL_S). Honours HTTPS_PROXY / ALL_PROXY. The sha256 check decides anyway.
fn curl(url: &str, out: &Path) -> R<()> {
    let token = TOKEN_ENV.iter().find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()));
    let (get, headers) = match (github_release_file(url), token) {
        (Some((owner_repo, tag, name)), Some(t)) if PRIVATE_RELEASE_REPOS.iter().any(|r| r.eq_ignore_ascii_case(&owner_repo)) => {
            let auth = format!("header = \"Authorization: Bearer {}\"
", t.trim());
            let asset = github_asset_api_url(&owner_repo, &tag, &name, &auth)?;
            (asset, format!("{auth}header = \"Accept: application/octet-stream\"
"))
        }
        _ => (url.to_string(), String::new()),
    };
    let mut last = String::new();
    for _ in 0..CURL_ATTEMPTS {
        let mut c = Command::new("curl");
        c.args(["-fL", "--proto", "=https", "--connect-timeout", "30", "--retry", "3", "--retry-delay", "3", "-C", "-"])
            .args(["--speed-limit", &CURL_MIN_RATE.to_string(), "--speed-time", &CURL_STALL_S.to_string(), "-sS", "-o"])
            .arg(out)
            .arg(&get);
        let st = run_with_config(&mut c, &headers, false)?.0;
        if st.success() {
            return Ok(());
        }
        last = format!("curl {url} exited with {st}");
        eprintln!("  {last}; resuming");
    }
    Err(last)
}

/// `https://github.com/<owner>/<repo>/releases/download/<tag>/<file>` → (owner/repo, tag, file).
fn github_release_file(url: &str) -> Option<(String, String, String)> {
    let rest = url.strip_prefix("https://github.com/")?;
    let p: Vec<&str> = rest.split('/').collect();
    (p.len() == 6 && p[2] == "releases" && p[3] == "download").then(|| (format!("{}/{}", p[0], p[1]), p[4].to_string(), p[5].to_string()))
}

/// The API URL of a release file, found with the token (curl config lines in `auth`).
fn github_asset_api_url(owner_repo: &str, tag: &str, name: &str, auth: &str) -> R<String> {
    let api = format!("https://api.github.com/repos/{owner_repo}/releases/tags/{tag}");
    let mut c = Command::new("curl");
    c.args(["-fsS", "--proto", "=https", "--connect-timeout", "30", "--retry", "3", "-H", "Accept: application/vnd.github+json"]).arg(&api);
    let (st, body) = run_with_config(&mut c, auth, true)?;
    if !st.success() {
        return Err(format!("{api}: curl exited with {st} (is the token allowed to read this repository?)"));
    }
    let v: serde_json::Value = serde_json::from_slice(&body).map_err(|e| format!("{api}: {e}"))?;
    v["assets"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["name"] == name))
        .and_then(|x| x["url"].as_str())
        .map(str::to_string)
        .ok_or_else(|| format!("{api}: no file named {name} in release {tag}"))
}

/// Runs curl with extra config lines (`-K -`) on stdin, so a token never appears in a process list or a log.
fn run_with_config(c: &mut Command, config: &str, capture: bool) -> R<(std::process::ExitStatus, Vec<u8>)> {
    use std::process::Stdio;
    if config.is_empty() {
        return if capture {
            let o = c.output().map_err(|e| format!("curl: {e}"))?;
            Ok((o.status, o.stdout))
        } else {
            Ok((c.status().map_err(|e| format!("curl: {e}"))?, Vec::new()))
        };
    }
    c.args(["-K", "-"]).stdin(Stdio::piped());
    if capture {
        c.stdout(Stdio::piped());
    }
    let mut child = c.spawn().map_err(|e| format!("curl: {e}"))?;
    child.stdin.take().unwrap().write_all(config.as_bytes()).map_err(|e| e.to_string())?;
    let o = child.wait_with_output().map_err(|e| e.to_string())?;
    Ok((o.status, o.stdout))
}

/// `rel` with its first `strip` components dropped, refusing anything that would land outside the destination.
/// macOS metadata (`._name` AppleDouble files, `__MACOSX/`) is dropped too: it is not content, and macOS turns it
/// into extended attributes when the tree is copied into a .dmg, so the installed tree would never match BUILD_INFO.
fn safe_rel(rel: &Path, strip: usize) -> Option<PathBuf> {
    let parts: Vec<_> = rel.components().collect();
    if parts.iter().any(|c| !matches!(c, Component::Normal(_) | Component::CurDir)) {
        return None;
    }
    let mac_meta = |c: &Component| matches!(c, Component::Normal(n) if n.to_string_lossy().starts_with("._") || *n == "__MACOSX");
    if parts.iter().any(mac_meta) {
        return None;
    }
    let kept: PathBuf = parts.into_iter().filter(|c| matches!(c, Component::Normal(_))).skip(strip).collect();
    (!kept.as_os_str().is_empty()).then_some(kept)
}

fn unpack(file: &Path, format: &str, dest: &Path, strip: usize) -> R<()> {
    let f = fs::File::open(file).map_err(|e| e.to_string())?;
    let f = io::BufReader::new(f);
    if format.ends_with(".zip") {
        let mut z = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
        for i in 0..z.len() {
            let mut entry = z.by_index(i).map_err(|e| e.to_string())?;
            let Some(rel) = entry.enclosed_name().and_then(|p| safe_rel(&p, strip)) else { continue };
            let out = dest.join(rel);
            if entry.is_dir() {
                fs::create_dir_all(&out).map_err(|e| e.to_string())?;
                continue;
            }
            if let Some(p) = out.parent() {
                fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            let mut w = fs::File::create(&out).map_err(|e| format!("{}: {e}", out.display()))?;
            io::copy(&mut entry, &mut w).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            if let Some(mode) = entry.unix_mode() {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out, fs::Permissions::from_mode(mode));
            }
        }
        return Ok(());
    }
    let reader: Box<dyn Read> = if format.ends_with(".tar.gz") || format.ends_with(".tgz") {
        Box::new(flate2::read::GzDecoder::new(f))
    } else if format.ends_with(".tar.xz") {
        let mut data = Vec::new();
        lzma_rs::xz_decompress(&mut io::BufReader::new(f), &mut data).map_err(|e| format!("xz: {e:?}"))?;
        Box::new(io::Cursor::new(data))
    } else if format.ends_with(".tar.zst") {
        Box::new(ruzstd::decoding::StreamingDecoder::new(f).map_err(|e| format!("zstd: {e}"))?)
    } else if format.ends_with(".tar") {
        Box::new(f)
    } else {
        return Err(format!("unknown archive format: {format}"));
    };
    let mut t = tar::Archive::new(reader);
    t.set_preserve_permissions(true);
    for entry in t.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path().map_err(|e| e.to_string())?.into_owned();
        let Some(rel) = safe_rel(&path, strip) else { continue };
        let out = dest.join(rel);
        if let Some(p) = out.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        entry.unpack(&out).map_err(|e| format!("{}: {e}", out.display()))?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------------------- lock, check

fn tool(m: &Manifest, name: &str, rel_exe: &[&str]) -> R<PathBuf> {
    let host = host_target();
    let dir = fetch(m, &host, name)?;
    let p = rel_exe.iter().fold(dir, |p, part| p.join(part));
    p.is_file().then_some(p.clone()).ok_or_else(|| format!("{} missing after fetch", p.display()))
}

fn uv(m: &Manifest) -> R<PathBuf> {
    let host = host_target();
    tool(m, "uv", &[&exe(&host, "uv")])
}

fn host_python(m: &Manifest) -> R<PathBuf> {
    let host = host_target();
    let dir = fetch(m, &host, "python")?;
    Ok(python_exe(&dir, &host))
}

fn python_exe(home: &Path, target: &str) -> PathBuf {
    if is_windows(target) { home.join("python.exe") } else { home.join("bin").join("python3") }
}

/// uv never downloads an interpreter of its own and never reads the user's uv config.
fn uv_cmd(m: &Manifest) -> R<Command> {
    let mut c = Command::new(uv(m)?);
    c.env("UV_PYTHON_DOWNLOADS", "never").env("UV_NO_CONFIG", "1").env("UV_PYTHON", host_python(m)?);
    Ok(c)
}

fn lock(m: &Manifest) -> R<()> {
    sh(uv_cmd(m)?.arg("lock"))
}

fn check(m: &Manifest) -> R<()> {
    let mut problems = Vec::new();
    for (name, a) in &m.artifact {
        for t in m.targets.keys() {
            if a.targets.contains_key(t) || a.targets.contains_key("any") {
                continue;
            }
            if a.role == "runtime" || name == "uv" || name == "python" {
                problems.push(format!("{name} has no entry for {t}"));
            }
        }
        let _ = (&a.version, &a.licence);
    }
    if let Err(e) = sh(uv_cmd(m)?.args(["lock", "--check"])) {
        problems.push(format!("uv.lock is not current with pyproject.toml ({e}); run `cargo xtask lock`"));
    }
    if problems.is_empty() {
        eprintln!("check: ok ({} artifacts, {} targets)", m.artifact.len(), m.targets.len());
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

// ---------------------------------------------------------------------------------------------------------- modelpack

fn ollama_store_default() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("OLLAMA_MODELS") {
        return Some(PathBuf::from(p));
    }
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"))?;
    Some(PathBuf::from(home).join(".ollama").join("models"))
}

/// Copy the pinned models (manifests, their blobs, metadata) out of an Ollama store and the Prompt Guard folder from
/// models/ into target/modelpack/models/, checking every blob's sha256 and every model's id. Writes models.tar too.
fn modelpack(m: &Manifest, store: Option<PathBuf>) -> R<()> {
    let store = store.or_else(ollama_store_default).ok_or("no Ollama store found; pass --ollama-store")?;
    let out = Path::new(MODELPACK_DIR).join("models");
    let _ = fs::remove_dir_all(MODELPACK_DIR);
    let dst = out.join("ollama");
    for model in &m.models.ollama {
        let mut found = false;
        let mut seen = Vec::new();
        for (tree, host) in [("manifests", "registry.ollama.ai"), ("manifests-v2", "ollama.com")] {
            let rel = Path::new(tree).join(host).join("library").join(&model.name).join(&model.tag);
            let src = store.join(&rel);
            let Ok(bytes) = fs::read(&src) else { continue };
            // A store can hold the same tag in both trees (an older Ollama wrote manifests/, 0.40 writes
            // manifests-v2/): only the one whose id is pinned is packed, so the pack holds exactly the pinned model.
            let mut ids = vec![hex(&Sha256::digest(&bytes))];
            copy_layers(&store, &dst, &bytes, &mut ids, false)?;
            if !ids.iter().any(|id| id.starts_with(&model.id)) {
                eprintln!("  {}: ids {:?}, not the pinned {}; skipped", src.display(), ids.iter().map(|i| &i[..12]).collect::<Vec<_>>(), model.id);
                seen.push(src.display().to_string());
                continue;
            }
            copy_file(&src, &dst.join(&rel))?;
            copy_layers(&store, &dst, &bytes, &mut Vec::new(), true)?;
            found = true;
        }
        if !found {
            return Err(format!("{}:{} with id {} is not in {} (ollama pull it first; seen: {seen:?})", model.name, model.tag, model.id, store.display()));
        }
    }
    // Metadata only for the packed blobs: the builder's other models stay out of the pack.
    for blob in fs::read_dir(dst.join("blobs")).map_err(|e| e.to_string())? {
        let name = blob.map_err(|e| e.to_string())?.file_name().to_string_lossy().into_owned();
        let meta = store.join("metadata").join(format!("{name}.json"));
        if meta.is_file() {
            copy_file(&meta, &dst.join("metadata").join(format!("{name}.json")))?;
        }
    }
    // Ollama creates manifests/ at start when it is missing, which would write into the install folder.
    fs::create_dir_all(dst.join("manifests")).and_then(|_| fs::write(dst.join("manifests").join(".keep"), b"")).map_err(|e| e.to_string())?;
    let guard = Path::new("models").join(&m.models.prompt_guard);
    if !guard.join("LICENSE").is_file() {
        return Err(format!("{} (with its LICENSE) is missing", guard.display()));
    }
    copy_tree(&guard, &out.join(&m.models.prompt_guard))?;
    // One uncompressed tar (model weights do not compress), split for upload by `package`.
    let tar_path = Path::new(MODELPACK_DIR).join("iceberg-models.tar");
    write_tar(&out, &tar_path)?;
    let sha = sha256_file(&tar_path)?;
    let parts = split(&tar_path)?;
    println!("model pack: {} ({} bytes), sha256 {sha}", tar_path.display(), fs::metadata(&tar_path).map(|m| m.len()).unwrap_or(0));
    for p in parts {
        println!("  part {} sha256 {}", p.display(), sha256_file(&p)?);
    }
    println!("Upload the parts to a GitHub release and add [artifact.models] to {MANIFEST} with these hashes.");
    Ok(())
}

/// Copy the blobs a manifest names (config and layers), checking each sha256. A manifest list (Ollama's manifests-v2)
/// names sub-manifests, which are blobs themselves: those present locally are copied and followed (a variant never
/// pulled, e.g. the MLX build on Windows, is not in the store and is skipped). Each sub-manifest digest is an id.
/// With `copy` false nothing is copied or hashed: it only collects the ids and checks the blobs exist.
fn copy_layers(store: &Path, dst: &Path, bytes: &[u8], ids: &mut Vec<String>, copy: bool) -> R<()> {
    let man: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    let copy_blob = |d: &str| -> R<Option<Vec<u8>>> {
        let blob = d.replace(':', "-");
        let src = store.join("blobs").join(&blob);
        if !src.is_file() {
            return Ok(None);
        }
        if !copy {
            let small = fs::metadata(&src).map(|m| m.len() < 1 << 20).unwrap_or(false);
            return Ok(Some(if small { fs::read(&src).map_err(|e| e.to_string())? } else { Vec::new() }));
        }
        let got = sha256_file(&src)?;
        if format!("sha256:{got}") != d {
            return Err(format!("{} is corrupt (sha256 {got})", src.display()));
        }
        copy_file(&src, &dst.join("blobs").join(&blob))?;
        Ok(Some(fs::read(&src).map_err(|e| e.to_string()).ok().filter(|b| b.len() < 1 << 20).unwrap_or_default()))
    };
    for sub in man["manifests"].as_array().into_iter().flatten() {
        let Some(d) = sub["digest"].as_str() else { continue };
        match copy_blob(d)? {
            Some(sub_bytes) => {
                ids.push(d.trim_start_matches("sha256:").to_owned());
                copy_layers(store, dst, &sub_bytes, ids, copy)?;
            }
            None => eprintln!("  {d} ({}) is not in the store; skipped", sub["runner"].as_str().unwrap_or("?")),
        }
    }
    for d in std::iter::once(&man["config"]).chain(man["layers"].as_array().into_iter().flatten()).filter_map(|l| l["digest"].as_str()) {
        if copy_blob(d)?.is_none() {
            return Err(format!("blob {d} is missing from {}", store.display()));
        }
    }
    Ok(())
}

fn write_tar(dir: &Path, out: &Path) -> R<()> {
    let f = BufWriter::new(fs::File::create(out).map_err(|e| e.to_string())?);
    let mut t = tar::Builder::new(f);
    t.mode(tar::HeaderMode::Deterministic);
    t.follow_symlinks(false);
    for rel in walk(dir)? {
        t.append_path_with_name(dir.join(&rel), &rel).map_err(|e| e.to_string())?;
    }
    t.into_inner().and_then(|mut f| f.flush()).map_err(|e| e.to_string())
}

/// Split `file` into .001, .002 ... parts of PART_SIZE when it is too big for one release asset. Returns the parts
/// (or the file itself).
fn split(file: &Path) -> R<Vec<PathBuf>> {
    let len = fs::metadata(file).map_err(|e| e.to_string())?.len();
    if len < PART_SIZE {
        return Ok(vec![file.to_path_buf()]);
    }
    let mut src = io::BufReader::new(fs::File::open(file).map_err(|e| e.to_string())?);
    let mut parts = Vec::new();
    for i in 1.. {
        let p = PathBuf::from(format!("{}.{i:03}", file.display()));
        let mut w = BufWriter::new(fs::File::create(&p).map_err(|e| e.to_string())?);
        let n = io::copy(&mut (&mut src).take(PART_SIZE), &mut w).map_err(|e| e.to_string())?;
        w.flush().map_err(|e| e.to_string())?;
        if n == 0 {
            drop(w);
            let _ = fs::remove_file(&p);
            break;
        }
        parts.push(p);
    }
    Ok(parts)
}

// -------------------------------------------------------------------------------------------------------------- bundle

/// Where the install tree's root is inside the bundle folder (macOS: inside the .app).
fn install_root(stage: &Path, target: &str) -> PathBuf {
    if target.starts_with("macos") { stage.join(format!("{APP_NAME}.app")).join("Contents").join("Resources") } else { stage.join(APP_NAME) }
}

fn bundle(m: &Manifest, target: &str, flavour: &str) -> R<PathBuf> {
    let t = m.targets.get(target).ok_or_else(|| format!("unknown target {target}; known: {:?}", m.targets.keys()))?;
    let stage = Path::new(BUNDLE_DIR).join(target).join(flavour);
    let _ = fs::remove_dir_all(&stage);
    let root = install_root(&stage, target);
    fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let root = strip_verbatim(root);
    eprintln!("bundle {target} {flavour} -> {}", root.display());
    let repro = Repro::new()?;

    // 1. Python and the locked wheels.
    let py_home = root.join("python");
    copy_tree(&fetch(m, target, "python")?, &py_home)?;
    let _ = fs::remove_file(py_home.join(FETCH_MARKER));
    // .pyc written by whatever ran this Python before (tests, uv), timestamped; all are compiled again below.
    remove_dirs_named(&py_home, "__pycache__")?;
    let py = python_exe(&py_home, target);
    let req = Path::new(BUNDLE_DIR).join(target).join(format!("requirements-{flavour}.txt"));
    sh(uv_cmd(m)?.args(["export", "--frozen", "--no-dev", "--no-emit-project", "--no-header", "--format", "requirements-txt", "-o"]).arg(&req))?;
    let mut install = uv_cmd(m)?;
    install
        .args(["pip", "install", "--require-hashes", "--no-deps", "--link-mode", "copy", "--break-system-packages", "--index-strategy", "unsafe-best-match", "--extra-index-url", PYTORCH_INDEX, "--python"])
        .arg(&py)
        .arg("-r")
        .arg(&req)
        .env_remove("UV_PYTHON")
        // One wheel at a time, in the lock's order: some wheels ship the same file (eth-abi, eth-rlp and hexbytes each
        // have a top-level docs/conf.py); in parallel, which copy is left would vary between builds.
        .env("UV_CONCURRENT_INSTALLS", "1");
    sh(&mut install)?;

    // 2. The app's own files: tracked files only.
    let app = root.join("app");
    for rel in git_files()? {
        copy_file(Path::new(&rel), &rel.split('/').fold(app.clone(), |p, s| p.join(s)))?;
    }
    finish_python(&py, &root, &app.join("src"), target)?;

    // 3. Programs the app starts.
    let rt = root.join("runtime");
    for name in ["ollama", "node", "tor", "cvc5"] {
        copy_tree(&fetch(m, target, name)?, &rt.join(name))?;
        let _ = fs::remove_file(rt.join(name).join(FETCH_MARKER));
    }
    // The wallet scripts' packages, exactly as wallet/package-lock.json pins them; no install scripts run. npm runs on
    // the build machine's Node (the target's may not run here: Windows ARM is built on x64) and picks optional
    // platform packages for the target.
    let host = host_target();
    // Absolute: npm runs with app/wallet as its working directory.
    let host_node = std::path::absolute(fetch(m, &host, "node")?).map_err(|e| e.to_string())?;
    let (node, npm) = if is_windows(&host) {
        (host_node.join("node.exe"), host_node.join("node_modules").join("npm").join("bin").join("npm-cli.js"))
    } else {
        (host_node.join("bin").join("node"), host_node.join("lib").join("node_modules").join("npm").join("bin").join("npm-cli.js"))
    };
    let npm_os = if is_windows(target) { "win32" } else if target.starts_with("macos") { "darwin" } else { "linux" };
    let npm_cpu = if target.ends_with("aarch64") { "arm64" } else { "x64" };
    sh(Command::new(&node)
        .arg(&npm)
        .args(["ci", "--omit=dev", "--ignore-scripts", "--no-audit", "--no-fund", &format!("--os={npm_os}"), &format!("--cpu={npm_cpu}")])
        .current_dir(app.join("wallet")))?;
    for (name, c) in &m.crates {
        let built = Path::new("target").join("crates").join(&t.rust);
        let mut cmd = Command::new("cargo");
        // A fixed build folder: by default cargo install builds in a new temporary one, whose name ends up in the binary.
        // --force: an earlier build of the same version would otherwise be kept, whatever flags it was built with.
        cmd.args(["install", "--force", "--locked", "--version", &c.version, "--target", &t.rust, "--target-dir"]).arg(Path::new("target").join("crates-build")).arg("--root").arg(&built).arg(name);
        if !c.features.is_empty() {
            cmd.args(["--features", &c.features.join(",")]);
        }
        repro.apply(&mut cmd, target, &[]);
        sh(&mut cmd)?;
        copy_file(&built.join("bin").join(exe(target, &c.binary)), &rt.join(&c.binary).join("bin").join(exe(target, &c.binary)))?;
        let _ = &c.licence;
    }

    // 4. The UI, the engine host (linked against the shipped Python) and the RPC Handler.
    let bin = root.join("bin");
    let mut cargo = Command::new("cargo");
    cargo.args(["build", "--release", "--locked", "-p", "iceberg-frontend", "-p", "iceberg-engine", "--target", &t.rust]).env("PYO3_PYTHON", &py);
    let rpath = if target.starts_with("linux") { Some("$ORIGIN") } else if target.starts_with("macos") { Some("@executable_path") } else { None };
    let link_python: Vec<String> = match rpath {
        Some(origin) => vec!["-L".into(), py_home.join("lib").display().to_string(), "-C".into(), format!("link-arg=-Wl,-rpath,{origin}/../python/lib")],
        None => vec![],
    };
    repro.apply(&mut cargo, target, &link_python);
    sh(&mut cargo)?;
    let out = Path::new("target").join(&t.rust).join("release");
    let ui_dest = if target.starts_with("macos") { stage.join(format!("{APP_NAME}.app")).join("Contents").join("MacOS").join("iceberg") } else { bin.join(exe(target, "iceberg")) };
    copy_file(&out.join(exe(target, "iceberg")), &ui_dest)?;
    copy_file(&out.join(exe(target, "iceberg-engine")), &bin.join(exe(target, "iceberg-engine")))?;
    let mut crawler = Command::new("cargo");
    crawler.args(["build", "--release", "--locked", "--manifest-path", "rpc-handler/Cargo.toml", "--target", &t.rust]);
    repro.apply(&mut crawler, target, &[]);
    sh(&mut crawler)?;
    copy_file(&Path::new("rpc-handler").join("target").join(&t.rust).join("release").join(exe(target, "eth-p2p-crawler")), &bin.join(exe(target, "eth-p2p-crawler")))?;
    // The Verified RPC demo's own handler (a separate crate and lock file), with the same reproducibility flags.
    let mut verified = Command::new("cargo");
    verified.args(["build", "--release", "--locked", "--manifest-path", "verified_rpc/Cargo.toml", "--target", &t.rust]);
    repro.apply(&mut verified, target, &[]);
    sh(&mut verified)?;
    copy_file(&Path::new("verified_rpc").join("target").join(&t.rust).join("release").join(exe(target, "eth-p2p-crawler")), &bin.join(exe(target, VERIFIED_RPC_BIN)))?;
    if std::env::var(FREE_BUILDS_ENV).as_deref() == Ok("1") {
        for dir in ["rpc-handler", "verified_rpc"] {
            let _ = fs::remove_dir_all(Path::new(dir).join("target").join(&t.rust));
        }
    }
    if target.starts_with("macos") {
        mac_fix_libpython(&bin.join("iceberg-engine"), &py_home)?;
        write_info_plist(&stage, &workspace_version()?)?;
    }
    let mut built: Vec<PathBuf> = walk(&bin)?.into_iter().map(|r| bin.join(r)).collect();
    built.push(ui_dest.clone());
    built.extend(m.crates.values().map(|c| rt.join(&c.binary).join("bin").join(exe(target, &c.binary))));
    repro.check(&built)?;

    // 5. Models (full only), licences.
    if flavour == "full" {
        let models = Path::new(MODELPACK_DIR).join("models");
        let src = if models.is_dir() { models } else { fetch(m, "any", "models")? };
        copy_tree(&src.join("ollama"), &app.join("models").join("ollama"))?;
        copy_tree(&src.join(&m.models.prompt_guard), &app.join("models").join(&m.models.prompt_guard))?;
    }
    write_notices(m, &root, target)?;
    if target.starts_with("macos") {
        // Before the hashes are taken: signing changes the files.
        sh(Command::new("codesign").args(["--force", "--deep", "--sign", "-"]).arg(stage.join(format!("{APP_NAME}.app"))))?;
    }

    // 6. BUILD_INFO.json: what this is and the sha256 of every file (checked by `iceberg --doctor`).
    let info_root = if target.starts_with("macos") { stage.join(format!("{APP_NAME}.app")).join("Contents") } else { root.clone() };
    write_build_info(m, &root, &info_root, target, flavour)?;
    // 7. Every file's time is the commit's: the installers store file times (Inno Setup, tar), and today's would make
    // each build's installer differ.
    set_mtimes(&stage, repro.epoch.parse().unwrap_or(0))?;
    eprintln!("bundle ready: {}", root.display());
    Ok(stage)
}

/// Run by the shipped Python after the wheels are installed (argv: install root, app source folder):
/// - removes the console-script launchers uv made for the installed packages: each names the build machine's
///   python by its absolute path, so none can run once installed elsewhere, and the app starts none of them;
/// - compiles every .py (standard library, packages, app) to a hash-checked .pyc whose recorded file name is relative
///   to the install root (a timestamped .pyc with the build folder in it differs on every build).
const FINISH_PYTHON: &str = r#"
import compileall, csv, os, py_compile, sys, sysconfig

def under(root, path):
    root, path = os.path.normcase(os.path.abspath(root)), os.path.normcase(os.path.abspath(path))
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)

def main():
    root, app_src = sys.argv[1], sys.argv[2]
    paths = sysconfig.get_paths()
    stdlib, site, scripts = paths["stdlib"], paths["purelib"], os.path.normcase(os.path.abspath(paths["scripts"]))
    for d in (stdlib, site, scripts, app_src):
        if not under(root, d):
            sys.exit(f"{d} is not inside {root}")
    owners = {}
    for name in sorted(os.listdir(site)):
        info = os.path.join(site, name)
        try:
            with open(os.path.join(info, "INSTALLER")) as f:
                if f.read().strip() != "uv":
                    continue
        except OSError:
            continue
        record = os.path.join(info, "RECORD")
        with open(record, newline="") as f:
            lines = f.read().splitlines(keepends=True)
        keep = []
        for line in lines:
            row = next(csv.reader([line]))
            path = os.path.abspath(os.path.join(site, row[0]))
            if len(row) > 1 and row[1]:
                owners.setdefault(os.path.normcase(path), {})[name] = row[1]
            if os.path.normcase(os.path.dirname(path)) == scripts:
                if os.path.lexists(path):
                    os.remove(path)
            else:
                keep.append(line)
        if keep != lines:
            with open(record, "w", newline="") as f:
                f.writelines(keep)
    clashes = {p: o for p, o in owners.items() if len(set(o.values())) > 1}
    for p, o in sorted(clashes.items()):
        print(f"note: {os.path.relpath(p, site)} differs between {', '.join(sorted(o))} (installed in lock order; the last wins)")
    mode = py_compile.PycInvalidationMode.UNCHECKED_HASH
    for d in [stdlib] + ([] if under(stdlib, site) else [site]) + [app_src]:
        # compileall compares path parts exactly: strip the root as spelled in d. force: replace any .pyc already there.
        # One process, sorted order: marshal marks objects by reference count, which depends on what the process
        # compiled before, so parallel workers (files spread by timing) give different bytes from build to build.
        strip = d[: len(d) - len(os.path.relpath(d, root))].rstrip("\\/")
        compileall.compile_dir(d, quiet=2, workers=1, force=True, stripdir=strip, invalidation_mode=mode)

if __name__ == "__main__":
    main()
"#;

fn finish_python(py: &Path, root: &Path, app_src: &Path, target: &str) -> R<()> {
    let script = Path::new(BUNDLE_DIR).join(target).join("finish_python.py");
    fs::write(&script, FINISH_PYTHON).map_err(|e| e.to_string())?;
    let mut cmd = Command::new(py);
    // Not -I: it would also ignore PYTHONHASHSEED, which must be fixed (a set or frozenset constant is written to the
    // .pyc in hash order). -s -P -B and no other PYTHON* variable give the same isolation; -B: imports write no .pyc.
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("PYTHON") {
            cmd.env_remove(k);
        }
    }
    sh(cmd.args(["-s", "-P", "-B"]).env("PYTHONHASHSEED", "0").arg(&script).arg(root).arg(app_src))
}

/// What makes a compile independent of the folder, user and time it ran in: build-machine path prefixes and what
/// each becomes, and the commit time for build scripts that stamp a date.
struct Repro {
    /// (prefix on this machine, replacement), most specific first.
    maps: Vec<(String, String)>,
    /// Folders that must not appear in a built binary (the prefixes, plus the home and temp folders).
    leaks: Vec<String>,
    epoch: String,
}

impl Repro {
    fn new() -> R<Repro> {
        let abs = |p: PathBuf| strip_verbatim(p.canonicalize().unwrap_or(p)).display().to_string();
        let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).ok_or("no home folder")?;
        let cargo_home = std::env::var_os("CARGO_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".cargo"));
        let rustup_home = std::env::var_os("RUSTUP_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".rustup"));
        let mut maps = vec![
            (abs(PathBuf::from(".")), REMAP_WORKSPACE.to_string()),
            (abs(cargo_home.clone()), REMAP_CARGO_HOME.to_string()),
            (abs(rustup_home), REMAP_RUSTUP_HOME.to_string()),
        ];
        if cfg!(windows) {
            for (long, to) in maps.clone() {
                maps.push((short_path(Path::new(&long)), to));
            }
            for index in fs::read_dir(cargo_home.join("registry").join("src")).into_iter().flatten().flatten() {
                for krate in fs::read_dir(index.path()).into_iter().flatten().flatten() {
                    let name = krate.file_name().to_string_lossy().into_owned();
                    if SHORT_PATH_CRATES.iter().any(|c| name.strip_prefix(c).and_then(|v| v.strip_prefix('-')).is_some_and(|v| v.starts_with(|ch: char| ch.is_ascii_digit()))) {
                        let to = format!("{REMAP_CARGO_HOME}/registry/src/{}/{name}", index.file_name().to_string_lossy());
                        maps.push((short_path(&krate.path()), to));
                    }
                }
            }
        }
        if maps.iter().any(|(from, _)| from.contains(' ')) {
            return Err(format!("reproducible builds need folders without spaces (CFLAGS is split on them): {:?}", maps.iter().map(|m| &m.0).collect::<Vec<_>>()));
        }
        maps.sort_by_key(|(from, _)| std::cmp::Reverse(from.len()));
        maps.dedup_by(|a, b| a.0.eq_ignore_ascii_case(&b.0));
        let mut leaks: Vec<String> = maps.iter().map(|m| m.0.clone()).collect();
        leaks.push(abs(home.clone()));
        if cfg!(windows) {
            leaks.push(short_path(&home));
            leaks.push(abs(std::env::temp_dir()));
            leaks.push(short_path(&std::env::temp_dir()));
        }
        leaks.sort();
        leaks.dedup();
        let out = Command::new("git").args(["log", "-1", "--format=%ct"]).output().map_err(|e| format!("git: {e}"))?;
        let epoch = String::from_utf8_lossy(&out.stdout).trim().to_string();
        Ok(Repro { maps, leaks, epoch })
    }

    /// Set the compiler flags on a cargo command for `target`; `extra` are more rustc flags (one argument each).
    fn apply(&self, cmd: &mut Command, target: &str, extra: &[String]) {
        let mut flags: Vec<String> = Vec::new();
        if is_windows(target) {
            // No dependency on the Visual C++ runtime being installed; a content hash instead of a link time. The linker
            // is the Rust toolchain's lld (pinned by rust-toolchain.toml), not Visual Studio's link.exe: link.exe 14.44
            // builds 35229 and 35230 (a servicing update) gave different bytes, and GitHub updates its image weekly.
            // No .pdb (none is shipped; rustc always passes /DEBUG on MSVC, whatever `strip` says, and lld takes the
            // last one): with /Brepro lld puts a hash of the .pdb in the .exe, and the .pdb holds the build folder's
            // object paths, so another folder gave other bytes.
            flags.extend(["-C", "target-feature=+crt-static", "-C", "linker=rust-lld", "-C", "linker-flavor=lld-link", "-C", "link-arg=/Brepro", "-C", "link-arg=/DEBUG:NONE"].map(String::from));
        }
        // rustc: the last matching prefix wins, so the most specific goes last.
        for (from, to) in self.maps.iter().rev() {
            flags.push(format!("--remap-path-prefix={from}={to}"));
        }
        flags.extend(extra.iter().cloned());
        cmd.env("CARGO_ENCODED_RUSTFLAGS", flags.join("\u{1f}")).env_remove("RUSTFLAGS");
        // C and C++ built by build scripts (cc, cmake). MSVC: the first matching /pathmap wins, case ignored.
        let c = if is_windows(target) {
            std::iter::once("/experimental:deterministic".to_string()).chain(self.maps.iter().map(|(f, t)| format!("/pathmap:{f}={t}"))).collect::<Vec<_>>()
        } else {
            self.maps.iter().rev().map(|(f, t)| format!("-ffile-prefix-map={f}={t}")).collect()
        };
        for var in ["CFLAGS", "CXXFLAGS"] {
            let mut all = std::env::var(var).map(|v| vec![v]).unwrap_or_default();
            all.extend(c.iter().cloned());
            cmd.env(var, all.join(" "));
        }
        cmd.env("SOURCE_DATE_EPOCH", &self.epoch).env(BUNDLE_BUILD_ENV, "1");
    }

    /// Fails when a build-machine folder is written in one of `files`.
    fn check(&self, files: &[PathBuf]) -> R<()> {
        let needles: Vec<Vec<u8>> = self
            .leaks
            .iter()
            .flat_map(|l| [l.clone(), l.replace('\\', "/"), l.replace('/', "\\")])
            .map(|l| l.to_ascii_lowercase().into_bytes())
            .filter(|n| n.len() > 3)
            .collect();
        let mut found = Vec::new();
        for f in files {
            let mut b = fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
            b.make_ascii_lowercase();
            for n in &needles {
                if let Some(at) = find(&b, n) {
                    let end = (at + n.len() + 60).min(b.len());
                    found.push(format!("{}: {}", f.display(), String::from_utf8_lossy(&b[at..end]).split('\0').next().unwrap_or("")));
                    break;
                }
            }
        }
        if found.is_empty() { Ok(()) } else { Err(format!("build-machine paths left in built files (add a remap):\n  {}", found.join("\n  "))) }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    let first = needle[0];
    let mut i = 0;
    while let Some(p) = hay[i..].iter().position(|&b| b == first) {
        let at = i + p;
        if hay[at..].starts_with(needle) {
            return Some(at);
        }
        i = at + 1;
    }
    None
}

/// The 8.3 form of an existing folder (`C:\Users\USERNA~1`); the long form when it has none.
#[cfg(windows)]
fn short_path(p: &Path) -> String {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetShortPathNameW(long: *const u16, short: *mut u16, len: u32) -> u32;
    }
    let long = strip_verbatim(p.canonicalize().unwrap_or_else(|_| p.to_path_buf()));
    let wide: Vec<u16> = long.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
    let mut buf = vec![0u16; 1024];
    let n = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n >= buf.len() {
        return long.display().to_string();
    }
    std::ffi::OsString::from_wide(&buf[..n]).to_string_lossy().into_owned()
}

#[cfg(not(windows))]
fn short_path(p: &Path) -> String {
    strip_verbatim(p.canonicalize().unwrap_or_else(|_| p.to_path_buf())).display().to_string()
}

/// `\\?\C:\...` (from canonicalize) confuses Python and cargo; keep the plain form.
fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) => PathBuf::from(rest),
        None => p,
    }
}

fn git_files() -> R<Vec<String>> {
    let out = Command::new("git").args(["ls-files", "-z", "--"]).args(APP_PATHS).output().map_err(|e| format!("git: {e}"))?;
    if !out.status.success() {
        return Err("git ls-files failed".into());
    }
    Ok(String::from_utf8_lossy(&out.stdout)
        .split('\0')
        .filter(|f| !f.is_empty() && !APP_EXCLUDE.iter().any(|x| f.starts_with(x)) && Path::new(f).is_file())
        .map(str::to_owned)
        .collect())
}

fn workspace_version() -> R<String> {
    let text = fs::read_to_string("Cargo.toml").map_err(|e| e.to_string())?;
    let v: toml::Value = toml::from_str(&text).map_err(|e| e.to_string())?;
    v["workspace"]["package"]["version"].as_str().map(str::to_owned).ok_or("no workspace version".into())
}

fn git(args: &[&str]) -> String {
    Command::new("git").args(args).output().ok().filter(|o| o.status.success()).map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned()).unwrap_or_default()
}

fn write_build_info(m: &Manifest, root: &Path, info_root: &Path, target: &str, flavour: &str) -> R<()> {
    let mut files = serde_json::Map::new();
    let base = info_root;
    for rel in walk(base)? {
        let p = base.join(&rel);
        if p.is_symlink() {
            continue;
        }
        let key = rel.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect::<Vec<_>>().join("/");
        files.insert(key, serde_json::Value::String(sha256_file(&p)?));
    }
    // On macOS the paths are relative to Contents/ (doctor runs from Resources/.., i.e. Contents).
    let versions: serde_json::Map<String, serde_json::Value> = m.artifact.iter().filter(|(_, a)| a.role == "runtime").map(|(k, a)| (k.clone(), serde_json::Value::String(a.version.clone()))).collect();
    let info = serde_json::json!({
        "version": workspace_version()?,
        "commit": git(&["rev-parse", "HEAD"]),
        "dirty": !git(&["status", "--porcelain", "--untracked-files=no"]).is_empty(),
        "target": target,
        "flavour": flavour,
        "manifest_sha256": sha256_file(Path::new(MANIFEST))?,
        "uv_lock_sha256": sha256_file(Path::new("uv.lock"))?,
        "runtime": versions,
        "files_root": if target.starts_with("macos") { "Contents" } else { "." },
        // Small installer: where the app downloads the models on first start (src/llm/model_pack.py).
        "model_pack": model_pack_source(m, flavour),
        "toolchain": toolchain(target),
        "files": files,
    });
    fs::write(root.join("BUILD_INFO.json"), serde_json::to_string_pretty(&info).map_err(|e| e.to_string())?).map_err(|e| e.to_string())
}

/// The build machine's C toolchain, for BUILD_INFO.json (see MSVC_TOOL_DIRS). No paths: the record must not depend on
/// where things are installed, only on what they contain.
fn toolchain(target: &str) -> serde_json::Value {
    if !is_windows(target) {
        let cc = Command::new("cc").arg("--version").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).lines().next().unwrap_or("").trim().to_owned());
        return serde_json::json!({ "cc": cc.unwrap_or_default() });
    }
    let arch = if target.ends_with("aarch64") { "arm64" } else { "x64" };
    let host = if cfg!(target_arch = "aarch64") { "Hostarm64" } else { "Hostx64" };
    let msvc = std::env::var_os("VCToolsInstallDir").map(PathBuf::from).or_else(|| {
        let out = Command::new(VSWHERE).args(["-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"]).output().ok()?;
        let vs = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        let ver = fs::read_to_string(vs.join(r"VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt")).ok()?;
        Some(vs.join(r"VC\Tools\MSVC").join(ver.trim()))
    });
    let kits = std::env::var_os("WindowsSdkDir").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(WINDOWS_KITS));
    // The newest SDK with a C runtime, as the cc crate picks it.
    let sdk = std::env::var("WindowsSDKVersion").ok().map(|v| v.trim_end_matches('\\').to_owned()).or_else(|| {
        let mut v: Vec<String> = fs::read_dir(kits.join("Lib")).ok()?.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.starts_with("10.") && kits.join("Lib").join(n).join("ucrt").is_dir()).collect();
        v.sort_by_key(|n| n.split('.').map(|p| p.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>());
        v.pop()
    });
    let digest = |root: &Path, dirs: &[&str], sdk: &str| -> String {
        let mut h = Sha256::new();
        for d in dirs {
            let rel = d.replace("{arch}", arch).replace("{host}", host).replace("{sdk}", sdk);
            for f in walk(&root.join(&rel)).unwrap_or_default() {
                let name = format!("{rel}/{}", f.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>().join("/"));
                h.update(format!("{name}\t{}\n", sha256_file(&root.join(&rel).join(&f)).unwrap_or_default()));
            }
        }
        hex(&h.finalize())
    };
    let name = |p: &Option<PathBuf>| p.as_ref().and_then(|p| p.file_name()).map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let info = serde_json::json!({
        "msvc": name(&msvc),
        "msvc_sha256": msvc.as_ref().map(|p| digest(p, MSVC_TOOL_DIRS, "")).unwrap_or_default(),
        "windows_sdk": sdk.clone().unwrap_or_default(),
        "windows_sdk_sha256": sdk.as_ref().map(|s| digest(&kits, WINDOWS_SDK_DIRS, s)).unwrap_or_default(),
    });
    eprintln!("toolchain: {info}");
    info
}

fn model_pack_source(m: &Manifest, flavour: &str) -> serde_json::Value {
    let Some(e) = m.artifact.get("models").and_then(|a| entry(a, "models", "any").ok().map(|(e, _)| e)) else { return serde_json::Value::Null };
    if flavour != "small" {
        return serde_json::Value::Null;
    }
    let parts: Vec<serde_json::Value> = if e.parts.is_empty() {
        e.url.iter().map(|u| serde_json::json!({"url": u, "sha256": e.sha256})).collect()
    } else {
        e.parts.iter().map(|p| serde_json::json!({"url": p.url, "sha256": p.sha256, "size": p.size})).collect()
    };
    serde_json::json!({"sha256": e.sha256, "parts": parts})
}

fn write_notices(m: &Manifest, root: &Path, target: &str) -> R<()> {
    let mut s = String::from("Iceberg ships these third-party programs and models, each under its own licence (the licence\nfiles are inside each folder under runtime/ and python/, and in app/models/ for the models).\n\n");
    for (name, a) in &m.artifact {
        if a.role == "runtime" && entry(a, name, target).is_ok() {
            s.push_str(&format!("  {name} {}  ({})\n", a.version, a.licence));
        }
    }
    for (name, c) in &m.crates {
        s.push_str(&format!("  {name} {}  ({})\n", c.version, c.licence));
    }
    s.push_str(&format!("\nLlama Prompt Guard 2 ({}) is licensed under the Llama 4 Community License (app/models/{}/LICENSE).\nBuilt with Llama.\n", m.models.prompt_guard, m.models.prompt_guard));
    fs::write(root.join("THIRD_PARTY_NOTICES.txt"), s).map_err(|e| e.to_string())
}

fn write_info_plist(stage: &Path, version: &str) -> R<()> {
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>{APP_NAME}</string>
<key>CFBundleDisplayName</key><string>{APP_NAME}</string>
<key>CFBundleIdentifier</key><string>{APP_ID}</string>
<key>CFBundleVersion</key><string>{version}</string>
<key>CFBundleShortVersionString</key><string>{version}</string>
<key>CFBundleExecutable</key><string>iceberg</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSMinimumSystemVersion</key><string>14.0</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
"#
    );
    fs::write(stage.join(format!("{APP_NAME}.app")).join("Contents").join("Info.plist"), plist).map_err(|e| e.to_string())
}

/// The engine host must load libpython through @rpath, whatever install name the runtime was built with; then
/// everything changed is signed again (Apple Silicon runs only signed code; ad hoc is enough locally).
fn mac_fix_libpython(engine: &Path, py_home: &Path) -> R<()> {
    let lib = py_home.join("lib").join("libpython3.12.dylib");
    let out = Command::new("otool").arg("-L").arg(engine).output().map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&out.stdout);
    if let Some(old) = text.lines().map(str::trim).find(|l| l.contains("libpython3.12")).and_then(|l| l.split_whitespace().next()) {
        if !old.starts_with("@rpath/") {
            sh(Command::new("install_name_tool").args(["-change", old, "@rpath/libpython3.12.dylib"]).arg(engine))?;
        }
    }
    sh(Command::new("install_name_tool").args(["-id", "@rpath/libpython3.12.dylib"]).arg(&lib))?;
    sh(Command::new("codesign").args(["--force", "--sign", "-"]).arg(&lib))?;
    sh(Command::new("codesign").args(["--force", "--sign", "-"]).arg(engine))
}

// ------------------------------------------------------------------------------------------------------------ package

fn package(m: &Manifest, target: &str, flavour: &str) -> R<()> {
    let stage = Path::new(BUNDLE_DIR).join(target).join(flavour);
    if !stage.is_dir() {
        return Err(format!("{} is missing; run `cargo xtask bundle --target {target} --flavour {flavour}` first", stage.display()));
    }
    let version = workspace_version()?;
    let base = format!("{APP_NAME}-{version}-{target}-{flavour}");
    let dist = Path::new(DIST_DIR);
    fs::create_dir_all(dist).map_err(|e| e.to_string())?;
    let mut made = Vec::new();
    if is_windows(target) {
        made.extend(inno(m, &stage, target, &base, &version)?);
    } else if target.starts_with("macos") {
        let dmg = dist.join(format!("{base}.dmg"));
        let _ = fs::remove_file(&dmg);
        sh(Command::new("hdiutil").args(["create", "-volname", APP_NAME, "-fs", "HFS+", "-format", "ULFO", "-srcfolder"]).arg(&stage).arg(&dmg))?;
        made.extend(split(&dmg)?);
    } else {
        fs::write(stage.join(APP_NAME).join("install.sh"), LINUX_INSTALL).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(stage.join(APP_NAME).join("install.sh"), fs::Permissions::from_mode(0o755));
        }
        let tarball = dist.join(format!("{base}.tar.xz"));
        // Same bytes on every build: sorted entries, the commit's time, no owner names; xz with a fixed thread count
        // (its output depends on single- vs multi-threaded mode, and -T0 picks by the machine's cores).
        let epoch = Command::new("git").args(["log", "-1", "--format=%ct"]).output().map_err(|e| format!("git: {e}"))?;
        let epoch = String::from_utf8_lossy(&epoch.stdout).trim().to_string();
        sh(Command::new("tar")
            .env("XZ_OPT", "-6 -T4")
            .args(["--sort=name", &format!("--mtime=@{epoch}"), "--owner=0", "--group=0", "--numeric-owner", "--format=gnu"])
            .arg("-C")
            .arg(&stage)
            .arg("-cJf")
            .arg(&tarball)
            .arg(APP_NAME))?;
        made.extend(split(&tarball)?);
    }
    let mut sums = String::new();
    for f in &made {
        sums.push_str(&format!("{}  {}\n", sha256_file(f)?, f.file_name().unwrap().to_string_lossy()));
    }
    fs::write(dist.join(format!("{base}.sha256")), &sums).map_err(|e| e.to_string())?;
    eprint!("{sums}");
    Ok(())
}

const LINUX_INSTALL: &str = r#"#!/bin/sh
# Installs Iceberg for this user: the folder this script is in goes to ~/.local/share/iceberg-app, with a menu entry.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
dest="${XDG_DATA_HOME:-$HOME/.local/share}/iceberg-app"
apps="${XDG_DATA_HOME:-$HOME/.local/share}/applications"
if [ "$here" != "$dest" ]; then rm -rf "$dest"; mkdir -p "$(dirname "$dest")"; cp -a "$here" "$dest"; fi
mkdir -p "$apps"
printf '[Desktop Entry]\nType=Application\nName=Iceberg\nExec="%s/bin/iceberg"\nTerminal=false\nCategories=Finance;\n' "$dest" > "$apps/iceberg.desktop"
echo "Installed to $dest. Start it from the app menu, or run $dest/bin/iceberg"
# The window needs desktop libraries that stock desktop distributions have and server images do not.
if command -v ldconfig >/dev/null 2>&1 || [ -x /sbin/ldconfig ]; then
  libs=$( (ldconfig -p 2>/dev/null || /sbin/ldconfig -p 2>/dev/null) || true)
  missing=""
  for lib in libgtk-3.so.0 libxkbcommon.so.0 libxkbcommon-x11.so.0; do
    case "$libs" in *"$lib"*) ;; *) missing="$missing $lib" ;; esac
  done
  if [ -n "$missing" ]; then
    echo "Warning: the window will not open until these libraries are installed:$missing"
    echo "  Debian/Ubuntu: sudo apt install libgtk-3-0 libxkbcommon-x11-0    Fedora: sudo dnf install gtk3 libxkbcommon-x11"
  fi
fi
"#;

fn inno(m: &Manifest, stage: &Path, target: &str, base: &str, version: &str) -> R<Vec<PathBuf>> {
    let setup = fetch(m, &host_target(), "innosetup")?;
    let iscc_dir = Path::new(DEPS_DIR).join(host_target()).join("innosetup");
    let iscc = iscc_dir.join("ISCC.exe");
    if !iscc.is_file() {
        let dir = strip_verbatim(fs::canonicalize(iscc_dir.parent().unwrap()).map_err(|e| e.to_string())?).join("innosetup");
        sh(Command::new(&setup).args(["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-", "/CURRENTUSER", "/NOICONS"]).arg(format!("/DIR={}", dir.display())))?;
    }
    if !iscc.is_file() {
        return Err(format!("Inno Setup did not install to {}", iscc_dir.display()));
    }
    let src = strip_verbatim(fs::canonicalize(stage.join(APP_NAME)).map_err(|e| e.to_string())?);
    let out = strip_verbatim(fs::canonicalize(DIST_DIR).map_err(|e| e.to_string())?);
    let arch = if target == "windows-aarch64" { "arm64" } else { "x64compatible" };
    let (src, out) = (src.display(), out.display());
    let iss = format!(
        r#"[Setup]
AppId={INNO_APP_ID}
AppName={APP_NAME}
AppVersion={version}
AppPublisher=Iceberg
DefaultDirName={{localappdata}}\Programs\{APP_NAME}
DefaultGroupName={APP_NAME}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed={arch}
ArchitecturesInstallIn64BitMode={arch}
OutputDir={out}
OutputBaseFilename={base}
Compression=lzma2/ultra64
SolidCompression=no
DiskSpanning=yes
DiskSliceSize={INNO_SLICE}
UninstallDisplayIcon={{app}}\bin\iceberg.exe
LicenseFile={src}\THIRD_PARTY_NOTICES.txt

[Files]
Source: "{src}\*"; DestDir: "{{app}}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{{autoprograms}}\{APP_NAME}"; Filename: "{{app}}\bin\iceberg.exe"
Name: "{{autodesktop}}\{APP_NAME}"; Filename: "{{app}}\bin\iceberg.exe"; Tasks: desktopicon

[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{{app}}\bin\iceberg.exe"; Description: "Start {APP_NAME}"; Flags: nowait postinstall skipifsilent
"#
    );
    let iss_path = Path::new(BUNDLE_DIR).join(target).join(format!("{base}.iss"));
    fs::write(&iss_path, iss).map_err(|e| e.to_string())?;
    sh(Command::new(&iscc).arg("/Q").arg(&iss_path))?;
    let mut made: Vec<PathBuf> = fs::read_dir(DIST_DIR)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with(base) && !n.to_string_lossy().ends_with(".sha256")))
        .collect();
    made.sort();
    Ok(made)
}

// ---------------------------------------------------------------------------------------------------------- helpers

fn sh(cmd: &mut Command) -> R<()> {
    eprintln!("  $ {:?}", cmd);
    let st = cmd.status().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if st.success() { Ok(()) } else { Err(format!("{:?} exited with {st}", cmd.get_program())) }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn sha256_file(p: &Path) -> R<String> {
    let mut f = fs::File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

fn copy_file(src: &Path, dst: &Path) -> R<()> {
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    fs::copy(src, dst).map(|_| ()).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))
}

/// Every file (and symlink) under `dir`, relative to it, sorted.
fn walk(dir: &Path) -> R<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        for e in fs::read_dir(dir.join(&rel)).map_err(|e| format!("{}: {e}", dir.join(&rel).display()))? {
            let e = e.map_err(|e| e.to_string())?;
            let r = rel.join(e.file_name());
            let ft = e.file_type().map_err(|e| e.to_string())?;
            if ft.is_dir() { stack.push(r) } else { out.push(r) }
        }
    }
    out.sort();
    Ok(out)
}

/// Set the modification time of every file under `dir` (not of symlinks) to `epoch` (seconds).
fn set_mtimes(dir: &Path, epoch: u64) -> R<()> {
    let t = std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(epoch);
    for rel in walk(dir)? {
        let p = dir.join(&rel);
        if fs::symlink_metadata(&p).map_err(|e| e.to_string())?.file_type().is_symlink() {
            continue;
        }
        let mut o = fs::OpenOptions::new();
        #[cfg(windows)]
        {
            // FILE_WRITE_ATTRIBUTES alone: also works on read-only files.
            use std::os::windows::fs::OpenOptionsExt;
            o.access_mode(0x100);
        }
        #[cfg(not(windows))]
        o.read(true);
        o.open(&p).and_then(|f| f.set_modified(t)).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    Ok(())
}

/// Delete every folder called `name` under `dir` (symlinks are not followed).
fn remove_dirs_named(dir: &Path, name: &str) -> R<()> {
    for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let e = e.map_err(|e| e.to_string())?;
        if !e.file_type().map_err(|e| e.to_string())?.is_dir() {
            continue;
        }
        if e.file_name() == name {
            fs::remove_dir_all(e.path()).map_err(|err| format!("{}: {err}", e.path().display()))?;
        } else {
            remove_dirs_named(&e.path(), name)?;
        }
    }
    Ok(())
}

/// Copy a tree, keeping symlinks as symlinks (Unix; Node and Python ship relative ones).
fn copy_tree(src: &Path, dst: &Path) -> R<()> {
    for rel in walk(src)? {
        let s = src.join(&rel);
        let d = dst.join(&rel);
        if let Some(p) = d.parent() {
            fs::create_dir_all(p).map_err(|e| e.to_string())?;
        }
        #[cfg(unix)]
        if s.is_symlink() {
            let link = fs::read_link(&s).map_err(|e| e.to_string())?;
            let _ = fs::remove_file(&d);
            std::os::unix::fs::symlink(link, &d).map_err(|e| e.to_string())?;
            continue;
        }
        fs::copy(&s, &d).map_err(|e| format!("copy {} -> {}: {e}", s.display(), d.display()))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_folder_left_in_a_binary_is_found_in_any_case_and_separator() {
        let dir = std::env::temp_dir().join(format!("xtask-leak-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let clean = dir.join("clean.bin");
        let dirty = dir.join("dirty.bin");
        fs::write(&clean, b"\0panicked at /cargo/registry/src/x.rs\0").unwrap();
        fs::write(&dirty, b"\0C:/USERS/Me/.cargo/registry/src/x.rs\0").unwrap();
        let r = Repro { maps: vec![], leaks: vec![r"C:\Users\me\.cargo".into()], epoch: "0".into() };
        assert!(r.check(&[clean.clone()]).is_ok());
        let err = r.check(&[clean, dirty]).unwrap_err();
        assert!(err.contains("dirty.bin") && !err.contains("clean.bin"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_rel_strips_and_refuses_escapes() {
        assert_eq!(safe_rel(Path::new("python/bin/python3"), 1), Some(PathBuf::from("bin/python3")));
        assert_eq!(safe_rel(Path::new("python"), 1), None);
        assert_eq!(safe_rel(Path::new("../etc/passwd"), 0), None);
        assert_eq!(safe_rel(Path::new("/etc/passwd"), 0), None);
        assert_eq!(safe_rel(Path::new("ollama/lib/._mlx.metallib"), 1), None);
        let (r, t, f) = github_release_file("https://github.com/o/r/releases/download/models-1/iceberg-models.tar.001").unwrap();
        assert_eq!((r.as_str(), t.as_str(), f.as_str()), ("o/r", "models-1", "iceberg-models.tar.001"));
        assert!(github_release_file("https://github.com/o/r/archive/x.tar.gz").is_none());
        assert!(github_release_file("https://example.com/o/r/releases/download/t/f").is_none());
        assert_eq!(safe_rel(Path::new("__MACOSX/ollama/x"), 0), None);
        assert_eq!(safe_rel(Path::new("ollama/lib/mlx.metallib"), 1), Some(PathBuf::from("lib/mlx.metallib")));
    }

    #[test]
    fn manifest_parses_and_covers_every_target() {
        std::env::set_current_dir(repo_root().unwrap()).unwrap();
        let m = load_manifest().unwrap();
        assert_eq!(m.targets.len(), 5);
        for (name, a) in &m.artifact {
            if a.role != "runtime" {
                continue;
            }
            for t in m.targets.keys() {
                let (e, _) = entry(a, name, t).unwrap_or_else(|e| panic!("{e}"));
                assert!(e.sha256.as_deref().is_some_and(|s| s.len() == 64), "{name}/{t}: sha256");
            }
        }
    }

    #[test]
    fn toolchain_record_has_no_paths_and_is_stable() {
        let a = toolchain("windows-x86_64");
        assert_eq!(a, toolchain("windows-x86_64"));
        let s = a.to_string();
        assert!(!s.contains('\\') && !s.contains(":/"), "{s}");
        if cfg!(windows) && Path::new(VSWHERE).is_file() {
            assert!(a["msvc"].as_str().is_some_and(|v| v.starts_with("14.")), "{s}");
            assert_eq!(a["msvc_sha256"].as_str().map(str::len), Some(64), "{s}");
            assert!(a["windows_sdk"].as_str().is_some_and(|v| v.starts_with("10.")), "{s}");
        }
    }

    #[test]
    fn split_keeps_small_files_whole() {
        let dir = std::env::temp_dir().join("xtask-split-test");
        let _ = fs::create_dir_all(&dir);
        let f = dir.join("a.bin");
        fs::write(&f, b"abc").unwrap();
        assert_eq!(split(&f).unwrap(), vec![f]);
    }
}
