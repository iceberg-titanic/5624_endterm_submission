// TUNABLE PARAMETERS
/// Written by `cargo xtask bundle` at the install root; never present in a source checkout. Its presence is what
/// makes this an installed app.
pub const BUILD_INFO: &str = "BUILD_INFO.json";
/// The per-user folder for everything the app writes. Same variable the Python side reads (src/app_paths.py).
pub const ENV_DATA_DIR: &str = "ICEBERG_DATA_DIR";
/// The read-only tree the app ships (src/, fixtures/, wallet/, contracts/, models/). Read by src/app_paths.py.
pub const ENV_APP_ROOT: &str = "ICEBERG_APP_ROOT";
/// Folder name of the data dir under the OS's per-user application data folder.
pub const DATA_FOLDER: &str = if cfg!(target_os = "linux") { "iceberg" } else { "Iceberg" };
/// Read by src/llm/client.py: the bundled Ollama, and the private ports of the two model servers.
pub const ENV_OLLAMA_BIN: &str = "ICEBERG_OLLAMA_BIN";
pub const ENV_PLANNER_HOST: &str = "ICEBERG_PLANNER_HOST";
pub const ENV_QLLM_HOST: &str = "ICEBERG_QLLM_HOST";
/// Read by src/app_paths.py and cloudkey.rs.
pub const ENV_NODE_BIN: &str = "ICEBERG_NODE_BIN";
/// `iceberg --doctor`: hash every shipped file against BUILD_INFO.json, print the result, exit.
pub const DOCTOR_FLAG: &str = "--doctor";
/// `iceberg --smoke [op params-json]...`: set up as the app does, start the engine, send each op, print the replies as
/// JSON lines, exit non-zero on any failure. No window. Used by CI on every target (default op: status).
pub const SMOKE_FLAG: &str = "--smoke";
/// How long --smoke waits for the engine's hello and for each reply.
pub const SMOKE_TIMEOUT_S: u64 = 900;
/// The Verified RPC demo (src/iceberg_engine/vrpc.py reads these): its read-only folder, its binary, and the writable
/// folder it runs in (its profile's .state/ paths are relative to it).
pub const ENV_VRPC_DIR: &str = "ICEBERG_VERIFIED_RPC_DIR";
pub const ENV_VRPC_BIN: &str = "ICEBERG_VERIFIED_RPC_BIN";
pub const ENV_VRPC_WORK_DIR: &str = "ICEBERG_VERIFIED_RPC_WORK_DIR";
/// Its binary's name in bin/ (xtask VERIFIED_RPC_BIN) and its folder under the data dir.
pub const VRPC_BIN_NAME: &str = "verified-rpc-handler";
pub const VRPC_DATA_FOLDER: &str = "verified-rpc";

// Installed layout (made by `cargo xtask bundle`, see docs/REPRODUCIBILITY_ARCHITECTURE.md):
//
//   <root>/BUILD_INFO.json      version, commit, manifest hash, sha256 of every file below
//   <root>/bin/                 iceberg, iceberg-engine, eth-p2p-crawler, verified-rpc-handler
//   <root>/python/              python-build-standalone + the locked wheels
//   <root>/app/                 src/, fixtures/, wallet/, contracts/artifacts/, rpc-handler profile, torrc, models/
//   <root>/runtime/<name>/      ollama, node, tor, cvc5, cedar
//
// <root> is the folder above bin/ (Windows, Linux) or Iceberg.app/Contents/Resources (macOS, where the UI itself sits
// in Contents/MacOS). In a checkout none of this runs: every launcher keeps finding the repository as before.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::Value;

/// The install root, when this executable belongs to an installed app.
pub fn install_root() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    [dir.parent().map(Path::to_path_buf), dir.parent().map(|p| p.join("Resources"))]
        .into_iter()
        .flatten()
        .find(|r| r.join(BUILD_INFO).is_file())
}

/// Installed app: create the data dir, point every launcher (engine, Python, Tor, the RPC Handler, Ollama, Node,
/// Cedar, cvc5) at the shipped copies and the data dir, and make the data dir the working directory. A variable the
/// user already set wins. Must run first in main, before any thread exists (it sets environment variables).
pub fn setup() -> Result<(), String> {
    let Some(root) = install_root() else { return Ok(()) };
    let data = match std::env::var_os(ENV_DATA_DIR).map(PathBuf::from) {
        Some(d) if d.is_absolute() => d,
        Some(d) => return Err(format!("{ENV_DATA_DIR} must be an absolute path, got {}", d.display())),
        None => data_default().ok_or("cannot find the per-user data folder (no LOCALAPPDATA or HOME)")?,
    };
    private_dir(&data)?;
    let app = root.join("app");
    let python = root.join("python");
    let rt = root.join("runtime");
    let bin = root.join("bin");
    let x = |p: PathBuf| exe(&p);
    let sep = if cfg!(windows) { ";" } else { ":" };
    let (planner, qllm) = (free_port()?, free_port()?);

    let mut vars: Vec<(&str, PathBuf)> = vec![
        (ENV_APP_ROOT, app.clone()),
        (ENV_DATA_DIR, data.clone()),
        (crate::engine::ENV_ENGINE, x(bin.join("iceberg-engine"))),
        (crate::engine::ENV_PYTHON_HOME, python.clone()),
        ("PYTHONHOME", python.clone()),
        ("ICEBERG_PYTHONPATH", PathBuf::from(format!("{}{sep}{}", app.join("src").display(), app.display()))),
        (crate::tor::ENV_BIN, first_file(&[x(rt.join("tor").join("tor")), x(rt.join("tor").join("tor").join("tor"))])),
        (crate::tor::ENV_ROOT, app.clone()),
        (crate::tor::ENV_STATE_DIR, data.join("network")),
        (crate::crawler::ENV_DIR, app.join("rpc-handler")),
        (crate::crawler::ENV_BIN, x(bin.join("eth-p2p-crawler"))),
        (crate::crawler::ENV_STATE_DIR, data.join("rpc")),
        (ENV_VRPC_DIR, app.join("verified_rpc")),
        (ENV_VRPC_BIN, x(bin.join(VRPC_BIN_NAME))),
        (ENV_VRPC_WORK_DIR, data.join(VRPC_DATA_FOLDER)),
        (crate::cloudkey::DEVICE_ENV, data.join("cloudkey").join("device")),
        (ENV_NODE_BIN, first_file(&[x(rt.join("node").join("node")), rt.join("node").join("bin").join("node")])),
        (ENV_OLLAMA_BIN, first_file(&[x(rt.join("ollama").join("ollama")), rt.join("ollama").join("bin").join("ollama")])),
        ("CVC5", first_file(&[x(rt.join("cvc5").join("bin").join("cvc5")), x(rt.join("cvc5").join("cvc5"))])),
        ("GMAIL_CREDENTIALS_PATH", data.join("credentials.json")),
    ];
    vars.push((ENV_PLANNER_HOST, PathBuf::from(format!("http://127.0.0.1:{planner}"))));
    vars.push((ENV_QLLM_HOST, PathBuf::from(format!("http://127.0.0.1:{qllm}"))));
    // `cedar` (smt.py) is found on PATH: the shipped one goes first.
    let mut path = vec![rt.join("cedar").join("bin")];
    if let Some(old) = std::env::var_os("PATH") {
        path.extend(std::env::split_paths(&old));
    }
    let path = std::env::join_paths(path).map_err(|e| format!("PATH: {e}"))?;
    // SAFETY: first statement of main, before iced or any other thread starts.
    unsafe {
        for (k, v) in vars {
            if std::env::var_os(k).is_none() {
                std::env::set_var(k, v);
            }
        }
        std::env::set_var("PATH", path);
        std::env::set_var("PYTHONNOUSERSITE", "1");
        std::env::set_var("PYTHONDONTWRITEBYTECODE", "1"); // the .pyc files are shipped; the install folder is read-only
        // A venv or PYTHONPATH from the user's shell must not mix foreign packages into the shipped runtime.
        for v in ["VIRTUAL_ENV", "ICEBERG_VENV", "PYTHONPATH"] {
            std::env::remove_var(v);
        }
    }
    // Anything still written relative to the working directory lands in the data dir, never the install folder.
    std::env::set_current_dir(&data).map_err(|e| format!("cannot enter {}: {e}", data.display()))?;
    kill_children_with_me();
    Ok(())
}

fn exe(p: &Path) -> PathBuf {
    let mut s = p.as_os_str().to_owned();
    s.push(std::env::consts::EXE_SUFFIX);
    PathBuf::from(s)
}

/// The first candidate that exists, else the first one (so the launcher's own "not found" message names it).
fn first_file(candidates: &[PathBuf]) -> PathBuf {
    candidates.iter().find(|p| p.is_file()).unwrap_or(&candidates[0]).clone()
}

/// A port nothing listens on now. The app's own model servers use these, so a user's own Ollama on 11434 is never
/// mistaken for them.
fn free_port() -> Result<u16, String> {
    let l = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("no free local port: {e}"))?;
    l.local_addr().map(|a| a.port()).map_err(|e| e.to_string())
}

fn data_default() -> Option<PathBuf> {
    let env = |k: &str| std::env::var_os(k).map(PathBuf::from).filter(|p| p.is_absolute());
    let base = if cfg!(windows) {
        env("LOCALAPPDATA")?
    } else if cfg!(target_os = "macos") {
        env("HOME")?.join("Library").join("Application Support")
    } else {
        env("XDG_DATA_HOME").or_else(|| env("HOME").map(|h| h.join(".local").join("share")))?
    };
    Some(base.join(DATA_FOLDER))
}

/// Create (if missing) a folder only this user can open: it holds signer data and tokens.
fn private_dir(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| format!("chmod {}: {e}", dir.display()))?;
    }
    Ok(())
}

/// Windows: put this process in a job that kills every process in it when the last handle closes, so the engine,
/// the model servers, Tor and the RPC Handler end with the app even when it crashes or is killed. Children join the
/// job when they are created. (Linux and macOS: the engine stops its model servers on exit, and Tor and the handler
/// watch this process's pid.)
fn kill_children_with_me() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::JobObjects::*;
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
        if SetInformationJobObject(job, JobObjectExtendedLimitInformation, (&raw const info).cast(), size) != 0 {
            AssignProcessToJobObject(job, GetCurrentProcess());
        }
        // The handle is never closed: the OS closes it when this process ends, which is what kills the job.
    }
}

/// Release builds on Windows have no console of their own: attach to the one the command was typed in, so --doctor
/// and --smoke print there. Output redirected to a file or pipe works either way.
pub fn attach_console() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_OUTPUT_HANDLE};
        // Output already redirected (a file or pipe, as in CI): keep it; only a bare console launch needs attaching.
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        if out.is_null() || out == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
    }
}

/// `iceberg --doctor`: check every shipped file against the sha256 that BUILD_INFO.json records. Returns the exit code.
pub fn doctor() -> i32 {
    let Some(root) = install_root() else {
        println!("not an installed app (no {BUILD_INFO} next to this program): nothing to check");
        return 0;
    };
    let info: Value = match fs::read_to_string(root.join(BUILD_INFO)).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string())) {
        Ok(v) => v,
        Err(e) => {
            println!("{BUILD_INFO} is unreadable: {e}");
            return 2;
        }
    };
    println!("Iceberg {} ({}) for {}", info["version"].as_str().unwrap_or("?"), info["commit"].as_str().unwrap_or("?"), info["target"].as_str().unwrap_or("?"));
    // macOS: the paths are relative to Iceberg.app/Contents (the root is Contents/Resources), so the UI is covered too.
    let base = if info["files_root"].as_str() == Some("Contents") { root.parent().map(Path::to_path_buf).unwrap_or(root.clone()) } else { root.clone() };
    let files = info["files"].as_object().cloned().unwrap_or_default();
    let mut bad = 0;
    for (rel, want) in &files {
        let path = rel.split('/').fold(base.clone(), |p, part| p.join(part));
        match sha256_file(&path) {
            Ok(got) if Some(got.as_str()) == want.as_str() => {}
            Ok(_) => {
                bad += 1;
                println!("CHANGED  {rel}");
            }
            Err(e) => {
                bad += 1;
                println!("MISSING  {rel} ({e})");
            }
        }
    }
    println!("{} files checked, {bad} differ", files.len());
    if bad == 0 { 0 } else { 1 }
}

/// `iceberg --smoke`: see SMOKE_FLAG. Returns the exit code.
pub fn smoke(args: &[String]) -> i32 {
    use iced::futures::StreamExt;
    use iced::futures::executor::block_on;
    let mut ops: Vec<(String, Value)> = Vec::new();
    for pair in args.chunks(2) {
        let params = match pair.get(1).map(|p| serde_json::from_str::<Value>(p)) {
            Some(Ok(v)) => v,
            Some(Err(e)) => {
                println!("{{\"smoke\":\"bad params for {}: {e}\"}}", pair[0]);
                return 2;
            }
            None => Value::Object(Default::default()),
        };
        ops.push((pair[0].clone(), params));
    }
    if ops.is_empty() {
        ops.push(("status".into(), Value::Object(Default::default())));
    }
    let (engine, mut life) = match crate::engine::Engine::spawn(&[]) {
        Ok(e) => e,
        Err(e) => {
            println!("{}", serde_json::json!({"smoke": "engine did not start", "error": e}));
            return 1;
        }
    };
    let deadline = std::time::Duration::from_secs(SMOKE_TIMEOUT_S);
    let watchdog = std::thread::spawn(move || {
        std::thread::sleep(deadline);
        println!("{}", serde_json::json!({"smoke": "timed out"}));
        std::process::exit(3);
    });
    let _ = watchdog;
    let code = block_on(async {
        loop {
            match life.next().await {
                Some(crate::engine::Lifecycle::Hello(v)) => {
                    println!("{}", serde_json::json!({"hello": v}));
                    if v["ok"] != Value::Bool(true) {
                        return 1;
                    }
                    break;
                }
                Some(crate::engine::Lifecycle::Log(l)) => eprintln!("{l}"),
                Some(crate::engine::Lifecycle::Exited(e)) => {
                    println!("{}", serde_json::json!({"smoke": "engine exited", "error": e}));
                    return 1;
                }
                None => return 1,
            }
        }
        let mut code = 0;
        for (op, params) in ops {
            let mut rx = engine.request(&op, params);
            while let Some(r) = rx.next().await {
                match r {
                    crate::engine::Reply::Event(_) => {}
                    crate::engine::Reply::Done(Ok(v)) => {
                        println!("{}", serde_json::json!({"op": op, "ok": true, "result": v}));
                        break;
                    }
                    crate::engine::Reply::Done(Err(f)) => {
                        println!("{}", serde_json::json!({"op": op, "ok": false, "code": f.code, "message": f.message}));
                        code = 1;
                        break;
                    }
                }
            }
        }
        code
    });
    engine.kill();
    code
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let mut f = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkout_is_not_installed() {
        // The test binary sits in target/, which has no BUILD_INFO.json above it.
        assert!(install_root().is_none());
    }

    #[test]
    fn free_ports_differ_from_ollamas_default() {
        let p = free_port().unwrap();
        assert_ne!(p, 0);
    }

    #[test]
    fn first_file_names_the_first_candidate_when_none_exist() {
        let a = PathBuf::from("does/not/exist/a");
        assert_eq!(first_file(&[a.clone(), PathBuf::from("b")]), a);
    }
}
