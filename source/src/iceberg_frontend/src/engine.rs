// TUNABLE PARAMETERS
/// Path to the engine host executable. Default: `iceberg-engine[.exe]` next to this executable.
pub const ENV_ENGINE: &str = "ICEBERG_ENGINE";
/// Python installation whose runtime the engine host embeds (directory holding python3X.dll on Windows).
/// Default: the interpreter `PYO3_PYTHON` pointed at when this crate was built.
pub const ENV_PYTHON_HOME: &str = "ICEBERG_PYTHON_HOME";
/// Largest accepted reply line from the engine. A run record with long prompts is a few MB.
pub const MAX_REPLY_BYTES: u64 = 256 * 1024 * 1024;
/// Grace period for the engine to exit after its stdout closes, before it is killed.
pub const EXIT_GRACE_MS: u64 = 1500;
/// A request with no reply or event for this long is failed with "timeout" and forgotten. Long operations
/// (pipeline runs, Gmail sign-in at 180 s, chain waits in slices of at most 60 s) emit events or return well within it.
pub const REQUEST_IDLE_TIMEOUT_S: u64 = 600;
/// How often the timeout watchdog looks at pending requests.
pub const WATCHDOG_TICK_S: u64 = 5;

// The UI side of the engine connection.
//
// The engine host is a child process. Its stdin/stdout are anonymous pipes created by `spawn`; no other
// process can open them, so there is no endpoint to authenticate. stderr is drained into the log view.
// Each request gets its own channel: zero or more `Reply::Event`, then exactly one `Reply::Done`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use iced::futures::channel::mpsc;
use serde_json::{Value, json};

#[derive(Debug, Clone)]
pub struct Failure {
    pub code: String,
    pub message: String,
}

impl Failure {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self { code: code.into(), message: message.into() }
    }
}

#[derive(Debug, Clone)]
pub enum Reply {
    Event(Value),
    Done(Result<Value, Failure>),
}

#[derive(Debug, Clone)]
pub enum Lifecycle {
    Hello(Value),
    Log(String),
    Exited(String),
}

/// A request waiting for its reply, and when the engine last said anything about it.
struct Waiter {
    tx: mpsc::UnboundedSender<Reply>,
    last: Instant,
}

type Pending = Arc<Mutex<HashMap<u64, Waiter>>>;

pub struct Engine {
    stdin: Mutex<Option<ChildStdin>>,
    pending: Pending,
    next_id: AtomicU64,
    child: Arc<Mutex<Child>>,
    pub pid: u32,
    pub exe: PathBuf,
}

impl Engine {
    /// `env` is added to the child's environment only (never this process's).
    pub fn spawn(env: &[(&str, String)]) -> Result<(Arc<Engine>, mpsc::UnboundedReceiver<Lifecycle>), String> {
        let exe = locate()?;
        let mut cmd = Command::new(&exe);
        cmd.envs(env.iter().map(|(k, v)| (*k, v)));
        cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        python_env(&mut cmd);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = cmd.spawn().map_err(|e| format!("could not start {}: {e}", exe.display()))?;
        let pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().ok_or("engine stdout missing")?;
        let stderr = child.stderr.take().ok_or("engine stderr missing")?;

        let (life_tx, life_rx) = mpsc::unbounded();
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let child = Arc::new(Mutex::new(child));

        let log_tx = life_tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                match line {
                    Ok(l) => {
                        let _ = log_tx.unbounded_send(Lifecycle::Log(l));
                    }
                    Err(_) => break,
                }
            }
        });

        let (reader_pending, reader_child) = (Arc::clone(&pending), Arc::clone(&child));
        std::thread::spawn(move || {
            let reason = read_loop(stdout, &reader_pending, &life_tx);
            let status = wait_exit(&reader_child);
            for (_, w) in reader_pending.lock().map(|mut m| std::mem::take(&mut *m)).unwrap_or_default() {
                let _ = w.tx.unbounded_send(Reply::Done(Err(Failure::new("engine_exited", "The engine stopped before answering."))));
            }
            let _ = life_tx.unbounded_send(Lifecycle::Exited(format!("{reason} ({status})")));
        });

        let watched = Arc::downgrade(&pending);
        std::thread::spawn(move || watchdog(&watched));

        let engine = Engine { stdin: Mutex::new(stdin), pending, next_id: AtomicU64::new(1), child, pid, exe };
        Ok((Arc::new(engine), life_rx))
    }

    /// Send one request. The receiver ends after its `Reply::Done`.
    pub fn request(&self, op: &str, params: Value) -> mpsc::UnboundedReceiver<Reply> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::unbounded();
        if let Ok(mut m) = self.pending.lock() {
            m.insert(id, Waiter { tx: tx.clone(), last: Instant::now() });
        }
        let mut line = json!({"id": id, "op": op, "params": params}).to_string();
        line.push('\n');
        let sent = self
            .stdin
            .lock()
            .ok()
            .and_then(|mut s| s.as_mut().map(|s| s.write_all(line.as_bytes()).and_then(|_| s.flush())))
            .unwrap_or_else(|| Err(std::io::Error::other("engine input closed")));
        if let Err(e) = sent {
            if let Ok(mut m) = self.pending.lock() {
                m.remove(&id);
            }
            let _ = tx.unbounded_send(Reply::Done(Err(Failure::new("engine_down", format!("Engine not reachable: {e}")))));
        }
        rx
    }

    pub fn kill(&self) {
        if let Ok(mut s) = self.stdin.lock() {
            s.take(); // closing stdin asks the host to exit
        }
        if let Ok(mut c) = self.child.lock() {
            let _ = c.kill();
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.kill();
    }
}

fn read_loop(stdout: ChildStdout, pending: &Pending, life: &mpsc::UnboundedSender<Lifecycle>) -> String {
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::with_capacity(64 * 1024);
    loop {
        buf.clear();
        match (&mut reader).take(MAX_REPLY_BYTES + 1).read_until(b'\n', &mut buf) {
            Ok(0) => return "engine closed its output".into(),
            Ok(_) if buf.len() as u64 > MAX_REPLY_BYTES => return "engine reply too large".into(),
            Ok(_) => {}
            Err(e) => return format!("engine output failed: {e}"),
        }
        let Ok(msg) = serde_json::from_slice::<Value>(&buf) else {
            let _ = life.unbounded_send(Lifecycle::Log(format!("[ui] unparseable engine line: {}", String::from_utf8_lossy(&buf).chars().take(200).collect::<String>())));
            continue;
        };
        let kind = msg.get("kind").and_then(Value::as_str).unwrap_or("");
        if kind == "hello" {
            let _ = life.unbounded_send(Lifecycle::Hello(msg));
            continue;
        }
        let Some(id) = msg.get("id").and_then(Value::as_u64) else {
            let _ = life.unbounded_send(Lifecycle::Log(format!("[ui] engine message without id: {}", msg.to_string().chars().take(200).collect::<String>())));
            continue;
        };
        let Ok(mut map) = pending.lock() else { return "internal lock poisoned".into() };
        match kind {
            "event" => {
                if let Some(w) = map.get_mut(&id) {
                    w.last = Instant::now();
                    let _ = w.tx.unbounded_send(Reply::Event(msg.get("event").cloned().unwrap_or(Value::Null)));
                }
            }
            "result" | "error" => {
                if let Some(w) = map.remove(&id) {
                    let done = if kind == "result" {
                        Ok(msg.get("result").cloned().unwrap_or(Value::Null))
                    } else {
                        let e = msg.get("error").cloned().unwrap_or(Value::Null);
                        Err(Failure::new(
                            e.get("code").and_then(Value::as_str).unwrap_or("error"),
                            e.get("message").and_then(Value::as_str).unwrap_or("unknown engine error"),
                        ))
                    };
                    let _ = w.tx.unbounded_send(Reply::Done(done));
                }
            }
            _ => {}
        }
    }
}

/// Fails requests the engine has been silent about for REQUEST_IDLE_TIMEOUT_S, so a wedged engine thread cannot
/// leave a screen waiting forever or grow the pending map without bound. A late reply for a forgotten id is ignored
/// by read_loop. Ends when the engine (the last strong owner of the map) is gone.
fn watchdog(pending: &std::sync::Weak<Mutex<HashMap<u64, Waiter>>>) {
    let limit = Duration::from_secs(REQUEST_IDLE_TIMEOUT_S);
    loop {
        std::thread::sleep(Duration::from_secs(WATCHDOG_TICK_S));
        let Some(pending) = pending.upgrade() else { return };
        let Ok(mut map) = pending.lock() else { return };
        let stale: Vec<u64> = map.iter().filter(|(_, w)| w.last.elapsed() >= limit).map(|(id, _)| *id).collect();
        for id in stale {
            if let Some(w) = map.remove(&id) {
                let _ = w.tx.unbounded_send(Reply::Done(Err(Failure::new(
                    "timeout",
                    format!("The engine did not answer within {REQUEST_IDLE_TIMEOUT_S} s."),
                ))));
            }
        }
    }
}

fn wait_exit(child: &Arc<Mutex<Child>>) -> String {
    let deadline = Instant::now() + Duration::from_millis(EXIT_GRACE_MS);
    loop {
        let Ok(mut c) = child.lock() else { return "unknown status".into() };
        match c.try_wait() {
            Ok(Some(status)) => return status.to_string(),
            Ok(None) if Instant::now() >= deadline => {
                let _ = c.kill();
                return "killed after its output closed".into();
            }
            Ok(None) => {}
            Err(e) => return format!("status unavailable: {e}"),
        }
        drop(c);
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn locate() -> Result<PathBuf, String> {
    if let Some(p) = std::env::var_os(ENV_ENGINE) {
        return Ok(PathBuf::from(p));
    }
    let exe = std::env::current_exe().map_err(|e| format!("cannot locate own executable: {e}"))?;
    let path = exe.with_file_name(format!("iceberg-engine{}", std::env::consts::EXE_SUFFIX));
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!("engine host not found at {} (build it with `cargo build -p iceberg-engine`, or set {ENV_ENGINE})", path.display()))
    }
}

/// The directory holding the Python runtime the engine links against.
pub fn python_home() -> Option<PathBuf> {
    std::env::var_os(ENV_PYTHON_HOME)
        .map(PathBuf::from)
        .or_else(|| option_env!("ICEBERG_BUILD_PYTHON_HOME").filter(|s| !s.is_empty()).map(PathBuf::from))
        .filter(|p| p.is_dir())
}

/// Windows resolves python3X.dll through PATH at process start, and an embedded interpreter cannot
/// find its standard library without PYTHONHOME. Both are set only for the child, never globally.
fn python_env(cmd: &mut Command) {
    #[cfg(windows)]
    if let Some(home) = python_home() {
        let mut paths = vec![home.clone()];
        if let Some(existing) = std::env::var_os("PATH") {
            paths.extend(std::env::split_paths(&existing));
        }
        if let Ok(joined) = std::env::join_paths(paths) {
            cmd.env("PATH", joined);
        }
        if std::env::var_os("PYTHONHOME").is_none() {
            cmd.env("PYTHONHOME", &home);
        }
    }
    #[cfg(not(windows))]
    let _ = cmd;
}
