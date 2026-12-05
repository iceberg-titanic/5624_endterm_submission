// TUNABLE PARAMETERS
/// `off` (or `0`, `false`) keeps the app from starting the RPC Handler; wallet calls then fail until one is running.
pub const ENV_SWITCH: &str = "ICEBERG_RPC_HANDLER";
/// Path to the handler executable. Default: `rpc-handler/target/release/eth-p2p-crawler[.exe]` in the project.
pub const ENV_BIN: &str = "ICEBERG_RPC_HANDLER_BIN";
/// The handler's own folder (holds the profile; its state files are relative to it). Default: `rpc-handler` found
/// above the working directory or this executable.
pub const ENV_DIR: &str = "ICEBERG_RPC_HANDLER_DIR";
/// Where the handler keeps its state files and log (its working directory). Default: the handler's folder. The installed
/// app sets it to a folder in the user's data dir, because the install folder is read-only.
pub const ENV_STATE_DIR: &str = "ICEBERG_RPC_HANDLER_STATE";
pub const HANDLER_DIR: &str = "rpc-handler";
pub const PROFILE: &str = "config.iceberg.sepolia.toml";
/// Must equal `rpc_listen_addr` in the profile and the host and port of `policy_wallet.config.LOCAL_RPC_HANDLER_URL`
/// (a test in each language checks it against the profile).
pub const RPC_ADDR: &str = "127.0.0.1:8000";
/// The Tor client the profile expects (its `tor_socks_addr`; a test checks it). The app starts Tor first (tor.rs) and
/// waits for it; when no Tor is usable, it starts the handler with Tor off (`--tor-enabled false`), so its peer discovery
/// keeps working and Admin shows "Tor is off", instead of the handler waiting 6 s and then sending its outside requests
/// directly.
pub const TOR_SOCKS_ADDR: &str = "127.0.0.1:9150";
/// How long the "is something already answering on the port" check waits (for the handler's port and for Tor's).
pub const PROBE_TIMEOUT_MS: u64 = 300;
/// The handler's output, under its state folder. Truncated at every start.
pub const LOG_FILE: &str = ".state/iceberg-sepolia/handler.log";
/// How long the handler gets to save its state and exit after it is asked to stop. Its own shutdown allows about 5 s.
pub const STOP_GRACE_MS: u64 = 8000;
/// Environment variable the engine reads to tell the Network panel why the handler is not running.
pub const NOTE_ENV: &str = "ICEBERG_RPC_HANDLER_NOTE";
/// Watchdog for a handler the app attached to (one it did not start): how often its port is checked, and how many
/// checks in a row must fail before the app starts its own. The handler closes its port only after it has saved its
/// state, so a closed port means the old one is done writing.
pub const WATCH_EVERY_S: u64 = 3;
pub const WATCH_MISSES: u32 = 2;

// The RPC Handler (rpc-handler/, the "crawler") is a separate local process that answers wallet reads from verified
// state and sends transactions to Ethereum peers. Connecting to peers takes 10-20 s, so the app starts it at launch,
// before the engine, and keeps it for the whole session (an engine restart does not touch it).
//
// Stopping: when the app exits, the handler is asked to stop the way Ctrl+C does (it saves its state, journal and peer
// lists), and killed only if it has not exited within STOP_GRACE_MS. An app that is killed or crashes cannot do this,
// so the handler is also told the app's pid (`--owner-pid`) and shuts itself down the same way within a few seconds
// of the app being gone. (Observed 2026-12-02: a handler outlived an app closed with the window's X and, its Tor
// gone, sent 313 requests directly.) A handler built before that option existed refuses to start: rebuild it.
//
// Ownership: this module kills only a process it started. If something already answers on RPC_ADDR (a handler left
// from an earlier launch, or one started by hand) the app uses it and leaves it running. While attached, `watch`
// checks the port; when that handler goes away (an earlier launch's handler finishing its shutdown, or one stopped by
// hand), the app starts its own. A handler started by hand while the app runs without one then finds the port taken.

use std::fs::{self, File};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Started by this app (pid).
    Started(u32),
    /// Something already answered on the port; used as is, never stopped by the app.
    Attached,
    /// Not started yet: the app waits for the Tor client it started (tor.rs), then starts the handler.
    WaitingForTor,
    /// Switched off with ICEBERG_RPC_HANDLER=off.
    Disabled,
    /// Could not be started; the text says why and what to do.
    Unavailable(String),
}

pub struct Handler {
    child: Option<Child>,
    pub status: Status,
    pub log: Option<PathBuf>,
    /// Why the app started the handler with Tor off (no usable Tor this launch), or None. Tor is not picked up later:
    /// it is decided once per launch.
    pub tor_off: Option<String>,
}

impl Handler {
    /// ICEBERG_RPC_HANDLER is off: the app starts neither the handler nor the Tor client that only it uses.
    pub fn disabled() -> bool {
        switched_off(std::env::var(ENV_SWITCH).ok().as_deref())
    }

    /// The handler is not started at all, or it is already running: the launch need not wait for Tor.
    pub fn ready_without_tor() -> Option<Handler> {
        if Self::disabled() {
            return Some(Handler { child: None, status: Status::Disabled, log: None, tor_off: None });
        }
        answering(RPC_ADDR).then(|| Handler { child: None, status: Status::Attached, log: None, tor_off: None })
    }

    /// No handler process: what is left in the app once its handler has been handed over to be stopped (App::quit).
    pub fn none() -> Handler {
        Handler { child: None, status: Status::Unavailable("the app is closing".into()), log: None, tor_off: None }
    }

    /// The placeholder while the app waits for Tor.
    pub fn waiting() -> Handler {
        Handler { child: None, status: Status::WaitingForTor, log: None, tor_off: None }
    }

    /// Starts the handler (or attaches to one that answers). `tor` is Ok when a Tor client is ready on TOR_SOCKS_ADDR,
    /// else why not: the handler then runs with Tor off.
    pub fn start(tor: Result<(), String>) -> Handler {
        if let Some(h) = Self::ready_without_tor() {
            return h;
        }
        let (dir, bin) = match locate() {
            Ok(found) => found,
            Err(why) => return Handler { child: None, status: Status::Unavailable(why), log: None, tor_off: None },
        };
        match spawn(&dir, &bin, tor.is_ok()) {
            Ok((child, log)) => {
                let pid = child.id();
                Handler { child: Some(child), status: Status::Started(pid), log: Some(log), tor_off: tor.err() }
            }
            Err(why) => Handler { child: None, status: Status::Unavailable(why), log: None, tor_off: None },
        }
    }

    /// The handler this app started has exited by itself (a crash, or a binary built before an option the app passes):
    /// marks it unavailable and returns why. None while it runs, and for a handler the app did not start.
    pub fn exited(&mut self) -> Option<String> {
        let status = self.child.as_mut()?.try_wait().ok().flatten()?;
        self.child = None;
        let log = self.log.as_ref().map(|l| format!(" Its output: {}.", l.display())).unwrap_or_default();
        let why = format!("it stopped by itself ({status}).{log} If it was built before the app, rebuild it: `cargo build --release --locked` in {HANDLER_DIR}/.");
        self.status = Status::Unavailable(why.clone());
        Some(why)
    }

    /// One line for the app's log view.
    pub fn describe(&self) -> String {
        match &self.status {
            Status::Started(pid) if self.tor_off.is_some() => format!(
                "[ui] started the RPC Handler (pid {pid}) with Tor off ({}), so its outside requests show this computer's IP address. Restart the app once Tor works to use it",
                self.tor_off.as_deref().unwrap_or_default()
            ),
            Status::Started(pid) => format!("[ui] started the RPC Handler (pid {pid}); it connects to peers in about 20 s"),
            Status::Attached => format!("[ui] using the RPC Handler already running on {RPC_ADDR}"),
            Status::WaitingForTor => "[ui] the RPC Handler starts once Tor is connected".into(),
            Status::Disabled => format!("[ui] RPC Handler not started ({ENV_SWITCH} is off)"),
            Status::Unavailable(why) => format!("[ui] RPC Handler not started: {why}"),
        }
    }

    /// What the engine shows in the Network panel while the handler does not answer, or None when there is nothing to add.
    pub fn note(&self) -> Option<String> {
        match &self.status {
            Status::Started(_) => Some(match &self.log {
                Some(log) => format!("Started with the app and still connecting (about 20 s). If it never answers, read {}.", log.display()),
                None => "Started with the app and still connecting (about 20 s).".into(),
            } + &self.tor_off.as_deref().map(|why| format!(" Tor is off: {why}.")).unwrap_or_default()),
            Status::Attached => None,
            Status::WaitingForTor => Some("Waiting for Tor to connect; it starts after that.".into()),
            Status::Disabled => Some(format!("Not started: {ENV_SWITCH} is off.")),
            Status::Unavailable(why) => Some(format!("Not started: {why}")),
        }
    }
}

impl Drop for Handler {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            // To the terminal the app was started from, if any: shows that the app's exit reached this point. Written
            // without eprintln!, which panics when stderr fails (stopping the handler swaps this process's console).
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "[ui] stopping the RPC Handler (pid {})", child.id());
            let how = stop(&mut child, Duration::from_millis(STOP_GRACE_MS));
            let _ = writeln!(std::io::stderr(), "[ui] RPC Handler stopped: {how:?}");
        }
    }
}

/// How `stop` ended the process.
#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    /// It exited by itself after being asked.
    Graceful,
    /// It did not exit in time (or could not be asked) and was killed.
    Killed,
}

/// Asks `child` to shut down like Ctrl+C, waits up to `grace`, then kills it.
pub fn stop(child: &mut Child, grace: Duration) -> Stopped {
    if child.try_wait().ok().flatten().is_some() {
        return Stopped::Graceful;
    }
    let asked = request_stop(child.id());
    if asked {
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if child.try_wait().ok().flatten().is_some() {
                return Stopped::Graceful;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    Stopped::Killed
}

/// Unix: SIGTERM, which the handler treats like Ctrl+C.
#[cfg(unix)]
fn request_stop(pid: u32) -> bool {
    Command::new("kill").args(["-TERM", &pid.to_string()]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success())
}

/// Windows: a console program is stopped with a Ctrl+Break event on its console. The child was started without a window,
/// so this process attaches to its hidden console for a moment, swallows the event itself, sends it, and detaches.
#[cfg(windows)]
fn request_stop(pid: u32) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FreeConsole() -> i32;
        fn AttachConsole(process_id: u32) -> i32;
        fn SetConsoleCtrlHandler(handler: Option<unsafe extern "system" fn(u32) -> i32>, add: i32) -> i32;
        fn GenerateConsoleCtrlEvent(event: u32, process_group: u32) -> i32;
    }
    // Ctrl+Break, not Ctrl+C: a parent can leave Ctrl+C disabled for its children, Ctrl+Break cannot be. The handler
    // treats both as a stop request.
    const CTRL_BREAK_EVENT: u32 = 1;
    // Returning 1 marks every console event as handled, so the event sent below does not end this process too.
    unsafe extern "system" fn swallow(_event: u32) -> i32 {
        1
    }
    // SAFETY: plain kernel32 calls; `swallow` is a valid handler for the whole call.
    // The app is exiting, so losing its own console (if a debug build has one) does no harm.
    unsafe {
        FreeConsole();
        if AttachConsole(pid) == 0 {
            return false;
        }
        SetConsoleCtrlHandler(Some(swallow), 1);
        let sent = GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, 0) != 0;
        std::thread::sleep(Duration::from_millis(100)); // handlers run on another thread; let ours see the event
        SetConsoleCtrlHandler(Some(swallow), 0);
        FreeConsole();
        sent
    }
}

/// While the app is attached: one `gone` message each time RPC_ADDR has failed WATCH_MISSES checks in a row.
pub fn watch<M: Clone + Send + 'static>(gone: M) -> impl iced::futures::Stream<Item = M> {
    iced::stream::channel(1, async move |mut out: iced::futures::channel::mpsc::Sender<M>| {
        std::thread::spawn(move || {
            let mut misses = 0;
            loop {
                std::thread::sleep(Duration::from_secs(WATCH_EVERY_S));
                if !gone_after(&mut misses, answering(RPC_ADDR)) {
                    continue;
                }
                match out.try_send(gone.clone()) {
                    Ok(()) => {}
                    Err(e) if e.is_full() => {}
                    Err(_) => break,
                }
            }
        });
        iced::futures::future::pending::<()>().await;
    })
}

/// Counts one check of the port; true (and the count starts over) after WATCH_MISSES failed checks in a row.
fn gone_after(misses: &mut u32, up: bool) -> bool {
    *misses = if up { 0 } else { *misses + 1 };
    let gone = *misses >= WATCH_MISSES;
    if gone {
        *misses = 0;
    }
    gone
}

pub fn switched_off(value: Option<&str>) -> bool {
    matches!(value.map(|v| v.trim().to_ascii_lowercase()).as_deref(), Some("off" | "0" | "false" | "no"))
}

/// True when a TCP connection to `addr` succeeds, so a process already listens there.
pub fn answering(addr: &str) -> bool {
    let Some(target) = addr.to_socket_addrs().ok().and_then(|mut a| a.next()) else { return false };
    TcpStream::connect_timeout(&target, Duration::from_millis(PROBE_TIMEOUT_MS)).is_ok()
}

fn exe_name() -> String {
    format!("eth-p2p-crawler{}", std::env::consts::EXE_SUFFIX)
}

/// The handler's folder and executable.
fn locate() -> Result<(PathBuf, PathBuf), String> {
    let dir = match std::env::var_os(ENV_DIR).map(PathBuf::from) {
        Some(dir) => dir,
        None => {
            let starts = [std::env::current_dir().ok(), std::env::current_exe().ok()];
            starts
                .into_iter()
                .flatten()
                .find_map(|start| start.ancestors().map(|a| a.join(HANDLER_DIR)).find(|d| d.join(PROFILE).is_file()))
                .ok_or_else(|| format!("the {HANDLER_DIR}/ folder was not found (set {ENV_DIR})"))?
        }
    };
    if !dir.join(PROFILE).is_file() {
        return Err(format!("{} has no {PROFILE}", dir.display()));
    }
    let bin = std::env::var_os(ENV_BIN).map(PathBuf::from).unwrap_or_else(|| dir.join("target").join("release").join(exe_name()));
    if !bin.is_file() {
        return Err(format!("it is not built. Run `cargo build --release --locked` in {} (or `make rpc-handler-build`).", dir.display()));
    }
    Ok((dir, bin))
}

/// The handler's command line: the profile, this app as its owner (the handler shuts itself down when the app is
/// gone, however it ended), and Tor off when no Tor client is usable.
fn handler_args(profile: &str, tor: bool, owner_pid: u32) -> Vec<String> {
    let mut args = vec!["--config-path".to_owned(), profile.to_owned(), "--owner-pid".to_owned(), owner_pid.to_string()];
    if !tor {
        args.extend(["--tor-enabled".to_owned(), "false".to_owned()]);
    }
    args
}

fn spawn(dir: &Path, bin: &Path, tor: bool) -> Result<(Child, PathBuf), String> {
    // The profile's state paths are relative, so they land in the handler's working directory: the handler folder in a
    // checkout, the data dir when installed (then the profile is named by its full path).
    let state = std::env::var_os(ENV_STATE_DIR).map(PathBuf::from).unwrap_or_else(|| dir.to_path_buf());
    fs::create_dir_all(&state).map_err(|e| format!("cannot create {}: {e}", state.display()))?;
    let profile = if state == dir { PROFILE.to_owned() } else { dir.join(PROFILE).display().to_string() };
    let log_path = state.join(LOG_FILE);
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let out = File::create(&log_path).map_err(|e| format!("cannot write {}: {e}", log_path.display()))?;
    let err = out.try_clone().map_err(|e| format!("cannot write {}: {e}", log_path.display()))?;
    let mut cmd = Command::new(bin);
    cmd.args(handler_args(&profile, tor, std::process::id())).current_dir(&state).stdin(Stdio::null()).stdout(out).stderr(err);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let child = cmd.spawn().map_err(|e| format!("could not start {}: {e}", bin.display()))?;
    Ok((child, log_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    #[test]
    fn switch_values() {
        assert!(switched_off(Some("off")) && switched_off(Some(" OFF ")) && switched_off(Some("0")) && switched_off(Some("false")));
        assert!(!switched_off(None) && !switched_off(Some("on")) && !switched_off(Some("")));
    }

    #[test]
    fn a_listening_port_is_detected() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        assert!(answering(&addr.to_string()));
        drop(listener);
        // macOS can still complete a connect for a moment after the listener closes (seen once in CI): wait up to 2 s.
        let closed = (0..40).any(|_| {
            let gone = !answering(&addr.to_string());
            if !gone {
                std::thread::sleep(Duration::from_millis(50));
            }
            gone
        });
        assert!(closed, "{addr} still answers 2 s after its listener closed");
    }

    #[test]
    fn the_listen_address_matches_the_bundled_profile() {
        let profile = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(HANDLER_DIR).join(PROFILE);
        let text = fs::read_to_string(&profile).expect("the bundled profile");
        assert!(text.contains(&format!("rpc_listen_addr = \"{RPC_ADDR}\"")), "RPC_ADDR differs from {}", profile.display());
    }

    #[test]
    fn the_tor_address_matches_the_bundled_profile() {
        let profile = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(HANDLER_DIR).join(PROFILE);
        let text = fs::read_to_string(&profile).expect("the bundled profile");
        assert!(text.contains(&format!("tor_socks_addr = \"{TOR_SOCKS_ADDR}\"")), "TOR_SOCKS_ADDR differs from {}", profile.display());
    }

    /// The watchdog reports a port only after WATCH_MISSES failed checks in a row, and again while it stays closed.
    #[test]
    fn the_watchdog_needs_consecutive_misses() {
        let mut misses = 0;
        let reports: Vec<bool> = [true, false, true, false, false, false, false].into_iter().map(|up| gone_after(&mut misses, up)).collect();
        assert_eq!(reports, [false, false, false, false, true, false, true]);
    }

    #[test]
    fn tor_is_turned_off_for_the_handler_only_when_no_client_answers() {
        assert_eq!(handler_args(PROFILE, true, 42), ["--config-path", PROFILE, "--owner-pid", "42"]);
        assert_eq!(handler_args(PROFILE, false, 42), ["--config-path", PROFILE, "--owner-pid", "42", "--tor-enabled", "false"]);
    }

    const SLEEPER_ENV: &str = "ICEBERG_TEST_SLEEPER";

    /// Not a test by itself: when started as a child with SLEEPER_ENV set it sleeps for a minute (default handling of a
    /// stop request ends it), otherwise it returns at once.
    #[test]
    fn sleeper() {
        if std::env::var_os(SLEEPER_ENV).is_some() {
            std::thread::sleep(Duration::from_secs(60));
        }
    }

    /// A child that would run for a minute unless it is stopped: this test binary running `sleeper`.
    fn long_running() -> Child {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "crawler::tests::sleeper", "--nocapture"]).env(SLEEPER_ENV, "1");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000); // no window, as the real handler is started
        }
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().expect("a test child")
    }

    #[test]
    fn a_running_process_is_asked_to_stop_and_exits_by_itself() {
        let mut child = long_running();
        std::thread::sleep(Duration::from_millis(500)); // let it start
        let started = Instant::now();
        assert_eq!(stop(&mut child, Duration::from_secs(8)), Stopped::Graceful);
        assert!(started.elapsed() < Duration::from_secs(7), "it waited for the whole grace period");
    }

    #[test]
    fn an_exited_process_counts_as_stopped() {
        let mut child = long_running();
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(stop(&mut child, Duration::from_secs(1)), Stopped::Graceful);
    }

    #[test]
    fn notes_say_why() {
        let missing = Handler { child: None, status: Status::Unavailable("it is not built.".into()), log: None, tor_off: None };
        assert_eq!(missing.note().as_deref(), Some("Not started: it is not built."));
        assert!(missing.describe().contains("not started"));
        assert!(Handler { child: None, status: Status::Attached, log: None, tor_off: None }.note().is_none());
        assert!(Handler { child: None, status: Status::Disabled, log: None, tor_off: None }.note().unwrap().contains(ENV_SWITCH));
        assert!(Handler::waiting().note().unwrap().contains("Waiting for Tor"));
        let off = Handler { child: None, status: Status::Started(7), log: None, tor_off: Some("no Tor client found".into()) };
        assert!(off.note().unwrap().contains("Tor is off: no Tor client found") && off.describe().contains("with Tor off (no Tor client found)"));
        let on = Handler { child: None, status: Status::Started(7), log: None, tor_off: None };
        assert!(!on.note().unwrap().contains("Tor") && !on.describe().contains("Tor"));
    }
}
