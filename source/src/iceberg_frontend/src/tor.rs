// TUNABLE PARAMETERS
/// `off` (or `0`, `false`, `no`) keeps the app from starting Tor. A Tor already answering on the SOCKS port is still used.
pub const ENV_SWITCH: &str = "ICEBERG_TOR";
/// Path to tor[.exe]. Default: the first of BIN_CANDIDATES under the Iceberg folder, then `tor` on PATH.
pub const ENV_BIN: &str = "ICEBERG_TOR_BIN";
/// Where a verified Tor Expert Bundle is expected inside the Iceberg folder (the bundle's own `tor/` folder unpacked into
/// `tor/`, so `tor/tor/tor.exe`), without the .exe suffix. Ignored by git.
pub const BIN_CANDIDATES: &[&str] = &["tor/tor/tor", "tor/tor"];
/// The Tor client's settings (ports, isolation, latency), relative to the Iceberg folder.
pub const TORRC: &str = "packaging/tor/torrc";
/// Tor's data directory, relative to the Iceberg folder. Kept between launches: the same entry guards, and a cached
/// directory that brings a restart to a few seconds (the first bootstrap took 85 s on one network, 4 min on another).
pub const DATA_DIR: &str = "rpc-handler/.state/tor";
/// Tor's output, relative to the Iceberg folder. Truncated at every start.
pub const LOG_FILE: &str = "rpc-handler/.state/tor.log";
/// Folder that holds Tor's data directory and log instead (as `tor/` and `tor.log`). Set by the installed app, whose
/// install folder is read-only; unset in a checkout, which keeps DATA_DIR and LOG_FILE.
pub const ENV_STATE_DIR: &str = "ICEBERG_TOR_STATE";
/// The folder that holds TORRC (default: found above the working directory or this executable). Set by the installed app.
pub const ENV_ROOT: &str = "ICEBERG_TOR_ROOT";
/// The launch screen gives up on Tor after this long and starts the RPC Handler with Tor off for this session.
pub const BOOTSTRAP_TIMEOUT_S: u64 = 300;
/// After this long without reaching 100 %, the launch screen says a first start can take minutes.
pub const SLOW_AFTER_S: u64 = 20;
/// How long Tor gets to exit after it is asked to stop, before it is killed.
pub const STOP_GRACE_MS: u64 = 3000;

// The Tor client the RPC Handler sends its outside requests through (providers, Beacon API, peer lists; never
// Ethereum peers). The app starts it at launch, before the handler, and the launch screen waits until Tor reports
// "Bootstrapped 100%": a handler started earlier would wait 6 s for Tor and then send those requests directly.
//
// Ownership, as for the handler: a Tor already answering on the SOCKS port (one started by hand, or Tor Browser on the
// same ports) is used as is and never stopped. A Tor this app starts is stopped when the app exits, and is told the
// app's pid (__OwningControllerProcess) so it also exits by itself if the app crashes or is killed.
//
// Iceberg does not download Tor: the bundle must be verified by hand once (packaging/tor/README.md).

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::crawler;

/// What the launch screen does next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// The app started Tor and is waiting for it: last reported percentage and Tor's own words for the step.
    Connecting { percent: u8, step: String },
    /// Tor can carry the handler's requests (started here and bootstrapped, or already running).
    Ready,
    /// No usable Tor this session; the text says why. The handler starts with Tor off.
    Off(String),
}

#[derive(Default)]
struct Progress {
    percent: u8,
    step: String,
    /// Tor's output ended (it exited), with its last error line when it printed one.
    ended: Option<String>,
    last_err: Option<String>,
}

pub struct Tor {
    child: Option<Child>,
    progress: Arc<Mutex<Progress>>,
    since: Instant,
    phase: Phase,
    pub log: Option<PathBuf>,
}

impl Tor {
    /// No Tor process: what is left in the app once its Tor has been handed over to be stopped (App::quit).
    pub fn none() -> Tor {
        Tor { child: None, progress: Arc::default(), since: Instant::now(), phase: Phase::Off("the app is closing".into()), log: None }
    }

    /// Starts Tor when none answers and one is found; returns at once (Tor bootstraps in the background).
    pub fn start() -> Tor {
        let done = |phase| Tor { child: None, progress: Arc::default(), since: Instant::now(), phase, log: None };
        if crawler::answering(crawler::TOR_SOCKS_ADDR) {
            return done(Phase::Ready);
        }
        if crawler::switched_off(std::env::var(ENV_SWITCH).ok().as_deref()) {
            return done(Phase::Off(format!("{ENV_SWITCH} is off")));
        }
        if crawler::Handler::disabled() {
            return done(Phase::Off(format!("the RPC Handler is switched off ({})", crawler::ENV_SWITCH)));
        }
        let found = locate();
        let (root, bin) = match found {
            Ok(found) => found,
            Err(why) => return done(Phase::Off(why)),
        };
        let progress: Arc<Mutex<Progress>> = Arc::default();
        match spawn(&root, &bin, progress.clone()) {
            Ok((child, log)) => Tor {
                child: Some(child),
                progress,
                since: Instant::now(),
                phase: Phase::Connecting { percent: 0, step: "Starting Tor".into() },
                log: Some(log),
            },
            Err(why) => done(Phase::Off(why)),
        }
    }

    /// The phase now. While connecting this reads Tor's progress, and ends the wait when Tor is bootstrapped, has
    /// exited, or took longer than BOOTSTRAP_TIMEOUT_S (then this app's Tor is stopped).
    pub fn poll(&mut self) -> Phase {
        if !matches!(self.phase, Phase::Connecting { .. }) {
            return self.phase.clone();
        }
        let (percent, step, ended) = {
            let p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            (p.percent, p.step.clone(), p.ended.clone().map(|why| p.last_err.clone().unwrap_or(why)))
        };
        self.phase = if percent >= 100 {
            Phase::Ready
        } else if let Some(why) = ended {
            let log = self.log.as_ref().map(|l| format!(" (its output: {})", l.display())).unwrap_or_default();
            Phase::Off(format!("Tor stopped while connecting: {why}{log}"))
        } else if self.since.elapsed() >= Duration::from_secs(BOOTSTRAP_TIMEOUT_S) {
            self.stop();
            Phase::Off(format!("Tor did not connect within {BOOTSTRAP_TIMEOUT_S} s"))
        } else {
            Phase::Connecting { percent, step }
        };
        self.phase.clone()
    }

    /// The user chose to continue without Tor: stop this app's Tor and remember why.
    pub fn skip(&mut self) {
        if matches!(self.phase, Phase::Connecting { .. }) {
            self.stop();
            self.phase = Phase::Off("you continued without waiting for Tor".into());
        }
    }

    /// The phase as last read (`poll` reads Tor's progress).
    pub fn phase_now(&self) -> Phase {
        self.phase.clone()
    }

    pub fn connecting(&self) -> bool {
        matches!(self.phase, Phase::Connecting { .. })
    }

    /// The wait has been long enough that a first bootstrap (empty data directory) is the likely reason.
    pub fn slow(&self) -> bool {
        self.connecting() && self.since.elapsed() >= Duration::from_secs(SLOW_AFTER_S)
    }

    pub fn waited(&self) -> Duration {
        self.since.elapsed()
    }

    /// One line for the app's log view.
    pub fn describe(&self) -> String {
        match (&self.phase, &self.child) {
            (Phase::Connecting { .. }, Some(c)) => format!("[ui] started Tor (pid {}); the RPC Handler starts once it is connected", c.id()),
            (Phase::Ready, Some(c)) => format!("[ui] Tor (pid {}) is connected after {} s", c.id(), self.since.elapsed().as_secs()),
            (Phase::Ready, None) => format!("[ui] using the Tor client already running on {}", crawler::TOR_SOCKS_ADDR),
            (Phase::Off(why), _) => format!("[ui] Tor is off for this session: {why}"),
            (Phase::Connecting { .. }, None) => "[ui] Tor is starting".into(),
        }
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            crawler::stop(&mut child, Duration::from_millis(STOP_GRACE_MS));
        }
    }
}

impl Drop for Tor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// `rel` (written with `/`) under `root`, with this system's separators: Tor warns about a mixed path.
fn under(root: &Path, rel: &str) -> PathBuf {
    rel.split('/').fold(root.to_path_buf(), |p, part| p.join(part))
}

/// Tor's data directory and log file: in ENV_STATE_DIR when it is set, else DATA_DIR and LOG_FILE under `root`.
fn state_paths(root: &Path) -> (PathBuf, PathBuf) {
    match std::env::var_os(ENV_STATE_DIR).map(PathBuf::from) {
        Some(state) => (state.join("tor"), state.join("tor.log")),
        None => (under(root, DATA_DIR), under(root, LOG_FILE)),
    }
}

/// The Iceberg folder (holds TORRC) and the Tor executable.
fn locate() -> Result<(PathBuf, PathBuf), String> {
    let starts = [std::env::current_dir().ok(), std::env::current_exe().ok()];
    let root = std::env::var_os(ENV_ROOT)
        .map(PathBuf::from)
        .filter(|r| under(r, TORRC).is_file())
        .or_else(|| starts.into_iter().flatten().find_map(|start| start.ancestors().find(|a| under(a, TORRC).is_file()).map(Path::to_path_buf)))
        .ok_or_else(|| format!("{TORRC} was not found"))?;
    let exe = |stem: &str| format!("{stem}{}", std::env::consts::EXE_SUFFIX);
    let bin = match std::env::var_os(ENV_BIN).map(PathBuf::from) {
        Some(bin) if bin.is_file() => bin,
        Some(bin) => return Err(format!("{ENV_BIN} points to {}, which does not exist", bin.display())),
        None => BIN_CANDIDATES
            .iter()
            .map(|c| under(&root, &exe(c)))
            .chain(std::env::var_os("PATH").into_iter().flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>()).map(|d| d.join(exe("tor"))))
            .find(|p| p.is_file())
            .ok_or_else(|| format!("no Tor client found (unpack the verified Tor Expert Bundle so tor/tor/{} exists in the Iceberg folder, or set {ENV_BIN})", exe("tor")))?,
    };
    Ok((root, bin))
}

/// Tor's command line: the bundled torrc, the kept data directory, and this app as its owner.
fn tor_args(root: &Path, owner_pid: u32) -> Vec<String> {
    vec![
        "-f".into(),
        under(root, TORRC).display().to_string(),
        "--DataDirectory".into(),
        state_paths(root).0.display().to_string(),
        "--__OwningControllerProcess".into(),
        owner_pid.to_string(),
    ]
}

fn spawn(root: &Path, bin: &Path, progress: Arc<Mutex<Progress>>) -> Result<(Child, PathBuf), String> {
    let (data, log_path) = state_paths(root);
    fs::create_dir_all(&data).map_err(|e| format!("cannot create {}: {e}", data.display()))?;
    let mut log = File::create(&log_path).map_err(|e| format!("cannot write {}: {e}", log_path.display()))?;
    let mut cmd = Command::new(bin);
    cmd.args(tor_args(root, std::process::id())).current_dir(root).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|e| format!("could not start {}: {e}", bin.display()))?;
    let out = child.stdout.take().ok_or("Tor's output could not be read")?;
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            let _ = writeln!(log, "{line}");
            let mut p = progress.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((percent, step)) = bootstrap_line(&line) {
                p.percent = p.percent.max(percent);
                p.step = step;
            } else if let Some(err) = error_line(&line) {
                p.last_err = Some(err);
            }
        }
        progress.lock().unwrap_or_else(|e| e.into_inner()).ended = Some("it exited".into());
    });
    Ok((child, log_path))
}

/// `... [notice] Bootstrapped 45% (requesting_descriptors): Asking for relay descriptors` -> (45, "Asking for relay descriptors").
fn bootstrap_line(line: &str) -> Option<(u8, String)> {
    let rest = &line[line.find("Bootstrapped ")? + "Bootstrapped ".len()..];
    let (num, rest) = rest.split_once('%')?;
    let percent = num.trim().parse::<u8>().ok()?.min(100);
    let step = rest.split_once("): ").map(|(_, s)| s.trim().to_owned()).unwrap_or_default();
    Some((percent, step))
}

/// Tor's own error lines (`[err]`, or a `[warn]` that ends its start, such as a data directory already in use).
fn error_line(line: &str) -> Option<String> {
    let at = line.find("[err] ").map(|i| i + 6).or_else(|| line.find("[warn] ").filter(|_| line.contains("another Tor process")).map(|i| i + 7))?;
    Some(line[at..].trim().chars().take(200).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_lines_are_read() {
        assert_eq!(
            bootstrap_line("Dec 02 05:13:14.000 [notice] Bootstrapped 45% (requesting_descriptors): Asking for relay descriptors"),
            Some((45, "Asking for relay descriptors".into()))
        );
        assert_eq!(bootstrap_line("Dec 02 05:13:20.000 [notice] Bootstrapped 100% (done): Done"), Some((100, "Done".into())));
        assert_eq!(bootstrap_line("[notice] Opening Socks listener on 127.0.0.1:9150"), None);
        assert_eq!(bootstrap_line("[notice] Bootstrapped x% (bad)"), None);
    }

    #[test]
    fn error_lines_are_kept() {
        assert_eq!(error_line("Dec 02 [err] Reading config failed--see warnings above.").as_deref(), Some("Reading config failed--see warnings above."));
        assert!(error_line("[warn] It looks like another Tor process is running with the same data directory.").is_some());
        assert!(error_line("[warn] Something harmless").is_none());
    }

    #[test]
    fn tor_runs_with_the_bundled_torrc_and_exits_with_the_app() {
        let args = tor_args(Path::new("/iceberg"), 42);
        assert_eq!(args[0], "-f");
        assert!(args[1].ends_with("torrc") && args[3].ends_with("tor"));
        assert_eq!(&args[4..], ["--__OwningControllerProcess", "42"]);
    }

    #[test]
    fn the_torrc_listens_where_the_handler_expects_tor() {
        let torrc = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(TORRC);
        let text = fs::read_to_string(&torrc).expect("the bundled torrc");
        assert!(text.contains(&format!("SocksPort {} ", crawler::TOR_SOCKS_ADDR)), "{} differs from TOR_SOCKS_ADDR", torrc.display());
    }
}
