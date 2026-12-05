// TUNABLE PARAMETERS
/// Folder of the unlinkable-API project, relative to an ancestor of the working directory or the executable.
/// `ICEBERG_UNLINKABLE_DIR` overrides it with an absolute path.
pub const PROJECT_DIR: &str = "unlinkable_api";
pub const PROJECT_ENV: &str = "ICEBERG_UNLINKABLE_DIR";
/// The mock run: `node <script> --demo`, from the project folder.
pub const MOCK_SCRIPT: &str = "e2e/run_mpc.mjs";
/// The live device script (one command per setup step), from the project folder.
pub const DEVICE_SCRIPT: &str = "e2e/device.mjs";
/// This laptop's device folder (keys, sealed shares, wallet), relative to the project; `ICEBERG_DEVICE_DIR` overrides.
pub const DEVICE_DIR: &str = "e2e/runs/device";
pub const DEVICE_ENV: &str = "ICEBERG_DEVICE_DIR";
/// Port of this device's minter; peers dial it on the LAN (minters never use Tor: 2PC over onion links is too slow).
pub const MINTER_PORT: u16 = 9601;
/// Tor SOCKS proxy the device script starts for the member (RPC and OpenRouter), not for the minter.
pub const TOR_PROXY: &str = "socks5h://127.0.0.1:9050";
/// Tor binary: `ICEBERG_TOR_BIN`, else `tor` on PATH, else this path under the home folder.
pub const TOR_ENV: &str = "ICEBERG_TOR_BIN";
/// The Node the installed app ships (set by paths.rs); unset in a checkout, which uses `node` on PATH.
pub const NODE_ENV: &str = "ICEBERG_NODE_BIN";
pub const TOR_HOME_PATH: &str = ".tor/tor/tor.exe";
/// Live defaults (editable on the page before the device's keys exist).
pub const DEFAULT_RPC_URL: &str = "https://ethereum-sepolia-rpc.publicnode.com";
pub const DEFAULT_OPENROUTER_HOST: &str = "openrouter.ai";
pub const DEFAULT_CAP_USD: &str = "0.05";
/// Sepolia ETH the gas key needs for a setup (2 x 0.01 to the solo devices, the pool deploy, deposits); matches the
/// engine's CLOUD_GAS_KEY_MIN_WEI.
pub const GAS_KEY_SETUP_ETH: &str = "0.05";
const NO_ETH: &str = "Not enough Sepolia ETH.";
/// Longest prompt kept (the member client refuses more than 64 KiB).
pub const PROMPT_CHARS: usize = 4000;
/// Longest value kept in a live text field.
pub const FIELD_CHARS: usize = 512;
/// Lines of the runs' own output kept for the "output" block.
pub const LOG_LINES: usize = 400;
/// Prefix of a progress line printed by the scripts (`@@{json}`).
const PROGRESS_PREFIX: &str = "@@";

// Cloud key page (a secondary demo, not the core flow): an unlinkable OpenRouter API key minted by 2-of-3
// minters (unlinkable_api/, merged from m6-tor-live). The core flow stays the local model; here the prompt
// leaves the device and the provider sees it.
//
// Mock mode runs `node e2e/run_mpc.mjs --demo`: local chain, mock OpenRouter, two minters and the member, all
// on this computer. Live mode is one of three laptops of a real group, driven through `node e2e/device.mjs`:
// setup (keys and public card, the treasurer's founding of the group, importing the join file), the minter
// daemon (and Tor), and using the group (request, mint, ask). Every child prints `@@{"step","state","detail"}`
// lines. Secrets (device password, gas and relay keys, management key) go to children in the environment or
// on stdin, never as arguments, and are kept in memory only. Stopping kills the whole process tree.
//
// Two funded keys, both session keys of Iceberg wallets by default (no key is pasted):
//   GAS_KEY    this member's public depositor (deposits, setup, its minter): a wallet of the logged-in account
//   RELAY_KEY  sends this member's requests, withdrawals and reclaims, which must not lead to the member: a wallet
//              of another account ("gas account", another MetaMask owner), unlocked with that account's password
// The engine decrypts each with its wallet's password (`pw.cloud.keys`) right before the process that needs it;
// it is handed to that one child in its environment and dropped. "paste key" / "own key" take typed keys instead.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

use iced::Task;
use iced::futures::channel::mpsc;
use serde_json::Value;

use crate::app::{App, Message};
use crate::theme::Tone;

/// The stages of one mock run, in order: (id the script prints, title).
pub const STEPS: [(&str, &str); 8] = [
    ("build", "build minter, dealer and mock"),
    ("setup", "minter keys and 2-of-3 key split"),
    ("chain", "local chain and pool contract"),
    ("deposit", "deposit into the pool"),
    ("request", "zero-knowledge request"),
    ("mint", "2-of-3 MPC mint"),
    ("fetch", "key delivered"),
    ("ask", "prompt with the key"),
];
/// Shown after `ask`; separate so the reply card can sit between them.
pub const SETTLE: (&str, &str) = ("settle", "settle and refund");

/// Live setup actions and their stages (device.mjs commands).
const INIT_STEPS: [(&str, &str); 1] = [("keys", "minter keys and device card")];
const FOUND_STEPS: [(&str, &str); 4] = [
    ("split", "2-of-3 split of the management key"),
    ("deploy", "pool contract"),
    ("fund", "test tokens for each device"),
    ("export", "join files"),
];
const JOIN_STEPS: [(&str, &str); 2] = [("shares", "import sealed shares"), ("wallet", "member wallet")];
/// Solo group (test setup, `device.mjs solo`): this computer plays all three devices.
const SOLO_STEPS: [(&str, &str); 7] = [
    ("peers", "gas keys for devices 1 and 2"),
    ("cards", "keys and cards of the three devices"),
    ("split", "2-of-3 split of the management key"),
    ("deploy", "pool contract"),
    ("fund", "test tokens for each device"),
    ("export", "join files"),
    ("join", "three devices join"),
];
/// One use of the live group.
/// Getting the key. The request then runs through the whole Iceberg pipeline with the planner on the cloud
/// model (paid with this key), shown under the stepper.
pub const USE_STEPS: [(&str, &str); 4] = [
    ("deposit", "note in the pool"),
    ("request", "zero-knowledge request"),
    ("mint", "2 online minters mint"),
    ("fetch", "key delivered"),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Mock,
    Live,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Waiting,
    Running,
    Done,
    Failed,
}

#[derive(Debug, Clone)]
pub struct Step {
    pub id: &'static str,
    pub title: &'static str,
    pub state: State,
    /// What the step does (from the script's `start` line).
    pub what: String,
    /// What it produced (`info` lines) or why it failed.
    pub result: String,
}

/// A run of one child process; the page can have several at once (minter and Tor keep running).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Mock,
    Setup,
    Use,
    Tor,
    Minter,
    /// `device.mjs views`: who sees what of the newest key (reads only).
    Views,
}

#[derive(Debug, Clone)]
pub enum Ev {
    Out(String),
    Err(String),
    Exit(Option<i32>),
}

/// Text fields of the live screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Password,
    GasKey,
    RelayKey,
    /// Password of this account's wallet used as the gas key.
    OwnPass,
    /// Password of the gas account (another account on this PC).
    GasAcctPass,
    /// Password of the gas account's wallet that sends the requests.
    GasWalletPass,
    MgmtKey,
    RpcUrl,
    LanAddr,
    OpenRouterHost,
    ExtraCa,
    Cap,
}

impl Field {
    pub fn secret(self) -> bool {
        matches!(self, Field::Password | Field::GasKey | Field::RelayKey | Field::OwnPass | Field::GasAcctPass | Field::GasWalletPass | Field::MgmtKey)
    }
}

/// Where the gas key (this member's public depositor) comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySource {
    /// The session key of one of this account's wallets.
    Wallet,
    /// A typed private key.
    Paste,
}

/// Who sends this member's requests (and pays their gas).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayMode {
    /// The session key of a wallet of another account (the gas account).
    GasAccount,
    /// A typed private key.
    OwnKey,
}

/// Which of the two wallets a balance check is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    Own,
    Gas,
}

impl Slot {
    fn kind(self) -> &'static str {
        match self {
            Slot::Own => "own",
            Slot::Gas => "gas",
        }
    }
}

/// A dropdown entry: a wallet id or an account address, and its label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    pub id: String,
    pub label: String,
}

impl std::fmt::Display for Choice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.label)
    }
}

/// Engine calls of this page.
#[derive(Debug, Clone)]
pub enum COp {
    Wallets,
    Unlock,
    Lock,
    Status(Slot),
    /// The session keys for one process; then `Msg` runs again with them in memory.
    Keys(Box<Msg>),
}

#[derive(Clone)]
pub enum Msg {
    Mode(Mode),
    Prompt(String),
    Run,
    Stop,
    /// Look for the tools and build outputs again.
    Check,
    ToggleLog,
    Event(u64, Ev),
    // live
    Set(Field, String),
    Index(u8),
    UseTor(bool),
    /// Choose the solo layout (this computer plays all three devices) before any keys exist.
    Solo(bool),
    SoloSetup,
    GasSource(KeySource),
    OwnWallet(String),
    Relay(RelayMode),
    GasAccount(String),
    GasUnlock,
    GasLock,
    GasWallet(String),
    /// A chosen wallet's session key and balance (no password).
    CheckWallet(Slot),
    Init,
    PickCards,
    Cards(Vec<PathBuf>),
    Found,
    PickJoin,
    JoinPicked(Option<PathBuf>),
    Online,
    /// Read who sees what (the privacy panel).
    Views,
    Offline,
    Use,
    StopUse,
    Reveal(PathBuf),
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Msg::Prompt(_) => f.write_str("Prompt(<hidden>)"),
            Msg::Set(field, v) if !field.secret() => write!(f, "Set({field:?}, {v:?})"),
            Msg::Set(field, _) => write!(f, "Set({field:?}, <hidden>)"),
            Msg::Event(g, Ev::Exit(c)) => write!(f, "Event({g}, Exit({c:?}))"),
            Msg::Event(g, _) => write!(f, "Event({g}, <line>)"),
            Msg::Mode(m) => write!(f, "Mode({m:?})"),
            Msg::Index(i) => write!(f, "Index({i})"),
            Msg::UseTor(b) => write!(f, "UseTor({b})"),
            Msg::Solo(b) => write!(f, "Solo({b})"),
            Msg::SoloSetup => f.write_str("SoloSetup"),
            Msg::GasSource(s) => write!(f, "GasSource({s:?})"),
            Msg::OwnWallet(id) => write!(f, "OwnWallet({id:?})"),
            Msg::Relay(m) => write!(f, "Relay({m:?})"),
            Msg::GasAccount(a) => write!(f, "GasAccount({a:?})"),
            Msg::GasUnlock => f.write_str("GasUnlock"),
            Msg::GasLock => f.write_str("GasLock"),
            Msg::GasWallet(id) => write!(f, "GasWallet({id:?})"),
            Msg::CheckWallet(s) => write!(f, "CheckWallet({s:?})"),
            Msg::Cards(c) => write!(f, "Cards({})", c.len()),
            Msg::JoinPicked(p) => write!(f, "JoinPicked({p:?})"),
            Msg::Reveal(p) => write!(f, "Reveal({p:?})"),
            Msg::Run => f.write_str("Run"),
            Msg::Stop => f.write_str("Stop"),
            Msg::Check => f.write_str("Check"),
            Msg::ToggleLog => f.write_str("ToggleLog"),
            Msg::Init => f.write_str("Init"),
            Msg::PickCards => f.write_str("PickCards"),
            Msg::Found => f.write_str("Found"),
            Msg::PickJoin => f.write_str("PickJoin"),
            Msg::Online => f.write_str("Online"),
            Msg::Offline => f.write_str("Offline"),
            Msg::Use => f.write_str("Use"),
            Msg::Views => f.write_str("Views"),
            Msg::StopUse => f.write_str("StopUse"),
        }
    }
}

/// One missing prerequisite and how to get it.
#[derive(Debug, Clone)]
pub struct Missing {
    pub what: String,
    pub fix: String,
}

/// What this laptop's device folder already holds (read from its files; no secrets).
#[derive(Debug, Clone, Default)]
pub struct DeviceInfo {
    pub dir: PathBuf,
    /// `init` done: minter keys and the public card exist.
    pub keys: bool,
    pub index: u8,
    pub addr: String,
    pub rpc_url: String,
    pub tor: bool,
    pub card: Option<PathBuf>,
    /// `join` done.
    pub joined: bool,
    pub pool: String,
    pub chain_id: u64,
    /// Device 0 only: the join files written by `found`.
    pub join_dir: Option<PathBuf>,
    /// A solo group (solo.json): this computer runs devices 1 and 2 too, in <dir>/solo/.
    pub solo: bool,
}

/// A long-running part (Tor or the minter): its last reported state.
#[derive(Debug, Clone, Default)]
pub struct Svc {
    pub on: bool,
    /// The script's state word (`start`, `waiting`, `paired`, `working`, `minted`, `settled`, `fail`, ...).
    pub state: String,
    pub detail: String,
}

pub struct Live {
    pub info: DeviceInfo,
    pub index: u8,
    pub use_tor: bool,
    /// The solo layout is chosen (before keys exist; afterwards `info.solo` says).
    pub solo: bool,
    pub password: String,
    pub gas_key: String,
    pub relay_key: String,
    pub gas_source: KeySource,
    /// This account's wallet whose session key is the gas key, and its password.
    pub own_wallet: Option<String>,
    pub own_pass: String,
    pub relay_mode: RelayMode,
    /// The gas account (address) chosen, its password (until unlocked), and its wallet that sends the requests.
    pub gas_acct: Option<String>,
    pub gas_acct_pass: String,
    pub gas_wallet: Option<String>,
    pub gas_wallet_pass: String,
    /// `pw.cloud.wallets`: {own, accounts, gas_account, gas_wallets} (public facts only).
    pub wallets: Option<Value>,
    /// `pw.cloud.status` of the chosen wallets (session_address, balance_eth, low, note).
    pub own_status: Option<Value>,
    pub gas_status: Option<Value>,
    /// The last engine refusal for the key rows.
    pub key_error: Option<String>,
    pub key_busy: bool,
    /// Session keys from `pw.cloud.keys`, until the next process is spawned with them.
    fetched_gas: String,
    fetched_relay: String,
    pub mgmt_key: String,
    pub rpc_url: String,
    pub lan_addr: String,
    pub openrouter_host: String,
    pub extra_ca: String,
    pub cap: String,
    pub cards: Vec<PathBuf>,
    /// Tor reported `ready` this session (the member's SOCKS proxy is up).
    pub tor_ready: bool,
    /// The setup action in progress or last run, and its stages.
    pub setup_title: &'static str,
    pub setup: Vec<Step>,
    pub use_steps: Vec<Step>,
    pub reply: Option<String>,
    pub error: Option<String>,
    /// `device.mjs views`: {session, chain, minter, provider, you} (public facts and this device's own notes).
    pub views: Option<Value>,
    pub views_error: Option<String>,
    pub tor: Svc,
    pub minter: Svc,
    /// "get key and ask" waits for Tor before the member connects anywhere.
    pending_use: bool,
    /// The request was sent to the engine with the cloud planner: this page shows that run (pipeline, result,
    /// approval) until the next key.
    pub ran: bool,
}

impl Live {
    fn new() -> Self {
        Live {
            info: DeviceInfo::default(),
            index: 0,
            use_tor: true,
            solo: false,
            password: String::new(),
            gas_key: String::new(),
            relay_key: String::new(),
            gas_source: KeySource::Wallet,
            own_wallet: None,
            own_pass: String::new(),
            relay_mode: RelayMode::GasAccount,
            gas_acct: None,
            gas_acct_pass: String::new(),
            gas_wallet: None,
            gas_wallet_pass: String::new(),
            wallets: None,
            own_status: None,
            gas_status: None,
            key_error: None,
            key_busy: false,
            fetched_gas: String::new(),
            fetched_relay: String::new(),
            mgmt_key: String::new(),
            rpc_url: DEFAULT_RPC_URL.into(),
            lan_addr: String::new(),
            openrouter_host: DEFAULT_OPENROUTER_HOST.into(),
            extra_ca: String::new(),
            cap: DEFAULT_CAP_USD.into(),
            cards: Vec::new(),
            tor_ready: false,
            setup_title: "",
            setup: Vec::new(),
            use_steps: Vec::new(),
            reply: None,
            error: None,
            views: None,
            views_error: None,
            tor: Svc::default(),
            minter: Svc::default(),
            pending_use: false,
            ran: false,
        }
    }

    /// The device secrets a step needs are filled in.
    /// What "get key and run" still waits for, in the order the card asks for it; None when nothing is missing.
    pub fn missing_secret(&self) -> Option<&'static str> {
        if self.password.is_empty() {
            return Some("Enter the device password.");
        }
        match self.gas_source {
            KeySource::Wallet if self.own_wallet.is_none() => return Some("Choose the gas key's wallet."),
            KeySource::Wallet if self.own_pass.is_empty() => return Some("Enter the gas key wallet's password."),
            KeySource::Paste if self.gas_key.trim().is_empty() => return Some("Paste the gas key."),
            _ => {}
        }
        match self.relay_mode {
            RelayMode::GasAccount if !self.gas_unlocked() => Some("Unlock the gas account (\"unlock\" next to its password)."),
            RelayMode::GasAccount if self.gas_wallet.is_none() => Some("Choose the gas account's wallet."),
            RelayMode::GasAccount if self.gas_wallet_pass.is_empty() => Some("Enter the gas account wallet's password."),
            RelayMode::OwnKey if self.relay_key.trim().is_empty() => Some("Paste the key that sends requests."),
            _ => None,
        }
    }

    pub fn has_secrets(&self, gas: bool, relay: bool) -> bool {
        let gas_ok = match self.gas_source {
            KeySource::Wallet => self.own_wallet.is_some() && !self.own_pass.is_empty(),
            KeySource::Paste => !self.gas_key.trim().is_empty(),
        };
        let relay_ok = match self.relay_mode {
            RelayMode::GasAccount => self.gas_unlocked() && self.gas_wallet.is_some() && !self.gas_wallet_pass.is_empty(),
            RelayMode::OwnKey => !self.relay_key.trim().is_empty(),
        };
        !self.password.is_empty() && (!gas || gas_ok) && (!relay || relay_ok)
    }

    /// Everything typed or fetched that unlocks something: passwords, keys, the chosen wallets and accounts (the
    /// engine locks the gas account itself on logout). Called on logout and on any account or wallet change.
    pub fn forget_secrets(&mut self) {
        for s in [&mut self.password, &mut self.gas_key, &mut self.relay_key, &mut self.mgmt_key, &mut self.own_pass,
                  &mut self.gas_acct_pass, &mut self.gas_wallet_pass, &mut self.fetched_gas, &mut self.fetched_relay] {
            s.clear();
        }
        self.own_wallet = None;
        self.gas_acct = None;
        self.gas_wallet = None;
        self.wallets = None;
        self.own_status = None;
        self.gas_status = None;
        self.key_error = None;
    }

    /// The gas account is unlocked in the engine (for this page).
    pub fn gas_unlocked(&self) -> bool {
        self.wallets.as_ref().and_then(|w| w.get("gas_account")).is_some_and(Value::is_object)
    }

    /// Dropdown entries from `wallets[key]` (`id_field`: "id" for wallets, "address" for accounts).
    pub fn choices(&self, key: &str, id_field: &str) -> Vec<Choice> {
        let list = self.wallets.as_ref().and_then(|w| w.get(key)).and_then(Value::as_array);
        list.map(|l| {
            l.iter()
                .filter_map(|e| {
                    let id = e.get(id_field)?.as_str()?.to_owned();
                    let label = e.get("label").and_then(Value::as_str).unwrap_or(&id).to_owned();
                    Some(Choice { id, label })
                })
                .collect()
        })
        .unwrap_or_default()
    }
}

struct Job {
    id: u64,
    kind: Kind,
    child: Arc<Mutex<Child>>,
}

pub struct CloudKey {
    pub mode: Mode,
    pub prompt: String,
    pub steps: Vec<Step>,
    pub reply: Option<String>,
    pub error: Option<String>,
    pub log: Vec<String>,
    pub show_log: bool,
    /// The project folder, when found.
    pub root: Option<PathBuf>,
    /// Missing tools or build outputs; empty when a run can start. None until checked.
    pub missing: Option<Vec<Missing>>,
    pub started: Option<std::time::Instant>,
    pub finished: Option<std::time::Duration>,
    pub live: Live,
    next_id: u64,
    jobs: Vec<Job>,
}

impl CloudKey {
    pub fn new() -> Self {
        CloudKey {
            mode: Mode::Mock,
            prompt: String::new(),
            steps: fresh(&STEPS, Some(SETTLE)),
            reply: None,
            error: None,
            log: Vec::new(),
            show_log: false,
            root: None,
            missing: None,
            started: None,
            finished: None,
            live: Live::new(),
            next_id: 0,
            jobs: Vec::new(),
        }
    }

    pub fn has(&self, kind: Kind) -> bool {
        self.jobs.iter().any(|j| j.kind == kind)
    }

    /// A foreground run (mock, a setup step, a use) is in progress. Tor and the minter run in the background
    /// and do not hold up the rest of the app.
    pub fn running(&self) -> bool {
        self.jobs.iter().any(|j| matches!(j.kind, Kind::Mock | Kind::Setup | Kind::Use))
    }

    /// Anything of this page is running, background parts included (the tab's dot).
    pub fn active(&self) -> bool {
        !self.jobs.is_empty()
    }

    pub fn ready(&self) -> bool {
        self.missing.as_ref().is_some_and(Vec::is_empty)
    }

    pub fn can_run(&self) -> bool {
        !self.running() && self.mode == Mode::Mock && self.ready()
    }

    /// The mock run has been started at least once since the page opened.
    pub fn touched(&self) -> bool {
        self.steps.iter().any(|s| s.state != State::Waiting)
    }

    fn kill(&mut self, kind: Kind) {
        let (gone, keep): (Vec<Job>, Vec<Job>) = std::mem::take(&mut self.jobs).into_iter().partition(|j| j.kind == kind);
        self.jobs = keep;
        for j in gone {
            kill_tree(&j.child);
        }
    }
}

impl Drop for CloudKey {
    fn drop(&mut self) {
        for j in self.jobs.drain(..) {
            kill_tree(&j.child);
        }
    }
}

fn fresh(steps: &[(&'static str, &'static str)], tail: Option<(&'static str, &'static str)>) -> Vec<Step> {
    steps.iter().copied().chain(tail).map(|(id, title)| Step { id, title, state: State::Waiting, what: String::new(), result: String::new() }).collect()
}

/// Opening the page: look for the project and its prerequisites (cheap: file checks only).
pub fn on_open(app: &mut App) -> Task<Message> {
    if !app.cloud.running() {
        check(&mut app.cloud);
    }
    load_wallets(app)
}

/// This account's wallets, the other accounts and the unlocked gas account's wallets (a wallet session only).
fn load_wallets(app: &mut App) -> Task<Message> {
    if app.auth.role() != Some(crate::auth::Role::Session) {
        app.cloud.live.wallets = None;
        return Task::none();
    }
    app.call(crate::app::Op::CloudKey(COp::Wallets), "pw.cloud.wallets", serde_json::json!({}))
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    let ck = &mut app.cloud;
    match msg {
        Msg::Mode(m) => {
            if !ck.running() {
                ck.mode = m;
                check(ck);
            }
            Task::none()
        }
        Msg::Prompt(v) => {
            ck.prompt = v.chars().take(PROMPT_CHARS).collect();
            Task::none()
        }
        Msg::Check => {
            check(ck);
            Task::none()
        }
        Msg::ToggleLog => {
            ck.show_log = !ck.show_log;
            Task::none()
        }
        Msg::Run => {
            check(ck);
            if !ck.can_run() {
                return Task::none();
            }
            start_mock(app)
        }
        Msg::Stop => {
            if ck.has(Kind::Mock) {
                ck.kill(Kind::Mock);
                fail_running(&mut ck.steps, "stopped");
                ck.finished = ck.started.map(|t| t.elapsed());
            }
            if ck.has(Kind::Setup) {
                ck.kill(Kind::Setup);
                fail_running(&mut ck.live.setup, "stopped");
            }
            Task::none()
        }
        Msg::Event(id, ev) => match ck.jobs.iter().find(|j| j.id == id).map(|j| j.kind) {
            Some(kind) => on_event(app, id, kind, ev),
            None => Task::none(), // a killed job's late lines
        },
        Msg::Set(field, v) => {
            let l = &mut ck.live;
            let slot = match field {
                Field::Password => &mut l.password,
                Field::GasKey => &mut l.gas_key,
                Field::RelayKey => &mut l.relay_key,
                Field::OwnPass => &mut l.own_pass,
                Field::GasAcctPass => &mut l.gas_acct_pass,
                Field::GasWalletPass => &mut l.gas_wallet_pass,
                Field::MgmtKey => &mut l.mgmt_key,
                Field::RpcUrl => &mut l.rpc_url,
                Field::LanAddr => &mut l.lan_addr,
                Field::OpenRouterHost => &mut l.openrouter_host,
                Field::ExtraCa => &mut l.extra_ca,
                Field::Cap => &mut l.cap,
            };
            *slot = v.chars().take(FIELD_CHARS).collect();
            Task::none()
        }
        Msg::Index(i) => {
            ck.live.index = i.min(2);
            Task::none()
        }
        Msg::UseTor(b) => {
            ck.live.use_tor = b;
            check(ck);
            Task::none()
        }
        Msg::Solo(b) => {
            if !ck.running() && !ck.live.info.keys {
                ck.live.solo = b;
            }
            Task::none()
        }
        Msg::SoloSetup => solo_setup(app),
        Msg::GasSource(s) => {
            if !ck.running() {
                ck.live.gas_source = s;
                ck.live.fetched_gas.clear();
            }
            Task::none()
        }
        Msg::OwnWallet(id) => {
            if !ck.running() {
                ck.live.own_wallet = Some(id);
                ck.live.own_status = None;
                ck.live.fetched_gas.clear();
                return check_wallet(app, Slot::Own);
            }
            Task::none()
        }
        Msg::Relay(m) => {
            if !ck.running() {
                ck.live.relay_mode = m;
                ck.live.fetched_relay.clear();
            }
            Task::none()
        }
        Msg::GasAccount(a) => {
            ck.live.gas_acct = Some(a);
            ck.live.key_error = None;
            Task::none()
        }
        Msg::GasUnlock => {
            let l = &mut ck.live;
            let Some(addr) = l.gas_acct.clone() else { return Task::none() };
            if l.key_busy || l.gas_acct_pass.is_empty() {
                return Task::none();
            }
            l.key_busy = true;
            l.key_error = None;
            // Taken out of the state here: the field is empty again whatever the engine answers.
            let password = std::mem::take(&mut l.gas_acct_pass);
            app.call(crate::app::Op::CloudKey(COp::Unlock), "pw.gas_account.unlock", serde_json::json!({"address": addr, "password": password}))
        }
        Msg::GasLock => {
            let l = &mut ck.live;
            l.gas_wallet = None;
            l.gas_wallet_pass.clear();
            l.gas_status = None;
            l.fetched_relay.clear();
            app.call(crate::app::Op::CloudKey(COp::Lock), "pw.gas_account.lock", serde_json::json!({}))
        }
        Msg::GasWallet(id) => {
            if !ck.running() {
                ck.live.gas_wallet = Some(id);
                ck.live.gas_status = None;
                ck.live.fetched_relay.clear();
                return check_wallet(app, Slot::Gas);
            }
            Task::none()
        }
        Msg::CheckWallet(slot) => check_wallet(app, slot),
        Msg::Init => init(app),
        Msg::PickCards => Task::perform(
            async {
                rfd::AsyncFileDialog::new()
                    .set_title("The three device cards (device-0.json, device-1.json, device-2.json)")
                    .add_filter("device card", &["json"])
                    .pick_files()
                    .await
                    .map(|files| files.into_iter().map(|f| f.path().to_path_buf()).collect())
                    .unwrap_or_default()
            },
            |c| Message::CloudKey(Msg::Cards(c)),
        ),
        Msg::Cards(c) => {
            if !c.is_empty() {
                ck.live.cards = c;
            }
            Task::none()
        }
        Msg::Found => found(app),
        Msg::PickJoin => Task::perform(
            async { rfd::AsyncFileDialog::new().set_title("This device's join file (join-<n>.json)").add_filter("join file", &["json"]).pick_file().await.map(|f| f.path().to_path_buf()) },
            |p| Message::CloudKey(Msg::JoinPicked(p)),
        ),
        Msg::JoinPicked(Some(path)) => join(app, path),
        Msg::JoinPicked(None) => Task::none(),
        Msg::Online => online(app),
        Msg::Offline => {
            ck.live.minter = Svc { on: false, state: "off".into(), detail: "switched off".into() };
            ck.kill(Kind::Minter);
            Task::none()
        }
        Msg::Use => use_group(app),
        Msg::Views => views(app),
        Msg::StopUse => {
            ck.kill(Kind::Use);
            fail_running(&mut ck.live.use_steps, "stopped");
            Task::none()
        }
        Msg::Reveal(path) => {
            reveal(&path);
            Task::none()
        }
    }
}

// --- children ---

/// Starts `node <script> <args>` in the project folder with `env`, writes `input` to its stdin and closes it,
/// and streams its lines back as `Msg::Event(id, ..)`.
fn spawn(app: &mut App, kind: Kind, script: &str, args: &[String], env: &[(&str, String)], input: String) -> Result<Task<Message>, String> {
    let ck = &mut app.cloud;
    let root = ck.root.clone().ok_or("the unlinkable_api folder was not found")?;
    let mut cmd = Command::new(node_bin());
    cmd.arg(script).args(args).current_dir(&root).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).env("NO_COLOR", "1");
    for (k, v) in env {
        cmd.env(k, v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|e| format!("could not start node: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        std::thread::spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        });
    }
    let (tx, rx) = mpsc::unbounded();
    if let Some(out) = child.stdout.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.unbounded_send(Ev::Out(line));
            }
        });
    }
    let child = Arc::new(Mutex::new(child));
    if let Some(err) = child.lock().ok().and_then(|mut c| c.stderr.take()) {
        let waited = Arc::clone(&child);
        std::thread::spawn(move || {
            for line in BufReader::new(err).lines().map_while(Result::ok) {
                let _ = tx.unbounded_send(Ev::Err(line));
            }
            // stderr closes when the script exits; then collect the exit code.
            let code = loop {
                match waited.lock().map(|mut c| c.try_wait()) {
                    Ok(Ok(Some(st))) => break st.code(),
                    Ok(Ok(None)) => std::thread::sleep(std::time::Duration::from_millis(50)),
                    _ => break None,
                }
            };
            let _ = tx.unbounded_send(Ev::Exit(code));
        });
    }
    ck.next_id += 1;
    let id = ck.next_id;
    ck.jobs.push(Job { id, kind, child });
    Ok(Task::run(rx, move |ev| Message::CloudKey(Msg::Event(id, ev))))
}

fn start_mock(app: &mut App) -> Task<Message> {
    let ck = &mut app.cloud;
    ck.steps = fresh(&STEPS, Some(SETTLE));
    ck.reply = None;
    ck.error = None;
    ck.log.clear();
    ck.started = Some(std::time::Instant::now());
    ck.finished = None;
    let prompt = ck.prompt.trim().to_owned();
    spawn(app, Kind::Mock, MOCK_SCRIPT, &["--demo".into()], &[], prompt).unwrap_or_else(|e| {
        app.cloud.error = Some(e);
        Task::none()
    })
}

/// A device.mjs command against this laptop's device folder, with the device secrets in the environment.
fn device(app: &mut App, kind: Kind, command: &str, mut args: Vec<String>, input: String) -> Task<Message> {
    // Keys fetched from wallets go to this one child only, then they are gone from memory here. A read-only run
    // (views) gets no key at all.
    let (gas, relay) = if kind == Kind::Views {
        (String::new(), String::new())
    } else {
        let fetched_gas = std::mem::take(&mut app.cloud.live.fetched_gas);
        let fetched_relay = std::mem::take(&mut app.cloud.live.fetched_relay);
        let l = &app.cloud.live;
        let gas = match l.gas_source {
            KeySource::Wallet => fetched_gas,
            KeySource::Paste => l.gas_key.trim().to_owned(),
        };
        let relay = match l.relay_mode {
            RelayMode::GasAccount => fetched_relay,
            RelayMode::OwnKey => l.relay_key.trim().to_owned(),
        };
        (gas, relay)
    };
    let l = &app.cloud.live;
    let mut all = vec![command.to_owned(), "--dir".into(), l.info.dir.display().to_string()];
    all.append(&mut args);
    let mut env = vec![("DEVICE_PASSWORD", l.password.clone()), ("GAS_KEY", gas), ("RELAY_KEY", relay)];
    if let Some(tor) = tor_bin() {
        env.push(("TOR_BIN", tor.display().to_string()));
    }
    match spawn(app, kind, DEVICE_SCRIPT, &all, &env, input) {
        Ok(t) => t,
        Err(e) => {
            app.cloud.live.error = Some(e);
            Task::none()
        }
    }
}

fn begin_setup(app: &mut App, title: &'static str, steps: &[(&'static str, &'static str)]) {
    let l = &mut app.cloud.live;
    l.setup_title = title;
    l.setup = fresh(steps, None);
    l.error = None;
    app.cloud.log.clear();
}

fn init(app: &mut App) -> Task<Message> {
    let ck = &mut app.cloud;
    if ck.running() || ck.live.info.keys || !ck.live.has_secrets(true, false) {
        return Task::none();
    }
    let l = &mut ck.live;
    // The card always carries the LAN address: only the member uses Tor.
    let addr = l.lan_addr.trim().to_owned();
    if !addr.contains(':') {
        l.error = Some(format!("enter this laptop's LAN address as host:port, e.g. 192.168.1.20:{MINTER_PORT}"));
        return Task::none();
    }
    if let Some(t) = ensure_keys(app, true, false, Msg::Init) {
        return t;
    }
    let l = &app.cloud.live;
    let mut args = vec!["--index".into(), l.index.to_string(), "--rpc-url".into(), l.rpc_url.trim().into(), "--addr".into(), addr, "--openrouter-host".into(), l.openrouter_host.trim().into()];
    if l.use_tor {
        args.extend(["--tor-proxy".into(), TOR_PROXY.into()]);
    } else {
        args.push("--no-tor".into());
    }
    if !l.extra_ca.trim().is_empty() {
        args.extend(["--extra-root-ca".into(), l.extra_ca.trim().into()]);
    }
    begin_setup(app, "create this device's keys", &INIT_STEPS);
    device(app, Kind::Setup, "init", args, String::new())
}

fn found(app: &mut App) -> Task<Message> {
    let ck = &mut app.cloud;
    let l = &ck.live;
    if ck.running() || !l.info.keys || l.info.index != 0 || l.cards.len() != 3 || l.mgmt_key.trim().is_empty() || !l.has_secrets(true, false) {
        return Task::none();
    }
    if gas_key_low(app) {
        return Task::none();
    }
    if let Some(t) = ensure_keys(app, true, false, Msg::Found) {
        return t;
    }
    let ck = &mut app.cloud;
    let l = &ck.live;
    let mut args = vec!["--cards".into()];
    args.extend(l.cards.iter().map(|c| c.display().to_string()));
    // The management key goes to the dealer on stdin and is dropped from the page at once.
    let key = std::mem::take(&mut ck.live.mgmt_key);
    begin_setup(app, "found the group", &FOUND_STEPS);
    device(app, Kind::Setup, "found", args, format!("{}\n", key.trim()))
}

/// Solo group: one command creates the three devices, funds devices 1 and 2 from this gas key, founds the group
/// and joins all three. A rerun resumes (the management key is needed only until the group is founded).
fn solo_setup(app: &mut App) -> Task<Message> {
    let ck = &mut app.cloud;
    let l = &ck.live;
    let founded = l.info.join_dir.is_some();
    if ck.running() || l.info.joined || (l.info.keys && !l.info.solo) || !l.has_secrets(true, false) || (!founded && l.mgmt_key.trim().is_empty()) {
        return Task::none();
    }
    if gas_key_low(app) {
        return Task::none();
    }
    if let Some(t) = ensure_keys(app, true, false, Msg::SoloSetup) {
        return t;
    }
    let ck = &mut app.cloud;
    let l = &ck.live;
    let mut args = vec!["--rpc-url".into(), l.rpc_url.trim().into(), "--openrouter-host".into(), l.openrouter_host.trim().into()];
    if l.use_tor {
        args.extend(["--tor-proxy".into(), TOR_PROXY.into()]);
    } else {
        args.push("--no-tor".into());
    }
    if !l.extra_ca.trim().is_empty() {
        args.extend(["--extra-root-ca".into(), l.extra_ca.trim().into()]);
    }
    let key = std::mem::take(&mut ck.live.mgmt_key);
    begin_setup(app, "set up the solo group", &SOLO_STEPS);
    device(app, Kind::Setup, "solo", args, format!("{}\n", key.trim()))
}

fn join(app: &mut App, path: PathBuf) -> Task<Message> {
    let ck = &app.cloud;
    if ck.running() || !ck.live.info.keys || !ck.live.has_secrets(false, false) {
        return Task::none();
    }
    begin_setup(app, "join the group", &JOIN_STEPS);
    device(app, Kind::Setup, "join", vec!["--file".into(), path.display().to_string()], String::new())
}

fn start_tor(app: &mut App) -> Task<Message> {
    if app.cloud.has(Kind::Tor) {
        return Task::none();
    }
    if tor_bin().is_none() {
        let l = &mut app.cloud.live;
        l.error = Some(format!("Tor was not found: put tor on PATH, at ~/{TOR_HOME_PATH}, or set {TOR_ENV}"));
        l.pending_use = false;
        return Task::none();
    }
    let _ = std::fs::create_dir_all(&app.cloud.live.info.dir);
    app.cloud.live.tor = Svc { on: true, state: "start".into(), detail: "starting Tor".into() };
    device(app, Kind::Tor, "tor", Vec::new(), String::new())
}

/// Goes online: starts the minter daemon (direct to its peers; Tor is only for the member).
fn online(app: &mut App) -> Task<Message> {
    let ck = &mut app.cloud;
    if !ck.live.info.joined || ck.has(Kind::Minter) || !ck.live.has_secrets(true, false) {
        return Task::none();
    }
    ck.live.error = None;
    if let Some(t) = ensure_keys(app, true, false, Msg::Online) {
        return t;
    }
    start_minter(app)
}

fn start_minter(app: &mut App) -> Task<Message> {
    app.cloud.live.minter = Svc { on: true, state: "start".into(), detail: "starting".into() };
    // A solo group runs its three minters from one script (each with its own gas key).
    let command = if app.cloud.live.info.solo { "solo-minters" } else { "minter" };
    device(app, Kind::Minter, command, Vec::new(), String::new())
}

fn use_group(app: &mut App) -> Task<Message> {
    let ck = &mut app.cloud;
    if ck.running() || !ck.live.info.joined || !ck.live.has_secrets(true, true) {
        return Task::none();
    }
    // The request runs through the session's PolicyWallet: refuse before a key is paid for, not after.
    if app.auth.role() != Some(crate::auth::Role::Session) {
        ck.live.error = Some("log in to a wallet session first: the request runs through its PolicyWallet".into());
        return Task::none();
    }
    if ck.prompt.trim().is_empty() {
        ck.live.error = Some("type a request to run with the key".into());
        return Task::none();
    }
    let cap = ck.live.cap.trim().to_owned();
    if cap.parse::<f64>().map_or(true, |c| c <= 0.0) {
        ck.live.error = Some("the key limit must be a positive dollar amount".into());
        return Task::none();
    }
    // The member reaches the RPC node and OpenRouter only through Tor: start it first, continue on `ready`.
    if ck.live.info.tor && !ck.live.tor_ready {
        ck.live.error = None;
        ck.live.pending_use = true;
        return start_tor(app);
    }
    // The keys are fetched last (after Tor), so they are held only while the request process starts.
    if let Some(t) = ensure_keys(app, true, true, Msg::Use) {
        return t;
    }
    let ck = &mut app.cloud;
    ck.live.use_steps = fresh(&USE_STEPS, None);
    ck.live.reply = None;
    ck.live.error = None;
    ck.live.ran = false;
    ck.log.clear();
    ck.started = Some(std::time::Instant::now());
    let prompt = ck.prompt.trim().to_owned();
    // --no-ask: the script stops once the key is fetched; the request then runs through the engine (`plan_with_key`)
    device(app, Kind::Use, "use", vec!["--cap".into(), cap, "--no-ask".into()], prompt)
}

// --- events ---

fn on_event(app: &mut App, id: u64, kind: Kind, ev: Ev) -> Task<Message> {
    let ck = &mut app.cloud;
    match ev {
        Ev::Out(line) => match line.strip_prefix(PROGRESS_PREFIX).and_then(|j| serde_json::from_str::<Value>(j).ok()) {
            Some(v) => return progress(app, kind, &v),
            None => push_log(ck, line),
        },
        Ev::Err(line) => push_log(ck, line),
        Ev::Exit(code) => {
            ck.jobs.retain(|j| j.id != id);
            return exited(app, kind, code);
        }
    }
    Task::none()
}

fn exited(app: &mut App, kind: Kind, code: Option<i32>) -> Task<Message> {
    let ok = code == Some(0);
    let ck = &mut app.cloud;
    let why = format!("stopped (exit code {})", code.map_or("none".into(), |c| c.to_string()));
    match kind {
        Kind::Mock => {
            ck.finished = ck.started.map(|t| t.elapsed());
            if ok {
                app.toast(Tone::Ok, "Mock run finished: key minted, used and settled.");
            } else {
                fail_running(&mut ck.steps, "");
                if ck.error.is_none() {
                    ck.error = Some(last_error(&ck.log).unwrap_or(why));
                }
                ck.show_log = true;
            }
        }
        Kind::Setup | Kind::Use => {
            let steps = if kind == Kind::Setup { &mut ck.live.setup } else { &mut ck.live.use_steps };
            if ok {
                ck.live.info = read_device(&ck.live.info.dir);
                if kind == Kind::Use {
                    // The privacy panel follows the new key: read it alongside the planned request.
                    let v = views(app);
                    return Task::batch([plan_with_key(app), v]);
                }
                let t = ck.live.setup_title;
                app.toast(Tone::Ok, &format!("Done: {t}."));
            } else {
                fail_running(steps, "");
                if ck.live.error.is_none() && !steps.iter().any(|s| s.state == State::Failed) {
                    let e = last_error(&ck.log).unwrap_or(why);
                    ck.live.error = Some(explain(&ck.live, kind, "", e));
                }
                ck.show_log = true;
            }
        }
        Kind::Tor => {
            let l = &mut ck.live;
            if l.tor.state != "fail" && l.tor.on {
                l.tor = Svc { on: false, state: "fail".into(), detail: format!("Tor {why}") };
            }
            l.tor.on = false;
            l.tor_ready = false;
            l.pending_use = false;
        }
        Kind::Minter => {
            let l = &mut ck.live;
            if l.minter.on {
                l.minter = Svc { on: false, state: "fail".into(), detail: last_error(&ck.log).unwrap_or(why) };
            }
        }
        Kind::Views => {
            if !ok && ck.live.views_error.is_none() {
                ck.live.views_error = Some(last_error(&ck.log).unwrap_or(why));
            }
        }
    }
    Task::none()
}

/// Reads who sees what of this device's newest key. Public chain reads and this device's own files only; the
/// password opens the member's notes for the "you" panel.
fn views(app: &mut App) -> Task<Message> {
    let ck = &mut app.cloud;
    if ck.has(Kind::Views) || !ck.live.info.joined {
        return Task::none();
    }
    ck.live.views_error = None;
    device(app, Kind::Views, "views", Vec::new(), String::new())
}

/// A chosen wallet's session key and balance, with the engine's checks (no password).
fn check_wallet(app: &mut App, slot: Slot) -> Task<Message> {
    let l = &mut app.cloud.live;
    let id = match slot {
        Slot::Own => l.own_wallet.clone(),
        Slot::Gas => l.gas_wallet.clone(),
    };
    let Some(id) = id else { return Task::none() };
    l.key_error = None;
    let chain = if l.info.chain_id == 0 { Value::Null } else { Value::from(l.info.chain_id) };
    app.call(crate::app::Op::CloudKey(COp::Status(slot)), "pw.cloud.status", serde_json::json!({"kind": slot.kind(), "id": id, "chain_id": chain}))
}

/// The wallet session keys `gas` / `relay` that the next process needs, when they come from wallets and are not in
/// memory yet: asks the engine for them and runs `then` again once they arrive. None: nothing to fetch.
fn ensure_keys(app: &mut App, gas: bool, relay: bool, then: Msg) -> Option<Task<Message>> {
    let l = &mut app.cloud.live;
    let want_gas = gas && l.gas_source == KeySource::Wallet && l.fetched_gas.is_empty();
    let want_relay = relay && l.relay_mode == RelayMode::GasAccount && l.fetched_relay.is_empty();
    if !want_gas && !want_relay {
        return None;
    }
    if l.key_busy {
        return Some(Task::none());
    }
    l.key_busy = true;
    l.error = None;
    let mut params = serde_json::json!({});
    if want_gas {
        params["gas"] = serde_json::json!({"id": l.own_wallet.clone().unwrap_or_default(), "password": l.own_pass.clone()});
    }
    if want_relay {
        params["relay"] = serde_json::json!({"id": l.gas_wallet.clone().unwrap_or_default(), "password": l.gas_wallet_pass.clone()});
    }
    Some(app.call(crate::app::Op::CloudKey(COp::Keys(Box::new(then))), "pw.cloud.keys", params))
}

pub fn on_reply(app: &mut App, op: COp, r: Result<Value, crate::engine::Failure>) -> Task<Message> {
    let l = &mut app.cloud.live;
    match (op, r) {
        (COp::Wallets | COp::Unlock | COp::Lock, Ok(v)) => {
            l.key_busy = false;
            l.wallets = Some(v);
            // Drop choices that are gone (another login, a locked gas account).
            let own: Vec<Choice> = l.choices("own", "id");
            if l.own_wallet.as_ref().is_some_and(|id| !own.iter().any(|c| &c.id == id)) {
                l.own_wallet = None;
                l.own_status = None;
            }
            let gas: Vec<Choice> = l.choices("gas_wallets", "id");
            if l.gas_wallet.as_ref().is_some_and(|id| !gas.iter().any(|c| &c.id == id)) {
                l.gas_wallet = None;
                l.gas_status = None;
            }
            if l.own_wallet.is_none() && own.len() == 1 {
                l.own_wallet = Some(own[0].id.clone());
                return check_wallet(app, Slot::Own);
            }
            if l.gas_wallet.is_none() && gas.len() == 1 {
                l.gas_wallet = Some(gas[0].id.clone());
                return check_wallet(app, Slot::Gas);
            }
            Task::none()
        }
        (COp::Wallets | COp::Unlock | COp::Lock, Err(e)) => {
            l.key_busy = false;
            l.key_error = Some(e.message);
            Task::none()
        }
        (COp::Status(slot), r) => {
            let (status, err) = match r {
                Ok(v) => (Some(v), None),
                Err(e) => (None, Some(e.message)),
            };
            match slot {
                Slot::Own => l.own_status = status,
                Slot::Gas => l.gas_status = status,
            }
            l.key_error = err;
            Task::none()
        }
        (COp::Keys(then), Ok(v)) => {
            l.key_busy = false;
            if let Some(k) = v.get("gas_key").and_then(Value::as_str) {
                l.fetched_gas = k.to_owned();
            }
            if let Some(k) = v.get("relay_key").and_then(Value::as_str) {
                l.fetched_relay = k.to_owned();
            }
            update(app, *then)
        }
        (COp::Keys(_), Err(e)) => {
            l.key_busy = false;
            l.pending_use = false;
            l.key_error = Some(e.message.clone());
            l.error = Some(e.message);
            Task::none()
        }
    }
}

/// The key is in this device's member wallet: run the prompt through the whole Iceberg pipeline (sanitize, plan,
/// check, approval), with the planner on the cloud model paid by that key. The engine runs `device.mjs chat`
/// for each planner call, so it needs this device's folder and password (sent over the local engine pipe only).
fn plan_with_key(app: &mut App) -> Task<Message> {
    let prompt = app.cloud.prompt.trim().to_owned();
    if prompt.is_empty() {
        app.cloud.live.error = Some("type a request to run with the key".into());
        return Task::none();
    }
    let l = &mut app.cloud.live;
    l.ran = true;
    let params = serde_json::json!({
        "segments": [{"source": "user", "content": prompt}],
        "label": "Cloud key",
        "cloud": {"dir": l.info.dir.display().to_string(), "password": l.password.clone()},
    });
    app.run_error = None;
    app.current = None;
    app.conv = None;
    app.live = Some(crate::app::Live { started: std::time::Instant::now(), events: Vec::new(), title: prompt, note: None });
    app.call(crate::app::Op::Run, "run", params)
}

fn progress(app: &mut App, kind: Kind, v: &Value) -> Task<Message> {
    let id = v.get("step").and_then(Value::as_str).unwrap_or("");
    let state = v.get("state").and_then(Value::as_str).unwrap_or("").to_owned();
    let mut detail = v.get("detail").and_then(Value::as_str).unwrap_or("").to_owned();
    if state == "fail" && kind != Kind::Mock {
        detail = explain(&app.cloud.live, kind, id, detail);
    }
    let ck = &mut app.cloud;
    match kind {
        Kind::Mock => apply(&mut ck.steps, &mut ck.reply, &mut ck.error, id, &state, detail, true),
        Kind::Setup => {
            let mut no_reply = None;
            apply(&mut ck.live.setup, &mut no_reply, &mut ck.live.error, id, &state, detail, false);
        }
        Kind::Use => apply(&mut ck.live.use_steps, &mut ck.live.reply, &mut ck.live.error, id, &state, detail, false),
        Kind::Tor => {
            let l = &mut ck.live;
            if state == "ready" {
                l.tor_ready = true;
                l.tor = Svc { on: true, state: "ready".into(), detail: format!("member traffic via {detail}") };
                if l.pending_use {
                    l.pending_use = false;
                    return use_group(app);
                }
            } else if state != "done" && state != "start" {
                l.tor = Svc { on: state != "fail", state, detail };
            }
        }
        Kind::Minter => ck.live.minter = Svc { on: state != "fail", state, detail },
        Kind::Views => match state.as_str() {
            "info" => match serde_json::from_str::<Value>(&detail) {
                Ok(v) => ck.live.views = Some(v),
                Err(_) => ck.live.views_error = Some("the views could not be read".into()),
            },
            "fail" => ck.live.views_error = Some(detail),
            _ => {}
        },
    }
    Task::none()
}

/// Applies one progress line to a stepper. `skip_fill`: earlier steps still waiting when a later one starts were
/// skipped by the script (the mock's build with SKIP_CARGO_BUILD) and are shown as done.
fn apply(steps: &mut [Step], reply: &mut Option<String>, error: &mut Option<String>, id: &str, state: &str, detail: String, skip_fill: bool) {
    if state == "reply" {
        *reply = Some(detail);
        return;
    }
    let Some(at) = steps.iter().position(|s| s.id == id) else {
        if state == "fail" {
            *error = Some(detail);
        }
        return;
    };
    let s = &mut steps[at];
    match state {
        "start" => {
            s.state = State::Running;
            s.what = detail;
        }
        "done" => s.state = State::Done,
        "info" => s.result = detail,
        "fail" => {
            s.state = State::Failed;
            s.result = detail.clone();
            *error = Some(detail);
        }
        _ => {}
    }
    if state == "start" && skip_fill {
        for s in steps[..at].iter_mut().filter(|s| s.state == State::Waiting) {
            s.state = State::Done;
            s.result = "skipped".into();
        }
    }
}

/// A live step's failure in words the user can act on: running out of Sepolia ETH names the key that ran out
/// (the gas key for setup, deposits and the minter; the request sender for request, mint and fetch) and where to
/// top it up. Anything else is returned as it came.
fn explain(l: &Live, kind: Kind, step: &str, detail: String) -> String {
    let d = detail.to_lowercase();
    if !(d.contains("insufficient funds") || d.contains("insufficient balance")) {
        return detail;
    }
    let relay = kind == Kind::Use && matches!(step, "request" | "mint" | "fetch");
    if relay {
        return match l.relay_mode {
            RelayMode::GasAccount => format!("{NO_ETH} The gas account's wallet (it sends the request) ran out. Log in as that account and top it up in Admin → Gas, then run again."),
            RelayMode::OwnKey => format!("{NO_ETH} The relay key ran out. Send it Sepolia ETH, then run again."),
        };
    }
    match l.gas_source {
        KeySource::Wallet => format!("{NO_ETH} The gas key ran out: send about {GAS_KEY_SETUP_ETH} ETH to its wallet in Admin → Gas, then run again."),
        KeySource::Paste => format!("{NO_ETH} The gas key ran out: send it about {GAS_KEY_SETUP_ETH} Sepolia ETH, then run again."),
    }
}

/// Setup spends from the gas key: stop before starting when its last checked balance is already low.
fn gas_key_low(app: &mut App) -> bool {
    let l = &mut app.cloud.live;
    let low = l.gas_source == KeySource::Wallet && l.own_status.as_ref().and_then(|s| s.get("low")).and_then(Value::as_bool) == Some(true);
    if low {
        l.error = Some(format!("{NO_ETH} The gas key's wallet has less than {GAS_KEY_SETUP_ETH} ETH. Top it up in Admin → Gas, press refresh next to its balance, then set up again."));
    }
    low
}

fn fail_running(steps: &mut [Step], why: &str) {
    for s in steps.iter_mut().filter(|s| s.state == State::Running) {
        s.state = State::Failed;
        if !why.is_empty() {
            s.result = why.into();
        }
    }
}

fn push_log(ck: &mut CloudKey, line: String) {
    ck.log.push(line);
    if ck.log.len() > LOG_LINES {
        let cut = ck.log.len() - LOG_LINES;
        ck.log.drain(..cut);
    }
}

/// The script's own failure line, the most useful single line to show.
fn last_error(log: &[String]) -> Option<String> {
    log.iter().rev().find_map(|l| l.split_once("FAIL: ").or_else(|| l.split_once("Error: ")).map(|(_, e)| e.trim().to_owned())).filter(|e| !e.is_empty())
}

/// Kills the script and everything it started (anvil, mock, minters, Tor). On Windows a plain kill leaves
/// the children running, so the tree is killed with taskkill.
fn kill_tree(child: &Arc<Mutex<Child>>) {
    let Ok(mut c) = child.lock() else { return };
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let _ = Command::new("taskkill").args(["/T", "/F", "/PID", &c.id().to_string()]).creation_flags(0x0800_0000).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let _ = c.kill();
    let _ = c.wait();
}

/// Shows a file or folder in the system file manager.
fn reveal(path: &Path) {
    #[cfg(windows)]
    {
        let arg = if path.is_file() { format!("/select,{}", path.display()) } else { path.display().to_string() };
        let _ = Command::new("explorer").arg(arg).spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("xdg-open").arg(if path.is_file() { path.parent().unwrap_or(path) } else { path }).spawn();
    }
}

// --- device folder ---

fn device_dir(root: &Path) -> PathBuf {
    std::env::var_os(DEVICE_ENV).map(PathBuf::from).unwrap_or_else(|| root.join(DEVICE_DIR))
}

pub fn read_device(dir: &Path) -> DeviceInfo {
    let json = |name: &str| std::fs::read_to_string(dir.join(name)).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok());
    let mut info = DeviceInfo { dir: dir.to_path_buf(), ..Default::default() };
    if let Some(cfg) = json("config.json") {
        info.keys = true;
        info.index = cfg.get("index").and_then(Value::as_u64).unwrap_or(0) as u8;
        info.addr = cfg.get("addr").and_then(Value::as_str).unwrap_or("").into();
        info.rpc_url = cfg.get("rpcUrl").and_then(Value::as_str).unwrap_or("").into();
        info.tor = cfg.get("torProxy").is_some_and(|v| !v.is_null());
        let card = dir.join(format!("device-{}.json", info.index));
        info.card = card.is_file().then_some(card);
    }
    if let Some(g) = json("group.json") {
        info.joined = true;
        info.pool = g.get("pool").and_then(Value::as_str).unwrap_or("").into();
        info.chain_id = g.get("chainId").and_then(Value::as_u64).unwrap_or(0);
    }
    let joins = dir.join("join");
    info.join_dir = joins.is_dir().then_some(joins);
    info.solo = dir.join("solo.json").is_file();
    info
}

// --- prerequisites ---

fn check(ck: &mut CloudKey) {
    ck.root = locate();
    let Some(root) = ck.root.clone() else {
        ck.missing = Some(vec![Missing { what: format!("the {PROJECT_DIR} folder"), fix: format!("run the app from the repository, or set {PROJECT_ENV}") }]);
        return;
    };
    ck.live.info = read_device(&device_dir(&root));
    let live = ck.mode == Mode::Live;
    let mut miss = Vec::new();
    for (tool, fix) in [("node", "Node.js 22.18 or later"), ("cargo", "Rust (rustup)"), ("anvil", "Foundry: foundryup"), ("forge", "Foundry: foundryup"), ("cast", "Foundry: foundryup")] {
        // Live mode has no local chain and runs the built binaries.
        if live && matches!(tool, "anvil" | "cargo") {
            continue;
        }
        let bundled = tool == "node" && std::env::var_os(NODE_ENV).is_some_and(|p| Path::new(&p).is_file());
        if !bundled && !on_path(tool) {
            miss.push(Missing { what: format!("{tool} on PATH"), fix: fix.into() });
        }
    }
    for (rel, fix) in [
        ("contracts/lib/forge-std", "git clone https://github.com/foundry-rs/forge-std contracts/lib/forge-std"),
        ("circuits/node_modules", "cd circuits && npm install"),
        ("contracts/src/generated", "cd circuits && npm run build   (needs circom)"),
        ("member/node_modules", "cd member && npm install"),
    ] {
        if !root.join(rel).exists() {
            miss.push(Missing { what: rel.into(), fix: fix.into() });
        }
    }
    if live {
        for bin in ["minter", "dealer"] {
            let exe = if cfg!(windows) { format!("{bin}.exe") } else { bin.into() };
            // device.mjs runs the release build when present (the real OpenRouter needs its speed).
            if !["release", "debug"].iter().any(|p| root.join("target").join(p).join(&exe).is_file()) {
                miss.push(Missing { what: format!("target/release/{exe}"), fix: "cargo build --release -p minter -p dealer".into() });
            }
        }
        let tor_needed = if ck.live.info.keys { ck.live.info.tor } else { ck.live.use_tor };
        if tor_needed && tor_bin().is_none() {
            miss.push(Missing { what: "Tor".into(), fix: format!("Tor Expert Bundle: tor on PATH, at ~/{TOR_HOME_PATH}, or {TOR_ENV}") });
        }
    }
    ck.missing = Some(miss);
}

/// The bundled Node when the app ships one, else `node` from PATH.
fn node_bin() -> PathBuf {
    std::env::var_os(NODE_ENV).map(PathBuf::from).filter(|p| p.is_file()).unwrap_or_else(|| PathBuf::from("node"))
}

fn tor_bin() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os(TOR_ENV).map(PathBuf::from) {
        return p.is_file().then_some(p);
    }
    if on_path("tor") {
        return Some(PathBuf::from("tor"));
    }
    let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from)?;
    let p = home.join(TOR_HOME_PATH);
    p.is_file().then_some(p)
}

fn locate() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os(PROJECT_ENV).map(PathBuf::from) {
        return is_project(&dir).then_some(dir);
    }
    let from_cwd = std::env::current_dir().ok();
    let from_exe = std::env::current_exe().ok();
    [from_cwd, from_exe].into_iter().flatten().find_map(|start| start.ancestors().map(|a| a.join(PROJECT_DIR)).find(|d| is_project(d)))
}

fn is_project(dir: &Path) -> bool {
    dir.join(MOCK_SCRIPT).is_file()
}

fn on_path(tool: &str) -> bool {
    let Some(paths) = std::env::var_os("PATH") else { return false };
    let exts: Vec<String> = if cfg!(windows) { vec![".exe".into(), ".cmd".into(), ".bat".into(), String::new()] } else { vec![String::new()] };
    std::env::split_paths(&paths).any(|dir| exts.iter().any(|e| dir.join(format!("{tool}{e}")).is_file()))
}

#[cfg(test)]
mod gas_wallet_tests {
    use super::*;

    #[test]
    fn relay_secret_follows_the_mode() {
        let mut l = Live::new();
        l.password = "pw".into();
        assert_eq!((l.gas_source, l.relay_mode), (KeySource::Wallet, RelayMode::GasAccount));
        assert!(l.has_secrets(false, false));
        assert!(!l.has_secrets(true, false));
        l.own_wallet = Some("mine".into());
        assert!(!l.has_secrets(true, false), "the wallet's password is needed too");
        l.own_pass = "x".into();
        assert!(l.has_secrets(true, false));
        l.gas_wallet = Some("gas1".into());
        l.gas_wallet_pass = "x".into();
        assert!(!l.has_secrets(false, true), "the gas account must be unlocked");
        l.wallets = Some(serde_json::json!({"gas_account": {"address": "0x1", "label": "Gas"}, "gas_wallets": [{"id": "gas1", "label": "Gas1"}]}));
        assert!(l.has_secrets(true, true));
        assert_eq!(l.choices("gas_wallets", "id"), vec![Choice { id: "gas1".into(), label: "Gas1".into() }]);
        l.relay_mode = RelayMode::OwnKey;
        assert!(!l.has_secrets(false, true), "own key mode needs the typed key");
        l.relay_key = "0xabc".into();
        assert!(l.has_secrets(false, true));
    }

    #[test]
    fn out_of_eth_names_the_key() {
        let mut l = Live::new();
        let e = "cast send failed: Error: Failed to estimate gas: server returned an error response: error code -32000: insufficient funds for transfer";
        assert!(explain(&l, Kind::Setup, "peers", e.into()).contains("gas key ran out"));
        assert!(explain(&l, Kind::Use, "deposit", e.into()).contains("gas key ran out"));
        assert!(explain(&l, Kind::Use, "request", e.into()).contains("gas account's wallet"));
        l.relay_mode = RelayMode::OwnKey;
        assert!(explain(&l, Kind::Use, "request", e.into()).contains("relay key"));
        assert_eq!(explain(&l, Kind::Setup, "deploy", "nonce too low".into()), "nonce too low");
    }

    #[test]
    fn logout_forgets_every_secret() {
        let mut l = Live::new();
        l.password = "a".into();
        l.own_pass = "b".into();
        l.gas_acct_pass = "c".into();
        l.gas_wallet_pass = "d".into();
        l.gas_key = "0x1".into();
        l.relay_key = "0x2".into();
        l.mgmt_key = "0x3".into();
        l.own_wallet = Some("w".into());
        l.forget_secrets();
        assert!(!l.has_secrets(false, false));
        assert!([&l.own_pass, &l.gas_acct_pass, &l.gas_wallet_pass, &l.gas_key, &l.relay_key, &l.mgmt_key].iter().all(|s| s.is_empty()));
        assert!(l.own_wallet.is_none());
    }

    #[test]
    fn missing_secret_names_the_next_step() {
        let mut l = Live::new();
        l.password = "pw".into();
        l.own_wallet = Some("mine".into());
        l.own_pass = "x".into();
        assert!(l.missing_secret().unwrap().starts_with("Unlock the gas account"));
        l.relay_mode = RelayMode::OwnKey;
        assert_eq!(l.missing_secret(), Some("Paste the key that sends requests."));
        l.relay_key = "0x1".into();
        assert_eq!(l.missing_secret(), None);
        assert!(l.has_secrets(true, true));
    }

    #[test]
    fn wallet_passwords_are_secret() {
        for f in [Field::OwnPass, Field::GasAcctPass, Field::GasWalletPass] {
            assert!(f.secret());
            let shown = format!("{:?}", Msg::Set(f, "hunter2".into()));
            assert!(!shown.contains("hunter2"));
        }
    }
}
