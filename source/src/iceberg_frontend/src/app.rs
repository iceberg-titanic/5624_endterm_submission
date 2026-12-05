// TUNABLE PARAMETERS
/// Engine log lines kept in memory (stderr of the engine host).
pub const LOG_LINES: usize = 3000;
/// Documents attached to one request (the engine accepts 8 segments: user + documents).
pub const MAX_DOCS: usize = 6;
/// Largest attached file (matches the engine's MAX_DOCUMENT_BYTES).
pub const MAX_DOC_BYTES: u64 = 64_000;
/// Longest text document (matches the engine's MAX_SEGMENT_CHARS and the tier-1 sanitizer cap).
pub const MAX_DOC_CHARS: usize = 16_000;
/// Runs fetched for the History page and the home list.
pub const HISTORY_LIMIT: u64 = 200;
/// How long a toast stays up.
pub const TOAST_MS: u64 = 4200;
/// Debug builds print every message (truncated) to stderr when this variable is set.
pub const ENV_TRACE: &str = "ICEBERG_UI_TRACE";
/// With the trace on, a message handler or a page build that blocks the UI thread this long is reported.
pub const TRACE_SLOW_MS: u64 = 16;
/// Longest conversation reply the UI sends (the engine enforces the same cap).
pub const CONV_REPLY_CHARS: usize = 1000;
/// Largest image attached for an NFT mint (the engine's MAX_NFT_IMAGE_BYTES; it shrinks the image itself).
pub const MAX_NFT_IMAGE_BYTES: u64 = 5_000_000;

// Application state and the update loop. Views live in `view/`; they read `App` and emit `Message`.

use std::collections::VecDeque;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::keyboard::{self, Key, Modifiers};
use iced::widget::text_editor;
use iced::{Event, Subscription, Task, event, window};
use serde_json::{Value, json};

use crate::crawler;
use crate::devscript::{self, Cmd};
use crate::engine::{Engine, Failure, Lifecycle, Reply};
use crate::model::{self, Verdict};
use crate::theme::{Pal, Tone};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Page {
    /// Logged out: log in as the admin (MetaMask) or to a session (wallet name + password).
    Login,
    Run,
    /// The query being processed or its result: live pipeline, conversation, payment card.
    Query,
    History,
    Rules,
    Wallet,
    /// Private-vault address and receiving private payments (a session).
    Private,
    Admin,
    Log,
    /// Secondary demo: unlinkable OpenRouter API keys (cloudkey.rs). Prompts leave the device.
    CloudKey,
    /// Secondary demo: a verified RPC (vrpc.rs, verified_rpc/). Separate from the core flow.
    VerifiedRpc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Overview,
    Trace,
    Plan,
    Inputs,
    Prompts,
    Raw,
}

impl Tab {
    pub const ALL: [Tab; 6] = [Tab::Overview, Tab::Trace, Tab::Plan, Tab::Inputs, Tab::Prompts, Tab::Raw];
    pub fn label(self) -> &'static str {
        match self {
            Tab::Overview => "Overview",
            Tab::Trace => "Trace",
            Tab::Plan => "Plan",
            Tab::Inputs => "Inputs",
            Tab::Prompts => "Prompts",
            Tab::Raw => "Raw",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Which {
    Run,
    History,
}

#[derive(Debug, Clone)]
pub enum Conn {
    Starting,
    Ready { python: String },
    Failed(String),
    Exited(String),
}

#[derive(Debug, Clone)]
pub enum DocBody {
    Text(String),
    Bytes(String),
    Pdf(String),
}

impl DocBody {
    fn from_attachment(path: &std::path::Path, bytes: Vec<u8>) -> Option<Self> {
        let pdf_name = path.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("pdf"));
        if pdf_name || bytes.starts_with(b"%PDF-") {
            return Some(Self::Pdf(model::base64(&bytes)));
        }
        match String::from_utf8(bytes) {
            Ok(s) if s.chars().count() > MAX_DOC_CHARS => None,
            Ok(s) => Some(Self::Text(s)),
            Err(error) => Some(Self::Bytes(model::base64(error.as_bytes()))),
        }
    }

    fn segment(&self) -> Value {
        match self {
            Self::Text(text) => json!({"source": "document", "content": text}),
            Self::Bytes(bytes) => json!({"source": "document", "content_b64": bytes}),
            Self::Pdf(bytes) => json!({"source": "document", "format": "pdf", "content_b64": bytes}),
        }
    }
}

#[cfg(test)]
mod attachment_tests {
    use super::*;

    #[test]
    fn pdf_header_or_extension_sends_only_document_bytes() {
        for (name, data) in [("invoice.txt", &b"%PDF-1.7"[..]), ("invoice.PDF", &b"invalid"[..])] {
            let body = DocBody::from_attachment(std::path::Path::new(name), data.to_vec()).unwrap();
            assert_eq!(body.segment(), json!({
                "source": "document", "format": "pdf", "content_b64": model::base64(data)
            }));
        }
    }

    #[test]
    fn ordinary_utf8_attachment_keeps_its_text() {
        let body = DocBody::from_attachment(std::path::Path::new("notes.txt"), "Café".as_bytes().to_vec()).unwrap();
        assert_eq!(body.segment(), json!({"source": "document", "content": "Café"}));
    }
}

#[derive(Debug, Clone)]
pub struct Doc {
    pub name: String,
    pub size: usize,
    pub body: DocBody,
}

/// A run record loaded for display, with the derived pieces views need every frame.
pub struct Loaded {
    pub record: Value,
    /// `view.emails` of a fresh run: id -> sender, subject, body preview. Display only, never saved; Null in History.
    pub emails: Value,
    pub previews: Vec<String>,
    pub path: String,
    pub ticket: Option<Value>,
    pub timings: Vec<(String, f64)>,
    pub verdict: Verdict,
    pub raw: text_editor::Content,
    pub prompts: Vec<(String, String)>,
    pub prompt_sel: usize,
    pub prompt_view: text_editor::Content,
    pub tab: Tab,
}

impl Loaded {
    fn new(reply: Value, timings: Vec<(String, f64)>) -> Self {
        let record = reply.get("record").cloned().unwrap_or(Value::Null);
        let previews = model::strs(&reply, &["view", "input_previews"]);
        let emails = model::get(&reply, &["view", "emails"]).cloned().unwrap_or(Value::Null);
        let path = model::s(&reply, &["path"]).unwrap_or("").to_owned();
        let ticket = model::get(&reply, &["ticket"]).cloned();
        let verdict = model::outcome(&record);
        let raw_text = serde_json::to_string_pretty(&record).unwrap_or_default();
        let mut prompts = Vec::new();
        let mut add = |title: String, v: Option<&Value>| {
            if let Some(t) = v.and_then(Value::as_str).filter(|t| !t.is_empty()) {
                prompts.push((title, model::safe(t)));
            }
        };
        // In call order: the intent router (when routing ran), then the planner it narrowed.
        add("Router prompt".into(), model::get(&record, &["pllm", "router", "system"]));
        add("Router output".into(), model::get(&record, &["pllm", "router", "output"]));
        let routed = model::get(&record, &["pllm", "router"]).is_some_and(|r| !r.is_null());
        add(if routed { "Planner prompt" } else { "System prompt" }.into(), model::get(&record, &["pllm", "system"]));
        let inputs = model::arr(&record, &["pllm", "prompts"]);
        for (i, v) in inputs.iter().enumerate() {
            add(if inputs.len() > 1 { format!("Planner input {}", i + 1) } else { "Planner input".into() }, Some(v));
        }
        let outputs = model::arr(&record, &["pllm", "raw_outputs"]);
        for (i, v) in outputs.iter().enumerate() {
            add(if outputs.len() > 1 { format!("Planner output {}", i + 1) } else { "Planner output".into() }, Some(v));
        }
        add("Tagged input".into(), model::get(&record, &["injection", "llm_input"]));
        let prompt_view = text_editor::Content::with_text(prompts.first().map(|p| p.1.as_str()).unwrap_or(""));
        Loaded {
            raw: text_editor::Content::with_text(&model::safe(&raw_text)),
            record,
            emails,
            previews,
            path,
            ticket,
            timings,
            verdict,
            prompts,
            prompt_sel: 0,
            prompt_view,
            tab: Tab::Overview,
        }
    }

    pub fn run_id(&self) -> &str {
        model::s(&self.record, &["run_id"]).unwrap_or("")
    }
}

pub struct Live {
    pub started: Instant,
    pub events: Vec<(String, f64)>,
    pub title: String,
    /// The engine's latest explanation of a wait (e.g. the RPC is rate-limiting); not a stage.
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hour(pub u8);

impl std::fmt::Display for Hour {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:02}:00", self.0)
    }
}

pub const HOURS: [Hour; 24] = {
    let mut h = [Hour(0); 24];
    let mut i = 0;
    while i < 24 {
        h[i] = Hour(i as u8);
        i += 1;
    }
    h
};

pub struct RuleForm {
    pub template: String,
    pub amount: String,
    pub unit: String,
    pub scope: String,
    pub contact: Option<String>,
    pub address: String,
    pub kind: String,
    pub contacts: Vec<String>,
    pub addresses: text_editor::Content,
    pub whole_book: bool,
    pub start: Hour,
    pub end: Hour,
    pub json: text_editor::Content,
}

impl RuleForm {
    fn new() -> Self {
        RuleForm {
            template: "max_tx".into(),
            amount: String::new(),
            unit: "ETH".into(),
            scope: String::new(),
            contact: None,
            address: String::new(),
            kind: String::new(),
            contacts: Vec::new(),
            addresses: text_editor::Content::new(),
            whole_book: false,
            start: Hour(22),
            end: Hour(7),
            json: text_editor::Content::new(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({
            "amount": self.amount.trim(), "unit": self.unit, "scope": self.scope,
            "contact": self.contact, "address": self.address.trim(), "kind": self.kind,
            "contacts": self.contacts, "addresses": self.addresses.text(), "whole_book": self.whole_book,
            "start": self.start.0, "end": self.end.0, "json": self.json.text(),
        })
    }
}

pub struct Toast {
    pub id: u64,
    pub tone: Tone,
    pub text: String,
    pub born: Instant,
    pub until: Instant,
}

pub struct App {
    pub pal: Pal,
    pub page: Page,
    pub now: Instant,

    pub engine: Option<Arc<Engine>>,
    /// The local RPC Handler started with the app (see crawler.rs); stopped when the app exits. Declared before `tor`, so
    /// it is stopped first.
    pub handler: crawler::Handler,
    /// The Tor client the handler's outside requests go through (tor.rs). While it connects, the launch screen is up
    /// and neither the handler nor the engine has started.
    pub tor: crate::tor::Tor,
    pub generation: u64,
    pub conn: Conn,
    pub logs: VecDeque<String>,
    pub status: Option<Value>,
    pub status_busy: bool,
    pub models_busy: bool,
    /// The running models.start was sent automatically at engine start: toast only servers it had to start or failed on.
    pub models_quiet: bool,
    pub samples: Option<Value>,

    pub user: text_editor::Content,
    pub show_context: bool,
    pub docs: Vec<Doc>,
    /// An image attached for an NFT mint: sent beside the segments, never read by the planner or the extractor.
    pub nft_image: Option<Doc>,
    pub label: String,
    pub live: Option<Live>,
    pub current: Option<Loaded>,
    pub run_error: Option<Failure>,

    /// Debug mode: the approval card also shows the technical transaction lines, the raw payload and the
    /// codes behind each acknowledgement. Normal mode (the default) shows only what the user decides on.
    pub debug: bool,
    /// The sidebar is folded to its icon rail (shell::sidebar); toggled by its panel button.
    pub sidebar_folded: bool,
    /// The stop button was pressed: the request ends at its next stage (the button shows it is stopping).
    pub stopping: bool,
    /// Every new request goes to `conv.start` (multi-turn is always on), which runs it at once when nothing is
    /// missing and otherwise keeps its draft or question open for replies (src/iceberg_engine/conversation.py).
    /// `conv` is the engine's view of it, `conv_reply` the reply being typed, `conv_busy` when (and with what
    /// text) a conversation call started.
    pub conv: Option<Value>,
    pub conv_reply: String,
    pub conv_busy: Option<(Instant, String)>,
    /// Why the engine refused the last reply; shown under the reply box until the next reply.
    pub conv_error: Option<String>,

    pub history: Vec<Value>,
    pub history_dir: String,
    pub history_filter: String,
    pub selected: Option<String>,
    pub detail: Option<Loaded>,
    pub detail_busy: bool,

    pub rules: Option<Value>,
    pub form: RuleForm,
    pub preview_seq: u64,
    pub preview: Option<(bool, String)>,
    pub proposal: Option<Value>,
    pub rules_busy: bool,

    /// Who is logged in (auth.rs): decides the tabs and which engine ops the UI calls.
    pub auth: crate::auth::Auth,
    pub phone: crate::phone::Phone,
    /// Admin page: PolicyWallets, the active one, and the owner action waiting for MetaMask (admin.rs).
    pub admin: crate::admin::Admin,
    /// PolicyWallet on Home: the "use" switch, the active wallet's status and the payment waiting for approval.
    pub pay: crate::payment::Pay,
    pub private: crate::private::Private,
    pub cloud: crate::cloudkey::CloudKey,
    pub vrpc: crate::vrpc::Vrpc,
    pub gmail: crate::gmail::Gmail,

    pub toasts: Vec<Toast>,
    next_toast: u64,

    /// Measured content heights of vertically centred pages (see `view::centered`).
    pub heights: std::collections::HashMap<&'static str, f32>,
    /// When the result on Home last appeared, for its entrance animation.
    pub revealed: Option<Instant>,
    /// App start (clock for the ambient light and the request-box hint) and the last page change
    /// (page entrance fade). `focused` pauses background motion while the window is in the background.
    /// Debug preview (devscript `fakesession`): engine replies no longer replace the pretend session.
    pub dev_fake: bool,
    pub born: Instant,
    pub entered: Instant,
    pub focused: bool,
    /// The dive between W9 (log in) and W10 (create account), while it plays (`view::dive`), and which of the two the
    /// last frame showed, so a change of screen starts it.
    pub dive: Option<crate::view::dive::Dive>,
    was_below: bool,
    /// Debug script `divefreeze`: the dive drawn at a fixed progress.
    pub dive_freeze: Option<f32>,
    /// W11.1, the loading screen: since when a password has been checked (`view::account::loader`).
    pub loading_since: Option<Instant>,
    /// The loading screen started on the log-in screen (an account password), so it opens with the photo's surge.
    pub loading_gate: bool,
    /// The hand-off after the loading screen: when it started, and the rings' angles and halo at that moment.
    pub loading_out: Option<(Instant, f32, f32, f32)>,
    /// The loading screen is closing a sent payment (its transaction, shortened, for the status chip): when it ends,
    /// the request, its result and the payment card are cleared and the session home comes back (`reset_after_payment`).
    pub sent_loader: Option<String>,
    /// How the last request ended, when a payment went out or the user declined or cancelled it: (sent, what it paid
    /// or, when nothing went out, "Declined" / "Cancelled", its transaction).
    /// Shown on the session home until it is dismissed or the next request is sent, so a payment that went out is
    /// never mistaken for one that did not.
    pub last_sent: Option<(bool, String, String)>,
    /// Logged out of the account: W9 comes back with the photo covering the panel, then narrowing to its place.
    pub back_since: Option<Instant>,

    script: VecDeque<Cmd>,
    script_at: Instant,
}

#[derive(Debug, Clone)]
pub enum Op {
    Status,
    Samples,
    Run,
    /// run.stop: the reply only matters if it failed (the stopped request answers for itself).
    Stop,
    History,
    Detail(String),
    Recall,
    Rules,
    Preview(u64),
    Propose,
    Confirm,
    Reject,
    Models,
    /// A conversation call; `true` for `conv.start` (a new request).
    Conv(bool),
    ConvEnd,
    Admin(crate::admin::AOp),
    Auth(crate::auth::AuOp),
    Pay(crate::payment::POp),
    Private(crate::private::POp),
    Phone(crate::phone::PhOp),
    Gmail(crate::gmail::GOp),
    CloudKey(crate::cloudkey::COp),
    Vrpc(crate::vrpc::VOp),
}

#[derive(Debug, Clone)]
pub enum Field {
    Template(String),
    Amount(String),
    Unit(String),
    Scope(String),
    Contact(String),
    Address(String),
    Kind(String),
    ToggleContact(String),
    Addresses(text_editor::Action),
    WholeBook(bool),
    Start(Hour),
    End(Hour),
    Json(text_editor::Action),
}

#[derive(Debug, Clone)]
pub enum Message {
    /// Debug builds only (devscript `fakesession`): pretend a session is logged in, to render the logged-in pages.
    DevSession(&'static str),
    /// Debug script: hold the dive at this progress (0..=1 camera, past 1 = the bubbles' tail), or let it run.
    DevDiveFreeze(Option<f32>),
    Life(u64, Lifecycle),
    Reply(u64, Op, Reply),
    Nav(Page),
    ToggleTheme,
    ToggleSidebar,
    ToggleDebug,
    RestartEngine,
    StartModels,
    /// The launch screen's "continue without Tor": start the handler with Tor off now.
    TorSkip,
    /// The RPC Handler the app attached to stopped answering (crawler::watch): start the app's own.
    HandlerGone,
    /// The window's close button: stop the engine, the handler and Tor, then end the process (App::quit).
    Quit,

    User(text_editor::Action),
    ToggleContext,
    AttachPick,
    Attached(Vec<PathBuf>),
    RemoveDoc(usize),
    RemoveNftImage,
    Example(usize),
    Label(String),
    Run,
    /// The composer's stop button: the running request ends at its next stage (`run.stop`).
    Stop,
    /// Close the "Payment sent" banner on the session home.
    SentDismiss,
    NewRequest,

    ConvInput(String),
    ConvSend,
    ConvOption(String),
    ConvSubmit,
    ConvEnd,

    Tab(Which, Tab),
    PromptSel(Which, usize),
    Raw(Which, text_editor::Action),
    PromptText(Which, text_editor::Action),
    CopyRaw(Which),
    CopyPrompt(Which),
    /// The engine log, with hidden characters shown and secret-looking values masked.
    CopyLog,
    /// One exact value (address, hash, link) the user asked to copy.
    Copy(String),

    HistoryFilter(String),
    OpenRun(String),
    /// Load a saved run onto the home page, with its request back in the request box.
    Recall(String),

    Rule(Field),
    Propose,
    RemoveRule(String),
    Accept(String),
    Reject(String),

    Admin(crate::admin::Msg),
    Auth(crate::auth::Msg),
    Pay(crate::payment::Msg),
    Private(crate::private::Msg),
    Phone(crate::phone::Msg),
    Gmail(crate::gmail::Msg),
    CloudKey(crate::cloudkey::Msg),
    Vrpc(crate::vrpc::Msg),

    Tick(Instant),
    Measured(&'static str, f32),
    /// The window gained or lost focus.
    Focus(bool),
    Dismiss(u64),
    FileDropped(PathBuf),
    Shortcut(Shortcut),
    Shot(PathBuf, window::Screenshot),
}

/// What the debug trace prints for a message. Variants carrying user text, engine replies or engine log lines
/// print only their name, so ICEBERG_UI_TRACE never copies a request, an email or a reply to stderr.
/// (payment::Msg and admin::Msg already redact passwords and RPC URLs in their own Debug.)
fn trace_label(m: &Message) -> String {
    let name = match m {
        Message::Life(..) => "Life(..)",
        Message::Reply(_, op, _) => return format!("Reply({op:?}, ..)"),
        Message::User(_) => "User(..)",
        Message::Label(_) => "Label(..)",
        Message::ConvInput(_) => "ConvInput(..)",
        Message::ConvOption(_) => "ConvOption(..)",
        Message::Copy(_) => "Copy(..)",
        Message::HistoryFilter(_) => "HistoryFilter(..)",
        Message::Raw(w, _) => return format!("Raw({w:?}, ..)"),
        Message::PromptText(w, _) => return format!("PromptText({w:?}, ..)"),
        _ => return format!("{m:?}"),
    };
    name.to_owned()
}

#[derive(Debug, Clone, Copy)]
pub enum Shortcut {
    Run,
    New,
    /// Ctrl+1..: the n-th tab of the current role.
    Tab(usize),
    FocusNext,
    FocusPrevious,
    Escape,
    /// Up/Down outside text editors: walk the History list.
    Move(i32),
}

impl App {
    pub fn boot() -> (Self, Task<Message>) {
        // Tor first: a handler that is already running (or switched off) does not wait for it, a new one does.
        let tor = crate::tor::Tor::start();
        let handler = match crawler::Handler::ready_without_tor() {
            Some(h) => h,
            None if tor.connecting() => crawler::Handler::waiting(),
            None => crawler::Handler::start(match tor.phase_now() {
                crate::tor::Phase::Off(why) => Err(why),
                _ => Ok(()),
            }),
        };
        let mut app = App {
            pal: Pal::DARK,
            page: Page::Login,
            now: Instant::now(),
            engine: None,
            handler,
            tor,
            generation: 0,
            conn: Conn::Starting,
            logs: VecDeque::new(),
            status: None,
            status_busy: false,
            models_busy: false,
            models_quiet: false,
            samples: None,
            user: text_editor::Content::new(),
            show_context: false,
            docs: Vec::new(),
            nft_image: None,
            label: String::new(),
            live: None,
            current: None,
            run_error: None,
            debug: false,
            sidebar_folded: false,
            stopping: false,
            conv: None,
            conv_reply: String::new(),
            conv_busy: None,
            conv_error: None,
            history: Vec::new(),
            history_dir: String::new(),
            history_filter: String::new(),
            selected: None,
            detail: None,
            detail_busy: false,
            rules: None,
            form: RuleForm::new(),
            preview_seq: 0,
            preview: None,
            proposal: None,
            rules_busy: false,
            auth: crate::auth::Auth::new(),
            admin: crate::admin::Admin::new(),
            pay: crate::payment::Pay::new(),
            private: crate::private::Private::new(),
            cloud: crate::cloudkey::CloudKey::new(),
            vrpc: crate::vrpc::Vrpc::new(),
            phone: crate::phone::Phone::new(),
            gmail: crate::gmail::Gmail::new(),
            toasts: Vec::new(),
            next_toast: 0,
            heights: std::collections::HashMap::new(),
            revealed: None,
            born: Instant::now(),
            dev_fake: false,
            entered: Instant::now(),
            focused: true,
            dive: None,
            was_below: false,
            dive_freeze: None,
            loading_since: None,
            loading_gate: false,
            loading_out: None,
            sent_loader: None,
            last_sent: None,
            back_since: None,
            script: devscript::load(),
            script_at: Instant::now() + Duration::from_millis(1500),
        };
        let line = app.tor.describe();
        app.log(line);
        let line = app.handler.describe();
        app.log(line);
        let task = if app.tor_gate() { Task::none() } else { app.start_engine() };
        (app, task)
    }

    /// The launch screen is up: the app waits for its Tor client before starting the handler and the engine.
    pub fn tor_gate(&self) -> bool {
        self.handler.status == crawler::Status::WaitingForTor
    }

    /// The window was closed. The engine, the handler and Tor are stopped here, on their own thread, and that thread
    /// then ends the process: observed 2026-12-02, after the window closed the process sometimes stayed alive without
    /// ever dropping the app, so the handler was never asked to stop and kept running without the app (and, its Tor
    /// gone, sent its outside requests directly). The window closes at once; the process ends when the handler has
    /// saved its state (crawler::STOP_GRACE_MS at most), or earlier if the normal exit gets there first, in which
    /// case the handler and Tor still stop by themselves (`--owner-pid`, `__OwningControllerProcess`).
    fn quit(&mut self) -> Task<Message> {
        if let Some(engine) = self.engine.take() {
            engine.kill();
        }
        // `process::exit` runs no destructors, so everything that owns a child process is stopped here by hand.
        let cloud = std::mem::replace(&mut self.cloud, crate::cloudkey::CloudKey::new());
        let handler = std::mem::replace(&mut self.handler, crawler::Handler::none());
        let tor = std::mem::replace(&mut self.tor, crate::tor::Tor::none());
        std::thread::spawn(move || {
            drop(cloud);
            drop(handler);
            drop(tor);
            std::process::exit(0);
        });
        window::latest().and_then(window::close)
    }

    /// The handler the app attached to went away: start the app's own, with Tor when this app's Tor (or another one) is
    /// connected, else with Tor off. While this app's Tor is still connecting it waits for the watchdog's next report.
    fn replace_gone_handler(&mut self) {
        // The app's own handler: only report that it stopped (no restart, so one that cannot start is not retried forever).
        if let Some(why) = self.handler.exited() {
            self.log(format!("[ui] the RPC Handler is not running: {why}"));
            self.toast(Tone::Warn, "RPC Handler stopped; restart the app. See the Engine log.");
            return;
        }
        if self.handler.status != crawler::Status::Attached || crawler::answering(crawler::RPC_ADDR) {
            return;
        }
        let tor = match self.tor.poll() {
            crate::tor::Phase::Connecting { .. } => return,
            crate::tor::Phase::Ready if crawler::answering(crawler::TOR_SOCKS_ADDR) => Ok(()),
            crate::tor::Phase::Ready => Err("the Tor client that was running stopped".to_owned()),
            crate::tor::Phase::Off(why) => Err(why),
        };
        self.log(format!("[ui] the RPC Handler on {} stopped answering", crawler::RPC_ADDR));
        self.handler = crawler::Handler::start(tor);
        let line = self.handler.describe();
        self.log(line);
        match &self.handler.status {
            crawler::Status::Started(_) => self.toast(Tone::Info, "RPC Handler restarted (peers in ~20 s)"),
            crawler::Status::Unavailable(why) => self.toast(Tone::Warn, format!("The RPC Handler stopped and could not be restarted: {why}")),
            _ => {}
        }
    }

    /// While the launch screen is up: read Tor's progress, and once it is connected or given up on, start the handler
    /// (with Tor off in the second case) and then the engine. `skip` is the user's "continue without Tor".
    fn follow_tor(&mut self, skip: bool) -> Task<Message> {
        if !self.tor_gate() {
            return Task::none();
        }
        if skip {
            self.tor.skip();
        }
        let tor = match self.tor.poll() {
            crate::tor::Phase::Connecting { .. } => return Task::none(),
            crate::tor::Phase::Ready => Ok(()),
            crate::tor::Phase::Off(why) => Err(why),
        };
        let line = self.tor.describe();
        self.log(line);
        self.handler = crawler::Handler::start(tor);
        let line = self.handler.describe();
        self.log(line);
        self.now = Instant::now();
        self.entered = self.now;
        self.start_engine()
    }

    pub fn title(&self) -> String {
        match &self.live {
            Some(l) => format!("Iceberg — running: {}", model::one_line(&l.title, 40)),
            None => "Iceberg".into(),
        }
    }

    pub fn theme(&self) -> iced::Theme {
        self.pal.theme()
    }

    fn start_engine(&mut self) -> Task<Message> {
        if let Some(old) = self.engine.take() {
            old.kill();
        }
        self.generation += 1;
        self.conn = Conn::Starting;
        let generation = self.generation;
        let env: Vec<(&str, String)> = self.handler.note().map(|note| (crawler::NOTE_ENV, note)).into_iter().collect();
        match Engine::spawn(&env) {
            Ok((engine, life)) => {
                self.log(format!("[ui] started {} (pid {})", engine.exe.display(), engine.pid));
                self.engine = Some(engine);
                Task::run(life, move |l| Message::Life(generation, l))
            }
            Err(e) => {
                self.log(format!("[ui] {e}"));
                self.conn = Conn::Failed(e);
                Task::none()
            }
        }
    }

    pub(crate) fn call(&self, op: Op, name: &str, params: Value) -> Task<Message> {
        let generation = self.generation;
        match &self.engine {
            Some(engine) => Task::run(engine.request(name, params), move |r| Message::Reply(generation, op.clone(), r)),
            None => Task::done(Message::Reply(generation, op, Reply::Done(Err(Failure::new("engine_down", "The engine is not running."))))),
        }
    }

    /// 0..=1 progress of the page entrance (fade in, small rise).
    pub fn entrance(&self) -> f32 {
        crate::widget::ease_out(crate::widget::progress(self.now, self.entered, crate::widget::ENTER_MS))
    }

    /// The palette for page content: faded in while the page enters. Panes and the top bar use `pal`.
    pub fn ink(&self) -> Pal {
        self.pal.fade(self.entrance())
    }

    /// The request box is empty and idle, so it shows the animated example hint.
    pub fn hinting(&self) -> bool {
        self.live.is_none() && self.user.text().trim().is_empty()
    }

    /// A pipeline run or a conversation call is in flight; the request box and replies are locked.
    pub fn busy(&self) -> bool {
        self.live.is_some() || self.conv_busy.is_some() || self.cloud.running()
    }

    /// A reply or submit for the open conversation, tagged with the revision it answers, so the engine
    /// refuses an answer to a question that has since changed.
    fn conv_call(&mut self, op: &str, mut params: Value, shown: String) -> Task<Message> {
        let Some(revision) = self.conv.as_ref().and_then(|c| c.get("revision")).cloned() else { return Task::none() };
        if self.busy() || !self.ready() {
            return Task::none();
        }
        params["revision"] = revision;
        self.conv_error = None;
        self.conv_busy = Some((Instant::now(), shown));
        self.call(Op::Conv(false), op, params)
    }

    pub fn ready(&self) -> bool {
        matches!(self.conn, Conn::Ready { .. })
    }

    fn log(&mut self, line: String) {
        if self.logs.len() >= LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(line);
    }

    pub(crate) fn toast(&mut self, tone: Tone, text: impl Into<String>) {
        self.next_toast += 1;
        let now = Instant::now();
        self.toasts.push(Toast { id: self.next_toast, tone, text: text.into(), born: now, until: now + Duration::from_millis(TOAST_MS) });
        if self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
    }

    pub fn loaded(&self, which: Which) -> Option<&Loaded> {
        match which {
            Which::Run => self.current.as_ref(),
            Which::History => self.detail.as_ref(),
        }
    }

    fn loaded_mut(&mut self, which: Which) -> Option<&mut Loaded> {
        match which {
            Which::Run => self.current.as_mut(),
            Which::History => self.detail.as_mut(),
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        let task = self.update_inner(message);
        self.follow_dive();
        self.follow_loading();
        task
    }

    /// After a sent payment's loading screen: the session home, empty, as after "New request". The engine side was
    /// already dismissed (`payment::finish_sent`); the history keeps the run and its transaction.
    fn reset_after_payment(&mut self) {
        self.pay.flow = None;
        self.user = text_editor::Content::new();
        self.docs.clear();
        self.nft_image = None;
        self.label.clear();
        self.current = None;
        self.run_error = None;
        self.show_context = false;
        self.conv = None;
        self.conv_error = None;
        self.conv_reply.clear();
        self.page = Page::Run;
    }

    /// Show the loading screen while a password is checked, and for at least `LOADER_MIN_MS`; the next screen then fades in.
    fn follow_loading(&mut self) {
        use crate::view::account;
        // An account password plays the photo's surge and the loading screen only once it is accepted (a wrong one
        // stays on the form with its error); the button reads "Checking…" meanwhile. A session password shows the
        // loading screen while it is checked.
        let gate_ok = std::mem::take(&mut self.auth.acct_login_ok);
        let pending = self.pay.login_pending;
        let now = Instant::now();
        match self.loading_since {
            None if pending || gate_ok => {
                self.now = now;
                self.loading_since = Some(now);
                self.loading_gate = gate_ok;
                self.loading_out = None;
            }
            Some(t) if !pending && now.saturating_duration_since(t) >= Duration::from_millis(account::min_ms(self.loading_gate)) => {
                let (outer, inner, halo) = account::spin(self, now);
                self.loading_since = None;
                self.loading_out = Some((now, outer, inner, halo));
                if self.sent_loader.take().is_some() {
                    self.reset_after_payment();
                }
                // The next screen's content fades in during the second half of the hand-off.
                self.now = now;
                self.entered = now + Duration::from_millis(account::OUTRO_MS * 2 / 5);
            }
            _ => {}
        }
        if self.loading_out.is_some_and(|(t, ..)| now.saturating_duration_since(t) >= Duration::from_millis(account::OUTRO_MS)) {
            self.loading_out = None;
        }
        if self.dive_freeze.is_none() && self.back_since.is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_millis(account::BACK_MS)) {
            self.back_since = None;
        }
    }

    /// Start the dive (or turn it around) when the logged-out screens switch between log in and create account.
    fn follow_dive(&mut self) {
        let below = self.auth.below();
        if below != self.was_below {
            self.was_below = below;
            self.now = Instant::now();
            self.dive = Some(crate::view::dive::Dive::steer(self.dive, below, self.now));
        }
    }

    fn update_inner(&mut self, message: Message) -> Task<Message> {
        if !trace_on() {
            return self.handle(message);
        }
        // Trace: time since start, the message, and how long handling it blocked the UI thread.
        let tick = matches!(message, Message::Tick(_));
        let label = (!tick).then(|| trace_label(&message).chars().take(160).collect::<String>());
        let t0 = Instant::now();
        let task = self.handle(message);
        let took = t0.elapsed();
        if label.is_some() || took >= Duration::from_millis(TRACE_SLOW_MS) {
            eprintln!("[ui +{:.3}s] {} ({} ms)", self.born.elapsed().as_secs_f64(), label.as_deref().unwrap_or("Tick"), took.as_millis());
        }
        task
    }

    fn handle(&mut self, message: Message) -> Task<Message> {
        // The launch screen covers the app and the engine has not started: keyboard shortcuts and dropped files wait.
        if self.tor_gate() && matches!(message, Message::Shortcut(_) | Message::FileDropped(_)) {
            return Task::none();
        }
        match message {
            Message::Life(generation, life) if generation == self.generation => self.on_life(life),
            Message::Life(..) => Task::none(),
            Message::Reply(generation, op, reply) => {
                if generation != self.generation {
                    return Task::none();
                }
                self.on_reply(op, reply)
            }
            Message::DevDiveFreeze(t) => {
                self.dive_freeze = t;
                Task::none()
            }
            Message::DevSession(mode) => {
                self.dev_fake = true;
                let acct = json!({"address": "0x9F2c41aa00000000000000000000000000003C1a", "label": "sanika"});
                let qr = iced::widget::qr_code::Data::new("http://192.168.1.20:8765/p?k=demo-ticket-0123456789").ok();
                match mode {
                    "create" => {
                        self.auth.status = Some(json!({"accounts": [acct]}));
                        self.auth.acct_create_token = Some("demo".into());
                        self.auth.acct_create_qr = qr;
                        self.auth.acct_create_opened = false;
                    }
                    "gatemenu" | "gatelogin" => {
                        let other = json!({"address": "0x41fC0900000000000000000000000000000Be2B7", "label": "lab funds"});
                        self.auth.status = Some(json!({"accounts": [acct, other]}));
                        self.auth.acct_addr = "0x9F2c41aa00000000000000000000000000003C1a".into();
                        self.auth.acct_menu = mode == "gatemenu";
                        // "gatelogin": the account password was sent and is being checked.
                        self.auth.acct_login_pending = mode == "gatelogin";
                        self.auth.busy = mode == "gatelogin";
                    }
                    "gateok" => {
                        self.auth.acct_login_pending = false;
                        self.auth.busy = false;
                        self.auth.acct_login_ok = true;
                        self.auth.status = Some(json!({"account": acct, "accounts": [acct]}));
                        self.pay.status = Some(json!({"wallets": [
                            {"id": "a", "label": "team payments", "has_contract": true, "wallet": "0x5aD1e4000000000000000000000000000000b9C2", "phone_seconds": 11520},
                            {"id": "b", "label": "research grants", "has_contract": true, "wallet": "0x8E03aa0000000000000000000000000000004aD1", "phone_seconds": 0}
                        ]}));
                        self.pay.overview = Some(json!({"wallets": [
                            {"id": "a", "balance_eth": "1.2046", "paused": false, "daily_eth": "0.5", "spent_today_eth": "0.12", "last": null},
                            {"id": "b", "balance_eth": "3.5", "paused": false, "daily_eth": "1", "spent_today_eth": "0.6", "last": null}
                        ]}));
                    }
                    "many" => {
                        self.auth.status = Some(json!({"account": acct, "accounts": [acct]}));
                        let names = ["nap", "receiver", "sender", "swap_test", "xyz", "payroll", "grants", "petty cash", "ops"];
                        let ws: Vec<Value> = names.iter().enumerate().map(|(i, n)| json!({"id": n, "label": n, "has_contract": true,
                            "wallet": format!("0x{:02}d24cb300000000000000000000000000002BF6", i), "phone_seconds": if i == 0 { json!(0) } else { Value::Null }})).collect();
                        let figs: Vec<Value> = names.iter().map(|n| json!({"id": n, "balance_eth": "0.05", "paused": false, "daily_eth": "0.1", "spent_today_eth": "0.02", "last": null})).collect();
                        self.pay.status = Some(json!({"wallets": ws}));
                        self.pay.overview = Some(json!({"wallets": figs}));
                    }
                    "back" => {
                        self.auth.status = Some(json!({"accounts": [acct]}));
                        self.auth.acct_addr = "0x9F2c41aa00000000000000000000000000003C1a".into();
                        self.now = Instant::now();
                        self.back_since = Some(self.now);
                    }
                    "account" | "loading" => {
                        self.auth.status = Some(json!({"account": acct, "accounts": [acct]}));
                        self.pay.status = Some(json!({"wallets": [
                            {"id": "a", "label": "team payments", "has_contract": true, "wallet": "0x5aD1e4000000000000000000000000000000b9C2", "phone_seconds": 11520},
                            {"id": "b", "label": "research grants", "has_contract": true, "wallet": "0x8E03aa0000000000000000000000000000004aD1", "phone_seconds": 0}
                        ]}));
                        self.pay.overview = Some(json!({"wallets": [
                            {"id": "a", "balance_eth": "1.2046", "paused": false, "daily_eth": "0.5", "spent_today_eth": "0.12", "remaining_today_eth": "0.38",
                             "last": {"to": "0x41fC0900000000000000000000000000000Be2B7", "amount": "0.05 ETH", "time": "2026-12-01 09:42 UTC"}},
                            {"id": "b", "balance_eth": "3.5", "paused": false, "daily_eth": "1", "spent_today_eth": "0.6", "remaining_today_eth": "0.4", "last": null}
                        ]}));
                        self.pay.login_name = "team payments".into();
                        // "loading": hold W11.1 up (a session login that never answers).
                        self.pay.login_pending = mode == "loading";
                    }
                    "adminphone" => {
                        self.auth.status = Some(json!({"account": acct, "accounts": [acct]}));
                        self.auth.token = Some("demo".into());
                        self.auth.by_phone = true;
                        self.auth.phone_opened = true;
                        self.auth.qr = qr;
                    }
                    "adminpage" => {
                        // Admin page layout (Figma W8) with pretend data: two wallets, one selected, an owner action waiting.
                        self.auth.status = Some(json!({"account": acct, "accounts": [acct]}));
                        self.auth.token = Some("demo".into());
                        self.admin.list = Some(json!({
                            "profiles": [
                                {"id": "a", "label": "team payments", "active": true, "chain_id": 11155111, "wallet": "0x5aD1e4000000000000000000000000000000b9C2"},
                                {"id": "b", "label": "research grants", "chain_id": 11155111, "wallet": "0x8E03aa0000000000000000000000000000004aD1"},
                                {"id": "c", "label": "Imported", "chain_id": 11155111}
                            ],
                            "chains": [{"id": 11155111, "label": "Sepolia"}], "can_deploy": true,
                            "rpc": {"host": "eth-sepolia.g.alchemy.com", "source": "saved", "origin": "own", "preset": "alchemy", "external": false,
                                    "presets": [{"id": "local", "label": "Local RPC Handler"}, {"id": "alchemy", "label": "Alchemy Sepolia"}]}
                        }));
                        self.admin.selected = Some("a".into());
                        self.admin.status_for = Some("a".into());
                        self.admin.status = Some(json!({
                            "profile": {"label": "team payments", "active": true, "chain_id": 11155111, "wallet": "0x5aD1e4000000000000000000000000000000b9C2",
                                        "session_address": "0x7d2c00000000000000000000000000000000e41a", "owner": "0xA11cE0000000000000000000000000000009F3E"},
                            "policy": {"per_tx": "0.10", "daily": "0.25", "session_expires_at": "4 Dec 18:00"},
                            "chain": {"owner": "0xA11cE0000000000000000000000000000009F3E", "balance_eth": "0.842", "session_gas_eth": "0.012", "paused": false,
                                      "session_key": "0x7d2c00000000000000000000000000000000e41a", "session_is_ours": true, "per_tx_eth": "0.10", "daily_eth": "0.25",
                                      "remaining_today_eth": "0.15", "session_expires_at": "4 Dec 18:00",
                                      "vault": "0x4ad9b8c300000000000000000000000000000ca63", "vault_note_eth": "0.01", "vault_daily_eth": "0.05"},
                            "recipients": [{"name": "alice", "address": "0x5290840000000000000000000000000000069EE7"}, {"name": "bob", "address": "0x41fC0900000000000000000000000000000Be2B7"}],
                            "shared_vault": {"address": "0x4ad9b8c300000000000000000000000000000ca63", "note_eth": "0.01"}
                        }));
                        self.admin.action = Some(json!({"state": "waiting", "title": "set session key and limits"}));
                        self.page = Page::Admin;
                    }
                    "draft" | "draftok" => {
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "sender"}}));
                        self.pay.status = Some(json!({"use": true, "wallet": {"balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10"}}));
                        let ok = mode == "draftok";
                        self.conv = Some(json!({"id": "c1", "revision": 1, "open": true,
                            "draft": {"action": "transfer", "label": "Transfer", "network": "Sepolia", "paused": false, "fields": [
                                {"name": "amount", "label": "Amount", "value": "0.001", "unresolved": null},
                                {"name": "asset", "label": "Asset", "value": if ok { json!("ETH") } else { Value::Null }, "unresolved": null},
                                {"name": "recipient", "label": "Recipient", "value": "acc1", "unresolved": null}]},
                            "question": if ok { Value::Null } else { json!({"text": "Which asset would you like to send?", "options": ["ETH", "USDC", "WETH"], "confirmation": null}) },
                            "notice": null, "turns": [{"user": "pay 0.001 to acc1", "result": "Transfer draft updated"}],
                            "command": if ok { json!("send 0.001 ETH to acc1") } else { Value::Null }, "can_submit": ok,
                            "submit_label": "run reviewed draft", "prepared": false, "reads": false}));
                        self.page = Page::Query;
                    }
                    "sent" => {
                        // A payment card with a sent result on Query; the loader then closes it (`payment::finish_sent`).
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "sender"}}));
                        self.pay.status = Some(json!({"use": true, "wallet": {"balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10"}}));
                        self.user = text_editor::Content::with_text("can u plz pay 0.001 eth to acc1");
                        self.pay.flow = Some(json!({"id": "f1", "preview": {"summary": ["Send 0.001 ETH to acc1 (0x4076…a460)."]}, "result": {"status": "sent", "tx_hash": "0x2a56000a666fdf33cd9b72c3cf3d426d90a9e63567103dd5974489b3d81c590d"}}));
                        self.page = Page::Query;
                    }
                    "sentclose" => return crate::payment::finish_payment(self, true),
                    "declineclose" => return crate::payment::finish_payment(self, false),
                    "cancelclose" => return crate::payment::finish_cancel(self),
                    "result" | "history" => {
                        // A saved run record from ICEBERG_DEV_RECORD as the Query result, or as History's selected run.
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "sender"}}));
                        self.pay.status = Some(json!({"use": true, "wallet": {"balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10"}}));
                        let rec: Value = std::env::var("ICEBERG_DEV_RECORD").ok().and_then(|f| std::fs::read_to_string(f).ok()).and_then(|t| serde_json::from_str(&t).ok()).unwrap_or(Value::Null);
                        let id = model::s(&rec, &["run_id"]).unwrap_or("dev").to_owned();
                        let l = Loaded::new(json!({"record": rec}), Vec::new());
                        if mode == "result" {
                            self.user = text_editor::Content::with_text("can u plz pay 0.001 eth to acc1");
                            self.current = Some(l);
                            self.page = Page::Query;
                        } else {
                            // One row per History status (Figma W5): the selected run is the ICEBERG_DEV_RECORD one.
                            let title = model::arr(&rec, &["input"]).first().and_then(|x| model::s(x, &["content"])).unwrap_or("can u plz pay 0.001 eth to acc1").to_owned();
                            let injection = rec.pointer("/injection/suspected").and_then(Value::as_bool).unwrap_or(false);
                            self.history = vec![
                                json!({"run_id": id, "title": title, "created_at": model::s(&rec, &["created_at"]).unwrap_or("2026-12-01T11:07:33Z"), "planner": model::s(&rec, &["pllm", "kind"]).unwrap_or("plan"), "verify": model::s(&rec, &["verify", "status"]), "exec": model::s(&rec, &["exec", "status"]), "injection": injection, "untrusted": 1}),
                                json!({"run_id": "r2", "title": "send 0.05 ETH to landlord", "created_at": "2026-12-01T10:50:00Z", "planner": "plan", "verify": "ok", "exec": "ok", "sends": 1}),
                                json!({"run_id": "r3", "title": "what's my balance?", "created_at": "2026-12-01T09:10:00Z", "planner": "plan", "verify": "ok", "exec": "ok", "sends": 0}),
                                json!({"run_id": "r4", "title": "send half my balance to alice", "created_at": "2026-12-01T08:02:00Z", "planner": "clarify"}),
                                json!({"run_id": "r5", "title": "send 0.05 ETH to 0xE05acf00000000000000000000000000000B321a", "created_at": "2026-11-30T09:42:00Z", "untrusted": 1, "label": "invoice", "planner": "plan", "verify": "ok", "exec": "denied"}),
                                json!({"run_id": "r6", "title": "send 2 ETH to bob", "created_at": "2026-11-30T08:00:00Z", "planner": "refuse"}),
                                json!({"run_id": "r7", "title": "what did I send last week?", "created_at": "2026-11-28T08:00:00Z", "planner": "plan", "verify": "ok", "exec": "ok", "sends": 0}),
                            ];
                            self.selected = Some(id);
                            self.detail = Some(l);
                            self.page = Page::History;
                        }
                    }
                    "rules" => {
                        // The Rules page as Figma W6: four rules, a loosening proposal and a form with a readback.
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "sender"}}));
                        self.pay.status = Some(json!({"use": true, "wallet": {"balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10"}}));
                        self.rules = Some(json!({"scope": "default", "contacts": ["alice", "bob", "landlord"],
                            "units": ["ETH", "gwei", "wei", "USDC"], "scopes": ["anyone", "a contact", "an address", "anyone not in my contacts"], "recipient_kinds": ["a contact", "an address"],
                            "templates": [{"key": "max_tx", "title": "Max per transaction", "help": "Block any single send above an amount."},
                                {"key": "daily", "title": "Daily limit (24h total)", "help": "Block a send if the total sent in the last 24 hours, including this send, would exceed an amount."},
                                {"key": "block_to", "title": "Block a recipient", "help": "Block every send to one contact or address."},
                                {"key": "only_to", "title": "Only allow these recipients", "help": "Block every send to anyone not on your list."},
                                {"key": "quiet", "title": "Quiet hours (UTC)", "help": "Block every send during a span of hours (signer clock, UTC)."},
                                {"key": "advanced", "title": "Advanced (exact JSON)", "help": "Write the condition list yourself; for anything else."}],
                            "rules": [{"id": "r_aae0630df06d", "description": "BLOCK a send when amount > 0.1 ETH"},
                                {"id": "r_28ce9a40a543", "description": "BLOCK a send when total sent in 24h incl. this send > 0.25 ETH"},
                                {"id": "r_d175d0a34af8", "description": "BLOCK a send when recipient not in contacts"},
                                {"id": "r_34798d088a8b", "description": "BLOCK a send when recipient = 0x9B4e0000000000000000000000000000000A1F07"}]}));
                        self.proposal = Some(json!({"id": "p_7c1e", "loosens": true, "ttl_s": 60, "warnings": [],
                            "readback": ["REMOVE (r_aae0630df06d): BLOCK a send when amount > 0.1 ETH  [loosens your policy]", "ADD (r_19f46024a3a8): BLOCK a send when amount > 0.45 ETH"]}));
                        self.form.template = "daily".into();
                        self.form.amount = "0.5".into();
                        self.preview = Some((true, "ADD: BLOCK a send when total sent in 24h incl. this send > 0.5 ETH".into()));
                        self.page = Page::Rules;
                    }
                    "wallet" => {
                        // The Wallet page as Figma W7: a logged-in PolicyWallet, two payments and a session's own book.
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "sender"}}));
                        self.pay.status = Some(json!({"use": true, "profile": "w1", "wallets": [{"id": "w1", "label": "team payments"}], "login": {"label": "team payments"},
                            "wallet": {"wallet": "0x5aD1000000000000000000000000000000c0b9C2", "session_address": "0x1111111111111111111111111111111111111111", "chain_id": 11155111,
                                "balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10", "session_active": true, "session_expires": 1796320800u64,
                                "private_enabled": true, "private_note_eth": "0.01", "private_remaining_today_eth": "0.03"},
                            "payments": [{"name": "landlord", "amount": "0.05 ETH", "time": "1 Dec, 10:50", "status": "sent", "tx": "0x2a56000a666fdf33cd9b72c3cf3d426d90a9e63567103dd5974489b3d81c590d"},
                                {"name": "bob", "amount": "0.02 ETH", "time": "29 Nov, 18:04", "status": "failed"}],
                            "book": {"editable": true, "own": true, "max": 64, "contacts": [
                                {"name": "alice", "address": "0x3f2A9c00000000000000000000000000007E1dc41b"[..42].to_string()},
                                {"name": "bob", "address": "0xB0b51e000000000000000000000000000a83F0d22"},
                                {"name": "carol", "address": "0xC4r0Ld0000000000000000000000000091aa6E07"},
                                {"name": "landlord", "address": "0x71C2b80000000000000000000000000093d1e9A2f"}]}}));
                        self.page = Page::Wallet;
                    }
                    "private" | "privatefound" | "privatenovault" => {
                        // The Private page (session) with a pretend vault, pv1 and, for "privatefound", a check result.
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "receiver"}}));
                        self.pay.status = Some(json!({"use": true, "profile": "w1", "wallets": [{"id": "w1", "label": "receiver"}], "login": {"label": "receiver"}}));
                        let vault = if mode == "privatenovault" { Value::Null } else { json!({"address": "0x4AD9b8c3e0Baf22F4a8e27b521b59aCa5d0BcA63", "note_eth": "0.01"}) };
                        self.private.status = Some(json!({"vault": vault,
                            "pv1": "pv12097d3bc4b747d434b70d94605fc7c40bb785afe9a56ac8937941338b3111e0367a10f9d98d0311fd7785907cc3bd67e3419e66c09b70984451bb4ddbb4ba073"}));
                        self.private.result = (mode == "privatefound").then(|| json!({"status": "found", "unspent": 2, "unspent_wei": "20000000000000000"}));
                        self.page = Page::Private;
                    }
                    "approvemint" => {
                        // The NFT mint approval as the signer words it (policy_wallet/signer.py).
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "sender"}}));
                        self.pay.status = Some(json!({"use": true, "wallet": {"balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10"}}));
                        self.user = text_editor::Content::with_text("can u mint an NFT for this image i attached. name of NFT - mount. description - mountain");
                        self.pay.flow = Some(json!({"id": "f2", "stage": "preview", "preview": {"action": "policy_wallet_mint_nft",
                            "payload": {"call": {"function": "mint"}},
                            "summary": ["Mint NFT “mount” as token #1 of collection 0xb31383847a72e12127aaF0aEfFF95913F5de046C",
                                "It goes to 0x06ccc14A29A15BE0915D91ff3D8Ba31EBF1Af242, the wallet owner's account: the collection cannot mint to anyone else",
                                "Image 316x391 JPEG, 13,245 bytes, SHA-256 bab228f55afb2acd2f4cd9c01d679e43d1c625e31b31f92e1e12fc6f6d05c7cd",
                                "Description: (none)",
                                "PUBLIC AND PERMANENT: the image, name and description are stored on-chain. Anyone can read them and they cannot be deleted",
                                "No ETH or token leaves the PolicyWallet; only the gas below is spent",
                                "Max fee 0.000000000676286244 ETH (paid by the session key 0x1111111111111111111111111111111111111111)",
                                "Chain 11155111 · nonce 4 · tx hash 0xabc"],
                            "required_acks": ["nft_public"],
                            "risk_flags": [{"code": "nft_public", "detail": "The image, name and description will be stored on a public blockchain: anyone can see them and they can never be deleted."}]}}));
                        self.page = Page::Query;
                    }
                    "approve" => {
                        // A payment waiting for approval, with one confirmation and one plain warning (as Figma W4).
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "sender"}}));
                        self.pay.status = Some(json!({"use": true, "wallet": {"balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10"}}));
                        self.user = text_editor::Content::with_text("pay the invoice in this email");
                        self.pay.flow = Some(json!({"id": "f1", "stage": "preview", "preview": {"action": "policy_wallet_send",
                            "summary": ["Pay 0.08 ETH to acme-billing (0x9B4e…1F07) for invoice #0423.", "Within your per-payment limit; leaves 0.07 ETH for today."],
                            "required_acks": ["injection_suspected"],
                            "risk_flags": [
                                {"code": "injection_suspected", "detail": "I reviewed the prompt-injection warning for this request."},
                                {"code": "validation_R15_FIRST_TIME_RECIPIENT", "detail": "You haven't paid this address before."}]}}));
                        self.page = Page::Query;
                    }
                    "running" => {
                        self.auth.status = Some(json!({"role": "session", "session": {"label": "sender"}}));
                        self.pay.status = Some(json!({"use": true, "wallet": {"balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10"}}));
                        self.live = Some(Live { started: Instant::now(), events: vec![("sanitize".into(), 0.2)], title: "send 0.01 eth to alice".into(), note: None });
                    }
                    "admin" => {
                        self.auth.status = Some(json!({"role": "admin", "admin": "0xA11cE0000000000000000000000000000009f3E", "account": acct, "accounts": [acct]}));
                        self.admin.list = Some(json!({"profiles": [
                            {"id": "a", "label": "team payments", "wallet": "0x5aD1e4000000000000000000000000000000b9C2", "active": true},
                            {"id": "b", "label": "research grants", "wallet": "0x8E03aa0000000000000000000000000000004aD1"},
                            {"id": "c", "label": "petty cash", "wallet": "0x41fC09000000000000000000000000000000e2B7", "frozen_offchain": true},
                            {"id": "d", "label": "Imported"}
                        ]}));
                        // W13's figures (pw.overview) and a rule change waiting.
                        self.pay.overview = Some(json!({"wallets": [
                            {"id": "a", "balance_eth": "0.842", "paused": false, "daily_eth": "0.25", "spent_today_eth": "0.1"},
                            {"id": "b", "balance_eth": "1.21", "paused": false, "daily_eth": "0.5", "spent_today_eth": "0"},
                            {"id": "c", "balance_eth": "0", "paused": true, "daily_eth": "0.1", "spent_today_eth": "0"}
                        ]}));
                    }
                    _ => {
                        self.auth.status = Some(json!({"role": "session", "wallet": "team payments"}));
                        self.pay.status = Some(json!({"use": true, "wallet": {"balance_eth": "0.842", "remaining_today_eth": "0.15", "daily_eth": "0.25", "per_tx_eth": "0.10"}}));
                    }
                }
                Task::none()
            }
            Message::Nav(page) => self.nav(page),
            Message::ToggleDebug => {
                self.debug = !self.debug;
                Task::none()
            }
            Message::ToggleSidebar => {
                self.sidebar_folded = !self.sidebar_folded;
                Task::none()
            }
            Message::ToggleTheme => {
                self.pal = if self.pal.dark { Pal::LIGHT } else { Pal::DARK };
                Task::none()
            }
            Message::RestartEngine => {
                self.live = None;
                self.start_engine()
            }
            Message::StartModels => {
                self.models_busy = true;
                self.toast(Tone::Info, "Starting local model servers…");
                self.call(Op::Models, "models.start", json!({}))
            }

            Message::User(action) => {
                if self.live.is_none() || !action.is_edit() {
                    self.user.perform(action);
                }
                Task::none()
            }
            Message::ToggleContext => {
                self.show_context = !self.show_context;
                Task::none()
            }
            Message::AttachPick => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_title("Attach untrusted documents")
                        .pick_files()
                        .await
                        .map(|files| files.into_iter().map(|f| f.path().to_path_buf()).collect())
                        .unwrap_or_default()
                },
                Message::Attached,
            ),
            Message::Attached(paths) => {
                for path in paths {
                    self.attach(path);
                }
                Task::none()
            }
            Message::FileDropped(path) => {
                if self.auth.role() != Some(crate::auth::Role::Session) {
                    return Task::none();
                }
                if !matches!(self.page, Page::Run | Page::Query) {
                    self.page = Page::Run;
                }
                self.attach(path);
                Task::none()
            }
            Message::RemoveDoc(i) => {
                if i < self.docs.len() {
                    self.docs.remove(i);
                }
                Task::none()
            }
            Message::RemoveNftImage => {
                self.nft_image = None;
                Task::none()
            }
            Message::Example(i) => {
                let Some(ex) = self.samples.as_ref().and_then(|s| model::arr(s, &["examples"]).get(i).cloned()) else {
                    return Task::none();
                };
                self.user = text_editor::Content::with_text(model::s(&ex, &["request"]).unwrap_or(""));
                self.docs.clear();
                self.nft_image = None;
                if let (Some(name), Some(content)) = (model::s(&ex, &["attachment"]), model::s(&ex, &["content"])) {
                    self.add_doc(Doc { name: format!("email · {name}"), size: content.len(), body: DocBody::Text(content.to_owned()) });
                    self.show_context = false;
                }
                iced::widget::operation::focus(crate::view::run::USER_EDITOR)
            }
            Message::Label(l) => {
                self.label = l.chars().take(200).collect();
                Task::none()
            }
            Message::Run => self.run(),
            Message::SentDismiss => {
                self.last_sent = None;
                Task::none()
            }
            Message::Stop => {
                if !(self.live.is_some() || self.conv_busy.is_some()) || self.stopping {
                    return Task::none();
                }
                self.stopping = true;
                self.call(Op::Stop, "run.stop", json!({}))
            }
            Message::ConvInput(t) => {
                self.conv_reply = t.chars().take(CONV_REPLY_CHARS).collect();
                Task::none()
            }
            Message::ConvSend => {
                let text = self.conv_reply.trim().to_owned();
                if text.is_empty() {
                    return Task::none();
                }
                self.conv_call("conv.reply", json!({"text": text}), text)
            }
            Message::ConvOption(choice) => {
                let text = self.conv_reply.trim().to_owned();
                let shown = if text.is_empty() { choice.clone() } else { format!("{choice}, {text}") };
                self.conv_call("conv.reply", json!({"text": text, "selected": choice}), shown)
            }
            Message::ConvSubmit => {
                let command = self.conv.as_ref().and_then(|c| model::s(c, &["command"])).unwrap_or("").to_owned();
                self.conv_call("conv.submit", json!({}), command)
            }
            Message::ConvEnd => {
                if self.busy() {
                    return Task::none();
                }
                self.conv = None;
                self.conv_error = None;
                self.conv_reply.clear();
                self.call(Op::ConvEnd, "conv.end", json!({}))
            }
            Message::NewRequest => {
                if self.auth.role() != Some(crate::auth::Role::Session) {
                    return Task::none();
                }
                let end = if !self.busy() && self.conv.take().is_some() {
                    self.conv_error = None;
                    self.conv_reply.clear();
                    self.call(Op::ConvEnd, "conv.end", json!({}))
                } else {
                    Task::none()
                };
                if !self.busy() {
                    self.user = text_editor::Content::new();
                    self.docs.clear();
                    self.nft_image = None;
                    self.label.clear();
                    self.current = None;
                    self.run_error = None;
                    self.show_context = false;
                }
                self.page = Page::Run;
                Task::batch([end, iced::widget::operation::focus(crate::view::run::USER_EDITOR)])
            }

            Message::Tab(which, tab) => {
                if let Some(l) = self.loaded_mut(which) {
                    l.tab = tab;
                }
                Task::none()
            }
            Message::PromptSel(which, i) => {
                if let Some(l) = self.loaded_mut(which)
                    && let Some((_, body)) = l.prompts.get(i)
                {
                    l.prompt_view = text_editor::Content::with_text(body);
                    l.prompt_sel = i;
                }
                Task::none()
            }
            Message::Raw(which, action) => {
                if !action.is_edit()
                    && let Some(l) = self.loaded_mut(which)
                {
                    l.raw.perform(action);
                }
                Task::none()
            }
            Message::PromptText(which, action) => {
                if !action.is_edit()
                    && let Some(l) = self.loaded_mut(which)
                {
                    l.prompt_view.perform(action);
                }
                Task::none()
            }
            Message::CopyRaw(which) => {
                // The record is already redacted by the engine; hidden characters are made visible so a pasted
                // copy reads as it does on screen. Hashes and digests stay intact.
                let text = self.loaded(which).map(|l| model::safe(&serde_json::to_string_pretty(&l.record).unwrap_or_default()));
                self.copy(text)
            }
            Message::CopyPrompt(which) => {
                let text = self.loaded(which).and_then(|l| l.prompts.get(l.prompt_sel).map(|p| model::safe(&p.1)));
                self.copy(text)
            }
            Message::CopyLog => {
                let all = self.logs.iter().map(String::as_str).collect::<Vec<_>>().join("\n");
                self.copy(Some(model::clipboard(&all)))
            }
            Message::Copy(text) => self.copy(Some(text)),

            Message::HistoryFilter(f) => {
                self.history_filter = f;
                Task::none()
            }
            Message::OpenRun(id) => {
                self.page = Page::History;
                if self.detail.as_ref().is_some_and(|d| d.run_id() == id) {
                    self.selected = Some(id);
                    return Task::none();
                }
                self.selected = Some(id.clone());
                self.detail_busy = true;
                self.call(Op::Detail(id.clone()), "history.get", json!({"run_id": id}))
            }

            Message::Recall(id) => {
                if self.live.is_some() || self.auth.role() != Some(crate::auth::Role::Session) {
                    return Task::none();
                }
                self.call(Op::Recall, "history.get", json!({"run_id": id}))
            }

            Message::Rule(field) => self.rule_field(field),
            Message::Propose => {
                self.rules_busy = true;
                let params = json!({"template": self.form.template, "form": self.form.to_json()});
                self.call(Op::Propose, "rules.propose", params)
            }
            Message::RemoveRule(id) => {
                self.rules_busy = true;
                self.call(Op::Propose, "rules.propose", json!({"remove": id}))
            }
            Message::Accept(id) => {
                self.rules_busy = true;
                self.call(Op::Confirm, "rules.confirm", json!({"id": id}))
            }
            Message::Reject(id) => {
                self.rules_busy = true;
                self.call(Op::Reject, "rules.reject", json!({"id": id}))
            }

            Message::Admin(m) => {
                let open_admin = matches!(m, crate::admin::Msg::Select(_)) && self.page != Page::Admin;
                let t = crate::admin::update(self, m);
                if open_admin {
                    Task::batch([t, self.nav(Page::Admin)])
                } else {
                    t
                }
            }
            Message::Auth(m) => crate::auth::update(self, m),
            Message::Pay(m) => crate::payment::update(self, m),
            Message::Private(m) => crate::private::update(self, m),
            Message::Phone(m) => crate::phone::update(self, m),
            Message::Gmail(m) => crate::gmail::update(self, m),
            Message::CloudKey(m) => crate::cloudkey::update(self, m),
            Message::Vrpc(m) => crate::vrpc::update(self, m),

            Message::Tick(now) => {
                self.now = now;
                if self.dive_freeze.is_none() && self.dive.is_some_and(|d| !d.running(now)) {
                    self.dive = None;
                }
                self.toasts.retain(|t| t.until > now);
                let tor = self.follow_tor(false);
                let vrpc = crate::vrpc::tick(self, now);
                Task::batch([tor, self.script_step(now), vrpc])
            }
            Message::TorSkip => self.follow_tor(true),
            Message::Quit => self.quit(),
            Message::HandlerGone => {
                self.replace_gone_handler();
                Task::none()
            }
            Message::Shot(path, shot) => {
                match devscript::save_png(&path, shot.size.width, shot.size.height, &shot.rgba) {
                    Ok(()) => eprintln!("[ui] screenshot {}", path.display()),
                    Err(e) => eprintln!("[ui] screenshot {} failed: {e}", path.display()),
                }
                Task::none()
            }
            Message::Focus(f) => {
                self.focused = f;
                self.now = Instant::now();
                Task::none()
            }
            Message::Measured(key, h) => {
                if self.heights.get(key).is_none_or(|old| (old - h).abs() > 0.5) {
                    self.heights.insert(key, h);
                }
                Task::none()
            }
            Message::Dismiss(id) => {
                self.toasts.retain(|t| t.id != id);
                Task::none()
            }
            Message::Shortcut(s) => match s {
                Shortcut::Run => self.run(),
                Shortcut::New => self.update(Message::NewRequest),
                Shortcut::Tab(i) => match crate::auth::pages(self.auth.role()).get(i) {
                    Some(p) => self.nav(*p),
                    None => Task::none(),
                },
                Shortcut::FocusNext => iced::widget::operation::focus_next(),
                Shortcut::FocusPrevious => iced::widget::operation::focus_previous(),
                Shortcut::Escape => {
                    self.toasts.clear();
                    Task::none()
                }
                Shortcut::Move(d) => self.step(d),
            },


        }
    }

    /// Up/Down on the History page selects the previous or next run.
    fn step(&mut self, d: i32) -> Task<Message> {
        if self.page != Page::History {
            return Task::none();
        }
        let ids: Vec<String> = crate::view::history::visible(self).iter().filter_map(|r| model::s(r, &["run_id"])).map(str::to_owned).collect();
        if ids.is_empty() {
            return Task::none();
        }
        let next = match self.selected.as_ref().and_then(|s| ids.iter().position(|i| i == s)) {
            Some(i) => (i as i32 + d).clamp(0, ids.len() as i32 - 1) as usize,
            None => 0,
        };
        let y = if ids.len() > 1 { next as f32 / (ids.len() - 1) as f32 } else { 0.0 };
        let open = self.update(Message::OpenRun(ids[next].clone()));
        Task::batch([open, iced::widget::operation::snap_to(crate::view::history::LIST_SCROLL, iced::widget::scrollable::RelativeOffset { x: None, y: Some(y) })])
    }

    /// One step of the debug UI script (see devscript.rs); runs on frame ticks.
    fn script_step(&mut self, now: Instant) -> Task<Message> {
        let Some(cmd) = self.script.front().cloned() else { return Task::none() };
        if now < self.script_at {
            return Task::none();
        }
        let busy = self.busy() || self.status_busy || self.detail_busy || self.rules_busy || self.models_busy || !self.ready();
        if matches!(cmd, Cmd::Idle) && busy {
            return Task::none();
        }
        self.script.pop_front();
        self.script_at = now + Duration::from_millis(devscript::STEP_MS);
        eprintln!("[ui] script: {}", format!("{cmd:?}").chars().take(120).collect::<String>());
        match cmd {
            Cmd::Wait(ms) => self.script_at = now + Duration::from_millis(ms),
            Cmd::Idle => {}
            Cmd::Msg(m) => return self.update(m),
            Cmd::Type(t) => self.user = text_editor::Content::with_text(&t),
            Cmd::Approval(path) => {
                match std::fs::read_to_string(&path).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()) {
                    Some(v) => {
                        self.pay.flow = Some(v);
                        self.page = Page::Run;   // layout check only: the card lives on Home, which needs a session
                    }
                    None => eprintln!("[ui] script: cannot read approval preview {}", path.display()),
                }
            }
            Cmd::OpenFirst => {
                if let Some(id) = self.history.first().and_then(|r| model::s(r, &["run_id"])).map(str::to_owned) {
                    return self.update(Message::OpenRun(id));
                }
            }
            Cmd::Accept | Cmd::Reject => {
                if let Some(id) = self.proposal.as_ref().and_then(|p| model::s(p, &["id"])).map(str::to_owned) {
                    return self.update(if matches!(cmd, Cmd::Accept) { Message::Accept(id) } else { Message::Reject(id) });
                }
            }
            Cmd::Scroll(id, y) => return iced::widget::operation::scroll_to(id, iced::widget::scrollable::AbsoluteOffset { x: None, y: Some(y) }),
            Cmd::Shot(path) => return window::latest().and_then(window::screenshot).map(move |s| Message::Shot(path.clone(), s)),
            Cmd::Quit => return iced::exit(),
        }
        Task::none()
    }

    /// The role changed (auth.rs): drop what was shown for the previous one, open the new role's first page
    /// and read what its tabs show.
    pub(crate) fn switch_role(&mut self) -> Task<Message> {
        self.history.clear();
        self.history_dir.clear();
        self.history_filter.clear();
        self.selected = None;
        self.detail = None;
        self.detail_busy = false;
        self.current = None;
        self.run_error = None;
        self.conv = None;
        self.conv_error = None;
        self.conv_reply.clear();
        self.rules = None;
        self.proposal = None;
        self.preview = None;
        self.rules_busy = false;
        self.user = text_editor::Content::new();
        self.docs.clear();
        self.nft_image = None;
        self.label.clear();
        self.pay.reset_view();
        self.private.reset();
        self.auth.book = None;
        // Another admin account must not see the previous one's wallets, selection, status or owner action.
        self.admin = crate::admin::Admin::new();
        // A pairing or a finished enrolment belongs to the role that started it.
        let unpair = crate::phone::cancel(self);
        let first = match self.auth.role() {
            Some(crate::auth::Role::Admin) => Page::Login,   // the admin home (W13); wallets open from there
            _ => crate::auth::pages(self.auth.role())[0],
        };
        let open = self.nav(first);
        Task::batch([open, self.load_role(), unpair])
    }

    /// Counts on the tabs and the request examples, read once after a login.
    fn load_role(&mut self) -> Task<Message> {
        use crate::auth::Role;
        let Some(role) = self.auth.role() else { return Task::none() };
        let mut tasks = vec![
            self.call(Op::History, "history.list", json!({"limit": HISTORY_LIMIT})),
            self.call(Op::Rules, "rules.list", json!({})),
        ];
        match role {
            Role::Session => {
                tasks.push(self.call(Op::Samples, "samples", json!({})));
                tasks.push(crate::gmail::refresh(self));
            }
            Role::Admin => tasks.push(crate::auth::load_book(self)),
        }
        Task::batch(tasks)
    }

    /// Open a page of the current role. Pages of another role are ignored (the engine refuses their ops anyway).
    fn nav(&mut self, page: Page) -> Task<Message> {
        if !crate::auth::allowed(self, page) {
            return Task::none();
        }
        // Home returns to the request in progress (running, in a conversation, waiting for approval, or its
        // result) instead of an empty composer; "New request" starts over.
        let page = if page == Page::Run && self.query_open() { Page::Query } else { page };
        if page != self.page {
            self.entered = Instant::now();
            self.now = self.entered;
        }
        self.page = page;
        match page {
            Page::History if self.ready() => self.call(Op::History, "history.list", json!({"limit": HISTORY_LIMIT})),
            Page::Rules if self.ready() => self.call(Op::Rules, "rules.list", json!({})),
            Page::Admin => crate::admin::refresh(self),
            // Home's tab dot and the Engine page's policywallet check read pw.status (no RPC while logged out).
            Page::Run | Page::Query | Page::Log => crate::payment::refresh(self),
            Page::Login if self.auth.role() == Some(crate::auth::Role::Admin) => {
                Task::batch([crate::admin::refresh(self), crate::payment::refresh(self)])
            }
            Page::Login => crate::payment::refresh(self),
            Page::Wallet if self.ready() => {
                let mut tasks = vec![crate::payment::refresh(self), crate::auth::load_book(self)];
                if !self.status_busy {
                    self.status_busy = true;
                    tasks.push(self.call(Op::Status, "status", json!({})));
                }
                Task::batch(tasks)
            }
            Page::Wallet => crate::payment::refresh(self),
            Page::Private if self.ready() => Task::batch([crate::payment::refresh(self), crate::private::refresh(self)]),
            Page::CloudKey => crate::cloudkey::on_open(self),
            Page::VerifiedRpc => crate::vrpc::on_open(self),
            _ => Task::none(),
        }
    }

    /// The Query page has something to show: a request running, a conversation, a payment card, a result or an error.
    fn query_open(&self) -> bool {
        self.live.is_some() || self.conv_busy.is_some() || self.current.is_some() || self.run_error.is_some() || self.conv.is_some() || self.pay.flow.is_some()
    }

    fn copy(&mut self, text: Option<String>) -> Task<Message> {
        match text {
            Some(t) => {
                self.toast(Tone::Ok, "Copied to clipboard");
                iced::clipboard::write(t)
            }
            None => Task::none(),
        }
    }

    fn add_doc(&mut self, doc: Doc) {
        if self.docs.len() >= MAX_DOCS {
            self.toast(Tone::Warn, format!("At most {MAX_DOCS} documents per request"));
            return;
        }
        self.docs.push(doc);
        self.show_context = true;
    }

    fn attach(&mut self, path: PathBuf) {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "document".into());
        if model::is_image_name(&name) {
            return self.attach_nft_image(path, name);
        }
        match std::fs::metadata(&path) {
            Ok(m) if !m.is_file() => return self.toast(Tone::Warn, format!("{name} is not a file")),
            Ok(m) if m.len() > MAX_DOC_BYTES => {
                return self.toast(Tone::Warn, format!("{name} is {} — the limit is {}", model::human_bytes(m.len() as usize), model::human_bytes(MAX_DOC_BYTES as usize)));
            }
            Err(e) => return self.toast(Tone::Danger, format!("{name}: {e}")),
            Ok(_) => {}
        }
        let bytes = std::fs::File::open(&path).and_then(|file| {
            let mut bytes = Vec::new();
            file.take(MAX_DOC_BYTES + 1).read_to_end(&mut bytes)?;
            Ok(bytes)
        });
        match bytes {
            Ok(bytes) if bytes.len() as u64 > MAX_DOC_BYTES => {
                self.toast(Tone::Warn, format!("{name} is {} — the limit is {}", model::human_bytes(bytes.len()), model::human_bytes(MAX_DOC_BYTES as usize)));
            }
            Ok(bytes) => {
                let size = bytes.len();
                let Some(body) = DocBody::from_attachment(&path, bytes) else {
                    return self.toast(Tone::Warn, format!("{name} is over {MAX_DOC_CHARS} characters"));
                };
                self.add_doc(Doc { name, size, body });
            }
            Err(e) => self.toast(Tone::Danger, format!("{name}: {e}")),
        }
    }

    /// An image file goes to the NFT slot (one per request), not to the untrusted documents.
    fn attach_nft_image(&mut self, path: PathBuf, name: String) {
        match std::fs::read(&path) {
            Ok(bytes) if bytes.len() as u64 > MAX_NFT_IMAGE_BYTES => {
                self.toast(Tone::Warn, format!("{name} is {} — the limit for an NFT image is {}", model::human_bytes(bytes.len()), model::human_bytes(MAX_NFT_IMAGE_BYTES as usize)));
            }
            Ok(bytes) if !model::is_image_bytes(&bytes) => {
                self.toast(Tone::Warn, format!("{name} is not a PNG, JPEG, GIF or WebP image"));
            }
            Ok(bytes) => {
                if self.nft_image.is_some() {
                    self.toast(Tone::Info, "Replaced the NFT image (one per request)");
                }
                self.nft_image = Some(Doc { name, size: bytes.len(), body: DocBody::Bytes(model::base64(&bytes)) });
                self.show_context = true;
            }
            Err(e) => self.toast(Tone::Danger, format!("{name}: {e}")),
        }
    }

    fn run(&mut self) -> Task<Message> {
        if self.busy() {
            return Task::none();
        }
        let request = self.user.text();
        if request.trim().is_empty() {
            self.toast(Tone::Warn, "Type a request first. Only your own text can ask for an action.");
            return iced::widget::operation::focus(crate::view::run::USER_EDITOR);
        }
        if !self.ready() {
            self.toast(Tone::Danger, "The engine is not ready.");
            return Task::none();
        }
        self.last_sent = None;
        let mut segments = vec![json!({"source": "user", "content": request.trim_end()})];
        for d in &self.docs {
            segments.push(d.body.segment());
        }
        let mut params = json!({"segments": segments});
        if !self.label.trim().is_empty() {
            params["label"] = json!(self.label.trim());
        }
        // An NFT image only works with a single request, so a mint skips the conversation. Private mode is a
        // conversation like any other: the engine keeps the flag for every turn (private planner and vault).
        if self.private.mode {
            params["private"] = json!(true);
        }
        let nft = self.nft_image.is_some();
        if let Some(Doc { name, body: DocBody::Bytes(b), .. }) = &self.nft_image {
            params["nft_image"] = json!({"name": name, "content_b64": b});
        }
        self.page = Page::Query;
        self.run_error = None;
        self.current = None;
        self.cloud.live.ran = false;   // the Cloud key page stops showing the current run: this one is local
        if !nft {
            // The engine decides whether this becomes a draft (no run) or runs now; the live pipeline
            // view appears only if stage events arrive.
            self.conv = None;
            self.conv_error = None;
            self.conv_reply.clear();
            self.conv_busy = Some((Instant::now(), request));
            return self.call(Op::Conv(true), "conv.start", params);
        }
        self.conv = None;   // an NFT mint replaces any open conversation
        self.live = Some(Live { started: Instant::now(), events: Vec::new(), title: request, note: None });
        self.call(Op::Run, "run", params)
    }

    /// A request the user stopped: back to Home with the request still in the box, to edit or send again.
    fn stopped(&mut self, message: String) -> Task<Message> {
        self.conv = None;
        self.page = Page::Run;
        self.toast(Tone::Info, message);
        iced::widget::operation::focus(crate::view::run::USER_EDITOR)
    }

    /// A finished run (plain or from a conversation) becomes the result on Home.
    fn show_run(&mut self, v: Value, events: Vec<(String, f64)>) -> Task<Message> {
        crate::payment::on_run(self, &v);
        let loaded = Loaded::new(v, events);
        // The result appears on Query (or on Cloud key, for a run planned with its key); a toast is only needed
        // when the user has gone elsewhere.
        if self.page != Page::Query && !(self.page == Page::CloudKey && self.cloud.live.ran) {
            let tone = loaded.verdict.tone;
            self.toast(tone, loaded.verdict.title.clone());
        }
        self.current = Some(loaded);
        self.revealed = Some(Instant::now());
        self.status_busy = true;
        Task::batch([
            self.call(Op::History, "history.list", json!({"limit": HISTORY_LIMIT})),
            self.call(Op::Status, "status", json!({})),
        ])
    }

    fn on_life(&mut self, life: Lifecycle) -> Task<Message> {
        match life {
            Lifecycle::Hello(v) => {
                let python = model::s(&v, &["python"]).unwrap_or("?").to_owned();
                if v.get("ok").and_then(Value::as_bool) == Some(true) {
                    self.log(format!("[ui] engine ready (Python {python}, protocol {})", v.get("protocol").map(model::show).unwrap_or_default()));
                    self.conn = Conn::Ready { python };
                    // Replies to requests sent to the previous engine never arrive: free the buttons they held.
                    self.pay.busy = false;
                    self.admin.busy = false;
                    self.auth.busy = false;
                    self.auth.token = None;
                    self.status_busy = true;
                    // A new engine starts logged out; auth.status brings the UI back to the Login page if needed.
                    // models.start brings up a local Ollama instance that is not running (the Q-LLM's own
                    // instance has no other starter); its reply then refreshes the status checks.
                    self.models_quiet = true;
                    self.models_busy = true;
                    Task::batch([
                        self.call(Op::Models, "models.start", json!({})),
                        crate::auth::refresh(self),
                        crate::payment::refresh(self),
                    ])
                } else {
                    let err = model::s(&v, &["error"]).unwrap_or("engine failed to load").to_owned();
                    self.log(format!("[ui] engine failed: {err}"));
                    self.conn = Conn::Failed(err);
                    Task::none()
                }
            }
            Lifecycle::Log(line) => {
                self.log(line);
                Task::none()
            }
            Lifecycle::Exited(reason) => {
                self.log(format!("[ui] engine exited: {reason}"));
                if !matches!(self.conn, Conn::Failed(_)) {
                    self.conn = Conn::Exited(reason);
                }
                Task::none()
            }
        }
    }

    fn on_reply(&mut self, op: Op, reply: Reply) -> Task<Message> {
        let result = match reply {
            Reply::Event(ev) => {
                // Small installer, first start: the model download reports its progress.
                if let (Op::Models, Some(note)) = (&op, model::s(&ev, &["download"])) {
                    self.toast(Tone::Info, model::safe(note));
                    return Task::none();
                }
                if let (Op::Conv(_), None, Some((started, title))) = (&op, &self.live, &self.conv_busy) {
                    self.live = Some(Live { started: *started, events: Vec::new(), title: title.clone(), note: None });
                }
                if let (Op::Run | Op::Conv(_), Some(live)) = (&op, self.live.as_mut()) {
                    if let Some(note) = model::s(&ev, &["note"]) {
                        live.note = Some(model::safe(note));
                        return Task::none();
                    }
                    live.note = None;   // a stage finished: the wait it explained is over
                    let stage = model::s(&ev, &["stage"]).unwrap_or("").to_owned();
                    let t = ev.get("t").and_then(Value::as_f64).unwrap_or(0.0);
                    if stage != "start" {
                        live.events.push((stage, t));
                    }
                }
                return Task::none();
            }
            Reply::Done(result) => result,
        };
        match (op, result) {
            (Op::Status, r) => {
                self.status_busy = false;
                match r {
                    Ok(v) => self.status = Some(v),
                    Err(e) => self.toast(Tone::Danger, format!("Status: {}", e.message)),
                }
            }
            (Op::Samples, Ok(v)) => self.samples = Some(v),
            (Op::Run, r) => {
                self.stopping = false;
                let events = self.live.take().map(|l| l.events).unwrap_or_default();
                match r {
                    Ok(v) => return self.show_run(v, events),
                    Err(e) if e.code == "stopped" => return self.stopped(e.message),
                    Err(e) => self.run_error = Some(e),
                }
            }
            (Op::Conv(start), r) => {
                self.conv_busy = None;
                self.stopping = false;
                let events = self.live.take().map(|l| l.events).unwrap_or_default();
                match r {
                    Err(e) if e.code == "stopped" => return self.stopped(e.message),
                    Ok(v) if model::s(&v, &["ended"]) == Some("cancelled") => return crate::payment::finish_cancel(self),
                    Ok(v) => {
                        // A request that ran with nothing to ask leaves no card behind.
                        self.conv = v.get("conversation").filter(|c| c.get("open").and_then(Value::as_bool) == Some(true)).cloned();
                        self.conv_reply.clear();
                        if let Some(n) = model::s(&v, &["notice"]) {
                            self.toast(Tone::Info, n.to_owned());
                        }
                        if let Some(run) = v.get("run").filter(|r| r.is_object()).cloned() {
                            return self.show_run(run, events);
                        }
                    }
                    Err(e) => {
                        if matches!(e.code.as_str(), "expired" | "no_conversation") {
                            self.conv = None;
                        }
                        // A failed new request reads like a failed run; a refused reply keeps the
                        // conversation and its typed text, and says why.
                        // (the card is gone when the conversation ended, so that one is a toast)
                        if start {
                            self.run_error = Some(e);
                        } else if self.conv.is_none() {
                            self.toast(Tone::Warn, e.message);
                        } else {
                            self.conv_error = Some(e.message);
                        }
                    }
                }
            }
            (Op::ConvEnd, _) => {}
            (Op::Stop, Ok(v)) => {
                // Nothing was running any more (it finished as the button was pressed).
                if v.get("stopping").and_then(Value::as_bool) != Some(true) {
                    self.stopping = false;
                }
            }
            (Op::Stop, Err(e)) => {
                self.stopping = false;
                self.toast(Tone::Warn, format!("Could not stop: {}", e.message));
            }
            (Op::Admin(a), r) => return crate::admin::on_reply(self, a, r),
            (Op::Auth(a), r) => return crate::auth::on_reply(self, a, r),
            (Op::Pay(a), r) => return crate::payment::on_reply(self, a, r),
            (Op::Private(a), r) => return crate::private::on_reply(self, a, r),
            (Op::Phone(a), r) => return crate::phone::on_reply(self, a, r),
            (Op::Gmail(a), r) => return crate::gmail::on_reply(self, a, r),
            (Op::CloudKey(a), r) => return crate::cloudkey::on_reply(self, a, r),
            (Op::Vrpc(a), r) => return crate::vrpc::on_reply(self, a, r),
            (Op::History, Ok(v)) => {
                self.history = model::arr(&v, &["runs"]).to_vec();
                self.history_dir = model::s(&v, &["dir"]).unwrap_or("").to_owned();
                if self.page == Page::History && self.selected.is_none()
                    && let Some(first) = self.history.first().and_then(|r| model::s(r, &["run_id"])).map(str::to_owned)
                {
                    return self.update(Message::OpenRun(first));
                }
            }
            (Op::Detail(id), r) => {
                if self.selected.as_deref() == Some(id.as_str()) {
                    self.detail_busy = false;
                    match r {
                        Ok(v) => {
                            let tab = self.detail.as_ref().map(|d| d.tab).unwrap_or(Tab::Overview);
                            let mut l = Loaded::new(v, Vec::new());
                            l.tab = tab;
                            self.detail = Some(l);
                        }
                        Err(e) => self.toast(Tone::Danger, e.message),
                    }
                }
            }
            (Op::Recall, r) => match r {
                Ok(v) if self.live.is_none() => {
                    let l = Loaded::new(v, Vec::new());
                    let request = model::arr(&l.record, &["input"]).first().and_then(|x| model::s(x, &["content"])).unwrap_or("").to_owned();
                    self.user = text_editor::Content::with_text(&request);
                    self.docs.clear();
                    self.nft_image = None;
                    self.label.clear();
                    self.show_context = false;
                    self.run_error = None;
                    self.current = Some(l);
                    self.revealed = Some(Instant::now());
                    self.page = Page::Query;
                    return iced::widget::operation::snap_to(crate::view::PAGE_SCROLL, iced::widget::scrollable::RelativeOffset::START);
                }
                Ok(_) => {}
                Err(e) => self.toast(Tone::Danger, e.message),
            },
            (Op::Rules, Ok(v)) => {
                if self.rules.is_none() {
                    if let Some(u) = model::s(&v, &["default_unit"]) {
                        self.form.unit = u.to_owned();
                    }
                    if let Some(sc) = model::arr(&v, &["scopes"]).first().and_then(Value::as_str) {
                        self.form.scope = sc.to_owned();
                    }
                    if let Some(k) = model::arr(&v, &["recipient_kinds"]).first().and_then(Value::as_str) {
                        self.form.kind = k.to_owned();
                    }
                }
                self.rules = Some(v);
                return self.request_preview();
            }
            (Op::Preview(seq), r) => {
                if seq == self.preview_seq {
                    self.preview = Some(match r {
                        Ok(v) => (v.get("ok").and_then(Value::as_bool).unwrap_or(false), model::s(&v, &["message"]).unwrap_or("").to_owned()),
                        Err(e) => (false, e.message),
                    });
                }
            }
            (Op::Propose, r) => {
                self.rules_busy = false;
                match r {
                    Ok(v) => {
                        if let Some(m) = model::s(&v, &["message"]) {
                            self.toast(Tone::Warn, m.to_owned());
                        }
                        self.proposal = model::get(&v, &["proposal"]).cloned();
                        self.page = Page::Rules;
                        // The proposal card sits at the top of the page; the builder that sent it is further down.
                        if self.proposal.is_some() {
                            return iced::widget::operation::snap_to(crate::view::PAGE_SCROLL, iced::widget::scrollable::RelativeOffset::START);
                        }
                    }
                    Err(e) => self.toast(Tone::Danger, e.message),
                }
            }
            (Op::Confirm, r) => {
                self.rules_busy = false;
                match r {
                    Ok(v) => {
                        self.toast(Tone::Ok, format!("Rule change applied · {} rule(s) active", v.get("rules").map(model::show).unwrap_or_default()));
                        self.proposal = None;
                        self.status_busy = true;
                        return Task::batch([self.call(Op::Rules, "rules.list", json!({})), self.call(Op::Status, "status", json!({}))]);
                    }
                    Err(e) => self.toast(Tone::Danger, e.message),
                }
            }
            (Op::Reject, r) => {
                self.rules_busy = false;
                match r {
                    Ok(_) => {
                        self.toast(Tone::Info, "Proposal rejected. Nothing changed.");
                        self.proposal = None;
                    }
                    Err(e) => self.toast(Tone::Danger, e.message),
                }
            }
            (Op::Models, r) => {
                self.models_busy = false;
                match r {
                    Ok(v) if v.get("downloaded").and_then(Value::as_bool) == Some(true) => {
                        // The models are in the data dir now: a fresh engine loads them (and starts the servers).
                        self.toast(Tone::Ok, "Models downloaded and checked. Restarting the engine.");
                        self.live = None;
                        return self.start_engine();
                    }
                    Ok(v) => {
                        let quiet = std::mem::take(&mut self.models_quiet);
                        for s in model::arr(&v, &["servers"]) {
                            let ok = s.get("ok").and_then(Value::as_bool).unwrap_or(false);
                            let started = s.get("started").and_then(Value::as_bool).unwrap_or(false);
                            if quiet && ok && !started {
                                continue;   // automatic start at boot: say nothing about servers that were already up
                            }
                            let msg = format!("{} — {}", model::s(s, &["host"]).unwrap_or("?"), model::s(s, &["message"]).unwrap_or(""));
                            self.toast(if ok { Tone::Ok } else { Tone::Danger }, msg);
                        }
                    }
                    Err(e) => {
                        self.models_quiet = false;
                        self.toast(Tone::Danger, e.message);
                    }
                }
                self.status_busy = true;
                return self.call(Op::Status, "status", json!({}));
            }
            (_, Err(e)) if matches!(e.code.as_str(), "login_required" | "forbidden") => {
                // The engine's role differs from what the UI shows (e.g. the engine restarted): read it again.
                self.toast(Tone::Warn, e.message);
                return crate::auth::refresh(self);
            }
            (op, Err(e)) => self.toast(Tone::Danger, format!("{op:?}: {}", e.message)),
        }
        Task::none()
    }

    fn rule_field(&mut self, field: Field) -> Task<Message> {
        let f = &mut self.form;
        match field {
            Field::Template(t) => f.template = t,
            Field::Amount(v) => f.amount = v,
            Field::Unit(v) => f.unit = v,
            Field::Scope(v) => f.scope = v,
            Field::Contact(v) => f.contact = Some(v),
            Field::Address(v) => f.address = v,
            Field::Kind(v) => f.kind = v,
            Field::ToggleContact(c) => {
                if let Some(i) = f.contacts.iter().position(|x| *x == c) {
                    f.contacts.remove(i);
                } else {
                    f.contacts.push(c);
                }
            }
            Field::Addresses(a) => {
                let edit = a.is_edit();
                f.addresses.perform(a);
                if !edit {
                    return Task::none();
                }
            }
            Field::WholeBook(b) => f.whole_book = b,
            Field::Start(h) => f.start = h,
            Field::End(h) => f.end = h,
            Field::Json(a) => {
                let edit = a.is_edit();
                f.json.perform(a);
                if !edit {
                    return Task::none();
                }
            }
        }
        self.request_preview()
    }

    fn request_preview(&mut self) -> Task<Message> {
        self.preview_seq += 1;
        let params = json!({"template": self.form.template, "form": self.form.to_json()});
        self.call(Op::Preview(self.preview_seq), "rules.preview", params)
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let mut events = event::listen_with(on_event);
        if self.auth.role() == Some(crate::auth::Role::Admin) && self.auth.admin_by_phone() {
            // A closed phone page ends the admin login in the engine; this notices it without a click.
            events = Subscription::batch([events, Subscription::run(crate::auth::phone_ticks)]);
        }
        // A handler the app attached to is replaced when it goes away; the app's own is reported when it has exited.
        if matches!(self.handler.status, crawler::Status::Attached | crawler::Status::Started(_)) {
            events = Subscription::batch([events, Subscription::run(handler_watch)]);
        }
        let revealing = self.revealed.is_some_and(|t| t.elapsed() < Duration::from_millis(crate::widget::REVEAL_MS));
        let entering = self.entered.elapsed() < Duration::from_millis(crate::widget::ENTER_MS);
        let hint = crate::view::run::HINT_ANIMATE && matches!(self.page, Page::Run | Page::Query) && self.hinting();
        let diving = self.dive.is_some_and(|d| d.running(Instant::now())) || self.loading_since.is_some() || self.loading_out.is_some() || self.back_since.is_some() || self.tor_gate();
        if self.busy() || !self.toasts.is_empty() || !self.script.is_empty() || revealing || entering || diving {
            // Short-lived motion: redraw at the monitor rate.
            Subscription::batch([events, window::frames().map(Message::Tick)])
        } else if self.focused && (crate::view::ambient::ENABLED || hint) {
            // Slow, continuous motion (ambient light, request hint): a fixed low rate.
            Subscription::batch([events, Subscription::run(crate::view::ambient::ticks)])
        } else {
            events
        }
    }
}

/// The watchdog over an RPC Handler the app attached to (crawler::watch).
fn handler_watch() -> impl iced::futures::Stream<Item = Message> {
    crawler::watch(Message::HandlerGone)
}

fn on_event(event: Event, status: event::Status, _window: window::Id) -> Option<Message> {
    match event {
        Event::Window(window::Event::FileDropped(path)) => Some(Message::FileDropped(path)),
        // The window does not close by itself (main.rs, exit_on_close_request): the app stops its processes first.
        Event::Window(window::Event::CloseRequested) => Some(Message::Quit),
        Event::Window(window::Event::Focused) => Some(Message::Focus(true)),
        Event::Window(window::Event::Unfocused) => Some(Message::Focus(false)),
        Event::Keyboard(keyboard::Event::KeyPressed { key, modifiers, .. }) => shortcut(&key, modifiers, status).map(Message::Shortcut),
        _ => None,
    }
}

fn shortcut(key: &Key, m: Modifiers, status: event::Status) -> Option<Shortcut> {
    use keyboard::key::Named;
    let free = status == event::Status::Ignored;
    if m.command() {
        return match key.as_ref() {
            // Inside the request editor Ctrl+Enter is a key binding; only uncaptured presses land here.
            Key::Named(keyboard::key::Named::Enter) if status == event::Status::Ignored => Some(Shortcut::Run),
            Key::Character("n") => Some(Shortcut::New),
            Key::Character("1") => Some(Shortcut::Tab(0)),
            Key::Character("2") => Some(Shortcut::Tab(1)),
            Key::Character("3") => Some(Shortcut::Tab(2)),
            Key::Character("4") => Some(Shortcut::Tab(3)),
            Key::Character("5") => Some(Shortcut::Tab(4)),
            Key::Character("6") => Some(Shortcut::Tab(5)),
            _ => None,
        };
    }
    if m.alt() {
        return None;
    }
    match key.as_ref() {
        _ if !free => None,
        Key::Named(Named::Tab) if !m.control() && !m.logo() => {
            Some(if m.shift() { Shortcut::FocusPrevious } else { Shortcut::FocusNext })
        }
        Key::Named(Named::Escape) => Some(Shortcut::Escape),
        Key::Named(Named::ArrowUp) => Some(Shortcut::Move(-1)),
        Key::Named(Named::ArrowDown) => Some(Shortcut::Move(1)),
        _ => None,
    }
}

/// The debug trace (`ICEBERG_UI_TRACE`) is on: debug builds only, read once.
pub fn trace_on() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| cfg!(debug_assertions) && std::env::var_os(ENV_TRACE).is_some())
}
