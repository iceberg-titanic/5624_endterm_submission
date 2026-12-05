// TUNABLE PARAMETERS
/// How often the page reads the handler's status while it is open.
const POLL_EVERY: std::time::Duration = std::time::Duration::from_secs(3);
/// How often a sent demo transfer's receipt is asked for.
const RECEIPT_EVERY: std::time::Duration = std::time::Duration::from_secs(6);
/// Width of a form field.
const FIELD_W: f32 = 430.0;
/// Space between the cards.
const CARD_GAP: f32 = 14.0;
/// Characters of a hash or root shown on each side of the "…".
const HASH_HEAD: usize = 10;
const HASH_TAIL: usize = 8;

// Verified RPC page: a secondary demo (src/iceberg_engine/vrpc.py), separate from the core flow like the cloud key
// page. It drives its own copy of the RPC Handler (verified_rpc/, 127.0.0.1:8020): start and stop it, watch it
// verify the chain, read state and review transfers through it, recover its consensus anchor, and send a small
// real transfer from this section's own demo key. The handler uses this section's own Tor client (127.0.0.1:9160),
// started with it. Nothing here touches the app's own RPC, Tor client, wallets or payments.

use std::time::Instant;

use iced::Task;
use iced::widget::{column, container, row, space, text, text_input};
use iced::{Alignment, Length, Padding};
use serde_json::{Value, json};

use crate::app::{App, Message, Op};
use crate::engine::Failure;
use crate::icons::Icon;
use crate::model;
use crate::theme::{self, MONO, Pal, SIZE_M, SIZE_S, SIZE_XS, Tone};
use crate::view::private::card;
use crate::view::{centered, intro};
use crate::widget::{El, action, chip, ic, icon, pane};

const INTRO: &str = "Demo: an RPC that answers from chain state it verified itself, and sends nothing to an execution provider.";
const SEPARATE: &str = "Separate from Iceberg's main flow: your wallets, payments and the app's own RPC are not used or changed here.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    ReadAddress,
    ReviewSender,
    ReviewTo,
    Password,
    SendTo,
    SendWei,
}

impl Field {
    fn secret(self) -> bool {
        self == Field::Password
    }
}

#[derive(Debug, Clone)]
pub enum Msg {
    Set(Field, String),
    Start,
    Stop,
    Read,
    Review,
    AskOperators,
    /// `false` asks for confirmation, `true` authorizes the candidate shown.
    Authorize(bool),
    DismissCandidate,
    Renewal(&'static str),
    CreateKey,
    SendReview,
    /// `false` asks for confirmation, `true` signs and sends.
    SendApprove(bool),
    SendDismiss,
}

#[derive(Debug, Clone)]
pub enum VOp {
    Status,
    Process,
    Read,
    Review,
    Candidate,
    Authorize,
    Renewal,
    Key,
    SendReview,
    SendApprove,
    Receipt,
}

#[derive(Default)]
pub struct Vrpc {
    status: Option<Value>,
    polled: Option<Instant>,
    polling: bool,
    busy: bool,
    fields: std::collections::HashMap<Field, String>,
    read: Option<Value>,
    review: Option<Value>,
    candidate: Option<Value>,
    confirm_anchor: bool,
    renewal: Option<String>,
    key: Option<Value>,
    send: Option<Value>,
    confirm_send: bool,
    sent: Option<Value>,
    receipt_at: Option<Instant>,
}

impl Vrpc {
    pub fn new() -> Self {
        Self::default()
    }

    fn v(&self, f: Field) -> &str {
        self.fields.get(&f).map(String::as_str).unwrap_or("")
    }

    /// The handler this page started is running, or its Tor is still connecting (a dot on the sidebar entry).
    pub fn active(&self) -> bool {
        let flag = |k: &str| self.status.as_ref().and_then(|s| s.get(k)).and_then(Value::as_bool) == Some(true);
        flag("started_here") || flag("starting")
    }
}

fn call(app: &mut App, op: VOp, name: &str, params: Value) -> Task<Message> {
    if !app.ready() {
        return Task::none();
    }
    app.call(Op::Vrpc(op), name, params)
}

fn busy_call(app: &mut App, op: VOp, name: &str, params: Value) -> Task<Message> {
    if app.vrpc.busy || !app.ready() {
        return Task::none();
    }
    app.vrpc.busy = true;
    app.call(Op::Vrpc(op), name, params)
}

/// The page opened: read the status, and this section's demo key.
pub fn on_open(app: &mut App) -> Task<Message> {
    app.vrpc.polled = Some(Instant::now());
    app.vrpc.polling = true;
    let status = call(app, VOp::Status, "vrpc.status", json!({}));
    let key = if app.auth.role().is_some() { call(app, VOp::Key, "vrpc.key.status", json!({})) } else { Task::none() };
    Task::batch([status, key])
}

/// Every frame: while the page is open, refresh its status now and then, and follow a sent transfer.
pub fn tick(app: &mut App, now: Instant) -> Task<Message> {
    if app.page != crate::app::Page::VerifiedRpc || !app.ready() {
        return Task::none();
    }
    let mut tasks = Vec::new();
    let v = &mut app.vrpc;
    if !v.polling && v.polled.is_none_or(|at| now.duration_since(at) >= POLL_EVERY) {
        v.polled = Some(now);
        v.polling = true;
        tasks.push(app.call(Op::Vrpc(VOp::Status), "vrpc.status", json!({})));
    }
    let v = &mut app.vrpc;
    let pending = v.sent.as_ref().filter(|s| model::s(s, &["state"]).unwrap_or("pending") == "pending").and_then(|s| model::s(s, &["hash"])).map(str::to_owned);
    if let Some(hash) = pending
        && v.receipt_at.is_none_or(|at| now.duration_since(at) >= RECEIPT_EVERY)
    {
        v.receipt_at = Some(now);
        tasks.push(app.call(Op::Vrpc(VOp::Receipt), "vrpc.send.status", json!({"hash": hash})));
    }
    Task::batch(tasks)
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    let v = &mut app.vrpc;
    match msg {
        Msg::Set(f, value) => {
            v.fields.insert(f, value);
            Task::none()
        }
        Msg::Start => busy_call(app, VOp::Process, "vrpc.start", json!({})),
        Msg::Stop => busy_call(app, VOp::Process, "vrpc.stop", json!({})),
        Msg::Read => {
            let address = v.v(Field::ReadAddress).trim().to_owned();
            busy_call(app, VOp::Read, "vrpc.read", json!({"address": address}))
        }
        Msg::Review => {
            let (sender, to) = (v.v(Field::ReviewSender).trim().to_owned(), v.v(Field::ReviewTo).trim().to_owned());
            busy_call(app, VOp::Review, "vrpc.review", json!({"sender": sender, "to": to}))
        }
        Msg::AskOperators => {
            v.candidate = None;
            v.confirm_anchor = false;
            app.toast(Tone::Info, "Asking the three consensus operators. This can take up to a minute.");
            busy_call(app, VOp::Candidate, "vrpc.anchor.endpoints", json!({}))
        }
        Msg::Authorize(false) => {
            v.confirm_anchor = v.candidate.is_some();
            Task::none()
        }
        Msg::Authorize(true) => {
            let Some(c) = v.candidate.as_ref() else { return Task::none() };
            let params = json!({"token": model::s(c, &["token"]).unwrap_or(""), "root": model::s(c, &["root"]).unwrap_or("")});
            v.confirm_anchor = false;
            busy_call(app, VOp::Authorize, "vrpc.anchor.authorize", params)
        }
        Msg::DismissCandidate => {
            v.candidate = None;
            v.confirm_anchor = false;
            Task::none()
        }
        Msg::Renewal(action) => busy_call(app, VOp::Renewal, &format!("vrpc.renewal.{action}"), json!({})),
        Msg::CreateKey => {
            let password = v.fields.remove(&Field::Password).unwrap_or_default();
            busy_call(app, VOp::Key, "vrpc.key.create", json!({"password": password}))
        }
        Msg::SendReview => {
            let to = v.v(Field::SendTo).trim().to_owned();
            let Ok(wei) = v.v(Field::SendWei).trim().parse::<u64>() else {
                app.toast(Tone::Warn, "Type the amount in wei (a whole number).");
                return Task::none();
            };
            v.send = None;
            v.confirm_send = false;
            busy_call(app, VOp::SendReview, "vrpc.send.review", json!({"to": to, "wei": wei}))
        }
        Msg::SendApprove(false) => {
            v.confirm_send = v.send.is_some();
            Task::none()
        }
        Msg::SendApprove(true) => {
            let Some(token) = v.send.as_ref().and_then(|s| model::s(s, &["token"])).map(str::to_owned) else { return Task::none() };
            let password = v.fields.remove(&Field::Password).unwrap_or_default();
            v.confirm_send = false;
            busy_call(app, VOp::SendApprove, "vrpc.send.approve", json!({"token": token, "password": password}))
        }
        Msg::SendDismiss => {
            v.send = None;
            v.confirm_send = false;
            Task::none()
        }
    }
}

pub fn on_reply(app: &mut App, op: VOp, r: Result<Value, Failure>) -> Task<Message> {
    let v = &mut app.vrpc;
    if !matches!(op, VOp::Status | VOp::Receipt) {
        v.busy = false;
    }
    match (op, r) {
        (VOp::Status, r) => {
            v.polling = false;
            if let Ok(s) = r {
                v.status = Some(s);
            }
        }
        (VOp::Process, Ok(s)) => v.status = Some(s),
        (VOp::Read, Ok(x)) => v.read = Some(x),
        (VOp::Review, Ok(x)) => v.review = Some(x),
        (VOp::Candidate, Ok(x)) => v.candidate = x.get("candidate").cloned().filter(Value::is_object),
        (VOp::Authorize, Ok(_)) => {
            v.candidate = None;
            app.toast(Tone::Ok, "New anchor authorized. The handler verifies the chain from it before it serves anything.");
        }
        (VOp::Renewal, Ok(x)) => v.renewal = model::s(&x, &["output"]).map(str::to_owned),
        (VOp::Key, Ok(x)) => v.key = Some(x),
        (VOp::SendReview, Ok(x)) => v.send = Some(x),
        (VOp::SendApprove, Ok(x)) => {
            v.send = None;
            v.sent = Some(json!({"hash": model::s(&x, &["hash"]).unwrap_or(""), "state": "pending"}));
            v.receipt_at = None;
            app.toast(Tone::Ok, "Relayed to Ethereum peers after the review was checked again.");
        }
        (VOp::Receipt, Ok(x)) => {
            if model::s(&x, &["state"]) != Some("pending") {
                v.sent = Some(x);
                return call(app, VOp::Key, "vrpc.key.status", json!({}));
            }
        }
        (VOp::Receipt, Err(_)) => {}
        (_, Err(e)) => app.toast(Tone::Warn, e.message),
    }
    Task::none()
}

// ---------------------------------------------------------------- view

fn m(msg: Msg) -> Message {
    Message::Vrpc(msg)
}

fn when(app: &App, msg: Msg, extra: bool) -> Option<Message> {
    (extra && !app.vrpc.busy && app.ready()).then(|| m(msg))
}

fn short(value: &str) -> String {
    if value.is_ascii() && value.len() > HASH_HEAD + HASH_TAIL + 1 {
        format!("{}…{}", &value[..HASH_HEAD], &value[value.len() - HASH_TAIL..])
    } else {
        model::safe(value)
    }
}

fn eth(wei: Option<&str>) -> String {
    match wei.and_then(|w| w.parse::<u128>().ok()) {
        Some(w) => format!("{:.6} ETH", w as f64 / 1e18),
        None => "?".to_owned(),
    }
}

/// How long ago a Unix time was, in words ("12 min ago").
fn ago(unix: u64) -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(unix);
    let s = now.saturating_sub(unix);
    if s < 120 { format!("{s} s ago") } else if s < 2 * 3600 { format!("{} min ago", s / 60) } else { format!("{:.1} h ago", s as f64 / 3600.0) }
}

fn note<'a>(p: Pal, t: &str) -> El<'a> {
    text(t.to_owned()).size(SIZE_XS).color(p.faint).into()
}

fn line<'a>(p: Pal, t: String) -> El<'a> {
    text(t).size(SIZE_S).color(p.text).into()
}

fn field<'a>(app: &'a App, hint: &str, f: Field) -> El<'a> {
    let p = app.ink();
    text_input(hint, app.vrpc.v(f))
        .on_input(move |value| m(Msg::Set(f, value)))
        .secure(f.secret())
        .size(SIZE_M)
        .padding(theme::INPUT_PAD)
        .width(FIELD_W)
        .style(theme::input(p))
        .into()
}

pub fn view(app: &App) -> El<'_> {
    pane(app.pal, centered(app, "vrpc", move || body(app)), true)
}

fn body(app: &App) -> El<'_> {
    let p = app.ink();
    let notice = container(row![icon(ic::WARN, SIZE_S, p.accent), text(SEPARATE).size(SIZE_S).color(p.text)].spacing(10).align_y(Alignment::Center))
        .padding(Padding::from([8, 12]))
        .width(Length::Fill)
        .style(move |_| theme::card_tone(p, p.accent));
    let mut col = column![column![intro(p, "Verified RPC", INTRO), notice].spacing(14)].spacing(CARD_GAP);
    col = col.push(handler(app));
    col = col.push(anchor(app));
    col = col.push(try_it(app));
    col = col.push(demo_key(app));
    col.into()
}

fn handler(app: &App) -> El<'_> {
    let p = app.ink();
    let v = &app.vrpc;
    let s = v.status.as_ref();
    let flag = |k: &str| s.and_then(|s| s.get(k)).and_then(Value::as_bool) == Some(true);
    // This section's own Tor client (vrpc.py): None until a start from this page.
    let tor = s.and_then(|s| s.get("tor")).filter(|t| t.is_object());
    let tor_state = tor.and_then(|t| model::s(t, &["state"])).unwrap_or("");
    let tor_flag = |k: &str| tor.and_then(|t| t.get(k)).and_then(Value::as_bool) == Some(true);
    let tor_percent = tor.and_then(|t| t.get("percent")).and_then(Value::as_u64).unwrap_or(0);
    let (state, tone) = if !flag("built") {
        ("not built".to_owned(), p.warn)
    } else if flag("reachable") && flag("serving") {
        (format!("serving verified block {}", s.and_then(|s| s.get("head")).and_then(|h| h.get("number")).and_then(Value::as_u64).unwrap_or(0)), p.ok)
    } else if flag("reachable") {
        ("verifying the chain…".to_owned(), p.warn)
    } else if flag("started_here") {
        ("starting…".to_owned(), p.warn)
    } else if flag("starting") && tor_state == "waiting_renewal" {
        ("waiting for the background renewal…".to_owned(), p.warn)
    } else if flag("starting") {
        (format!("starting Tor {tor_percent}%…"), p.warn)
    } else if matches!(tor_state, "failed" | "exited") {
        ("Tor failed: not started".to_owned(), p.danger)
    } else {
        ("stopped".to_owned(), p.muted)
    };
    let controls = if flag("started_here") || flag("reachable") || flag("starting") || tor_flag("running_here") {
        action("stop", when(app, Msg::Stop, true), theme::ghost(p))
    } else {
        action("start", when(app, Msg::Start, flag("built")), theme::primary(p))
    };
    let mut body = column![row![chip(p, state, tone), space::horizontal(), controls].spacing(8).align_y(Alignment::Center)].spacing(8);
    if let Some(s) = s.filter(|_| flag("reachable")) {
        let n = |k: &str| s.get(k).and_then(Value::as_u64).unwrap_or(0);
        body = body.push(line(p, format!("{} peers ({} stable), {} able to prove state", n("peers"), n("stable_peers"), n("proof_peers"))));
        if let Some(c) = s.get("counters") {
            let c = |k: &str| c.get(k).and_then(Value::as_u64).unwrap_or(0);
            body = body.push(line(p, format!("Answered here: {} reads, {} executions, {} block or fee answers from peers. Needed an execution provider: {}.",
                c("local_reads"), c("local_executions"), c("peer_answers"), c("needed_provider"))));
        }
    }
    let socks = tor.and_then(|t| model::s(t, &["socks"])).unwrap_or("127.0.0.1:9160");
    let detail = tor.and_then(|t| model::s(t, &["detail"])).filter(|d| !d.is_empty());
    let tor_line = match tor_state {
        "off_wsl" => Some(("Tor: off. A WSL build cannot reach a Tor client on Windows, so the Beacon API, the recovery endpoints and GitHub's peer lists see this computer's IP address.".to_owned(), p.warn)),
        "waiting_renewal" => Some(("Tor: a background renewal is using this section's Tor; the handler starts once it has finished.".to_owned(), p.muted)),
        "starting" | "connecting" => Some((format!("Tor: this section's own client on {socks}, connecting ({tor_percent}%){}.", detail.map(|d| format!(": {d}")).unwrap_or_default()), p.muted)),
        "ready" if tor_flag("started_here") => Some((format!("Tor: this section's own client on {socks}, started by this page (not the app's)."), p.text)),
        "ready" => Some((format!("Tor: this section's port {socks} was already answering (started outside this page)."), p.text)),
        "failed" | "exited" => Some((format!("Tor: {} The handler is not run without Tor. See verified_rpc/.state/verified-sepolia/tor.log.",
            detail.unwrap_or("this section's Tor client did not connect.")), p.danger)),
        _ => None,
    };
    if let Some((t, tone)) = tor_line {
        body = body.push(text(t).size(SIZE_S).color(tone));
    }
    if flag("exited") {
        body = body.push(note(p, "The handler this page started has exited: see verified_rpc/.state/verified-sepolia/handler.log."));
    }
    if !flag("built") {
        body = body.push(note(p, "Build it once: cargo build --release --locked in verified_rpc/ (or set ICEBERG_VERIFIED_RPC_BIN or ICEBERG_VERIFIED_RPC_WSL_BIN)."));
    }
    body = body.push(note(p, "Its own copy, port 127.0.0.1:8020, peers, state and Tor client (verified_rpc/; Tor on 127.0.0.1:9160, never the app's). Consensus comes from a declared Beacon API, verified with a light client; Ethereum peers answer the rest, each answer checked. What cannot be verified is refused."));
    card(p, Icon::Shield, "Handler", None, body)
}

fn anchor(app: &App) -> El<'_> {
    let p = app.ink();
    let v = &app.vrpc;
    let a = v.status.as_ref().and_then(|s| s.get("anchor")).filter(|a| a.is_object());
    let state = a.and_then(|a| model::s(a, &["state"])).unwrap_or("unknown");
    let hours = |k: &str| a.and_then(|a| a.get(k)).and_then(Value::as_u64).map(|s| format!("{:.1} h", s as f64 / 3600.0)).unwrap_or_else(|| "?".into());
    let mut body = column![].spacing(8);
    body = body.push(match state {
        "current" => row![chip(p, format!("current, {} old (limit {})", hours("age_s"), hours("limit_s")), p.ok)],
        "expired" | "none" => row![chip(p, format!("{state}: nothing is served until a new anchor is authorized"), p.warn)],
        other => row![chip(p, other.to_owned(), p.muted)],
    });
    if let Some(lineage) = a.and_then(|a| model::s(a, &["lineage"])) {
        body = body.push(note(p, &format!("Trusted since: {}", model::safe(lineage))));
    }
    if matches!(state, "expired" | "none") {
        let logged_in = app.auth.role().is_some();
        body = body.push(row![action("ask 3 consensus operators", when(app, Msg::AskOperators, logged_in), theme::secondary(p))]);
        if !logged_in {
            body = body.push(note(p, "Log in to recover the anchor."));
        }
    }
    if let Some(c) = &v.candidate {
        let mut card_ = column![text(model::safe(model::s(c, &["root"]).unwrap_or("?"))).size(SIZE_M).font(MONO).color(p.text)].spacing(6);
        card_ = card_.push(note(p, &format!("slot {} · {}", c.get("slot").and_then(Value::as_u64).unwrap_or(0), model::safe(model::s(c, &["provenance"]).unwrap_or("")))));
        for answer in model::arr(c, &["answers"]) {
            card_ = card_.push(text(format!("{} ({}): {}", model::safe(model::s(answer, &["operator"]).unwrap_or("?")), model::safe(model::s(answer, &["host"]).unwrap_or("?")),
                short(model::s(answer, &["root"]).unwrap_or("no answer")))).size(SIZE_XS).font(MONO).color(p.faint));
        }
        card_ = card_.push(note(p, "The handler checked the root's bootstrap and its age. Compare the root with a source you trust before authorizing."));
        let confirm = if v.confirm_anchor {
            action("confirm: start from this checkpoint", when(app, Msg::Authorize(true), true), theme::danger(p))
        } else {
            action("authorize", when(app, Msg::Authorize(false), true), theme::primary(p))
        };
        card_ = card_.push(row![space::horizontal(), action("dismiss", Some(m(Msg::DismissCandidate)), theme::ghost(p)), confirm].spacing(8));
        body = body.push(container(card_).padding(Padding::from([10, 12])).width(Length::Fill).style(move |_| theme::card(p)));
    }
    let renewal = v.status.as_ref().and_then(|s| s.get("renewal")).filter(|r| r.is_object());
    body = body.push(line(p, match renewal {
        Some(r) => format!("Background renewal: last {} {}", model::s(r, &["outcome"]).unwrap_or("?"),
            r.get("at_unix").and_then(Value::as_u64).map(ago).unwrap_or_default()),
        None => "Background renewal: never ran.".to_owned(),
    }));
    let logged_in = app.auth.role().is_some();
    body = body.push(row![
        action("renewal status", when(app, Msg::Renewal("status"), logged_in), theme::ghost(p)),
        action("install (every 4 h)", when(app, Msg::Renewal("install"), logged_in), theme::secondary(p)),
        action("remove", when(app, Msg::Renewal("remove"), logged_in), theme::ghost(p)),
    ].spacing(8));
    if let Some(out) = &v.renewal {
        body = body.push(text(model::safe(out)).size(SIZE_XS).font(MONO).color(p.faint));
    }
    body = body.push(note(p, "The light client trusts a checkpoint for 256 epochs (about 27 h). The renewal keeps it fresh while the app is closed; after longer it needs a new anchor you authorize."));
    card(p, Icon::Shield, "Consensus anchor", None, body)
}

fn try_it(app: &App) -> El<'_> {
    let p = app.ink();
    let v = &app.vrpc;
    let mut body = column![
        row![field(app, "any Sepolia address, 0x…", Field::ReadAddress), action("verified read", when(app, Msg::Read, true), theme::secondary(p))].spacing(8).align_y(Alignment::Center),
    ].spacing(8);
    if let Some(r) = &v.read {
        body = body.push(line(p, format!("{}: {} · nonce {} · code {} bytes · answered here {}, needed a provider {}",
            short(model::s(r, &["address"]).unwrap_or("")), eth(model::s(r, &["balance_wei"])), r.get("nonce").and_then(Value::as_u64).unwrap_or(0),
            r.get("code_bytes").and_then(Value::as_u64).unwrap_or(0), r.get("answered_locally").and_then(Value::as_i64).unwrap_or(0),
            r.get("needed_provider").and_then(Value::as_i64).unwrap_or(0))));
    }
    body = body.push(row![field(app, "sender: a public account, 0x…", Field::ReviewSender)].spacing(8));
    body = body.push(row![field(app, "recipient, 0x…", Field::ReviewTo), action("review 1 wei", when(app, Msg::Review, true), theme::secondary(p))].spacing(8).align_y(Alignment::Center));
    if let Some(r) = &v.review {
        body = body.push(line(p, format!("{} · gas {} · block {} · still valid: {}", model::s(r, &["operation"]).unwrap_or("?"),
            r.get("gas_estimate").map(|g| g.to_string()).unwrap_or_default(), short(model::s(r, &["block"]).unwrap_or("")),
            r.get("still_valid").and_then(Value::as_bool).unwrap_or(false))));
        if let Some(d) = r.get("dependencies") {
            body = body.push(text(model::safe(&d.to_string())).size(SIZE_XS).font(MONO).color(p.faint));
        }
    }
    body = body.push(note(p, "No key needed: the review executes the exact transfer against verified state and says what it read and where from. Nothing is signed or sent."));
    card(p, Icon::Link, "Try it", None, body)
}

fn demo_key(app: &App) -> El<'_> {
    let p = app.ink();
    let v = &app.vrpc;
    let mut body = column![].spacing(8);
    if !app.auth.role().is_some() {
        body = body.push(note(p, "Log in to use this section's demo key."));
        return card(p, Icon::Wallet, "A real transfer", None, body);
    }
    match v.key.as_ref().and_then(|k| model::s(k, &["address"])) {
        None => {
            body = body.push(row![field(app, "password for the demo key (8+ characters)", Field::Password),
                action("create demo key", when(app, Msg::CreateKey, v.v(Field::Password).len() >= 8), theme::secondary(p))].spacing(8).align_y(Alignment::Center));
            body = body.push(note(p, "This section's own key, kept encrypted in verified_rpc/.state. It is not one of your wallets; fund it with a little Sepolia ETH."));
        }
        Some(address) => {
            body = body.push(line(p, format!("Demo key {} · {}", model::safe(address), eth(v.key.as_ref().and_then(|k| model::s(k, &["balance_wei"]))))));
            body = body.push(row![field(app, "recipient, 0x…", Field::SendTo)].spacing(8));
            body = body.push(row![field(app, "amount in wei (at most 0.01 ETH)", Field::SendWei), action("review", when(app, Msg::SendReview, true), theme::secondary(p))].spacing(8).align_y(Alignment::Center));
            if let Some(s) = &v.send {
                let mut card_ = column![line(p, format!("{} wei to {} · {} · gas {} · max cost {}", model::s(s, &["wei"]).unwrap_or("?"), short(model::s(s, &["to"]).unwrap_or("")),
                    model::s(s, &["operation"]).unwrap_or("?"), s.get("gas_estimate").map(|g| g.to_string()).unwrap_or_default(), eth(model::s(s, &["max_cost_wei"]))))].spacing(6);
                card_ = card_.push(note(p, &format!("Reviewed at block {}. Approving checks the review again, signs with the demo key and relays to peers.", short(model::s(s, &["block"]).unwrap_or("")))));
                card_ = card_.push(row![field(app, "demo key password", Field::Password)]);
                let approve = if v.confirm_send {
                    action("confirm: sign and send", when(app, Msg::SendApprove(true), v.v(Field::Password).len() >= 8), theme::danger(p))
                } else {
                    action("approve", when(app, Msg::SendApprove(false), true), theme::primary(p))
                };
                card_ = card_.push(row![space::horizontal(), action("dismiss", Some(m(Msg::SendDismiss)), theme::ghost(p)), approve].spacing(8));
                body = body.push(container(card_).padding(Padding::from([10, 12])).width(Length::Fill).style(move |_| theme::card(p)));
            }
            if let Some(s) = &v.sent {
                let state = model::s(s, &["state"]).unwrap_or("pending");
                body = body.push(row![chip(p, state.to_owned(), if state == "confirmed" { p.ok } else if state == "failed" { p.danger } else { p.warn }),
                    text(model::safe(model::s(s, &["hash"]).unwrap_or(""))).size(SIZE_XS).font(MONO).color(p.muted)].spacing(8).align_y(Alignment::Center));
            }
        }
    }
    card(p, Icon::Wallet, "A real transfer", None, body)
}
