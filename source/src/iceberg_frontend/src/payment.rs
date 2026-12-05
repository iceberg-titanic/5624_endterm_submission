// TUNABLE PARAMETERS
/// Longest password the field keeps (the engine refuses longer ones too).
pub const PASSWORD_CHARS: usize = 1024;
/// Longest wallet name the login field keeps (the engine refuses longer ones too).
pub const LOGIN_NAME_CHARS: usize = 60;
/// Longest contact name / address the address-book fields keep (the engine refuses longer ones too).
pub const BOOK_FIELD_CHARS: usize = 100;

// PolicyWallet session login (Login page) and payment approval (Home) (src/iceberg_engine/payments.py).
// The address-book fields here edit the session's own book, or the admin's book when the admin is logged in.
//
// Logging in to a wallet by name + password sends runs through that wallet's session key. The password is
// only checked (the engine decrypts the key and drops it); every payment asks for it again. A prepared
// transaction comes back with the run as `payment`: the engine keeps that graph paused and this module
// draws the approval card. The password is typed into a secure field, sent once with `pw.approve` or
// `pw.retry`, and cleared from this state as soon as the request is sent. It never reaches the debug
// trace (custom Debug below).

use std::collections::BTreeSet;

use iced::Task;
use serde_json::{Value, json};

use crate::app::{App, Message, Op};
use crate::engine::Failure;
use crate::model;
use crate::theme::Tone;

#[derive(Clone)]
pub enum Msg {
    LoginName(String),
    LoginPassword(String),
    Login,
    Logout,
    /// Tick or untick one checkbox; it covers every required code that shares its sentence.
    Ack(Vec<String>, bool),
    Password(String),
    Approve,
    Decline,
    Dismiss,
    Freeze,
    /// Show or hide the approval card's technical lines.
    Details,
    BookName(String),
    BookAddress(String),
    BookAdd,
    /// First click arms the row's remove button, the second click on the same row removes.
    BookRemove(String),
    BookCancel,
    /// Read the session's contract on-chain (allowlist, limits) for the Rules page; read only.
    Chain,
    /// Read the session wallet's payments from the chain (Wallet tab); read only.
    Payments,
    /// Open the image of the NFT mint on the approval card (decoded from the calldata) in the system viewer.
    NftPreview,
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Msg::Password(_) => f.write_str("Password(<hidden>)"),
            Msg::LoginName(n) => write!(f, "LoginName({n:?})"),
            Msg::LoginPassword(_) => f.write_str("LoginPassword(<hidden>)"),
            Msg::Login => f.write_str("Login"),
            Msg::Logout => f.write_str("Logout"),
            Msg::Ack(c, b) => write!(f, "Ack({}, {b})", c.join(",")),
            Msg::Approve => f.write_str("Approve"),
            Msg::Decline => f.write_str("Decline"),
            Msg::Dismiss => f.write_str("Dismiss"),
            Msg::Freeze => f.write_str("Freeze"),
            Msg::Details => f.write_str("Details"),
            Msg::BookName(n) => write!(f, "BookName({n:?})"),
            Msg::BookAddress(a) => write!(f, "BookAddress({a:?})"),
            Msg::BookAdd => f.write_str("BookAdd"),
            Msg::BookRemove(n) => write!(f, "BookRemove({n:?})"),
            Msg::BookCancel => f.write_str("BookCancel"),
            Msg::Chain => f.write_str("Chain"),
            Msg::Payments => f.write_str("Payments"),
            Msg::NftPreview => f.write_str("NftPreview"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum POp {
    /// A plain status read (no button is waiting on it).
    Status,
    /// pw.logout / pw.freeze: status comes back, a button was waiting.
    Switch,
    /// pw.login: status comes back, or why the login was refused.
    Login,
    /// approve / retry / decline / dismiss: the reply carries the flow.
    Flow,
    /// pw.book.add (added) / pw.book.remove: the reply carries the active wallet's address book only.
    Book { added: bool },
    /// pw.chain.details: the logged-in session's contract, read only.
    Chain,
    /// pw.payments.chain: the session wallet's payments read from the chain.
    Payments,
    /// pw.nft_preview: the mint's image was written to a temp file and opened (or not).
    NftPreview,
    /// pw.overview: the account home's per-wallet balance, today's spend and last payment.
    Overview,
}

pub struct Pay {
    /// `pw.status`: use, ready, reason, wallet{...}, frozen_local, flow.
    pub status: Option<Value>,
    /// The payment waiting for approval, or its final result.
    pub flow: Option<Value>,
    pub acks: BTreeSet<String>,
    /// The approval card shows its technical lines (`Msg::Details`).
    pub details: bool,
    /// The user pressed decline: its "declined" result plays the loader back to the session home.
    pub declining: bool,
    password: String,
    pub busy: bool,
    /// A session login was sent; true until its answer, or on success until auth.status follows (the loading screen).
    pub login_pending: bool,
    pub login_name: String,
    /// Typed at login, sent once and cleared at once; never the approval card's field.
    login_password: String,
    pub book_name: String,
    pub book_address: String,
    /// The contact whose remove button was clicked once (armed).
    pub book_armed: Option<String>,
    /// `pw.chain.details` for the Rules page: the last read, or why it failed; `chain_busy` while reading.
    pub chain: Option<Result<Value, String>>,
    pub chain_busy: bool,
    /// `pw.payments.chain`: the last on-chain payments read, or why it failed; `payments_busy` while reading.
    /// Until then the Wallet tab shows the local list from `pw.status`.
    pub payments: Option<Result<Value, String>>,
    pub payments_busy: bool,
    /// `pw.overview` for the account home (`{"wallets": [...]}`); None until read or when it failed (the rows then
    /// show only what `pw.status` has).
    pub overview: Option<Value>,
}

impl Pay {
    pub fn new() -> Self {
        Pay { status: None, flow: None, acks: BTreeSet::new(), details: false, declining: false, password: String::new(), busy: false, login_pending: false, login_name: String::new(), login_password: String::new(),
              book_name: String::new(), book_address: String::new(), book_armed: None, chain: None, chain_busy: false,
              payments: None, payments_busy: false, overview: None }
    }

    /// A login or logout: nothing of the previous user's payment, typed contact or on-chain read stays shown.
    pub fn reset_view(&mut self) {
        self.flow = None;
        self.acks.clear();
        self.details = false;
        self.declining = false;
        self.password.clear();
        self.login_password.clear();
        self.book_name.clear();
        self.book_address.clear();
        self.book_armed = None;
        self.overview = None;
        self.chain = None;
        self.chain_busy = false;
        self.payments = None;
        self.payments_busy = false;
    }

    /// Logged in to a wallet: runs go through its session key.
    pub fn on(&self) -> bool {
        self.status.as_ref().and_then(|s| s.get("use")).and_then(Value::as_bool) == Some(true)
    }

    pub fn login_password(&self) -> &str {
        &self.login_password
    }

    pub fn can_login(&self) -> bool {
        !self.busy && !self.login_name.trim().is_empty() && !self.login_password.is_empty()
    }

    pub fn can_add_contact(&self) -> bool {
        !self.busy && !self.book_name.trim().is_empty() && !self.book_address.trim().is_empty()
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn stage(&self) -> &str {
        self.flow.as_ref().and_then(|f| model::s(f, &["stage"])).unwrap_or("")
    }

    pub fn required(&self) -> Vec<String> {
        self.flow.as_ref().map(|f| model::arr(f, &["preview", "required_acks"]).iter().filter_map(Value::as_str).map(str::to_owned).collect()).unwrap_or_default()
    }

    pub fn can_sign(&self) -> bool {
        let acks_ok = self.stage() != "preview" || self.required().iter().all(|c| self.acks.contains(c));
        !self.busy && !self.password.is_empty() && acks_ok && matches!(self.stage(), "preview" | "sign")
    }

    fn set_flow(&mut self, flow: Option<Value>) {
        let id = |f: &Option<Value>| f.as_ref().and_then(|f| model::s(f, &["id"])).map(str::to_owned);
        if id(&flow) != id(&self.flow) {
            self.acks.clear();
            self.details = false;
        }
        self.flow = flow.filter(Value::is_object);
    }
}

pub fn refresh(app: &App) -> Task<Message> {
    if !app.ready() {
        return Task::none();
    }
    let status = app.call(Op::Pay(POp::Status), "pw.status", json!({}));
    // The home figures: the account home (no session or admin logged in) and the admin home (W13); not in a session.
    let account_home = app.auth.account().is_some() && app.auth.role().is_none() && app.auth.token.is_none();
    // Admin: only while its home is showing, so the Admin page does not read every wallet again on each refresh.
    let admin_home = app.auth.role() == Some(crate::auth::Role::Admin) && app.page == crate::app::Page::Login;
    if account_home || admin_home {
        Task::batch([status, app.call(Op::Pay(POp::Overview), "pw.overview", json!({}))])
    } else {
        status
    }
}

/// A run reply: `payment` is the approval the engine is holding (PolicyWallet on), else nothing is pending.
pub fn on_run(app: &mut App, run: &Value) {
    let flow = run.get("payment").filter(|p| p.is_object()).cloned();
    if flow.is_some() || app.pay.on() {
        app.pay.password.clear();
        app.pay.set_flow(flow);
    }
}

/// A payment went out (`sent`) or the user declined it: the loading screen plays over the card and, when it ends, the
/// session home comes back empty (`App::reset_after_payment`) with the outcome on top. The engine's flow (and any open
/// conversation) is closed now; the card stays on screen until the loader covers it.
pub fn finish_payment(app: &mut App, sent: bool) -> Task<Message> {
    app.pay.declining = false;
    let tx = if sent {
        app.pay.flow.as_ref().and_then(|f| model::s(f, &["result", "tx_hash"]).map(str::to_owned).or_else(|| model::strs(f, &["result", "tx_hashes"]).into_iter().next())).unwrap_or_default()
    } else {
        String::new()
    };
    let short = if tx.is_ascii() && tx.len() > 14 { format!("{}…{}", &tx[..8], &tx[tx.len() - 4..]) } else { model::safe(&tx) };
    app.sent_loader = Some(if sent { format!("Sent · {short}") } else { "Declined".to_owned() });
    let what = if sent {
        app.pay.flow.as_ref().and_then(|f| model::arr(f, &["preview", "summary"]).first().and_then(Value::as_str).map(model::safe))
            .unwrap_or_else(|| "Your payment went out from the PolicyWallet.".to_owned())
    } else {
        "Declined".to_owned()
    };
    app.last_sent = Some((sent, what, tx));
    play_outcome_loader(app);
    let mut tasks = vec![refresh(app), app.call(Op::History, "history.list", json!({"limit": crate::app::HISTORY_LIMIT}))];
    if let Some(id) = flow_id(app) {
        tasks.push(app.call(Op::Pay(POp::Flow), "pw.dismiss", json!({"flow": id})));
    }
    if app.conv.is_some() {
        tasks.push(app.call(Op::ConvEnd, "conv.end", json!({})));
    }
    Task::batch(tasks)
}

/// The user cancelled the request in the conversation (the engine answered `ended: "cancelled"` and has already
/// dropped it): the same loader as a declined payment, back to an empty home.
pub fn finish_cancel(app: &mut App) -> Task<Message> {
    app.sent_loader = Some("Cancelled".to_owned());
    app.last_sent = Some((false, "Cancelled".to_owned(), String::new()));
    play_outcome_loader(app);
    let mut tasks = vec![app.call(Op::History, "history.list", json!({"limit": crate::app::HISTORY_LIMIT}))];
    if let Some(id) = flow_id(app) {
        tasks.push(app.call(Op::Pay(POp::Flow), "pw.dismiss", json!({"flow": id})));
    }
    Task::batch(tasks)
}

fn play_outcome_loader(app: &mut App) {
    app.now = std::time::Instant::now();
    app.loading_since = Some(app.now);
    app.loading_gate = false;
    app.loading_out = None;
}

fn flow_id(app: &App) -> Option<String> {
    app.pay.flow.as_ref().and_then(|f| model::s(f, &["id"])).map(str::to_owned)
}

fn act(app: &mut App, op: &str, params: Value) -> Task<Message> {
    app.pay.busy = true;
    app.call(Op::Pay(POp::Flow), op, params)
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    match msg {
        Msg::NftPreview => match flow_id(app) {
            Some(id) if app.ready() => app.call(Op::Pay(POp::NftPreview), "pw.nft_preview", json!({"flow": id})),
            _ => Task::none(),
        },
        Msg::LoginName(v) => {
            app.pay.login_name = v.chars().take(LOGIN_NAME_CHARS).collect();
            Task::none()
        }
        Msg::LoginPassword(v) => {
            app.pay.login_password = v.chars().take(PASSWORD_CHARS).collect();
            Task::none()
        }
        Msg::Login => {
            if !app.ready() || !app.pay.can_login() {
                return Task::none();
            }
            // Taken out of the state here: the field is empty again whatever the engine answers.
            let password = std::mem::take(&mut app.pay.login_password);
            app.pay.busy = true;
            app.pay.login_pending = true;
            app.call(Op::Pay(POp::Login), "pw.login", json!({"name": app.pay.login_name.trim(), "password": password}))
        }
        Msg::Logout => crate::auth::update(app, crate::auth::Msg::Logout),
        Msg::Ack(codes, on) => {
            for code in codes {
                if on {
                    app.pay.acks.insert(code);
                } else {
                    app.pay.acks.remove(&code);
                }
            }
            Task::none()
        }
        Msg::Password(v) => {
            app.pay.password = v.chars().take(PASSWORD_CHARS).collect();
            Task::none()
        }
        Msg::Approve => {
            let Some(id) = flow_id(app).filter(|_| app.ready() && app.pay.can_sign()) else { return Task::none() };
            // Taken out of the state here: the field is empty again whatever the engine answers.
            let password = std::mem::take(&mut app.pay.password);
            if app.pay.stage() == "sign" {
                return act(app, "pw.retry", json!({"flow": id, "password": password}));
            }
            let digest = app.pay.flow.as_ref().and_then(|f| model::s(f, &["preview", "digest"])).unwrap_or("").to_owned();
            let acks: Vec<&String> = app.pay.acks.iter().collect();
            let params = json!({"flow": id, "digest": digest, "acknowledged": acks, "password": password});
            act(app, "pw.approve", params)
        }
        Msg::Decline => match flow_id(app) {
            Some(id) if !app.pay.busy && app.ready() => {
                app.pay.password.clear();
                app.pay.declining = true;
                act(app, "pw.decline", json!({"flow": id}))
            }
            _ => Task::none(),
        },
        Msg::Dismiss => match flow_id(app) {
            Some(id) if app.ready() => {
                app.pay.flow = None;
                app.call(Op::Pay(POp::Flow), "pw.dismiss", json!({"flow": id}))
            }
            _ => {
                app.pay.flow = None;
                Task::none()
            }
        },
        Msg::Details => {
            app.pay.details = !app.pay.details;
            Task::none()
        }
        Msg::Freeze => {
            if !app.ready() {
                return Task::none();
            }
            app.pay.busy = true;
            app.call(Op::Pay(POp::Switch), "pw.freeze", json!({}))
        }
        Msg::BookName(v) => {
            app.pay.book_name = v.chars().take(BOOK_FIELD_CHARS).collect();
            Task::none()
        }
        Msg::BookAddress(v) => {
            app.pay.book_address = v.chars().take(BOOK_FIELD_CHARS).collect();
            Task::none()
        }
        Msg::BookAdd => {
            if !app.ready() || !app.pay.can_add_contact() {
                return Task::none();
            }
            app.pay.busy = true;
            app.pay.book_armed = None;
            let params = json!({"name": app.pay.book_name.trim(), "address": app.pay.book_address.trim()});
            app.call(Op::Pay(POp::Book { added: true }), book_op(app, "add"), params)
        }
        Msg::BookRemove(name) => {
            if !app.ready() || app.pay.busy {
                return Task::none();
            }
            if app.pay.book_armed.as_deref() != Some(name.as_str()) {
                app.pay.book_armed = Some(name);
                return Task::none();
            }
            app.pay.busy = true;
            app.pay.book_armed = None;
            app.call(Op::Pay(POp::Book { added: false }), book_op(app, "remove"), json!({"name": name}))
        }
        Msg::BookCancel => {
            app.pay.book_armed = None;
            Task::none()
        }
        Msg::Chain => {
            if !app.ready() || app.pay.chain_busy {
                return Task::none();
            }
            app.pay.chain_busy = true;
            app.call(Op::Pay(POp::Chain), "pw.chain.details", json!({}))
        }
        Msg::Payments => {
            if !app.ready() || app.pay.payments_busy {
                return Task::none();
            }
            app.pay.payments_busy = true;
            app.call(Op::Pay(POp::Payments), "pw.payments.chain", json!({}))
        }
    }
}

/// The admin edits its own book; a session edits its wallet's book.
fn book_op(app: &App, action: &str) -> &'static str {
    match (app.auth.role() == Some(crate::auth::Role::Admin), action) {
        (true, "add") => "admin.book.add",
        (true, _) => "admin.book.remove",
        (false, "add") => "pw.book.add",
        (false, _) => "pw.book.remove",
    }
}

pub fn on_reply(app: &mut App, op: POp, r: Result<Value, Failure>) -> Task<Message> {
    if !matches!(op, POp::Status | POp::Chain | POp::Payments | POp::NftPreview | POp::Overview) {
        app.pay.busy = false;
    }
    match (op, r) {
        (POp::Login, Ok(v)) => {
            app.pay.login_pending = false;
            let who = model::s(&v, &["login", "label"]).unwrap_or("the wallet").to_owned();
            app.toast(Tone::Ok, format!("Logged in to {who}. Each payment still asks for the password."));
            app.pay.login_name.clear();
            app.pay.set_flow(None);
            app.pay.status = Some(v);
            // The engine is now in this session (and no longer the admin): the tabs follow auth.status.
            crate::auth::refresh(app)
        }
        (POp::Login, Err(e)) => {
            app.pay.login_pending = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (POp::Overview, _) if app.dev_fake => Task::none(),
        (POp::Overview, r) => {
            // A failed read is not worth a toast: the rows fall back to the names and lock states.
            app.pay.overview = Some(r.unwrap_or_else(|e| json!({"error": e.message})));
            Task::none()
        }
        (POp::Status | POp::Switch, Ok(_)) if app.dev_fake => Task::none(),
        (op @ (POp::Status | POp::Switch), Ok(v)) => {
            let flow = v.get("flow").cloned();
            let finished = app.pay.flow.as_ref().is_some_and(|f| f.get("result").is_some_and(|r| r.is_object()));
            if !finished {
                app.pay.set_flow(flow);
            }
            let switched = matches!(op, POp::Switch);
            app.pay.status = Some(v);
            if switched { crate::auth::refresh(app) } else { Task::none() }
        }
        (POp::Status | POp::Switch, Err(e)) => {
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (POp::Flow, Ok(v)) => {
            if let Some(flow) = v.get("flow").filter(|f| f.is_object()).cloned() {
                let tone = match model::s(&flow, &["result", "status"]) {
                    Some("sent") => Some((Tone::Ok, "Sent from the PolicyWallet".to_owned())),
                    Some("saved") => Some((Tone::Ok, "Contact saved".to_owned())),
                    Some("removed") => Some((Tone::Ok, "Contact removed".to_owned())),
                    // These four WERE signed and broadcast (or may have been): "Nothing was signed" would invite a
                    // second payment.
                    Some("pending") => Some((Tone::Warn, "Broadcast, not confirmed yet: do not pay again".to_owned())),
                    Some("unknown") => Some((Tone::Warn, "The payment may have been sent: check the Wallet page before paying again".to_owned())),
                    Some("failed") => Some((Tone::Warn, format!("Failed on-chain, nothing was paid: {}", model::s(&flow, &["result", "reason"]).unwrap_or("reverted")))),
                    Some("dropped") => Some((Tone::Info, "Not sent: it never reached the network".to_owned())),
                    Some("partial") => Some((Tone::Warn, format!("Only part of this was sent: {}", model::s(&flow, &["result", "reason"]).unwrap_or("see the card")))),
                    Some(_) =>Some((Tone::Info, format!("Nothing was signed: {}", model::s(&flow, &["result", "reason"]).unwrap_or("declined")))),
                    None => None,
                };
                let finished = flow.get("result").is_some_and(|r| r.is_object());
                let status = model::s(&flow, &["result", "status"]);
                let sent = status == Some("sent");
                // A session's sent payment, or one the user declined, is announced by the loader and the home's banner
                // instead (`finish_payment`). A failure keeps its card, so its reason stays readable.
                let declined = status == Some("declined") && app.pay.declining;
                let announced = finished && (sent || declined) && app.auth.role() == Some(crate::auth::Role::Session);
                if let Some((t, m)) = tone.filter(|_| !announced) {
                    app.toast(t, m);
                }
                app.pay.set_flow(Some(flow));
                if announced {
                    return finish_payment(app, sent);
                }
                if finished {
                    // The engine saved the run record with the payment's outcome just now: show it in History.
                    return Task::batch([refresh(app), app.call(Op::History, "history.list", json!({"limit": crate::app::HISTORY_LIMIT}))]);
                }
                return refresh(app);
            }
            Task::none()
        }
        (POp::Book { added }, Ok(v)) => {
            if app.auth.role() == Some(crate::auth::Role::Admin) {
                app.auth.book = v.get("book").cloned();
            } else if let (Some(book), Some(Value::Object(st))) = (v.get("book").cloned(), app.pay.status.as_mut()) {
                st.insert("book".into(), book);
            }
            if added {
                app.pay.book_name.clear();
                app.pay.book_address.clear();
            }
            Task::none()
        }
        (POp::Book { .. }, Err(e)) => {
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (POp::Chain, r) => {
            app.pay.chain_busy = false;
            app.pay.chain = Some(r.map_err(|e| e.message));
            Task::none()
        }
        (POp::Payments, r) => {
            app.pay.payments_busy = false;
            app.pay.payments = Some(r.map_err(|e| e.message));
            Task::none()
        }
        (POp::NftPreview, Ok(v)) => {
            if v.get("opened").and_then(Value::as_bool) != Some(true) {
                let path = model::s(&v, &["path"]).unwrap_or("?").to_owned();
                app.toast(Tone::Warn, format!("Could not open an image viewer; the image is at {path}"));
            }
            Task::none()
        }
        (POp::NftPreview, Err(e)) => {
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (POp::Flow, Err(e)) => {
            if e.code == "stale" {
                app.pay.flow = None;
            }
            app.toast(Tone::Warn, e.message);
            refresh(app)
        }
    }
}
