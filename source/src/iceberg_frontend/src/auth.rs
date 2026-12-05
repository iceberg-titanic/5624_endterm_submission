// TUNABLE PARAMETERS
/// Characters of the admin's address shown on each side of the "…" in the top bar.
pub const ADDRESS_HEAD: usize = 6;
pub const ADDRESS_TAIL: usize = 4;
/// While the admin signs on a phone, `auth.status` is read this often, so a closed phone page (the engine then ends
/// the admin login, auth.py PHONE_GONE_LOGOUT_S) takes the UI back to the login page without a click.
pub const PHONE_CHECK_S: u64 = 5;

// Who is using the app (src/iceberg_engine/auth.py): nobody (the Login page), the admin, or one session.
//
// The engine decides the role and refuses every op the role may not call; this module only mirrors it so the
// UI shows the right pages. The admin logs in by signing a one-time message in MetaMask, on the phone
// (`auth.admin.begin {via: "phone"}` returns a link shown as a QR code; the phone opens it in MetaMask's
// browser) or in this computer's browser (`via: "browser"` opens the page here). Then `auth.admin.wait` is
// called again and again (each call blocks at most the engine's slice) until the page reports. A session logs in with its wallet's name and password
// (payment.rs, `pw.login`); after any login or logout the role is read again with `auth.status`.

use iced::Task;
use serde_json::{Value, json};

use crate::app::{App, Message, Op, Page};
use crate::engine::Failure;
use crate::model;
use crate::theme::Tone;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    Session,
}

#[derive(Clone)]
pub enum Msg {
    /// Log in with MetaMask on the admin's phone: the login card shows a QR code.
    AdminBeginPhone,
    /// Log in with the MetaMask extension in this computer's browser.
    AdminBegin,
    AdminOpen,
    AdminCancel,
    PhoneConnect,
    PhoneDisconnect,
    AccountAddr(String),
    /// Open or close the account list on the log-in screen.
    AccountMenu(bool),
    AccountPass(String),
    AccountLogin,
    AccountLogout,
    AccountCreateBegin,
    AccountCreateCancel,
    Logout,
    /// Timer (phone_ticks): read `auth.status` again while the admin signs on a phone.
    PhoneCheck,
    /// Admin page, new account password and its repeat (only offered after a phone login, `can_change_password`).
    NewPass(String),
    NewPassAgain(String),
    ChangePassword,
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Msg::AccountPass(_) => f.write_str("AccountPass(<hidden>)"),
            Msg::AccountAddr(a) => write!(f, "AccountAddr({a:?})"),
            Msg::AccountMenu(o) => write!(f, "AccountMenu({o})"),
            Msg::AdminBeginPhone => f.write_str("AdminBeginPhone"),
            Msg::AdminBegin => f.write_str("AdminBegin"),
            Msg::AdminOpen => f.write_str("AdminOpen"),
            Msg::AdminCancel => f.write_str("AdminCancel"),
            Msg::PhoneConnect => f.write_str("PhoneConnect"),
            Msg::PhoneDisconnect => f.write_str("PhoneDisconnect"),
            Msg::AccountLogin => f.write_str("AccountLogin"),
            Msg::AccountLogout => f.write_str("AccountLogout"),
            Msg::AccountCreateBegin => f.write_str("AccountCreateBegin"),
            Msg::AccountCreateCancel => f.write_str("AccountCreateCancel"),
            Msg::Logout => f.write_str("Logout"),
            Msg::PhoneCheck => f.write_str("PhoneCheck"),
            Msg::NewPass(_) => f.write_str("NewPass(<hidden>)"),
            Msg::NewPassAgain(_) => f.write_str("NewPassAgain(<hidden>)"),
            Msg::ChangePassword => f.write_str("ChangePassword"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum AuOp {
    /// auth.status / auth.logout / auth.account.logout: the role/account comes back.
    Status,
    Begin,
    Wait,
    /// open / cancel: nothing to show (the pending wait reports the outcome).
    Quiet,
    /// auth.admin.phone.begin: attach a phone MetaMask channel while logged in as admin.
    PhoneConnect,
    AccountCreateBegin,
    AccountCreateWait,
    AccountLogin,
    /// admin.book: the admin's address book.
    Book,
    /// admin.account.password: the account password was replaced.
    Password,
}

pub struct Auth {
    /// `auth.status`: {account, accounts, role, admin, session: {id, label}}.
    pub status: Option<Value>,
    /// The MetaMask login in progress: its token, and the page version already seen.
    pub token: Option<String>,
    pub seen: i64,
    /// A phone login in progress: its link as a QR code. The link carries the ticket's key, so it is kept
    /// only in this form (never in a toast or the trace).
    pub qr: Option<iced::widget::qr_code::Data>,
    pub phone_origin: Option<String>,
    pub phone_network_error: Option<String>,
    /// Phone channel QR code attached after logging in on the PC browser.
    pub phone_qr: Option<iced::widget::qr_code::Data>,
    /// The login in progress waits for the phone (not for this computer's browser).
    pub by_phone: bool,
    /// The phone has opened the link.
    pub phone_opened: bool,
    pub busy: bool,
    /// Local PC account login fields & phone-based account creation state.
    pub acct_addr: String,
    acct_pass: String,
    pub acct_create_token: Option<String>,
    pub acct_create_seen: i64,
    pub acct_create_qr: Option<iced::widget::qr_code::Data>,
    pub acct_create_opened: bool,
    /// "Create An Account" was clicked and the engine has not answered yet (the dive starts on the click).
    pub acct_create_pending: bool,
    /// The account password was sent and the engine has not answered yet (the loading screen shows).
    pub acct_login_pending: bool,
    /// The account password was accepted on the log-in screen: the loading screen plays once, then this clears.
    pub acct_login_ok: bool,
    /// The account list under "Switch" on the log-in screen is open.
    pub acct_menu: bool,
    /// The admin's address book ({contacts, own, max, error, editable}), read when the admin opens it.
    pub book: Option<Value>,
    /// The new account password typed on the admin page, twice. Cleared once sent.
    new_pass: String,
    new_pass_again: String,
}

impl Auth {
    pub fn new() -> Self {
        Auth {
            status: None, token: None, seen: -1, qr: None, phone_origin: None, phone_network_error: None, phone_qr: None, by_phone: false, phone_opened: false,
            busy: false, acct_addr: String::new(), acct_pass: String::new(), acct_create_token: None,
            acct_create_seen: -1, acct_create_qr: None, acct_create_opened: false, acct_create_pending: false, acct_login_pending: false, acct_login_ok: false, acct_menu: false, book: None,
            new_pass: String::new(), new_pass_again: String::new(),
        }
    }

    pub fn acct_pass(&self) -> &str {
        &self.acct_pass
    }

    /// The engine allows a password change now: the admin's login was signed on the phone and that page is open.
    pub fn can_change_password(&self) -> bool {
        self.status.as_ref().and_then(|s| s.get("can_change_password")).and_then(Value::as_bool) == Some(true)
    }

    pub fn new_pass(&self) -> (&str, &str) {
        (&self.new_pass, &self.new_pass_again)
    }

    pub fn can_account_login(&self) -> bool {
        !self.busy && !self.acct_addr.trim().is_empty() && !self.acct_pass.is_empty()
    }

    pub fn account(&self) -> Option<(&str, &str)> {
        let a = self.status.as_ref()?.get("account")?.as_object()?;
        let addr = a.get("address")?.as_str()?;
        let label = a.get("label").and_then(Value::as_str).unwrap_or(addr);
        Some((addr, label))
    }

    pub fn accounts(&self) -> &[Value] {
        self.status.as_ref().map(|s| model::arr(s, &["accounts"])).unwrap_or(&[])
    }

    /// The logged-out screens are on (or diving to) W10, create account.
    pub fn below(&self) -> bool {
        self.acct_create_token.is_some() || self.acct_create_pending
    }

    fn end_account_create(&mut self) {
        self.acct_create_pending = false;
        self.acct_create_token = None;
        self.acct_create_qr = None;
        self.acct_create_opened = false;
        self.acct_create_seen = -1;
    }

    /// Forget the login attempt in progress.
    fn end_attempt(&mut self) {
        self.token = None;
        self.qr = None;
        self.by_phone = false;
        self.phone_opened = false;
    }

    /// The admin logged in from a phone: owner transactions are signed by MetaMask there.
    pub fn admin_by_phone(&self) -> bool {
        self.status.as_ref().and_then(|s| model::s(s, &["admin_via"])) == Some("phone")
    }

    /// The admin's phone is the signer but its page is closed (the engine saw no request from it for a while).
    pub fn phone_offline(&self) -> bool {
        self.status.as_ref().and_then(|s| s.get("phone_online")).and_then(|v| v.as_bool()) == Some(false)
    }

    pub fn role(&self) -> Option<Role> {
        match self.status.as_ref().and_then(|s| model::s(s, &["role"])) {
            Some("admin") => Some(Role::Admin),
            Some("session") => Some(Role::Session),
            _ => None,
        }
    }

    /// "admin 0x12…ab" or the session wallet's name, for the top bar.
    pub fn who(&self) -> Option<String> {
        let st = self.status.as_ref()?;
        match self.role()? {
            Role::Admin => {
                let a = model::s(st, &["admin"]).unwrap_or("");
                let short = if a.is_ascii() && a.len() > ADDRESS_HEAD + ADDRESS_TAIL { format!("{}…{}", &a[..ADDRESS_HEAD], &a[a.len() - ADDRESS_TAIL..]) } else { model::safe(a) };
                // "· phone": owner transactions are signed by MetaMask on the phone, not on this computer.
                Some(if self.admin_by_phone() { format!("admin {short} · phone") } else { format!("admin {short}") })
            }
            Role::Session => Some(model::safe(model::s(st, &["session", "label"]).unwrap_or("session"))),
        }
    }
}

/// The pages each role sees, in tab order. Logged out: only the login page and the engine.
pub fn pages(role: Option<Role>) -> &'static [Page] {
    match role {
        None => &[Page::Login, Page::CloudKey, Page::VerifiedRpc, Page::Log],
        Some(Role::Admin) => &[Page::Login, Page::Admin, Page::History, Page::Rules, Page::Wallet, Page::CloudKey, Page::VerifiedRpc, Page::Log],
        Some(Role::Session) => &[Page::Run, Page::Query, Page::History, Page::Rules, Page::Wallet, Page::Private, Page::CloudKey, Page::VerifiedRpc, Page::Log],
    }
}

pub fn allowed(app: &App, page: Page) -> bool {
    pages(app.auth.role()).contains(&page)
}

pub fn refresh(app: &App) -> Task<Message> {
    if !app.ready() {
        return Task::none();
    }
    app.call(Op::Auth(AuOp::Status), "auth.status", json!({}))
}

pub fn load_book(app: &App) -> Task<Message> {
    if !app.ready() || app.auth.role() != Some(Role::Admin) {
        return Task::none();
    }
    app.call(Op::Auth(AuOp::Book), "admin.book", json!({}))
}

fn wait(app: &App) -> Task<Message> {
    match &app.auth.token {
        Some(t) => app.call(Op::Auth(AuOp::Wait), "auth.admin.wait", json!({"token": t, "seen": app.auth.seen})),
        None => Task::none(),
    }
}

fn wait_account_create(app: &App) -> Task<Message> {
    match &app.auth.acct_create_token {
        Some(t) => app.call(Op::Auth(AuOp::AccountCreateWait), "auth.account.create.wait", json!({"token": t, "seen": app.auth.acct_create_seen})),
        None => Task::none(),
    }
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    match msg {
        Msg::AdminBegin | Msg::AdminBeginPhone => {
            if !app.ready() || app.auth.busy || app.auth.token.is_some() {
                return Task::none();
            }
            app.auth.busy = true;
            let via = if matches!(msg, Msg::AdminBeginPhone) { "phone" } else { "browser" };
            app.call(Op::Auth(AuOp::Begin), "auth.admin.begin", json!({"via": via}))
        }
        Msg::AdminOpen => match app.auth.token.clone() {
            Some(t) if app.ready() => app.call(Op::Auth(AuOp::Quiet), "auth.admin.open", json!({"token": t})),
            _ => Task::none(),
        },
        Msg::AdminCancel => match app.auth.token.clone() {
            Some(t) if app.ready() => app.call(Op::Auth(AuOp::Quiet), "auth.admin.cancel", json!({"token": t})),
            _ => {
                app.auth.end_attempt();
                Task::none()
            }
        },
        Msg::PhoneConnect => {
            if !app.ready() || app.auth.busy {
                return Task::none();
            }
            app.auth.busy = true;
            app.call(Op::Auth(AuOp::PhoneConnect), "auth.admin.phone.begin", json!({}))
        }
        Msg::PhoneDisconnect => {
            if !app.ready() || app.auth.busy {
                return Task::none();
            }
            app.auth.busy = true;
            app.auth.phone_qr = None;
            app.call(Op::Auth(AuOp::Status), "auth.admin.phone.end", json!({}))
        }
        Msg::AccountAddr(v) => {
            app.auth.acct_addr = v;
            app.auth.acct_menu = false;
            Task::none()
        }
        Msg::AccountMenu(open) => {
            app.auth.acct_menu = open;
            Task::none()
        }
        Msg::AccountPass(v) => {
            app.auth.acct_pass = v;
            Task::none()
        }
        Msg::NewPass(v) => {
            app.auth.new_pass = v;
            Task::none()
        }
        Msg::NewPassAgain(v) => {
            app.auth.new_pass_again = v;
            Task::none()
        }
        Msg::ChangePassword => {
            if !app.ready() || app.auth.busy || !app.auth.can_change_password() || app.auth.new_pass.is_empty() {
                return Task::none();
            }
            if app.auth.new_pass != app.auth.new_pass_again {
                app.toast(Tone::Warn, "The two passwords differ. Type the same new password twice.");
                return Task::none();
            }
            let password = std::mem::take(&mut app.auth.new_pass);
            app.auth.new_pass_again.clear();
            app.auth.busy = true;
            app.call(Op::Auth(AuOp::Password), "admin.account.password", json!({"password": password}))
        }
        Msg::AccountLogin => {
            if !app.ready() || !app.auth.can_account_login() {
                return Task::none();
            }
            let password = std::mem::take(&mut app.auth.acct_pass);
            let address = app.auth.acct_addr.trim().to_owned();
            app.auth.busy = true;
            app.auth.acct_login_pending = true;
            app.call(Op::Auth(AuOp::AccountLogin), "auth.account.login", json!({"address": address, "password": password}))
        }
        Msg::AccountLogout => {
            if !app.ready() || app.auth.busy {
                return Task::none();
            }
            app.auth.busy = true;
            app.auth.acct_pass.clear();
            app.auth.end_account_create();
            app.call(Op::Auth(AuOp::Status), "auth.account.logout", json!({}))
        }
        Msg::AccountCreateBegin => {
            if !app.ready() || app.auth.busy || app.auth.below() {
                return Task::none();
            }
            app.auth.busy = true;
            app.auth.acct_create_pending = true;
            app.call(Op::Auth(AuOp::AccountCreateBegin), "auth.account.create.begin", json!({}))
        }
        Msg::AccountCreateCancel => match app.auth.acct_create_token.clone() {
            Some(t) if app.ready() => {
                app.auth.end_account_create();
                app.call(Op::Auth(AuOp::Quiet), "auth.account.create.cancel", json!({"token": t}))
            }
            _ => {
                app.auth.end_account_create();
                Task::none()
            }
        }
        Msg::Logout => {
            if !app.ready() || app.auth.busy {
                return Task::none();
            }
            app.auth.busy = true;
            app.call(Op::Auth(AuOp::Status), "auth.logout", json!({}))
        }
        Msg::PhoneCheck => {
            if !app.ready() || app.auth.busy || app.auth.role() != Some(Role::Admin) {
                return Task::none();
            }
            refresh(app)
        }
    }
}

/// Ticks every PHONE_CHECK_S while subscribed (app.rs: only while the admin signs on a phone).
pub fn phone_ticks() -> impl iced::futures::Stream<Item = Message> {
    iced::stream::channel(1, async |mut out: iced::futures::channel::mpsc::Sender<Message>| {
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(std::time::Duration::from_secs(PHONE_CHECK_S));
                match out.try_send(Message::Auth(Msg::PhoneCheck)) {
                    Ok(()) => {}
                    Err(e) if e.is_full() => {}
                    Err(_) => break,
                }
            }
        });
        iced::futures::future::pending::<()>().await;
    })
}

pub fn on_reply(app: &mut App, op: AuOp, r: Result<Value, Failure>) -> Task<Message> {
    match (op, r) {
        (AuOp::Status, Ok(v)) => {
            app.auth.busy = false;
            let st = v.get("auth").cloned().unwrap_or(v);
            apply(app, st)
        }
        (AuOp::Status, Err(e)) => {
            app.auth.busy = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Begin, Ok(v)) => {
            app.auth.busy = false;
            app.auth.token = model::s(&v, &["token"]).map(str::to_owned);
            app.auth.seen = v.get("version").and_then(Value::as_i64).unwrap_or(-1);
            app.auth.by_phone = model::s(&v, &["via"]) == Some("phone");
            app.auth.phone_opened = false;
            app.auth.phone_origin = model::s(&v, &["phone_origin"]).map(str::to_owned);
            app.auth.phone_network_error = model::s(&v, &["phone_network_error"]).map(str::to_owned);
            app.auth.qr = model::s(&v, &["phone_url"]).and_then(|u| iced::widget::qr_code::Data::new(u).ok());
            if app.auth.by_phone && app.auth.qr.is_none() {
                app.toast(Tone::Warn, "The login link could not be drawn as a QR code.");
            }
            if v.get("opened").and_then(Value::as_bool) != Some(true) {
                let url = model::s(&v, &["url"]).unwrap_or("").to_owned();
                app.toast(Tone::Warn, format!("Could not open the browser. Open {url} in the browser with MetaMask."));
            }
            wait(app)
        }
        (AuOp::Begin, Err(e)) => {
            app.auth.busy = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Wait, Ok(v)) => {
            // A reply to a login attempt that was since canceled or replaced is ignored.
            if model::s(&v, &["token"]) != app.auth.token.as_deref() {
                return Task::none();
            }
            if v.get("logged_in").and_then(Value::as_bool) == Some(true) {
                let phone = app.auth.by_phone;
                app.auth.end_attempt();
                app.toast(Tone::Ok, if phone { "Logged in as admin. Keep the phone page open." } else { "Logged in as admin." });
                return match v.get("auth").cloned() {
                    Some(st) => apply(app, st),
                    None => refresh(app),
                };
            }
            let state = model::s(&v, &["state"]).unwrap_or("");
            if matches!(state, "signed" | "rejected" | "canceled" | "expired" | "failed" | "confirmed") {
                app.auth.end_attempt();
                let why = model::s(&v, &["error"]).unwrap_or("The login was not completed.");
                app.toast(Tone::Info, model::safe(why));
                return Task::none();
            }
            let origin = model::s(&v, &["phone_origin"]).map(str::to_owned);
            if v.get("phone_url").is_some() && app.auth.phone_origin != origin {
                app.auth.qr = model::s(&v, &["phone_url"]).and_then(|u| iced::widget::qr_code::Data::new(u).ok());
                app.auth.phone_origin = origin;
            }
            app.auth.phone_network_error = model::s(&v, &["phone_network_error"]).map(str::to_owned);
            app.auth.phone_opened = state == "opened";
            app.auth.seen = v.get("version").and_then(Value::as_i64).unwrap_or(app.auth.seen);
            wait(app)
        }
        (AuOp::Wait, Err(e)) => {
            app.auth.end_attempt();
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Quiet, Ok(_)) => Task::none(),
        (AuOp::Quiet, Err(e)) => {
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::PhoneConnect, Ok(v)) => {
            app.auth.busy = false;
            app.auth.phone_qr = model::s(&v, &["phone_url"]).and_then(|u| iced::widget::qr_code::Data::new(u).ok());
            if app.auth.phone_qr.is_none() {
                app.toast(Tone::Warn, "The phone link could not be drawn as a QR code.");
            }
            match v.get("auth").cloned() {
                Some(st) => apply(app, st),
                None => refresh(app),
            }
        }
        (AuOp::PhoneConnect, Err(e)) => {
            app.auth.busy = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::AccountCreateBegin, Ok(v)) => {
            app.auth.busy = false;
            if !std::mem::take(&mut app.auth.acct_create_pending) {
                // Canceled while the engine was opening it: close it there too.
                return match model::s(&v, &["token"]) {
                    Some(t) => app.call(Op::Auth(AuOp::Quiet), "auth.account.create.cancel", json!({"token": t})),
                    None => Task::none(),
                };
            }
            app.auth.acct_create_token = model::s(&v, &["token"]).map(str::to_owned);
            app.auth.acct_create_seen = v.get("version").and_then(Value::as_i64).unwrap_or(-1);
            app.auth.acct_create_opened = false;
            app.auth.acct_create_qr = model::s(&v, &["phone_url"]).and_then(|u| iced::widget::qr_code::Data::new(u).ok());
            if app.auth.acct_create_qr.is_none() {
                app.toast(Tone::Warn, "The phone link could not be drawn as a QR code.");
            }
            wait_account_create(app)
        }
        (AuOp::AccountCreateBegin, Err(e)) => {
            app.auth.busy = false;
            app.auth.acct_create_pending = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::AccountCreateWait, Ok(v)) => {
            if model::s(&v, &["token"]) != app.auth.acct_create_token.as_deref() {
                return Task::none();
            }
            if v.get("created").and_then(Value::as_bool) == Some(true) {
                app.auth.end_account_create();
                // Not signed in by the phone's request: the password typed here proves someone is at this computer.
                if let Some(addr) = model::s(&v, &["address"]) {
                    app.auth.acct_addr = addr.to_owned();
                }
                app.toast(Tone::Ok, "Account created. Log in with the password you set on the phone.");
                return refresh(app);
            }
            let state = model::s(&v, &["state"]).unwrap_or("");
            if matches!(state, "done" | "expired" | "canceled") {
                app.auth.end_account_create();
                app.toast(Tone::Info, if state == "expired" { "Account setup expired." } else { "Account setup canceled." });
                return Task::none();
            }
            if v.get("phone_url").is_some() {
                app.auth.acct_create_qr = model::s(&v, &["phone_url"]).and_then(|u| iced::widget::qr_code::Data::new(u).ok());
            }
            app.auth.acct_create_opened = state == "opened";
            app.auth.acct_create_seen = v.get("version").and_then(Value::as_i64).unwrap_or(app.auth.acct_create_seen);
            wait_account_create(app)
        }
        (AuOp::AccountCreateWait, Err(e)) => {
            app.auth.end_account_create();
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::AccountLogin, Ok(v)) => {
            app.auth.busy = false;
            app.auth.acct_login_pending = false;
            app.auth.acct_login_ok = true;
            app.toast(Tone::Ok, "Logged in to account.");
            let t = match v.get("auth").cloned() {
                Some(st) => apply(app, st),
                None => refresh(app),
            };
            Task::batch([t, crate::payment::refresh(app)])
        }
        (AuOp::AccountLogin, Err(e)) => {
            app.auth.busy = false;
            app.auth.acct_login_pending = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Password, Ok(v)) => {
            app.auth.busy = false;
            app.toast(Tone::Ok, "Account password changed. Use the new one at the next account log-in.");
            match v.get("auth").cloned() {
                Some(st) => apply(app, st),
                None => refresh(app),
            }
        }
        (AuOp::Password, Err(e)) => {
            app.auth.busy = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (AuOp::Book, Ok(v)) => {
            app.auth.book = v.get("book").cloned();
            Task::none()
        }
        (AuOp::Book, Err(e)) => {
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
    }
}

/// A new `auth.status`. When the role, the session or the admin account changed, everything shown for the previous
/// one is dropped (another session's runs, another admin account's wallets) and the first page of the new role opens.
pub fn apply(app: &mut App, v: Value) -> Task<Message> {
    if app.dev_fake {
        return Task::none();
    }
    let before = app.auth.role();
    let id = |a: &Auth| {
        let s = a.status.as_ref()?;
        model::s(s, &["session", "id"]).or_else(|| model::s(s, &["admin"])).map(str::to_owned)
    };
    let old_acct = app.auth.account().map(|(a, _)| a.to_owned());
    let old_id = id(&app.auth);
    app.auth.status = Some(v);
    // A session login waits for this status (the role changes here), so its loading screen ends now.
    app.pay.login_pending = false;
    // Log in as the first known account unless one was already chosen (the login screen shows it selected).
    if app.auth.acct_addr.trim().is_empty() {
        if let Some(first) = app.auth.accounts().first().and_then(|a| model::s(a, &["address"])).map(str::to_owned) {
            app.auth.acct_addr = first;
        }
    }
    let new_acct = app.auth.account().map(|(a, _)| a.to_owned());
    if old_acct.is_some() && new_acct.is_none() {
        // Switch Account / log out: the way back to W9 is animated (view::login), like the way in.
        app.now = std::time::Instant::now();
        app.back_since = Some(app.now);
        app.auth.acct_menu = false;
    }
    if old_acct != new_acct {
        // Another account (or none): nothing typed for the previous one's wallets stays in the fields.
        app.pay.reset_view();
        app.pay.login_name.clear();
        app.last_sent = None;
        // The result on screen (and the email previews it carries, which exist only in that reply) belongs to the
        // previous account: it goes even when the role and session id did not change.
        app.current = None;
        app.detail = None;
        app.run_error = None;
    }
    if old_acct != new_acct || app.auth.role() != before || id(&app.auth) != old_id {
        // Logout, another account or another wallet: the cloud key page's typed passwords and keys are dropped.
        app.cloud.live.forget_secrets();
    }
    if app.auth.role() == before && id(&app.auth) == old_id {
        if old_acct != new_acct {
            return crate::payment::refresh(app);
        }
        return Task::none();
    }
    app.auth.phone_qr = None;
    if before == Some(Role::Admin) && app.auth.role().is_none() {
        // The engine ended the admin login on its own; switch_role below drops every unsaved admin form.
        match app.auth.status.as_ref().and_then(|s| model::s(s, &["ended"])) {
            Some("phone") => app.toast(Tone::Warn, "Phone page closed: admin logged out, unsent changes discarded."),
            Some("idle") => app.toast(Tone::Info, "Admin login ended after inactivity. Unsent changes were discarded."),
            _ => {}
        }
    }
    Task::batch([app.switch_role(), crate::payment::refresh(app)])
}
