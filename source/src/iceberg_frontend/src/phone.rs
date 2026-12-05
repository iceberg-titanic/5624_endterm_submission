// TUNABLE PARAMETERS
/// Side of one QR module in pixels. The pairing link is ~95 characters (a 37x37 code): 5 px keeps it scannable
/// from a phone held at the screen without making the card tall.
pub const QR_CELL: f32 = 5.0;

// Phone wallets (src/iceberg_engine/phone.py): unlocking a wallet from its phone before a session login.
// (The engine's enrolment ops, admin.phone.*, have had no form here since the create form dropped its phone
// option in 992c1c45.)
//
// The engine makes a one-time ticket and returns a link; it is shown here as a QR code. The phone
// opens it (same network), answers the engine directly, and `*.phone.wait` is called again and again (each call
// blocks at most the engine's slice) until the ticket is done, expired or canceled. One ticket at a time.
// The link carries the ticket's key, so it is never put in a toast or the trace by this module.

use iced::Task;
use iced::widget::qr_code;
use serde_json::{Value, json};

use crate::app::{App, Message, Op};
use crate::engine::Failure;
use crate::model;
use crate::theme::Tone;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Login: the phone hands its secret over for a limited time.
    Unlock,
}

impl Kind {
    fn ops(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Kind::Unlock => ("pw.phone.begin", "pw.phone.wait", "pw.phone.cancel"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum Msg {
    /// Unlock the wallet named in the login field.
    Unlock,
    /// Choose this wallet in the login field, then unlock it (the account screen's per-wallet button).
    UnlockNamed(String),
    Cancel,
}

#[derive(Debug, Clone)]
pub enum PhOp {
    Begin(Kind),
    Wait(Kind),
    Quiet,
}

pub struct Pairing {
    pub kind: Kind,
    token: String,
    pub qr: Option<qr_code::Data>,
    seen: i64,
    /// The phone has opened the link (it is now creating its key, or sending its secret).
    pub opened: bool,
}

pub struct Phone {
    pub pairing: Option<Pairing>,
    pub busy: bool,
}

impl Phone {
    pub fn new() -> Self {
        Phone { pairing: None, busy: false }
    }

    pub fn pairing(&self, kind: Kind) -> Option<&Pairing> {
        self.pairing.as_ref().filter(|p| p.kind == kind)
    }
}

fn wait(app: &App) -> Task<Message> {
    match &app.phone.pairing {
        Some(p) => app.call(Op::Phone(PhOp::Wait(p.kind)), p.kind.ops().1, json!({"token": p.token, "seen": p.seen})),
        None => Task::none(),
    }
}

/// Drop the open ticket (and tell the engine). Used when its form closes or the role changes.
pub fn cancel(app: &mut App) -> Task<Message> {
    app.phone.busy = false;
    match app.phone.pairing.take() {
        Some(p) if app.ready() => app.call(Op::Phone(PhOp::Quiet), p.kind.ops().2, json!({"token": p.token})),
        _ => Task::none(),
    }
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    match msg {
        Msg::UnlockNamed(name) => {
            app.pay.login_name = name;
            update(app, Msg::Unlock)
        }
        Msg::Unlock => {
            if !app.ready() || app.phone.busy || app.phone.pairing.is_some() {
                return Task::none();
            }
            let name = app.pay.login_name.trim().to_owned();
            if name.is_empty() {
                return Task::none();
            }
            let kind = Kind::Unlock;
            app.phone.busy = true;
            app.call(Op::Phone(PhOp::Begin(kind)), kind.ops().0, json!({"name": name}))
        }
        Msg::Cancel => cancel(app),
    }
}

pub fn on_reply(app: &mut App, op: PhOp, r: Result<Value, Failure>) -> Task<Message> {
    match (op, r) {
        (PhOp::Begin(kind), Ok(v)) => {
            app.phone.busy = false;
            let (Some(token), Some(url)) = (model::s(&v, &["token"]), model::s(&v, &["url"])) else {
                app.toast(Tone::Warn, "The engine returned no pairing link.");
                return Task::none();
            };
            let qr = qr_code::Data::new(url).ok();
            if qr.is_none() {
                app.toast(Tone::Warn, "The pairing link could not be drawn as a QR code.");
            }
            app.phone.pairing = Some(Pairing { kind, token: token.to_owned(), qr, seen: v.get("version").and_then(Value::as_i64).unwrap_or(-1), opened: false });
            wait(app)
        }
        (PhOp::Begin(_), Err(e)) => {
            app.phone.busy = false;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (PhOp::Wait(kind), Ok(v)) => {
            // A reply for a ticket that was since canceled or replaced is ignored.
            let Some(p) = app.phone.pairing.as_mut().filter(|p| model::s(&v, &["token"]) == Some(p.token.as_str())) else { return Task::none() };
            match model::s(&v, &["state"]).unwrap_or("") {
                "done" => {
                    app.phone.pairing = None;
                    match kind {
                        Kind::Unlock => {
                            if v.get("unlocked").and_then(Value::as_bool) == Some(true) {
                                app.toast(Tone::Ok, "Unlocked from the phone. Type the password to log in.");
                            } else {
                                app.toast(Tone::Warn, "The phone answered, but the wallet is not unlocked. Try again.");
                            }
                            crate::payment::refresh(app)
                        }
                    }
                }
                state @ ("expired" | "canceled") => {
                    app.phone.pairing = None;
                    app.toast(Tone::Info, if state == "expired" { "The QR code expired. Show a new one." } else { "Pairing canceled." });
                    Task::none()
                }
                state => {
                    if v.get("url").is_some() {
                        p.qr = model::s(&v, &["url"]).and_then(|u| qr_code::Data::new(u).ok());
                    }
                    p.opened = state == "opened";
                    p.seen = v.get("version").and_then(Value::as_i64).unwrap_or(p.seen);
                    wait(app)
                }
            }
        }
        (PhOp::Wait(_), Err(e)) => {
            app.phone.pairing = None;
            app.toast(Tone::Warn, e.message);
            Task::none()
        }
        (PhOp::Quiet, _) => Task::none(),
    }
}

/// The QR code of the open ticket of this kind, with one line under it saying what to do or what is happening.
pub fn qr<'a>(app: &'a App, kind: Kind) -> Option<crate::widget::El<'a>> {
    use iced::widget::{column, text};
    let p = app.ink();
    let pairing = app.phone.pairing(kind)?;
    let line = if pairing.opened {
        "The phone opened the link…"
    } else {
        "Scan with the phone camera (same network)."
    };
    let mut col = column![].spacing(8);
    if let Some(data) = &pairing.qr {
        col = col.push(qr_box(data));
    }
    col = col.push(text(line).size(crate::theme::SIZE_S).color(p.muted));
    Some(col.into())
}

/// One QR code. Dark modules on a light quiet zone whatever the theme: phone cameras read that most reliably.
pub fn qr_box(data: &qr_code::Data) -> crate::widget::El<'_> {
    use iced::widget::container;
    container(qr_code(data).cell_size(QR_CELL).style(|_| qr_code::Style { cell: iced::Color::BLACK, background: iced::Color::WHITE }))
        .padding(8)
        .style(|_| container::Style { background: Some(iced::Color::WHITE.into()), ..container::Style::default() })
        .into()
}
