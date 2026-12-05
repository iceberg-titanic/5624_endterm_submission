// TUNABLE PARAMETERS
/// Longest password the field keeps (the engine refuses longer ones too).
pub const PASSWORD_CHARS: usize = 1024;

// Private tab (a session): the wallet's private-vault address, and receiving private payments
// (src/iceberg_engine/payments.py: pw.private.status / pw.private.receive).
// Receiving needs the session-key password: the engine derives the receiving keys from that key, looks for notes
// addressed to this wallet in the shared vault, builds the zero-knowledge proofs on this computer and withdraws
// the money into the wallet. The password is sent once and cleared from this state at once; it never reaches the
// debug trace (custom Debug below).

use iced::Task;
use serde_json::{Value, json};

use crate::app::{App, Message, Op};
use crate::engine::Failure;
use crate::theme::Tone;

#[derive(Clone)]
pub enum Msg {
    Password(String),
    /// Look only: find the notes, withdraw nothing.
    Check,
    /// Find the notes and withdraw them into the wallet.
    Receive,
    /// Home: the composer's "private" switch. While on, the next request is planned for private-vault payments only
    /// (the user's own click turns it on; the model can never choose privacy for a normal request).
    ToggleMode,
}

impl std::fmt::Debug for Msg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Msg::Password(_) => f.write_str("Password(<hidden>)"),
            Msg::Check => f.write_str("Check"),
            Msg::Receive => f.write_str("Receive"),
            Msg::ToggleMode => f.write_str("ToggleMode"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum POp {
    Status,
    Receive,
}

pub struct Private {
    /// `pw.private.status`: vault {address, note_eth} or null, pv1, wallet.
    pub status: Option<Value>,
    /// What the last check / receive found (`result` of pw.private.receive).
    pub result: Option<Value>,
    /// The engine could not answer (RPC down, wrong chain...): shown instead of a result.
    pub error: Option<String>,
    password: String,
    /// Home: private mode is on for the composer (reset with the wallet).
    pub mode: bool,
    /// Some(true) while a check runs, Some(false) while a receive runs.
    pub busy: Option<bool>,
}

impl Private {
    pub fn new() -> Self {
        Private { status: None, result: None, error: None, password: String::new(), mode: false, busy: None }
    }

    /// Logout / another wallet: nothing of the previous wallet stays shown.
    pub fn reset(&mut self) {
        *self = Private::new();
    }

    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn can_run(&self, app: &App) -> bool {
        app.ready() && self.busy.is_none() && !self.password.is_empty() && self.vault().is_some()
    }

    pub fn vault(&self) -> Option<&Value> {
        self.status.as_ref().and_then(|s| s.get("vault")).filter(|v| v.is_object())
    }
}

pub fn refresh(app: &App) -> Task<Message> {
    if !app.ready() || !app.pay.on() {
        return Task::none();
    }
    app.call(Op::Private(POp::Status), "pw.private.status", json!({}))
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Password(v) => {
            app.private.password = v.chars().take(PASSWORD_CHARS).collect();
            Task::none()
        }
        Msg::ToggleMode => {
            app.private.mode = !app.private.mode;
            Task::none()
        }
        Msg::Check | Msg::Receive => {
            if !app.private.can_run(app) {
                return Task::none();
            }
            let dry = matches!(msg, Msg::Check);
            // Taken out of the state here: the field is empty again whatever the engine answers.
            let password = std::mem::take(&mut app.private.password);
            app.private.busy = Some(dry);
            app.private.result = None;
            app.private.error = None;
            app.call(Op::Private(POp::Receive), "pw.private.receive", json!({"password": password, "dry": dry}))
        }
    }
}

pub fn on_reply(app: &mut App, op: POp, r: Result<Value, Failure>) -> Task<Message> {
    match (op, r) {
        (POp::Status, Ok(v)) => {
            app.private.status = Some(v);
            Task::none()
        }
        (POp::Status, Err(e)) => {
            app.private.error = Some(e.message);
            Task::none()
        }
        (POp::Receive, Ok(v)) => {
            app.private.busy = None;
            let result = v.get("result").cloned().filter(Value::is_object);
            let status = result.as_ref().and_then(|r| r.get("status")).and_then(Value::as_str).unwrap_or("").to_owned();
            // The pv1 is learned with the first successful password: remember it for the address card.
            if let (Some(pv1), Some(Value::Object(st))) = (result.as_ref().and_then(|r| r.get("pv1")).cloned(), app.private.status.as_mut()) {
                st.insert("pv1".into(), pv1);
            }
            app.private.result = result;
            match status.as_str() {
                "received" | "partial" => {
                    app.toast(Tone::Ok, "Private payment received into the wallet.");
                    return crate::payment::refresh(app);   // the balance changed
                }
                "bad_password" => app.toast(Tone::Warn, "Wrong password."),
                _ => {}
            }
            Task::none()
        }
        (POp::Receive, Err(e)) => {
            app.private.busy = None;
            app.private.error = Some(e.message);
            Task::none()
        }
    }
}
