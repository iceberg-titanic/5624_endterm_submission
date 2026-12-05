// Gmail on Home (src/iceberg_engine/gmail.py).
//
// The engine decides what the planner's Gmail tools read: the real mailbox (a token from an earlier
// sign-in), the mock .eml fixtures, or nothing. This module only mirrors `gmail.status` and sends the
// three actions. `gmail.connect` opens the system browser and waits there; the button stays busy.

use iced::Task;
use serde_json::{Value, json};

use crate::app::{App, Message, Op};
use crate::engine::Failure;
use crate::model;
use crate::theme::Tone;

#[derive(Debug, Clone)]
pub enum Msg {
    /// Show or hide the tray under the composer.
    Open(bool),
    Mock(bool),
    Connect,
    Disconnect,
    /// Show or hide the steps to make an OAuth client file.
    Guide(bool),
    /// Open the file picker for the downloaded client file, then `gmail.import_credentials`.
    Pick,
    Picked(Option<std::path::PathBuf>),
}

#[derive(Debug, Clone)]
pub enum GOp {
    Status,
    Act,
}

pub struct Gmail {
    /// `gmail.status`: mode (off|mock|live), email, mock_emails, has_credentials, client_type, paths, connecting.
    pub status: Option<Value>,
    pub open: bool,
    pub busy: bool,
    pub guide: bool,
}

impl Gmail {
    pub fn new() -> Self {
        Gmail { status: None, open: false, busy: false, guide: false }
    }

    pub fn mode(&self) -> &str {
        self.status.as_ref().and_then(|s| model::s(s, &["mode"])).unwrap_or("off")
    }

    pub fn connecting(&self) -> bool {
        self.busy || self.status.as_ref().and_then(|s| s.get("connecting")).and_then(Value::as_bool) == Some(true)
    }
}

pub fn refresh(app: &App) -> Task<Message> {
    if !app.ready() {
        return Task::none();
    }
    app.call(Op::Gmail(GOp::Status), "gmail.status", json!({}))
}

fn act(app: &mut App, op: &str, params: Value) -> Task<Message> {
    if app.gmail.busy || !app.ready() {
        return Task::none();
    }
    app.gmail.busy = true;
    app.call(Op::Gmail(GOp::Act), op, params)
}

pub fn update(app: &mut App, msg: Msg) -> Task<Message> {
    match msg {
        Msg::Open(open) => {
            app.gmail.open = open;
            if open { refresh(app) } else { Task::none() }
        }
        Msg::Mock(on) => act(app, "gmail.mock", json!({"on": on})),
        Msg::Connect => {
            app.toast(Tone::Info, "Sign in to Google in the browser window that just opened.");
            act(app, "gmail.connect", json!({}))
        }
        Msg::Disconnect => act(app, "gmail.disconnect", json!({})),
        Msg::Guide(on) => {
            app.gmail.guide = on;
            Task::none()
        }
        Msg::Pick => Task::perform(
            async {
                rfd::AsyncFileDialog::new()
                    .set_title("The OAuth client file you downloaded from Google Cloud (client_secret_….json)")
                    .add_filter("OAuth client", &["json"])
                    .pick_file()
                    .await
                    .map(|f| f.path().to_path_buf())
            },
            |p| Message::Gmail(Msg::Picked(p)),
        ),
        Msg::Picked(Some(path)) => act(app, "gmail.import_credentials", json!({"path": path.to_string_lossy()})),
        Msg::Picked(None) => Task::none(),
    }
}

pub fn on_reply(app: &mut App, op: GOp, r: Result<Value, Failure>) -> Task<Message> {
    let acted = matches!(op, GOp::Act);
    if acted {
        app.gmail.busy = false;
    }
    match r {
        Ok(v) => {
            let had_client = app.gmail.status.as_ref().and_then(|s| model::s(s, &["client_type"])) == Some("installed");
            if acted && !had_client && model::s(&v, &["client_type"]) == Some("installed") {
                app.toast(Tone::Ok, "OAuth client saved. Click connect to sign in.");
                app.gmail.guide = false;
            }
            if acted && model::s(&v, &["mode"]) == Some("live") && app.gmail.mode() != "live" {
                let who = model::s(&v, &["email"]).unwrap_or("your account").to_owned();
                app.toast(Tone::Ok, format!("Gmail connected: {who}"));
            }
            app.gmail.status = Some(v);
            Task::none()
        }
        Err(e) => {
            app.toast(Tone::Warn, e.message);
            if acted { refresh(app) } else { Task::none() }
        }
    }
}
