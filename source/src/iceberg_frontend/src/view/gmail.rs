// TUNABLE PARAMETERS
/// Longest account address shown in the tray before it is shortened.
pub const EMAIL_CHARS: usize = 48;
/// Making the OAuth client file (the same steps as SETUP.md, Gmail). Shown under the line while no usable file exists.
pub const GUIDE: [&str; 5] = [
    "1. console.cloud.google.com: create a project (free), then APIs & Services → Library → enable the Gmail API.",
    "2. OAuth consent screen: External, status Testing, scope gmail.readonly only; add your Gmail address as a test user.",
    "3. Credentials → Create credentials → OAuth client ID → type Desktop app. Download the JSON.",
    "4. Click \"choose file…\" here and pick that download. It is copied into this app's data folder; keep it private.",
    "5. Click connect and allow read-only access in the browser. Searches and your token go to Google.",
];
/// Who sees what, shown in the tray: connected, and before connecting. Gmail requests go directly, not over Tor.
pub const EGRESS_LIVE: &str = "Google sees: your sign-in token, each search a request makes and which emails it opens, with this computer's IP (not over Tor).";
pub const EGRESS_CONNECT: &str = "Connecting sends Google your sign-in; afterwards each search a request makes and which emails it opens, with this computer's IP.";

// Gmail on Home: a composer switch ("gmail", lit when the planner's Gmail tools have a mailbox) that opens
// one line under the composer with the state and its actions (src/iceberg_frontend/src/gmail.rs).

use iced::widget::{column, container, row, text};
use iced::{Alignment, Length, Padding};
use serde_json::Value;

use crate::app::{App, Message};
use crate::gmail::Msg;
use crate::model;
use crate::theme::{self, SIZE_S};
use crate::widget::{El, action, chip, sized, tip};

fn m(msg: Msg) -> Message {
    Message::Gmail(msg)
}

/// The composer switch. Lit in mock or live mode; a click opens or closes the tray.
pub fn toggle(app: &App) -> El<'_> {
    let p = app.ink();
    let mode = app.gmail.mode();
    let lit = mode != "off";
    let label = if mode == "mock" { "Gmail · mock" } else { "Gmail" };
    let b = crate::view::run::tool(p, crate::icons::Icon::Mail, label.to_owned(), if lit || app.gmail.open { p.accent } else { p.muted }, app.ready().then(|| m(Msg::Open(!app.gmail.open))));
    let why = match mode {
        "live" => "read-only Gmail; email text is untrusted",
        "mock" => "sample emails",
        _ => "Gmail is off: requests that need email are refused",
    };
    tip(p, b, why, iced::widget::tooltip::Position::Bottom)
}

/// The tray: state on the left, actions on the right. None while closed.
pub fn tray(app: &App) -> Option<El<'_>> {
    if !app.gmail.open {
        return None;
    }
    let p = app.ink();
    let st = app.gmail.status.as_ref()?;
    let mode = app.gmail.mode();
    let flag = |k: &str| st.get(k).and_then(Value::as_bool) == Some(true);
    let free = !app.gmail.busy && app.ready();
    let mut line = row![text("Gmail").size(SIZE_S).font(theme::SANS_SEMIBOLD).color(p.text)].spacing(10).align_y(Alignment::Center);

    let (state, tone) = match mode {
        "live" => (
            match model::s(st, &["email"]) {
                Some(e) => format!("connected as {}", model::one_line(&model::safe(e), EMAIL_CHARS)),
                None => "connected (saved sign-in)".to_owned(),
            },
            p.ok,
        ),
        "mock" => (format!("mock: {} sample emails, nothing leaves this PC", st.get("mock_emails").and_then(Value::as_u64).unwrap_or(0)), p.accent),
        _ => ("off".to_owned(), p.muted),
    };
    line = line.push(text(state).size(SIZE_S).color(tone));

    // Why "connect" cannot work yet, if it cannot.
    let creds = model::s(st, &["credentials_path"]).unwrap_or("credentials.json");
    let blocker = match model::s(st, &["client_type"]) {
        None => Some("no OAuth client file yet".to_owned()),
        Some("web") => Some(format!("{creds} is a Web client; the app needs a Desktop app client")),
        Some("installed") => None,
        Some(_) => Some(format!("{creds} is not an OAuth client file")),
    };
    let missing = mode != "live" && blocker.is_some();
    if missing && let Some(b) = &blocker {
        line = line.push(tip(p, chip(p, b, p.warn), creds.to_owned(), iced::widget::tooltip::Position::Bottom));
    }
    line = line.push(iced::widget::space::horizontal());

    if mode == "live" {
        line = line.push(tip(
            p,
            action("disconnect", free.then(|| m(Msg::Disconnect)), theme::ghost(p)),
            "deletes the local token; also revoke at myaccount.google.com",
            iced::widget::tooltip::Position::Bottom,
        ));
    } else {
        if missing {
            line = line.push(action(if app.gmail.guide { "hide steps" } else { "how?" }, Some(m(Msg::Guide(!app.gmail.guide))), theme::ghost(p)));
            line = line.push(action("choose file…", free.then_some(m(Msg::Pick)), theme::ghost(p)));
        }
        let label = if app.gmail.connecting() { "waiting for browser…" } else { "connect" };
        line = line.push(action(label, (free && blocker.is_none() && !flag("connecting")).then(|| m(Msg::Connect)), theme::primary(p)));
    }
    let mock_on = mode == "mock";
    line = line.push(
        sized(text("mock").size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S)
            .on_press_maybe(free.then(|| m(Msg::Mock(!mock_on))))
            .style(theme::tab(p, mock_on)),
    );
    let mut body = column![line].spacing(4);
    if mode != "mock" {   // mock: the state line already says nothing leaves this PC
        body = body.push(text(if mode == "live" { EGRESS_LIVE } else { EGRESS_CONNECT }).size(SIZE_S).color(p.faint));
    }
    if missing && app.gmail.guide {
        for step in GUIDE {
            body = body.push(text(step).size(SIZE_S).color(p.muted));
        }
    }
    Some(container(body).padding(Padding::from([4, 14])).width(Length::Fill).into())
}
