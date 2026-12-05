// TUNABLE PARAMETERS
/// Width of the step title column, so the descriptions line up.
pub const STEP_TITLE_W: f32 = 250.0;
/// Width of a live field's label column, and of the field itself.
pub const LABEL_W: f32 = 130.0;
pub const FIELD_W: f32 = 380.0;
/// Width of the key-limit field next to the prompt.
pub const CAP_W: f32 = 80.0;
/// Space between the cards.
pub const CARD_GAP: f32 = 14.0;
/// Who-sees-what panel: height of each party's JSON box (it scrolls beyond that).
pub const VIEW_BOX_H: f32 = 260.0;
/// The OpenRouter host that needs no extra root CA (any other host is a mock with its own certificate).
const REAL_OPENROUTER: &str = "openrouter.ai";

// Cloud key page (cloudkey.rs): a secondary demo of unlinkable OpenRouter keys. One centred column:
// what it is and what leaves the device, the mode switch, then either the mock run (prompt, button, stepper,
// reply) or this laptop's part of a live three-device group (secrets, setup checklist, minter, use).

use iced::widget::{column, container, pick_list, row, text, text_input};
use iced::{Alignment, Length, Padding};

use crate::app::{App, Message};
use crate::cloudkey::{Choice, CloudKey, Field, KeySource, Kind, Mode, Msg, RelayMode, Slot, State, Step, Svc, MINTER_PORT};
use crate::model;
use serde_json::Value;
use crate::theme::{self, Pal, MONO, SIZE_M, SIZE_S, SIZE_XS, UI_SEMIBOLD};
use crate::view::{centered, intro};
use crate::icons::Icon;
use crate::view::private::card;
use crate::widget::{El, action, chip, dot, ic, icon, mono_block, pane, sized, spinner};

const INTRO: &str = "Demo: a group shares one OpenRouter account; 2 of 3 minters issue keys no one can tie to a member.";
const OFF_DEVICE: &str = "Prompts with this key leave this computer, redacted by the local model first.";

pub fn view(app: &App) -> El<'_> {
    pane(app.pal, centered(app, "cloudkey", move || body(app)), true)
}

fn body(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let mut col = column![column![intro(p, "Cloud key", INTRO), notice(p), modes(p, ck)].spacing(14)].spacing(CARD_GAP);
    if let Some(miss) = ck.missing.as_ref().filter(|m| !m.is_empty()) {
        col = col.push(missing(p, ck.mode, miss));
    }
    col = match ck.mode {
        Mode::Mock => col.push(mock(app)),
        Mode::Live => col.push(live(app)),
    };
    col.push(output(app)).into()
}

fn notice<'a>(p: Pal) -> El<'a> {
    container(row![icon(ic::WARN, SIZE_S, p.warn), text(OFF_DEVICE).size(SIZE_S).color(p.text)].spacing(10).align_y(Alignment::Center))
        .padding(Padding::from([8, 12]))
        .width(Length::Fill)
        .style(move |_| theme::card_tone(p, p.warn))
        .into()
}

fn modes<'a>(p: Pal, ck: &CloudKey) -> El<'a> {
    let tab = |label: &str, m: Mode| -> El<'a> {
        let on = ck.mode == m;
        sized(text(label.to_owned()).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S)
            .on_press_maybe((!ck.running()).then_some(Message::CloudKey(Msg::Mode(m))))
            .style(theme::tab(p, on))
            .into()
    };
    row![tab("mock · this computer", Mode::Mock), tab("live · 3 devices", Mode::Live)].spacing(4).into()
}

/// The error line (when no step already shows it) and the children's own output.
fn output(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let (error, steps) = match ck.mode {
        Mode::Mock => (ck.error.as_ref(), &ck.steps[..]),
        Mode::Live => (ck.live.error.as_ref(), if ck.has(Kind::Use) || !ck.live.use_steps.is_empty() { &ck.live.use_steps[..] } else { &ck.live.setup[..] }),
    };
    let mut col = column![].spacing(12);
    let shown = |e: &String| !steps.iter().any(|s| s.state == State::Failed && &s.result == e);
    if let Some(e) = error.filter(|e| shown(e)) {
        col = col.push(row![icon(ic::WARN, SIZE_S, p.danger), text(model::safe(e)).size(SIZE_S).color(p.danger)].spacing(8));
    }
    if !ck.log.is_empty() {
        let toggle = sized(text(if ck.show_log { "hide output" } else { "show output" }).size(SIZE_XS), theme::BTN_H_XS, theme::BTN_PX_XS).on_press(Message::CloudKey(Msg::ToggleLog)).style(theme::ghost(p));
        let mut out = column![toggle].spacing(6);
        if ck.show_log {
            out = out.push(mono_block(p, &ck.log.join("\n")));
        }
        col = col.push(out);
    }
    col.into()
}

fn missing<'a>(p: Pal, mode: Mode, miss: &'a [crate::cloudkey::Missing]) -> El<'a> {
    let _ = mode;
    let mut list = column![].spacing(6);
    for m in miss {
        list = list.push(row![text(m.what.clone()).size(SIZE_S).width(220), text(m.fix.clone()).size(SIZE_XS).font(MONO).color(p.faint)].spacing(12).align_y(Alignment::Center));
    }
    let again = sized(text("check again").size(SIZE_XS), theme::BTN_H_XS, theme::BTN_PX_XS).on_press(Message::CloudKey(Msg::Check)).style(theme::ghost(p));
    card(p, Icon::Alert, "Not ready", Some(again.into()), list)
}

// --- mock ---

fn mock(app: &App) -> El<'_> {
    let ck = &app.cloud;
    let p = app.ink();
    let mut col = column![card(p, Icon::Sparkles, "Mock run", Some(chip(p, "offline", p.ok)), controls(app))].spacing(CARD_GAP);
    if ck.touched() {
        col = col.push(card(p, Icon::Clock, "Steps", None, stepper(app, &ck.steps, ck.reply.as_deref())));
    }
    col.into()
}

fn controls(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let can = ck.can_run();
    let prompt = text_input("prompt (optional)", &ck.prompt)
        .on_input(|v| Message::CloudKey(Msg::Prompt(v)))
        .on_submit_maybe(can.then_some(Message::CloudKey(Msg::Run)))
        .size(SIZE_M)
        .padding(theme::INPUT_PAD)
        .width(Length::Fill)
        .style(theme::input(p));
    let button = if ck.has(Kind::Mock) {
        action("stop", Some(Message::CloudKey(Msg::Stop)), theme::secondary(p))
    } else {
        action(if ck.touched() { "run again" } else { "run mock demo" }, can.then_some(Message::CloudKey(Msg::Run)), theme::primary(p))
    };
    let mut r = row![prompt, button].spacing(8).align_y(Alignment::Center);
    let elapsed = match (ck.started, ck.finished) {
        (Some(_), Some(d)) => Some(d),
        (Some(t), None) if ck.has(Kind::Mock) => Some(t.elapsed()),
        _ => None,
    };
    if let Some(d) = elapsed {
        r = r.push(text(format!("{}s", d.as_secs())).size(SIZE_S).color(p.faint));
    }
    let note = "Local chain, mock OpenRouter and minters. No network.";
    column![r, text(note).size(SIZE_XS).color(p.faint)].spacing(8).into()
}

fn stepper<'a>(app: &'a App, steps: &'a [Step], reply_text: Option<&'a str>) -> El<'a> {
    let p = app.ink();
    let ck = &app.cloud;
    let t = app.now.saturating_duration_since(ck.started.unwrap_or(app.now)).as_secs_f32();
    let mut col = column![].spacing(10);
    for s in steps {
        col = col.push(step_row(p, s, t));
        if s.id == "ask" {
            if let Some(r) = reply_text {
                col = col.push(reply(p, r));
            }
        }
    }
    col.into()
}

fn step_row<'a>(p: Pal, s: &'a Step, t: f32) -> El<'a> {
    let (mark, c) = match s.state {
        State::Waiting => ('·', p.faint),
        State::Running => (spinner(t), p.accent),
        State::Done => (ic::CHECK, p.ok),
        State::Failed => (ic::BLOCK, p.danger),
    };
    let title_c = if s.state == State::Waiting { p.faint } else { p.text };
    let mut detail = column![].spacing(2);
    if !s.what.is_empty() && s.state != State::Waiting {
        detail = detail.push(text(s.what.clone()).size(SIZE_S).color(p.muted));
    }
    if !s.result.is_empty() {
        let rc = if s.state == State::Failed { p.danger } else { p.faint };
        detail = detail.push(text(model::safe(&s.result)).size(SIZE_XS).font(MONO).color(rc));
    }
    row![
        container(icon(mark, SIZE_M, c)).width(18),
        text(s.title).size(SIZE_M).color(title_c).width(STEP_TITLE_W),
        detail.width(Length::Fill),
    ]
    .spacing(8)
    .align_y(Alignment::Start)
    .into()
}

fn reply<'a>(p: Pal, r: &'a str) -> El<'a> {
    container(column![text("reply").size(SIZE_XS).color(p.faint), text(model::safe(r)).size(SIZE_M).font(UI_SEMIBOLD).color(p.text)].spacing(4))
        .padding(Padding { top: 8.0, right: 12.0, bottom: 8.0, left: 12.0 })
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
}

// --- live ---

fn live(app: &App) -> El<'_> {
    let ck = &app.cloud;
    let l = &ck.live;
    let mut col = column![secrets(app)].spacing(CARD_GAP);
    if !l.info.joined {
        col = col.push(setup(app));
    } else {
        col = col.push(group(app)).push(minter(app)).push(use_section(app)).push(who_sees(app));
    }
    col.into()
}

/// A labelled text field. Secret fields are masked; disabled when `msg` is None.
fn field<'a>(p: Pal, label: &str, hint: &str, value: &str, f: Field, enabled: bool) -> El<'a> {
    let mut input = text_input(hint, value).size(SIZE_M).padding(theme::INPUT_PAD).width(FIELD_W).style(theme::input(p)).secure(f.secret());
    if enabled {
        input = input.on_input(move |v| Message::CloudKey(Msg::Set(f, v)));
    }
    row![text(label.to_owned()).size(SIZE_S).color(p.muted).width(LABEL_W), input].spacing(12).align_y(Alignment::Center).into()
}

fn small<'a>(p: Pal, label: &str, msg: Option<Message>) -> El<'a> {
    sized(text(label.to_owned()).size(SIZE_XS), theme::BTN_H_XS, theme::BTN_PX_XS).on_press_maybe(msg).style(theme::ghost(p)).into()
}

fn note<'a>(p: Pal, s: impl Into<String>) -> El<'a> {
    text(s.into()).size(SIZE_XS).color(p.faint).into()
}

/// Secrets this laptop needs; kept in memory only and given to the scripts in their environment.
fn secrets(app: &App) -> El<'_> {
    let p = app.ink();
    let l = &app.cloud.live;
    let mut col = column![field(p, "password", "device password", &l.password, Field::Password, true), gas_key(app), relay(app)].spacing(8);
    if let Some(e) = &l.key_error {
        col = col.push(row![text("").width(LABEL_W), text(model::safe(e)).size(SIZE_XS).color(p.danger)].spacing(12));
    }
    card(p, Icon::Key, "This device", Some(chip(p, "memory only", p.muted)), col)
}

const GAS_GUIDE: &str = "Requests are public transactions. Send them from a wallet no one can tie to you:\n\
1. A new MetaMask account, funded from a faucet, never from your main account or gas key.\n\
2. Admin: create a PC account with it (the gas account) and a wallet with ETH for its session key.\n\
3. Choose that account here, unlock it with its password, then pick the wallet.";

/// Two-way tab row with a label column.
fn tabs<'a>(p: Pal, label: &str, a: (&str, Message, bool), b: (&str, Message, bool), idle: bool) -> El<'a> {
    let tab = |(l, m, on): (&str, Message, bool)| -> El<'a> {
        sized(text(l.to_owned()).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe(idle.then_some(m)).style(theme::tab(p, on)).into()
    };
    row![text(label.to_owned()).size(SIZE_S).color(p.muted).width(LABEL_W), row![tab(a), tab(b)].spacing(4)].spacing(12).align_y(Alignment::Center).into()
}

/// A labelled dropdown of `choices`; `on` maps the chosen entry to a message.
fn chooser<'a>(p: Pal, label: &str, hint: &str, choices: Vec<Choice>, chosen: Option<&String>, on: fn(String) -> Msg, enabled: bool) -> El<'a> {
    let current = chosen.and_then(|id| choices.iter().find(|c| &c.id == id).cloned());
    let pl = pick_list(choices, current, move |c: Choice| Message::CloudKey(on(c.id)))
        .placeholder(hint.to_owned())
        .text_size(SIZE_M)
        .padding(theme::INPUT_PAD)
        .width(FIELD_W)
        .style(theme::picker(p))
        .menu_style(theme::picker_menu(p));
    let el: El<'a> = if enabled { pl.into() } else { container(text(hint.to_owned()).size(SIZE_M).color(p.faint)).width(FIELD_W).padding(theme::INPUT_PAD).into() };
    row![text(label.to_owned()).size(SIZE_S).color(p.muted).width(LABEL_W), el].spacing(12).align_y(Alignment::Center).into()
}

/// Session address and balance of a chosen wallet, with a refresh (after topping it up).
fn status_row<'a>(p: Pal, st: &Value, slot: Slot) -> El<'a> {
    let addr = model::s(st, &["session_address"]).unwrap_or("");
    let (bal, c) = match (st.get("balance_eth").and_then(Value::as_str), st.get("low").and_then(Value::as_bool)) {
        (Some(b), Some(true)) => (format!("{b} ETH · low, top it up in Admin"), p.warn),
        (Some(b), _) => (format!("{b} ETH"), p.ok),
        _ => (model::s(st, &["note"]).unwrap_or("balance not checked").to_owned(), p.faint),
    };
    row![
        text("").width(LABEL_W),
        text(crate::view::account::short(addr)).size(SIZE_XS).font(MONO).color(p.muted),
        text(model::safe(&bal)).size(SIZE_XS).color(c),
        small(p, "refresh", Some(Message::CloudKey(Msg::CheckWallet(slot))))
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .into()
}

/// The gas key: the session key of one of this account's wallets (default) or a typed key.
fn gas_key(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let l = &ck.live;
    let idle = !ck.running() && !l.key_busy;
    let m = |s| Message::CloudKey(Msg::GasSource(s));
    let head = tabs(p, "gas key", ("my wallet", m(KeySource::Wallet), l.gas_source == KeySource::Wallet), ("paste key", m(KeySource::Paste), l.gas_source == KeySource::Paste), idle);
    if l.gas_source == KeySource::Paste {
        return column![head, field(p, "key", "funded Sepolia key (0x…)", &l.gas_key, Field::GasKey, true)].spacing(8).into();
    }
    let own = l.choices("own", "id");
    let hint = if l.wallets.is_none() { "log in to a wallet first" } else if own.is_empty() { "no wallet with a session key" } else { "choose a wallet" };
    let mut col = column![
        head,
        chooser(p, "wallet", hint, own, l.own_wallet.as_ref(), Msg::OwnWallet, idle && l.wallets.is_some()),
        field(p, "its password", "wallet password", &l.own_pass, Field::OwnPass, idle),
    ]
    .spacing(8);
    if let Some(st) = &l.own_status {
        col = col.push(status_row(p, st, Slot::Own));
    }
    col.push(row![text("").width(LABEL_W), note(p, "Public: it deposits for you, and setup spends ~0.05 ETH from it. Changing it later needs a new setup.")].spacing(12)).into()
}

/// Who sends the requests: a wallet of the gas account (another account, unlocked here) or a typed key.
fn relay(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let l = &ck.live;
    let idle = !ck.running() && !l.key_busy;
    let m = |r| Message::CloudKey(Msg::Relay(r));
    let head = tabs(p, "requests from", ("gas account", m(RelayMode::GasAccount), l.relay_mode == RelayMode::GasAccount), ("own key", m(RelayMode::OwnKey), l.relay_mode == RelayMode::OwnKey), idle);
    if l.relay_mode == RelayMode::OwnKey {
        return column![
            head,
            field(p, "relay key", "unlinked funded key (0x…)", &l.relay_key, Field::RelayKey, idle),
            note(p, "Fund it from a source not tied to you; requests sent from it are linked to each other."),
        ]
        .spacing(8)
        .into();
    }
    let mut col = column![head].spacing(8);
    let unlocked = l.wallets.as_ref().and_then(|w| w.get("gas_account")).filter(|a| a.is_object());
    if let Some(acct) = unlocked {
        let label = model::s(acct, &["label"]).unwrap_or("gas account").to_owned();
        col = col.push(
            row![
                text("gas account").size(SIZE_S).color(p.muted).width(LABEL_W),
                text(model::safe(&label)).size(SIZE_M).color(p.text),
                chip(p, "unlocked", p.ok),
                small(p, "lock", (!l.key_busy).then_some(Message::CloudKey(Msg::GasLock))),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        );
        let gas = l.choices("gas_wallets", "id");
        let hint = if gas.is_empty() { "this account has no wallet with a session key" } else { "choose its wallet" };
        col = col
            .push(chooser(p, "wallet", hint, gas, l.gas_wallet.as_ref(), Msg::GasWallet, idle))
            .push(field(p, "its password", "wallet password", &l.gas_wallet_pass, Field::GasWalletPass, idle));
        if let Some(st) = &l.gas_status {
            col = col.push(status_row(p, st, Slot::Gas));
        }
        return col.into();
    }
    let accounts = l.choices("accounts", "address");
    let hint = if accounts.is_empty() { "no other account on this PC" } else { "choose an account" };
    let unlock = small(p, if l.key_busy { "unlocking…" } else { "unlock" }, (idle && l.gas_acct.is_some() && !l.gas_acct_pass.is_empty()).then_some(Message::CloudKey(Msg::GasUnlock)));
    col = col
        .push(chooser(p, "gas account", hint, accounts, l.gas_acct.as_ref(), Msg::GasAccount, idle && l.wallets.is_some()))
        .push(row![field(p, "its password", "account password", &l.gas_acct_pass, Field::GasAcctPass, idle), unlock].spacing(8).align_y(Alignment::Center))
        .push(note(p, GAS_GUIDE));
    col.into()
}

/// The four parties, the key of their part in `views`, and what the panel says each one is.
const PARTIES: [(&str, &str); 4] = [
    ("chain", "Public chain"),
    ("minter", "A minter"),
    ("provider", "API provider"),
    ("you", "You (this device)"),
];

/// Who sees what of the newest key: one JSON box per party, from `device.mjs views` (the pool's public events and
/// this device's own files). The demo's point: no single box ties the key or the prompt to this member.
fn who_sees(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let l = &ck.live;
    let busy = ck.has(Kind::Views);
    let refresh = small(p, if busy { "reading…" } else { "refresh" }, (!busy && !l.password.is_empty()).then_some(Message::CloudKey(Msg::Views)));
    let mut col = column![row![
        note(p, "What each party can see of your newest key. Read from the pool's public events and this device's files."),
        iced::widget::space::horizontal(),
        refresh
    ]
    .spacing(12)
    .align_y(Alignment::Center)]
    .spacing(12);
    if let Some(e) = &l.views_error {
        col = col.push(text(model::safe(e)).size(SIZE_XS).color(p.danger));
    }
    match &l.views {
        None => col = col.push(note(p, if l.password.is_empty() { "Enter the device password, then refresh." } else { "Get a key, or press refresh." })),
        Some(v) => {
            let boxes: Vec<El<'_>> = PARTIES.iter().map(|(k, title)| party(p, title, v.get(*k))).collect();
            let mut it = boxes.into_iter();
            let (a, b, c, d) = (it.next().unwrap(), it.next().unwrap(), it.next().unwrap(), it.next().unwrap());
            col = col.push(row![a, b].spacing(CARD_GAP)).push(row![c, d].spacing(CARD_GAP));
        }
    }
    card(p, Icon::Users, "Who sees what", Some(chip(p, "privacy demo", p.muted)), col)
}

/// One party: its title, the one-line "who" from the data, and the rest as pretty JSON.
fn party<'a>(p: Pal, title: &str, part: Option<&Value>) -> El<'a> {
    let who = part.and_then(|v| v.get("who")).and_then(Value::as_str).unwrap_or("").to_owned();
    let body = match part {
        Some(Value::Object(m)) => {
            let rest: serde_json::Map<String, Value> = m.iter().filter(|(k, _)| k.as_str() != "who").map(|(k, v)| (k.clone(), v.clone())).collect();
            serde_json::to_string_pretty(&Value::Object(rest)).unwrap_or_default()
        }
        _ => "not available".into(),
    };
    let json = iced::widget::scrollable(mono_block(p, &body)).height(VIEW_BOX_H).direction(theme::thin()).style(theme::scroll(p));
    column![
        text(title.to_owned()).size(SIZE_M).font(UI_SEMIBOLD).color(p.text),
        text(model::safe(&who)).size(SIZE_XS).color(p.faint),
        json
    ]
    .spacing(6)
    .width(Length::FillPortion(1))
    .into()
}

/// One checklist line: done mark, title, and a body under it while it is the current step.
fn check_item<'a>(p: Pal, n: usize, title: &str, done: bool, current: bool, body: Option<El<'a>>) -> El<'a> {
    let (mark, c) = if done { (ic::CHECK, p.ok) } else if current { ('›', p.accent) } else { ('·', p.faint) };
    let head = row![container(icon(mark, SIZE_M, c)).width(18), text(format!("{n}. {title}")).size(SIZE_M).color(if done || current { p.text } else { p.faint })].spacing(8).align_y(Alignment::Center);
    let mut col = column![head].spacing(8);
    if let Some(b) = body {
        col = col.push(container(b).padding(Padding { top: 0.0, right: 0.0, bottom: 0.0, left: 26.0 }));
    }
    col.into()
}

const SOLO_WARNING: &str = "Test only: this PC holds every key share, so keys are not unlinkable.";

/// Three laptops, or this computer playing all three (only before this device has keys of a real group).
fn layout<'a>(p: Pal, ck: &CloudKey) -> El<'a> {
    let l = &ck.live;
    let tab = |label: &str, solo: bool| -> El<'a> {
        sized(text(label.to_owned()).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S)
            .on_press_maybe((!ck.running()).then_some(Message::CloudKey(Msg::Solo(solo))))
            .style(theme::tab(p, l.solo == solo))
            .into()
    };
    row![tab("3 laptops", false), tab("this PC plays all 3 · test", true)].spacing(4).into()
}

fn solo_setup(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let l = &ck.live;
    let busy = ck.running();
    let founded = l.info.join_dir.is_some();
    let net = |label: &str, tor: bool| -> El<'_> {
        sized(text(label.to_owned()).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S)
            .on_press_maybe((!busy && !l.info.keys).then_some(Message::CloudKey(Msg::UseTor(tor))))
            .style(theme::tab(p, l.use_tor == tor))
            .into()
    };
    let mut col = column![row![icon(ic::WARN, SIZE_S, p.warn), text(SOLO_WARNING).size(SIZE_S).color(p.warn)].spacing(8)].spacing(10);
    if !l.info.keys {
        col = col.push(layout(p, ck));
    }
    col = col.push(row![net("member over Tor", true), net("no Tor", false)].spacing(4));
    col = col.push(field(p, "Sepolia RPC", "https://…", &l.rpc_url, Field::RpcUrl, !busy && !l.info.keys));
    col = col.push(field(p, "OpenRouter host", "openrouter.ai", &l.openrouter_host, Field::OpenRouterHost, !busy && !l.info.keys));
    if mock_host(&l.openrouter_host) {
        col = col.push(field(p, "mock CA", "PEM file of the mock host", &l.extra_ca, Field::ExtraCa, !busy && !l.info.keys));
    }
    if !founded {
        col = col.push(field(p, "management key", "OpenRouter provisioning key", &l.mgmt_key, Field::MgmtKey, !busy));
    }
    let can = !busy && ck.ready() && l.has_secrets(true, false) && (founded || !l.mgmt_key.trim().is_empty());
    let label = if l.info.keys { "continue solo setup" } else { "set up solo group" };
    col = col.push(row![action(label, can.then_some(Message::CloudKey(Msg::SoloSetup)), theme::primary(p))]);
    col = col.push(note(p, "Creates 3 devices here and funds devices 1–2 with 0.01 Sepolia ETH each from the gas key."));
    if !l.setup.is_empty() {
        let head = row![text(l.setup_title).size(SIZE_S).color(p.muted), if ck.has(Kind::Setup) { small(p, "stop", Some(Message::CloudKey(Msg::Stop))) } else { text("").into() }].spacing(10).align_y(Alignment::Center);
        col = col.push(column![head, stepper(app, &l.setup, None)].spacing(8));
    }
    card(p, Icon::Shield, "Setup", Some(chip(p, "solo · test", p.warn)), col)
}

fn setup(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let l = &ck.live;
    let info = &l.info;
    let busy = ck.running();
    if info.solo || (!info.keys && l.solo) {
        return solo_setup(app);
    }
    let treasurer = if info.keys { info.index == 0 } else { l.index == 0 };

    // 1. keys and card
    let keys_body: Option<El<'_>> = if !info.keys {
        let idx = |i: u8| -> El<'_> {
            let label = if i == 0 { "device 0 · treasurer".to_owned() } else { format!("device {i}") };
            sized(text(label).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe((!busy).then_some(Message::CloudKey(Msg::Index(i)))).style(theme::tab(p, l.index == i)).into()
        };
        let net = |label: &str, tor: bool| -> El<'_> {
            sized(text(label.to_owned()).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe((!busy).then_some(Message::CloudKey(Msg::UseTor(tor)))).style(theme::tab(p, l.use_tor == tor)).into()
        };
        let mut b = column![
            row![idx(0), idx(1), idx(2)].spacing(4),
            row![net("member over Tor", true), net("no Tor", false)].spacing(4),
            field(p, "Sepolia RPC", "https://…", &l.rpc_url, Field::RpcUrl, !busy),
        ]
        .spacing(8);
        b = b.push(field(p, "LAN address", &format!("e.g. 192.168.1.20:{MINTER_PORT}"), &l.lan_addr, Field::LanAddr, !busy));
        b = b.push(field(p, "OpenRouter host", "openrouter.ai", &l.openrouter_host, Field::OpenRouterHost, !busy));
        if mock_host(&l.openrouter_host) {
            b = b.push(field(p, "mock CA", "PEM file of the mock host", &l.extra_ca, Field::ExtraCa, !busy));
        }
        let can = !busy && ck.ready() && l.has_secrets(true, false);
        b = b.push(row![action("create keys", can.then_some(Message::CloudKey(Msg::Init)), theme::primary(p))].spacing(8).align_y(Alignment::Center));
        b = b.push(note(p, "Writes device-<n>.json, the public card for device 0."));
        Some(b.into())
    } else {
        let card = info.card.clone();
        Some(
            row![
                text(format!("device {} · {}", info.index, model::safe(&info.addr))).size(SIZE_S).font(MONO).color(p.muted),
                small(p, "show card", card.map(|c| Message::CloudKey(Msg::Reveal(c)))),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .into(),
        )
    };
    let mut items = column![check_item(p, 1, "keys and device card", info.keys, !info.keys, keys_body)].spacing(16);
    if !info.keys {
        items = column![layout(p, ck), items].spacing(16);
    }

    // 2. treasurer founds the group / the others hand over their card
    let founded = info.join_dir.is_some();
    let step2: El<'_> = if treasurer {
        let body: Option<El<'_>> = if info.keys && !founded {
            let names: Vec<String> = l.cards.iter().filter_map(|c| c.file_name().map(|n| n.to_string_lossy().into_owned())).collect();
            let cards_text = if names.is_empty() { "no cards chosen".to_owned() } else { names.join(", ") };
            let can = !busy && l.cards.len() == 3 && !l.mgmt_key.trim().is_empty() && l.has_secrets(true, false);
            Some(
                column![
                    row![small(p, "choose the 3 cards", (!busy).then_some(Message::CloudKey(Msg::PickCards))), text(model::safe(&cards_text)).size(SIZE_XS).font(MONO).color(if l.cards.len() == 3 { p.muted } else { p.faint })].spacing(10).align_y(Alignment::Center),
                    field(p, "management key", "OpenRouter provisioning key", &l.mgmt_key, Field::MgmtKey, !busy),
                    row![action("found the group", can.then_some(Message::CloudKey(Msg::Found)), theme::primary(p))],
                    note(p, "Splits the key 2-of-3, deploys the pool on Sepolia and writes join-0/1/2.json. The key is not stored."),
                ]
                .spacing(8)
                .into(),
            )
        } else if let Some(dir) = info.join_dir.clone() {
            Some(
                row![note(p, "join-1/2.json go to devices 1/2; import join-0.json here."), small(p, "show join files", Some(Message::CloudKey(Msg::Reveal(dir))))]
                    .spacing(10)
                    .align_y(Alignment::Center)
                    .into(),
            )
        } else {
            None
        };
        check_item(p, 2, "found the group (collect the three cards)", founded, info.keys && !founded, body)
    } else {
        let body = info.keys.then(|| note(p, format!("Send device-{}.json to device 0; import the join-{}.json it returns.", info.index, info.index)));
        check_item(p, 2, "send this card to device 0", false, info.keys, body)
    };
    items = items.push(step2);

    // 3. import the join file
    let ready3 = info.keys && (!treasurer || founded);
    let body3 = ready3.then(|| -> El<'_> {
        column![
            row![action("import join file", (!busy && l.has_secrets(false, false)).then_some(Message::CloudKey(Msg::PickJoin)), theme::primary(p))],
        ]
        .spacing(8)
        .into()
    });
    items = items.push(check_item(p, 3, "import this device's join file", info.joined, ready3, body3));

    let mut col = column![items].spacing(16);
    if !l.setup.is_empty() {
        let head = row![text(l.setup_title).size(SIZE_S).color(p.muted), if ck.has(Kind::Setup) { small(p, "stop", Some(Message::CloudKey(Msg::Stop))) } else { text("").into() }].spacing(10).align_y(Alignment::Center);
        col = col.push(column![head, stepper(app, &l.setup, None)].spacing(8));
    }
    card(p, Icon::Shield, "Setup", Some(chip(p, "once", p.muted)), col)
}

fn tor_line(app: &App) -> El<'_> {
    let p = app.ink();
    let l = &app.cloud.live;
    svc_line(app, "Tor", &l.tor, if l.tor.state.is_empty() { "off" } else { &l.tor.detail }, p.faint)
}

fn svc_line<'a>(app: &'a App, name: &str, s: &'a Svc, detail: &str, idle: iced::Color) -> El<'a> {
    let p = app.ink();
    let c = match s.state.as_str() {
        "fail" => p.danger,
        "paired" | "minted" | "settled" | "ready" => p.ok,
        "" | "off" => idle,
        _ => p.accent,
    };
    row![dot(c), text(name.to_owned()).size(SIZE_S).color(p.text).width(60), text(model::safe(detail)).size(SIZE_S).color(p.muted)].spacing(8).align_y(Alignment::Center).into()
}

fn group(app: &App) -> El<'_> {
    let p = app.ink();
    let info = &app.cloud.live.info;
    if info.solo {
        let col = column![
            text("devices 0, 1, 2 · all on this PC").size(SIZE_M).color(p.text),
            row![text("pool").size(SIZE_S).color(p.faint).width(60), text(model::safe(&info.pool)).size(SIZE_S).font(MONO).color(p.muted), text(format!("chain {}", info.chain_id)).size(SIZE_S).color(p.faint)].spacing(10),
            row![text("minters").size(SIZE_S).color(p.faint).width(60), text(format!("127.0.0.1:{MINTER_PORT}-{}", MINTER_PORT + 2)).size(SIZE_S).font(MONO).color(p.muted)].spacing(10),
            row![icon(ic::WARN, SIZE_S, p.warn), text(SOLO_WARNING).size(SIZE_XS).color(p.warn)].spacing(8),
        ]
        .spacing(6);
        return card(p, Icon::Users, "Group", Some(chip(p, "solo · test", p.warn)), col);
    }
    let role = if info.index == 0 { format!("device {} · minter {} · treasurer", info.index, info.index) } else { format!("device {} · minter {}", info.index, info.index) };
    let net = if info.tor { "member over Tor" } else { "no Tor: OpenRouter and the RPC see this laptop's IP" };
    let col = column![
        text(role).size(SIZE_M).color(p.text),
        row![text("pool").size(SIZE_S).color(p.faint).width(60), text(model::safe(&info.pool)).size(SIZE_S).font(MONO).color(p.muted), text(format!("chain {}", info.chain_id)).size(SIZE_S).color(p.faint)].spacing(10),
        row![text("minter").size(SIZE_S).color(p.faint).width(60), text(model::safe(&info.addr)).size(SIZE_S).font(MONO).color(p.muted)].spacing(10),
        note(p, net),
    ]
    .spacing(6);
    card(p, Icon::Users, "Group", Some(chip(p, "joined", p.ok)), col)
}

fn minter(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let l = &ck.live;
    let on = ck.has(Kind::Minter);
    let button = if on {
        action("go offline", Some(Message::CloudKey(Msg::Offline)), theme::secondary(p))
    } else {
        action("go online", l.has_secrets(true, false).then_some(Message::CloudKey(Msg::Online)), theme::primary(p))
    };
    let mut col = column![row![button].spacing(8)].spacing(8);
    let detail = if l.minter.state.is_empty() { "off" } else { &l.minter.detail };
    col = col.push(svc_line(app, "minter", &l.minter, detail, p.faint));
    col = col.push(note(p, if l.info.solo { "Starts all 3 minters here." } else { "Any 2 online minters can issue a key." }));
    card(p, Icon::Coins, "Minter", None, col)
}

fn use_section(app: &App) -> El<'_> {
    let p = app.ink();
    let ck = &app.cloud;
    let l = &ck.live;
    let running = ck.has(Kind::Use);
    let can = !ck.running() && l.has_secrets(true, true);
    let prompt = text_input("request, e.g. send 0.01 eth to alice", &ck.prompt)
        .on_input(|v| Message::CloudKey(Msg::Prompt(v)))
        .on_submit_maybe(can.then_some(Message::CloudKey(Msg::Use)))
        .size(SIZE_M)
        .padding(theme::INPUT_PAD)
        .width(Length::Fill)
        .style(theme::input(p));
    let cap = text_input("0.05", &l.cap).on_input(|v| Message::CloudKey(Msg::Set(Field::Cap, v))).size(SIZE_M).padding(theme::INPUT_PAD).width(CAP_W).style(theme::input(p));
    let button = if running { action("stop", Some(Message::CloudKey(Msg::StopUse)), theme::secondary(p)) } else { action("get key and run", can.then_some(Message::CloudKey(Msg::Use)), theme::primary(p)) };
    let mut col = column![
        row![prompt, text("$").size(SIZE_S).color(p.faint), cap, button].spacing(8).align_y(Alignment::Center),
        note(p, "$ = key limit. Only the planner runs on OpenRouter; names, addresses and unmentioned contacts are masked. Payments still need your approval."),
    ]
    .spacing(8);
    if !running && !can {
        if let Some(why) = l.missing_secret() {
            col = col.push(text(format!("To run: {why}")).size(SIZE_XS).color(p.warn));
        }
    }
    if l.info.tor {
        col = col.push(tor_line(app));
    }
    if !l.use_steps.is_empty() {
        col = col.push(stepper(app, &l.use_steps, l.reply.as_deref()));
    }
    if l.ran {
        col = col.push(cloud_run(app));
    }
    card(p, Icon::Send, "Use", None, col)
}

/// The request planned with the key: the live pipeline, then the result and, for a payment, the approval card
/// (the same views as Home; approving signs with the session's PolicyWallet as any other run).
fn cloud_run(app: &App) -> El<'_> {
    let p = app.ink();
    let mut col = column![text("planner on OpenRouter").size(SIZE_XS).color(p.faint)].spacing(10);
    if let Some(live) = &app.live {
        col = col.push(crate::view::record::live(app, live));
    } else if let Some(e) = &app.run_error {
        col = col.push(text(format!("The run did not complete: {} — {}", e.code, model::safe(&e.message))).size(SIZE_S).color(p.danger));
    } else if let Some(loaded) = &app.current {
        if let Some(card) = crate::view::payment::card(app) {
            col = col.push(card);
        }
        col = col.push(crate::view::record::view(app, crate::app::Which::Run, loaded, 1.0));
    }
    col.into()
}

/// A custom OpenRouter host is a mock server with its own certificate: only then is a root CA file needed.
fn mock_host(host: &str) -> bool {
    let h = host.trim();
    !h.is_empty() && h != REAL_OPENROUTER
}
