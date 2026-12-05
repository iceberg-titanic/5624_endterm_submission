// TUNABLE PARAMETERS
/// Card padding (vertical, horizontal), the icon tile's side and radius, and the card title size (as Admin, W8).
pub const CARD_PAD: [f32; 2] = [16.0, 18.0];
pub const TILE: f32 = 28.0;
pub const TILE_RADIUS: f32 = 8.0;
pub const TILE_ICON: f32 = 14.0;
pub const CARD_TITLE: f32 = 14.0;
pub const CARD_GAP: f32 = 14.0;
/// Width of the label column in the Receive card.
pub const KEY_W: f32 = 84.0;
/// The private address is shown in groups of this many characters (it is 131 long), so it can be read back.
pub const ADDRESS_GROUP: usize = 8;
/// Tint of the result box and the error banner (fill and edge alpha of the state's colour).
pub const RESULT_FILL_A: f32 = 0.07;
pub const RESULT_EDGE_A: f32 = 0.35;
/// Steps of "how it works" under the title.
const STEPS: [&str; 3] = ["share your address", "they pay the vault", "you withdraw here"];

// Private tab (a session): the wallet's private-vault address and "receive private payments" (private.rs).
// Two cards in the Admin (W8) style: the address a payer needs, and Receive (vault, the last check's result,
// then the password with both actions next to it).

use iced::widget::{column, container, row, space, text, text_input};
use iced::{Alignment, Length, Padding};
use serde_json::Value;

use crate::app::{App, Message};
use crate::icons::{self, Icon};
use crate::model;
use crate::private::Msg;
use crate::theme::{self, MONO, Pal, SIZE_M, SIZE_S, SIZE_XS, UI_SEMIBOLD};
use crate::view::{centered, intro};
use crate::widget::{El, action, address, chip, empty, ic, icon, pane};

const INTRO: &str = "Get paid without linking the payer to this wallet.";

pub fn view(app: &App) -> El<'_> {
    let p = app.ink();
    if app.pay.status.is_none() {
        return pane(app.pal, container(empty(p, ic::WALLET, "loading…", "")).center(Length::Fill), true);
    }
    let dock = app.private.error.clone().map(|e| banner(app.ink(), e));
    pane(app.pal, crate::view::docked(app.ink(), centered(app, "private", move || body(app)), dock, theme::CONTENT_MAX_WIDTH), true)
}

fn body(app: &App) -> El<'_> {
    let p = app.ink();
    let mut col = column![column![intro(p, "Private", INTRO), steps(p)].spacing(14)].spacing(CARD_GAP);
    col = col.push(address_card(app));
    col.push(receive_card(app)).into()
}

/// 1 → 2 → 3 in one line: the whole idea, instead of a paragraph.
fn steps<'a>(p: Pal) -> El<'a> {
    let mut r = row![].spacing(10).align_y(Alignment::Center);
    for (i, s) in STEPS.iter().enumerate() {
        if i > 0 {
            r = r.push(icons::icon(Icon::ChevronRight, SIZE_S, p.faint));
        }
        r = r.push(
            row![
                container(text(format!("{}", i + 1)).size(SIZE_XS).font(UI_SEMIBOLD).color(p.accent)).center_x(18).center_y(18).style(move |_| container::Style {
                    border: iced::Border { color: theme::alpha(p.accent, 0.5), width: 1.0, radius: 9.0.into() },
                    ..container::Style::default()
                }),
                text(*s).size(SIZE_S).color(p.muted),
            ]
            .spacing(7)
            .align_y(Alignment::Center),
        );
    }
    r.wrap().into()
}

/// The address a sender needs (their app takes it as a private contact).
fn address_card(app: &App) -> El<'_> {
    let p = app.ink();
    let pv1 = app.private.status.as_ref().and_then(|s| model::s(s, &["pv1"])).map(str::to_owned);
    let Some(a) = pv1 else {
        return card(p, Icon::Lock, "Your private address", None,
            text("Enter the password below and check once to show it.").size(SIZE_S).color(p.muted));
    };
    let shown = model::safe(&a);
    let grouped = shown.as_bytes().chunks(ADDRESS_GROUP).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join(" ");
    let boxed = container(text(grouped).size(SIZE_S).font(MONO).color(p.text).line_height(1.6).wrapping(iced::widget::text::Wrapping::Word))
        .padding(Padding::from([10, 12]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(p.btn.into()),
            border: iced::Border { color: p.border, width: 1.0, radius: theme::RADIUS_MD.into() },
            ..container::Style::default()
        });
    let body = column![boxed, row![action("copy address", Some(Message::Copy(a.clone())), theme::secondary(p))]].spacing(12).width(Length::Fill);
    card(p, Icon::Lock, "Your private address", Some(chip(p, "safe to share", p.ok)), body)
}

fn receive_card(app: &App) -> El<'_> {
    let p = app.ink();
    let pv = &app.private;
    let Some(vault) = pv.vault() else {
        return card(p, Icon::Coins, "Receive", Some(chip(p, "no vault", p.danger)),
            text("No private vault on this chain.").size(SIZE_S).color(p.danger));
    };
    let note_eth = model::s(vault, &["note_eth"]).unwrap_or("?");
    let mut col = column![
        kv(p, "vault", address(p, model::s(vault, &["address"]).unwrap_or(""), SIZE_S)),
        kv(p, "payments", text(format!("{note_eth} ETH each")).size(SIZE_S).color(p.text)),
    ]
    .spacing(8);
    if let Some(r) = &pv.result {
        col = col.push(result(app, r));
    }
    let can = pv.can_run(app);
    let password = text_input("session-key password", pv.password())
        .secure(true)
        .on_input(|v| Message::Private(Msg::Password(v)))
        .on_submit_maybe(can.then(|| Message::Private(Msg::Receive)))
        .size(SIZE_M)
        .padding(theme::INPUT_PAD)
        .width(Length::Fill)
        .style(theme::input(p));
    let found = pv.result.as_ref().and_then(|r| model::s(r, &["status"])).is_some_and(|s| s == "found" || s == "partial");
    // The next step gets the filled button: receive once something was found, otherwise look first.
    let check_msg = can.then(|| Message::Private(Msg::Check));
    let recv_msg = can.then(|| Message::Private(Msg::Receive));
    let (check, recv) = if found {
        (action("check for payments", check_msg, theme::secondary(p)), action("receive into wallet", recv_msg, theme::primary(p)))
    } else {
        (action("check for payments", check_msg, theme::primary(p)), action("receive into wallet", recv_msg, theme::secondary(p)))
    };
    col = col.push(
        row![password, check, recv]
        .spacing(8)
        .align_y(Alignment::Center),
    );
    let busy = match pv.busy {
        Some(true) => Some("checking…"),
        Some(false) => Some("withdrawing · about a minute per payment…"),
        None => None,
    };
    col = col.push(match busy {
        Some(b) => row![icons::icon(Icon::Clock, SIZE_S, p.accent), text(b).size(SIZE_S).color(p.accent)].spacing(8).align_y(Alignment::Center).into(),
        None => El::from(text("Gas for withdrawals comes from the session key.").size(SIZE_XS).color(p.faint)),
    });
    card(p, Icon::Coins, "Receive", None, col.spacing(14))
}

/// What the last check or receive found, in plain words. "Nothing for you" is a normal answer, not an error.
fn result<'a>(app: &'a App, r: &'a Value) -> El<'a> {
    let p = app.ink();
    let status = model::s(r, &["status"]).unwrap_or("");
    // totals in wei: notes from different vaults can differ in size
    let wei = |k: &str| r.get(k).and_then(Value::as_str).and_then(|w| w.parse::<u128>().ok()).map(|w| format!("{} ETH", trim(w as f64 / 1e18))).unwrap_or_else(|| "?".into());
    let n = |k: &str| r.get(k).and_then(Value::as_u64).unwrap_or(0);
    let (label, c, title, detail): (&str, iced::Color, String, String) = match status {
        "nothing" => (
            "nothing yet",
            p.muted,
            "No payments for you yet.".into(),
            "Just paid? Check again once their transaction is mined.".into(),
        ),
        "all_spent" => (
            "all received",
            p.ok,
            format!("All {} payment{} already received.", n("found"), model::plural(n("found") as usize)),
            String::new(),
        ),
        "found" => (
            "waiting for you",
            p.accent,
            format!("{} waiting ({} note{}).", wei("unspent_wei"), n("unspent"), model::plural(n("unspent") as usize)),
String::new(),
        ),
        "received" => ("received", p.ok, format!("Received {} into the wallet ({} note{}).", wei("received_wei"), n_sent(r), model::plural(n_sent(r))), String::new()),
        "partial" => (
            "partly received",
            p.warn,
            format!("Received {} ({} note{}); more is still waiting.", wei("received_wei"), n_sent(r), model::plural(n_sent(r))),
            format!("{}Receive again for the rest.", errors(r)),
        ),
        "no_gas" => ("no gas", p.warn, "The session key has no ETH for gas.".into(), "Ask the admin to top it up. The payment stays in the vault.".into()),
        "bad_password" => ("wrong password", p.warn, "Wrong password.".into(), String::new()),
        "locked" => ("locked", p.warn, model::s(r, &["reason"]).unwrap_or("Locked.").to_owned(), String::new()),
        "no_vault" => ("no vault", p.muted, "No vault on this chain.".into(), String::new()),
        _ => ("not done", p.danger, model::s(r, &["reason"]).unwrap_or("The request could not be completed.").to_owned(), "Payments stay in the vault until withdrawn.".into()),
    };
    let mut col = column![
        row![text(model::safe(&title)).size(SIZE_M).font(UI_SEMIBOLD).color(p.text), space::horizontal(), chip(p, label, c)].spacing(10).align_y(Alignment::Center)
    ]
    .spacing(6);
    if !detail.is_empty() {
        col = col.push(text(model::safe(&detail)).size(SIZE_S).color(p.muted));
    }
    for h in model::strs(r, &["sent"]) {
        col = col.push(text(format!("tx {}", model::safe(&h))).size(SIZE_XS).font(MONO).color(p.faint));
    }
    // Tinted in the state's colour: good, waiting or a problem at a glance.
    container(col)
        .padding(Padding::from([10, 12]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(theme::alpha(c, RESULT_FILL_A).into()),
            border: iced::Border { color: theme::alpha(c, RESULT_EDGE_A), width: 1.0, radius: theme::RADIUS_MD.into() },
            ..container::Style::default()
        })
        .into()
}

// ---------------------------------------------------------------- pieces (as view/admin.rs, W8)

/// A card: icon tile, title, an aside on the right, then the body.
pub(crate) fn card<'a>(p: Pal, i: Icon, title: &str, aside: Option<El<'a>>, body: impl Into<El<'a>>) -> El<'a> {
    let tile = container(icons::icon(i, TILE_ICON, p.muted)).center_x(TILE).center_y(TILE).style(move |_| container::Style {
        background: Some(p.btn.into()),
        border: iced::Border { color: p.border, width: 1.0, radius: TILE_RADIUS.into() },
        ..container::Style::default()
    });
    let mut head = row![tile, text(title.to_owned()).size(CARD_TITLE).font(UI_SEMIBOLD).color(p.text), space::horizontal()].spacing(10).align_y(Alignment::Center);
    if let Some(a) = aside {
        head = head.push(a);
    }
    container(column![head, container(body.into()).width(Length::Fill)].spacing(14))
        .padding(Padding::from(CARD_PAD))
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
}

pub(crate) fn kv<'a>(p: Pal, label: &str, value: impl Into<El<'a>>) -> El<'a> {
    row![text(label.to_owned()).size(SIZE_S).color(p.faint).width(KEY_W), value.into()].spacing(8).align_y(Alignment::Center).into()
}

/// The engine could not answer: a red line in a red-edged box above the cards.
fn banner<'a>(p: Pal, t: String) -> El<'a> {
    container(row![icon(ic::WARN, SIZE_S, p.warn), text(model::safe(&t)).size(SIZE_S).color(p.warn)].spacing(8).align_y(Alignment::Center))
        .padding(Padding::from([10, 14]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(theme::alpha(p.warn, RESULT_FILL_A).into()),
            border: iced::Border { color: theme::alpha(p.warn, RESULT_EDGE_A), width: 1.0, radius: theme::RADIUS_MD.into() },
            ..container::Style::default()
        })
        .into()
}

fn n_sent(r: &Value) -> usize {
    model::arr(r, &["sent"]).len()
}

fn errors(r: &Value) -> String {
    let e = model::strs(r, &["errors"]);
    if e.is_empty() { String::new() } else { format!("{} ", e.join("; ")) }
}

fn trim(x: f64) -> String {
    let s = format!("{x:.6}");
    s.trim_end_matches('0').trim_end_matches('.').to_owned()
}
