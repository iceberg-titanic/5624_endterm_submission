// TUNABLE PARAMETERS
/// W11 layout (px, in the 1416 x 876 design panel): content column width and its top.
pub const COL_W: f32 = 1040.0;
pub const COL_TOP: f32 = 110.0;
/// Space between the wallets and the admin column.
pub const SPLIT_GAP: f32 = 64.0;
/// The wallet list scrolls inside the panel: room kept under it, and the height of the heading row above it.
pub const LIST_BOTTOM: f32 = 28.0;
/// Room on the list's right for its scrollbar.
pub const SCROLL_GUTTER: f32 = 10.0;
pub const LIST_HEAD_H: f32 = 32.0;
pub const HEAD_H: f32 = 34.0;
pub const HEAD_GAP: f32 = 22.0;
pub const CARD_PAD: f32 = 20.0;
pub const CARD_RADIUS: f32 = 14.0;
/// The wallet list shows at most `VISIBLE_WALLETS` rows; the rest scroll. Row height (px) and the extra height of
/// the chosen row (its password line), for sizing the list to exactly that many rows.
pub const VISIBLE_WALLETS: usize = 3;
pub const ROW_H: f32 = 116.0;
pub const ROW_OPEN_EXTRA: f32 = 52.0;
pub const ROW_GAP: f32 = 12.0;
/// Every row is the same height: its address line is as tall as the Unlock button, and a row with no figures yet
/// keeps the spend line's room.
pub const SUB_LINE_H: f32 = 30.0;
pub const SPEND_LINE_H: f32 = 16.0;
/// The admin card (right column): width and padding. The wallets take the rest of the column.
pub const ADMIN_W: f32 = 340.0;
pub const ADMIN_PAD: f32 = 22.0;
/// The backdrop: the login photo (`assets/img/login-photo.png`, 736 x 1272) cropped to cover the panel, as in the
/// photo variation of W11. Its waterline (source row) sits at `PHOTO_WATER_AT` of the panel height; the crop keeps
/// the photo's right edge (the iceberg) when the panel is narrower than the photo's shape.
pub const PHOTO_WATER_Y: f32 = 420.0;
pub const PHOTO_WATER_AT: f32 = 0.7;
/// Veil over the photo so the cards read (Noir: black at this opacity; Ice Ivory: its page shade).
pub const PHOTO_VEIL_DARK: f32 = 0.62;
pub const PHOTO_VEIL_LIGHT: f32 = 0.72;
/// A darker band under the header row (top of the panel, px) for the title and the status chip.
pub const PHOTO_TOP_SHADE_H: f32 = 220.0;
pub const PHOTO_TOP_SHADE_A: f32 = 0.35;
/// The loader dial's ring angles at rest (Figma: -70° / +50°).
pub const DIAL_OUTER_DEG: f32 = -70.0;
pub const DIAL_INNER_DEG: f32 = 50.0;
/// Opacity of a spend bar's empty track (of the text colour).
pub const BAR_TRACK_A: f32 = 0.13;
/// Card and row fills (dark / Ice Ivory). Rows: the selected wallet gets `p.btn` and the blue edge.
pub const CARD_BG_DARK: Color = Color { r: 12.0 / 255.0, g: 16.0 / 255.0, b: 20.0 / 255.0, a: 0.86 };
pub const CARD_BG_LIGHT: Color = Color { r: 1.0, g: 1.0, b: 1.0, a: 0.9 };
pub const WELL_DARK: Color = iced::color!(0x07090e);
pub const WELL_LIGHT: Color = Color::WHITE;
pub const OWNER_PILL: Color = Color { r: 173.0 / 255.0, g: 188.0 / 255.0, b: 194.0 / 255.0, a: 0.12 };
pub const OK_PILL: Color = Color { r: 52.0 / 255.0, g: 168.0 / 255.0, b: 102.0 / 255.0, a: 0.12 };
pub const PASSWORD_EDGE: Color = Color { r: 19.0 / 255.0, g: 143.0 / 255.0, b: 226.0 / 255.0, a: 0.5 };
/// A wallet row's spend bar, and the inline Log In button's width.
pub const BAR_W: f32 = 120.0;
pub const BAR_H: f32 = 4.0;
pub const LOGIN_BTN_W: f32 = 110.0;
pub const BTN_H: f32 = 34.0;
pub const FIELD_H: f32 = 38.0;
/// W11.1, the loading screen while a password is checked: shown at least this long so it never just flickers.
pub const LOADER_MIN_MS: u64 = 900;
/// After a sent payment: the "Payment sent" line under the dial (size, and its distance from the bottom as a share of
/// the panel's height).
pub const SENT_LOADER_TITLE: f32 = 34.0;
pub const SENT_LOADER_BOTTOM: f32 = 0.08;
/// Dial size as a share of the panel height (Figma: 791 of 876), and its ring speeds in degrees per second.
pub const LOADER_SCALE: f32 = 0.9;
pub const LOADER_OUTER_DEG_S: f32 = 38.0;
pub const LOADER_INNER_DEG_S: f32 = -62.0;
/// Entrance from the log-in screen: the photo widens over the panel (`SURGE_MS`), then the dial fades in, growing
/// from `LOADER_GROW` of its size (`REVEAL_MS`). Exit: the dial glides to its place on W11 (`OUTRO_MS`).
pub const SURGE_MS: u64 = 650;
pub const REVEAL_MS: u64 = 550;
pub const OUTRO_MS: u64 = 900;
pub const LOADER_GROW: f32 = 0.9;
/// Seconds the rings take to reach full speed (a soft start instead of a jump).
pub const LOADER_SPINUP_S: f32 = 0.6;
/// The halo breathes between `1 - LOADER_PULSE` and 1, once every `LOADER_PULSE_S` seconds.
pub const LOADER_PULSE: f32 = 0.35;
pub const LOADER_PULSE_S: f32 = 1.8;
/// The way back to W9 (Switch Account, log out): it starts on the account home's own photo and veil; the camera pans
/// up to the iceberg (`BACK_DARK` of the time), then the photo narrows to its place while the form fades in. The veil
/// lifts over the whole way.
pub const BACK_MS: u64 = 1100;
pub const BACK_DARK: f32 = 0.3;
/// Share of the way back after which the W9 form starts fading in.
pub const BACK_FORM_AT: f32 = 0.55;
/// The launch screen while Tor connects: the dial at this share of the loader's size, the progress bar's width, and the
/// words' distance from the bottom (share of the panel height).
pub const TOR_DIAL_SCALE: f32 = 0.6;
pub const TOR_BAR_W: f32 = 260.0;
pub const TOR_WORDS_BOTTOM: f32 = 0.1;

// W11 (account home: be the admin, or open one session with its password) and W11.1 (the dial turning while a
// password is checked). Both full-bleed on the login panel, like W9/W10.

use iced::widget::{button, column, container, row, space, stack, text, text_input};
use iced::{Alignment, Border, Color, Length, Padding};
use serde_json::Value;
use std::time::Instant;

use crate::app::{App, Message};
use crate::auth::Msg;
use crate::icons::{self, Icon};
use crate::model;
use crate::payment::Msg as PMsg;
use crate::phone::{Kind, Msg as Ph};
use crate::theme::{Pal, UI_SEMIBOLD};
use crate::view::auth_ui::{self, brand, field_edge, page, solid, status_chip, top_right};
use crate::widget::{El, dot};

/// W11.
pub fn home<'a>(app: &'a App, addr: &'a str, label: &'a str) -> El<'a> {
    iced::widget::responsive(move |size| home_at(app, addr, label, size)).into()
}

/// W11 in a panel of `size`, over the photo. Wallets on the left (what each holds and spent today; the chosen one
/// opens its password in place), the admin on the right, and under it today's spending and the phone unlock's time
/// left.
fn home_at<'a>(app: &'a App, addr: &'a str, label: &'a str, size: iced::Size) -> El<'a> {
    let p = app.ink();
    let rise = (1.0 - app.entrance()) * crate::widget::ENTER_RISE;
    let dy = ((size.height - auth_ui::DESIGN_H) / 2.0).max(0.0);
    let x0 = ((size.width - COL_W) / 2.0).max(16.0);
    let g = gauge(app);
    let back = home_photo(app.pal, size);
    let list_h = (size.height - (COL_TOP + dy + HEAD_H + HEAD_GAP + LIST_HEAD_H) - LIST_BOTTOM).max(120.0);
    let chip = container(text(short(addr)).size(12).font(crate::theme::MONO).color(p.muted))
        .padding(Padding::from([4, 10]))
        .style(move |_| container::Style { background: Some(p.a(OWNER_PILL).into()), border: Border { radius: 10.0.into(), ..Border::default() }, ..container::Style::default() });
    let head = row![
        text(format!("Account · {}", model::safe(label))).size(26).color(p.text),
        chip,
        space::horizontal(),
        button(text("Switch Account").size(13).color(p.muted))
            .padding(0)
            .on_press_maybe((app.ready() && !app.auth.busy).then_some(Message::Auth(Msg::AccountLogout)))
            .style(crate::theme::ghost(p)),
    ]
    .spacing(14)
    .align_y(Alignment::Center);
    let right = column![admin_card(app, p), legend(p, g)].spacing(16).width(ADMIN_W);
    let body = row![container(wallets(app, p, list_h)).width(Length::Fill), right].spacing(SPLIT_GAP).align_y(Alignment::Start);
    let col = column![container(head).height(HEAD_H).center_y(HEAD_H), body].spacing(HEAD_GAP).width(COL_W);
    let fg = container(col).padding(Padding { left: x0, top: COL_TOP + dy + rise, bottom: 40.0, ..Padding::ZERO });
    let corner = stack![
        container(brand(app.pal, 26.0, 14.0, 15.5, UI_SEMIBOLD)).padding(Padding { left: 19.0, top: 14.0, ..Padding::ZERO }),
        top_right(app.pal, status_chip(app.pal, app.pal.ok, format!("Account · {}", model::safe(label)))),
    ]
    .width(Length::Fill);
    page(back, fg.into(), corner.into())
}

/// First source row of the home's crop when the crop is `ch` source rows tall (the waterline at `PHOTO_WATER_AT`).
fn photo_y0(ch: f32) -> f32 {
    (PHOTO_WATER_Y - PHOTO_WATER_AT * ch).clamp(0.0, auth_ui::PHOTO_SRC_H_FULL as f32 - ch)
}

/// The home's framing as `auth_ui::backdrop_open`'s `depth` (fully open, both crop the full source width), so the way
/// back to W9 starts on exactly the picture the home showed.
pub fn home_photo_depth(size: iced::Size) -> f32 {
    let ch = (auth_ui::PHOTO_SRC_W as f32 * size.height.max(1.0) / size.width.max(1.0)).min(auth_ui::PHOTO_SRC_H_FULL as f32);
    photo_y0(ch) / auth_ui::PHOTO_CLIFF_Y as f32
}

/// What to lay over the open backdrop (its own wash already darkens or lightens the photo) to match the home's veil.
pub fn home_veil_over_backdrop(p: Pal) -> Color {
    // remaining photo light: backdrop (1 - wash) * (1 - extra) = home (1 - veil)
    let (veil, wash, c) = if p.dark { (PHOTO_VEIL_DARK, 0.5, Color::BLACK) } else { (PHOTO_VEIL_LIGHT, auth_ui::WASH_LIGHT.a, auth_ui::SHADE_LIGHT) };
    Color { a: (1.0 - (1.0 - veil) / (1.0 - wash)).clamp(0.0, 1.0), ..c }
}

/// The photo covering a panel of `size`, under its veil.
fn home_photo<'a>(p: Pal, size: iced::Size) -> El<'a> {
    const SRC_W: f32 = auth_ui::PHOTO_SRC_W as f32;
    const SRC_H: f32 = auth_ui::PHOTO_SRC_H_FULL as f32;
    let (w, h) = (size.width.max(1.0), size.height.max(1.0));
    let aspect = w / h;
    let (mut cw, mut ch) = (SRC_W, SRC_W / aspect);
    if ch > SRC_H {
        ch = SRC_H;
        cw = ch * aspect;
    }
    let y0 = photo_y0(ch);
    let x0 = SRC_W - cw;
    let crop = iced::Rectangle { x: x0 as u32, y: y0 as u32, width: cw as u32, height: ch as u32 };
    let veil = if p.dark { Color { a: PHOTO_VEIL_DARK, ..Color::BLACK } } else { Color { a: PHOTO_VEIL_LIGHT, ..auth_ui::SHADE_LIGHT } };
    let shade_c = if p.dark { Color::BLACK } else { auth_ui::SHADE_LIGHT };
    let top = container(space::horizontal())
        .width(Length::Fill)
        .height(PHOTO_TOP_SHADE_H)
        .style(move |_| auth_ui::shade(std::f32::consts::PI, &[(0.0, PHOTO_TOP_SHADE_A), (1.0, 0.0)], shade_c));
    stack![icons::photo(crop, w, h), fill(veil), top].width(Length::Fill).height(Length::Fill).into()
}


/// The gauge's two readings: today's spend over the summed daily limits of the wallets that have one (None without
/// any), and the longest phone unlock's time left over a full unlock (None without phone wallets).
#[derive(Clone, Copy)]
struct Gauge {
    spent: f64,
    limit: Option<f64>,
    unlock_s: Option<u64>,
}

fn gauge(app: &App) -> Gauge {
    let (mut spent, mut limit, mut any) = (0.0, 0.0, false);
    for w in app.pay.overview.as_ref().map(|o| model::arr(o, &["wallets"])).unwrap_or(&[]) {
        spent += num(w, "spent_today_eth").unwrap_or(0.0);
        if let Some(d) = num(w, "daily_eth") {
            limit += d;
            any = true;
        }
    }
    let unlock_s = app.pay.status.as_ref().map(|s| model::arr(s, &["wallets"])).unwrap_or(&[]).iter().filter_map(|w| w.get("phone_seconds").and_then(Value::as_u64)).max();
    Gauge { spent, limit: any.then_some(limit), unlock_s }
}

fn num(v: &Value, k: &str) -> Option<f64> {
    v.get(k).and_then(|x| x.as_str().and_then(|s| s.parse().ok()).or_else(|| x.as_f64()))
}

/// "1.2046" (at most four decimals, no trailing zeros).
fn eth(x: f64) -> String {
    let s = format!("{x:.4}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "0" && x > 0.0 { "<0.0001".to_owned() } else { s.to_owned() }
}

fn hm(s: u64) -> String {
    if s >= 3600 { format!("{} h {} min", s / 3600, s % 3600 / 60) } else { format!("{} min", (s / 60).max(1)) }
}


/// Today's spending over all wallets, and the phone unlock's time left.
fn legend<'a>(p: Pal, g: Gauge) -> El<'a> {
    let line = |c: Color, k: String, v: String| {
        row![dot(c), text(k).size(12.5).color(p.muted), space::horizontal(), text(v).size(12.5).font(UI_SEMIBOLD).color(p.text)].spacing(8).align_y(Alignment::Center)
    };
    let spend = match g.limit {
        Some(l) => format!("{} of {} ETH", eth(g.spent), eth(l)),
        None if g.spent > 0.0 => format!("{} ETH", eth(g.spent)),
        None => "no limit set".to_owned(),
    };
    let unlock = match g.unlock_s {
        Some(0) => "locked".to_owned(),
        Some(s) => hm(s),
        None => "no phone wallet".to_owned(),
    };
    column![line(p.accent, "Spent today".into(), spend), line(p.ok, "Phone unlock left".into(), unlock)].spacing(8).padding(Padding::from([0, 4])).into()
}

/// "0x9F2c41…3C1a".
pub fn short(a: &str) -> String {
    if a.len() > 14 { format!("{}…{}", &a[..8], &a[a.len() - 4..]) } else { a.to_owned() }
}

fn card_box(p: Pal) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| container::Style {
        background: Some(p.a(if p.dark { CARD_BG_DARK } else { CARD_BG_LIGHT }).into()),
        border: Border { color: p.rule, width: 1.0, radius: CARD_RADIUS.into() },
        ..container::Style::default()
    }
}

fn well(p: Pal) -> Color {
    p.a(if p.dark { WELL_DARK } else { WELL_LIGHT })
}

/// A "?" that shows `tip` on hover: the notes that used to sit on the page.
fn help<'a>(p: Pal, tip: &str) -> El<'a> {
    let mark = container(text("?").size(11).font(UI_SEMIBOLD).color(p.muted)).width(18).height(18).center_x(18).center_y(18).style(move |_| container::Style {
        border: Border { color: p.border, width: 1.0, radius: 9.0.into() },
        ..container::Style::default()
    });
    let body = container(text(tip.to_owned()).size(12).color(p.muted).line_height(text::LineHeight::Absolute(18.0.into())))
        .padding(Padding::from([10, 12]))
        .max_width(300)
        .style(move |_| container::Style {
            background: Some(crate::view::auth_ui::form_bg(p).into()),
            border: Border { color: p.border, width: 1.0, radius: 10.0.into() },
            ..container::Style::default()
        });
    iced::widget::tooltip(mark, body, iced::widget::tooltip::Position::Bottom).gap(6).into()
}

/// A card's head: an icon in a small box, the title, and something on the right.
fn card_head<'a>(p: Pal, i: Icon, title: &str, right: El<'a>) -> El<'a> {
    let tile = container(icons::icon(i, 17.0, p.text)).width(38).height(38).center_x(38).center_y(38).style(move |_| container::Style {
        background: Some(p.btn.into()),
        border: Border { color: p.border, width: 1.0, radius: 9.0.into() },
        ..container::Style::default()
    });
    row![tile, text(title.to_owned()).size(17).font(UI_SEMIBOLD).color(p.text), space::horizontal(), right].spacing(12).align_y(Alignment::Center).into()
}

fn tag<'a>(p: Pal, c: Color, label: &str, bg: Color) -> El<'a> {
    container(row![dot(c), text(label.to_owned()).size(12).color(c)].spacing(6).align_y(Alignment::Center))
        .padding(Padding::from([3, 10]))
        .style(move |_| container::Style { background: Some(p.a(bg).into()), border: Border { radius: 10.0.into(), ..Border::default() }, ..container::Style::default() })
        .into()
}

/// The page's main button: light on Noir, blue on Ice Ivory.
fn primary<'a>(p: Pal, label: &str, on: Option<Message>) -> El<'a> {
    let (bg, fg) = if p.dark { (p.text, Color { a: p.ink, ..p.pane }) } else { (p.accent, Color { a: p.ink, ..Color::WHITE }) };
    wide(label, on, solid(bg, fg, 8.0, None))
}

fn secondary<'a>(p: Pal, label: &str, on: Option<Message>) -> El<'a> {
    wide(label, on, solid(p.btn, p.text, 8.0, Some(p.rule)))
}

fn wide<'a>(label: &str, on: Option<Message>, style: impl Fn(&iced::Theme, button::Status) -> button::Style + 'a) -> El<'a> {
    button(container(text(label.to_owned()).size(13.5).font(UI_SEMIBOLD)).center_x(Length::Fill).center_y(Length::Fill))
        .width(Length::Fill)
        .height(BTN_H)
        .padding(0)
        .on_press_maybe(on)
        .style(style)
        .into()
}

/// The admin login (auth.rs): MetaMask on the phone by QR code, or in this computer's browser.
fn admin_card(app: &App, p: Pal) -> El<'_> {
    let a = &app.auth;
    let free = app.ready() && !a.busy;
    let right = row![tag(p, p.muted, "owner", OWNER_PILL), help(p, ADMIN_TIP)].spacing(8).align_y(Alignment::Center);
    let mut col = column![
        card_head(p, Icon::Key, "Admin", right.into()),
        text("Wallets, limits and contacts. Sign in with MetaMask.").size(13).color(p.muted).line_height(text::LineHeight::Absolute(19.5.into())),
    ]
    .spacing(14);
    match &a.token {
        None => {
            col = col.push(primary(p, if a.busy { "Opening…" } else { "Log In With MetaMask On The Phone" }, free.then_some(Message::Auth(Msg::AdminBeginPhone))));
            col = col.push(secondary(p, "On This Computer", free.then_some(Message::Auth(Msg::AdminBegin))));
        }
        Some(_) if a.by_phone => {
            if let Some(data) = &a.qr {
                col = col.push(container(crate::phone::qr_box(data)).center_x(Length::Fill));
            }
            let line = if let Some(e) = &a.phone_network_error {
                e.as_str()
            } else if a.phone_opened {
                "The phone opened the link. Sign the message in MetaMask there."
            } else {
                "Scan with MetaMask or the camera (same trusted Wi-Fi)."
            };
            col = col.push(text(line).size(12.5).color(p.muted));
            if let Some(origin) = &a.phone_origin {
                col = col.push(text(format!("Phone connection test: {origin}/p")).size(11.5).color(p.faint));
            }
            col = col.push(secondary(p, "Cancel", Some(Message::Auth(Msg::AdminCancel))));
        }
        Some(_) => {
            col = col.push(text("Waiting for the signature in the browser…").size(12.5).color(p.muted));
            col = col.push(row![
                secondary(p, "Open The Page Again", app.ready().then_some(Message::Auth(Msg::AdminOpen))),
                secondary(p, "Cancel", Some(Message::Auth(Msg::AdminCancel))),
            ].spacing(10));
        }
    }
    container(col).padding(ADMIN_PAD).width(Length::Fill).style(card_box(p)).into()
}

const ADMIN_TIP: &str = "Sign a one-time message: no transaction, no fee. Admin cannot approve payments; those need the wallet password.";
const WALLET_TIP: &str = "Pick a wallet and enter its password. Each payment asks again. Phone wallets unlock from the phone first.";

/// The account's wallets, one row each.
fn wallets(app: &App, p: Pal, max_h: f32) -> El<'_> {
    let pay = &app.pay;
    let list = pay.status.as_ref().map(|s| model::arr(s, &["wallets"])).unwrap_or(&[]);
    let title = text(if list.is_empty() { "Wallets".to_owned() } else { format!("Wallets · {}", list.len()) }).size(14.5).font(UI_SEMIBOLD).color(p.muted);
    let mut col = column![container(row![title, help(p, WALLET_TIP)].spacing(8).align_y(Alignment::Center)).height(LIST_HEAD_H - 12.0).center_y(LIST_HEAD_H - 12.0)].spacing(12);
    if pay.status.is_none() || list.is_empty() {
        let msg = if pay.status.is_some() {
            "No wallets yet. Log in as the admin to create one."
        } else if app.ready() {
            "Loading…"
        } else {
            "The engine is not running."
        };
        col = col.push(container(text(msg).size(13).color(p.muted)).padding(CARD_PAD).width(Length::Fill).style(card_box(p)));
        return col.into();
    }
    let figures = pay.overview.as_ref().map(|o| model::arr(o, &["wallets"])).unwrap_or(&[]);
    // Many wallets scroll inside the panel instead of running off its bottom edge.
    let mut rows = column![].spacing(ROW_GAP).padding(Padding { right: SCROLL_GUTTER, ..Padding::ZERO });
    let qr = crate::phone::qr(app, Kind::Unlock);
    let has_qr = qr.is_some();
    if let Some(code) = qr {
        rows = rows.push(container(code).center_x(Length::Fill));
    }
    // Room for the first VISIBLE_WALLETS rows (the chosen one taller); a phone QR above them keeps the panel's room.
    let shown = list.len().min(VISIBLE_WALLETS);
    let open_in_view = list.iter().take(shown).any(|w| model::s(w, &["label"]).is_some_and(|l| pay.login_name.trim().eq_ignore_ascii_case(l)));
    let rows_h = shown as f32 * ROW_H + shown.saturating_sub(1) as f32 * ROW_GAP + if open_in_view { ROW_OPEN_EXTRA } else { 0.0 } + 2.0;
    let max_h = if has_qr || list.len() <= VISIBLE_WALLETS { max_h } else { rows_h.min(max_h) };
    for wl in list {
        let id = model::s(wl, &["id"]);
        let fig = figures.iter().find(|f| id.is_some() && model::s(f, &["id"]) == id);
        rows = rows.push(wallet_row(app, p, wl, fig));
    }
    let scroll = iced::widget::scrollable(rows)
        .direction(iced::widget::scrollable::Direction::Vertical(iced::widget::scrollable::Scrollbar::new().width(4).scroller_width(4)))
        .height(Length::Shrink);
    col = col.push(container(scroll).max_height(max_h));
    // Who saw the balance reads above (pw.overview; engine src/iceberg_engine/disclosure.py).
    let told = pay.overview.as_ref().map(|o| model::arr(o, &["egress"])).unwrap_or(&[]);
    if let Some(block) = crate::view::payment::egress(p, crate::view::wallet::READS_TITLE, told) {
        col = col.push(block);
    }
    col.into()
}

/// One wallet: name, lock state and balance; address and last payment; today's spend against its daily limit.
/// Clicking it chooses it, and the chosen one shows its password field and Log In in place.
fn wallet_row<'a>(app: &'a App, p: Pal, wl: &'a Value, fig: Option<&'a Value>) -> El<'a> {
    let pay = &app.pay;
    let label = model::s(wl, &["label"]).unwrap_or("?").to_owned();
    let ready = wl.get("has_contract").and_then(Value::as_bool) == Some(true);
    let chosen = ready && pay.login_name.trim().eq_ignore_ascii_case(&label);
    let phone = wl.get("phone_seconds").and_then(Value::as_u64);
    let locked = ready && phone == Some(0);
    let paused = fig.and_then(|f| f.get("paused")).and_then(Value::as_bool) == Some(true);
    let state: El = if !ready {
        tag(p, p.faint, "setting up", OWNER_PILL)
    } else if paused {
        tag(p, p.warn, "frozen", OWNER_PILL)
    } else {
        match phone {
            Some(0) => tag(p, p.muted, "locked", OWNER_PILL),
            Some(left) => tag(p, p.ok, &format!("unlocked · {}", hm(left)), OK_PILL),
            None => space::horizontal().width(0).into(),
        }
    };
    let balance: El = match fig.and_then(|f| num(f, "balance_eth")) {
        Some(b) => row![text(eth(b)).size(20).color(p.text), text("ETH").size(12).color(p.faint)].spacing(5).align_y(Alignment::End).into(),
        None if fig.is_some_and(|f| f.get("error").is_some()) || overview_failed(app) => text("balance unavailable").size(12).color(p.faint).into(),
        None if app.pay.overview.is_none() && model::s(wl, &["wallet"]).is_some() => text("reading…").size(12).color(p.faint).into(),
        None => text("").size(12).into(),
    };
    let top = row![text(model::safe(&label)).size(15).font(UI_SEMIBOLD).color(p.text), state, space::horizontal(), balance].spacing(10).align_y(Alignment::Center);
    let last = match fig.and_then(|f| f.get("last")).filter(|l| l.is_object()) {
        Some(l) => {
            let amount = model::s(l, &["amount"]).unwrap_or("a payment");
            let to = model::s(l, &["to"]).map(|t| format!(" to {}", short(t))).unwrap_or_default();
            let when = model::s(l, &["time"]).map(|t| format!(" · {}", t.get(5..).unwrap_or(t))).unwrap_or_default();
            format!("Last: {amount}{to}{when}")
        }
        None if fig.is_some() => "No payments yet".to_owned(),
        None => String::new(),
    };
    let addr = model::s(wl, &["wallet"]).map(short).unwrap_or_default();
    let mut sub = row![text(addr).size(12).font(crate::theme::MONO).color(p.faint), space::horizontal(), text(last).size(12).color(p.faint)].spacing(10).align_y(Alignment::Center);
    let mut info = column![top].spacing(8);
    if locked {
        let ph = &app.phone;
        let unlock = if ph.pairing(Kind::Unlock).is_some() && chosen {
            small(p, "Cancel", Some(Message::Phone(Ph::Cancel)))
        } else {
            let can = app.ready() && !ph.busy && ph.pairing.is_none();
            small(p, if ph.busy && chosen { "Preparing…" } else { "Unlock From Phone" }, can.then(|| Message::Phone(Ph::UnlockNamed(label.clone()))))
        };
        sub = sub.push(unlock);
    }
    info = info.push(sub.height(SUB_LINE_H));
    if fig.is_none() {
        info = info.push(space::vertical().height(SPEND_LINE_H));
    }
    if let Some(f) = fig {
        let spent = num(f, "spent_today_eth").unwrap_or(0.0);
        let (frac, words) = match num(f, "daily_eth") {
            Some(d) if d > 0.0 => ((spent / d) as f32, format!("{} of {} ETH spent today", eth(spent), eth(d))),
            _ => (0.0, if spent > 0.0 { format!("{} ETH spent today · no daily limit", eth(spent)) } else { "No daily limit set".to_owned() }),
        };
        let bar_c = if frac > 1.0 { p.warn } else { p.accent };
        info = info.push(row![bar(p, frac, bar_c), text(words).size(12).color(p.muted)].spacing(12).align_y(Alignment::Center));
    }
    let head = button(info)
        .width(Length::Fill)
        .padding(0)
        .on_press_maybe((ready && !chosen).then(|| Message::Pay(PMsg::LoginName(label.clone()))))
        .style(move |_, _| button::Style { background: None, text_color: p.text, ..button::Style::default() });
    let mut body = column![head].spacing(14);
    if chosen && !locked {
        body = body.push(password_row(app, p));
    }
    let hovered_bg = if chosen { p.btn } else { well(p) };
    let edge = if chosen { field_edge(p) } else { p.rule };
    container(body)
        .padding(Padding::from([14, 16]))
        .width(Length::Fill)
        .style(move |_| container::Style { background: Some(hovered_bg.into()), border: Border { color: edge, width: 1.0, radius: 12.0.into() }, ..container::Style::default() })
        .into()
}

/// `pw.overview` came back with an error (stored as `{"error": ...}`).
fn overview_failed(app: &App) -> bool {
    app.pay.overview.as_ref().is_some_and(|o| o.get("error").is_some())
}

/// A thin progress bar (`frac` of `BAR_W`, capped at full).
fn bar<'a>(p: Pal, frac: f32, c: Color) -> El<'a> {
    let w = BAR_W * frac.clamp(0.0, 1.0);
    let fill = container(space::horizontal()).width(w).height(BAR_H).style(move |_| container::Style { background: Some(c.into()), border: Border { radius: (BAR_H / 2.0).into(), ..Border::default() }, ..container::Style::default() });
    container(fill)
        .width(BAR_W)
        .height(BAR_H)
        .style(move |_| container::Style { background: Some(Color { a: BAR_TRACK_A, ..p.text }.into()), border: Border { radius: (BAR_H / 2.0).into(), ..Border::default() }, ..container::Style::default() })
        .into()
}

/// The chosen wallet's password and Log In, inside its row.
fn password_row(app: &App, p: Pal) -> El<'_> {
    let pay = &app.pay;
    let submit = (pay.can_login() && app.ready()).then_some(Message::Pay(PMsg::Login));
    let pad = Padding::from([((FIELD_H - 18.0) / 2.0) as u16, 14]);
    let field = text_input("Wallet password", pay.login_password())
        .secure(true)
        .on_input(|v| Message::Pay(PMsg::LoginPassword(v)))
        .on_submit_maybe(submit.clone())
        .size(13.5)
        .padding(pad)
        .style(move |_: &iced::Theme, _: text_input::Status| text_input::Style {
            background: if p.dark { well(p) } else { Color::WHITE }.into(),
            border: Border { color: p.a(PASSWORD_EDGE), width: 1.0, radius: 10.0.into() },
            icon: p.muted,
            placeholder: p.faint,
            value: p.text,
            selection: p.selection,
        });
    let go = container(primary(p, if pay.busy { "Checking…" } else { "Log In" }, submit)).width(LOGIN_BTN_W);
    row![field, go].spacing(10).align_y(Alignment::Center).into()
}

fn small<'a>(p: Pal, label: &str, on: Option<Message>) -> El<'a> {
    button(text(label.to_owned()).size(12.5).font(UI_SEMIBOLD))
        .padding(Padding::from([6, 14]))
        .on_press_maybe(on)
        .style(solid(p.btn, p.text, 8.0, Some(p.rule)))
        .into()
}

/// The loading screen is up: a password is being checked, or was, less than the minimum time ago.
pub fn loading(app: &App) -> bool {
    app.loading_since.is_some()
}

/// How long the loading screen stays at least: its entrance (the photo's surge when it starts on the log-in screen,
/// then the dial's reveal) plus `LOADER_MIN_MS` of turning.
pub fn min_ms(from_gate: bool) -> u64 {
    if from_gate { SURGE_MS + REVEAL_MS + LOADER_MIN_MS } else { REVEAL_MS + LOADER_MIN_MS }
}

fn ms_since(app: &App, from: Instant) -> f32 {
    app.now.saturating_duration_since(from).as_secs_f32() * 1000.0
}

/// The rings' angles and the halo at `now`: they start turning when the dial is revealed, after a soft spin-up.
pub fn spin(app: &App, now: Instant) -> (f32, f32, f32) {
    let Some(since) = app.loading_since else { return (DIAL_OUTER_DEG, DIAL_INNER_DEG, 1.0) };
    let lead = if app.loading_gate { SURGE_MS as f32 / 1000.0 } else { 0.0 };
    let t = (now.saturating_duration_since(since).as_secs_f32() - lead).max(0.0);
    // Angle under a speed that ramps linearly to full over the spin-up: t²/2r, then t - r/2.
    let r = LOADER_SPINUP_S.max(0.001);
    let run = if t < r { t * t / (2.0 * r) } else { t - r / 2.0 };
    let halo = 1.0 - LOADER_PULSE * 0.5 * (1.0 - (t * std::f32::consts::TAU / LOADER_PULSE_S).cos());
    (DIAL_OUTER_DEG + LOADER_OUTER_DEG_S * run, DIAL_INNER_DEG + LOADER_INNER_DEG_S * run, halo)
}

/// The loader's dial size in a panel of `size`.
fn big(size: iced::Size) -> f32 {
    (size.height * LOADER_SCALE).min(size.width * 0.95)
}

/// A fixed-size element at (x, y), cut by the panel's edges instead of shrunk to fit: iced scales a fixed-size SVG
/// down to a smaller box, but a scrollable lays its content out unbounded (its scrollbars are hidden; the layers
/// above take the wheel).
fn pinned<'a>(el: El<'a>, x: f32, y: f32, size: iced::Size, side: f32) -> El<'a> {
    use iced::widget::scrollable::{Direction, Scrollbar};
    let cut = iced::widget::scrollable(el).direction(Direction::Both { vertical: Scrollbar::hidden(), horizontal: Scrollbar::hidden() });
    let (x, y) = (x.max(0.0), y.max(0.0));
    container(container(cut).width(side.min((size.width - x).max(0.0))).height(side.min((size.height - y).max(0.0))).clip(true))
        .padding(Padding { left: x, top: y, ..Padding::ZERO })
        .into()
}


pub fn fill<'a>(c: Color) -> El<'a> {
    container(space::horizontal()).width(Length::Fill).height(Length::Fill).style(move |_| container::Style { background: Some(c.into()), ..container::Style::default() }).into()
}

/// W11.1. From the log-in screen (account password) the photo first widens over the panel while the form fades
/// (`SURGE_MS`); from W11 (a session password) that page stays under it. Then the panel darkens and the dial fades
/// in, rings turning in opposite directions, the halo breathing.
pub fn loader(app: &App) -> El<'_> {
    let p = app.pal;
    let t = app.loading_since.map_or(0.0, |s| ms_since(app, s));
    let gate = app.loading_gate;
    let surge = if gate { crate::widget::ease_out(t / SURGE_MS as f32) } else { 1.0 };
    let reveal = ease_in_out((t - if gate { SURGE_MS as f32 } else { 0.0 }) / REVEAL_MS as f32);
    let (outer, inner, halo) = spin(app, app.now);
    let label = match app.auth.account() {
        _ if app.sent_loader.is_some() => app.sent_loader.clone().unwrap_or_default(),
        Some((_, l)) if !app.pay.login_pending => format!("Account · {}", model::safe(l)),
        _ => "Checking the password…".to_owned(),
    };
    let home = app.auth.account().filter(|_| app.auth.role().is_none() && app.auth.token.is_none());
    let view = iced::widget::responsive(move |size| {
        let mut layers = stack![].width(Length::Fill).height(Length::Fill);
        if reveal < 1.0 {
            if gate {
                layers = layers.push(crate::view::login::surge(app, size, surge));
            } else if let Some((addr, label)) = home {
                layers = layers.push(home_at(app, addr, label, size));
            }
        }
        if reveal > 0.0 {
            let s = big(size) * (LOADER_GROW + (1.0 - LOADER_GROW) * reveal);
            layers = layers.push(fill(Color { a: reveal, ..p.pane }));
            layers = layers.push(container(icons::dial_at(s, outer, inner, halo, reveal)).center(Length::Fill));
            // A sent, declined or cancelled payment: say so, large, under the dial.
            if let Some((sent, what, _)) = app.sent_loader.as_ref().and(app.last_sent.as_ref()) {
                let (title, c, line) = if *sent { ("Payment sent".to_owned(), p.ok, what.clone()) } else { (what.clone(), p.text, "Nothing was sent.".to_owned()) };
                let words = column![
                    text(title).size(SENT_LOADER_TITLE).font(crate::theme::SANS_BOLD).color(Color { a: reveal, ..c }),
                    text(line).size(15.0).color(Color { a: reveal, ..p.muted }),
                ]
                .spacing(8)
                .align_x(Alignment::Center);
                layers = layers.push(container(words).center_x(Length::Fill).align_bottom(Length::Fill).padding(Padding { bottom: size.height * SENT_LOADER_BOTTOM, ..Padding::ZERO }));
            }
        }
        layers.into()
    });
    // Over a session page (a sent payment) the sidebar already shows the brand.
    let mut corner = stack![].width(Length::Fill);
    if app.sent_loader.is_none() {
        corner = corner.push(container(brand(p, 26.0, 14.0, 15.5, UI_SEMIBOLD)).padding(Padding { left: 19.0, top: 14.0, ..Padding::ZERO }));
    }
    let sent_ok = app.last_sent.as_ref().is_some_and(|(s, ..)| *s);
    let chip_c = if app.sent_loader.is_none() { p.accent } else if sent_ok { p.ok } else { p.muted };
    let corner = corner.push(top_right(p, status_chip(p, chip_c, label)));
    let mut s = stack![view].width(Length::Fill).height(Length::Fill);
    // From the log-in screen, the corner joins once the photo has taken over (W9 has no corner brand).
    if !gate || surge >= 1.0 {
        s = s.push(corner);
    }
    s.into()
}

/// The launch screen while the app's Tor client connects (`App::tor_gate`): the dial turning, Tor's own words for the
/// step, a bar for its percentage, and a way to go on without Tor (the RPC Handler then shows this computer's IP).
pub fn tor_boot(app: &App) -> El<'_> {
    let p = app.pal;
    let t = app.now.saturating_duration_since(app.born).as_secs_f32();
    let r = LOADER_SPINUP_S.max(0.001);
    let run = if t < r { t * t / (2.0 * r) } else { t - r / 2.0 };
    let (outer, inner) = (DIAL_OUTER_DEG + LOADER_OUTER_DEG_S * run, DIAL_INNER_DEG + LOADER_INNER_DEG_S * run);
    let halo = 1.0 - LOADER_PULSE * 0.5 * (1.0 - (t * std::f32::consts::TAU / LOADER_PULSE_S).cos());
    let (percent, step) = match app.tor.phase_now() {
        crate::tor::Phase::Connecting { percent, step } => (percent, step),
        _ => (100, String::new()),
    };
    let detail = if app.tor.slow() {
        format!("{} s · first start can take minutes", app.tor.waited().as_secs())
    } else {
        step
    };
    let fill_w = TOR_BAR_W * f32::from(percent) / 100.0;
    let view = iced::widget::responsive(move |size| {
        let s = big(size) * TOR_DIAL_SCALE;
        let bar = stack![
            container(space::horizontal()).width(TOR_BAR_W).height(BAR_H).style(move |_| container::Style {
                background: Some(Color { a: BAR_TRACK_A, ..p.text }.into()),
                border: Border { radius: (BAR_H / 2.0).into(), ..Border::default() },
                ..container::Style::default()
            }),
            container(space::horizontal()).width(fill_w).height(BAR_H).style(move |_| container::Style {
                background: Some(p.accent.into()),
                border: Border { radius: (BAR_H / 2.0).into(), ..Border::default() },
                ..container::Style::default()
            }),
        ];
        let words = column![
            text(format!("Connecting to Tor · {percent}%")).size(20.0).font(crate::theme::SANS_BOLD).color(p.text),
            bar,
            text(detail.clone()).size(13.0).color(p.muted),
            small(p, "Continue without Tor", Some(Message::TorSkip)),
            text("Without Tor, RPC providers see your IP.").size(12.0).color(p.muted),
        ]
        .spacing(12)
        .align_x(Alignment::Center);
        stack![
            fill(p.pane),
            container(icons::dial_at(s, outer, inner, halo, 1.0)).center(Length::Fill),
            container(words).center_x(Length::Fill).align_bottom(Length::Fill).padding(Padding { bottom: size.height * TOR_WORDS_BOTTOM, ..Padding::ZERO }),
        ]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    });
    let corner = stack![
        container(brand(p, 26.0, 14.0, 15.5, UI_SEMIBOLD)).padding(Padding { left: 19.0, top: 14.0, ..Padding::ZERO }),
        top_right(p, status_chip(p, p.accent, "Starting Tor".to_owned())),
    ]
    .width(Length::Fill);
    stack![view, corner].width(Length::Fill).height(Length::Fill).into()
}

/// After the loading screen: its dark layer and the dial fade out in place over the next screen.
/// `None` when no hand-off is running.
pub fn outro(app: &App) -> Option<El<'_>> {
    let (start, o0, i0, h0) = app.loading_out?;
    let e = ease_in_out(ms_since(app, start) / OUTRO_MS as f32);
    if e >= 1.0 {
        return None;
    }
    let p = app.pal;
    Some(
        iced::widget::responsive(move |size| {
            let b = big(size);
            let side = b * (1.0 + 0.06 * e);
            let (x, y) = ((size.width - side) / 2.0, (size.height - side) / 2.0);
            let halo = h0 + (1.0 - h0) * e;
            stack![fill(Color { a: 1.0 - e, ..p.pane }), pinned(icons::dial_at(side, o0, i0, halo, 1.0 - e), x, y, size, side)]
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
        })
        .into(),
    )
}


pub fn ease_in_out(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}
