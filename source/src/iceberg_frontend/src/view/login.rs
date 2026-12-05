// TUNABLE PARAMETERS
/// Gap between the admin card and the session card.
pub const CARD_GAP: f32 = 20.0;
/// Gap between the account row and the account list that opens under it.
pub const MENU_GAP: f32 = 8.0;
/// Admin home (Figma W13): figure tiles, the wallet table and the session login.
pub const TILE_GAP: f32 = 12.0;
pub const HOME_CARD_PAD: [f32; 2] = [14.0, 16.0];
pub const TILE_VALUE: f32 = 26.0;
pub const GREETING: f32 = 30.0;
pub const AVATAR: f32 = 24.0;
pub const BAR_W: f32 = 110.0;
pub const BAR_H: f32 = 3.0;
pub const BAR_TRACK_A: f32 = 0.2;
/// Width of the table's right column (state tag and Select).
pub const ROW_RIGHT_W: f32 = 190.0;
/// Fill and edge alpha of the chosen wallet's row (accent).
pub const CHOSEN_FILL_A: f32 = 0.06;
pub const CHOSEN_EDGE_A: f32 = 0.45;

// Login page, the only page while logged out: log in as the admin (a MetaMask signature, auth.rs: on the phone
// by QR code, or in this computer's browser) or to one
// session (a wallet's name and its session-key password, wallet::login). Nothing else is reachable until then:
// the engine refuses every other op (src/iceberg_engine/auth.py).

use iced::widget::{button, column, container, row, space, stack, text, text_input};
use iced::{Alignment, Length, Padding};

use crate::app::{App, Message, Page};
use crate::auth::{Msg, Role};
use crate::theme::{self, MONO, Pal, SIZE_L, SIZE_M, SIZE_S, UI_SEMIBOLD};
use crate::icons;
use crate::view::auth_ui::{self, HEAD_BLUE, at, backdrop, brand, engine_chip, footer, form_box, pill, solid, status_chip, top_right};
use crate::view::{centered, dive};
use crate::widget::{El, action, dot, pane, pill as tag_pill, sized};

pub fn view(app: &App) -> El<'_> {
    let p = app.pal;
    if let (Some((addr, label)), None, false) = (app.auth.account(), app.auth.role(), app.auth.token.is_some()) {
        return crate::view::account::home(app, addr, label);
    }
    if app.auth.token.is_some() && app.auth.role() != Some(Role::Admin) {
        return admin_signin(app);
    }
    if app.auth.role() == Some(Role::Admin) || app.auth.account().is_some() {
        // The signed-in screens still use the page frame (restyled below).
        return pane(p, centered(app, "login", move || body(app)), true);
    }
    surface(app)
}

fn body(app: &App) -> El<'_> {
    if app.auth.role() == Some(Role::Admin) {
        return admin_home(app);
    }
    surface(app)
}

/// The list under "Switch": every account on this computer (the chosen one ticked), then "Use another address".
fn account_menu(app: &App, p: Pal) -> El<'_> {
    use crate::icons::{Icon, icon as ico};
    let a = &app.auth;
    let row_style = move |_: &iced::Theme, s: button::Status| button::Style {
        background: matches!(s, button::Status::Hovered | button::Status::Pressed).then(|| p.a(p.btn).into()),
        text_color: p.text,
        border: iced::Border { radius: 10.0.into(), ..iced::Border::default() },
        ..button::Style::default()
    };
    let mut col = column![].spacing(2);
    for acct in a.accounts() {
        let addr = crate::model::s(acct, &["address"]).unwrap_or("").to_owned();
        let label = crate::model::safe(crate::model::s(acct, &["label"]).unwrap_or(&addr));
        let chosen = addr.eq_ignore_ascii_case(a.acct_addr.trim());
        let initial = label.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into());
        let avatar = container(text(initial).size(12.5).font(UI_SEMIBOLD).color(if chosen { p.pane } else { p.text })).width(28).height(28).center_x(28).center_y(28).style(move |_| container::Style {
            background: Some(if chosen { p.text } else { p.btn }.into()),
            border: iced::Border { color: p.border, width: if chosen { 0.0 } else { 1.0 }, radius: 14.0.into() },
            ..container::Style::default()
        });
        let tick: El<'_> = if chosen { text("✓").size(14).color(p.accent).into() } else { space::horizontal().width(0).into() };
        col = col.push(
            button(row![avatar, column![text(label).size(14).color(p.text), text(short_addr(&addr)).size(11.5).color(p.faint)].spacing(1).width(Length::Fill), tick].spacing(12).align_y(Alignment::Center))
                .width(Length::Fill)
                .padding(Padding::from([8, 10]))
                .on_press(Message::Auth(Msg::AccountAddr(addr)))
                .style(row_style),
        );
    }
    col = col.push(container(space::horizontal()).width(Length::Fill).height(1).style(move |_| container::Style { background: Some(p.rule.into()), ..container::Style::default() }));
    col = col.push(
        button(row![container(ico(Icon::Plus, 14.0, p.muted)).width(28).center_x(28), text("Use another address").size(14).color(p.muted)].spacing(12).align_y(Alignment::Center))
            .width(Length::Fill)
            .padding(Padding::from([10, 10]))
            .on_press(Message::Auth(Msg::AccountAddr(String::new())))
            .style(row_style),
    );
    let menu = container(col).padding(6).width(470).style(move |_| container::Style {
        background: Some(crate::view::auth_ui::form_bg(p).into()),
        border: iced::Border { color: p.border, width: 1.0, radius: 16.0.into() },
        ..container::Style::default()
    });
    menu.into()
}

/// W9 while the account password is checked: the photo widens over the whole panel and the form fades (`k` 0..=1).
pub fn surge(app: &App, size: iced::Size, k: f32) -> El<'_> {
    let p = app.pal;
    stack![auth_ui::backdrop_open(p, 0.0, k), gate_fg(app, size, p.fade(1.0 - k), 0.0)].width(Length::Fill).height(Length::Fill).into()
}

/// W9 (log in) above the water and W10 (create account) below it, with the dive between them (`view::dive`).
fn surface(app: &App) -> El<'_> {
    iced::widget::responsive(move |size| surface_at(app, size)).into()
}

fn surface_at(app: &App, size: iced::Size) -> El<'_> {
    let p = app.pal;
    let below = app.auth.below();
    let corner = top_right(p, engine_chip(app));
    if let Some(t0) = app.back_since.filter(|_| !below) {
        use crate::view::account::{BACK_DARK, BACK_FORM_AT, BACK_MS, ease_in_out, fill, home_photo_depth, home_veil_over_backdrop};
        // `divefreeze <t>` (devscript) holds this transition at `t` too, for screenshots.
        let t = app.dive_freeze.unwrap_or(app.now.saturating_duration_since(t0).as_secs_f32() * 1000.0 / BACK_MS as f32);
        // First the home's picture pans up to the iceberg, then the photo narrows; the home's veil lifts over the whole way
        // while W9's own shades come in, so the picture never gets brighter than either end.
        let lift = ease_in_out(t / BACK_DARK);
        let depth = home_photo_depth(size) * (1.0 - lift);
        let veil = home_veil_over_backdrop(p);
        let k = 1.0 - ease_in_out((t - BACK_DARK) / (1.0 - BACK_DARK));
        // The form arrives last, once the photo has nearly reached its place.
        let form = ease_in_out((t - BACK_FORM_AT) / (1.0 - BACK_FORM_AT));
        let back = stack![auth_ui::backdrop_open(p, depth, k), fill(iced::Color { a: veil.a * (1.0 - ease_in_out(t)), ..veil }), gate_fg(app, size, p.fade(form), 0.0)];
        return stack![back.width(Length::Fill).height(Length::Fill), corner].width(Length::Fill).height(Length::Fill).into();
    }
    let Some(d) = app.dive.filter(|d| d.running(d.clock(app))) else {
        let fg = if below { create_fg(app, size, p, 0.0) } else { gate_fg(app, size, p, 0.0) };
        return auth_ui::page(backdrop(p, if below { 1.0 } else { 0.0 }), fg, corner);
    };
    let f = d.frame(d.clock(app));
    let back = stack![backdrop(p, f.depth), dive::murk(p, f.murk)].width(Length::Fill).height(Length::Fill);
    let fg: El<'_> = if f.t >= 1.0 {
        if below { create_fg(app, size, p, 0.0) } else { gate_fg(app, size, p, 0.0) }
    } else {
        // Outgoing screen under the incoming one; `lift` > 0 moves a screen up.
        let (gate_a, gate_lift, create_a, create_lift) = if d.down { (f.out_a, f.out_lift, f.in_a, -f.in_lift) } else { (f.in_a, f.in_lift, f.out_a, -f.out_lift) };
        let gate = gate_fg(app, size, p.fade(gate_a), gate_lift);
        let create = create_fg(app, size, p.fade(create_a), create_lift);
        if d.down { stack![gate, create].into() } else { stack![create, gate].into() }
    };
    auth_ui::page_over(back.into(), fg, Some(dive::bubbles(app, d)), corner)
}

/// W9: log in to an account (password) or start creating one. The design is a 1440 x 900 frame: in a bigger window the
/// column is centred vertically and its left margin grows a little, and the footer sticks to the bottom. `p` may be faded
/// and `lift` moves everything up (the dive).
fn gate_fg(app: &App, size: iced::Size, p: Pal, lift: f32) -> El<'_> {
    let (x0, dy) = auth_ui::origin(size, 79.0);
    let y = |v: f32| (v + dy - lift).max(0.0);
    use crate::icons::{Icon, icon as ico};
    let a = &app.auth;
    let free = app.ready() && !a.busy;
    let submit = (a.can_account_login() && app.ready()).then_some(Message::Auth(Msg::AccountLogin));

    let who = a.accounts().iter().find(|x| crate::model::s(x, &["address"]).is_some_and(|ad| ad.eq_ignore_ascii_case(a.acct_addr.trim())));
    let account_row: El<'_> = match who {
        Some(acct) => {
            let addr = crate::model::s(acct, &["address"]).unwrap_or("").to_owned();
            let label = crate::model::s(acct, &["label"]).unwrap_or(&addr).to_owned();
            let initial = crate::model::safe(&label).chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_else(|| "?".into());
            let avatar = container(text(initial).size(15).font(UI_SEMIBOLD).color(p.pane)).width(38).height(38).center_x(38).center_y(38).style(move |_| container::Style {
                background: Some(p.text.into()),
                border: iced::Border { radius: 19.0.into(), ..iced::Border::default() },
                ..container::Style::default()
            });
            let switch = button(row![text("Switch").size(12.5).color(p.muted), ico(Icon::ChevronDown, 14.0, p.muted)].spacing(8).align_y(Alignment::Center))
                .padding(Padding::from([6, 8]))
                .on_press(Message::Auth(Msg::AccountMenu(!a.acct_menu)))
                .style(theme::ghost(p));
            container(
                row![avatar, column![text(crate::model::safe(&label)).size(15.5).color(p.text), text(short_addr(&addr)).size(12).color(p.faint)].spacing(2).width(Length::Fill), switch]
                    .spacing(14)
                    .align_y(Alignment::Center),
            )
            .padding(Padding { left: 14.0, right: 18.0, top: 0.0, bottom: 0.0 })
            .height(66)
            .center_y(66)
            .width(Length::Fill)
            .style(form_box(p, 16.0, None))
            .into()
        }
        None => container(
            text_input("0x MetaMask address", &a.acct_addr).on_input(|v| Message::Auth(Msg::AccountAddr(v))).size(15).font(MONO).padding(0).style(theme::bare_input(p)),
        )
        .padding(Padding::from([0, 20]))
        .height(66)
        .center_y(66)
        .width(Length::Fill)
        .style(form_box(p, 16.0, None))
        .into(),
    };
    let password = container(
        row![
            ico(Icon::Lock, 17.0, p.muted),
            text_input("account password", a.acct_pass())
                .secure(true)
                .on_input(|v| Message::Auth(Msg::AccountPass(v)))
                .on_submit_maybe(submit.clone())
                .size(18)
                .padding(0)
                .style(theme::bare_input(p)),
        ]
        .spacing(14)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([0, 20]))
    .height(66)
    .center_y(66)
    .width(Length::Fill)
    .style(form_box(p, 16.0, Some(auth_ui::field_edge(p))));
    // Noir: a near-white Log In and an ice-blue Create; Ice Ivory: a blue Log In and a near-black Create.
    let (login_bg, login_fg) = if p.dark { (p.text, p.pane) } else { (p.accent, iced::Color::WHITE) };
    let (create_bg, create_fg, create_sub, create_line) = if p.dark { (p.accent, p.pane, p.pane, Some(p.border)) } else { (p.a(auth_ui::CREATE_BG_LIGHT), p.a(auth_ui::CREATE_FG_LIGHT), p.a(auth_ui::CREATE_SUB_LIGHT), None) };
    let login = button(
        container(row![text(if a.acct_login_pending { "Checking…" } else { "Log In" }).size(15).font(UI_SEMIBOLD).color(login_fg), ico(Icon::ChevronRight, 15.0, login_fg)].spacing(10).align_y(Alignment::Center))
            .center_x(Length::Fill)
            .center_y(Length::Fill),
    )
    .width(Length::Fill)
    .height(56)
    .on_press_maybe(submit)
    .style(solid(login_bg, login_fg, 14.0, None));
    let create = button(
        container(
            row![
                ico(Icon::Phone, 18.0, create_fg),
                text(if a.busy && !a.acct_login_pending { "Opening…" } else { "Create An Account" }).size(15).font(UI_SEMIBOLD).color(create_fg).width(Length::Fill),
                text("with MetaMask").size(12.5).color(create_sub),
                ico(Icon::ChevronRight, 15.0, create_fg),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
        )
        .center_y(Length::Fill),
    )
    .width(Length::Fill)
    .height(56)
    .padding(Padding::from([0, 18]))
    .on_press_maybe(free.then_some(Message::Auth(Msg::AccountCreateBegin)))
    .style(solid(create_bg, create_fg, 14.0, create_line));
    // No "new to Iceberg?" divider: the Create button says it; a wider gap separates it from logging in.
    // The account list opens in place, pushing the password down: drawn over it, the password's text would show
    // through (iced draws text after the boxes of the same layer).
    let mut top = column![account_row].spacing(MENU_GAP);
    if a.acct_menu && who.is_some() {
        top = top.push(account_menu(app, p));
    }
    let form = column![column![top, password, login].spacing(12), create].spacing(26).width(470);

    let tight = iced::Font { weight: iced::font::Weight::Normal, ..crate::theme::SANS };
    let head_blue = if p.dark { p.a(HEAD_BLUE) } else { p.accent };
    let h = size.height.max(auth_ui::DESIGN_H);
    let page = stack![
        at(x0, y(85.0), brand(p, 44.0, 22.0, 44.0, crate::theme::SANS_SEMIBOLD)),
        at(x0, y(223.0), text("You see the tip.").size(60).font(tight).color(p.text)),
        at(0.0, y(305.0), auth_ui::waterline(p, x0 + 621.0)),
        at(x0, y(317.0), text("We guard the rest.").size(60).font(tight).color(head_blue)),
        at(x0, y(419.0), form),
        at(x0, (h - 43.0 - lift).max(0.0), footer(p, "Sepolia testnet", 470.0)),
    ]
    .width(Length::Fill)
    .height(h);
    page.into()
}

fn short_addr(a: &str) -> String {
    if a.len() > 14 { format!("{}…{}", &a[..8], &a[a.len() - 4..]) } else { a.to_owned() }
}

/// W13: the admin's home after the MetaMask login. Figures across the admin's wallets, the wallet list (pick one to
/// start a session, or manage it in Admin) and the session login.
fn admin_home(app: &App) -> El<'_> {
    use crate::admin::Msg as AMsg;
    use crate::payment::Msg as PMsg;
    use serde_json::Value;
    let p = app.ink();
    let admin_addr = app.auth.status.as_ref().and_then(|s| crate::model::s(s, &["admin"])).map(short_addr).unwrap_or_else(|| "admin".to_owned());
    let name = app.auth.account().map(|(_, l)| crate::model::safe(l)).unwrap_or_else(|| "admin".to_owned());
    let profiles = app.admin.list.as_ref().map(|l| crate::model::arr(l, &["profiles"])).unwrap_or(&[]);
    // Balances and today's spend come from pw.overview (one row per wallet, by id); names from admin.list.
    let figures = |id: &str| -> Option<&Value> {
        app.pay.overview.as_ref().and_then(|o| crate::model::arr(o, &["wallets"]).iter().find(|w| crate::model::s(w, &["id"]) == Some(id)))
    };
    let num = |v: Option<&Value>, k: &str| v.and_then(|w| w.get(k)).and_then(|x| x.as_str().and_then(|s| s.parse::<f64>().ok()).or_else(|| x.as_f64()));
    let label_of = |w: &Value| crate::model::s(w, &["label"]).or_else(|| crate::model::s(w, &["id"])).unwrap_or("").to_owned();
    // The wallet in the session login's box (shown as Selected), and for the spend figure that one or else the active one.
    let typed = profiles.iter().find(|w| label_of(w).eq_ignore_ascii_case(app.pay.login_name.trim()));
    let chosen = typed.or_else(|| profiles.iter().find(|w| w.get("active").and_then(Value::as_bool) == Some(true)));

    // ---- figures
    let total: f64 = profiles.iter().filter_map(|w| num(figures(crate::model::s(w, &["id"]).unwrap_or("")), "balance_eth")).sum();
    let read_any = app.pay.overview.is_some();
    let (c_spent, c_daily, c_label) = match chosen {
        Some(w) => {
            let f = figures(crate::model::s(w, &["id"]).unwrap_or(""));
            (num(f, "spent_today_eth"), num(f, "daily_eth"), label_of(w))
        }
        None => (None, None, "—".to_owned()),
    };
    let waiting = usize::from(app.proposal.is_some()) + usize::from(app.admin.action.is_some());
    let with_contract = profiles.iter().filter(|w| w.get("wallet").is_some_and(Value::is_string)).count();
    let waiting_what = match (app.proposal.is_some(), app.admin.action.is_some()) {
        (true, true) => "rule change, owner action",
        (true, false) => "rule change",
        (false, true) => "owner action",
        _ => "nothing",
    };
    let waiting_link = if app.proposal.is_some() {
        Some(("Review in Rules →", Message::Nav(Page::Rules)))
    } else if app.admin.action.is_some() {
        Some(("Open Admin →", Message::Nav(Page::Admin)))
    } else {
        None
    };
    let tiles = row![
        stat_tile(p, "Across wallets", if read_any { fmt_eth(total) } else { "—".into() }, "ETH", None, None),
        stat_tile(
            p,
            &format!("Spent today · {c_label}"),
            c_spent.map(fmt_eth).unwrap_or_else(|| "—".into()),
            &c_daily.map(|d| format!("/ {} ETH", fmt_eth(d))).unwrap_or_default(),
            c_spent.zip(c_daily).map(|(s, d)| if d > 0.0 { (s / d) as f32 } else { 0.0 }),
            None,
        ),
        stat_tile(p, "Waiting on you", waiting.to_string(), waiting_what, None, waiting_link),
        stat_tile(p, "Wallets", profiles.len().to_string(), &format!("{with_contract} with a contract"), None, None),
    ]
    .spacing(TILE_GAP);

    // ---- wallet table
    let head = |t: &str, w: Length| text(t.to_owned()).size(SIZE_S).color(p.faint).width(w);
    let mut table = column![
        row![head("Wallet", Length::FillPortion(4)), head("Balance", Length::FillPortion(2)), head("Today", Length::FillPortion(3)), space().width(ROW_RIGHT_W)]
            .spacing(12)
            .padding(Padding::from([0, 10]))
    ]
    .spacing(8);
    if app.admin.list.is_none() {
        table = table.push(text("loading wallets…").size(SIZE_S).color(p.muted));
    } else if profiles.is_empty() {
        table = table.push(text("No wallets for this MetaMask account yet. Open Admin to create one.").size(SIZE_S).color(p.muted));
    }
    for w in profiles {
        let id = crate::model::s(w, &["id"]).unwrap_or("").to_owned();
        let label = label_of(w);
        let f = figures(&id);
        let active = w.get("active").and_then(Value::as_bool) == Some(true);
        let has_contract = w.get("wallet").is_some_and(Value::is_string);
        let frozen = w.get("frozen_offchain").and_then(Value::as_bool) == Some(true) || f.and_then(|x| x.get("paused")).and_then(Value::as_bool) == Some(true);
        let is_chosen = typed.is_some_and(|c| crate::model::s(c, &["id"]) == Some(id.as_str()));
        let initial = label.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default();
        let avatar = container(text(initial).size(SIZE_S).font(UI_SEMIBOLD).color(if is_chosen { p.pane } else { p.muted }))
            .center_x(AVATAR)
            .center_y(AVATAR)
            .style(move |_| container::Style {
                background: Some(if is_chosen { p.accent } else { p.btn }.into()),
                border: iced::Border { radius: 6.0.into(), ..iced::Border::default() },
                ..container::Style::default()
            });
        let who = row![
            avatar,
            column![
                text(crate::model::safe(&label)).size(SIZE_M).font(UI_SEMIBOLD).color(p.text),
                text(crate::model::s(w, &["wallet"]).map(short_addr).unwrap_or_else(|| "no contract".into())).size(SIZE_S).color(p.faint),
            ]
            .spacing(1),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Length::FillPortion(4));
        let balance = text(match num(f, "balance_eth") {
            Some(b) => format!("{} ETH", fmt_eth(b)),
            None if f.and_then(|x| x.get("error")).is_some() => "unreadable".into(),
            None => "—".into(),
        })
        .size(SIZE_M)
        .color(p.text)
        .width(Length::FillPortion(2));
        let (spent, daily) = (num(f, "spent_today_eth"), num(f, "daily_eth"));
        let today_line = if frozen {
            "frozen by owner".to_owned()
        } else {
            match (spent, daily) {
                (Some(s), Some(d)) => format!("{} of {}", fmt_eth(s), fmt_eth(d)),
                _ if !has_contract => "no limits".to_owned(),
                _ => "—".to_owned(),
            }
        };
        let frac = spent.zip(daily).map(|(s, d)| if d > 0.0 { (s / d) as f32 } else { 0.0 }).unwrap_or(0.0);
        let today = column![text(today_line).size(SIZE_S).color(p.muted), bar(p, frac, BAR_W)].spacing(5).width(Length::FillPortion(3));
        let mut right = row![space::horizontal()].spacing(8).align_y(Alignment::Center).width(ROW_RIGHT_W);
        if frozen {
            right = right.push(tag_pill("frozen", p.danger));
        } else if active {
            right = right.push(tag_pill("active", p.ok));
        }
        if is_chosen && has_contract {
            right = right.push(text("Selected").size(SIZE_S).color(p.accent));
        } else if has_contract {
            right = right.push(sized(text("Select").size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press(Message::Pay(PMsg::LoginName(label.clone()))).style(theme::secondary(p)));
        } else {
            right = right.push(sized(text("Set up").size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press(Message::Admin(AMsg::Select(id.clone()))).style(theme::secondary(p)));
        }
        let line = row![who, balance, today, right].spacing(12).align_y(Alignment::Center);
        table = table.push(container(line).padding(Padding::from([9, 10])).width(Length::Fill).style(move |_| container::Style {
            background: Some(if is_chosen { theme::alpha(p.accent, CHOSEN_FILL_A) } else { theme::alpha(p.btn, 0.5) }.into()),
            border: iced::Border { color: if is_chosen { theme::alpha(p.accent, CHOSEN_EDGE_A) } else { p.rule }, width: 1.0, radius: theme::RADIUS_MD.into() },
            ..container::Style::default()
        }));
    }
    let wallets_card = card(
        p,
        column![
            row![
                text("Your wallets").size(SIZE_L).font(UI_SEMIBOLD).color(p.text),
                space::horizontal(),
                action("manage in admin", Some(Message::Nav(Page::Admin)), theme::primary(p)),
            ]
            .align_y(Alignment::Center),
            table,
        ]
        .spacing(14),
    );

    // ---- session login
    let pay = &app.pay;
    let submit = (pay.can_login() && app.ready()).then_some(Message::Pay(PMsg::Login));
    let labelled = |t: &str, body: El<'static>| -> El<'static> { column![text(t.to_owned()).size(SIZE_S).color(p.faint), body].spacing(6).width(Length::Fill).into() };
    let session_card = card(
        p,
        column![
            row![
                text("Start a session").size(SIZE_L).font(UI_SEMIBOLD).color(p.text),
                space::horizontal(),
                text("Requests and payments need a session").size(SIZE_S).color(p.faint),
            ]
            .align_y(Alignment::Center),
            row![
                labelled(
                    "Wallet",
                    text_input("pick a wallet above or type its name", &pay.login_name)
                        .on_input(|v| Message::Pay(PMsg::LoginName(v)))
                        .size(SIZE_M)
                        .padding(theme::INPUT_PAD)
                        .style(theme::input(p))
                        .into()
                ),
                labelled(
                    "Session-key password",
                    text_input("its session-key password", pay.login_password())
                        .secure(true)
                        .on_input(|v| Message::Pay(PMsg::LoginPassword(v)))
                        .on_submit_maybe(submit.clone())
                        .size(SIZE_M)
                        .padding(theme::INPUT_PAD)
                        .style(theme::input(p))
                        .into()
                ),
                action(if pay.busy { "checking…" } else { "log in" }, submit, theme::primary(p)),
            ]
            .spacing(12)
            .align_y(Alignment::End),
        ]
        .spacing(14),
    );

    let head = column![
        text("ADMIN · OWNER VIEW").size(SIZE_S).font(UI_SEMIBOLD).color(p.accent),
        row![
            text(format!("Good to see you, {name}")).size(GREETING).color(p.text),
            space::horizontal(),
            action("disconnect MetaMask", (app.ready() && !app.auth.busy).then_some(Message::Auth(Msg::Logout)), theme::ghost(p)),
        ]
        .align_y(Alignment::Center),
        text(format!("Admin {admin_addr}. Your wallets:")).size(SIZE_M).color(p.muted),
    ]
    .spacing(8);
    column![head, tiles, wallets_card, session_card].spacing(CARD_GAP).into()
}

/// A W13 card: the page's card style with its padding.
fn card<'a>(p: Pal, body: impl Into<El<'a>>) -> El<'a> {
    container(body.into()).padding(Padding::from(HOME_CARD_PAD)).width(Length::Fill).style(move |_| theme::card(p)).into()
}

/// One figure tile: caption, a large value with its unit, then a bar (0..=1) or a link.
fn stat_tile<'a>(p: Pal, caption: &str, value: String, unit: &str, frac: Option<f32>, link: Option<(&str, Message)>) -> El<'a> {
    let mut col = column![
        text(caption.to_owned()).size(SIZE_S).color(p.muted),
        row![text(value).size(TILE_VALUE).color(p.text), text(unit.to_owned()).size(SIZE_S).color(p.muted)].spacing(6).align_y(Alignment::End),
    ]
    .spacing(8);
    if let Some(f) = frac {
        col = col.push(bar(p, f, Length::Fill));
    }
    if let Some((t, msg)) = link {
        col = col.push(button(text(t.to_owned()).size(SIZE_S).color(p.accent)).padding(0).on_press(msg).style(theme::ghost(p)));
    }
    container(col).padding(Padding::from(HOME_CARD_PAD)).width(Length::FillPortion(1)).style(move |_| theme::card(p)).into()
}

/// A thin progress bar, `frac` (0..=1) of it filled.
fn bar<'a>(p: Pal, frac: f32, w: impl Into<Length>) -> El<'a> {
    let filled = (frac.clamp(0.0, 1.0) * 1000.0).round() as u16;
    let seg = move |c: iced::Color| {
        move |_: &iced::Theme| container::Style { background: Some(c.into()), border: iced::Border { radius: 2.0.into(), ..iced::Border::default() }, ..container::Style::default() }
    };
    let mut r = row![].width(w).height(BAR_H);
    if filled > 0 {
        r = r.push(container(space()).width(Length::FillPortion(filled)).height(BAR_H).style(seg(p.text)));
    }
    if filled < 1000 {
        r = r.push(container(space()).width(Length::FillPortion(1000 - filled)).height(BAR_H).style(seg(theme::alpha(p.muted, BAR_TRACK_A))));
    }
    r.into()
}

/// "1.2046" (at most four decimals, no trailing zeros).
fn fmt_eth(x: f64) -> String {
    let s = format!("{x:.4}");
    let s = s.trim_end_matches('0').trim_end_matches('.');
    if s == "0" && x > 0.0 { "<0.0001".to_owned() } else { s.to_owned() }
}

/// One numbered step of the phone flow: `done` shows a tick, `active` a filled circle, otherwise an outlined one.
fn step<'a>(p: Pal, n: u8, label: &str, active: bool, done: bool) -> El<'a> {
    let (bg, edge, fg) = if active || done { (Some(p.text), iced::Color::TRANSPARENT, p.pane) } else { (Some(p.pane), p.border, p.faint) };
    let circle = container(text(if done { "✓".to_owned() } else { n.to_string() }).size(14).font(UI_SEMIBOLD).color(fg)).width(32).height(32).center_x(32).center_y(32).style(move |_| container::Style {
        background: bg.map(Into::into),
        border: iced::Border { color: edge, width: if active || done { 0.0 } else { 1.5 }, radius: 16.0.into() },
        ..container::Style::default()
    });
    row![circle, text(label.to_owned()).size(16.5).color(if active || done { p.text } else { p.faint })].spacing(14).align_y(Alignment::Center).into()
}

/// A white rounded box holding a QR code, in the dark translucent frame of the design.
fn qr_card<'a>(p: Pal, data: &'a iced::widget::qr_code::Data, outer: f32, inner: f32, radius: f32) -> El<'a> {
    let code = container(iced::widget::qr_code(data).total_size(inner - 24.0).style(move |_| iced::widget::qr_code::Style { cell: p.a(iced::Color::BLACK), background: p.a(iced::Color::WHITE) })).width(inner).height(inner).center_x(inner).center_y(inner).style(move |_| container::Style {
        background: Some(p.a(iced::Color::WHITE).into()),
        border: iced::Border { radius: 14.0.into(), ..iced::Border::default() },
        ..container::Style::default()
    });
    container(code).padding(outer).style(form_box(p, radius, None)).into()
}

/// W10: the QR code for creating an account, with the three steps. `p` and `lift` as in `gate_fg`.
fn create_fg(app: &App, size: iced::Size, p: Pal, lift: f32) -> El<'_> {
    let (x0, dy) = auth_ui::origin(size, 119.0);
    let y = |v: f32| (v + dy - lift).max(0.0);
    let a = &app.auth;
    let opened = a.acct_create_opened;
    let qr: El<'_> = match &a.acct_create_qr {
        Some(d) => qr_card(p, d, 16.0, 276.0, 26.0),
        None => container(text("Preparing the code…").size(14).color(p.muted)).width(308).height(308).center_x(308).center_y(308).style(form_box(p, 26.0, None)).into(),
    };
    let steps = column![
        row![icons_dot(p), text(if opened { "Sign and set a password on the phone…" } else { "Waiting for the phone…" }).size(18).color(p.text)].spacing(12).align_y(Alignment::Center),
        space::vertical(),
        column![step(p, 1, "Scan", !opened, opened), step(p, 2, "Sign", opened, false), step(p, 3, "Set password", false, false)].spacing(22),
        space::vertical(),
        button(text("Cancel and go back").size(14.5).color(p.muted).shaping(text::Shaping::Advanced))
            .padding(0)
            .on_press(Message::Auth(Msg::AccountCreateCancel))
            .style(theme::ghost(p)),
    ]
    .height(308)
    .padding(Padding { top: 14.0, bottom: 10.0, ..Padding::ZERO });
    let light = crate::theme::SANS;
    let h = size.height.max(auth_ui::DESIGN_H);
    stack![
        at(19.0, (14.0 - lift).max(0.0), brand(p, 26.0, 14.0, 15.5, UI_SEMIBOLD)),
        at(x0, y(151.0), text("Create your").size(76).font(light).color(p.text).line_height(iced::widget::text::LineHeight::Absolute(84.0.into()))),
        at(x0, y(235.0), text("account").size(76).font(light).color(if p.dark { p.a(HEAD_BLUE) } else { p.accent }).line_height(iced::widget::text::LineHeight::Absolute(84.0.into()))),
        at(x0, y(347.0), text("Scan with MetaMask on your phone.").size(19).color(if p.dark { p.a(iced::Color { r: 234.0 / 255.0, g: 242.0 / 255.0, b: 246.0 / 255.0, a: 0.88 }) } else { p.text })),
        at(x0, y(409.0), row![qr, container(steps).width(260)].spacing(44).align_y(Alignment::Start)),
        at(x0, (h - 43.0 - lift).max(0.0), footer(p, "Sepolia testnet · 11155111", 443.0)),
    ]
    .width(Length::Fill)
    .height(h)
    .into()
}

fn icons_dot<'a>(p: Pal) -> El<'a> {
    container(space::horizontal()).width(10).height(10).style(move |_| container::Style {
        background: Some(p.accent.into()),
        border: iced::Border { color: crate::theme::alpha(p.accent, 0.35), width: 3.0, radius: 5.0.into() },
        ..container::Style::default()
    }).into()
}

/// W12: sign in as admin. By phone: a QR code and the three-stage status; in this computer's browser: wait for the signature.
fn admin_signin(app: &App) -> El<'_> {
    let p = app.pal;
    let a = &app.auth;
    let who = a.account().map(|(_, l)| format!("Account · {}", crate::model::safe(l))).unwrap_or_else(|| "Admin sign-in".into());
    let chip = status_chip(p, p.ok, who);
    let intro_text = if a.by_phone {
        "Scan in MetaMask on your phone and sign the one-time message."
    } else {
        "Sign the one-time message in the browser's MetaMask (no transaction)."
    };
    let mut card = column![].align_x(Alignment::Center).width(Length::Fill);
    if a.by_phone {
        if let Some(d) = &a.qr {
            let code = container(iced::widget::qr_code(d).total_size(150).style(|_| iced::widget::qr_code::Style { cell: iced::Color::BLACK, background: iced::Color::WHITE }))
                .width(186)
                .height(186)
                .center_x(186)
                .center_y(186)
                .style(|_| container::Style { background: Some(iced::Color::WHITE.into()), border: iced::Border { radius: 14.0.into(), ..iced::Border::default() }, ..container::Style::default() });
            card = card.push(code).push(crate::widget::gap(16.0));
        }
    }
    let (state_c, state_t) = match (a.by_phone, a.phone_opened, &a.phone_network_error) {
        (_, _, Some(e)) => (p.danger, e.clone()),
        (true, true, _) => (p.ok, "The phone opened the link".to_owned()),
        (true, false, _) => (p.accent, "Waiting for the phone…".to_owned()),
        (false, _, _) => (p.accent, "Waiting for the signature in the browser…".to_owned()),
    };
    card = card.push(row![dot(state_c), text(state_t).size(13.5).color(p.text)].spacing(10).align_y(Alignment::Center));
    if a.by_phone {
        card = card
            .push(crate::widget::gap(14.0))
            .push(text("Scan with MetaMask or the camera, then sign. Same network.").size(12.5).color(p.muted).align_x(iced::alignment::Horizontal::Center).width(440))
            .push(crate::widget::gap(16.0))
            .push(
                row![
                    pill(if a.phone_opened { "✓ Scanned" } else { "Scan" }, if a.phone_opened { p.ok } else { p.accent }, crate::theme::alpha(if a.phone_opened { p.ok } else { p.accent }, 0.14)),
                    pill("Sign in MetaMask", if a.phone_opened { p.accent } else { p.faint }, if a.phone_opened { crate::theme::alpha(p.accent, 0.14) } else { p.btn }),
                    pill("Signed in", p.faint, p.btn),
                ]
                .spacing(6),
            );
    }
    card = card.push(crate::widget::gap(14.0));
    if !a.by_phone {
        card = card.push(
            button(container(text("Open the page again").size(13).font(UI_SEMIBOLD)).center_x(Length::Fill).center_y(Length::Fill))
                .width(Length::Fill)
                .height(34)
                .on_press_maybe(app.ready().then_some(Message::Auth(Msg::AdminOpen)))
                .style(theme::raised_btn(p)),
        )
        .push(crate::widget::gap(8.0));
    }
    card = card.push(
        button(container(text("Cancel").size(13).font(UI_SEMIBOLD)).center_x(Length::Fill).center_y(Length::Fill))
            .width(Length::Fill)
            .height(34)
            .on_press(Message::Auth(Msg::AdminCancel))
            .style(theme::raised_btn(p)),
    );
    let card = container(card).padding(Padding { top: 24.0, bottom: 20.0, left: 20.0, right: 20.0 }).width(Length::Fill).style(move |_| container::Style {
        background: Some(iced::Color { a: 0.86, ..auth_ui::form_bg(p) }.into()),
        border: iced::Border { color: p.rule, width: 1.0, radius: 14.0.into() },
        ..container::Style::default()
    });
    let content = column![
        text("Sign in as admin").size(38).color(p.text),
        crate::widget::gap(14.0),
        text(intro_text).size(13.5).color(p.muted).width(480),
        crate::widget::gap(30.0),
        card,
        crate::widget::gap(14.0),
        text("Plain HTTP on the local network: use one you trust.").size(12).color(p.faint).width(480),
    ]
    .width(501);
    stack![
        container(icons::dial(754.0)).align_right(Length::Fill).padding(Padding { top: 60.0, right: 34.0, ..Padding::ZERO }),
        container(content).center_y(Length::Fill).padding(Padding { left: 119.0, ..Padding::ZERO }),
        at(19.0, 14.0, brand(p, 26.0, 14.0, 15.5, UI_SEMIBOLD)),
        top_right(p, chip),
    ]
    .width(Length::Fill)
    .height(Length::Fill)
    .into()
}
