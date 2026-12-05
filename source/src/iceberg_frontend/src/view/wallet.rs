// TUNABLE PARAMETERS
/// Engine log lines rendered (newest last); the full buffer is still copied.
pub const LOG_VISIBLE: usize = 600;
/// Payments card column shares: recipient, amount (a swap reads "0.01 ETH → 24.95 USDC"), time.
pub const PAY_WHO_PART: u16 = 2;
pub const PAY_AMOUNT_PART: u16 = 3;
pub const PAY_TIME_PART: u16 = 2;
/// Fixed slots after them: the state pill and the copy button.
pub const PAY_STATE_W: f32 = 76.0;
pub const PAY_COPY_W: f32 = 40.0;
/// Page heading (Figma W7: 26 px), the balance figure and the limit bars.
pub const SIZE_HEAD: f32 = 26.0;
pub const SIZE_BALANCE: f32 = 46.0;
pub const METER_H: f32 = 3.0;
/// The wallet card's icon tile and a contact's initial.
pub const TILE: f32 = 32.0;
pub const AVATAR: f32 = 28.0;
/// Heading of the wallet card's "who sees these reads" lines (also on the account home).
pub const READS_TITLE: &str = "Who sees this wallet's reads";

// Wallet (a session, Figma W7): its live state from `pw.status` as a card with limit meters, its payments, its own
// address book beside them, and the security module when it reports a problem (always in debug mode).
// Address book (the admin): the admin's own book (`admin.book*`) and the security module.
// Also the session login card (shown on the Login page) and the engine log.

use iced::widget::{column, container, row, rule, scrollable, space, text, text_input};
use iced::{Alignment, Color, Length, Padding};
use serde_json::Value;

use crate::app::{App, Conn, Message};
use crate::engine;
use crate::model;
use crate::theme::{self, MONO, SANS, SIZE_L, SIZE_M, SIZE_S, SIZE_XS, UI_SEMIBOLD};
use crate::view::{centered, intro};
use crate::widget::{El, action, address, chip, copy_button, dot, empty, ic, icon, overline, pane, pill, section, stat};

pub fn view(app: &App) -> El<'_> {
    let p = app.ink();
    // The account card needs only `pw.status` (local files, fast). The engine `status` op also checks the model
    // servers and can take a while: its section fills in when it arrives instead of holding the page.
    if app.status.is_none() && app.pay.status.is_none() {
        return pane(app.pal, container(empty(p, ic::WALLET, "loading…", "")).center(Length::Fill), true);
    }
    pane(app.pal, centered(app, "wallet", move || body(app)), true)
}

fn body(app: &App) -> El<'_> {
    let p = app.ink();
    let admin = app.auth.role() == Some(crate::auth::Role::Admin);
    let head = column![
        text(if admin { "Address book" } else { "Wallet" }).size(SIZE_HEAD).font(SANS).color(p.text),
        text(if admin { ADMIN_INTRO } else { INTRO }).size(SIZE_M + 0.5).color(p.muted),
    ]
    .spacing(6);
    let mut top = column![head].spacing(18);
    top = if admin {
        top.push(address_book(app))
    } else {
        top.push(
            row![
                column![logged_in(app), payments(app)].spacing(16).width(Length::FillPortion(3)),
                container(address_book(app)).width(Length::FillPortion(2)),
            ]
            .spacing(16)
            .align_y(Alignment::Start),
        )
    };
    let Some(st) = app.status.as_ref() else {
        return top.into();
    };
    let sec = st.get("security").cloned().unwrap_or(Value::Null);
    let problems = model::strs(&sec, &["problems"]);
    // The security module's state is for debugging; a problem with it is for everyone.
    if problems.is_empty() && !app.debug {
        return top.into();
    }
    let mut sec_body = column![
        row![
            stat(p, "Status", if sec.get("ok").and_then(Value::as_bool) == Some(true) { "running" } else { "unavailable" }),
            stat(p, "Rules", sec.get("rules").map(model::show).unwrap_or_else(|| "—".into())),
            stat(p, "Engine", model::s(&sec, &["message"]).map(model::safe).unwrap_or_default()),
        ]
        .spacing(36)
    ]
    .spacing(10);
    for prob in &problems {
        sec_body = sec_body.push(row![icon(ic::WARN, SIZE_S, p.warn), text(model::safe(prob)).size(SIZE_S).color(p.warn)].spacing(8));
    }
    top.push(card(p, "Security module", Some(pill(format!("{} problem{}", problems.len(), model::plural(problems.len())), if problems.is_empty() { p.ok } else { p.warn })), sec_body)).into()
}

pub fn log(app: &App) -> El<'_> {
    let p = app.ink();
    let (state, detail) = match &app.conn {
        Conn::Starting => ("starting", String::new()),
        Conn::Ready { python } => ("ready", format!("Python {python}")),
        Conn::Failed(e) => ("failed", model::safe(e)),
        Conn::Exited(e) => ("stopped", model::safe(e)),
    };
    let exe = app.engine.as_ref().map(|e| e.exe.display().to_string()).unwrap_or_else(|| "—".into());
    let pid = app.engine.as_ref().map(|e| e.pid.to_string()).unwrap_or_else(|| "—".into());
    let home = engine::python_home().map(|h| h.display().to_string()).unwrap_or_else(|| "system PATH".into());
    let lines = column(app.logs.iter().rev().take(LOG_VISIBLE).rev().map(|l| {
        let c = if l.starts_with("[ui]") {
            p.accent
        } else if l.contains("Error") || l.contains("Traceback") || l.contains("error") {
            p.danger
        } else if l.contains("Warning") || l.contains("WARN") {
            p.warn
        } else {
            p.muted
        };
        text(model::safe(l)).size(SIZE_XS).font(MONO).color(c).into()
    }))
    .spacing(2);
    let info = column![
        row![stat(p, "State", state), stat(p, "PID", pid), stat(p, "Python home", home)].spacing(36),
        row![overline(p, "Host"), text(exe).size(SIZE_XS).font(MONO).color(p.muted)].spacing(10).align_y(Alignment::Center),
    ]
    .spacing(10);
    let mut checks = column![].spacing(8);
    if !detail.is_empty() && !matches!(app.conn, Conn::Ready { .. }) {
        checks = checks.push(row![dot(p.danger), text(detail).size(SIZE_S).color(p.danger)].spacing(10).align_y(Alignment::Center));
    }
    for (name, ok, optional, msg) in crate::view::checks(app) {
        let c = if ok { p.ok } else if optional { p.warn } else { p.danger };
        let mut r = row![dot(c), text(name).size(SIZE_M).width(120), text(msg).size(SIZE_S).color(if ok { p.faint } else { p.muted })].spacing(10).align_y(Alignment::Center);
        if optional && !ok {
            r = r.push(text("optional").size(SIZE_XS).color(p.faint));
        }
        checks = checks.push(r);
    }
    let mut log_head = row![text("log").size(SIZE_S).color(p.muted), rule::horizontal(1).style(theme::divider(p))].spacing(10).align_y(Alignment::Center);
    if crate::view::models_down(app) {
        log_head = log_head.push(action(if app.models_busy { "starting models…" } else { "start models" }, (!app.models_busy && app.ready()).then_some(Message::StartModels), theme::primary(p)));
    }
    let log_head = log_head
        .push(action(if app.debug { "debug details: on" } else { "debug details: off" }, Some(Message::ToggleDebug), theme::secondary(p)))
        .push(action("copy log", Some(Message::CopyLog), theme::secondary(p)))
        .push(action("restart engine", Some(Message::RestartEngine), theme::secondary(p)))
        .spacing(8);
    let body = column![
        intro(p, "Engine", "Local child process; no network endpoint."),
        info,
        section(p, "Checks", None, checks),
        log_head,
        container(scrollable(lines).anchor_bottom().direction(theme::thin()).height(Length::Fill).width(Length::Fill).style(theme::scroll(p)))
            .padding(10)
            .height(Length::Fill)
            .width(Length::Fill)
            .style(move |_| theme::card(p)),
    ]
    .spacing(20)
    .max_width(theme::CONTENT_MAX_WIDTH + 200.0);
    let body = container(body).center_x(Length::Fill).padding(Padding { top: 24.0, bottom: 20.0, left: 24.0, right: 24.0 });
    pane(app.pal, body, true)
}

// ---------------------------------------------------------------- PolicyWallet login

const INTRO: &str = "The wallet the agent pays from. Approve payments on Home.";
const ADMIN_INTRO: &str = "The admin's names for addresses. Sessions keep their own books.";

fn pm(msg: crate::payment::Msg) -> Message {
    Message::Pay(msg)
}

/// A card of the Wallet page (Figma W7): an optional title row with an aside, then the body.
fn card<'a>(p: theme::Pal, title: &str, aside: Option<El<'a>>, body: impl Into<El<'a>>) -> El<'a> {
    let mut col = column![].spacing(14);
    if !title.is_empty() {
        let mut head = row![text(title.to_owned()).size(SIZE_L).font(UI_SEMIBOLD).color(p.text), space::horizontal()].align_y(Alignment::Center);
        if let Some(a) = aside {
            head = head.push(a);
        }
        col = col.push(head);
    }
    container(col.push(body.into())).padding(Padding::from([18, 20])).width(Length::Fill).style(move |_| theme::card(p)).into()
}

/// One limit with its use: label, `value`, a bar filled to `frac` (none when there is nothing to measure) and a caption.
fn meter<'a>(p: theme::Pal, label: &str, value: String, frac: Option<f64>, caption: String) -> El<'a> {
    let mut col = column![text(label.to_owned()).size(SIZE_S).color(p.faint), text(value).size(SIZE_M + 1.0).font(MONO).color(p.text)].spacing(6).width(Length::FillPortion(1));
    if let Some(f) = frac {
        let n = (f.clamp(0.0, 1.0) * 1000.0).round() as u16;
        let seg = move |c: Color| move |_: &iced::Theme| container::Style { background: Some(c.into()), border: iced::Border { radius: 2.0.into(), ..iced::Border::default() }, ..container::Style::default() };
        let mut bar = row![].height(METER_H);
        if n > 0 {
            bar = bar.push(container(space()).width(Length::FillPortion(n)).height(METER_H).style(seg(p.accent)));
        }
        if n < 1000 {
            bar = bar.push(container(space()).width(Length::FillPortion(1000 - n)).height(METER_H).style(seg(p.rule)));
        }
        col = col.push(bar);
    }
    col.push(text(caption).size(SIZE_XS).color(p.faint)).into()
}

fn num(s: &str) -> Option<f64> {
    s.parse::<f64>().ok().filter(|x| x.is_finite())
}

/// Logged in: which wallet, what it can spend now, and the two switches a user needs (log out, freeze).
fn logged_in(app: &App) -> El<'_> {
    use crate::payment::Msg;
    let p = app.ink();
    let pay = &app.pay;
    let Some(st) = pay.status.as_ref() else { return card(p, "", None, text("loading…").size(SIZE_S).color(p.muted)) };
    let label = model::s(st, &["login", "label"]).map(model::safe);
    let local = st.get("frozen_local").and_then(Value::as_bool) == Some(true);
    let free = !pay.busy && app.ready();
    let name = match &label {
        Some(l) if l != "PolicyWallet" => format!("PolicyWallet · {l}"),
        _ => "PolicyWallet".to_owned(),
    };

    let w = st.get("wallet").filter(|w| w.is_object());
    let g = |k: &str| w.and_then(|w| model::s(w, &[k])).unwrap_or("?").to_owned();
    let mut sub = row![].spacing(6).align_y(Alignment::Center);
    if let Some(w) = w {
        sub = sub
            .push(text(format!("{} · chain {}", short(&g("wallet")), w.get("chain_id").map(model::show).unwrap_or_default())).size(SIZE_S).color(p.faint))
            .push(crate::widget::tip(p, crate::widget::sized(crate::icons::icon(crate::icons::Icon::Copy, 12.0, p.faint), theme::BTN_H_XS, 4.0).on_press(Message::Copy(g("wallet"))).style(theme::ghost(p)), "Copy the wallet address", iced::widget::tooltip::Position::Bottom));
    }
    let head = row![
        container(crate::icons::icon(crate::icons::Icon::Wallet, 16.0, p.muted)).center(TILE).style(move |_| container::Style {
            background: Some(p.pane.into()),
            border: iced::Border { color: p.rule, width: 1.0, radius: theme::RADIUS.into() },
            ..container::Style::default()
        }),
        column![text(name).size(SIZE_L).font(UI_SEMIBOLD).color(p.text), sub].spacing(2).width(Length::Fill),
        pill("logged in", p.ok),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let mut col = column![head].spacing(18);
    // States that stop payments: red when nothing can be paid, amber when the admin has to act.
    let mut states = row![].spacing(6).align_y(Alignment::Center);
    match w {
        Some(w) => {
            col = col.push(row![text(g("balance_eth")).size(SIZE_BALANCE).font(SANS).color(p.text), text("ETH").size(SIZE_L).color(p.muted)].spacing(8).align_y(Alignment::End));
            let per_tx = g("per_tx_eth");
            let daily = g("daily_eth");
            let left = g("remaining_today_eth");
            let spent = num(&daily).zip(num(&left)).map(|(d, l)| (d - l).max(0.0));
            let mut meters = row![
                meter(p, "Per payment", format!("{per_tx} ETH"), None, "Max for a single send".to_owned()),
                meter(p, "Today", match spent { Some(s) => format!("{} / {daily} ETH", same_places(s, &daily)), None => format!("{daily} ETH") }, spent.zip(num(&daily)).filter(|(_, d)| *d > 0.0).map(|(s, d)| s / d), format!("{left} ETH left today")),
            ]
            .spacing(20);
            if w.get("private_enabled").and_then(Value::as_bool) == Some(true) {
                meters = meters.push(meter(p, "Private notes", format!("{} ETH each", g("private_note_eth")), None, format!("{} ETH left today", g("private_remaining_today_eth"))));
            }
            col = col.push(meters);
            if let Some(a) = st.get("assets").filter(|a| a.is_object()) {
                col = col.push(tokens(p, a));
            }
            if let Some(l) = st.get("lending").filter(|l| l.is_object()) {
                col = col.push(aave(p, l));
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let expires = w.get("session_expires").and_then(Value::as_u64);
            if w.get("session_active").and_then(Value::as_bool) == Some(false) {
                states = states.push(pill("Session key not set on-chain", p.warn));
            } else if expires.is_some_and(|e| e <= now) {
                states = states.push(pill("Session expired: the admin can renew it", p.warn));
            } else if let Some(e) = expires {
                states = states.push(pill(format!("Session key valid until {}", model::short_stamp(&model::unix_to_iso(e as i64))), p.ok));
            }
            if w.get("locked").and_then(Value::as_bool) == Some(true) {
                states = states.push(pill("Approvals locked: wrong passwords", p.warn));
            }
            if w.get("frozen_onchain").and_then(Value::as_bool) == Some(true) {
                states = states.push(pill("Paused on-chain", p.danger));
            }
        }
        None => {
            let reason = model::s(st, &["reason"]).unwrap_or("not ready");
            col = col.push(row![icon(ic::WARN, SIZE_S, p.warn), text(model::safe(reason)).size(SIZE_S).color(p.warn)].spacing(8).align_y(Alignment::Center));
        }
    }
    states = states.push(if local { pill("Frozen here: the admin can clear it", p.danger) } else { pill("Not frozen", p.muted) });
    col = col.push(states.wrap().vertical_spacing(6));
    // Who sees this tab's reads (balance, limits, "check on chain"): engine src/iceberg_engine/disclosure.py.
    if let Some(block) = crate::view::payment::egress(p, READS_TITLE, model::arr(st, &["egress"])) {
        col = col.push(block);
    }
    if app.debug && w.is_some() {
        // The RPC host only: the URL's path can hold an API key.
        col = col
            .push(row![text("session key").size(SIZE_XS).color(p.faint).width(80), address(p, &g("session_address"), SIZE_S), copy_button(p, Message::Copy(g("session_address")))].spacing(6).align_y(Alignment::Center))
            .push(text(format!("read through {}", model::safe(model::s(st, &["rpc_host"]).unwrap_or("?")))).size(SIZE_XS).color(p.faint));
    }

    let btn = |label: &str| crate::widget::sized(text(label.to_owned()).size(SIZE_M), theme::BTN_H + 2.0, theme::BTN_PX + 2.0);
    let mut actions = row![
        btn("Log out").on_press_maybe(free.then(|| pm(Msg::Logout))).style(theme::secondary(p)),
        btn("Refresh").on_press_maybe(app.ready().then(|| Message::Nav(crate::app::Page::Wallet))).style(theme::ghost(p)),
        space::horizontal(),
    ]
    .spacing(8)
    .align_y(Alignment::Center);
    if !local {
        actions = actions.push(crate::widget::tip(
            p,
            btn("Emergency freeze").on_press_maybe(free.then(|| pm(Msg::Freeze))).style(theme::danger(p)),
            "Blocks signing now. Only the admin can lift it.",
            iced::widget::tooltip::Position::Top,
        ));
    }
    card(p, "", None, col.push(actions))
}

/// `x` with as many decimals as `like` ("0.25" -> 2), so "0.10 / 0.25 ETH" lines up.
fn same_places(x: f64, like: &str) -> String {
    let places = like.split_once('.').map_or(0, |(_, f)| f.len()).min(18);
    format!("{x:.places$}")
}

/// Token balances, the session's token limits and whether swaps are on (pw.status `assets`, signer.token_status).
fn tokens<'a>(p: theme::Pal, a: &Value) -> El<'a> {
    let mut col = column![].spacing(4);
    match a.get("token_support").and_then(Value::as_bool) {
        Some(false) => {
            return text("tokens and swaps: contract too old (admin can redeploy)").size(SIZE_XS).color(p.faint).into();
        }
        None => {
            if let Some(e) = model::s(a, &["error"]) {
                return text(format!("tokens: not read ({})", model::safe(e))).size(SIZE_XS).color(p.faint).into();
            }
            return space::horizontal().height(0).into();
        }
        Some(true) => {}
    }
    for t in model::arr(a, &["tokens"]) {
        let sym = model::safe(model::s(t, &["symbol"]).unwrap_or("?"));
        let bal = model::s(t, &["balance"]).unwrap_or("?");
        let line = if t.get("allowed").and_then(Value::as_bool) == Some(true) {
            format!("{bal} {sym} · {} per payment · {} of {} left today", model::s(t, &["per_tx"]).unwrap_or("?"), model::s(t, &["remaining_today"]).unwrap_or("?"), model::s(t, &["daily"]).unwrap_or("?"))
        } else {
            format!("{bal} {sym} · not allowed for this session")
        };
        col = col.push(text(line).size(SIZE_S).color(p.muted));
    }
    let swaps = a.get("swaps").filter(|s| s.is_object());
    let pairs: Vec<String> = swaps.map(|s| model::arr(s, &["pairs"]).iter().filter_map(|pr| Some(format!("{}/{}", pr.get(0)?.as_str()?, pr.get(1)?.as_str()?))).collect()).unwrap_or_default();
    let line = match swaps.and_then(|s| s.get("enabled")).and_then(Value::as_bool) {
        Some(true) if !pairs.is_empty() => format!("swaps on: {} (Uniswap v3)", pairs.join(", ")),
        Some(true) => "swaps on, but no pair is allowed yet".to_owned(),
        _ => "swaps off".to_owned(),
    };
    col.push(text(line).size(SIZE_XS).color(p.faint)).into()
}

/// The wallet's Aave position (pw.status `lending`, signer.lending_position): collateral, debt and health factor
/// against the wallet's floor, then one line per asset. Absent when the chain has no Aave pool registered.
fn aave<'a>(p: theme::Pal, l: &Value) -> El<'a> {
    if let Some(e) = model::s(l, &["error"]) {
        return text(format!("Aave: not read ({})", model::safe(e))).size(SIZE_XS).color(p.faint).into();
    }
    if l.get("lending_support").and_then(Value::as_bool) != Some(true) {
        return text("Aave: contract too old (admin can redeploy)").size(SIZE_XS).color(p.faint).into();
    }
    let floor = model::s(l, &["min_health_factor"]).unwrap_or("?");
    if l.get("enabled").and_then(Value::as_bool) != Some(true) {
        return text("Aave lending off (the admin turns it on in Admin -> Lending)").size(SIZE_XS).color(p.faint).into();
    }
    let pos = |k: &str| model::s(l, &["position", k]).unwrap_or("?").to_owned();
    let hf = model::s(l, &["position", "health_factor"]);
    // Below the floor plus a margin the next borrow or withdraw is refused; below 1.0 Aave liquidates.
    let hf_colour = match hf.and_then(|h| h.parse::<f64>().ok()).zip(floor.parse::<f64>().ok()) {
        Some((h, _)) if h < 1.1 => p.danger,
        Some((h, f)) if h < f => p.warn,
        _ => p.muted,
    };
    let mut col = column![
        row![
            text(format!("Aave: ${} collateral · ${} debt · health factor", pos("collateral_usd"), pos("debt_usd"))).size(SIZE_S).color(p.muted),
            text(model::safe(hf.unwrap_or("none (no debt)"))).size(SIZE_S).color(hf_colour),
            text(format!("(floor {floor})")).size(SIZE_XS).color(p.faint),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
    ]
    .spacing(4);
    for a in model::arr(l, &["assets"]) {
        let label = model::safe(model::s(a, &["label"]).unwrap_or("?"));
        let g = |k: &str| model::s(a, &[k]).unwrap_or("?").to_owned();
        let line = if model::s(a, &["symbol"]) == Some("ETH") {
            format!("{} {label} supplied · {}% a year", g("supplied"), g("supply_apr_pct"))
        } else {
            let room = match model::s(a, &["borrow_problem"]) {
                Some(why) => format!("cannot borrow now: {}", model::safe(why)),
                None => format!("about {} more borrowable above the floor", g("max_borrow_now")),
            };
            format!("{} {label} borrowed · {}% a year · {room} · {} in the wallet", g("debt"), g("borrow_apr_pct"), g("wallet_balance"))
        };
        col = col.push(text(line).size(SIZE_XS).color(p.faint));
    }
    col.into()
}

// ---------------------------------------------------------------- payments (pw.status / pw.payments.chain)

/// The session wallet's payments, newest first. Until "check on chain" is pressed: the signer's local log from
/// `pw.status` (no RPC). After: the contract's events merged with that log (payments_chain.py).
fn payments(app: &App) -> El<'_> {
    use crate::payment::Msg;
    let p = app.ink();
    let pay = &app.pay;
    let Some(st) = pay.status.as_ref().filter(|_| pay.on()) else {
        return space::horizontal().height(0).into();
    };
    let checked = pay.payments.as_ref().and_then(|r| r.as_ref().ok());
    let rows: Vec<Value> = match checked {
        Some(v) => model::arr(v, &["rows"]).to_vec(),
        None => model::arr(st, &["payments"]).to_vec(),
    };
    let mut col = column![].spacing(8);
    if rows.is_empty() {
        col = col.push(text(if checked.is_some() { "no payments on chain yet" } else { "no payments signed on this computer yet" }).size(SIZE_S).color(p.muted));
    }
    for r in &rows {
        let to = model::s(r, &["to"]).unwrap_or("");
        let who: El<'_> = match (model::s(r, &["name"]), model::s(r, &["kind"])) {
            (Some(n), _) => text(model::safe(n)).size(SIZE_M).font(UI_SEMIBOLD).into(),
            (None, Some(k @ ("swap" | "aave" | "wrap"))) => text(match k { "aave" => "Aave", "wrap" => "wrap", _ => "swap" }).size(SIZE_M).font(UI_SEMIBOLD).color(p.muted).into(),
            (None, _) => text(short(to)).size(SIZE_S).font(MONO).color(p.muted).into(),
        };
        // `amount` names the asset ("5 USDC", "0.01 ETH -> 24.9 USDC"); older rows only have amount_eth.
        let amount = match model::s(r, &["amount"]) {
            Some(a) => model::safe(a).replace("->", "→"),
            None => format!("{} ETH", model::s(r, &["amount_eth"]).unwrap_or("?")),
        };
        let status = model::s(r, &["status"]).unwrap_or("");
        let (label, c) = match status {
            "confirmed" => ("confirmed", p.ok),
            "sent" => ("sent", p.muted),
            "pending" => ("pending", p.warn),
            "failed" => ("failed", p.danger),
            "no payment event" => ("not paid", p.warn),
            _ => ("unknown", p.warn),
        };
        let mut line = row![
            container(who).width(Length::FillPortion(PAY_WHO_PART)),
            text(amount).size(SIZE_M).width(Length::FillPortion(PAY_AMOUNT_PART)),
            text(model::s(r, &["time"]).unwrap_or("").to_owned()).size(SIZE_S).color(p.muted).wrapping(iced::widget::text::Wrapping::None).width(Length::FillPortion(PAY_TIME_PART)),
            container(pill(label, c)).width(PAY_STATE_W),
        ]
        .spacing(12)
        .align_y(Alignment::Center);
        match model::s(r, &["by"]) {
            Some("owner") => line = line.push(chip(p, "by the owner", p.muted)),
            Some("subscription") => line = line.push(chip(p, "subscription", p.muted)),
            _ => {}
        }
        if app.debug {
            let block = r.get("block").filter(|b| !b.is_null()).map(model::show).unwrap_or_else(|| "—".into());
            line = line.push(text(format!("block {block} · {}", model::s(r, &["source"]).unwrap_or(""))).size(SIZE_XS).font(MONO).color(p.faint));
        }
        if let Some(tx) = model::s(r, &["tx"]).filter(|t| t.starts_with("0x")) {
            if app.debug {
                line = line.push(text(short(tx)).size(SIZE_XS).font(MONO).color(p.faint));
            }
        }
        // A fixed slot, so rows with and without a transaction keep their columns aligned.
        let tx = model::s(r, &["tx"]).filter(|t| t.starts_with("0x"));
        line = line.push(container(tx.map_or_else(|| El::from(space()), |tx| copy_button(p, Message::Copy(tx.to_owned())))).width(PAY_COPY_W));
        col = col.push(line);
    }
    col = col.push(rule::horizontal(1).style(theme::divider(p)));
    let note: El<'_> = match pay.payments.as_ref() {
        None => text("Payments signed on this computer. Check on chain for all.").size(SIZE_XS).color(p.faint).into(),
        Some(Err(e)) => text(model::safe(e)).size(SIZE_S).color(p.danger).into(),
        Some(Ok(v)) => {
            let complete = v.get("complete").and_then(Value::as_bool) == Some(true);
            let mut t = if complete { "Read from the chain.".to_owned() } else { format!("Partial: {}.", model::s(v, &["error"]).map(model::safe).unwrap_or_default()) };
            if app.debug {
                t += &format!("  block {} · from block {} · {} requests · {} s",
                    v.get("block").map(model::show).unwrap_or_default(), v.get("from_block").map(model::show).unwrap_or_default(),
                    v.get("requests").map(model::show).unwrap_or_default(), v.get("seconds").map(model::show).unwrap_or_default());
            }
            text(t).size(SIZE_XS).color(if complete { p.faint } else { p.warn }).into()
        }
    };
    let check = action(if pay.payments_busy { "checking…" } else { "check on chain" }, (!pay.payments_busy && app.ready()).then(|| pm(Msg::Payments)), theme::ghost(p));
    col = col.push(row![container(note).width(Length::Fill), check].spacing(12).align_y(Alignment::Center));
    card(p, "Payments", Some(text(rows.len().to_string()).size(SIZE_S).color(p.faint).into()), col)
}

fn short(a: &str) -> String {
    let a = model::safe(a);
    if a.len() > 14 && a.is_ascii() { format!("{}…{}", &a[..8], &a[a.len() - 4..]) } else { a }
}

// ---------------------------------------------------------------- address book (pw.book.* / admin.book.*)

/// A session's own address book (the names the agent resolves "pay bob" with; from `pw.status`), or the admin's
/// (`admin.book`). Rows can be removed (two clicks) and added (name + address). Local file only: editing sends
/// nothing over the network.
fn address_book(app: &App) -> El<'_> {
    use crate::payment::Msg;
    let p = app.ink();
    let pay = &app.pay;
    let admin = app.auth.role() == Some(crate::auth::Role::Admin);
    let book = if admin { app.auth.book.clone() } else { pay.status.as_ref().and_then(|s| s.get("book").cloned()) };
    let (Some(book), Some(st)) = (book, pay.status.as_ref()) else {
        return card(p, "Address book", None, text("loading…").size(SIZE_S).color(p.muted));
    };
    let contacts = model::arr(&book, &["contacts"]).to_vec();
    let editable = book.get("editable").and_then(Value::as_bool) == Some(true);
    let own = book.get("own").and_then(Value::as_bool) == Some(true);
    let max = book.get("max").and_then(Value::as_u64).unwrap_or(0) as usize;
    let free = editable && !pay.busy && app.ready();
    let profile = model::s(st, &["profile"]).unwrap_or("");
    let wallet = model::arr(st, &["wallets"]).iter().find(|w| model::s(w, &["id"]) == Some(profile)).and_then(|w| model::s(w, &["label"])).map(model::safe);

    let whose = match (admin, &wallet, own) {
        (true, _, true) => "The admin's own address book.".to_owned(),
        (true, _, false) => "Sample book until the first edit.".to_owned(),
        (false, _, true) => "The agent resolves names only from this book.".to_owned(),
        (false, Some(_), false) => "Sample book until the first edit.".to_owned(),
        (false, None, _) => "No wallet is active.".to_owned(),
    };
    let mut col = column![text(whose).size(SIZE_S).color(p.muted)].spacing(4);
    if let Some(e) = model::s(&book, &["error"]) {
        col = col.push(text(model::safe(e)).size(SIZE_S).color(p.danger));
    } else if contacts.is_empty() {
        col = col.push(text("The address book is empty.").size(SIZE_S).color(p.muted));
    }
    col = col.push(space().height(6));
    for c in contacts.iter() {
        let name = model::s(c, &["name"]).unwrap_or("?").to_owned();
        let addr = model::s(c, &["address"]).unwrap_or("").to_owned();
        let armed = pay.book_armed.as_deref() == Some(name.as_str());
        let initial = name.chars().next().map(|ch| ch.to_uppercase().to_string()).unwrap_or_default();
        let avatar = container(text(initial).size(SIZE_S).font(UI_SEMIBOLD).color(p.text)).center(AVATAR).style(move |_| container::Style {
            background: Some(p.pane.into()),
            border: iced::Border { color: p.rule, width: 1.0, radius: 999.0.into() },
            ..container::Style::default()
        });
        let mut r = row![
            avatar,
            column![
                text(model::safe(&name)).size(SIZE_M).color(p.text),
                crate::widget::tip(p, text(short(&addr)).size(SIZE_XS).font(MONO).color(p.faint), model::safe(&addr), iced::widget::tooltip::Position::Bottom),
            ]
            .spacing(1)
            .width(Length::Fill),
        ]
        .spacing(12)
        .align_y(Alignment::Center);
        if editable {
            let b = crate::widget::sized(text(if armed { "Confirm" } else { "Remove" }).size(SIZE_S + 0.5), theme::BTN_H_S, theme::BTN_PX_XS).on_press_maybe(free.then(|| pm(Msg::BookRemove(name.clone()))));
            if armed {
                r = r.push(crate::widget::sized(text("Keep").size(SIZE_S + 0.5), theme::BTN_H_S, theme::BTN_PX_XS).on_press(pm(Msg::BookCancel)).style(theme::ghost(p)));
            }
            r = r.push(if armed { b.style(theme::danger(p)) } else { b.style(theme::link(p, p.accent)) });
        } else {
            r = r.push(copy_button(p, Message::Copy(addr.clone())));
        }
        col = col.push(container(r).padding(Padding::from([7, 0])));
    }
    if editable {
        let submit = (free && pay.can_add_contact()).then_some(pm(Msg::BookAdd));
        col = col.push(space().height(6)).push(rule::horizontal(1).style(theme::divider(p))).push(space().height(8));
        col = col.push(
            column![
                text_input("name", &pay.book_name).on_input(|v| pm(Msg::BookName(v))).on_submit_maybe(submit.clone()).size(SIZE_M).padding(theme::INPUT_PAD).width(Length::Fill).style(theme::input(p)),
                row![
                    text_input("0x address", &pay.book_address).on_input(|v| pm(Msg::BookAddress(v))).on_submit_maybe(submit.clone()).size(SIZE_M).font(MONO).padding(theme::INPUT_PAD).width(Length::Fill).style(theme::input(p)),
                    crate::widget::sized(text(if pay.busy { "Saving…" } else { "Add" }).size(SIZE_M), theme::BTN_H + 2.0, theme::BTN_PX).on_press_maybe(submit).style(theme::primary(p)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(8),
        );
        col = col.push(space().height(6)).push(
            text("Names are labels; the on-chain allowlist decides who is paid.").size(SIZE_XS).color(p.faint),
        );
    }
    let count = if max > 0 { format!("{} / {max}", contacts.len()) } else { contacts.len().to_string() };
    card(p, "Address book", Some(text(count).size(SIZE_S).color(p.faint).into()), col)
}
