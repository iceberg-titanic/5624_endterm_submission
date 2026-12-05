// TUNABLE PARAMETERS
/// Toast: widest it may grow, and its distance from the bottom of the window.
pub const TOAST_MAX_WIDTH: f32 = 520.0;
pub const TOAST_MARGIN: f32 = 24.0;
/// Vertically centred pages: where the content's middle sits, as a fraction of the pane height
/// (a little above half reads as centred), and the minimum space above and below it.
pub const OPTICAL_CENTER: f32 = 0.46;
pub const PAGE_TOP: f32 = 28.0;
pub const PAGE_BOTTOM: f32 = 40.0;
/// A pinned status card (an owner action waiting for MetaMask, an error): gap to the pane's top edge and sides.
pub const DOCK_MARGIN: f32 = 14.0;

// The window shell: a top bar on the window background (logo left, page tabs centred, engine health
// and theme right) and the page below it as one or two rounded panes. There is no sidebar: recent runs live on the home
// page (a run itself opens on the query page) and in History, and health details live on the Engine page. Toasts sit at the bottom centre.
// Above the page and below the toasts, the ambient light (ambient.rs) drifts across the window.

pub mod admin;
pub mod auth_ui;
pub mod ambient;
pub mod cloudkey;
pub mod account;
pub mod conversation;
pub mod dive;
pub mod history;
pub mod login;
pub mod payment;
pub mod private;
pub mod gmail;

/// Scrollable ids, for scripted scrolling (devscript) and focus handling.
pub const PAGE_SCROLL: &str = "page-scroll";
pub const DETAIL_SCROLL: &str = "detail-scroll";

pub mod record;
pub mod rules;
pub mod run;
pub mod shell;
pub mod wallet;

use iced::widget::{Space, button, column, container, responsive, row, scrollable, sensor, stack, text, tooltip};
use iced::{Alignment, Length, Padding};

use crate::app::{App, Conn, Message, Page};
use crate::model;
use crate::theme::{self, Pal, SANS, SANS_BOLD, SANS_ITALIC, SIZE_M, SIZE_S, SIZE_TITLE};
use crate::widget::{El, dot, sized, tip};

pub fn view(app: &App) -> El<'_> {
    if !crate::app::trace_on() {
        return build(app);
    }
    let t0 = std::time::Instant::now();
    let el = build(app);
    let took = t0.elapsed();
    if took >= std::time::Duration::from_millis(crate::app::TRACE_SLOW_MS) {
        eprintln!("[ui +{:.3}s] view {:?} built in {} ms", app.born.elapsed().as_secs_f64(), app.page, took.as_millis());
    }
    el
}

fn build(app: &App) -> El<'_> {
    let p = app.pal;
    let page: El = match app.page {
        // Tor connecting at launch: nothing else has started yet (App::tor_gate).
        _ if app.tor_gate() => account::tor_boot(app),
        Page::Login if account::loading(app) => account::loader(app),
        Page::Login => login::view(app),
        Page::Run => run::view(app),
        Page::Query => run::query(app),
        Page::History => history::view(app),
        Page::Rules => rules::view(app),
        Page::Wallet => wallet::view(app),
        Page::Private => private::view(app),
        Page::Admin => admin::view(app),
        Page::Log => wallet::log(app),
        Page::CloudKey => cloudkey::view(app),
        Page::VerifiedRpc => crate::vrpc::view(app),
    };
    // The logged-out screens draw their own chrome (brand, status chip) over a full-bleed backdrop. A signed-in
    // admin's home (Figma W13) is an ordinary page: sidebar and top bar.
    let bare = app.page == Page::Login && app.auth.role() != Some(crate::auth::Role::Admin);
    let bleed = bare;
    let bar = if bare { shell::bare_bar(app) } else { shell::top_bar(app) };
    let inner: El = if bleed {
        page
    } else {
        let glow = container(crate::icons::top_glow(if p.dark { iced::color!(0x276792) } else { p.accent })).center_x(Length::Fill);
        stack![glow, column![bar, page].width(Length::Fill).height(Length::Fill)].width(Length::Fill).height(Length::Fill).into()
    };
    // The loading screen's hand-off to the next screen draws over the panel (it may land on any page).
    // A sent payment's loading screen covers the page it started on (`payment::finish_sent`).
    let inner: El = if !bare && account::loading(app) { stack![inner, account::loader(app)].width(Length::Fill).height(Length::Fill).into() } else { inner };
    let inner: El = match account::outro(app) {
        Some(o) => stack![inner, o].width(Length::Fill).height(Length::Fill).into(),
        None => inner,
    };
    let main = container(inner).width(Length::Fill).height(Length::Fill).clip(true).style(move |_| if bleed { theme::login_panel(p) } else { theme::panel(p) });
    let body: El = if bare {
        container(main).padding(theme::SHELL_PAD).width(Length::Fill).height(Length::Fill).into()
    } else {
        row![shell::sidebar(app), main]
            .spacing(theme::SHELL_GAP)
            .padding(Padding { left: 0.0, ..Padding::from(theme::SHELL_PAD) })
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    };
    let mut layers = stack![body].width(Length::Fill).height(Length::Fill);
    if ambient::ENABLED {
        layers = layers.push(ambient::view(app));
    }
    if !app.toasts.is_empty() {
        layers = layers.push(toasts(app));
    }
    let login_light = bare && !p.dark;
    container(layers).style(move |_| if login_light { iced::widget::container::Style { background: Some(theme::LOGIN_LIGHT_WINDOW.into()), ..theme::window(p) } } else { theme::window(p) }).into()
}

/// `content` at most `CONTENT_MAX_WIDTH` wide, centred horizontally.
pub fn column_box<'a>(content: impl Into<El<'a>>, pad: Padding) -> El<'a> {
    column_box_w(content, pad, theme::CONTENT_MAX_WIDTH)
}

/// `content` at most `max_w` wide, centred horizontally.
pub fn column_box_w<'a>(content: impl Into<El<'a>>, pad: Padding, max_w: f32) -> El<'a> {
    container(container(content).max_width(max_w).width(Length::Fill)).center_x(Length::Fill).padding(pad).into()
}

/// Page content centred vertically in the pane when it fits, top-aligned and scrolling when it does not.
/// iced lays out scrollable content at its natural height, so the content reports its own height
/// (`sensor`) and the space above it is computed from that on the next frame.
pub fn centered<'a>(app: &'a App, key: &'static str, build: impl Fn() -> El<'a> + 'a) -> El<'a> {
    centered_w(app, key, theme::CONTENT_MAX_WIDTH, build)
}

/// `centered` with its own maximum width, for pages laid out as a grid (Admin).
pub fn centered_w<'a>(app: &'a App, key: &'static str, max_w: f32, build: impl Fn() -> El<'a> + 'a) -> El<'a> {
    let p = app.pal;
    let measured = app.heights.get(key).copied();
    let rise = (1.0 - app.entrance()) * crate::widget::ENTER_RISE;
    responsive(move |size| {
        let top = rise
            + match measured {
                Some(h) => ((size.height - h) * OPTICAL_CENTER).max(PAGE_TOP),
                None => PAGE_TOP,
            };
        let content = sensor(column_box_w(build(), Padding::from([0, 24]), max_w)).on_show(move |s| Message::Measured(key, s.height)).on_resize(move |s| Message::Measured(key, s.height));
        scrollable(column![Space::new().height(top), content, Space::new().height(PAGE_BOTTOM)])
            .id(PAGE_SCROLL)
            .direction(theme::thin())
            .width(Length::Fill)
            .height(Length::Fill)
            .style(theme::scroll(p))
            .into()
    })
    .into()
}

/// `page` with `dock` pinned to the top of the visible area, above the scrolled content, so a status that needs the
/// user (an owner action waiting for MetaMask, an error) is seen wherever the page is scrolled. Only the card itself
/// takes clicks; the page under the rest of the overlay still scrolls and clicks.
pub fn docked<'a>(p: Pal, page: El<'a>, dock: Option<El<'a>>, max_w: f32) -> El<'a> {
    let Some(d) = dock else { return page };
    // The cards are tinted (translucent): an opaque backing keeps the page from showing through.
    let card = container(d).max_width(max_w).style(move |_| container::Style {
        background: Some(p.pane.into()),
        border: iced::Border { radius: theme::RADIUS_LG.into(), ..iced::Border::default() },
        shadow: iced::Shadow { color: iced::Color { a: 0.35, ..iced::Color::BLACK }, offset: iced::Vector::new(0.0, 6.0), blur_radius: 18.0 },
        ..container::Style::default()
    });
    let pinned = container(card).width(Length::Fill).center_x(Length::Fill).padding(Padding::from([DOCK_MARGIN, DOCK_MARGIN + 24.0]));
    iced::widget::stack![page, pinned].width(Length::Fill).height(Length::Fill).into()
}

/// Page heading in the proportional face: a bold title and one italic sentence on what the page is for.
pub fn intro<'a>(p: Pal, title: &str, note: &str) -> El<'a> {
    column![text(title.to_owned()).size(SIZE_TITLE).font(SANS_BOLD).color(p.text), text(note.to_owned()).size(SIZE_M + 1.0).font(SANS_ITALIC).color(p.muted)].spacing(6).into()
}

/// A PolicyWallet payment is open and not yet final (the approval card, not the result card, is showing).
pub fn waiting_payment(app: &App) -> bool {
    app.pay.flow.as_ref().is_some_and(|f| f.get("result").is_none_or(serde_json::Value::is_null))
}

/// Model and service checks from the status op: (name, ok, optional, message).
pub fn checks(app: &App) -> Vec<(&'static str, bool, bool, String)> {
    let Some(st) = app.status.as_ref() else { return Vec::new() };
    [("planner", "planner"), ("q-llm", "qllm"), ("unicode", "unicode"), ("prompt guard", "prompt_guard"), ("signer", "security")]
        .into_iter()
        .filter_map(|(name, key)| {
            let e = st.get(key)?;
            let ok = e.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
            let msg = model::s(e, &["message"]).map(model::safe).unwrap_or_default();
            let msg = match model::s(e, &["model"]) {
                Some(m) if msg.is_empty() => model::safe(m),
                Some(m) if !msg.contains(m) => format!("{} · {msg}", model::safe(m)),
                _ => msg,
            };
            // Prompt Guard is an optional extra classifier (the record shows "not installed").
            Some((name, ok, name == "prompt guard", msg))
        })
        .chain(pw_check(app))
        .collect()
}

/// The PolicyWallet as a check, from `pw.status`: listed whenever it has been read, optional unless a session is
/// logged in (only a session makes requests and pays; while logged out the engine reads nothing on-chain).
fn pw_check(app: &App) -> Option<(&'static str, bool, bool, String)> {
    let st = app.pay.status.as_ref()?;
    if !app.pay.on() {
        return Some(("policywallet", false, true, "no session logged in".to_owned()));
    }
    let ok = crate::view::payment::ready(app);
    let msg = match st.get("wallet").filter(|w| w.is_object()) {
        Some(w) if ok => format!("ready · chain {} · {} ETH", w.get("chain_id").map(model::show).unwrap_or_default(),
                                 model::s(w, &["balance_eth"]).map(model::safe).unwrap_or_default()),
        _ => format!("not ready: {}", crate::view::payment::reason(app)),
    };
    Some(("policywallet", ok, false, msg))
}

pub fn models_down(app: &App) -> bool {
    let st = app.status.as_ref();
    ["planner", "qllm"].iter().any(|k| st.and_then(|s| s.get(*k)).is_some_and(|e| e.get("ok").and_then(|v| v.as_bool()) == Some(false)))
}

/// One line of engine health in the top bar; it opens the Engine page, which lists every check.
/// The engine's state as a colour and a short label (the top bar line, the login screens' status chip).
pub fn health_state(app: &App) -> (iced::Color, String) {
    let p = app.pal;
    match &app.conn {
        Conn::Starting => (p.warn, "engine starting…".to_owned()),
        Conn::Failed(_) | Conn::Exited(_) => (p.danger, "engine stopped".to_owned()),
        Conn::Ready { .. } if app.status.is_none() => (p.faint, "checking…".to_owned()),
        Conn::Ready { .. } => {
            let failing: Vec<_> = checks(app).into_iter().filter(|c| !c.1 && (c.0 != "policywallet" || app.pay.on())).collect();
            match failing.as_slice() {
                [] => (p.ok, "all checks pass".to_owned()),
                [one] if one.2 => (p.warn, format!("{} off", one.0)),
                [one] => (p.danger, format!("{} down", one.0)),
                many => (if many.iter().all(|c| c.2) { p.warn } else { p.danger }, format!("{} checks down", many.len())),
            }
        }
    }
}

/// One line of engine health in the top bar; it opens the Engine page, which lists every check.
pub fn health(app: &App) -> El<'_> {
    let p = app.pal;
    let (c, label) = health_state(app);
    let hint = checks(app).iter().map(|(n, ok, _, _)| format!("{} {n}", if *ok { "✓" } else { "✗" })).collect::<Vec<_>>().join("\n");
    let b = sized(row![dot(c), text(label).size(SIZE_S).color(p.muted)].spacing(8).align_y(Alignment::Center), theme::NAV_H, theme::BTN_PX_S).on_press(Message::Nav(Page::Log)).style(theme::ghost(p));
    if hint.is_empty() { b.into() } else { tip(p, b, hint, tooltip::Position::Bottom) }
}

/// The top bar's account chip: who is logged in, with the engine's health as its dot; a problem is added after
/// it. Opens the Engine page, which lists every check.
pub fn health_chip(app: &App, who: String) -> El<'_> {
    let p = app.pal;
    let (c, state) = health_state(app);
    let mut body = row![dot(c), text(who).size(12.5).color(p.text)].spacing(8).align_y(Alignment::Center);
    if c != p.ok {
        body = body.push(text("·").size(12.5).color(p.faint)).push(text(state).size(12.5).color(c));
    }
    let b = button(body)
        .padding(Padding::from([6, 12]))
        .on_press(Message::Nav(Page::Log))
        .style(move |_, s| {
            let bg = if matches!(s, iced::widget::button::Status::Hovered) { p.btn } else if p.dark { p.bar } else { iced::Color::WHITE };
            iced::widget::button::Style { background: Some(bg.into()), text_color: p.text, border: iced::Border { color: p.rule, width: 1.0, radius: theme::RADIUS.into() }, ..Default::default() }
        });
    let hint = checks(app).iter().map(|(n, ok, _, _)| format!("{} {n}", if *ok { "✓" } else { "✗" })).collect::<Vec<_>>().join("\n");
    if hint.is_empty() { b.into() } else { tip(p, b, hint, tooltip::Position::Bottom) }
}

/// Toasts: centred at the bottom, sized to their text, tinted edge in the tone colour. They rise and
/// fade in, and fade out before they expire. Click to dismiss.
fn toasts(app: &App) -> El<'_> {
    use crate::widget::{TOAST_IN_MS, TOAST_OUT_MS, TOAST_RISE, ease_out, progress, tone_icon};
    let p = app.pal;
    let now = app.now;
    let mut rise = 0.0f32;
    let items = column(app.toasts.iter().map(|t| {
        let enter = ease_out(progress(now, t.born, TOAST_IN_MS));
        let exit = (t.until.saturating_duration_since(now).as_secs_f32() * 1000.0 / TOAST_OUT_MS as f32).clamp(0.0, 1.0);
        let a = enter * exit;
        rise = rise.max((1.0 - enter) * TOAST_RISE);
        let c = p.tone(t.tone);
        let body = row![
            crate::widget::icon(tone_icon(t.tone), SIZE_M, theme::alpha(c, a)),
            text(model::one_line(&t.text, 220)).size(SIZE_M).font(SANS),
        ]
        .spacing(10)
        .align_y(Alignment::Center);
        button(body)
            .padding(Padding::from([9, 16]))
            .on_press(Message::Dismiss(t.id))
            .style(move |_, s| {
                let hover = matches!(s, button::Status::Hovered | button::Status::Pressed);
                iced::widget::button::Style {
                    background: Some(theme::alpha(if hover { p.btn } else { p.general }, a).into()),
                    text_color: theme::alpha(p.text, a),
                    border: iced::Border { color: theme::alpha(c, 0.5 * a), width: 1.0, radius: theme::RADIUS.into() },
                    shadow: iced::Shadow { color: iced::Color { a: 0.3 * a, ..iced::Color::BLACK }, offset: iced::Vector::new(0.0, 4.0), blur_radius: 14.0 },
                    snap: true,
                }
            })
            .into()
    }))
    .spacing(8)
    .align_x(Alignment::Center)
    .max_width(TOAST_MAX_WIDTH);
    container(items).center_x(Length::Fill).align_bottom(Length::Fill).padding(Padding { top: 0.0, right: 0.0, bottom: TOAST_MARGIN - rise, left: 0.0 }).into()
}
