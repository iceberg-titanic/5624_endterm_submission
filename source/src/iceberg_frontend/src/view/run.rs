// TUNABLE PARAMETERS
/// The line under Home's heading.
pub const SUBTITLE: &str = "Say it in plain words. Nothing is paid until you approve it.";
/// The iceberg mark at the start of the request box (px wide).
pub const PROMPT_MARK_W: f32 = 20.0;
/// The stop button's square (px), shown in place of the send arrow while a request runs.
pub const STOP_SQUARE: f32 = 10.0;
/// Home, under the request box: recent runs (one per distinct request) and quick actions (examples).
pub const RECENT_SHOWN: usize = 4;
pub const QUICK_SHOWN: usize = 6;
/// Characters of a request in a recent row and in a tile, and of a tile's note.
pub const RECENT_TITLE_CHARS: usize = 44;
pub const TILE_TITLE_CHARS: usize = 25;
pub const TILE_NOTE_CHARS: usize = 28;
/// Which Home layout to show: 1 = three feature cards under the request box (Figma W1), 2 = Recents and
/// Quick actions (Figma W1.1). The environment variable `ICEBERG_HOME` (1 or 2) overrides it.
pub const HOME_VARIANT: u8 = 1;
/// Width of the request box and of the column under it, per variant.
pub const HOME_WIDTH_1: f32 = 720.0;
pub const HOME_WIDTH_2: f32 = 880.0;
/// The empty request box types example requests as its placeholder (the old behaviour). Off: the fixed Noir placeholder.
pub const HINT_ANIMATE: bool = false;
pub const PLACEHOLDER: &str = "Ask Iceberg to send, check or pay…";
/// Space above the request box once there is a run.
pub const RESULT_TOP: f32 = 24.0;
/// The "Payment sent" banner on the session home after a payment went out: title size and the check's circle.
pub const SENT_TITLE_SIZE: f32 = 26.0;
pub const SENT_MARK: f32 = 44.0;
/// Height bounds of the request box.
pub const USER_MIN_H: f32 = 30.0;
pub const USER_MAX_H: f32 = 220.0;
/// Width of the optional run label field in the context tray.
pub const LABEL_WIDTH: f32 = 220.0;
/// Empty request box: example requests type themselves out as the placeholder, hold, erase, and the
/// next one starts. Timings in ms per character (type, erase) and per pause; the caret blinks while
/// a request is held. Only requests the pipeline supports, so a copied hint works.
pub const HINTS: [&str; 6] = [
    "send 2 ETH to bob",
    "what's my balance?",
    "send half my balance to alice",
    "pay the invoice in this email",
    "send 0.05 ETH to landlord",
    "don't send anything to acme",
];
pub const HINT_TYPE_MS: f32 = 70.0;
pub const HINT_ERASE_MS: f32 = 28.0;
pub const HINT_HOLD_MS: f32 = 2200.0;
pub const HINT_GAP_MS: f32 = 500.0;
pub const HINT_BLINK_MS: f32 = 530.0;
pub const HINT_CARET: char = '▏';

// Home: the request box in one centred column: a headline, the box, then two labelled groups side by
// side, Recent activity (open a past run) and Quick actions (fill the box).
// Query: running a request (or opening a recent run) switches here. The box sits at the top and the
// live pipeline or the result under it, so the box always shows the request that produced what is
// below. Both pages share the request box state. Untrusted context (attached files)
// opens in a tray directly under the box so it is clear what travels with the request.

use iced::keyboard;
use iced::widget::text_editor::{Binding, KeyPress};
use iced::widget::{button, column, container, row, scrollable, space, text, text_editor, text_input};
use iced::{Alignment, Length, Padding};
use serde_json::Value;

use crate::app::{App, DocBody, Message, Page, Which};
use crate::model;
use crate::theme::{self, MONO, Pal, SANS, SANS_BOLD, SANS_ITALIC, SIZE_DISPLAY, SIZE_M, SIZE_S, SIZE_XS, UI_SEMIBOLD};
use crate::view::{PAGE_SCROLL, centered, column_box, record};
use crate::widget::{El, action, dot, ic, icon, pane, sized};

pub const USER_EDITOR: &str = "user-request";

/// Home: always the landing page. Running a request switches to the Query page.
pub fn view(app: &App) -> El<'_> {
    pane(app.pal, centered(app, "home", move || home(app)), true)
}

/// Query: the request box at the top and under it the live pipeline, the conversation, the payment card,
/// or the result. Before anything has run, a short note pointing back to Home.
pub fn query(app: &App) -> El<'_> {
    let p = app.ink();
    let fresh = !app.busy() && app.current.is_none() && app.run_error.is_none() && app.conv.is_none() && app.pay.flow.is_none();
    if fresh {
        return pane(app.pal, centered(app, "query", move || empty_query(app)), true);
    }
    let mut col = column![composer(app)].spacing(14);
    if let Some(tray) = crate::view::gmail::tray(app) {
        col = col.push(tray);
    }
    if app.show_context {
        col = col.push(context(app));
    }
    if let Some(card) = crate::view::payment::card(app) {
        col = col.push(card);
    }
    if let Some(conv) = crate::view::conversation::view(app) {
        col = col.push(conv);
    }
    if let Some(live) = &app.live {
        col = col.push(crate::widget::gap(4.0)).push(record::live(app, live));
    } else if let Some(e) = &app.run_error {
        col = col.push(crate::widget::gap(4.0)).push(
            container(
                column![
                    text("The run did not complete").size(SIZE_M + 3.0).font(SANS_BOLD).color(p.danger),
                    text(format!("{} — {}", e.code, model::safe(&e.message))).size(SIZE_S).color(p.muted),
                ]
                .spacing(4),
            )
            .padding(Padding::from([12, 14]))
            .width(Length::Fill)
            .style(move |_| theme::card_tone(p, p.danger)),
        );
    } else if let Some(loaded) = &app.current {
        // Entrance: the result rises a few pixels into place while its verdict edge settles.
        let k = app.revealed.map(|t| crate::widget::ease_out(crate::widget::progress(app.now, t, crate::widget::REVEAL_MS))).unwrap_or(1.0);
        col = col.push(container(record::view(app, Which::Run, loaded, k)).padding(Padding { top: 4.0 + (1.0 - k) * crate::widget::REVEAL_RISE, ..Padding::ZERO }));
    }
    let body = scrollable(column_box(col, Padding { top: RESULT_TOP, bottom: 40.0, left: 24.0, right: 24.0 }))
        .id(PAGE_SCROLL)
        .direction(theme::thin())
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::scroll(p));
    pane(app.pal, body, true)
}

/// The Query page before any request has run.
fn empty_query(app: &App) -> El<'_> {
    let p = app.ink();
    column![
        text("No query yet").size(SIZE_DISPLAY).font(SANS_BOLD).color(p.text),
        text("Type a request on Home and press run; it is processed here.").size(SIZE_M + 1.0).font(SANS_ITALIC).color(p.muted),
        crate::widget::gap(8.0),
        action("go to home", Some(Message::Nav(Page::Run)), theme::secondary(p)),
    ]
    .spacing(10)
    .align_x(Alignment::Center)
    .width(Length::Fill)
    .into()
}

pub fn home_variant() -> u8 {
    std::env::var("ICEBERG_HOME").ok().and_then(|v| v.trim().parse().ok()).filter(|v| (1..=2).contains(v)).unwrap_or(HOME_VARIANT)
}

/// The empty home page: the mark, a headline, the request box, then either three feature cards (variant 1)
/// or Recents and Quick actions side by side (variant 2).
fn home(app: &App) -> El<'_> {
    let v = home_variant();
    let w = if v == 1 { HOME_WIDTH_1 } else { HOME_WIDTH_2 };
    let mut col = column![].align_x(Alignment::Center);
    if let Some(b) = sent_banner(app) {
        col = col.push(b).push(crate::widget::gap(28.0));
    }
    let mut col = col.push(heading(app.pal)).push(crate::widget::gap(if v == 1 { 10.0 } else { 36.0 })).push(composer(app));
    if let Some(tray) = crate::view::gmail::tray(app) {
        col = col.push(crate::widget::gap(10.0)).push(tray);
    }
    if app.show_context {
        col = col.push(crate::widget::gap(10.0)).push(context(app));
    }
    col = if v == 1 {
        col.push(crate::widget::gap(10.0)).push(features(app))
    } else {
        col.push(crate::widget::gap(16.0)).push(row![container(recent(app)).width(Length::Fill), container(quick(app)).width(300)].spacing(14))
    };
    container(col).max_width(w).width(Length::Fill).into()
}

/// How the last payment ended, first on the page until dismissed or the next request (`App::last_sent`): large and
/// green when it went out, a quiet line when the user declined or cancelled it.
fn sent_banner(app: &App) -> Option<El<'_>> {
    let (sent, what, tx) = app.last_sent.as_ref()?;
    let p = app.ink();
    if !*sent {
        let line = row![
            text(what.clone()).size(SIZE_M + 3.0).font(SANS_BOLD).color(p.text),
            text("· nothing was sent").size(SIZE_M + 1.0).color(p.muted),
            space::horizontal(),
            action("dismiss", Some(Message::SentDismiss), theme::ghost(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        return Some(container(line).padding(Padding::from([12, 16])).width(Length::Fill).style(move |_| theme::card(p)).into());
    }
    let mark = container(icon(ic::CHECK, SENT_MARK * 0.5, p.ok)).width(SENT_MARK).height(SENT_MARK).center_x(SENT_MARK).center_y(SENT_MARK).style(move |_| container::Style {
        background: Some(theme::alpha(p.ok, 0.14).into()),
        border: iced::Border { radius: (SENT_MARK / 2.0).into(), ..iced::Border::default() },
        ..container::Style::default()
    });
    let mut body = column![
        text("Payment sent").size(SENT_TITLE_SIZE).font(SANS_BOLD).color(p.ok),
        text(what.clone()).size(SIZE_M + 2.0).color(p.text).wrapping(iced::widget::text::Wrapping::WordOrGlyph),
    ]
    .spacing(6);
    if !tx.is_empty() {
        body = body.push(
            row![
                text("transaction").size(SIZE_S).color(p.faint),
                text(tx.clone()).size(SIZE_S).font(MONO).color(p.muted).width(Length::Fill).wrapping(iced::widget::text::Wrapping::WordOrGlyph),
                crate::widget::copy_button(p, Message::Copy(tx.clone())),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );
    }
    body = body.push(
        row![action("view in History", Some(Message::Nav(Page::History)), theme::secondary(p)), action("dismiss", Some(Message::SentDismiss), theme::ghost(p))].spacing(8),
    );
    let card = container(row![mark, body].spacing(18).align_y(Alignment::Start))
        .padding(Padding::from([20, 22]))
        .width(Length::Fill)
        .style(move |_| container::Style {
            background: Some(theme::mix(p.bar, p.ok, 0.06).into()),
            border: iced::Border { color: theme::alpha(p.ok, 0.45), width: 1.0, radius: theme::RADIUS_XL.into() },
            ..container::Style::default()
        });
    Some(card.into())
}

/// The wallet's private-vault facts from `pw.status`: (enabled, private recipients, note size in ETH, most notes
/// in one payment).
fn private_facts(app: &App) -> Option<(bool, Vec<String>, String, u64)> {
    let w = app.pay.status.as_ref()?.get("wallet").filter(|w| w.is_object())?;
    Some((w.get("private_enabled").and_then(Value::as_bool) == Some(true), model::strs(w, &["private_recipients"]),
          model::s(w, &["private_note_eth"]).unwrap_or("?").to_owned(), w.get("private_max_notes").and_then(Value::as_u64).unwrap_or(1)))
}

/// The composer's "private" switch (shown when the wallet has a private vault). While on, the planner only knows
/// private payments, so what you type is read as "pay <private contact> N notes" and nothing else.
fn private_switch(app: &App) -> Option<El<'_>> {
    let p = app.ink();
    let (enabled, _, _, _) = private_facts(app)?;
    if !enabled {
        // Shown, but off: the wallet is not connected to the shared vault yet (an owner action in Admin).
        let b = tool(p, crate::icons::Icon::Lock, "Private".into(), p.faint, None);
        return Some(crate::widget::tip(p, b, "off: the admin connects this wallet to the shared vault in Admin", iced::widget::tooltip::Position::Bottom));
    }
    let on = app.private.mode;
    let b = tool(p, crate::icons::Icon::Lock, "Private".into(), if on { p.accent } else { p.muted }, app.ready().then_some(Message::Private(crate::private::Msg::ToggleMode)));
    Some(crate::widget::tip(p, b, "private mode: private-vault payments only", iced::widget::tooltip::Position::Bottom))
}

/// A composer tool: an icon and a short label, flat until hovered.
pub fn tool<'a>(p: Pal, i: crate::icons::Icon, label: String, c: iced::Color, msg: Option<Message>) -> El<'a> {
    let body = row![crate::icons::icon(i, 14.0, c), text(label).size(12.5).color(c)].spacing(6).align_y(Alignment::Center);
    button(body).padding(Padding { top: 4.0, bottom: 4.0, left: 6.0, right: 8.0 }).on_press_maybe(msg).style(theme::ghost(p)).into()
}

fn heading<'a>(p: Pal) -> El<'a> {
    container(
        column![
            crate::icons::mark(),
            crate::widget::gap(13.0),
            text("Ready to move something today?").size(30).color(p.text),
            crate::widget::gap(10.0),
            text(SUBTITLE).size(13.5).color(p.muted),
            crate::widget::gap(56.0),
        ]
        .align_x(Alignment::Center)
        .width(Length::Fill),
    )
    .into()
}

/// The animated placeholder at `ms` since start: which example, how much of it is typed, and whether
/// the caret shows (solid while typing or erasing, blinking while held or between examples).
fn hint(ms: f32) -> String {
    let len = |h: &str| h.chars().count() as f32;
    let span = |h: &str| len(h) * (HINT_TYPE_MS + HINT_ERASE_MS) + HINT_HOLD_MS + HINT_GAP_MS;
    let cycle: f32 = HINTS.iter().map(|h| span(h)).sum();
    let mut x = ms % cycle;
    for h in HINTS {
        if x >= span(h) {
            x -= span(h);
            continue;
        }
        let n = len(h);
        let (typed, solid) = if x < n * HINT_TYPE_MS {
            ((x / HINT_TYPE_MS) as usize + 1, true)
        } else if x < n * HINT_TYPE_MS + HINT_HOLD_MS {
            (n as usize, false)
        } else if x < n * (HINT_TYPE_MS + HINT_ERASE_MS) + HINT_HOLD_MS {
            let erased = ((x - n * HINT_TYPE_MS - HINT_HOLD_MS) / HINT_ERASE_MS) as usize;
            (n as usize - erased.min(n as usize), true)
        } else {
            (0, false)
        };
        let caret = solid || ((x / HINT_BLINK_MS) as u32).is_multiple_of(2);
        let mut out: String = h.chars().take(typed).collect();
        if caret {
            out.push(HINT_CARET);
        }
        return out;
    }
    String::new()
}

/// The request box: the prompt and the editor, then a tool row (context toggle, clear, run).
fn composer(app: &App) -> El<'_> {
    let p = app.ink();
    let running = app.busy();
    let editor = text_editor(&app.user)
        .id(USER_EDITOR)
        .placeholder(if !HINT_ANIMATE { PLACEHOLDER.to_owned() } else if app.hinting() { hint(app.now.saturating_duration_since(app.born).as_secs_f32() * 1000.0) } else { String::new() })
        .on_action(Message::User)
        .font(SANS)
        .size(14.5)
        .min_height(USER_MIN_H)
        .max_height(USER_MAX_H)
        .padding(Padding::from([5, 0]))
        .style(theme::editor(p))
        .key_binding(|kp: KeyPress| {
            if kp.modifiers.command() && matches!(kp.key, keyboard::Key::Named(keyboard::key::Named::Enter)) {
                Some(Binding::Custom(Message::Run))
            } else {
                Binding::from_key_press(kp)
            }
        });
    let prompt = container(crate::icons::mark_at(PROMPT_MARK_W)).padding(Padding { top: 2.0, ..Padding::ZERO });

    let n_ctx = app.docs.len() + usize::from(app.nft_image.is_some());
    let attach_label = match n_ctx {
        0 => "Attach".to_owned(),
        n => format!("{n} attached"),
    };
    let tool = |i: crate::icons::Icon, label: String, c: iced::Color, msg: Option<Message>| tool(p, i, label, c, msg);
    let sep = || -> El<'_> { container(space::horizontal()).width(1).height(14).style(move |_| container::Style { background: Some(if p.dark { theme::COMPOSER_EDGE } else { p.border }.into()), ..container::Style::default() }).into() };
    let attach = crate::widget::tip(
        p,
        tool(crate::icons::Icon::Paperclip, attach_label, if n_ctx > 0 { p.warn } else { p.muted }, Some(Message::ToggleContext)),
        "attach files (PDF, PNG, JPG): read as data only",
        iced::widget::tooltip::Position::Bottom,
    );

    let can_run = !running && app.ready() && !app.user.text().trim().is_empty();
    let has_anything = app.current.is_some() || app.run_error.is_some() || app.conv.is_some() || !app.user.text().trim().is_empty() || n_ctx > 0;
    // The PolicyWallet follows the session: shown as state, not as a switch.
    let mut tools = row![
        attach,
        sep(),
        tool(crate::icons::Icon::Wallet, "PolicyWallet".into(), if app.pay.on() { p.ok } else { p.muted }, None),
        crate::view::gmail::toggle(app),
    ]
    .spacing(6)
    .align_y(Alignment::Center);
    if let Some(sw) = private_switch(app) {
        tools = tools.push(sw);
    }
    tools = tools.push(space::horizontal());
    if has_anything && !running {
        tools = tools.push(sized(text("Clear").size(12.5), 30.0, 10.0).on_press(Message::NewRequest).style(theme::ghost(p)));
    }
    let ink = if p.dark { p.pane } else { iced::Color::WHITE };
    // While a request runs the send button turns into a stop button (a filled square).
    let stoppable = app.live.is_some() || app.conv_busy.is_some();
    let (glyph, msg): (El<'_>, Option<Message>) = if stoppable {
        let square = container(space::horizontal()).width(STOP_SQUARE).height(STOP_SQUARE).style(move |_| container::Style {
            background: Some(ink.into()),
            border: iced::Border { radius: 2.5.into(), ..iced::Border::default() },
            ..container::Style::default()
        });
        (square.into(), (!app.stopping).then_some(Message::Stop))
    } else {
        (crate::icons::icon(crate::icons::Icon::ArrowUp, 15.0, ink), can_run.then_some(Message::Run))
    };
    if !stoppable {
        tools = tools.push(text("ctrl ↵").size(11).font(MONO).color(p.faint));
    }
    let send = button(container(glyph).center_x(Length::Fill).center_y(Length::Fill)).width(30).height(30).padding(0).on_press_maybe(msg).style(theme::send(p));
    tools = tools.push(if stoppable {
        crate::widget::tip(p, send, if app.stopping { "stopping after the current step…" } else { "stop this request" }, iced::widget::tooltip::Position::Bottom)
    } else {
        send.into()
    });

    let mut body = column![row![prompt, editor].spacing(10).align_y(Alignment::Start), crate::widget::gap(14.0), tools];
    if let (true, Some((_, names, note, max))) = (app.private.mode, private_facts(app)) {
        let who = if names.is_empty() { "no private contacts (Admin → Private payments)".to_owned() } else { format!("recipients: {}", names.join(", ")) };
        body = body.push(text(format!("private · {note} ETH notes, max {max} · {who}")).size(SIZE_XS).color(p.faint).wrapping(text::Wrapping::WordOrGlyph));
    }
    container(body)
        .padding(Padding { top: 16.0, bottom: 12.0, left: 16.0, right: 12.0 })
        .width(Length::Fill)
        .style(move |_| theme::composer(p))
        .into()
}

/// Index of the first example request containing one of `words` (case-insensitive), so a card can fill the box.
fn find_example(app: &App, words: &[&str]) -> Option<usize> {
    let ex = app.samples.as_ref()?;
    model::arr(ex, &["examples"]).iter().position(|e| {
        let r = model::s(e, &["request"]).unwrap_or("").to_lowercase();
        words.iter().any(|w| r.contains(w))
    })
}

/// Variant 1: three feature cards under the request box (Figma `Noir/FeatureCard`).
fn features(app: &App) -> El<'_> {
    use crate::icons::{Icon, icon as ico};
    let p = app.ink();
    let live = app.live.is_some();
    let cards: [(Icon, &str, &str, &str, &[&str]); 3] = [
        (Icon::Send, "Send", "Send to a contact", "Names from your address book only.", &["send"]),
        (Icon::Link, "Ask", "Check your balance", "Read the PolicyWallet balance and what is left to spend today.", &["balance"]),
        (Icon::Mail, "Attach", "Pay from an email", "Attach an invoice; read as data.", &["invoice", "email"]),
    ];
    let mut r = row![].spacing(10);
    for (i, tag, title, note, words) in cards {
        let top = row![
            container(ico(i, 14.0, p.muted)).width(28).height(28).center_x(28).center_y(28).style(move |_| container::Style {
                background: Some(p.btn.into()),
                border: iced::Border { color: p.border, width: 1.0, radius: theme::RADIUS.into() },
                ..container::Style::default()
            }),
            space::horizontal(),
            container(text(tag).size(11).color(p.text)).padding(Padding::from([3, 9])).style(move |_| container::Style {
                background: Some(p.btn.into()),
                border: iced::Border { radius: 6.0.into(), ..iced::Border::default() },
                ..container::Style::default()
            }),
        ]
        .align_y(Alignment::Center);
        let body = column![top, crate::widget::gap(0.0), text(title).size(14).font(crate::theme::UI_SEMIBOLD).color(p.text), text(note).size(12.5).color(p.muted)].spacing(6);
        let msg = find_example(app, words).filter(|_| !live).map(Message::Example);
        r = r.push(
            button(body).width(Length::FillPortion(1)).height(148).padding(14).on_press_maybe(msg).style(theme::tile(p)),
        );
    }
    r.into()
}

fn pill<'a>(label: String, c: iced::Color) -> El<'a> {
    container(row![dot(c), text(label).size(11.5).color(c)].spacing(6).align_y(Alignment::Center))
        .padding(Padding::from([3, 9]))
        .style(move |_| container::Style { background: Some(theme::alpha(c, 0.12).into()), border: iced::Border { radius: 10.0.into(), ..iced::Border::default() }, ..container::Style::default() })
        .into()
}

fn icon_box<'a>(p: Pal, i: crate::icons::Icon, tinted: bool) -> El<'a> {
    let (bg, line, fg) = if tinted { (theme::alpha(p.accent, 0.12), theme::alpha(p.accent, 0.3), p.accent) } else { (p.btn, p.border, p.muted) };
    container(crate::icons::icon(i, 15.0, fg))
        .width(32)
        .height(32)
        .center_x(32)
        .center_y(32)
        .style(move |_| container::Style { background: Some(bg.into()), border: iced::Border { color: line, width: 1.0, radius: theme::RADIUS.into() }, ..container::Style::default() })
        .into()
}

fn list_card<'a>(p: Pal, head: El<'a>, rows: Vec<El<'a>>) -> El<'a> {
    let mut col = column![container(head).padding(Padding { bottom: 6.0, left: 10.0, right: 10.0, ..Padding::ZERO })].spacing(4);
    for r in rows {
        col = col.push(r);
    }
    container(col).padding(Padding { top: 14.0, bottom: 8.0, left: 8.0, right: 8.0 }).width(Length::Fill).style(move |_| theme::wallet_card(p)).into()
}

fn list_row<'a>(p: Pal, left: El<'a>, title: String, sub: String, right: El<'a>, msg: Option<Message>) -> El<'a> {
    let mid = column![text(title).size(13.5).color(p.text).wrapping(text::Wrapping::None), text(sub).size(11.5).color(p.faint).wrapping(text::Wrapping::None)].spacing(3).width(Length::Fill);
    button(container(row![left, mid, right].spacing(12).align_y(Alignment::Center)).clip(true))
        .width(Length::Fill)
        .padding(Padding::from([9, 10]))
        .on_press_maybe(msg)
        .style(theme::side(p, false))
        .into()
}

/// Recents (variant 2): the newest run of each distinct request. A row opens that run on Query.
fn recent(app: &App) -> El<'_> {
    use crate::icons::Icon;
    let p = app.ink();
    let live = app.live.is_some();
    let key = |t: &str| t.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let mut seen = std::collections::HashSet::new();
    let runs: Vec<&Value> = app.history.iter().filter(|r| seen.insert(key(model::s(r, &["title"]).unwrap_or("")))).take(RECENT_SHOWN).collect();
    let all: El<'_> = if app.history.is_empty() {
        space::horizontal().into()
    } else {
        button(text("View all →").size(12.5).color(p.muted)).padding(0).on_press(Message::Nav(Page::History)).style(theme::ghost(p)).into()
    };
    let head = row![text("Recents").size(13.5).font(crate::theme::UI_SEMIBOLD).color(p.text), space::horizontal(), all].align_y(Alignment::Center).into();
    if runs.is_empty() {
        return list_card(p, head, vec![container(text("Nothing here yet. Your first run will show up here.").size(12.5).color(p.muted)).padding(Padding::from([8, 10])).into()]);
    }
    let rows = runs
        .into_iter()
        .map(|r| {
            let (tone, verdict) = model::summary_verdict(r);
            let id = model::s(r, &["run_id"]).unwrap_or("").to_owned();
            let title = model::one_line(model::s(r, &["title"]).unwrap_or(""), RECENT_TITLE_CHARS);
            let low = title.to_lowercase();
            let i = if low.contains("email") || low.contains("invoice") { Icon::Mail } else if low.contains("balance") { Icon::Wallet } else if matches!(tone, theme::Tone::Warn) { Icon::Message } else { Icon::Send };
            let when = model::ago(model::s(r, &["created_at"]).unwrap_or(""));
            let c = if matches!(tone, theme::Tone::Neutral) { p.muted } else { p.tone(tone) };
            list_row(
                p,
                icon_box(p, i, false),
                if title.is_empty() { "(empty request)".into() } else { title },
                format!("{} · {when}", model::one_line(&verdict, 34)),
                pill(model::one_line(&model::lower_first(&verdict), 14), c),
                (!live).then_some(Message::Recall(id)),
            )
        })
        .collect();
    list_card(p, head, rows)
}

/// Quick actions (variant 2): examples from the samples; a row fills the request box (and attaches its email).
fn quick(app: &App) -> El<'_> {
    use crate::icons::Icon;
    let p = app.ink();
    let live = app.live.is_some();
    let examples: Vec<(usize, &Value)> = app.samples.as_ref().map(|s| model::arr(s, &["examples"]).iter().enumerate().take(QUICK_SHOWN.min(4)).collect()).unwrap_or_default();
    let head = text("Quick actions").size(13.5).font(crate::theme::UI_SEMIBOLD).color(p.text).into();
    if examples.is_empty() {
        return list_card(p, head, vec![text("Loading examples…").size(12.5).color(p.muted).into()]);
    }
    let rows = examples
        .into_iter()
        .map(|(i, ex)| {
            let req = model::s(ex, &["request"]).unwrap_or("").to_owned();
            let low = req.to_lowercase();
            let attached = model::get(ex, &["attachment"]).is_some();
            let ic = if attached { Icon::Paperclip } else if low.contains("balance") { Icon::Wallet } else if low.contains("don't") || low.contains("never") { Icon::Shield } else { Icon::Send };
            list_row(
                p,
                icon_box(p, ic, true),
                model::one_line(&req, TILE_TITLE_CHARS),
                model::one_line(model::s(ex, &["note"]).unwrap_or(""), TILE_NOTE_CHARS),
                crate::icons::icon(Icon::ChevronRight, 14.0, p.faint),
                (!live).then_some(Message::Example(i)),
            )
        })
        .collect();
    list_card(p, head, rows)
}

fn context(app: &App) -> El<'_> {
    let p = app.ink();
    let docs = column(app.docs.iter().enumerate().map(|(i, d)| {
        let kind = match d.body {
            DocBody::Text(_) => "text",
            DocBody::Bytes(_) => "bytes",
            DocBody::Pdf(_) => "PDF",
        };
        row![
            icon(ic::DOC, SIZE_M, p.faint),
            text(model::one_line(&d.name, 60)).size(SIZE_M),
            text(format!("{} · {kind}", model::human_bytes(d.size))).size(SIZE_XS).color(p.faint),
            space::horizontal(),
            sized(text("×").size(SIZE_M), theme::BTN_H_XS, theme::BTN_PX_XS).on_press(Message::RemoveDoc(i)).style(theme::ghost(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    }))
    .spacing(2);
    let nft = app.nft_image.as_ref().map(|d| {
        row![
            icon(ic::DOC, SIZE_M, p.accent),
            text(model::one_line(&d.name, 60)).size(SIZE_M),
            text(format!("{} · NFT image", model::human_bytes(d.size))).size(SIZE_XS).color(p.faint),
            space::horizontal(),
            sized(text("×").size(SIZE_M), theme::BTN_H_XS, theme::BTN_PX_XS).on_press(Message::RemoveNftImage).style(theme::ghost(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
    });

    let tools = row![
        action("add file", Some(Message::AttachPick), theme::secondary(p)),
        space::horizontal(),
        container(text_input("label (optional)", &app.label).on_input(Message::Label).size(SIZE_M).padding(theme::INPUT_PAD).style(theme::input(p))).width(LABEL_WIDTH),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    container(
        column![
            row![
                text("Attached").size(SIZE_M).font(UI_SEMIBOLD).color(p.text),
                text("the planner never sees their content").size(SIZE_XS).color(p.faint),
                space::horizontal(),
                sized(text("hide").size(SIZE_XS), theme::BTN_H_XS, theme::BTN_PX_XS).on_press(Message::ToggleContext).style(theme::ghost(p))
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            docs,
        ]
        .push(nft.map(El::from).unwrap_or_else(|| space::vertical().height(0).into()))
        .push(tools)
        .spacing(8),
    )
    .padding(Padding::from([10, 12]))
    .width(Length::Fill)
    .style(move |_| theme::card_tone(p, p.faint))
    .into()
}
