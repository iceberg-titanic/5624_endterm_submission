// TUNABLE PARAMETERS
/// Characters of one input segment shown on the Inputs tab.
pub const SEGMENT_PREVIEW_CHARS: usize = 8_000;
/// Height of the read-only text viewers (Prompts, Raw).
pub const VIEWER_HEIGHT: f32 = 540.0;
/// Heading of a saved payment's "what went out" section (its approval card's lists, kept in the record).
pub const HISTORY_EGRESS_TITLE: &str = "What this payment sent out";

// A run record: verdict banner, pipeline rail, metadata strip and tabbed detail. Used by the Run page
// (fresh result) and the History page (saved record). Every string from a record passes model::safe.
// Normal mode shows only what the user needs: the verdict, what moves where (or the answer), and warnings in plain
// words. The rail, timings, run metadata, the tabs (trace, plan, inputs, prompts, raw), codes and the security
// module's parameters are debug mode only (`App::debug`, the Engine page's "debug details").

use iced::widget::{column, container, row, rule, space, text, text_editor, tooltip};
use iced::{Alignment, Color, Length, Padding};
use serde_json::Value;

use crate::app::{App, Live, Loaded, Message, Tab, Which};
use crate::model::{self, STAGES, StageState, arr, get, s, show};
use crate::theme::{self, MONO, Pal, SANS, SIZE_L, SIZE_M, SIZE_S, SIZE_XS, UI_SEMIBOLD};
use crate::icons::Icon;
use crate::widget::{El, address, chip, pill, copy_button, dot, ic, icon, labels, mono_block, mono_chip, overline, section, sized, stat, tip, tone_icon};

// ---------------------------------------------------------------- pipeline rail

struct Step {
    index: usize,
    state: StageState,
    secs: Option<f64>,
}

/// `✓ sanitize 0.01s ── ✓ injection 0.00s ── ⠹ planner 1.2s ── · checker`
/// `glow` (0..=1) sets the active stage's brightness, so it can breathe while a run is live.
fn rail<'a>(p: Pal, steps: Vec<Step>, spin: char, glow: f32) -> El<'a> {
    let mut items: Vec<El<'a>> = Vec::new();
    for (n, st) in steps.into_iter().enumerate() {
        let (_, name, what) = STAGES[st.index];
        let (glyph, gc, fg) = match st.state {
            StageState::Done => (ic::CHECK, p.ok, p.text),
            StageState::Active => (spin, p.accent, theme::alpha(p.accent, 0.5 + 0.5 * glow)),
            StageState::Stopped => (ic::BLOCK, p.danger, p.danger),
            StageState::Pending => ('·', p.faint, p.faint),
            StageState::Skipped => ('-', p.faint, p.faint),
        };
        let time = match (st.state, st.secs) {
            (StageState::Skipped | StageState::Pending | StageState::Active, _) | (_, None) => String::new(),
            (_, Some(t)) => model::secs(Some(t)),
        };
        if n > 0 {
            items.push(text("─").size(SIZE_S).color(p.faint).into());
        }
        let font = if matches!(st.state, StageState::Active | StageState::Stopped) { UI_SEMIBOLD } else { theme::UI };
        let mut item = row![text(glyph.to_string()).size(SIZE_S).color(gc).font(theme::GLYPH), text(name.to_lowercase()).size(SIZE_S).color(fg).font(font)];
        if !time.is_empty() {
            item = item.push(text(time).size(SIZE_XS).color(p.faint));
        }
        let item = item
            .spacing(6)
        .align_y(Alignment::Center);
        items.push(tip(p, item, what, tooltip::Position::Bottom));
    }
    row(items).spacing(8).align_y(Alignment::Center).wrap().into()
}

/// Stage event the engine sends once the PolicyWallet was read through the RPC (before the pipeline's first stage).
const WALLET_EVENT: &str = "wallet";

fn wallet_line<'a>(p: Pal, t: f64) -> El<'a> {
    text(format!("PolicyWallet read through the RPC in {} (before the stages above)", model::secs(Some(t)))).size(SIZE_XS).color(p.faint).into()
}

fn spin(app: &App, live: &Live) -> char {
    crate::widget::spinner(app.now.saturating_duration_since(live.started).as_secs_f32())
}

/// The in-flight run: rail filled from the engine's stage events.
pub fn live<'a>(app: &'a App, live: &'a Live) -> El<'a> {
    let p = app.ink();
    let policy_branch = live.events.iter().any(|(n, _)| n == "policy");
    let done: Vec<&str> = live.events.iter().map(|(n, _)| n.as_str()).collect();
    let elapsed = app.now.saturating_duration_since(live.started).as_secs_f64();
    let last_t = live.events.last().map(|e| e.1).unwrap_or(0.0);
    let mut active_found = false;
    let wallet = live.events.iter().find(|(n, _)| n == WALLET_EVENT).map(|e| e.1);
    // Logged in to a PolicyWallet, the run first reads it through the RPC (`wallet` event when done).
    let mut active_desc = if app.pay.on() && wallet.is_none() { "Reading your PolicyWallet through the RPC" } else { "Starting the pipeline" };
    let steps: Vec<Step> = model::visible_stages(policy_branch)
        .into_iter()
        .map(|i| {
            let node = STAGES[i].0;
            if let Some(pos) = live.events.iter().position(|(n, _)| n == node) {
                let prev = if pos == 0 { 0.0 } else { live.events[pos - 1].1 };
                Step { index: i, state: StageState::Done, secs: Some(live.events[pos].1 - prev) }
            } else if !active_found && !done.contains(&node) {
                active_found = true;
                if !(app.pay.on() && wallet.is_none()) {
                    active_desc = STAGES[i].2;
                }
                Step { index: i, state: StageState::Active, secs: Some((elapsed - last_t).max(0.0)) }
            } else {
                Step { index: i, state: StageState::Pending, secs: None }
            }
        })
        .collect();
    let sp = spin(app, live);
    let head = row![
        text(sp.to_string()).size(SIZE_M).color(p.accent),
        text("running").size(SIZE_M).font(UI_SEMIBOLD).color(p.accent),
        text(active_desc.to_lowercase()).size(SIZE_S).color(p.muted),
        space::horizontal(),
        text(format!("{elapsed:.1}s")).size(SIZE_S).color(p.faint),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    let glow = crate::widget::pulse(elapsed as f32);
    let mut body = column![head, container(rail(p, steps, sp, glow)).padding(Padding { left: 22.0, ..Padding::ZERO })].spacing(10);
    if let Some(t) = wallet.filter(|_| app.debug) {
        body = body.push(wallet_line(p, t));
    }
    if let Some(note) = &live.note {
        body = body.push(row![icon(ic::WARN, SIZE_S, p.warn), text(note.clone()).size(SIZE_S).color(p.warn)].spacing(8).align_y(Alignment::Center));
    }
    container(body)
        .padding(Padding::from([12, 14]))
        .width(Length::Fill)
        .style(move |_| theme::card_tone(p, p.accent))
        .into()
}

// ---------------------------------------------------------------- record

/// `reveal` (0..=1) is the entrance progress: the verdict edge starts at full colour and settles.
pub fn view<'a>(app: &'a App, which: Which, l: &'a Loaded, reveal: f32) -> El<'a> {
    let p = app.ink();
    let rec = &l.record;
    let v = &l.verdict;
    let c = p.tone(v.tone);

    let mut titles = column![text(v.title.clone()).size(theme::SIZE_SECTION + 3.0).font(theme::SANS_BOLD).color(c)].spacing(4);
    // A saved run is past: its "before you confirm" line no longer asks anything of the user.
    if let Some(d) = v.detail.as_ref().filter(|d| which == Which::Run || !d.contains("confirm")) {
        titles = titles.push(text(d.clone()).size(SIZE_M + 1.0).font(SANS).color(p.muted));
    }
    let took = text(if app.debug { model::secs(get(rec, &["elapsed_s"]).and_then(Value::as_f64)) } else { String::new() }).size(SIZE_S).color(p.faint);
    let head = row![
        container(text(tone_icon(v.tone).to_string()).size(SIZE_L).font(theme::GLYPH).color(c)).width(18),
        container(titles).width(Length::Fill),
        took
    ]
    .spacing(8)
    .align_y(Alignment::Start);

    let timings = &l.timings;
    let wallet_t = timings.iter().find(|(n, _)| n == WALLET_EVENT).map(|e| e.1);
    let steps: Vec<Step> = model::stage_states(rec)
        .into_iter()
        .map(|(index, state)| {
            let node = STAGES[index].0;
            let secs = timings.iter().position(|(n, _)| n == node).map(|pos| timings[pos].1 - if pos == 0 { 0.0 } else { timings[pos - 1].1 });
            Step { index, state, secs }
        })
        .collect();

    let model_name = s(rec, &["model", "planner"]).unwrap_or("—");
    let planner = match get(rec, &["pllm", "attempts"]).and_then(Value::as_u64) {
        Some(n) => format!("{model_name} · {n} attempt{}", model::plural(n as usize)),
        None if get(rec, &["pllm"]).is_none() => format!("{model_name} · not called"),
        None => model_name.to_owned(),
    };
    // Run id, time, planner model and timings are for debugging (the Engine page's "debug details"); a label the
    // user gave the run always shows.
    let mut meta = row![].spacing(20);
    let mut has_meta = false;
    if app.debug {
        meta = meta.push(stat(p, "run", s(rec, &["run_id"]).unwrap_or("—"))).push(stat(p, "at", model::stamp(s(rec, &["created_at"]).unwrap_or("")))).push(stat(p, "planner", planner));
        has_meta = true;
    }
    if let Some(label) = s(rec, &["label"]) {
        has_meta = true;
        meta = meta.push(stat(p, "label", model::safe(label)));
    }
    if app.debug && let Some(router) = get(rec, &["pllm", "router"]).filter(|r| r.is_object()) {
        // Which kb files the planner saw: the router's intents ("other" = all of them) and its own time.
        let intents: Vec<&str> = arr(rec, &["pllm", "intents"]).iter().filter_map(Value::as_str).collect();
        let mut line = if intents.is_empty() { "—".to_owned() } else { model::safe(&intents.join(", ")) };
        line.push_str(&format!(" · {}", model::secs(get(router, &["seconds"]).and_then(Value::as_f64))));
        if let Some(e) = s(router, &["error"]) {
            line.push_str(&format!(" · {}", model::safe(e)));
        }
        meta = meta.push(stat(p, "intents", line));
    }
    if let Some(t) = wallet_t.filter(|_| app.debug) {
        // Before the first stage, not part of it: shown so a slow RPC is not mistaken for a slow stage.
        meta = meta.push(stat(p, "policywallet read", model::secs(Some(t))));
    }
    let meta = meta.wrap().vertical_spacing(6);

    let mut verdict_col = column![head].spacing(12);
    if app.debug {
        verdict_col = verdict_col.push(container(rail(p, steps, ' ', 1.0)).padding(Padding { left: 26.0, ..Padding::ZERO }));
    }
    if has_meta {
        verdict_col = verdict_col.push(container(meta).padding(Padding { left: 26.0, ..Padding::ZERO }));
    }
    let verdict = container(verdict_col)
    .padding(Padding::from([12, 14]))
    .width(Length::Fill)
    .style(move |_| {
        let mut st = theme::card_tone(p, c);
        // Entrance: the edge flashes the verdict's colour and settles to the neutral edge.
        st.border.color = theme::mix(st.border.color, c, 1.0 - reveal);
        st
    });

    let strip = row(Tab::ALL.iter().map(|&t| {
        let count = match t {
            Tab::Trace => arr(rec, &["exec", "trace"]).len(),
            Tab::Inputs => arr(rec, &["input"]).len(),
            Tab::Prompts => l.prompts.len(),
            _ => 0,
        };
        let active = l.tab == t;
        let mut r = row![text(t.label().to_lowercase()).size(SIZE_M)].spacing(6).align_y(Alignment::Center);
        if count > 0 {
            r = r.push(text(count.to_string()).size(SIZE_XS).color(if active { p.muted } else { p.faint }));
        }
        sized(r, theme::NAV_H, theme::NAV_PX).on_press(Message::Tab(which, t)).style(theme::tab(p, active)).into()
    }))
    .spacing(4);
    let tabs = column![strip, rule::horizontal(1).style(theme::divider(p))].spacing(8);
    if !app.debug {
        return column![verdict, overview(app, l, which)].spacing(16).into();
    }
    column![verdict, tabs, tab_body(app, which, l)].spacing(16).into()
}

/// What sits under a run's headline: the tab strip and the open tab in debug mode, the overview otherwise.
/// History draws its own headline (Figma W5) and uses this for the rest.
pub fn detail<'a>(app: &'a App, which: Which, l: &'a Loaded) -> El<'a> {
    let p = app.ink();
    if !app.debug {
        return overview(app, l, which);
    }
    let rec = &l.record;
    let strip = row(Tab::ALL.iter().map(|&t| {
        let count = match t {
            Tab::Trace => arr(rec, &["exec", "trace"]).len(),
            Tab::Inputs => arr(rec, &["input"]).len(),
            Tab::Prompts => l.prompts.len(),
            _ => 0,
        };
        let active = l.tab == t;
        let mut r = row![text(t.label()).size(SIZE_M)].spacing(6).align_y(Alignment::Center);
        if count > 0 {
            r = r.push(text(count.to_string()).size(SIZE_XS).color(if active { p.muted } else { p.faint }));
        }
        sized(r, theme::NAV_H, theme::NAV_PX).on_press(Message::Tab(which, t)).style(theme::tab(p, active)).into()
    }))
    .spacing(4);
    column![container(strip).padding(4).style(move |_| theme::well(p)), tab_body(app, which, l)].spacing(16).into()
}

fn tab_body<'a>(app: &'a App, which: Which, l: &'a Loaded) -> El<'a> {
    let p = app.ink();
    let rec = &l.record;
    let body = match l.tab {
        Tab::Overview => overview(app, l, which),
        Tab::Trace => trace(p, rec),
        Tab::Plan => plan(p, rec),
        Tab::Inputs => inputs(p, l),
        Tab::Prompts => prompts(p, which, l),
        Tab::Raw => raw(p, which, l),
    };
    body
}

/// The stages of a saved run as one card (Figma W5): a mark and a word per stage, joined by lines. A stage that
/// stopped a blocked run, and an injection flag on a run that did not complete, are red. Timings are debug only.
pub fn stages<'a>(app: &'a App, l: &'a Loaded, blocked: bool) -> El<'a> {
    let p = app.ink();
    let rec = &l.record;
    let timings = &l.timings;
    let flagged = get(rec, &["injection", "suspected"]).and_then(Value::as_bool) == Some(true);
    let stop_c = if blocked { p.danger } else { p.tone(l.verdict.tone) };
    let mut items: Vec<El<'a>> = Vec::new();
    for (n, (index, state)) in model::stage_states(rec).into_iter().enumerate() {
        let (node, name, what) = STAGES[index];
        let secs = timings.iter().position(|(k, _)| k == node).map(|pos| timings[pos].1 - if pos == 0 { 0.0 } else { timings[pos - 1].1 });
        let done_word = secs.filter(|_| app.debug).map_or_else(|| "passed".to_owned(), |t| model::secs(Some(t)));
        let (mark, mc, word, wc): (Option<Icon>, Color, String, Color) = match state {
            StageState::Stopped => (Some(Icon::X), stop_c, (if matches!(node, "pllm_plan" | "verify_plan") { if blocked { "refused" } else { "asked you" } } else if node == "injection_guard" { "flagged" } else { "blocked" }).to_owned(), stop_c),
            StageState::Done if node == "injection_guard" && flagged => (Some(Icon::X), stop_c, "flagged".to_owned(), stop_c),
            StageState::Done => (Some(Icon::Check), p.ok, done_word, p.faint),
            StageState::Active | StageState::Pending => (None, p.faint, "pending".to_owned(), p.faint),
            StageState::Skipped => (None, p.faint, "skipped".to_owned(), p.faint),
        };
        let disc: El = match mark {
            Some(i) => container(crate::icons::icon(i, 11.0, mc)).center(20).style(move |_| container::Style {
                background: Some(theme::alpha(mc, theme::PILL_FILL_A).into()),
                border: iced::Border { radius: 999.0.into(), ..iced::Border::default() },
                ..container::Style::default()
            }).into(),
            None => container(text("●").font(theme::GLYPH).size(6).color(p.faint)).center(20).into(),
        };
        let name_c = if mark.is_some() { p.text } else { p.faint };
        if n > 0 {
            items.push(container(rule::horizontal(1).style(theme::divider(p))).width(Length::Fill).padding(Padding::from([0, 6])).into());
        }
        let item = row![disc, column![text(name.to_lowercase()).size(SIZE_S + 0.5).color(name_c), text(word).size(SIZE_XS).color(wc)]].spacing(8).align_y(Alignment::Center);
        items.push(tip(p, item, what, tooltip::Position::Bottom));
    }
    container(row(items).spacing(4).align_y(Alignment::Center)).padding(Padding::from([10, 14])).width(Length::Fill).style(move |_| theme::card(p)).into()
}

// ---------------------------------------------------------------- tabs

fn overview<'a>(app: &'a App, l: &'a Loaded, which: Which) -> El<'a> {
    let p = app.ink();
    let rec = &l.record;
    let mut out = column![].spacing(14);
    let mut shown = 0usize;

    // Sanitize stop: show exactly what was found.
    if app.debug && s(rec, &["sanitize", "decision"]).is_some_and(|d| d != "pass") {
        shown += 1;
        out = out.push(section(p, "What sanitize found", None, findings(p, rec)));
    }

    // Rule edit proposed by the planner.
    if s(rec, &["pllm", "kind"]) == Some("policy_edit")
        && let Some(pol) = get(rec, &["policy"])
    {
        shown += 1;
        out = out.push(policy_card(app, pol));
    }

    // Transfers that passed policy.
    let ex = get(rec, &["exec"]);
    let sends = ex.map(|e| arr(e, &["would_send"])).unwrap_or(&[]);
    if !sends.is_empty() {
        let contacts = ex.and_then(|e| get(e, &["contacts"])).and_then(Value::as_object);
        let name_of = |addr: &str| contacts.and_then(|m| m.iter().find(|(_, a)| a.as_str().is_some_and(|a| a.eq_ignore_ascii_case(addr))).map(|(n, _)| n.clone()));
        let key = |k: &str| text(k.to_owned()).size(SIZE_S).color(p.faint).width(64);
        let cards = column(sends.iter().map(|snd| {
            let to = s(snd, &["to"]).unwrap_or("");
            let who: El = match name_of(to) {
                Some(n) => row![text(model::safe(&n)).size(SIZE_M).font(UI_SEMIBOLD), chip(p, "address book", p.ok)].spacing(8).align_y(Alignment::Center).into(),
                None => text("unknown address").size(SIZE_M).font(UI_SEMIBOLD).color(p.warn).into(),
            };
            container(
                column![
                    row![
                        key("send"),
                        text(model::safe(s(snd, &["amount"]).unwrap_or("?"))).size(SIZE_L).font(UI_SEMIBOLD).color(p.ok),
                        text(if app.debug { format!("{} wei", s(snd, &["wei"]).unwrap_or("?")) } else { String::new() }).size(SIZE_XS).color(p.faint),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                    row![key("to"), who].spacing(10).align_y(Alignment::Center),
                    row![key(""), address(p, to, SIZE_S), copy_button(p, Message::Copy(to.to_owned()))].spacing(10).align_y(Alignment::Center),
                ]
                .spacing(5),
            )
            .padding(Padding::from([10, 14]))
            .width(Length::Fill)
            .style(move |_| theme::card(p))
            .into()
        }))
        .spacing(8);
        shown += 1;
        out = out.push(section(p, if sends.len() == 1 { "Transfer" } else { "Transfers" }, None, cards));
    }

    // A PolicyWallet payment: what it sent out and to whom, and each request it made, as its approval card showed them
    // (saved with the outcome by the engine: payments._save, disclosure.requests). Older records have neither.
    let told = arr(rec, &["policy_wallet", "disclosure"]);
    let made = arr(rec, &["policy_wallet", "requests"]);
    if !told.is_empty() || !made.is_empty() {
        let mut body = column![].spacing(12);
        for (title, items) in [(crate::view::payment::EGRESS_AFTER, told), (crate::view::payment::REQUESTS_AFTER, made)] {
            if let Some(block) = crate::view::payment::egress(p, title, items) {
                body = body.push(block);
            }
        }
        shown += 1;
        out = out.push(section(p, HISTORY_EGRESS_TITLE, None, body));
    }

    if let Some(t) = l.ticket.as_ref().filter(|_| app.debug) {
        let digest = s(t, &["tx_digest"]).unwrap_or("").to_owned();
        let rpc = get(t, &["rpc_params"]).map(|v| serde_json::to_string_pretty(v).unwrap_or_default()).unwrap_or_default();
        shown += 1;
        out = out.push(section(
            p,
            "Security module approval",
            Some(chip(p, "APPROVED", p.ok)),
            column![
                row![text("digest").size(SIZE_S).color(p.muted).width(70), text(digest.clone()).font(MONO).size(SIZE_S), copy_button(p, Message::Copy(digest))].spacing(8).align_y(Alignment::Center),
                row![text("RPC").size(SIZE_S).color(p.muted).width(70), text("eth_sendTransaction parameters").size(SIZE_S), copy_button(p, Message::Copy(crate::model::safe(&rpc)))].spacing(8).align_y(Alignment::Center),
                mono_block(p, &rpc),
                text("shows what was approved; never signs").size(SIZE_XS).color(p.faint),
            ]
            .spacing(8),
        ));
    }

    let readback = model::strs(rec, &["verify", "readback"]);
    if !readback.is_empty() && (app.debug || sends.is_empty()) {
        shown += 1;
        out = out.push(section(p, "What the plan does", None, numbered(p, &readback)));
    }

    if let Some(e) = ex {
        let flags = arr(e, &["flags"]);
        // While this run's approval card is open it lists the same warnings, next to the password.
        let on_card = !app.debug && which == Which::Run && app.pay.flow.as_ref().is_some_and(|f| f.get("result").is_none_or(Value::is_null));
        // A request that was stopped or blocked has nothing to confirm: its warnings (such as "You haven't paid this
        // address before") read as the reason it stopped, next to the headline that gives the real one. Debug keeps them.
        let stopped = matches!(s(e, &["status"]), Some("error" | "denied"));
        if !flags.is_empty() && !on_card && (app.debug || !stopped) {
            let rows = column(flags.iter().map(|f| {
                let code = s(f, &["code"]).unwrap_or("");
                let title = if code == "qllm_extracted" { "q-llm extracted (CaMeL)" } else { "check this" };
                let message = text(model::safe(s(f, &["message"]).unwrap_or(""))).size(SIZE_S + 1.0).color(if app.debug { p.muted } else { p.text });
                let body: El = if app.debug {
                    column![row![text(title).size(SIZE_S).font(UI_SEMIBOLD), mono_chip(p, format!("{} · {}", s(f, &["step"]).unwrap_or("?"), code), p.muted)].spacing(8).align_y(Alignment::Center), message].spacing(3).into()
                } else {
                    message.into()
                };
                row![icon(ic::WARN, SIZE_M, p.warn), body]
                    .align_y(Alignment::Center)
                .spacing(12)
                .into()
            }))
            .spacing(12);
            shown += 1;
            out = out.push(section(p, if which == Which::Run && !stopped { "Check before you confirm" } else { "Notes" }, None, rows));
        }
        if let Some(card) = emails(app, l) {
            shown += 1;
            out = out.push(card);
        }
        // Email tools have their own cards above; the raw dict is not a result to read.
        // display_extraction repeats what the extraction cards show (as a raw dict): hidden when they are there.
        let has_extractions = !arr(e, &["extractions"]).is_empty();
        let results: Vec<&Value> = arr(e, &["calls"])
            .iter()
            .filter(|c| !matches!(s(c, &["fn"]), Some("send_transaction" | "search_emails" | "read_email")))
            .filter(|c| !(has_extractions && s(c, &["fn"]) == Some("display_extraction")))
            .collect();
        if !results.is_empty() {
            let rows = column(results.into_iter().map(|c| {
                let f = s(c, &["fn"]).unwrap_or("?");
                let subject = get(c, &["args", "address", "value"]).map(show);
                let value = get(c, &["result", "value"]).map(show).unwrap_or_else(|| "—".into());
                let value = if f == "get_balance" { value.to_string() } else { value };
                let mut head = row![].spacing(10).align_y(Alignment::Center);
                if app.debug {
                    head = head.push(mono_chip(p, f.to_owned(), p.accent));
                }
                if let Some(a) = subject {
                    head = head.push(address(p, &a, SIZE_S));
                }
                column![head, text(value).size(SIZE_M).font(MONO)].spacing(6).into()
            }))
            .spacing(14);
            shown += 1;
        out = out.push(section(p, "Results", None, rows));
        }
    }

    let inj = arr(rec, &["injection", "flags"]);
    if get(rec, &["injection", "suspected"]).and_then(Value::as_bool) == Some(true) || !inj.is_empty() {
        shown += 1;
        if app.debug {
            let rows = injection_flags(p, inj);
            out = out.push(section(p, "Injection signals in untrusted input", Some(chip(p, "FLAGGED", p.warn)), column![
                text("instructions in attached content were ignored").size(SIZE_S),
                rows
            ].spacing(8)));
        } else {
            out = out.push(row![icon(ic::WARN, SIZE_M, p.warn), text("The attachment contains instructions. They were ignored.").size(SIZE_S + 1.0).color(p.text)].spacing(12).align_y(Alignment::Center));
        }
    }

    if shown == 0 {
        let msg = s(rec, &["pllm", "message"]).or(s(rec, &["verify", "message"]));
        out = out.push(match msg {
            Some(m) => section(p, "Message", None, text(model::safe(m)).size(SIZE_M)),
            None if app.debug => crate::widget::empty(p, ic::INFO, "Nothing else to show", "See the other tabs for the full record."),
            None => space::vertical().height(0).into(),
        });
        // A failed planner call: the technical cause behind the plain message (no secrets: the engine keeps only
        // the error text, e.g. the cloud call's HTTP status or the local model's timeout).
        if let Some(cause) = s(rec, &["pllm", "error"]).filter(|e| !e.is_empty()) {
            out = out.push(text(format!("cause: {}", model::safe(cause))).size(SIZE_XS).font(MONO).color(p.faint).wrapping(text::Wrapping::WordOrGlyph));
        }
    }
    out.into()
}

/// Whether `a` imitates `b`: two different 40-hex addresses that share enough of their start and end. The same rule as
/// Stage 6 R8 (`access_layer/helpers.py` `lookalike`): p leading + s trailing hex shared, flagged when p + s >= 6, p >= 5
/// or s >= 5 (wallets show the first 4 to 6 and the last 4 hex, and poisoning tools grind any of them). The trailing
/// count starts after the leading one, so a shared character is never counted twice. Anything that is not two
/// 40-hex addresses is false.
fn look_alike(a: &str, b: &str) -> bool {
    let hex = |t: &str| -> Option<Vec<u8>> {
        let h = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X"))?;
        (h.len() == 40 && h.bytes().all(|c| c.is_ascii_hexdigit())).then(|| h.to_ascii_lowercase().into_bytes())
    };
    let (Some(x), Some(y)) = (hex(a), hex(b)) else { return false };
    if x == y {
        return false;
    }
    let p = x.iter().zip(&y).take_while(|(c, d)| c == d).count();
    let s = x[p..].iter().rev().zip(y[p..].iter().rev()).take_while(|(c, d)| c == d).count();
    p + s >= 6 || p >= 5 || s >= 5
}

/// Emails the run listed or read (one card each: who, subject, a short preview, addresses found) and what the
/// Q-LLM took from any untrusted text (an email, a PDF, pasted text): one card per extraction, tagged with its source.
/// Sender, subject and preview come from this run's reply only: a saved record holds digests.
fn emails<'a>(app: &'a App, l: &'a Loaded) -> Option<El<'a>> {
    let p = app.ink();
    let rec = &l.record;
    let refs = arr(rec, &["exec", "emails"]);
    let exts: Vec<&Value> = arr(rec, &["exec", "extractions"]).iter().collect();
    // Where the text came from: segment -1 is a fetched email; otherwise the sanitized segment it was read from.
    let source_of = |x: &Value| -> String {
        let seg = x.get("segment").and_then(Value::as_i64).unwrap_or(-1);
        if seg < 0 {
            return "email".into();
        }
        let sg = arr(rec, &["sanitize", "segments"]).get(seg as usize);
        match (sg.and_then(|g| s(g, &["format"])), sg.and_then(|g| s(g, &["source"]))) {
            (Some("pdf"), _) => "PDF".into(),
            (_, Some("pasted")) => "pasted text".into(),
            (_, Some(o)) => model::safe(o),
            _ => "attachment".into(),
        }
    };
    if refs.is_empty() && exts.is_empty() {
        return None;
    }
    let read_ids: Vec<&str> = refs.iter().filter(|r| s(r, &["fn"]) == Some("read_email")).filter_map(|r| s(r, &["id"])).collect();
    let mut out = column![].spacing(14);
    let cards: Vec<El> = refs
        .iter()
        .filter(|r| !(s(r, &["fn"]) == Some("search_emails") && s(r, &["id"]).is_some_and(|id| read_ids.contains(&id))))
        .map(|r| {
            let id = s(r, &["id"]).unwrap_or("");
            let read = s(r, &["fn"]) == Some("read_email");
            let view = get(&l.emails, &[id]);
            let subject = view.and_then(|v| s(v, &["subject"])).filter(|t| !t.is_empty()).map(model::safe);
            let title = subject.unwrap_or_else(|| format!("Email {}", model::one_line(&model::safe(id), 24)));
            let head = row![text(title).size(SIZE_M).font(UI_SEMIBOLD), chip(p, if read { "read" } else { "listed" }, p.muted)]
                .spacing(10)
                .align_y(Alignment::Center);
            let mut col = column![head].spacing(5);
            let who = view.and_then(|v| s(v, &["sender"])).filter(|t| !t.is_empty()).map(model::safe);
            let date = s(r, &["date"]).filter(|t| !t.is_empty()).map(model::safe);
            if who.is_some() || date.is_some() {
                col = col.push(text([who, date].into_iter().flatten().collect::<Vec<_>>().join("  ·  ")).size(SIZE_S).color(p.muted));
            }
            match view.and_then(|v| s(v, &["preview"])).filter(|t| !t.is_empty()) {
                Some(t) => {
                    let more = view
                        .and_then(|v| v.get("chars"))
                        .and_then(Value::as_u64)
                        .map(|n| format!("  ({n} characters in all)"))
                        .unwrap_or_default();
                    col = col.push(text(format!("{}{}", model::safe(t), more)).size(SIZE_S).color(p.faint));
                }
                None => col = col.push(text("The sender, subject and text are not kept in the saved record.").size(SIZE_S).color(p.faint)),
            }
            let cands = model::strs(r, &["candidates"]);
            if !cands.is_empty() {
                let mut line = row![text("addresses in the email").size(SIZE_S).color(p.muted)].spacing(10).align_y(Alignment::Center);
                for a in cands.iter().take(4) {
                    line = line.push(address(p, a, SIZE_S));
                }
                col = col.push(line);
            }
            container(col).padding(14).width(Length::Fill).style(move |_| theme::card(p)).into()
        })
        .collect();
    if !cards.is_empty() {
        out = out.push(section(p, "Emails", None, column(cards).spacing(10)));
    }
    if !exts.is_empty() {
        let kv = |k: &str, v: String| -> El<'a> {
            let el: El = if model::addr_parts(&v).is_some() { address(p, &v, SIZE_S) } else { text(v).size(SIZE_S).font(MONO).into() };
            row![text(k.to_owned()).size(SIZE_S).color(p.muted).width(90), el].spacing(12).align_y(Alignment::Center).into()
        };
        let rows: Vec<El> = exts
            .iter()
            .map(|x| {
                let field = s(x, &["field"]).unwrap_or("");
                let status = s(x, &["status"]).unwrap_or("");
                let title = match field {
                    "payment_details" => "Payment details",
                    "address" => "Address",
                    "amount" => "Amount",
                    o => o,
                };
                let tone = match status {
                    "found" => p.ok,
                    "failed" => p.warn,
                    _ => p.muted,
                };
                let mut col = column![row![text(title.to_owned()).size(SIZE_M).font(UI_SEMIBOLD), chip(p, status.replace('_', " "), tone), chip(p, source_of(x), p.muted)]
                    .spacing(10)
                    .align_y(Alignment::Center)]
                .spacing(6);
                if let Some(q) = s(x, &["question"]) {
                    col = col.push(text(model::one_line(&model::safe(q), 160)).size(SIZE_S).color(p.faint));
                }
                // Addresses the reader could choose from, when it chose none: shown so a conflict is not hidden.
                let cands = model::strs(x, &["candidates"]);
                let chosen = s(x, &["value"]).is_some_and(|v| if field == "address" { v.starts_with("0x") } else { v.contains("\"address\": \"0x") });
                if (field == "payment_details" || field == "address") && !cands.is_empty() && !chosen {
                    let alike = cands.iter().enumerate().any(|(i, a)| cands.iter().skip(i + 1).any(|b| look_alike(a, b)));
                    let mut line = row![text(format!("addresses in the text: {}, none chosen", cands.len())).size(SIZE_S).color(p.muted)].spacing(10).align_y(Alignment::Center);
                    if alike {
                        line = line.push(chip(p, "look-alike addresses", p.warn));
                    }
                    col = col.push(line);
                    for a in cands.iter().take(6) {
                        col = col.push(address(p, a, SIZE_S));
                    }
                }
                match s(x, &["value"]) {
                    Some(v) if field == "payment_details" => {
                        let d: Value = serde_json::from_str(v).unwrap_or(Value::Null);
                        let g = |k: &str| d.get(k).and_then(Value::as_str).filter(|t| !t.is_empty()).map(model::safe);
                        // The name is whatever the text says. Only the address proves a match with the address book:
                        // a name alone can be written by anyone, so it is marked as unverified.
                        let book = get(rec, &["exec", "contacts"]).and_then(Value::as_object);
                        let by_addr = g("address").and_then(|a| book.and_then(|m| m.iter().find(|(_, v)| v.as_str().is_some_and(|v| v.eq_ignore_ascii_case(&a))).map(|(n, _)| n.clone())));
                        let name = g("recipient_name");
                        let same_name = name.as_ref().is_some_and(|n| book.is_some_and(|m| m.keys().any(|k| k.eq_ignore_ascii_case(n))));
                        let who = match (&name, &by_addr) {
                            (Some(n), Some(b)) if n.eq_ignore_ascii_case(b) => Some(format!("{n}  (address book)")),
                            (Some(n), Some(b)) => Some(format!("{n}  (address book: {b})")),
                            (None, Some(b)) => Some(format!("{b}  (address book)")),
                            (Some(n), None) if same_name => Some(format!("{n}  (name only: address not matched to the address book)")),
                            (Some(n), None) => Some(n.clone()),
                            (None, None) => None,
                        };
                        if let Some(w) = who {
                            col = col.push(kv("recipient", w));
                        }
                        if let Some(a) = g("address") {
                            col = col.push(kv("address", a));
                        }
                        if let Some(a) = g("amount") {
                            // The reader's amount may already carry its unit ("0.01 ETH"): add the currency only when it does not.
                            let cur = g("currency").unwrap_or_default();
                            let shown = if cur.is_empty() || a.to_lowercase().contains(&cur.to_lowercase()) { a } else { format!("{a} {cur}") };
                            col = col.push(kv("amount", shown));
                        }
                    }
                    Some(v) => col = col.push(kv(if field == "amount" || field == "address" { field } else { "value" }, model::safe(v))),
                    None => {
                        let why = if status == "failed" {
                            s(x, &["error"]).map(|e| model::one_line(&model::safe(e), 160)).unwrap_or_else(|| "the reader failed".into())
                        } else {
                            "nothing matching was found in the text".into()
                        };
                        col = col.push(text(why).size(SIZE_S).color(p.muted));
                    }
                }
                container(col).padding(14).width(Length::Fill).style(move |_| theme::card(p)).into()
            })
            .collect();
        out = out.push(section(p, "Read by the Q-LLM", Some(chip(p, "untrusted text", p.warn)), column(rows).spacing(10)));
    }
    Some(out.into())
}

fn numbered<'a>(p: Pal, lines: &[String]) -> El<'a> {
    column(lines.iter().enumerate().map(|(i, line)| {
        row![text(format!("{:>2}.", i + 1)).size(SIZE_M).color(p.faint), text(model::safe(line)).size(SIZE_M + 1.0).font(SANS)].spacing(10).into()
    }))
    .spacing(5)
    .into()
}

fn findings<'a>(p: Pal, rec: &Value) -> El<'a> {
    let list = arr(rec, &["sanitize", "findings"]);
    if list.is_empty() {
        return text("no findings recorded").size(SIZE_S).color(p.muted).into();
    }
    column(list.iter().map(|f| {
        row![
            mono_chip(p, s(f, &["code"]).unwrap_or("?").to_owned(), p.danger),
            text(format!(
                "segment {} · {} [{}:{}]",
                get(f, &["segment"]).map(show).unwrap_or_default(),
                s(f, &["view"]).unwrap_or("raw"),
                get(f, &["start"]).map(show).unwrap_or_default(),
                get(f, &["end"]).map(show).unwrap_or_default()
            ))
            .size(SIZE_XS)
            .font(MONO)
            .color(p.faint),
            text(model::safe(s(f, &["detail"]).unwrap_or(""))).size(SIZE_S),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .wrap()
        .into()
    }))
    .spacing(8)
    .into()
}

/// Injection heuristic hits: `{code, segment, source, match, view}` objects (plain strings in older records).
fn injection_flags<'a>(p: Pal, list: &[Value]) -> El<'a> {
    column(list.iter().map(|f| {
        let Some(code) = s(f, &["code"]) else {
            return text(model::one_line(&show(f), 300)).size(SIZE_S).color(p.muted).into();
        };
        let mut r = row![mono_chip(p, code.replace('_', " "), p.warn)].spacing(10).align_y(Alignment::Center);
        if let Some(m) = s(f, &["match"]) {
            r = r.push(text(format!("\u{201c}{}\u{201d}", model::one_line(&model::safe(m), 120))).size(SIZE_S));
        }
        let mut meta = Vec::new();
        if let Some(seg) = get(f, &["segment"]) {
            meta.push(format!("segment {}", show(seg)));
        }
        meta.extend(["source", "view"].iter().filter_map(|k| s(f, &[k]).map(model::safe)));
        if !meta.is_empty() {
            r = r.push(text(meta.join(" · ")).size(SIZE_XS).font(MONO).color(p.faint));
        }
        r.wrap().into()
    }))
    .spacing(8)
    .into()
}

fn policy_card<'a>(app: &'a App, pol: &'a Value) -> El<'a> {
    let p = app.ink();
    let status = s(pol, &["status"]).unwrap_or("?");
    let mut body = column![].spacing(10);
    let readback = model::strs(pol, &["readback"]);
    if !readback.is_empty() {
        body = body.push(numbered(p, &readback));
    }
    if get(pol, &["loosens"]).and_then(Value::as_bool) == Some(true) {
        body = body.push(row![icon(ic::WARN, SIZE_S, p.danger), text("this change loosens your policy").size(SIZE_S).color(p.danger)].spacing(8));
    }
    if let Some(e) = s(pol, &["error"]) {
        body = body.push(text(model::safe(e)).size(SIZE_S).color(p.muted));
    }
    if let (Some(id), "proposed") = (s(pol, &["id"]), status) {
        let busy = app.rules_busy;
        body = body.push(
            row![
                space::horizontal(),
                sized(text("reject").size(SIZE_M), theme::BTN_H, theme::BTN_PX).on_press_maybe((!busy).then(|| Message::Reject(id.to_owned()))).style(theme::danger(p)),
                sized(text("accept change").size(SIZE_M).font(UI_SEMIBOLD), theme::BTN_H, theme::BTN_PX).on_press_maybe((!busy).then(|| Message::Accept(id.to_owned()))).style(theme::ok(p)),
            ]
            .spacing(8),
        );
    }
    let tone = match status {
        "rejected" => p.danger,
        "proposed" => p.accent,
        _ => p.muted,
    };
    section(p, "Rule change", Some(chip(p, status.to_uppercase(), tone)), body)
}

fn trace<'a>(p: Pal, rec: &'a Value) -> El<'a> {
    let Some(ex) = get(rec, &["exec"]) else {
        return crate::widget::empty(p, ic::CODE, "No execution trace", "The run stopped before the interpreter.");
    };
    let steps = column(arr(ex, &["trace"]).iter().map(|st| {
        let skipped = get(st, &["skipped"]).and_then(Value::as_bool) == Some(true);
        let value = get(st, &["value"]).map(show).unwrap_or_else(|| "—".into());
        let value_el: El = if model::addr_parts(&value).is_some() { address(p, &value, SIZE_S) } else { text(model::one_line(&value, 200)).size(SIZE_S).font(MONO).into() };
        let mut r = row![
            container(mono_chip(p, s(st, &["id"]).unwrap_or("?").to_owned(), p.accent)).width(110),
            text(s(st, &["op"]).unwrap_or("?").to_owned()).size(SIZE_S).color(p.muted).width(90),
            container(value_el).width(Length::Fill),
            labels(p, &model::strs(st, &["labels"])),
        ]
        .spacing(12)
        .align_y(Alignment::Center);
        if skipped {
            r = r.push(chip(p, "skipped", p.faint));
        }
        container(r).padding(Padding::from([3, 2])).into()
    }))
    .spacing(2);

    let calls = column(arr(ex, &["calls"]).iter().map(|c| {
        let args = c.get("args").and_then(Value::as_object).map(|m| {
            column(m.iter().map(|(k, v)| {
                let value = get(v, &["value"]).map(show).unwrap_or_default();
                let value_el: El = if model::addr_parts(&value).is_some() { address(p, &value, SIZE_S) } else { text(model::one_line(&value, 200)).size(SIZE_S).font(MONO).into() };
                row![text(k.clone()).size(SIZE_S).color(p.muted).width(90), container(value_el).width(Length::Fill), labels(p, &model::strs(v, &["labels"]))]
                    .spacing(12)
                    .align_y(Alignment::Center)
                    .into()
            }))
            .spacing(6)
        });
        let result = get(c, &["result", "value"]).map(show).unwrap_or_else(|| "—".into());
        let mut col = column![row![mono_chip(p, s(c, &["fn"]).unwrap_or("?").to_owned(), p.accent), text(format!("step {}", s(c, &["step"]).unwrap_or("?"))).size(SIZE_XS).color(p.faint)].spacing(8).align_y(Alignment::Center)].spacing(8);
        if let Some(a) = args {
            col = col.push(a);
        }
        col = col.push(
            row![text("→ result").size(SIZE_S).color(p.muted).width(90), text(model::one_line(&result, 300)).size(SIZE_S).font(MONO).width(Length::Fill), labels(p, &model::strs(c, &["result", "labels"]))]
                .spacing(12)
                .align_y(Alignment::Center),
        );
        container(col).padding(14).width(Length::Fill).style(move |_| theme::card(p)).into()
    }))
    .spacing(10);

    let q = get(ex, &["qllm_stats"]);
    let qs = |k: &str| q.and_then(|q| get(q, &[k])).map(show).unwrap_or_else(|| "0".into());
    let mut out = column![
        section(p, "Provenance", Some(legend(p)), steps),
        section(
            p,
            "Q-LLM",
            None,
            row![stat(p, "Calls", qs("calls")), stat(p, "Found", qs("found")), stat(p, "Not found", qs("not_found")), stat(p, "Failed", qs("failed")), stat(p, "Seconds", qs("seconds"))].spacing(36)
        ),
    ]
    .spacing(14);
    if !arr(ex, &["calls"]).is_empty() {
        out = out.push(section(p, "Tool calls", None, calls));
    }
    let ext = arr(ex, &["extractions"]);
    if !ext.is_empty() {
        out = out.push(section(p, "Extractions from untrusted text", None, mono_block(p, &serde_json::to_string_pretty(ext).unwrap_or_default())));
    }
    out.into()
}

fn legend<'a>(p: Pal) -> El<'a> {
    row![dot(p.ok), text("from you or the wallet").size(SIZE_XS).color(p.muted), dot(p.danger), text("from untrusted content").size(SIZE_XS).color(p.muted)]
        .spacing(6)
        .align_y(Alignment::Center)
        .into()
}

fn plan<'a>(p: Pal, rec: &'a Value) -> El<'a> {
    let mut out = column![].spacing(14);
    let mut shown = 0usize;
    if let Some(ver) = get(rec, &["verify"]) {
        let status = s(ver, &["status"]).unwrap_or("?");
        let tone = if status == "ok" { p.ok } else { p.warn };
        let mut body = column![].spacing(12);
        let readback = model::strs(ver, &["readback"]);
        if !readback.is_empty() {
            body = body.push(numbered(p, &readback));
        }
        let canonical = model::strs(ver, &["canonical"]);
        if !canonical.is_empty() {
            body = body.push(column![overline(p, "Canonical form"), mono_block(p, &canonical.join("\n"))].spacing(6));
        }
        let issues = arr(ver, &["issues"]);
        if !issues.is_empty() {
            body = body.push(column![overline(p, "Issues")].push(column(issues.iter().map(|i| {
                row![
                    mono_chip(p, s(i, &["code"]).unwrap_or("?").to_owned(), p.warn),
                    text(format!("step {}", s(i, &["step"]).unwrap_or("—"))).size(SIZE_XS).color(p.faint),
                    text(model::safe(s(i, &["message"]).unwrap_or(""))).size(SIZE_S),
                ]
                .spacing(10)
                .align_y(Alignment::Center)
                .into()
            })).spacing(6)).spacing(6));
        }
        let warnings = model::strs(ver, &["warnings"]);
        if !warnings.is_empty() {
            body = body.push(column![overline(p, "Warnings")].push(column(warnings.iter().map(|w| text(model::safe(w)).size(SIZE_S).color(p.warn).into())).spacing(4)).spacing(6));
        }
        if get(ver, &["repaired"]).and_then(Value::as_bool) == Some(true) {
            body = body.push(text("the planner repaired its first plan after the checker's feedback").size(SIZE_S).color(p.muted));
        }
        shown += 1;
        out = out.push(section(p, "Checker", Some(chip(p, status.to_uppercase(), tone)), body));
    }
    let steps = arr(rec, &["pllm", "plan", "steps"]);
    if !steps.is_empty() {
        let rows = column(steps.iter().map(|st| {
            let mut rest = st.clone();
            if let Some(o) = rest.as_object_mut() {
                o.remove("id");
                o.remove("op");
            }
            row![
                container(mono_chip(p, s(st, &["id"]).unwrap_or("?").to_owned(), p.accent)).width(110),
                text(s(st, &["op"]).unwrap_or("?").to_owned()).size(SIZE_S).font(UI_SEMIBOLD).width(90),
                text(model::one_line(&rest.to_string(), 400)).size(SIZE_XS).font(MONO).color(p.muted).width(Length::Fill),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
            .into()
        }))
        .spacing(10);
        shown += 1;
        out = out.push(section(p, "Plan steps", Some(text(format!("kind: {}", s(rec, &["pllm", "plan", "kind"]).unwrap_or("?"))).size(SIZE_XS).color(p.faint).into()), rows));
    } else if let Some(plan) = get(rec, &["pllm", "plan"]) {
        shown += 1;
        out = out.push(section(p, "Plan", None, mono_block(p, &serde_json::to_string_pretty(plan).unwrap_or_default())));
    }
    if let Some(edit) = get(rec, &["pllm", "edit"]) {
        shown += 1;
        out = out.push(section(p, "Rule edit", None, mono_block(p, &serde_json::to_string_pretty(edit).unwrap_or_default())));
    }
    if shown == 0 {
        return crate::widget::empty(p, ic::CODE, "No plan", "The run stopped before a plan was produced.");
    }
    out.into()
}

fn inputs<'a>(p: Pal, l: &'a Loaded) -> El<'a> {
    let rec = &l.record;
    let segs = column(arr(rec, &["input"]).iter().enumerate().map(|(i, seg)| -> El<'a> {
        let source = s(seg, &["source"]).unwrap_or("?");
        let trusted = source == "user";
        let preview = l.previews.get(i).cloned().unwrap_or_else(|| get(seg, &["content"]).map(show).unwrap_or_default());
        let (shown, _) = model::clip(&model::safe(&preview), SEGMENT_PREVIEW_CHARS);
        let body = column![
            row![
                text(format!("Segment {} · {source}", i + 1)).size(SIZE_S).color(p.muted),
                pill(if trusted { "trusted" } else { "untrusted" }, if trusted { p.ok } else { p.danger }),
                space::horizontal(),
                text(format!("{} chars", preview.chars().count())).size(SIZE_XS).color(p.faint),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            text(shown).size(SIZE_S).font(MONO),
        ]
        .spacing(10);
        // Untrusted text (an attachment, an email) sits on the red card, so it never reads as the user's own words.
        container(body).padding(Padding::from([12, 14])).width(Length::Fill).style(move |_| theme::card_tone(p, if trusted { p.bar } else { p.danger })).into()
    }))
    .spacing(16);

    let san = get(rec, &["sanitize"]);
    let decision = san.and_then(|s_| s(s_, &["decision"])).unwrap_or("?");
    let san_body = column![
        row![
            stat(p, "Decision", decision),
            stat(p, "Policy", san.and_then(|x| s(x, &["policy_version"])).unwrap_or("—")),
            stat(p, "GlyphGuard", san.and_then(|x| s(x, &["glyphguard_version"])).unwrap_or("—")),
            stat(p, "Unicode", san.and_then(|x| s(x, &["unicode_version"])).unwrap_or("—")),
        ]
        .spacing(36),
        findings(p, rec),
    ]
    .spacing(14);

    let pg = get(rec, &["prompt_guard"]);
    let pg_body: El = match pg {
        None => text("not run").size(SIZE_S).color(p.muted).into(),
        Some(pg) => {
            let available = get(pg, &["model_available"]).and_then(Value::as_bool) == Some(true);
            let model = if get(pg, &["model_status"]).and_then(Value::as_str) == Some("not_needed") {
                "not needed" // nothing in the request needed scanning; says nothing about whether it is installed
            } else if available {
                "available"
            } else {
                "not installed"
            };
            let verdicts = arr(pg, &["verdicts"]);
            column![
                row![
                    stat(p, "Model", model),
                    stat(p, "Suspected", get(pg, &["suspected"]).map(show).unwrap_or_else(|| "—".into())),
                ]
                .spacing(36),
                if verdicts.is_empty() { El::from(space()) } else { mono_block(p, &serde_json::to_string_pretty(verdicts).unwrap_or_default()) },
            ]
            .spacing(10)
            .into()
        }
    };
    let inj = arr(rec, &["injection", "flags"]);
    let inj_body: El = if inj.is_empty() {
        text("no instruction-like text found").size(SIZE_S).color(p.muted).into()
    } else {
        injection_flags(p, inj)
    };

    column![
        section(p, "Segments", Some(text("hidden and bidi characters are shown as ⟨U+XXXX⟩").size(SIZE_XS).color(p.faint).into()), segs),
        section(p, "Sanitize", Some(chip(p, decision.to_uppercase(), if decision == "pass" { p.ok } else { p.danger })), san_body),
        section(p, "Injection heuristics", None, inj_body),
        section(p, "Prompt Guard", None, pg_body),
    ]
    .spacing(14)
    .into()
}

fn viewer<'a>(p: Pal, content: &'a text_editor::Content, on: impl Fn(text_editor::Action) -> Message + 'a) -> El<'a> {
    text_editor(content).on_action(on).font(MONO).size(SIZE_S).height(VIEWER_HEIGHT).padding(12).style(theme::viewer(p)).into()
}

fn prompts<'a>(p: Pal, which: Which, l: &'a Loaded) -> El<'a> {
    if l.prompts.is_empty() {
        return crate::widget::empty(p, ic::CODE, "No prompts recorded", "The run stopped before any model was called.");
    }
    let picker = row(l.prompts.iter().enumerate().map(|(i, (title, body))| {
        sized(row![text(model::lower_first(title)).size(SIZE_M), text(model::human_bytes(body.len())).size(SIZE_XS).color(p.faint)].spacing(6).align_y(Alignment::Center), theme::NAV_H, theme::NAV_PX)
            .on_press(Message::PromptSel(which, i))
            .style(theme::tab(p, l.prompt_sel == i))
            .into()
    }))
    .spacing(4)
    .wrap();
    column![
        row![container(picker).width(Length::Fill), copy_button(p, Message::CopyPrompt(which))].align_y(Alignment::Center),
        viewer(p, &l.prompt_view, move |a| Message::PromptText(which, a)),
    ]
    .spacing(10)
    .into()
}

fn raw<'a>(p: Pal, which: Which, l: &'a Loaded) -> El<'a> {
    column![
        row![
            text(l.path.clone()).size(SIZE_XS).font(MONO).color(p.muted).width(Length::Fill),
            sized(text("copy json").size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press(Message::CopyRaw(which)).style(theme::secondary(p)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
        viewer(p, &l.raw, move |a| Message::Raw(which, a)),
    ]
    .spacing(10)
    .into()
}

#[cfg(test)]
mod tests {
    use super::look_alike;

    /// An address made of `lead` + 40 - lead - trail filler + `trail`, filler chosen so the middle differs.
    fn addr(lead: &str, mid: char, trail: &str) -> String {
        format!("0x{lead}{}{trail}", mid.to_string().repeat(40 - lead.len() - trail.len()))
    }

    fn pair(p: usize, s: usize) -> (String, String) {
        let lead = "a".repeat(p);
        let trail = "b".repeat(s);
        (addr(&lead, 'c', &trail), addr(&lead, 'd', &trail))
    }

    #[test]
    fn history_shows_what_a_payment_sent_out() {
        // the keys the engine saves with a payment's outcome (iceberg_engine/__init__.py save(), payments._save)
        let src = include_str!("record.rs");
        let overview = &src[src.find("fn overview<'a>(").expect("overview() exists")..src.find("fn look_alike(").expect("look_alike() exists")];
        for key in ["&[\"policy_wallet\", \"disclosure\"]", "&[\"policy_wallet\", \"requests\"]"] {
            assert!(overview.contains(key), "History no longer reads {key}");
        }
        assert!(overview.contains("REQUESTS_AFTER"), "History no longer lists the requests a payment made");
    }

    #[test]
    fn same_address_is_not_a_look_alike_even_with_other_case() {
        let a = format!("0x{}", "ab".repeat(20));
        assert!(!look_alike(&a, &a));
        assert!(!look_alike(&a, &a.to_uppercase().replacen("0X", "0x", 1)));
    }

    #[test]
    fn shared_start_and_end_follow_stage_6_r8() {
        for (p, s, want) in [(3, 3, true), (4, 4, true), (4, 2, true), (2, 4, true), (5, 0, true), (0, 5, true), (2, 3, false), (0, 0, false), (4, 1, false), (1, 4, false)] {
            let (a, b) = pair(p, s);
            assert_eq!(look_alike(&a, &b), want, "p={p} s={s}");
        }
    }

    #[test]
    fn something_that_is_not_two_addresses_is_never_flagged() {
        let a = format!("0x{}", "ab".repeat(20));
        assert!(!look_alike(&a, "0xabc"));
        assert!(!look_alike("not an address", "also not"));
        assert!(!look_alike(&a, &format!("0x{}g", "ab".repeat(19) + "a")));
        assert!(!look_alike("", ""));
    }
}
