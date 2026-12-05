// TUNABLE PARAMETERS
/// Turns shown above the draft: all of them (the engine caps a conversation at 32). Each is shown in full, wrapped.
pub const TURNS_SHOWN: usize = 32;
/// Widest the card's content gets, so the eye reads one column instead of scanning the full width.
pub const FLOW_MAX_W: f32 = 600.0;
/// Space between a field's label and its value, and between fields, on the one field line.
pub const FIELD_GAP: f32 = 6.0;
pub const FIELDS_GAP: f32 = 20.0;

// The open conversation, directly under the request box (see src/iceberg_engine/conversation.py).
// One left-aligned column, read top to bottom in the order the user needs it:
//   turns    what you typed and what the engine did with it (the newest last, brighter)
//   draft    its kind and network, then the fields on one line ("name?" when unresolved);
//            once the draft is complete the exact command replaces the field line
//   next     the one thing the engine needs and its suggested answers as buttons, or, when complete,
//            the primary run button directly under the command
//   reply    the reply box (answer, or change something in a complete draft)
// "end" sits alone at the card's top-right. Every value shown comes from the engine; the UI keeps only the reply being typed.

use iced::widget::{column, container, row, space, text, text_input};
use iced::{Alignment, Length, Padding};
use serde_json::Value;

use crate::app::{App, Message};
use crate::model;
use crate::theme::{self, MONO, SANS_ITALIC, SANS_SEMIBOLD, SIZE_M, SIZE_S, SIZE_XS};
use crate::widget::{El, action, chip, ic, icon, sized, spinner};

pub fn view(app: &App) -> Option<El<'_>> {
    let p = app.ink();
    let busy = app.conv_busy.as_ref();
    let conv = app.conv.as_ref();
    if conv.is_none() && busy.is_none() {
        return None;
    }
    // A new request: nothing to show yet but the engine working on it.
    let Some(c) = conv else {
        let (started, said) = busy?;
        if app.live.is_some() {
            return None; // it became a pipeline run; the live view below says what is happening
        }
        return Some(card(p, column![working(app, *started, said)].into()));
    };

    let draft = c.get("draft").filter(|d| d.is_object());
    let question = c.get("question").filter(|q| q.is_object());
    let complete = c.get("can_submit").and_then(Value::as_bool) == Some(true);
    let command = model::s(c, &["command"]);
    let prepared = c.get("prepared").and_then(Value::as_bool) == Some(true);
    let mut col = column![].spacing(12);

    // the whole conversation, in full: the request as typed, then each turn (what you typed, what it did)
    let request: Vec<String> = model::arr(c, &["request"]).iter().filter_map(Value::as_str).map(model::safe).collect();
    let turns = model::arr(c, &["turns"]);
    if !request.is_empty() || !turns.is_empty() {
        let shown: Vec<&Value> = turns.iter().rev().take(TURNS_SHOWN).rev().collect();
        let mut list = column![].spacing(8);
        let line = |said: String, did: String, newest: bool| -> El<'_> {
            column![
                row![
                    icon('❯', SIZE_XS, if newest { p.accent } else { p.faint }),
                    text(said).size(if newest { SIZE_M } else { SIZE_S }).font(MONO).color(if newest { p.text } else { p.muted })
                        .width(Length::Fill),
                ]
                .spacing(8),
                text(did).size(SIZE_XS).font(SANS_ITALIC).color(p.faint),
            ]
            .spacing(2)
            .into()
        };
        for (n, r) in request.iter().enumerate() {
            let label = if n == 0 { "your request" } else { "also in your request" };
            list = list.push(line(r.clone(), label.to_owned(), shown.is_empty() && n + 1 == request.len()));
        }
        for (n, t) in shown.iter().enumerate() {
            let said = model::safe(model::s(t, &["user"]).unwrap_or(""));
            let did = model::safe(model::s(t, &["result"]).unwrap_or(""));
            list = list.push(line(said, did, n + 1 == shown.len()));
        }
        col = col.push(list);
    }

    // draft: kind and network, then its fields (or, once complete, the exact command)
    let title = match draft {
        Some(d) => format!("{} draft", model::s(d, &["label"]).unwrap_or("Action")),
        None => "Waiting for your answer".to_owned(),
    };
    let mut head = row![text(title).size(SIZE_S).font(SANS_SEMIBOLD).color(p.muted)].spacing(8).align_y(Alignment::Center);
    if let Some(net) = draft.and_then(|d| model::s(d, &["network"])) {
        head = head.push(text(format!("· {}", net.to_lowercase())).size(SIZE_XS).color(p.faint));
    }
    if draft.and_then(|d| d.get("paused")).and_then(Value::as_bool) == Some(true) {
        head = head.push(chip(p, "paused", p.warn));
    }
    let mut block = column![head].spacing(6);
    match (command, draft) {
        (Some(cmd), _) => {
            block = block.push(text(model::safe(cmd)).size(SIZE_M + 3.0).font(MONO).color(if prepared { p.muted } else { p.text }));
        }
        (None, Some(d)) => {
            let mut fields = row![].spacing(FIELDS_GAP);
            for f in model::arr(d, &["fields"]) {
                let label = model::s(f, &["label"]).unwrap_or("").to_owned();
                let value: El = match (model::s(f, &["value"]), model::s(f, &["unresolved"])) {
                    (Some(v), _) => text(model::safe(v)).size(SIZE_M + 1.0).font(MONO).color(p.text).into(),
                    (None, Some(u)) => text(format!("{}?", model::safe(u))).size(SIZE_M + 1.0).font(MONO).color(p.warn).into(),
                    (None, None) => text("?").size(SIZE_M + 1.0).font(MONO).color(p.warn).into(),
                };
                fields = fields.push(row![text(label).size(SIZE_XS).color(p.faint), value].spacing(FIELD_GAP).align_y(Alignment::Center));
            }
            block = block.push(fields.wrap().vertical_spacing(6));
        }
        _ => {}
    }
    col = col.push(block);

    if let Some(n) = model::s(c, &["notice"]) {
        col = col.push(row![icon(ic::WARN, SIZE_S, p.warn), text(model::safe(n)).size(SIZE_S).color(p.warn)].spacing(8));
    }

    // the next step: the question and its answers, or the run button right under the command
    if let Some(q) = question {
        col = col.push(text(model::safe(model::s(q, &["text"]).unwrap_or(""))).size(SIZE_M + 2.0).font(SANS_SEMIBOLD).color(p.text));
        let suggested = model::s(q, &["confirmation"]);
        let options: Vec<String> = model::strs(q, &["options"]);
        if !options.is_empty() {
            let mut opts = row![].spacing(6);
            for o in options {
                let style = if suggested == Some(o.as_str()) { theme::tone_btn(p, p.accent) } else { theme::tone_btn(p, p.muted) };
                opts = opts.push(sized(text(model::safe(&o)).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe((!app.busy()).then_some(Message::ConvOption(o.clone()))).style(style));
            }
            col = col.push(opts.wrap().vertical_spacing(6));
        }
    } else if prepared {
        col = col.push(row![icon(ic::CHECK, SIZE_S, p.ok), text("prepared · the result is below").size(SIZE_S).color(p.muted)].spacing(6).align_y(Alignment::Center));
    } else if complete && command.is_some() {
        let label = model::s(c, &["submit_label"]).unwrap_or("run reviewed draft");
        col = col.push(action(label, (!app.busy()).then_some(Message::ConvSubmit), theme::primary(p)));
    }

    // reply
    if let Some((started, said)) = busy.filter(|_| app.live.is_none()) {
        col = col.push(working(app, *started, said));
    } else if app.live.is_none() && !prepared {
        let has_options = question.is_some_and(|q| !model::arr(q, &["options"]).is_empty());
        let (placeholder, button) = if has_options {
            ("or type an answer", "answer")
        } else if question.is_some() {
            ("type your answer", "answer")
        } else {
            ("or change something, e.g. make it 0.05 ETH", "update")
        };
        let input = text_input(placeholder, &app.conv_reply)
            .on_input(Message::ConvInput)
            .on_submit(Message::ConvSend)
            .font(MONO)
            .size(SIZE_S)
            .padding(theme::INPUT_PAD)
            .style(theme::input(p));
        let send = (!app.conv_reply.trim().is_empty()).then_some(Message::ConvSend);
        let send: El = if question.is_some() { action(button, send, theme::primary(p)) } else { action(button, send, theme::secondary(p)) };
        col = col.push(row![input, send].spacing(8).align_y(Alignment::Center));
        if let Some(e) = &app.conv_error {
            col = col.push(row![icon(ic::WARN, SIZE_S, p.warn), text(model::safe(e)).size(SIZE_S).color(p.warn)].spacing(8));
        }
    }
    // "end" sits at the card's right edge, apart from the flow
    let end = sized(text("end").size(SIZE_XS), theme::BTN_H_XS, theme::BTN_PX_XS).on_press_maybe((!app.busy()).then_some(Message::ConvEnd)).style(theme::ghost(p));
    Some(card(p, row![container(col).width(Length::FillPortion(4)).max_width(FLOW_MAX_W), space::horizontal().width(Length::FillPortion(1)), end].into()))
}

/// The engine is interpreting a reply or a request (the local model can take a few seconds).
fn working<'a>(app: &App, started: std::time::Instant, said: &str) -> El<'a> {
    let p = app.ink();
    let t = app.now.saturating_duration_since(started).as_secs_f32();
    row![
        icon(spinner(t), SIZE_M, p.accent),
        text("reading").size(SIZE_S).color(p.accent),
        text(model::one_line(&model::safe(said), 60)).size(SIZE_S).font(MONO).color(p.muted),
        space::horizontal(),
        text(format!("{t:.1}s")).size(SIZE_XS).color(p.faint),
    ]
    .spacing(8)
    .align_y(Alignment::Center)
    .into()
}

fn card<'a>(p: theme::Pal, body: El<'a>) -> El<'a> {
    container(body).padding(Padding::from([12, 14])).width(Length::Fill).style(move |_| theme::card_tone(p, p.accent)).into()
}
