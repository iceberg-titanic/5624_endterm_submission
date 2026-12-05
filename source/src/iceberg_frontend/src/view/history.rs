// TUNABLE PARAMETERS
/// Width of the run list pane on the History page.
pub const LIST_WIDTH: f32 = 330.0;
/// The History heading (Figma W5: 20 px).
pub const SIZE_HEAD: f32 = 20.0;
/// Space between the list card and the main panel's left and bottom edges.
pub const PAGE_MARGIN: f32 = 18.0;
/// The run header's state tile.
pub const TILE: f32 = 40.0;
/// Characters of a run title in the list.
pub const TITLE_CHARS: usize = 60;
/// Words longer than this in a list title (addresses, hashes) are shortened to their first
/// TOKEN_HEAD and last TOKEN_TAIL characters, so they fit the list width instead of overflowing it.
pub const TOKEN_MAX: usize = 18;
pub const TOKEN_HEAD: usize = 8;
pub const TOKEN_TAIL: usize = 6;

// History (Figma W5): saved run records (runs/*.json), newest first, as a list card and the selected run, with a
// state tile, a status pill, the request, the outcome and the stages. A blocked run is red; nothing else is.
// The list is filtered locally and walks with the arrow keys; the detail is fetched from the
// engine on selection and the previous run stays on screen until the new one arrives, so selection
// never flashes an empty pane. There is deliberately no delete: the records are the audit trail.

use iced::widget::text::Wrapping;
use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Alignment, Length, Padding};
use serde_json::Value;

use crate::app::{App, Message, Which};
use crate::model;
use crate::icons::{self, Icon};
use crate::theme::{self, PANE_GAP, SANS, SIZE_M, SIZE_S, SIZE_TITLE, SIZE_XS, Tone, UI_SEMIBOLD};
use crate::view::record;
use crate::widget::{El, empty, ic, pane, pill, sized};

pub const FILTER_INPUT: &str = "history-filter";
pub const LIST_SCROLL: &str = "history-list";

/// Runs that pass the filter, in list order.
pub fn visible(app: &App) -> Vec<&Value> {
    let q = app.history_filter.trim().to_lowercase();
    app.history
        .iter()
        .filter(|r| {
            q.is_empty()
                || ["title", "label", "run_id"].iter().any(|k| model::s(r, &[k]).is_some_and(|v| v.to_lowercase().contains(&q)))
                || model::summary_verdict(r).1.to_lowercase().contains(&q)
        })
        .collect()
}

pub fn view(app: &App) -> El<'_> {
    let p = app.ink();
    let runs = visible(app);

    let head = column![
        text("History").size(SIZE_HEAD).font(SANS).color(p.text),
        text("Every run is saved with its inputs, prompts, plan and decisions.").size(SIZE_S + 0.5).color(p.muted),
    ]
    .spacing(4)
    .padding(Padding { top: 16.0, bottom: 4.0, left: 16.0, right: 16.0 });

    let filter = container(
        row![
            icons::icon(Icon::Search, 14.0, p.faint),
            text_input("Filter runs", &app.history_filter).id(FILTER_INPUT).on_input(Message::HistoryFilter).size(SIZE_M).padding(Padding::from([7, 0])).style(theme::bare_input(p)),
            text(app.history.len().to_string()).size(SIZE_XS).color(p.faint),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    )
    .padding(Padding::from([0, 14]))
    .style(move |_| container::Style {
        background: Some(p.pane.into()),
        border: iced::Border { color: p.rule, width: 1.0, radius: 999.0.into() },
        ..container::Style::default()
    });
    let filter = container(filter).padding(Padding::from([4, 10]));

    let list: El = if runs.is_empty() {
        empty(p, ic::HISTORY, if app.history.is_empty() { "no runs yet" } else { "no match" }, if app.history.is_empty() { "runs you start appear here" } else { "" })
    } else {
        let rows = column(runs.into_iter().map(|r| {
            let id = model::s(r, &["run_id"]).unwrap_or("").to_owned();
            let (tone, verdict) = model::summary_verdict(r);
            let title = nobreak_ellipsis(&model::one_line(&compact(model::s(r, &["title"]).unwrap_or("")), TITLE_CHARS));
            let mut status = verdict;
            if let Some(l) = model::s(r, &["label"]) {
                status.push_str(&format!(" · #{}", model::one_line(l, 18)));
            }
            let selected = app.selected.as_deref() == Some(id.as_str());
            // Red only for a blocked run; every other state stays quiet in the list.
            let c = if tone == Tone::Danger { p.danger } else { p.faint };
            button(
                row![
                    container(icons::icon(Icon::Message, 15.0, if selected { p.muted } else { p.faint })).padding(Padding { top: 2.0, ..Padding::ZERO }),
                    column![
                        text(if title.is_empty() { "(empty request)".to_owned() } else { title }).size(SIZE_M).font(UI_SEMIBOLD).color(p.text).wrapping(Wrapping::WordOrGlyph),
                        text(status).size(SIZE_XS + 0.5).color(c).wrapping(Wrapping::WordOrGlyph),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    text(model::age(model::s(r, &["created_at"]).unwrap_or(""))).size(SIZE_XS).color(p.faint),
                ]
                .spacing(10)
                .align_y(Alignment::Start),
            )
            .width(Length::Fill)
            .padding(Padding::from([9, 10]))
            .on_press(Message::OpenRun(id))
            .style(theme::nav(p, selected))
            .into()
        }))
        .spacing(2)
        .padding(Padding { top: 2.0, bottom: 12.0, left: 10.0, right: 10.0 });
        scrollable(rows).id(LIST_SCROLL).direction(theme::thin()).height(Length::Fill).style(theme::scroll(p)).into()
    };

    let left = container(column![head, filter, list].spacing(6).height(Length::Fill)).width(LIST_WIDTH).height(Length::Fill).style(move |_| theme::card(p));

    let right: El = match &app.detail {
        Some(d) => {
            let loading = app.detail_busy || app.selected.as_deref() != Some(d.run_id());
            let rec = &d.record;
            let request = model::safe(model::arr(rec, &["input"]).first().and_then(|x| model::s(x, &["content"])).or(model::s(rec, &["title"])).unwrap_or(d.run_id()));
            // The list row's verdict, so the header and the list never disagree; the record's own headline otherwise.
            let (tone, status) = app
                .history
                .iter()
                .find(|r| model::s(r, &["run_id"]) == Some(d.run_id()))
                .map(model::summary_verdict)
                .unwrap_or((d.verdict.tone, d.verdict.title.clone()));
            let blocked = tone == Tone::Danger;
            let c = if blocked { p.danger } else { p.tone(tone) };
            let glyph = match tone {
                Tone::Danger => Icon::Ban,
                Tone::Warn => Icon::Alert,
                Tone::Ok => Icon::Check,
                _ => Icon::Message,
            };
            let tile = container(icons::icon(glyph, 18.0, c)).center(TILE).style(move |_| container::Style {
                background: Some((if blocked { theme::mix(p.bar, p.danger, theme::DANGER_FILL_A) } else { p.bar }).into()),
                border: iced::Border { color: if blocked { theme::alpha(p.danger, theme::DANGER_EDGE_A) } else { p.rule }, width: 1.0, radius: theme::RADIUS_MD.into() },
                ..container::Style::default()
            });
            let created = model::s(rec, &["created_at"]).unwrap_or("");
            let meta = if loading {
                "loading…".to_owned()
            } else if app.debug {
                format!("run {} · {} · {}", d.run_id(), model::short_stamp(created), model::secs(model::get(rec, &["elapsed_s"]).and_then(Value::as_f64)))
            } else {
                model::short_stamp(created)
            };
            let pill_label = status.split(" · ").next().unwrap_or("").to_lowercase();
            let mut words = column![
                row![pill(pill_label, c), text(meta).size(SIZE_S).color(p.faint)].spacing(10).align_y(Alignment::Center),
                text(request.trim().to_owned()).size(SIZE_TITLE - 1.0).font(SANS).color(p.text).wrapping(Wrapping::WordOrGlyph),
            ]
            .spacing(6)
            .width(Length::Fill);
            // A saved run is past: its "before you confirm" line no longer asks anything of the user.
            if let Some(detail) = d.verdict.detail.as_ref().filter(|x| !x.contains("confirm")) {
                words = words.push(text(detail.clone()).size(SIZE_M + 0.5).color(p.muted).wrapping(Wrapping::WordOrGlyph));
            }
            let can_load = app.live.is_none() && app.auth.role() == Some(crate::auth::Role::Session);
            let mut actions = row![
                sized(text("Load on Home").size(SIZE_M), theme::BTN_H + 4.0, theme::BTN_PX + 2.0)
                    .on_press_maybe(can_load.then(|| Message::Recall(d.run_id().to_owned())))
                    .style(theme::raised_btn(p))
            ]
            .spacing(6)
            .align_y(Alignment::Center);
            if app.debug {
                actions = actions.push(sized(text("Copy JSON").size(SIZE_M), theme::BTN_H + 4.0, theme::BTN_PX).on_press(Message::CopyRaw(Which::History)).style(theme::secondary(p)));
            }
            let header = row![tile, words, actions].spacing(14).align_y(Alignment::Start);
            let body = scrollable(
                column![header, record::stages(app, d, blocked), record::detail(app, Which::History, d)]
                    .spacing(16)
                    .padding(Padding { top: 18.0, bottom: 40.0, left: 18.0, right: 22.0 }),
            )
            .id(crate::view::DETAIL_SCROLL)
            .direction(theme::thin())
            .height(Length::Fill)
            .width(Length::Fill)
            .style(theme::scroll(p));
            pane(app.pal, body, true)
        }
        None => pane(
            p,
            container(empty(p, ic::HISTORY, if app.detail_busy { "loading run…" } else { "select a run" }, "")).center(Length::Fill),
            true,
        ),
    };

    container(row![left, right].spacing(PANE_GAP).height(Length::Fill)).padding(Padding { top: 0.0, right: 0.0, bottom: PAGE_MARGIN, left: PAGE_MARGIN }).into()
}

/// `text` with every word longer than `TOKEN_MAX` characters cut to `head…tail`.
fn compact(text: &str) -> String {
    text.split(' ')
        .map(|w| {
            let n = w.chars().count();
            if n <= TOKEN_MAX {
                return w.to_owned();
            }
            let head: String = w.chars().take(TOKEN_HEAD).collect();
            let tail: String = w.chars().skip(n - TOKEN_TAIL).collect();
            format!("{head}…{tail}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Glue each shortened token across its `…` with U+FEFF (zero-width, no line break; Plex has it), so
/// `0xE05acf…0B321a` wraps as one word. Applied after `model::safe`, which would otherwise show it.
fn nobreak_ellipsis(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 8);
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        out.push(c);
        if c == '…' && it.peek().is_some_and(|n| !n.is_whitespace()) {
            out.push('\u{FEFF}');
        }
    }
    out
}
