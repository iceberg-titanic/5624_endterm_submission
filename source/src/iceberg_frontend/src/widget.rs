// TUNABLE PARAMETERS
/// Spinner frames for in-flight work (glyphs present in the bundled font), and how many frames per second.
pub const SPINNER: [char; 4] = ['◐', '◓', '◑', '◒'];
pub const SPINNER_FPS: f32 = 6.0;
/// Motion. Toasts slide up and fade in, then fade out; a new result on Home rises into place while its
/// verdict edge settles from full colour; the active pipeline stage breathes. Kept short so nothing waits on it.
pub const TOAST_IN_MS: u64 = 180;
pub const TOAST_OUT_MS: u64 = 280;
pub const TOAST_RISE: f32 = 12.0;
pub const REVEAL_MS: u64 = 420;
pub const REVEAL_RISE: f32 = 14.0;
pub const PULSE_S: f32 = 1.6;
/// Page entrance: content fades in and rises this far when you switch pages.
pub const ENTER_MS: u64 = 240;
pub const ENTER_RISE: f32 = 10.0;
/// Hover time before a tooltip appears, so moving the pointer across the top bar does not flash them.
pub const TIP_DELAY_MS: u64 = 450;

// Small reusable view pieces. Each takes the palette explicitly; none holds state. The pane, button,
// tag and section helpers here are the only way views build those shapes, so sizes and colours stay
// the same on every page.

use iced::widget::{Space, button, column, container, rich_text, row, rule, span, text, tooltip};
use iced::{Alignment, Color, Element, Font, Length, Padding};

use crate::app::Message;
use crate::model;
use crate::theme::{self, BTN_H, BTN_H_XS, BTN_PX, BTN_PX_XS, GLYPH, MONO, Pal, SIZE_M, SIZE_S, SIZE_XS, Tone, UI_SEMIBOLD};

pub type El<'a> = Element<'a, Message>;

/// Text glyphs used as icons.
pub mod ic {
    pub const HISTORY: char = '≡';
    pub const SHIELD: char = '§';
    pub const WALLET: char = '¤';
    pub const CHECK: char = '✔';
    pub const WARN: char = '!';
    pub const BLOCK: char = '✘';
    pub const INFO: char = 'i';
    pub const CODE: char = '#';
    pub const DOC: char = '▤';
}

/// A symbol glyph in the face that has it (Iosevka Term), so icons look the same whatever the text face.
pub fn icon<'a>(glyph: char, size: f32, color: Color) -> El<'a> {
    text(glyph.to_string()).font(GLYPH).size(size).color(color).into()
}

/// A button of one of the fixed control heights (`theme::BTN_H`, `NAV_H`, `BTN_H_S`, `BTN_H_XS`) with
/// its content centred vertically. Callers add the message and style.
pub fn sized<'a>(content: impl Into<El<'a>>, height: f32, pad_x: f32) -> iced::widget::Button<'a, Message> {
    button(container(content).height(Length::Fill).align_y(Alignment::Center)).height(height).padding(Padding { top: 0.0, right: pad_x, bottom: 0.0, left: pad_x })
}

/// Cubic ease-out of `t` in 0..=1 (fast start, gentle stop).
pub fn ease_out(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    1.0 - (1.0 - t).powi(3)
}

/// Progress 0..=1 of an animation that started at `from` and lasts `ms`.
pub fn progress(now: std::time::Instant, from: std::time::Instant, ms: u64) -> f32 {
    now.saturating_duration_since(from).as_secs_f32() * 1000.0 / ms as f32
}

/// 0..=1 breathing value with period `PULSE_S`.
pub fn pulse(elapsed_s: f32) -> f32 {
    0.5 + 0.5 * (elapsed_s * std::f32::consts::TAU / PULSE_S).cos()
}

pub fn spinner(elapsed_s: f32) -> char {
    SPINNER[((elapsed_s * SPINNER_FPS) as usize) % SPINNER.len()]
}

/// Small faint label (field names, captions).
pub fn overline<'a>(p: Pal, label: &str) -> El<'a> {
    text(label.to_lowercase()).size(SIZE_XS).color(p.faint).into()
}

/// Filled tag: counts, states, provenance. Text is lowercased unless it is a proper mixed-case value.
pub fn chip<'a>(p: Pal, label: impl Into<String>, c: Color) -> El<'a> {
    let label = label.into();
    let label = if label.chars().any(char::is_lowercase) { label } else { label.to_lowercase() };
    container(text(label).size(SIZE_XS).color(c)).padding(Padding::from([1, 6])).style(move |_| theme::tag(p)).into()
}

/// A code or id, muted, in the monospace face.
pub fn mono_chip<'a>(_p: Pal, label: impl Into<String>, c: Color) -> El<'a> {
    text(label.into()).size(SIZE_S).font(MONO).color(c).into()
}

/// Status pill (Figma Noir): a dot and a label in `c`, on a `c` tint with a slightly stronger `c` edge, fully rounded.
pub fn pill<'a>(label: impl Into<String>, c: Color) -> El<'a> {
    container(row![text("●").font(GLYPH).size(6).color(c), text(label.into()).size(11.5).color(c)].spacing(6).align_y(iced::Alignment::Center))
        .padding(Padding::from([3, 9]))
        .style(move |_| container::Style {
            background: Some(theme::alpha(c, theme::PILL_FILL_A).into()),
            border: iced::Border { color: theme::alpha(c, theme::PILL_EDGE_A), width: 1.0, radius: 999.0.into() },
            ..container::Style::default()
        })
        .into()
}

/// Halloy's unread dot.
pub fn dot<'a>(c: Color) -> El<'a> {
    text("●").font(GLYPH).size(8).color(c).into()
}

pub fn tip<'a>(p: Pal, content: impl Into<El<'a>>, tip_text: impl Into<String>, pos: tooltip::Position) -> El<'a> {
    tooltip(content, container(text(tip_text.into()).size(SIZE_S)).padding(Padding::from([5, 9])).max_width(420).style(move |_| theme::tooltip(p)), pos).gap(6).delay(std::time::Duration::from_millis(TIP_DELAY_MS)).into()
}

/// Address with the leading and trailing characters (the ones people compare) emphasised.
pub fn address<'a>(p: Pal, addr: &str, size: f32) -> El<'a> {
    let safe = model::safe(addr);
    match model::addr_parts(&safe) {
        Some((a, b, c)) => rich_text([
            span::<(), Font>(a.to_owned()).font(UI_SEMIBOLD).color(p.text).size(size),
            span::<(), Font>(b.to_owned()).font(MONO).color(p.faint).size(size),
            span::<(), Font>(c.to_owned()).font(UI_SEMIBOLD).color(p.text).size(size),
        ])
        .into(),
        None => text(safe).font(MONO).size(size).color(p.text).into(),
    }
}

pub fn tone_icon(tone: Tone) -> char {
    match tone {
        Tone::Ok => ic::CHECK,
        Tone::Info | Tone::Neutral => '·',
        Tone::Warn => ic::WARN,
        Tone::Danger => ic::BLOCK,
    }
}

/// `Title ──────────── aside` followed by the body. The title is a semibold sans heading so sections
/// read as structure, a step below the page title; the rule and aside stay quiet.
pub fn section<'a>(p: Pal, title: &str, aside: Option<El<'a>>, body: impl Into<El<'a>>) -> El<'a> {
    let mut head = row![text(title.to_owned()).size(SIZE_M + 1.0).font(theme::SANS_SEMIBOLD).color(p.text), rule::horizontal(1).style(theme::divider(p))].align_y(Alignment::Center).spacing(12);
    if let Some(a) = aside {
        head = head.push(a);
    }
    column![head, container(body.into()).width(Length::Fill)].spacing(10).width(Length::Fill).into()
}

/// `label value` on one line, for metadata strips.
pub fn stat<'a>(p: Pal, label: &str, value: impl Into<String>) -> El<'a> {
    row![text(label.to_lowercase()).size(SIZE_S).color(p.faint), text(value.into()).size(SIZE_S).color(p.text)].spacing(7).into()
}

/// The standard button: one height and padding everywhere.
pub fn action<'a>(label: &str, msg: Option<Message>, style: impl Fn(&iced::Theme, button::Status) -> button::Style + 'a) -> El<'a> {
    sized(text(label.to_lowercase()).size(SIZE_M), BTN_H, BTN_PX).on_press_maybe(msg).style(style).into()
}

pub fn copy_button<'a>(p: Pal, msg: Message) -> El<'a> {
    sized(text("copy").size(SIZE_XS), BTN_H_XS, BTN_PX_XS).on_press(msg).style(theme::ghost(p)).into()
}

/// Pre-formatted text block (mono, read-only). Breaks inside long tokens (hex calldata, hashes) so they never overflow.
pub fn mono_block<'a>(p: Pal, body: &str) -> El<'a> {
    let (shown, _) = model::clip(&model::safe(body), model::MAX_BLOCK_CHARS);
    container(text(shown).font(MONO).size(SIZE_S).color(p.text).wrapping(iced::widget::text::Wrapping::WordOrGlyph)).padding(Padding::from([10, 12])).width(Length::Fill).style(move |_| theme::well(p)).into()
}

/// Empty state: a title and one quiet line, centred.
pub fn empty<'a>(p: Pal, _glyph: char, title: &str, body: &str) -> El<'a> {
    let mut col = column![text(title.to_lowercase()).size(SIZE_M).color(p.muted)].spacing(6).align_x(Alignment::Center);
    if !body.is_empty() {
        col = col.push(text(model::lower_first(body)).size(SIZE_S).color(p.faint).align_x(iced::alignment::Horizontal::Center));
    }
    container(col.max_width(420)).center_x(Length::Fill).padding(Padding::from([40, 16])).into()
}

/// Provenance labels: ok when trusted, danger otherwise.
pub fn labels<'a>(p: Pal, list: &[String]) -> El<'a> {
    row(list.iter().map(|l| {
        let c = if model::trusted(l) { p.ok } else { p.danger };
        text(l.clone()).size(SIZE_XS).color(c).into()
    }))
    .spacing(8)
    .wrap()
    .into()
}

/// A pane: a rounded block on the window background. The top bar names the page, so panes have no
/// title bar of their own. `focused` draws the selected border.
pub fn pane<'a>(p: Pal, body: impl Into<El<'a>>, focused: bool) -> El<'a> {
    container(body).width(Length::Fill).height(Length::Fill).padding(1).style(move |_| theme::pane(p, focused)).into()
}

pub fn gap<'a>(h: f32) -> El<'a> {
    Space::new().height(h).into()
}
