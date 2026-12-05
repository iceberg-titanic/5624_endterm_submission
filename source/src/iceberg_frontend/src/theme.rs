// TUNABLE PARAMETERS
/// Corner radius of buttons, inputs, tooltips and menus (Noir `radius/sm`), and of sidebar rows and list rows (`radius/md`),
/// cards and panes (`radius/lg`), and the request box (`radius/xl`).
pub const RADIUS: f32 = 8.0;
pub const RADIUS_MD: f32 = 10.0;
pub const RADIUS_LG: f32 = 14.0;
pub const RADIUS_XL: f32 = 18.0;
/// Card edges (Figma W4): every card has the neutral `border/subtle` edge; its state shows in its content (title colour,
/// dots), not its border. Exceptions: a danger card keeps a red edge and fill at these strengths, and the card waiting
/// for the user (payment approval) gets a lighter edge, the larger radius and a soft blue glow.
pub const DANGER_EDGE_A: f32 = 0.3;
pub const DANGER_FILL_A: f32 = 0.06;
/// Status pills (Figma W5/W6): tint fill and edge strengths of the pill's colour.
pub const PILL_FILL_A: f32 = 0.14;
pub const PILL_EDGE_A: f32 = 0.18;
pub const FOCUS_EDGE_DARK: iced::Color = iced::color!(0x2e2b34);
pub const FOCUS_GLOW: iced::Color = iced::Color { r: 60.0 / 255.0, g: 155.0 / 255.0, b: 218.0 / 255.0, a: 0.1 };
pub const FOCUS_GLOW_BLUR: f32 = 40.0;
/// Boxes inside a card (W4): a notice or a confirmation sits in an inset (darker fill, `border/default` edge); code and
/// the exact transaction sit in a well (half-black fill, `border/subtle` edge). Both use `RADIUS_MD`.
pub const INSET_BG_DARK: iced::Color = iced::color!(0x07090e);
pub const WELL_BG_DARK: iced::Color = iced::Color { r: 0.0, g: 0.0, b: 0.0, a: 0.5 };
/// Width of the sidebar, the height of the main pane's top bar, and the gap around the main pane.
pub const SIDEBAR_W: f32 = 252.0;
pub const SHELL_BAR_H: f32 = 56.0;
pub const SHELL_GAP: f32 = 8.0;
pub const SHELL_PAD: f32 = 12.0;
/// The request box and its tool row (Noir composer): fill and edge, which sit a step above the pane.
pub const COMPOSER_BG: iced::Color = iced::color!(0x0a0e15);
pub const COMPOSER_EDGE: iced::Color = iced::color!(0x1f2935);
/// Ice Ivory logged-out screens (LI9-LI13): window, panel and its edge are brighter than on the main screens.
pub const LOGIN_LIGHT_WINDOW: iced::Color = iced::color!(0xe7ecee);
pub const LOGIN_LIGHT_PANEL: iced::Color = iced::color!(0xf7f9f9);
pub const LOGIN_LIGHT_EDGE: iced::Color = iced::color!(0xe0e6e9);
/// Gap between panes.
pub const PANE_GAP: f32 = 8.0;
/// Width of the centred reading column inside a pane (the request box uses the same width).
pub const CONTENT_MAX_WIDTH: f32 = 880.0;
/// Text sizes. Halloy sets almost everything at 13 px; the larger steps are for verdicts and amounts only.
pub const SIZE_XS: f32 = 11.0;
pub const SIZE_S: f32 = 12.0;
pub const SIZE_M: f32 = 13.0;
pub const SIZE_L: f32 = 15.0;
/// Type scale above body text: section headings, page titles, the home headline.
pub const SIZE_SECTION: f32 = 15.0;
pub const SIZE_TITLE: f32 = 22.0;
pub const SIZE_DISPLAY: f32 = 30.0;
/// Control heights. Every button has one of these fixed heights (content centred), so controls that
/// share a row line up exactly: standard actions and inputs, top-bar and record tabs, small inline
/// actions (copy json), and link-sized actions (copy, all →). Horizontal padding per size follows.
pub const BTN_H: f32 = 32.0;
pub const NAV_H: f32 = 30.0;
pub const BTN_H_S: f32 = 26.0;
pub const BTN_H_XS: f32 = 22.0;
pub const BTN_PX: f32 = 14.0;
pub const NAV_PX: f32 = 12.0;
pub const BTN_PX_S: f32 = 10.0;
pub const BTN_PX_XS: f32 = 8.0;
/// Text inputs and pickers: padding that makes a 13 px field exactly `BTN_H` tall (13 × 1.3 + 2 × 7.55).
pub const INPUT_PAD: iced::Padding = iced::Padding { top: 7.55, right: 10.0, bottom: 7.55, left: 10.0 };
/// Scrollbar rail and scroller width.
pub const SCROLLBAR_W: f32 = 5.0;
/// Hover feedback: accent edge strength on hovered tiles, buttons and focused fields (0..1), and the soft
/// lift shadow under hovered tiles and the primary button (blur radius px, y offset px, opacity).
pub const HOVER_EDGE: f32 = 0.55;
pub const LIFT_BLUR: f32 = 16.0;
pub const LIFT_Y: f32 = 3.0;
pub const LIFT_ALPHA: f32 = 0.35;
/// Bundled faces (SIL OFL 1.1, see fonts/OFL.txt). One superfamily: Plex Mono carries chrome and data
/// (tabs, labels, metadata, addresses, logs, the request), Plex Sans carries prose (headlines, section
/// headings, verdicts, plan steps). Iosevka Term only supplies symbols Plex lacks (spinner, ◆ ● ▤ ❯ ✔ ✘).
pub const MONO_FONT_NAME: &str = "IBM Plex Mono";
pub const SANS_FONT_NAME: &str = "Google Sans Flex";
pub const GLYPH_FONT_NAME: &str = "Iosevka Term";

// Design tokens and widget styles, modelled on Halloy's theme system (its Ferra theme for dark).
// Structure: the window and the top bar sit on `general`; each page is one or two rounded panes on
// `pane` below it. Buttons are
// filled, rounded and have distinct hover and pressed colours. Every view takes a `Pal` instead of
// reading iced's palette, so both themes stay exact.

use iced::font::Weight;
use iced::overlay::menu;
use iced::widget::{button, checkbox, container, pick_list, rule, scrollable, text_editor, text_input};
use iced::{Background, Border, Color, Font, Shadow, Theme, color};

pub const MONO: Font = Font::with_name(MONO_FONT_NAME);
pub const UI: Font = SANS;
pub const UI_SEMIBOLD: Font = Font { weight: Weight::Medium, ..SANS };
pub const GLYPH: Font = Font::with_name(GLYPH_FONT_NAME);
pub const SANS: Font = Font::with_name(SANS_FONT_NAME);
pub const SANS_SEMIBOLD: Font = Font { weight: Weight::Semibold, ..SANS };
pub const SANS_BOLD: Font = Font { weight: Weight::Bold, ..SANS };
/// Italic is for asides: notes under examples, explanations, footnotes.
pub const SANS_ITALIC: Font = Font { style: iced::font::Style::Italic, ..SANS };

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Ok,
    Info,
    Warn,
    Danger,
    Neutral,
}

/// Colour tokens. Names follow Halloy's theme file (general / text / buffer / buttons).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Pal {
    pub dark: bool,
    /// general.background: window, top bar, tooltips, menus.
    pub general: Color,
    /// buffer.background: the body of a pane.
    pub pane: Color,
    /// buffer.background_title_bar / background_text_input: the request box, cards.
    pub bar: Color,
    /// general.horizontal_rule: dividers and scrollbars.
    pub rule: Color,
    /// general.border: tooltips, menus, the command bar.
    pub border: Color,
    /// buffer.border_selected: the focused pane.
    pub focus: Color,
    /// text.primary / secondary / buffer.timestamp.
    pub text: Color,
    pub muted: Color,
    pub faint: Color,
    /// The one accent: focus, links, the request prompt, top-bar indicators, informational states.
    pub accent: Color,
    /// Status colours, used only where a state is being reported.
    pub ok: Color,
    pub warn: Color,
    pub danger: Color,
    /// buttons.primary: top-bar tabs and list rows.
    pub nav_hover: Color,
    pub nav_sel: Color,
    pub nav_sel_hover: Color,
    /// buttons.secondary: every other button, inputs, tags.
    pub btn: Color,
    pub btn_hover: Color,
    pub btn_sel: Color,
    /// buffer.selection.
    pub selection: Color,
    /// Opacity applied by `fade` (1 = opaque). `a` applies it to colours that are not palette roles.
    pub ink: f32,
}

impl Pal {
    /// Noir: near-black blue neutrals (sidebar and window darkest, the main pane a step up, cards and raised
    /// controls above it), pale ice-blue text and one ice-blue accent. Values are the Figma `noir/*` variables:
    /// general = bg/sidebar, pane = bg/panel, bar = bg/card, rule = border/subtle, border = border/default,
    /// btn = bg/raised, text/muted/faint = text/*, accent, ok = success, danger.
    pub const DARK: Pal = Pal {
        dark: true,
        general: color!(0x010204),
        pane: color!(0x04060a),
        bar: color!(0x090d13),
        rule: color!(0x131921),
        border: color!(0x1c252f),
        focus: color!(0x2a3a4a),
        text: color!(0xeef6fc),
        muted: color!(0x94a8ba),
        faint: color!(0x5d7286),
        accent: color!(0x7cd3f7),
        ok: color!(0x6fdcb4),
        warn: color!(0xc25468),   // the Figma W4-W7 red: warnings and errors share it (was amber 0xe3b866)
        danger: color!(0xc25468),
        nav_hover: color!(0x0a0e15),
        nav_sel: color!(0x10151d),
        nav_sel_hover: color!(0x141b25),
        btn: color!(0x10151d),
        btn_hover: color!(0x161e28),
        btn_sel: color!(0x1c2632),
        selection: color!(0x17384a),
        ink: 1.0,
    };

    /// Ice Ivory: the light Noir. Values are the Figma variables of the light main screens (LI1-LI8): general = bg/sidebar,
    /// pane = bg/panel, bar = bg/card, rule = border/subtle, border = border/default, btn = bg/raised, selection = accent/deep.
    /// The logged-out screens use a brighter set (`LOGIN_LIGHT_*`).
    pub const LIGHT: Pal = Pal {
        dark: false,
        general: color!(0xdee2e4),
        pane: color!(0xeef0f1),
        bar: color!(0xf2f4f5),
        rule: color!(0xd7dcdf),
        border: color!(0xc2cace),
        focus: color!(0xa9bac6),
        text: color!(0x0b1a2b),
        muted: color!(0x435f7b),
        faint: color!(0x6e88a3),
        accent: color!(0x1d7fb8),
        ok: color!(0x1d8a62),
        warn: color!(0xb2384e),   // = danger (was amber 0xa8700f)
        danger: color!(0xb2384e),
        nav_hover: color!(0xe4e8ea),
        nav_sel: color!(0xeef0f1),
        nav_sel_hover: color!(0xf2f4f5),
        btn: color!(0xe6e9eb),
        btn_hover: color!(0xdce1e4),
        btn_sel: color!(0xd2d9dd),
        selection: color!(0xcde6f6),
        ink: 1.0,
    };

    /// The same palette with every colour's opacity scaled by `a`. Views built from a faded palette
    /// render faded, which stands in for the per-widget opacity iced does not have (page transitions).
    pub fn fade(self, a: f32) -> Pal {
        if a >= 1.0 {
            return self;
        }
        let f = |c: Color| Color { a: c.a * a, ..c };
        Pal {
            dark: self.dark,
            general: f(self.general),
            pane: f(self.pane),
            bar: f(self.bar),
            rule: f(self.rule),
            border: f(self.border),
            focus: f(self.focus),
            text: f(self.text),
            muted: f(self.muted),
            faint: f(self.faint),
            accent: f(self.accent),
            ok: f(self.ok),
            warn: f(self.warn),
            danger: f(self.danger),
            nav_hover: f(self.nav_hover),
            nav_sel: f(self.nav_sel),
            nav_sel_hover: f(self.nav_sel_hover),
            btn: f(self.btn),
            btn_hover: f(self.btn_hover),
            btn_sel: f(self.btn_sel),
            selection: f(self.selection),
            ink: self.ink * a,
        }
    }

    /// `c` with this palette's fade applied (for fixed colours outside the palette, e.g. the login screens').
    pub fn a(&self, c: Color) -> Color {
        Color { a: c.a * self.ink, ..c }
    }

    pub fn tone(&self, tone: Tone) -> Color {
        match tone {
            Tone::Ok => self.ok,
            Tone::Info => self.accent,
            Tone::Warn => self.warn,
            Tone::Danger => self.danger,
            Tone::Neutral => self.muted,
        }
    }

    pub fn theme(&self) -> Theme {
        Theme::custom(
            if self.dark { "Iceberg dark" } else { "Iceberg light" },
            iced::theme::Palette { background: self.general, text: self.text, primary: self.accent, success: self.ok, warning: self.warn, danger: self.danger },
        )
    }
}

pub fn alpha(c: Color, a: f32) -> Color {
    Color { a, ..c }
}

fn edge(c: Color, width: f32) -> Border {
    Border { color: c, width, radius: RADIUS.into() }
}

fn edge_r(c: Color, width: f32, radius: f32) -> Border {
    Border { color: c, width, radius: radius.into() }
}

/// Soft shadow under a hovered control, tinted `c`, so it reads as lifted toward the pointer.
fn lift(c: Color, strength: f32) -> Shadow {
    Shadow { color: alpha(c, LIFT_ALPHA * strength), offset: iced::Vector::new(0.0, LIFT_Y), blur_radius: LIFT_BLUR }
}

// ---------------------------------------------------------------- containers

/// The window behind everything.
pub fn window(p: Pal) -> container::Style {
    container::Style { background: Some(p.general.into()), text_color: Some(p.text), ..container::Style::default() }
}

/// The main pane of the shell: a rounded panel with a subtle edge. Pages draw inside it without their own frame.
pub fn panel(p: Pal) -> container::Style {
    container::Style { background: Some(p.pane.into()), border: edge_r(p.rule, 1.0, RADIUS_LG), ..container::Style::default() }
}

/// The panel of the logged-out screens (brighter on Ice Ivory).
pub fn login_panel(p: Pal) -> container::Style {
    if p.dark { panel(p) } else { container::Style { background: Some(LOGIN_LIGHT_PANEL.into()), border: edge_r(LOGIN_LIGHT_EDGE, 1.0, RADIUS_LG), ..container::Style::default() } }
}

/// A page body inside the main pane: no frame of its own (the shell's panel is the frame).
pub fn pane(_p: Pal, _focused: bool) -> container::Style {
    container::Style::default()
}

/// The request box: a recessed card with a visible edge, so it reads as the place to type.
pub fn composer(p: Pal) -> container::Style {
    container::Style {
        background: Some(if p.dark { COMPOSER_BG } else { p.bar }.into()),
        border: edge_r(if p.dark { COMPOSER_EDGE } else { p.border }, 1.0, RADIUS_XL),
        ..container::Style::default()
    }
}

/// Recessed block inside a pane: transfers, the live run, code, tool calls.
pub fn card(p: Pal) -> container::Style {
    container::Style { background: Some(p.bar.into()), border: edge_r(p.rule, 1.0, RADIUS_LG), ..container::Style::default() }
}

/// A card that carries a state (verdict, proposal, attached context). The edge stays neutral except for danger.
pub fn card_tone(p: Pal, c: Color) -> container::Style {
    if c == p.danger {
        let fill = mix(p.bar, c, DANGER_FILL_A);
        return container::Style { background: Some(fill.into()), border: edge_r(alpha(c, DANGER_EDGE_A), 1.0, RADIUS_LG), ..container::Style::default() };
    }
    card(p)
}

/// The card waiting for the user's decision (payment approval): lighter edge, larger radius, soft blue glow.
pub fn card_focus(p: Pal) -> container::Style {
    container::Style {
        background: Some(p.bar.into()),
        border: edge_r(if p.dark { FOCUS_EDGE_DARK } else { p.border }, 1.0, RADIUS_XL),
        shadow: iced::Shadow { color: FOCUS_GLOW, offset: iced::Vector::ZERO, blur_radius: FOCUS_GLOW_BLUR },
        ..container::Style::default()
    }
}

/// A notice or confirmation inside a card; `danger` tints it red (a high-risk confirmation).
pub fn inset(p: Pal, danger: bool) -> container::Style {
    if danger {
        return container::Style { background: Some(alpha(p.danger, DANGER_FILL_A).into()), border: edge_r(alpha(p.danger, DANGER_EDGE_A), 1.0, RADIUS_MD), ..container::Style::default() };
    }
    container::Style { background: Some((if p.dark { INSET_BG_DARK } else { p.pane }).into()), border: edge_r(p.border, 1.0, RADIUS_MD), ..container::Style::default() }
}

/// Code, raw JSON and the exact transaction inside a card.
pub fn well(p: Pal) -> container::Style {
    container::Style { background: Some((if p.dark { WELL_BG_DARK } else { p.pane }).into()), border: edge_r(p.rule, 1.0, RADIUS_MD), ..container::Style::default() }
}

/// `a` moved toward `b` by `k` (0..=1), alpha included.
pub fn mix(a: Color, b: Color, k: f32) -> Color {
    let k = k.clamp(0.0, 1.0);
    Color { r: a.r + (b.r - a.r) * k, g: a.g + (b.g - a.g) * k, b: a.b + (b.b - a.b) * k, a: a.a + (b.a - a.a) * k }
}

pub fn tooltip(p: Pal) -> container::Style {
    container::Style { background: Some(p.general.into()), text_color: Some(p.text), border: edge(p.border, 1.0), ..container::Style::default() }
}

/// Small filled label: counts, states, provenance.
pub fn tag(p: Pal) -> container::Style {
    container::Style { background: Some(p.btn.into()), border: edge(Color::TRANSPARENT, 0.0), ..container::Style::default() }
}

pub fn divider(p: Pal) -> impl Fn(&Theme) -> rule::Style {
    move |_| rule::Style { color: p.rule, radius: 0.0.into(), fill_mode: rule::FillMode::Full, snap: true }
}

// ---------------------------------------------------------------- buttons

/// Halloy's button: rounded, filled, with separate hover and pressed fills; disabled fades the text.
fn btn(fg: Color, bg: Color, hover: Color, pressed: Color, line: Option<Color>, s: button::Status) -> button::Style {
    let fill = match s {
        button::Status::Active | button::Status::Disabled => bg,
        button::Status::Hovered => hover,
        button::Status::Pressed => pressed,
    };
    button::Style {
        background: Some(Background::Color(fill)),
        text_color: if matches!(s, button::Status::Disabled) { alpha(fg, 0.3) } else { fg },
        border: edge(line.map(|c| if matches!(s, button::Status::Disabled) { alpha(c, 0.15) } else { c }).unwrap_or(Color::TRANSPARENT), 1.0),
        shadow: Shadow::default(),
        snap: true,
    }
}

/// Top-bar tab and list row (Halloy `sidebar_buffer`): selected rows stay dark.
pub fn nav(p: Pal, selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        if selected {
            btn(p.text, p.nav_sel, p.nav_sel_hover, p.nav_sel, None, s)
        } else {
            btn(p.text, Color::TRANSPARENT, p.nav_hover, p.nav_sel, None, s)
        }
    }
}

/// Sidebar row: transparent until hovered; the selected row sits on the raised fill.
pub fn side(p: Pal, selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let bg = match (selected, s) {
            (true, button::Status::Hovered) => p.nav_sel_hover,
            (true, _) => p.nav_sel,
            (false, button::Status::Hovered | button::Status::Pressed) => p.nav_hover,
            _ => Color::TRANSPARENT,
        };
        button::Style { background: Some(bg.into()), text_color: p.text, border: edge_r(Color::TRANSPARENT, 0.0, RADIUS_MD), shadow: Shadow::default(), snap: true }
    }
}

/// Small bordered chip button in the main top bar (agent, Policy, Export) and bordered buttons in cards.
pub fn chip_btn(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let bg = if matches!(s, button::Status::Hovered | button::Status::Pressed) { p.btn } else { p.bar };
        button::Style { background: Some(bg.into()), text_color: p.text, border: edge_r(p.rule, 1.0, RADIUS), shadow: Shadow::default(), snap: true }
    }
}

/// Raised bordered button (the sidebar wallet card's "View wallet").
pub fn raised_btn(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let bg = if matches!(s, button::Status::Hovered | button::Status::Pressed) { p.btn_hover } else { p.btn };
        button::Style { background: Some(bg.into()), text_color: p.text, border: edge_r(p.border, 1.0, RADIUS), shadow: Shadow::default(), snap: true }
    }
}

/// Card container with radius `RADIUS_LG` and the subtle edge, for the sidebar wallet card.
pub fn wallet_card(p: Pal) -> container::Style {
    container::Style { background: Some(p.bar.into()), border: edge_r(p.rule, 1.0, RADIUS_LG), ..container::Style::default() }
}

/// The default button.
pub fn secondary(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let line = matches!(s, button::Status::Hovered | button::Status::Pressed).then(|| alpha(p.accent, HOVER_EDGE * 0.6));
        btn(p.text, p.btn, p.btn_hover, p.btn_sel, line, s)
    }
}

/// A filled button whose text and outline carry a colour: run, accept, reject.
pub fn tone_btn(p: Pal, c: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| btn(c, p.btn, p.btn_hover, p.btn_sel, Some(alpha(c, if matches!(s, button::Status::Hovered) { 0.85 } else { 0.5 })), s)
}

/// The one call to action on a page (run, start models): filled with the text colour (near-white in Noir), dark text.
/// Disabled it drops to a plain button with faint text, so it does not read as a pressed state.
pub fn primary(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| match s {
        button::Status::Disabled => btn(p.faint, p.btn, p.btn, p.btn, None, button::Status::Active),
        _ => {
            let mut st = btn(p.pane, p.text, alpha(p.text, 0.88), alpha(p.text, 0.72), None, s);
            if matches!(s, button::Status::Hovered) {
                st.shadow = lift(p.accent, 1.0);
            }
            st
        }
    }
}

/// The round send button in the request box: always near-white (Noir), a little dimmer while it cannot be pressed.
pub fn send(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let a = match s {
            button::Status::Disabled => 0.55,
            button::Status::Hovered => 0.88,
            button::Status::Pressed => 0.72,
            _ => 1.0,
        };
        let fill = if p.dark { p.text } else { p.accent };
        button::Style { background: Some(alpha(fill, a).into()), text_color: p.pane, border: edge(Color::TRANSPARENT, 0.0), shadow: Shadow::default(), snap: true }
    }
}

/// Quick-action tile on Home: a recessed card that lights its edge on hover.
pub fn tile(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let (bg, line, shadow) = match s {
            button::Status::Hovered => (p.btn, alpha(p.accent, HOVER_EDGE), lift(if p.dark { Color::BLACK } else { p.accent }, 1.0)),
            button::Status::Pressed => (p.btn_hover, alpha(p.accent, HOVER_EDGE + 0.2), Shadow::default()),
            _ => (p.bar, p.rule, Shadow::default()),
        };
        button::Style { background: Some(bg.into()), text_color: if matches!(s, button::Status::Disabled) { alpha(p.text, 0.4) } else { p.text }, border: edge_r(line, 1.0, RADIUS_LG), shadow, snap: true }
    }
}

pub fn ok(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    tone_btn(p, p.ok)
}

pub fn danger(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    tone_btn(p, p.danger)
}

/// Quiet inline action (copy, remove, ×): no fill until hovered.
/// A text-only button in `c` (Figma W7's contact actions): no fill until hovered.
pub fn link(p: Pal, c: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| btn(c, Color::TRANSPARENT, p.btn, p.btn_hover, None, s)
}
pub fn ghost(p: Pal) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        let fg = if matches!(s, button::Status::Hovered | button::Status::Pressed) { p.text } else { p.muted };
        btn(fg, Color::TRANSPARENT, p.btn, p.btn_hover, None, s)
    }
}

/// Tab of a tab strip: the active tab is filled.
pub fn tab(p: Pal, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, s| {
        if active {
            btn(p.text, p.btn_sel, p.btn_sel, p.btn_hover, None, s)
        } else {
            let fg = if matches!(s, button::Status::Hovered | button::Status::Pressed) { p.text } else { p.muted };
            btn(fg, Color::TRANSPARENT, p.btn, p.btn_hover, None, s)
        }
    }
}

// ---------------------------------------------------------------- inputs

/// Editor that sits on a bar (the request): no box of its own.
pub fn editor(p: Pal) -> impl Fn(&Theme, text_editor::Status) -> text_editor::Style {
    move |_, s| text_editor::Style {
        background: Color::TRANSPARENT.into(),
        border: edge(Color::TRANSPARENT, 0.0),
        placeholder: p.muted,
        value: if matches!(s, text_editor::Status::Disabled) { p.muted } else { p.text },
        selection: p.selection,
    }
}

/// Editable multi-line box (address list, rule JSON).
pub fn boxed_editor(p: Pal) -> impl Fn(&Theme, text_editor::Status) -> text_editor::Style {
    move |_, s| text_editor::Style {
        background: (if matches!(s, text_editor::Status::Hovered) { p.btn_hover } else { p.btn }).into(),
        border: edge(if matches!(s, text_editor::Status::Focused { .. }) { alpha(p.accent, HOVER_EDGE) } else { Color::TRANSPARENT }, 1.0),
        placeholder: p.muted,
        value: p.text,
        selection: p.selection,
    }
}

/// Read-only text viewer (prompts, raw JSON).
pub fn viewer(p: Pal) -> impl Fn(&Theme, text_editor::Status) -> text_editor::Style {
    move |_, _| text_editor::Style { background: p.bar.into(), border: edge(Color::TRANSPARENT, 0.0), placeholder: p.muted, value: p.text, selection: p.selection }
}

pub fn input(p: Pal) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, s| text_input::Style {
        background: (if matches!(s, text_input::Status::Hovered) { p.btn_hover } else { p.btn }).into(),
        border: edge(if matches!(s, text_input::Status::Focused { .. }) { alpha(p.accent, HOVER_EDGE) } else { Color::TRANSPARENT }, 1.0),
        icon: p.muted,
        placeholder: p.muted,
        value: p.text,
        selection: p.selection,
    }
}

/// Input that sits on a bar (command bar query, request label).
pub fn bare_input(p: Pal) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_, _| text_input::Style {
        background: Color::TRANSPARENT.into(),
        border: edge(Color::TRANSPARENT, 0.0),
        icon: p.muted,
        placeholder: p.muted,
        value: p.text,
        selection: p.selection,
    }
}

pub fn picker(p: Pal) -> impl Fn(&Theme, pick_list::Status) -> pick_list::Style {
    move |_, s| pick_list::Style {
        text_color: p.text,
        placeholder_color: p.muted,
        handle_color: p.muted,
        background: (if matches!(s, pick_list::Status::Hovered | pick_list::Status::Opened { .. }) { p.btn_hover } else { p.btn }).into(),
        border: edge(Color::TRANSPARENT, 0.0),
    }
}

pub fn picker_menu(p: Pal) -> impl Fn(&Theme) -> menu::Style {
    move |_| menu::Style {
        background: p.general.into(),
        border: edge(p.border, 1.0),
        text_color: p.text,
        selected_text_color: p.text,
        selected_background: p.btn_hover.into(),
        shadow: Shadow::default(),
    }
}

pub fn check(p: Pal) -> impl Fn(&Theme, checkbox::Status) -> checkbox::Style {
    move |_, s| {
        let (checked, hovered) = match s {
            checkbox::Status::Active { is_checked } | checkbox::Status::Disabled { is_checked } => (is_checked, false),
            checkbox::Status::Hovered { is_checked } => (is_checked, true),
        };
        checkbox::Style {
            // Figma W4: an ice-blue box when ticked; a visible edge when not, so it reads on a tinted (red) card too.
            background: (if checked { p.accent } else if hovered { p.btn_hover } else { p.btn }).into(),
            icon_color: if checked { p.pane } else { p.text },
            border: edge_r(if checked { p.accent } else { p.border }, 1.0, 4.0),
            text_color: Some(p.text),
        }
    }
}

pub fn scroll(p: Pal) -> impl Fn(&Theme, scrollable::Status) -> scrollable::Style {
    move |_, s| {
        let active = matches!(s, scrollable::Status::Hovered { is_vertical_scrollbar_hovered: true, .. } | scrollable::Status::Dragged { .. });
        let rail = scrollable::Rail {
            background: None,
            border: Border::default(),
            scroller: scrollable::Scroller { background: (if active { p.border } else { p.rule }).into(), border: Border { radius: 8.0.into(), width: 0.0, color: Color::TRANSPARENT } },
        };
        scrollable::Style {
            container: container::Style::default(),
            vertical_rail: rail,
            horizontal_rail: rail,
            gap: None,
            auto_scroll: scrollable::AutoScroll { background: p.general.into(), border: edge(p.border, 1.0), shadow: Shadow::default(), icon: p.muted },
        }
    }
}

/// Thin Halloy-style scrollbar direction.
pub fn thin() -> scrollable::Direction {
    scrollable::Direction::Vertical(scrollable::Scrollbar::new().width(SCROLLBAR_W).scroller_width(SCROLLBAR_W).margin(2))
}
