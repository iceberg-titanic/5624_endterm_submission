// TUNABLE PARAMETERS
/// Fill of the form rows and cards on the login screens (Figma `rgba(12,16,20,0.92)`).
pub const FORM_BG: iced::Color = iced::Color { r: 12.0 / 255.0, g: 16.0 / 255.0, b: 20.0 / 255.0, a: 0.92 };
/// Edge of the password row (Figma `rgba(19,143,226,0.35)`).
pub const FIELD_EDGE: iced::Color = iced::Color { r: 19.0 / 255.0, g: 143.0 / 255.0, b: 226.0 / 255.0, a: 0.35 };
/// Ice Ivory (light) counterparts from the Figma light section: form rows, the password edge, the photo's wash, the shade
/// colour, the left photo fade, and the dark "Create An Account" button.
pub const FORM_BG_LIGHT: iced::Color = iced::Color { r: 240.0 / 255.0, g: 243.0 / 255.0, b: 244.0 / 255.0, a: 0.92 };
pub const FIELD_EDGE_LIGHT: iced::Color = iced::Color { r: 8.0 / 255.0, g: 87.0 / 255.0, b: 139.0 / 255.0, a: 0.35 };
pub const WASH_LIGHT: iced::Color = iced::Color { r: 238.0 / 255.0, g: 246.0 / 255.0, b: 252.0 / 255.0, a: 0.25 };
pub const SHADE_LIGHT: iced::Color = iced::color!(0xf8f9fa);
pub const FADE_LIGHT: iced::Color = iced::color!(0xf6f8f8);
pub const CREATE_BG_LIGHT: iced::Color = iced::color!(0x14110f);
pub const CREATE_FG_LIGHT: iced::Color = iced::color!(0xedf1f2);
pub const CREATE_SUB_LIGHT: iced::Color = iced::color!(0xcde6f6);
/// The waterline under "You see the tip." (a 1 px line fading in from the left), per theme.
pub const WATERLINE_DARK: iced::Color = iced::Color { r: 224.0 / 255.0, g: 242.0 / 255.0, b: 1.0, a: 0.4 };
pub const WATERLINE_LIGHT: iced::Color = iced::Color { r: 6.0 / 255.0, g: 17.0 / 255.0, b: 24.0 / 255.0, a: 0.4 };
/// The pale-blue second line of the big headlines (Figma `rgba(156,216,245,0.9)`).
pub const HEAD_BLUE: iced::Color = iced::Color { r: 156.0 / 255.0, g: 216.0 / 255.0, b: 245.0 / 255.0, a: 0.9 };
/// The panel of the design frame, and how much of any extra window width goes to the left margin.
pub const DESIGN_W: f32 = 1416.0;
pub const DESIGN_H: f32 = 876.0;
pub const MARGIN_GROWTH: f32 = 0.15;
/// The photo's source width (px).
pub const PHOTO_SRC_W: u32 = 736;
/// First source row of the create-account crop (the cliff); the login page starts at the top (the iceberg).
pub const PHOTO_CLIFF_Y: u32 = 572;
/// Where the photo starts, measured from the panel's left edge, and the source image's full height.
pub const PHOTO_LEFT: f32 = 404.0;
/// Width of the soft fade at the photo's left edge.
pub const PHOTO_FEATHER: f32 = 280.0;
pub const PHOTO_SRC_H_FULL: u32 = 1272;

// Pieces shared by the logged-out screens (Figma W9-W13): the full-bleed backdrop with the photo and its shades, the
// brand mark, the engine status chip, the footer, and the solid buttons. Each screen is a `stack` of the backdrop and
// absolutely placed children (`at`), as in the design.

use iced::gradient::Linear;
use iced::widget::{button, container, row, space, stack, text};
use iced::{Alignment, Background, Border, Color, Gradient, Length, Padding, Radians, Rectangle};

use crate::app::App;
use crate::icons;
use crate::theme::{self, Pal};
use crate::widget::{El, dot};

/// Where the design's left column starts in a window of `size`: the design is 1416 x 876 (the panel of a 1440 x 900 frame),
/// so a bigger window gets the column centred vertically (the returned `dy`) and a left margin that grows a little.
pub fn origin(size: iced::Size, left: f32) -> (f32, f32) {
    let dy = ((size.height - DESIGN_H) / 2.0).max(0.0);
    let dx = (size.width - DESIGN_W).max(0.0) * MARGIN_GROWTH;
    (left + dx, dy)
}

/// A logged-out screen: the fixed backdrop, the design-sized foreground (scrolls when the window is shorter than the
/// design), and the top-right corner, which stays put.
pub fn page<'a>(back: El<'a>, fg: El<'a>, corner: El<'a>) -> El<'a> {
    page_over(back, fg, None, corner)
}

/// `page` with an extra layer above the foreground and below the corner (the dive's bubbles).
pub fn page_over<'a>(back: El<'a>, fg: El<'a>, over: Option<El<'a>>, corner: El<'a>) -> El<'a> {
    let fg = iced::widget::scrollable(fg).direction(theme::thin()).width(Length::Fill).height(Length::Fill);
    let mut s = stack![back, fg].width(Length::Fill).height(Length::Fill);
    if let Some(o) = over {
        s = s.push(o);
    }
    s.push(corner).into()
}

pub fn at<'a>(x: f32, y: f32, c: impl Into<El<'a>>) -> El<'a> {
    container(c).padding(Padding { left: x, top: y, right: 0.0, bottom: 0.0 }).into()
}

/// iced's angle 0 runs bottom to top, PI/2 left to right, PI top to bottom.
pub fn shade(angle: f32, stops: &[(f32, f32)], c: Color) -> container::Style {
    let mut g = Linear::new(Radians(angle));
    for &(o, a) in stops {
        g = g.add_stop(o, Color { a, ..c });
    }
    container::Style { background: Some(Background::Gradient(Gradient::Linear(g))), ..container::Style::default() }
}

/// The photo on the right, darkened and shaded so the left column stays legible. `depth` 0 shows the top of the photo
/// (the iceberg, login), 1 the lower crop (the cliff under water, create account); values between pan the camera down
/// (the dive between the two screens). The photo covers everything right of `PHOTO_LEFT`, cropped to the window's shape.
pub fn backdrop<'a>(p: Pal, depth: f32) -> El<'a> {
    backdrop_open(p, depth, 0.0)
}

/// `backdrop` with the photo widened by `open` (0 = the screen's layout, 1 = the whole panel, with the left column's
/// shades gone): the photo taking over the screen after the account password is sent (`view::account::loader`).
pub fn backdrop_open<'a>(p: Pal, depth: f32, open: f32) -> El<'a> {
    let open = open.clamp(0.0, 1.0);
    let keep = 1.0 - open;
    iced::widget::responsive(move |size| {
        let y0 = (depth.clamp(0.0, 1.0) * PHOTO_CLIFF_Y as f32).round() as u32;
        let w = (size.width - PHOTO_LEFT * keep).max(300.0).min(size.width);
        let h = size.height.max(1.0);
        let aspect = w / h;
        let mut cw = PHOTO_SRC_W as f32;
        let mut ch = cw / aspect;
        let room = (PHOTO_SRC_H_FULL - y0) as f32;
        if ch > room {
            ch = room;
            cw = ch * aspect;
        }
        let photo = icons::photo(Rectangle { x: 0, y: y0, width: cw as u32, height: ch as u32 }, w, h);
        let wash = if p.dark { Color { a: 0.5, ..Color::BLACK } } else { WASH_LIGHT };
        let dark = container(space::horizontal()).width(Length::Fill).height(Length::Fill).style(move |_| container::Style { background: Some(wash.into()), ..container::Style::default() });
        // Feather the photo's left edge into the panel so it does not show as a hard seam.
        let pane_solid = Color { a: 1.0, ..p.pane };
        let feather = container(space::horizontal()).width(PHOTO_FEATHER).height(Length::Fill).style(move |_| shade(std::f32::consts::FRAC_PI_2, &[(0.0, keep), (1.0, 0.0)], pane_solid));
        let right = container(stack![photo, dark, feather].width(w).height(h)).align_right(Length::Fill).height(Length::Fill).clip(true);
        let pane = if p.dark { Color { a: 1.0, ..p.pane } } else { SHADE_LIGHT };
        let left = container(space::horizontal()).width(Length::Fill).height(Length::Fill).style(move |_| shade(std::f32::consts::FRAC_PI_2, &[(0.0, 0.6 * keep), (0.36, 0.41 * keep), (0.6, 0.105 * keep), (1.0, 0.0)], pane));
        let top = container(space::horizontal()).width(Length::Fill).height(227).style(move |_| shade(std::f32::consts::PI, &[(0.0, 0.55 * keep), (1.0, 0.0)], pane));
        let mut layers = stack![right].width(Length::Fill).height(Length::Fill);
        if !p.dark {
            // Ice Ivory: the photo fades out under the left column (solid to 42 % of the width, clear at 58 %).
            layers = layers.push(container(space::horizontal()).width(Length::Fill).height(Length::Fill).style(move |_| shade(std::f32::consts::FRAC_PI_2, &[(0.0, keep), (0.42, keep), (0.58, 0.0)], FADE_LIGHT)));
        }
        layers.push(left).push(top).into()
    })
    .into()
}

/// The brand mark: a white circle with the logo, and the word.
pub fn brand<'a>(p: Pal, circle: f32, logo: f32, size: f32, weight: iced::Font) -> El<'a> {
    let mark = container(icons::sized_brand_dot(logo, p.pane)).width(circle).height(circle).center_x(circle).center_y(circle).style(move |_| container::Style {
        background: Some(p.text.into()),
        border: Border { radius: (circle / 2.0).into(), ..Border::default() },
        ..container::Style::default()
    });
    row![mark, text("Iceberg").size(size).font(weight).color(p.text)].spacing(circle * 0.36).align_y(Alignment::Center).into()
}

/// Small bordered chip: a status dot and a label (Figma `status`).
pub fn status_chip<'a>(p: Pal, c: Color, label: String) -> El<'a> {
    container(row![dot(c), text(label).size(12.5).color(p.muted)].spacing(8).align_y(Alignment::Center))
        .padding(Padding::from([6, 12]))
        .style(move |_| container::Style { background: Some(if p.dark { p.bar } else { Color::WHITE }.into()), border: Border { color: p.rule, width: 1.0, radius: theme::RADIUS.into() }, ..container::Style::default() })
        .into()
}

/// The engine status chip at the top right of every logged-out screen.
pub fn engine_chip(app: &App) -> El<'_> {
    let (c, label) = crate::view::health_state(app);
    status_chip(app.pal, c, if c == app.pal.ok { "Engine ready · this computer".to_owned() } else { label })
}

/// The footer line: network on the left, then Security and Docs.
pub fn footer<'a>(p: Pal, network: &str, width: f32) -> El<'a> {
    row![dot(p.ok), text(network.to_owned()).size(12).color(p.faint), space::horizontal(), text("Security").size(12).color(p.faint), text("Docs").size(12).color(p.faint)]
        .spacing(7)
        .align_y(Alignment::Center)
        .width(width)
        .into()
}

/// The form fill: the dark translucent Noir fill, or white on Ice Ivory.
pub fn form_bg(p: Pal) -> Color {
    p.a(if p.dark { FORM_BG } else { FORM_BG_LIGHT })
}

pub fn field_edge(p: Pal) -> Color {
    p.a(if p.dark { FIELD_EDGE } else { FIELD_EDGE_LIGHT })
}

/// The waterline: `width` px, fading in from transparent at the left (12 % at a quarter strength).
pub fn waterline<'a>(p: Pal, width: f32) -> El<'a> {
    let c = if p.dark { WATERLINE_DARK } else { WATERLINE_LIGHT };
    let k = p.ink;
    container(space::horizontal()).width(width).height(1).style(move |_| shade(std::f32::consts::FRAC_PI_2, &[(0.0, 0.0), (0.12, 0.1 * k), (1.0, 0.4 * k)], Color { a: 1.0, ..c })).into()
}

/// The theme switch: a sun (on dark, "go light") or a moon (on light), in the chip style of the top bars.
pub fn theme_button<'a>(p: Pal) -> El<'a> {
    let (i, tip_text) = if p.dark { (icons::Icon::Sun, "Switch to light theme") } else { (icons::Icon::Moon, "Switch to dark theme") };
    crate::widget::tip(
        p,
        button(container(icons::icon(i, 16.0, p.muted)).center_x(Length::Fill).center_y(Length::Fill)).width(32).height(32).padding(0).on_press(crate::app::Message::ToggleTheme).style(theme::chip_btn(p)),
        tip_text,
        iced::widget::tooltip::Position::Bottom,
    )
}

/// Top-right corner of the logged-out screens: the theme switch and a chip (engine or account status).
pub fn top_right<'a>(p: Pal, chip: El<'a>) -> El<'a> {
    container(row![theme_button(p), chip].spacing(8).align_y(Alignment::Center)).align_right(Length::Fill).padding(Padding { top: 12.0, right: 14.0, ..Padding::ZERO }).into()
}

/// A solid, rounded button style: `bg` and `fg`, a little dimmer on hover and when it cannot be pressed.
pub fn solid(bg: Color, fg: Color, radius: f32, line: Option<Color>) -> impl Fn(&iced::Theme, button::Status) -> button::Style {
    move |_, s| {
        let a = match s {
            button::Status::Disabled => 0.85,
            button::Status::Hovered => 0.9,
            button::Status::Pressed => 0.75,
            _ => 1.0,
        };
        button::Style {
            background: Some(Color { a: bg.a * a, ..bg }.into()),
            text_color: fg,
            border: Border { color: line.unwrap_or(Color::TRANSPARENT), width: if line.is_some() { 1.0 } else { 0.0 }, radius: radius.into() },
            shadow: iced::Shadow::default(),
            snap: true,
        }
    }
}

/// A form row's container: dark translucent fill, `radius` corners and an optional edge.
pub fn form_box(p: Pal, radius: f32, line: Option<Color>) -> impl Fn(&iced::Theme) -> container::Style {
    move |_| container::Style {
        background: Some(form_bg(p).into()),
        border: Border { color: line.unwrap_or(Color::TRANSPARENT), width: if line.is_some() { 1.0 } else { 0.0 }, radius: radius.into() },
        ..container::Style::default()
    }
}

/// A rounded tinted label: `✓ Scanned`, `awaiting`.
pub fn pill<'a>(label: &str, fg: Color, bg: Color) -> El<'a> {
    container(text(label.to_owned()).size(12).color(fg)).padding(Padding::from([4, 10])).style(move |_| container::Style { background: Some(bg.into()), border: Border { radius: 8.0.into(), ..Border::default() }, ..container::Style::default() }).into()
}
