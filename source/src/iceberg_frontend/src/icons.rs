// TUNABLE PARAMETERS

// Noir icon set, exported from the Figma file (`assets/icons/*.svg`) and embedded in the binary. Nothing is
// fetched at run time. Strokes are tinted to the colour the caller passes, so one asset serves every state.

use std::sync::LazyLock;

use iced::widget::svg::{self, Svg};
use iced::{Color, Length};

use crate::widget::El;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Plus,
    Home,
    History,
    Rules,
    Wallet,
    ChevronDown,
    ChevronRight,
    Shield,
    ArrowUp,
    Sparkles,
    Paperclip,
    Message,
    Send,
    Mail,
    Link,
    Panel,
    Lock,
    Phone,
    Sun,
    Moon,
    Key,
    Search,
    Ban,
    Check,
    X,
    Alert,
    Clock,
    Users,
    Coins,
    Copy,
}

macro_rules! handle {
    ($file:literal) => {{
        static H: LazyLock<svg::Handle> = LazyLock::new(|| svg::Handle::from_memory(include_bytes!(concat!("../assets/icons/", $file)).as_slice()));
        H.clone()
    }};
}

fn handle(i: Icon) -> svg::Handle {
    match i {
        Icon::Plus => handle!("plus.svg"),
        Icon::Home => handle!("home.svg"),
        Icon::History => handle!("history.svg"),
        Icon::Rules => handle!("rules.svg"),
        Icon::Wallet => handle!("wallet.svg"),
        Icon::ChevronDown => handle!("chevron-down.svg"),
        Icon::ChevronRight => handle!("chevron-right.svg"),
        Icon::Shield => handle!("shield.svg"),
        Icon::ArrowUp => handle!("arrow-up.svg"),
        Icon::Sparkles => handle!("sparkles.svg"),
        Icon::Paperclip => handle!("paperclip.svg"),
        Icon::Message => handle!("message.svg"),
        Icon::Send => handle!("send.svg"),
        Icon::Mail => handle!("mail.svg"),
        Icon::Link => handle!("link.svg"),
        Icon::Panel => handle!("panel.svg"),
        Icon::Lock => handle!("lock.svg"),
        Icon::Phone => handle!("phone.svg"),
        Icon::Sun => handle!("sun.svg"),
        Icon::Moon => handle!("moon.svg"),
        Icon::Key => handle!("key.svg"),
        Icon::Search => handle!("search.svg"),
        Icon::Ban => handle!("ban.svg"),
        Icon::Check => handle!("check.svg"),
        Icon::X => handle!("x.svg"),
        Icon::Alert => handle!("alert.svg"),
        Icon::Clock => handle!("clock.svg"),
        Icon::Users => handle!("users.svg"),
        Icon::Coins => handle!("coins.svg"),
        Icon::Copy => handle!("copy.svg"),
    }
}

/// A square icon of `size` px tinted `color`.
pub fn icon<'a>(i: Icon, size: f32, color: Color) -> El<'a> {
    // The tint uses only the colour's RGB, so its alpha is applied as opacity (faded palettes, translucent roles).
    let s: Svg<'a> = svg(handle(i)).width(Length::Fixed(size)).height(Length::Fixed(size)).opacity(color.a).style(move |_, _| svg::Style { color: Some(Color { a: 1.0, ..color }) });
    El::from(s)
}

/// The iceberg mark (untinted: it carries its own facets and glow). Drawn at its native 76 x 77 px, which
/// includes the soft glow that spills past the 68 x 67 px figure.
pub fn mark<'a>() -> El<'a> {
    El::from(svg(handle!("mark.svg")).width(Length::Fixed(MARK_W)).height(Length::Fixed(MARK_H)))
}

/// The iceberg mark at `w` px wide (its 76 x 77 shape kept).
pub fn mark_at<'a>(w: f32) -> El<'a> {
    El::from(svg(handle!("mark.svg")).width(Length::Fixed(w)).height(Length::Fixed(w * MARK_H / MARK_W)))
}

/// The brand logo (a triangle) at `size` px, tinted `color`: `p.pane` on a `p.text` circle, so it reads in both themes.
pub fn sized_brand_dot<'a>(size: f32, color: Color) -> El<'a> {
    El::from(svg(handle!("brand-dot-dark.svg")).width(Length::Fixed(size)).height(Length::Fixed(size)).opacity(color.a).style(move |_, _| svg::Style { color: Some(Color { a: 1.0, ..color }) }))
}

pub const MARK_W: f32 = 76.0;
pub const MARK_H: f32 = 77.0;

fn svg<'a>(h: svg::Handle) -> Svg<'a> {
    svg::Svg::new(h)
}

/// The iceberg dial (halo, two rings and the porthole with the iceberg), drawn square at `size` px, as in W12.
pub fn dial<'a>(size: f32) -> El<'a> {
    dial_at(size, 40.0, -30.0, 1.0, 1.0)
}

/// The dial from its Figma layers (`assets/dial/`), with each ring turned by its own angle (degrees, clockwise) so the
/// rings can spin (the loading screen) while the halo and the porthole stay put. `halo` scales the halo's opacity,
/// `alpha` the whole dial's.
pub fn dial_at<'a>(size: f32, outer_deg: f32, inner_deg: f32, halo: f32, alpha: f32) -> El<'a> {
    let alpha = alpha.clamp(0.0, 1.0);
    macro_rules! layer {
        ($file:literal) => {{
            static H: LazyLock<svg::Handle> = LazyLock::new(|| svg::Handle::from_memory(include_bytes!(concat!("../assets/dial/", $file)).as_slice()));
            svg(H.clone()).width(Length::Fixed(size)).height(Length::Fixed(size))
        }};
    }
    let turn = |deg: f32| iced::Rotation::Floating(iced::Radians(deg.to_radians()));
    El::from(
        iced::widget::stack![
            layer!("halo.svg").opacity(halo.clamp(0.0, 1.0) * alpha),
            layer!("ring-outer.svg").rotation(turn(outer_deg)).opacity(alpha),
            layer!("ring-inner.svg").rotation(turn(inner_deg)).opacity(alpha),
            layer!("porthole.svg").opacity(alpha),
        ]
        .width(Length::Fixed(size))
        .height(Length::Fixed(size)),
    )
}

/// The login photo (an iceberg above and below the waterline), cropped to `crop` (source pixels, the image is
/// 736 x 1272) and scaled to cover a `w` x `h` box.
pub fn photo<'a>(crop: iced::Rectangle<u32>, w: f32, h: f32) -> El<'a> {
    static P: LazyLock<iced::widget::image::Handle> = LazyLock::new(|| iced::widget::image::Handle::from_bytes(include_bytes!("../assets/img/login-photo.png").as_slice()));
    El::from(iced::widget::image(P.clone()).crop(crop).content_fit(iced::ContentFit::Fill).width(Length::Fixed(w)).height(Length::Fixed(h)))
}

/// The soft glow at the top of the main pane (Figma `glow`: a blurred ellipse, cropped to the part inside the pane), tinted
/// per theme.
pub fn top_glow<'a>(color: Color) -> El<'a> {
    El::from(svg(handle!("../img/glow-top.svg")).width(Length::Fixed(1040.0)).height(Length::Fixed(329.0)).style(move |_, _| svg::Style { color: Some(color) }))
}
