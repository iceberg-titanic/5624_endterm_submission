// TUNABLE PARAMETERS
/// Sidebar row height, icon size, and the brand mark's circle.
pub const ROW_H: f32 = 34.0;
pub const ROW_ICON: f32 = 16.0;
pub const BRAND_CIRCLE: f32 = 26.0;
/// Width of the folded sidebar (icons only).
pub const RAIL_W: f32 = 56.0;

// The Noir shell: a sidebar (brand, new request, pages, wallet card) and the main pane's top bar. The
// sidebar lists the current role's pages (auth::pages); Query is part of Home, so it is not listed.

use iced::widget::{button, column, container, row, space, text};
use iced::{Alignment, Length, Padding};

use crate::app::{App, Message, Page};
use crate::icons::{self, Icon};
use crate::model;
use crate::theme::{self, Pal, SANS, UI_SEMIBOLD};
use crate::widget::{El, dot};

fn page_icon(pg: Page) -> Icon {
    match pg {
        Page::Login | Page::Run | Page::Query => Icon::Home,
        Page::History => Icon::History,
        Page::Rules => Icon::Rules,
        Page::Wallet => Icon::Wallet,
        Page::Admin => Icon::Shield,
        Page::Private => Icon::Link,
        Page::CloudKey => Icon::Sparkles,
        Page::VerifiedRpc => Icon::Link,
        Page::Log => Icon::Panel,
    }
}

fn nav_row<'a>(p: Pal, i: Icon, label: String, count: Option<usize>, badge: Option<El<'a>>, selected: bool, msg: Message) -> El<'a> {
    let mut r = row![
        icons::icon(i, ROW_ICON, if selected { p.text } else { p.muted }),
        text(label).size(13.5).font(if selected { UI_SEMIBOLD } else { SANS }).color(if selected { p.text } else { p.muted }).width(Length::Fill),
    ]
    .spacing(10)
    .align_y(Alignment::Center);
    if let Some(b) = badge {
        r = r.push(b);
    }
    if let Some(n) = count.filter(|n| *n > 0) {
        r = r.push(text(n.to_string()).size(11).color(p.faint));
    }
    button(r).width(Length::Fill).height(ROW_H).padding(Padding::from([8, 10])).on_press(msg).style(theme::side(p, selected)).into()
}

fn brand<'a>(p: Pal) -> El<'a> {
    let mark = container(icons::sized_brand_dot(14.0, p.pane)).width(BRAND_CIRCLE).height(BRAND_CIRCLE).center_x(BRAND_CIRCLE).center_y(BRAND_CIRCLE).style(move |_| container::Style {
        background: Some(p.text.into()),
        border: iced::Border { radius: (BRAND_CIRCLE / 2.0).into(), ..iced::Border::default() },
        ..container::Style::default()
    });
    row![mark, text("Iceberg").size(15.5).font(UI_SEMIBOLD).color(p.text).width(Length::Fill), fold_button(p, "Hide sidebar")]
        .spacing(10)
        .align_y(Alignment::Center)
        .padding(Padding { left: 6.0, right: 0.0, bottom: 14.0, ..Padding::ZERO })
        .into()
}

/// The panel button that folds the sidebar to its icon rail and back.
fn fold_button<'a>(p: Pal, tip: &str) -> El<'a> {
    let b = button(container(icons::icon(Icon::Panel, 16.0, p.faint)).center_x(Length::Fill).center_y(Length::Fill))
        .width(28)
        .height(28)
        .padding(0)
        .on_press(Message::ToggleSidebar)
        .style(theme::ghost(p));
    crate::widget::tip(p, b, tip, iced::widget::tooltip::Position::Right)
}

/// The folded sidebar: the panel button, then one icon per page (the name in a tooltip), the selected one marked.
fn rail(app: &App) -> El<'_> {
    let p = app.pal;
    let mut col = column![container(fold_button(p, "Show sidebar")).center_x(Length::Fill).padding(Padding { bottom: 14.0, ..Padding::ZERO })].spacing(4).align_x(Alignment::Center);
    if app.auth.role() == Some(crate::auth::Role::Session) {
        col = col.push(rail_button(p, Icon::Plus, "New request", false, app.ready().then_some(Message::NewRequest)));
    }
    let in_home = |pg: Page| matches!(pg, Page::Run | Page::Query);
    for (pg, label) in page_labels(app) {
        let sel = app.page == pg || (in_home(pg) && in_home(app.page));
        col = col.push(rail_button(p, page_icon(pg), label, sel, Some(Message::Nav(pg))));
    }
    container(col).width(RAIL_W).height(Length::Fill).padding(Padding { top: 16.0, bottom: SHELL_PAD_B, left: 8.0, right: 8.0 }).into()
}

fn rail_button<'a>(p: Pal, i: Icon, label: &str, selected: bool, msg: Option<Message>) -> El<'a> {
    let b = button(container(icons::icon(i, ROW_ICON, if selected { p.text } else { p.muted })).center_x(Length::Fill).center_y(Length::Fill))
        .width(ROW_H + 4.0)
        .height(ROW_H)
        .padding(0)
        .on_press_maybe(msg)
        .style(theme::side(p, selected));
    crate::widget::tip(p, b, label, iced::widget::tooltip::Position::Right)
}

/// The pages the sidebar lists for the current role, with their names (Query is part of Home).
fn page_labels(app: &App) -> Vec<(Page, &'static str)> {
    let admin = app.auth.role() == Some(crate::auth::Role::Admin);
    crate::auth::pages(app.auth.role())
        .iter()
        .filter_map(|&pg| {
            let label = match pg {
                Page::Login => if admin { "Home" } else { "Log in" },
                Page::Run => "Home",
                Page::History => "History",
                Page::Rules => "Rules",
                Page::Wallet => if admin { "Address book" } else { "Wallet" },
                Page::Admin => "Admin",
                Page::Private => "Private",
                Page::CloudKey => "Cloud key · demo",
                Page::VerifiedRpc => "Verified RPC · demo",
                Page::Log => "Engine",
                Page::Query => return None,
            };
            Some((pg, label))
        })
        .collect()
}

/// Wallet card at the foot of the sidebar: PolicyWallet balance and what is left today, from `pw.status`.
fn wallet_card(app: &App) -> Option<El<'_>> {
    let p = app.pal;
    let w = app.pay.status.as_ref()?.get("wallet").filter(|w| w.is_object())?;
    let g = |k: &str| model::s(w, &[k]).map(model::safe).unwrap_or_else(|| "?".into());
    let body = column![
        container(icons::icon(Icon::Wallet, 15.0, p.muted)).width(30).height(30).center_x(30).center_y(30).style(move |_| container::Style {
            border: iced::Border { color: p.border, width: 1.0, radius: theme::RADIUS.into() },
            ..container::Style::default()
        }),
        text(format!("PolicyWallet · {} ETH", g("balance_eth"))).size(13.5).font(UI_SEMIBOLD).color(p.text),
        text(format!("{} of {} ETH left today.\nEvery payment is approved on Home.", g("remaining_today_eth"), g("daily_eth")))
            .size(11.5)
            .color(p.muted)
            .align_x(iced::alignment::Horizontal::Center),
        button(container(text("View wallet").size(13).font(UI_SEMIBOLD)).center_x(Length::Fill).center_y(Length::Fill))
            .width(Length::Fill)
            .height(34)
            .on_press(Message::Nav(Page::Wallet))
            .style(theme::raised_btn(p)),
    ]
    .spacing(6)
    .align_x(Alignment::Center);
    Some(container(body).width(Length::Fill).padding(Padding { top: 16.0, bottom: 14.0, left: 14.0, right: 14.0 }).style(move |_| theme::wallet_card(p)).into())
}

pub fn sidebar(app: &App) -> El<'_> {
    if app.sidebar_folded {
        return rail(app);
    }
    let p = app.pal;
    let admin = app.auth.role() == Some(crate::auth::Role::Admin);
    let session = app.auth.role() == Some(crate::auth::Role::Session);
    let mut col = column![brand(p)].spacing(2);
    if session {
        col = col.push(
            button(
                row![
                    icons::icon(Icon::Plus, ROW_ICON, p.muted),
                    text("New request").size(13.5).color(p.muted).width(Length::Fill),
                    text("ctrl N").size(11).color(p.faint),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .width(Length::Fill)
            .height(ROW_H)
            .padding(Padding::from([8, 10]))
            .on_press_maybe(app.ready().then_some(Message::NewRequest))
            .style(theme::side(p, false)),
        );
    }
    col = col.push(container(text("Pages").size(12).color(p.faint)).padding(Padding { top: 16.0, bottom: 6.0, left: 10.0, right: 0.0 }));
    let in_home = |pg: Page| matches!(pg, Page::Run | Page::Query);
    let mut more = false;
    for &pg in crate::auth::pages(app.auth.role()) {
        if pg == Page::Query {
            continue;
        }
        let sel = app.page == pg || (in_home(pg) && in_home(app.page));
        let (label, count, badge): (&str, Option<usize>, Option<El<'_>>) = match pg {
            Page::Login => (if admin { "Home" } else { "Log in" }, None, None),
            Page::Run => ("Home", None, crate::view::waiting_payment(app).then(|| dot(p.warn))),
            Page::History => ("History", Some(app.history.len()), None),
            Page::Rules => ("Rules", app.rules.as_ref().map(|r| model::arr(r, &["rules"]).len()), app.proposal.is_some().then(|| dot(p.warn))),
            Page::Wallet => (if admin { "Address book" } else { "Wallet" }, None, None),
            Page::Admin => ("Admin", None, app.admin.action.is_some().then(|| dot(p.accent))),
            Page::Private => ("Private", None, None),
            Page::CloudKey => ("Cloud key · demo", None, app.cloud.active().then(|| dot(p.accent))),
            Page::VerifiedRpc => ("Verified RPC · demo", None, app.vrpc.active().then(|| dot(p.accent))),
            Page::Log => ("Engine", None, matches!(app.conn, crate::app::Conn::Failed(_) | crate::app::Conn::Exited(_)).then(|| dot(p.danger))),
            Page::Query => continue,
        };
        if !more && matches!(pg, Page::Admin | Page::Private | Page::CloudKey | Page::VerifiedRpc | Page::Log) && !(admin && pg == Page::Admin) {
            more = true;
            col = col.push(container(text("More").size(12).color(p.faint)).padding(Padding { top: 16.0, bottom: 6.0, left: 10.0, right: 0.0 }));
        }
        col = col.push(nav_row(p, page_icon(pg), label.to_owned(), count, badge, sel, Message::Nav(pg)));
    }
    col = col.push(space::vertical());
    if let Some(card) = wallet_card(app) {
        col = col.push(card);
    }
    container(col).width(theme::SIDEBAR_W).height(Length::Fill).padding(Padding { top: 16.0, bottom: SHELL_PAD_B, left: 12.0, right: 12.0 }).into()
}

const SHELL_PAD_B: f32 = 12.0;

fn chip<'a>(p: Pal, label: &str, i: Icon, msg: Option<Message>) -> El<'a> {
    let body = row![text(label.to_owned()).size(12.5).color(p.text), icons::icon(i, 14.0, p.muted)].spacing(8).align_y(Alignment::Center);
    button(body).padding(Padding { top: 6.0, bottom: 6.0, left: 12.0, right: 10.0 }).on_press_maybe(msg).style(theme::chip_btn(p)).into()
}

/// The main pane's top bar: health, account, debug, theme and Policy on the right.
pub fn top_bar(app: &App) -> El<'_> {
    let p = app.pal;
    let admin = app.auth.role() == Some(crate::auth::Role::Admin);
    let ghost = |label: String, msg: Option<Message>, on: bool| -> El<'_> {
        crate::widget::sized(text(label).size(12.5).color(if on { p.accent } else { p.muted }), 32.0, 10.0).on_press_maybe(msg).style(theme::ghost(p)).into()
    };
    let mut right = row![].spacing(4).align_y(Alignment::Center);
    if let Some(who) = app.auth.who() {
        right = right.push(crate::view::health_chip(app, who));
        if admin {
            right = right.push(ghost("session login".into(), app.ready().then_some(Message::Nav(Page::Login)), false));
        }
        right = right.push(ghost("log out".into(), (app.ready() && !app.auth.busy).then_some(Message::Auth(crate::auth::Msg::Logout)), false));
    } else if let Some((_, label)) = app.auth.account() {
        right = right.push(crate::view::health_chip(app, model::safe(label)));
        right = right.push(ghost("switch account".into(), (app.ready() && !app.auth.busy).then_some(Message::Auth(crate::auth::Msg::AccountLogout)), false));
    }
    if app.auth.who().is_none() && app.auth.account().is_none() {
        right = right.push(crate::view::health(app));
    }
    right = right.push(crate::view::auth_ui::theme_button(p));
    if app.auth.role() == Some(crate::auth::Role::Session) {
        right = right.push(chip(p, "Policy", Icon::Shield, Some(Message::Nav(Page::Rules))));
    }
    container(row![space::horizontal(), right].spacing(8).align_y(Alignment::Center)).height(theme::SHELL_BAR_H).padding(Padding::from([0, 16])).align_y(Alignment::Center).into()
}

/// Logged-out screens have no sidebar: the brand at the left, the engine health at the right.
pub fn bare_bar(app: &App) -> El<'_> {
    let p = app.pal;
    let mark = container(icons::sized_brand_dot(14.0, p.pane)).width(BRAND_CIRCLE).height(BRAND_CIRCLE).center_x(BRAND_CIRCLE).center_y(BRAND_CIRCLE).style(move |_| container::Style {
        background: Some(p.text.into()),
        border: iced::Border { radius: (BRAND_CIRCLE / 2.0).into(), ..iced::Border::default() },
        ..container::Style::default()
    });
    container(
        row![mark, text("Iceberg").size(15.5).font(UI_SEMIBOLD).color(p.text), space::horizontal(), crate::view::health(app), text(if p.dark { "" } else { "" })]
            .spacing(10)
            .align_y(Alignment::Center),
    )
    .height(theme::SHELL_BAR_H)
    .padding(Padding::from([0, 16]))
    .align_y(Alignment::Center)
    .into()
}
