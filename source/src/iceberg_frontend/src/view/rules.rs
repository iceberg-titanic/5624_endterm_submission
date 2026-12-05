// TUNABLE PARAMETERS
/// Scope / recipient-kind strings that need a contact or an address field (must match fixtures/ui/rule_templates.py).
pub const KIND_CONTACT: &str = "a contact";
pub const KIND_ADDRESS: &str = "an address";
/// Width of the name column in the on-chain allowlist.
pub const ALLOW_NAME_W: f32 = 140.0;
/// The page heading (Figma W6: 26 px).
pub const SIZE_HEAD: f32 = 26.0;
/// Icon tiles on rule rows and the proposal header.
pub const TILE: f32 = 30.0;

// Rules (Figma W6): the pending proposal as a diff, the active off-chain rules and a form that builds one rule from a
// template with a live readback. A loosening change and a blocking rule are red. Nothing here changes policy
// directly: every edit is proposed to the security module and applies only after Accept.
//
// Whose rules (src/iceberg_engine/__init__.py, _security_scope): the admin edits the default rules; a session
// edits its own copy, which starts equal to the defaults at its first login. A session also sees its contract's
// on-chain rules here, read only: only the admin changes them (owner transactions signed in MetaMask).

use iced::widget::text::Wrapping;
use iced::widget::{checkbox, column, container, pick_list, row, space, text, text_editor, text_input, tooltip};
use iced::{Alignment, Color, Length, Padding};
use serde_json::Value;

use crate::app::{App, Field, HOURS, Message};
use crate::icons::{self, Icon};
use crate::model::{self, RuleKind};
use crate::theme::{self, MONO, Pal, SANS, SIZE_L, SIZE_M, SIZE_S, SIZE_XS, UI_SEMIBOLD};
use crate::view::centered;
use crate::widget::{El, address, chip, copy_button, empty, ic, icon, overline, pane, pill, sized, tip};

pub fn view(app: &App) -> El<'_> {
    let p = app.ink();
    match &app.rules {
        None => pane(app.pal, container(empty(p, ic::SHIELD, "loading rules…", "")).center(Length::Fill), true),
        Some(rules) => pane(app.pal, centered(app, "rules", move || body(app, rules)), true),
    }
}

fn body<'a>(app: &'a App, rules: &'a Value) -> El<'a> {
    let p = app.ink();
    let session = model::s(rules, &["scope"]) == Some("session");
    let note = if session {
        "This session's rules. Changes apply once accepted."
    } else {
        "Defaults for new sessions. Changes apply once accepted."
    };
    let active = model::arr(rules, &["rules"]).len();
    let mut pills = row![pill(format!("{active} active"), p.ok)].spacing(6);
    if app.proposal.is_some() {
        pills = pills.push(pill("1 pending", p.muted));
    }
    let head = row![
        column![text("Spending rules").size(SIZE_HEAD).font(SANS).color(p.text), text(note).size(SIZE_M + 0.5).color(p.muted)].spacing(6).width(Length::Fill),
        pills,
    ]
    .spacing(16)
    .align_y(Alignment::End);
    let mut body = column![head].spacing(18);
    if let Some(prop) = &app.proposal {
        body = body.push(proposal(app, prop));
    }
    body = body.push(row![current(app, rules), builder(app, rules)].spacing(18).align_y(Alignment::Start));
    if session {
        body = body.push(onchain(app));
    }
    body.into()
}

/// A card of the Rules page: title, a faint aside and the body.
fn card<'a>(p: Pal, title: &str, aside: &str, body: impl Into<El<'a>>) -> El<'a> {
    container(
        column![
            row![text(title.to_owned()).size(SIZE_L).font(UI_SEMIBOLD).color(p.text), space::horizontal(), text(aside.to_owned()).size(SIZE_S).color(p.faint)].align_y(Alignment::Center),
            body.into(),
        ]
        .spacing(14),
    )
    .padding(Padding::from([16, 18]))
    .width(Length::Fill)
    .style(move |_| theme::card(p))
    .into()
}

/// A square icon tile (rule rows, the proposal header); red when the thing it marks blocks.
fn tile<'a>(p: Pal, i: Icon, c: Color) -> El<'a> {
    container(icons::icon(i, 15.0, c))
        .center(TILE)
        .style(move |_| container::Style { background: Some(p.pane.into()), border: iced::Border { color: p.rule, width: 1.0, radius: theme::RADIUS.into() }, ..container::Style::default() })
        .into()
}

/// One readback line of a proposal, "ADD (r_…): BLOCK a send when …  [loosens your policy]", as a diff row.
fn diff_line<'a>(p: Pal, line: &str) -> El<'a> {
    let (sign, c, rest) = if let Some(r) = line.strip_prefix("REMOVE") {
        ("−", p.danger, r)
    } else if let Some(r) = line.strip_prefix("ADD") {
        ("+", p.accent, r)
    } else {
        (" ", p.faint, line)
    };
    let desc = rest.split_once("): ").map_or(rest, |x| x.1).replace("[loosens your policy]", "");
    let shown = if sign == " " { desc.trim().to_owned() } else {
        let (_, title, detail) = model::rule_line(desc.trim());
        format!("{}: {}", title.to_lowercase(), short_addresses(&detail))
    };
    let removed = sign == "−";
    container(row![text(sign).size(SIZE_M).font(MONO).color(c), text(model::safe(&shown)).size(SIZE_M - 0.5).font(MONO).color(if sign == " " { p.faint } else { p.text })].spacing(12))
        .padding(Padding::from([7, 14]))
        .width(Length::Fill)
        .style(move |_| container::Style { background: removed.then(|| theme::alpha(p.danger, theme::DANGER_FILL_A).into()), ..container::Style::default() })
        .into()
}

fn proposal<'a>(app: &'a App, prop: &'a Value) -> El<'a> {
    let p = app.ink();
    let id = model::s(prop, &["id"]).unwrap_or("").to_owned();
    let loosens = prop.get("loosens").and_then(Value::as_bool) == Some(true);
    let lines = model::strs(prop, &["readback"]);
    let (changes, notes): (Vec<&String>, Vec<&String>) = lines.iter().partition(|l| !l.starts_with("WARNING:"));
    let ttl = prop.get("ttl_s").map(model::show).unwrap_or_else(|| "?".into());
    let head = row![
        tile(p, Icon::Alert, if loosens { p.danger } else { p.muted }),
        column![
            row![
                text("Review this change").size(SIZE_L).font(UI_SEMIBOLD).color(p.text),
                if loosens { pill("loosens policy", p.danger) } else { pill("tightens or neutral", p.ok) },
            ]
            .spacing(10)
            .align_y(Alignment::Center),
            text(format!("Proposal {}", model::safe(&id))).size(SIZE_S).color(p.faint),
        ]
        .spacing(3)
        .width(Length::Fill),
        row![icons::icon(Icon::Clock, 13.0, p.muted), text(format!("Expires after {ttl} s")).size(SIZE_S).color(p.muted)].spacing(6).align_y(Alignment::Center),
    ]
    .spacing(12)
    .align_y(Alignment::Center);
    let diff = container(column(changes.iter().map(|l| diff_line(p, l))).spacing(0)).padding(Padding::from([4, 0])).width(Length::Fill).style(move |_| theme::well(p));
    let mut col = column![head, diff].spacing(14);
    for w in notes.iter().map(|w| w.trim_start_matches("WARNING:").trim().to_owned()).chain(model::strs(prop, &["warnings"])) {
        col = col.push(row![icons::icon(Icon::Alert, 13.0, p.warn), text(model::safe(&w)).size(SIZE_S).color(p.warn)].spacing(8).align_y(Alignment::Center));
    }
    let busy = app.rules_busy;
    col = col.push(
        row![
            text("Expires if not answered; accepting is the only way policy changes.").size(SIZE_S).color(p.faint),
            space::horizontal(),
            button_of("Reject", (!busy).then(|| Message::Reject(id.clone())), theme::secondary(p)),
            button_of("Accept change", (!busy).then(|| Message::Accept(id.clone())), theme::primary(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
    );
    container(col).padding(Padding::from([16, 18])).width(Length::Fill).style(move |_| theme::card_tone(p, if loosens { p.danger } else { p.bar })).into()
}

fn current<'a>(app: &'a App, rules: &'a Value) -> El<'a> {
    let p = app.ink();
    let list = model::arr(rules, &["rules"]);
    let body: El = if list.is_empty() {
        text("No rules: every validated send is allowed.").size(SIZE_S).color(p.muted).into()
    } else {
        column(list.iter().map(|r| {
            let id = model::s(r, &["id"]).unwrap_or("?").to_owned();
            let (kind, title, detail) = model::rule_line(model::s(r, &["description"]).unwrap_or(""));
            let (glyph, label, c) = match kind {
                RuleKind::Cap if title == "Per day" => (Icon::Clock, "cap", p.muted),
                RuleKind::Cap if title == "NFT mints" => (Icon::Sparkles, "cap", p.muted),
                RuleKind::Cap => (Icon::Coins, "cap", p.muted),
                RuleKind::Allow => (Icon::Users, "allow", p.ok),
                RuleKind::Block if title == "Quiet hours" => (Icon::Clock, "block", p.danger),
                RuleKind::Block => (Icon::Ban, "block", p.danger),
                RuleKind::Custom => (Icon::Rules, "rule", p.muted),
            };
            let icon_c = if c == p.danger { p.danger } else { p.muted };
            let remove = sized(icons::icon(Icon::X, 12.0, p.faint), theme::BTN_H_XS, 6.0)
                .on_press_maybe((!app.rules_busy && app.proposal.is_none()).then(|| Message::RemoveRule(id)))
                .style(theme::ghost(p));
            container(
                row![
                    tile(p, glyph, icon_c),
                    column![
                        text(title).size(SIZE_M).font(UI_SEMIBOLD).color(p.text),
                        tip(p, text(model::safe(&short_addresses(&detail))).size(SIZE_S).color(p.faint).wrapping(Wrapping::WordOrGlyph), model::safe(&detail), tooltip::Position::Bottom),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    pill(label, c),
                    tip(p, remove, "Propose removing this rule", tooltip::Position::Left),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding(Padding::from([10, 12]))
            .width(Length::Fill)
            .style(move |_| theme::inset(p, false))
            .into()
        }))
        .spacing(8)
        .into()
    };
    container(card(p, "Active rules", "Signer clock · UTC", body)).width(Length::FillPortion(1)).into()
}

/// A card button with its label as written (Figma W6 capitalises them; `widget::action` lower-cases).
fn button_of<'a>(label: &str, msg: Option<Message>, style: impl Fn(&iced::Theme, iced::widget::button::Status) -> iced::widget::button::Style + 'a) -> El<'a> {
    sized(text(label.to_owned()).size(SIZE_M), theme::BTN_H + 2.0, theme::BTN_PX + 2.0).on_press_maybe(msg).style(style).into()
}

/// Full 0x addresses in a rule line, shortened to `0x9B4e…1F07` (the rule's own description keeps them whole).
fn short_addresses(line: &str) -> String {
    line.split(' ')
        .map(|w| {
            let core = w.trim_matches(|c: char| c == ',' || c == '[' || c == ']');
            if core.len() == 42 && core.starts_with("0x") { w.replace(core, &format!("{}…{}", &core[..6], &core[38..])) } else { w.to_owned() }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn strings(v: &Value, key: &str) -> Vec<String> {
    model::strs(v, &[key])
}

/// A labelled form field: the label above, faint (Figma W6).
fn field<'a>(p: Pal, label: &str, input: impl Into<El<'a>>) -> El<'a> {
    column![text(label.to_owned()).size(SIZE_S).color(p.faint), input.into()].spacing(6).into()
}

fn picker<'a>(p: Pal, options: Vec<String>, selected: Option<String>, on: impl Fn(String) -> Message + 'a) -> iced::widget::PickList<'a, String, Vec<String>, String, Message> {
    pick_list(options, selected, on).placeholder("choose…").text_size(SIZE_M).padding(theme::INPUT_PAD).style(theme::picker(p)).menu_style(theme::picker_menu(p))
}

/// The template picker's short names (the template's own title is its tooltip).
fn short(key: &str) -> &str {
    match key {
        "max_tx" => "Per payment",
        "daily" => "Per day",
        "block_to" => "Block",
        "only_to" => "Only to",
        "quiet" => "Hours",
        "nft_mints" => "NFT mints",
        "advanced" => "JSON",
        other => other,
    }
}

fn builder<'a>(app: &'a App, rules: &'a Value) -> El<'a> {
    let p = app.ink();
    let f = &app.form;
    let templates = model::arr(rules, &["templates"]);
    let units = strings(rules, "units");
    let scopes = strings(rules, "scopes");
    let kinds = strings(rules, "recipient_kinds");
    let contacts = strings(rules, "contacts");

    let tabs = container(
        row(templates.iter().map(|t| {
            let key = model::s(t, &["key"]).unwrap_or("").to_owned();
            let active = key == f.template;
            let b = sized(text(short(&key).to_owned()).size(SIZE_S + 0.5), theme::BTN_H_S, theme::BTN_PX_XS).on_press(Message::Rule(Field::Template(key.clone()))).style(theme::tab(p, active));
            tip(p, b, model::s(t, &["title"]).unwrap_or(""), tooltip::Position::Top)
        }))
        .spacing(0)
        .wrap(),
    )
    .padding(3)
    .width(Length::Fill)
    .style(move |_| theme::well(p));
    let help = templates.iter().find(|t| model::s(t, &["key"]) == Some(f.template.as_str())).and_then(|t| model::s(t, &["help"])).unwrap_or("");

    let amount = || {
        row![
            text_input("e.g. 0.5", &f.amount).on_input(|v| Message::Rule(Field::Amount(v))).size(SIZE_M).padding(theme::INPUT_PAD).width(Length::Fill).style(theme::input(p)),
            picker(p, units.clone(), Some(f.unit.clone()), |v| Message::Rule(Field::Unit(v))).width(110),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
    };
    let contact_pick = || picker(p, contacts.clone(), f.contact.clone(), |v| Message::Rule(Field::Contact(v))).width(Length::Fill);
    let address_input = || text_input("0x…", &f.address).on_input(|v| Message::Rule(Field::Address(v))).font(MONO).size(SIZE_M).padding(theme::INPUT_PAD).width(Length::Fill).style(theme::input(p));

    let mut form = column![].spacing(12);
    match f.template.as_str() {
        "max_tx" => {
            form = form.push(field(p, "Amount", amount())).push(field(p, "Applies to", picker(p, scopes.clone(), Some(f.scope.clone()), |v| Message::Rule(Field::Scope(v))).width(Length::Fill)));
            if f.scope == KIND_CONTACT {
                form = form.push(field(p, "Contact", contact_pick()));
            } else if f.scope == KIND_ADDRESS {
                form = form.push(field(p, "Address", address_input()));
            }
        }
        "daily" => form = form.push(field(p, "Total above", amount())),
        "nft_mints" => {
            form = form.push(field(
                p,
                "At most",
                row![
                    text_input("e.g. 3", &f.amount).on_input(|v| Message::Rule(Field::Amount(v))).size(SIZE_M).padding(theme::INPUT_PAD).width(120).style(theme::input(p)),
                    text("mints in any 24 hours · 0 blocks minting").size(SIZE_XS).color(p.faint),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ))
        }
        "block_to" => {
            form = form.push(field(p, "Recipient", picker(p, kinds.clone(), Some(f.kind.clone()), |v| Message::Rule(Field::Kind(v))).width(Length::Fill)));
            form = if f.kind == KIND_ADDRESS { form.push(field(p, "Address", address_input())) } else { form.push(field(p, "Contact", contact_pick())) };
        }
        "only_to" => {
            let boxes = row(contacts.iter().map(|c| {
                let name = c.clone();
                checkbox(f.contacts.contains(c))
                    .label(c.clone())
                    .on_toggle(move |_| Message::Rule(Field::ToggleContact(name.clone())))
                    .size(16)
                    .text_size(SIZE_M)
                    .style(theme::check(p))
                    .into()
            }))
            .spacing(18)
            .wrap();
            form = form
                .push(field(p, "Contacts", boxes))
                .push(checkbox(f.whole_book).label("Allow every contact in the address book").on_toggle(|b| Message::Rule(Field::WholeBook(b))).size(16).text_size(SIZE_M).style(theme::check(p)))
                .push(field(
                    p,
                    "Addresses",
                    text_editor(&f.addresses)
                        .placeholder("one 0x address per line")
                        .on_action(|a| Message::Rule(Field::Addresses(a)))
                        .font(MONO)
                        .size(SIZE_S)
                        .min_height(70)
                        .max_height(160)
                        .padding(10)
                        .style(theme::boxed_editor(p)),
                ));
        }
        "quiet" => {
            form = form.push(field(
                p,
                "Block from",
                row![
                    pick_list(&HOURS[..], Some(f.start), |h| Message::Rule(Field::Start(h))).text_size(SIZE_M).padding(theme::INPUT_PAD).style(theme::picker(p)).menu_style(theme::picker_menu(p)),
                    text("until").size(SIZE_S).color(p.muted),
                    pick_list(&HOURS[..], Some(f.end), |h| Message::Rule(Field::End(h))).text_size(SIZE_M).padding(theme::INPUT_PAD).style(theme::picker(p)).menu_style(theme::picker_menu(p)),
                    text("UTC").size(SIZE_XS).color(p.faint),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            ));
        }
        "advanced" => {
            form = form.push(
                text_editor(&f.json)
                    .placeholder("[{\"source\": \"tx\", \"field\": \"amount_wei\", \"op\": \">\", \"value\": \"1000000000000000000\"}]")
                    .on_action(|a| Message::Rule(Field::Json(a)))
                    .font(MONO)
                    .size(SIZE_S)
                    .min_height(120)
                    .max_height(300)
                    .padding(10)
                    .style(theme::boxed_editor(p)),
            );
        }
        _ => {}
    }

    let preview: El = match &app.preview {
        Some((true, msg)) => container(column![text("Will propose").size(SIZE_XS).color(p.muted), text(model::safe(msg)).size(SIZE_S).font(MONO).color(p.accent)].spacing(4))
            .padding(Padding::from([10, 14]))
            .width(Length::Fill)
            .style(move |_| theme::card_tone(p, p.accent))
            .into(),
        Some((false, msg)) => container(row![icons::icon(Icon::Alert, 13.0, p.muted), text(model::safe(msg)).size(SIZE_S).color(p.muted)].spacing(10).align_y(Alignment::Center))
            .padding(Padding::from([10, 14]))
            .width(Length::Fill)
            .style(move |_| theme::well(p))
            .into(),
        None => space().into(),
    };
    let ready = matches!(app.preview, Some((true, _))) && !app.rules_busy && app.proposal.is_none();
    let propose = row![
        text(if app.proposal.is_some() { "Answer the pending proposal first." } else { "" }).size(SIZE_S).color(p.faint),
        space::horizontal(),
        button_of("Propose rule", ready.then_some(Message::Propose), theme::primary(p)),
    ]
    .align_y(Alignment::Center);

    let body = column![tabs, text(help.to_owned()).size(SIZE_S).color(p.muted), form, preview, propose].spacing(14);
    container(card(p, "Add a rule", "Proposing changes nothing yet", body)).width(Length::FillPortion(1)).into()
}

/// The contract's own rules for this session (limits from `pw.status`; the allowlist from `pw.chain.details`,
/// read on request because it asks the RPC). Read only.
fn onchain(app: &App) -> El<'_> {
    let p = app.ink();
    let pay = &app.pay;
    let mut col = column![].spacing(10);
    match pay.status.as_ref().and_then(|s| s.get("wallet")).filter(|w| w.is_object()) {
        Some(w) => {
            let g = |k: &str| model::s(w, &[k]).map(model::safe).unwrap_or_else(|| "?".into());
            col = col.push(text(format!("{} ETH per payment · {} ETH per day · {} ETH left today", g("per_tx_eth"), g("daily_eth"), g("remaining_today_eth"))).size(SIZE_S));
            if w.get("frozen_onchain").and_then(Value::as_bool) == Some(true) {
                col = col.push(chip(p, "paused on-chain: every payment refused", p.danger));
            }
            // Token limits and swaps (pw.status `assets`, read from the contract by the signer).
            if let Some(a) = pay.status.as_ref().and_then(|s| s.get("assets")).filter(|a| a.is_object()) {
                match a.get("token_support").and_then(Value::as_bool) {
                    Some(true) => {
                        for t in model::arr(a, &["tokens"]) {
                            let sym = model::safe(model::s(t, &["symbol"]).unwrap_or("?"));
                            col = col.push(if t.get("allowed").and_then(Value::as_bool) == Some(true) {
                                text(format!("{} {sym} per payment · {} {sym} per day · {} {sym} left today", model::s(t, &["per_tx"]).unwrap_or("?"), model::s(t, &["daily"]).unwrap_or("?"), model::s(t, &["remaining_today"]).unwrap_or("?"))).size(SIZE_S).color(p.text)
                            } else {
                                text(format!("{sym}: not allowed (the admin has set no limits)")).size(SIZE_S).color(p.muted)
                            });
                        }
                        let swaps = a.get("swaps").filter(|s| s.is_object());
                        let pairs: Vec<String> = swaps
                            .map(|s| model::arr(s, &["pairs"]).iter().filter_map(|pr| Some(format!("{}/{}", pr.get(0)?.as_str()?, pr.get(1)?.as_str()?))).collect())
                            .unwrap_or_default();
                        col = col.push(
                            text(match swaps.and_then(|s| s.get("enabled")).and_then(Value::as_bool) {
                                Some(true) if !pairs.is_empty() => format!("swaps on: {}", pairs.join(", ")),
                                Some(true) => "swaps on, but no pair is allowed".to_owned(),
                                _ => "swaps off".to_owned(),
                            })
                            .size(SIZE_S)
                            .color(p.muted),
                        );
                    }
                    Some(false) => col = col.push(text("tokens: this contract predates token support").size(SIZE_S).color(p.muted)),
                    None => {
                        if let Some(e) = model::s(a, &["error"]) {
                            col = col.push(text(format!("token limits not read: {}", model::safe(e))).size(SIZE_S).color(p.warn));
                        }
                    }
                }
            }
        }
        None => col = col.push(text("limits unavailable: the wallet's state could not be read").size(SIZE_S).color(p.muted)),
    }
    match &pay.chain {
        None => {}
        Some(Err(e)) => col = col.push(row![icon(ic::WARN, SIZE_S, p.warn), text(model::safe(e)).size(SIZE_S).color(p.warn)].spacing(8)),
        Some(Ok(v)) => {
            let al = v.get("allowlist").cloned().unwrap_or(Value::Null);
            let entries = model::arr(&al, &["entries"]);
            col = col.push(overline(p, "allowlist (who the wallet can pay)"));
            for e in entries {
                let name = model::s(e, &["name"]).map(model::safe);
                let addr = model::s(e, &["address"]).unwrap_or("").to_owned();
                col = col.push(
                    row![
                        text(name.clone().unwrap_or_else(|| "not in address book".into())).size(SIZE_S).color(if name.is_some() { p.text } else { p.faint }).width(ALLOW_NAME_W),
                        container(address(p, &addr, SIZE_S)).width(Length::Fill),
                        copy_button(p, Message::Copy(addr.clone())),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                );
            }
            if entries.is_empty() && al.get("complete").and_then(Value::as_bool) == Some(true) {
                col = col.push(text("nobody is allowed yet").size(SIZE_S).color(p.muted));
            }
            if let Some(e) = model::s(&al, &["error"]) {
                col = col.push(text(format!("The list may be incomplete: {}.", model::safe(e))).size(SIZE_S).color(p.warn));
            }
            col = col.push(text(format!("Read at block {}. Only the wallet address is sent to the RPC.", v.get("block").map(model::show).unwrap_or_default())).size(SIZE_XS).color(p.faint));
        }
    }
    col = col.push(text("Set by the admin and enforced by the contract.").size(SIZE_XS).color(p.faint));
    let label = if pay.chain_busy { "reading…" } else if pay.chain.is_some() { "refresh" } else { "read allowlist" };
    let read = sized(text(label).size(SIZE_S), theme::BTN_H_S, theme::BTN_PX_S).on_press_maybe((app.ready() && !pay.chain_busy).then_some(Message::Pay(crate::payment::Msg::Chain))).style(theme::ghost(p));
    container(column![row![text("On-chain rules").size(SIZE_L).font(UI_SEMIBOLD).color(p.text), space::horizontal(), read].align_y(Alignment::Center), col].spacing(14))
        .padding(Padding::from([16, 18]))
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
}
