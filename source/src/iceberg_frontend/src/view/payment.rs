// TUNABLE PARAMETERS
/// Width of the session-key password field on the approval card.
pub const PASSWORD_WIDTH: f32 = 340.0;
/// The card's title (Figma W4: 21 px) and its lock tile.
pub const SIZE_TITLE_CARD: f32 = 21.0;
pub const TILE: f32 = 40.0;
/// Heading of the red confirmation box for a suspected prompt injection.
const INJECTION_TITLE: &str = "High · prompt-injection warning";
/// Summary lines kept behind the card's "details" toggle (or debug mode): addresses, chain and nonce, and the mint's
/// technical lines. What the user decides on stays: the first line (the action), conditions, and warnings.
const DETAIL_LINES: [&str; 8] = ["From PolicyWallet ", "Chain ", "It goes to ", "Image ", "Description: ", "PUBLIC AND PERMANENT", "No ETH or token leaves", "Aave V3 pool "];
/// Lines folded into the one faint facts line under the action: the limit left today and the fee.
const LIMIT_MARK: &str = "limit left today: ";
const FEE_PREFIX: &str = "Max fee ";
/// In normal mode a summary line is cut at this marker ("Max fee 0.0001 ETH (paid by the session key 0x…)").
const DEBUG_ONLY_TAIL: &str = " (paid by ";
/// Checkbox text for a required code that came without a sentence.
const FALLBACK_ACK_TEXT: &str = "I reviewed the warning for this payment.";
/// Heading above source text a warning asks the user to read before ticking it.
const SOURCE_TEXT_TITLE: &str = "untrusted text this payment was read from:";
/// Heading of the block that shows where each part of the payment came from in the user's message.
const GROUNDING_TITLE: &str = "Where this came from in your message";
/// Shown for a part of the payment that has no words in the message to point at.
const NO_SOURCE_TEXT: &str = "not in your message";
/// Prefix for words a word list found in the message (the send verb, "all", the condition clause).
const MATCHED_TEXT: &str = "matched the words";
/// Headings of the "who gets what" lists (engine: src/iceberg_engine/disclosure.py): before signing, and under the hash.
pub const EGRESS_BEFORE: &str = "What approving sends out, and to whom";
pub const EGRESS_AFTER: &str = "What went out, and to whom";
/// Headings of the list of the requests this payment actually made, each under who received it (disclosure.requests).
pub const REQUESTS_BEFORE: &str = "Requests made so far to prepare it";
pub const REQUESTS_AFTER: &str = "Requests this payment made";
/// Width of the recipient column of those lists.
pub const EGRESS_WHO_W: f32 = 170.0;

// PolicyWallet approval card on Home, for a payment the engine is holding (src/iceberg_engine/payments.py).
// Login is on the Login page (view/login.rs); wallet state and the freeze button are on the Wallet tab (view/wallet.rs).
// Normal mode shows what the user decides on: the action in one line, the limit left and the fee in one faint line,
// one box per warning and per confirmation, and the password. Everything else is behind "details".
// Debug mode (App::debug) adds the technical lines, the exact payload that gets signed and the code behind each warning.

use iced::widget::text::Wrapping;
use iced::widget::{checkbox, column, container, row, text, text_input};
use iced::{Alignment, Length, Padding};
use serde_json::Value;

use crate::app::{App, Message};
use crate::model;
use crate::payment::Msg;
use crate::theme::{self, MONO, Pal, SANS_BOLD, SIZE_M, SIZE_S, SIZE_XS};
use crate::widget::{El, action, ic, icon, mono_block, pill, sized};

const INJECTION_ACK_TEXT: &str = "I reviewed the prompt-injection warning for this request.";

/// "0.000000000676286244 ETH" as "under 0.000001 ETH", anything larger to three significant digits.
fn short_eth(v: &str) -> String {
    let num = v.trim().trim_end_matches(" ETH");
    match num.parse::<f64>() {
        Ok(x) if x > 0.0 && x < 1e-6 => "under 0.000001 ETH".to_owned(),
        Ok(x) if x > 0.0 => {
            let decimals = (2 - x.log10().floor() as i32).max(0) as usize;
            format!("{} ETH", format!("{x:.decimals$}").trim_end_matches('0').trim_end_matches('.'))
        }
        _ => v.to_owned(),
    }
}

fn m(msg: Msg) -> Message {
    Message::Pay(msg)
}

/// "Who gets what" rows from the engine: the recipient, then what it receives (and, for a request, why it was made).
/// None for an empty list.
pub fn egress<'a>(p: Pal, title: &'static str, items: &[Value]) -> Option<El<'a>> {
    if items.is_empty() {
        return None;
    }
    let mut col = column![text(title).size(SIZE_XS).color(p.faint)].spacing(4);
    for it in items {
        let who = model::safe(model::s(it, &["who"]).unwrap_or("?"));
        let what = model::safe(model::s(it, &["what"]).unwrap_or(""));
        let mut body = column![text(what).size(SIZE_S).color(p.muted).wrapping(Wrapping::WordOrGlyph)].spacing(1).width(Length::Fill);
        // a request's purpose (disclosure.WHY_METHOD / WHY_FUNCTION), under it
        if let Some(why) = model::s(it, &["why"]).filter(|w| !w.is_empty()) {
            body = body.push(text(format!("why: {}", model::safe(why))).size(SIZE_XS).color(p.faint).wrapping(Wrapping::WordOrGlyph));
        }
        col = col.push(
            row![text(who).size(SIZE_S).color(p.text).width(Length::Fixed(EGRESS_WHO_W)).wrapping(Wrapping::WordOrGlyph), body].spacing(10),
        );
    }
    Some(col.into())
}

/// The approval card, or the payment's result. None when no payment is open.
pub fn card(app: &App) -> Option<El<'_>> {
    let flow = app.pay.flow.as_ref()?;
    let p = app.ink();
    if let Some(res) = flow.get("result").filter(|r| r.is_object()) {
        // A payment that was not confirmed yet when its result arrived ("pending", "unknown") is settled by the engine
        // on later `pw.status` reads, which carry the same flow with its outcome now: show that one.
        let live_flow = app.pay.status.as_ref().and_then(|s| s.get("flow")).filter(|f| f.get("id").is_some_and(|id| Some(id) == flow.get("id")));
        let live = live_flow.and_then(|f| f.get("result")).filter(|r| r.is_object());
        let shown = live_flow.unwrap_or(flow);
        return Some(result(app, p, live.unwrap_or(res), model::arr(shown, &["disclosure_after"]), model::arr(shown, &["requests"])));
    }
    let stage = app.pay.stage();
    let debug = app.debug;
    let preview = flow.get("preview").cloned().unwrap_or(Value::Null);
    let title = match model::s(&preview, &["action"]) {
        Some("policy_wallet_swap") => "Approve swap",
        Some("policy_wallet_wrap") => "Approve wrap",
        Some("policy_wallet_unwrap") => "Approve unwrap",
        Some("policy_wallet_send_token") => "Approve token payment",
        Some("policy_wallet_mint_nft") => "Approve NFT mint",
        Some("policy_wallet_supply") => "Approve Aave supply",
        Some("policy_wallet_withdraw") => "Approve Aave withdrawal",
        Some("policy_wallet_borrow") => "Approve Aave borrow",
        Some("policy_wallet_repay") => "Approve Aave repayment",
        Some("policy_wallet_save_contact") => "Approve new contact",
        Some("policy_wallet_remove_contact") => "Approve contact removal",
        _ => "Approve payment",
    };
    let show_all = debug || app.pay.details;
    let all: Vec<String> = model::arr(&preview, &["summary"]).iter().filter_map(Value::as_str).map(model::safe).collect();
    // W4: "awaiting approval", then the wallet it pays from and what that wallet has left.
    let mut wallet_facts: Vec<String> = Vec::new();
    if let Some(st) = app.pay.status.as_ref() {
        if let Some(l) = model::s(st, &["login", "label"]) {
            wallet_facts.push(model::safe(l));
        }
        if let Some(b) = model::s(st, &["wallet", "balance_eth"]) {
            wallet_facts.push(format!("{b} ETH"));
        }
        if let Some(r) = model::s(st, &["wallet", "remaining_today_eth"]) {
            wallet_facts.push(format!("{r} left today"));
        }
    }
    let state = if stage == "sign" { "ready to sign" } else { "awaiting approval" };
    let mut head = row![
        column![
            row![pill(state, p.accent), text(wallet_facts.join(" · ")).size(SIZE_S).color(p.faint)].spacing(10).align_y(Alignment::Center),
            text(title).size(SIZE_TITLE_CARD).font(theme::SANS).color(p.text),
        ]
        .spacing(6)
        .width(Length::Fill),
    ]
    .align_y(Alignment::Start);
    if model::s(&preview, &["payload", "call", "function"]) == Some("mint") {
        // the exact image that will be published, decoded from the transaction
        head = head.push(action("view image", Some(Message::Pay(Msg::NftPreview)), theme::secondary(p)));
    }
    let toggle = sized(text(if show_all { "hide details" } else { "details" }).size(SIZE_XS), theme::BTN_H_XS, theme::BTN_PX_XS).on_press_maybe((!debug).then(|| m(Msg::Details))).style(theme::ghost(p));
    let mut col = column![head.push(toggle).spacing(8)].spacing(10);
    let mut facts: Vec<String> = Vec::new();
    let mut rest = column![].spacing(2);
    for (i, line) in all.into_iter().enumerate() {
        if i == 0 {
            col = col.push(text(line).size(SIZE_M + 0.5).color(p.muted).wrapping(Wrapping::WordOrGlyph));
            continue;
        }
        if !show_all {
            if let Some(v) = line.split(LIMIT_MARK).nth(1) {
                facts.push(format!("{v} left today"));
                continue;
            }
            if let Some(v) = line.strip_prefix(FEE_PREFIX) {
                facts.push(format!("max fee {}", short_eth(v.split(DEBUG_ONLY_TAIL).next().unwrap_or_default())));
                continue;
            }
            if DETAIL_LINES.iter().any(|pre| line.starts_with(pre)) {
                continue;
            }
        }
        rest = rest.push(text(line).size(SIZE_S).color(p.muted).wrapping(Wrapping::WordOrGlyph));
    }
    if !facts.is_empty() {
        col = col.push(text(facts.join("  ·  ")).size(SIZE_S).color(p.faint));
    }
    col = col.push(rest);

    // Per part of the payment: the exact words of the message it came from, or a mark that there are none.
    let grounding = model::arr(&preview, &["grounding"]);
    if grounding.iter().any(|g| !model::arr(g, &["rows"]).is_empty()) {
        let mut block = column![text(GROUNDING_TITLE).size(SIZE_XS).color(p.faint)].spacing(3);
        for g in grounding {
            for r in model::arr(g, &["rows"]) {
                let status = model::s(r, &["status"]).unwrap_or("flag");
                let field = model::safe(model::s(r, &["field"]).unwrap_or(""));
                let value = model::safe(model::s(r, &["value"]).unwrap_or(""));
                let said = match model::s(r, &["source"]).filter(|w| !w.is_empty()) {
                    Some(words) if status == "matched" => format!("{MATCHED_TEXT} \u{201c}{}\u{201d}", model::safe(words)),
                    Some(words) => format!("\u{201c}{}\u{201d}", model::safe(words)),
                    None => NO_SOURCE_TEXT.to_owned(),
                };
                // ok: copied from the message at checked positions. matched: a word list found it, so it is shown, not vouched for.
                let (mark, tone, ink) = match status {
                    "ok" => (ic::CHECK, p.ok, p.muted),
                    "matched" => (ic::INFO, p.faint, p.muted),
                    _ => (ic::WARN, p.warn, p.warn),
                };
                block = block.push(
                    row![
                        icon(mark, SIZE_S, tone),
                        text(format!("{field}: {value}  \u{2190}  {said}")).size(SIZE_S).color(ink).wrapping(Wrapping::WordOrGlyph),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                );
            }
        }
        col = col.push(block);
    }

    let flags = model::arr(&preview, &["risk_flags"]);
    let sentence = |code: &str| -> String {
        let found = flags.iter().find(|f| model::s(f, &["code"]) == Some(code)).and_then(|f| model::s(f, &["detail"])).map(model::safe);
        found.unwrap_or_else(|| if code == "injection_suspected" { INJECTION_ACK_TEXT } else { FALLBACK_ACK_TEXT }.to_owned())
    };
    let required = app.pay.required();
    // Warnings that need no tick: one row per distinct sentence.
    let mut shown: Vec<String> = Vec::new();
    for f in flags.iter() {
        let code = model::s(f, &["code"]).unwrap_or("");
        let detail = model::safe(model::s(f, &["detail"]).unwrap_or(code));
        if required.iter().any(|c| c == code) || shown.contains(&detail) {
            continue;
        }
        shown.push(detail.clone());
        let label = if debug { format!("{detail}  [{code}]") } else { detail };
        let note = row![crate::icons::icon(crate::icons::Icon::Alert, 14.0, p.warn), text(label).size(SIZE_S).color(p.text).wrapping(Wrapping::WordOrGlyph)].spacing(10).align_y(Alignment::Center);
        col = col.push(container(note).padding(Padding::from([10, 12])).width(Length::Fill).style(move |_| theme::inset(p, false)));
    }
    if debug {
        col = col.push(text("exact transaction").size(SIZE_XS).color(p.faint));
        col = col.push(mono_block(p, &serde_json::to_string_pretty(preview.get("payload").unwrap_or(&Value::Null)).unwrap_or_default()));
    }

    if stage == "preview" && !required.is_empty() {
        // One checkbox per distinct sentence; ticking it acknowledges every code that shares it.
        let mut groups: Vec<(String, Vec<String>)> = Vec::new();
        for code in &required {
            let s = sentence(code);
            match groups.iter_mut().find(|(t, _)| *t == s) {
                Some((_, codes)) => codes.push(code.clone()),
                None => groups.push((s, vec![code.clone()])),
            }
        }
        let mut acks = column![].spacing(8);
        for (label, codes) in groups {
            let on = codes.iter().all(|c| app.pay.acks.contains(c));
            // Source text a flag asks the user to read (e.g. the invoice the extraction model read) comes first.
            for code in &codes {
                let content = flags.iter().find(|f| model::s(f, &["code"]) == Some(code.as_str())).and_then(|f| model::s(f, &["content"]));
                if let Some(body) = content.filter(|b| !b.is_empty()) {
                    acks = acks.push(text(SOURCE_TEXT_TITLE).size(SIZE_XS).color(p.warn));
                    acks = acks.push(mono_block(p, body));
                }
            }
            let label = if debug { format!("{label}  [{}]", codes.join(", ")) } else { label };
            // W4: a prompt-injection confirmation sits in a red box, any other in a neutral one.
            let high = codes.iter().any(|c| c == "injection_suspected");
            let tick = checkbox(on)
                .label(label)
                .on_toggle(move |b| m(Msg::Ack(codes.clone(), b)))
                .size(16)
                .text_size(SIZE_S)
                .text_wrapping(Wrapping::WordOrGlyph)
                .style(theme::check(p));
            let boxed: El = if high { column![text(INJECTION_TITLE).size(SIZE_XS + 0.5).color(p.danger), tick].spacing(6).into() } else { tick.into() };
            acks = acks.push(container(boxed).padding(Padding::from([10, 12])).width(Length::Fill).style(move |_| theme::inset(p, high)));
        }
        col = col.push(acks);
    }
    if let Some(block) = egress(p, EGRESS_BEFORE, model::arr(flow, &["disclosure"])) {
        let block = match egress(p, REQUESTS_BEFORE, model::arr(flow, &["requests"])) {
            Some(made) => column![block, made].spacing(12).into(),
            None => block,
        };
        col = col.push(container(block).padding(Padding::from([10, 12])).width(Length::Fill).style(move |_| theme::inset(p, false)));
    }
    if let Some(err) = model::s(flow, &["error"]) {
        col = col.push(row![icon(ic::WARN, SIZE_S, p.danger), text(model::safe(err)).size(SIZE_S).color(p.danger).wrapping(Wrapping::WordOrGlyph)].spacing(8).align_y(Alignment::Center));
    }
    let can = app.pay.can_sign() && app.ready();
    let password = text_input("password", app.pay.password())
        .secure(true)
        .on_input(|v| m(Msg::Password(v)))
        .on_submit_maybe(can.then(|| m(Msg::Approve)))
        .size(SIZE_M)
        .padding(theme::INPUT_PAD)
        .width(PASSWORD_WIDTH)
        .style(theme::input(p));
    col = col.push(column![text("Session-key password").size(SIZE_S).color(p.faint), password].spacing(6));
    // an address-book edit signs nothing: the password only proves it is the wallet's owner
    let contact = model::s(&preview, &["action"]).is_some_and(|a| a.ends_with("_contact"));
    let sign_label = if stage == "sign" { "Sign" } else if contact { "Approve and save" } else { "Approve and sign" };
    let decline_label = if stage == "sign" { "Cancel payment" } else { "Decline" };
    let free = !app.pay.busy && app.ready();
    let btn = |label: &str| sized(text(label.to_owned()).size(SIZE_M), theme::BTN_H + 2.0, theme::BTN_PX + 2.0);
    col = col.push(
        row![
            iced::widget::space::horizontal(),
            btn(decline_label).on_press_maybe(free.then(|| m(Msg::Decline))).style(theme::danger(p)),
            btn(if app.pay.busy { if contact { "Saving…" } else { "Signing…" } } else { sign_label }).on_press_maybe(can.then(|| m(Msg::Approve))).style(theme::primary(p)),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    );
    let tile = container(crate::icons::icon(crate::icons::Icon::Lock, 17.0, p.muted)).center(TILE).style(move |_| container::Style {
        background: Some(p.pane.into()),
        border: iced::Border { color: p.rule, width: 1.0, radius: theme::RADIUS_MD.into() },
        ..container::Style::default()
    });
    Some(container(row![tile, col].spacing(14).align_y(Alignment::Start)).padding(Padding::from([20, 22])).width(Length::Fill).style(move |_| theme::card_focus(p)).into())
}

fn result<'a>(app: &'a App, p: Pal, res: &Value, after: &[Value], requests: &[Value]) -> El<'a> {
    let status = model::s(res, &["status"]);
    let sent = status == Some("sent");
    let (c, title) = match status {
        // "sent" = mined and successful (the signer read the receipt)
        Some("sent") => (p.ok, "Sent from the PolicyWallet".to_owned()),
        // broadcast, no receipt within the signer's wait: not a success yet
        Some("pending") => (p.warn, "Broadcast, not confirmed yet: do not pay again".to_owned()),
        // mined and reverted (receipt status 0): the reason line below says why
        Some("failed") => (p.danger, "Failed on-chain: nothing was paid".to_owned()),
        // an unconfirmed broadcast the chain never got
        Some("dropped") => (p.warn, "Not sent: it never reached the network".to_owned()),
        // a private batch that stopped part way: the listed notes went out, the rest did not
        Some("partial") => (p.warn, format!("Partly sent: {} of {} notes", res.get("notes_sent").and_then(Value::as_u64).unwrap_or(0), res.get("notes").and_then(Value::as_u64).unwrap_or(0))),
        Some("unknown") => (p.warn, "Signed, maybe sent: check the transaction".to_owned()),
        Some("saved") => (p.ok, format!("Saved {} to the address book", model::safe(model::s(res, &["name"]).unwrap_or("the contact")))),
        Some("removed") => (p.ok, format!("Removed {} from the address book", model::safe(model::s(res, &["name"]).unwrap_or("the contact")))),
        _ => (p.muted, "Nothing was signed".to_owned()),
    };
    let mut col = column![text(title).size(SIZE_M + 3.0).font(SANS_BOLD).color(c)].spacing(6);
    // a private batch lists every note's transaction; anything else has one
    let hashes = model::strs(res, &["tx_hashes"]);
    let hashes = if hashes.is_empty() { model::s(res, &["tx_hash"]).map(|h| vec![h.to_owned()]).unwrap_or_default() } else { hashes };
    let many = hashes.len() > 1;
    for (i, h) in hashes.into_iter().enumerate() {
        let label = if many { format!("note {}", i + 1) } else { "transaction".to_owned() };
        col = col.push(row![text(label).size(SIZE_S).color(p.faint), text(h.clone()).size(SIZE_S).font(MONO).color(p.text).width(Length::Fill).wrapping(Wrapping::WordOrGlyph), crate::widget::copy_button(p, Message::Copy(h))].spacing(8).align_y(Alignment::Center));
    }
    if sent {
        // NFT mint: the collection (token address) and token id, so the owner can find the token.
        let id = model::get(res, &["nft", "tokenId"]).and_then(Value::as_u64).map(|n| n.to_string());
        for (label, val) in [("token address", model::s(res, &["nft", "collection"]).map(str::to_owned)), ("token id", id)] {
            if let Some(v) = val {
                col = col.push(row![text(label).size(SIZE_S).color(p.faint), text(v.clone()).size(SIZE_S).font(MONO).color(p.text).width(Length::Fill).wrapping(Wrapping::WordOrGlyph), crate::widget::copy_button(p, Message::Copy(v))].spacing(8).align_y(Alignment::Center));
            }
        }
    }
    if let Some(r) = model::s(res, &["reason"]) {
        col = col.push(text(model::safe(r)).size(SIZE_S).color(p.muted).wrapping(Wrapping::WordOrGlyph));
    }
    if let Some(block) = egress(p, EGRESS_AFTER, after) {
        col = col.push(block);
    }
    if let Some(block) = egress(p, REQUESTS_AFTER, requests) {
        col = col.push(block);
    }
    col = col.push(row![iced::widget::space::horizontal(), action("dismiss", app.ready().then(|| m(Msg::Dismiss)), theme::ghost(p))]);
    container(col).padding(Padding::from([12, 14])).width(Length::Fill).style(move |_| theme::card_tone(p, c)).into()
}

/// The active wallet is ready to sign (from `pw.status`).
pub fn ready(app: &App) -> bool {
    app.pay.status.as_ref().and_then(|s| s.get("ready")).and_then(Value::as_bool) == Some(true)
}

/// Why it is not ready, or a placeholder while the first status read is in flight.
pub fn reason(app: &App) -> String {
    app.pay.status.as_ref().and_then(|s| model::s(s, &["reason"]))
        .map(|r| model::safe(r.trim_start_matches("PolicyWallet not ready: ")))
        .unwrap_or_else(|| "checking…".into())
}

#[cfg(test)]
mod tests {
    /// The approval card body (`card`, up to the result view). It is built from iced widgets, so what it renders is pinned by
    /// the preview keys it reads from the engine's approval request (KI-017).
    fn card_source() -> &'static str {
        let src = include_str!("payment.rs");
        let start = src.find("pub fn card(").expect("card() exists");
        let end = src.find("fn result<'a>(").expect("result() exists");
        &src[start..end]
    }

    #[test]
    fn card_reads_the_deterministic_preview_keys() {
        let card = card_source();
        for key in ["\"action\"", "\"summary\"", "\"grounding\"", "\"risk_flags\"", "\"payload\""] {
            assert!(card.contains(key), "card() no longer reads {key}");
        }
        assert!(include_str!("../payment.rs").contains("required_acks"), "the acknowledgements a card needs are no longer read");
    }

    #[test]
    fn card_and_result_show_what_goes_out() {
        // before the password (the flow's "disclosure") and under the hash ("disclosure_after"), from the engine
        let card = card_source();
        assert!(card.contains("\"disclosure\"") && card.contains("EGRESS_BEFORE"), "the approval card no longer lists what goes out");
        assert!(card.contains("\"disclosure_after\""), "the result no longer gets the list of what went out");
        let src = include_str!("payment.rs");
        let result = &src[src.find("fn result<'a>(").expect("result() exists")..];
        assert!(result.contains("EGRESS_AFTER"), "the result no longer shows what went out");
        // and the requests themselves (the flow's "requests"), on both
        assert!(card.contains("\"requests\"") && card.contains("REQUESTS_BEFORE"), "the approval card no longer lists the requests made");
        assert!(result.contains("REQUESTS_AFTER"), "the result no longer lists the requests made");
        let rows = &src[src.find("pub fn egress<'a>(").expect("egress() exists")..src.find("pub fn card(").expect("card() exists")];
        assert!(rows.contains("&[\"why\"]"), "a request's purpose is no longer shown");
    }

    #[test]
    fn card_never_renders_untrusted_scan_output() {
        let card = card_source();
        // the key names are assembled so this test module itself does not mention them (a source scan for them stays meaningful)
        for key in [["injection", "_flags"].concat(), ["input", "_warnings"].concat()] {
            assert!(!card.contains(key.as_str()), "card() must not render {key}: it is derived from untrusted text");
        }
    }
}
