// TUNABLE PARAMETERS
/// Labels whose values came from the user or the wallet itself; everything else is shown as untrusted.
pub const TRUSTED_LABELS: &[&str] = &["user", "system", "address_book", "balance_self", "pllm"];
/// Pipeline stages in display order: (graph node, label, what it does).
pub const STAGES: &[(&str, &str, &str)] = &[
    ("sanitize", "Sanitize", "Unicode policy: hidden, bidi and confusable characters stop the run"),
    ("injection_guard", "Injection", "Heuristic flags for instruction-like text in untrusted input"),
    ("prompt_guard", "Prompt Guard", "Local classifier over untrusted segments"),
    ("pllm_plan", "Planner", "Privileged LLM sees only your text and writes a plan"),
    ("verify_plan", "Checker", "Plan is type-checked and read back in plain words"),
    ("interpret", "Interpreter", "Plan runs step by step; every value carries its provenance"),
    ("policy", "Policy", "Rule changes become proposals you approve"),
];
/// Characters past this are cut from on-screen text blocks (the Raw tab and Copy keep everything).
pub const MAX_BLOCK_CHARS: usize = 60_000;

// Read-only interpretation of run records and engine replies, so the user is told the same thing for
// the same record everywhere in the UI.

use serde_json::Value;

use crate::theme::Tone;

pub fn s<'a>(v: &'a Value, path: &[&str]) -> Option<&'a str> {
    get(v, path).and_then(Value::as_str)
}

pub fn get<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    let mut cur = v;
    for key in path {
        cur = cur.get(*key)?;
    }
    (!cur.is_null()).then_some(cur)
}

pub fn arr<'a>(v: &'a Value, path: &[&str]) -> &'a [Value] {
    get(v, path).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}

pub fn strs(v: &Value, path: &[&str]) -> Vec<String> {
    arr(v, path).iter().map(|x| x.as_str().map(str::to_owned).unwrap_or_else(|| x.to_string())).collect()
}

/// Any JSON value as display text (strings without quotes).
pub fn show(v: &Value) -> String {
    match v {
        Value::String(s) => safe(s),
        Value::Null => "—".into(),
        other => safe(&other.to_string()),
    }
}

// ---------------------------------------------------------------- verdicts

#[derive(Debug, Clone)]
pub struct Verdict {
    pub tone: Tone,
    pub title: String,
    pub detail: Option<String>,
}

fn verdict(tone: Tone, title: impl Into<String>, detail: Option<String>) -> Verdict {
    Verdict { tone, title: title.into(), detail: detail.map(|d| safe(&d)) }
}

/// The single headline for a full run record.
pub fn outcome(rec: &Value) -> Verdict {
    let msg = |path: &[&str]| s(rec, path).map(str::to_owned);
    let decision = s(rec, &["sanitize", "decision"]).unwrap_or("?");
    if decision != "pass" {
        // The decision code ({decision}) stays in the trace tab; the headline says what happened in the user's terms.
        return verdict(Tone::Danger, "Message not accepted", Some("Nothing was done. Edit it and send again.".into()));
    }
    let Some(pllm) = get(rec, &["pllm"]) else {
        return verdict(Tone::Neutral, "This run predates the planner", None);
    };
    match s(pllm, &["kind"]).unwrap_or("") {
        "clarify" => return verdict(Tone::Warn, "Needs your input", msg(&["pllm", "message"])),
        "refuse" => return verdict(Tone::Danger, "Can't do this", msg(&["pllm", "message"])),
        "failed" => return verdict(Tone::Danger, "Couldn't prepare this request", msg(&["pllm", "message"])),
        "policy_edit" => return policy_outcome(get(rec, &["policy"])),
        _ => {}
    }
    if s(rec, &["verify", "status"]) == Some("clarify") {
        return verdict(Tone::Warn, "Needs your input", msg(&["verify", "message"]));
    }
    let Some(ex) = get(rec, &["exec"]) else {
        return verdict(Tone::Neutral, "Plan produced; this run predates the interpreter", None);
    };
    match s(ex, &["status"]).unwrap_or("") {
        "denied" => verdict(Tone::Danger, "Blocked by your rules", msg(&["exec", "denial"])),
        // The step and error code stay in the trace tab.
        "error" => verdict(Tone::Warn, "Stopped before finishing", msg(&["exec", "error", "message"])),
        _ => {
            let sends = arr(ex, &["would_send"]).len();
            if sends == 0 && let Some(detail) = s(ex, &["skipped_condition"]) {
                return verdict(Tone::Neutral, "Condition not met", Some(detail.to_owned()));
            }
            if sends == 0 && let Some(quote) = arr(ex, &["calls"]).iter()
                .find(|call| matches!(s(call, &["fn"]), Some("estimate_transfer_fee" | "estimate_token_transfer_fee" | "estimate_swap_fee")))
                .and_then(|call| s(call, &["result", "value"]))
            {
                return verdict(Tone::Neutral, "Estimated maximum network fee", Some(quote.to_owned()));
            }
            let flags = arr(ex, &["flags"]).len();
            match (sends, flags) {
                (0, 0) => verdict(Tone::Ok, "Completed", Some("Nothing was sent.".into())),
                (0, _) => verdict(Tone::Warn, "Completed with notes", Some("Nothing was sent. Read the notes below.".into())),
                (n, 0) => verdict(Tone::Ok, format!("Policy validated {n} transfer{}", plural(n)), Some("Ready for your confirmation in the wallet.".into())),
                (n, f) => verdict(Tone::Ok, format!("Policy validated {n} transfer{}", plural(n)), Some(format!("{f} note{} to read before you confirm.", plural(f)))),
            }
        }
    }
}

fn policy_outcome(pol: Option<&Value>) -> Verdict {
    let Some(pol) = pol else {
        return verdict(Tone::Neutral, "Policy edit produced; this run predates the policy stage", None);
    };
    let err = s(pol, &["error"]).map(str::to_owned);
    match s(pol, &["status"]).unwrap_or("") {
        "redirected" => verdict(Tone::Info, "Use the Rules page for this", err),
        "rejected" => verdict(Tone::Danger, "Policy change rejected", err),
        _ => verdict(Tone::Info, "Rule change proposed", Some("Nothing changes until you accept it.".into())),
    }
}

/// Headline for a history row, from the engine's compact summary.
pub fn summary_verdict(sm: &Value) -> (Tone, String) {
    // History list wording (Figma W5): "<outcome> · <reason>". Only a blocked run is Danger (red); a refusal, a
    // question and an answer stay neutral.
    let f = |k: &str| s(sm, &[k]).unwrap_or("");
    if !f("sanitize").is_empty() && f("sanitize") != "pass" {
        return (Tone::Danger, "Blocked · hidden characters".into());
    }
    if sm.get("injection").and_then(Value::as_bool) == Some(true) && f("exec") != "ok" {
        return (Tone::Danger, "Blocked · injection".into());
    }
    match f("planner") {
        "clarify" => return (Tone::Warn, "Needs an answer".into()),
        "refuse" => return (Tone::Neutral, "Refused".into()),
        "failed" => return (Tone::Warn, "Couldn't prepare".into()),
        "policy_edit" => {
            return match f("policy") {
                "rejected" => (Tone::Danger, "Blocked · rule change".into()),
                "redirected" => (Tone::Info, "Redirected to Rules".into()),
                _ => (Tone::Info, "Rule proposed".into()),
            };
        }
        "" => return (Tone::Neutral, "No plan".into()),
        _ => {}
    }
    match f("verify") {
        "clarify" => return (Tone::Warn, "Needs an answer".into()),
        "reject" => return (Tone::Danger, "Blocked · checker".into()),
        _ => {}
    }
    match f("exec") {
        "denied" => (Tone::Danger, "Blocked · rule".into()),
        "error" => (Tone::Warn, "Stopped".into()),
        "ok" => match sm.get("sends").and_then(Value::as_u64).unwrap_or(0) {
            0 => (Tone::Ok, "Answered".into()),
            n => (Tone::Ok, format!("{n} transfer{} validated", plural(n as usize))),
        },
        _ => (Tone::Neutral, "Incomplete".into()),
    }
}

/// How the Rules page shows one rule (Figma W6): a kind pill, a short title and one line under it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    /// A limit on an amount or a count.
    Cap,
    /// Only listed recipients may be paid.
    Allow,
    /// A recipient or a time that is refused outright.
    Block,
    /// Anything else (several conditions, advanced JSON).
    Custom,
}

/// `(kind, title, detail)` for a rule from the signer's own description ("BLOCK a send when amount > 0.1 ETH").
/// Presentation only: the description is the signer's readback, and an unknown shape falls back to it verbatim.
pub fn rule_line(description: &str) -> (RuleKind, String, String) {
    let cond = description.strip_prefix("BLOCK a send when ").unwrap_or(description).trim();
    let after = |prefix: &str| cond.strip_prefix(prefix).map(str::trim).map(str::to_owned);
    if cond.contains(" AND ") {
        return (RuleKind::Custom, "Combined rule".into(), format!("blocks a send when {}", cond.replace(" AND ", " and ")));
    }
    if let Some(v) = after("amount >").or_else(|| cond.split_once(" amount > ").filter(|(a, _)| !a.contains(' ')).map(|(_, v)| v.trim().to_owned())) {
        return (RuleKind::Cap, "Per payment".into(), format!("max {v} for any single send"));
    }
    if let Some((_, v)) = cond.split_once(" in 24h incl. this ").filter(|(a, _)| !a.contains("NFT")) {
        let v = v.split_once("> ").map_or(v, |x| x.1);
        return (RuleKind::Cap, "Per day".into(), format!("max {v} in total over any 24 hours"));
    }
    if let Some((_, v)) = cond.split_once("NFT mints in 24h incl. this one > ") {
        return (RuleKind::Cap, "NFT mints".into(), format!("at most {v} mints in any 24 hours"));
    }
    if cond == "recipient not in contacts" {
        return (RuleKind::Allow, "Address book only".into(), "every contact in the book may be paid".into());
    }
    if let Some(v) = after("recipient not in") {
        return (RuleKind::Allow, "Only these recipients".into(), v.trim_matches(|c| c == '[' || c == ']').to_owned());
    }
    if let Some(v) = after("recipient =").or_else(|| after("recipient in")) {
        return (RuleKind::Block, "Blocked".into(), v.trim_matches(|c| c == '[' || c == ']').to_owned());
    }
    if let Some(v) = after("hour (UTC) in") {
        return (RuleKind::Block, "Quiet hours".into(), format!("no sends in UTC hours {}", v.trim_matches(|c| c == '[' || c == ']')));
    }
    (RuleKind::Custom, "Custom rule".into(), format!("blocks a send when {cond}"))
}

/// Lower-cases the first letter only, so amounts and names keep their case ("Policy validated 1 ETH" -> "policy validated 1 ETH").
pub fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) if c.clone().next().is_none_or(|n| !n.is_uppercase()) => f.to_lowercase().chain(c).collect(),
        _ => s.to_owned(),
    }
}

pub fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

// ---------------------------------------------------------------- pipeline stages

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageState {
    Pending,
    Active,
    Done,
    /// The run ended here with a negative outcome.
    Stopped,
    Skipped,
}

/// Which stages a record shows, and their state. `policy` replaces checker+interpreter for rule edits.
pub fn stage_states(rec: &Value) -> Vec<(usize, StageState)> {
    let policy_branch = s(rec, &["pllm", "kind"]) == Some("policy_edit");
    let stopped = s(rec, &["stopped_at"]).unwrap_or("");
    // A run that completed (exec ok, or a proposed rule) ends normally even when it carries notes.
    let completed = s(rec, &["exec", "status"]) == Some("ok") || s(rec, &["policy", "status"]) == Some("proposed");
    let negative = !completed && matches!(outcome(rec).tone, Tone::Danger | Tone::Warn);
    let key_present = |node: &str| match node {
        "sanitize" => get(rec, &["sanitize"]).is_some(),
        "injection_guard" => get(rec, &["injection"]).is_some(),
        "prompt_guard" => get(rec, &["prompt_guard"]).is_some(),
        "pllm_plan" => get(rec, &["pllm"]).is_some(),
        "verify_plan" => get(rec, &["verify"]).is_some(),
        "interpret" => get(rec, &["exec"]).is_some(),
        "policy" => get(rec, &["policy"]).is_some(),
        _ => false,
    };
    let visible = visible_stages(policy_branch);
    // Where the run ended badly: the named node when it is shown, otherwise (e.g. `respond` after a
    // sanitize reject) the last stage that produced output.
    let stop_at = negative.then(|| {
        visible
            .iter()
            .copied()
            .find(|&i| STAGES[i].0 == stopped)
            .or_else(|| visible.iter().copied().rfind(|&i| key_present(STAGES[i].0)))
    });
    visible
        .into_iter()
        .map(|i| {
            let state = if stop_at == Some(Some(i)) {
                StageState::Stopped
            } else if STAGES[i].0 == "prompt_guard" && (get(rec, &["prompt_guard", "model_available"]).and_then(Value::as_bool) == Some(false)
                    || get(rec, &["prompt_guard", "model_status"]).and_then(Value::as_str) == Some("not_needed"))
            {
                // The record is written even when the classifier is not installed or had nothing to scan.
                StageState::Skipped
            } else if key_present(STAGES[i].0) {
                StageState::Done
            } else {
                StageState::Skipped
            };
            (i, state)
        })
        .collect()
}

pub fn visible_stages(policy_branch: bool) -> Vec<usize> {
    STAGES
        .iter()
        .enumerate()
        .filter(|(_, (n, _, _))| if policy_branch { !matches!(*n, "verify_plan" | "interpret") } else { *n != "policy" })
        .map(|(i, _)| i)
        .collect()
}

// ---------------------------------------------------------------- display safety

/// Makes invisible and direction-changing characters visible as `⟨U+XXXX⟩`. Applied to every string
/// that comes out of a record, so a hidden bidi override can never reorder what the user reads.
pub fn safe(text: &str) -> String {
    if !text.chars().any(hidden) {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if hidden(c) {
            out.push_str(&format!("⟨U+{:04X}⟩", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn hidden(c: char) -> bool {
    let u = c as u32;
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(u,
            0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F
            | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
            | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF
            // look-alike spaces and layout breakers: NBSP, typographic spaces, line/paragraph separators,
            // narrow NBSP, medium math space, Braille blank
            | 0x00A0 | 0x2000..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x2800
            // generic combining marks (stacked diacritics, "Zalgo"); script-specific vowel signs are not here
            | 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
}

/// True when b[..i] ends in a standalone "0x" prefix.
fn after_0x(b: &[u8], i: usize) -> bool {
    i >= 2 && b[i - 1] == b'x' && b[i - 2] == b'0' && (i == 2 || !b[i - 3].is_ascii_alphanumeric())
}

/// Text for the OS clipboard: hidden characters made visible as on screen (a copied log or record cannot
/// carry a bidi override or invisible text into another app), and secret-looking values masked.
pub fn clipboard(text: &str) -> String {
    mask_secrets(&safe(text))
}

/// Masks bare 64-hex-digit runs (a private key, with or without 0x) and the path/query of http(s) URLs (RPC
/// URLs carry API keys there). A transaction hash is also 64 hex digits and is masked as well; the full hash
/// stays on screen, so only the clipboard copy loses it.
pub fn mask_secrets(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        let rest = &text[i..];
        if rest.starts_with("http://") || rest.starts_with("https://") {
            let scheme = if rest.starts_with("https://") { 8 } else { 7 };
            let stop = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | '<');
            let host_end = rest[scheme..].find(|c: char| stop(c) || matches!(c, '/' | '?' | '#')).map_or(rest.len(), |j| j + scheme);
            let url_end = rest[host_end..].find(stop).map_or(rest.len(), |j| j + host_end);
            out.push_str(&rest[..host_end]);
            if url_end > host_end {
                out.push_str("/[REDACTED]");
            }
            i += url_end;
            continue;
        }
        if b[i].is_ascii_hexdigit() && (i == 0 || !b[i - 1].is_ascii_alphanumeric() || after_0x(b, i)) {
            let run = b[i..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
            let bounded = b.get(i + run).is_none_or(|c| !c.is_ascii_alphanumeric());
            out.push_str(if run == 64 && bounded { "[REDACTED:hex64]" } else { &text[i..i + run] });
            i += run;
            continue;
        }
        let ch = rest.chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Cut long text for on-screen blocks; the caller offers the full text through Copy.
pub fn clip(text: &str, max: usize) -> (String, bool) {
    match text.char_indices().nth(max) {
        Some((i, _)) => (format!("{}\n… {} more characters", &text[..i], text[i..].chars().count()), true),
        None => (text.to_owned(), false),
    }
}

pub fn one_line(text: &str, max: usize) -> String {
    let flat: String = safe(text).split_whitespace().collect::<Vec<_>>().join(" ");
    match flat.char_indices().nth(max) {
        Some((i, _)) => format!("{}…", &flat[..i]),
        None => flat,
    }
}

// ---------------------------------------------------------------- formatting

/// (prefix, middle, suffix) of an address, so the parts people compare stand out.
pub fn addr_parts(addr: &str) -> Option<(&str, &str, &str)> {
    if addr.len() == 42 && addr.starts_with("0x") && addr.is_ascii() {
        Some((&addr[..6], &addr[6..38], &addr[38..]))
    } else {
        None
    }
}

/// Seconds since the Unix epoch for an ISO-8601 UTC timestamp such as `2026-11-25T07:53:51.378+00:00`.
pub fn iso_to_unix(iso: &str) -> Option<i64> {
    let b = iso.as_bytes();
    if b.len() < 19 {
        return None;
    }
    let n = |r: std::ops::Range<usize>| iso.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    let (hh, mm, ss) = (n(11..13)?, n(14..16)?, n(17..19)?);
    // days_from_civil (Howard Hinnant)
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hh * 3600 + mm * 60 + ss)
}

pub fn ago(iso: &str) -> String {
    let (Some(then), Ok(now)) = (iso_to_unix(iso), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)) else {
        return iso.chars().take(16).collect();
    };
    let d = now.as_secs() as i64 - then;
    match d {
        i64::MIN..=44 => "just now".into(),
        45..=3599 => format!("{}m ago", (d + 30) / 60),
        3600..=86_399 => format!("{}h ago", d / 3600),
        86_400..=604_799 => format!("{}d ago", d / 86_400),
        _ => iso.get(0..10).unwrap_or(iso).to_owned(),
    }
}

/// Short age for list rows (Figma W5): `now`, `18m`, `1h`, `yday`, `3d`, then the date.
pub fn age(iso: &str) -> String {
    let (Some(then), Ok(now)) = (iso_to_unix(iso), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)) else {
        return iso.chars().take(10).collect();
    };
    let d = now.as_secs() as i64 - then;
    match d {
        i64::MIN..=44 => "now".into(),
        45..=3599 => format!("{}m", (d + 30) / 60),
        3600..=86_399 => format!("{}h", d / 3600),
        86_400..=172_799 => "yday".into(),
        172_800..=604_799 => format!("{}d", d / 86_400),
        _ => iso.get(5..10).unwrap_or(iso).to_owned(),
    }
}

/// `28 Nov, 13:42`: a run's time in the History header (UTC, as the record stores it).
/// Unix seconds to `YYYY-MM-DDTHH:MM:SSZ` (UTC), the inverse of `iso_to_unix`.
pub fn unix_to_iso(t: i64) -> String {
    let (days, secs) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // civil_from_days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", secs / 3600, secs % 3600 / 60, secs % 60)
}

pub fn short_stamp(iso: &str) -> String {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let month = iso.get(5..7).and_then(|m| m.parse::<usize>().ok()).and_then(|m| MONTHS.get(m.wrapping_sub(1)));
    match (iso.get(8..10), month, iso.get(11..16)) {
        (Some(d), Some(m), Some(t)) => format!("{} {m}, {t}", d.trim_start_matches('0')),
        _ => iso.to_owned(),
    }
}

/// `2026-11-25 07:53 UTC`
pub fn stamp(iso: &str) -> String {
    match (iso.get(0..10), iso.get(11..16)) {
        (Some(d), Some(t)) => format!("{d} {t} UTC"),
        _ => iso.to_owned(),
    }
}

pub fn secs(v: Option<f64>) -> String {
    match v {
        Some(x) if x < 10.0 => format!("{x:.2} s"),
        Some(x) => format!("{x:.1} s"),
        None => "—".into(),
    }
}

pub fn trusted(label: &str) -> bool {
    TRUSTED_LABELS.contains(&label)
}

/// File names the run tray treats as an NFT image instead of an untrusted document.
pub fn is_image_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [".png", ".jpg", ".jpeg", ".gif", ".webp"].iter().any(|ext| lower.ends_with(ext))
}

/// PNG, JPEG, GIF or WebP by their first bytes (the engine decodes and checks the image again).
pub fn is_image_bytes(b: &[u8]) -> bool {
    b.starts_with(b"\x89PNG\r\n\x1a\n")
        || b.starts_with(&[0xff, 0xd8, 0xff])
        || b.starts_with(b"GIF87a")
        || b.starts_with(b"GIF89a")
        || (b.len() >= 12 && &b[..4] == b"RIFF" && &b[8..12] == b"WEBP")
}

/// Standard base64 (RFC 4648, padded), for documents that are not UTF-8.
pub fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

pub fn human_bytes(n: usize) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_to_iso_inverts_iso_to_unix() {
        for iso in ["2026-12-01T13:42:07Z", "2024-02-29T00:00:00Z", "1970-01-01T00:00:00Z"] {
            assert_eq!(unix_to_iso(iso_to_unix(iso).unwrap()), iso);
        }
    }

    #[test]
    fn rule_lines_follow_the_signer_descriptions() {
        let k = |d: &str| rule_line(d);
        assert_eq!(k("BLOCK a send when amount > 0.1 ETH"), (RuleKind::Cap, "Per payment".into(), "max 0.1 ETH for any single send".into()));
        assert_eq!(k("BLOCK a send when USDC amount > 5 USDC").1, "Per payment");
        assert_eq!(k("BLOCK a send when total sent in 24h incl. this send > 0.25 ETH").2, "max 0.25 ETH in total over any 24 hours");
        assert_eq!(k("BLOCK a send when USDC spent in 24h incl. this one > 10 USDC").2, "max 10 USDC in total over any 24 hours");
        assert_eq!(k("BLOCK a send when recipient not in contacts").0, RuleKind::Allow);
        assert_eq!(k("BLOCK a send when recipient = 0xabc"), (RuleKind::Block, "Blocked".into(), "0xabc".into()));
        assert_eq!(k("BLOCK a send when NFT mints in 24h incl. this one > 3").1, "NFT mints");
        assert_eq!(k("BLOCK a send when recipient = 0xabc AND amount > 0.1 ETH").0, RuleKind::Custom);
        assert_eq!(k("BLOCK a send when something new").2, "blocks a send when something new");
    }

    #[test]
    fn outcomes_show_a_fee_quote_and_a_skipped_comparison() {
        let mut record = serde_json::json!({
            "sanitize": {"decision": "pass"},
            "pllm": {"kind": "plan"},
            "exec": {"status": "ok", "would_send": [], "calls": [
                {"fn": "estimate_transfer_fee", "result": {"value": "0.00096 ETH"}}
            ]},
        });
        let quote = outcome(&record);
        assert_eq!(quote.title, "Estimated maximum network fee");
        assert_eq!(quote.detail.as_deref(), Some("0.00096 ETH"));

        record["exec"] = serde_json::json!({
            "status": "ok", "would_send": [],
            "skipped_condition": "Payment skipped: 0.04 ETH < 0.01 ETH was false.",
        });
        let skipped = outcome(&record);
        assert_eq!(skipped.title, "Condition not met");
        assert_eq!(skipped.detail.as_deref(), Some("Payment skipped: 0.04 ETH < 0.01 ETH was false."));
    }

    #[test]
    fn hidden_chars_are_shown() {
        assert_eq!(safe("a\u{202E}b"), "a⟨U+202E⟩b");
        assert_eq!(safe("plain\ntext"), "plain\ntext");
    }

    #[test]
    fn layout_spoofing_chars_are_shown() {
        // V-11: Braille blank, line/paragraph separators, NBSP, stacked combining marks
        assert_eq!(safe("a\u{2800}b"), "a⟨U+2800⟩b");
        assert_eq!(safe("a\u{2028}b\u{2029}"), "a⟨U+2028⟩b⟨U+2029⟩");
        assert_eq!(safe("a\u{00A0}b"), "a⟨U+00A0⟩b");
        assert_eq!(safe("a\u{0301}\u{0302}"), "a⟨U+0301⟩⟨U+0302⟩");
        assert_eq!(safe("café 東京 नमस्ते"), "café 東京 नमस्ते");
    }

    #[test]
    fn clipboard_masks_secrets_and_keeps_text() {
        let key = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        assert_eq!(mask_secrets(&format!("pk {key} end")), "pk [REDACTED:hex64] end");
        assert_eq!(mask_secrets(&format!("0x{key}")), "0x[REDACTED:hex64]");
        assert_eq!(
            mask_secrets("rpc https://eth-mainnet.example.com/v2/SECRETKEY?x=1 failed"),
            "rpc https://eth-mainnet.example.com/[REDACTED] failed"
        );
        let addr = "0x52908400098527886E0F7030069857D2E4169EE7";
        assert_eq!(mask_secrets(addr), addr);
        assert_eq!(mask_secrets(&format!("{key}ab")), format!("{key}ab"));
        assert_eq!(clipboard("x\u{202E}y"), "x⟨U+202E⟩y");
    }

    #[test]
    fn b64() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
    }

    #[test]
    fn epoch() {
        assert_eq!(iso_to_unix("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(iso_to_unix("2026-11-25T07:53:51.378479+00:00"), Some(1_795_593_231));
    }
}
