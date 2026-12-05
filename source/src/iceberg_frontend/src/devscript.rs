// TUNABLE PARAMETERS
/// Debug builds read UI commands from this file (one per line) and run them against the live app.
pub const ENV_SCRIPT: &str = "ICEBERG_UI_SCRIPT";
/// Default pause between commands, milliseconds.
pub const STEP_MS: u64 = 350;

// Debug-only UI automation. Drives the real application through its own `Message`s and saves
// screenshots rendered offscreen by iced (`window::screenshot`), so layouts can be checked without a
// visible display and without synthetic OS input. Release builds never read the variable.
//
// Commands:  wait <ms> | idle | example <i> | type <text> | context | run
//            new | page home|history|rules|wallet|private|admin|log|cloudkey | tab run|history <tab> | open_first | theme | debug
//            reply <text> | send | option <choice> | submit   (multi-turn conversation)
//            logout      (auth.logout: back to the Login page) | cancelcreate (leave create account: the dive back up)
//            divefreeze <t> | divefreeze off   (hold the dive at progress t, for screenshots)
//            ck_prompt <text> | ck_run | ck_live | ck_set password|gas|relay|cap <v> | ck_online | ck_use   (cloud key page)
//            rule <field> <value> | propose | accept | reject | scroll page|detail <y> | select <wallet id> | shot <png> | quit
//            approval <flow.json>   (approval card layout only, a pw.status-shaped flow; approving it fails as stale)

use std::collections::VecDeque;
use std::io::Write;
use std::path::PathBuf;

use crate::app::{Field, Hour, Message, Page, Tab, Which};

#[derive(Debug, Clone)]
pub enum Cmd {
    Wait(u64),
    Idle,
    Msg(Message),
    Type(String),
    OpenFirst,
    /// Show a PolicyWallet approval card from a preview JSON file (layout checks; no payment exists).
    Approval(PathBuf),
    Accept,
    Reject,
    Scroll(&'static str, f32),
    Shot(PathBuf),
    Quit,
}

pub fn load() -> VecDeque<Cmd> {
    if !cfg!(debug_assertions) {
        return VecDeque::new();
    }
    let Some(path) = std::env::var_os(ENV_SCRIPT) else { return VecDeque::new() };
    let Ok(src) = std::fs::read_to_string(&path) else {
        eprintln!("[ui] cannot read {}", PathBuf::from(path).display());
        return VecDeque::new();
    };
    let mut out = VecDeque::new();
    for (n, line) in src.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
        let rest = rest.trim();
        let parsed = match cmd {
            "wait" => rest.parse().ok().map(Cmd::Wait),
            "idle" => Some(Cmd::Idle),
            "example" => rest.parse().ok().map(|i| Cmd::Msg(Message::Example(i))),
            "type" => Some(Cmd::Type(rest.replace("\\n", "\n"))),
            "context" => Some(Cmd::Msg(Message::ToggleContext)),
            "fold" => Some(Cmd::Msg(Message::ToggleSidebar)),
            "run" => Some(Cmd::Msg(Message::Run)),
            "fakesession" => Some(Cmd::Msg(Message::DevSession("session"))),
            "fakecreate" => Some(Cmd::Msg(Message::DevSession("create"))),
            "fakeaccount" => Some(Cmd::Msg(Message::DevSession("account"))),
            "fakeadminpage" => Some(Cmd::Msg(Message::DevSession("adminpage"))),
            "fakeloading" => Some(Cmd::Msg(Message::DevSession("loading"))),
            "fakemany" => Some(Cmd::Msg(Message::DevSession("many"))),
            "fakedraft" => Some(Cmd::Msg(Message::DevSession("draft"))),
            "fakedraftok" => Some(Cmd::Msg(Message::DevSession("draftok"))),
            "fakesent" => Some(Cmd::Msg(Message::DevSession("sent"))),
            "fakeapprove" => Some(Cmd::Msg(Message::DevSession("approve"))),
            "fakeresult" => Some(Cmd::Msg(Message::DevSession("result"))),
            "fakehistory" => Some(Cmd::Msg(Message::DevSession("history"))),
            "fakerules" => Some(Cmd::Msg(Message::DevSession("rules"))),
            "fakewallet" => Some(Cmd::Msg(Message::DevSession("wallet"))),
            "fakeprivate" => Some(Cmd::Msg(Message::DevSession("private"))),
            "fakeprivatefound" => Some(Cmd::Msg(Message::DevSession("privatefound"))),
            "fakeprivatenovault" => Some(Cmd::Msg(Message::DevSession("privatenovault"))),
            "fakeapprovemint" => Some(Cmd::Msg(Message::DevSession("approvemint"))),
            "fakesentclose" => Some(Cmd::Msg(Message::DevSession("sentclose"))),
            "fakedeclineclose" => Some(Cmd::Msg(Message::DevSession("declineclose"))),
            "fakecancelclose" => Some(Cmd::Msg(Message::DevSession("cancelclose"))),
            "fakerunning" => Some(Cmd::Msg(Message::DevSession("running"))),
            "fakeback" => Some(Cmd::Msg(Message::DevSession("back"))),
            "fakegatemenu" => Some(Cmd::Msg(Message::DevSession("gatemenu"))),
            "fakegatelogin" => Some(Cmd::Msg(Message::DevSession("gatelogin"))),
            "fakegateok" => Some(Cmd::Msg(Message::DevSession("gateok"))),
            "fakeadminphone" => Some(Cmd::Msg(Message::DevSession("adminphone"))),
            "fakeadmin" => Some(Cmd::Msg(Message::DevSession("admin"))),
            "divefreeze" => Some(Cmd::Msg(Message::DevDiveFreeze(rest.parse().ok()))),
            "cancelcreate" => Some(Cmd::Msg(Message::Auth(crate::auth::Msg::AccountCreateCancel))),
            "logout" => Some(Cmd::Msg(Message::Pay(crate::payment::Msg::Logout))),
            "select" => Some(Cmd::Msg(Message::Admin(crate::admin::Msg::Select(rest.to_owned())))),
            "choose" => Some(Cmd::Msg(Message::Pay(crate::payment::Msg::LoginName(rest.to_owned())))),
            "reply" => Some(Cmd::Msg(Message::ConvInput(rest.to_owned()))),
            "send" => Some(Cmd::Msg(Message::ConvSend)),
            "option" => Some(Cmd::Msg(Message::ConvOption(rest.to_owned()))),
            "submit" => Some(Cmd::Msg(Message::ConvSubmit)),
            "new" => Some(Cmd::Msg(Message::NewRequest)),
            "theme" => Some(Cmd::Msg(Message::ToggleTheme)),
            "debug" => Some(Cmd::Msg(Message::ToggleDebug)),
            "open_first" => Some(Cmd::OpenFirst),
            "approval" => Some(Cmd::Approval(PathBuf::from(rest))),
            "propose" => Some(Cmd::Msg(Message::Propose)),
            "accept" => Some(Cmd::Accept),
            "reject" => Some(Cmd::Reject),
            "quit" => Some(Cmd::Quit),
            "shot" => Some(Cmd::Shot(PathBuf::from(rest))),
            "page" => page(rest).map(|p| Cmd::Msg(Message::Nav(p))),
            "ck_prompt" => Some(Cmd::Msg(Message::CloudKey(crate::cloudkey::Msg::Prompt(rest.to_owned())))),
            "ck_run" => Some(Cmd::Msg(Message::CloudKey(crate::cloudkey::Msg::Run))),
            "ck_live" => Some(Cmd::Msg(Message::CloudKey(crate::cloudkey::Msg::Mode(crate::cloudkey::Mode::Live)))),
            "ck_online" => Some(Cmd::Msg(Message::CloudKey(crate::cloudkey::Msg::Online))),
            "ck_use" => Some(Cmd::Msg(Message::CloudKey(crate::cloudkey::Msg::Use))),
            "ck_set" => {
                use crate::cloudkey::Field as F;
                let (f, v) = rest.split_once(' ').unwrap_or((rest, ""));
                let field = match f {
                    "password" => Some(F::Password),
                    "gas" => Some(F::GasKey),
                    "relay" => Some(F::RelayKey),
                    "cap" => Some(F::Cap),
                    _ => None,
                };
                field.map(|field| Cmd::Msg(Message::CloudKey(crate::cloudkey::Msg::Set(field, v.to_owned()))))
            }
            "tab" => {
                let (w, t) = rest.split_once(' ').unwrap_or((rest, ""));
                let which = if w == "history" { Which::History } else { Which::Run };
                Tab::ALL.iter().find(|x| x.label().eq_ignore_ascii_case(t)).map(|&t| Cmd::Msg(Message::Tab(which, t)))
            }
            "scroll" => {
                let (id, y) = rest.split_once(' ').unwrap_or((rest, "0"));
                let id = if id == "detail" { crate::view::DETAIL_SCROLL } else { crate::view::PAGE_SCROLL };
                y.parse().ok().map(|y| Cmd::Scroll(id, y))
            }
            "rule" => {
                let (f, v) = rest.split_once(' ').unwrap_or((rest, ""));
                let v = v.to_owned();
                match f {
                    "template" => Some(Field::Template(v)),
                    "amount" => Some(Field::Amount(v)),
                    "unit" => Some(Field::Unit(v)),
                    "scope" => Some(Field::Scope(v)),
                    "contact" => Some(Field::Contact(v)),
                    "toggle" => Some(Field::ToggleContact(v)),
                    "start" => v.parse().ok().map(|h| Field::Start(Hour(h))),
                    "end" => v.parse().ok().map(|h| Field::End(Hour(h))),
                    _ => None,
                }
                .map(|f| Cmd::Msg(Message::Rule(f)))
            }
            _ => None,
        };
        match parsed {
            Some(c) => out.push_back(c),
            None => eprintln!("[ui] script line {}: cannot parse {line:?}", n + 1),
        }
    }
    out
}

fn page(name: &str) -> Option<Page> {
    Some(match name {
        "login" => Page::Login,
        "run" | "home" => Page::Run,
        "query" => Page::Query,
        "history" => Page::History,
        "rules" => Page::Rules,
        "wallet" => Page::Wallet,
        "private" => Page::Private,
        "admin" => Page::Admin,
        "log" => Page::Log,
        "cloudkey" => Page::CloudKey,
        "vrpc" => Page::VerifiedRpc,
        _ => return None,
    })
}

/// Minimal PNG writer (RGBA8, stored deflate blocks): no image dependency for a debug tool.
pub fn save_png(path: &std::path::Path, width: u32, height: u32, rgba: &[u8]) -> std::io::Result<()> {
    let row = width as usize * 4;
    let mut raw = Vec::with_capacity((row + 1) * height as usize);
    for y in 0..height as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * row..(y + 1) * row]);
    }
    let mut z = vec![0x78, 0x01];
    let mut chunks = raw.chunks(65_535).peekable();
    while let Some(c) = chunks.next() {
        z.push(u8::from(chunks.peek().is_none()));
        let len = c.len() as u16;
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(c);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &x in &raw {
        a = (a + x as u32) % 65_521;
        b = (b + a) % 65_521;
    }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    let mut f = std::fs::File::create(path)?;
    f.write_all(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A])?;
    for (kind, data) in [(b"IHDR", &ihdr[..]), (b"IDAT", &z[..]), (b"IEND", &[][..])] {
        f.write_all(&(data.len() as u32).to_be_bytes())?;
        let mut body = kind.to_vec();
        body.extend_from_slice(data);
        f.write_all(&body)?;
        f.write_all(&crc32(&body).to_be_bytes())?;
    }
    Ok(())
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = 0xFFFF_FFFFu32;
    for &b in data {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}
