#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// TUNABLE PARAMETERS
const WINDOW_SIZE: (f32, f32) = (1320.0, 860.0);
const WINDOW_MIN_SIZE: (f32, f32) = (1020.0, 640.0);
/// Window / taskbar icon: pixel size, and the diamond's half-diagonal as a fraction of half the size.
const ICON_PX: u32 = 256;
const ICON_FILL: f32 = 0.92;
/// GPU choice when `WGPU_POWER_PREF` is not set ("low" = integrated, "high" = discrete). iced defaults
/// to "high". Windows and macOS: "low", a UI does not need the dGPU.
const DEFAULT_GPU_POWER_PREF: &str = "low";
/// Linux: "high". On the NVIDIA + AMD laptop (Hyprland) the compositor runs on the NVIDIA GPU: the AMD
/// iGPU's Vulkan frames arrive black, and Mesa's EGL finds only llvmpipe. NVIDIA Vulkan renders correctly.
/// (The faint see-through seen there is the desktop's own Hyprland rule, opacity 0.95 on every window.)
const DEFAULT_LINUX_GPU_POWER_PREF: &str = "high";
/// Frame presentation when `ICED_PRESENT_MODE` is not set. "no_vsync" (wgpu AutoNoVsync: immediate, else
/// mailbox, else fifo) shows each frame as soon as it is drawn instead of queueing behind vsync, so the
/// cursor light stays on the pointer. Frames are drawn on demand, so this does not spin the GPU; on
/// Wayland the compositor still prevents tearing. Set "vsync" to restore iced's default.
const DEFAULT_PRESENT_MODE: &str = "no_vsync";
/// wgpu graphics API on Linux when `WGPU_BACKEND` is not set ("gl", "vulkan", or "" for wgpu's choice).
/// Not "gl": there wgpu picks NVIDIA's EGL, which rejects the Wayland surface, so iced fell back to its CPU
/// renderer (tiny-skia): no ambient shader, and scrolling lagged because every frame is drawn on the CPU.
const DEFAULT_LINUX_WGPU_BACKEND: &str = "vulkan";

// Iceberg desktop UI. Release builds use the GUI subsystem (first line: Rust requires crate attributes
// before any item) so no console window opens on Windows.

mod admin;
mod app;
mod auth;
#[cfg(feature = "bundle")]
mod bundle;
mod cloudkey;
mod vrpc;
mod crawler;
mod devscript;
mod engine;
mod model;
mod paths;
mod payment;
mod private;
mod phone;
mod gmail;
mod icons;
mod theme;
mod tor;
mod view;
mod widget;

use iced::{Pixels, Settings, Size, window};

fn main() -> iced::Result {
    if std::env::args().any(|a| a == paths::DOCTOR_FLAG || a == paths::SMOKE_FLAG) {
        paths::attach_console();
    }
    if std::env::args().any(|a| a == paths::DOCTOR_FLAG) {
        std::process::exit(paths::doctor());
    }
    // Installed app: point every launcher at the shipped runtime and the per-user data dir. Sets env vars, so it must
    // run before any thread exists. A checkout has no BUILD_INFO.json and skips it.
    if let Err(e) = paths::setup() {
        eprintln!("iceberg: {e}");
        std::process::exit(1);
    }
    // Single-file build: unpack the embedded engine and point ICEBERG_ENGINE / PYTHONHOME at it. Sets env vars,
    // so it must stay the first statement, before any thread exists.
    #[cfg(feature = "bundle")]
    if let Err(e) = bundle::install() {
        eprintln!("iceberg: {e}");
        std::process::exit(1);
    }
    if let Some(i) = std::env::args().position(|a| a == paths::SMOKE_FLAG) {
        let rest: Vec<String> = std::env::args().skip(i + 1).collect();
        std::process::exit(paths::smoke(&rest));
    }
    if std::env::var_os("WGPU_POWER_PREF").is_none() {
        // SAFETY: first statement of main, before iced or any other thread starts.
        let pref = if cfg!(target_os = "linux") { DEFAULT_LINUX_GPU_POWER_PREF } else { DEFAULT_GPU_POWER_PREF };
        unsafe { std::env::set_var("WGPU_POWER_PREF", pref) };
    }
    if std::env::var_os("ICED_PRESENT_MODE").is_none() {
        // SAFETY: as above, still single-threaded.
        unsafe { std::env::set_var("ICED_PRESENT_MODE", DEFAULT_PRESENT_MODE) };
    }
    if cfg!(target_os = "linux") && !DEFAULT_LINUX_WGPU_BACKEND.is_empty() && std::env::var_os("WGPU_BACKEND").is_none() {
        // SAFETY: as above, still single-threaded.
        unsafe { std::env::set_var("WGPU_BACKEND", DEFAULT_LINUX_WGPU_BACKEND) };
    }
    iced::application(app::App::boot, app::App::update, view::view)
        .title(app::App::title)
        .theme(app::App::theme)
        .subscription(app::App::subscription)
        // `settings` replaces the whole Settings value, including its font list, so it must come
        // before the `.font(...)` calls or the bundled faces are silently dropped.
        .settings(Settings { default_font: theme::UI, default_text_size: Pixels(theme::SIZE_M), antialiasing: true, ..Settings::default() })
        .font(include_bytes!("../fonts/ibm-plex-mono-regular.ttf").as_slice())
        .font(include_bytes!("../fonts/ibm-plex-mono-semibold.ttf").as_slice())
        .font(include_bytes!("../fonts/ibm-plex-sans-regular.ttf").as_slice())
        .font(include_bytes!("../fonts/ibm-plex-sans-semibold.ttf").as_slice())
        .font(include_bytes!("../fonts/ibm-plex-sans-bold.ttf").as_slice())
        .font(include_bytes!("../fonts/ibm-plex-sans-italic.ttf").as_slice())
        .font(include_bytes!("../fonts/iosevka-term-regular.ttf").as_slice())
        .font(include_bytes!("../fonts/GoogleSansFlex.ttf").as_slice())
        .window(window::Settings {
            size: Size::new(WINDOW_SIZE.0, WINDOW_SIZE.1),
            min_size: Some(Size::new(WINDOW_MIN_SIZE.0, WINDOW_MIN_SIZE.1)),
            icon: app_icon(),
            // The close button sends Message::Quit instead: the app stops the engine, the RPC Handler and Tor, then
            // closes the window and ends the process (App::quit).
            exit_on_close_request: false,
            ..window::Settings::default()
        })
        .run()
}

/// The top-bar logo (◆ in the dark theme's accent) drawn as RGBA, so the window and taskbar show the
/// same mark without an image file. Edges are antialiased by 4×4 supersampling.
fn app_icon() -> Option<window::Icon> {
    const SS: u32 = 4;
    let c = theme::Pal::DARK.accent;
    let (r, g, b) = ((c.r * 255.0) as u8, (c.g * 255.0) as u8, (c.b * 255.0) as u8);
    let half = ICON_PX as f32 / 2.0;
    let reach = half * ICON_FILL;
    let mut rgba = Vec::with_capacity((ICON_PX * ICON_PX * 4) as usize);
    for y in 0..ICON_PX {
        for x in 0..ICON_PX {
            let mut hits = 0;
            for sy in 0..SS {
                for sx in 0..SS {
                    let px = x as f32 + (sx as f32 + 0.5) / SS as f32 - half;
                    let py = y as f32 + (sy as f32 + 0.5) / SS as f32 - half;
                    hits += u32::from(px.abs() + py.abs() <= reach);
                }
            }
            rgba.extend_from_slice(&[r, g, b, (hits * 255 / (SS * SS)) as u8]);
        }
    }
    window::icon::from_rgba(rgba, ICON_PX, ICON_PX).ok()
}
