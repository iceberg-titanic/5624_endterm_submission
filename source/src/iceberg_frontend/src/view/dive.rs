// TUNABLE PARAMETERS
/// Length of the camera move between W9 (log in, above the water) and W10 (create account, below it).
pub const DIVE_MS: u64 = 1500;
/// Bubbles keep rising this long after the camera stops, fading out.
pub const TAIL_MS: u64 = 1100;
/// Cross-fade of the two screens, as fractions of the dive: the outgoing one is gone by OUT_END, the incoming one
/// starts at IN_START. Overlapping a little keeps the screen from going empty.
pub const OUT_END: f32 = 0.45;
pub const IN_START: f32 = 0.38;
/// How far the outgoing screen drifts (px, up when diving) and how far the incoming one rises into place.
pub const OUT_LIFT: f32 = 90.0;
pub const IN_RISE: f32 = 60.0;
/// The water's colour over the whole window, strongest halfway through the dive (passing the surface), per theme.
pub const MURK_DARK: iced::Color = iced::Color { r: 0.0, g: 0.07, b: 0.13, a: 1.0 };
pub const MURK_LIGHT: iced::Color = iced::Color { r: 0.62, g: 0.80, b: 0.90, a: 1.0 };
pub const MURK_PEAK_DARK: f32 = 0.55;
pub const MURK_PEAK_LIGHT: f32 = 0.35;
/// Bubbles: how many on the way down, and the share of them on the way back up.
pub const BUBBLES: usize = 64;
pub const UP_SHARE: f32 = 0.5;
/// Radius range (logical px); SIZE_SKEW > 1 makes most bubbles small.
pub const R_MIN: f32 = 2.0;
pub const R_MAX: f32 = 15.0;
pub const SIZE_SKEW: f32 = 2.6;
/// Seconds a small bubble takes to cross the window by itself; big ones are faster by up to BIG_SPEEDUP.
pub const RISE_S_MIN: f32 = 1.1;
pub const RISE_S_MAX: f32 = 2.0;
pub const BIG_SPEEDUP: f32 = 0.45;
/// Extra upward drift (px over the whole dive) from the camera sinking past them; big (near) bubbles get all of it.
pub const CAMERA_PX: f32 = 420.0;
/// Side-to-side wobble: amplitude range (px) and frequency range (Hz).
pub const WOBBLE_PX: (f32, f32) = (3.0, 11.0);
pub const WOBBLE_HZ: (f32, f32) = (1.1, 2.6);
/// Bubbles swell by this fraction as they rise (less pressure near the surface).
pub const GROW: f32 = 0.25;
/// Bubble colour and peak opacity, per theme.
pub const COLOR_DARK: iced::Color = iced::Color { r: 0.80, g: 0.93, b: 1.0, a: 1.0 };
pub const COLOR_LIGHT: iced::Color = iced::Color { r: 0.10, g: 0.42, b: 0.62, a: 1.0 };
pub const STRENGTH_DARK: f32 = 0.85;
pub const STRENGTH_LIGHT: f32 = 0.7;

// The dive between the log-in screen and the create-account screen. The photo behind them is one tall picture: W9 shows
// its top (the iceberg above the water) and W10 a lower crop (the cliff under water), so panning the crop down reads as
// sinking below the surface. On top of that: the water darkens the window halfway through, the two screens cross-fade
// (the old one drifting up, the new one rising into place), and bubbles stream up past the camera. Going back (Cancel,
// setup ended) plays it in reverse, and turning around mid-dive continues from the current depth.
//
// Bubbles are drawn by a small WGSL shader (each a soft disc with a bright rim and a highlight) as a layer above the
// screen; they take no input. Positions are computed here on the CPU each frame, the shader only shades them.

use std::f32::consts::{PI, TAU};
use std::time::{Duration, Instant};

use iced::widget::shader::{self, Viewport};
use iced::widget::{container, space};
use iced::{Color, Length, Rectangle, mouse, wgpu};

use crate::app::{App, Message};
use crate::theme::Pal;
use crate::widget::El;

#[derive(Debug, Clone, Copy)]
pub struct Dive {
    pub start: Instant,
    /// Toward create account (down) or back to log in (up).
    pub down: bool,
}

/// One frame of the dive. `t` is the camera's progress (past 1 during the bubbles' tail).
pub struct Frame {
    pub t: f32,
    /// 0 = W9's crop of the photo, 1 = W10's.
    pub depth: f32,
    /// Strength of the water colour.
    pub murk: f32,
    pub out_a: f32,
    pub out_lift: f32,
    pub in_a: f32,
    pub in_lift: f32,
}

impl Dive {
    /// A dive toward `down`; if `cur` is still moving the other way, it turns around at the depth it has reached.
    pub fn steer(cur: Option<Dive>, down: bool, now: Instant) -> Dive {
        match cur {
            Some(d) if d.down != down && d.t(now) < 1.0 => {
                let back = (1.0 - d.t(now)) * DIVE_MS as f32;
                Dive { start: now - Duration::from_millis(back as u64), down }
            }
            _ => Dive { start: now, down },
        }
    }

    /// The clock the dive is drawn at: now, or the frozen progress of the debug script.
    pub fn clock(&self, app: &App) -> Instant {
        match app.dive_freeze {
            Some(t) => self.start + Duration::from_secs_f32(t.max(0.0) * DIVE_MS as f32 / 1000.0),
            None => app.now,
        }
    }

    pub fn t(&self, now: Instant) -> f32 {
        crate::widget::progress(now, self.start, DIVE_MS)
    }

    /// Still drawing (camera or bubbles).
    pub fn running(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.start) < Duration::from_millis(DIVE_MS + TAIL_MS)
    }

    pub fn frame(&self, now: Instant) -> Frame {
        let t = self.t(now);
        let c = t.clamp(0.0, 1.0);
        let e = smooth(c);
        let out = smooth((c / OUT_END).min(1.0));
        let inn = ((c - IN_START) / (1.0 - IN_START)).clamp(0.0, 1.0);
        Frame {
            t,
            depth: if self.down { e } else { 1.0 - e },
            murk: (PI * c).sin(),
            out_a: 1.0 - out,
            out_lift: OUT_LIFT * out * if self.down { 1.0 } else { -1.0 },
            in_a: smooth(inn),
            in_lift: IN_RISE * (1.0 - crate::widget::ease_out(inn)) * if self.down { 1.0 } else { -1.0 },
        }
    }
}

/// Smoothstep: slow start, slow stop.
fn smooth(x: f32) -> f32 {
    let x = x.clamp(0.0, 1.0);
    x * x * (3.0 - 2.0 * x)
}

/// The water colour over the backdrop, `k` 0..=1 of its peak.
pub fn murk<'a>(p: Pal, k: f32) -> El<'a> {
    let (c, peak) = if p.dark { (MURK_DARK, MURK_PEAK_DARK) } else { (MURK_LIGHT, MURK_PEAK_LIGHT) };
    let c = Color { a: peak * k.clamp(0.0, 1.0), ..c };
    container(space::horizontal()).width(Length::Fill).height(Length::Fill).style(move |_| container::Style { background: Some(c.into()), ..container::Style::default() }).into()
}

/// The bubble layer for `d`, sized to the window.
pub fn bubbles(app: &App, d: Dive) -> El<'_> {
    let secs = d.clock(app).saturating_duration_since(d.start).as_secs_f32();
    let (color, strength) = if app.pal.dark { (COLOR_DARK, STRENGTH_DARK) } else { (COLOR_LIGHT, STRENGTH_LIGHT) };
    iced::widget::shader(Bubbles { secs, down: d.down, color, strength }).width(Length::Fill).height(Length::Fill).into()
}

struct Bubbles {
    /// Seconds since the dive started.
    secs: f32,
    down: bool,
    color: Color,
    strength: f32,
}

/// Deterministic 0..1 value for bubble `i`, channel `k`.
fn rnd(i: usize, k: u32) -> f32 {
    let mut x = (i as u32).wrapping_mul(0x9E37_79B9) ^ k.wrapping_mul(0x85EB_CA6B);
    x ^= x >> 16;
    x = x.wrapping_mul(0x7FEB_352D);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846C_A68B);
    x ^= x >> 16;
    x as f32 / u32::MAX as f32
}

impl Bubbles {
    /// (x, y, radius, opacity) per bubble in logical px relative to the layer; opacity 0 = not drawn.
    fn place(&self, w: f32, h: f32) -> [[f32; 4]; BUBBLES] {
        let mut out = [[0.0; 4]; BUBBLES];
        let dive_s = DIVE_MS as f32 / 1000.0;
        let end_s = (DIVE_MS + TAIL_MS) as f32 / 1000.0;
        // Whole-layer fade: in over the first moment, out over the end of the tail.
        let env = smooth(self.secs / 0.15) * (1.0 - smooth((self.secs - dive_s - TAIL_MS as f32 / 1000.0 * 0.3) / (end_s - dive_s - TAIL_MS as f32 / 1000.0 * 0.3)));
        // Camera travel so far (0..1), eased like the photo.
        let cam = |s: f32| smooth(s / dive_s);
        let count = if self.down { BUBBLES } else { (BUBBLES as f32 * UP_SHARE) as usize };
        for (i, b) in out.iter_mut().enumerate().take(count) {
            let size = rnd(i, 1).powf(SIZE_SKEW);
            let r0 = R_MIN + (R_MAX - R_MIN) * size;
            let spawn = -0.5 + rnd(i, 2) * (dive_s + 0.35);
            let rise_s = (RISE_S_MIN + (RISE_S_MAX - RISE_S_MIN) * rnd(i, 3)) * (1.0 - BIG_SPEEDUP * size);
            let age = self.secs - spawn;
            if age < 0.0 {
                continue;
            }
            // Own rise plus the camera moving past (down: they stream up faster; up: they lag behind).
            let parallax = CAMERA_PX * (0.35 + 0.65 * size) * (cam(self.secs) - cam(spawn.max(0.0))) * if self.down { 1.0 } else { -0.6 };
            let travel = h + 4.0 * R_MAX;
            let tau = age / rise_s;
            let y = h + 2.0 * R_MAX - tau * (0.85 + 0.15 * tau) * travel - parallax;
            if y < -2.0 * R_MAX || y > h + 3.0 * R_MAX {
                continue;
            }
            let amp = WOBBLE_PX.0 + (WOBBLE_PX.1 - WOBBLE_PX.0) * rnd(i, 4) * (1.0 - 0.5 * size);
            let hz = WOBBLE_HZ.0 + (WOBBLE_HZ.1 - WOBBLE_HZ.0) * rnd(i, 5);
            let x = rnd(i, 6) * w + amp * (TAU * hz * age + TAU * rnd(i, 7)).sin();
            let r = r0 * (1.0 + GROW * (1.0 - y / h).clamp(0.0, 1.0));
            let a = self.strength * env * smooth(age / 0.2) * (0.45 + 0.55 * rnd(i, 8));
            *b = [x, y, r, a];
        }
        out
    }
}

impl shader::Program<Message> for Bubbles {
    type State = ();
    type Primitive = Primitive;

    fn draw(&self, _: &(), _: mouse::Cursor, bounds: Rectangle) -> Primitive {
        Primitive { bubbles: self.place(bounds.width, bounds.height), color: self.color }
    }
}

#[derive(Debug)]
pub struct Primitive {
    bubbles: [[f32; 4]; BUBBLES],
    color: Color,
}

/// Uniform layout: BUBBLES × (x, y, radius, opacity) in physical pixels, then (r, g, b, 0).
const UNIFORM_BYTES: usize = (BUBBLES + 1) * 16;

impl shader::Primitive for Primitive {
    type Pipeline = Pipeline;

    fn prepare(&self, pipeline: &mut Pipeline, _: &wgpu::Device, queue: &wgpu::Queue, bounds: &Rectangle, viewport: &Viewport) {
        let s = viewport.scale_factor();
        let mut f = Vec::with_capacity(UNIFORM_BYTES / 4);
        for [x, y, r, a] in self.bubbles {
            f.extend([(bounds.x + x) * s, (bounds.y + y) * s, r * s, a]);
        }
        let c = if pipeline.srgb_target { linear(self.color) } else { self.color };
        f.extend([c.r, c.g, c.b, 0.0]);
        let bytes: Vec<u8> = f.iter().flat_map(|v| v.to_ne_bytes()).collect();
        queue.write_buffer(&pipeline.uniforms, 0, &bytes);
    }

    fn draw(&self, pipeline: &Pipeline, pass: &mut wgpu::RenderPass<'_>) -> bool {
        pass.set_pipeline(&pipeline.pipeline);
        pass.set_bind_group(0, &pipeline.bind_group, &[]);
        pass.draw(0..3, 0..1);
        true
    }
}

pub struct Pipeline {
    pipeline: wgpu::RenderPipeline,
    uniforms: wgpu::Buffer,
    bind_group: wgpu::BindGroup,
    srgb_target: bool,
}

impl shader::Pipeline for Pipeline {
    fn new(device: &wgpu::Device, _: &wgpu::Queue, format: wgpu::TextureFormat) -> Self {
        let uniforms = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("dive.uniforms"),
            size: UNIFORM_BYTES as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("dive.layout"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer { ty: wgpu::BufferBindingType::Uniform, has_dynamic_offset: false, min_binding_size: None },
                count: None,
            }],
        });
        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("dive.bind_group"),
            layout: &layout,
            entries: &[wgpu::BindGroupEntry { binding: 0, resource: uniforms.as_entire_binding() }],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("dive.pipeline_layout"),
            bind_group_layouts: &[&layout],
            push_constant_ranges: &[],
        });
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("dive.wgsl"),
            source: wgpu::ShaderSource::Wgsl(WGSL.replace("{N}", &BUBBLES.to_string()).into()),
        });
        // Premultiplied alpha over what is already drawn; the target's alpha is kept.
        let color = wgpu::BlendComponent { src_factor: wgpu::BlendFactor::One, dst_factor: wgpu::BlendFactor::OneMinusSrcAlpha, operation: wgpu::BlendOperation::Add };
        let keep_alpha = wgpu::BlendComponent { src_factor: wgpu::BlendFactor::Zero, dst_factor: wgpu::BlendFactor::One, operation: wgpu::BlendOperation::Add };
        let pipeline = device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
            label: Some("dive.pipeline"),
            layout: Some(&pipeline_layout),
            vertex: wgpu::VertexState { module: &module, entry_point: Some("vs"), buffers: &[], compilation_options: wgpu::PipelineCompilationOptions::default() },
            fragment: Some(wgpu::FragmentState {
                module: &module,
                entry_point: Some("fs"),
                targets: &[Some(wgpu::ColorTargetState { format, blend: Some(wgpu::BlendState { color, alpha: keep_alpha }), write_mask: wgpu::ColorWrites::ALL })],
                compilation_options: wgpu::PipelineCompilationOptions::default(),
            }),
            primitive: wgpu::PrimitiveState::default(),
            depth_stencil: None,
            multisample: wgpu::MultisampleState::default(),
            multiview: None,
            cache: None,
        });
        Self { pipeline, uniforms, bind_group, srgb_target: format.is_srgb() }
    }
}

/// Colours are sRGB values; an sRGB render target expects linear ones.
fn linear(c: Color) -> Color {
    let f = |v: f32| if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) };
    Color { r: f(c.r), g: f(c.g), b: f(c.b), a: c.a }
}

const WGSL: &str = r#"
struct U {
    b: array<vec4<f32>, {N}>,
    color: vec4<f32>,
};
@group(0) @binding(0) var<uniform> u: U;

@vertex
fn vs(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
    let x = f32(i32(i & 1u) * 4 - 1);
    let y = f32(i32(i >> 1u) * 4 - 1);
    return vec4<f32>(x, y, 0.0, 1.0);
}

@fragment
fn fs(@builtin(position) pos: vec4<f32>) -> @location(0) vec4<f32> {
    var acc = vec4<f32>(0.0); // premultiplied colour
    for (var i = 0u; i < {N}u; i = i + 1u) {
        let b = u.b[i];
        if (b.w <= 0.0) { continue; }
        let r = b.z;
        let d = distance(pos.xy, b.xy);
        if (d > r + 1.5) { continue; }
        let disc = 1.0 - smoothstep(r - 1.0, r + 0.5, d);
        let rim_w = max(1.2, r * 0.2);
        let rim = smoothstep(r - rim_w - 1.0, r - 0.6, d) * disc;
        let hp = b.xy + vec2<f32>(-0.38, -0.40) * r;
        let hl = (1.0 - smoothstep(r * 0.10, r * 0.30, distance(pos.xy, hp))) * disc;
        let a = clamp(0.10 * disc + 0.55 * rim + 0.85 * hl, 0.0, 1.0) * b.w;
        let c = mix(u.color.rgb, vec3<f32>(1.0), hl * 0.8);
        // Bubble over what is accumulated so far.
        acc = vec4<f32>(c * a, a) + acc * (1.0 - a);
    }
    return acc;
}
"#;
