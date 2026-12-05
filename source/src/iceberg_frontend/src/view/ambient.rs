// TUNABLE PARAMETERS
/// Ambient light: soft glows orbiting the window like planets, so it never looks frozen.
/// Off: no glows and no background redraws.
pub const ENABLED: bool = false;
/// Redraw rate while only slow things move (the glows, the request-box hint). The glows move tens of
/// pixels per second, so 30 is smooth; window::frames would redraw at the monitor rate instead.
pub const FPS: f32 = 30.0;
/// Peak strength at a glow's centre, per theme (0 = invisible, 1 = the full role colour). Nine glows
/// overlap, so each is kept faint.
pub const STRENGTH_DARK: f32 = 0.08;
pub const STRENGTH_LIGHT: f32 = 0.05;
/// Orbit speed multiplier applied to every period in `ORBS` (2 = twice as fast).
pub const SPEED: f32 = 3.0;
/// Colour: every glow sways back and forth inside a warm band of the hue wheel (rose → coral → gold),
/// one full sway per HUE_CYCLE_S seconds. Planets start at different points of the sway so they differ.
/// Hues are fractions of the wheel (0 = red, 0.08 = orange, 0.14 = gold, 0.95 = rose).
pub const HUE_CYCLE_S: f32 = 30.0;
pub const HUE_CENTER: f32 = 0.04;
pub const HUE_SPREAD: f32 = 0.10;
pub const SAT_DARK: f32 = 0.80;
pub const LIT_DARK: f32 = 0.65;
pub const SAT_LIGHT: f32 = 0.68;
pub const LIT_LIGHT: f32 = 0.58;
/// Phase offset (fraction of a sway) of the cursor light, so it is not the same colour as its neighbours.
pub const SPOT_HUE: f32 = 0.5;
/// Planets shy away from the pointer: pushed up to REPEL_PX logical pixels when the pointer is on them,
/// fading out by REPEL_RADIUS px away; REPEL_EASE is how fast they react and drift back (1/s).
pub const REPEL_PX: f32 = 140.0;
pub const REPEL_RADIUS: f32 = 260.0;
pub const REPEL_EASE: f32 = 4.0;
/// One planet per entry: orbit centre (x, y) as fractions of the window; orbit radii (x, y) as
/// fractions of the window (unequal = ellipse); period in seconds before `SPEED` (negative =
/// counter-clockwise); starting angle in radians; glow radius as a fraction of the window's shorter
/// side; unused (was a colour role; colours now come from the hue cycle). Three "suns" (centre, upper left, lower right) with mixed directions;
/// periods are co-prime so the pattern does not visibly repeat.
pub const ORBS: [Orb; 9] = [
    (0.50, 0.50, 0.34, 0.30, 61.0, 0.0, 0.34, 0),
    (0.50, 0.50, 0.22, 0.36, -47.0, 2.1, 0.28, 1),
    (0.50, 0.50, 0.40, 0.18, 83.0, 4.0, 0.30, 0),
    (0.28, 0.30, 0.16, 0.20, -37.0, 1.0, 0.24, 2),
    (0.28, 0.30, 0.24, 0.12, 53.0, 3.3, 0.22, 0),
    (0.28, 0.30, 0.10, 0.26, 41.0, 5.2, 0.20, 1),
    (0.74, 0.70, 0.18, 0.22, 43.0, 0.6, 0.26, 0),
    (0.74, 0.70, 0.26, 0.14, -59.0, 2.8, 0.22, 2),
    (0.74, 0.70, 0.12, 0.24, -31.0, 4.6, 0.20, 1),
];
/// Radius breathing: ± this fraction, over this many seconds.
pub const BREATH: f32 = 0.08;
pub const BREATH_S: f32 = 23.0;
/// Falloff: strength × exp(-FALLOFF × (distance / radius)²). 3 leaves 5 % at the radius.
pub const FALLOFF: f32 = 3.0;
/// Cursor light: a small glow drawn exactly at the pointer (no easing). Radius in logical pixels;
/// strength per theme; FADE is how fast it appears and disappears when the pointer enters or leaves (1/s).
pub const SPOT_ENABLED: bool = true;
pub const SPOT_RADIUS: f32 = 90.0;
pub const SPOT_STRENGTH_DARK: f32 = 0.10;
pub const SPOT_STRENGTH_LIGHT: f32 = 0.06;
pub const SPOT_FADE: f32 = 6.0;

// Ambient light, drawn by a small WGSL shader as a layer above the page (below toasts).
//
// Why a shader: the glows change the background by only a few 8-bit levels across hundreds of
// pixels, so any smooth gradient drawn with iced's quads shows contour rings (banding). The shader
// adds ±½ level of noise per pixel (dithering), which turns the rings into an invisible grain.
//
// Why above the page and not behind it: the panes on top would re-quantise the dithered light and
// bring the rings back. Drawn last, the dither survives. To keep text untouched the light is blended
// like a lamp, not painted: in the dark theme it is a "screen" (brightens dark pixels, barely
// changes light text); in the light theme a tinted "multiply" (tints light pixels, barely changes
// dark text). The layer reports no mouse interaction, so clicks and hovers pass through.

/// (centre x, centre y, orbit radius x, orbit radius y, period s, start angle, glow radius, unused); see `ORBS`.
pub type Orb = (f32, f32, f32, f32, f32, f32, f32, u8);

use std::f32::consts::TAU;
use std::time::{Duration, Instant};

use iced::futures::Stream;
use iced::widget::shader::{self, Viewport};
use iced::{Color, Event, Length, Point, Rectangle, mouse, wgpu, window};

use crate::app::{App, Message};
use crate::widget::El;

/// The planets, then the cursor light (strength 0 when hidden).
const N: usize = ORBS.len() + 1;
const SPOT: usize = N - 1;
/// Uniform layout: N × (centre x, centre y, radius, 0) in physical pixels, N × (r, g, b, strength),
/// then (mode, falloff, 0, 0). 16-byte rows, as WGSL uniform arrays of vec4 require.
const UNIFORM_BYTES: usize = (2 * N + 1) * 16;

pub fn view(app: &App) -> El<'_> {
    let p = app.pal;
    let t = app.now.saturating_duration_since(app.born).as_secs_f32();
    let strength = if p.dark { STRENGTH_DARK } else { STRENGTH_LIGHT };
    let spot = match (SPOT_ENABLED, p.dark) {
        (false, _) => 0.0,
        (true, true) => SPOT_STRENGTH_DARK,
        (true, false) => SPOT_STRENGTH_LIGHT,
    };
    iced::widget::shader(Glows { t, strength, spot, dark: p.dark }).width(Length::Fill).height(Length::Fill).into()
}

struct Glows {
    t: f32,
    strength: f32,
    /// Peak strength of the cursor light; 0 = off.
    spot: f32,
    dark: bool,
}

const P: usize = ORBS.len();

impl Glows {
    /// Planet centres and radii (logical px, relative to the widget) before any push from the pointer.
    fn planets(&self, w: f32, h: f32) -> [[f32; 3]; P] {
        let (t, base) = (self.t, w.min(h));
        let mut out = [[0.0; 3]; P];
        for (i, &(cx, cy, rx, ry, period, ph, r, _)) in ORBS.iter().enumerate() {
            let a = ph + t * TAU * SPEED / period;
            out[i] = [w * (cx + rx * a.cos()), h * (cy + ry * a.sin()), r * base * (1.0 + BREATH * (t * TAU / BREATH_S + ph).sin())];
        }
        out
    }

    /// Colour at sway phase `off` (fraction of a cycle) at the current time, inside the warm band.
    fn hue(&self, off: f32) -> Color {
        let (sat, lit) = if self.dark { (SAT_DARK, LIT_DARK) } else { (SAT_LIGHT, LIT_LIGHT) };
        let h = HUE_CENTER + HUE_SPREAD * (TAU * (self.t / HUE_CYCLE_S + off)).sin();
        hsl(h.rem_euclid(1.0), sat, lit)
    }
}

/// HSL (all 0..=1) to an sRGB colour.
fn hsl(h: f32, s: f32, l: f32) -> Color {
    let c = (1.0 - (2.0 * l - 1.0).abs()) * s;
    let hp = h * 6.0;
    let x = c * (1.0 - (hp.rem_euclid(2.0) - 1.0).abs());
    let (r, g, b) = match hp as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let m = l - c / 2.0;
    Color::from_rgb(r + m, g + m, b + m)
}

/// Cursor light state, kept inside the widget so following the pointer needs no app messages.
pub struct Spot {
    /// Whether the window has keyboard focus; the light is off while another window has it.
    focused: bool,
    /// The last pointer position, relative to the widget (kept after it leaves, so the light fades in place).
    target: Option<Point>,
    /// Whether the pointer is over the window.
    inside: bool,
    /// 0..=1 visibility (fades in on enter, out on leave).
    vis: f32,
    last: Option<Instant>,
    /// Current push of each planet away from the pointer (logical px), eased toward its target.
    push: [(f32, f32); P],
}

impl Default for Spot {
    fn default() -> Self {
        Spot { focused: true, target: None, inside: false, vis: 0.0, last: None, push: [(0.0, 0.0); P] }
    }
}

impl shader::Program<Message> for Glows {
    type State = Spot;
    type Primitive = Primitive;

    fn update(&self, s: &mut Spot, event: &Event, bounds: Rectangle, cursor: mouse::Cursor) -> Option<shader::Action<Message>> {
        if self.spot <= 0.0 && REPEL_PX <= 0.0 {
            return None;
        }
        match event {
            Event::Mouse(mouse::Event::CursorMoved { .. }) => {
                // Inside only while the pointer has a position now; a stale `target` must not relight it
                // (a move event with no position while another window has focus made the light blink).
                let now = cursor.position().map(|q| Point::new(q.x - bounds.x, q.y - bounds.y));
                s.inside = now.is_some() && s.focused;
                s.target = now.or(s.target);
                Some(shader::Action::request_redraw())
            }
            Event::Mouse(mouse::Event::CursorLeft) => {
                s.inside = false;
                Some(shader::Action::request_redraw())
            }
            // Another window took focus (e.g. the browser opened for MetaMask). Some compositors send no
            // CursorLeft then, and a background window gets few or no frames to fade in, so the light is
            // dropped at once instead of fading.
            Event::Window(window::Event::Unfocused) => {
                s.focused = false;
                s.inside = false;
                s.vis = 0.0;
                s.push = [(0.0, 0.0); P];
                Some(shader::Action::request_redraw())
            }
            Event::Window(window::Event::Focused) => {
                s.focused = true;
                None
            }
            Event::Window(window::Event::RedrawRequested(now)) => {
                let dt = s.last.map_or(0.0, |l| now.saturating_duration_since(l).as_secs_f32()).min(0.1);
                s.last = Some(*now);
                let mut moving = false;
                let want = if s.inside { 1.0 } else { 0.0 };
                let k = 1.0 - (-SPOT_FADE * dt).exp();
                s.vis += (want - s.vis) * k;
                if (want - s.vis).abs() < 0.01 {
                    s.vis = want;
                }
                // Push each planet away from the pointer, strongest when the pointer is on it.
                let k = 1.0 - (-REPEL_EASE * dt).exp();
                let planets = self.planets(bounds.width, bounds.height);
                for (i, [x, y, _]) in planets.into_iter().enumerate() {
                    let goal = match s.target {
                        Some(m) if s.inside => {
                            let (dx, dy) = (x - m.x, y - m.y);
                            let d = (dx * dx + dy * dy).sqrt().max(1.0);
                            let f = REPEL_PX * (-(d / REPEL_RADIUS).powi(2) * 2.0).exp();
                            (dx / d * f, dy / d * f)
                        }
                        _ => (0.0, 0.0),
                    };
                    let (px, py) = s.push[i];
                    s.push[i] = (px + (goal.0 - px) * k, py + (goal.1 - py) * k);
                    moving |= (goal.0 - s.push[i].0).abs() + (goal.1 - s.push[i].1).abs() > 0.5;
                }
                (moving || s.vis != want).then(shader::Action::request_redraw)
            }
            _ => None,
        }
    }

    fn draw(&self, s: &Spot, _: mouse::Cursor, bounds: Rectangle) -> Primitive {
        let mut orbs = [[0.0; 3]; N];
        let mut colors = [Color::WHITE; N];
        let mut strengths = [self.strength; N];
        for (i, [x, y, r]) in self.planets(bounds.width, bounds.height).into_iter().enumerate() {
            let (px, py) = s.push[i];
            orbs[i] = [x + px, y + py, r];
            colors[i] = self.hue(i as f32 / P as f32);
        }
        // The cursor light is drawn at the pointer itself (no easing).
        let m = s.target.unwrap_or(Point::ORIGIN);
        orbs[SPOT] = [m.x, m.y, SPOT_RADIUS];
        colors[SPOT] = self.hue(SPOT_HUE);
        strengths[SPOT] = self.spot * s.vis;
        Primitive { orbs, colors, strengths, dark: self.dark }
    }
}

/// One frame of glows. Centres and radii are logical pixels relative to the widget.
#[derive(Debug)]
pub struct Primitive {
    orbs: [[f32; 3]; N],
    colors: [Color; N],
    strengths: [f32; N],
    dark: bool,
}

impl shader::Primitive for Primitive {
    type Pipeline = Pipeline;

    fn prepare(&self, pipeline: &mut Pipeline, _: &wgpu::Device, queue: &wgpu::Queue, bounds: &Rectangle, viewport: &Viewport) {
        // Fragment positions arrive in physical framebuffer pixels, so convert here.
        let s = viewport.scale_factor();
        let mut f = Vec::with_capacity(UNIFORM_BYTES / 4);
        for [x, y, r] in self.orbs {
            f.extend([(bounds.x + x) * s, (bounds.y + y) * s, r * s, 0.0]);
        }
        for (c, k) in self.colors.into_iter().zip(self.strengths) {
            let c = if pipeline.srgb_target { linear(c) } else { c };
            f.extend([c.r, c.g, c.b, k]);
        }
        f.extend([if self.dark { 0.0 } else { 1.0 }, FALLOFF, 0.0, 0.0]);
        let bytes: Vec<u8> = f.iter().flat_map(|v| v.to_ne_bytes()).collect();
        queue.write_buffer(&pipeline.uniforms, 0, &bytes);
    }

    fn draw(&self, pipeline: &Pipeline, pass: &mut wgpu::RenderPass<'_>) -> bool {
        pass.set_pipeline(if self.dark { &pipeline.screen } else { &pipeline.multiply });
        pass.set_bind_group(0, &pipeline.bind_group, &[]);
        pass.draw(0..3, 0..1);
        true
    }
}

pub struct Pipeline {
    screen: wgpu::RenderPipeline,
    multiply: wgpu::RenderPipeline,
    uniforms: wgpu::Buffer,
    bind_group: wgpu::BindGroup,
    srgb_target: bool,
}

impl shader::Pipeline for Pipeline {
    fn new(device: &wgpu::Device, _: &wgpu::Queue, format: wgpu::TextureFormat) -> Self {
        let uniforms = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("ambient.uniforms"),
            size: UNIFORM_BYTES as u64,
            usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let layout = device.create_bind_group_layout(&wgpu::BindGroupLayoutDescriptor {
            label: Some("ambient.layout"),
            entries: &[wgpu::BindGroupLayoutEntry {
                binding: 0,
                visibility: wgpu::ShaderStages::FRAGMENT,
                ty: wgpu::BindingType::Buffer { ty: wgpu::BufferBindingType::Uniform, has_dynamic_offset: false, min_binding_size: None },
                count: None,
            }],
        });
        let bind_group = device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("ambient.bind_group"),
            layout: &layout,
            entries: &[wgpu::BindGroupEntry { binding: 0, resource: uniforms.as_entire_binding() }],
        });
        let pipeline_layout = device.create_pipeline_layout(&wgpu::PipelineLayoutDescriptor {
            label: Some("ambient.pipeline_layout"),
            bind_group_layouts: &[&layout],
            push_constant_ranges: &[],
        });
        let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("ambient.wgsl"),
            source: wgpu::ShaderSource::Wgsl(WGSL.replace("{N}", &N.to_string()).into()),
        });
        let keep_alpha = wgpu::BlendComponent { src_factor: wgpu::BlendFactor::Zero, dst_factor: wgpu::BlendFactor::One, operation: wgpu::BlendOperation::Add };
        // screen: out = src + dst·(1 − src)      multiply: out = dst · src
        let screen = wgpu::BlendComponent { src_factor: wgpu::BlendFactor::One, dst_factor: wgpu::BlendFactor::OneMinusSrc, operation: wgpu::BlendOperation::Add };
        let multiply = wgpu::BlendComponent { src_factor: wgpu::BlendFactor::Zero, dst_factor: wgpu::BlendFactor::Src, operation: wgpu::BlendOperation::Add };
        let make = |color: wgpu::BlendComponent, label: &str| {
            device.create_render_pipeline(&wgpu::RenderPipelineDescriptor {
                label: Some(label),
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
            })
        };
        Self {
            screen: make(screen, "ambient.screen"),
            multiply: make(multiply, "ambient.multiply"),
            uniforms,
            bind_group,
            srgb_target: format.is_srgb(),
        }
    }
}

/// Palette colours are sRGB values; an sRGB render target expects linear ones.
fn linear(c: Color) -> Color {
    let f = |v: f32| if v <= 0.04045 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) };
    Color { r: f(c.r), g: f(c.g), b: f(c.b), a: c.a }
}

const WGSL: &str = r#"
struct U {
    orbs: array<vec4<f32>, {N}>,
    cols: array<vec4<f32>, {N}>,
    params: vec4<f32>,
};
@group(0) @binding(0) var<uniform> u: U;

@vertex
fn vs(@builtin(vertex_index) i: u32) -> @builtin(position) vec4<f32> {
    // One triangle that covers the viewport (which iced sets to the widget's bounds).
    let x = f32(i32(i & 1u) * 4 - 1);
    let y = f32(i32(i >> 1u) * 4 - 1);
    return vec4<f32>(x, y, 0.0, 1.0);
}

// Interleaved gradient noise: cheap, even, no visible pattern at this amplitude.
fn noise(p: vec2<f32>) -> f32 {
    return fract(52.9829189 * fract(dot(p, vec2<f32>(0.06711056, 0.00583715))));
}

@fragment
fn fs(@builtin(position) pos: vec4<f32>) -> @location(0) vec4<f32> {
    var lit = vec3<f32>(0.0);   // screen: summed light
    var shade = vec3<f32>(1.0); // multiply: product of tints
    for (var i = 0u; i < {N}u; i = i + 1u) {
        let o = u.orbs[i];
        let d = distance(pos.xy, o.xy) / max(o.z, 1.0);
        let w = u.cols[i].a * exp(-u.params.y * d * d);
        lit = lit + w * u.cols[i].rgb;
        shade = shade * (vec3<f32>(1.0) - w * (vec3<f32>(1.0) - u.cols[i].rgb));
    }
    let dither = (noise(pos.xy) - 0.5) / 255.0;
    if (u.params.x < 0.5) {
        return vec4<f32>(clamp(lit + dither, vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
    }
    return vec4<f32>(clamp(shade + dither, vec3<f32>(0.0), vec3<f32>(1.0)), 1.0);
}
"#;

/// Ticks at `FPS` from a plain thread. When the subscription is dropped the receiver goes away, the
/// next send fails and the thread ends.
pub fn ticks() -> impl Stream<Item = Message> {
    iced::stream::channel(1, async |mut out: iced::futures::channel::mpsc::Sender<Message>| {
        std::thread::spawn(move || {
            let frame = Duration::from_secs_f32(1.0 / FPS);
            loop {
                std::thread::sleep(frame);
                match out.try_send(Message::Tick(Instant::now())) {
                    Ok(()) => {}
                    Err(e) if e.is_full() => {}
                    Err(_) => break,
                }
            }
        });
        iced::futures::future::pending::<()>().await;
    })
}
