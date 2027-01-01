//! Colori, caratteri e piccoli elementi grafici riutilizzati ovunque.

use certo::analyze::Level;
use eframe::egui::{self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Margin, Pos2, Response, RichText, Sense, Stroke, TextStyle, Ui, Vec2};

pub const fn rgb(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}

pub fn accent(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode { rgb(0x4C9BF5) } else { rgb(0x1F5FBF) }
}

pub fn level_color(ui: &Ui, l: Level) -> Color32 {
    let dark = ui.visuals().dark_mode;
    match l {
        Level::Ok => rgb(if dark { 0x4CC38A } else { 0x1A7F4B }),
        Level::Info => rgb(if dark { 0x7AA7E0 } else { 0x3B6EA8 }),
        Level::Warning => rgb(if dark { 0xE8B04A } else { 0xA86400 }),
        Level::Error => rgb(if dark { 0xF2777A } else { 0xC0322F }),
    }
}

pub fn card_fill(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode { rgb(0x23262C) } else { rgb(0xFFFFFF) }
}

pub fn border(ui: &Ui) -> Color32 {
    if ui.visuals().dark_mode { rgb(0x363B44) } else { rgb(0xDDE1E7) }
}

pub fn install(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    // Su Windows si usa il carattere di sistema; altrove resta quello incluso.
    let dir = std::env::var_os("WINDIR").map(|w| std::path::PathBuf::from(w).join("Fonts"));
    let mut bold = false;
    for (file, name) in [("segoeui.ttf", "segoe"), ("seguisb.ttf", "segoe-bold"), ("consola.ttf", "consolas")] {
        let Some(bytes) = dir.as_ref().and_then(|d| std::fs::read(d.join(file)).ok()) else { continue };
        fonts.font_data.insert(name.into(), FontData::from_owned(bytes).into());
        match name {
            "segoe" => fonts.families.entry(FontFamily::Proportional).or_default().insert(0, name.into()),
            "consolas" => fonts.families.entry(FontFamily::Monospace).or_default().insert(0, name.into()),
            _ => bold = true,
        }
    }
    let mut strong = fonts.families[&FontFamily::Proportional].clone();
    if bold {
        strong.insert(0, "segoe-bold".into());
    }
    fonts.families.insert(FontFamily::Name("strong".into()), strong);
    ctx.set_fonts(fonts);

    ctx.all_styles_mut(|s| {
        s.text_styles.insert(TextStyle::Body, FontId::proportional(14.5));
        s.text_styles.insert(TextStyle::Button, FontId::proportional(14.5));
        s.text_styles.insert(TextStyle::Small, FontId::proportional(12.5));
        s.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.5));
        s.text_styles.insert(TextStyle::Heading, FontId::new(21.0, FontFamily::Name("strong".into())));
        s.spacing.item_spacing = Vec2::new(8.0, 8.0);
        s.spacing.button_padding = Vec2::new(12.0, 6.0);
        s.spacing.interact_size.y = 30.0;
        s.interaction.selectable_labels = true;
        let r = CornerRadius::same(6);
        let w = &mut s.visuals.widgets;
        for v in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
            v.corner_radius = r;
            v.expansion = 0.0;
        }
        s.visuals.window_corner_radius = CornerRadius::same(10);
        let dark = s.visuals.dark_mode;
        s.visuals.panel_fill = if dark { rgb(0x1B1D22) } else { rgb(0xF5F6F8) };
        s.visuals.window_fill = if dark { rgb(0x23262C) } else { rgb(0xFFFFFF) };
        s.visuals.override_text_color = Some(if dark { rgb(0xE4E6EA) } else { rgb(0x20242B) });
        s.visuals.weak_text_color = Some(if dark { rgb(0x9AA1AC) } else { rgb(0x5C6470) });
        s.visuals.selection.bg_fill = if dark { rgb(0x2B4A75) } else { rgb(0xD5E4FA) };
        s.visuals.selection.stroke = Stroke::new(1.0, if dark { rgb(0xBFD9FB) } else { rgb(0x1F5FBF) });
        let button = if dark { rgb(0x2D3139) } else { rgb(0xFFFFFF) };
        let line = if dark { rgb(0x434954) } else { rgb(0xC9CFD8) };
        w.inactive.weak_bg_fill = button;
        w.inactive.bg_stroke = Stroke::new(1.0, line);
        w.hovered.weak_bg_fill = if dark { rgb(0x383D47) } else { rgb(0xEDF1F6) };
        w.hovered.bg_stroke = Stroke::new(1.0, if dark { rgb(0x5B6473) } else { rgb(0x9DA8B7) });
        s.visuals.text_edit_bg_color = Some(if dark { rgb(0x15171B) } else { rgb(0xFFFFFF) });
    });
}

pub fn strong(text: impl Into<String>, size: f32) -> RichText {
    RichText::new(text).font(FontId::new(size, FontFamily::Name("strong".into())))
}

pub fn weak(text: impl Into<String>) -> RichText {
    RichText::new(text).weak()
}

pub fn small(text: impl Into<String>) -> RichText {
    RichText::new(text).weak().small()
}

pub fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    egui::Frame::new()
        .fill(card_fill(ui))
        .stroke(Stroke::new(1.0, border(ui)))
        .corner_radius(8)
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

pub fn primary(ui: &mut Ui, enabled: bool, text: impl Into<String>) -> Response {
    let fill = if ui.visuals().dark_mode { rgb(0x2F6FC9) } else { rgb(0x1F5FBF) };
    let b = egui::Button::new(RichText::new(text).color(Color32::WHITE)).fill(fill).stroke(Stroke::NONE);
    ui.add_enabled(enabled, b)
}

/// Icona di stato disegnata, così è identica su ogni sistema.
pub fn status_icon(ui: &mut Ui, level: Level, size: f32) -> Response {
    let (rect, r) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let u = size / 20.0;
    p.circle_filled(c, size / 2.0, level_color(ui, level));
    let ink = Stroke::new(2.0 * u, if ui.visuals().dark_mode { rgb(0x15171B) } else { Color32::WHITE });
    let at = |x: f32, y: f32| Pos2::new(c.x + x * u, c.y + y * u);
    match level {
        Level::Ok => {
            p.line(vec![at(-4.5, 0.3), at(-1.3, 3.5), at(4.6, -3.2)], ink);
        }
        Level::Info | Level::Warning => {
            let s = if level == Level::Info { -1.0 } else { 1.0 };
            p.line_segment([at(0.0, -5.0 * s), at(0.0, 1.2 * s)], ink);
            p.circle_filled(at(0.0, 4.6 * s), 1.3 * u, ink.color);
        }
        Level::Error => {
            p.line_segment([at(-3.4, -3.4), at(3.4, 3.4)], ink);
            p.line_segment([at(3.4, -3.4), at(-3.4, 3.4)], ink);
        }
    }
    r
}

pub fn chip(ui: &mut Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.gamma_multiply(0.16))
        .corner_radius(5)
        .inner_margin(Margin::symmetric(7, 2))
        .show(ui, |ui| ui.label(RichText::new(text).color(color).small()));
}

/// Avviso su una fascia colorata, uguale in tutte le schermate.
pub fn alert<R>(ui: &mut Ui, level: Level, add: impl FnOnce(&mut Ui) -> R) -> R {
    let fill = level_color(ui, level).gamma_multiply(0.12);
    let frame = egui::Frame::new().fill(fill).corner_radius(6).inner_margin(Margin::symmetric(10, 6));
    let row = |ui: &mut Ui| {
        status_icon(ui, level, 16.0);
        add(ui)
    };
    frame.show(ui, |ui| ui.horizontal(row).inner).inner
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Waiting,
    /// Chiusa senza scegliere (Esc o clic fuori).
    Dismissed,
    Safe,
    Risky,
}

/// Quanto bisogna aspettare prima di poter premere il pulsante rischioso.
const PAUSE: f64 = 3.0;

/// Finestra per le scelte da cui non si torna indietro: bordo a strisce e un attimo per leggere.
pub fn danger(ctx: &egui::Context, id: &str, title: String, safe: String, risky: String, add: impl FnOnce(&mut Ui)) -> Answer {
    const BORDER: f32 = 9.0;
    let id = egui::Id::unique(id);
    // Il conto riparte ogni volta che la finestra si riapre.
    let (now, pass) = (ctx.input(|i| i.time), ctx.cumulative_pass_nr());
    let (since, last) = ctx.data(|d| d.get_temp::<(f64, u64)>(id)).unwrap_or((now, 0));
    let since = if pass - last > 1 { now } else { since };
    ctx.data_mut(|d| d.insert_temp(id, (since, pass)));
    let left = PAUSE - (now - since);
    if left > 0.0 {
        ctx.request_repaint_after_secs((left.fract() as f32).max(0.02));
    }
    let mut answer = Answer::Waiting;
    let m = egui::Modal::new(id).frame(egui::Frame::NONE).show(ctx, |ui| {
        let behind = ui.painter().add(egui::Shape::Noop);
        let outer = egui::Frame::new().inner_margin(BORDER + 16.0).show(ui, |ui| {
            ui.set_width(440.0);
            ui.horizontal(|ui| {
                status_icon(ui, Level::Warning, 26.0);
                ui.label(strong(title, 18.0));
            });
            add(ui);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if primary(ui, true, safe).clicked() {
                    answer = Answer::Safe;
                }
                let text = if left > 0.0 { format!("{risky} ({:.0})", left.ceil()) } else { risky };
                if ui.add_enabled(left <= 0.0, egui::Button::new(text)).clicked() {
                    answer = Answer::Risky;
                }
            });
        });
        let rect = outer.response.rect;
        let inside = egui::Shape::rect_filled(rect.shrink(BORDER), 3, ui.visuals().window_fill);
        let mut shapes = stripes(rect);
        shapes.push(inside);
        ui.painter().with_clip_rect(rect).set(behind, shapes);
    });
    if answer == Answer::Waiting && m.should_close() { Answer::Dismissed } else { answer }
}

/// Strisce oblique gialle, chiare e scure, come sui cartelli di attenzione.
fn stripes(r: egui::Rect) -> Vec<egui::Shape> {
    const WIDTH: f32 = 14.0;
    let mut out = vec![egui::Shape::rect_filled(r, 0, rgb(0xFFD54A))];
    let mut x = r.left() - r.height();
    while x < r.right() {
        let band = [(x + r.height(), r.top()), (x + r.height() + WIDTH, r.top()), (x + WIDTH, r.bottom()), (x, r.bottom())];
        out.push(egui::Shape::convex_polygon(band.map(Pos2::from).to_vec(), rgb(0x8F6200), Stroke::NONE));
        x += WIDTH * 2.0;
    }
    out
}

/// Etichetta a larghezza fissa: i campi restano allineati e fermi.
pub fn label(ui: &mut Ui, text: &str) {
    ui.allocate_ui_with_layout(egui::vec2(160.0, 24.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.set_width(160.0);
        ui.label(weak(text));
    });
}

/// Spiegazione in piccolo sotto un campo, sempre alta una riga.
pub fn note(ui: &mut Ui, text: impl Into<String>) {
    note_text(ui, small(text));
}

pub fn note_text(ui: &mut Ui, text: RichText) {
    ui.scope(|ui| {
        ui.spacing_mut().interact_size.y = 14.0;
        ui.horizontal(|ui| {
            ui.add_space(168.0);
            ui.add(egui::Label::new(text).truncate());
        });
    });
}
