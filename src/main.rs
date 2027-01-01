#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[macro_use]
extern crate certo;

mod ui;

use eframe::egui;

fn main() {
    certo::init();
    let files: Vec<std::path::PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/icon.png")).ok();
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Certo")
        .with_app_id("certo")
        .with_inner_size([1080.0, 720.0])
        .with_min_inner_size([760.0, 480.0]);
    if let Some(i) = icon {
        viewport = viewport.with_icon(i);
    }
    let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    let r = eframe::run_native("Certo", options, Box::new(move |cc| Ok(Box::new(ui::App::new(cc, files)))));
    if let Err(e) = r {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("Certo")
            .set_description(t!("Non riesco ad aprire la finestra: {e}", "Could not open the window: {e}"))
            .show();
        std::process::exit(1);
    }
}
