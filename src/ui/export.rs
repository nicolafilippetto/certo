//! Scheda "Esporta": scegli dove va usato, Certo prepara i file.

use super::App;
use super::theme::*;
use certo::analyze::Level;
use certo::export::{self, Input, OutFile, Preset};
use certo::info;
use certo::load::Object;
use eframe::egui::{self, Ui};
use openssl::pkey::{PKey, Private};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub struct State {
    preset: Preset,
    include_root: bool,
    traditional: bool,
    password: Zeroizing<String>,
    show: bool,
    /// Risultato dell'ultima combinazione di opzioni.
    files: Option<Result<Vec<OutFile>, String>>,
    done: Option<Result<PathBuf, String>>,
    overwrite: Option<(PathBuf, Vec<String>)>,
}

impl Default for State {
    fn default() -> Self {
        State {
            preset: Preset::Pfx,
            include_root: false,
            traditional: false,
            password: Default::default(),
            show: false,
            files: None,
            done: None,
            overwrite: None,
        }
    }
}

impl State {
    pub fn invalidate(&mut self) {
        self.files = None;
        self.done = None;
        self.overwrite = None;
    }
}

pub fn random_password() -> String {
    // Senza caratteri ambigui (0/O, 1/l/I), 20 simboli da un alfabeto di 56: ~116 bit.
    const ALPHABET: &[u8] = b"abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = String::new();
    let mut buf = [0u8; 64];
    while out.len() < 20 {
        if openssl::rand::rand_bytes(&mut buf).is_err() {
            return String::new();
        }
        for b in buf {
            // Scarta i valori che renderebbero alcune lettere più probabili.
            let limit = 256 / ALPHABET.len() * ALPHABET.len();
            if (b as usize) < limit && out.len() < 20 {
                out.push(ALPHABET[b as usize % ALPHABET.len()] as char);
            }
        }
    }
    out
}

fn write_all(dir: &std::path::Path, files: &[OutFile]) -> Result<(), String> {
    for f in files {
        std::fs::write(dir.join(&f.name), &f.bytes).map_err(|e| format!("{}: {e}", f.name))?;
    }
    Ok(())
}

impl App {
    pub(super) fn export_tab(&mut self, ui: &mut Ui) {
        self.identity_picker(ui);
        let Some(id) = self.report.identities.get(self.identity) else {
            self.export_lone_key(ui);
            return;
        };
        let key: Option<&PKey<Private>> = self.ws.items.iter().find_map(|i| match &i.object {
            Object::Key(k) if Some(i.id) == id.key => Some(k),
            _ => None,
        });
        let st = &mut self.export;
        let mut changed = st.files.is_none();
        let mut save = false;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            card(ui, |ui| {
                let title = &id.title;
                ui.label(strong(t!("Dove devi usare «{title}»?", "Where will you use “{title}”?"), 15.5));
                for p in Preset::ALL {
                    let usable = !p.needs_key() || key.is_some();
                    ui.add_enabled_ui(usable, |ui| {
                        let r = ui.radio_value(&mut st.preset, p, p.title());
                        changed |= r.changed();
                        if !usable {
                            r.on_disabled_hover_text(t!("Serve la chiave privata di questo certificato.", "It needs this certificate's private key."));
                        }
                    });
                    if st.preset == p {
                        ui.horizontal(|ui| {
                            ui.add_space(24.0);
                            ui.add(egui::Label::new(small(p.hint())).wrap());
                        });
                    }
                }
            });
            card(ui, |ui| {
                let writes_key = st.preset.writes_key() && key.is_some();
                if writes_key {
                    ui.horizontal(|ui| {
                        ui.label(if st.preset.is_pfx() { t!("Password del PFX", "PFX password") } else { t!("Password della chiave (facoltativa)", "Key password (optional)") });
                        let e = egui::TextEdit::singleline(&mut *st.password).password(!st.show).desired_width(220.0);
                        changed |= ui.add(e).changed();
                        if ui.button(t!("Genera", "Generate")).clicked() {
                            *st.password = random_password();
                            st.show = true;
                            changed = true;
                        }
                        if !st.password.is_empty() && ui.button(t!("Copia", "Copy")).clicked() {
                            ui.ctx().copy_text(st.password.to_string());
                        }
                        ui.checkbox(&mut st.show, t!("Mostra", "Show"));
                    });
                    if !st.preset.is_pfx() && st.preset != Preset::SeparateDer && key.is_some_and(export::supports_traditional) {
                        changed |= ui
                            .checkbox(&mut st.traditional, t!("Chiave in formato tradizionale (BEGIN RSA/EC PRIVATE KEY)", "Traditional key format (BEGIN RSA/EC PRIVATE KEY)"))
                            .on_hover_text(t!("Lo chiedono alcuni firewall e apparati più vecchi.", "Required by some older firewalls and appliances."))
                            .changed();
                    }
                }
                if st.preset != Preset::Key {
                    changed |= ui
                        .checkbox(&mut st.include_root, t!("Includi anche la root", "Include the root too"))
                        .on_hover_text(t!("Di solito non serve: chi si collega ce l'ha già.", "Usually not needed: clients already have it."))
                        .changed();
                }
                if changed {
                    let issuers: Vec<_> = id.chain.iter().skip(1).map(|l| l.cert.clone()).collect();
                    let input = Input {
                        name: &id.title,
                        cert: &id.cert,
                        issuers: &issuers,
                        key,
                        include_root: st.include_root,
                        password: &st.password,
                        traditional_key: st.traditional,
                    };
                    st.files = Some(export::build(st.preset, &input));
                    st.done = None;
                    st.overwrite = None;
                }
                ui.separator();
                match st.files.as_ref().expect("appena calcolato") {
                    Err(e) => {
                        ui.label(weak(e));
                    }
                    Ok(files) => {
                        ui.label(small(t!("FILE CHE VERRANNO CREATI", "FILES TO BE CREATED")));
                        for f in files {
                            ui.horizontal(|ui| {
                                ui.label(&f.name);
                                ui.label(small(t!("{0} byte", "{0} bytes", f.bytes.len())));
                                if f.secret {
                                    let c = level_color(ui, Level::Warning);
                                    chip(ui, &t!("contiene la chiave privata", "contains the private key"), c);
                                }
                                if f.bytes.starts_with(b"-----") && ui.small_button(t!("Copia testo", "Copy text")).clicked() {
                                    ui.ctx().copy_text(String::from_utf8_lossy(&f.bytes).into_owned());
                                }
                            });
                        }
                        save = primary(ui, true, t!("Salva in una cartella…", "Save to a folder…")).clicked();
                    }
                }
                if id.chain.len() == 1 && matches!(id.trust, certo::analyze::Trust::Missing { .. }) && st.preset != Preset::Key {
                    ui.colored_label(level_color(ui, Level::Warning), t!("Attenzione: manca l'intermedio. Aggiungilo o usa prima «Controlla online».", "Warning: the intermediate is missing. Add it or use “Check online” first."));
                }
                outcome(ui, st);
            });
        });
        if save {
            self.save_files();
        }
    }

    fn save_files(&mut self) {
        let Some(Ok(files)) = &self.export.files else { return };
        let Some(dir) = rfd::FileDialog::new().set_title(t!("Dove salvo i file?", "Where should the files go?")).pick_folder() else { return };
        let existing: Vec<String> = files.iter().filter(|f| dir.join(&f.name).exists()).map(|f| f.name.clone()).collect();
        if existing.is_empty() {
            self.export.done = Some(write_all(&dir, files).map(|_| dir));
        } else {
            self.export.done = None;
            self.export.overwrite = Some((dir, existing));
        }
    }

    /// Solo una chiave (con o senza CSR): si può comunque convertire.
    fn export_lone_key(&mut self, ui: &mut Ui) {
        let key = self.ws.items.iter().find_map(|i| match &i.object {
            Object::Key(k) => Some(k),
            _ => None,
        });
        let st = &mut self.export;
        let Some(key) = key else {
            card(ui, |ui| ui.label(t!("Aggiungi un certificato o una chiave per esportarli.", "Add a certificate or a key to export them.")));
            return;
        };
        let mut save = false;
        card(ui, |ui| {
            ui.label(strong(t!("Converti la chiave privata", "Convert the private key"), 15.5));
            ui.label(weak(info::key_algo(key).name));
            let mut changed = st.files.is_none();
            ui.horizontal(|ui| {
                ui.label(t!("Password (facoltativa)", "Password (optional)"));
                changed |= ui.add(egui::TextEdit::singleline(&mut *st.password).password(!st.show).desired_width(220.0)).changed();
                ui.checkbox(&mut st.show, t!("Mostra", "Show"));
            });
            if export::supports_traditional(key) {
                changed |= ui.checkbox(&mut st.traditional, t!("Formato tradizionale (BEGIN RSA/EC PRIVATE KEY)", "Traditional format (BEGIN RSA/EC PRIVATE KEY)")).changed();
            }
            if changed {
                st.done = None;
                st.overwrite = None;
                st.files = Some(export::key_pem(key, &st.password, st.traditional).map(|bytes| {
                    vec![OutFile { name: t!("chiave.key", "private.key"), bytes, secret: true }]
                }));
            }
            save = primary(ui, matches!(st.files, Some(Ok(_))), t!("Salva in una cartella…", "Save to a folder…")).clicked();
            outcome(ui, st);
        });
        if save {
            self.save_files();
        }
    }
}

fn outcome(ui: &mut Ui, st: &mut State) {
    let mut answer = None;
    if let Some((_, names)) = &st.overwrite {
        let names = names.join(", ");
        ui.colored_label(level_color(ui, Level::Warning), t!("Esistono già: {names}. Li sostituisco?", "Already there: {names}. Replace them?"));
        ui.horizontal(|ui| {
            if ui.button(t!("Sostituisci", "Replace")).clicked() {
                answer = Some(true);
            }
            if ui.button(t!("Annulla", "Cancel")).clicked() {
                answer = Some(false);
            }
        });
    }
    if let Some(yes) = answer
        && let Some((dir, _)) = st.overwrite.take()
        && yes
        && let Some(Ok(files)) = &st.files
    {
        st.done = Some(write_all(&dir, files).map(|_| dir));
    }
    match &st.done {
        Some(Ok(dir)) => {
            ui.horizontal(|ui| {
                status_icon(ui, Level::Ok, 16.0);
                let d = dir.display();
                ui.label(t!("Salvato in {d}", "Saved to {d}"));
                #[cfg(windows)]
                if ui.small_button(t!("Apri cartella", "Open folder")).clicked() {
                    let _ = std::process::Command::new("explorer").arg(dir).spawn();
                }
            });
        }
        Some(Err(e)) => {
            ui.horizontal(|ui| {
                status_icon(ui, Level::Error, 16.0);
                ui.label(t!("Salvataggio non riuscito: {e}", "Could not save: {e}"));
            });
        }
        None => {}
    }
}
