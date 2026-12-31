//! Scheda "Esporta": scegli dove va usato, Certo prepara i file.

use super::{App, Tab};
use super::theme::*;
use certo::analyze::{Fp, Level};
use certo::export::{self, Input, OutFile, Preset};
use certo::info;
use certo::load::Object;
use certo::request::{KeyFormat, convert_key};
use eframe::egui::{self, Ui};
use openssl::pkey::{PKey, Private};
use std::path::PathBuf;
use zeroize::Zeroizing;

pub struct State {
    preset: Preset,
    /// Per una chiave senza certificato.
    format: KeyFormat,
    lone: Option<Fp>,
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
            format: KeyFormat::default(),
            lone: None,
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
    fn set_files(&mut self, files: Result<Vec<OutFile>, String>) {
        self.files = Some(files);
        self.done = None;
        self.overwrite = None;
    }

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
        // Ogni comando resta al suo posto: ciò che non serve si disattiva, non sparisce.
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            card(ui, |ui| {
                let title = &id.title;
                ui.label(strong(t!("Dove devi usare «{title}»?", "Where will you use “{title}”?"), 15.5));
                ui.spacing_mut().item_spacing.y = 2.0;
                for p in Preset::ALL {
                    let missing = (p.needs_key() && key.is_none())
                        .then(|| t!("Serve la chiave privata di questo certificato.", "It needs this certificate's private key."));
                    changed |= choice(ui, &mut st.preset, p, p.title(), p.hint(), missing);
                }
            });
            card(ui, |ui| {
                let writes_key = st.preset.writes_key() && key.is_some();
                let note = if !writes_key {
                    t!("Qui non serve: i file non contengono la chiave.", "Not needed here: the files do not contain the key.")
                } else if st.preset.is_pfx() {
                    t!("Obbligatoria per i PFX.", "Required for PFX files.")
                } else {
                    t!("Facoltativa: se la lasci vuota, la chiave non è protetta.", "Optional: if left empty, the key is not protected.")
                };
                changed |= password_row(ui, writes_key, &mut st.password, &mut st.show, &note);
                let traditional = writes_key && !st.preset.is_pfx() && st.preset != Preset::SeparateDer && key.is_some_and(export::supports_traditional);
                changed |= option(ui, traditional, &mut st.traditional, t!("Chiave in formato tradizionale (BEGIN RSA/EC PRIVATE KEY)", "Traditional key format (BEGIN RSA/EC PRIVATE KEY)"))
                    .on_hover_text(t!("Lo chiedono alcuni firewall e apparati più vecchi.", "Required by some older firewalls and appliances."))
                    .changed();
                changed |= option(ui, st.preset != Preset::Key, &mut st.include_root, t!("Includi anche la root", "Include the root too"))
                    .on_hover_text(t!("Di solito non serve: chi si collega ce l'ha già.", "Usually not needed: clients already have it."))
                    .changed();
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
                    st.set_files(export::build(st.preset, &input));
                }
                ui.separator();
                save = save_row(ui, st);
                file_rows(ui, st);
                if id.chain.len() == 1 && matches!(id.trust, certo::analyze::Trust::Missing { .. }) && st.preset != Preset::Key {
                    ui.colored_label(level_color(ui, Level::Warning), t!("Attenzione: manca l'intermedio. Aggiungilo o usa prima «Controlla online».", "Warning: the intermediate is missing. Add it or use “Check online” first."));
                }
            });
        });
        if save {
            self.save_files();
        }
    }

    fn save_files(&mut self) {
        let Some(Ok(files)) = &self.export.files else { return };
        let Some(dir) = self.dialog().set_title(t!("Dove salvo i file?", "Where should the files go?")).pick_folder() else { return };
        self.folder = Some(dir.clone());
        let existing: Vec<String> = files.iter().filter(|f| dir.join(&f.name).exists()).map(|f| f.name.clone()).collect();
        if existing.is_empty() {
            self.export.done = Some(write_all(&dir, files).map(|_| dir));
        } else {
            self.export.done = None;
            self.export.overwrite = Some((dir, existing));
        }
    }

    /// Solo una chiave (con o senza CSR): si può convertire o usare per una nuova richiesta.
    fn export_lone_key(&mut self, ui: &mut Ui) {
        let mut keys = self.ws.items.iter().filter_map(|i| match &i.object {
            Object::Key(k) => Some((i, k)),
            _ => None,
        });
        // Con più chiavi vale quella scelta nell'elenco.
        let found = keys.clone().find(|(i, _)| Some(i.id) == self.selected).or_else(|| keys.next());
        let Some((item, key)) = found else {
            card(ui, |ui| ui.label(t!("Aggiungi un certificato o una chiave per esportarli.", "Add a certificate or a key to export them.")));
            return;
        };
        let st = &mut self.export;
        let mut changed = st.files.is_none() || st.lone != Some(item.id);
        st.lone = Some(item.id);
        let mut save = false;
        let mut request = false;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            card(ui, |ui| {
                ui.label(strong(t!("In che formato vuoi la chiave?", "Which format do you want the key in?"), 15.5));
                ui.label(weak(format!("{} · {}", item.source, info::key_algo(key).name)));
                ui.spacing_mut().item_spacing.y = 2.0;
                for f in KeyFormat::ALL {
                    let missing = (f == KeyFormat::Traditional && !export::supports_traditional(key))
                        .then(|| t!("Esiste solo per chiavi RSA ed ECC.", "It only exists for RSA and ECC keys."));
                    changed |= choice(ui, &mut st.format, f, f.title(), f.hint(), missing);
                }
            });
            card(ui, |ui| {
                let secret = st.format != KeyFormat::Public;
                let note = if secret {
                    t!("Facoltativa: se la lasci vuota, la chiave non è protetta.", "Optional: if left empty, the key is not protected.")
                } else {
                    t!("Qui non serve: i file non contengono la chiave.", "Not needed here: the files do not contain the key.")
                };
                changed |= password_row(ui, secret, &mut st.password, &mut st.show, &note);
                if changed {
                    let stem = std::path::Path::new(&item.source).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    st.set_files(convert_key(key, st.format, &st.password, &stem).map(|f| vec![f]));
                }
                ui.separator();
                save = save_row(ui, st);
                file_rows(ui, st);
            });
            card(ui, |ui| {
                ui.label(strong(t!("Ti serve un certificato per questa chiave?", "Need a certificate for this key?"), 15.5));
                request = ui.button(t!("Crea una richiesta (CSR) o un autofirmato…", "Create a request (CSR) or a self-signed one…")).clicked();
            });
        });
        if request {
            let id = item.id;
            self.request.use_key(id);
            self.tab = Tab::Request;
        }
        if save {
            self.save_files();
        }
    }
}

/// Una scelta per riga, con la spiegazione sempre visibile accanto.
fn choice<T: PartialEq>(ui: &mut Ui, value: &mut T, this: T, title: String, hint: String, unavailable: Option<String>) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        let r = ui
            .allocate_ui_with_layout(egui::vec2(220.0, 28.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.set_width(220.0);
                ui.add_enabled_ui(unavailable.is_none(), |ui| ui.radio_value(value, this, title)).inner
            })
            .inner;
        changed = r.changed();
        ui.add(egui::Label::new(small(unavailable.unwrap_or(hint))).truncate());
    });
    changed
}

fn option(ui: &mut Ui, enabled: bool, value: &mut bool, text: String) -> egui::Response {
    // Se non è disponibile appare spenta, ma la preferenza resta.
    let mut off = false;
    ui.add_enabled(enabled, egui::Checkbox::new(if enabled { value } else { &mut off }, text))
}

pub fn password_row(ui: &mut Ui, enabled: bool, password: &mut Zeroizing<String>, show: &mut bool, note: &str) -> bool {
    let mut changed = false;
    ui.add_enabled_ui(enabled, |ui| {
        ui.horizontal(|ui| {
            label(ui, "Password");
            changed |= ui.add(egui::TextEdit::singleline(&mut **password).password(!*show).desired_width(220.0)).changed();
            if ui.button(t!("Genera", "Generate")).clicked() {
                **password = random_password();
                *show = true;
                changed = true;
            }
            if ui.add_enabled(!password.is_empty(), egui::Button::new(t!("Copia", "Copy"))).clicked() {
                ui.ctx().copy_text(password.to_string());
            }
            ui.checkbox(show, t!("Mostra", "Show"));
        });
    });
    super::theme::note(ui, note);
    changed
}

/// Il pulsante per salvare e, sulla stessa riga, com'è andata.
fn save_row(ui: &mut Ui, st: &mut State) -> bool {
    let mut save = false;
    ui.horizontal(|ui| {
        let ready = matches!(st.files, Some(Ok(_)));
        save = primary(ui, ready, t!("Salva in una cartella…", "Save to a folder…")).clicked();
        match (&st.files, &st.done) {
            (Some(Err(e)), _) => {
                ui.label(weak(e));
            }
            (_, Some(Ok(dir))) => {
                status_icon(ui, Level::Ok, 16.0);
                if cfg!(windows) && ui.button(t!("Apri cartella", "Open folder")).clicked() {
                    let _ = std::process::Command::new("explorer").arg(dir).spawn();
                }
                let d = dir.display();
                ui.add(egui::Label::new(t!("Salvato in {d}", "Saved to {d}")).truncate());
            }
            (_, Some(Err(e))) => {
                status_icon(ui, Level::Error, 16.0);
                ui.add(egui::Label::new(t!("Salvataggio non riuscito: {e}", "Could not save: {e}")).truncate());
            }
            _ => {}
        }
    });
    overwrite(ui, st);
    save
}

fn file_rows(ui: &mut Ui, st: &State) {
    let Some(Ok(files)) = &st.files else { return };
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
}

fn overwrite(ui: &mut Ui, st: &mut State) {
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
}
