//! "Nuova richiesta": crea CSR e chiave cifrata, con promemoria facoltativo.

use super::export::random_password;
use super::theme::*;
use super::{App, Event, Tab};
use certo::analyze::Level;
use certo::info;
use certo::request::{self, Created, Form, KeyKind, MIN_PASSWORD, key_fingerprint};
use eframe::egui::{self, Ui};
use openssl::x509::X509Ref;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Nessun segreto: solo dove si trova la chiave e come riconoscere il certificato.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct Reminder {
    pub name: String,
    pub created: i64,
    key: PathBuf,
    pub fingerprint: String,
}

impl Reminder {
    pub fn matches(&self, cert: &X509Ref) -> bool {
        key_fingerprint(&info::cert_spki(cert)) == self.fingerprint
    }

    /// Su una chiavetta la lettera dell'unità cambia: si prova anche quella dell'app.
    pub fn key_path(&self) -> PathBuf {
        let moved = || {
            let exe = std::env::current_exe().ok()?;
            let mut p = PathBuf::from(exe.components().next()?.as_os_str());
            p.extend(self.key.components().skip(1));
            p.exists().then_some(p)
        };
        if self.key.exists() { self.key.clone() } else { moved().unwrap_or_else(|| self.key.clone()) }
    }
}

#[derive(Default)]
pub struct State {
    form: Form,
    company: bool,
    password: Zeroizing<String>,
    repeat: Zeroizing<String>,
    show: bool,
    working: bool,
    result: Option<Result<Created, String>>,
    reminder_error: Option<String>,
}

impl State {
    pub fn prefill(&mut self, form: Form) {
        let company = !form.organization.is_empty();
        *self = State { form, company, ..Default::default() };
    }
}

pub fn show_in_folder(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // explorer vuole le virgolette solo attorno al percorso.
        let _ = std::process::Command::new("explorer").raw_arg(format!("/select,\"{}\"", path.display())).spawn();
    }
    #[cfg(not(windows))]
    let _ = path;
}

impl App {
    pub(super) fn request_tab(&mut self, ui: &mut Ui) {
        let mut start = false;
        let mut close = false;
        let mut again = false;
        let mut forget = None;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            if let Some(Ok(c)) = &self.request.result {
                let c = c.clone();
                card(ui, |ui| done(ui, &c, self.request.reminder_error.as_deref(), &mut again, &mut close));
            } else {
                self.form(ui, &mut start, &mut close);
            }
            if !self.settings.requests.is_empty() {
                card(ui, |ui| {
                    ui.label(strong(t!("Richieste in attesa del certificato", "Requests waiting for a certificate"), 15.5));
                    for r in &self.settings.requests {
                        ui.horizontal(|ui| {
                            ui.label(&r.name);
                            ui.label(small(info::format_unix(r.created)));
                            let path = r.key_path();
                            if !path.exists() {
                                let c = level_color(ui, Level::Warning);
                                chip(ui, &t!("chiave non trovata", "key not found"), c);
                            }
                            let shown = path.display().to_string();
                            if cfg!(windows) && path.exists() && ui.small_button(t!("Mostra la chiave", "Show the key")).on_hover_text(&shown).clicked() {
                                show_in_folder(&path);
                            }
                            if ui
                                .small_button(t!("Dimentica", "Forget"))
                                .on_hover_text(t!("Toglie solo il promemoria: i file restano.", "Only removes the reminder: the files stay."))
                                .clicked()
                            {
                                forget = Some(r.fingerprint.clone());
                            }
                        });
                    }
                    ui.label(small(t!("Quando arriva il certificato, trascinalo qui: Certo lo riconosce.", "When the certificate arrives, drop it here: Certo recognizes it.")));
                });
            }
        });
        if start {
            self.start_request(ui.ctx());
        }
        if again || close {
            self.request = Default::default();
        }
        if close {
            self.tab = Tab::Verdict;
        }
        if let Some(fp) = forget {
            self.forget_request(&fp);
        }
    }

    fn form(&mut self, ui: &mut Ui, start: &mut bool, close: &mut bool) {
        let st = &mut self.request;
        ui.add_enabled_ui(!st.working, |ui| {
            card(ui, |ui| {
                ui.label(strong(t!("Per quale sito o server?", "For which site or server?"), 15.5));
                field(ui, &t!("Nome principale", "Main name"), &mut st.form.name, &t!("www.esempio.it", "www.example.com"), 380.0);
                ui.horizontal_top(|ui| {
                    label(ui, &t!("Altri nomi", "Other names"));
                    let hint = t!("esempio.it\nmail.esempio.it", "example.com\nmail.example.com");
                    ui.add(egui::TextEdit::multiline(&mut st.form.others).hint_text(hint).desired_rows(3).desired_width(380.0));
                });
                ui.label(small(t!(
                    "Uno per riga: anche indirizzi IP, oppure *.esempio.it per tutti i sottodomini. Facoltativi.",
                    "One per line: IP addresses are fine too, or *.example.com for all subdomains. Optional."
                )));
                ui.checkbox(&mut st.company, t!("Aggiungi i dati dell'azienda", "Add company details"))
                    .on_hover_text(t!("Servono solo se la CA li chiede: per i certificati comuni non occorrono.", "Only if the CA asks for them: ordinary certificates do not need them."));
                if st.company {
                    let f = &mut st.form;
                    field(ui, &t!("Azienda", "Company"), &mut f.organization, &t!("Esempio Srl", "Example Ltd"), 380.0);
                    field(ui, &t!("Reparto", "Department"), &mut f.unit, "", 380.0);
                    field(ui, &t!("Città", "City"), &mut f.city, "", 380.0);
                    field(ui, &t!("Provincia", "State or province"), &mut f.state, "", 380.0);
                    field(ui, &t!("Nazione (2 lettere)", "Country (2 letters)"), &mut f.country, &t!("IT", "US"), 60.0);
                }
            });
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    label(ui, &t!("Tipo di chiave", "Key type"));
                    egui::ComboBox::from_id_salt("kind").selected_text(st.form.kind.title()).width(260.0).show_ui(ui, |ui| {
                        for k in KeyKind::ALL {
                            ui.selectable_value(&mut st.form.kind, k, k.title());
                        }
                    });
                });
                ui.label(small(st.form.kind.hint()));
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    label(ui, &t!("Password della chiave", "Key password"));
                    ui.add(egui::TextEdit::singleline(&mut *st.password).password(!st.show).desired_width(220.0));
                    if ui.button(t!("Genera", "Generate")).clicked() {
                        *st.password = random_password();
                        st.show = true;
                    }
                    if !st.password.is_empty() && ui.button(t!("Copia", "Copy")).clicked() {
                        ui.ctx().copy_text(st.password.to_string());
                    }
                    ui.checkbox(&mut st.show, t!("Mostra", "Show"));
                });
                if !st.show {
                    ui.horizontal(|ui| {
                        label(ui, &t!("Ripeti la password", "Repeat the password"));
                        ui.add(egui::TextEdit::singleline(&mut *st.repeat).password(true).desired_width(220.0));
                    });
                }
                ui.label(small(t!(
                    "Conservala: senza, la chiave e il certificato sono inutilizzabili. Certo non la salva.",
                    "Keep it safe: without it, the key and the certificate are useless. Certo does not save it."
                )));
                ui.checkbox(&mut self.settings.remember_requests, t!("Ricordami questa richiesta", "Remember this request")).on_hover_text(t!(
                    "Salva in certo.json, accanto all'app, solo nome, data e posizione della chiave. Mai la chiave o la password.",
                    "Saves only the name, date and key location in certo.json, next to the app. Never the key or the password."
                ));
                ui.separator();
                let problem = problem(st);
                ui.horizontal(|ui| {
                    let text = t!("Crea e salva in una cartella…", "Create and save to a folder…");
                    *start = primary(ui, problem.is_none() && !st.working, text).clicked();
                    *close = ui.button(t!("Annulla", "Cancel")).clicked();
                    if st.working {
                        ui.spinner();
                    }
                });
                if let Some(p) = problem {
                    ui.label(weak(p));
                } else if let Some(Err(e)) = &st.result {
                    ui.colored_label(level_color(ui, Level::Error), t!("Non riuscito: {e}", "Failed: {e}"));
                }
            });
        });
    }

    fn start_request(&mut self, ctx: &egui::Context) {
        let title = t!("Dove salvo la richiesta e la chiave?", "Where should the request and the key go?");
        let Some(dir) = rfd::FileDialog::new().set_title(title).pick_folder() else { return };
        self.request.working = true;
        self.request.result = None;
        let mut form = self.request.form.clone();
        if !self.request.company {
            form = Form { name: form.name, others: form.others, kind: form.kind, ..Default::default() };
        }
        let password = self.request.password.clone();
        self.spawn(ctx, move |tx| {
            let _ = tx.send(Event::Request(request::create(&form, &password, &dir)));
        });
    }

    pub(super) fn request_done(&mut self, r: Result<Created, String>) {
        self.request.working = false;
        if let Ok(c) = &r {
            self.request.password = Default::default();
            self.request.repeat = Default::default();
            if self.settings.remember_requests {
                self.settings.requests.push(Reminder {
                    name: c.name.clone(),
                    created: info::now(),
                    key: c.key_path.clone(),
                    fingerprint: c.fingerprint.clone(),
                });
                self.request.reminder_error = self.save_settings().err();
            }
        }
        self.request.result = Some(r);
    }

    pub(super) fn forget_request(&mut self, fingerprint: &str) {
        self.settings.requests.retain(|r| r.fingerprint != fingerprint);
        if let Err(e) = self.save_settings() {
            self.say(Level::Warning, t!("Impostazioni non salvate: {e}", "Settings not saved: {e}"));
        }
    }
}

/// Cosa manca per poter creare la richiesta.
fn problem(st: &State) -> Option<String> {
    let checked = if st.company { st.form.check() } else { st.form.names() };
    if let Err(e) = checked {
        return Some(e);
    }
    if st.password.chars().count() < MIN_PASSWORD {
        return Some(t!("Scegli una password di almeno {MIN_PASSWORD} caratteri.", "Choose a password of at least {MIN_PASSWORD} characters."));
    }
    (!st.show && st.password != st.repeat).then(|| t!("Le due password non coincidono.", "The two passwords do not match."))
}

fn label(ui: &mut Ui, text: &str) {
    ui.allocate_ui_with_layout(egui::vec2(160.0, 24.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.set_width(160.0);
        ui.label(weak(text));
    });
}

fn field(ui: &mut Ui, name: &str, value: &mut String, hint: &str, width: f32) {
    ui.horizontal(|ui| {
        label(ui, name);
        ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(width));
    });
}

fn done(ui: &mut Ui, c: &Created, reminder_error: Option<&str>, again: &mut bool, close: &mut bool) {
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let (csr, key) = (name(&c.csr_path), name(&c.key_path));
    ui.horizontal(|ui| {
        status_icon(ui, Level::Ok, 28.0);
        ui.label(strong(t!("Richiesta pronta per «{0}»", "Request ready for “{0}”", c.name), 19.0));
    });
    let dir = c.csr_path.parent().unwrap_or(Path::new("")).display();
    ui.label(weak(t!("Salvata in {dir}", "Saved in {dir}")));
    ui.add_space(4.0);
    ui.label(t!("1.  Manda «{csr}» alla tua CA, oppure incolla il testo nel suo sito.", "1.  Send “{csr}” to your CA, or paste the text into its website."));
    ui.label(t!("2.  Conserva «{key}» e la password. La chiave non va data a nessuno, nemmeno alla CA.", "2.  Keep “{key}” and the password. Never give the key to anyone, not even the CA."));
    ui.label(t!("3.  Quando arriva il certificato, trascinalo qui insieme alla chiave: Certo crea il PFX.", "3.  When the certificate arrives, drop it here with the key: Certo creates the PFX."));
    if let Some(e) = reminder_error {
        ui.colored_label(level_color(ui, Level::Warning), t!("Promemoria non salvato: {e}", "Reminder not saved: {e}"));
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if primary(ui, true, t!("Copia il testo della richiesta", "Copy the request text")).clicked() {
            ui.ctx().copy_text(c.csr_pem.clone());
        }
        if cfg!(windows) && ui.button(t!("Apri cartella", "Open folder")).clicked() {
            show_in_folder(&c.csr_path);
        }
        *again = ui.button(t!("Creane un'altra", "Create another")).clicked();
        *close = ui.button(t!("Chiudi", "Close")).clicked();
    });
}
