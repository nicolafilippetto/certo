//! "Crea": richieste (CSR) e certificati autofirmati, con una chiave nuova o già caricata.

use super::export::password_row;
use super::theme::*;
use super::{App, Event, Tab};
use certo::analyze::{Fp, Level};
use certo::info;
use certo::load::{Found, Object};
use certo::request::{self, Created, Form, KeyKind, MIN_PASSWORD, Output, key_fingerprint};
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

pub struct State {
    form: Form,
    self_signed: bool,
    days: u32,
    /// Usa questa chiave già caricata invece di crearne una.
    key: Option<Fp>,
    company: bool,
    password: Zeroizing<String>,
    repeat: Zeroizing<String>,
    show: bool,
    working: bool,
    result: Option<Result<Box<Created>, String>>,
    reminder_error: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        State {
            form: Default::default(),
            self_signed: false,
            days: 365,
            key: None,
            company: false,
            password: Default::default(),
            repeat: Default::default(),
            show: false,
            working: false,
            result: None,
            reminder_error: None,
        }
    }
}

impl State {
    pub fn use_key(&mut self, id: Fp) {
        *self = State { key: Some(id), ..Default::default() };
    }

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
        let mut open = false;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            if let Some(Ok(c)) = &self.request.result {
                let c = c.clone();
                card(ui, |ui| done(ui, &c, self.request.reminder_error.as_deref(), &mut again, &mut close, &mut open));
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
        if open && let Some(Ok(c)) = self.request.result.take() {
            self.open_created(c);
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
        let keys: Vec<(Fp, String, Option<String>)> = self
            .ws
            .items
            .iter()
            .filter_map(|i| match &i.object {
                Object::Key(k) => Some((i.id, format!("{} ({})", i.source, info::key_algo(k).name), request::unusable(k))),
                _ => None,
            })
            .collect();
        let st = &mut self.request;
        if st.key.is_some_and(|id| !keys.iter().any(|k| k.0 == id)) {
            st.key = None; // tolta dall'elenco nel frattempo
        }
        ui.add_enabled_ui(!st.working, |ui| {
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    label(ui, &t!("Cosa ti serve?", "What do you need?"));
                    ui.radio_value(&mut st.self_signed, false, t!("Richiesta per una CA (CSR)", "Request for a CA (CSR)"));
                    ui.add_space(12.0);
                    ui.radio_value(&mut st.self_signed, true, t!("Certificato autofirmato", "Self-signed certificate"));
                });
                note(ui, if st.self_signed {
                    t!("Per prove e uso interno: i PC lo accettano solo se lo installi.", "For tests and internal use: PCs only accept it if you install it.")
                } else {
                    t!("Per i siti pubblici: la CA la firma e ti manda il certificato.", "For public sites: the CA signs it and sends you the certificate.")
                });
            });
            card(ui, |ui| {
                field(ui, &t!("Nome del sito o server", "Site or server name"), &mut st.form.name, &t!("www.esempio.it", "www.example.com"), 380.0);
                ui.horizontal_top(|ui| {
                    label(ui, &t!("Altri nomi", "Other names"));
                    let hint = t!("esempio.it\nmail.esempio.it", "example.com\nmail.example.com");
                    ui.add(egui::TextEdit::multiline(&mut st.form.others).hint_text(hint).desired_rows(2).desired_width(380.0));
                });
                note(ui, t!("Facoltativi, uno per riga. Anche indirizzi IP o *.esempio.it.", "Optional, one per line. IP addresses or *.example.com work too."));
                ui.horizontal(|ui| {
                    label(ui, &t!("Validità", "Validity"));
                    // Per le CSR la durata non si può scegliere: la riga resta, spenta.
                    ui.add_enabled_ui(st.self_signed, |ui| {
                        let years = |d: u32| if d == 365 { t!("1 anno", "1 year") } else { t!("{0} anni", "{0} years", d / 365) };
                        let shown = if st.self_signed { years(st.days) } else { t!("La decide la CA", "Set by the CA") };
                        egui::ComboBox::from_id_salt("days").selected_text(shown).width(140.0).show_ui(ui, |ui| {
                            for d in [365, 730, 1825, 3650] {
                                ui.selectable_value(&mut st.days, d, years(d));
                            }
                        });
                    });
                    if st.self_signed && st.days > 825 {
                        ui.add(egui::Label::new(small(t!("iPhone e Mac non accettano più di 825 giorni.", "iPhones and Macs do not accept more than 825 days."))).truncate());
                    }
                });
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
                let chosen = keys.iter().find(|k| Some(k.0) == st.key);
                ui.horizontal(|ui| {
                    label(ui, &t!("Chiave privata", "Private key"));
                    let new = |k: KeyKind| t!("Nuova: {0}", "New: {0}", k.title());
                    let shown = chosen.map_or_else(|| new(st.form.kind), |k| t!("Usa {0}", "Use {0}", k.1));
                    egui::ComboBox::from_id_salt("kind").selected_text(shown).width(380.0).truncate().show_ui(ui, |ui| {
                        for (id, name, _) in &keys {
                            if ui.selectable_label(st.key == Some(*id), t!("Usa {name}", "Use {name}")).clicked() {
                                st.key = Some(*id);
                            }
                        }
                        for k in KeyKind::ALL {
                            if ui.selectable_label(st.key.is_none() && st.form.kind == k, new(k)).clicked() {
                                st.key = None;
                                st.form.kind = k;
                            }
                        }
                    });
                });
                note(ui, match chosen {
                    Some(_) => t!("È la chiave che hai già caricato: Certo non la modifica e non la riscrive.", "The key you already loaded: Certo does not change or rewrite it."),
                    None => st.form.kind.hint(),
                });
                let new_key = chosen.is_none();
                let help = if new_key {
                    t!("Conservala: senza, la chiave è inutilizzabile. Certo non la salva.", "Keep it safe: without it the key is useless. Certo does not save it.")
                } else {
                    t!("Non serve: la chiave esiste già.", "Not needed: the key already exists.")
                };
                password_row(ui, new_key, &mut st.password, &mut st.show, &help);
                ui.add_enabled_ui(new_key && !st.show, |ui| {
                    ui.horizontal(|ui| {
                        label(ui, &t!("Ripeti la password", "Repeat the password"));
                        ui.add(egui::TextEdit::singleline(&mut *st.repeat).password(true).desired_width(220.0));
                    });
                });
                let remember = new_key && !st.self_signed;
                let mut off = false;
                let value = if remember { &mut self.settings.remember_requests } else { &mut off };
                ui.add_enabled(remember, egui::Checkbox::new(value, t!("Ricordami questa richiesta", "Remember this request"))).on_hover_text(t!(
                    "Salva in certo.json, accanto all'app, solo nome, data e posizione della chiave. Mai la chiave o la password.",
                    "Saves only the name, date and key location in certo.json, next to the app. Never the key or the password."
                ));
                ui.separator();
                let problem = chosen.and_then(|k| k.2.clone()).or_else(|| problem(st, new_key));
                ui.horizontal(|ui| {
                    let text = t!("Crea e salva in una cartella…", "Create and save to a folder…");
                    *start = primary(ui, problem.is_none() && !st.working, text).clicked();
                    *close = ui.button(t!("Annulla", "Cancel")).clicked();
                    if st.working {
                        ui.spinner();
                    } else if let Some(p) = problem {
                        ui.add(egui::Label::new(weak(p)).truncate());
                    }
                });
                if let Some(Err(e)) = &st.result {
                    ui.colored_label(level_color(ui, Level::Error), t!("Non riuscito: {e}", "Failed: {e}"));
                }
            });
        });
    }

    fn start_request(&mut self, ctx: &egui::Context) {
        let title = t!("Dove salvo i file?", "Where should the files go?");
        let Some(dir) = self.dialog().set_title(title).pick_folder() else { return };
        self.folder = Some(dir.clone());
        let st = &mut self.request;
        st.working = true;
        st.result = None;
        let mut form = st.form.clone();
        if !st.company {
            form = Form { name: form.name, others: form.others, kind: form.kind, ..Default::default() };
        }
        let output = if st.self_signed { Output::SelfSigned { days: st.days } } else { Output::Request };
        let password = st.password.clone();
        let key = self.ws.items.iter().find_map(|i| match &i.object {
            Object::Key(k) if Some(i.id) == self.request.key => Some(k.clone()),
            _ => None,
        });
        self.spawn(ctx, move |tx| {
            let _ = tx.send(Event::Request(request::create(&form, output, key, &password, &dir).map(Box::new)));
        });
    }

    pub(super) fn request_done(&mut self, r: Result<Box<Created>, String>) {
        self.request.working = false;
        if let Ok(c) = &r {
            self.request.password = Default::default();
            self.request.repeat = Default::default();
            if let (true, None, Some(key)) = (self.settings.remember_requests, &c.cert, &c.key_path) {
                self.settings.requests.push(Reminder {
                    name: c.name.clone(),
                    created: info::now(),
                    key: key.clone(),
                    fingerprint: c.fingerprint.clone(),
                });
                self.request.reminder_error = self.save_settings().err();
            }
        }
        self.request.result = Some(r);
    }

    /// Porta il certificato autofirmato appena creato, con la sua chiave, in "Esporta".
    fn open_created(&mut self, c: Box<Created>) {
        let Some(cert) = c.cert else { return };
        let file = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let id = info::fingerprint(&cert);
        self.ws.add(&file(&c.path), vec![Found { object: Object::Cert(cert), alias: None }]);
        if let Some(p) = &c.key_path {
            self.ws.add(&file(p), vec![Found { object: Object::Key(c.key), alias: None }]);
        }
        self.request = Default::default();
        self.refresh();
        self.identity = self.report.identities.iter().position(|i| info::fingerprint(&i.cert) == id).unwrap_or(0);
        self.tab = Tab::Export;
    }

    pub(super) fn forget_request(&mut self, fingerprint: &str) {
        self.settings.requests.retain(|r| r.fingerprint != fingerprint);
        if let Err(e) = self.save_settings() {
            self.say(Level::Warning, t!("Impostazioni non salvate: {e}", "Settings not saved: {e}"));
        }
    }
}

/// Cosa manca per poter creare i file.
fn problem(st: &State, new_key: bool) -> Option<String> {
    let checked = if st.company { st.form.check() } else { st.form.names() };
    if let Err(e) = checked {
        return Some(e);
    }
    if !new_key {
        return None;
    }
    if st.password.chars().count() < MIN_PASSWORD {
        return Some(t!("Scegli una password di almeno {MIN_PASSWORD} caratteri.", "Choose a password of at least {MIN_PASSWORD} characters."));
    }
    (!st.show && st.password != st.repeat).then(|| t!("Le due password non coincidono.", "The two passwords do not match."))
}

fn field(ui: &mut Ui, name: &str, value: &mut String, hint: &str, width: f32) {
    ui.horizontal(|ui| {
        label(ui, name);
        ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(width));
    });
}

fn done(ui: &mut Ui, c: &Created, reminder_error: Option<&str>, again: &mut bool, close: &mut bool, open: &mut bool) {
    let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let file = name(&c.path);
    let self_signed = c.cert.is_some();
    ui.horizontal(|ui| {
        status_icon(ui, Level::Ok, 28.0);
        ui.label(strong(if self_signed {
            t!("Certificato autofirmato pronto per «{0}»", "Self-signed certificate ready for “{0}”", c.name)
        } else {
            t!("Richiesta pronta per «{0}»", "Request ready for “{0}”", c.name)
        }, 19.0));
    });
    let dir = c.path.parent().unwrap_or(Path::new("")).display();
    ui.label(weak(t!("File salvati in {dir}", "Files saved in {dir}")));
    ui.add_space(4.0);
    let key = c.key_path.as_deref().map(name);
    let mut steps = Vec::new();
    if self_signed {
        steps.push(t!("Premi «Esporta» e scegli il formato per il tuo server: PFX, Nginx e altri.", "Press “Export” and choose the format for your server: PFX, Nginx and more."));
        steps.push(t!(
            "Sui PC che si collegano installa «{file}» fra le «Autorità di certificazione radice attendibili»: così spariscono gli avvisi.",
            "On connecting PCs, install “{file}” under “Trusted Root Certification Authorities” to remove the warnings."
        ));
        if let Some(key) = key {
            steps.push(t!("Conserva «{key}» e la password. La chiave non va installata sui PC né data ad altri.", "Keep “{key}” and the password. Do not install the key on PCs or give it to anyone."));
        }
    } else {
        steps.push(t!("Manda «{file}» alla tua CA, oppure incolla il testo nel suo sito.", "Send “{file}” to your CA, or paste the text into its website."));
        steps.push(match key {
            Some(key) => t!("Conserva «{key}» e la password. La chiave non va data a nessuno, nemmeno alla CA.", "Keep “{key}” and the password. Never give the key to anyone, not even the CA."),
            None => t!("Conserva la chiave che hai usato. Non va data a nessuno, nemmeno alla CA.", "Keep the key you used. Never give it to anyone, not even the CA."),
        });
        steps.push(t!("Quando arriva il certificato, trascinalo qui insieme alla chiave: Certo crea il PFX.", "When the certificate arrives, drop it here with the key: Certo creates the PFX."));
    }
    for (n, s) in steps.iter().enumerate() {
        ui.label(format!("{}.  {s}", n + 1));
    }
    if let Some(e) = reminder_error {
        ui.colored_label(level_color(ui, Level::Warning), t!("Promemoria non salvato: {e}", "Reminder not saved: {e}"));
    }
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        if self_signed {
            *open = primary(ui, true, t!("Esporta…", "Export…")).clicked();
        } else if primary(ui, true, t!("Copia il testo della richiesta", "Copy the request text")).clicked() {
            ui.ctx().copy_text(c.pem.clone());
        }
        if cfg!(windows) && ui.button(t!("Apri cartella", "Open folder")).clicked() {
            show_in_folder(&c.path);
        }
        *again = ui.button(t!("Creane un altro", "Create another")).clicked();
        *close = ui.button(t!("Chiudi", "Close")).clicked();
    });
}
