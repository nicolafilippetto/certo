//! La bozza di una richiesta (CSR) o di un certificato autofirmato. Sta nell'elenco a
//! sinistra; una volta creata diventa un elemento come gli altri, da salvare con "Esporta".

use super::theme::*;
use super::{App, Event, Tab};
use certo::analyze::{Fp, Level};
use certo::info;
use certo::load::{Found, Object};
use certo::request::{self, Created, Form, KeyKind, Output, key_fingerprint};
use eframe::egui::{self, Ui};
use openssl::x509::X509Ref;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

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
    /// C'è una bozza nell'elenco.
    pub open: bool,
    /// Porta il cursore sul nome.
    pub focus: bool,
    form: Form,
    self_signed: bool,
    days: u32,
    /// Usa questa chiave già caricata invece di crearne una.
    key: Option<Fp>,
    company: bool,
    working: bool,
    error: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        State {
            open: false,
            focus: false,
            form: Default::default(),
            self_signed: false,
            days: 365,
            key: None,
            company: false,
            working: false,
            error: None,
        }
    }
}

impl State {
    pub fn use_key(&mut self, id: Fp) {
        *self = State { open: true, key: Some(id), ..Default::default() };
    }

    pub fn prefill(&mut self, form: Form) {
        let company = !form.organization.is_empty();
        *self = State { open: true, form, company, ..Default::default() };
    }

    /// Come appare nell'elenco: tipo e nome scritto finora.
    pub fn title(&self) -> (String, String) {
        let kind = if self.self_signed { t!("Autofirmato", "Self-signed") } else { t!("Richiesta (CSR)", "Request (CSR)") };
        let name = self.form.name.trim();
        (kind, if name.is_empty() { t!("Nuovo certificato", "New certificate") } else { name.to_string() })
    }
}

impl App {
    pub(super) fn request_tab(&mut self, ui: &mut Ui) {
        let mut start = false;
        let mut close = false;
        ui.label(strong(t!("Nuovo certificato", "New certificate"), 19.0));
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| self.form(ui, &mut start, &mut close));
        if start {
            self.start_request(ui.ctx());
        }
        if close {
            self.close_draft();
        }
    }

    pub(super) fn close_draft(&mut self) {
        self.request = Default::default();
        if self.tab == Tab::Request {
            self.tab = Tab::Verdict;
        }
    }

    /// Le richieste di cui l'utente ha voluto il promemoria.
    pub(super) fn reminders_dialog(&mut self, ctx: &egui::Context) {
        let mut forget = None;
        let m = egui::Modal::new(egui::Id::unique("reminders")).show(ctx, |ui| {
            ui.set_width(560.0);
            ui.label(strong(t!("Richieste in attesa del certificato", "Requests waiting for a certificate"), 18.0));
            egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                for r in &self.settings.requests {
                    let path = r.key_path();
                    ui.horizontal(|ui| {
                        ui.label(&r.name);
                        ui.label(small(info::format_unix(r.created)));
                        if !path.exists() {
                            let c = level_color(ui, Level::Warning);
                            chip(ui, &t!("chiave non trovata", "key not found"), c);
                        } else if ui.small_button(t!("Mostra la chiave", "Show the key")).on_hover_text(path.display().to_string()).clicked() {
                            super::desktop::show_in_folder(&path);
                        }
                        let hint = t!("Toglie solo il promemoria: i file restano.", "Only removes the reminder: the files stay.");
                        if ui.small_button(t!("Dimentica", "Forget")).on_hover_text(hint).clicked() {
                            forget = Some(r.fingerprint.clone());
                        }
                    });
                }
            });
            ui.label(small(t!("Quando arriva il certificato, trascinalo nella finestra: Certo lo riconosce.", "When the certificate arrives, drop it in the window: Certo recognizes it.")));
            ui.button(t!("Chiudi", "Close")).clicked()
        });
        if let Some(fp) = forget {
            self.forget_request(&fp);
        }
        if m.inner || m.should_close() || self.settings.requests.is_empty() {
            self.reminders = false;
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
                let name = field(ui, &t!("Nome del sito o server", "Site or server name"), &mut st.form.name, &t!("www.esempio.it", "www.example.com"), 380.0);
                if std::mem::take(&mut st.focus) {
                    name.request_focus();
                }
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
                ui.separator();
                let checked = if st.company { st.form.check() } else { st.form.names() };
                let problem = chosen.and_then(|k| k.2.clone()).or_else(|| checked.err());
                ui.horizontal(|ui| {
                    *start = primary(ui, problem.is_none() && !st.working, t!("Crea", "Create")).clicked();
                    *close = ui.button(t!("Annulla", "Cancel")).clicked();
                    if st.working {
                        ui.spinner();
                    } else {
                        let next = t!("Poi lo salvi da «Esporta».", "You will save it from “Export”.");
                        ui.add(egui::Label::new(weak(problem.unwrap_or(next))).truncate());
                    }
                });
                if let Some(e) = &st.error {
                    ui.colored_label(level_color(ui, Level::Error), t!("Non riuscito: {e}", "Failed: {e}"));
                }
            });
        });
    }

    fn start_request(&mut self, ctx: &egui::Context) {
        let st = &mut self.request;
        st.working = true;
        st.error = None;
        let mut form = st.form.clone();
        if !st.company {
            form = Form { name: form.name, others: form.others, kind: form.kind, ..Default::default() };
        }
        let output = if st.self_signed { Output::SelfSigned { days: st.days } } else { Output::Request };
        let key = self.ws.items.iter().find_map(|i| match &i.object {
            Object::Key(k) if Some(i.id) == self.request.key => Some(k.clone()),
            _ => None,
        });
        self.spawn(ctx, move |tx| {
            let _ = tx.send(Event::Request(request::create(&form, output, key).map(Box::new)));
        });
    }

    /// La bozza diventa un elemento dell'elenco, con la sua chiave.
    pub(super) fn request_done(&mut self, r: Result<Box<Created>, String>) {
        if !std::mem::take(&mut self.request.working) {
            return; // annullata nel frattempo
        }
        let c = match r {
            Ok(c) => *c,
            Err(e) => {
                self.request.error = Some(e);
                return;
            }
        };
        let id = c.object.id();
        let objects = [Some(c.object), c.key.map(Object::Key)];
        let source = t!("creato con Certo", "created with Certo");
        for object in objects.into_iter().flatten() {
            self.unsaved.push(object.id());
            self.ws.add(&source, vec![Found { object, alias: None }]);
        }
        self.request = Default::default();
        self.export = super::export::State::created();
        self.refresh();
        self.show(id);
        self.tab = Tab::Export;
    }

    /// Dopo il salvataggio, se l'utente l'ha chiesto: nessun segreto, solo dove sta la chiave.
    pub(super) fn remember_request(&mut self, name: String, key: PathBuf, fingerprint: String) {
        self.settings.requests.push(Reminder { name, created: info::now(), key, fingerprint });
        if let Err(e) = self.save_settings() {
            self.say(Level::Warning, t!("Promemoria non salvato: {e}", "Reminder not saved: {e}"));
        }
    }

    pub(super) fn forget_request(&mut self, fingerprint: &str) {
        self.settings.requests.retain(|r| r.fingerprint != fingerprint);
        if let Err(e) = self.save_settings() {
            self.say(Level::Warning, t!("Impostazioni non salvate: {e}", "Settings not saved: {e}"));
        }
    }
}

fn field(ui: &mut Ui, name: &str, value: &mut String, hint: &str, width: f32) -> egui::Response {
    ui.horizontal(|ui| {
        label(ui, name);
        ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(width))
    })
    .inner
}
