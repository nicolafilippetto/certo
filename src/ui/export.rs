//! Scheda "Esporta": scegli dove va usato, Certo prepara i file.

use super::{App, Tab};
use super::theme::*;
use certo::analyze::{Fp, Level};
use certo::export::{self, Input, OutFile, Preset};
use certo::info;
use certo::load::Object;
use certo::request::{self, KeyFormat, convert_key, key_fingerprint, password_problem};
use eframe::egui::{self, Ui};
use openssl::pkey::{PKey, Private};
use openssl::x509::X509Req;
use std::path::PathBuf;
use zeroize::Zeroizing;

pub struct State {
    preset: Preset,
    /// Per una chiave senza certificato.
    format: KeyFormat,
    include_root: bool,
    traditional: bool,
    password: Zeroizing<String>,
    /// Solo per una chiave nuova: una password sbagliata la renderebbe inutilizzabile.
    repeat: Zeroizing<String>,
    show: bool,
    /// Risultato dell'ultima combinazione di opzioni.
    files: Option<Result<Vec<OutFile>, String>>,
    done: Option<Result<PathBuf, String>>,
    /// Scelta da confermare prima di scrivere nella cartella o di copiare una chiave.
    confirm: Option<Confirm>,
    /// La sola richiesta, salvata a parte.
    csr_file: Option<Result<String, String>>,
}

struct Confirm {
    to: Target,
    /// File che verrebbero sostituiti.
    existing: Vec<String>,
    /// La chiave uscirebbe da Certo senza password.
    plain: bool,
}

enum Target {
    Folder(PathBuf),
    /// Il testo di uno dei file, negli appunti.
    Clipboard(usize),
}

impl Default for State {
    fn default() -> Self {
        State {
            preset: Preset::Pfx,
            format: KeyFormat::default(),
            include_root: false,
            traditional: false,
            password: Default::default(),
            repeat: Default::default(),
            show: false,
            files: None,
            done: None,
            confirm: None,
            csr_file: None,
        }
    }
}

impl State {
    fn set_files(&mut self, files: Result<Vec<OutFile>, String>) {
        self.files = Some(files);
        self.done = None;
        self.confirm = None;
    }

    /// Per qualcosa appena creato: la password si vede, così non si sbaglia.
    pub fn created() -> State {
        State { show: true, ..Default::default() }
    }

    pub fn invalidate(&mut self) {
        self.files = None;
        self.done = None;
        self.confirm = None;
        self.csr_file = None;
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
        f.save(dir).map_err(|e| format!("{}: {e}", f.name))?;
    }
    Ok(())
}

impl App {
    pub(super) fn export_tab(&mut self, ui: &mut Ui) {
        if let Some(id) = self.selected.filter(|id| self.csr(id).is_some()) {
            return self.export_request(ui, id);
        }
        let Some(id) = self.report.identities.get(self.group) else {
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
                    t!("Senza, la chiave resta in chiaro. Azure e Java la richiedono.", "Without it the key is unprotected. Azure and Java require it.")
                } else {
                    plain_note()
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
                    alert(ui, Level::Warning, |ui| ui.label(t!("Manca l'intermedio. Aggiungilo o usa prima «Controlla online».", "The intermediate is missing. Add it or use “Check online” first.")));
                }
            });
        });
        if save {
            self.save_files();
        }
    }

    fn csr(&self, id: &Fp) -> Option<&X509Req> {
        self.ws.items.iter().find_map(|i| match &i.object {
            Object::Csr(r) if i.id == *id => Some(r),
            _ => None,
        })
    }

    /// Se i file scritti contengono ciò che è stato creato con Certo, non è più "da salvare".
    fn group_saved(&mut self) {
        let Some(Ok(files)) = &self.export.files else { return };
        let secret = files.iter().find(|f| f.secret).map(|f| f.name.clone());
        let first = files.first().map(|f| f.name.clone());
        let cert = self.report.identities.get(self.group).filter(|_| self.export.preset != Preset::Key).and_then(|i| i.members.first().copied());
        for id in self.members().to_vec() {
            let is_key = self.ws.items.iter().any(|i| i.id == id && matches!(i.object, Object::Key(_)));
            let file = if is_key { &secret } else if Some(id) == cert { &first } else { &None };
            if let Some(f) = file {
                self.mark_saved(id, f);
            }
        }
    }

    /// La chiave del gruppo scelto, se è stata creata con Certo e non ancora salvata.
    fn new_key(&self) -> Option<(Fp, PKey<Private>)> {
        let members = self.members();
        self.ws.items.iter().find_map(|i| match &i.object {
            Object::Key(k) if members.contains(&i.id) && self.unsaved.contains(&i.id) => Some((i.id, k.clone())),
            _ => None,
        })
    }

    /// Una richiesta: si salva da sola oppure, se la sua chiave è nuova, insieme a lei.
    fn export_request(&mut self, ui: &mut Ui, id: Fp) {
        let key = self.new_key();
        let Some(Object::Csr(csr)) = self.ws.items.iter().find(|i| i.id == id).map(|i| &i.object) else { return };
        let title = info::csr_title(csr);
        let st = &mut self.export;
        let done = matches!(st.done, Some(Ok(_)));
        let mut save = false;
        let mut save_csr = false;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            card(ui, |ui| {
                ui.label(strong(t!("Richiesta per «{title}»", "Request for “{title}”"), 15.5));
                ui.label(t!("Manda il file .csr alla tua CA, oppure incolla il testo nel suo sito. La chiave non va data a nessuno, nemmeno alla CA.", "Send the .csr file to your CA, or paste the text into its website. Never give the key to anyone, not even the CA."));
                ui.horizontal(|ui| {
                    if ui.button(t!("Copia il testo", "Copy the text")).clicked()
                        && let Ok(pem) = csr.to_pem()
                    {
                        ui.ctx().copy_text(String::from_utf8_lossy(&pem).into_owned());
                    }
                    save_csr = ui.button(t!("Salva solo il file .csr…", "Save just the .csr file…")).clicked();
                    let (level, text) = match &st.csr_file {
                        Some(Ok(name)) => (Level::Ok, t!("Salvato: {name}", "Saved: {name}")),
                        Some(Err(e)) => (Level::Error, t!("Salvataggio non riuscito: {e}", "Could not save: {e}")),
                        None => return,
                    };
                    status_icon(ui, level, 16.0);
                    ui.add(egui::Label::new(text).truncate());
                });
                ui.label(weak(t!("Quando arriva il certificato, aggiungilo qui: Certo lo abbina alla chiave.", "When the certificate arrives, add it here: Certo matches it with the key.")));
            });
            card(ui, |ui| {
                // Dopo il salvataggio la password resta visibile, per poterla copiare.
                let secret = key.is_some() || done && !st.password.is_empty();
                let help = if secret {
                    plain_note()
                } else {
                    t!("Qui non serve: si salva solo la richiesta.", "Not needed here: only the request is saved.")
                };
                password_row(ui, secret, &mut st.password, &mut st.show, &help);
                ui.add_enabled_ui(key.is_some() && !st.show && !st.password.is_empty(), |ui| {
                    ui.horizontal(|ui| {
                        label(ui, &t!("Ripeti la password", "Repeat the password"));
                        ui.add(egui::TextEdit::singleline(&mut *st.repeat).password(true).desired_width(220.0));
                    });
                });
                option(ui, key.is_some(), &mut self.settings.remember_requests, t!("Ricordami questa richiesta", "Remember this request")).on_hover_text(t!(
                    "Salva in certo.json solo nome, data e posizione della chiave. Mai la chiave o la password.",
                    "Saves only the name, date and key location in certo.json. Never the key or the password."
                ));
                ui.separator();
                let problem = key.as_ref().and_then(|_| {
                    let differ = !st.show && !st.password.is_empty() && st.password != st.repeat;
                    password_problem(&st.password).or_else(|| differ.then(|| t!("Le due password non coincidono.", "The two passwords do not match.")))
                });
                ui.horizontal(|ui| {
                    save = primary(ui, problem.is_none() && !done, t!("Salva in una cartella…", "Save to a folder…")).clicked();
                    if let Some(p) = problem {
                        ui.add(egui::Label::new(weak(p)).truncate());
                    }
                    outcome(ui, &st.done);
                });
                ui.label(small(if done { t!("FILE CREATI", "FILES CREATED") } else { t!("FILE CHE VERRANNO CREATI", "FILES TO BE CREATED") }));
                let name = export::file_name(&title);
                let mut rows = vec![(format!("{name}.csr"), false)];
                if key.is_some() {
                    rows.push((format!("{name}.key"), true));
                }
                if let (true, Some(Ok(files))) = (done, &st.files) {
                    rows = files.iter().rev().map(|f| (f.name.clone(), f.secret)).collect();
                }
                for (name, secret) in rows {
                    ui.horizontal(|ui| {
                        ui.label(name);
                        if secret {
                            let c = level_color(ui, Level::Warning);
                            chip(ui, &t!("contiene la chiave privata", "contains the private key"), c);
                        }
                    });
                }
            });
        });
        if save_csr {
            self.save_csr(id, &title);
        }
        if save {
            self.save_files();
        }
    }

    fn save_csr(&mut self, id: Fp, title: &str) {
        let Some(Ok(pem)) = self.csr(&id).map(|r| r.to_pem()) else { return };
        let Some(path) = self.dialog().set_file_name(format!("{}.csr", export::file_name(title))).save_file() else { return };
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        self.folder = path.parent().map(Into::into);
        let r = std::fs::write(&path, pem);
        if r.is_ok() {
            self.mark_saved(id, &name);
        }
        self.export.csr_file = Some(r.map(|_| name).map_err(|e| e.to_string()));
    }

    /// Sceglie la cartella. Se una chiave finirebbe in chiaro o un file verrebbe sostituito, prima chiede conferma.
    fn save_files(&mut self) {
        let Some(dir) = self.dialog().set_title(t!("Dove salvo i file?", "Where should the files go?")).pick_folder() else { return };
        self.folder = Some(dir.clone());
        self.export.done = None;
        let request = self.selected.is_some_and(|id| self.csr(&id).is_some());
        let none = self.export.password.is_empty();
        let (plain, existing) = match &self.export.files {
            // Le richieste prendono un nome libero: non sostituiscono mai nulla.
            _ if request => (none && self.new_key().is_some(), vec![]),
            Some(Ok(files)) => {
                let existing = files.iter().filter(|f| dir.join(&f.name).exists()).map(|f| f.name.clone()).collect();
                (none && files.iter().any(|f| f.secret), existing)
            }
            _ => return,
        };
        if plain || !existing.is_empty() {
            self.export.confirm = Some(Confirm { to: Target::Folder(dir), existing, plain });
        } else {
            self.write_to(dir);
        }
    }

    pub(super) fn confirm_dialog(&mut self, ctx: &egui::Context) {
        let Some(c) = &self.export.confirm else { return };
        let copy = matches!(c.to, Target::Clipboard(_));
        let title = match c.plain {
            true if copy => t!("La chiave verrà copiata in chiaro", "The key will be copied unprotected"),
            true => t!("La chiave verrà salvata in chiaro", "The key will be saved unprotected"),
            false => t!("Questi file esistono già", "These files already exist"),
        };
        let risky = match (c.plain, c.existing.is_empty()) {
            _ if copy => t!("Copia senza password", "Copy without a password"),
            (true, true) => t!("Salva senza password", "Save without a password"),
            (true, false) => t!("Sostituisci, senza password", "Replace, without a password"),
            _ => t!("Sostituisci", "Replace"),
        };
        let safe = if c.plain { t!("Torna a mettere la password", "Go back and set a password") } else { t!("Annulla", "Cancel") };
        let answer = danger(ctx, "confirm", title, safe, risky, |ui| {
            if copy {
                ui.label(t!(
                    "Non hai messo una password: chiunque veda il testo copiato potrà usare la chiave privata e spacciarsi per il tuo sito o server.",
                    "You have not set a password: anyone who sees the copied text can use the private key and impersonate your site or server."
                ));
            } else if c.plain {
                ui.label(t!(
                    "Non hai messo una password: chiunque apra il file potrà usare la chiave privata e spacciarsi per il tuo sito o server.",
                    "You have not set a password: anyone who opens the file can use the private key and impersonate your site or server."
                ));
            }
            if !c.existing.is_empty() {
                let names = c.existing.join(", ");
                ui.label(t!("Verranno sostituiti: {names}. Il contenuto attuale andrà perso.", "These will be replaced: {names}. Their current content will be lost."));
            }
        });
        if answer == Answer::Waiting {
            return;
        }
        if let Some(c) = self.export.confirm.take()
            && answer == Answer::Risky
        {
            match c.to {
                Target::Folder(dir) => self.write_to(dir),
                Target::Clipboard(n) => {
                    if let Some(Ok(files)) = &self.export.files {
                        ctx.copy_text(String::from_utf8_lossy(&files[n].bytes).into_owned());
                    }
                }
            }
        }
    }

    fn write_to(&mut self, dir: PathBuf) {
        if let Some(id) = self.selected.filter(|id| self.csr(id).is_some()) {
            return self.write_request(id, dir);
        }
        if let Some(Ok(files)) = &self.export.files {
            let r = write_all(&dir, files);
            let ok = r.is_ok();
            self.export.done = Some(r.map(|_| dir));
            if ok {
                self.group_saved();
            }
        }
    }

    fn write_request(&mut self, id: Fp, dir: PathBuf) {
        let key = self.new_key();
        let Some(csr) = self.csr(&id) else { return };
        let title = info::csr_title(csr);
        let written = request::files(csr, key.as_ref().map(|k| &k.1), &self.export.password).and_then(|mut files| {
            export::avoid_existing(&dir, &mut files);
            write_all(&dir, &files).map(|_| files)
        });
        let files = match written {
            Ok(f) => f,
            Err(e) => {
                self.export.done = Some(Err(e));
                return;
            }
        };
        for f in &files {
            if !f.secret {
                self.mark_saved(id, &f.name);
            } else if let Some((key_id, k)) = &key {
                self.mark_saved(*key_id, &f.name);
                if self.settings.remember_requests {
                    let print = key_fingerprint(&k.public_key_to_der().unwrap_or_default());
                    self.remember_request(title.clone(), dir.join(&f.name), print);
                }
            }
        }
        self.export.files = Some(Ok(files));
        self.export.done = Some(Ok(dir));
    }

    /// Solo una chiave (con o senza CSR): si può convertire o usare per una nuova richiesta.
    fn export_lone_key(&mut self, ui: &mut Ui) {
        let members = self.members();
        let found = self.ws.items.iter().find_map(|i| match &i.object {
            Object::Key(k) if members.contains(&i.id) => Some((i, k)),
            _ => None,
        });
        let Some((item, key)) = found else {
            card(ui, |ui| ui.label(t!("Qui non c'è una chiave da esportare. Per copiare o salvare questo elemento usa la scheda «Dettagli».", "There is no key to export here. Use the “Details” tab to copy or save this item.")));
            return;
        };
        let st = &mut self.export;
        let mut changed = st.files.is_none();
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
                    plain_note()
                } else {
                    t!("Qui non serve: i file non contengono la chiave.", "Not needed here: the files do not contain the key.")
                };
                changed |= password_row(ui, secret, &mut st.password, &mut st.show, &note);
                if changed {
                    let stem = if self.unsaved.contains(&item.id) { t!("chiave", "key") } else { std::path::Path::new(&item.source).file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default() };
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
    // Con il campo vuoto la spiegazione diventa un avviso, senza spostare nulla.
    let text = small(note);
    note_text(ui, if enabled && password.is_empty() { text.color(level_color(ui, Level::Warning)) } else { text });
    changed
}

/// Il pulsante per salvare e, sulla stessa riga, com'è andata.
fn save_row(ui: &mut Ui, st: &mut State) -> bool {
    let mut save = false;
    ui.horizontal(|ui| {
        let ready = matches!(st.files, Some(Ok(_)));
        save = primary(ui, ready, t!("Salva in una cartella…", "Save to a folder…")).clicked();
        if let Some(Err(e)) = &st.files {
            ui.label(weak(e));
        } else {
            outcome(ui, &st.done);
        }
    });
    save
}

fn outcome(ui: &mut Ui, done: &Option<Result<PathBuf, String>>) {
    match done {
            Some(Ok(dir)) => {
                status_icon(ui, Level::Ok, 16.0);
                if ui.button(t!("Apri cartella", "Open folder")).clicked() {
                    super::desktop::open_folder(dir);
                }
                let d = dir.display();
                ui.add(egui::Label::new(t!("Salvato in {d}", "Saved to {d}")).truncate());
            }
            Some(Err(e)) => {
                status_icon(ui, Level::Error, 16.0);
                ui.add(egui::Label::new(t!("Salvataggio non riuscito: {e}", "Could not save: {e}")).truncate());
            }
            None => {}
    }
}

fn plain_note() -> String {
    t!("Facoltativa: se la lasci vuota, la chiave viene salvata in chiaro.", "Optional: if left empty, the key is saved unprotected.")
}

fn file_rows(ui: &mut Ui, st: &mut State) {
    let Some(Ok(files)) = &st.files else { return };
    ui.label(small(t!("FILE CHE VERRANNO CREATI", "FILES TO BE CREATED")));
    for (n, f) in files.iter().enumerate() {
        ui.horizontal(|ui| {
            ui.label(&f.name);
            ui.label(small(t!("{0} byte", "{0} bytes", f.bytes.len())));
            if f.secret {
                let c = level_color(ui, Level::Warning);
                chip(ui, &t!("contiene la chiave privata", "contains the private key"), c);
            }
            if f.bytes.starts_with(b"-----") && ui.small_button(t!("Copia testo", "Copy text")).clicked() {
                if f.secret && st.password.is_empty() {
                    st.confirm = Some(Confirm { to: Target::Clipboard(n), existing: vec![], plain: true });
                } else {
                    ui.ctx().copy_text(String::from_utf8_lossy(&f.bytes).into_owned());
                }
            }
        });
    }
}
