mod desktop;
mod details;
mod export;
mod request;
mod theme;
mod verdict;

use certo::analyze::{Finding, Fp, Item, Level, Report, Workspace};
use certo::load::{self, Object};
use certo::net::Http;
use certo::online;
use certo::roots::TrustStore;
use certo::{info, lang, update};
use eframe::egui::{self, Align, Key, Layout, RichText, Stroke, Ui, ViewportCommand};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel};
use desktop::{downloads, settings_path};
use theme::*;
use zeroize::Zeroizing;

const MAX_FILE: u64 = 64 << 20;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Verdict,
    Export,
    Details,
    Request,
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq)]
#[serde(default)]
struct Settings {
    /// `None` = segue la lingua del sistema.
    italian: Option<bool>,
    skip_update_check: bool,
    theme: Option<bool>, // true = scuro
    /// Promemoria facoltativi: mai chiavi o password.
    remember_requests: bool,
    requests: Vec<request::Reminder>,
}

struct Pending {
    name: String,
    bytes: Zeroizing<Vec<u8>>,
}

enum Event {
    Online(online::Outcome),
    Request(Result<Box<certo::request::Created>, String>),
    UpdateChecked { result: Result<Option<update::Manifest>, String>, asked: bool },
    UpdateProgress(u64),
    UpdateReady(Result<(), String>),
}

#[derive(Default)]
enum Update {
    #[default]
    None,
    Available(update::Manifest),
    Downloading(update::Manifest, u64),
    Restart(String),
    Failed(update::Manifest, String),
}

/// Cosa stava facendo l'utente quando si è scoperto che qualcosa non è salvato.
enum Leave {
    Close,
    Restart,
    Clear,
    Remove(Fp),
}

struct Message {
    level: Level,
    text: String,
}

pub struct App {
    ws: Workspace,
    trust: TrustStore,
    report: Report,
    tab: Tab,
    /// Gruppo ed elemento scelti nell'elenco a sinistra: valgono per tutte le schede.
    group: usize,
    selected: Option<Fp>,
    /// Da mettere in primo piano al prossimo `refresh`.
    added: Vec<Fp>,
    /// Creati con Certo e non ancora salvati: esistono solo qui.
    unsaved: Vec<Fp>,
    leave: Option<Leave>,
    reminders: bool,
    reveal: bool,
    /// Quante volte è stato incollato del testo, per distinguere gli elementi.
    pasted: usize,
    pending: Vec<Pending>,
    password: Zeroizing<String>,
    password_error: bool,
    show_password: bool,
    messages: Vec<Message>,
    settings: Settings,
    events: (Sender<Event>, Receiver<Event>),
    checking: bool,
    newer: Vec<(openssl::x509::X509, openssl::x509::X509)>,
    update: Update,
    about: bool,
    host: String,
    export: export::State,
    request: request::State,
    details: Option<details::Cache>,
    /// Ultima cartella usata, solo finché l'app è aperta.
    folder: Option<PathBuf>,
    /// Quando è stato visto l'ultimo Ctrl premuto.
    ctrl: f64,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, files: Vec<PathBuf>) -> Self {
        let settings: Settings = settings_path()
            .and_then(|p| std::fs::read(p).ok())
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        lang::set_italian(settings.italian.unwrap_or_else(lang::system_is_italian));
        theme::install(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, &settings);
        update::cleanup();
        let mut app = App {
            ws: Workspace::default(),
            trust: TrustStore::load(),
            report: Report::default(),
            tab: Tab::Verdict,
            group: 0,
            selected: None,
            added: vec![],
            unsaved: vec![],
            leave: None,
            reminders: false,
            reveal: false,
            pasted: 0,
            pending: vec![],
            password: Default::default(),
            password_error: false,
            show_password: false,
            messages: vec![],
            settings,
            events: channel(),
            checking: false,
            newer: vec![],
            update: Update::None,
            about: false,
            host: String::new(),
            export: Default::default(),
            request: Default::default(),
            details: None,
            folder: None,
            ctrl: f64::MIN,
        };
        if update::enabled() && !app.settings.skip_update_check {
            app.check_update(&cc.egui_ctx, false);
        }
        app.open_paths(&files);
        app
    }

    fn save_settings(&self) -> Result<(), String> {
        let path = settings_path().ok_or_else(String::new)?;
        let json = serde_json::to_vec_pretty(&self.settings).map_err(|e| e.to_string())?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
        std::fs::write(path, json).map_err(|e| e.to_string())
    }

    // ---- file -------------------------------------------------------------

    fn open_paths(&mut self, paths: &[PathBuf]) {
        self.messages.clear();
        if self.tab == Tab::Request && !paths.is_empty() {
            self.tab = Tab::Verdict;
        }
        if let Some(p) = paths.first() {
            self.folder = if p.is_dir() { Some(p.clone()) } else { p.parent().filter(|d| d.is_absolute()).map(Path::to_path_buf) };
        }
        let mut files = Vec::new();
        for p in paths {
            if p.is_dir() {
                let mut inside: Vec<PathBuf> = std::fs::read_dir(p)
                    .map(|d| d.flatten().map(|e| e.path()).filter(|p| p.is_file() && has_known_extension(p)).collect())
                    .unwrap_or_default();
                inside.sort();
                files.extend(inside);
            } else {
                files.push(p.clone());
            }
        }
        for p in files {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let read = match std::fs::metadata(&p) {
                Ok(m) if m.len() > MAX_FILE => Err(t!("è troppo grande per essere un certificato.", "it is too big to be a certificate.")),
                Ok(_) => std::fs::read(&p).map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            match read {
                Ok(b) => self.open_bytes(name, Zeroizing::new(b)),
                Err(e) => self.say(Level::Error, t!("«{name}»: {e}", "“{name}”: {e}")),
            }
        }
        self.refresh();
    }

    fn open_bytes(&mut self, name: String, bytes: Zeroizing<Vec<u8>>) {
        match load::load(&bytes, None) {
            Ok(l) => {
                let locked = l.locked;
                let total = l.objects.len();
                for n in l.notes {
                    self.say(Level::Warning, t!("«{name}»: {n}", "“{name}”: {n}"));
                }
                if self.add(&name, l.objects) == 0 && total > 0 && !locked {
                    self.say(Level::Info, t!("«{name}»: è già nell'elenco.", "“{name}”: already in the list."));
                }
                if locked {
                    self.pending.push(Pending { name, bytes });
                }
            }
            Err(e) => self.say(Level::Error, t!("«{name}»: {e}", "“{name}”: {e}")),
        }
    }

    fn add(&mut self, source: &str, objects: Vec<load::Found>) -> usize {
        self.added.extend(objects.iter().map(|f| f.object.id()));
        self.ws.add(source, objects)
    }

    fn unlock(&mut self) {
        let mut opened = false;
        let mut still = Vec::new();
        for p in std::mem::take(&mut self.pending) {
            match load::load(&p.bytes, Some(&self.password)) {
                Ok(l) if !l.locked => {
                    self.add(&p.name, l.objects);
                    opened = true;
                }
                _ => still.push(p),
            }
        }
        self.pending = still;
        self.password_error = !opened;
        if opened {
            self.password = Default::default();
            self.refresh();
        }
    }

    fn say(&mut self, level: Level, text: String) {
        self.messages.push(Message { level, text });
    }

    fn refresh(&mut self) {
        let main = self.members().first().copied();
        self.report = self.ws.analyze(&self.trust);
        let find = |test: &dyn Fn(&[Fp]) -> bool| self.report.groups().position(|(m, _)| test(m));
        self.group = find(&|m| main.is_some() && m.first() == main.as_ref())
            .or_else(|| find(&|m| self.selected.is_some_and(|s| m.contains(&s))))
            .unwrap_or(0);
        self.unsaved.retain(|u| self.ws.items.iter().any(|i| i.id == *u));
        // Ciò che è appena arrivato va in primo piano, se non è già nel gruppo scelto.
        let added = std::mem::take(&mut self.added);
        let new = |m: &[Fp]| m.iter().any(|i| added.contains(i));
        if !new(self.members())
            && let Some(n) = find(&new)
        {
            self.group = n;
            self.reveal = true;
        }
        if self.selected.is_none_or(|s| !self.members().contains(&s)) {
            self.selected = self.members().first().copied();
        }
        self.details = None;
        self.export.invalidate();
    }

    /// Sceglie un elemento, restando se possibile nel gruppo attuale.
    fn show(&mut self, id: Fp) {
        if !self.members().contains(&id) {
            self.group = self.report.groups().position(|(m, _)| m.contains(&id)).unwrap_or(0);
        }
        self.selected = Some(id);
        self.reveal = true;
        self.export.invalidate();
    }

    /// Un elemento creato con Certo ora è in un file.
    fn mark_saved(&mut self, id: Fp, file: &str) {
        if self.unsaved.contains(&id) {
            self.unsaved.retain(|u| *u != id);
            if let Some(i) = self.ws.items.iter_mut().find(|i| i.id == id) {
                i.source = file.into();
            }
        }
    }

    /// Gli elementi del gruppo scelto.
    fn members(&self) -> &[Fp] {
        self.report.groups().nth(self.group).map_or(&[], |(m, _)| m)
    }

    fn clear(&mut self) {
        self.ws = Workspace::default();
        self.messages.clear();
        self.newer.clear();
        self.pasted = 0;
        self.host.clear();
        self.export = Default::default();
        self.request = Default::default();
        self.tab = Tab::Verdict;
        self.refresh();
    }

    /// Finestra di scelta: parte da Download, poi dall'ultima cartella usata.
    fn dialog(&self) -> rfd::FileDialog {
        let d = rfd::FileDialog::new();
        match self.folder.clone().filter(|f| f.is_dir()).or_else(downloads) {
            Some(f) => d.set_directory(f),
            None => d,
        }
    }

    fn pick_files(&mut self) {
        let picked = self
            .dialog()
            .set_title(t!("Scegli certificati e chiavi", "Choose certificates and keys"))
            .add_filter(t!("Certificati e chiavi", "Certificates and keys"), EXTENSIONS)
            .add_filter(t!("Tutti i file", "All files"), &["*"])
            .pick_files();
        if let Some(p) = picked {
            self.open_paths(&p);
        }
    }

    // ---- rete -------------------------------------------------------------

    fn check_online(&mut self, ctx: &egui::Context) {
        self.checking = true;
        self.newer.clear();
        let requests = self
            .report
            .identities
            .iter()
            .map(|i| online::Request { chain: i.chain.iter().map(|l| l.cert.clone()).collect(), trust: i.trust.clone() })
            .collect();
        self.spawn(ctx, move |tx| {
            let _ = tx.send(Event::Online(online::check(requests, &Http::default())));
        });
    }

    fn check_update(&mut self, ctx: &egui::Context, asked: bool) {
        self.spawn(ctx, move |tx| {
            let _ = tx.send(Event::UpdateChecked { result: update::check(&Http::default()), asked });
        });
    }

    fn start_update(&mut self, ctx: &egui::Context, m: update::Manifest) {
        self.update = Update::Downloading(m.clone(), 0);
        let repaint = ctx.clone();
        self.spawn(ctx, move |tx| {
            let r = update::download(&Http::default(), &m, &mut |n| {
                let _ = tx.send(Event::UpdateProgress(n));
                repaint.request_repaint();
            })
            .and_then(|b| update::install(&m, &b));
            let _ = tx.send(Event::UpdateReady(r));
        });
    }

    fn spawn(&self, ctx: &egui::Context, f: impl FnOnce(Sender<Event>) + Send + 'static) {
        let (tx, ctx) = (self.events.0.clone(), ctx.clone());
        std::thread::spawn(move || {
            f(tx);
            ctx.request_repaint();
        });
    }

    fn handle_events(&mut self) {
        while let Ok(e) = self.events.1.try_recv() {
            match e {
                Event::Request(r) => self.request_done(r),
                Event::Online(o) => {
                    self.checking = false;
                    if self.ws.items.is_empty() {
                        continue; // svuotato mentre il controllo era in corso
                    }
                    self.ws.online_certs.extend(o.downloaded);
                    self.ws.online_revocation.extend(o.revocation);
                    self.ws.online_findings = o.findings;
                    self.newer = o.newer;
                    self.refresh();
                }
                Event::UpdateChecked { result: Ok(Some(m)), .. } => self.update = Update::Available(m),
                Event::UpdateChecked { result: Ok(None), asked: true } => {
                    self.say(Level::Ok, t!("Hai già la versione più recente.", "You already have the latest version."))
                }
                Event::UpdateChecked { result: Err(e), asked: true } => {
                    self.say(Level::Warning, t!("Controllo aggiornamenti non riuscito: {e}.", "Update check failed: {e}."))
                }
                Event::UpdateChecked { .. } => {}
                Event::UpdateProgress(n) => {
                    if let Update::Downloading(_, d) = &mut self.update {
                        *d = n;
                    }
                }
                Event::UpdateReady(r) => {
                    if let Update::Downloading(m, _) = &self.update {
                        self.update = match r {
                            Ok(()) => Update::Restart(m.version.clone()),
                            Err(e) => Update::Failed(m.clone(), e),
                        };
                    }
                }
            }
        }
    }

    fn use_newer(&mut self) {
        for (old, new) in std::mem::take(&mut self.newer) {
            let id = Object::Cert(old).id();
            self.ws.remove(&id);
            let source = t!("scaricato dalla CA", "downloaded from the CA");
            self.ws.add(&source, vec![load::Found { object: Object::Cert(new), alias: None }]);
        }
        self.ws.online_findings.clear();
        self.refresh();
    }

    // ---- finestra ---------------------------------------------------------

    fn top_bar(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(strong("Certo", 20.0));
            ui.add_space(12.0);
            if ui.button(t!("Aggiungi file…", "Add files…")).clicked() {
                self.pick_files();
            }
            if ui
                .button(t!("Incolla", "Paste"))
                .on_hover_text(t!("Il testo di un certificato o di una chiave, oppure file copiati (Ctrl+V)", "The text of a certificate or key, or copied files (Ctrl+V)"))
                .clicked()
            {
                self.paste();
            }
            if ui
                .button(t!("Crea certificato…", "Create certificate…"))
                .on_hover_text(t!("Una richiesta (CSR) da mandare alla CA o un certificato autofirmato", "A request (CSR) to send to the CA or a self-signed certificate"))
                .clicked()
            {
                self.request.open = true;
                self.request.focus = true;
                self.reveal = true;
                self.tab = Tab::Request;
            }
            if self.has_list() && ui.button(t!("Svuota", "Clear")).clicked() {
                if self.unsaved.is_empty() { self.clear() } else { self.leave = Some(Leave::Clear) }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.menu_button(t!("Opzioni", "Options"), |ui| self.options(ui));
                if !self.report.identities.is_empty() {
                    let text = if self.checking { t!("Controllo in corso…", "Checking…") } else { t!("Controlla online", "Check online") };
                    let r = primary(ui, !self.checking, text).on_hover_text(t!(
                        "Verifica la revoca (OCSP/CRL), scarica gli intermedi mancanti e controlla che intermedi e root siano aggiornati. Contatta solo le CA e l'elenco Mozilla: le chiavi non escono dal PC.",
                        "Checks revocation (OCSP/CRL), downloads missing intermediates and checks that intermediates and root are current. It only contacts the CAs and Mozilla's list: keys never leave the PC."
                    ));
                    if r.clicked() {
                        self.check_online(ui.ctx());
                    }
                    if self.checking {
                        ui.spinner();
                    }
                }
            });
        });
    }

    fn has_list(&self) -> bool {
        !self.ws.items.is_empty() || self.request.open
    }

    fn options(&mut self, ui: &mut Ui) {
        ui.set_min_width(230.0);
        let before = self.settings.clone();
        ui.label(small(t!("Lingua", "Language")));
        ui.horizontal(|ui| {
            let mut it = lang::is_it();
            ui.selectable_value(&mut it, true, "Italiano");
            ui.selectable_value(&mut it, false, "English");
            if it != lang::is_it() {
                lang::set_italian(it);
                self.settings.italian = Some(it);
                self.messages.clear();
                self.ws.online_findings.clear();
                self.refresh();
            }
        });
        ui.label(small(t!("Aspetto", "Appearance")));
        ui.horizontal(|ui| {
            for (v, text) in [(None, t!("Sistema", "System")), (Some(false), t!("Chiaro", "Light")), (Some(true), t!("Scuro", "Dark"))] {
                ui.selectable_value(&mut self.settings.theme, v, text);
            }
        });
        ui.separator();
        let mut check = !self.settings.skip_update_check;
        ui.add_enabled(update::enabled(), egui::Checkbox::new(&mut check, t!("Cerca aggiornamenti all'avvio", "Check for updates at startup")));
        self.settings.skip_update_check = !check;
        if ui.add_enabled(update::enabled(), egui::Button::new(t!("Cerca aggiornamenti ora", "Check for updates now"))).clicked() {
            self.messages.clear();
            self.check_update(ui.ctx(), true);
            ui.close();
        }
        let n = self.settings.requests.len();
        if n > 0 && ui.button(t!("Richieste in attesa: {n}", "Pending requests: {n}")).clicked() {
            self.reminders = true;
            ui.close();
        }
        if ui.button(t!("Informazioni", "About")).clicked() {
            self.about = true;
            ui.close();
        }
        if before != self.settings {
            apply_theme(ui.ctx(), &self.settings);
            let _ = self.save_settings();
        }
    }

    fn update_bar(&mut self, ui: &mut Ui) {
        let mut start = None;
        let mut dismiss = false;
        let mut restart = false;
        ui.horizontal(|ui| match &self.update {
            Update::None => {}
            Update::Available(m) => {
                let (v, mb) = (&m.version, m.file.size as f64 / 1e6);
                ui.label(t!("È disponibile Certo {v} ({mb:.0} MB).", "Certo {v} is available ({mb:.0} MB)."));
                if primary(ui, true, t!("Scarica e installa", "Download and install")).clicked() {
                    start = Some(m.clone());
                }
                ui.hyperlink_to(t!("Novità", "What's new"), format!("{}/tag/v{v}", update::releases_url()));
                dismiss = ui.button(t!("Più tardi", "Later")).clicked();
            }
            Update::Downloading(m, n) => {
                ui.label(t!("Scarico l'aggiornamento…", "Downloading the update…"));
                ui.add(egui::ProgressBar::new(*n as f32 / m.file.size.max(1) as f32).desired_width(260.0).show_percentage());
            }
            Update::Restart(v) => {
                ui.label(t!("Certo {v} è pronto. Firma verificata.", "Certo {v} is ready. Signature verified."));
                restart = primary(ui, true, t!("Riavvia ora", "Restart now")).clicked();
                dismiss = ui.button(t!("Più tardi", "Later")).clicked();
            }
            Update::Failed(m, e) => {
                status_icon(ui, Level::Error, 16.0);
                ui.label(t!("Aggiornamento non riuscito: {e}.", "Update failed: {e}."));
                if ui.button(t!("Riprova", "Retry")).clicked() {
                    start = Some(m.clone());
                }
                ui.hyperlink_to(t!("Scarica a mano", "Download manually"), update::releases_url());
                dismiss = ui.button(t!("Chiudi", "Close")).clicked();
            }
        });
        if let Some(m) = start {
            self.start_update(ui.ctx(), m);
        } else if dismiss {
            self.update = Update::None;
        } else if restart {
            if self.unsaved.is_empty() { restart_app(ui.ctx()) } else { self.leave = Some(Leave::Restart) }
        }
    }

    /// Ciò che è stato creato e non salvato andrebbe perso: prima si chiede.
    fn leave_dialog(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) && !self.unsaved.is_empty() {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.leave = Some(Leave::Close);
        }
        let Some(leave) = &self.leave else { return };
        let lost: Vec<&Item> = self
            .ws
            .items
            .iter()
            .filter(|i| self.unsaved.contains(&i.id) && !matches!(leave, Leave::Remove(id) if *id != i.id))
            .collect();
        let key = lost.iter().any(|i| matches!(i.object, Object::Key(_)));
        let (mut back, mut go) = (false, false);
        let m = egui::Modal::new(egui::Id::unique("leave")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.label(strong(t!("Non l'hai ancora salvato", "Not saved yet"), 18.0));
            for i in &lost {
                let (kind, title) = details::kind_and_title(&i.object);
                ui.label(format!("{kind} · {title}"));
            }
            ui.label(if key {
                t!("La chiave privata esiste solo qui: se la perdi, la richiesta o il certificato creati con lei diventano inutilizzabili.", "The private key only exists here: if you lose it, the request or certificate created with it becomes useless.")
            } else {
                t!("Esiste solo qui: se continui va perso.", "It only exists here: it will be lost if you continue.")
            });
            ui.horizontal(|ui| {
                back = primary(ui, true, t!("Torna a salvare", "Go back and save")).clicked();
                go = ui.button(t!("Continua senza salvare", "Continue without saving")).clicked();
            });
        });
        if go {
            match self.leave.take() {
                Some(Leave::Close) => {
                    self.unsaved.clear();
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
                Some(Leave::Restart) => {
                    self.unsaved.clear();
                    restart_app(ctx);
                }
                Some(Leave::Clear) => self.clear(),
                Some(Leave::Remove(id)) => self.remove(id),
                None => {}
            }
        } else if back {
            // Dalla richiesta si salva anche la sua chiave.
            let first = lost.iter().find(|i| matches!(i.object, Object::Csr(_))).or(lost.first()).map(|i| i.id);
            self.leave = None;
            if let Some(id) = first {
                self.show(id);
                self.tab = Tab::Export;
            }
        } else if m.should_close() {
            self.leave = None;
        }
    }

    fn remove(&mut self, id: Fp) {
        self.ws.remove(&id);
        if self.ws.items.is_empty() && !self.request.open { self.clear() } else { self.refresh() }
    }

    fn file_list(&mut self, ui: &mut Ui) {
        ui.add_space(4.0);
        let mut remove = None;
        let mut select = None;
        let certs = self.report.identities.len();
        let reveal = std::mem::take(&mut self.reveal);
        let drafting = self.tab == Tab::Request;
        let mut draft = None;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            if self.request.open {
                ui.label(small(t!("IN CREAZIONE", "BEING CREATED")));
                let (kind, title) = self.request.title();
                let color = accent(ui);
                let row = Row { kind, color, title, icon: Some(Level::Info), on: drafting, ..Default::default() };
                let r = list_card(ui, drafting, |ui| draft = list_row(ui, "draft", row));
                if drafting && reveal {
                    r.scroll_to_me(None);
                }
            }
            for (n, (members, level)) in self.report.groups().enumerate() {
                if n == 0 && certs > 0 {
                    ui.label(small(t!("CERTIFICATI", "CERTIFICATES")));
                } else if n == certs {
                    ui.label(small(t!("SENZA CERTIFICATO", "WITHOUT A CERTIFICATE")));
                }
                let chosen = n == self.group && !drafting;
                let card = list_card(ui, chosen, |ui| {
                    let items = members.iter().filter_map(|id| self.ws.items.iter().find(|i| i.id == *id));
                    for (k, item) in items.enumerate() {
                        let (kind, title) = details::kind_and_title(&item.object);
                        let source = if self.unsaved.contains(&item.id) {
                            RichText::new(t!("da salvare", "not saved")).small().color(level_color(ui, Level::Warning))
                        } else {
                            small(&item.source)
                        };
                        let mut row = Row {
                            kind,
                            color: details::kind_color(ui, &item.object),
                            title,
                            icon: (k == 0).then_some(level),
                            on: chosen && self.selected == Some(item.id),
                            hover: item.source.clone(),
                            ..Default::default()
                        };
                        // La scadenza distingue due certificati con lo stesso nome.
                        if k == 0 {
                            row.below = Some(source);
                            if let Object::Cert(c) = &item.object {
                                row.beside = Some(small(t!("fino al {0}", "until {0}", info::date(c.not_after()))));
                            }
                        } else {
                            row.beside = Some(source);
                        }
                        match list_row(ui, (n, item.id), row) {
                            Some(Click::Select) => select = Some((n, item.id)),
                            Some(Click::Remove) => remove = Some(item.id),
                            None => {}
                        }
                    }
                    if self.report.identities.get(n).is_some_and(|i| i.key.is_none() && !info::is_ca(&i.cert)) {
                        ui.horizontal(|ui| {
                            ui.add_space(30.0);
                            ui.label(small(t!("Manca la chiave privata", "No private key")));
                        });
                    }
                });
                if chosen && reveal {
                    card.scroll_to_me(None);
                }
            }
        });
        if let Some(id) = remove {
            if self.unsaved.contains(&id) { self.leave = Some(Leave::Remove(id)) } else { self.remove(id) }
        } else if let Some(click) = draft {
            match click {
                Click::Select => self.tab = Tab::Request,
                Click::Remove => self.close_draft(),
            }
        } else if let Some((n, id)) = select {
            self.selected = Some(id);
            if self.tab == Tab::Request {
                self.tab = Tab::Verdict;
            }
            if self.group != n {
                self.group = n;
                self.export.invalidate();
            }
        }
    }

    fn welcome(&mut self, ui: &mut Ui) {
        let hovering = ui.input(|i| !i.raw.hovered_files.is_empty());
        let rect = ui.available_rect_before_wrap().shrink(24.0);
        let color = if hovering { accent(ui) } else { ui.visuals().widgets.inactive.bg_stroke.color };
        let stroke = Stroke::new(if hovering { 2.5 } else { 1.5 }, color);
        let pts = [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom(), rect.left_top()];
        ui.painter().extend(egui::Shape::dashed_line(&pts, stroke, 8.0, 6.0));
        let content = egui::Rect::from_center_size(rect.center(), egui::vec2(rect.width().min(560.0), 250.0));
        ui.scope_builder(egui::UiBuilder::new().max_rect(content), |ui| {
            ui.vertical_centered(|ui| {
                ui.label(strong(t!("Trascina qui certificati e chiavi", "Drop certificates and keys here"), 24.0));
                ui.label(weak(t!(
                    "Anche tutti insieme o una cartella intera: Certo capisce cosa sono, cosa va con cosa e cosa manca.",
                    "All together or a whole folder: Certo works out what they are, what belongs together and what is missing."
                )));
                ui.add_space(10.0);
                if primary(ui, true, t!("Scegli i file…", "Choose files…")).clicked() {
                    self.pick_files();
                }
                ui.add_space(10.0);
                ui.label(small("PEM · CRT · CER · DER · PFX · P12 · P7B · KEY · CSR · CRL"));
                ui.label(small(t!("Tutto resta su questo PC.", "Everything stays on this PC.")));
                let n = self.settings.requests.len();
                if n > 0 && ui.link(t!("Richieste in attesa: {n}", "Pending requests: {n}")).clicked() {
                    self.reminders = true;
                }
            });
        });
    }

    fn password_dialog(&mut self, ctx: &egui::Context) {
        let Some(first) = self.pending.first() else { return };
        let (name, more) = (first.name.clone(), self.pending.len() - 1);
        let mut skip = false;
        let mut ok = false;
        egui::Modal::new(egui::Id::unique("password")).show(ctx, |ui| {
            ui.set_width(380.0);
            ui.label(strong(t!("Serve la password", "Password required"), 18.0));
            ui.label(t!("«{name}» è protetto.", "“{name}” is protected."));
            if more > 0 {
                ui.label(small(t!("Provo la stessa password anche sugli altri {more} file protetti.", "The same password is tried on the other {more} protected files too.")));
            }
            let edit = egui::TextEdit::singleline(&mut *self.password).password(!self.show_password).desired_width(f32::INFINITY);
            let r = ui.add(edit);
            if !r.has_focus() && !r.lost_focus() {
                r.request_focus();
            }
            ui.checkbox(&mut self.show_password, t!("Mostra", "Show"));
            if self.password_error {
                ui.colored_label(level_color(ui, Level::Error), t!("Password sbagliata, riprova.", "Wrong password, try again."));
            }
            ui.horizontal(|ui| {
                ok = primary(ui, true, t!("Apri", "Open")).clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)));
                skip = ui.button(t!("Salta questo file", "Skip this file")).clicked() || ui.input(|i| i.key_pressed(Key::Escape));
            });
        });
        if ok {
            self.unlock();
        } else if skip {
            self.pending.remove(0);
            self.password_error = false;
            self.password = Default::default();
        }
    }

    fn about_dialog(&mut self, ctx: &egui::Context) {
        let m = egui::Modal::new(egui::Id::unique("about")).show(ctx, |ui| {
            ui.set_width(420.0);
            let v = update::VERSION;
            ui.label(strong(format!("Certo {v}"), 20.0));
            ui.label(t!(
                "Internet viene usato solo per cercare aggiornamenti e quando premi «Controlla online». Le chiavi private non escono mai dal PC.",
                "Internet is only used to look for updates and when you press “Check online”. Private keys never leave the PC."
            ));
            ui.label(small(openssl::version::version()));
            if !update::enabled() {
                ui.label(small(t!("Build di prova: aggiornamenti automatici disattivati.", "Test build: automatic updates are disabled.")));
            }
            ui.hyperlink(update::REPO_URL);
            ui.button(t!("Chiudi", "Close")).clicked()
        });
        if m.inner || m.should_close() {
            self.about = false;
        }
    }

    fn input(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).collect());
        if !dropped.is_empty() {
            self.open_paths(&dropped);
        }
        if ctx.egui_wants_keyboard_input() || !self.pending.is_empty() {
            return;
        }
        // Con file copiati (niente testo) la libreria grafica non segnala l'incolla:
        // lo si riconosce dal rilascio della V.
        let (now, released) = ctx.input(|i| {
            if i.modifiers.command {
                self.ctrl = i.time;
            }
            let v = |e: &egui::Event| matches!(e, egui::Event::Key { key: Key::V, pressed: false, .. });
            (i.time, i.events.iter().any(v))
        });
        if released && now - self.ctrl < 1.0 && self.paste_files() {
            return;
        }
        let pasted = ctx.input(|i| {
            i.events.iter().find_map(|e| match e {
                egui::Event::Paste(s) => Some(Zeroizing::new(s.clone().into_bytes())),
                _ => None,
            })
        });
        if let Some(b) = pasted {
            self.paste_text(b);
        }
    }

    /// Il pulsante "Incolla": file copiati da Esplora file oppure testo.
    fn paste(&mut self) {
        if self.paste_files() {
            return;
        }
        match arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
            Ok(t) if !t.trim().is_empty() => self.paste_text(Zeroizing::new(t.into_bytes())),
            _ => {
                self.messages.clear();
                self.say(Level::Info, t!("Negli appunti non c'è testo né file: copia prima il certificato.", "There is no text or file on the clipboard: copy the certificate first."));
            }
        }
    }

    fn paste_files(&mut self) -> bool {
        let files = arboard::Clipboard::new().and_then(|mut c| c.get().file_list()).unwrap_or_default();
        if !files.is_empty() {
            self.open_paths(&files);
        }
        !files.is_empty()
    }

    fn paste_text(&mut self, text: Zeroizing<Vec<u8>>) {
        self.messages.clear();
        if self.tab == Tab::Request {
            self.tab = Tab::Verdict;
        }
        let (name, n) = (t!("testo incollato", "pasted text"), self.pasted + 1);
        self.open_bytes(name.clone(), text);
        // Numerati, altrimenti nell'elenco sarebbero tutti uguali.
        let items = self.ws.items.iter_mut().map(|i| &mut i.source);
        for s in items.chain(self.pending.iter_mut().map(|p| &mut p.name)).filter(|s| **s == name) {
            *s = format!("{name} {n}");
            self.pasted = n;
        }
        self.refresh();
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.handle_events();
        self.input(&ctx);
        let bar = |ui: &Ui| egui::Frame::new().fill(card_fill(ui)).inner_margin(egui::Margin::symmetric(16, 10));
        let frame = bar(ui);
        egui::Panel::top("bar").frame(frame).show(ui, |ui| self.top_bar(ui));
        if !matches!(self.update, Update::None) {
            let frame = egui::Frame::new().fill(ui.visuals().selection.bg_fill).inner_margin(egui::Margin::symmetric(16, 8));
            egui::Panel::top("update").frame(frame).show(ui, |ui| self.update_bar(ui));
        }
        if self.has_list() {
            egui::Panel::left("files").default_size(290.0).size_range(190.0..=420.0).show(ui, |ui| self.file_list(ui));
        }
        let frame = egui::Frame::new().fill(ui.visuals().panel_fill).inner_margin(egui::Margin::symmetric(18, 12));
        egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            self.show_messages(ui);
            if self.tab == Tab::Request {
                return self.request_tab(ui);
            }
            if self.ws.items.is_empty() {
                return self.welcome(ui);
            }
            ui.horizontal(|ui| {
                for (t, text) in [(Tab::Verdict, t!("Esito", "Result")), (Tab::Export, t!("Esporta", "Export")), (Tab::Details, t!("Dettagli", "Details"))] {
                    ui.selectable_value(&mut self.tab, t, RichText::new(text).size(15.5));
                }
            });
            ui.add_space(4.0);
            match self.tab {
                Tab::Verdict => self.verdict(ui),
                Tab::Export => self.export_tab(ui),
                Tab::Details => self.details_tab(ui),
                Tab::Request => {}
            }
        });
        self.password_dialog(&ctx);
        self.leave_dialog(&ctx);
        if self.reminders {
            self.reminders_dialog(&ctx);
        }
        if self.about {
            self.about_dialog(&ctx);
        }
    }
}

impl App {
    fn show_messages(&mut self, ui: &mut Ui) {
        let mut close = None;
        for (n, m) in self.messages.iter().enumerate() {
            let c = level_color(ui, m.level);
            egui::Frame::new().fill(c.gamma_multiply(0.12)).corner_radius(6).inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
                ui.horizontal(|ui| {
                    status_icon(ui, m.level, 16.0);
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(egui::Button::new("×").frame(false)).clicked() {
                            close = Some(n);
                        }
                        ui.with_layout(Layout::left_to_right(Align::Center), |ui| ui.add(egui::Label::new(&m.text).wrap()));
                    });
                });
            });
        }
        if let Some(n) = close {
            self.messages.remove(n);
        }
    }
}

enum Click {
    Select,
    Remove,
}

#[derive(Default)]
struct Row {
    kind: String,
    color: egui::Color32,
    title: String,
    /// Lo stato, solo per il primo elemento del gruppo: gli altri rientrano.
    icon: Option<Level>,
    beside: Option<RichText>,
    below: Option<RichText>,
    on: bool,
    hover: String,
}

fn list_card(ui: &mut Ui, chosen: bool, add: impl FnOnce(&mut Ui)) -> egui::Response {
    let line = if chosen { accent(ui) } else { border(ui) };
    let frame = egui::Frame::new().fill(card_fill(ui)).stroke(Stroke::new(1.0, line)).corner_radius(8).inner_margin(4);
    frame
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 1.0;
            add(ui)
        })
        .response
}

fn list_row(ui: &mut Ui, id: impl egui::AsIdSalt, row: Row) -> Option<Click> {
    let fill = if row.on { ui.visuals().selection.bg_fill } else { egui::Color32::TRANSPARENT };
    let margin = egui::Margin { left: 6, right: 6, top: 4, bottom: 5 };
    let frame = egui::Frame::new().fill(fill).corner_radius(5).inner_margin(margin).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal_top(|ui| {
            if let Some(level) = row.icon {
                status_icon(ui, level, 16.0);
            } else {
                ui.add_space(24.0);
            }
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 1.0;
                let line = |text: RichText| egui::Label::new(text).truncate().selectable(false);
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 16.0), Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().interact_size.y = 16.0;
                    ui.spacing_mut().button_padding = egui::vec2(5.0, 0.0);
                    ui.add(egui::Button::new(weak("×")).frame(false));
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 6.0;
                        ui.add(line(RichText::new(row.kind).small().color(row.color)));
                        if let Some(text) = row.beside {
                            ui.add(line(text));
                        }
                    });
                });
                ui.add(line(RichText::new(row.title)));
                if let Some(text) = row.below {
                    ui.add(line(text));
                }
            });
        });
    });
    let rect = frame.response.rect;
    // La × sta dentro la riga: il clic nell'angolo vale come rimozione.
    let corner = egui::Rect::from_min_size(rect.right_top() - egui::vec2(28.0, 0.0), egui::vec2(28.0, 24.0));
    let hit = ui.interact(rect, ui.scope_id().with(id), egui::Sense::click());
    if hit.hovered() {
        let c = ui.visuals().widgets.hovered.bg_stroke;
        ui.painter().rect_stroke(rect, 5, c, egui::StrokeKind::Inside);
    }
    let on_x = ui.input(|i| i.pointer.hover_pos()).is_some_and(|p| corner.contains(p));
    let hint = if on_x { t!("Togli dall'elenco", "Remove from the list") } else { row.hover };
    let hit = if hint.is_empty() { hit } else { hit.on_hover_text(hint) };
    hit.clicked().then(|| if hit.interact_pointer_pos().is_some_and(|p| corner.contains(p)) { Click::Remove } else { Click::Select })
}

fn restart_app(ctx: &egui::Context) {
    if let Some(exe) = update::program()
        && std::process::Command::new(exe).spawn().is_ok()
    {
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }
}

pub fn finding_row(ui: &mut Ui, f: &Finding) {
    ui.horizontal_top(|ui| {
        status_icon(ui, f.level, 18.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.0;
            ui.label(strong(&f.title, 14.5));
            if !f.detail.is_empty() {
                ui.label(weak(&f.detail));
            }
        });
    });
}

fn apply_theme(ctx: &egui::Context, s: &Settings) {
    #[cfg(not(windows))]
    ctx.options_mut(|o| o.fallback_theme = if desktop::prefers_dark() { egui::Theme::Dark } else { egui::Theme::Light });
    ctx.set_theme(match s.theme {
        None => egui::ThemePreference::System,
        Some(true) => egui::ThemePreference::Dark,
        Some(false) => egui::ThemePreference::Light,
    });
}

const EXTENSIONS: &[&str] = &[
    "pem", "crt", "cer", "der", "pfx", "p12", "p7b", "p7c", "p7s", "key", "csr", "req", "p10", "crl", "p8", "pk8", "txt", "ca-bundle", "bundle",
];

fn has_known_extension(p: &Path) -> bool {
    p.extension().is_some_and(|e| EXTENSIONS.contains(&e.to_string_lossy().to_lowercase().as_str()))
}
