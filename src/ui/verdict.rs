//! Scheda "Esito": la risposta immediata a "va tutto bene?".

use super::theme::*;
use super::{App, Tab, finding_row};
use certo::algo::Class;
use certo::analyze::{Identity, Level, Link, Origin, Revocation, Signature, Trust};
use certo::info;
use eframe::egui::{self, RichText, Ui};

impl App {
    pub(super) fn verdict(&mut self, ui: &mut Ui) {
        let mut go = None;
        let mut newer = false;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            self.identity_picker(ui);
            if let Some(id) = self.report.identities.get(self.identity) {
                card(ui, |ui| go = header(ui, id));
                card(ui, |ui| {
                    for f in &id.findings {
                        finding_row(ui, f);
                    }
                    if !self.newer.is_empty() && ui.button(t!("Usa gli intermedi aggiornati", "Use the updated intermediates")).clicked() {
                        newer = true;
                    }
                });
                card(ui, |ui| chain(ui, id));
                if !info::is_ca(&id.cert) {
                    card(ui, |ui| host_test(ui, id, &mut self.host));
                }
            }
            if !self.report.loose.is_empty() {
                card(ui, |ui| {
                    for f in &self.report.loose {
                        finding_row(ui, f);
                    }
                });
            } else if self.report.identities.is_empty() {
                card(ui, |ui| {
                    ui.label(t!("Nessun certificato fra i file caricati: aggiungine uno per verificarlo.", "No certificate among the loaded files: add one to check it."));
                });
            }
        });
        if let Some(tab) = go {
            self.tab = tab;
        }
        if newer {
            self.use_newer();
        }
    }

    /// Scelta del certificato quando ne sono stati caricati più d'uno.
    pub(super) fn identity_picker(&mut self, ui: &mut Ui) {
        if self.report.identities.len() < 2 {
            return;
        }
        let before = self.identity;
        ui.horizontal_wrapped(|ui| {
            for (n, id) in self.report.identities.iter().enumerate() {
                status_icon(ui, id.level(), 14.0);
                ui.selectable_value(&mut self.identity, n, &id.title);
                ui.add_space(6.0);
            }
        });
        if before != self.identity {
            self.export.invalidate();
        }
    }
}

fn header(ui: &mut Ui, id: &Identity) -> Option<Tab> {
    let mut go = None;
    let level = id.level();
    ui.horizontal(|ui| {
        status_icon(ui, level, 34.0);
        ui.add_space(4.0);
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.add(egui::Label::new(strong(&id.title, 21.0)).truncate());
            let (verdict, color) = match level {
                Level::Ok | Level::Info => (t!("Tutto a posto", "All good"), Level::Ok),
                Level::Warning => (t!("Utilizzabile, ma leggi gli avvisi", "Usable, but read the warnings"), level),
                Level::Error => (t!("Così non funziona: c'è qualcosa da sistemare", "This will not work: something needs fixing"), level),
            };
            ui.label(RichText::new(verdict).color(level_color(ui, color)));
        });
    });
    ui.add_space(4.0);
    let algos = info::cert_algos(&id.cert);
    let sans = info::sans(id.cert.subject_alt_names());
    egui::Grid::new("summary").num_columns(2).spacing([18.0, 6.0]).show(ui, |ui| {
        if !sans.is_empty() {
            ui.label(weak(t!("Vale per", "Valid for")));
            let shown = sans.iter().take(6).cloned().collect::<Vec<_>>().join(", ");
            let more = sans.len().saturating_sub(6);
            let text = if more > 0 { t!("{shown} e altri {more}", "{shown} and {more} more") } else { shown };
            ui.add(egui::Label::new(text).wrap()).on_hover_text(sans.join("\n"));
            ui.end_row();
        }
        ui.label(weak(t!("Emesso da", "Issued by")));
        ui.label(info::short_name(id.cert.issuer_name()));
        ui.end_row();
        ui.label(weak(t!("Validità", "Validity")));
        let (from, to) = (info::date(id.cert.not_before()), info::date(id.cert.not_after()));
        ui.label(t!("dal {from} al {to}", "{from} to {to}"));
        ui.end_row();
        ui.label(weak(t!("Chiave e firma", "Key and signature")));
        ui.horizontal(|ui| {
            for a in [&algos.key, &algos.signature] {
                let c = if a.class == Class::Classic { ui.visuals().weak_text_color() } else { accent(ui) };
                chip(ui, &a.name, c);
            }
        });
        ui.end_row();
    });
    ui.add_space(4.0);
    if ui.button(t!("Esporta…", "Export…")).clicked() {
        go = Some(Tab::Export);
    }
    go
}

fn chain(ui: &mut Ui, id: &Identity) {
    ui.label(strong(t!("Catena di certificazione", "Certification chain"), 15.5));
    let n = id.chain.len();
    for (i, l) in id.chain.iter().enumerate() {
        let role = if i == 0 {
            if info::is_ca(&l.cert) { "CA".into() } else { t!("Certificato", "Certificate") }
        } else if info::is_self_issued(&l.cert) {
            "Root".into()
        } else {
            t!("Intermedio", "Intermediate")
        };
        link(ui, i, l, &role);
    }
    if let Trust::Missing { issuer, urls } = &id.trust {
        ui.horizontal(|ui| {
            ui.add_space(n as f32 * 18.0);
            let level = if n > 1 { Level::Warning } else { Level::Error };
            status_icon(ui, level, 16.0);
            ui.label(RichText::new(t!("Manca «{issuer}»", "“{issuer}” is missing")).color(level_color(ui, level)));
            if let Some(u) = urls.first()
                && ui.small_button(t!("Copia indirizzo", "Copy address")).on_hover_text(u).clicked()
            {
                ui.ctx().copy_text(u.clone());
            }
        });
    }
}

fn link(ui: &mut Ui, i: usize, l: &Link, role: &str) {
    let now = info::now();
    let expired = info::unix(l.cert.not_after()).is_some_and(|t| t < now);
    let revoked = matches!(l.revocation, Some(Revocation::Revoked { .. }));
    let level = if expired || revoked {
        Level::Error
    } else if l.signature == Some(Signature::Valid) || l.signature.is_none() {
        Level::Ok
    } else {
        Level::Warning
    };
    ui.horizontal(|ui| {
        ui.add_space(i as f32 * 18.0);
        status_icon(ui, level, 16.0);
        ui.label(info::cert_title(&l.cert));
        ui.label(small(role));
        let end = info::date(l.cert.not_after());
        ui.label(small(t!("fino al {end}", "until {end}")));
        let origin = match l.origin {
            Origin::File => None,
            Origin::Online => Some(t!("scaricato dalla CA", "downloaded from the CA")),
            Origin::System => Some(t!("da questo PC", "from this PC")),
            Origin::Mozilla => Some(t!("dall'elenco Mozilla", "from Mozilla's list")),
        };
        if let Some(o) = origin {
            let c = accent(ui);
            chip(ui, &o, c);
        }
    });
}

fn host_test(ui: &mut Ui, id: &Identity, host: &mut String) {
    ui.horizontal(|ui| {
        ui.label(t!("Va bene per il sito", "Does it work for the site"));
        let hint = "www.esempio.it";
        ui.add(egui::TextEdit::singleline(host).hint_text(hint).desired_width(260.0));
        let h = host.trim();
        let h = h.split("://").last().unwrap_or(h).split('/').next().unwrap_or(h);
        if !h.is_empty() {
            let (level, text) = if info::matches_host(&id.cert, h) {
                (Level::Ok, t!("Sì", "Yes"))
            } else {
                (Level::Error, t!("No, il nome non è nel certificato", "No, the name is not in the certificate"))
            };
            status_icon(ui, level, 16.0);
            ui.label(RichText::new(text).color(level_color(ui, level)));
        }
    });
}
