//! Scheda "Dettagli": tutti i dati di un singolo elemento.

use super::App;
use super::theme::*;
use certo::analyze::Fp;
use certo::export;
use certo::info;
use certo::load::Object;
use eframe::egui::{self, Color32, Ui};

pub struct Cache {
    id: Fp,
    rows: Vec<(String, String)>,
    text: String,
}

pub fn kind_and_title(o: &Object) -> (String, String) {
    match o {
        Object::Cert(c) => {
            let kind = if !info::is_ca(c) {
                t!("Certificato", "Certificate")
            } else if info::is_self_issued(c) {
                "Root CA".into()
            } else {
                t!("CA intermedia", "Intermediate CA")
            };
            (kind, info::cert_title(c))
        }
        Object::Key(k) => (t!("Chiave privata", "Private key"), info::key_algo(k).name),
        Object::PublicKey(k) => (t!("Chiave pubblica", "Public key"), info::key_algo(k).name),
        Object::Csr(r) => (t!("Richiesta (CSR)", "Request (CSR)"), info::csr_title(r)),
        Object::Crl(c) => (t!("Elenco revoche (CRL)", "Revocation list (CRL)"), info::short_name(c.issuer_name())),
    }
}

pub fn kind_color(ui: &Ui, o: &Object) -> Color32 {
    let dark = ui.visuals().dark_mode;
    match o {
        Object::Cert(c) if info::is_ca(c) => rgb(if dark { 0xB79BEA } else { 0x6B46B8 }),
        Object::Cert(_) => accent(ui),
        Object::Key(_) => rgb(if dark { 0xE8B04A } else { 0xA86400 }),
        _ => ui.visuals().weak_text_color(),
    }
}

fn build(id: Fp, o: &Object, alias: Option<&str>) -> Cache {
    let mut rows: Vec<(String, String)> = Vec::new();
    let mut add = |k: String, v: String| {
        if !v.is_empty() {
            rows.push((k, v));
        }
    };
    let text = |r: Result<Vec<u8>, openssl::error::ErrorStack>| r.map(|t| String::from_utf8_lossy(&t).into_owned()).unwrap_or_default();
    let full = match o {
        Object::Cert(c) => {
            let a = info::cert_algos(c);
            add(t!("Soggetto", "Subject"), info::name_string(c.subject_name()));
            add(t!("Emittente", "Issuer"), info::name_string(c.issuer_name()));
            add(t!("Nomi (SAN)", "Names (SAN)"), info::sans(c.subject_alt_names()).join("\n"));
            add(t!("Valido dal", "Valid from"), info::date(c.not_before()));
            add(t!("Valido fino al", "Valid until"), info::date(c.not_after()));
            add(t!("Numero di serie", "Serial number"), info::serial(c));
            add(t!("Chiave", "Key"), a.key.name);
            add(t!("Firma", "Signature"), a.signature.name);
            add(t!("Impronta SHA-256", "SHA-256 fingerprint"), info::hex(&info::fingerprint(c)));
            add(t!("Identificazione SHA-1 (Windows)", "SHA-1 thumbprint (Windows)"), info::sha1_thumbprint(c));
            add("OCSP".into(), info::ocsp_urls(c).join("\n"));
            add("CRL".into(), info::crl_urls(c).join("\n"));
            add(t!("Certificato dell'emittente", "Issuer certificate"), info::issuer_urls(c).join("\n"));
            text(c.to_text())
        }
        Object::Csr(r) => {
            add(t!("Soggetto", "Subject"), info::name_string(r.subject_name()));
            add(t!("Nomi (SAN)", "Names (SAN)"), info::csr_sans(r).join("\n"));
            if let Some((k, s)) = info::csr_algos(r) {
                add(t!("Chiave", "Key"), k.name);
                add(t!("Firma", "Signature"), s.name);
            }
            text(r.to_text())
        }
        Object::Crl(c) => {
            add(t!("Emittente", "Issuer"), info::name_string(c.issuer_name()));
            add(t!("Aggiornato il", "Updated on"), info::date(c.last_update()));
            add(t!("Prossimo aggiornamento", "Next update"), c.next_update().map(info::date).unwrap_or_default());
            add(t!("Certificati revocati", "Revoked certificates"), c.get_revoked().map_or(0, |r| r.len()).to_string());
            // Il testo completo di una CRL può pesare decine di MB.
            String::new()
        }
        Object::Key(k) => {
            add(t!("Tipo", "Type"), info::key_algo(k).name);
            let spki = k.public_key_to_der().unwrap_or_default();
            add(t!("Impronta della chiave pubblica", "Public key fingerprint"), info::hex(&info::sha256(&spki)));
            String::new()
        }
        Object::PublicKey(k) => {
            add(t!("Tipo", "Type"), info::key_algo(k).name);
            let spki = k.public_key_to_der().unwrap_or_default();
            add(t!("Impronta della chiave pubblica", "Public key fingerprint"), info::hex(&info::sha256(&spki)));
            text(k.public_key_to_pem())
        }
    };
    if let Some(a) = alias {
        add(t!("Nome descrittivo", "Friendly name"), a.to_string());
    }
    Cache { id, rows, text: full }
}

impl App {
    pub(super) fn details_tab(&mut self, ui: &mut Ui) {
        let Some(item) = self.ws.items.iter().find(|i| Some(i.id) == self.selected) else { return };
        if self.details.as_ref().is_none_or(|c| c.id != item.id) {
            self.details = Some(build(item.id, &item.object, item.alias.as_deref()));
        }
        let cache = self.details.as_ref().expect("appena creata");
        let (kind, title) = kind_and_title(&item.object);
        let mut failed = None;
        let mut saved = None;
        egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
            card(ui, |ui| {
                let color = kind_color(ui, &item.object);
                chip(ui, &kind, color);
                ui.add(egui::Label::new(strong(&title, 21.0)).wrap());
                let pem = match &item.object {
                    Object::Cert(c) => Some(("pem", c.to_pem(), c.to_der())),
                    Object::Csr(r) => Some(("csr", r.to_pem(), r.to_der())),
                    Object::Crl(c) => Some(("crl", c.to_pem(), c.to_der())),
                    Object::PublicKey(k) => Some(("pub.pem", k.public_key_to_pem(), k.public_key_to_der())),
                    Object::Key(_) => None,
                };
                ui.horizontal(|ui| {
                    let Some((ext, Ok(pem), Ok(der))) = pem else {
                        ui.label(small(t!("Per salvarla o convertirla usa la scheda «Esporta».", "Use the “Export” tab to save or convert it.")));
                        return;
                    };
                    if ui.button(t!("Copia PEM", "Copy PEM")).clicked() {
                        ui.ctx().copy_text(String::from_utf8_lossy(&pem).into_owned());
                    }
                    for (label, ext, bytes) in [(t!("Salva PEM…", "Save PEM…"), ext, &pem), (t!("Salva DER…", "Save DER…"), "der", &der)] {
                        if ui.button(label).clicked() {
                            let name = format!("{}.{ext}", export::file_name(&title));
                            if let Some(p) = self.dialog().set_file_name(name).save_file()
                            {
                                match std::fs::write(&p, bytes) {
                                    Ok(()) => saved = p.file_name().map(|n| (item.id, n.to_string_lossy().into_owned())),
                                    Err(e) => failed = Some(e.to_string()),
                                }
                            }
                        }
                    }
                });
            });
            card(ui, |ui| {
                for (k, v) in &cache.rows {
                    ui.horizontal_top(|ui| {
                        let column = |ui: &mut Ui, w: f32, text: egui::WidgetText| {
                            ui.allocate_ui_with_layout(egui::vec2(w, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
                                ui.set_width(w);
                                ui.add(egui::Label::new(text).wrap());
                            });
                        };
                        column(ui, 170.0, weak(k).into());
                        let w = (ui.available_width() - 80.0).max(200.0);
                        column(ui, w, v.into());
                        if ui.small_button(t!("Copia", "Copy")).clicked() {
                            ui.ctx().copy_text(v.clone());
                        }
                    });
                }
            });
            if !cache.text.is_empty() {
                card(ui, |ui| {
                    egui::CollapsingHeader::new(t!("Testo completo (come openssl -text)", "Full text (like openssl -text)")).show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(&mut cache.text.as_str()).code_editor().desired_width(f32::INFINITY));
                    });
                });
            }
        });
        if let Some((id, file)) = saved {
            self.mark_saved(id, &file);
        }
        if let Some(e) = failed {
            self.say(certo::analyze::Level::Error, t!("Salvataggio non riuscito: {e}", "Could not save: {e}"));
        }
    }
}
