//! "Controlla online": parte solo quando l'utente lo chiede.
//! Escono dal PC solo richieste alle CA indicate nei certificati; mai le chiavi.

use crate::analyze::{self, Finding, Fp, Level, Revocation, Trust, check_issued};
use crate::info;
use crate::load::{Object, load};
use crate::net::Http;
use openssl::hash::MessageDigest;
use openssl::ocsp::*;
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{X509, X509Crl};
use std::collections::HashMap;

/// Elenco Mozilla in PEM, ripubblicato dal progetto curl.
const MOZILLA_LIST: &str = "https://curl.se/ca/cacert.pem";
const SMALL: u64 = 1 << 20;
const CRL_MAX: u64 = 64 << 20;

pub struct Request {
    pub chain: Vec<X509>,
    pub trust: Trust,
}

#[derive(Default)]
pub struct Outcome {
    pub downloaded: Vec<X509>,
    pub revocation: HashMap<Fp, Revocation>,
    /// Osservazioni, per impronta del certificato finale.
    pub findings: HashMap<Fp, Vec<Finding>>,
    /// (versione caricata, versione più recente pubblicata dalla CA)
    pub newer: Vec<(X509, X509)>,
}

pub fn check(requests: Vec<Request>, http: &Http) -> Outcome {
    let mut out = Outcome::default();
    let mut cache: HashMap<String, Result<Vec<X509>, String>> = HashMap::new();
    let mozilla = http
        .get(MOZILLA_LIST, 8 << 20)
        .and_then(|b| certs_in(&b))
        .and_then(|v| if v.len() > 50 { Ok(v) } else { Err(t!("elenco incompleto", "incomplete list")) });
    for r in requests {
        let Some(leaf) = r.chain.first() else { continue };
        let fp = info::fingerprint(leaf);
        let mut notes = Vec::new();
        let mut chain = r.chain.clone();
        if matches!(r.trust, Trust::Missing { .. }) {
            complete(&mut chain, http, &mut cache, &mut out.downloaded, mozilla.as_deref().unwrap_or(&[]), &mut notes);
        }
        let mut outdated = false;
        for pair in chain.windows(2) {
            let (cert, issuer) = (&pair[0], &pair[1]);
            if let Some(new) = newer_version(cert, issuer, http, &mut cache) {
                outdated = true;
                let name = info::cert_title(issuer);
                let date = info::date(new.not_after());
                notes.push(Finding::new(
                    Level::Warning,
                    t!("C'è una versione più recente di «{name}»", "A newer version of “{name}” is available"),
                    t!("La CA ne pubblica una valida fino al {date}.", "The CA publishes one valid until {date}."),
                ));
                if !out.newer.iter().any(|(_, n)| analyze::same_cert(n, &new)) {
                    out.newer.push((issuer.clone(), new));
                }
            }
            let id = info::fingerprint(cert);
            if !out.revocation.contains_key(&id) {
                let r = revocation(cert, issuer, &chain, http);
                out.revocation.insert(id, r);
            }
        }
        if chain.len() > 2 && !outdated {
            notes.push(Finding::new(
                Level::Ok,
                t!("Intermedi aggiornati", "Intermediates up to date"),
                t!("La CA non ne pubblica di più recenti.", "The CA does not publish newer ones."),
            ));
        }
        notes.extend(root_status(&chain, &mozilla));
        out.findings.insert(fp, notes);
    }
    out
}

fn certs_in(bytes: &[u8]) -> Result<Vec<X509>, String> {
    Ok(load(bytes, None)?
        .objects
        .into_iter()
        .filter_map(|f| match f.object {
            Object::Cert(c) => Some(c),
            _ => None,
        })
        .collect())
}

fn published_issuers(cert: &X509, http: &Http, cache: &mut HashMap<String, Result<Vec<X509>, String>>) -> Result<Vec<X509>, String> {
    let mut last = Err(t!("il certificato non indica dove trovarlo", "the certificate does not say where to find it"));
    for url in info::issuer_urls(cert).into_iter().take(3) {
        let r = cache.entry(url.clone()).or_insert_with(|| http.get(&url, SMALL).and_then(|b| certs_in(&b))).clone();
        if r.is_ok() {
            return r;
        }
        last = r;
    }
    last
}

fn complete(
    chain: &mut Vec<X509>,
    http: &Http,
    cache: &mut HashMap<String, Result<Vec<X509>, String>>,
    downloaded: &mut Vec<X509>,
    mozilla: &[X509],
    notes: &mut Vec<Finding>,
) {
    while chain.len() < 10 {
        let top = chain.last().expect("non vuota").clone();
        if info::is_self_issued(&top) {
            return;
        }
        if let Some(root) = mozilla.iter().find(|r| check_issued(&top, r).is_ok()) {
            chain.push(root.clone());
            downloaded.push(root.clone());
            return;
        }
        let name = info::short_name(top.issuer_name());
        let problem = match published_issuers(&top, http, cache) {
            Ok(list) => match list.into_iter().find(|c| check_issued(&top, c).is_ok()) {
                Some(c) => {
                    notes.push(Finding::new(
                        Level::Ok,
                        t!("Scaricato «{name}»", "Downloaded “{name}”"),
                        t!("Recuperato dal sito della CA e verificato.", "Retrieved from the CA's site and verified."),
                    ));
                    chain.push(c.clone());
                    downloaded.push(c);
                    continue;
                }
                None => t!("il file pubblicato dalla CA non è quello giusto", "the file published by the CA is not the right one"),
            },
            Err(e) => e,
        };
        notes.push(Finding::new(
            Level::Warning,
            t!("Non riesco a scaricare «{name}»", "Could not download “{name}”"),
            problem,
        ));
        return;
    }
}

fn newer_version(
    cert: &X509,
    issuer: &X509,
    http: &Http,
    cache: &mut HashMap<String, Result<Vec<X509>, String>>,
) -> Option<X509> {
    if info::is_self_issued(issuer) {
        return None;
    }
    let expiry = info::unix(issuer.not_after())?;
    published_issuers(cert, http, cache)
        .ok()?
        .into_iter()
        .find(|c| check_issued(cert, c).is_ok() && info::unix(c.not_after()).is_some_and(|e| e > expiry))
}

fn root_status(chain: &[X509], mozilla: &Result<Vec<X509>, String>) -> Option<Finding> {
    let root = chain.last().filter(|c| info::is_self_issued(c) && chain.len() > 1)?;
    let name = info::cert_title(root);
    let list = match mozilla {
        Ok(l) => l,
        Err(e) => {
            return Some(Finding::new(
                Level::Info,
                t!("Elenco delle root non aggiornato", "Root list not updated"),
                t!("Non riesco a scaricarlo: {e}.", "Could not download it: {e}."),
            ));
        }
    };
    let spki = info::cert_spki(root);
    Some(if list.iter().any(|c| info::cert_spki(c) == spki) {
        Finding::new(
            Level::Ok,
            t!("Root attuale", "Current root"),
            t!("«{name}» è nell'elenco Mozilla di oggi.", "“{name}” is in today's Mozilla list."),
        )
    } else {
        Finding::new(
            Level::Info,
            t!("Root assente dall'elenco Mozilla di oggi", "Root not in today's Mozilla list"),
            t!(
                "«{name}» è una CA privata oppure è stata ritirata: nel secondo caso conviene cambiare certificato.",
                "“{name}” is a private CA or has been withdrawn: in the latter case, replace the certificate."
            ),
        )
    })
}

fn host(url: &str) -> &str {
    url.split("://").nth(1).unwrap_or(url).split(['/', ':']).next().unwrap_or(url)
}

fn revocation(cert: &X509, issuer: &X509, chain: &[X509], http: &Http) -> Revocation {
    let mut why = Vec::new();
    for url in info::ocsp_urls(cert).iter().take(2) {
        match ocsp(cert, issuer, chain, url, http) {
            Ok(r) => return r,
            Err(e) => why.push(format!("OCSP {}: {e}", host(url))),
        }
    }
    for url in info::crl_urls(cert).iter().take(3) {
        match http.get(url, CRL_MAX).and_then(|b| crl(cert, issuer, &b, url)) {
            Ok(r) => return r,
            Err(e) => why.push(format!("CRL {}: {e}", host(url))),
        }
    }
    if why.is_empty() {
        why.push(t!("il certificato non indica né OCSP né CRL", "the certificate lists neither OCSP nor CRL"));
    }
    Revocation::Unknown { why: why.join("; ") }
}

fn crl(cert: &X509, issuer: &X509, bytes: &[u8], url: &str) -> Result<Revocation, String> {
    let crl = X509Crl::from_der(bytes)
        .or_else(|_| X509Crl::from_pem(bytes))
        .map_err(|_| t!("file non valido", "invalid file"))?;
    let ok = info::same_name(crl.issuer_name(), cert.issuer_name())
        && issuer.public_key().and_then(|k| crl.verify(&k)).unwrap_or(false);
    if !ok {
        return Err(t!("firma non valida", "invalid signature"));
    }
    Ok(analyze::crl_status(&crl, cert, &format!("CRL {}", host(url))))
}

fn ocsp(cert: &X509, issuer: &X509, chain: &[X509], url: &str, http: &Http) -> Result<Revocation, String> {
    let ssl = |e: openssl::error::ErrorStack| e.to_string();
    let id = || OcspCertId::from_cert(MessageDigest::sha1(), cert, issuer);
    let mut req = OcspRequest::new().map_err(ssl)?;
    req.add_id(id().map_err(ssl)?).map_err(ssl)?;
    let body = http.post(url, "application/ocsp-request", &req.to_der().map_err(ssl)?, SMALL)?;
    let resp = OcspResponse::from_der(&body).map_err(|_| t!("risposta non valida", "invalid response"))?;
    if resp.status() != OcspResponseStatus::SUCCESSFUL {
        return Err(t!("la CA ha rifiutato la richiesta", "the CA refused the request"));
    }
    let basic = resp.basic().map_err(ssl)?;
    let mut certs = Stack::new().map_err(ssl)?;
    let mut store = X509StoreBuilder::new().map_err(ssl)?;
    store.set_flags(X509VerifyFlags::PARTIAL_CHAIN).map_err(ssl)?;
    store.add_cert(issuer.clone()).map_err(ssl)?;
    for c in &chain[1..] {
        certs.push(c.clone()).map_err(ssl)?;
    }
    basic
        .verify(&certs, &store.build(), OcspFlag::empty())
        .map_err(|_| t!("firma non valida", "invalid signature"))?;
    let id = id().map_err(ssl)?;
    let s = basic.find_status(&id).ok_or_else(|| t!("certificato non presente nella risposta", "certificate not in the response"))?;
    s.check_validity(300, None).map_err(|_| t!("risposta scaduta", "stale response"))?;
    let via = format!("OCSP {}", host(url));
    match s.status {
        OcspCertStatus::GOOD => Ok(Revocation::Good { via }),
        OcspCertStatus::REVOKED => Ok(Revocation::Revoked {
            when: s.revocation_time.map(|t| t.to_string()).unwrap_or_default(),
            reason: analyze::reason_text(s.reason.as_raw()),
            via,
        }),
        _ => Err(t!("la CA non conosce questo certificato", "the CA does not know this certificate")),
    }
}
