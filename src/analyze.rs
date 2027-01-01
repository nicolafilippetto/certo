//! Mette in relazione gli oggetti caricati e produce la diagnosi.

use crate::algo::{self, Class};
use crate::info;
use crate::load::{Found, Object};
use crate::roots::{Source, TrustStore};
use openssl::pkey::{HasPublic, PKey, PKeyRef, Private};
use openssl::stack::Stack;
use openssl::x509::store::X509StoreBuilder;
use openssl::x509::verify::X509VerifyFlags;
use openssl::x509::{CrlReason, CrlStatus, ReasonCode, X509, X509Crl, X509Ref, X509StoreContext};
use std::collections::HashMap;

pub type Fp = [u8; 32];

pub struct Item {
    pub id: Fp,
    pub source: String,
    pub alias: Option<String>,
    pub object: Object,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Ok,
    Info,
    Warning,
    Error,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub level: Level,
    pub title: String,
    pub detail: String,
    /// Si risolve chiedendo un nuovo certificato.
    pub renew: bool,
}

impl Finding {
    pub fn new(level: Level, title: String, detail: String) -> Self {
        Self { level, title, detail, renew: false }
    }

    pub fn renew(self, yes: bool) -> Self {
        Self { renew: yes, ..self }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// Presente nei file caricati.
    File,
    /// Scaricato con "Controlla online".
    Online,
    /// Trovato negli archivi del PC, ma non nei file caricati.
    System,
    Mozilla,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Signature {
    Valid,
    /// Algoritmo non gestito da OpenSSL (es. firme composite).
    Unverifiable,
}

#[derive(Clone, Debug)]
pub enum Revocation {
    Good { via: String },
    Revoked { when: String, reason: String, via: String },
    Unknown { why: String },
}

pub struct Link {
    pub cert: X509,
    pub origin: Origin,
    /// Firma verificata con il certificato successivo (o con se stesso se root).
    pub signature: Option<Signature>,
    pub revocation: Option<Revocation>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Trust {
    Trusted(Vec<Source>),
    /// Catena completa, ma la root non è fra quelle note: tipico delle CA interne.
    UnknownRoot,
    /// Manca il certificato di questo emittente.
    Missing { issuer: String, urls: Vec<String> },
}

pub struct Identity {
    pub cert: X509,
    pub title: String,
    pub key: Option<Fp>,
    /// Gli elementi caricati che vanno insieme: prima il certificato, poi chiave,
    /// richiesta, catena e CRL. Uno stesso intermedio può servire a più certificati.
    pub members: Vec<Fp>,
    pub chain: Vec<Link>,
    pub trust: Trust,
    pub findings: Vec<Finding>,
}

impl Identity {
    pub fn level(&self) -> Level {
        self.findings.iter().map(|f| f.level).max().unwrap_or(Level::Ok)
    }
}

/// Elementi che non vanno con nessun certificato, ad esempio una chiave e la sua CSR.
pub struct Loose {
    pub members: Vec<Fp>,
    pub findings: Vec<Finding>,
}

impl Loose {
    pub fn level(&self) -> Level {
        self.findings.iter().map(|f| f.level).max().unwrap_or(Level::Ok)
    }
}

#[derive(Default)]
pub struct Report {
    pub identities: Vec<Identity>,
    pub loose: Vec<Loose>,
}

impl Report {
    /// I gruppi: prima i certificati, poi ciò che resta da abbinare.
    pub fn groups(&self) -> impl Iterator<Item = (&[Fp], Level)> {
        let certs = self.identities.iter().map(|i| (&i.members[..], i.level()));
        certs.chain(self.loose.iter().map(|l| (&l.members[..], l.level())))
    }
}

#[derive(Default)]
pub struct Workspace {
    pub items: Vec<Item>,
    pub online_certs: Vec<X509>,
    pub online_revocation: HashMap<Fp, Revocation>,
    pub online_findings: HashMap<Fp, Vec<Finding>>,
}

impl Workspace {
    /// Restituisce quanti oggetti erano nuovi.
    pub fn add(&mut self, source: &str, found: Vec<Found>) -> usize {
        let mut n = 0;
        for f in found {
            let id = f.object.id();
            if self.items.iter().any(|i| i.id == id) {
                continue;
            }
            self.items.push(Item { id, source: source.into(), alias: f.alias, object: f.object });
            n += 1;
        }
        n
    }

    pub fn remove(&mut self, id: &Fp) {
        self.items.retain(|i| &i.id != id);
    }

    pub fn certs(&self) -> impl Iterator<Item = &X509> {
        self.items.iter().filter_map(|i| match &i.object {
            Object::Cert(c) => Some(c),
            _ => None,
        })
    }

    pub fn crls(&self) -> impl Iterator<Item = &X509Crl> {
        self.items.iter().filter_map(|i| match &i.object {
            Object::Crl(c) => Some(c),
            _ => None,
        })
    }

    pub fn analyze(&self, trust: &TrustStore) -> Report {
        let mut report = Report::default();
        let certs: Vec<&X509> = self.certs().collect();
        let leaves: Vec<&X509> = certs
            .iter()
            .copied()
            .filter(|c| {
                self.key_for_cert(c).is_some()
                    || !certs.iter().any(|o| !same_cert(o, c) && !same_subject_key(o, c) && check_issued(o, c).is_ok())
            })
            .collect();
        for leaf in leaves {
            report.identities.push(self.identity(leaf, trust));
        }
        // Prima i certificati veri e propri, poi eventuali CA caricate da sole.
        report.identities.sort_by_key(|i| (i.key.is_none(), info::is_ca(&i.cert)));
        report.loose = self.loose(&report.identities);
        report
    }

    fn key_for_cert(&self, c: &X509Ref) -> Option<Fp> {
        let spki = c.public_key().ok()?;
        self.items.iter().find(|i| matches!(&i.object, Object::Key(k) if k.public_eq(&spki))).map(|i| i.id)
    }

    fn identity(&self, leaf: &X509, trust: &TrustStore) -> Identity {
        let (path, status) = self.best_path(leaf, trust);
        let mut chain: Vec<Link> = Vec::new();
        for (i, (cert, origin)) in path.iter().enumerate() {
            let issuer = path.get(i + 1).map(|n| &n.0).or_else(|| info::is_self_issued(cert).then_some(cert));
            chain.push(Link {
                cert: cert.clone(),
                origin: *origin,
                signature: issuer.and_then(|s| check_issued(cert, s).ok()),
                revocation: self.revocation(cert, issuer),
            });
        }
        let mut members = vec![Object::Cert(leaf.clone()).id()];
        if let Ok(k) = leaf.public_key() {
            members.extend(self.with_key(&k));
        }
        members.extend(chain.iter().skip(1).filter(|l| l.origin == Origin::File).map(|l| Object::Cert(l.cert.clone()).id()));
        let issued = |crl: &X509Crl| chain.iter().any(|l| info::same_name(l.cert.issuer_name(), crl.issuer_name()));
        members.extend(self.items.iter().filter(|i| matches!(&i.object, Object::Crl(c) if issued(c))).map(|i| i.id));
        let mut id = Identity {
            title: info::cert_title(leaf),
            cert: leaf.clone(),
            key: self.key_for_cert(leaf),
            members,
            chain,
            trust: status,
            findings: vec![],
        };
        id.findings = self.findings(&id, trust);
        id.findings.sort_by_key(|f| std::cmp::Reverse(f.level));
        id
    }

    /// Chiave privata, chiave pubblica e richieste con questa chiave, in quest'ordine.
    fn with_key<T: HasPublic>(&self, k: &PKeyRef<T>) -> Vec<Fp> {
        let mut found: Vec<(u8, Fp)> = self
            .items
            .iter()
            .filter_map(|i| match &i.object {
                Object::Key(o) if o.public_eq(k) => Some((0, i.id)),
                Object::PublicKey(o) if o.public_eq(k) => Some((1, i.id)),
                Object::Csr(r) if r.public_key().is_ok_and(|o| o.public_eq(k)) => Some((2, i.id)),
                _ => None,
            })
            .collect();
        found.sort_by_key(|f| f.0);
        found.into_iter().map(|f| f.1).collect()
    }

    fn candidates<'a>(&'a self, trust: &'a TrustStore) -> impl Iterator<Item = (&'a X509, Origin)> {
        self.certs()
            .map(|c| (c, Origin::File))
            .chain(self.online_certs.iter().map(|c| (c, Origin::Online)))
            .chain(trust.intermediates.iter().map(|c| (c, Origin::System)))
            .chain(trust.roots.iter().map(|(c, s)| {
                (c, if *s == Source::System { Origin::System } else { Origin::Mozilla })
            }))
    }

    /// Cerca il percorso migliore: attendibile > completo > interrotto.
    fn best_path(&self, leaf: &X509, trust: &TrustStore) -> (Vec<(X509, Origin)>, Trust) {
        let mut best: Option<(u8, Vec<(X509, Origin)>, Trust)> = None;
        let mut budget = 400;
        self.walk(vec![(leaf.clone(), Origin::File)], trust, &mut best, &mut budget);
        let (_, path, status) = best.expect("walk produce sempre almeno un risultato");
        (path, status)
    }

    fn walk(
        &self,
        path: Vec<(X509, Origin)>,
        trust: &TrustStore,
        best: &mut Option<(u8, Vec<(X509, Origin)>, Trust)>,
        budget: &mut u32,
    ) {
        let top = path.last().expect("mai vuoto").0.clone();
        let mut offer = |rank: u8, path: &Vec<(X509, Origin)>, t: Trust| {
            // Fra catene complete vince la più corta, fra quelle interrotte la più lunga.
            let better = |p: &Vec<_>| if rank == 2 { path.len() > p.len() } else { path.len() < p.len() };
            if best.as_ref().is_none_or(|(r, p, _)| rank < *r || (rank == *r && better(p))) {
                *best = Some((rank, path.clone(), t));
            }
        };
        let sources = trust.sources(&top);
        if !sources.is_empty() && (path.len() > 1 || info::is_self_issued(&top)) {
            // Anche una versione "cross-signed" vale come ancora: stessa chiave e stesso nome.
            return offer(0, &path, Trust::Trusted(sources));
        }
        if info::is_self_issued(&top) && check_issued(&top, &top).is_ok() {
            return offer(1, &path, Trust::UnknownRoot);
        }
        offer(2, &path, Trust::Missing {
            issuer: info::short_name(top.issuer_name()),
            urls: info::issuer_urls(&top),
        });
        if path.len() >= 10 || *budget == 0 {
            return;
        }
        let mut seen: Vec<Fp> = path.iter().map(|(c, _)| info::fingerprint(c)).collect();
        for (c, origin) in self.candidates(trust) {
            if check_issued(&top, c).is_err() {
                continue;
            }
            let fp = info::fingerprint(c);
            if seen.contains(&fp) {
                continue;
            }
            seen.push(fp);
            *budget = budget.saturating_sub(1);
            let mut next = path.clone();
            next.push((c.clone(), origin));
            self.walk(next, trust, best, budget);
        }
    }

    fn revocation(&self, cert: &X509, issuer: Option<&X509>) -> Option<Revocation> {
        let issuer = issuer?;
        if same_cert(cert, issuer) {
            return None;
        }
        let key = issuer.public_key().ok();
        let mut result = None;
        for crl in self.crls() {
            if !info::same_name(crl.issuer_name(), cert.issuer_name()) {
                continue;
            }
            match key.as_ref().map(|k| crl.verify(k)) {
                Some(Ok(true)) => {}
                _ => continue,
            }
            let r = crl_status(crl, cert, &t!("file CRL", "CRL file"));
            if matches!(r, Revocation::Revoked { .. }) {
                return Some(r);
            }
            result = Some(r);
        }
        self.online_revocation.get(&info::fingerprint(cert)).cloned().or(result)
    }

    fn findings(&self, id: &Identity, trust: &TrustStore) -> Vec<Finding> {
        let mut out = Vec::new();
        let ca = info::is_ca(&id.cert);
        self.key_findings(id, ca, &mut out);
        chain_findings(id, &mut out);
        for (n, link) in id.chain.iter().enumerate() {
            cert_findings(link, n, ca, trust, &mut out);
        }
        if let Some(extra) = self.online_findings.get(&info::fingerprint(&id.cert)) {
            out.extend(extra.iter().cloned());
        }
        out
    }

    fn key_findings(&self, id: &Identity, ca: bool, out: &mut Vec<Finding>) {
        if id.key.is_some() {
            out.push(Finding::new(
                Level::Ok,
                t!("La chiave privata è quella giusta", "The private key matches"),
                t!("La chiave caricata corrisponde a questo certificato.", "The loaded key belongs to this certificate."),
            ));
            return;
        }
        // Non c'entrano le chiavi degli altri certificati né quelle in attesa della CA
        // (con la loro CSR): conta solo una chiave rimasta da sola.
        let requested = |k: &PKey<Private>| self.items.iter().any(|i| matches!(&i.object, Object::Csr(r) if r.public_key().is_ok_and(|p| p.public_eq(k))));
        let spare = self.items.iter().any(|i| matches!(&i.object, Object::Key(k) if !self.certs().any(|c| key_matches(k, c)) && !requested(k)));
        if spare && !ca {
            out.push(Finding::new(
                Level::Error,
                t!("La chiave privata non corrisponde", "The private key does not match"),
                t!(
                    "Nessuna delle chiavi caricate appartiene a questo certificato. Cerca la chiave generata insieme alla richiesta (CSR); se è andata persa, crea una nuova richiesta e fai riemettere il certificato.",
                    "None of the loaded keys belongs to this certificate. Look for the key generated along with the request (CSR); if it is lost, create a new request and have the certificate reissued."
                ),
            ).renew(true));
        } else if !ca {
            out.push(Finding::new(
                Level::Info,
                t!("Chiave privata non caricata", "Private key not loaded"),
                t!(
                    "Aggiungila per verificare che corrisponda e per creare un PFX.",
                    "Add it to check that it matches and to create a PFX."
                ),
            ));
        }
    }

    fn loose(&self, identities: &[Identity]) -> Vec<Loose> {
        let mut seen: Vec<Fp> = identities.iter().flat_map(|i| i.members.iter().copied()).collect();
        let mut out = Vec::new();
        // Prima le chiavi: raccolgono la loro richiesta e la chiave pubblica.
        let (keys, others): (Vec<&Item>, Vec<&Item>) = self.items.iter().partition(|i| matches!(i.object, Object::Key(_)));
        for i in keys.into_iter().chain(others) {
            if seen.contains(&i.id) {
                continue;
            }
            let mut members = match &i.object {
                Object::Key(k) => self.with_key(k),
                _ => vec![i.id],
            };
            // La richiesta per prima: ha il nome del sito.
            let is_csr = |id: &Fp| self.items.iter().any(|o| o.id == *id && matches!(o.object, Object::Csr(_)));
            members.sort_by_key(|id| !is_csr(id));
            seen.extend(&members);
            let damaged = self.items.iter().any(|o| {
                members.contains(&o.id) && matches!(&o.object, Object::Csr(r) if !r.public_key().is_ok_and(|k| r.verify(&k).unwrap_or(false)))
            });
            let csr = members.first().is_some_and(is_csr);
            let finding = match &i.object {
                _ if damaged => Finding::new(
                    Level::Warning,
                    t!("Firma della richiesta non verificata", "Request signature not verified"),
                    t!("La richiesta (CSR) è danneggiata o usa un algoritmo non gestito. Non inviarla alla CA: creane una nuova.", "The request (CSR) is damaged or uses an unsupported algorithm. Do not send it to the CA: create a new one."),
                ),
                Object::Key(_) if csr => Finding::new(
                    Level::Ok,
                    t!("Chiave e richiesta (CSR) corrispondono", "Key and request (CSR) match"),
                    t!("In attesa del certificato firmato dalla CA: quando arriva, aggiungilo qui.", "Waiting for the certificate signed by the CA: add it here when it arrives."),
                ),
                Object::Key(_) => Finding::new(
                    Level::Warning,
                    t!("Chiave senza certificato", "Key without a certificate"),
                    t!("Non corrisponde a nessun certificato caricato. Aggiungi quello giusto, oppure togli la chiave dall'elenco.", "It does not match any loaded certificate. Add the right one, or remove the key from the list."),
                ),
                Object::Csr(_) => Finding::new(
                    Level::Info,
                    t!("Richiesta senza chiave", "Request without its key"),
                    t!("La richiesta è integra e puoi inviarla alla CA. Aggiungi la sua chiave privata per verificare che corrisponda.", "The request is intact and can be sent to the CA. Add its private key to check that it matches."),
                ),
                Object::PublicKey(_) => Finding::new(
                    Level::Info,
                    t!("Chiave pubblica non abbinata", "Unmatched public key"),
                    t!("Non corrisponde a nessun certificato e a nessuna chiave privata caricati.", "It does not match any loaded certificate or private key."),
                ),
                Object::Crl(crl) => {
                    let who = info::short_name(crl.issuer_name());
                    Finding::new(
                        Level::Info,
                        t!("CRL non pertinente", "Unrelated CRL"),
                        t!("L'elenco di revoche è di «{who}», che non ha emesso i certificati caricati.", "The revocation list is from “{who}”, which did not issue the loaded certificates."),
                    )
                }
                Object::Cert(_) => Finding::new(
                    Level::Info,
                    t!("Certificato non utilizzato", "Certificate not used"),
                    t!("La catena è già completa senza questo certificato: puoi toglierlo dall'elenco.", "The chain is already complete without this certificate: you can remove it from the list."),
                ),
            };
            out.push(Loose { members, findings: vec![finding] });
        }
        out
    }
}

/// Curve sotto i 384 bit: deprecate dal NIST il 30/12/2026, non ammesse dopo il 2027.
fn small_curve(c: &X509Ref) -> bool {
    use openssl::pkey::Id;
    c.public_key().is_ok_and(|k| k.id() == Id::ED25519 || k.id() == Id::EC && k.bits() < 384)
}

/// 15 marzo 2027: Chrome e Apple smettono di accettare le CA pubbliche con chiave P-256.
const P256_CA_BLOCK: i64 = 1_805_068_800;

/// La catena pubblica passa da una CA P-256 e il certificato durerà oltre il blocco?
fn blocked_ca(id: &Identity) -> bool {
    let public = matches!(&id.trust, Trust::Trusted(s) if s.contains(&Source::Mozilla));
    public
        && id.chain.iter().skip(1).any(|l| info::cert_algos(&l.cert).key.name == "ECC P-256")
        && info::unix(id.cert.not_after()).is_some_and(|e| e > P256_CA_BLOCK.max(info::now()))
}

fn key_matches<T: HasPublic>(k: &PKeyRef<T>, c: &X509Ref) -> bool {
    c.public_key().is_ok_and(|p| p.public_eq(k))
}

pub fn same_cert(a: &X509Ref, b: &X509Ref) -> bool {
    info::fingerprint(a) == info::fingerprint(b)
}

/// Stessa CA in due versioni (rinnovata o cross-signed).
fn same_subject_key(a: &X509Ref, b: &X509Ref) -> bool {
    info::same_name(a.subject_name(), b.subject_name()) && info::cert_spki(a) == info::cert_spki(b)
}

/// `cert` è stato emesso da `issuer`? Controlla nome, identificativi e firma.
pub fn check_issued(cert: &X509Ref, issuer: &X509Ref) -> Result<Signature, ()> {
    if !info::same_name(cert.issuer_name(), issuer.subject_name()) {
        return Err(());
    }
    if let (Some(a), Some(s)) = (cert.authority_key_id(), issuer.subject_key_id())
        && a.as_slice() != s.as_slice()
    {
        return Err(());
    }
    match issuer.public_key() {
        Ok(k) => match cert.verify(&k) {
            Ok(true) => Ok(Signature::Valid),
            _ => Err(()),
        },
        Err(_) => {
            // Senza la chiave non si può dire né sì né no: valgono nome e identificativi.
            let _ = openssl::error::ErrorStack::get();
            Ok(Signature::Unverifiable)
        }
    }
}

pub fn crl_status(crl: &X509Crl, cert: &X509, via: &str) -> Revocation {
    if crl.next_update().and_then(info::unix).is_some_and(|t| t < info::now()) {
        // Una revoca resta valida anche se l'elenco è vecchio; un "buono" no.
        if !matches!(crl.get_by_cert(cert), CrlStatus::Revoked(_)) {
            let d = crl.next_update().map(info::date).unwrap_or_default();
            return Revocation::Unknown { why: t!("la CRL è scaduta il {d}", "the CRL expired on {d}") };
        }
    }
    match crl.get_by_cert(cert) {
        CrlStatus::Revoked(r) => Revocation::Revoked {
            when: info::date(r.revocation_date()),
            reason: r
                .extension::<ReasonCode>()
                .ok()
                .flatten()
                .and_then(|(_, e)| e.get_i64().ok())
                .map(|n| reason_text(CrlReason::from_raw(n as i32).as_raw()))
                .unwrap_or_default(),
            via: via.into(),
        },
        _ => Revocation::Good { via: via.into() },
    }
}

pub fn reason_text(code: i32) -> String {
    match code {
        1 => t!("chiave compromessa", "key compromised"),
        2 => t!("CA compromessa", "CA compromised"),
        3 => t!("affiliazione cambiata", "affiliation changed"),
        4 => t!("sostituito", "superseded"),
        5 => t!("cessata attività", "cessation of operation"),
        6 => t!("sospeso", "on hold"),
        9 => t!("privilegi revocati", "privilege withdrawn"),
        _ => t!("motivo non indicato", "no reason given"),
    }
}

const OS: &str = if cfg!(windows) { "Windows" } else { "Linux" };

fn chain_findings(id: &Identity, out: &mut Vec<Finding>) {
    match &id.trust {
        Trust::Trusted(src) => {
            let who = match (src.contains(&Source::System), src.contains(&Source::Mozilla)) {
                (true, true) => t!("{OS} e Mozilla", "{OS} and Mozilla"),
                (true, false) => t!("{OS} su questo PC", "{OS} on this PC"),
                _ => "Mozilla".into(),
            };
            out.push(Finding::new(
                Level::Ok,
                t!("Catena completa e attendibile", "Complete and trusted chain"),
                t!("La root è riconosciuta da {who}.", "The root is recognized by {who}."),
            ));
            if blocked_ca(id) {
                out.push(Finding::new(
                    Level::Warning,
                    t!("La CA usa una chiave P-256", "The CA uses a P-256 key"),
                    t!(
                        "Chrome e Apple hanno annunciato che dal 15 marzo 2027 bloccheranno queste catene. Chiedi alla CA un certificato con catena RSA o P-384.",
                        "Chrome and Apple announced they will block these chains from 15 March 2027. Ask the CA for a certificate with an RSA or P-384 chain."
                    ),
                ));
            }
            if !src.contains(&Source::System) && cfg!(not(windows)) {
                out.push(Finding::new(
                    Level::Info,
                    t!("Root non presente in questo sistema", "Root not in this system"),
                    t!(
                        "È nell'elenco Mozilla, ma non in quello di questo PC: aggiorna il pacchetto ca-certificates.",
                        "It is in Mozilla's list but not in this PC's: update the ca-certificates package."
                    ),
                ));
            }
            if !src.contains(&Source::System) && cfg!(windows) {
                out.push(Finding::new(
                    Level::Info,
                    t!("Root non ancora presente in Windows", "Root not in Windows yet"),
                    t!(
                        "È nell'elenco Mozilla. Di norma Windows la scarica da solo quando serve; su server senza Internet va installata a mano.",
                        "It is in Mozilla's list. Windows normally downloads it on demand; on servers without Internet access it must be installed manually."
                    ),
                ));
            }
        }
        Trust::UnknownRoot if id.chain.len() == 1 => out.push(Finding::new(
            Level::Warning,
            t!("Certificato autofirmato", "Self-signed certificate"),
            t!(
                "Browser e client lo segnaleranno come non sicuro, a meno di installarlo su ogni PC. Per un sito pubblico crea una richiesta e falla firmare da una CA.",
                "Browsers and clients will flag it as unsafe unless it is installed on every PC. For a public site, create a request and have a CA sign it."
            ),
        ).renew(true)),
        Trust::UnknownRoot => out.push(Finding::new(
            Level::Warning,
            t!("Catena completa, ma root non riconosciuta", "Complete chain, but unknown root"),
            t!(
                "Normale per una CA aziendale interna: la root va installata sui PC che si collegano.",
                "Expected for an internal company CA: the root must be installed on connecting PCs."
            ),
        )),
        Trust::Missing { issuer, urls } => {
            let online = !urls.is_empty();
            // Se c'è già un intermedio, di solito quella che manca è solo la root.
            out.push(if id.chain.len() > 1 || info::is_ca(&id.cert) {
                Finding::new(
                    Level::Warning,
                    t!("Root non trovata: «{issuer}»", "Root not found: “{issuer}”"),
                    if online {
                        t!(
                            "Non è fra i file né fra quelle note. Premi «Controlla online» per capire se manca ancora un intermedio.",
                            "It is neither in the files nor among the known ones. Press “Check online” to see whether an intermediate is still missing."
                        )
                    } else {
                        t!(
                            "Normale per una CA aziendale interna: aggiungi qui la sua root per verificare la catena fino in fondo.",
                            "Expected for an internal company CA: add its root here to verify the whole chain."
                        )
                    },
                )
            } else {
                Finding::new(
                    Level::Error,
                    t!("Catena interrotta: manca «{issuer}»", "Broken chain: “{issuer}” is missing"),
                    if online {
                        t!("Premi «Controlla online» per scaricarlo dalla CA.", "Press “Check online” to download it from the CA.")
                    } else {
                        t!("Chiedilo alla CA e aggiungilo qui.", "Ask the CA for it and add it here.")
                    },
                )
            });
        }
    }
    let absent: Vec<String> = id
        .chain
        .iter()
        .skip(1)
        .filter(|l| l.origin != Origin::File && !info::is_self_issued(&l.cert))
        .map(|l| info::cert_title(&l.cert))
        .collect();
    if !absent.is_empty() {
        let names = absent.join(", ");
        out.push(Finding::new(
            Level::Warning,
            t!("L'intermedio non è nei tuoi file", "The intermediate is not in your files"),
            t!(
                "«{names}» è stato trovato altrove. Il server deve inviarlo: con «Esporta» viene aggiunto da solo.",
                "“{names}” was found elsewhere. The server must send it: “Export” adds it automatically."
            ),
        ));
    }
    if id.chain.iter().any(|l| l.signature == Some(Signature::Unverifiable)) {
        out.push(Finding::new(
            Level::Warning,
            t!("Firma non verificabile", "Signature cannot be verified"),
            t!(
                "Usa un algoritmo troppo recente o sperimentale: la catena è ricostruita solo dai nomi. Per ora usalo solo in ambienti di prova.",
                "It uses a very new or experimental algorithm: the chain is rebuilt from names only. For now, use it in test environments only."
            ),
        ));
    } else if id.chain.len() > 1
        && !matches!(id.trust, Trust::Missing { .. })
        && let Some(problem) = openssl_verify(id)
    {
        out.push(Finding::new(Level::Error, t!("La catena non è valida", "The chain is not valid"), t!("{problem} Chiedi alla CA i certificati intermedi corretti.", "{problem} Ask the CA for the correct intermediate certificates.")));
    }
}

/// Controllo finale con le regole complete di OpenSSL (vincoli CA, lunghezza, nomi...).
fn openssl_verify(id: &Identity) -> Option<String> {
    let run = || -> Result<Option<String>, openssl::error::ErrorStack> {
        let mut store = X509StoreBuilder::new()?;
        store.add_cert(id.chain.last().expect("non vuota").cert.clone())?;
        // Le date hanno un avviso dedicato, più chiaro.
        store.set_flags(X509VerifyFlags::PARTIAL_CHAIN | X509VerifyFlags::NO_CHECK_TIME)?;
        let store = store.build();
        let mut others = Stack::new()?;
        for l in &id.chain[1..] {
            others.push(l.cert.clone())?;
        }
        let mut ctx = X509StoreContext::new()?;
        ctx.init(&store, &id.cert, &others, |c| {
            Ok(if c.verify_cert()? { None } else { Some(verify_error(c.error().as_raw(), c.error().error_string())) })
        })
    };
    run().unwrap_or_else(|e| Some(e.to_string()))
}

fn verify_error(code: i32, original: &str) -> String {
    match code {
        24 | 79 => t!("Un certificato della catena non è autorizzato a emetterne altri.", "A certificate in the chain is not allowed to issue others."),
        25 => t!("La CA ha superato il numero di livelli consentito.", "The CA path length limit has been exceeded."),
        47 | 48 => t!("I nomi violano i vincoli imposti dalla CA.", "The names violate the constraints set by the CA."),
        66 | 67 => t!("Una chiave della catena è troppo corta per essere sicura.", "A key in the chain is too short to be secure."),
        68 => t!("Una firma della catena usa un algoritmo insicuro.", "A signature in the chain uses an insecure algorithm."),
        _ => original.to_string(),
    }
}

fn cert_findings(l: &Link, position: usize, leaf_is_ca: bool, trust: &TrustStore, out: &mut Vec<Finding>) {
    let c = &l.cert;
    let name = info::cert_title(c);
    let leaf = position == 0;
    let root = info::is_self_issued(c);
    let day = 86400;
    let now = info::now();
    if let Some(end) = info::unix(c.not_after()) {
        let days = (end - now).div_euclid(day);
        let date = info::date(c.not_after());
        if end < now {
            let ago = -days;
            out.push(Finding::new(
                Level::Error,
                t!("«{name}» è scaduto", "“{name}” has expired"),
                if leaf {
                    t!(
                        "Scaduto il {date} ({ago} giorni fa). Crea una nuova richiesta e fallo riemettere dalla CA.",
                        "Expired on {date} ({ago} days ago). Create a new request and have the CA reissue it."
                    )
                } else {
                    t!(
                        "Scaduto il {date} ({ago} giorni fa). Premi «Controlla online» per cercare la versione rinnovata, oppure chiedila alla CA.",
                        "Expired on {date} ({ago} days ago). Press “Check online” to look for the renewed version, or ask the CA for it."
                    )
                },
            ).renew(leaf));
        } else if leaf {
            let (level, title) = if days < 30 {
                (Level::Warning, t!("Scade fra {days} giorni", "Expires in {days} days"))
            } else {
                (Level::Ok, t!("Valido per altri {days} giorni", "Valid for {days} more days"))
            };
            let soon = level == Level::Warning;
            let detail = if soon {
                t!("Scadenza: {date}. Prepara il rinnovo adesso, per non restare fermo.", "Expiry: {date}. Prepare the renewal now to avoid an outage.")
            } else {
                t!("Scadenza: {date}.", "Expiry: {date}.")
            };
            out.push(Finding::new(level, title, detail).renew(soon));
        } else if days < 30 {
            out.push(Finding::new(
                Level::Warning,
                t!("«{name}» scade fra {days} giorni", "“{name}” expires in {days} days"),
                t!("Scadenza: {date}. Premi «Controlla online» per cercare la versione rinnovata.", "Expiry: {date}. Press “Check online” to look for the renewed version."),
            ));
        }
    }
    if info::unix(c.not_before()).is_some_and(|s| s > now) {
        let date = info::date(c.not_before());
        out.push(Finding::new(
            Level::Error,
            t!("«{name}» non è ancora valido", "“{name}” is not valid yet"),
            t!("Lo sarà dal {date}: aspetta quel giorno per installarlo. Se la data è già passata, l'orologio del PC è sbagliato.", "It will be from {date}: wait until then to install it. If that date has passed, the PC clock is wrong."),
        ));
    }
    if trust.is_disallowed(c) {
        out.push(Finding::new(
            Level::Error,
            t!("«{name}» è bloccato da Windows", "“{name}” is blocked by Windows"),
            t!("È nell'elenco dei certificati non attendibili di questo PC. Non usarlo: chiedi un certificato a un'altra CA.", "It is in this PC's list of untrusted certificates. Do not use it: get a certificate from another CA."),
        ).renew(leaf));
    }
    let algos = info::cert_algos(c);
    if !root && algo::is_weak_hash(&algos.signature_oid) {
        let alg = &algos.signature.name;
        out.push(Finding::new(
            Level::Error,
            t!("«{name}» ha una firma insicura", "“{name}” has an insecure signature"),
            if leaf {
                t!("Usa {alg}, rifiutato dai browser e dai sistemi moderni. Fallo riemettere con SHA-256 o superiore.", "It uses {alg}, rejected by browsers and modern systems. Have it reissued with SHA-256 or better.")
            } else {
                t!("Usa {alg}, rifiutato dai browser e dai sistemi moderni. Chiedi alla CA una catena aggiornata.", "It uses {alg}, rejected by browsers and modern systems. Ask the CA for an updated chain.")
            },
        ).renew(leaf));
    }
    if let Ok(k) = c.public_key()
        && matches!(k.id(), openssl::pkey::Id::RSA | openssl::pkey::Id::RSA_PSS)
        && k.bits() < 2048
    {
        let bits = k.bits();
        out.push(Finding::new(
            Level::Error,
            t!("«{name}» ha una chiave troppo corta", "“{name}” has a key that is too short"),
            if leaf {
                t!("RSA {bits} bit: il minimo accettato è 2048. Crea una nuova richiesta con una chiave più lunga.", "RSA {bits} bit: the accepted minimum is 2048. Create a new request with a longer key.")
            } else {
                t!("RSA {bits} bit: il minimo accettato è 2048. Chiedi alla CA una catena aggiornata.", "RSA {bits} bit: the accepted minimum is 2048. Ask the CA for an updated chain.")
            },
        ).renew(leaf));
    }
    if leaf && small_curve(c) && info::unix(c.not_after()).is_none_or(|e| e > now) {
        let alg = &algos.key.name;
        out.push(Finding::new(
            Level::Info,
            t!("Chiave da cambiare al prossimo rinnovo", "Change the key at the next renewal"),
            t!(
                "{alg} funziona ancora, ma dal 30 dicembre 2026 il NIST la sconsiglia e dopo il 2027 non la ammette più. Passa a RSA o ECC P-384.",
                "{alg} still works, but NIST deprecated it on 30 December 2026 and disallows it after 2027. Move to RSA or ECC P-384."
            ),
        ));
    }
    if leaf && !leaf_is_ca && info::sans(c.subject_alt_names()).is_empty() {
        out.push(Finding::new(
            Level::Warning,
            t!("Nessun nome alternativo (SAN)", "No alternative names (SAN)"),
            t!("I browser ignorano il CN: per un sito web questo certificato non funziona. Crea una nuova richiesta: Certo aggiunge i nomi da solo.", "Browsers ignore the CN: this certificate will not work for a website. Create a new request: Certo adds the names automatically."),
        ).renew(true));
    }
    match &l.revocation {
        Some(Revocation::Revoked { when, reason, via }) => {
            let why = if reason.is_empty() { String::new() } else { format!(" – {reason}") };
            out.push(Finding::new(
                Level::Error,
                t!("«{name}» è stato revocato", "“{name}” has been revoked"),
                if leaf {
                    t!(
                        "Revocato il {when}{why} (fonte: {via}). Toglilo dai server e sostituiscilo con uno nuovo, con una chiave nuova.",
                        "Revoked on {when}{why} (source: {via}). Remove it from the servers and replace it with a new one, using a new key."
                    )
                } else {
                    t!(
                        "Revocato il {when}{why} (fonte: {via}). Chiedi alla CA un nuovo certificato con una catena valida.",
                        "Revoked on {when}{why} (source: {via}). Ask the CA for a new certificate with a valid chain."
                    )
                },
            ).renew(true));
        }
        Some(Revocation::Good { via }) if leaf => out.push(Finding::new(
            Level::Ok,
            t!("Non revocato", "Not revoked"),
            t!("Fonte: {via}.", "Source: {via}."),
        )),
        Some(Revocation::Unknown { why }) => out.push(Finding::new(
            Level::Info,
            t!("Revoca di «{name}» non verificabile", "Revocation of “{name}” could not be checked"),
            t!("Motivo: {why}. Riprova più tardi o chiedi conferma alla CA.", "Reason: {why}. Try again later or check with the CA."),
        )),
        _ => {}
    }
    if leaf {
        let text = match (algos.key.class, algos.signature.class, algos.alt_signature) {
            (Class::Composite, _, _) | (_, Class::Composite, _) => Some(t!(
                "Unisce un algoritmo classico e uno post-quantum. È ancora una bozza IETF: pochi sistemi lo accettano.",
                "It combines a classic and a post-quantum algorithm. Still an IETF draft: few systems accept it."
            )),
            (_, _, true) => Some(t!(
                "È collegato a una seconda firma o a un secondo certificato, tipico delle transizioni al post-quantum.",
                "It is linked to a second signature or certificate, typical of post-quantum transitions."
            )),
            (Class::PostQuantum, _, _) | (_, Class::PostQuantum, _) => Some(t!(
                "Resistente ai computer quantistici. Verifica che server e client lo supportino.",
                "Resistant to quantum computers. Check that servers and clients support it."
            )),
            _ => None,
        };
        if let Some(text) = text {
            out.push(Finding::new(Level::Info, t!("Certificato post-quantum", "Post-quantum certificate"), text));
        }
    }
}
