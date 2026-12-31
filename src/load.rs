//! Riconoscimento automatico di qualunque file con certificati o chiavi.

use crate::der;
use crate::info;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use openssl::pkcs7::Pkcs7;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{PKey, Private, Public};
use openssl::x509::{X509, X509Crl, X509Req};
use zeroize::Zeroizing;

pub enum Object {
    Cert(X509),
    Key(PKey<Private>),
    PublicKey(PKey<Public>),
    Csr(X509Req),
    Crl(X509Crl),
}

impl Object {
    /// Identità dell'oggetto, per non caricarlo due volte.
    pub fn id(&self) -> [u8; 32] {
        let (tag, der) = match self {
            Object::Cert(c) => (0u8, c.to_der()),
            Object::Key(k) => (1, k.public_key_to_der()),
            Object::PublicKey(k) => (2, k.public_key_to_der()),
            Object::Csr(r) => (3, r.to_der()),
            Object::Crl(c) => (4, c.to_der()),
        };
        let mut data = vec![tag];
        data.extend(der.unwrap_or_default());
        info::sha256(&data)
    }
}

pub struct Found {
    pub object: Object,
    pub alias: Option<String>,
}

#[derive(Default)]
pub struct Loaded {
    pub objects: Vec<Found>,
    /// Avvisi da mostrare (es. un blocco danneggiato in mezzo a blocchi buoni).
    pub notes: Vec<String>,
    /// C'è almeno un contenuto cifrato non ancora aperto.
    pub locked: bool,
}

impl Loaded {
    fn push(&mut self, object: Object) {
        self.objects.push(Found { object, alias: None });
    }
    fn is_empty(&self) -> bool {
        self.objects.is_empty() && !self.locked
    }
}

/// `password`: `None` al primo tentativo. Se il risultato è `locked` va chiesta
/// la password e ripetuta la chiamata sugli stessi byte.
pub fn load(bytes: &[u8], password: Option<&str>) -> Result<Loaded, String> {
    if bytes.is_empty() {
        return Err(t!("Il file è vuoto.", "The file is empty."));
    }
    if bytes.starts_with(&[0xfe, 0xed, 0xfe, 0xed]) || bytes.starts_with(&[0xce, 0xce, 0xce, 0xce]) {
        return Err(t!(
            "È un keystore Java nel vecchio formato JKS/JCEKS, non ancora supportato. Convertilo con: keytool -importkeystore -srckeystore file.jks -destkeystore file.p12 -deststoretype pkcs12",
            "This is a Java keystore in the old JKS/JCEKS format, not supported yet. Convert it with: keytool -importkeystore -srckeystore file.jks -destkeystore file.p12 -deststoretype pkcs12"
        ));
    }
    let mut out = Loaded::default();
    let text = decode_text(bytes);
    if let Some(text) = text.as_deref().filter(|t| t.contains("-----BEGIN ")) {
        load_pem(text, password, &mut out);
        if out.is_empty() {
            return Err(out.notes.into_iter().next().unwrap_or_else(unknown));
        }
        return Ok(out);
    }
    if load_der(bytes, password, &mut out) {
        return Ok(out);
    }
    // Base64 incollato senza le righe BEGIN/END.
    if let Some(text) = text {
        let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() > 64
            && let Ok(der) = B64.decode(&compact)
            && load_der(&der, password, &mut out)
        {
            return Ok(out);
        }
    }
    Err(unknown())
}

fn unknown() -> String {
    t!(
        "Non contiene certificati, chiavi o richieste riconoscibili (oppure è danneggiato).",
        "No recognizable certificates, keys or requests (or the file is damaged)."
    )
}

/// UTF-8 (con o senza BOM) o UTF-16, come salvato da alcuni editor Windows.
fn decode_text(bytes: &[u8]) -> Option<String> {
    let utf16 = |f: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes[2..].chunks_exact(2).map(|c| f([c[0], c[1]])).collect();
        String::from_utf16(&units).ok()
    };
    match bytes {
        [0xff, 0xfe, ..] => utf16(u16::from_le_bytes),
        [0xfe, 0xff, ..] => utf16(u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => Some(String::from_utf8_lossy(rest).into_owned()),
        [0x30, b, ..] if *b >= 0x80 => None, // DER
        _ => Some(String::from_utf8_lossy(bytes).into_owned()),
    }
}

struct Block {
    label: String,
    legacy_encrypted: bool,
    /// Blocco riscritto in forma pulita per OpenSSL.
    pem: Zeroizing<String>,
    der: Option<Zeroizing<Vec<u8>>>,
}

/// Lettura tollerante: spazi a inizio riga, righe di lunghezza qualsiasi,
/// blocchi attaccati senza a capo, `\n` letterali da JSON/YAML.
fn pem_blocks(text: &str) -> Vec<Block> {
    let unescaped;
    let mut rest = if text.contains("\\n") {
        unescaped = text.replace("\\r", "").replace("\\n", "\n");
        unescaped.as_str()
    } else {
        text
    };
    let mut out = Vec::new();
    while let Some(i) = rest.find("-----BEGIN ") {
        rest = &rest[i + 11..];
        let Some(e) = rest.find("-----") else { break };
        let label = rest[..e].trim().to_string();
        rest = &rest[e + 5..];
        let body = match rest.find("-----END ") {
            Some(e) => {
                let b = &rest[..e];
                rest = &rest[e + 9..];
                b
            }
            None => std::mem::take(&mut rest),
        };
        let mut headers = String::new();
        let mut data = Zeroizing::new(String::new());
        for line in body.lines().map(str::trim) {
            if line.contains(':') {
                headers.push_str(line);
                headers.push('\n');
            } else {
                data.extend(line.chars().filter(|c| !c.is_whitespace()));
            }
        }
        let mut pem = Zeroizing::new(String::with_capacity(body.len() + 128));
        pem.push_str(&format!("-----BEGIN {label}-----\n"));
        if !headers.is_empty() {
            pem.push_str(&headers);
            pem.push('\n');
        }
        for chunk in data.as_bytes().chunks(64) {
            pem.push_str(&String::from_utf8_lossy(chunk));
            pem.push('\n');
        }
        pem.push_str(&format!("-----END {label}-----\n"));
        out.push(Block {
            legacy_encrypted: headers.contains("ENCRYPTED"),
            der: B64.decode(data.as_bytes()).ok().map(Zeroizing::new),
            label,
            pem,
        });
    }
    out
}

fn load_pem(text: &str, password: Option<&str>, out: &mut Loaded) {
    for b in pem_blocks(text) {
        let label = b.label.as_str();
        let Some(der) = b.der.as_ref().map(|d| d.as_slice()) else {
            out.notes.push(damaged(label));
            continue;
        };
        let ok = match label {
            "CERTIFICATE" | "X509 CERTIFICATE" => X509::from_der(der).map(|c| out.push(Object::Cert(c))).is_ok(),
            "TRUSTED CERTIFICATE" => X509::from_pem(b.pem.as_bytes()).map(|c| out.push(Object::Cert(c))).is_ok(),
            "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
                X509Req::from_der(der).map(|c| out.push(Object::Csr(c))).is_ok()
            }
            "X509 CRL" => X509Crl::from_der(der).map(|c| out.push(Object::Crl(c))).is_ok(),
            "PKCS7" | "CMS" | "PKCS #7 SIGNED DATA" => load_pkcs7(der, out),
            "PUBLIC KEY" => PKey::public_key_from_der(der).map(|k| out.push(Object::PublicKey(k))).is_ok(),
            "EC PARAMETERS" | "DH PARAMETERS" | "X9.42 DH PARAMETERS" => true,
            "ENCRYPTED PRIVATE KEY" => load_encrypted_pkcs8(der, password, out),
            "OPENSSH PRIVATE KEY" => {
                out.notes.push(t!(
                    "Contiene una chiave SSH (formato OpenSSH), che non si usa con i certificati.",
                    "Contains an SSH key (OpenSSH format), which is not used with certificates."
                ));
                true
            }
            l if l.ends_with("PRIVATE KEY") => {
                if b.legacy_encrypted {
                    match password.map(|p| PKey::private_key_from_pem_passphrase(b.pem.as_bytes(), p.as_bytes())) {
                        Some(Ok(k)) => out.push(Object::Key(k)),
                        _ => out.locked = true,
                    }
                    true
                } else {
                    // La callback evita che OpenSSL chieda la password sul terminale.
                    PKey::private_key_from_pem_callback(b.pem.as_bytes(), |_| Ok(0))
                        .map(|k| out.push(Object::Key(k)))
                        .is_ok()
                }
            }
            other => {
                out.notes.push(t!("Blocco «{other}» ignorato.", "Skipped block “{other}”."));
                true
            }
        };
        if !ok {
            out.notes.push(damaged(label));
        }
    }
}

fn damaged(label: &str) -> String {
    t!("Il blocco «{label}» è danneggiato o incompleto.", "The “{label}” block is damaged or incomplete.")
}

fn load_encrypted_pkcs8(der: &[u8], password: Option<&str>, out: &mut Loaded) -> bool {
    match password.map(|p| PKey::private_key_from_pkcs8_passphrase(der, p.as_bytes())) {
        Some(Ok(k)) => out.push(Object::Key(k)),
        _ => out.locked = true,
    }
    true
}

fn load_pkcs7(der: &[u8], out: &mut Loaded) -> bool {
    let Ok(p7) = Pkcs7::from_der(der) else { return false };
    let Some(certs) = p7.signed().and_then(|s| s.certificates()) else { return false };
    for c in certs {
        out.push(Object::Cert(c.to_owned()));
    }
    !certs.is_empty()
}

fn load_pkcs12(p12: &Pkcs12, password: Option<&str>, out: &mut Loaded) {
    // Senza password si prova quella vuota: molti PFX non ne hanno.
    let Ok(p) = p12.parse2(password.unwrap_or("")) else {
        out.locked = true;
        return;
    };
    let alias = |c: &X509| c.alias().map(|a| String::from_utf8_lossy(a).into_owned()).filter(|a| !a.is_empty());
    if let Some(c) = p.cert {
        out.objects.push(Found { alias: alias(&c), object: Object::Cert(c) });
    }
    if let Some(k) = p.pkey {
        out.push(Object::Key(k));
    }
    for c in p.ca.into_iter().flatten() {
        out.objects.push(Found { alias: alias(&c), object: Object::Cert(c) });
    }
    if out.objects.is_empty() {
        out.notes.push(t!("L'archivio PFX è vuoto.", "The PFX archive is empty."));
    }
}

/// Un EncryptedPrivateKeyInfo è SEQ { SEQ { OID, ... }, OCTET STRING }.
fn looks_like_encrypted_pkcs8(der: &[u8]) -> bool {
    let Some((outer, _)) = der::read(der) else { return false };
    let c = der::children(outer.body);
    c.len() == 2 && c[0].tag == 0x30 && c[1].tag == 0x04 && der::children(c[0].body).first().is_some_and(|t| t.tag == 0x06)
}

fn load_der(der: &[u8], password: Option<&str>, out: &mut Loaded) -> bool {
    if der.first() != Some(&0x30) {
        return false;
    }
    if let Ok(c) = X509::from_der(der) {
        out.push(Object::Cert(c));
    } else if let Ok(r) = X509Req::from_der(der) {
        out.push(Object::Csr(r));
    } else if let Ok(c) = X509Crl::from_der(der) {
        out.push(Object::Crl(c));
    } else if load_pkcs7(der, out) {
    } else if let Ok(p) = Pkcs12::from_der(der) {
        load_pkcs12(&p, password, out);
    } else if looks_like_encrypted_pkcs8(der) {
        load_encrypted_pkcs8(der, password, out);
    } else if let Ok(k) = PKey::private_key_from_der(der) {
        out.push(Object::Key(k));
    } else if let Ok(k) = PKey::public_key_from_der(der) {
        out.push(Object::PublicKey(k));
    } else {
        return false;
    }
    !out.objects.is_empty() || out.locked || !out.notes.is_empty()
}
