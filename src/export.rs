//! Creazione dei file pronti per i vari server.

use crate::der;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkcs12::Pkcs12;
use openssl::pkey::{Id, PKey, Private};
use openssl::stack::Stack;
use openssl::symm::Cipher;
use openssl::x509::X509;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Preset {
    Pfx,
    PfxLegacy,
    Nginx,
    Haproxy,
    ApacheSplit,
    P7b,
    SeparatePem,
    SeparateDer,
    Key,
}

impl Preset {
    pub const ALL: [Preset; 9] = [
        Preset::Pfx,
        Preset::PfxLegacy,
        Preset::Nginx,
        Preset::Haproxy,
        Preset::ApacheSplit,
        Preset::P7b,
        Preset::SeparatePem,
        Preset::SeparateDer,
        Preset::Key,
    ];

    pub fn title(self) -> String {
        match self {
            Preset::Pfx => t!("PFX per Windows, IIS, Java", "PFX for Windows, IIS, Java"),
            Preset::PfxLegacy => t!("PFX per vecchi Windows", "PFX for old Windows"),
            Preset::Nginx => t!("Nginx / Apache", "Nginx / Apache"),
            Preset::Haproxy => t!("PEM unico (HAProxy)", "Single PEM (HAProxy)"),
            Preset::ApacheSplit => t!("Tre file separati", "Three separate files"),
            Preset::P7b => t!("P7B, senza chiave", "P7B, no key"),
            Preset::SeparatePem => t!("Separa in PEM", "Split into PEM"),
            Preset::SeparateDer => t!("Separa in DER (.cer)", "Split into DER (.cer)"),
            Preset::Key => t!("Solo chiave privata", "Private key only"),
        }
    }

    pub fn hint(self) -> String {
        match self {
            Preset::Pfx => t!(
                "Un solo file (AES-256). Da Server 2019 in poi, Azure, Tomcat.",
                "One file (AES-256). Server 2019 and later, Azure, Tomcat."
            ),
            Preset::PfxLegacy => t!(
                "Cifratura 3DES, meno sicura: fino a Server 2016 e vecchi apparati.",
                "3DES encryption, less secure: up to Server 2016 and old appliances."
            ),
            Preset::Nginx => t!(
                "fullchain.pem (certificato e intermedi) e privkey.pem.",
                "fullchain.pem (certificate and intermediates) and privkey.pem."
            ),
            Preset::Haproxy => t!(
                "Certificato, intermedi e chiave in un solo file di testo.",
                "Certificate, intermediates and key in a single text file."
            ),
            Preset::ApacheSplit => t!(
                "Certificato, catena e chiave: per NAS, firewall e pannelli web.",
                "Certificate, chain and key: for NAS, firewalls and web panels."
            ),
            Preset::P7b => t!("Solo certificati e catena, in formato Windows.", "Certificates and chain only, in Windows format."),
            Preset::SeparatePem => t!("Un file per ogni certificato della catena, più la chiave.", "One file per certificate in the chain, plus the key."),
            Preset::SeparateDer => t!("Come sopra, in formato binario.", "Same as above, in binary format."),
            Preset::Key => t!("Con o senza password.", "With or without a password."),
        }
    }

    pub fn needs_key(self) -> bool {
        matches!(self, Preset::Pfx | Preset::PfxLegacy | Preset::Haproxy | Preset::Key)
    }

    pub fn is_pfx(self) -> bool {
        matches!(self, Preset::Pfx | Preset::PfxLegacy)
    }

    /// Il preset può scrivere la chiave privata?
    pub fn writes_key(self) -> bool {
        self != Preset::P7b
    }
}

pub struct Input<'a> {
    /// Usato per i nomi dei file.
    pub name: &'a str,
    pub cert: &'a X509,
    /// Emittenti in ordine, dall'intermedio alla root (se presente).
    pub issuers: &'a [X509],
    pub key: Option<&'a PKey<Private>>,
    pub include_root: bool,
    /// Vuota = nessuna protezione: la chiave resta in chiaro.
    pub password: &'a str,
    /// Formato "BEGIN RSA/EC PRIVATE KEY", richiesto da alcuni apparati.
    pub traditional_key: bool,
}

pub struct OutFile {
    pub name: String,
    pub bytes: Vec<u8>,
    /// Contiene la chiave privata.
    pub secret: bool,
}

impl OutFile {
    /// Salva nella cartella; su Linux un file con la chiave è leggibile solo da chi lo crea.
    pub fn save(&self, dir: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        if self.secret {
            std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        }
        let path = dir.join(&self.name);
        let mut f = o.open(&path)?;
        #[cfg(unix)]
        if self.secret {
            // Vale anche quando si sovrascrive un file che era leggibile da altri.
            f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        }
        f.write_all(&self.bytes)?;
        f.sync_all()?;
        if std::fs::read(&path)? != self.bytes {
            return Err(std::io::Error::other(t!("il file salvato è danneggiato", "the saved file is damaged")));
        }
        Ok(())
    }
}

/// Aggiunge lo stesso numero a tutti i nomi, finché nella cartella sono tutti liberi:
/// la chiave di un'altra richiesta non va mai sovrascritta.
pub fn avoid_existing(dir: &std::path::Path, files: &mut [OutFile]) {
    let numbered = |name: &str, n: u32| match name.rsplit_once('.') {
        _ if n == 1 => name.to_string(),
        Some((stem, ext)) => format!("{stem}-{n}.{ext}"),
        None => format!("{name}-{n}"),
    };
    // Un file identico va bene: è la stessa richiesta, già salvata da sola.
    let usable = |f: &OutFile, n: u32| {
        let p = dir.join(numbered(&f.name, n));
        !p.exists() || std::fs::read(p).is_ok_and(|b| b == f.bytes)
    };
    let free = (1..).find(|n| files.iter().all(|f| usable(f, *n))).unwrap_or(1);
    for f in files {
        f.name = numbered(&f.name, free);
    }
}

pub fn file_name(title: &str) -> String {
    let s: String = title
        .trim()
        .replace("*.", "wildcard.")
        .chars()
        .map(|c| if c.is_alphanumeric() || "._-".contains(c) { c } else { '_' })
        .take(80)
        .collect();
    let s = s.trim_matches(['.', '_', ' ']).to_string();
    // Nomi riservati di Windows.
    let stem = s.split('.').next().unwrap_or("").to_uppercase();
    let reserved = ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")));
    if s.is_empty() || reserved { format!("certificato{}{s}", if s.is_empty() { "" } else { "-" }) } else { s }
}

type Res<T> = Result<T, String>;

fn err(e: openssl::error::ErrorStack) -> String {
    t!("Operazione non riuscita: {e}", "Operation failed: {e}")
}

pub fn supports_traditional(k: &PKey<Private>) -> bool {
    matches!(k.id(), Id::RSA | Id::EC)
}

pub fn key_pem(k: &PKey<Private>, password: &str, traditional: bool) -> Res<Vec<u8>> {
    let c = Cipher::aes_256_cbc();
    let pass = password.as_bytes();
    let r = match (traditional && supports_traditional(k), password.is_empty(), k.id()) {
        (false, true, _) => k.private_key_to_pem_pkcs8(),
        (false, false, _) => k.private_key_to_pem_pkcs8_passphrase(c, pass),
        (true, true, Id::RSA) => k.rsa().and_then(|r| r.private_key_to_pem()),
        (true, false, Id::RSA) => k.rsa().and_then(|r| r.private_key_to_pem_passphrase(c, pass)),
        (true, true, _) => k.ec_key().and_then(|r| r.private_key_to_pem()),
        (true, false, _) => k.ec_key().and_then(|r| r.private_key_to_pem_passphrase(c, pass)),
    };
    r.map_err(err)
}

pub fn key_der(k: &PKey<Private>, password: &str) -> Res<Vec<u8>> {
    let r = if password.is_empty() {
        k.private_key_to_pkcs8()
    } else {
        k.private_key_to_pkcs8_passphrase(Cipher::aes_256_cbc(), password.as_bytes())
    };
    r.map_err(err)
}

pub fn build(preset: Preset, i: &Input) -> Res<Vec<OutFile>> {
    if preset.needs_key() && i.key.is_none() {
        return Err(t!("Serve la chiave privata: aggiungila ai file.", "The private key is required: add it to the files."));
    }
    let chain: Vec<&X509> =
        i.issuers.iter().filter(|c| i.include_root || !crate::info::is_self_issued(c)).collect();
    let name = file_name(i.name);
    let pem = |c: &X509| c.to_pem().map_err(err);
    let chain_pem = || -> Res<Vec<u8>> { Ok(chain.iter().map(|c| pem(c)).collect::<Res<Vec<_>>>()?.concat()) };
    let mut out = Vec::new();
    let mut add = |name: String, bytes: Vec<u8>, secret: bool| out.push(OutFile { name, bytes, secret });
    let key = || i.key.map(|k| key_pem(k, i.password, i.traditional_key)).transpose();

    match preset {
        Preset::Pfx | Preset::PfxLegacy => add(format!("{name}.pfx"), pfx(preset, i, &chain)?, true),
        Preset::Nginx => {
            add("fullchain.pem".into(), [pem(i.cert)?, chain_pem()?].concat(), false);
            if let Some(k) = key()? {
                add("privkey.pem".into(), k, true);
            }
        }
        Preset::Haproxy => {
            add(format!("{name}.pem"), [pem(i.cert)?, chain_pem()?, key()?.unwrap_or_default()].concat(), true)
        }
        Preset::ApacheSplit => {
            add(format!("{name}.crt"), pem(i.cert)?, false);
            if !chain.is_empty() {
                add(format!("{name}-chain.crt"), chain_pem()?, false);
            }
            if let Some(k) = key()? {
                add(format!("{name}.key"), k, true);
            }
        }
        Preset::P7b => {
            let ders = std::iter::once(i.cert)
                .chain(chain.iter().copied())
                .map(|c| c.to_der().map_err(err))
                .collect::<Res<Vec<_>>>()?;
            add(format!("{name}.p7b"), der::pkcs7_certs(&ders), false);
        }
        Preset::SeparatePem | Preset::SeparateDer => {
            let is_der = preset == Preset::SeparateDer;
            let ext = if is_der { "cer" } else { "pem" };
            for (n, c) in std::iter::once(i.cert).chain(chain.iter().copied()).enumerate() {
                let bytes = if is_der { c.to_der().map_err(err)? } else { pem(c)? };
                add(format!("{}-{}.{ext}", n + 1, file_name(&crate::info::cert_title(c))), bytes, false);
            }
            if let Some(k) = i.key {
                if !is_der {
                    add(format!("{name}.key"), key_pem(k, i.password, i.traditional_key)?, true);
                } else {
                    add(format!("{name}-key.der"), key_der(k, i.password)?, true);
                }
            }
        }
        Preset::Key => add(format!("{name}.key"), key()?.unwrap_or_default(), true),
    }
    Ok(out)
}

fn pfx(preset: Preset, i: &Input, chain: &[&X509]) -> Res<Vec<u8>> {
    let key = i.key.ok_or_else(String::new)?;
    let mut ca = Stack::new().map_err(err)?;
    for c in chain {
        ca.push((*c).clone()).map_err(err)?;
    }
    let mut b = Pkcs12::builder();
    b.name(i.name).pkey(key).cert(i.cert).ca(ca);
    if preset == Preset::PfxLegacy {
        b.key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
            .cert_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
            .mac_md(MessageDigest::sha1());
    } else {
        b.key_algorithm(Nid::AES_256_CBC).cert_algorithm(Nid::AES_256_CBC).mac_md(MessageDigest::sha256());
    }
    b.key_iter(10_000).mac_iter(10_000);
    b.build2(i.password).and_then(|p| p.to_der()).map_err(err)
}
