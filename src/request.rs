//! Creazione di una richiesta di certificato (CSR) con la sua chiave privata.
//! La chiave viene scritta solo cifrata, in un file accanto alla CSR.

use crate::der;
use crate::info;
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{KeyType, PKey, Private};
use openssl::rand::{rand_bytes, rand_priv_bytes};
use openssl::rsa::Rsa;
use openssl::stack::Stack;
use openssl::symm::{Cipher, encrypt};
use openssl::x509::extension::{ExtendedKeyUsage, KeyUsage, SubjectAlternativeName};
use openssl::x509::{X509NameBuilder, X509Ref, X509Req, X509ReqBuilder};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Rende costoso indovinare la password di un file rubato (OpenSSL di norma usa 2048).
const PBKDF2_ITERATIONS: usize = 600_000;
pub const MIN_PASSWORD: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum KeyKind {
    #[default]
    Rsa2048,
    Rsa3072,
    Rsa4096,
    EcP256,
    EcP384,
    MlDsa65,
    MlDsa87,
}

impl KeyKind {
    pub const ALL: [KeyKind; 7] = [
        KeyKind::Rsa2048,
        KeyKind::Rsa3072,
        KeyKind::Rsa4096,
        KeyKind::EcP256,
        KeyKind::EcP384,
        KeyKind::MlDsa65,
        KeyKind::MlDsa87,
    ];

    pub fn title(self) -> String {
        match self {
            KeyKind::Rsa2048 => t!("RSA 2048 (consigliata)", "RSA 2048 (recommended)"),
            KeyKind::Rsa3072 => "RSA 3072".into(),
            KeyKind::Rsa4096 => "RSA 4096".into(),
            KeyKind::EcP256 => "ECC P-256".into(),
            KeyKind::EcP384 => "ECC P-384".into(),
            KeyKind::MlDsa65 => t!("ML-DSA-65 (post-quantum)", "ML-DSA-65 (post-quantum)"),
            KeyKind::MlDsa87 => t!("ML-DSA-87 (post-quantum)", "ML-DSA-87 (post-quantum)"),
        }
    }

    pub fn hint(self) -> String {
        match self {
            KeyKind::Rsa2048 => t!("Funziona ovunque, anche con apparati vecchi.", "Works everywhere, old appliances included."),
            KeyKind::Rsa3072 | KeyKind::Rsa4096 => {
                t!("Più robusta, ma collegamenti un po' più lenti.", "Stronger, with slightly slower connections.")
            }
            KeyKind::EcP256 | KeyKind::EcP384 => {
                t!("Più leggera e veloce. Accettata da tutti i sistemi recenti.", "Lighter and faster. Accepted by all recent systems.")
            }
            KeyKind::MlDsa65 | KeyKind::MlDsa87 => t!(
                "Per prove o CA interne: chiedi prima alla tua CA se l'accetta.",
                "For tests or internal CAs: ask your CA first whether it accepts it."
            ),
        }
    }

    fn generate(self) -> Result<PKey<Private>, ErrorStack> {
        let rsa = |bits| PKey::from_rsa(Rsa::generate(bits)?);
        let ec = |nid| PKey::from_ec_key(EcKey::generate(&*EcGroup::from_curve_name(nid)?)?);
        let ml_dsa = |kind| {
            let mut seed = Zeroizing::new([0u8; 32]);
            rand_priv_bytes(&mut *seed)?;
            PKey::private_key_from_seed(None, kind, None, &*seed)
        };
        match self {
            KeyKind::Rsa2048 => rsa(2048),
            KeyKind::Rsa3072 => rsa(3072),
            KeyKind::Rsa4096 => rsa(4096),
            KeyKind::EcP256 => ec(Nid::X9_62_PRIME256V1),
            KeyKind::EcP384 => ec(Nid::SECP384R1),
            KeyKind::MlDsa65 => ml_dsa(KeyType::ML_DSA_65),
            KeyKind::MlDsa87 => ml_dsa(KeyType::ML_DSA_87),
        }
    }

    fn digest(self) -> MessageDigest {
        match self {
            KeyKind::MlDsa65 | KeyKind::MlDsa87 => MessageDigest::null(),
            KeyKind::EcP384 => MessageDigest::sha384(),
            _ => MessageDigest::sha256(),
        }
    }

    /// Il tipo più vicino a quello di un certificato da rinnovare, mai più debole di RSA 2048.
    pub fn like(cert: &X509Ref) -> KeyKind {
        match info::cert_algos(cert).key.name.as_str() {
            "RSA 3072 bit" => KeyKind::Rsa3072,
            "RSA 4096 bit" => KeyKind::Rsa4096,
            "ECC P-256" => KeyKind::EcP256,
            "ECC P-384" | "ECC P-521" => KeyKind::EcP384,
            "ML-DSA-44" | "ML-DSA-65" => KeyKind::MlDsa65,
            "ML-DSA-87" => KeyKind::MlDsa87,
            _ => KeyKind::Rsa2048,
        }
    }
}

#[derive(Clone, Default, PartialEq, Debug)]
pub struct Form {
    pub name: String,
    /// Uno per riga (o separati da virgole e spazi).
    pub others: String,
    pub organization: String,
    pub unit: String,
    pub city: String,
    pub state: String,
    pub country: String,
    pub kind: KeyKind,
}

impl Form {
    /// Gli stessi dati di un certificato esistente.
    pub fn from_cert(c: &X509Ref) -> Form {
        let field = |nid| {
            let entry = c.subject_name().entries_by_nid(nid).next();
            entry.and_then(|e| e.data().to_string().ok()).unwrap_or_default()
        };
        let mut names: Vec<String> = info::sans(c.subject_alt_names()).iter().filter_map(|n| clean_name(n).ok()).collect();
        // Il CN resta il nome principale, se è davvero il nome di un sito.
        if let Ok(cn) = clean_name(&field(Nid::COMMONNAME))
            && (names.contains(&cn) || names.is_empty())
        {
            names.retain(|n| *n != cn);
            names.insert(0, cn);
        }
        let mut names = names.into_iter();
        Form {
            name: names.next().unwrap_or_default(),
            others: names.collect::<Vec<_>>().join("\n"),
            organization: field(Nid::ORGANIZATIONNAME),
            unit: field(Nid::ORGANIZATIONALUNITNAME),
            city: field(Nid::LOCALITYNAME),
            state: field(Nid::STATEORPROVINCENAME),
            country: field(Nid::COUNTRYNAME),
            kind: KeyKind::like(c),
        }
    }

    /// Tutti i nomi, ripuliti e senza doppioni, con quello principale per primo.
    pub fn names(&self) -> Result<Vec<String>, String> {
        if self.name.trim().is_empty() {
            return Err(t!("Scrivi il nome del sito o del server.", "Enter the name of the site or server."));
        }
        let mut out: Vec<String> = vec![clean_name(&self.name)?];
        for n in self.others.split([',', ';', ' ', '\n', '\r', '\t']).filter(|n| !n.is_empty()) {
            let n = clean_name(n)?;
            if !out.contains(&n) {
                out.push(n);
            }
        }
        Ok(out)
    }

    pub fn check(&self) -> Result<Vec<String>, String> {
        let names = self.names()?;
        let c = self.country.trim();
        if !c.is_empty() && !(c.len() == 2 && c.chars().all(|c| c.is_ascii_alphabetic())) {
            return Err(t!("La nazione va scritta con due lettere, ad esempio IT.", "The country must be a two-letter code, such as US."));
        }
        for (value, max) in [(&self.organization, 64), (&self.unit, 64), (&self.city, 128), (&self.state, 128)] {
            if value.trim().chars().count() > max {
                let v = value.trim();
                return Err(t!("«{v}» è troppo lungo: massimo {max} caratteri.", "“{v}” is too long: {max} characters at most."));
            }
        }
        Ok(names)
    }
}

/// Accetta anche un indirizzo incollato dal browser.
pub fn clean_name(text: &str) -> Result<String, String> {
    let t = text.trim();
    let t = t.split_once("://").map_or(t, |(_, r)| r);
    let t = t.split(['/', '?', '#']).next().unwrap_or("");
    let bare = t.trim_start_matches('[').split(']').next().unwrap_or("");
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let t = match t.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => t,
    };
    let t = t.trim_end_matches('.').to_lowercase();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if !t.is_ascii() {
        return Err(t!(
            "«{t}» contiene lettere accentate: scrivilo nella forma tecnica che inizia con xn--.",
            "“{t}” contains accented letters: write it in the technical form starting with xn--."
        ));
    }
    let host = t.strip_prefix("*.").unwrap_or(&t);
    let label = |l: &str| {
        !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    let numeric_end = host.rsplit('.').next().is_some_and(|l| l.chars().all(|c| c.is_ascii_digit()));
    if t.len() > 253 || numeric_end || !host.split('.').all(label) || (t.starts_with("*.") && !host.contains('.')) {
        return Err(t!("«{t}» non è un nome valido. Esempio: www.esempio.it", "“{t}” is not a valid name. Example: www.example.com"));
    }
    Ok(t)
}

fn build_csr(form: &Form, names: &[String], key: &PKey<Private>) -> Result<X509Req, ErrorStack> {
    let mut subject = X509NameBuilder::new()?;
    let country = form.country.trim().to_uppercase();
    for (nid, v) in [
        (Nid::COUNTRYNAME, country.as_str()),
        (Nid::STATEORPROVINCENAME, form.state.trim()),
        (Nid::LOCALITYNAME, form.city.trim()),
        (Nid::ORGANIZATIONNAME, form.organization.trim()),
        (Nid::ORGANIZATIONALUNITNAME, form.unit.trim()),
        // Il CN non può superare 64 caratteri: oltre, il nome resta solo nei SAN.
        (Nid::COMMONNAME, if names[0].len() <= 64 { names[0].as_str() } else { "" }),
    ] {
        if !v.is_empty() {
            subject.append_entry_by_nid(nid, v)?;
        }
    }
    let mut b = X509ReqBuilder::new()?;
    b.set_version(0)?;
    b.set_subject_name(&subject.build())?;
    b.set_pubkey(key)?;
    let mut san = SubjectAlternativeName::new();
    for n in names {
        if n.parse::<IpAddr>().is_ok() { san.ip(n) } else { san.dns(n) };
    }
    let mut usage = KeyUsage::new();
    usage.critical().digital_signature();
    if matches!(form.kind, KeyKind::Rsa2048 | KeyKind::Rsa3072 | KeyKind::Rsa4096) {
        usage.key_encipherment();
    }
    let mut ext = Stack::new()?;
    ext.push(san.build(&b.x509v3_context(None))?)?;
    ext.push(usage.build()?)?;
    ext.push(ExtendedKeyUsage::new().server_auth().build()?)?;
    b.add_extensions(&ext)?;
    b.sign(key, form.kind.digest())?;
    Ok(b.build())
}

/// PKCS#8 cifrato (PBES2: PBKDF2-HMAC-SHA256 + AES-256-CBC), leggibile da qualunque OpenSSL.
pub fn encrypted_key_pem(key: &PKey<Private>, password: &str) -> Result<String, ErrorStack> {
    let (mut salt, mut iv) = ([0u8; 16], [0u8; 16]);
    rand_bytes(&mut salt)?;
    rand_bytes(&mut iv)?;
    let mut k = Zeroizing::new([0u8; 32]);
    openssl::pkcs5::pbkdf2_hmac(password.as_bytes(), &salt, PBKDF2_ITERATIONS, MessageDigest::sha256(), &mut *k)?;
    let plain = Zeroizing::new(key.private_key_to_pkcs8()?);
    let data = encrypt(Cipher::aes_256_cbc(), &*k, Some(&iv), &plain)?;

    let seq = |parts: &[Vec<u8>]| der::write(0x30, &parts.concat());
    let oid = |b: &[u8]| der::write(0x06, b);
    let iterations = der::write(0x02, &(PBKDF2_ITERATIONS as u32).to_be_bytes()[1..]);
    let hmac_sha256 = seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09]), vec![5, 0]]);
    let kdf = seq(&[
        oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c]),
        seq(&[der::write(0x04, &salt), iterations, hmac_sha256]),
    ]);
    let cipher = seq(&[oid(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a]), der::write(0x04, &iv)]);
    let pbes2 = seq(&[oid(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d]), seq(&[kdf, cipher])]);
    let b64 = openssl::base64::encode_block(&seq(&[pbes2, der::write(0x04, &data)]));
    let mut pem = String::from("-----BEGIN ENCRYPTED PRIVATE KEY-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.extend(line.iter().map(|b| *b as char));
        pem.push('\n');
    }
    pem.push_str("-----END ENCRYPTED PRIVATE KEY-----\n");
    Ok(pem)
}

#[derive(Clone, Debug)]
pub struct Created {
    pub name: String,
    pub csr_path: PathBuf,
    pub key_path: PathBuf,
    pub csr_pem: String,
    /// Impronta della chiave pubblica: riconosce il certificato quando arriva.
    pub fingerprint: String,
}

pub fn key_fingerprint(spki: &[u8]) -> String {
    info::sha256(spki).iter().map(|b| format!("{b:02x}")).collect()
}

/// Genera, scrive e rilegge i due file. Non sovrascrive mai nulla.
pub fn create(form: &Form, password: &str, dir: &Path) -> Result<Created, String> {
    let names = form.check()?;
    if password.chars().count() < MIN_PASSWORD {
        return Err(t!("La password deve avere almeno {MIN_PASSWORD} caratteri.", "The password must have at least {MIN_PASSWORD} characters."));
    }
    let ssl = |e: ErrorStack| t!("Operazione non riuscita: {e}", "Operation failed: {e}");
    let key = form.kind.generate().map_err(ssl)?;
    let csr = build_csr(form, &names, &key).map_err(ssl)?;
    let csr_pem = String::from_utf8(csr.to_pem().map_err(ssl)?).map_err(|e| e.to_string())?;
    let key_pem = encrypted_key_pem(&key, password).map_err(ssl)?;

    let base = crate::export::file_name(&names[0]);
    let (csr_path, key_path) = (1..1000)
        .map(|n| if n == 1 { base.clone() } else { format!("{base}-{n}") })
        .map(|b| (dir.join(format!("{b}.csr")), dir.join(format!("{b}.key"))))
        .find(|(c, k)| !c.exists() && !k.exists())
        .ok_or_else(|| t!("Troppi file con lo stesso nome nella cartella.", "Too many files with the same name in the folder."))?;
    write_new(&key_path, key_pem.as_bytes())?;
    if let Err(e) = write_new(&csr_path, csr_pem.as_bytes()) {
        let _ = std::fs::remove_file(&key_path);
        return Err(e);
    }
    // Una chiave illeggibile si scoprirebbe solo all'arrivo del certificato: meglio adesso.
    let readable = std::fs::read(&key_path)
        .ok()
        .and_then(|b| PKey::private_key_from_pem_passphrase(&b, password.as_bytes()).ok())
        .is_some_and(|k| csr.public_key().is_ok_and(|p| p.public_eq(&k)));
    if !readable {
        let _ = std::fs::remove_file(&key_path);
        let _ = std::fs::remove_file(&csr_path);
        return Err(t!("la chiave salvata non si rilegge correttamente. Prova un'altra cartella.", "the saved key cannot be read back. Try another folder."));
    }
    let fingerprint = key_fingerprint(&key.public_key_to_der().map_err(ssl)?);
    Ok(Created { name: names[0].clone(), csr_path, key_path, csr_pem, fingerprint })
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let r = o.open(path).and_then(|mut f| f.write_all(bytes).and_then(|_| f.sync_all()));
    r.map_err(|e| format!("{}: {e}", path.display()))
}
