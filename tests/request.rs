mod common;

use certo::analyze::Workspace;
use certo::info;
use certo::load::{Object, load};
use certo::request::*;
use certo::roots::TrustStore;
use common::*;

fn dir(name: &str) -> std::path::PathBuf {
    certo::init();
    let d = std::env::temp_dir().join(format!("certo-req-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn form(kind: KeyKind) -> Form {
    Form {
        name: "https://www.Esempio.it/pagina".into(),
        others: "esempio.it, mail.esempio.it\n192.168.1.10 esempio.it".into(),
        organization: "Società Esempio".into(),
        city: "Vicenza".into(),
        country: "it".into(),
        kind,
        ..Default::default()
    }
}

const NAMES: [&str; 4] = ["www.esempio.it", "esempio.it", "mail.esempio.it", "192.168.1.10"];

#[test]
fn dalla_richiesta_al_certificato() {
    let d = dir("giro");
    let ck = ec();
    let ca = Spec::new("CA", &ck, None, true).into_ca();
    for kind in KeyKind::ALL {
        let c = create(&form(kind), Output::Request, None, "password di prova", &d).unwrap();
        let key_file = std::fs::read(c.key_path.as_ref().unwrap()).unwrap();
        assert!(key_file.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY"));
        let csr = load(&std::fs::read(&c.path).unwrap(), None).unwrap();
        let Object::Csr(r) = &csr.objects[0].object else { panic!() };
        assert!(r.verify(&r.public_key().unwrap()).unwrap(), "{kind:?}");
        assert_eq!(info::short_name(r.subject_name()), NAMES[0]);
        assert_eq!(info::csr_sans(r), NAMES, "{kind:?}");
        assert!(info::name_string(r.subject_name()).starts_with("C=IT, L=Vicenza, O=Società Esempio"));

        // La CA firma e il certificato si abbina alla chiave salvata.
        assert!(load(&key_file, Some("sbagliata")).unwrap().locked);
        let mut k = load(&key_file, Some("password di prova")).unwrap().objects;
        let Object::Key(key) = &k[0].object else { panic!() };
        let cert = Spec::new("www.esempio.it", key, Some(&ca), false).build();
        assert_eq!(key_fingerprint(&info::cert_spki(&cert)), c.fingerprint);
        assert_eq!(KeyKind::like(&cert), kind);
        let mut w = Workspace::default();
        w.add("c", vec![certo::load::Found { object: Object::Cert(cert), alias: None }]);
        w.add("k", vec![k.remove(0)]);
        assert!(w.analyze(&TrustStore::default()).identities[0].key.is_some());
    }
    // Stesso nome, sette volte: nessun file sovrascritto.
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), KeyKind::ALL.len() * 2);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn nomi() {
    certo::init();
    for (i, o) in [
        ("WWW.Esempio.it.", "www.esempio.it"),
        ("https://a.it:8443/x?y", "a.it"),
        ("*.esempio.it", "*.esempio.it"),
        ("srv-01", "srv-01"),
        ("10.0.0.1", "10.0.0.1"),
        ("10.0.0.1:443", "10.0.0.1"),
        ("https://[2001:DB8::1]:443/", "2001:db8::1"),
        ("xn--citt-0na.it", "xn--citt-0na.it"),
    ] {
        assert_eq!(clean_name(i).as_deref(), Ok(o), "{i}");
    }
    for bad in ["", "a..it", "-a.it", "a b.it", "*.it.", "*", "w*.it", "città.it", "10.0.0.300", "a.it,DNS:evil.it", "a@b.it", &"a".repeat(64)] {
        assert!(clean_name(bad).is_err(), "{bad}");
    }
}

#[test]
fn dati_non_validi_e_nomi_lunghi() {
    let d = dir("errori");
    let mut f = form(KeyKind::EcP384);
    assert!(create(&f, Output::Request, None, "corta", &d).is_err());
    f.country = "Italia".into();
    assert!(create(&f, Output::Request, None, "password di prova", &d).is_err());
    assert!(create(&Form::default(), Output::Request, None, "password di prova", &d).is_err());
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 0);
    // Oltre 64 caratteri il CN non è ammesso: il nome resta nei SAN.
    let long = format!("{}.{}.esempio.it", "a".repeat(40), "b".repeat(40));
    let f = Form { name: long.clone(), kind: KeyKind::EcP384, ..Default::default() };
    let c = create(&f, Output::Request, None, "password di prova", &d).unwrap();
    let Object::Csr(r) = &load(c.pem.as_bytes(), None).unwrap().objects[0].object else { panic!() };
    assert_eq!(info::csr_sans(r), [long]);
    assert!(create(&f, Output::Request, None, "password di prova", &d.join("inesistente")).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn rinnovo_con_gli_stessi_dati() {
    certo::init();
    let k = rsa(1024);
    let c = Spec::new("vecchio.it", &k, None, false).build();
    let f = Form::from_cert(&c);
    assert_eq!((f.name.as_str(), f.others.as_str(), f.kind), ("vecchio.it", "", KeyKind::Rsa2048));
}

#[test]
fn autofirmati() {
    let d = dir("auto");
    for kind in KeyKind::ALL {
        let c = create(&form(kind), Output::SelfSigned { days: 365 }, None, "password di prova", &d).unwrap();
        let Object::Cert(x) = &load(&std::fs::read(&c.path).unwrap(), None).unwrap().objects[0].object else { panic!() };
        assert!(x.verify(&c.key).unwrap(), "{kind:?}");
        assert_eq!(info::sans(x.subject_alt_names()), NAMES);
        assert!(!info::is_ca(x));
        let mut w = Workspace::default();
        w.add("c", vec![certo::load::Found { object: Object::Cert(c.cert.unwrap()), alias: None }]);
        w.add("k", vec![certo::load::Found { object: Object::Key(c.key), alias: None }]);
        let id = w.analyze(&TrustStore::default()).identities.remove(0);
        assert!(id.key.is_some());
        assert!(id.findings.iter().any(|f| f.title == "Certificato autofirmato"), "{:?}", id.findings);
        assert!(id.findings.iter().any(|f| f.title.starts_with("Valido per altri 36")), "{:?}", id.findings);
        assert!(!id.findings.iter().any(|f| f.level == certo::analyze::Level::Error), "{:?}", id.findings);
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn con_una_chiave_gia_esistente() {
    let d = dir("esistente");
    for key in [rsa(2048), ec()] {
        let c = create(&form(KeyKind::default()), Output::Request, Some(key.clone()), "", &d).unwrap();
        assert!(c.key_path.is_none());
        let Object::Csr(r) = &load(c.pem.as_bytes(), None).unwrap().objects[0].object else { panic!() };
        assert!(r.verify(&key).unwrap());
    }
    // Solo le due CSR: la chiave non viene riscritta.
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), 2);
    let short = create(&form(KeyKind::default()), Output::Request, Some(rsa(1024)), "", &d);
    assert!(short.err().unwrap().contains("troppo corta"));
    let kem = openssl::pkey::PKey::generate_x25519().unwrap();
    assert!(create(&form(KeyKind::default()), Output::Request, Some(kem), "", &d).is_err());
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn formati_della_chiave() {
    certo::init();
    for key in [rsa(2048), ec()] {
        for f in KeyFormat::ALL {
            for pass in ["", "segreta"] {
                let out = convert_key(&key, f, pass, "www.esempio.it").unwrap();
                if f == KeyFormat::Public {
                    assert!(!out.secret && out.bytes.starts_with(b"-----BEGIN PUBLIC KEY"));
                    continue;
                }
                if !pass.is_empty() {
                    assert!(load(&out.bytes, None).unwrap().locked, "{f:?}");
                }
                let back = load(&out.bytes, Some(pass)).unwrap();
                let Object::Key(k) = &back.objects[0].object else { panic!("{f:?}") };
                assert!(k.public_eq(&key));
            }
        }
    }
}

/// Richiede l'eseguibile openssl: CSR e chiave devono andare bene anche per lui.
#[test]
#[ignore]
fn letti_da_openssl_esterno() {
    let d = dir("cli");
    let c = create(&form(KeyKind::Rsa2048), Output::Request, None, "password di prova", &d).unwrap();
    let run = |args: &[&str]| {
        let o = std::process::Command::new("openssl").args(args).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned())
    };
    let (csr, key) = (c.path.to_str().unwrap(), c.key_path.as_ref().unwrap().to_str().unwrap());
    let (ok, text) = run(&["req", "-in", csr, "-verify", "-noout", "-text"]);
    assert!(ok && text.contains("verify OK") && text.contains("DNS:mail.esempio.it, IP Address:192.168.1.10"), "{text}");
    let (ok, text) = run(&["pkey", "-in", key, "-passin", "pass:password di prova", "-noout", "-check"]);
    assert!(ok && text.contains("valid"), "{text}");
    let (_, text) = run(&["asn1parse", "-in", key]);
    assert!(text.contains(":0927C0") && text.contains("aes-256-cbc"), "{text}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn curve_deprecate() {
    certo::init();
    let trovato = |key: &openssl::pkey::PKey<openssl::pkey::Private>| {
        let mut w = Workspace::default();
        w.add("c", vec![certo::load::Found { object: Object::Cert(Spec::new("a.it", key, None, false).build()), alias: None }]);
        w.analyze(&TrustStore::default()).identities[0].findings.iter().any(|f| f.title.starts_with("Chiave da cambiare"))
    };
    assert!(trovato(&ec())); // P-256
    assert!(trovato(&openssl::pkey::PKey::generate_ed25519().unwrap()));
    assert!(!trovato(&rsa(2048)));
    // Chi rinnova un certificato P-256 si trova proposta la P-384.
    assert_eq!(KeyKind::like(&Spec::new("a.it", &ec(), None, false).build()), KeyKind::EcP384);
}
