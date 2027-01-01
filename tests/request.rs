mod common;

use certo::analyze::Workspace;
use certo::export;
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
        let c = create(&form(kind), Output::Request, None).unwrap();
        let (Object::Csr(r), Some(new_key)) = (&c.object, &c.key) else { panic!() };
        assert!(files(r, Some(new_key), &password()[..5]).is_err());
        // Senza password si può: la chiave è in chiaro, e si rilegge così.
        let plain = files(r, Some(new_key), "").unwrap();
        assert!(plain[0].bytes.starts_with(b"-----BEGIN PRIVATE KEY"));
        // La stessa richiesta già salvata da sola non fa cambiare nome.
        let alone = d.join(&plain[1].name);
        std::fs::write(&alone, &plain[1].bytes).unwrap();
        let mut again = files(r, Some(new_key), password()).unwrap();
        export::avoid_existing(&d, &mut again);
        assert_eq!(again[1].name, plain[1].name);
        std::fs::write(&alone, "altro").unwrap();
        let mut out = files(r, Some(new_key), password()).unwrap();
        export::avoid_existing(&d, &mut out);
        assert_eq!(out.iter().map(|f| f.secret).collect::<Vec<_>>(), [true, false]);
        for f in &out {
            f.save(&d).unwrap();
        }
        let key_file = std::fs::read(d.join(&out[0].name)).unwrap();
        assert!(key_file.starts_with(b"-----BEGIN ENCRYPTED PRIVATE KEY"));
        let csr = load(&std::fs::read(d.join(&out[1].name)).unwrap(), None).unwrap();
        let Object::Csr(r) = &csr.objects[0].object else { panic!() };
        assert!(r.verify(&r.public_key().unwrap()).unwrap(), "{kind:?}");
        assert_eq!(info::short_name(r.subject_name()), NAMES[0]);
        assert_eq!(info::csr_sans(r), NAMES, "{kind:?}");
        assert!(info::name_string(r.subject_name()).starts_with("C=IT, L=Vicenza, O=Società Esempio"));

        // La CA firma e il certificato si abbina alla chiave salvata.
        assert!(load(&key_file, Some("sbagliata")).unwrap().locked);
        let mut k = load(&key_file, Some(password())).unwrap().objects;
        let Object::Key(key) = &k[0].object else { panic!() };
        let cert = Spec::new("www.esempio.it", key, Some(&ca), false).build();
        assert_eq!(key_fingerprint(&info::cert_spki(&cert)), key_fingerprint(&new_key.public_key_to_der().unwrap()));
        assert_eq!(KeyKind::like(&cert), kind);
        let mut w = Workspace::default();
        w.add("c", vec![certo::load::Found { object: Object::Cert(cert), alias: None }]);
        w.add("k", vec![k.remove(0)]);
        assert!(w.analyze(&TrustStore::default()).identities[0].key.is_some());
    }
    // Sempre lo stesso nome, e c'era già un altro file: nessuno è stato sovrascritto.
    assert_eq!(std::fs::read_dir(&d).unwrap().count(), KeyKind::ALL.len() * 2 + 1);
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
    certo::init();
    let mut f = form(KeyKind::EcP384);
    f.country = "Italia".into();
    assert!(create(&f, Output::Request, None).is_err());
    assert!(create(&Form::default(), Output::Request, None).is_err());
    // Oltre 64 caratteri il CN non è ammesso: il nome resta nei SAN.
    let long = format!("{}.{}.esempio.it", "a".repeat(40), "b".repeat(40));
    let f = Form { name: long.clone(), kind: KeyKind::EcP384, ..Default::default() };
    let c = create(&f, Output::Request, None).unwrap();
    let Object::Csr(r) = &c.object else { panic!() };
    assert_eq!(info::csr_sans(r), std::slice::from_ref(&long));
    assert_eq!(info::csr_title(r), long);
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
    certo::init();
    for kind in KeyKind::ALL {
        let c = create(&form(kind), Output::SelfSigned { days: 365 }, None).unwrap();
        let (Object::Cert(x), Some(key)) = (&c.object, c.key) else { panic!() };
        assert!(x.verify(&key).unwrap(), "{kind:?}");
        assert_eq!(info::sans(x.subject_alt_names()), NAMES);
        assert!(!info::is_ca(x));
        let mut w = Workspace::default();
        w.add("c", vec![certo::load::Found { object: c.object, alias: None }]);
        w.add("k", vec![certo::load::Found { object: Object::Key(key), alias: None }]);
        let id = w.analyze(&TrustStore::default()).identities.remove(0);
        assert!(id.key.is_some());
        assert!(id.findings.iter().any(|f| f.title == "Certificato autofirmato"), "{:?}", id.findings);
        assert!(id.findings.iter().any(|f| f.title.starts_with("Valido per altri 36")), "{:?}", id.findings);
        assert!(!id.findings.iter().any(|f| f.level == certo::analyze::Level::Error), "{:?}", id.findings);
    }
}

#[test]
fn con_una_chiave_gia_esistente() {
    certo::init();
    for key in [rsa(2048), ec()] {
        let c = create(&form(KeyKind::default()), Output::Request, Some(key.clone())).unwrap();
        assert!(c.key.is_none());
        let Object::Csr(r) = &c.object else { panic!() };
        assert!(r.verify(&key).unwrap());
        // Si salva solo la CSR: la chiave non viene riscritta.
        assert_eq!(files(r, None, "").unwrap().len(), 1);
    }
    let short = create(&form(KeyKind::default()), Output::Request, Some(rsa(1024)));
    assert!(short.err().unwrap().contains("troppo corta"));
    let kem = openssl::pkey::PKey::generate_x25519().unwrap();
    assert!(create(&form(KeyKind::default()), Output::Request, Some(kem)).is_err());
}

/// Chi prepara il rinnovo ha in elenco la chiave nuova: il vecchio certificato non c'entra.
#[test]
fn rinnovo_senza_falsi_errori() {
    certo::init();
    let old = Spec::new("www.esempio.it", &rsa(2048), None, false).build();
    let c = create(&Form::from_cert(&old), Output::Request, None).unwrap();
    let mut w = Workspace::default();
    for object in [Object::Cert(old), c.object, Object::Key(c.key.unwrap())] {
        w.add("x", vec![certo::load::Found { object, alias: None }]);
    }
    let r = w.analyze(&TrustStore::default());
    assert!(!r.identities[0].findings.iter().any(|f| f.title.contains("non corrisponde")));
    assert_eq!((r.loose.len(), r.loose[0].members.len()), (1, 2));
}

#[test]
fn formati_della_chiave() {
    certo::init();
    for key in [rsa(2048), ec()] {
        for f in KeyFormat::ALL {
            for pass in [Default::default(), password()] {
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
    let c = create(&form(KeyKind::Rsa2048), Output::Request, None).unwrap();
    let Object::Csr(r) = &c.object else { panic!() };
    let out = files(r, c.key.as_ref(), password()).unwrap();
    for f in &out {
        f.save(&d).unwrap();
    }
    let paths: Vec<_> = out.iter().map(|f| d.join(&f.name)).collect();
    let run = |args: &[&str]| {
        let o = std::process::Command::new("openssl").args(args).output().unwrap();
        (o.status.success(), String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned())
    };
    let (csr, key) = (paths[1].to_str().unwrap(), paths[0].to_str().unwrap());
    let (ok, text) = run(&["req", "-in", csr, "-verify", "-noout", "-text"]);
    assert!(ok && text.contains("verify OK") && text.contains("DNS:mail.esempio.it, IP Address:192.168.1.10"), "{text}");
    let (ok, text) = run(&["pkey", "-in", key, "-passin", &format!("pass:{}", password()), "-noout", "-check"]);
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
