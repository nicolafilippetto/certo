mod common;

use certo::analyze::*;
use certo::export::{self, Input, Preset};
use certo::load::{Object, load};
use certo::roots::{Source, TrustStore};
use common::*;
use openssl::pkey::{PKey, Private};
use openssl::x509::X509;

fn setup() {
    certo::init();
}

fn chain_with(root_key: PKey<Private>, inter_key: PKey<Private>) -> (Ca, Ca) {
    let root = Spec::new("Prova Root", &root_key, None, true).into_ca();
    let inter = Spec::new("Prova Intermedia", &inter_key, Some(&root), true).into_ca();
    (root, inter)
}

fn ws(files: &[(&str, Vec<u8>)]) -> Workspace {
    let mut w = Workspace::default();
    for (n, b) in files {
        w.add(n, load(b, None).unwrap().objects);
    }
    w
}

fn pem(c: &X509) -> Vec<u8> {
    c.to_pem().unwrap()
}

fn key_pem(k: &PKey<Private>) -> Vec<u8> {
    k.private_key_to_pem_pkcs8().unwrap()
}

fn has(id: &Identity, level: Level, text: &str) -> bool {
    id.findings.iter().any(|f| f.level == level && f.title.contains(text))
}

#[test]
fn catena_in_disordine_con_chiave() {
    setup();
    let (root, inter) = chain_with(rsa(2048), rsa(2048));
    let k = rsa(2048);
    let leaf = Spec::new("www.esempio.it", &k, Some(&inter), false).build();
    let bundle = [pem(&root.cert), pem(&leaf), pem(&inter.cert)].concat();
    let r = ws(&[("tutto.pem", bundle), ("chiave.key", key_pem(&k))]).analyze(&TrustStore::default());
    assert_eq!(r.identities.len(), 1);
    let id = &r.identities[0];
    assert_eq!(id.title, "www.esempio.it");
    assert!(id.key.is_some());
    let names: Vec<_> = id.chain.iter().map(|l| certo::info::cert_title(&l.cert)).collect();
    assert_eq!(names, ["www.esempio.it", "Prova Intermedia", "Prova Root"]);
    assert!(id.chain.iter().all(|l| l.signature == Some(Signature::Valid)));
    assert_eq!(id.trust, Trust::UnknownRoot);
    assert_eq!(id.level(), Level::Warning, "{:?}", id.findings);
    assert!(r.loose.is_empty());

    // Con la root fra quelle note diventa attendibile, anche se non è nei file.
    let trust = TrustStore { roots: vec![(root.cert.clone(), Source::System)], ..Default::default() };
    let r = ws(&[("a", pem(&leaf)), ("b", pem(&inter.cert))]).analyze(&trust);
    assert_eq!(r.identities[0].trust, Trust::Trusted(vec![Source::System]));
    assert_eq!(r.identities[0].chain[2].origin, Origin::System);
}

#[test]
fn intermedio_mancante_e_chiave_sbagliata() {
    setup();
    let (root, inter) = chain_with(ec(), ec());
    let k = ec();
    let leaf = Spec::new("shop.esempio.it", &k, Some(&inter), false).build();
    let r = ws(&[("c", pem(&leaf)), ("r", pem(&root.cert)), ("k", key_pem(&ec()))]).analyze(&TrustStore::default());
    let id = r.identities.iter().find(|i| i.title == "shop.esempio.it").unwrap();
    assert!(matches!(&id.trust, Trust::Missing { issuer, .. } if issuer == "Prova Intermedia"));
    assert!(has(id, Level::Error, "La chiave privata non corrisponde"));
    assert!(r.loose.iter().flat_map(|l| &l.findings).any(|f| f.title.contains("Chiave senza certificato")));

    // L'intermedio che Windows ha già in archivio completa la catena, ma va segnalato.
    let trust = TrustStore { intermediates: vec![inter.cert.clone()], ..Default::default() };
    let r = ws(&[("c", pem(&leaf)), ("r", pem(&root.cert))]).analyze(&trust);
    let id = &r.identities[0];
    assert_eq!(id.chain.len(), 3);
    assert!(has(id, Level::Warning, "non è nei tuoi file"));
}

#[test]
fn senza_root_interna_non_e_un_errore() {
    setup();
    let (_, inter) = chain_with(ec(), ec());
    let k = ec();
    let leaf = Spec::new("b.it", &k, Some(&inter), false).build();
    let r = ws(&[("c", pem(&leaf)), ("i", pem(&inter.cert)), ("k", key_pem(&k))]).analyze(&TrustStore::default());
    assert_eq!(r.identities[0].level(), Level::Warning);
    assert!(has(&r.identities[0], Level::Warning, "Root non trovata"));
}

#[test]
fn intermedio_omonimo_ma_sbagliato_viene_scartato() {
    setup();
    let (_, inter) = chain_with(ec(), ec());
    let (_, fake) = chain_with(ec(), ec());
    let k = ec();
    let leaf = Spec::new("a.it", &k, Some(&inter), false).build();
    let r = ws(&[("c", pem(&leaf)), ("i", pem(&fake.cert))]).analyze(&TrustStore::default());
    assert!(r.identities.iter().any(|i| i.title == "a.it" && matches!(i.trust, Trust::Missing { .. })));
}

#[test]
fn date_firme_e_chiavi_deboli() {
    setup();
    let (root, inter) = chain_with(rsa(2048), rsa(2048));
    let check = |s: Spec| {
        let c = s.build();
        let mut r = ws(&[("c", pem(&c)), ("i", pem(&inter.cert)), ("r", pem(&root.cert))]).analyze(&TrustStore::default());
        r.identities.remove(0)
    };
    let k = rsa(2048);
    let mut s = Spec::new("vecchio.it", &k, Some(&inter), false);
    (s.from, s.to) = (-400, -10);
    let id = check(s);
    assert!(has(&id, Level::Error, "è scaduto"));
    assert!(id.findings.iter().any(|f| f.detail.contains("10 giorni fa") || f.detail.contains("11 giorni fa")));
    let mut s = Spec::new("futuro.it", &k, Some(&inter), false);
    s.from = 5;
    assert!(has(&check(s), Level::Error, "non è ancora valido"));
    let mut s = Spec::new("presto.it", &k, Some(&inter), false);
    s.to = 12;
    assert!(has(&check(s), Level::Warning, "Scade fra"));
    let mut s = Spec::new("sha1.it", &k, Some(&inter), false);
    s.sha1 = true;
    assert!(has(&check(s), Level::Error, "firma insicura"));
    let small = rsa(1024);
    assert!(has(&check(Spec::new("corta.it", &small, Some(&inter), false)), Level::Error, "troppo corta"));
}

#[test]
fn ca_non_autorizzata() {
    setup();
    let (root, _) = chain_with(ec(), ec());
    let k = ec();
    let not_ca = Spec::new("non-ca.it", &k, Some(&root), false).into_ca();
    let k2 = ec();
    let leaf = Spec::new("figlio.it", &k2, Some(&not_ca), false).build();
    let r = ws(&[("a", pem(&leaf)), ("b", pem(&not_ca.cert)), ("c", pem(&root.cert))]).analyze(&TrustStore::default());
    let id = r.identities.iter().find(|i| i.title == "figlio.it").unwrap();
    assert!(has(id, Level::Error, "La catena non è valida"), "{:?}", id.findings);
}

#[test]
fn post_quantum_dalla_a_alla_z() {
    setup();
    let (root, inter) = chain_with(by_name("SLH-DSA-SHA2-128f"), by_name("ML-DSA-87"));
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-128f", "ML-KEM-768"] {
        let k = by_name(alg);
        let leaf = Spec::new("pq.esempio.it", &k, Some(&inter), false).build();
        let r = ws(&[("c", pem(&leaf)), ("i", pem(&inter.cert)), ("r", pem(&root.cert)), ("k", key_pem(&k))])
            .analyze(&TrustStore::default());
        let id = &r.identities[0];
        assert!(id.key.is_some(), "{alg}: chiave non abbinata");
        assert_eq!(id.chain.len(), 3, "{alg}");
        assert!(id.chain.iter().all(|l| l.signature == Some(Signature::Valid)), "{alg}");
        assert!(!has(id, Level::Error, ""), "{alg}: {:?}", id.findings);
        assert!(has(id, Level::Info, "post-quantum"));
        let a = certo::info::cert_algos(&leaf);
        assert_eq!((a.key.name.as_str(), a.signature.name.as_str()), (alg, "ML-DSA-87"));

        for preset in [Preset::Pfx, Preset::PfxLegacy] {
            let issuers = [inter.cert.clone(), root.cert.clone()];
            let accented = format!("è{}", password());
            let i = Input { name: "pq", cert: &leaf, issuers: &issuers, key: Some(&k), include_root: true, password: &accented, traditional_key: false };
            let f = export::build(preset, &i).unwrap();
            let back = load(&f[0].bytes, Some(&accented)).unwrap();
            assert_eq!(back.objects.len(), 4, "{alg} {preset:?}");
        }
    }
}

#[test]
fn csr_in_attesa() {
    setup();
    let k = by_name("ML-DSA-65");
    let r = ws(&[("k", key_pem(&k)), ("r", csr("nuovo.it", &k).to_pem().unwrap())]).analyze(&TrustStore::default());
    assert_eq!((r.loose.len(), r.loose[0].members.len(), r.loose[0].level()), (1, 2, Level::Ok));
    assert!(r.loose[0].findings[0].title.contains("CSR"));
}

/// Ogni elemento compare almeno in un gruppo, e con il certificato giusto.
#[test]
fn chi_va_con_chi() {
    setup();
    let (root, inter) = chain_with(ec(), ec());
    let (k1, k2, k3) = (ec(), ec(), ec());
    let a = Spec::new("a.it", &k1, Some(&inter), false).build();
    let renewed = Spec::new("a.it", &k1, Some(&inter), false).build();
    let b = Spec::new("b.it", &k2, Some(&inter), false).build();
    let w = ws(&[
        ("k3", key_pem(&k3)),
        ("k2", key_pem(&k2)),
        ("inter", pem(&inter.cert)),
        ("a", pem(&a)),
        ("k1", key_pem(&k1)),
        ("b", pem(&b)),
        ("csr-a", csr("a.it", &k1).to_pem().unwrap()),
        ("a2", pem(&renewed)),
        ("crl", crl(&inter, &[], 7).to_pem().unwrap()),
        ("csr-c", csr("c.it", &ec()).to_pem().unwrap()),
        ("root", pem(&root.cert)),
    ]);
    let r = w.analyze(&TrustStore::default());
    let groups: Vec<Vec<&str>> = r.groups().map(|(m, _)| m.iter().map(|id| w.items.iter().find(|i| i.id == *id).unwrap().source.as_str()).collect()).collect();
    assert_eq!(
        groups,
        [
            vec!["a", "k1", "csr-a", "inter", "root", "crl"],
            vec!["b", "k2", "inter", "root", "crl"],
            vec!["a2", "k1", "csr-a", "inter", "root", "crl"],
            vec!["k3"],
            vec!["csr-c"],
        ]
    );
    // La chiave di un altro certificato non è una chiave "sbagliata" per questo.
    let r = ws(&[("a", pem(&a)), ("k1", key_pem(&k1)), ("b", pem(&b))]).analyze(&TrustStore::default());
    assert!(has(&r.identities[1], Level::Info, "Chiave privata non caricata"), "{:?}", r.identities[1].findings);
}

#[test]
fn crl_da_file() {
    setup();
    let (root, inter) = chain_with(ec(), ec());
    let k = ec();
    let leaf = Spec::new("rev.it", &k, Some(&inter), false).build();
    let base = |c: Vec<u8>| {
        let mut r = ws(&[("c", pem(&leaf)), ("i", pem(&inter.cert)), ("r", pem(&root.cert)), ("crl", c)]).analyze(&TrustStore::default());
        r.identities.remove(0)
    };
    assert!(has(&base(crl(&inter, &[&leaf], 7).to_der().unwrap()), Level::Error, "revocato"));
    assert!(has(&base(crl(&inter, &[], 7).to_pem().unwrap()), Level::Ok, "Non revocato"));
    assert!(has(&base(crl(&inter, &[], -7).to_der().unwrap()), Level::Info, "non verificabile"));
    // Una CRL con lo stesso nome ma firmata da altri non vale.
    let (_, fake) = chain_with(ec(), ec());
    assert!(!has(&base(crl(&fake, &[&leaf], 7).to_der().unwrap()), Level::Error, "revocato"));
}

#[test]
fn formati_in_ingresso() {
    setup();
    let (root, inter) = chain_with(rsa(2048), rsa(2048));
    let k = rsa(2048);
    let c = Spec::new("fmt.it", &k, Some(&inter), false).build();
    let count = |b: &[u8]| load(b, None).map(|l| l.objects.len()).unwrap_or(0);
    let text = String::from_utf8(pem(&c)).unwrap();

    assert_eq!(count(&c.to_der().unwrap()), 1);
    assert_eq!(count(text.replace('\n', "\r\n").as_bytes()), 1);
    assert_eq!(count(text.replace('\n', "\\n").as_bytes()), 1, "a capo letterali");
    assert_eq!(count(format!("    {}", text.replace('\n', "\n    ")).as_bytes()), 1, "rientrato");
    assert_eq!(count(format!("{}{}", text.trim_end(), text).as_bytes()), 2, "senza a capo fra i blocchi");
    let bare: String = text.lines().filter(|l| !l.starts_with("--")).collect();
    assert_eq!(count(bare.as_bytes()), 1, "base64 nudo");
    let utf16: Vec<u8> = [0xff, 0xfe].into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect();
    assert_eq!(count(&utf16), 1, "UTF-16");
    assert_eq!(count(&[&[0xef, 0xbb, 0xbf], text.as_bytes()].concat()), 1, "BOM");
    let p7 = certo::der::pkcs7_certs(&[c.to_der().unwrap(), inter.cert.to_der().unwrap(), root.cert.to_der().unwrap()]);
    assert_eq!(count(&p7), 3);

    for bad in [&b""[..], b"ciao", b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", b"-----BEGIN ", &[0x30, 0x82, 0xff]] {
        assert!(load(bad, None).is_err(), "{bad:?}");
    }
    // Un blocco rovinato non impedisce di leggere gli altri.
    let l = load(format!("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n{text}").as_bytes(), None).unwrap();
    assert_eq!((l.objects.len(), l.notes.len()), (1, 1));
}

#[test]
fn chiavi_cifrate_chiedono_la_password() {
    setup();
    for k in [rsa(2048), ec()] {
        for traditional in [false, true] {
            let enc = export::key_pem(&k, password(), traditional).unwrap();
            let first = load(&enc, None).unwrap();
            assert!(first.locked && first.objects.is_empty());
            assert!(load(&enc, Some("sbagliata")).unwrap().locked);
            let l = load(&enc, Some(password())).unwrap();
            assert!(!l.locked && matches!(l.objects[0].object, Object::Key(_)));
        }
    }
}

#[test]
fn esportazioni() {
    setup();
    let (root, inter) = chain_with(rsa(2048), ec());
    let k = rsa(2048);
    let c = Spec::new("exp.it", &k, Some(&inter), false).build();
    let issuers = [inter.cert.clone(), root.cert.clone()];
    for preset in Preset::ALL {
        for include_root in [false, true] {
            for password in [Default::default(), password()] {
                let i = Input { name: "*.exp.it", cert: &c, issuers: &issuers, key: Some(&k), include_root, password, traditional_key: false };
                let files = export::build(preset, &i).unwrap();
                #[cfg(windows)]
                if preset.is_pfx() {
                    let mut o = schannel::cert_store::PfxImportOptions::new();
                    let store = o.password(password).no_persist_key(true).import(&files[0].bytes).unwrap();
                    assert_eq!(store.certs().count(), 2 + include_root as usize, "{preset:?}");
                }
                let mut w = Workspace::default();
                for f in &files {
                    assert!(!f.name.contains('*'));
                    let l = load(&f.bytes, (!password.is_empty()).then_some(password)).unwrap();
                    assert!(!l.locked, "{preset:?} {}", f.name);
                    assert_eq!(f.secret, l.objects.iter().any(|o| matches!(o.object, Object::Key(_))), "{preset:?} {}", f.name);
                    w.add(&f.name, l.objects);
                }
                let certs = if preset == Preset::Key { 0 } else { 2 + include_root as usize };
                assert_eq!(w.certs().count(), certs, "{preset:?}");
                assert_eq!(w.items.len() - certs, preset.writes_key() as usize, "{preset:?}");
            }
        }
        let i = Input { name: "x", cert: &c, issuers: &issuers, key: None, include_root: false, password: password(), traditional_key: false };
        assert_eq!(export::build(preset, &i).is_err(), preset.needs_key());
    }
}

#[test]
fn nomi_host_e_file() {
    setup();
    let k = ec();
    let c = Spec::new("*.esempio.it", &k, None, false).build();
    let m = |h| certo::info::matches_host(&c, h);
    assert!(m("www.esempio.it") && m("WWW.Esempio.IT."));
    assert!(!m("esempio.it") && !m("a.b.esempio.it") && !m("esempio.it.evil.com") && !m(".esempio.it"));
    assert_eq!(export::file_name("*.esempio.it"), "wildcard.esempio.it");
    assert_eq!(export::file_name("../..\\x"), "x");
    assert_eq!(export::file_name("CON"), "certificato-CON");
}

#[test]
fn elenco_mozilla_incorporato() {
    setup();
    let t = TrustStore::load();
    assert!(t.roots.len() > 100);
}

/// File corrotti a caso: errori sì, chiusure improvvise mai.
#[test]
fn file_corrotti() {
    setup();
    let (root, inter) = chain_with(ec(), ec());
    let k = ec();
    let c = Spec::new("fuzz.it", &k, Some(&inter), false).build();
    let i = Input { name: "f", cert: &c, issuers: &[inter.cert.clone(), root.cert.clone()], key: Some(&k), include_root: true, password: password(), traditional_key: false };
    let mut seeds = vec![c.to_der().unwrap(), pem(&c), key_pem(&k), crl(&inter, &[&c], 7).to_der().unwrap(), csr("x.it", &k).to_der().unwrap()];
    seeds.extend([Preset::Pfx, Preset::P7b].map(|p| export::build(p, &i).unwrap().remove(0).bytes));
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut rnd = |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % n as u64) as usize
    };
    let trust = TrustStore::default();
    for round in 0..6000 {
        let mut b = seeds[round % seeds.len()].clone();
        for _ in 0..1 + rnd(4) {
            let at = rnd(b.len());
            b[at] = rnd(256) as u8;
        }
        if rnd(5) == 0 {
            b.truncate(rnd(b.len()));
        }
        if let Ok(l) = load(&b, Some("x")) {
            let mut w = Workspace::default();
            w.add("f", l.objects);
            w.add("i", vec![certo::load::Found { object: Object::Cert(inter.cert.clone()), alias: None }]);
            for id in w.analyze(&trust).identities {
                certo::info::cert_algos(&id.cert);
                certo::info::matches_host(&id.cert, "fuzz.it");
                certo::info::crl_urls(&id.cert);
            }
        }
    }
}

#[test]
fn root_del_sistema_linux() {
    setup();
    let (root, inter) = chain_with(rsa(2048), ec());
    let mut trust = TrustStore::default();
    trust.add_bundle(&[root.cert.to_pem().unwrap(), b"commento\n".to_vec(), inter.cert.to_pem().unwrap()].concat());
    assert_eq!((trust.roots.len(), trust.intermediates.len()), (1, 1));
    assert_eq!(trust.sources(&root.cert), [Source::System]);
    trust.add_bundle(b"");
}

#[cfg(unix)]
#[test]
fn chiavi_salvate_solo_per_il_proprietario() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("certo-save-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut f = export::OutFile { name: "a.key".into(), bytes: b"uno".to_vec(), secret: false };
    let mode = || std::fs::metadata(dir.join("a.key")).unwrap().permissions().mode() & 0o077;
    f.save(&dir).unwrap();
    (f.secret, f.bytes) = (true, b"2".to_vec());
    f.save(&dir).unwrap();
    assert_eq!((mode(), std::fs::read(dir.join("a.key")).unwrap()), (0, b"2".to_vec()));
    std::fs::remove_file(dir.join("a.key")).unwrap();
    f.save(&dir).unwrap();
    assert_eq!(mode(), 0);
    std::fs::remove_dir_all(&dir).unwrap();
}
