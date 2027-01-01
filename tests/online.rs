//! Prova "Controlla online" contro una CA locale: server web interno per AIA e
//! CRL, `openssl ocsp` come responder. Controlla anche i PFX con un OpenSSL esterno. Serve l'eseguibile openssl nel PATH, quindi:
//!   cargo test --test online -- --ignored
mod common;

use certo::analyze::*;
use certo::load::{Object, load};
use certo::net::Http;
use certo::online::{self, Request};
use certo::roots::TrustStore;
use common::*;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

fn serve() -> (u16, Files) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let files: Files = Default::default();
    let f = files.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            let mut buf = [0u8; 4096];
            let n = s.read(&mut buf).unwrap_or(0);
            let path = String::from_utf8_lossy(&buf[..n]).split(' ').nth(1).unwrap_or("").to_string();
            let body = f.lock().unwrap().get(&path).cloned();
            let status = if body.is_some() { "200 OK" } else { "404 Not Found" };
            let body = body.unwrap_or_default();
            let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
            let _ = s.write_all(&body);
        }
    });
    (port, files)
}

fn run(w: &mut Workspace) -> (Identity, usize) {
    let trust = TrustStore::default();
    let requests = w
        .analyze(&trust)
        .identities
        .into_iter()
        .map(|i| Request { chain: i.chain.into_iter().map(|l| l.cert).collect(), trust: i.trust })
        .collect();
    let o = online::check(requests, &Http::default());
    w.online_certs.extend(o.downloaded);
    w.online_revocation.extend(o.revocation);
    w.online_findings = o.findings;
    (w.analyze(&trust).identities.remove(0), o.newer.len())
}

fn has(id: &Identity, level: Level, text: &str) -> bool {
    id.findings.iter().any(|f| f.level == level && f.title.contains(text))
}

#[test]
#[ignore]
fn scarica_intermedi_e_controlla_le_crl() {
    certo::init();
    let (port, files) = serve();
    let (rk, ik, k) = (ec(), ec(), ec());
    let root = Spec::new("Online Root", &rk, None, true).into_ca();
    let mut s = Spec::new("Online Intermedia", &ik, Some(&root), true);
    s.aia = Some(format!("caIssuers;URI:http://127.0.0.1:{port}/root.cer"));
    s.to = 100;
    let inter = s.into_ca();
    let mut s = Spec::new("Online Intermedia", &ik, Some(&root), true);
    s.to = 900;
    let renewed = s.build();
    let mut s = Spec::new("online.it", &k, Some(&inter), false);
    s.aia = Some(format!("caIssuers;URI:http://127.0.0.1:{port}/inter.cer"));
    s.cdp = Some(format!("URI:http://127.0.0.1:{port}/ca.crl"));
    let leaf = s.build();
    {
        let mut f = files.lock().unwrap();
        f.insert("/root.cer".into(), root.cert.to_der().unwrap());
        f.insert("/inter.cer".into(), inter.cert.to_der().unwrap());
        f.insert("/ca.crl".into(), crl(&inter, &[&leaf], 7).to_der().unwrap());
    }
    let mut w = Workspace::default();
    w.add("leaf", load(&leaf.to_pem().unwrap(), None).unwrap().objects);
    let (id, newer) = run(&mut w);
    assert_eq!((id.chain.len(), newer), (3, 0), "{:?}", id.findings);
    assert_eq!(id.chain[1].origin, Origin::Online);
    assert!(has(&id, Level::Error, "revocato"), "{:?}", id.findings);

    // La CA rinnova l'intermedio: va segnalato.
    files.lock().unwrap().insert("/inter.cer".into(), renewed.to_der().unwrap());
    let mut w = Workspace::default();
    for c in [&leaf, &inter.cert, &root.cert] {
        w.add("f", load(&c.to_pem().unwrap(), None).unwrap().objects);
    }
    let (id, newer) = run(&mut w);
    assert_eq!(newer, 1);
    assert!(has(&id, Level::Warning, "versione più recente"));
}

#[test]
#[ignore]
fn ocsp_buono_e_revocato() {
    certo::init();
    let dir = std::env::temp_dir().join(format!("certo-ocsp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (ck, k) = (rsa(2048), ec());
    let ca = Spec::new("OCSP CA", &ck, None, true).into_ca();
    let leaf = |cn: &str| {
        let mut s = Spec::new(cn, &k, Some(&ca), false);
        s.aia = Some(format!("OCSP;URI:http://127.0.0.1:{port}/"));
        s.build()
    };
    let (good, bad) = (leaf("buono.it"), leaf("revocato.it"));
    let hex = |c: &openssl::x509::X509| certo::info::serial(c);
    let index = format!(
        "V\t991231235959Z\t\t{}\tunknown\t/CN=buono.it\nR\t991231235959Z\t260101000000Z,keyCompromise\t{}\tunknown\t/CN=revocato.it\n",
        hex(&good), hex(&bad)
    );
    std::fs::write(dir.join("index.txt"), index).unwrap();
    std::fs::write(dir.join("ca.pem"), ca.cert.to_pem().unwrap()).unwrap();
    std::fs::write(dir.join("ca.key"), ca.key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    let mut server = std::process::Command::new("openssl")
        .args(["ocsp", "-index", "index.txt", "-CA", "ca.pem", "-rsigner", "ca.pem", "-rkey", "ca.key", "-ndays", "1", "-port", &port.to_string()])
        .current_dir(&dir)
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    let check = |c: &openssl::x509::X509| {
        let mut w = Workspace::default();
        for c in [c, &ca.cert] {
            w.add("f", load(&c.to_pem().unwrap(), None).unwrap().objects);
        }
        run(&mut w).0
    };
    let (g, b) = (check(&good), check(&bad));
    server.kill().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(has(&g, Level::Ok, "Non revocato"), "{:?}", g.findings);
    assert!(has(&b, Level::Error, "revocato"), "{:?}", b.findings);
    assert!(b.findings.iter().any(|f| f.detail.contains("chiave compromessa")));
}

/// Internet vero: intermedio pubblico DigiCert, OCSP e root Mozilla.
#[test]
#[ignore]
fn ca_pubblica_reale() {
    certo::init();
    let http = Http::default();
    let b = http.get("http://cacerts.digicert.com/DigiCertGlobalG2TLSRSASHA2562020CA1-1.crt", 1 << 20).unwrap();
    let mut w = Workspace::default();
    w.add("digicert", load(&b, None).unwrap().objects);
    assert!(matches!(w.items[0].object, Object::Cert(_)));
    let trust = TrustStore::load();
    let id = w.analyze(&trust).identities.remove(0);
    assert!(matches!(id.trust, Trust::Trusted(_)));
    let o = online::check(vec![Request { chain: id.chain.into_iter().map(|l| l.cert).collect(), trust: id.trust }], &http);
    println!("{:?}\n{:?}", o.revocation.values(), o.findings.values());
    assert!(o.revocation.values().any(|r| matches!(r, Revocation::Good { .. })));
    assert!(o.findings.values().flatten().any(|f| f.title == "Root attuale"));
}

/// I PFX devono aprirsi con un OpenSSL indipendente e usare la cifratura promessa.
#[test]
#[ignore]
fn pfx_letti_da_openssl_esterno() {
    use certo::export::{Input, Preset, build};
    certo::init();
    let k = rsa(2048);
    let ca = Spec::new("PFX CA", &k, None, true).into_ca();
    let k2 = ec();
    let c = Spec::new("pfx.it", &k2, Some(&ca), false).build();
    let issuers = [ca.cert.clone()];
    for (preset, cipher, legacy) in [(Preset::Pfx, "AES-256-CBC", false), (Preset::PfxLegacy, "pbeWithSHA1And3-KeyTripleDES-CBC", true)] {
        let i = Input { name: "pfx.it", cert: &c, issuers: &issuers, key: Some(&k2), include_root: true, password: password(), traditional_key: false };
        let path = std::env::temp_dir().join(format!("certo-{}-{legacy}.pfx", std::process::id()));
        std::fs::write(&path, &build(preset, &i).unwrap()[0].bytes).unwrap();
        let out = std::process::Command::new("openssl").args(["pkcs12", "-info", "-nodes", "-passin", &format!("pass:{}", password()), "-in"]).arg(&path).output().unwrap();
        std::fs::remove_file(&path).unwrap();
        let text = String::from_utf8_lossy(&[out.stdout, out.stderr].concat()).into_owned();
        assert!(out.status.success(), "{text}");
        assert!(text.contains(cipher), "{text}");
        assert_eq!(text.matches("BEGIN CERTIFICATE").count(), 2);
        assert!(text.contains("friendlyName: pfx.it"));
    }
}

/// Il vero `tools/pubblica.sh`, con un `gh` finto al posto di GitHub: firma, controllo, download, installazione.
#[test]
#[ignore]
fn ciclo_di_aggiornamento() {
    use certo::update::{self, Channel};
    certo::init();
    let (port, files) = serve();
    let base = format!("http://127.0.0.1:{port}");
    let http = Http::default();
    let dir = std::env::temp_dir().join(format!("certo-upd-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let script = r#"set -euo pipefail
        mkdir bin release
        cat > bin/gh <<'GH'
#!/bin/bash
set -e
[ -n "$GH_REPO" ] || { echo "gh: repository sconosciuto"; exit 1; }
case "$1 $2" in
  "api "*/commits/*) echo abc ;;
  "api "*Cargo.toml*) cat "$PROGETTO/Cargo.toml" ;;
  "run list") echo "7 completed success" ;;
  "run download")
    mkdir -p "$7/target/release"
    if [ "$5" = certo-windows ]; then
      echo portable > "$7/target/release/certo.exe"; echo installer > "$7/target/release/Certo-Windows-Installer.exe"; echo licenze > "$7/THIRD-PARTY-LICENSES.txt"
    else
      echo deb > "$7/Certo-Debian-Ubuntu-Installer.deb"; echo linux > "$7/Certo-Debian-Ubuntu-Portable"
    fi ;;
  "release upload") shift 4; cp "$@" "$PROVA/release/" ;;
  "release view") ;;
  "release edit") shift 3; echo "$@" > "$PROVA/modifiche" ;;
esac
GH
        chmod +x bin/gh
        openssl genpkey -algorithm ed25519 -out k.pem
        openssl pkey -in k.pem -pubout -outform DER | tail -c 32 > pub
        export PROVA=$PWD PATH=$PWD/bin:$PATH RUNNER_TEMP=$PWD GITHUB_REPOSITORY=x/y PROGETTO=$1 UPDATE_KEY="$(cat k.pem)"
        cd "$1"
        ! TAG=v0.0.0 tools/pubblica.sh
        TAG=v$2 tools/pubblica.sh"#;
    let args = ["-c", script, "_", env!("CARGO_MANIFEST_DIR"), update::VERSION];
    assert!(std::process::Command::new("bash").args(args).current_dir(&dir).status().unwrap().success());
    let edits = std::fs::read_to_string(dir.join("modifiche")).unwrap();
    assert!(edits.contains("--title Certo") && edits.contains("release-notes.md"), "{edits}");
    let published: HashMap<String, Vec<u8>> =
        std::fs::read_dir(dir.join("release")).unwrap().flatten().map(|e| (format!("/{}", e.file_name().to_str().unwrap()), std::fs::read(e.path()).unwrap())).collect();
    assert_eq!(published.len(), 6, "{:?}", published.keys());
    let key = openssl::pkey::PKey::public_key_from_raw_bytes(&std::fs::read(dir.join("pub")).unwrap(), openssl::pkey::Id::ED25519).unwrap();
    for (channel, content) in [(Channel::Windows, "portable\n"), (Channel::LinuxPackage, "deb\n"), (Channel::LinuxPortable, "linux\n")] {
        let check = |current: &str| update::check_at(&http, &base, &key, current, channel);
        assert!(check("0.0.1").unwrap_err().contains("nessuna versione"));
        *files.lock().unwrap() = published.clone();
        assert!(check(update::VERSION).unwrap().is_none());
        let m = check("0.0.1").unwrap().unwrap();
        let bytes = update::download_at(&http, &base, &m.file, &mut |_| {}).unwrap();
        let exe = dir.join("installato.exe");
        std::fs::write(&exe, b"vecchio").unwrap();
        update::replace(&exe, &bytes).unwrap();
        assert_eq!(std::fs::read_to_string(&exe).unwrap(), content);
        // File sostituito sul server dopo la firma: rifiutato.
        files.lock().unwrap().insert(format!("/{}", m.file.file), b"falso".to_vec());
        assert!(update::download_at(&http, &base, &m.file, &mut |_| {}).is_err());
        files.lock().unwrap().clear();
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
