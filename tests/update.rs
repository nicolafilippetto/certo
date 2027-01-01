use certo::update::*;
use openssl::pkey::{Id, PKey};
use openssl::sign::Signer;

#[test]
fn accetta_solo_manifesti_firmati() {
    certo::init();
    let key = PKey::generate_ed25519().unwrap();
    let public = PKey::public_key_from_raw_bytes(&key.raw_public_key().unwrap(), Id::ED25519).unwrap();
    let sign = |j: &str| {
        let sig = Signer::new_without_digest(&key).unwrap().sign_oneshot_to_vec(j.as_bytes()).unwrap();
        format!("{j}\n{}\n", openssl::base64::encode_block(&sig))
    };
    let json = |file: &str| format!(r#"{{"version":"1.2.0","files":{{"windows":{{"file":"{file}","sha256":"00","size":10}}}}}}"#);
    let check = |text: &str, k| verify_manifest(text.as_bytes(), k, Channel::Windows);
    let good = sign(&json("Certo.exe"));
    let m = check(&good, &public).unwrap();
    assert_eq!((m.version.as_str(), m.file.file.as_str()), ("1.2.0", "Certo.exe"));
    assert!(check(&good.replace("1.2.0", "1.3.0"), &public).is_err());
    let other = PKey::generate_ed25519().unwrap();
    let other = PKey::public_key_from_raw_bytes(&other.raw_public_key().unwrap(), Id::ED25519).unwrap();
    assert!(check(&good, &other).is_err());
    assert!(check(&json("Certo.exe"), &public).is_err());
    assert!(check(&format!("{}\n", json("Certo.exe")), &public).is_err());
    // Firmato, ma senza un file per questa variante.
    assert!(verify_manifest(good.as_bytes(), &public, Channel::LinuxPackage).is_err());
    // Firmato, ma con un nome di file che uscirebbe dalla cartella.
    for evil in ["../x.exe", "..", ""] {
        assert!(check(&sign(&json(evil)), &public).is_err());
    }
}

#[test]
fn confronto_versioni() {
    assert!(is_newer("0.10.0", "0.9.9") && is_newer("1.0.0", "0.99.0"));
    assert!(!is_newer("0.1.0", "0.1.0") && !is_newer("0.0.9", "0.1.0") && !is_newer("x", "0.1.0"));
}

#[test]
fn sostituzione_exe() {
    let dir = std::env::temp_dir().join(format!("certo-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("certo.exe");
    std::fs::write(&exe, b"vecchio").unwrap();
    replace(&exe, b"nuovo").unwrap();
    assert_eq!(std::fs::read(&exe).unwrap(), b"nuovo");
    assert_eq!(std::fs::read(old_path(&exe)).unwrap(), b"vecchio");
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 2);
    std::fs::remove_dir_all(&dir).unwrap();
}
