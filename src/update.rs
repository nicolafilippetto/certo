//! Aggiornamenti: un manifesto firmato Ed25519 nella release GitHub indica
//! versione e SHA-256 del file da installare. Senza firma valida non si installa nulla.

use crate::net::Http;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use openssl::pkey::{Id, PKey, Public};
use openssl::sign::Verifier;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const REPO_URL: &str = env!("CARGO_PKG_REPOSITORY");
/// Chiave pubblica inserita dalla build ufficiale (base64 di 32 byte).
const PUBLIC_KEY: Option<&str> = option_env!("CERTO_UPDATE_PUBKEY");
const MAX_SIZE: u64 = 200 << 20;
/// Dove il pacchetto .deb mette il programma.
const PACKAGED: &str = "/usr/bin/certo";

/// Com'è arrivato Certo su questo PC. Ogni variante ha il suo manifesto e accetta
/// solo il suo file, così un manifesto firmato per un'altra non viene installato.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Channel {
    Windows,
    LinuxPackage,
    LinuxPortable,
}

impl Channel {
    pub const ALL: [Channel; 3] = [Channel::Windows, Channel::LinuxPackage, Channel::LinuxPortable];

    pub fn current() -> Channel {
        if cfg!(windows) {
            Channel::Windows
        } else if program().is_some_and(|p| p == Path::new(PACKAGED)) {
            Channel::LinuxPackage
        } else {
            Channel::LinuxPortable
        }
    }

    pub fn manifest(self) -> &'static str {
        match self {
            Channel::Windows => "latest.json",
            Channel::LinuxPackage => "latest-linux.json",
            Channel::LinuxPortable => "latest-linux-portable.json",
        }
    }

    pub fn accepts(self, file: &str) -> bool {
        match self {
            Channel::Windows => file == "certo.exe",
            Channel::LinuxPackage => file.ends_with(".deb"),
            Channel::LinuxPortable => file == "certo-linux-x86_64",
        }
    }
}

/// Il programma da avviare, anche subito dopo un aggiornamento: il file in uso risulta
/// rinominato in ".old" oppure, se l'ha sostituito apt, seguito da " (deleted)".
pub fn program() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let original = exe.to_str().and_then(|t| t.strip_suffix(" (deleted)").or_else(|| t.strip_suffix(".old"))).map(PathBuf::from);
    Some(original.unwrap_or(exe))
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Manifest {
    pub version: String,
    pub file: String,
    pub sha256: String,
    pub size: u64,
}

pub fn releases_url() -> String {
    format!("{REPO_URL}/releases")
}

/// Le build non ufficiali non hanno chiave: niente aggiornamenti automatici.
pub fn enabled() -> bool {
    PUBLIC_KEY.is_some_and(|k| !k.is_empty())
}

fn public_key() -> Result<PKey<Public>, String> {
    let raw = B64.decode(PUBLIC_KEY.unwrap_or("")).map_err(|e| e.to_string())?;
    PKey::public_key_from_raw_bytes(&raw, Id::ED25519).map_err(|e| e.to_string())
}

fn parse_version(v: &str) -> Option<(u32, u32, u32)> {
    let mut p = v.split('.').map(|x| x.parse().ok());
    let r = (p.next()??, p.next()??, p.next()??);
    p.next().is_none().then_some(r)
}

pub fn is_newer(candidate: &str, current: &str) -> bool {
    matches!((parse_version(candidate), parse_version(current)), (Some(a), Some(b)) if a > b)
}

pub fn verify_manifest(json: &[u8], signature_b64: &[u8], key: &PKey<Public>) -> Result<Manifest, String> {
    let bad = || t!("la firma dell'aggiornamento non è valida", "the update signature is not valid");
    let text = std::str::from_utf8(signature_b64).map_err(|_| bad())?;
    let sig = B64.decode(text.split_whitespace().collect::<String>()).map_err(|_| bad())?;
    let mut v = Verifier::new_without_digest(key).map_err(|_| bad())?;
    if !v.verify_oneshot(&sig, json).unwrap_or(false) {
        return Err(bad());
    }
    let m: Manifest = serde_json::from_slice(json).map_err(|e| e.to_string())?;
    let safe = !m.file.is_empty() && m.file.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    if !safe || parse_version(&m.version).is_none() || m.size > MAX_SIZE {
        return Err(t!("aggiornamento non valido", "invalid update"));
    }
    Ok(m)
}

/// `Ok(None)` = già aggiornato.
pub fn check(http: &Http) -> Result<Option<Manifest>, String> {
    check_at(http, &format!("{REPO_URL}/releases/latest/download"), &public_key()?, VERSION, Channel::current())
}

pub fn check_at(http: &Http, base: &str, key: &PKey<Public>, current: &str, channel: Channel) -> Result<Option<Manifest>, String> {
    let manifest = channel.manifest();
    let Some(json) = http.find(&format!("{base}/{manifest}"), 64 << 10)? else {
        return Err(t!("non risulta pubblicata nessuna versione ufficiale", "no official version appears to be published"));
    };
    let sig = http.get(&format!("{base}/{manifest}.sig"), 4 << 10)?;
    let m = verify_manifest(&json, &sig, key)?;
    if !channel.accepts(&m.file) {
        return Err(t!("aggiornamento non valido", "invalid update"));
    }
    Ok(is_newer(&m.version, current).then_some(m))
}

pub fn download(http: &Http, m: &Manifest, progress: &mut dyn FnMut(u64)) -> Result<Vec<u8>, String> {
    download_at(http, &format!("{REPO_URL}/releases/download/v{}", m.version), m, progress)
}

pub fn download_at(http: &Http, base: &str, m: &Manifest, progress: &mut dyn FnMut(u64)) -> Result<Vec<u8>, String> {
    let bytes = http.get_with(&format!("{base}/{}", m.file), m.size, progress)?;
    let hash: String = crate::info::sha256(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if bytes.len() as u64 != m.size || !hash.eq_ignore_ascii_case(&m.sha256) {
        return Err(t!("il file scaricato non corrisponde a quello firmato", "the downloaded file does not match the signed one"));
    }
    Ok(bytes)
}

pub fn old_path(exe: &Path) -> PathBuf {
    beside(exe, ".old")
}

fn beside(exe: &Path, suffix: &str) -> PathBuf {
    let mut name = exe.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Installa un file già verificato da `download`.
pub fn install(m: &Manifest, bytes: &[u8]) -> Result<(), String> {
    #[cfg(not(windows))]
    if Channel::current() == Channel::LinuxPackage {
        return install_deb(&m.file, bytes);
    }
    // Il programma tiene il nome che gli ha dato l'utente.
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    replace(&exe, bytes)?;
    register_version(&exe, &m.version);
    Ok(())
}

/// Se Certo è stato installato con certo-setup.exe, aggiorna anche la versione
/// mostrata da Windows tra le app installate.
fn register_version(exe: &Path, version: &str) {
    #[cfg(windows)]
    if exe.with_file_name("unins000.exe").exists() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("reg")
            .args(["add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Certo_is1", "/v", "DisplayVersion", "/d", version, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .status();
    }
    #[cfg(not(windows))]
    let _ = (exe, version);
}

/// Affida il pacchetto ad apt: è il sistema a chiedere la password di amministratore.
#[cfg(not(windows))]
fn install_deb(file: &str, bytes: &[u8]) -> Result<(), String> {
    let base = std::env::var_os("XDG_RUNTIME_DIR").map_or_else(std::env::temp_dir, PathBuf::from);
    let dir = base.join(format!("certo-{}", std::process::id()));
    std::os::unix::fs::DirBuilderExt::mode(&mut std::fs::DirBuilder::new(), 0o700).create(&dir).map_err(|e| e.to_string())?;
    let path = dir.join(file);
    let r = std::fs::write(&path, bytes).map_err(|e| e.to_string()).and_then(|_| {
        let run = std::process::Command::new("pkexec")
            // Attende fino a due minuti se il sistema sta già installando altro.
            .args(["/usr/bin/apt-get", "install", "--yes", "-o", "DPkg::Lock::Timeout=120"])
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .output();
        match run {
            Err(_) => Err(t!("manca il programma pkexec. Scarica il pacchetto a mano", "the pkexec program is missing. Download the package manually")),
            Ok(o) => match o.status.code() {
                Some(0) => Ok(()),
                Some(126 | 127) => Err(t!("autorizzazione non concessa", "authorization was not granted")),
                _ => {
                    let text = String::from_utf8_lossy(&o.stderr).into_owned();
                    let reason = text.lines().find_map(|l| l.strip_prefix("E: ")).unwrap_or("apt");
                    Err(reason.trim_end_matches('.').to_owned())
                }
            },
        }
    });
    let _ = std::fs::remove_dir_all(&dir);
    r
}

/// Sostituisce il programma in uso: si può rinominare, ma non sovrascrivere.
pub fn replace(exe: &Path, bytes: &[u8]) -> Result<(), String> {
    let denied = |e: std::io::Error| {
        t!(
            "non posso scrivere nella cartella dell'app ({e}). Spostala in una cartella tua, ad esempio Documenti",
            "cannot write to the app folder ({e}). Move it to a folder of yours, such as Documents"
        )
    };
    let fresh = beside(exe, ".new");
    std::fs::write(&fresh, bytes).map_err(denied)?;
    #[cfg(unix)]
    std::fs::set_permissions(&fresh, std::os::unix::fs::PermissionsExt::from_mode(0o755)).map_err(denied)?;
    let old = old_path(exe);
    let _ = std::fs::remove_file(&old);
    if let Err(e) = std::fs::rename(exe, &old) {
        let _ = std::fs::remove_file(&fresh);
        return Err(denied(e));
    }
    if let Err(e) = std::fs::rename(&fresh, exe) {
        let _ = std::fs::rename(&old, exe);
        let _ = std::fs::remove_file(&fresh);
        return Err(denied(e));
    }
    Ok(())
}

/// Elimina la versione precedente lasciata da un aggiornamento.
pub fn cleanup() {
    if Channel::current() != Channel::LinuxPackage && let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(old_path(&exe));
    }
}
