//! Ciò che cambia tra Windows e Linux: cartelle dell'utente e gestore dei file.

use std::path::{Path, PathBuf};
use std::process::Command;

/// La cartella Download dell'utente, anche se spostata.
#[cfg(windows)]
pub fn downloads() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::{System::Com::CoTaskMemFree, UI::Shell};
    let mut p = std::ptr::null_mut();
    // SAFETY: in caso di successo Windows restituisce una stringa UTF-16 terminata da zero,
    // che va liberata con CoTaskMemFree anche in caso di errore.
    unsafe {
        let r = Shell::SHGetKnownFolderPath(&Shell::FOLDERID_Downloads, 0, std::ptr::null_mut(), &mut p);
        let path = (r >= 0 && !p.is_null()).then(|| {
            let len = (0..).take_while(|&i| *p.add(i) != 0).count();
            PathBuf::from(std::ffi::OsString::from_wide(std::slice::from_raw_parts(p, len)))
        });
        CoTaskMemFree(p.cast());
        path
    }
}

/// Su Linux il nome dipende dalla lingua ("Scaricati") ed è scritto in user-dirs.dirs.
#[cfg(not(windows))]
pub fn downloads() -> Option<PathBuf> {
    let home = std::env::home_dir()?;
    let listed = std::fs::read_to_string(config_dir()?.join("user-dirs.dirs")).ok().and_then(|t| {
        let v = t.lines().find_map(|l| l.trim().strip_prefix("XDG_DOWNLOAD_DIR="))?.trim_matches('"').to_owned();
        Some(match v.strip_prefix("$HOME") {
            Some(rest) => home.join(rest.trim_start_matches('/')),
            None => PathBuf::from(v),
        })
    });
    [listed, Some(home.join("Downloads"))].into_iter().flatten().find(|d| d.is_dir())
}

#[cfg(not(windows))]
fn config_dir() -> Option<PathBuf> {
    let set = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).filter(|p| p.is_absolute());
    set.or_else(|| Some(std::env::home_dir()?.join(".config")))
}

/// Su Windows accanto all'exe, perché è portable; su Linux tra le impostazioni dell'utente.
pub fn settings_path() -> Option<PathBuf> {
    #[cfg(windows)]
    return Some(std::env::current_exe().ok()?.with_extension("json"));
    #[cfg(not(windows))]
    Some(config_dir()?.join("certo").join("certo.json"))
}

/// Su Linux la finestra non conosce il tema del desktop: si chiede a GNOME.
#[cfg(not(windows))]
pub fn prefers_dark() -> bool {
    let o = Command::new("gsettings").args(["get", "org.gnome.desktop.interface", "color-scheme"]).output();
    o.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("prefer-dark"))
}

pub fn open_folder(dir: &Path) {
    run(Command::new(if cfg!(windows) { "explorer" } else { "xdg-open" }).arg(dir));
}

/// Apre la cartella che contiene il file; su Windows lo seleziona anche.
pub fn show_in_folder(path: &Path) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // explorer vuole le virgolette solo attorno al percorso.
        run(Command::new("explorer").raw_arg(format!("/select,\"{}\"", path.display())));
    }
    #[cfg(not(windows))]
    if let Some(dir) = path.parent() {
        open_folder(dir);
    }
}

fn run(c: &mut Command) {
    if let Ok(mut child) = c.spawn() {
        // Su Linux un processo terminato resta in elenco finché nessuno lo attende.
        std::thread::spawn(move || child.wait());
    }
}

/// Il programma da riavviare dopo un aggiornamento: il file in uso è stato rinominato
/// "certo.old" (Windows) o sostituito, e Linux lo segnala con " (deleted)".
pub fn updated_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    if cfg!(windows) {
        return Some(if exe.extension().is_some_and(|e| e == "old") { exe.with_extension("exe") } else { exe });
    }
    let text = exe.to_str()?;
    Some(text.strip_suffix(" (deleted)").unwrap_or(text).into())
}
