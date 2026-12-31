use std::sync::atomic::{AtomicBool, Ordering};

static ITALIAN: AtomicBool = AtomicBool::new(true);

pub fn is_it() -> bool {
    ITALIAN.load(Ordering::Relaxed)
}

pub fn set_italian(on: bool) {
    ITALIAN.store(on, Ordering::Relaxed);
}

pub fn system_is_italian() -> bool {
    sys_locale::get_locale().is_some_and(|l| l.to_lowercase().starts_with("it"))
}

/// Testo nella lingua corrente, con la stessa sintassi di `format!`.
#[macro_export]
macro_rules! t {
    ($it:literal, $en:literal $(, $a:expr)* $(,)?) => {
        if $crate::lang::is_it() { format!($it $(, $a)*) } else { format!($en $(, $a)*) }
    };
}
