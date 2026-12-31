//! Motore di Certo: nessuna dipendenza dall'interfaccia grafica.
//! L'unico codice che usa la rete sta in `net`, `online` e `update`.

#[macro_use]
pub mod lang;
pub mod algo;
pub mod analyze;
pub mod der;
pub mod export;
pub mod info;
pub mod load;
pub mod net;
pub mod online;
pub mod request;
pub mod roots;
pub mod update;

use openssl::provider::Provider;
use std::sync::Once;

/// Da chiamare una volta all'avvio. Il provider "legacy" serve ad aprire i
/// vecchi PFX cifrati con RC2-40, ancora prodotti da molti server Windows.
pub fn init() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        openssl::init();
        if let Ok(p) = Provider::try_load(None, "legacy", true) {
            std::mem::forget(p);
        }
    });
}
