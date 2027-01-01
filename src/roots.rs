//! Certificati considerati attendibili da questo PC, senza usare la rete.

use crate::info;
use openssl::x509::{X509, X509Ref};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    System,
    Mozilla,
}

#[derive(Default)]
pub struct TrustStore {
    pub roots: Vec<(X509, Source)>,
    /// Intermedi già noti al sistema (su Windows l'archivio "CA").
    pub intermediates: Vec<X509>,
    /// Impronte che Windows considera esplicitamente non attendibili.
    pub disallowed: HashSet<[u8; 32]>,
}

impl TrustStore {
    /// Archivio del sistema + elenco Mozilla incorporato. Il secondo serve perché
    /// Windows scarica molte root solo quando le incontra: su un PC nuovo mancano.
    pub fn load() -> Self {
        let mut s = TrustStore::default();
        #[cfg(windows)]
        {
            let read = |name: &str| -> Vec<Vec<u8>> {
                schannel::cert_store::CertStore::open_current_user(name)
                    .map(|st| st.certs().map(|c| c.to_der().to_vec()).collect())
                    .unwrap_or_default()
            };
            s.disallowed = read("Disallowed").iter().map(|d| info::sha256(d)).collect();
            s.roots = read("ROOT").iter().filter_map(|d| X509::from_der(d).ok()).map(|c| (c, Source::System)).collect();
            s.intermediates = read("CA").iter().filter_map(|d| X509::from_der(d).ok()).collect();
        }
        #[cfg(not(windows))]
        s.add_bundle(&std::fs::read("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default());
        for c in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            if let Ok(c) = X509::from_der(c.as_ref()) {
                s.roots.push((c, Source::Mozilla));
            }
        }
        s
    }

    /// L'elenco di Debian e Ubuntu: contiene anche le CA aziendali aggiunte con
    /// `update-ca-certificates`, che possono comprendere degli intermedi.
    pub fn add_bundle(&mut self, pem: &[u8]) {
        for c in X509::stack_from_pem(pem).unwrap_or_default() {
            if info::same_name(c.subject_name(), c.issuer_name()) {
                self.roots.push((c, Source::System));
            } else {
                self.intermediates.push(c);
            }
        }
    }

    /// Provenienza di una root con lo stesso nome e la stessa chiave.
    pub fn sources(&self, c: &X509Ref) -> Vec<Source> {
        let spki = info::cert_spki(c);
        let mut out = Vec::new();
        for (r, src) in &self.roots {
            if !out.contains(src) && info::same_name(r.subject_name(), c.subject_name()) && info::cert_spki(r) == spki {
                out.push(*src);
            }
        }
        out
    }

    pub fn is_disallowed(&self, c: &X509Ref) -> bool {
        self.disallowed.contains(&info::fingerprint(c))
    }
}
