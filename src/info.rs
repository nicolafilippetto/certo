//! Estrazione dei dati leggibili da certificati, richieste e chiavi.

use crate::algo::{self, Algo};
use crate::der;
use openssl::asn1::{Asn1Time, Asn1TimeRef};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{HasPublic, PKeyRef};
use openssl::stack::Stack;
use openssl::x509::{GeneralName, X509NameRef, X509Ref, X509ReqRef};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":")
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    openssl::sha::sha256(data)
}

pub fn name_string(n: &X509NameRef) -> String {
    n.entries()
        .map(|e| {
            let key = e.object().nid().short_name().unwrap_or("?");
            let val = e.data().to_string().unwrap_or_else(|_| "?".into());
            format!("{key}={val}")
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Il nome più parlante: CN, altrimenti OU/O, altrimenti tutto.
pub fn short_name(n: &X509NameRef) -> String {
    for nid in [Nid::COMMONNAME, Nid::ORGANIZATIONALUNITNAME, Nid::ORGANIZATIONNAME] {
        if let Some(e) = n.entries_by_nid(nid).next()
            && let Ok(s) = e.data().to_string()
            && !s.trim().is_empty()
        {
            return s;
        }
    }
    name_string(n)
}

/// Nome di un certificato: se il soggetto è vuoto (ormai comune) usa il primo SAN.
pub fn cert_title(c: &X509Ref) -> String {
    let n = short_name(c.subject_name());
    if !n.is_empty() {
        return n;
    }
    sans(c.subject_alt_names()).into_iter().next().unwrap_or_else(|| t!("(senza nome)", "(no name)"))
}

pub fn csr_title(r: &X509ReqRef) -> String {
    let n = short_name(r.subject_name());
    if !n.is_empty() {
        return n;
    }
    csr_sans(r).into_iter().next().unwrap_or_else(|| t!("(senza nome)", "(no name)"))
}

pub fn sans(list: Option<Stack<GeneralName>>) -> Vec<String> {
    let mut out = Vec::new();
    for g in list.iter().flatten() {
        if let Some(d) = g.dnsname() {
            out.push(d.to_string());
        } else if let Some(ip) = g.ipaddress() {
            if let Ok(v4) = <[u8; 4]>::try_from(ip) {
                out.push(std::net::Ipv4Addr::from(v4).to_string());
            } else if let Ok(v6) = <[u8; 16]>::try_from(ip) {
                out.push(std::net::Ipv6Addr::from(v6).to_string());
            }
        } else if let Some(e) = g.email() {
            out.push(e.to_string());
        } else if let Some(u) = g.uri() {
            out.push(u.to_string());
        }
    }
    out
}

/// Secondi da epoch; `None` se la data non è interpretabile.
pub fn unix(t: &Asn1TimeRef) -> Option<i64> {
    let d = Asn1Time::from_unix(0).ok()?.diff(t).ok()?;
    Some(d.days as i64 * 86400 + d.secs as i64)
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

pub fn format_unix(ts: i64) -> String {
    let z = ts.div_euclid(86400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let names = if crate::lang::is_it() {
        ["gen", "feb", "mar", "apr", "mag", "giu", "lug", "ago", "set", "ott", "nov", "dic"]
    } else {
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
    };
    format!("{day} {} {year}", names[(month - 1) as usize])
}

pub fn date(t: &Asn1TimeRef) -> String {
    unix(t).map_or_else(|| t.to_string(), format_unix)
}

pub fn is_self_issued(c: &X509Ref) -> bool {
    same_name(c.subject_name(), c.issuer_name())
}

pub fn same_name(a: &X509NameRef, b: &X509NameRef) -> bool {
    a.try_cmp(b).is_ok_and(|o| o.is_eq())
}

/// `None` se basicConstraints manca.
pub fn is_ca(c: &X509Ref) -> bool {
    // X509_check_ca: 1 = CA:TRUE, 3 = v1 autofirmato, 4/5 = solo keyUsage/Netscape.
    use foreign_types_shared::ForeignTypeRef;
    unsafe extern "C" {
        fn X509_check_ca(x: *mut openssl_sys::X509) -> libc::c_int;
    }
    // SAFETY: il puntatore appartiene a un X509 valido e la funzione è di sola lettura.
    unsafe { X509_check_ca(c.as_ptr()) != 0 }
}

pub fn key_algo_from_spki(spki: &[u8], bits: Option<u32>) -> Algo {
    match der::spki_algorithm(spki) {
        Some((oid, param)) => algo::key(&oid, param.as_deref(), bits),
        None => Algo { name: "?".into(), class: algo::Class::Classic },
    }
}

pub fn key_algo<T: HasPublic>(k: &PKeyRef<T>) -> Algo {
    k.public_key_to_der()
        .map(|d| key_algo_from_spki(&d, Some(k.bits())))
        .unwrap_or(Algo { name: "?".into(), class: algo::Class::Classic })
}

pub struct CertAlgos {
    pub key: Algo,
    pub signature: Algo,
    pub signature_oid: String,
    /// Estensioni che portano una seconda firma/chiave post-quantum.
    pub alt_signature: bool,
}

pub fn cert_algos(c: &X509Ref) -> CertAlgos {
    let bits = c.public_key().ok().map(|k| k.bits());
    let parts = c.to_der().ok().and_then(|d| der::cert_parts(&d));
    match parts {
        Some(p) => CertAlgos {
            key: key_algo_from_spki(&p.spki, bits),
            signature: algo::signature(&p.signature_oid),
            alt_signature: p.extension_oids.iter().any(|o| o == "2.5.29.74" || o == "1.3.6.1.5.5.7.1.36"),
            signature_oid: p.signature_oid,
        },
        None => {
            let unknown = Algo { name: "?".into(), class: algo::Class::Classic };
            CertAlgos { key: unknown.clone(), signature: unknown, signature_oid: String::new(), alt_signature: false }
        }
    }
}

pub fn cert_spki(c: &X509Ref) -> Vec<u8> {
    c.to_der().ok().and_then(|d| der::cert_parts(&d)).map(|p| p.spki).unwrap_or_default()
}

pub fn csr_algos(r: &X509ReqRef) -> Option<(Algo, Algo)> {
    let (spki, sig) = der::csr_parts(&r.to_der().ok()?)?;
    let bits = r.public_key().ok().map(|k| k.bits());
    Some((key_algo_from_spki(&spki, bits), algo::signature(&sig)))
}

pub fn csr_sans(r: &X509ReqRef) -> Vec<String> {
    // Il testo di OpenSSL è l'unica via pubblica per i SAN di una CSR.
    let text = r.to_text().map(|t| String::from_utf8_lossy(&t).into_owned()).unwrap_or_default();
    let mut lines = text.lines();
    while let Some(l) = lines.next() {
        if l.contains("X509v3 Subject Alternative Name") {
            return lines
                .next()
                .unwrap_or("")
                .split(',')
                .filter_map(|s| s.trim().split_once(':').map(|(_, v)| v.to_string()))
                .collect();
        }
    }
    Vec::new()
}

pub fn fingerprint(c: &X509Ref) -> [u8; 32] {
    c.to_der().map(|d| sha256(&d)).unwrap_or_default()
}

pub fn sha1_thumbprint(c: &X509Ref) -> String {
    c.digest(MessageDigest::sha1()).map(|d| d.iter().map(|b| format!("{b:02X}")).collect()).unwrap_or_default()
}

pub fn serial(c: &X509Ref) -> String {
    c.serial_number().to_bn().and_then(|b| b.to_hex_str().map(|s| s.to_string())).unwrap_or_default()
}

/// URL http(s) da cui la CA pubblica il certificato dell'emittente (AIA).
pub fn issuer_urls(c: &X509Ref) -> Vec<String> {
    let mut out = Vec::new();
    for d in c.authority_info().iter().flatten() {
        if d.method().nid() == Nid::AD_CA_ISSUERS
            && let Some(u) = d.location().uri()
        {
            out.push(u.to_string());
        }
    }
    out
}

pub fn ocsp_urls(c: &X509Ref) -> Vec<String> {
    c.ocsp_responders().map(|s| s.iter().map(|u| u.to_string()).collect()).unwrap_or_default()
}

pub fn crl_urls(c: &X509Ref) -> Vec<String> {
    let mut out = Vec::new();
    for dp in c.crl_distribution_points().iter().flatten() {
        for g in dp.distpoint().and_then(|d| d.fullname()).into_iter().flatten() {
            if let Some(u) = g.uri() {
                out.push(u.to_string());
            }
        }
    }
    out
}

/// Corrispondenza nome host / SAN secondo RFC 6125 (jolly solo come prima etichetta).
pub fn matches_host(c: &X509Ref, host: &str) -> bool {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    let ip = host.parse::<std::net::IpAddr>().ok();
    sans(c.subject_alt_names()).iter().any(|p| {
        let p = p.to_lowercase();
        if let Some(ip) = ip {
            return p.parse::<std::net::IpAddr>().is_ok_and(|x| x == ip);
        }
        if let Some(suffix) = p.strip_prefix("*.") {
            return host.split_once('.').is_some_and(|(first, rest)| !first.is_empty() && rest == suffix);
        }
        p == host
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn date_leggibili() {
        assert_eq!(format_unix(0), "1 gen 1970");
        assert_eq!(format_unix(951_782_400), "29 feb 2000");
        assert_eq!(format_unix(1_798_675_200), "31 dic 2026");
    }
}
