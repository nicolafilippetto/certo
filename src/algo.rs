//! Nomi e classificazione degli algoritmi, inclusi quelli post-quantum.

use openssl::asn1::Asn1Object;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    Classic,
    PostQuantum,
    /// Classico + post-quantum nella stessa chiave/firma (bozza IETF).
    Composite,
}

#[derive(Clone, Debug)]
pub struct Algo {
    pub name: String,
    pub class: Class,
}

const NIST_SIG: &str = "2.16.840.1.101.3.4.3.";
const NIST_KEM: &str = "2.16.840.1.101.3.4.4.";
const COMPOSITE: &str = "1.3.6.1.5.5.7.6.";

const ML_DSA: [&str; 3] = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const SLH_DSA: [&str; 12] = [
    "SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-192s", "SLH-DSA-SHA2-192f",
    "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f",
    "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-256s", "SLH-DSA-SHAKE-256f",
];
const ML_KEM: [&str; 3] = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];
/// draft-ietf-lamps-pq-composite-sigs-19, OID 1.3.6.1.5.5.7.6.37 - 54.
const COMPOSITES: [&str; 18] = [
    "ML-DSA-44 + RSA-2048-PSS", "ML-DSA-44 + RSA-2048", "ML-DSA-44 + Ed25519", "ML-DSA-44 + ECDSA P-256",
    "ML-DSA-65 + RSA-3072-PSS", "ML-DSA-65 + RSA-3072", "ML-DSA-65 + RSA-4096-PSS", "ML-DSA-65 + RSA-4096",
    "ML-DSA-65 + ECDSA P-256", "ML-DSA-65 + ECDSA P-384", "ML-DSA-65 + ECDSA brainpoolP256r1",
    "ML-DSA-65 + Ed25519", "ML-DSA-87 + ECDSA P-384", "ML-DSA-87 + ECDSA brainpoolP384r1",
    "ML-DSA-87 + Ed448", "ML-DSA-87 + RSA-3072-PSS", "ML-DSA-87 + RSA-4096-PSS", "ML-DSA-87 + ECDSA P-521",
];

fn post_quantum(oid: &str) -> Option<Algo> {
    let pick = |prefix: &str, base: usize, table: &[&str]| -> Option<String> {
        let n: usize = oid.strip_prefix(prefix)?.parse().ok()?;
        table.get(n.checked_sub(base)?).map(|s| s.to_string())
    };
    if let Some(name) = pick(NIST_SIG, 17, &ML_DSA)
        .or_else(|| pick(NIST_SIG, 20, &SLH_DSA))
        .or_else(|| pick(NIST_KEM, 1, &ML_KEM))
    {
        return Some(Algo { name, class: Class::PostQuantum });
    }
    pick(COMPOSITE, 37, &COMPOSITES).map(|name| Algo { name, class: Class::Composite })
}

fn long_name(oid: &str) -> String {
    Asn1Object::from_str(oid)
        .ok()
        .and_then(|o| o.nid().long_name().ok())
        .filter(|n| *n != "undefined")
        .map_or_else(|| format!("OID {oid}"), str::to_string)
}

pub fn signature(oid: &str) -> Algo {
    if let Some(a) = post_quantum(oid) {
        return a;
    }
    let name = match oid {
        "1.2.840.113549.1.1.4" => "RSA + MD5".into(),
        "1.2.840.113549.1.1.5" => "RSA + SHA-1".into(),
        "1.2.840.113549.1.1.11" => "RSA + SHA-256".into(),
        "1.2.840.113549.1.1.12" => "RSA + SHA-384".into(),
        "1.2.840.113549.1.1.13" => "RSA + SHA-512".into(),
        "1.2.840.113549.1.1.10" => "RSA-PSS".into(),
        "1.2.840.10045.4.1" => "ECDSA + SHA-1".into(),
        "1.2.840.10045.4.3.2" => "ECDSA + SHA-256".into(),
        "1.2.840.10045.4.3.3" => "ECDSA + SHA-384".into(),
        "1.2.840.10045.4.3.4" => "ECDSA + SHA-512".into(),
        "1.3.101.112" => "Ed25519".into(),
        "1.3.101.113" => "Ed448".into(),
        _ => long_name(oid),
    };
    Algo { name, class: Class::Classic }
}

pub fn is_weak_hash(sig_oid: &str) -> bool {
    matches!(
        sig_oid,
        "1.2.840.113549.1.1.2" | "1.2.840.113549.1.1.4" | "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.2.840.10040.4.3"
    )
}

/// `bits` serve solo per RSA/DSA.
pub fn key(oid: &str, param: Option<&str>, bits: Option<u32>) -> Algo {
    if let Some(a) = post_quantum(oid) {
        return a;
    }
    let sized = |n: &str| bits.map_or_else(|| n.to_string(), |b| format!("{n} {b} bit"));
    let name = match oid {
        "1.2.840.113549.1.1.1" => sized("RSA"),
        "1.2.840.113549.1.1.10" => sized("RSA-PSS"),
        "1.2.840.10040.4.1" => sized("DSA"),
        "1.2.840.10045.2.1" => match param {
            Some("1.2.840.10045.3.1.7") => "ECC P-256".into(),
            Some("1.3.132.0.34") => "ECC P-384".into(),
            Some("1.3.132.0.35") => "ECC P-521".into(),
            Some(p) => format!("ECC {}", long_name(p)),
            None => "ECC".into(),
        },
        "1.3.101.110" => "X25519".into(),
        "1.3.101.111" => "X448".into(),
        "1.3.101.112" => "Ed25519".into(),
        "1.3.101.113" => "Ed448".into(),
        _ => long_name(oid),
    };
    Algo { name, class: Class::Classic }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn riconosce_post_quantum() {
        assert_eq!(signature("2.16.840.1.101.3.4.3.18").name, "ML-DSA-65");
        assert_eq!(signature("2.16.840.1.101.3.4.3.31").name, "SLH-DSA-SHAKE-256f");
        assert_eq!(key("2.16.840.1.101.3.4.4.2", None, None).name, "ML-KEM-768");
        let c = signature("1.3.6.1.5.5.7.6.45");
        assert_eq!((c.name.as_str(), c.class), ("ML-DSA-65 + ECDSA P-256", Class::Composite));
        assert_eq!(signature("1.3.6.1.5.5.7.6.54").name, "ML-DSA-87 + ECDSA P-521");
        assert_eq!(signature("1.3.6.1.5.5.7.6.36").class, Class::Classic);
        assert_eq!(signature("1.2.840.113549.1.1.11").class, Class::Classic);
    }
}
