#![allow(dead_code)]
//! Piccola CA di prova: genera tutto al volo, nessuna chiave nel repository.

use foreign_types_shared::ForeignType;
use openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::BigNum;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Private};
use openssl::rsa::Rsa;
use openssl::x509::extension::*;
use openssl::x509::*;
use std::sync::atomic::{AtomicU32, Ordering};

pub struct Ca {
    pub cert: X509,
    pub key: PKey<Private>,
}

/// Password casuale, uguale per tutta l'esecuzione: nessuna password scritta nel codice.
pub fn password() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        let mut b = [0; 12];
        openssl::rand::rand_bytes(&mut b).unwrap();
        b.iter().map(|x| format!("{x:02x}")).collect()
    })
}

pub fn rsa(bits: u32) -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(bits).unwrap()).unwrap()
}

pub fn ec() -> PKey<Private> {
    let g = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&g).unwrap()).unwrap()
}

/// Genera una chiave per nome algoritmo: "ML-DSA-65", "SLH-DSA-SHA2-128f", "ML-KEM-768"...
pub fn by_name(name: &str) -> PKey<Private> {
    let n = std::ffi::CString::new(name).unwrap();
    unsafe {
        let ctx = openssl_sys::EVP_PKEY_CTX_new_from_name(std::ptr::null_mut(), n.as_ptr(), std::ptr::null());
        assert!(!ctx.is_null(), "{name} non disponibile");
        assert_eq!(openssl_sys::EVP_PKEY_keygen_init(ctx), 1);
        let mut k = std::ptr::null_mut();
        assert_eq!(openssl_sys::EVP_PKEY_keygen(ctx, &mut k), 1);
        openssl_sys::EVP_PKEY_CTX_free(ctx);
        PKey::from_ptr(k)
    }
}

fn digest(k: &PKey<Private>) -> MessageDigest {
    if matches!(k.id(), Id::RSA | Id::EC) { MessageDigest::sha256() } else { MessageDigest::null() }
}

fn name(cn: &str) -> X509Name {
    let mut n = X509NameBuilder::new().unwrap();
    n.append_entry_by_text("CN", cn).unwrap();
    n.build()
}

pub struct Spec<'a> {
    pub cn: &'a str,
    pub key: &'a PKey<Private>,
    pub issuer: Option<&'a Ca>,
    pub ca: bool,
    /// Giorni da oggi (possono essere negativi).
    pub from: i64,
    pub to: i64,
    /// Estensione AIA/CDP nel formato di openssl.cnf.
    pub aia: Option<String>,
    pub cdp: Option<String>,
    pub sha1: bool,
}

impl<'a> Spec<'a> {
    pub fn new(cn: &'a str, key: &'a PKey<Private>, issuer: Option<&'a Ca>, ca: bool) -> Self {
        Spec { cn, key, issuer, ca, from: -1, to: 365, aia: None, cdp: None, sha1: false }
    }

    pub fn build(self) -> X509 {
        static SERIAL: AtomicU32 = AtomicU32::new(4096);
        let now = certo::info::now();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let serial = BigNum::from_u32(SERIAL.fetch_add(1, Ordering::Relaxed)).unwrap();
        b.set_serial_number(&Asn1Integer::from_bn(&serial).unwrap()).unwrap();
        b.set_subject_name(&name(self.cn)).unwrap();
        b.set_not_before(&Asn1Time::from_unix(now + self.from * 86400).unwrap()).unwrap();
        b.set_not_after(&Asn1Time::from_unix(now + self.to * 86400).unwrap()).unwrap();
        b.set_pubkey(self.key).unwrap();
        match self.issuer {
            Some(i) => b.set_issuer_name(i.cert.subject_name()).unwrap(),
            None => b.set_issuer_name(&name(self.cn)).unwrap(),
        }
        let issuer = self.issuer.map(|i| i.cert.as_ref());
        let mut exts = Vec::new();
        {
            let ctx = b.x509v3_context(issuer, None);
            exts.push(SubjectKeyIdentifier::new().build(&ctx).unwrap());
            if issuer.is_some() {
                exts.push(AuthorityKeyIdentifier::new().keyid(true).build(&ctx).unwrap());
            }
            if self.ca {
                exts.push(BasicConstraints::new().critical().ca().build().unwrap());
                exts.push(KeyUsage::new().critical().key_cert_sign().crl_sign().build().unwrap());
            } else {
                exts.push(SubjectAlternativeName::new().dns(self.cn).build(&ctx).unwrap());
            }
            #[allow(deprecated)]
            for (nid, v) in [(Nid::INFO_ACCESS, &self.aia), (Nid::CRL_DISTRIBUTION_POINTS, &self.cdp)] {
                if let Some(v) = v {
                    exts.push(X509Extension::new_nid(None, Some(&ctx), nid, v).unwrap());
                }
            }
        }
        for e in exts {
            b.append_extension(e).unwrap();
        }
        let signer = self.issuer.map_or(self.key, |i| &i.key);
        b.sign(signer, if self.sha1 { MessageDigest::sha1() } else { digest(signer) }).unwrap();
        b.build()
    }

    pub fn into_ca(self) -> Ca {
        let key = self.key.clone();
        Ca { cert: self.build(), key }
    }
}

pub fn csr(cn: &str, key: &PKey<Private>) -> X509Req {
    let mut b = X509ReqBuilder::new().unwrap();
    b.set_subject_name(&name(cn)).unwrap();
    b.set_pubkey(key).unwrap();
    b.sign(key, digest(key)).unwrap();
    b.build()
}

pub fn crl(ca: &Ca, revoked: &[&X509], days: i64) -> X509Crl {
    let now = certo::info::now();
    let mut b = X509CrlBuilder::new().unwrap();
    b.set_issuer_name(ca.cert.subject_name()).unwrap();
    b.set_last_update(&Asn1Time::from_unix(now - 90 * 86400).unwrap()).unwrap();
    b.set_next_update(&Asn1Time::from_unix(now + days * 86400).unwrap()).unwrap();
    for c in revoked {
        let mut r = X509RevokedBuilder::new().unwrap();
        r.set_serial_number(c.serial_number()).unwrap();
        r.set_revocation_date(&Asn1Time::from_unix(now - 86400).unwrap()).unwrap();
        b.add_revoked(r.build()).unwrap();
    }
    let ext = |oid: &str, der: &[u8]| {
        let oid = Asn1Object::from_str(oid).unwrap();
        X509Extension::new_from_der(&oid, false, &Asn1OctetString::new_from_bytes(der).unwrap()).unwrap()
    };
    let aki = certo::der::write(0x80, ca.cert.subject_key_id().unwrap().as_slice());
    b.append_extension(ext("2.5.29.35", &certo::der::write(0x30, &aki))).unwrap();
    b.append_extension(ext("2.5.29.20", &[2, 1, 1])).unwrap();
    b.sign(&ca.key, digest(&ca.key)).unwrap();
    b.build().unwrap()
}
