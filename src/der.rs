//! Lettore/scrittore DER minimale: serve per i dati che OpenSSL non espone
//! quando non conosce l'algoritmo (es. i certificati compositi).

#[derive(Clone, Copy)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub body: &'a [u8],
    /// Intestazione + contenuto.
    pub full: &'a [u8],
}

pub fn read(input: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)? as usize;
    let (len, head) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = input.get(2..2 + n)?;
        (bytes.iter().fold(0usize, |a, b| (a << 8) | *b as usize), 2 + n)
    };
    let end = head.checked_add(len)?;
    let full = input.get(..end)?;
    Some((Tlv { tag, body: &full[head..], full }, &input[end..]))
}

pub fn children(mut body: &[u8]) -> Vec<Tlv<'_>> {
    let mut out = Vec::new();
    while let Some((t, rest)) = read(body) {
        out.push(t);
        body = rest;
    }
    out
}

pub fn oid_string(body: &[u8]) -> String {
    let mut arcs: Vec<u64> = Vec::new();
    let mut acc = 0u64;
    for b in body {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if arcs.is_empty() {
                let first = (acc / 40).min(2);
                arcs.push(first);
                arcs.push(acc - first * 40);
            } else {
                arcs.push(acc);
            }
            acc = 0;
        }
    }
    arcs.iter().map(u64::to_string).collect::<Vec<_>>().join(".")
}

/// Algoritmo di una SubjectPublicKeyInfo: OID ed eventuale OID del parametro (curva).
pub fn spki_algorithm(spki: &[u8]) -> Option<(String, Option<String>)> {
    let (outer, _) = read(spki)?;
    let alg = *children(outer.body).first()?;
    algorithm_identifier(alg.body)
}

fn algorithm_identifier(body: &[u8]) -> Option<(String, Option<String>)> {
    let parts = children(body);
    let oid = parts.first().filter(|t| t.tag == 0x06)?;
    let param = parts.get(1).filter(|t| t.tag == 0x06).map(|t| oid_string(t.body));
    Some((oid_string(oid.body), param))
}

pub struct CertParts {
    pub spki: Vec<u8>,
    pub signature_oid: String,
    pub extension_oids: Vec<String>,
}

pub fn cert_parts(cert: &[u8]) -> Option<CertParts> {
    let (outer, _) = read(cert)?;
    let top = children(outer.body);
    let mut tbs = children(top.first()?.body);
    if tbs.first()?.tag == 0xa0 {
        tbs.remove(0);
    }
    // serial, signature, issuer, validity, subject, spki, ...
    let spki = tbs.get(5)?.full.to_vec();
    let signature_oid = algorithm_identifier(top.get(1)?.body)?.0;
    let mut extension_oids = Vec::new();
    if let Some(ext) = tbs.iter().skip(6).find(|t| t.tag == 0xa3)
        && let Some((list, _)) = read(ext.body)
    {
        for e in children(list.body) {
            if let Some(o) = children(e.body).first().filter(|t| t.tag == 0x06) {
                extension_oids.push(oid_string(o.body));
            }
        }
    }
    Some(CertParts { spki, signature_oid, extension_oids })
}

pub fn csr_parts(csr: &[u8]) -> Option<(Vec<u8>, String)> {
    let (outer, _) = read(csr)?;
    let top = children(outer.body);
    let info = children(top.first()?.body);
    Some((info.get(2)?.full.to_vec(), algorithm_identifier(top.get(1)?.body)?.0))
}

pub fn write(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = len.to_be_bytes();
        let skip = be.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (be.len() - skip) as u8);
        out.extend_from_slice(&be[skip..]);
    }
    out.extend_from_slice(body);
    out
}

/// PKCS#7 "degenere": solo certificati, senza firma (.p7b).
pub fn pkcs7_certs(certs: &[Vec<u8>]) -> Vec<u8> {
    const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    const DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
    let mut body = write(0x02, &[1]);
    body.extend(write(0x31, &[]));
    body.extend(write(0x30, &write(0x06, DATA)));
    body.extend(write(0xa0, &certs.concat()));
    body.extend(write(0x31, &[]));
    let mut content = write(0x06, SIGNED_DATA);
    content.extend(write(0xa0, &write(0x30, &body)));
    write(0x30, &content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_e_lunghezze() {
        assert_eq!(oid_string(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]), "2.16.840.1.101.3.4.3.18");
        assert_eq!(oid_string(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]), "1.2.840.113549.1.1.1");
        for n in [0usize, 127, 128, 255, 256, 70000] {
            let w = write(0x04, &vec![7; n]);
            let (t, rest) = read(&w).unwrap();
            assert_eq!((t.body.len(), rest.len()), (n, 0));
        }
    }

    #[test]
    fn input_troncato_non_va_in_panic() {
        for bad in [&[][..], &[0x30], &[0x30, 0x82], &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff], &[0x30, 0x05, 0x00]] {
            assert!(read(bad).is_none());
            assert!(cert_parts(bad).is_none());
        }
    }
}
