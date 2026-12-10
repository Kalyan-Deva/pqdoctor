//! Post-quantum *authentication* readiness: which certificate chain a server sends, what signs it,
//! how big it is, and whether its TLS stack can do ML-DSA.
//!
//! In TLS 1.3 the Certificate and CertificateVerify messages are encrypted, so unlike the
//! key-exchange probes this one completes a real key exchange (X25519, or P-256 for a server that
//! refuses X25519) and runs the TLS 1.3 key schedule
//! far enough to decrypt the server's first flight, for whichever of the three TLS 1.3 suites the
//! server picks (AES-128-GCM/SHA-256, AES-256-GCM/SHA-384, ChaCha20-Poly1305/SHA-256). It still
//! never sends Finished, and it doesn't validate the chain — it only reads it.
//!
//! A refusal is put down to ML-DSA only when a control hello with classical schemes and the same
//! suites gets through: otherwise the server refused something else (a suite, the group, a reset).
//!
//! ML-DSA codepoints are from draft-ietf-tls-mldsa-06 as registered by IANA (TLS SignatureScheme):
//! mldsa44 0x0904, mldsa65 0x0905, mldsa87 0x0906. Certificate OIDs are NIST's id-ml-dsa-44/65/87
//! (2.16.840.1.101.3.4.3.17/18/19).

use crate::{client_hello, Hello, SECP256R1, TLS13, X25519};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

pub const MLDSA44: u16 = 0x0904;
pub const MLDSA65: u16 = 0x0905;
pub const MLDSA87: u16 = 0x0906;
pub const MLDSA_SCHEMES: [u16; 3] = [MLDSA44, MLDSA65, MLDSA87];
/// The TLS 1.3 suites the certificate probes offer, and can decrypt: AES-128-GCM, AES-256-GCM,
/// ChaCha20-Poly1305 (RFC 8446 §B.4; the CCM suites aren't used on the web). Offering only the
/// first made a server limited to AES-256 or ChaCha20 refuse the probe, and the refusal was blamed
/// on ML-DSA (pqdoctor-action#1).
pub const CERT_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

/// SLH-DSA (FIPS 205) TLS SignatureSchemes, as IANA registered them (tls-signaturescheme.csv,
/// fetched 2026-10-15; reference draft-reddy-tls-slhdsa-01): 0x0911–0x091C.
pub const SLHDSA_SCHEMES: [(u16, &str); 12] = [
    (0x0911, "slhdsa_sha2_128s"),
    (0x0912, "slhdsa_sha2_128f"),
    (0x0913, "slhdsa_sha2_192s"),
    (0x0914, "slhdsa_sha2_192f"),
    (0x0915, "slhdsa_sha2_256s"),
    (0x0916, "slhdsa_sha2_256f"),
    (0x0917, "slhdsa_shake_128s"),
    (0x0918, "slhdsa_shake_128f"),
    (0x0919, "slhdsa_shake_192s"),
    (0x091a, "slhdsa_shake_192f"),
    (0x091b, "slhdsa_shake_256s"),
    (0x091c, "slhdsa_shake_256f"),
];

pub fn is_slhdsa(s: u16) -> bool {
    SLHDSA_SCHEMES.iter().any(|(c, _)| *c == s)
}

pub fn scheme_name(s: u16) -> String {
    match s {
        0x0401 => "rsa_pkcs1_sha256".into(),
        0x0501 => "rsa_pkcs1_sha384".into(),
        0x0601 => "rsa_pkcs1_sha512".into(),
        0x0403 => "ecdsa_secp256r1_sha256".into(),
        0x0503 => "ecdsa_secp384r1_sha384".into(),
        0x0603 => "ecdsa_secp521r1_sha512".into(),
        0x0804 => "rsa_pss_rsae_sha256".into(),
        0x0805 => "rsa_pss_rsae_sha384".into(),
        0x0806 => "rsa_pss_rsae_sha512".into(),
        0x0807 => "ed25519".into(),
        0x0808 => "ed448".into(),
        0x0809 => "rsa_pss_pss_sha256".into(),
        0x080a => "rsa_pss_pss_sha384".into(),
        0x080b => "rsa_pss_pss_sha512".into(),
        MLDSA44 => "mldsa44".into(),
        MLDSA65 => "mldsa65".into(),
        MLDSA87 => "mldsa87".into(),
        s if is_slhdsa(s) => SLHDSA_SCHEMES.iter().find(|(c, _)| *c == s).map(|(_, n)| n.to_string()).unwrap_or_default(),
        other => format!("0x{other:04x}"),
    }
}

/// The leaf key (`CertInfo::key`) an ML-DSA SignatureScheme needs.
pub fn mldsa_key(s: u16) -> &'static str {
    match s {
        MLDSA44 => "ml-dsa-44",
        MLDSA65 => "ml-dsa-65",
        MLDSA87 => "ml-dsa-87",
        _ => "",
    }
}

pub fn is_mldsa(s: u16) -> bool {
    MLDSA_SCHEMES.contains(&s)
}

// ── X.509, just enough to name the algorithms ──────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CertInfo {
    pub subject: Option<String>,
    pub issuer: Option<String>,
    /// e.g. "ec-p256", "rsa-2048", "ed25519", "ml-dsa-44"
    pub key: String,
    /// The algorithm the issuer signed this certificate with, e.g. "ecdsa-sha256", "ml-dsa-44".
    pub signature: String,
    pub bytes: usize,
    /// Key or signature is ML-DSA.
    pub post_quantum: bool,
    /// Validity, as RFC 3339 UTC ("2026-01-09T23:59:59Z"), when it parses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

/// A UTCTime (YYMMDDHHMMSSZ, years 1950–2049 per RFC 5280) or GeneralizedTime (YYYYMMDDHHMMSSZ)
/// as RFC 3339.
pub fn x509_time(tag: u8, b: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(b).ok()?;
    let digits = s.strip_suffix('Z')?;
    if !digits.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match (tag, digits.len()) {
        (0x17, 12) => {
            let yy: u32 = digits[..2].parse().ok()?;
            (if yy < 50 { 2000 + yy } else { 1900 + yy }, &digits[2..])
        }
        (0x18, 14) => (digits[..4].parse().ok()?, &digits[4..]),
        _ => return None,
    };
    let p = |i: usize| &rest[i..i + 2];
    Some(format!("{year:04}-{}-{}T{}:{}:{}Z", p(0), p(2), p(4), p(6), p(8)))
}

/// One DER TLV at `p`: (tag, content range, end).
pub(crate) fn tlv(b: &[u8], p: usize) -> Option<(u8, usize, usize)> {
    let tag = *b.get(p)?;
    let first = *b.get(p + 1)? as usize;
    let (len, hdr) = if first < 0x80 {
        (first, 2)
    } else {
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut l = 0usize;
        for i in 0..n {
            l = (l << 8) | *b.get(p + 2 + i)? as usize;
        }
        (l, 2 + n)
    };
    let start = p + hdr;
    let end = start.checked_add(len)?;
    (end <= b.len()).then_some((tag, start, end))
}

/// The children of a constructed TLV's content.
pub(crate) fn children(b: &[u8], start: usize, end: usize) -> Vec<(u8, usize, usize)> {
    let mut out = Vec::new();
    let mut p = start;
    while p < end {
        let Some((t, s, e)) = tlv(b, p) else { break };
        out.push((t, s, e));
        p = e;
    }
    out
}

pub fn oid_string(b: &[u8]) -> String {
    let mut parts: Vec<u64> = Vec::new();
    let mut v = 0u64;
    for (i, &x) in b.iter().enumerate() {
        v = (v << 7) | (x & 0x7f) as u64;
        if x & 0x80 == 0 {
            if parts.is_empty() && i < 8 {
                let (a, rest) = if v < 40 { (0, v) } else if v < 80 { (1, v - 40) } else { (2, v - 80) };
                parts.push(a);
                parts.push(rest);
            } else {
                parts.push(v);
            }
            v = 0;
        }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}

pub fn oid_name(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" => "rsa",
        "1.2.840.113549.1.1.5" => "rsa-sha1",
        "1.2.840.113549.1.1.10" => "rsa-pss",
        "1.2.840.113549.1.1.11" => "rsa-sha256",
        "1.2.840.113549.1.1.12" => "rsa-sha384",
        "1.2.840.113549.1.1.13" => "rsa-sha512",
        "1.2.840.10045.2.1" => "ec",
        "1.2.840.10045.4.3.2" => "ecdsa-sha256",
        "1.2.840.10045.4.3.3" => "ecdsa-sha384",
        "1.2.840.10045.4.3.4" => "ecdsa-sha512",
        "1.2.840.10045.3.1.7" => "p256",
        "1.3.132.0.34" => "p384",
        "1.3.132.0.35" => "p521",
        "1.3.101.112" => "ed25519",
        "1.3.101.113" => "ed448",
        "2.16.840.1.101.3.4.3.17" => "ml-dsa-44",
        "2.16.840.1.101.3.4.3.18" => "ml-dsa-65",
        "2.16.840.1.101.3.4.3.19" => "ml-dsa-87",
        // NIST CSOR (algorithm registration, fetched 2026-10-15): sigAlgs 20–31 are id-slh-dsa-*,
        // 35–46 the pre-hash id-hash-slh-dsa-*; kems 1–3 are id-alg-ml-kem-*.
        "2.16.840.1.101.3.4.3.20" => "slh-dsa-sha2-128s",
        "2.16.840.1.101.3.4.3.21" => "slh-dsa-sha2-128f",
        "2.16.840.1.101.3.4.3.22" => "slh-dsa-sha2-192s",
        "2.16.840.1.101.3.4.3.23" => "slh-dsa-sha2-192f",
        "2.16.840.1.101.3.4.3.24" => "slh-dsa-sha2-256s",
        "2.16.840.1.101.3.4.3.25" => "slh-dsa-sha2-256f",
        "2.16.840.1.101.3.4.3.26" => "slh-dsa-shake-128s",
        "2.16.840.1.101.3.4.3.27" => "slh-dsa-shake-128f",
        "2.16.840.1.101.3.4.3.28" => "slh-dsa-shake-192s",
        "2.16.840.1.101.3.4.3.29" => "slh-dsa-shake-192f",
        "2.16.840.1.101.3.4.3.30" => "slh-dsa-shake-256s",
        "2.16.840.1.101.3.4.3.31" => "slh-dsa-shake-256f",
        "2.16.840.1.101.3.4.3.35" => "hash-slh-dsa-sha2-128s-with-sha256",
        "2.16.840.1.101.3.4.3.36" => "hash-slh-dsa-sha2-128f-with-sha256",
        "2.16.840.1.101.3.4.3.37" => "hash-slh-dsa-sha2-192s-with-sha512",
        "2.16.840.1.101.3.4.3.38" => "hash-slh-dsa-sha2-192f-with-sha512",
        "2.16.840.1.101.3.4.3.39" => "hash-slh-dsa-sha2-256s-with-sha512",
        "2.16.840.1.101.3.4.3.40" => "hash-slh-dsa-sha2-256f-with-sha512",
        "2.16.840.1.101.3.4.3.41" => "hash-slh-dsa-shake-128s-with-shake128",
        "2.16.840.1.101.3.4.3.42" => "hash-slh-dsa-shake-128f-with-shake128",
        "2.16.840.1.101.3.4.3.43" => "hash-slh-dsa-shake-192s-with-shake256",
        "2.16.840.1.101.3.4.3.44" => "hash-slh-dsa-shake-192f-with-shake256",
        "2.16.840.1.101.3.4.3.45" => "hash-slh-dsa-shake-256s-with-shake256",
        "2.16.840.1.101.3.4.3.46" => "hash-slh-dsa-shake-256f-with-shake256",
        "2.16.840.1.101.3.4.4.1" => "ml-kem-512",
        "2.16.840.1.101.3.4.4.2" => "ml-kem-768",
        "2.16.840.1.101.3.4.4.3" => "ml-kem-1024",
        other => return other.to_string(),
    }
    .to_string()
}

/// A post-quantum key or signature algorithm name (ML-DSA, SLH-DSA, ML-KEM).
pub fn is_pq_alg(name: &str) -> bool {
    name.starts_with("ml-dsa") || name.starts_with("slh-dsa") || name.starts_with("hash-slh-dsa") || name.starts_with("ml-kem")
}

/// The commonName in a Name, if any.
fn common_name(b: &[u8], start: usize, end: usize) -> Option<String> {
    for (_, s, e) in children(b, start, end) {
        for (_, s2, e2) in children(b, s, e) {
            let kids = children(b, s2, e2);
            if let [(0x06, os, oe), (_, vs, ve)] = kids.as_slice() {
                if b[*os..*oe] == [0x55, 0x04, 0x03] {
                    return Some(String::from_utf8_lossy(&b[*vs..*ve]).into_owned());
                }
            }
        }
    }
    None
}

pub fn parse_cert(der: &[u8]) -> Option<CertInfo> {
    let (_, cs, ce) = tlv(der, 0)?;
    let top = children(der, cs, ce);
    let (tbs, sig_alg) = (top.first()?, top.get(1)?);
    let mut f = children(der, tbs.1, tbs.2);
    if f.first().is_some_and(|x| x.0 == 0xa0) {
        f.remove(0); // [0] version
    }
    // serial, signature, issuer, validity, subject, spki
    let (issuer, validity, subject, spki) = (f.get(2)?, f.get(3)?, f.get(4)?, f.get(5)?);
    let times: Vec<Option<String>> = children(der, validity.1, validity.2).iter().map(|(t, s, e)| x509_time(*t, &der[*s..*e])).collect();
    // PQD-1107: ML-DSA, SLH-DSA and ML-KEM AlgorithmIdentifiers hold only the OID (RFC 9881,
    // 9909, 9935); one with parameters (a NULL, say) strict clients refuse, so it's named as
    // malformed and doesn't count as post-quantum.
    let mut malformed = false;
    let mut alg = |range: &(u8, usize, usize)| -> Option<(String, Option<String>)> {
        let kids = children(der, range.1, range.2);
        let oid = kids.first().filter(|k| k.0 == 0x06).map(|k| oid_string(&der[k.1..k.2]))?;
        if is_pq_alg(&oid_name(&oid)) && kids.len() > 1 {
            malformed = true;
            return Some((format!("malformed {} (parameters present)", oid_name(&oid)), None));
        }
        let param = kids.get(1).filter(|k| k.0 == 0x06).map(|k| oid_string(&der[k.1..k.2]));
        Some((oid, param))
    };
    let spki_kids = children(der, spki.1, spki.2);
    let (key_oid, key_param) = alg(spki_kids.first()?)?;
    let key = match oid_name(&key_oid).as_str() {
        "ec" => format!("ec-{}", key_param.as_deref().map(oid_name).unwrap_or_else(|| "?".into())),
        "rsa" => {
            // BIT STRING → SEQUENCE { modulus INTEGER, exponent INTEGER }
            let bits = spki_kids.get(1)?;
            let seq = tlv(der, bits.1 + 1)?;
            let n = children(der, seq.1, seq.2).first().copied()?;
            let mut len = n.2 - n.1;
            if der.get(n.1) == Some(&0) {
                // An empty modulus followed by a 0x00 byte would wrap here.
                len = len.checked_sub(1)?;
            }
            format!("rsa-{}", len * 8)
        }
        other => other.to_string(),
    };
    let (sig_oid, _) = alg(sig_alg)?;
    let signature = oid_name(&sig_oid);
    Some(CertInfo {
        subject: common_name(der, subject.1, subject.2),
        issuer: common_name(der, issuer.1, issuer.2),
        post_quantum: !malformed && (is_pq_alg(&key) || is_pq_alg(&signature)),
        key,
        signature,
        bytes: der.len(),
        not_before: times.first().cloned().flatten(),
        not_after: times.get(1).cloned().flatten(),
    })
}

/// The key name `parse_cert` gives a certificate ("ec-p256", "rsa-4096", "ed25519", …), read from
/// a SubjectPublicKeyInfo on its own: a trust anchor's, which carries no certificate. Takes the
/// whole SPKI SEQUENCE or only its content (webpki's `TrustAnchor` holds the content).
pub fn spki_key_name(spki: &[u8]) -> Option<String> {
    let top = children(spki, 0, spki.len());
    // Content form: AlgorithmIdentifier SEQUENCE (starts with an OID), then the BIT STRING.
    let starts_with_oid = |r: &(u8, usize, usize)| r.0 == 0x30 && children(spki, r.1, r.2).first().is_some_and(|k| k.0 == 0x06);
    let kids = match top.as_slice() {
        [a, b] if starts_with_oid(a) && b.0 == 0x03 => top.clone(),
        [whole] if whole.0 == 0x30 => children(spki, whole.1, whole.2),
        _ => return None,
    };
    let (alg, bits) = (kids.first().filter(|k| starts_with_oid(k))?, kids.get(1).filter(|k| k.0 == 0x03)?);
    let a = children(spki, alg.1, alg.2);
    let oid = oid_string(&spki[a[0].1..a[0].2]);
    let param = a.get(1).filter(|k| k.0 == 0x06).map(|k| oid_string(&spki[k.1..k.2]));
    Some(match oid_name(&oid).as_str() {
        "ec" => format!("ec-{}", param.as_deref().map(oid_name).unwrap_or_else(|| "?".into())),
        "rsa" => {
            let seq = tlv(spki, bits.1 + 1)?;
            let n = children(spki, seq.1, seq.2).first().copied()?;
            let mut len = n.2 - n.1;
            if spki.get(n.1) == Some(&0) {
                len = len.checked_sub(1)?;
            }
            format!("rsa-{}", len * 8)
        }
        other => other.to_string(),
    })
}

// ── The TLS 1.3 key schedule, as far as the server's handshake keys ────────────

/// A suite's hash: SHA-384 for AES-256-GCM, SHA-256 for the other two.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    fn of(suite: u16) -> Option<Hash> {
        match suite {
            0x1301 | 0x1303 => Some(Hash::Sha256),
            0x1302 => Some(Hash::Sha384),
            _ => None,
        }
    }
    fn len(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
        }
    }
    fn digest(self, b: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Sha256::digest(b).to_vec(),
            Hash::Sha384 => Sha384::digest(b).to_vec(),
        }
    }
    fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha256 => Hkdf::<Sha256>::extract(Some(salt), ikm).0.to_vec(),
            Hash::Sha384 => Hkdf::<Sha384>::extract(Some(salt), ikm).0.to_vec(),
        }
    }
    fn expand(self, prk: &[u8], info: &[u8], out: &mut [u8]) {
        match self {
            Hash::Sha256 => Hkdf::<Sha256>::from_prk(prk).expect("a SHA-256-sized PRK").expand(info, out).expect("valid length"),
            Hash::Sha384 => Hkdf::<Sha384>::from_prk(prk).expect("a SHA-384-sized PRK").expand(info, out).expect("valid length"),
        }
    }
}

fn expand_label_with(h: Hash, secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    let full = format!("tls13 {label}");
    let mut info = Vec::new();
    info.extend((len as u16).to_be_bytes());
    info.push(full.len() as u8);
    info.extend(full.as_bytes());
    info.push(context.len() as u8);
    info.extend(context);
    let mut out = vec![0u8; len];
    h.expand(secret, &info, &mut out);
    out
}

/// HKDF-Expand-Label with SHA-256 (also QUIC's Initial keys).
pub(crate) fn expand_label(secret: &[u8], label: &str, context: &[u8], len: usize) -> Vec<u8> {
    expand_label_with(Hash::Sha256, secret, label, context, len)
}

/// The server's handshake traffic key and IV, and the suite they're for.
#[derive(Clone, Debug, PartialEq)]
pub struct HandshakeKeys {
    pub suite: u16,
    pub key: Vec<u8>,
    pub iv: [u8; 12],
}

/// Server handshake traffic key + IV for `suite` from the ECDHE secret and the
/// ClientHello‖ServerHello transcript (RFC 8446 §7.1). `None` for a suite the probe doesn't offer.
pub fn server_handshake_keys(suite: u16, shared: &[u8], transcript: &[u8]) -> Option<HandshakeKeys> {
    let h = Hash::of(suite)?;
    let zeros = vec![0u8; h.len()];
    let early = h.extract(&zeros, &zeros);
    let derived = expand_label_with(h, &early, "derived", &h.digest(b""), h.len());
    let hs = h.extract(&derived, shared);
    let s_hs = expand_label_with(h, &hs, "s hs traffic", &h.digest(transcript), h.len());
    let key = expand_label_with(h, &s_hs, "key", b"", if suite == 0x1301 { 16 } else { 32 });
    let iv: [u8; 12] = expand_label_with(h, &s_hs, "iv", b"", 12).try_into().unwrap();
    Some(HandshakeKeys { suite, key, iv })
}

/// Opens one TLSCiphertext record; returns (inner content type, content).
pub fn open_record(k: &HandshakeKeys, seq: u64, header: &[u8], body: &[u8]) -> Option<(u8, Vec<u8>)> {
    let mut nonce = k.iv;
    for (i, b) in seq.to_be_bytes().iter().enumerate() {
        nonce[4 + i] ^= b;
    }
    let payload = Payload { msg: body, aad: header };
    let mut plain = match k.suite {
        0x1301 => Aes128Gcm::new_from_slice(&k.key).ok()?.decrypt((&nonce).into(), payload).ok()?,
        0x1302 => Aes256Gcm::new_from_slice(&k.key).ok()?.decrypt((&nonce).into(), payload).ok()?,
        0x1303 => ChaCha20Poly1305::new_from_slice(&k.key).ok()?.decrypt((&nonce).into(), payload).ok()?,
        _ => return None,
    };
    while plain.last() == Some(&0) {
        plain.pop();
    }
    let typ = plain.pop()?;
    Some((typ, plain))
}

// ── The probe ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum CertProbe {
    /// Got as far as CertificateVerify.
    Chain { chain: Vec<CertInfo>, chain_bytes: usize, scheme: Option<u16> },
    Alert { description: u8 },
    /// Answered, but not with something this probe can follow (HRR to another group, TLS 1.2, …).
    Other { reason: String },
    /// No usable answer (timeout, reset, closed, couldn't connect).
    Silent { reason: String },
}

fn hs_messages(buf: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 4 <= buf.len() {
        let len = u32::from_be_bytes([0, buf[p + 1], buf[p + 2], buf[p + 3]]) as usize;
        if p + 4 + len > buf.len() {
            break;
        }
        out.push((buf[p], &buf[p + 4..p + 4 + len]));
        p += 4 + len;
    }
    out
}

fn parse_certificate_msg(m: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Some(&ctx) = m.first() else { return out };
    let mut p = 1 + ctx as usize;
    if p + 3 > m.len() {
        return out;
    }
    let end = (p + 3 + u32::from_be_bytes([0, m[p], m[p + 1], m[p + 2]]) as usize).min(m.len());
    p += 3;
    while p + 3 <= end {
        let l = u32::from_be_bytes([0, m[p], m[p + 1], m[p + 2]]) as usize;
        p += 3;
        if p + l > end {
            break;
        }
        out.push(m[p..p + l].to_vec());
        p += l;
        if p + 2 > end {
            break;
        }
        p += 2 + u16::from_be_bytes([m[p], m[p + 1]]) as usize;
    }
    out
}

/// The certificate probe's P-256 key, derived from the same 32 bytes as the X25519 one (so the
/// CLI and the Worker still pass one secret per probe).
fn p256_secret(secret: [u8; 32]) -> p256::SecretKey {
    let mut b = secret;
    loop {
        // Zero or ≥ the group order (odds about 2^-32): hash and try again.
        if let Ok(k) = p256::SecretKey::from_slice(&b) {
            return k;
        }
        b = Sha256::digest(b).into();
    }
}

/// The groups the certificate probe offers, each with a real key share: X25519, and P-256 for a
/// server that won't take X25519 (seen on Microsoft's edge: X25519MLKEM768 and P-256, no X25519).
pub const CERT_GROUPS: [u16; 2] = [X25519, SECP256R1];

/// The certificate probe's ClientHello record: TLS 1.3, X25519 and P-256 (with real public keys
/// from `secret`), the three TLS 1.3 suites (`CERT_SUITES`), offering `sigalgs`. `secret` is 32 random bytes from the caller (the CLI's own,
/// or the Worker's `crypto.getRandomValues` — WebAssembly has no randomness of its own here).
pub fn cert_hello(secret: [u8; 32], sni: &Option<String>, sigalgs: &[u16], no_alpn: bool) -> Vec<u8> {
    let public = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret));
    let p256_public = {
        use p256::elliptic_curve::sec1::ToEncodedPoint;
        p256_secret(secret).public_key().to_encoded_point(false).as_bytes().to_vec()
    };
    client_hello(&Hello {
        sni: sni.clone(),
        versions: vec![TLS13],
        groups: CERT_GROUPS.to_vec(),
        shares: CERT_GROUPS.to_vec(),
        p256_public: Some(p256_public),
        sigalgs: Some(sigalgs.to_vec()),
        suites: Some(CERT_SUITES.to_vec()),
        x25519_public: Some(*public.as_bytes()),
        no_alpn,
        ..Default::default()
    })
}

/// The handshake as a pure function of what the server has sent so far: `Some(result)` once it
/// can be decided, `None` to read more. No I/O and no clock, so the CLI's socket loop and the
/// Worker (through WebAssembly) run exactly this.
pub fn cert_read(secret: [u8; 32], hello: &[u8], data: &[u8]) -> Option<CertProbe> {
    cert_read_full(secret, hello, data).map(|(p, _)| p)
}

/// `cert_read`, also returning the certificates' DER (leaf first) for chain validation.
pub fn cert_read_full(secret: [u8; 32], hello: &[u8], data: &[u8]) -> Option<(CertProbe, Vec<Vec<u8>>)> {
    let done = |p: CertProbe| Some((p, Vec::new()));
    if data.len() > 512 * 1024 {
        return done(CertProbe::Other { reason: "first flight over 512 KB".into() });
    }
    let raw_secret = secret;
    let secret = x25519_dalek::StaticSecret::from(secret);
    let mut transcript = hello.get(5..)?.to_vec();
    let mut off = 0; // records consumed
    let mut keys: Option<HandshakeKeys> = None;
    let mut seq = 0u64;
    let mut hs = Vec::new(); // decrypted handshake bytes
    let mut plain_hs = Vec::new(); // the plaintext ServerHello, which may span several records
    while off + 5 <= data.len() {
        let len = u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize;
        if off + 5 + len > data.len() {
            break;
        }
        let (typ, header, body) = (data[off], &data[off..off + 5], &data[off + 5..off + 5 + len]);
        off += 5 + len;
        match (typ, keys.clone()) {
            // A warning-level alert before the ServerHello (unrecognized_name, say) isn't the end.
            (21, None) if body.len() >= 2 && plain_hs.is_empty() && crate::skippable_alert(body[0], body[1]) => {}
            (21, _) if body.len() >= 2 => return done(CertProbe::Alert { description: body[1] }),
            (20, _) => {} // middlebox-compat ChangeCipherSpec
            (22, None) => {
                plain_hs.extend_from_slice(body);
                if plain_hs.first().is_some_and(|&t| t != 2) {
                    return done(CertProbe::Other { reason: "no ServerHello".into() });
                }
                let msgs = hs_messages(&plain_hs);
                // A ServerHello split over records: wait for the rest.
                let Some(&(2, sh)) = msgs.first() else { continue };
                let Some((group, share, version, cipher, hrr)) = server_hello_share(sh) else { return done(CertProbe::Other { reason: "unreadable ServerHello".into() }) };
                if hrr {
                    return done(CertProbe::Other { reason: format!("asked to retry with {}", crate::group_name(group)) });
                }
                if version != TLS13 || !CERT_SUITES.contains(&cipher) {
                    return done(CertProbe::Other { reason: "not a TLS 1.3 ServerHello with a suite this probe offered".into() });
                }
                let shared: Vec<u8> = match (group, share.len()) {
                    (X25519, 32) => {
                        let server_pk: [u8; 32] = share.try_into().unwrap();
                        secret.diffie_hellman(&x25519_dalek::PublicKey::from(server_pk)).as_bytes().to_vec()
                    }
                    (SECP256R1, 65) => {
                        let Ok(server_pk) = p256::PublicKey::from_sec1_bytes(&share) else {
                            return done(CertProbe::Other { reason: "an invalid P-256 key share".into() });
                        };
                        p256::ecdh::diffie_hellman(p256_secret(raw_secret).to_nonzero_scalar(), server_pk.as_affine()).raw_secret_bytes().to_vec()
                    }
                    _ => return done(CertProbe::Other { reason: format!("answered with {} (offered X25519 and P-256)", crate::group_name(group)) }),
                };
                transcript.extend(&plain_hs[..4 + sh.len()]);
                keys = server_handshake_keys(cipher, &shared, &transcript);
            }
            (23, Some(k)) => {
                let Some((inner, plain)) = open_record(&k, seq, header, body) else {
                    return done(CertProbe::Other { reason: "couldn't decrypt the server's handshake".into() });
                };
                seq += 1;
                match inner {
                    22 => hs.extend(plain),
                    21 if plain.len() >= 2 => return done(CertProbe::Alert { description: plain[1] }),
                    _ => {}
                }
                let msgs = hs_messages(&hs);
                if let Some(&(_, cv)) = msgs.iter().find(|m| m.0 == 15) {
                    let ders = msgs.iter().find(|m| m.0 == 11).map(|m| parse_certificate_msg(m.1)).unwrap_or_default();
                    let chain: Vec<CertInfo> = ders.iter().filter_map(|d| parse_cert(d)).collect();
                    let chain_bytes = msgs.iter().find(|m| m.0 == 11).map(|m| m.1.len()).unwrap_or(0);
                    let scheme = (cv.len() >= 2).then(|| u16::from_be_bytes([cv[0], cv[1]]));
                    return Some((CertProbe::Chain { chain, chain_bytes, scheme }, ders));
                }
            }
            _ => return done(CertProbe::Other { reason: "unexpected record".into() }),
        }
    }
    None
}

/// The two probes' signature_algorithms: classical then ML-DSA (what today's clients get, and
/// whether the codepoints are tolerated), and ML-DSA alone.
pub fn cert_offers() -> [Vec<u16>; 2] {
    let mut both = crate::DEFAULT_SIGALGS.to_vec();
    both.extend(MLDSA_SCHEMES);
    [both, MLDSA_SCHEMES.to_vec()]
}

/// The control hello's signature_algorithms: classical only, same suites and group as the other
/// two. Run when the classical-then-ML-DSA probe fails: if this one fails too, the server refused
/// something other than the ML-DSA codepoints.
pub fn cert_control_offer() -> Vec<u16> {
    crate::DEFAULT_SIGALGS.to_vec()
}

/// One certificate probe over a real socket: `cert_hello`, then `cert_read` on every chunk.
pub fn cert_probe(addr: SocketAddr, starttls: Option<crate::Starttls>, sni: &Option<String>, sigalgs: &[u16]) -> CertProbe {
    cert_probe_at(&crate::Endpoint::direct(addr), starttls, sni, sigalgs).0
}

/// `cert_probe` to an endpoint (through its proxy, if any); also returns the chain's DER.
pub fn cert_probe_at(ep: &crate::Endpoint, starttls: Option<crate::Starttls>, sni: &Option<String>, sigalgs: &[u16]) -> (CertProbe, Vec<Vec<u8>>) {
    let silent = |reason: String| (CertProbe::Silent { reason }, Vec::new());
    let sk = crate::secret_key();
    let rec = cert_hello(sk, sni, sigalgs, crate::no_http_alpn(ep, starttls));
    let mut s: TcpStream = match crate::connect_to(ep, starttls) {
        Ok((s, _)) => s,
        Err(e) => return silent(format!("couldn't connect: {e}")),
    };
    let _ = s.set_nodelay(true);
    if s.write_all(&rec).is_err() {
        return silent("connection reset".into());
    }
    let deadline = Instant::now() + crate::READ_TIMEOUT;
    let mut data: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return silent("no reply (timed out)".into());
        }
        let _ = s.set_read_timeout(Some(left.max(Duration::from_millis(1))));
        match s.read(&mut buf) {
            Ok(0) => return silent("connection closed".into()),
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if let Some(r) = cert_read_full(sk, &rec, &data) {
                    return r;
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return silent("no reply (timed out)".into()),
            Err(_) => return silent("connection reset".into()),
        }
    }
}

/// (group, key_exchange, version, cipher, hrr) from a ServerHello body.
fn server_hello_share(b: &[u8]) -> Option<(u16, Vec<u8>, u16, u16, bool)> {
    let mut p = 2;
    let random = b.get(p..p + 32)?;
    let hrr = random == crate::HRR_RANDOM;
    p += 32;
    p += 1 + *b.get(p)? as usize;
    let cipher = u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]);
    p += 3;
    let end = p + 2 + u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 2;
    let (mut group, mut key, mut version) = (0, Vec::new(), u16::from_be_bytes([b[0], b[1]]));
    while p + 4 <= end.min(b.len()) {
        let t = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        let body = b.get(p + 4..p + 4 + l)?;
        match t {
            0x002b if l >= 2 => version = u16::from_be_bytes([body[0], body[1]]),
            0x0033 if l >= 2 => {
                group = u16::from_be_bytes([body[0], body[1]]);
                if l >= 4 {
                    let kl = u16::from_be_bytes([body[2], body[3]]) as usize;
                    key = body.get(4..4 + kl)?.to_vec();
                }
            }
            _ => {}
        }
        p += 4 + l;
    }
    Some((group, key, version, cipher, hrr))
}

// ── Readiness ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MlDsa {
    /// Signs CertificateVerify with ML-DSA when the client offers only ML-DSA.
    Serves,
    /// Refuses cleanly (handshake_failure) when only ML-DSA is offered: no ML-DSA certificate.
    /// (Correct behaviour for any stack — it says nothing about whether the stack *could* do ML-DSA.)
    NoCert,
    /// Ignores signature_algorithms and signs with a classical key anyway.
    IgnoresOffer,
    /// Breaks when the ML-DSA codepoints are offered next to classical ones.
    RejectsCodepoints,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AuthReport {
    /// The chain sent to a client offering classical and ML-DSA schemes.
    pub chain: Vec<CertInfo>,
    /// Size of the Certificate message (all certificates + per-entry overhead).
    pub chain_bytes: usize,
    /// CertificateVerify scheme for that client.
    pub scheme: Option<String>,
    pub mldsa: MlDsa,
    /// Scheme chosen when only ML-DSA is offered, if the handshake got that far.
    pub mldsa_only_scheme: Option<String>,
    pub headline: String,
    pub detail: String,
    pub fixes: Vec<crate::Fix>,
    pub probes: Vec<(String, String)>,
    /// Would this chain still fit with ML-DSA (chainsize.rs)?
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<crate::chainsize::ChainSize>,
}

fn summary(p: &CertProbe) -> String {
    match p {
        CertProbe::Chain { chain, chain_bytes, scheme } => format!(
            "{} certificate{}, {} bytes, signed with {}",
            chain.len(),
            if chain.len() == 1 { "" } else { "s" },
            chain_bytes,
            scheme.map(scheme_name).unwrap_or_else(|| "?".into())
        ),
        CertProbe::Alert { description } => format!("alert: {}", crate::alert_name(*description)),
        CertProbe::Other { reason } | CertProbe::Silent { reason } => reason.clone(),
    }
}

/// Classifies the probes: `both` offers the classical list then ML-DSA (what today's clients
/// get, and whether the ML-DSA codepoints are tolerated); `only` offers ML-DSA alone; `control`
/// (run only when `both` failed) offers classical schemes alone, with the same suites and group.
///
/// A failure is put down to ML-DSA only against a hello that got through with the same suites:
/// `only`'s refusal against `both`, `both`'s against `control`. Without that, it's `Unknown`.
pub fn assess(both: &CertProbe, only: &CertProbe, control: Option<&CertProbe>) -> AuthReport {
    let mut probes = vec![("Classical schemes, then ML-DSA".to_string(), summary(both)), ("Only ML-DSA schemes".to_string(), summary(only))];
    if let Some(c) = control {
        probes.push(("Classical schemes only (control)".to_string(), summary(c)));
    }
    // The chain today's clients get: from `both`, or from the control when only that got through.
    let (chain, chain_bytes, scheme) = match (both, control) {
        (CertProbe::Chain { chain, chain_bytes, scheme }, _) | (_, Some(CertProbe::Chain { chain, chain_bytes, scheme })) => (chain.clone(), *chain_bytes, *scheme),
        _ => (vec![], 0, None),
    };
    let control_ok = matches!(control, Some(CertProbe::Chain { .. }));
    let only_scheme = match only {
        CertProbe::Chain { scheme, .. } => *scheme,
        _ => None,
    };
    // PQD-1035: the CertificateVerify scheme is only a claim (the signature isn't verified: no
    // ML-DSA verifier here or in WebAssembly). It counts only when the leaf it came with has the
    // ML-DSA key of that parameter set; an ML-DSA scheme over an RSA or EC leaf, or a chain that
    // couldn't be read, is something no client would accept.
    let mismatch = match only {
        CertProbe::Chain { scheme: Some(s), chain, .. } if is_mldsa(*s) && chain.first().is_none_or(|c| c.key != mldsa_key(*s)) => {
            Some(format!("Offered only ML-DSA, it answered with a {} CertificateVerify but its leaf key is {}: no client would accept that pairing, so it doesn't count as serving ML-DSA.", scheme_name(*s), chain.first().map(|c| c.key.as_str()).unwrap_or("unreadable")))
        }
        _ => None,
    };
    let mldsa = match (both, only) {
        _ if mismatch.is_some() => MlDsa::Unknown,
        (_, CertProbe::Chain { scheme: Some(s), .. }) if is_mldsa(*s) => MlDsa::Serves,
        (CertProbe::Chain { .. }, CertProbe::Alert { description: 40 | 71 | 47 }) => MlDsa::NoCert,
        (CertProbe::Chain { .. }, CertProbe::Chain { .. }) => MlDsa::IgnoresOffer,
        (CertProbe::Alert { .. } | CertProbe::Silent { .. }, _) if control_ok => MlDsa::RejectsCodepoints,
        _ => MlDsa::Unknown,
    };
    let leaf = chain.first().map(|c| format!("{} key, signed {}", c.key, c.signature)).unwrap_or_default();
    let size = if chain_bytes > 0 { format!(" The chain is {chain_bytes} bytes.") } else { String::new() };
    let mut fixes = Vec::new();
    let (headline, detail) = match mldsa {
        MlDsa::Serves => {
            let only_bytes = match only {
                CertProbe::Chain { chain_bytes, .. } => *chain_bytes,
                _ => 0,
            };
            (
                "Serves an ML-DSA certificate".to_string(),
                format!(
                    "Signs with {} ({only_bytes}-byte chain) for a client that asks for ML-DSA only; a client listing classical schemes first gets {} ({chain_bytes} bytes, leaf {leaf}).",
                    only_scheme.map(scheme_name).unwrap_or_default(),
                    scheme.map(scheme_name).unwrap_or_else(|| "?".into())
                ),
            )
        }
        MlDsa::NoCert => {
            fixes.push(crate::Fix {
                title: "Add an ML-DSA-44 certificate next to the current one".into(),
                detail: "Serving ML-DSA needs a TLS library that has it (OpenSSL 3.5+) and an ML-DSA certificate. Configure it as a second certificate and key (dual certificates): the server picks per client, so today's clients keep the classical one. Cloudflare accepts ML-DSA certificates on the Cloudflare → origin hop; browsers don't take ML-DSA certificates from public CAs yet, so issue it from your own or an origin CA.".into(),
                snippet: Some("openssl genpkey -algorithm ML-DSA-44 -out mldsa.key\n# issue mldsa.crt from your CA, then in nginx add a second pair:\nssl_certificate     mldsa.crt;\nssl_certificate_key mldsa.key;".into()),
            });
            ("No ML-DSA certificate".to_string(), format!("Leaf: {leaf}. Listing ML-DSA schemes doesn't break it, and offered only ML-DSA it refuses cleanly — what any correct TLS stack does, so this doesn't show whether its stack could serve ML-DSA.{size}"))
        }
        MlDsa::IgnoresOffer => {
            fixes.push(crate::Fix {
                title: "No ML-DSA certificate (and the offer is ignored)".into(),
                detail: "Offered only ML-DSA, the server still signed with a classical key, so an ML-DSA-only client would fail. Harmless today; adding an ML-DSA-44 certificate (OpenSSL 3.5+, dual certificates) is the fix.".into(),
                snippet: None,
            });
            ("No ML-DSA certificate".to_string(), format!("Leaf: {leaf}. Offered only ML-DSA, it signed with {} anyway.{size}", only_scheme.map(scheme_name).unwrap_or_else(|| "?".into())))
        }
        MlDsa::RejectsCodepoints => {
            fixes.push(crate::Fix {
                title: "Fix whatever rejects the ML-DSA codepoints".into(),
                detail: "A hello listing mldsa44/65/87 among its signature algorithms broke the handshake. TLS requires unknown schemes to be ignored; update the TLS library or the middlebox in front of it.".into(),
                snippet: None,
            });
            ("Breaks on ML-DSA signature algorithms".to_string(), format!("Offering ML-DSA next to classical schemes got {}; the same hello with classical schemes only got through.{size}", summary(both)))
        }
        MlDsa::Unknown if mismatch.is_some() => ("ML-DSA readiness unknown".to_string(), mismatch.clone().unwrap_or_default()),
        MlDsa::Unknown => match control {
            Some(c) if !control_ok => (
                "ML-DSA readiness unknown".to_string(),
                format!("A hello with classical schemes only and the same suites failed too ({}), so the server refused something other than ML-DSA; its chain and ML-DSA support couldn't be read.", summary(c)),
            ),
            _ => ("ML-DSA readiness unknown".to_string(), format!("{} / {}", summary(both), summary(only))),
        },
    };
    let size = crate::chainsize::project(&chain, chain_bytes);
    AuthReport { chain, chain_bytes, scheme: scheme.map(scheme_name), mldsa, mldsa_only_scheme: only_scheme.map(scheme_name), headline, detail, fixes, probes, size }
}

/// The certificate probe does X25519 and P-256. A server that negotiates neither (P-384 only, say:
/// `pinned-nist`) refuses it for that reason, not because of the ML-DSA codepoints, so "breaks on
/// ML-DSA" would be wrong: say it's unknown, and why. Pure, so the CLI and the Worker
/// give the same answer.
pub fn reconcile(a: &mut AuthReport, cause: crate::Cause) {
    if cause == crate::Cause::PinnedNist && matches!(a.mldsa, MlDsa::RejectsCodepoints | MlDsa::Unknown) && a.chain.is_empty() {
        a.mldsa = MlDsa::Unknown;
        a.headline = "ML-DSA readiness unknown".into();
        a.detail = "The certificate probe completes an X25519 or P-256 exchange, and this server only negotiates other NIST curves, so it refused that probe for its key exchange; the chain and ML-DSA support couldn't be read.".into();
        a.fixes.clear();
    }
}

/// Both certificate probes against one address (after a STARTTLS upgrade when `starttls`).
pub fn check_auth(addr: SocketAddr, starttls: Option<crate::Starttls>, sni: &Option<String>) -> AuthReport {
    check_auth_at(&crate::Endpoint::direct(addr), starttls, sni).0
}

/// `check_auth` to an endpoint; also returns the chain (DER, leaf first) a classical client got.
pub fn check_auth_at(ep: &crate::Endpoint, starttls: Option<crate::Starttls>, sni: &Option<String>) -> (AuthReport, Vec<Vec<u8>>) {
    let [offer, only_mldsa] = cert_offers();
    let (both, mut ders) = cert_probe_at(ep, starttls, sni, &offer);
    std::thread::sleep(Duration::from_millis(120));
    let (only, _) = cert_probe_at(ep, starttls, sni, &only_mldsa);
    // `both` failed: the control says whether ML-DSA is to blame (and still reads the chain).
    let control = (!matches!(both, CertProbe::Chain { .. })).then(|| {
        std::thread::sleep(Duration::from_millis(120));
        let (c, d) = cert_probe_at(ep, starttls, sni, &cert_control_offer());
        ders = d;
        c
    });
    // The control got through: before blaming ML-DSA, ask again the way the first probe did (see `recheck`). A
    // server that drops connections at random or rate-limits (the benchmark's `flaky` and
    // `rate-limited`) let the control through by luck; a server that can't take the codepoints
    // refuses again. A second's pause first: a rate limiter refills in that time (the benchmark's
    // bucket: +2 connections a second), a server that can't take ML-DSA doesn't change its mind.
    let both = if matches!(control, Some(CertProbe::Chain { .. })) {
        recheck(both, || {
            std::thread::sleep(if cfg!(test) { Duration::from_millis(120) } else { Duration::from_secs(1) });
            let (again, d) = cert_probe_at(ep, starttls, sni, &offer);
            if matches!(again, CertProbe::Chain { .. }) {
                ders = d;
            }
            again
        })
    } else {
        both
    };
    (assess(&both, &only, control.as_ref()), ders)
}

/// The re-ask before blaming ML-DSA, once the control got through. An alert is the server's answer
/// and is asked about once more; a silent failure (reset, timeout) proves little, so it gets a
/// second re-ask: against a server dropping a quarter of its connections at random, one re-ask
/// still blamed ML-DSA for about 1 host in 16 (two of the benchmark's six `flaky` names in one
/// run, 2026-11-24), two make it about 1 in 64. A server that can't take the codepoints refuses
/// every time, so it costs that server one more connection.
fn recheck(both: CertProbe, mut again: impl FnMut() -> CertProbe) -> CertProbe {
    let tries = if matches!(both, CertProbe::Silent { .. }) { 2 } else { 1 };
    let mut last = both;
    for _ in 0..tries {
        let a = again();
        if matches!(a, CertProbe::Chain { .. }) {
            return a;
        }
        let silent = matches!(a, CertProbe::Silent { .. });
        last = a;
        if !silent {
            break;
        }
    }
    last
}

// ── SLH-DSA, composite signatures, Merkle Tree Certificates ────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureReport {
    /// "serves" (signed CertificateVerify with SLH-DSA), "no-cert" (refused cleanly), "ignores-offer"
    /// (signed with something else anyway), or "unknown".
    pub slhdsa: String,
    /// The scheme it signed with when offered only SLH-DSA, if it got that far.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slhdsa_scheme: Option<String>,
    pub slhdsa_probe: String,
    /// Composite ML-DSA signatures: offered only once IANA registers TLS codepoints for them.
    pub composite: String,
    /// Merkle Tree Certificates: always "not checked: experimental".
    pub merkle_tree_certificates: String,
}

/// The offered SLH-DSA schemes: every IANA-registered one.
pub fn slhdsa_offer() -> Vec<u16> {
    SLHDSA_SCHEMES.iter().map(|(c, _)| *c).collect()
}

/// Composite (ML-DSA + classical) TLS SignatureSchemes registered at IANA. Empty: none were in
/// tls-signaturescheme.csv on 2026-10-15, so none are offered (no guessed codepoints).
pub const COMPOSITE_SCHEMES: [(u16, &str); 0] = [];

/// `control_ok`: a hello with classical schemes and the same suites got through, so a refusal of
/// the SLH-DSA-only one is about SLH-DSA (otherwise it's "unknown").
pub fn assess_signatures(only_slh: &CertProbe, control_ok: bool) -> SignatureReport {
    let (slhdsa, scheme) = match only_slh {
        CertProbe::Chain { scheme: Some(s), .. } if is_slhdsa(*s) => ("serves", Some(scheme_name(*s))),
        CertProbe::Chain { scheme, .. } => ("ignores-offer", scheme.map(scheme_name)),
        CertProbe::Alert { description: 40 | 71 | 47 } if control_ok => ("no-cert", None),
        _ => ("unknown", None),
    };
    SignatureReport {
        slhdsa: slhdsa.into(),
        slhdsa_scheme: scheme,
        slhdsa_probe: summary(only_slh),
        composite: if COMPOSITE_SCHEMES.is_empty() { "not offered: IANA has no composite signature codepoints yet".into() } else { "offered".into() },
        merkle_tree_certificates: "not checked: experimental".into(),
    }
}

/// One more certificate probe, offering only the IANA-registered SLH-DSA schemes. `control_ok`:
/// whether a classical certificate probe already got through (the ML-DSA check's); `None` runs one.
pub fn check_signatures(ep: &crate::Endpoint, starttls: Option<crate::Starttls>, sni: &Option<String>, control_ok: Option<bool>) -> SignatureReport {
    let (p, _) = cert_probe_at(ep, starttls, sni, &slhdsa_offer());
    let control_ok = control_ok.unwrap_or_else(|| {
        std::thread::sleep(Duration::from_millis(120));
        matches!(cert_probe_at(ep, starttls, sni, &cert_control_offer()).0, CertProbe::Chain { .. })
    });
    assess_signatures(&p, control_ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn oids_and_names() {
        // 2.16.840.1.101.3.4.3.17 (id-ml-dsa-44)
        assert_eq!(oid_string(&[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]), "2.16.840.1.101.3.4.3.17");
        assert_eq!(oid_name("2.16.840.1.101.3.4.3.18"), "ml-dsa-65");
        assert_eq!(oid_string(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]), "1.2.840.10045.4.3.2");
        assert_eq!(scheme_name(0x0904), "mldsa44");
        assert_eq!(scheme_name(0x0906), "mldsa87");
        assert!(is_mldsa(0x0905) && !is_mldsa(0x0807));
    }

    #[test]
    fn a_bare_spki_gets_the_same_key_name_as_its_certificate() {
        for alg in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ECDSA_P384_SHA384, &rcgen::PKCS_ED25519] {
            let kp = rcgen::KeyPair::generate_for(alg).unwrap();
            let cert = rcgen::CertificateParams::new(vec!["ca.test".into()]).unwrap().self_signed(&kp).unwrap();
            let spki = kp.public_key_der();
            let (_, s, _) = tlv(&spki, 0).unwrap();
            let want = parse_cert(cert.der()).unwrap().key;
            assert_eq!(spki_key_name(&spki).as_deref(), Some(want.as_str()), "whole SPKI");
            assert_eq!(spki_key_name(&spki[s..]).as_deref(), Some(want.as_str()), "SPKI content (webpki's form)");
        }
        // RSA, built by hand: rsaEncryption + NULL, BIT STRING { SEQUENCE { INTEGER n (0x00 + 256 bytes), INTEGER 65537 } }.
        let mut n = vec![0x02, 0x82, 0x01, 0x01, 0x00];
        n.extend([0xc3; 256]);
        let e = [0x02, 0x03, 0x01, 0x00, 0x01];
        let seq_len = n.len() + e.len();
        let mut seq = vec![0x30, 0x82, (seq_len >> 8) as u8, seq_len as u8];
        seq.extend(&n);
        seq.extend(e);
        let mut bits = vec![0x03, 0x82, ((seq.len() + 1) >> 8) as u8, (seq.len() + 1) as u8, 0x00];
        bits.extend(&seq);
        let alg = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
        let mut content = alg.to_vec();
        content.extend(&bits);
        assert_eq!(spki_key_name(&content).as_deref(), Some("rsa-2048"));
        let mut whole = vec![0x30, 0x82, (content.len() >> 8) as u8, content.len() as u8];
        whole.extend(&content);
        assert_eq!(spki_key_name(&whole).as_deref(), Some("rsa-2048"));
        // Garbage doesn't panic.
        for bad in [&[][..], &[0x30], &[0x30, 0x00], &[0x02, 0x01, 0x00], &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff]] {
            assert_eq!(spki_key_name(bad), None);
        }
    }

    #[test]
    fn parses_rcgen_certificates() {
        for (alg, key, sig) in [(&rcgen::PKCS_ECDSA_P256_SHA256, "ec-p256", "ecdsa-sha256"), (&rcgen::PKCS_ECDSA_P384_SHA384, "ec-p384", "ecdsa-sha384"), (&rcgen::PKCS_ED25519, "ed25519", "ed25519")] {
            let kp = rcgen::KeyPair::generate_for(alg).unwrap();
            let mut params = rcgen::CertificateParams::new(vec!["leaf.test".into()]).unwrap();
            params.distinguished_name.push(rcgen::DnType::CommonName, "leaf.test");
            params.not_before = rcgen::date_time_ymd(2026, 1, 9);
            params.not_after = rcgen::date_time_ymd(2051, 4, 30);
            let cert = params.self_signed(&kp).unwrap();
            let info = parse_cert(cert.der()).unwrap();
            assert_eq!((info.key.as_str(), info.signature.as_str()), (key, sig));
            // 2026 is a UTCTime, 2051 (after 2049) a GeneralizedTime (RFC 5280 §4.1.2.5).
            assert_eq!((info.not_before.as_deref(), info.not_after.as_deref()), (Some("2026-01-09T00:00:00Z"), Some("2051-04-30T00:00:00Z")));
            assert_eq!(info.subject.as_deref(), Some("leaf.test"));
            assert_eq!(info.bytes, cert.der().len());
            assert!(!info.post_quantum);
        }
        assert!(parse_cert(b"\x30\x03\x02\x01").is_none(), "truncated DER doesn't panic");
        // An RSA key whose modulus is empty and followed by 0x00 mustn't wrap the length.
        let t = |tag: u8, c: &[u8]| -> Vec<u8> { [vec![tag, c.len() as u8], c.to_vec()].concat() };
        let rsa_oid = t(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]);
        let sig = t(0x30, &t(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
        let key = t(0x30, &[0x02, 0x00, 0x00, 0x00]);
        let spki = t(0x30, &[t(0x30, &rsa_oid), t(0x03, &[[0u8].as_slice(), &key].concat())].concat());
        let tbs = t(0x30, &[t(0x02, &[1]), sig.clone(), t(0x30, &[]), t(0x30, &[]), t(0x30, &[]), spki].concat());
        let der = t(0x30, &[tbs, sig, t(0x03, &[0])].concat());
        assert!(parse_cert(&der).is_none());
        assert_eq!(x509_time(0x17, b"491231235959Z").as_deref(), Some("2049-12-31T23:59:59Z"));
        assert_eq!(x509_time(0x17, b"500101000000Z").as_deref(), Some("1950-01-01T00:00:00Z"));
        assert_eq!(x509_time(0x18, b"20991231235959Z").as_deref(), Some("2099-12-31T23:59:59Z"));
        assert!(x509_time(0x17, b"2601090000Z").is_none() && x509_time(0x18, b"2026010900000+0100").is_none() && x509_time(0x17, b"26a109000000Z").is_none());
    }

    #[test]
    fn assess_cases() {
        let leaf = |key: &str| CertInfo { subject: None, issuer: None, key: key.into(), signature: "ecdsa-sha256".into(), bytes: 500, post_quantum: key.starts_with("ml-dsa"), not_before: None, not_after: None };
        let chain = |s: u16| CertProbe::Chain { chain: vec![leaf(if is_mldsa(s) { mldsa_key(s) } else { "ec-p256" })], chain_bytes: 1000, scheme: Some(s) };
        let alert = |d: u8| CertProbe::Alert { description: d };
        assert_eq!(assess(&chain(0x0403), &chain(MLDSA44), None).mldsa, MlDsa::Serves);
        // PQD-1035: an ML-DSA CertificateVerify over a leaf that isn't that ML-DSA key (or no
        // readable leaf) is a claim no client accepts: unknown, said, never "serves".
        for bad in [vec![leaf("ec-p256")], vec![leaf("ml-dsa-87")], vec![]] {
            let r = assess(&chain(0x0403), &CertProbe::Chain { chain: bad.clone(), chain_bytes: 900, scheme: Some(MLDSA65) }, None);
            assert_eq!(r.mldsa, MlDsa::Unknown, "{bad:?}");
            assert!(r.detail.contains("mldsa65 CertificateVerify but its leaf key is"), "{}", r.detail);
        }
        let nc = assess(&chain(0x0403), &alert(40), None);
        assert_eq!(nc.mldsa, MlDsa::NoCert);
        assert!(nc.fixes[0].snippet.as_deref().unwrap().contains("ML-DSA-44"));
        assert_eq!(assess(&chain(0x0403), &chain(0x0403), None).mldsa, MlDsa::IgnoresOffer);
        // A failure is ML-DSA's only when the classical control with the same suites got through.
        let r = assess(&alert(50), &alert(50), Some(&chain(0x0403)));
        assert_eq!(r.mldsa, MlDsa::RejectsCodepoints);
        assert_eq!(r.scheme.as_deref(), Some("ecdsa_secp256r1_sha256"), "the chain comes from the control");
        assert_eq!(r.probes.len(), 3);
        // The control failed too (a suite or group it won't take, a reset): not ML-DSA.
        for c in [alert(40), CertProbe::Silent { reason: "connection reset".into() }] {
            let u = assess(&alert(40), &alert(40), Some(&c));
            assert_eq!(u.mldsa, MlDsa::Unknown, "{c:?}");
            assert!(u.detail.contains("something other than ML-DSA") && u.fixes.is_empty(), "{}", u.detail);
        }
        assert_eq!(assess(&alert(40), &alert(40), None).mldsa, MlDsa::Unknown, "no control, no blame");
        let reset = CertProbe::Silent { reason: "connection reset".into() };
        assert_eq!(assess(&reset, &alert(40), Some(&reset)).mldsa, MlDsa::Unknown, "a flaky server isn't an ML-DSA one");
        // The re-ask (benchmark 2026-11-24): a silent first try gets two re-asks, an alert one.
        let mut n = 0;
        let got = recheck(reset.clone(), || { n += 1; if n == 2 { chain(0x0403) } else { reset.clone() } });
        assert!(matches!(got, CertProbe::Chain { .. }) && n == 2, "two resets in a row aren't a refusal");
        let mut n = 0;
        assert!(matches!(recheck(reset.clone(), || { n += 1; reset.clone() }), CertProbe::Silent { .. }) && n == 2);
        let mut n = 0;
        assert!(matches!(recheck(alert(50), || { n += 1; alert(50) }), CertProbe::Alert { .. }) && n == 1, "an alert is asked about once");
        let mut n = 0;
        assert!(matches!(recheck(reset.clone(), || { n += 1; alert(50) }), CertProbe::Alert { .. }) && n == 1, "an alert after a reset is the answer");
        assert_eq!(assess(&CertProbe::Other { reason: "x".into() }, &CertProbe::Other { reason: "y".into() }, None).mldsa, MlDsa::Unknown);
        // A P-256-only server refuses every X25519 certificate probe, the control too: not an
        // ML-DSA problem (seen for real with PostgreSQL 16's default ssl_ecdh_curve, 2026-10-15).
        let mut p = assess(&alert(40), &alert(40), Some(&alert(40)));
        reconcile(&mut p, crate::Cause::PinnedNist);
        assert_eq!(p.mldsa, MlDsa::Unknown);
        assert!(p.fixes.is_empty() && p.detail.contains("NIST curves"));
        let mut q = assess(&alert(40), &alert(40), Some(&chain(0x0403)));
        reconcile(&mut q, crate::Cause::NoMlkem);
        assert_eq!(q.mldsa, MlDsa::RejectsCodepoints, "only pinned-nist is reconciled");
    }

    /// A rustls server with an ECDSA P-256 leaf issued by a P-384 CA, on loopback.
    fn rustls_server() -> (SocketAddr, usize, usize) {
        rustls_server_with(None)
    }

    /// The same, limited to `suites` (TLS 1.3 cipher suites) when given.
    fn rustls_server_with(suites: Option<Vec<rustls::SupportedCipherSuite>>) -> (SocketAddr, usize, usize) {
        rustls_server_limited(suites, None)
    }

    /// Limited to `suites` and/or key-exchange `groups`.
    // ring's provider is deprecated since rustls 0.23.48 because it has no post-quantum groups;
    // these test servers use it for exactly that (a classical-only server).
    #[allow(deprecated)]
    fn rustls_server_limited(suites: Option<Vec<rustls::SupportedCipherSuite>>, groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>) -> (SocketAddr, usize, usize) {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Test CA");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut lp = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        lp.distinguished_name.push(rcgen::DnType::CommonName, "localhost");
        let leaf = lp.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        let (leaf_len, ca_len) = (leaf.der().len(), ca.der().len());
        let mut provider = rustls::crypto::ring::default_provider();
        if let Some(suites) = suites {
            provider.cipher_suites = suites;
        }
        if let Some(groups) = groups {
            provider.kx_groups = groups;
        }
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone(), ca.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()))
            .unwrap();
        let config = Arc::new(config);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let config = config.clone();
                std::thread::spawn(move || {
                    let mut conn = rustls::ServerConnection::new(config).unwrap();
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    // Drive the handshake until the client goes away.
                    loop {
                        if conn.wants_write() && conn.write_tls(&mut s).is_err() {
                            return;
                        }
                        match conn.read_tls(&mut s) {
                            Ok(0) | Err(_) => {
                                while conn.wants_write() && conn.write_tls(&mut s).is_ok() {}
                                return;
                            }
                            Ok(_) => {
                                if conn.process_new_packets().is_err() {
                                    while conn.wants_write() && conn.write_tls(&mut s).is_ok() {}
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, leaf_len, ca_len)
    }

    /// PQD-0308 / 0311 / 0356: a server that requires a client certificate, and that cuts its
    /// encrypted flight into 512-byte records (so Certificate spans several records). The probe
    /// reads the chain from Certificate + CertificateVerify, which come before the client would
    /// have to answer the CertificateRequest.
    #[test]
    #[allow(deprecated)] // ring's classical-only provider, on purpose (see rustls_server_limited)
    fn reads_the_chain_behind_client_auth_and_small_records() {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut cap = rcgen::CertificateParams::new(vec![]).unwrap();
        cap.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        cap.distinguished_name.push(rcgen::DnType::CommonName, "Client CA");
        let ca = cap.self_signed(&ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut lp = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
        lp.distinguished_name.push(rcgen::DnType::CommonName, "localhost");
        let leaf = lp.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build().unwrap();
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![leaf.der().clone(), ca.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()))
            .unwrap();
        config.max_fragment_size = Some(512);
        let config = Arc::new(config);
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let config = config.clone();
                std::thread::spawn(move || {
                    let mut conn = rustls::ServerConnection::new(config).unwrap();
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    loop {
                        if conn.wants_write() && conn.write_tls(&mut s).is_err() {
                            return;
                        }
                        match conn.read_tls(&mut s) {
                            Ok(0) | Err(_) => return,
                            Ok(_) => {
                                if conn.process_new_packets().is_err() {
                                    while conn.wants_write() && conn.write_tls(&mut s).is_ok() {}
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        let sni = Some("localhost".to_string());
        match cert_probe(addr, None, &sni, &crate::DEFAULT_SIGALGS) {
            CertProbe::Chain { chain, scheme, .. } => assert!(chain.len() == 2 && scheme == Some(0x0403), "{chain:?}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(check_auth(addr, None, &sni).mldsa, MlDsa::NoCert);
    }

    /// What the Worker does: feed the bytes in as they arrive; `None` until the answer is complete.
    #[test]
    fn cert_read_is_incremental() {
        use std::io::{Read, Write};
        let (addr, _, _) = rustls_server();
        let sk = [7u8; 32];
        let hello = cert_hello(sk, &Some("localhost".into()), &crate::DEFAULT_SIGALGS, false);
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(&hello).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        let result = loop {
            let n = s.read(&mut buf).unwrap();
            assert!(n > 0, "server closed before the answer");
            data.extend_from_slice(&buf[..n]);
            if let Some(r) = cert_read(sk, &hello, &data) {
                break r;
            }
        };
        assert!(matches!(result, CertProbe::Chain { scheme: Some(0x0403), .. }), "{result:?}");
        // Every shorter prefix (at record boundaries or not) asks for more.
        for cut in (0..data.len()).step_by(97) {
            if let Some(r) = cert_read(sk, &hello, &data[..cut]) {
                assert_eq!(r, result, "a prefix may only decide once it decides the same");
            }
        }
        assert_eq!(cert_read(sk, &hello, &data), Some(result.clone()), "deterministic");
        // The same flight with the ServerHello split over two plaintext records.
        assert_eq!(data[0], 22);
        let len = u16::from_be_bytes([data[3], data[4]]) as usize;
        let (sh, rest) = (&data[5..5 + len], &data[5 + len..]);
        let mut split = Vec::new();
        for part in [&sh[..7], &sh[7..]] {
            split.extend([22, 3, 3]);
            split.extend((part.len() as u16).to_be_bytes());
            split.extend(part);
        }
        split.extend(rest);
        assert_eq!(cert_read(sk, &hello, &split), Some(result.clone()), "a split ServerHello is legal");
        // A warning-level unrecognized_name before the ServerHello (audit 2026-11-22, #7) is skipped.
        let warned = [vec![21, 3, 3, 0, 2, 1, 112], data.clone()].concat();
        assert_eq!(cert_read(sk, &hello, &warned), Some(result), "a warning alert first changes nothing");
        assert!(matches!(cert_read(sk, &hello, &[21, 3, 3, 0, 2, 2, 112]), Some(CertProbe::Alert { description: 112 })), "a fatal one ends it");
        // The wrong key can't read the encrypted flight.
        assert!(matches!(cert_read([8u8; 32], &hello, &data), Some(CertProbe::Other { .. })));
    }

    #[test]
    fn reads_a_real_tls13_chain_and_classifies_mldsa() {
        let (addr, leaf_len, ca_len) = rustls_server();
        let sni = Some("localhost".to_string());
        match cert_probe(addr, None, &sni, &crate::DEFAULT_SIGALGS) {
            CertProbe::Chain { chain, chain_bytes, scheme } => {
                assert_eq!(chain.len(), 2);
                assert_eq!((chain[0].key.as_str(), chain[0].signature.as_str(), chain[0].subject.as_deref()), ("ec-p256", "ecdsa-sha384", Some("localhost")));
                assert_eq!((chain[1].key.as_str(), chain[1].subject.as_deref()), ("ec-p384", Some("Test CA")));
                assert_eq!((chain[0].bytes, chain[1].bytes), (leaf_len, ca_len));
                // context(1) + list length(3) + per cert: length(3) + DER + extensions length(2)
                assert_eq!(chain_bytes, 4 + (3 + leaf_len + 2) + (3 + ca_len + 2));
                assert_eq!(scheme, Some(0x0403));
            }
            other => panic!("{other:?}"),
        }
        // rustls has no ML-DSA: it skips the unknown codepoints (tolerant) and refuses an ML-DSA-only offer.
        let a = check_auth(addr, None, &sni);
        assert_eq!(a.mldsa, MlDsa::NoCert, "{a:?}");
        assert_eq!(a.scheme.as_deref(), Some("ecdsa_secp256r1_sha256"));
        assert_eq!(a.headline, "No ML-DSA certificate");
        // The chain's DER comes back too, and validates as a private CA's (rustls test chain).
        let (_, ders) = check_auth_at(&crate::Endpoint::direct(addr), None, &sni);
        assert_eq!(ders.len(), 2);
        #[cfg(feature = "trust")]
        {
            let t = crate::trust::check(&ders, "localhost", std::time::SystemTime::now());
            assert_eq!(t.verdict, "untrusted-root", "{t:?}");
        }
        // Offered only SLH-DSA, rustls refuses cleanly.
        let s = check_signatures(&crate::Endpoint::direct(addr), None, &sni, None);
        assert_eq!(s.slhdsa, "no-cert", "{s:?}");
        assert!(s.merkle_tree_certificates.contains("not checked") && s.composite.contains("not offered"));
    }

    /// pqdoctor-action#1: a server that takes only AES-256-GCM or ChaCha20 was refused by the
    /// AES-128-only probe and called "breaks on ML-DSA". Every TLS 1.3 suite is offered and read now.
    #[test]
    fn reads_the_chain_under_every_tls13_suite() {
        use rustls::crypto::ring::cipher_suite::{TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256};
        let sni = Some("localhost".to_string());
        for (what, suites) in [
            ("AES-128-GCM", vec![TLS13_AES_128_GCM_SHA256]),
            ("AES-256-GCM", vec![TLS13_AES_256_GCM_SHA384]),
            ("ChaCha20-Poly1305", vec![TLS13_CHACHA20_POLY1305_SHA256]),
            ("AES-256-GCM or ChaCha20", vec![TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256]),
        ] {
            let (addr, _, _) = rustls_server_with(Some(suites));
            match cert_probe(addr, None, &sni, &crate::DEFAULT_SIGALGS) {
                CertProbe::Chain { chain, scheme, .. } => assert!(chain.len() == 2 && scheme == Some(0x0403), "{what}: {chain:?}"),
                other => panic!("{what}: {other:?}"),
            }
            let a = check_auth(addr, None, &sni);
            assert_eq!(a.mldsa, MlDsa::NoCert, "{what}: {a:?}");
            assert_eq!(a.probes.len(), 2, "{what}: no control needed when the classical-then-ML-DSA probe got through");
        }
    }

    /// A server that takes P-256 but not X25519 (Microsoft's edge, seen 2026-11-22: X25519MLKEM768
    /// and P-256 only) refused the X25519-only certificate probe; the P-256 share reads it now.
    #[test]
    fn reads_the_chain_from_a_server_without_x25519() {
        use rustls::crypto::ring::{cipher_suite::TLS13_AES_256_GCM_SHA384, kx_group::SECP256R1 as P256};
        let sni = Some("localhost".to_string());
        let (addr, _, _) = rustls_server_limited(Some(vec![TLS13_AES_256_GCM_SHA384]), Some(vec![P256]));
        assert!(matches!(cert_probe(addr, None, &sni, &crate::DEFAULT_SIGALGS), CertProbe::Chain { scheme: Some(0x0403), .. }));
        let a = check_auth(addr, None, &sni);
        assert_eq!(a.mldsa, MlDsa::NoCert, "{a:?}");
    }

    #[test]
    fn key_schedule_per_suite() {
        // Same inputs, three suites: three different key sizes, and SHA-384 changes the IV too.
        let k = |s| server_handshake_keys(s, &[1u8; 32], b"transcript").unwrap();
        let (a, b, c) = (k(0x1301), k(0x1302), k(0x1303));
        assert_eq!((a.key.len(), b.key.len(), c.key.len()), (16, 32, 32));
        assert_eq!(a.iv, c.iv, "AES-128-GCM and ChaCha20 share SHA-256, so the IV is the same");
        assert_ne!(a.iv, b.iv);
        assert!(server_handshake_keys(0x1304, &[1u8; 32], b"t").is_none(), "a suite the probe never offers");
        assert_eq!(cert_hello([7u8; 32], &None, &crate::DEFAULT_SIGALGS, false).windows(8).filter(|w| *w == [0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]).count(), 1, "the hello lists all three suites");
    }

    #[test]
    fn slhdsa_names_and_classification() {
        assert_eq!(scheme_name(0x0911), "slhdsa_sha2_128s");
        assert_eq!(scheme_name(0x091c), "slhdsa_shake_256f");
        assert_eq!(oid_name("2.16.840.1.101.3.4.3.20"), "slh-dsa-sha2-128s");
        assert_eq!(oid_name("2.16.840.1.101.3.4.3.46"), "hash-slh-dsa-shake-256f-with-shake256");
        assert!(is_pq_alg("slh-dsa-shake-192f") && !is_pq_alg("ecdsa-sha256"));
        let chain = |s: u16| CertProbe::Chain { chain: vec![], chain_bytes: 1, scheme: Some(s) };
        assert_eq!(assess_signatures(&chain(0x0911), true).slhdsa, "serves");
        assert_eq!(assess_signatures(&chain(0x0403), true).slhdsa, "ignores-offer");
        assert_eq!(assess_signatures(&CertProbe::Alert { description: 40 }, true).slhdsa, "no-cert");
        assert_eq!(assess_signatures(&CertProbe::Alert { description: 40 }, false).slhdsa, "unknown", "the control failed too");
        assert_eq!(slhdsa_offer().len(), 12);
    }
}
