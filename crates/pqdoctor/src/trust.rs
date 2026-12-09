//! Certificate validation (feature "trust"): the chain the certificate probe read, checked the way
//! a browser would — a path to a Mozilla root (webpki-roots), every certificate in its validity
//! period, the leaf valid for the host name and for server authentication.
//!
//! Signatures are checked with rustls-webpki and a pure-Rust provider (p256, p384, rsa,
//! ed25519-dalek), so no C crypto library (ring / aws-lc) is needed. ML-DSA and SLH-DSA chains
//! can't be verified with it; they come back "unverifiable", never "trusted".
//!
//! No revocation check (no OCSP/CRL fetch): the probe stays handshake-only.

use pki_types::{AlgorithmIdentifier, CertificateDer, InvalidSignature, ServerName, SignatureVerificationAlgorithm, UnixTime};
use serde::{Deserialize, Serialize};
use std::time::SystemTime;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TrustReport {
    /// trusted | expired | not-yet-valid | name-mismatch | untrusted-root | invalid-chain | wrong-usage | self-signed | unverifiable
    pub verdict: String,
    pub headline: String,
    pub detail: String,
    /// Every problem found (the verdict is the most important one).
    pub problems: Vec<String>,
    /// The root the chain ends at, when it validated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    /// That root's public key, named as certificate keys are ("ec-p256", "rsa-4096"): the root is
    /// usually not served, so this comes from the trust store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_key: Option<String>,
    pub roots: String,
}

// ── A pure-Rust signature provider for webpki ──────────────────────────────────

#[derive(Debug, Clone, Copy)]
enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

fn digest(h: Hash, m: &[u8]) -> Vec<u8> {
    use sha2::Digest;
    match h {
        Hash::Sha256 => sha2::Sha256::digest(m).to_vec(),
        Hash::Sha384 => sha2::Sha384::digest(m).to_vec(),
        Hash::Sha512 => sha2::Sha512::digest(m).to_vec(),
    }
}

#[derive(Debug)]
struct Ecdsa {
    curve: u16, // 256 or 384
    hash: Hash,
    key: AlgorithmIdentifier,
    sig: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for Ecdsa {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        use ecdsa::signature::hazmat::PrehashVerifier;
        let d = digest(self.hash, message);
        match self.curve {
            256 => {
                let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
                let s = p256::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                vk.verify_prehash(&d, &s).map_err(|_| InvalidSignature)
            }
            _ => {
                let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
                let s = p384::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
                vk.verify_prehash(&d, &s).map_err(|_| InvalidSignature)
            }
        }
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.sig
    }
}

#[derive(Debug)]
struct Rsa {
    pss: bool,
    hash: Hash,
    sig: AlgorithmIdentifier,
}

impl SignatureVerificationAlgorithm for Rsa {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        use rsa::pkcs1::DecodeRsaPublicKey;
        use rsa::signature::Verifier;
        use rsa::traits::PublicKeyParts;
        let key = rsa::RsaPublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
        // webpki's own providers take 2048–8192-bit moduli; so does this one.
        if !(2048..=8192).contains(&(key.n().bits())) {
            return Err(InvalidSignature);
        }
        macro_rules! verify {
            ($h:ty) => {
                if self.pss {
                    let s = rsa::pss::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                    rsa::pss::VerifyingKey::<$h>::new(key).verify(message, &s).map_err(|_| InvalidSignature)
                } else {
                    let s = rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                    rsa::pkcs1v15::VerifyingKey::<$h>::new(key).verify(message, &s).map_err(|_| InvalidSignature)
                }
            };
        }
        match self.hash {
            Hash::Sha256 => verify!(sha2::Sha256),
            Hash::Sha384 => verify!(sha2::Sha384),
            Hash::Sha512 => verify!(sha2::Sha512),
        }
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        pki_types::alg_id::RSA_ENCRYPTION
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.sig
    }
}

#[derive(Debug)]
struct Ed25519;

impl SignatureVerificationAlgorithm for Ed25519 {
    fn verify_signature(&self, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<(), InvalidSignature> {
        let pk: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).map_err(|_| InvalidSignature)?;
        let s = ed25519_dalek::Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
        vk.verify_strict(message, &s).map_err(|_| InvalidSignature)
    }
    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        pki_types::alg_id::ED25519
    }
    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        pki_types::alg_id::ED25519
    }
}

use pki_types::alg_id as id;
static ECDSA_P256_SHA256: Ecdsa = Ecdsa { curve: 256, hash: Hash::Sha256, key: id::ECDSA_P256, sig: id::ECDSA_SHA256 };
static ECDSA_P256_SHA384: Ecdsa = Ecdsa { curve: 256, hash: Hash::Sha384, key: id::ECDSA_P256, sig: id::ECDSA_SHA384 };
static ECDSA_P384_SHA256: Ecdsa = Ecdsa { curve: 384, hash: Hash::Sha256, key: id::ECDSA_P384, sig: id::ECDSA_SHA256 };
static ECDSA_P384_SHA384: Ecdsa = Ecdsa { curve: 384, hash: Hash::Sha384, key: id::ECDSA_P384, sig: id::ECDSA_SHA384 };
static RSA_PKCS1_SHA256: Rsa = Rsa { pss: false, hash: Hash::Sha256, sig: id::RSA_PKCS1_SHA256 };
static RSA_PKCS1_SHA384: Rsa = Rsa { pss: false, hash: Hash::Sha384, sig: id::RSA_PKCS1_SHA384 };
static RSA_PKCS1_SHA512: Rsa = Rsa { pss: false, hash: Hash::Sha512, sig: id::RSA_PKCS1_SHA512 };
static RSA_PSS_SHA256: Rsa = Rsa { pss: true, hash: Hash::Sha256, sig: id::RSA_PSS_SHA256 };
static RSA_PSS_SHA384: Rsa = Rsa { pss: true, hash: Hash::Sha384, sig: id::RSA_PSS_SHA384 };
static RSA_PSS_SHA512: Rsa = Rsa { pss: true, hash: Hash::Sha512, sig: id::RSA_PSS_SHA512 };
static ED25519: Ed25519 = Ed25519;

/// Every algorithm the provider verifies.
pub static ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = &[
    &ECDSA_P256_SHA256,
    &ECDSA_P256_SHA384,
    &ECDSA_P384_SHA256,
    &ECDSA_P384_SHA384,
    &RSA_PKCS1_SHA256,
    &RSA_PKCS1_SHA384,
    &RSA_PKCS1_SHA512,
    &RSA_PSS_SHA256,
    &RSA_PSS_SHA384,
    &RSA_PSS_SHA512,
    &ED25519,
];

/// The verifier list: ALGORITHMS, plus ML-DSA-44/65/87 in builds with aws-lc-rs (proxy).
pub fn algorithms() -> &'static [&'static dyn SignatureVerificationAlgorithm] {
    #[cfg(feature = "handshake")]
    {
        static ALL: std::sync::OnceLock<Vec<&'static dyn SignatureVerificationAlgorithm>> = std::sync::OnceLock::new();
        ALL.get_or_init(|| {
            let mut v = ALGORITHMS.to_vec();
            v.extend([webpki::aws_lc_rs::ML_DSA_44, webpki::aws_lc_rs::ML_DSA_65, webpki::aws_lc_rs::ML_DSA_87]);
            v
        })
    }
    #[cfg(not(feature = "handshake"))]
    {
        ALGORITHMS
    }
}

// ── The check ──────────────────────────────────────────────────────────────────

/// The raw issuer and subject Names of a certificate (to spot a self-signed leaf).
fn issuer_subject(der: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    use crate::auth::{children, tlv};
    let (_, cs, ce) = tlv(der, 0)?;
    let tbs = *children(der, cs, ce).first()?;
    let mut f = children(der, tbs.1, tbs.2);
    if f.first().is_some_and(|x| x.0 == 0xa0) {
        f.remove(0);
    }
    let (i, s) = (f.get(2)?, f.get(4)?);
    Some((der[i.1..i.2].to_vec(), der[s.1..s.2].to_vec()))
}

/// The first critical extension in `der` that is neither one webpki processes nor a policy
/// extension it legally leaves to the client (certificatePolicies, policyMappings,
/// policyConstraints, inhibitAnyPolicy): one no client recognises.
fn unknown_critical(der: &[u8]) -> Option<String> {
    use crate::auth::{children, oid_string, tlv};
    const KNOWN: [&str; 10] = ["2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.30", "2.5.29.31", "2.5.29.37", "2.5.29.32", "2.5.29.33", "2.5.29.36", "2.5.29.54"];
    let (_, cs, ce) = tlv(der, 0)?;
    let tbs = *children(der, cs, ce).first()?;
    let exts = children(der, tbs.1, tbs.2).into_iter().find(|f| f.0 == 0xa3)?;
    let (_, ss, se) = tlv(der, exts.1)?;
    children(der, ss, se).into_iter().find_map(|(_, s, e)| {
        let kids = children(der, s, e);
        let oid = kids.first().filter(|k| k.0 == 0x06).map(|k| oid_string(&der[k.1..k.2]))?;
        let critical = kids.get(1).is_some_and(|k| k.0 == 0x01 && der[k.1..k.2] != [0]);
        (critical && !KNOWN.contains(&oid.as_str())).then_some(oid)
    })
}

fn anchor_name(subject: &[u8]) -> String {
    // The CN (2.5.4.3) inside the anchor's subject, else O (2.5.4.10).
    for oid in [[0x55u8, 0x04, 0x03], [0x55, 0x04, 0x0a]] {
        if let Some(i) = subject.windows(3).position(|w| w == oid) {
            let v = &subject[i + 3..];
            if v.len() >= 2 && (v[1] as usize) + 2 <= v.len() {
                return String::from_utf8_lossy(&v[2..2 + v[1] as usize]).into_owned();
            }
        }
    }
    "a Mozilla root".into()
}

fn code(e: &webpki::Error) -> &'static str {
    use webpki::Error::*;
    match e {
        CertExpired { .. } => "expired",
        CertNotValidYet { .. } => "not-yet-valid",
        UnknownIssuer => "untrusted-root",
        CertNotValidForName(_) => "name-mismatch",
        // A critical extension webpki doesn't process (certificatePolicies, policyConstraints…) is
        // legal and accepted by clients that process it: this checker can't decide, the CA isn't
        // untrusted (PQD-1112).
        UnsupportedSignatureAlgorithmContext(_) | UnsupportedSignatureAlgorithmForPublicKeyContext(_) | UnsupportedCriticalExtension => "unverifiable",
        // A path to a trusted root exists, but a certificate on it isn't allowed to be there:
        // these used to read "untrusted root", which sent people looking for a missing CA.
        #[allow(deprecated)]
        RequiredEkuNotFound | RequiredEkuNotFoundContext(_) => "wrong-usage",
        CaUsedAsEndEntity | EndEntityUsedAsCa | NameConstraintViolation | PathLenConstraintViolated | MaximumPathDepthExceeded => "invalid-chain",
        _ => "untrusted-root",
    }
}

pub fn roots_label() -> String {
    format!("Mozilla's root store (webpki-roots, {} roots)", webpki_roots::TLS_SERVER_ROOTS.len())
}

/// Validates `chain` (DER, leaf first) for `host` at `now`.
pub fn check(chain: &[Vec<u8>], host: &str, now: SystemTime) -> TrustReport {
    check_against(chain, host, now, webpki_roots::TLS_SERVER_ROOTS, roots_label())
}

/// `check` against roots you supply as DER (`--anchor FILE`: a private CA, ML-DSA roots included).
pub fn check_with(chain: &[Vec<u8>], host: &str, now: SystemTime, roots: &[Vec<u8>], label: &str) -> TrustReport {
    let ders: Vec<CertificateDer> = roots.iter().map(|r| CertificateDer::from(r.as_slice())).collect();
    let anchors: Vec<pki_types::TrustAnchor> = ders.iter().filter_map(|d| webpki::anchor_from_trusted_cert(d).ok()).collect();
    check_against(chain, host, now, &anchors, format!("your anchors ({label}, {} roots)", anchors.len()))
}

/// `check` against other trust anchors (a private CA's, in tests and for internal services).
pub fn check_against(chain: &[Vec<u8>], host: &str, now: SystemTime, anchors: &[pki_types::TrustAnchor<'_>], roots: String) -> TrustReport {
    let mut out = TrustReport { verdict: "unverifiable".into(), headline: String::new(), detail: String::new(), problems: vec![], anchor: None, anchor_key: None, roots };
    let Some(leaf_der) = chain.first() else {
        out.headline = "No certificate to check".into();
        out.detail = "The server sent no certificate.".into();
        return out;
    };
    let leaf_cd = CertificateDer::from(leaf_der.as_slice());
    let leaf = match webpki::EndEntityCert::try_from(&leaf_cd) {
        Ok(l) => l,
        // PQD-0342: the leaf parses, webpki refuses a critical extension it doesn't process. A
        // policy extension is legal (unverifiable here, PQD-1112); any other one every client
        // must refuse (RFC 5280 4.2).
        Err(webpki::Error::UnsupportedCriticalExtension) => {
            if let Some(oid) = unknown_critical(leaf_der) {
                out.verdict = "invalid-chain".into();
                out.problems.push("invalid-chain".into());
                out.headline = "Certificate has a critical extension clients don't recognise".into();
                out.detail = format!("The leaf marks extension {oid} critical; a client that doesn't recognise a critical extension must refuse the certificate (RFC 5280 4.2), so clients refuse it.");
            } else {
                out.problems.push("unverifiable".into());
                out.headline = "Chain can't be verified here".into();
                out.detail = "A certificate has a critical extension this checker doesn't process (certificate policies, say), so it can't tell whether clients that do accept the chain.".into();
            }
            return out;
        }
        Err(e) => {
            out.headline = "The certificate couldn't be parsed".into();
            out.detail = format!("{e:?}");
            return out;
        }
    };
    let inter: Vec<CertificateDer> = chain[1..].iter().map(|c| CertificateDer::from(c.as_slice())).collect();
    let t = UnixTime::since_unix_epoch(now.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default());
    let chain_result = leaf.verify_for_usage(algorithms(), anchors, &inter, t, webpki::KeyUsage::server_auth(), None, None);
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let name_ok = match ServerName::try_from(bare.to_string()) {
        Ok(n) => leaf.verify_is_valid_for_subject_name(&n).is_ok(),
        Err(_) => false,
    };
    let self_signed = issuer_subject(leaf_der).is_some_and(|(i, s)| i == s);
    let info = crate::auth::parse_cert(leaf_der);
    let pq_chain = chain.iter().filter_map(|c| crate::auth::parse_cert(c)).any(|c| crate::auth::is_pq_alg(&c.signature) || crate::auth::is_pq_alg(&c.key));
    match &chain_result {
        Ok(p) => {
            out.anchor = Some(anchor_name(&p.anchor().subject));
            out.anchor_key = crate::auth::spki_key_name(&p.anchor().subject_public_key_info);
        }
        Err(e) => {
            let c = if self_signed && matches!(e, webpki::Error::UnknownIssuer) { "self-signed" } else if pq_chain && matches!(e, webpki::Error::UnknownIssuer) { "unverifiable" } else { code(e) };
            out.problems.push(c.into());
        }
    }
    if !name_ok {
        out.problems.push("name-mismatch".into());
    }
    // PQD-1090: a chain webpki can't verify (ML-DSA, SLH-DSA) never reached its time checks, so an
    // expired ML-DSA certificate read only "unverifiable". The validity periods are read here too.
    let stamp = crate::cbom::rfc3339(now.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0));
    for c in chain.iter().filter_map(|c| crate::auth::parse_cert(c)) {
        if c.not_after.as_deref().is_some_and(|t| t < stamp.as_str()) {
            out.problems.push("expired".into());
        }
        if c.not_before.as_deref().is_some_and(|t| t > stamp.as_str()) {
            out.problems.push("not-yet-valid".into());
        }
    }
    // Most important first: who issued it, then time, then the name.
    let rank = |c: &str| match c {
        "self-signed" => 0,
        "untrusted-root" => 1,
        "invalid-chain" => 1,
        "wrong-usage" => 1,
        "expired" => 3,
        "not-yet-valid" => 4,
        "name-mismatch" => 5,
        // Something definitely wrong (expired, another name) comes before "can't check it here":
        // an ML-DSA chain for another host read as merely unverifiable (PQD-1091).
        "unverifiable" => 6,
        _ => 7,
    };
    out.problems.sort_by_key(|c| rank(c));
    out.problems.dedup();
    out.verdict = out.problems.first().cloned().unwrap_or_else(|| "trusted".into());
    let subject = info.as_ref().and_then(|c| c.subject.clone()).unwrap_or_else(|| "(no CN)".into());
    let not_after = info.as_ref().and_then(|c| c.not_after.clone()).unwrap_or_default();
    (out.headline, out.detail) = match out.verdict.as_str() {
        "trusted" => ("Trusted certificate".into(), format!("Chains to {} and is valid for {bare} until {not_after}.", out.anchor.clone().unwrap_or_default())),
        "expired" => ("Expired certificate".into(), format!("A certificate in the chain is past its validity (the leaf, {subject}, is valid until {not_after}). Browsers refuse it.")),
        "not-yet-valid" => ("Certificate not valid yet".into(), "A certificate in the chain isn't valid yet (or this machine's clock is wrong).".into()),
        "name-mismatch" => ("Certificate is for another name".into(), format!("The leaf ({subject}) doesn't cover {bare}.")),
        "self-signed" => ("Self-signed certificate".into(), format!("The leaf ({subject}) signs itself; no browser trusts it unless installed by hand.")),
        "untrusted-root" => ("Untrusted root".into(), "The chain doesn't lead to a root in Mozilla's store (a private CA, or a missing intermediate).".into()),
        "invalid-chain" => ("Invalid certificate chain".into(), "A certificate on the path to the root isn't allowed there: a CA:false certificate used as an intermediate, a CA certificate used as the leaf, a broken name constraint or path-length limit. Clients refuse it.".into()),
        "wrong-usage" => ("Certificate not for server authentication".into(), format!("The leaf ({subject}) has an extended key usage that doesn't include serverAuth, so TLS clients refuse it for a server.")),
        _ => (
            "Chain can't be verified here".into(),
            if pq_chain {
                "The chain uses post-quantum signatures (ML-DSA / SLH-DSA), which no public root or this checker's provider verifies yet.".into()
            } else if matches!(chain_result, Err(webpki::Error::UnsupportedCriticalExtension)) {
                "A certificate has a critical extension this checker doesn't process (certificate policies, say), so it can't tell whether clients that do accept the chain.".into()
            } else {
                "The chain uses a signature algorithm this checker can't verify.".into()
            },
        ),
    };
    if out.problems.len() > 1 {
        out.detail += &format!(" Also: {}.", out.problems[1..].join(", "));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn ca(name: &str) -> (rcgen::Certificate, rcgen::KeyPair) {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        (p.self_signed(&k).unwrap(), k)
    }

    #[test]
    fn verdicts_for_private_chains() {
        let now = SystemTime::now();
        // Signed by a private CA: untrusted root (the provider verified the signatures to get there).
        let (root, rk) = ca("Private Root");
        let lk = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut lp = rcgen::CertificateParams::new(vec!["a.test".into()]).unwrap();
        lp.distinguished_name.push(rcgen::DnType::CommonName, "a.test");
        let leaf = lp.signed_by(&lk, &root, &rk).unwrap();
        let r = check(&[leaf.der().to_vec(), root.der().to_vec()], "a.test", now);
        assert_eq!(r.verdict, "untrusted-root", "{r:?}");
        // Wrong name too: still untrusted-root first, name-mismatch listed.
        let r = check(&[leaf.der().to_vec()], "b.test", now);
        assert_eq!(r.problems, vec!["untrusted-root", "name-mismatch"]);
        // Self-signed.
        let sk = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut sp = rcgen::CertificateParams::new(vec!["self.test".into()]).unwrap();
        sp.distinguished_name.push(rcgen::DnType::CommonName, "self.test");
        let ss = sp.self_signed(&sk).unwrap();
        assert_eq!(check(&[ss.der().to_vec()], "self.test", now).verdict, "self-signed");
        assert!(check(&[], "x.test", now).headline.contains("No certificate"));
        // Far in the future, a private chain is still reported by issuer first, expiry second.
        let later = now + Duration::from_secs(40 * 365 * 86400);
        let r = check(&[leaf.der().to_vec(), root.der().to_vec()], "a.test", later);
        assert_eq!(r.verdict, "untrusted-root", "{r:?}");
    }

    /// A leaf for `names` signed by (`issuer`, `ik`), with `edit` applied to its parameters.
    fn leaf_with(names: &[&str], issuer: &rcgen::Certificate, ik: &rcgen::KeyPair, edit: impl FnOnce(&mut rcgen::CertificateParams)) -> rcgen::Certificate {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
        p.distinguished_name.push(rcgen::DnType::CommonName, names.first().copied().unwrap_or("leaf"));
        edit(&mut p);
        p.signed_by(&k, issuer, ik).unwrap()
    }

    /// An intermediate CA signed by (`issuer`, `ik`).
    fn intermediate(name: &str, issuer: &rcgen::Certificate, ik: &rcgen::KeyPair, edit: impl FnOnce(&mut rcgen::CertificateParams)) -> (rcgen::Certificate, rcgen::KeyPair) {
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p.distinguished_name.push(rcgen::DnType::CommonName, name);
        edit(&mut p);
        (p.signed_by(&k, issuer, ik).unwrap(), k)
    }

    #[test]
    fn path_rules_with_a_trusted_private_root() {
        // PQD-0327..0338: webpki's path rules, with the private root as the trust anchor.
        let now = SystemTime::now();
        let (root, rk) = ca("Lab Root");
        let anchor_der = CertificateDer::from(root.der().to_vec());
        let anchors = [webpki::anchor_from_trusted_cert(&anchor_der).unwrap().to_owned()];
        let v = |chain: &[&rcgen::Certificate], host: &str, at: SystemTime| check_against(&chain.iter().map(|c| c.der().to_vec()).collect::<Vec<_>>(), host, at, &anchors, "lab".into());
        let (inter, ik) = intermediate("Lab Intermediate", &root, &rk, |_| {});
        let leaf = leaf_with(&["a.test"], &inter, &ik, |_| {});
        let ok = v(&[&leaf, &inter], "a.test", now);
        assert_eq!(ok.verdict, "trusted");
        // The root isn't served: its name and key come from the trust anchor.
        assert_eq!((ok.anchor.as_deref(), ok.anchor_key.as_deref()), (Some("Lab Root"), Some("ec-p256")));
        // A P-384 root is named as such.
        let k384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let mut p384 = rcgen::CertificateParams::new(vec![]).unwrap();
        p384.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        p384.distinguished_name.push(rcgen::DnType::CommonName, "Lab Root 384");
        let root384 = p384.self_signed(&k384).unwrap();
        let a384 = [webpki::anchor_from_trusted_cert(&CertificateDer::from(root384.der().to_vec())).unwrap().to_owned()];
        let leaf384 = leaf_with(&["b.test"], &root384, &k384, |_| {});
        let t384 = check_against(&[leaf384.der().to_vec()], "b.test", now, &a384, "lab".into());
        assert_eq!((t384.verdict.as_str(), t384.anchor_key.as_deref()), ("trusted", Some("ec-p384")));
        // Not trusted: no anchor, so no anchor key.
        assert_eq!(check_against(&[leaf.der().to_vec()], "a.test", now, &a384, "lab".into()).anchor_key, None);
        // 0328: unordered, with an unrelated extra certificate in between.
        let (other, _) = ca("Unrelated");
        assert_eq!(v(&[&leaf, &other, &inter], "a.test", now).verdict, "trusted");
        // 0327: a cross-signed copy of the intermediate from an untrusted root first; the other path wins.
        let (root2, rk2) = ca("Other Root");
        let (cross, _) = intermediate("Lab Intermediate", &root2, &rk2, |_| {});
        let _ = cross;
        assert_eq!(v(&[&leaf, &cross, &inter], "a.test", now).verdict, "trusted");
        // 0329 / 0332: the SAN decides, not the CN; another name is a mismatch.
        let san = leaf_with(&["a.test"], &inter, &ik, |p| {
            p.distinguished_name = rcgen::DistinguishedName::new();
            p.distinguished_name.push(rcgen::DnType::CommonName, "something-else");
        });
        assert_eq!(v(&[&san, &inter], "a.test", now).verdict, "trusted");
        assert_eq!(v(&[&san, &inter], "something-else", now).verdict, "name-mismatch");
        // 0330 / 0331: expired, and not valid yet (the clock is the caller's: here, explicit).
        let past = leaf_with(&["a.test"], &inter, &ik, |p| {
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = rcgen::date_time_ymd(2021, 1, 1);
        });
        assert_eq!(v(&[&past, &inter], "a.test", now).verdict, "expired");
        let future = leaf_with(&["a.test"], &inter, &ik, |p| {
            p.not_before = rcgen::date_time_ymd(2090, 1, 1);
            p.not_after = rcgen::date_time_ymd(2091, 1, 1);
        });
        assert_eq!(v(&[&future, &inter], "a.test", now).verdict, "not-yet-valid");
        // 0335: clientAuth only.
        let client = leaf_with(&["a.test"], &inter, &ik, |p| p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth]);
        let r = v(&[&client, &inter], "a.test", now);
        assert_eq!(r.verdict, "wrong-usage", "{r:?}");
        // 0337: a CA:false certificate used as an intermediate.
        let (not_ca, nk) = intermediate("Not A CA", &root, &rk, |p| p.is_ca = rcgen::IsCa::ExplicitNoCa);
        let under = leaf_with(&["a.test"], &not_ca, &nk, |_| {});
        assert_eq!(v(&[&under, &not_ca], "a.test", now).verdict, "invalid-chain");
        // 0336: a name constraint the leaf breaks.
        let (nc, nck) = intermediate("Constrained", &root, &rk, |p| {
            p.name_constraints = Some(rcgen::NameConstraints { permitted_subtrees: vec![rcgen::GeneralSubtree::DnsName("good.test".into())], excluded_subtrees: vec![] })
        });
        let evil = leaf_with(&["evil.test"], &nc, &nck, |_| {});
        assert_eq!(v(&[&evil, &nc], "evil.test", now).verdict, "invalid-chain");
        let good = leaf_with(&["www.good.test"], &nc, &nck, |_| {});
        assert_eq!(v(&[&good, &nc], "www.good.test", now).verdict, "trusted");
        // 0338: a path-length limit of 0 with another CA under it.
        let (p0, p0k) = intermediate("PathLen0", &root, &rk, |p| p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0)));
        let (deeper, dk) = intermediate("Too Deep", &p0, &p0k, |_| {});
        let deep_leaf = leaf_with(&["a.test"], &deeper, &dk, |_| {});
        assert_eq!(v(&[&deep_leaf, &deeper, &p0], "a.test", now).verdict, "invalid-chain");
        // A certificate signed by nobody we trust stays untrusted-root.
        let stray = leaf_with(&["a.test"], &other, &rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap(), |_| {});
        assert_eq!(v(&[&stray], "a.test", now).verdict, "untrusted-root");
    }

    #[test]
    fn provider_verifies_real_signatures() {
        // RSA isn't in rcgen without aws-lc here; ECDSA P-256/P-384 and Ed25519 are.
        for alg in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ECDSA_P384_SHA384, &rcgen::PKCS_ED25519] {
            let (root, rk) = {
                let k = rcgen::KeyPair::generate_for(alg).unwrap();
                let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
                p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                p.distinguished_name.push(rcgen::DnType::CommonName, "R");
                (p.self_signed(&k).unwrap(), k)
            };
            let lk = rcgen::KeyPair::generate_for(alg).unwrap();
            let leaf = rcgen::CertificateParams::new(vec!["a.test".into()]).unwrap().signed_by(&lk, &root, &rk).unwrap();
            // Use the private root as the only trust anchor: the chain verifies → signatures OK.
            let anchor = webpki::anchor_from_trusted_cert(root.der()).unwrap().to_owned();
            let ee = webpki::EndEntityCert::try_from(leaf.der()).unwrap();
            let t = UnixTime::since_unix_epoch(SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap());
            ee.verify_for_usage(ALGORITHMS, &[anchor], &[], t, webpki::KeyUsage::server_auth(), None, None).unwrap();
            // A different root's key doesn't verify it.
            let (other, _) = ca("R");
            let bad = webpki::anchor_from_trusted_cert(other.der()).unwrap().to_owned();
            assert!(ee.verify_for_usage(ALGORITHMS, &[bad], &[], t, webpki::KeyUsage::server_auth(), None, None).is_err());
        }
    }
}
