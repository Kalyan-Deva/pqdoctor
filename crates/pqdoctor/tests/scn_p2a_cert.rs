//! Scenario tests, P2/P3 engine batch A (lab/scenarios/results/p2-engine-a.csv): certificate
//! paths and signature-scheme labels (categories 13-15). Record-only pass.

use pqdoctor::auth::{oid_name, scheme_name, SLHDSA_SCHEMES};

struct Chain {
    root: Vec<u8>,
    inter: Vec<u8>,
    leaf: Vec<u8>,
}

/// A private EC root -> intermediate -> leaf for a.test (`extra` extensions on the leaf).
fn chain(extra: Vec<rcgen::CustomExtension>) -> Chain {
    let alg = &rcgen::PKCS_ECDSA_P256_SHA256;
    let rk = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut rp = rcgen::CertificateParams::new(vec![]).unwrap();
    rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    rp.distinguished_name.push(rcgen::DnType::CommonName, "scn p2a root");
    let root = rp.self_signed(&rk).unwrap();
    let ik = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut ip = rcgen::CertificateParams::new(vec![]).unwrap();
    ip.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ip.distinguished_name.push(rcgen::DnType::CommonName, "scn p2a intermediate");
    let inter = ip.signed_by(&ik, &root, &rk).unwrap();
    let lk = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut lp = rcgen::CertificateParams::new(vec!["a.test".into()]).unwrap();
    lp.distinguished_name.push(rcgen::DnType::CommonName, "a.test");
    lp.custom_extensions = extra;
    let leaf = lp.signed_by(&lk, &inter, &ik).unwrap();
    Chain { root: root.der().to_vec(), inter: inter.der().to_vec(), leaf: leaf.der().to_vec() }
}

fn trust(c: &Chain, sent: &[&[u8]]) -> pqdoctor::trust::TrustReport {
    let rd = pki_types::CertificateDer::from(c.root.clone());
    let anchor = webpki::anchor_from_trusted_cert(&rd).unwrap();
    let sent: Vec<Vec<u8>> = sent.iter().map(|d| d.to_vec()).collect();
    pqdoctor::trust::check_against(&sent, "a.test", std::time::SystemTime::now(), &[anchor], "scn".into())
}

/// PQD-0343: the intermediate sent twice (and the root too) still validates; duplicates don't
/// mask or replace the real path.
#[test]
fn duplicate_certificates_in_the_chain_still_validate() {
    let c = chain(vec![]);
    assert_eq!(trust(&c, &[&c.leaf, &c.inter]).verdict, "trusted");
    let t = trust(&c, &[&c.leaf, &c.inter, &c.inter, &c.root, &c.inter]);
    assert_eq!(t.verdict, "trusted", "{t:?}");
}

/// PQD-0340: the server leaves the intermediate out (no AIA fetching). The verdict is
/// untrusted-root; the detail names "a missing intermediate" as one of two possibilities, it
/// doesn't tell which (the leaf's issuer is absent from the chain: it could).
#[test]
fn a_missing_intermediate_is_named_as_a_possibility() {
    let c = chain(vec![]);
    let t = trust(&c, &[&c.leaf]);
    println!("PQD-0340: {} / {} / {} / {:?}", t.verdict, t.headline, t.detail, t.problems);
    assert_ne!(t.verdict, "trusted");
    let text = format!("{} {} {}", t.verdict, t.headline, t.detail).to_lowercase();
    assert!(text.contains("intermediate") || text.contains("incomplete") || text.contains("missing"), "{t:?}");
}

/// PQD-0342: an unknown (private-OID) critical extension on the leaf. RFC 5280 4.2: a client MUST
/// reject a certificate with a critical extension it doesn't recognise, so every client refuses
/// it. The report says "unverifiable / The certificate couldn't be parsed" (the leaf parses; webpki
/// refuses it at load), i.e. "can't tell" instead of "clients refuse this certificate".
#[test]
fn an_unknown_critical_extension_is_a_validation_failure() {
    let mut ext = rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 55555, 1], vec![0x05, 0x00]);
    ext.set_criticality(true);
    let c = chain(vec![ext]);
    let t = trust(&c, &[&c.leaf, &c.inter]);
    assert!(pqdoctor::auth::parse_cert(&c.leaf).is_some(), "the leaf itself parses");
    assert!(!["trusted", "unverifiable", "untrusted-root"].contains(&t.verdict.as_str()), "{t:?}");
    assert!(!t.headline.contains("couldn't be parsed"), "{t:?}");
}

/// PQD-0367/0368: every SLH-DSA scheme and OID has its own name, 's' and 'f' and SHA2 and SHAKE
/// are never merged, and the TLS codepoints and the NIST OIDs name the parameter sets in the same
/// order (sha2 128s, 128f, 192s, 192f, 256s, 256f, then shake).
#[test]
fn slhdsa_parameter_sets_are_named_exactly() {
    let order = ["sha2_128s", "sha2_128f", "sha2_192s", "sha2_192f", "sha2_256s", "sha2_256f", "shake_128s", "shake_128f", "shake_192s", "shake_192f", "shake_256s", "shake_256f"];
    for (i, (code, name)) in SLHDSA_SCHEMES.iter().enumerate() {
        assert_eq!(*code, 0x0911 + i as u16);
        assert_eq!(*name, format!("slhdsa_{}", order[i]));
        assert_eq!(scheme_name(*code), *name);
        assert_eq!(oid_name(&format!("2.16.840.1.101.3.4.3.{}", 20 + i)), format!("slh-dsa-{}", order[i].replace('_', "-")));
    }
    let mut names: Vec<String> = SLHDSA_SCHEMES.iter().map(|(c, _)| scheme_name(*c)).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 12);
}
