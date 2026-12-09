//! Would this server's certificate chain still fit with ML-DSA?
//!
//! Post-quantum signatures are big: an ML-DSA-44 public key is 1,312 bytes and a signature 2,420
//! (ECDSA P-256: 91-byte key structure, ~72-byte signature). Every certificate in the chain carries
//! one key and one signature, and the CertificateVerify one more signature — so a chain that is
//! 3 KB today can be 15 KB+ with ML-DSA, and the server's first flight stops fitting where it
//! matters:
//!
//! - **TCP:** a server sends at most its initial congestion window before it needs an ACK — 10
//!   segments on Linux (RFC 6928), about 14.6 KB. A bigger first flight costs a round trip.
//! - **QUIC:** before the client's address is validated a server may send only 3× what it received
//!   (RFC 9000 §8.1) — 3,600 bytes for a 1,200-byte Initial. A bigger flight costs a round trip.
//!
//! The projection takes the real chain (sizes, key types, signature algorithms) and swaps each
//! classical key and signature for ML-DSA's, for three scenarios: only the leaf key (CA signatures
//! stay classical), the whole chain on ML-DSA-44, and the whole chain on ML-DSA-65. Sizes are
//! FIPS 204 Table 2; classical sizes are the DER of each key structure and signature.

use crate::auth::CertInfo;
use serde::{Deserialize, Serialize};

pub const TCP_INITIAL_WINDOW: usize = 10 * 1460;
pub const QUIC_AMPLIFICATION: usize = 3 * 1200;

/// (SubjectPublicKeyInfo bytes, signature bytes made with this key) — FIPS 204 for ML-DSA; for
/// classical keys the DER sizes of a typical SPKI and signature.
fn sizes(key: &str) -> (usize, usize) {
    match key {
        "ec-p256" => (91, 72),
        "ec-p384" => (120, 104),
        "ec-p521" => (158, 139),
        "ed25519" => (44, 64),
        "ed448" => (69, 114),
        "ml-dsa-44" => (1312 + 22, 2420),
        "ml-dsa-65" => (1952 + 22, 3309),
        "ml-dsa-87" => (2592 + 22, 4627),
        k if k.starts_with("rsa-") => {
            let bits: usize = k[4..].parse().unwrap_or(2048);
            let n = bits / 8;
            (n + 38, n)
        }
        _ => (91, 72),
    }
}

/// Signature bytes inside a certificate, from the issuer's key when we have it (the next
/// certificate up), else from the signature algorithm's name.
fn cert_sig(chain: &[CertInfo], i: usize) -> usize {
    match chain.get(i + 1) {
        Some(issuer) => sizes(&issuer.key).1,
        None => match chain[i].signature.as_str() {
            "ecdsa-sha256" => 72,
            "ecdsa-sha384" => 104,
            "ecdsa-sha512" => 139,
            "ed25519" => 64,
            "rsa-sha384" | "rsa-sha512" => 512,
            s if s.starts_with("ml-dsa") => sizes(s).1,
            _ => 256,
        },
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Fit {
    /// Fits QUIC's 3× limit (and so TCP's window).
    Fits,
    /// Fits TCP's initial window, not QUIC's 3× limit: an extra round trip over HTTP/3.
    QuicExtraRtt,
    /// Over TCP's initial window too: an extra round trip everywhere.
    TcpExtraRtt,
}

pub fn fit(flight: usize) -> Fit {
    if flight <= QUIC_AMPLIFICATION {
        Fit::Fits
    } else if flight <= TCP_INITIAL_WINDOW {
        Fit::QuicExtraRtt
    } else {
        Fit::TcpExtraRtt
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Scenario {
    pub name: String,
    pub chain_bytes: usize,
    pub flight_bytes: usize,
    pub fit: Fit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ChainSize {
    pub certs: usize,
    pub today: Scenario,
    pub scenarios: Vec<Scenario>,
    /// What would shrink it, specific to this chain.
    pub advice: Vec<String>,
}

/// The server's first flight around a Certificate message: ServerHello (~122 with an X25519
/// share), EncryptedExtensions (~30), Certificate (+4 header), CertificateVerify (sig + 8),
/// Finished (36), plus record framing (5 + 17 per ≤16 KB record).
pub fn flight(chain_bytes: usize, cv_sig: usize) -> usize {
    let inner = 30 + (chain_bytes + 4) + (cv_sig + 8) + 36;
    let records = inner.div_ceil(16384).max(1);
    122 + 5 + inner + records * 22
}

/// The projection for a chain read by the certificate probe. `chain_bytes` is the Certificate
/// message's size as sent (it includes per-entry overhead and extensions such as SCTs/OCSP).
pub fn project(chain: &[CertInfo], chain_bytes: usize) -> Option<ChainSize> {
    let leaf = chain.first()?;
    let today_cv = sizes(&leaf.key).1;
    let today = Scenario { name: "today".into(), chain_bytes, flight_bytes: flight(chain_bytes, today_cv), fit: fit(flight(chain_bytes, today_cv)) };

    // Each certificate's growth when its key becomes `k` and its issuer's signature `k`'s.
    let grow = |i: usize, key: Option<&str>, sig_by: Option<&str>| -> isize {
        let c = &chain[i];
        let mut d = 0isize;
        if let Some(k) = key {
            d += sizes(k).0 as isize - sizes(&c.key).0 as isize;
        }
        if let Some(s) = sig_by {
            d += sizes(s).1 as isize - cert_sig(chain, i) as isize;
        }
        d
    };
    let mut scenarios = Vec::new();
    // 1. Only the leaf key is ML-DSA-44; the CA keeps signing classically.
    let leaf_only = (chain_bytes as isize + grow(0, Some("ml-dsa-44"), None)).max(0) as usize;
    scenarios.push(("ML-DSA-44 leaf key, classical CA", leaf_only, sizes("ml-dsa-44").1));
    // 2–3. The whole chain (every key, every signature, including the root's signature on the top
    // intermediate) on ML-DSA.
    for k in ["ml-dsa-44", "ml-dsa-65"] {
        let total: isize = (0..chain.len()).map(|i| grow(i, Some(k), Some(k))).sum();
        scenarios.push((if k == "ml-dsa-44" { "whole chain on ML-DSA-44" } else { "whole chain on ML-DSA-65" }, (chain_bytes as isize + total).max(0) as usize, sizes(k).1));
    }
    let scenarios: Vec<Scenario> = scenarios.into_iter().map(|(n, cb, cv)| Scenario { name: n.into(), chain_bytes: cb, flight_bytes: flight(cb, cv), fit: fit(flight(cb, cv)) }).collect();

    let mut advice = Vec::new();
    if chain.len() >= 2 {
        let top = chain.last().unwrap();
        if top.subject.is_some() && top.subject == top.issuer {
            advice.push(format!("It sends its root certificate ({} bytes). Clients already have roots — drop it from the chain file; with ML-DSA that alone saves ~{} bytes.", top.bytes, sizes("ml-dsa-44").0 + sizes("ml-dsa-44").1));
        }
    }
    if chain.len() >= 4 {
        advice.push(format!("{} certificates: a cross-signed path or an extra intermediate. Each ML-DSA certificate adds ~3.8 KB — serve the shortest path your clients accept.", chain.len()));
    }
    let full = &scenarios[1];
    if full.fit == Fit::TcpExtraRtt {
        advice.push("Even ML-DSA-44 throughout won't fit TCP's initial window: plan for an ML-DSA leaf under a classical CA first (scenario 1), and watch Merkle Tree Certificates and trust-anchor negotiation (IETF drafts), which take most of the chain off the wire.".into());
    }
    if today.chain_bytes > 6000 {
        advice.push(format!("It's already {} bytes today — big for a classical chain (OCSP stapling, SCTs, or RSA-4096 keys). Trim that first.", today.chain_bytes));
    }
    // RFC 8879 compression: keys and signatures are random bytes and don't shrink; the rest (names,
    // extensions, SCTs, policies) does. Estimate: that rest compresses to about half (an assumption,
    // stated as one). Near the TCP line it decides the fit (audit 2026-11-22, #12).
    let compressible: usize = (0..chain.len()).map(|i| chain[i].bytes.saturating_sub(sizes(&chain[i].key).0 + cert_sig(chain, i))).sum();
    let saved = compressible / 2;
    let full44 = &scenarios[1];
    let squeezed = full44.flight_bytes.saturating_sub(saved);
    if full44.fit == Fit::TcpExtraRtt && squeezed <= TCP_INITIAL_WINDOW {
        advice.push(format!("With certificate compression (RFC 8879), if both sides support it, the whole-chain ML-DSA-44 flight would likely fit TCP's initial window: the names and extensions ({compressible} bytes) shrink, an estimated {saved} bytes saved ({} → about {squeezed} bytes, assuming they compress by half). Keys and signatures don't compress.", full44.flight_bytes));
    } else {
        advice.push(format!("Certificate compression (RFC 8879) helps only the names and extensions ({compressible} bytes here, an estimated {saved} saved if they compress by half): ML-DSA keys and signatures are random-looking bytes."));
    }
    Some(ChainSize { certs: chain.len(), today, scenarios, advice })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(subject: &str, issuer: &str, key: &str, sig: &str, bytes: usize) -> CertInfo {
        CertInfo { subject: Some(subject.into()), issuer: Some(issuer.into()), key: key.into(), signature: sig.into(), bytes, post_quantum: false, not_before: None, not_after: None }
    }

    #[test]
    fn a_typical_ecdsa_chain_grows_past_the_quic_limit() {
        // Let's Encrypt-style: ECDSA P-256 leaf under an ECDSA P-384 intermediate.
        let chain = vec![cert("example.com", "E5", "ec-p256", "ecdsa-sha384", 1290), cert("E5", "ISRG Root X2", "ec-p384", "ecdsa-sha384", 1030)];
        let s = project(&chain, 2340).unwrap();
        assert_eq!(s.today.fit, Fit::Fits, "{} bytes", s.today.flight_bytes);
        let leaf_only = &s.scenarios[0];
        assert_eq!(leaf_only.chain_bytes, 2340 + 1334 - 91);
        let full = &s.scenarios[1];
        // Leaf: key +1243, issuer sig 104→2420; intermediate: key +1214, root sig 104→2420.
        assert_eq!(full.chain_bytes, 2340 + (1334 - 91) + (2420 - 104) + (1334 - 120) + (2420 - 104));
        assert_eq!(full.fit, Fit::QuicExtraRtt);
        assert!(s.scenarios[2].chain_bytes > full.chain_bytes);
    }

    #[test]
    fn a_long_rsa_chain_with_its_root_needs_a_tcp_round_trip() {
        let chain = vec![
            cert("shop.example", "Inter A", "rsa-2048", "rsa-sha256", 1800),
            cert("Inter A", "Inter B", "rsa-2048", "rsa-sha256", 1500),
            cert("Inter B", "Root", "rsa-4096", "rsa-sha256", 1700),
            cert("Root", "Root", "rsa-4096", "rsa-sha384", 1400),
        ];
        let s = project(&chain, 6450).unwrap();
        assert_eq!(s.scenarios[1].fit, Fit::TcpExtraRtt);
        assert!(s.advice.iter().any(|a| a.contains("sends its root")));
        assert!(s.advice.iter().any(|a| a.contains("4 certificates")));
        assert!(s.advice.iter().any(|a| a.contains("won't fit TCP")));
        assert!(s.advice.iter().any(|a| a.contains("6450 bytes")));
    }

    /// Audit 2026-11-22, #12: near the TCP line, compression of the names and extensions decides it.
    #[test]
    fn compression_can_make_it_fit() {
        let mut seen = false;
        for b in (1500..9000).step_by(25) {
            let chain = vec![cert("leaf", "ca", "ec-p256", "ecdsa-sha256", b), cert("ca", "root", "ec-p256", "ecdsa-sha256", b)];
            let s = project(&chain, 4 + 2 * (3 + b + 2)).unwrap();
            let full = &s.scenarios[1];
            if full.fit == Fit::TcpExtraRtt {
                seen = true;
                let fits = s.advice.iter().any(|a| a.contains("would likely fit"));
                let compressible = 2 * (b - 91 - 72);
                assert_eq!(fits, full.flight_bytes - compressible / 2 <= TCP_INITIAL_WINDOW, "{b}: {:?}", s.advice);
                if fits {
                    return;
                }
            }
        }
        panic!("no chain near the line (seen over: {seen})");
    }

    #[test]
    fn flight_and_fit_boundaries() {
        assert_eq!(fit(QUIC_AMPLIFICATION), Fit::Fits);
        assert_eq!(fit(QUIC_AMPLIFICATION + 1), Fit::QuicExtraRtt);
        assert_eq!(fit(TCP_INITIAL_WINDOW + 1), Fit::TcpExtraRtt);
        // Two records once the handshake passes 16 KB.
        assert_eq!(flight(20000, 2420) - flight(10000, 2420), 10000 + 22);
        assert!(project(&[], 0).is_none());
    }

    #[test]
    fn rsa_and_ml_dsa_key_sizes() {
        assert_eq!(sizes("rsa-2048"), (294, 256));
        assert_eq!(sizes("ml-dsa-44").1, 2420);
        assert_eq!(sizes("ml-dsa-65"), (1974, 3309));
    }
}
