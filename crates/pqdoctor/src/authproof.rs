//! `--prove-auth`: post-quantum authentication proved, not just read.
//!
//! The certificate probe reads the chain a server sends to a hello that offers ML-DSA. That says
//! "AUTH: ML-DSA-65" was *sent*. This completes a TLS 1.3 handshake with rustls + aws-lc-rs that
//! offers only ML-DSA signature schemes, and records two checks apart:
//! - the chain, verified by webpki to a trust anchor: yours (`--anchor FILE`, a private CA) or
//!   Mozilla's roots;
//! - CertificateVerify: the server's ML-DSA signature over the handshake transcript, verified with
//!   the leaf's key. That's the proof the server holds the private key, for this connection.
//!
//! A chain that doesn't verify doesn't stop the handshake (so CertificateVerify is still checked);
//! a CertificateVerify that doesn't verify does (rustls aborts, and that's recorded). No
//! application data is sent.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthOutcome {
    /// ML-DSA CertificateVerify verified, and the chain verified to the anchor.
    Proved,
    /// ML-DSA CertificateVerify verified; the chain didn't verify to the anchor (or no anchor fits).
    SignatureOnly,
    /// The server has no ML-DSA certificate for this name (no common signature scheme).
    NoMldsa,
    /// The CertificateVerify signature failed: the server doesn't hold the key, or a broken stack.
    SignatureInvalid,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthProof {
    pub outcome: AuthOutcome,
    /// The CertificateVerify scheme the server signed with.
    pub scheme: Option<String>,
    pub signature_verified: bool,
    /// None: the chain wasn't reached (the handshake failed first).
    pub chain_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_error: Option<String>,
    /// What the chain was checked against: "your anchors (FILE)" or Mozilla's roots.
    pub anchors: String,
    pub certificates: usize,
    pub leaf_key: Option<String>,
    pub group: Option<String>,
    pub stack: String,
    pub note: String,
    pub ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn note(o: AuthOutcome, scheme: Option<&str>, anchors: &str, chain_error: Option<&str>) -> String {
    let s = scheme.unwrap_or("ML-DSA");
    match o {
        AuthOutcome::Proved => format!("proved: the server signed this handshake with {s} and its chain verifies to {anchors}"),
        AuthOutcome::SignatureOnly => format!(
            "the server signed this handshake with {s} (verified), but its chain doesn't verify to {anchors}{}: give your private root with --anchor",
            chain_error.map(|e| format!(" ({e})")).unwrap_or_default()
        ),
        AuthOutcome::NoMldsa => "the server has no ML-DSA certificate for this name: a handshake offering only ML-DSA found no common signature scheme".into(),
        AuthOutcome::SignatureInvalid => format!("the {s} CertificateVerify signature didn't verify: the server doesn't prove it holds the key"),
        AuthOutcome::Failed => "the authentication proof didn't complete".into(),
    }
}

/// The certificates in a PEM file (`--anchor`), as DER. Anything else in the file is ignored.
pub fn pem_certs(text: &str) -> Vec<Vec<u8>> {
    let mut out = vec![];
    let mut body: Option<String> = None;
    for line in text.lines().map(str::trim) {
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(der) = body.take().and_then(|b| b64(&b)) {
                out.push(der);
            }
        } else if let Some(b) = body.as_mut() {
            b.push_str(line);
        }
    }
    out
}

fn b64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let s = s.trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - 6 * i);
        }
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        match chunk.len() {
            4 => out.extend_from_slice(&bytes),
            3 => out.extend_from_slice(&bytes[..2]),
            2 => out.push(bytes[0]),
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(feature = "handshake")]
pub use imp::prove;

#[cfg(feature = "handshake")]
mod imp {
    use super::{note, AuthOutcome, AuthProof};
    use crate::confirm::STACK;
    use crate::{connect_to, group_name, no_http_alpn, Endpoint, Starttls, READ_TIMEOUT};
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::client::WebPkiServerVerifier;
    use rustls::crypto::{aws_lc_rs, CryptoProvider};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;

    pub const MLDSA: [SignatureScheme; 3] = [SignatureScheme::ML_DSA_65, SignatureScheme::ML_DSA_87, SignatureScheme::ML_DSA_44];

    #[derive(Debug)]
    struct Prove {
        webpki: Arc<WebPkiServerVerifier>,
        p: Arc<CryptoProvider>,
        chain: Mutex<Option<Result<(), String>>>,
        cv: Mutex<Option<(SignatureScheme, bool)>>,
        leaf: Mutex<(Option<Vec<u8>>, usize)>,
    }

    impl ServerCertVerifier for Prove {
        fn verify_server_cert(&self, end: &CertificateDer<'_>, inter: &[CertificateDer<'_>], name: &ServerName<'_>, ocsp: &[u8], now: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
            *self.leaf.lock().unwrap() = (Some(end.to_vec()), inter.len() + 1);
            let r = self.webpki.verify_server_cert(end, inter, name, ocsp, now).map(|_| ()).map_err(|e| e.to_string());
            *self.chain.lock().unwrap() = Some(r);
            // Recorded, not enforced: CertificateVerify is checked either way.
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(m, c, d, &self.p.signature_verification_algorithms)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
            let r = rustls::crypto::verify_tls13_signature(m, c, d, &self.p.signature_verification_algorithms);
            *self.cv.lock().unwrap() = Some((d.scheme, r.is_ok()));
            r
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            MLDSA.to_vec()
        }
    }

    fn scheme_name(s: SignatureScheme) -> String {
        match s {
            SignatureScheme::ML_DSA_44 => "ML-DSA-44".into(),
            SignatureScheme::ML_DSA_65 => "ML-DSA-65".into(),
            SignatureScheme::ML_DSA_87 => "ML-DSA-87".into(),
            other => format!("{other:?}"),
        }
    }

    /// `anchors`: DER roots (empty: Mozilla's), with a label for the report.
    pub fn prove(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>, anchors: &[Vec<u8>], label: &str) -> AuthProof {
        let t = Instant::now();
        let mut out = AuthProof { outcome: AuthOutcome::Failed, scheme: None, signature_verified: false, chain_verified: None, chain_error: None, anchors: label.into(), certificates: 0, leaf_key: None, group: None, stack: STACK.into(), note: String::new(), ms: 0, error: None };
        let finish = |mut o: AuthProof| {
            o.note = note(o.outcome, o.scheme.as_deref(), &o.anchors, o.chain_error.as_deref());
            o.ms = t.elapsed().as_millis() as u64;
            o
        };
        let groups = vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
        let provider = Arc::new(CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() });
        let mut roots = RootCertStore::empty();
        if anchors.is_empty() {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        } else {
            for a in anchors {
                if let Err(e) = roots.add(CertificateDer::from(a.clone())) {
                    out.error = Some(format!("an anchor isn't a usable root: {e}"));
                    return finish(out);
                }
            }
        }
        let webpki = match WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build() {
            Ok(v) => v,
            Err(e) => {
                out.error = Some(e.to_string());
                return finish(out);
            }
        };
        let verifier = Arc::new(Prove { webpki, p: provider.clone(), chain: Mutex::new(None), cv: Mutex::new(None), leaf: Mutex::new((None, 0)) });
        let mut config = match rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]) {
            Ok(b) => b.dangerous().with_custom_certificate_verifier(verifier.clone()).with_no_client_auth(),
            Err(e) => {
                out.error = Some(e.to_string());
                return finish(out);
            }
        };
        if !no_http_alpn(ep, starttls) {
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        let name = match sni {
            Some(h) => ServerName::try_from(h.clone()).map_err(|e| e.to_string()),
            None => Ok(ServerName::IpAddress(ep.addr.ip().into())),
        };
        let result = name.and_then(|n| rustls::ClientConnection::new(Arc::new(config), n).map_err(|e| e.to_string())).and_then(|mut conn| {
            let (mut sock, _) = connect_to(ep, starttls)?;
            let _ = sock.set_read_timeout(Some(READ_TIMEOUT));
            let _ = sock.set_write_timeout(Some(READ_TIMEOUT));
            let deadline = Instant::now() + READ_TIMEOUT * 2;
            while conn.is_handshaking() {
                if Instant::now() > deadline {
                    return Err("the handshake didn't finish in time".to_string());
                }
                match conn.complete_io(&mut sock) {
                    Ok((0, 0)) if conn.is_handshaking() => return Err("the server closed the connection during the handshake".into()),
                    Ok(_) => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            let g = conn.negotiated_key_exchange_group().map(|g| group_name(u16::from(g.name())));
            conn.send_close_notify();
            let _ = conn.complete_io(&mut sock);
            let _ = sock.flush();
            Ok(g)
        });
        let cv = *verifier.cv.lock().unwrap();
        let chain = verifier.chain.lock().unwrap().clone();
        let (leaf, n) = verifier.leaf.lock().unwrap().clone();
        out.scheme = cv.map(|(s, _)| scheme_name(s));
        out.signature_verified = cv.is_some_and(|(_, ok)| ok);
        out.chain_verified = chain.as_ref().map(|r| r.is_ok());
        out.chain_error = chain.and_then(|r| r.err());
        out.certificates = n;
        out.leaf_key = leaf.as_deref().and_then(crate::auth::parse_cert).map(|c| c.key);
        match result {
            Ok(g) => {
                out.group = g;
                out.outcome = match (out.signature_verified, out.chain_verified) {
                    (true, Some(true)) => AuthOutcome::Proved,
                    (true, _) => AuthOutcome::SignatureOnly,
                    (false, _) => AuthOutcome::Failed,
                };
            }
            Err(e) => {
                out.outcome = if cv.is_some_and(|(_, ok)| !ok) {
                    AuthOutcome::SignatureInvalid
                } else if cv.is_none() && (e.contains("HandshakeFailure") || e.contains("handshake_failure") || e.contains("PeerIncompatible") || e.contains("NoSignatureSchemesInCommon") || e.contains("Alert")) {
                    AuthOutcome::NoMldsa
                } else {
                    AuthOutcome::Failed
                };
                out.error = Some(e);
            }
        }
        finish(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_notes_say_what_was_proved() {
        assert!(note(AuthOutcome::Proved, Some("ML-DSA-65"), "your anchors (ca.pem)", None).starts_with("proved"));
        let n = note(AuthOutcome::SignatureOnly, Some("ML-DSA-65"), "Mozilla's roots", Some("UnknownIssuer"));
        assert!(n.contains("--anchor") && n.contains("UnknownIssuer"));
        assert!(note(AuthOutcome::SignatureInvalid, Some("ML-DSA-44"), "x", None).contains("doesn't prove"));
    }

    #[test]
    fn reads_the_certificates_in_a_pem_file() {
        let pem = "junk\n-----BEGIN CERTIFICATE-----\nAAEC\nAw==\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\nTWFu\n-----END CERTIFICATE-----\n";
        assert_eq!(pem_certs(pem), vec![vec![0, 1, 2, 3], b"Man".to_vec()]);
        assert!(pem_certs("no certificates").is_empty());
    }
}
