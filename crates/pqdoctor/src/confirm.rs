//! Independent confirmation (0.6.2, accuracy plan item 4): one complete TLS 1.3 handshake with a
//! different TLS stack (rustls + aws-lc-rs) to the same address, name, STARTTLS and ALPN as the
//! probes. pqdoctor's probes stop at the ServerHello; this one finishes the handshake, so a group
//! the probes saw is one a real client gets keys from.
//!
//! It offers X25519MLKEM768, X25519 and P-256, with key shares for X25519MLKEM768 and X25519 (rustls
//! sends the classical part's share alongside a hybrid), like current browsers. The certificate is
//! not judged here (that's the certificate check's job); the handshake signature still is. No
//! application data is sent: the connection is closed with close_notify after the handshake.
//!
//! Its answer never changes the verdict. Agreement or disagreement goes into `evidence`, and a
//! disagreement is shown as a warning with both observations.

use crate::evidence::{Confirmation, Failure};
use crate::{connect_to, group_name, is_pq, no_http_alpn, Endpoint, Starttls, READ_TIMEOUT};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, HandshakeKind, SignatureScheme};
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Accepts any certificate; checks the handshake signature with it and keeps its scheme.
#[derive(Debug)]
pub(crate) struct Observe {
    p: Arc<CryptoProvider>,
    scheme: Mutex<Option<SignatureScheme>>,
}

impl Observe {
    pub(crate) fn new(p: Arc<CryptoProvider>) -> Observe {
        Observe { p, scheme: Mutex::new(None) }
    }
}

impl ServerCertVerifier for Observe {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.p.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        *self.scheme.lock().unwrap() = Some(d.scheme);
        rustls::crypto::verify_tls13_signature(m, c, d, &self.p.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.p.signature_verification_algorithms.supported_schemes()
    }
}

/// Checked against Cargo.lock by `the_stack_names_the_locked_versions` (tests below).
pub const STACK: &str = "rustls 0.23.45 + aws-lc-rs 1.18";

/// Where this ClientHello differs from the probes' (`hello` in lib.rs).
pub const DIFFERS: [&str; 4] = [
    "key shares for X25519MLKEM768 and X25519 together (each probe sends one or the other)",
    "TLS 1.3 only (the probes also list TLS 1.2)",
    "rustls's own cipher suites and signature schemes (the probes also list ML-DSA)",
    "rustls's own extensions and their order; a full handshake (the probes stop at the ServerHello)",
];

fn failure_of(e: &rustls::Error) -> Failure {
    use rustls::Error as E;
    match e {
        E::AlertReceived(_) | E::PeerIncompatible(_) | E::NoApplicationProtocol => Failure::Negotiation,
        E::InvalidCertificate(_) | E::PeerMisbehaved(rustls::PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme) => Failure::Authentication,
        _ => Failure::Other,
    }
}

fn failure_of_io(e: &std::io::Error) -> Failure {
    use std::io::ErrorKind as K;
    if let Some(t) = e.get_ref().and_then(|x| x.downcast_ref::<rustls::Error>()) {
        return failure_of(t);
    }
    match e.kind() {
        K::TimedOut | K::WouldBlock => Failure::Timeout,
        K::ConnectionReset | K::ConnectionAborted | K::ConnectionRefused | K::UnexpectedEof | K::BrokenPipe => Failure::Network,
        _ => Failure::Other,
    }
}

/// One full handshake to `ep`. `sni`: the name the probes sent (None for an IP address).
pub fn confirm(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>) -> Confirmation {
    let t = Instant::now();
    let groups = vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    let mut c = Confirmation {
        stack: STACK.into(),
        addr: ep.addr.to_string(),
        sni: sni.clone(),
        differs: DIFFERS.to_vec(),
        offered: groups.iter().map(|g| group_name(u16::from(g.name()))).collect(),
        ..Default::default()
    };
    let provider = Arc::new(CryptoProvider { kx_groups: groups, ..aws_lc_rs::default_provider() });
    let verifier = Arc::new(Observe { p: provider.clone(), scheme: Mutex::new(None) });
    let config = rustls::ClientConfig::builder_with_provider(provider.clone()).with_protocol_versions(&[&rustls::version::TLS13]);
    let mut config = match config {
        Ok(b) => b.dangerous().with_custom_certificate_verifier(verifier.clone()).with_no_client_auth(),
        Err(e) => return fail(c, t, e.to_string(), Failure::Other),
    };
    if !no_http_alpn(ep, starttls) {
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    }
    // No SNI for an IP address, as the probes.
    let name = match sni {
        Some(h) => ServerName::try_from(h.clone()),
        None => Ok(ServerName::IpAddress(ep.addr.ip().into())),
    };
    let name = match name {
        Ok(n) => n,
        Err(e) => return fail(c, t, e.to_string(), Failure::Other),
    };
    let mut conn = match rustls::ClientConnection::new(Arc::new(config), name) {
        Ok(x) => x,
        Err(e) => return fail(c, t, e.to_string(), Failure::Other),
    };
    let mut sock = match connect_to(ep, starttls) {
        Ok((s, _)) => s,
        Err(e) => return fail(c, t, e, Failure::Network),
    };
    let _ = sock.set_read_timeout(Some(READ_TIMEOUT));
    let _ = sock.set_write_timeout(Some(READ_TIMEOUT));
    let deadline = Instant::now() + READ_TIMEOUT * 2;
    while conn.is_handshaking() {
        if Instant::now() > deadline {
            return fail(c, t, "the handshake didn't finish in time".into(), Failure::Timeout);
        }
        match conn.complete_io(&mut sock) {
            Ok((0, 0)) if conn.is_handshaking() => return fail(c, t, "the server closed the connection during the handshake".into(), Failure::Network),
            Ok(_) => {}
            Err(e) => {
                let f = failure_of_io(&e);
                return fail(c, t, e.to_string(), f);
            }
        }
    }
    c.completed = true;
    c.group = conn.negotiated_key_exchange_group().map(|g| group_name(u16::from(g.name())));
    c.pq = conn.negotiated_key_exchange_group().is_some_and(|g| is_pq(u16::from(g.name())));
    c.retry = conn.handshake_kind() == Some(HandshakeKind::FullWithHelloRetryRequest);
    c.suite = conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite()));
    c.signature = verifier.scheme.lock().unwrap().map(|s| format!("{s:?}"));
    c.alpn = conn.alpn_protocol().map(|a| String::from_utf8_lossy(a).into_owned());
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    let _ = sock.flush();
    c.ms = t.elapsed().as_millis() as u64;
    c
}

fn fail(mut c: Confirmation, t: Instant, e: String, f: Failure) -> Confirmation {
    c.error = Some(e);
    c.failure = Some(f);
    c.ms = t.elapsed().as_millis() as u64;
    c
}

#[cfg(test)]
mod tests {
    /// `STACK` names the versions Cargo.lock really builds, so a dependency update can't leave
    /// reports naming the wrong library.
    #[test]
    fn the_stack_names_the_locked_versions() {
        let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock")).unwrap().replace("\r\n", "\n");
        let version = |name: &str| {
            let at = lock.find(&format!("name = \"{name}\"\nversion = \"")).unwrap_or_else(|| panic!("{name} in Cargo.lock"));
            lock[at..].lines().nth(1).unwrap().trim_start_matches("version = \"").trim_end_matches('"').to_string()
        };
        let awslc = version("aws-lc-rs");
        let awslc_minor = awslc.rsplit_once('.').unwrap().0.to_string();
        assert_eq!(super::STACK, format!("rustls {} + aws-lc-rs {awslc_minor}", version("rustls")));
    }
}
