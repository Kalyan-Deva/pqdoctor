//! The independent confirmation handshake (src/confirm.rs) against real rustls servers on loopback:
//! it agrees with the probes when they're right, and when it disagrees the verdict stays, the
//! disagreement is shown, and the evidence says the cause is only likely.
#![cfg(feature = "handshake")]

use pqdoctor::evidence::{Certainty, Contradiction, Failure, Seen};
use pqdoctor::{Options, Reply, Verdict};
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

fn config(groups: Vec<&'static dyn SupportedKxGroup>) -> Arc<rustls::ServerConfig> {
    config_with(groups, None)
}

/// `config` with only these cipher suites.
fn config_with(groups: Vec<&'static dyn SupportedKxGroup>, suites: Option<Vec<rustls::SupportedCipherSuite>>) -> Arc<rustls::ServerConfig> {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap().self_signed(&key).unwrap();
    let base = aws_lc_rs::default_provider();
    let provider = CryptoProvider { kx_groups: groups, cipher_suites: suites.unwrap_or(base.cipher_suites.clone()), ..base };
    Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.der().clone()], rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()))
            .unwrap(),
    )
}

/// Serves one connection with `config` until the handshake ends or fails.
fn serve(config: Arc<rustls::ServerConfig>, mut s: TcpStream) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(mut conn) = rustls::ServerConnection::new(config) else { return };
    while conn.is_handshaking() {
        match conn.complete_io(&mut s) {
            Ok((0, 0)) | Err(_) => return,
            Ok(_) => {}
        }
    }
    let _ = conn.complete_io(&mut s);
}

/// A server that picks `pick(i)`'s configuration for connection `i`. Returns the address and a
/// counter of connections.
fn server(pick: impl Fn(usize) -> Arc<rustls::ServerConfig> + Send + 'static) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let n2 = n.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let i = n2.fetch_add(1, Ordering::SeqCst);
            let c = pick(i);
            std::thread::spawn(move || serve(c, s));
        }
    });
    (addr, n)
}

fn check(addr: SocketAddr) -> pqdoctor::Report {
    let opts = Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, confirm: true, ..Options::default() };
    pqdoctor::check_addr("localhost", addr.port(), addr, &opts).unwrap()
}

fn pq() -> Vec<&'static dyn SupportedKxGroup> {
    vec![aws_lc_rs::kx_group::X25519MLKEM768, aws_lc_rs::kx_group::X25519]
}

fn classical() -> Vec<&'static dyn SupportedKxGroup> {
    vec![aws_lc_rs::kx_group::X25519]
}

#[test]
fn a_pq_server_is_confirmed_by_a_full_handshake() {
    let c = config(pq());
    let (addr, _) = server(move |_| c.clone());
    let r = check(addr);
    assert!(matches!(r.verdict, Verdict::Pq), "{:?}", r.headline);
    let c = r.confirmation.as_ref().expect("ran");
    assert!(c.completed && c.pq && !c.retry, "{c:?}");
    assert_eq!(c.group.as_deref(), Some("X25519MLKEM768"));
    assert!(c.signature.is_some() && c.suite.is_some(), "{c:?}");
    // The same address the probes used, and the name they sent.
    assert_eq!((c.addr.as_str(), c.sni.as_deref()), (addr.to_string().as_str(), Some("localhost")));
    assert!(!c.differs.is_empty());
    assert_eq!((r.evidence.confirmation_agrees, r.evidence.capability, r.evidence.cause), (Some(true), Seen::Confirmed, Certainty::Confirmed), "{:?}", r.evidence);
    assert_eq!((r.evidence.contradiction, r.evidence.pq_established), (None, Some(true)));
}

#[test]
fn a_classical_server_agrees_with_not_pq() {
    let c = config(classical());
    let (addr, _) = server(move |_| c.clone());
    let r = check(addr);
    assert_eq!(r.verdict, Verdict::NotPq, "{:?}", r.headline);
    let c = r.confirmation.as_ref().unwrap();
    assert!(c.completed && !c.pq, "{c:?}");
    assert_eq!(r.evidence.confirmation_agrees, Some(true), "{:?}", r.evidence);
}

/// The probes' connection count to a server answered with `p`, without the confirmation.
fn probe_connections(p: Arc<rustls::ServerConfig>) -> usize {
    let (counted, n) = server(move |_| p.clone());
    let opts = Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, ..Options::default() };
    pqdoctor::check_addr("localhost", counted.port(), counted, &opts).unwrap();
    n.load(Ordering::SeqCst)
}

/// Half a pool upgraded: the probes reach PQ backends, the confirmation a classical one. The
/// verdict stays what the probes found; the disagreement is named, shown first, and the cause is
/// inconclusive (why the two differ isn't known).
#[test]
fn a_disagreement_is_shown_and_never_overrides_the_verdict() {
    let (p, c) = (config(pq()), config(classical()));
    let probes = probe_connections(p.clone());
    // The probes go first; the next connection (the confirmation) gets the classical configuration.
    let (addr, _) = server(move |i| if i < probes { p.clone() } else { c.clone() });
    let r = check(addr);
    assert!(matches!(r.verdict, Verdict::Pq), "{:?}", r.headline);
    let conf = r.confirmation.as_ref().unwrap();
    assert!(conf.completed && !conf.pq, "{conf:?}");
    assert_eq!((r.evidence.confirmation_agrees, r.evidence.contradiction, r.evidence.cause), (Some(false), Some(Contradiction::PqInProbesOnly), Certainty::Inconclusive), "{:?}", r.evidence);
    // Selected by the probes, not established by the full handshake.
    assert_eq!(r.evidence.pq_established, Some(false));
    assert!(r.warnings[0].contains("another TLS library"), "{:?}", r.warnings);
}

/// The other way round: the probes reach a classical backend, the full handshake completes on
/// X25519MLKEM768. That is direct evidence of post-quantum capability, so it isn't hidden behind a
/// lower certainty: capability is confirmed and established, the contradiction is named, the
/// verdict is still the probes'.
#[test]
fn a_hybrid_handshake_the_probes_missed_is_shown_as_confirmed_capability() {
    let (p, c) = (config(classical()), config(pq()));
    let probes = probe_connections(p.clone());
    let (addr, _) = server(move |i| if i < probes { p.clone() } else { c.clone() });
    let r = check(addr);
    assert_eq!(r.verdict, Verdict::NotPq, "{:?}", r.headline);
    let e = &r.evidence;
    assert_eq!((e.capability, e.pq_established, e.contradiction, e.cause), (Seen::Confirmed, Some(true), Some(Contradiction::PqInConfirmationOnly), Certainty::Inconclusive), "{e:?}");
    assert!(r.warnings[0].starts_with("Post-quantum capability confirmed"), "{:?}", r.warnings);
}

/// A server with only P-384: the probes find it pinned to a NIST curve; the confirmation, which
/// offers X25519MLKEM768, X25519 and P-256, is refused. That's a negotiation failure, not a
/// network one, and not a disagreement.
#[test]
fn a_refused_confirmation_is_a_negotiation_failure() {
    let c = config(vec![aws_lc_rs::kx_group::SECP384R1]);
    let (addr, _) = server(move |_| c.clone());
    let r = check(addr);
    assert_eq!(r.cause_code.code(), "pinned-nist", "{:?}", r.headline);
    let c = r.confirmation.as_ref().unwrap();
    assert!(!c.completed, "{c:?}");
    assert_eq!(c.failure, Some(Failure::Negotiation), "{c:?}");
    assert_eq!((r.evidence.confirmation_agrees, r.evidence.contradiction), (None, None));
}

/// REG-004 at the report level: the certificate check used to blame ML-DSA for any refusal. A
/// server limited to AES-256-GCM and P-256 (no X25519, no AES-128-GCM) with an ECDSA certificate
/// has no ML-DSA certificate; it never refuses ML-DSA codepoints.
#[test]
fn reg_004_a_limited_server_isnt_said_to_reject_mldsa() {
    let c = config_with(vec![aws_lc_rs::kx_group::SECP256R1], Some(vec![aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384]));
    let (addr, _) = server(move |_| c.clone());
    let opts = Options { http_header: false, auth: true, all_addresses: false, reprobe: 0, ..Options::default() };
    let r = pqdoctor::check_addr("localhost", addr.port(), addr, &opts).unwrap();
    let a = r.auth.as_ref().expect("the certificate check ran");
    assert_eq!(a.mldsa, pqdoctor::auth::MlDsa::NoCert, "{a:?}");
    assert!(!a.chain.is_empty(), "the chain was read: {a:?}");
}

/// A shuffled check records what it sent: the seed, and the probes in the order they went out,
/// which is `probe_order(seed)` (reproducible from the report). The fixed order records nothing.
#[test]
fn a_shuffled_check_records_its_seed_and_the_order_it_sent() {
    let c = config(pq());
    let (addr, _) = server(move |_| c.clone());
    let opts = Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, shuffle: true, ..Options::default() };
    let r = pqdoctor::check_addr("localhost", addr.port(), addr, &opts).unwrap();
    assert!(matches!(r.verdict, Verdict::Pq), "{:?}", r.headline);
    let o = r.probe_order.as_ref().expect("recorded");
    let seed = u64::from_str_radix(&o.seed, 16).unwrap();
    let plan = pqdoctor::probe_hellos(&None);
    let expected: Vec<_> = pqdoctor::probe_order(seed).into_iter().map(|i| plan[i].0).collect();
    assert_eq!(o.sent, expected, "seed {}", o.seed);
    // The report itself keeps the plan's order.
    let listed: Vec<_> = r.probes.iter().map(|p| p.id).filter(|id| plan.iter().any(|x| x.0 == *id)).collect();
    assert_eq!(listed, plan.iter().map(|p| p.0).collect::<Vec<_>>());
    assert_eq!(serde_json::to_value(&r).unwrap()["probeOrder"]["seed"], o.seed.as_str());
    let fixed = check(addr);
    assert!(fixed.probe_order.is_none());
}

/// `--normal-profile`: one browser-like hello, recorded apart from the probes. (The server that
/// prefers X25519 when both shares come is in reg_history.rs: rustls picks by the client's share
/// order, so it can't play that server.)
#[test]
fn the_normal_profile_is_recorded_apart_and_changes_nothing_else() {
    let opts = |np| Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, normal_profile: np, ..Options::default() };
    // Prefers ML-KEM: the browser-like hello gets it.
    let c = config(pq());
    let (addr, _) = server(move |_| c.clone());
    let with = pqdoctor::check_addr("localhost", addr.port(), addr, &opts(true)).unwrap();
    let without = pqdoctor::check_addr("localhost", addr.port(), addr, &opts(false)).unwrap();
    let n = with.normal_profile.as_ref().expect("recorded");
    assert_eq!(n.profile, pqdoctor::NORMAL_PROFILE_ID);
    assert!(matches!(n.result.reply, Reply::Hello { hrr: false, version: 0x0304, group: Some(pqdoctor::X25519_MLKEM768), .. }), "{:?}", n.result.reply);
    assert!(without.normal_profile.is_none());
    // Nothing else moves: same verdict, cause, group and probe list.
    assert_eq!((with.verdict, with.cause_code, &with.group), (without.verdict, without.cause_code, &without.group));
    assert!(!with.probes.iter().any(|p| p.id == pqdoctor::ProbeId::NormalProfile));
    assert_eq!(with.probes.iter().map(|p| p.id).collect::<Vec<_>>(), without.probes.iter().map(|p| p.id).collect::<Vec<_>>());
    assert_eq!(serde_json::to_value(&with).unwrap()["normalProfile"]["profile"], pqdoctor::NORMAL_PROFILE_ID);
    assert!(serde_json::to_value(&without).unwrap().get("normalProfile").is_none());
    let rec = pqdoctor::scan::Record::from_report(&with);
    let np = rec.normal_profile.expect("in the scan record");
    assert_eq!((np.group.as_deref(), np.hrr, np.tls.as_deref()), (Some("X25519MLKEM768"), false, Some("1.3")));

    // Nothing answering TLS: no extra connection.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            drop(s);
        }
    });
    assert!(pqdoctor::check_addr("localhost", dead.port(), dead, &opts(true)).unwrap().normal_profile.is_none());
}

/// No TLS 1.3 answer, no confirmation: nothing is sent to a server the probes couldn't reach.
#[test]
fn no_confirmation_without_a_tls13_answer() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            drop(s);
        }
    });
    let r = check(addr);
    assert!(r.confirmation.is_none(), "{:?}", r.confirmation);
}
