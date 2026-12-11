//! Scenario tests, P1 engine batch B (lab/scenarios/results/p1-engine-b.csv): PSK and
//! resumption, controlled experiments, HRR, ClientHello fairness, certificates, outputs, fleet.

use pqdoctor::{client_hello, probe_hellos, Hello, Options, Reply, Verdict, X25519, X25519_MLKEM768};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One parsed ClientHello: random, session id, extensions (type, body) in order.
#[derive(Debug, Clone)]
struct Ch {
    random: Vec<u8>,
    session_id: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
}

impl Ch {
    fn ext(&self, t: u16) -> Option<&[u8]> {
        self.exts.iter().find(|(x, _)| *x == t).map(|(_, b)| b.as_slice())
    }
    fn types(&self) -> Vec<u16> {
        self.exts.iter().map(|(t, _)| *t).collect()
    }
    fn groups(&self) -> Vec<u16> {
        let b = self.ext(0x000a).unwrap_or(&[]);
        b.get(2..).unwrap_or(&[]).chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }
    /// (group, key length) of every key share.
    fn shares(&self) -> Vec<(u16, usize)> {
        let Some(b) = self.ext(0x0033) else { return vec![] };
        let mut out = vec![];
        let mut p = 2;
        while p + 4 <= b.len() {
            let g = u16::from_be_bytes([b[p], b[p + 1]]);
            let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
            out.push((g, l));
            p += 4 + l;
        }
        out
    }
}

/// Parses a ClientHello record (one record, one message).
fn parse_ch(rec: &[u8]) -> Ch {
    assert_eq!(rec[0], 22);
    let m = &rec[5..];
    assert_eq!(m[0], 1);
    let b = &m[4..];
    let mut p = 2;
    let random = b[p..p + 32].to_vec();
    p += 32;
    let sl = b[p] as usize;
    let session_id = b[p + 1..p + 1 + sl].to_vec();
    p += 1 + sl;
    let cl = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2 + cl;
    p += 1 + b[p] as usize;
    let el = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    let end = p + el;
    assert_eq!(end, b.len(), "extensions fill the message");
    let mut exts = vec![];
    while p < end {
        let t = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        exts.push((t, b[p + 4..p + 4 + l].to_vec()));
        p += 4 + l;
    }
    Ch { random, session_id, exts }
}

/// A TLS 1.3 ServerHello record picking `group` (a valid share of its size), or a retry for it.
fn server_hello(hrr: bool, group: u16) -> Vec<u8> {
    server_hello_echo(hrr, group, &[])
}

/// `server_hello` echoing the client's legacy_session_id, as a real server does (PQD-0114).
fn server_hello_echo(hrr: bool, group: u16, sid: &[u8]) -> Vec<u8> {
    const HRR: [u8; 32] = [0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c];
    let mut b = vec![3, 3];
    b.extend(if hrr { HRR } else { [7u8; 32] });
    b.push(sid.len() as u8);
    b.extend(sid);
    b.extend([0x13, 0x01, 0]);
    let mut ks = group.to_be_bytes().to_vec();
    if !hrr {
        let n = pqdoctor::server_share_len(group).unwrap();
        let mut key = vec![1u8; n];
        let x = [vec![9u8], vec![0u8; 31]].concat();
        match group {
            X25519 => key.copy_from_slice(&x),
            X25519_MLKEM768 => key[1088..].copy_from_slice(&x),
            0x0017 => key.copy_from_slice(&pqdoctor::key_share(0x0017)),
            _ => {}
        }
        ks.extend((n as u16).to_be_bytes());
        ks.extend(key);
    }
    let mut exts = vec![0x00, 0x2b, 0, 2, 3, 4, 0x00, 0x33];
    exts.extend((ks.len() as u16).to_be_bytes());
    exts.extend(ks);
    b.extend((exts.len() as u16).to_be_bytes());
    b.extend(exts);
    let mut hs = vec![2u8, 0];
    hs.extend((b.len() as u16).to_be_bytes());
    hs.extend(b);
    let mut rec = vec![22, 3, 3];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

/// How a server with X25519MLKEM768 (when `pq`), X25519 and P-256 answers a hello: its best group
/// with a share, else a retry for its best listed group, else handshake_failure.
fn answer(ch: &Ch, pq: bool) -> Vec<u8> {
    let shares: Vec<u16> = ch.shares().iter().map(|x| x.0).collect();
    let mine: &[u16] = if pq { &[X25519_MLKEM768, X25519, 0x0017] } else { &[X25519, 0x0017] };
    if let Some(g) = mine.iter().find(|g| shares.contains(g)).filter(|g| !pq || **g == X25519_MLKEM768 || !ch.groups().contains(&X25519_MLKEM768)) {
        return server_hello_echo(false, *g, &ch.session_id);
    }
    match mine.iter().find(|g| ch.groups().contains(g)) {
        Some(g) => server_hello_echo(true, *g, &ch.session_id),
        None => vec![21, 3, 3, 0, 2, 2, 40],
    }
}

fn read_record(s: &mut std::net::TcpStream) -> Option<Vec<u8>> {
    let mut got = vec![];
    let mut buf = [0u8; 8192];
    while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return None,
            Ok(n) => got.extend_from_slice(&buf[..n]),
        }
    }
    Some(got)
}

/// A loopback TLS 1.3 server that records every ClientHello. `pq`: picks X25519MLKEM768 when it
/// has the share, asks for it otherwise; else picks X25519.
fn recording_server(pq: bool) -> (SocketAddr, Arc<Mutex<Vec<Ch>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(vec![]));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let Some(rec) = read_record(&mut s) else { continue };
            let ch = parse_ch(&rec);
            let reply = answer(&ch, pq);
            s2.lock().unwrap().push(ch);
            let _ = s.write_all(&reply);
        }
    });
    (addr, seen)
}

fn quiet() -> Options {
    Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, ..Options::default() }
}

/// Every hello pqdoctor's TLS checks send over TCP: the seven probes, the confirmation, both-shares
/// (PQD-1072) and survey hellos, the certificate probes and their control.
fn every_hello(sni: &Option<String>) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = probe_hellos(sni).into_iter().map(|(id, h, _)| (format!("{id:?}"), client_hello(&h))).collect();
    out.push(("PqAndClassicalShares".into(), client_hello(&pqdoctor::both_shares_hello(sni))));
    for g in pqdoctor::groups::SURVEY {
        out.push((format!("survey {g:#06x}"), client_hello(&pqdoctor::hello_for(sni, &[g], &[g]))));
    }
    let [both, only] = pqdoctor::auth::cert_offers();
    for (n, offer) in [("cert both", both), ("cert only", only), ("cert control", pqdoctor::auth::cert_control_offer())] {
        out.push((n.into(), pqdoctor::auth::cert_hello([3u8; 32], sni, &offer, false)));
    }
    out
}

// ── 16: PSK, resumption, session tickets, 0-RTT ────────────────────────────────

/// PQD-0376..0380: no hello carries pre_shared_key, early_data or a cookie, and every one that
/// lists PSK modes lists only psk_dhe_ke: each probe is a full handshake with its own key share.
#[test]
fn no_hello_offers_a_psk_early_data_or_a_cookie() {
    for sni in [Some("a.test".to_string()), None] {
        for (name, rec) in every_hello(&sni) {
            let ch = parse_ch(&rec);
            // PSK, early data, a cookie, a session ticket; and no compress_certificate (0x001b), so
            // a server can't send a compressed chain past the 512 KB cap (PQD-0929).
            for banned in [0x0029u16, 0x002a, 0x002c, 0x0023, 0x001b] {
                assert!(!ch.types().contains(&banned), "{name}: carries extension {banned:#06x}");
            }
            assert_eq!(ch.ext(0x002d), Some(&[1u8, 1][..]), "{name}: psk_key_exchange_modes = psk_dhe_ke only");
            assert!(!ch.shares().is_empty() || name.starts_with("survey") , "{name}: has a key share");
        }
    }
}

/// PQD-0378/0379/1008/1021: every probe is its own TCP connection with a fresh random and session
/// id; nothing (tickets, session ids, keys) carries over from one to the next.
#[test]
fn every_probe_is_a_fresh_connection_with_fresh_randoms() {
    let (addr, seen) = recording_server(true);
    let r = pqdoctor::check_addr("localhost", addr.port(), addr, &quiet()).unwrap();
    assert_eq!(r.verdict, Verdict::Pq, "{r:?}");
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), r.probes.len(), "one connection per probe");
    let mut randoms: Vec<&Vec<u8>> = seen.iter().map(|c| &c.random).collect();
    let mut sids: Vec<&Vec<u8>> = seen.iter().map(|c| &c.session_id).collect();
    randoms.sort();
    randoms.dedup();
    sids.sort();
    sids.dedup();
    assert_eq!((randoms.len(), sids.len()), (seen.len(), seen.len()), "fresh random and session id each time");
}

/// PQD-1005/1018: two runs of the same probe differ only in the random, the session id and the
/// ML-KEM key's 32-byte seed; everything else (order, lengths, offers) is byte-identical.
#[test]
fn repeated_probes_differ_only_in_randomness() {
    let sni = Some("a.test".to_string());
    for ((id, a, _), (_, b, _)) in probe_hellos(&sni).into_iter().zip(probe_hellos(&sni)) {
        let (x, y) = (parse_ch(&client_hello(&a)), parse_ch(&client_hello(&b)));
        assert_ne!(x.random, y.random, "{id:?}");
        assert_eq!(x.types(), y.types(), "{id:?}");
        for ((t, bx), (_, by)) in x.exts.iter().zip(&y.exts) {
            if *t == 0x0033 {
                assert_eq!(x.shares(), y.shares(), "{id:?}: same groups and key lengths");
                // Only an ML-KEM key's last 32 bytes (its seed, ρ) may differ.
                let diff: Vec<usize> = bx.iter().zip(by).enumerate().filter(|(_, (p, q))| p != q).map(|(i, _)| i).collect();
                assert!(diff.len() <= 32 && diff.windows(2).all(|w| w[1] - w[0] < 32), "{id:?}: {diff:?}");
            } else {
                assert_eq!(bx, by, "{id:?}: extension {t:#06x}");
            }
        }
    }
}

/// PQD-1019/1020: the same-size control is exactly the PQ hello's size, both are one record, and
/// both are split at the same byte; so size and framing are held constant, only the group differs.
#[test]
fn the_size_control_matches_the_pq_hello_byte_for_byte_in_length_and_framing() {
    for sni in [Some("a.test".to_string()), Some("a-much-longer-name.example.co.uk".to_string()), None] {
        let plan = probe_hellos(&sni);
        let get = |id: pqdoctor::ProbeId| plan.iter().find(|p| p.0 == id).map(|p| (client_hello(&p.1), p.2)).unwrap();
        let (pq, pq_send) = get(pqdoctor::ProbeId::PqSplit);
        let (big, big_send) = get(pqdoctor::ProbeId::BigClassicalSplit);
        assert_eq!(pq.len(), big.len(), "{sni:?}");
        assert_eq!(pq_send, big_send);
        for rec in [&pq, &big] {
            assert_eq!(5 + u16::from_be_bytes([rec[3], rec[4]]) as usize, rec.len(), "one record");
        }
        let (pq_ch, big_ch) = (parse_ch(&pq), parse_ch(&big));
        assert!(!pq_ch.groups().iter().any(|g| ![X25519, 0x0017].contains(g) && *g != X25519_MLKEM768));
        assert!(big_ch.groups().iter().all(|g| !pqdoctor::is_pq(*g)), "the control offers no PQ group");
    }
}

/// PQD-1001..1003, 1010: the classical control is repeated after the probes when a later probe is
/// silent, so warm-up or a rate limiter can't be read as the PQ hello's fault. A server that
/// ignores its first two connections (cold start) and then answers everything is still PQ.
#[test]
fn a_cold_start_isnt_a_pq_failure() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for (i, s) in l.incoming().enumerate() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let Some(rec) = read_record(&mut s) else { continue };
            if i < 2 {
                continue; // closed without a reply
            }
            let _ = s.write_all(&answer(&parse_ch(&rec), true));
        }
    });
    let r = pqdoctor::check_addr("localhost", addr.port(), addr, &quiet()).unwrap();
    assert!(matches!(r.verdict, Verdict::Pq), "{r:?}");
}

// ── 43: HelloRetryRequest ───────────────────────────────────────────────────────

/// PQD-1058/1069: a retry for a GREASE value or any group the hello didn't list, and a ServerHello
/// picking a group it got no share for, are invalid on every probe; GREASE is never a PQ group.
#[test]
fn a_retry_for_grease_or_an_unoffered_group_is_invalid() {
    for (id, h, _) in probe_hellos(&Some("a.test".into())) {
        for g in [0x0a0au16, 0xfafa, 0x2a2a, 0x7777] {
            let hrr = pqdoctor::parse_reply(&server_hello(true, g)).unwrap();
            assert!(matches!(pqdoctor::conform(&h, hrr), Reply::Invalid { .. }), "{id:?} {g:#06x}");
            assert!(!pqdoctor::is_pq(g));
        }
    }
}

// ── 44-46: certificates ────────────────────────────────────────────────────────

/// A fixed ML-DSA-65 chain (tests/fixtures/mldsa/): a root, and a leaf for a.test signed by it,
/// made once with pqdoctor proxy's CA (2026-12-09). The leaf is valid from NOT_BEFORE to NOT_AFTER
/// (unix seconds: 2026-12-09T21:19:14Z to 2036-12-06T21:24:14Z); the root to 2046.
const MLDSA_ROOT: &[u8] = include_bytes!("fixtures/mldsa/mldsa65-root.der");
const MLDSA_LEAF: &[u8] = include_bytes!("fixtures/mldsa/mldsa65-leaf.der");
const MLDSA_NOT_BEFORE: u64 = 1_796_851_154;
const MLDSA_NOT_AFTER: u64 = 2_112_211_454;

/// PQD-1090/1091/1127: an ML-DSA chain's time and name are always checked: expired, not yet
/// valid, or for another host comes first. With the handshake feature (aws-lc-rs) its signatures
/// are verified too, so it chains to its root; without it the chain is unverifiable, never trusted.
#[test]
fn an_mldsa_chain_still_gets_its_time_and_name_checked() {
    let anchor_der = pki_types::CertificateDer::from(MLDSA_ROOT.to_vec());
    let anchor = webpki::anchor_from_trusted_cert(&anchor_der).unwrap();
    let check = |host: &str, when: std::time::SystemTime| pqdoctor::trust::check_against(&[MLDSA_LEAF.to_vec(), MLDSA_ROOT.to_vec()], host, when, std::slice::from_ref(&anchor), "scn".into());
    let mldsa_at = |s: u64| std::time::UNIX_EPOCH + Duration::from_secs(s);
    let day = 86_400;
    let r = check("a.test", mldsa_at(MLDSA_NOT_BEFORE + day));
    #[cfg(feature = "handshake")]
    assert_eq!((r.verdict.as_str(), r.anchor_key.as_deref()), ("trusted", Some("ml-dsa-65")), "{r:?}");
    #[cfg(not(feature = "handshake"))]
    assert_eq!((r.verdict.as_str(), r.problems.clone()), ("unverifiable", vec!["unverifiable".to_string()]), "{r:?}");
    assert_eq!(check("a.test", mldsa_at(MLDSA_NOT_AFTER + 3 * day)).verdict, "expired");
    assert_eq!(check("a.test", mldsa_at(MLDSA_NOT_BEFORE - 3 * day)).verdict, "not-yet-valid");
    let r = check("b.test", mldsa_at(MLDSA_NOT_BEFORE + day));
    #[cfg(feature = "handshake")]
    assert_eq!(r.problems, vec!["name-mismatch"], "{r:?}");
    #[cfg(not(feature = "handshake"))]
    assert_eq!(r.problems, vec!["name-mismatch", "unverifiable"], "{r:?}");
    // The leaf is read as ML-DSA from its SPKI and signature OIDs.
    let info = pqdoctor::auth::parse_cert(MLDSA_LEAF).unwrap();
    assert_eq!((info.key.as_str(), info.signature.as_str(), info.post_quantum), ("ml-dsa-65", "ml-dsa-65", true));
}

/// PQD-1082/1110/1115: ML-DSA OID bytes inside an unrelated extension (or a label) never make a
/// certificate post-quantum: the key and signature come from their DER positions only.
#[test]
fn an_mldsa_oid_in_an_extension_isnt_the_certificates_algorithm() {
    let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = rcgen::CertificateParams::new(vec!["a.test".into()]).unwrap();
    p.distinguished_name.push(rcgen::DnType::CommonName, "ml-dsa-65 (not really)");
    // id-ml-dsa-65 as an OBJECT IDENTIFIER inside an OCTET STRING, in a private extension.
    let oid = [0x06u8, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    p.custom_extensions.push(rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 4, 1, 99999, 1], [vec![0x30, oid.len() as u8], oid.to_vec()].concat()));
    let der = p.self_signed(&k).unwrap().der().to_vec();
    let c = pqdoctor::auth::parse_cert(&der).unwrap();
    assert_eq!((c.key.as_str(), c.signature.as_str(), c.post_quantum), ("ec-p256", "ecdsa-sha256", false), "{c:?}");
}

/// A private EC root and a leaf for a.test (`extra` extensions on the leaf).
fn ec_chain(extra: Vec<rcgen::CustomExtension>) -> (Vec<u8>, Vec<u8>) {
    let rk = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut rp = rcgen::CertificateParams::new(vec![]).unwrap();
    rp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    rp.distinguished_name.push(rcgen::DnType::CommonName, "scn root");
    let root = rp.self_signed(&rk).unwrap();
    let lk = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut lp = rcgen::CertificateParams::new(vec!["a.test".into()]).unwrap();
    lp.distinguished_name.push(rcgen::DnType::CommonName, "a.test");
    lp.custom_extensions = extra;
    let leaf = lp.signed_by(&lk, &root, &rk).unwrap();
    (root.der().to_vec(), leaf.der().to_vec())
}

fn trust_of(root: &[u8], leaf: &[u8]) -> pqdoctor::trust::TrustReport {
    let rd = pki_types::CertificateDer::from(root.to_vec());
    let anchor = webpki::anchor_from_trusted_cert(&rd).unwrap();
    pqdoctor::trust::check_against(&[leaf.to_vec(), root.to_vec()], "a.test", std::time::SystemTime::now(), &[anchor], "scn".into())
}

/// PQD-1102..1105, 1113, 1124: DER the checker must refuse. Every mutation of a good leaf (a
/// signature OID that differs from the TBS one, indefinite or overlapping lengths, a non-zero
/// unused-bits count on the signature, a duplicate extension) is never trusted, and the info
/// parser never panics on any of them or on random corruption.
#[test]
fn malformed_certificate_der_is_never_trusted() {
    let (root, leaf) = ec_chain(vec![]);
    assert_eq!(trust_of(&root, &leaf).verdict, "trusted");
    let at = |needle: &[u8]| leaf.windows(needle.len()).position(|w| w == needle).unwrap();
    // ecdsa-with-SHA256 appears twice (TBS signature, then the outer algorithm); change the outer.
    let sha256 = [0x06u8, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
    let outer = leaf.windows(sha256.len()).rposition(|w| w == sha256).unwrap();
    assert_ne!(outer, at(&sha256));
    let mut mismatch = leaf.clone();
    mismatch[outer + 9] = 0x03;
    let mut indefinite = leaf.clone();
    indefinite[1] = 0x80;
    let mut unused = leaf.clone();
    // The signature's BIT STRING comes right after the outer algorithm (an ECDSA AlgorithmIdentifier
    // is the OID alone). Found by structure, not as "the last 03 byte": the signature is random, and
    // a 03 inside it used to move the edit into the signature, where it could change nothing.
    let sig_bitstring = outer + sha256.len();
    assert_eq!(leaf[sig_bitstring..sig_bitstring + 3], [0x03, (leaf.len() - sig_bitstring - 2) as u8, 0x00], "BIT STRING, short length, no unused bits");
    unused[sig_bitstring + 2] = 0x01;
    let mut overlap = leaf.clone();
    let tbs_len_at = 4 + 1; // SEQUENCE (82 xx xx) then TBS SEQUENCE header
    overlap[tbs_len_at + 2] = overlap[tbs_len_at + 2].wrapping_add(40);
    let (root2, dup) = ec_chain(vec![rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 17], vec![0x30, 0x08, 0x82, 0x06, b'b', b'.', b't', b'e', b's', b't'])]);
    for (name, r, l) in [("sig alg mismatch", &root, &mismatch), ("indefinite length", &root, &indefinite), ("unused bits", &root, &unused), ("overlapping length", &root, &overlap), ("duplicate SAN", &root2, &dup)] {
        let t = trust_of(r, l);
        assert_ne!(t.verdict, "trusted", "{name}: {t:?}");
        let _ = pqdoctor::auth::parse_cert(l);
    }
    // Random corruption: the info parser and the checker never panic.
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..500 {
        let mut m = leaf.clone();
        for _ in 0..1 + (x % 4) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let i = (x as usize) % m.len();
            m[i] = (x >> 32) as u8;
        }
        let _ = pqdoctor::auth::parse_cert(&m);
        let _ = trust_of(&root, &m);
    }
}

/// PQD-1112: a leaf with a critical certificatePolicies extension (legal; clients that process
/// policies accept it). webpki doesn't process it, so the checker can't decide: unverifiable,
/// with the reason, never "untrusted root" (which blames the CA).
#[test]
fn a_critical_policy_extension_isnt_an_untrusted_root() {
    // certificatePolicies: SEQUENCE { PolicyInformation { anyPolicy 2.5.29.32.0 } }
    let mut ext = rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 32], vec![0x30, 0x06, 0x30, 0x04, 0x06, 0x02, 0x55, 0x1d]);
    ext.set_criticality(true);
    let (root, leaf) = ec_chain(vec![ext]);
    let t = trust_of(&root, &leaf);
    assert_eq!(t.verdict, "unverifiable", "{t:?}");
    assert!(!t.problems.contains(&"untrusted-root".to_string()), "{t:?}");
}

// ── 19: WAF, DPI and rate limits ───────────────────────────────────────────────

/// A PQ server that closes connections number `drop` (0-based) without answering.
fn pq_server_dropping(drop: std::ops::RangeInclusive<usize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for (i, s) in l.incoming().enumerate() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let Some(rec) = read_record(&mut s) else { continue };
            if drop.contains(&i) {
                continue;
            }
            let _ = s.write_all(&answer(&parse_ch(&rec), true));
        }
    });
    addr
}

/// PQD-0453/1001: a per-IP limit that cuts in after three connections and lifts a few seconds
/// later. The silence after the classical baseline is never read as the server's answer: the
/// first probe is repeated, found silent too (rate limiting), and the silent probes are tried
/// again after a pause. Without that, the silent split probe made it pq-split-dropped.
#[test]
fn silence_after_a_rate_limit_is_never_a_verdict() {
    // 0 classical, 1 PQ, 2 preference; 3..=14 each later probe, its retry and the extra tries; 15
    // the control (probe 1 again); then the slower retries are answered.
    let addr = pq_server_dropping(3..=15);
    let r = pqdoctor::check_addr("localhost", addr.port(), addr, &quiet()).unwrap();
    assert_eq!((r.verdict, r.cause_code.code()), (Verdict::Pq, "pq-preferred"), "{:?}", r.probes.iter().map(|p| &p.summary).collect::<Vec<_>>());
}

// ── 38: performance and DoS resilience ─────────────────────────────────────────

/// PQD-0928: a server that trickles a record that never completes, one byte every 300 ms. The
/// read has one deadline from when the hello is written, so the probe ends at READ_TIMEOUT.
#[test]
fn a_byte_trickle_never_extends_the_read() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming().take(1) {
            let Ok(mut s) = s else { continue };
            let _ = read_record(&mut s);
            for b in [22u8, 3, 3, 0x40, 0x00].iter().chain([2u8].iter().cycle()) {
                if s.write_all(&[*b]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(300));
            }
        }
    });
    let t = std::time::Instant::now();
    let r = pqdoctor::probe(addr, &probe_hellos(&None)[1].1, pqdoctor::Send::Whole);
    assert!(r.silent(), "{r:?}");
    assert!(t.elapsed() < pqdoctor::READ_TIMEOUT + Duration::from_secs(1), "{:?}", t.elapsed());
}

/// PQD-0930/0941: the readers of untrusted server bytes (the probes' reply parser, conform, the
/// certificate probe's handshake reader) never panic on mutated or random input.
#[test]
fn reply_readers_survive_mutated_input() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rnd = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let hello = probe_hellos(&None)[1].1.clone();
    let rec = client_hello(&hello);
    let seeds = [server_hello(false, X25519_MLKEM768), server_hello(true, X25519_MLKEM768), server_hello(false, X25519), vec![21, 3, 3, 0, 2, 2, 40], vec![21, 3, 3, 0, 1, 2]];
    for i in 0..20_000 {
        let mut d = seeds[i % seeds.len()].clone();
        for _ in 0..(rnd() % 6) {
            let at = (rnd() as usize) % d.len();
            match rnd() % 4 {
                0 => d[at] = rnd() as u8,
                1 => d.truncate(at.max(1)),
                2 => d.insert(at, rnd() as u8),
                _ => d.extend((0..rnd() % 64).map(|_| rnd() as u8)),
            }
        }
        if i % 7 == 0 {
            d = (0..rnd() % 300).map(|_| rnd() as u8).collect();
        }
        for last in [false, true] {
            if let Some(r) = pqdoctor::parse_reply_as(&d, last) {
                let _ = pqdoctor::conform(&hello, r);
            }
        }
        let _ = pqdoctor::auth::cert_read([7u8; 32], &rec, &d);
    }
}

#[allow(dead_code)]
fn unused(_: Hello, _: Reply) {}
