//! Release gates for the four misreports pqdoctor has shipped (docs/plans/2026-12-06-pqdoctor-0.6.2-accuracy.md).
//! Each runs the whole check against a loopback server that behaves like the real one did, so a
//! change anywhere (probe plan, retries, diagnosis) that brings a misreport back fails here.
//!
//! REG-001  P-384- or P-521-pinned servers were called `large-hello-dropped` (535 hosts).
//! REG-002  A rate limiter that was already closed (debian.org) was called "no TLS 1.3".
//! REG-003  Random resets on the post-quantum probe made a PQ server read as not PQ.
//! REG-004  Every certificate refusal was blamed on ML-DSA. Report level in confirm_e2e.rs
//!          (`reg_004_a_limited_server_isnt_said_to_reject_mldsa`, it needs a rustls server with
//!          aws-lc-rs); unit level in auth.rs (`assess_cases`, `reads_the_chain_from_a_server_without_x25519`).

use pqdoctor::evidence::{Certainty, Seen};
use pqdoctor::{Options, ProbeId, Verdict, X25519, X25519_MLKEM768};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const SECP521R1: u16 = 0x0019;

/// The parts of a ClientHello these servers look at.
struct Ch {
    session_id: Vec<u8>,
    groups: Vec<u16>,
    shares: Vec<u16>,
}

fn parse_ch(rec: &[u8]) -> Option<Ch> {
    let m = rec.get(5..)?;
    if rec[0] != 22 || *m.first()? != 1 {
        return None;
    }
    let b = m.get(4..)?;
    let mut p = 34;
    let sl = *b.get(p)? as usize;
    let session_id = b.get(p + 1..p + 1 + sl)?.to_vec();
    p += 1 + sl;
    p += 2 + u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 1 + *b.get(p)? as usize;
    let end = p + 2 + u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 2;
    let (mut groups, mut shares) = (vec![], vec![]);
    while p + 4 <= end {
        let t = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        let body = b.get(p + 4..p + 4 + l)?;
        match t {
            0x000a => groups = body.get(2..)?.chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect(),
            0x0033 => {
                let mut q = 2;
                while q + 4 <= body.len() {
                    shares.push(u16::from_be_bytes([body[q], body[q + 1]]));
                    q += 4 + u16::from_be_bytes([body[q + 2], body[q + 3]]) as usize;
                }
            }
            _ => {}
        }
        p += 4 + l;
    }
    Some(Ch { session_id, groups, shares })
}

/// A TLS 1.3 ServerHello for `group` with a share of the right size, or a HelloRetryRequest for it.
fn server_hello(hrr: bool, group: u16, sid: &[u8]) -> Vec<u8> {
    const HRR: [u8; 32] = [0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c];
    let mut b = vec![3, 3];
    b.extend(if hrr { HRR } else { [7u8; 32] });
    b.push(sid.len() as u8);
    b.extend(sid);
    b.extend([0x13, 0x01, 0]);
    let mut ks = group.to_be_bytes().to_vec();
    if !hrr {
        let n = pqdoctor::server_share_len(group).unwrap();
        let x = [vec![9u8], vec![0u8; 31]].concat();
        let key = match group {
            X25519 => x,
            X25519_MLKEM768 => [vec![1u8; 1088], x].concat(),
            SECP256R1 | SECP384R1 => pqdoctor::key_share(group),
            _ => vec![1u8; n],
        };
        assert_eq!(key.len(), n);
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

const HANDSHAKE_FAILURE: [u8; 7] = [21, 3, 3, 0, 2, 2, 40];

/// A TLS 1.3 server that supports `mine` in that order: its best group with a share, else a retry
/// for its best listed group, else handshake_failure. With X25519MLKEM768 it waits for that share.
fn tls13(ch: &Ch, mine: &[u16]) -> Vec<u8> {
    let pq = mine.contains(&X25519_MLKEM768) && ch.groups.contains(&X25519_MLKEM768);
    if let Some(g) = mine.iter().find(|g| ch.shares.contains(g)).filter(|g| !pq || **g == X25519_MLKEM768) {
        return server_hello(false, *g, &ch.session_id);
    }
    match mine.iter().find(|g| ch.groups.contains(g)) {
        Some(g) => server_hello(true, *g, &ch.session_id),
        None => HANDSHAKE_FAILURE.to_vec(),
    }
}

fn read_record(s: &mut TcpStream) -> Option<Vec<u8>> {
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

/// A loopback server: for connection `i` with hello `ch`, `reply` gives the bytes to send, or None
/// to close without answering.
fn server(reply: impl Fn(usize, &Ch) -> Option<Vec<u8>> + Send + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for (i, s) in l.incoming().enumerate() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let Some(ch) = read_record(&mut s).and_then(|r| parse_ch(&r)) else { continue };
            if let Some(out) = reply(i, &ch) {
                let _ = s.write_all(&out);
            }
        }
    });
    addr
}

fn quiet() -> Options {
    Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, ..Options::default() }
}

fn check(addr: SocketAddr) -> pqdoctor::Report {
    pqdoctor::check_addr("localhost", addr.port(), addr, &quiet()).unwrap()
}

fn probes(r: &pqdoctor::Report) -> Vec<String> {
    r.probes.iter().map(|p| format!("{:?}: {}", p.id, p.summary)).collect()
}

/// REG-001: a server with only P-384 (or only P-521) is pinned to a NIST curve. The PQ hello and its
/// same-size control don't list that curve, so both are refused: that is the group, not the size.
#[test]
fn reg_001_a_nist_pinned_server_is_never_large_hello_dropped() {
    for g in [SECP384R1, SECP521R1] {
        let r = check(server(move |_, ch| Some(tls13(ch, &[g]))));
        assert_eq!((r.verdict, r.cause_code.code()), (Verdict::NotPq, "pinned-nist"), "{g:#06x}: {:?}", probes(&r));
        // Every probe was answered, and the same-size control is what rules the size out.
        let e = &r.evidence;
        assert_eq!((e.capability, e.cause, e.reliability.unanswered), (Seen::NotSeen, Certainty::Confirmed, 0), "{e:?}");
        assert!(e.ruled_out.iter().any(|o| o.cause == "large-hello-dropped" && o.by == ProbeId::BigClassicalSplit), "{e:?}");
        assert!(!e.ruled_out.iter().any(|o| o.cause == "pinned-nist"), "{e:?}");
    }
    // The same with P-256 alongside: still not a size problem.
    let r = check(server(|_, ch| Some(tls13(ch, &[SECP384R1, SECP256R1]))));
    assert_ne!(r.cause_code.code(), "large-hello-dropped", "{:?}", probes(&r));
    assert_ne!(r.verdict, Verdict::Broken, "{:?}", probes(&r));
}

/// REG-002: a server whose limiter is already closed when pqdoctor arrives accepts every connection
/// and closes it without a byte, from the first probe on. Nothing was learned about TLS: the
/// verdict is that there was no reply, never that the server lacks TLS 1.3 or PQ.
#[test]
fn reg_002_silence_from_the_first_probe_is_never_no_tls() {
    let r = check(server(|_, _| None));
    assert_eq!(r.verdict, Verdict::Unreachable, "{:?} {:?}", r.cause_code.code(), probes(&r));
    assert_eq!(r.cause_code.code(), "no-reply", "{:?}", probes(&r));
    let e = &r.evidence;
    assert_eq!((e.capability, e.cause), (Seen::Inconclusive, Certainty::Inconclusive), "{e:?}");
    assert_eq!(e.reliability.unanswered, e.reliability.attempts, "{e:?}");
    assert!(e.ruled_out.is_empty(), "silence rules nothing out: {e:?}");
}

/// REG-002, second shape: the limiter closes after a few connections and stays closed for the rest
/// of the check. The probes that went unanswered are no evidence either way.
#[test]
fn reg_002_a_limiter_that_never_reopens_is_never_a_verdict_about_pq() {
    let r = check(server(|i, ch| (i < 1).then(|| tls13(ch, &[X25519_MLKEM768, X25519, SECP256R1]))));
    assert!(matches!(r.verdict, Verdict::Unreachable | Verdict::Pq), "{:?} {:?} {:?}", r.verdict, r.cause_code.code(), probes(&r));
}

/// REG-003: a PQ server behind something that resets a share of connections carrying an ML-KEM key
/// (seeded, never more than two in a row, the most the confirmation retries cover). It is PQ.
#[test]
fn reg_003_random_resets_on_pq_hellos_dont_hide_pq() {
    let mut dropped = 0;
    for seed in 1u64..=8 {
        let state = std::sync::Mutex::new((seed, 0u32));
        let r = check(server(move |_, ch| {
            if ch.shares.contains(&X25519_MLKEM768) {
                let mut s = state.lock().unwrap();
                s.0 = s.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                if (s.0 >> 33) % 3 == 0 && s.1 < 2 {
                    s.1 += 1;
                    return None;
                }
                s.1 = 0;
            }
            Some(tls13(ch, &[X25519_MLKEM768, X25519, SECP256R1]))
        }));
        assert_eq!(r.verdict, Verdict::Pq, "seed {seed}: {:?} {:?}", r.cause_code.code(), probes(&r));
        // Capability stands even though retries were needed; the resets are recorded, not lost.
        let e = &r.evidence;
        assert_eq!(e.capability, Seen::Confirmed, "seed {seed}: {e:?}");
        let recorded: usize = r.probes.iter().map(|p| p.unanswered.len()).sum();
        assert_eq!(recorded as u32 + r.probes.iter().filter(|p| p.reply.silent()).count() as u32, e.reliability.unanswered, "seed {seed}");
        dropped += recorded;
    }
    assert!(dropped > 0, "the seeds reset some PQ connections");
}

/// Every attempt is in the report: a probe answered on its retry keeps the unanswered first try,
/// and the JSON carries both, plus the evidence block.
#[test]
fn a_retry_is_recorded_not_overwritten() {
    let first = std::sync::atomic::AtomicBool::new(true);
    let r = check(server(move |_, ch| {
        if ch.shares.contains(&X25519_MLKEM768) && first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return None;
        }
        Some(tls13(ch, &[X25519_MLKEM768, X25519, SECP256R1]))
    }));
    assert_eq!(r.verdict, Verdict::Pq, "{:?}", probes(&r));
    // The first hello with an ML-KEM key share went unanswered once; its retry was answered.
    let retried: Vec<_> = r.probes.iter().filter(|p| !p.unanswered.is_empty()).collect();
    assert_eq!(retried.len(), 1, "{:?}", probes(&r));
    assert!(retried[0].unanswered.len() == 1 && retried[0].reply.is_hello(), "{:?}", retried[0]);
    assert_eq!((r.evidence.reliability.recovered_by_retry, r.evidence.cause), (1, Certainty::Confirmed), "{:?}", r.evidence);
    let json = serde_json::to_value(&r).unwrap();
    assert!(json["evidence"]["ruledOut"].is_array() && json["evidence"]["capability"] == "confirmed", "{}", json["evidence"]);
    let probes = json["probes"].as_array().unwrap();
    assert_eq!(probes.iter().filter(|p| p.get("unanswered").is_some()).count(), 1, "only the retried probe lists attempts");
}

/// `--normal-profile` tells "offered" from "negotiated by a normal client": this server takes
/// X25519MLKEM768 when it's the only share (the PQ-only probe gets it) but prefers X25519 when a
/// hello carries both, as browsers send. The probes alone say PQ; the browser-like hello doesn't.
#[test]
fn the_normal_profile_shows_a_server_that_only_picks_pq_when_it_must() {
    let mine = [X25519, X25519_MLKEM768];
    let addr = server(move |_, ch| {
        Some(match mine.iter().find(|g| ch.shares.contains(g)) {
            Some(g) => server_hello(false, *g, &ch.session_id),
            None => match mine.iter().find(|g| ch.groups.contains(g)) {
                Some(g) => server_hello(true, *g, &ch.session_id),
                None => HANDSHAKE_FAILURE.to_vec(),
            },
        })
    });
    let opts = Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, normal_profile: true, ..Options::default() };
    let r = pqdoctor::check_addr("localhost", addr.port(), addr, &opts).unwrap();
    let pq_only = r.probes.iter().find(|p| p.id == ProbeId::PqOnly).unwrap();
    assert!(matches!(pq_only.reply, pqdoctor::Reply::Hello { hrr: false, group: Some(X25519_MLKEM768), .. }), "{:?}", pq_only.reply);
    let n = r.normal_profile.as_ref().expect("recorded");
    assert!(matches!(n.result.reply, pqdoctor::Reply::Hello { hrr: false, group: Some(X25519), .. }), "{:?}", n.result.reply);
    let rec = pqdoctor::scan::Record::from_report(&r);
    assert_eq!(rec.normal_profile.unwrap().group.as_deref(), Some("X25519"));
}
