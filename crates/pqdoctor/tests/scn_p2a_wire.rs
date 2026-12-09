//! Scenario tests, P2/P3 engine batch A (lab/scenarios/results/p2-engine-a.csv): the ClientHellos
//! pqdoctor sends and how it reads the ServerHello (categories 01-10). Record-only pass: tests that
//! show a bug are `#[ignore = "PQD-xxxx: ..."]` and fail when run with `--ignored`.

use pqdoctor::{client_hello, probe_hellos, Cause, Options, ProbeId, Reply, Verdict, SECP256R1, SECP256R1_MLKEM768, TLS12, TLS13, X25519, X25519_MLKEM768};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

const HRR: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

// ── ClientHello reader ──────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Ch {
    session_id: Vec<u8>,
    suites: Vec<u16>,
    exts: Vec<(u16, Vec<u8>)>,
}

impl Ch {
    fn ext(&self, t: u16) -> Option<&[u8]> {
        self.exts.iter().find(|(x, _)| *x == t).map(|(_, b)| b.as_slice())
    }
    fn list16(&self, t: u16) -> Vec<u16> {
        let b = self.ext(t).unwrap_or(&[]);
        b.get(2..).unwrap_or(&[]).chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }
    fn groups(&self) -> Vec<u16> {
        self.list16(0x000a)
    }
    fn shares(&self) -> Vec<(u16, Vec<u8>)> {
        let Some(b) = self.ext(0x0033) else { return vec![] };
        assert_eq!(u16::from_be_bytes([b[0], b[1]]) as usize, b.len() - 2, "key_share list length");
        let mut out = vec![];
        let mut p = 2;
        while p + 4 <= b.len() {
            let g = u16::from_be_bytes([b[p], b[p + 1]]);
            let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
            out.push((g, b[p + 4..p + 4 + l].to_vec()));
            p += 4 + l;
        }
        assert_eq!(p, b.len(), "key shares fill the extension");
        out
    }
    fn share_groups(&self) -> Vec<u16> {
        self.shares().into_iter().map(|s| s.0).collect()
    }
}

/// Parses one ClientHello record, asserting every length field adds up.
fn parse_ch(rec: &[u8]) -> Ch {
    assert_eq!(rec[0], 22);
    assert_eq!(5 + u16::from_be_bytes([rec[3], rec[4]]) as usize, rec.len(), "one record");
    let m = &rec[5..];
    assert_eq!(m[0], 1);
    assert_eq!(u32::from_be_bytes([0, m[1], m[2], m[3]]) as usize, m.len() - 4, "24-bit handshake length");
    let b = &m[4..];
    let mut p = 2 + 32;
    let sl = b[p] as usize;
    let session_id = b[p + 1..p + 1 + sl].to_vec();
    p += 1 + sl;
    let cl = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    let suites = b[p + 2..p + 2 + cl].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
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
    assert_eq!(p, end);
    Ch { session_id, suites, exts }
}

// ── ServerHello builder ─────────────────────────────────────────────────────────

#[derive(Clone)]
struct Sh {
    legacy: u16,
    random: [u8; 32],
    sid: Vec<u8>,
    cipher: u16,
    comp: u8,
    exts: Vec<(u16, Vec<u8>)>,
}

/// A valid server key share for `group`: an X25519 / P-256 point a client accepts, ML-KEM bytes.
fn share(group: u16) -> Vec<u8> {
    let n = pqdoctor::server_share_len(group).unwrap();
    let mut key = vec![1u8; n];
    let x = [vec![9u8], vec![0u8; 31]].concat();
    match group {
        X25519 => key.copy_from_slice(&x),
        X25519_MLKEM768 => key[1088..].copy_from_slice(&x),
        SECP256R1 => key.copy_from_slice(&pqdoctor::key_share(SECP256R1)),
        SECP256R1_MLKEM768 => key[..65].copy_from_slice(&pqdoctor::key_share(SECP256R1)),
        _ => {}
    }
    key
}

fn ks(group: u16) -> (u16, Vec<u8>) {
    let k = share(group);
    let mut b = group.to_be_bytes().to_vec();
    b.extend((k.len() as u16).to_be_bytes());
    b.extend(k);
    (0x0033, b)
}
fn ks_hrr(group: u16) -> (u16, Vec<u8>) {
    (0x0033, group.to_be_bytes().to_vec())
}
fn sv(v: u16) -> (u16, Vec<u8>) {
    (0x002b, v.to_be_bytes().to_vec())
}

impl Sh {
    /// A correct TLS 1.3 ServerHello for `ch` picking `group` (or a retry asking for it).
    fn tls13(ch: Option<&Ch>, hrr: bool, group: u16) -> Sh {
        Sh {
            legacy: TLS12,
            random: if hrr { HRR } else { [7u8; 32] },
            sid: ch.map(|c| c.session_id.clone()).unwrap_or_else(|| vec![0; 32]),
            cipher: 0x1301,
            comp: 0,
            exts: vec![sv(TLS13), if hrr { ks_hrr(group) } else { ks(group) }],
        }
    }
    fn message(&self) -> Vec<u8> {
        let mut b = self.legacy.to_be_bytes().to_vec();
        b.extend(self.random);
        b.push(self.sid.len() as u8);
        b.extend(&self.sid);
        b.extend(self.cipher.to_be_bytes());
        b.push(self.comp);
        let mut e = vec![];
        for (t, body) in &self.exts {
            e.extend(t.to_be_bytes());
            e.extend((body.len() as u16).to_be_bytes());
            e.extend(body);
        }
        b.extend((e.len() as u16).to_be_bytes());
        b.extend(e);
        let mut m = vec![2u8];
        m.extend(&(b.len() as u32).to_be_bytes()[1..]);
        m.extend(b);
        m
    }
    fn record(&self) -> Vec<u8> {
        records(&self.message(), usize::MAX)
    }
}

/// Handshake bytes as TLS records of at most `max` bytes each.
fn records(hs: &[u8], max: usize) -> Vec<u8> {
    let mut out = vec![];
    for c in hs.chunks(max.min(16384)) {
        out.extend([22, 3, 3]);
        out.extend((c.len() as u16).to_be_bytes());
        out.extend(c);
    }
    out
}

fn pq_hello() -> pqdoctor::Hello {
    probe_hellos(&Some("a.test".into())).into_iter().find(|p| p.0 == ProbeId::PqOnly).unwrap().1
}

/// What parse_reply + conform make of `data` for the PqOnly hello.
fn read_pq(data: &[u8]) -> Reply {
    pqdoctor::conform(&pq_hello(), pqdoctor::parse_reply(data).expect("a complete reply"))
}

// ── fake servers ───────────────────────────────────────────────────────────────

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

/// What a fake server does with one connection.
enum Act {
    Send(Vec<u8>),
    /// Write these bytes, then hold the connection open for 6 s without more.
    SendHold(Vec<u8>),
}

/// A loopback server: `reply(connection number, hello)` decides what it does.
fn serve_act(reply: impl Fn(usize, &Ch) -> Act + Send + Sync + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let reply = Arc::new(reply);
    let n = Arc::new(AtomicUsize::new(0));
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let (reply, i) = (reply.clone(), n.fetch_add(1, Ordering::SeqCst));
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let Some(rec) = read_record(&mut s) else { return };
                let ch = parse_ch(&rec);
                match reply(i, &ch) {
                    Act::Send(b) => {
                        let _ = s.write_all(&b);
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Act::SendHold(b) => {
                        let _ = s.write_all(&b);
                        std::thread::sleep(Duration::from_secs(6));
                    }
                }
            });
        }
    });
    addr
}

/// `serve_act` with `Some(bytes)` = send them, `None` = hold the connection open, silent.
fn serve(reply: impl Fn(usize, &Ch) -> Option<Vec<u8>> + Send + Sync + 'static) -> SocketAddr {
    serve_act(move |i, ch| match reply(i, ch) {
        Some(b) => Act::Send(b),
        None => Act::SendHold(vec![]),
    })
}

/// A TLS 1.3 server with `mine` (best first): its best group the hello has a share for, else a
/// retry for its best listed group, else handshake_failure. Every reply goes through `edit`.
fn tls13_server(mine: &'static [u16], edit: impl Fn(&Ch, Sh) -> Sh + Send + Sync + 'static) -> SocketAddr {
    serve(move |_, ch| Some(answer(ch, mine, &edit)))
}

fn answer(ch: &Ch, mine: &[u16], edit: &impl Fn(&Ch, Sh) -> Sh) -> Vec<u8> {
    let shares = ch.share_groups();
    if let Some(g) = mine.iter().find(|g| ch.groups().contains(g)) {
        let sh = if shares.contains(g) { Sh::tls13(Some(ch), false, *g) } else { Sh::tls13(Some(ch), true, *g) };
        return edit(ch, sh).record();
    }
    vec![21, 3, 3, 0, 2, 2, 40]
}

fn quiet() -> Options {
    Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, ..Options::default() }
}

fn check(addr: SocketAddr) -> pqdoctor::Report {
    pqdoctor::check_addr("a.test", addr.port(), addr, &quiet()).unwrap()
}

fn summaries(r: &pqdoctor::Report) -> Vec<String> {
    r.probes.iter().map(|p| format!("{:?}: {}", p.id, p.summary)).collect()
}

const PQ_SERVER: &[u16] = &[X25519_MLKEM768, X25519, SECP256R1];

// ── 01, 02, 04, 07, 10: the hellos themselves ───────────────────────────────────

/// PQD-0013/0014/0017/0039/0091-0096/0159/0171/0241/0242/0244/0245: every key-exchange hello,
/// for SNI lengths around the 1- and 2-byte length boundaries, is well-formed to its last length
/// field; probes share suites, versions, ALPN and signature schemes; every key share is for a
/// listed group, at most once, in the RFC encoding (P-256 uncompressed and on the curve, X25519
/// contributory, ML-KEM first in X25519MLKEM768, the ECDH point first in SecP256r1MLKEM768).
#[test]
fn every_probe_hello_is_well_formed_and_matched() {
    let mut names: Vec<Option<String>> = vec![None, Some("a.test".into())];
    for n in [60usize, 61, 62, 63, 64, 120, 126, 127, 128, 200, 251, 252, 253] {
        let label = "a".repeat(63);
        let mut s = String::new();
        while s.len() + 64 <= n {
            s.push_str(&label);
            s.push('.');
        }
        s.push_str(&"b".repeat(n - s.len()));
        names.push(Some(s));
    }
    for sni in &names {
        let plan = probe_hellos(sni);
        let first = parse_ch(&client_hello(&plan[0].1));
        for (id, h, _) in &plan {
            let ch = parse_ch(&client_hello(h));
            // Same suites (all three TLS 1.3 ones), versions, ALPN and signature schemes everywhere.
            assert_eq!(ch.suites, first.suites, "{id:?}");
            assert!([0x1301, 0x1302, 0x1303].iter().all(|s| ch.suites.contains(s)), "{id:?}");
            assert_eq!(ch.ext(0x002b), Some(&[4u8, 3, 4, 3, 3][..]), "{id:?}: supported_versions = TLS 1.3, 1.2");
            assert_eq!(ch.ext(0x0010), first.ext(0x0010), "{id:?}: ALPN");
            assert_eq!(ch.ext(0x000d), first.ext(0x000d), "{id:?}: signature_algorithms");
            assert_eq!(ch.list16(0x000d).len(), 17, "{id:?}: signature_algorithms not empty");
            assert_eq!(ch.session_id.len(), 32, "{id:?}: compatibility-mode session id");
            // ALPN: no empty protocol name, list length matches.
            let a = ch.ext(0x0010).unwrap();
            assert_eq!(u16::from_be_bytes([a[0], a[1]]) as usize, a.len() - 2);
            let mut p = 2;
            while p < a.len() {
                assert!(a[p] > 0, "{id:?}: zero-length ALPN entry");
                p += 1 + a[p] as usize;
            }
            assert_eq!(p, a.len());
            // SNI: one host_name entry, lengths consistent.
            if let Some(n) = sni {
                let s = ch.ext(0x0000).unwrap();
                assert_eq!(u16::from_be_bytes([s[0], s[1]]) as usize, s.len() - 2);
                assert_eq!(s[2], 0);
                assert_eq!(&s[5..], n.as_bytes());
            } else {
                assert!(ch.ext(0x0000).is_none());
            }
            // Key shares: listed groups only, no repeats, RFC encodings.
            let sg = ch.share_groups();
            let mut d = sg.clone();
            d.dedup();
            assert_eq!(d, sg, "{id:?}: a group shared twice");
            assert!(sg.iter().all(|g| ch.groups().contains(g)), "{id:?}: a share for an unlisted group");
            for (g, k) in ch.shares() {
                let p256 = |p: &[u8]| {
                    assert_eq!((p.len(), p[0]), (65, 4), "{id:?}: uncompressed P-256");
                    assert!(p256::PublicKey::from_sec1_bytes(p).is_ok(), "{id:?}: P-256 point on the curve");
                };
                let x25519 = |u: &[u8]| {
                    let s = x25519_dalek::StaticSecret::from([0x5a; 32]);
                    let u: [u8; 32] = u.try_into().unwrap();
                    assert!(s.diffie_hellman(&x25519_dalek::PublicKey::from(u)).was_contributory(), "{id:?}: X25519 share is small-order");
                };
                match g {
                    X25519 => x25519(&k),
                    SECP256R1 => p256(&k),
                    X25519_MLKEM768 => {
                        assert_eq!(k.len(), 1184 + 32);
                        x25519(&k[1184..]);
                    }
                    SECP256R1_MLKEM768 => {
                        assert_eq!(k.len(), 65 + 1184);
                        p256(&k[..65]);
                    }
                    _ => {}
                }
            }
        }
        // The NIST-only control sends a P-256 share and no X25519 anywhere.
        let nist = parse_ch(&client_hello(&plan.iter().find(|p| p.0 == ProbeId::NistOnly).unwrap().1));
        assert_eq!(nist.share_groups(), vec![SECP256R1]);
        assert!(!nist.groups().contains(&X25519));
    }
}

// ── 08: ServerHello framing and parsing ─────────────────────────────────────────

/// PQD-0186/0187/0188/0192/0200: a ServerHello followed by another handshake message in the same
/// record is read by its own length; an empty handshake record before it is skipped; unknown and
/// optional extensions before key_share don't move the offsets; a declared length one byte too
/// long waits for more, one byte too short is invalid.
#[test]
fn server_hello_framing_and_unknown_extensions() {
    let sh = Sh::tls13(None, false, X25519_MLKEM768);
    let is_pq = |r: &Reply| matches!(r, Reply::Hello { hrr: false, group: Some(X25519_MLKEM768), .. });
    // Two messages coalesced: ServerHello + a fake Certificate (type 11) in one record.
    let mut two = sh.message();
    two.extend([11, 0, 0, 4, 0, 0, 0, 0]);
    assert!(is_pq(&read_pq(&records(&two, usize::MAX))), "{:?}", read_pq(&records(&two, usize::MAX)));
    // A zero-length handshake record first.
    let mut z = vec![22, 3, 3, 0, 0];
    z.extend(sh.record());
    assert!(is_pq(&read_pq(&z)));
    // Unknown and optional extensions before and after key_share.
    let mut odd = sh.clone();
    odd.exts = vec![(0xfe0d, vec![0x11, 0xec, 0, 0x33, 1, 2, 3]), (0x5a5a, vec![]), sv(TLS13), (0x7f00, vec![9; 300]), ks(X25519_MLKEM768), (0x4444, vec![0; 3])];
    assert!(is_pq(&read_pq(&odd.record())), "{:?}", read_pq(&odd.record()));
    // The 24-bit handshake length off by one either way.
    let m = sh.message();
    let len = u32::from_be_bytes([0, m[1], m[2], m[3]]);
    for (delta, want_wait) in [(1i64, true), (-1, false)] {
        let mut bad = m.clone();
        let l = (len as i64 + delta) as u32;
        bad[1..4].copy_from_slice(&l.to_be_bytes()[1..]);
        let r = pqdoctor::parse_reply(&records(&bad, usize::MAX));
        if want_wait {
            assert!(r.is_none(), "too long must wait: {r:?}");
        } else {
            assert!(!matches!(r, Some(Reply::Hello { group: Some(X25519_MLKEM768), .. })), "too short must not count: {r:?}");
        }
    }
}

/// PQD-0123/0124/0173: a HelloRetryRequest with a 255-byte cookie, cut into 7-byte records, is
/// still a retry request (never an ordinary ServerHello) and TLS 1.3 by supported_versions though
/// its legacy_version says TLS 1.2.
#[test]
fn a_retry_request_with_a_long_cookie_across_records() {
    let mut hrr = Sh::tls13(None, true, X25519_MLKEM768);
    hrr.exts.push((0x002c, [vec![0, 253], vec![0xab; 253]].concat()));
    for max in [usize::MAX, 64, 7, 1] {
        let r = pqdoctor::parse_reply(&records(&hrr.message(), max)).unwrap();
        assert!(matches!(r, Reply::Hello { hrr: true, version: TLS13, group: Some(X25519_MLKEM768), .. }), "{max}: {r:?}");
    }
}

/// PQD-0190/0191: an extension type twice in one ServerHello (RFC 8446 §4.2: "There MUST NOT be
/// more than one extension of the same type"; rustls, OpenSSL and Go abort). The parser keeps the
/// last copy, so a second key_share naming X25519MLKEM768 after an X25519 one, or a second
/// supported_versions, decides the verdict.
#[test]
fn a_repeated_extension_makes_the_server_hello_invalid() {
    let base = Sh::tls13(None, false, X25519_MLKEM768);
    let mut two_shares = base.clone();
    two_shares.exts = vec![sv(TLS13), ks(X25519), ks(X25519_MLKEM768)];
    let mut two_versions = base.clone();
    two_versions.exts = vec![sv(TLS12), sv(TLS13), ks(X25519_MLKEM768)];
    for (name, sh) in [("two key_share", two_shares), ("two supported_versions", two_versions)] {
        let r = read_pq(&sh.record());
        assert!(matches!(r, Reply::Invalid { .. }), "{name}: {r:?}");
    }
}

/// PQD-0043: the cipher suite in a TLS 1.3 ServerHello isn't checked. A client aborts with
/// illegal_parameter when the server picks a suite it didn't offer, or a TLS 1.2 suite in a TLS 1.3
/// ServerHello (RFC 8446 §4.1.3); a non-null compression method likewise. pqdoctor reads the group
/// and counts it.
#[test]
fn a_tls13_server_hello_with_an_impossible_suite_is_invalid() {
    for (cipher, comp) in [(0xc02f, 0u8), (0x1304, 0), (0x00ff, 0), (0x1301, 1)] {
        let mut sh = Sh::tls13(None, false, X25519_MLKEM768);
        sh.cipher = cipher;
        sh.comp = comp;
        let r = read_pq(&sh.record());
        assert!(matches!(r, Reply::Invalid { .. }), "{cipher:#06x}/{comp}: {r:?}");
    }
}

/// PQD-0114: legacy_session_id_echo isn't compared with the session id the hello sent (RFC 8446
/// §4.1.3: a client MUST abort with illegal_parameter when it doesn't match). A server (or a
/// middlebox replaying another connection's ServerHello) that echoes the wrong id is post-quantum.
#[test]
fn a_wrong_session_id_echo_never_counts() {
    let addr = tls13_server(PQ_SERVER, |_, mut sh| {
        sh.sid = vec![0x42; 32];
        sh
    });
    let r = check(addr);
    assert!(!matches!(r.verdict, Verdict::Pq | Verdict::PqWithWarning), "{:?} {:?}", r.verdict, summaries(&r));
}

/// PQD-0174: a TLS 1.2 ServerHello whose random ends in the TLS 1.3 downgrade sentinel
/// ("DOWNGRD" 01, RFC 8446 §4.1.3) says the server supports TLS 1.3 but saw a hello without it:
/// something on the path removed supported_versions. A client must abort. pqdoctor calls the
/// server tls12-only and tells the operator to turn TLS 1.3 on.
#[test]
fn a_downgrade_sentinel_isnt_tls12_only() {
    let addr = serve(|_, ch| {
        let mut random = [7u8; 32];
        random[24..].copy_from_slice(b"DOWNGRD\x01");
        Some(Sh { legacy: TLS12, random, sid: ch.session_id.clone(), cipher: 0xc02f, comp: 0, exts: vec![(0xff01, vec![0])] }.record())
    });
    let r = check(addr);
    let text = format!("{} {} {:?}", r.headline, r.cause, r.warnings).to_lowercase();
    assert!(r.cause_code != Cause::Tls12Only && text.contains("downgrad"), "{:?} {} / {}", r.cause_code, r.headline, r.cause);
}

/// PQD-0125: a "retry request" missing supported_versions (RFC 8446 §4.1.4: it MUST carry it), or
/// one that changes nothing (no key_share, no cookie: the client MUST abort), is taken as a
/// reply: without supported_versions it's read as a TLS 1.2 ServerHello, so a server answering
/// every hello that way is tls12-only.
#[test]
fn an_incomplete_retry_request_is_invalid() {
    let bare = Sh { legacy: TLS12, random: HRR, sid: vec![0; 32], cipher: 0x1301, comp: 0, exts: vec![] };
    let mut no_change = bare.clone();
    no_change.exts = vec![sv(TLS13)];
    for (name, sh) in [("no supported_versions", bare.clone()), ("changes nothing", no_change)] {
        let r = read_pq(&sh.record());
        assert!(matches!(r, Reply::Invalid { .. }), "{name}: {r:?}");
    }
    let addr = serve(move |_, ch| {
        let mut b = bare.clone();
        b.sid = ch.session_id.clone();
        Some(b.record())
    });
    let r = check(addr);
    assert_ne!(r.cause_code, Cause::Tls12Only, "{} {:?}", r.headline, summaries(&r));
}

// ── 07: versions ───────────────────────────────────────────────────────────────

/// PQD-0162/0164: a TLS 1.0 / 1.1 answer is named "TLS 1.2 only" ("This server answered with TLS
/// 1.2"). The verdict (not post-quantum, no TLS 1.3) is right; the version is wrong.
#[test]
fn an_old_tls_answer_is_named_by_its_version() {
    for (v, name) in [(0x0301u16, "1.0"), (0x0302, "1.1")] {
        let addr = serve(move |_, ch| Some(Sh { legacy: v, random: [7u8; 32], sid: ch.session_id.clone(), cipher: 0x002f, comp: 0, exts: vec![] }.record()));
        let r = check(addr);
        assert_eq!(r.verdict, Verdict::NoTls13);
        let text = format!("{} {} {:?}", r.headline, r.cause, r.fixes.iter().map(|f| &f.detail).collect::<Vec<_>>());
        assert!(!text.contains("TLS 1.2 only") && !text.contains("answered with TLS 1.2"), "TLS {name}: {text}");
    }
}

/// PQD-0163/0168: an SSLv3-style alert (record version 3.0) is TLS's answer, not a timeout; a
/// TLS 1.0-only server is not post-quantum and has no TLS 1.3 (verdict checked here; its wording
/// is PQD-0162).
#[test]
fn legacy_answers_are_answers() {
    let addr = serve(|_, _| Some(vec![21, 3, 0, 0, 2, 2, 40]));
    let r = check(addr);
    assert_eq!((r.verdict, r.cause_code), (Verdict::NoTls13, Cause::HandshakeRefused), "{:?}", summaries(&r));
    let addr = serve(|_, ch| Some(Sh { legacy: 0x0301, random: [7u8; 32], sid: ch.session_id.clone(), cipher: 0x002f, comp: 0, exts: vec![] }.record()));
    let r = check(addr);
    assert!(matches!(r.verdict, Verdict::NoTls13) && r.group.is_none(), "{:?}", r.verdict);
}

/// PQD-0115: the PQ hello gets a TLS 1.2 ServerHello while the classical hello gets TLS 1.3 (a
/// server that falls back to TLS 1.2 when it can't use the key share). Not post-quantum (right),
/// but the cause says the server "asks for a classical group" when offered X25519MLKEM768; it
/// answered that hello with TLS 1.2, which nothing in the text mentions.
#[test]
fn tls12_to_the_pq_hello_only_is_not_pq() {
    let addr = serve(|_, ch| {
        let shares = ch.share_groups();
        if shares == [X25519_MLKEM768] {
            return Some(Sh { legacy: TLS12, random: [7u8; 32], sid: ch.session_id.clone(), cipher: 0xc02f, comp: 0, exts: vec![] }.record());
        }
        Some(answer(ch, &[X25519, SECP256R1], &|_, s| s))
    });
    let r = check(addr);
    assert_eq!(r.verdict, Verdict::NotPq, "{:?}", summaries(&r));
    println!("PQD-0115: {:?} / {} / {}", r.cause_code, r.headline, r.cause);
    assert!(r.cause.contains("TLS 1.2") || r.warnings.iter().any(|w| w.contains("TLS 1.2")), "the cause or a warning should say the PQ hello got TLS 1.2: {}", r.cause);
}

// ── 05: retry requests ──────────────────────────────────────────────────────────

/// PQD-0116: the preference probe is asked to retry with SecP256r1MLKEM768, and the confirmation
/// hello (that group with a share) gets no answer at all, twice. The request alone is then
/// credited: pq-other-group (post-quantum with a warning) and no word that it wasn't confirmed —
/// the case PQD-0106 fixed for a refusal, still open for silence.
#[test]
fn an_unconfirmed_retry_request_isnt_pq_other_group() {
    let addr = serve(|_, ch| {
        if ch.share_groups() == [SECP256R1_MLKEM768] {
            return None; // the confirmation hello: held open, never answered
        }
        Some(answer(ch, &[SECP256R1_MLKEM768, X25519, SECP256R1], &|_, s| s))
    });
    let r = check(addr);
    let unconfirmed = r.warnings.iter().any(|w| w.contains("no reply") || w.contains("timed out") || w.contains("confirm"));
    assert!(r.cause_code != Cause::PqOtherGroup || unconfirmed, "{:?} {:?} {:?}", r.cause_code, r.warnings, summaries(&r));
}

/// PQD-0195: the PQ hellos get the start of a ServerHello and then nothing (held open). Classical
/// hellos of the same size work, so it's the PQ hello that breaks: broken, never classical-only or
/// unreachable.
#[test]
fn a_stall_mid_server_hello_is_a_failure_not_classical() {
    let addr = serve_act(|_, ch| {
        if ch.share_groups() == [X25519_MLKEM768] {
            let rec = Sh::tls13(Some(ch), false, X25519_MLKEM768).record();
            return Act::SendHold(rec[..40].to_vec());
        }
        Act::Send(answer(ch, &[X25519, SECP256R1], &|_, s| s))
    });
    let r = check(addr);
    assert_eq!((r.verdict, r.cause_code), (Verdict::Broken, Cause::PqGroupRejected), "{:?}", summaries(&r));
}

/// PQD-0110-0112/0118-0122: the preference probe is a request, the PqOnly ServerHello the
/// negotiation. A server that has the hybrid but picks X25519 when given an X25519 share is pq
/// (not pq-preferred) with the warning; one that asks for the hybrid is pq-preferred; one that asks
/// for P-256 when given the hybrid share is not post-quantum.
#[test]
fn preference_is_separate_from_capability() {
    // Hybrid-capable, picks whatever the client shared: pq, not preferred, warned.
    let addr = serve(|_, ch| {
        let s = ch.share_groups();
        let g = [X25519_MLKEM768, X25519, SECP256R1].into_iter().find(|g| s.contains(g));
        Some(match g {
            Some(g) => Sh::tls13(Some(ch), false, g).record(),
            None => answer(ch, PQ_SERVER, &|_, s| s),
        })
    });
    let r = check(addr);
    assert_eq!((r.verdict, r.cause_code, r.prefers_pq), (Verdict::Pq, Cause::Pq, false), "{:?}", summaries(&r));
    assert!(r.warnings.iter().any(|w| w.contains("takes X25519")), "{:?}", r.warnings);
    // Prefers the hybrid: asks for it.
    let r = check(tls13_server(PQ_SERVER, |_, s| s));
    assert_eq!((r.verdict, r.cause_code, r.prefers_pq), (Verdict::Pq, Cause::PqPreferred, true));
    // Classical only, prefers P-256: asks for P-256 when sent the hybrid share.
    let r = check(tls13_server(&[SECP256R1, X25519], |_, s| s));
    assert_eq!(r.verdict, Verdict::NotPq, "{:?}", summaries(&r));
    assert!(!r.prefers_pq);
    assert!(matches!(r.cause_code, Cause::PinnedNist | Cause::NoMlkem), "{:?}", r.cause_code);
}
