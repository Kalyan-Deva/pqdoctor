//! Scenario tests, P2 engine batch B (lab/scenarios/results/p2-engine-b.csv), UDP: QUIC Retry
//! handling (categories 61) and DTLS cookie exchanges (63). Fake servers on loopback built from
//! pqdoctor's public QUIC/DTLS helpers. The bugs these tests found are fixed (2026-11-24 fix pass).

use pqdoctor::quic::{self, initial_keys, open_initial, read_varint, Frames, Packet};
use pqdoctor::{Verdict, X25519, X25519_MLKEM768};
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

// ── TLS bits ───────────────────────────────────────────────────────────────────

/// (groups, key share groups) of a ClientHello body (no handshake header), skipping `cookie`
/// for DTLS.
fn groups_and_shares(body: &[u8], dtls: bool) -> (Vec<u16>, Vec<u16>) {
    let mut p = 2 + 32;
    p += 1 + body[p] as usize;
    if dtls {
        p += 1 + body[p] as usize;
    }
    p += 2 + u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 1 + body[p] as usize;
    let end = p + 2 + u16::from_be_bytes([body[p], body[p + 1]]) as usize;
    p += 2;
    let (mut groups, mut shares) = (vec![], vec![]);
    while p + 4 <= end {
        let t = u16::from_be_bytes([body[p], body[p + 1]]);
        let l = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        let e = &body[p + 4..p + 4 + l];
        match t {
            0x000a => groups = e[2..].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect(),
            0x0033 => {
                let mut q = 2;
                while q + 4 <= e.len() {
                    shares.push(u16::from_be_bytes([e[q], e[q + 1]]));
                    q += 4 + u16::from_be_bytes([e[q + 2], e[q + 3]]) as usize;
                }
            }
            _ => {}
        }
        p += 4 + l;
    }
    (groups, shares)
}

/// A ServerHello handshake message (type, length, body) picking `group` with a valid share.
/// `version`: supported_versions (0x0304 TLS 1.3, 0xfefc DTLS 1.3); `legacy`: 0x0303 or 0xfefd.
fn server_hello_msg(group: u16, version: u16, legacy: u16) -> Vec<u8> {
    let mut b = legacy.to_be_bytes().to_vec();
    b.extend([7u8; 32]);
    b.push(0);
    b.extend([0x13, 0x01, 0]);
    let n = pqdoctor::server_share_len(group).unwrap();
    let mut key = vec![1u8; n];
    let x = [vec![9u8], vec![0u8; 31]].concat();
    key[n - 32..].copy_from_slice(&x);
    let mut ks = group.to_be_bytes().to_vec();
    ks.extend((n as u16).to_be_bytes());
    ks.extend(key);
    let mut exts = vec![0x00, 0x2b, 0, 2];
    exts.extend(version.to_be_bytes());
    exts.extend([0x00, 0x33]);
    exts.extend((ks.len() as u16).to_be_bytes());
    exts.extend(ks);
    b.extend((exts.len() as u16).to_be_bytes());
    b.extend(exts);
    let mut m = vec![2u8];
    m.extend(&(b.len() as u32).to_be_bytes()[1..]);
    m.extend(b);
    m
}

// ── QUIC ───────────────────────────────────────────────────────────────────────

/// One client Initial as the server sees it.
#[derive(Debug, Clone)]
struct Seen {
    dcid: Vec<u8>,
    scid: Vec<u8>,
    token: Vec<u8>,
    pn: u64,
    first_offset: Option<u64>,
    ch: Option<Vec<u8>>,
}

/// The packet number of a client Initial (header protection removed with the client's hp key).
fn packet_number(hp: &[u8; 16], d: &[u8], pn_offset: usize) -> u64 {
    use aes_gcm::aes::cipher::{BlockEncrypt, KeyInit};
    let c = aes_gcm::aes::Aes128::new(hp.into());
    let mut block = aes_gcm::aes::Block::clone_from_slice(&d[pn_offset + 4..pn_offset + 20]);
    c.encrypt_block(&mut block);
    let pn_len = ((d[0] ^ (block[0] & 0x0f)) & 3) as usize + 1;
    (0..pn_len).fold(0u64, |a, i| (a << 8) | (d[pn_offset + i] ^ block[1 + i]) as u64)
}

/// A fake QUIC server: every client Initial goes to `answer`, whose datagrams are sent back.
fn quic_server(answer: impl Fn(&Seen) -> Vec<Vec<u8>> + Send + 'static) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let log: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let lg = log.clone();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 2048];
        let mut hellos: BTreeMap<Vec<u8>, Frames> = BTreeMap::new();
        loop {
            let (n, from) = match sock.recv_from(&mut buf) {
                Ok(got) => got,
                // On Windows an ICMP port unreachable from an earlier send (to a client that already
                // closed its socket) comes back as an error on the next receive: not the end of this server.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(_) => return,
            };
            let d = &buf[..n];
            let dl = d[5] as usize;
            let dcid = d[6..6 + dl].to_vec();
            let sl = d[6 + dl] as usize;
            let scid = d[7 + dl..7 + dl + sl].to_vec();
            let mut q = 7 + dl + sl;
            let (tl, k) = read_varint(&d[q..]).unwrap();
            let token = d[q + k..q + k + tl as usize].to_vec();
            q += k + tl as usize;
            let (_, k) = read_varint(&d[q..]).unwrap();
            q += k;
            let (c, _) = initial_keys(&dcid);
            let pn = packet_number(&c.hp, d, q);
            let Some(Packet::Initial { frames, .. }) = open_initial(&c, d, q) else { continue };
            let first_offset = read_varint(&frames[1..]).map(|(o, _)| o);
            let f = hellos.entry(dcid.clone()).or_default();
            f.add(&frames);
            let st = f.stream();
            let ch = (st.len() >= 4 && st.len() >= 4 + u32::from_be_bytes([0, st[1], st[2], st[3]]) as usize).then_some(st);
            let seen = Seen { dcid, scid, token, pn, first_offset, ch };
            lg.lock().unwrap().push(seen.clone());
            for out in answer(&seen) {
                let _ = sock.send_to(&out, from);
            }
        }
    });
    (addr, log)
}

/// The server's Initial with its ServerHello (X25519MLKEM768 when the hello has its share, else X25519).
fn quic_sh(v: &Seen) -> Vec<Vec<u8>> {
    let Some(ch) = &v.ch else { return vec![] };
    let (_, shares) = groups_and_shares(&ch[4..], false);
    let g = if shares.contains(&X25519_MLKEM768) { X25519_MLKEM768 } else { X25519 };
    let (_, server) = initial_keys(&v.dcid);
    let frames = quic::crypto_frame(0, &server_hello_msg(g, 0x0304, 0x0303));
    vec![quic::client_initial(&server, &v.scid, &[9; 8], &[], 0, &frames, 0)]
}

/// A Retry to `odcid`'s sender (`to`), with a valid RFC 9001 §5.8 integrity tag or a forged one.
fn retry(odcid: &[u8], to: &[u8], new_scid: &[u8], token: &[u8], valid: bool) -> Vec<u8> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let mut p = vec![0xf0];
    p.extend(quic::QUIC_V1.to_be_bytes());
    p.push(to.len() as u8);
    p.extend(to);
    p.push(new_scid.len() as u8);
    p.extend(new_scid);
    p.extend(token);
    let tag = if valid {
        let key = [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e];
        let nonce = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];
        let mut aad = vec![odcid.len() as u8];
        aad.extend(odcid);
        aad.extend(&p);
        aes_gcm::Aes128Gcm::new((&key).into()).encrypt((&nonce).into(), Payload { msg: &[], aad: &aad }).unwrap()
    } else {
        vec![0u8; 16]
    };
    p.extend(tag);
    p
}

/// A server that wants address validation: a Retry to the first Initial of every tokenless
/// attempt, the ServerHello once the token comes back.
fn retrying_server(valid_tag: bool) -> (SocketAddr, Arc<Mutex<Vec<Seen>>>) {
    quic_server(move |v| {
        if v.token.is_empty() {
            if v.first_offset == Some(0) {
                let new: Vec<u8> = v.scid.iter().map(|b| b ^ 0x77).collect();
                return vec![retry(&v.dcid, &v.scid, &new, b"address-token", valid_tag)];
            }
            return vec![];
        }
        quic_sh(v)
    })
}

/// PQD-1502/1510/1523 (control): a Retry with a valid integrity tag is followed (token echoed
/// unchanged, new connection ID) and the verdict comes from the ServerHello after it.
#[test]
fn a_valid_retry_is_followed_to_the_server_hello() {
    let (addr, log) = retrying_server(true);
    let r = quic::check_addr("localhost", addr.port(), addr);
    assert!(r.retry, "{r:?}");
    assert_eq!(r.verdict, Verdict::Pq, "{r:?}");
    assert!(log.lock().unwrap().iter().filter(|s| !s.token.is_empty()).all(|s| s.token == b"address-token"));
}

/// PQD-1502: RFC 9000 §17.2.5.2 / RFC 9001 §5.8: a client MUST discard a Retry whose integrity
/// tag doesn't verify. A forged Retry (all-zero tag here; anyone who sees the client's
/// connection IDs can make one) used to be followed; quic.rs now verifies the tag.
#[test]
fn a_retry_with_a_bad_integrity_tag_is_discarded() {
    let (addr, _) = retrying_server(false);
    let r = quic::check_addr("localhost", addr.port(), addr);
    assert!(!r.retry, "a Retry with a forged integrity tag was followed: {r:?}");
}

/// PQD-1514: RFC 9000 §17.2.5.3: after a Retry the client MUST NOT reset its packet numbers; the
/// Initials that carry the token must continue the numbering (pqdoctor used to start again at 0).
#[test]
fn packet_numbers_continue_after_a_retry() {
    let (addr, log) = retrying_server(true);
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock.connect(addr).unwrap();
    let (r, retried, _) = quic::exchange(&sock, &Some("localhost".into()), &[X25519, 0x0017], &[X25519], Duration::from_secs(3));
    assert!(retried && r.is_hello(), "{r:?}");
    let log = log.lock().unwrap();
    let before = log.iter().filter(|s| s.token.is_empty()).map(|s| s.pn).max().unwrap();
    let after: Vec<u64> = log.iter().filter(|s| !s.token.is_empty()).map(|s| s.pn).collect();
    assert!(after.iter().all(|pn| *pn > before), "Initials before the Retry used up to {before}, after it {after:?}");
}

// ── DTLS ───────────────────────────────────────────────────────────────────────

/// One DTLS 1.2-format plaintext handshake record.
fn dtls_rec(mseq: u16, rseq: u8, typ: u8, body: &[u8]) -> Vec<u8> {
    let mut hs = vec![typ];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(mseq.to_be_bytes());
    hs.extend([0, 0, 0]);
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut r = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, rseq];
    r.extend((hs.len() as u16).to_be_bytes());
    r.extend(hs);
    r
}

/// A DTLS 1.3 server, classical (X25519), with a HelloVerifyRequest cookie before each handshake.
/// `rotate`: for a hello with an X25519MLKEM768 share it rotates its cookie secret every time, so
/// it answers every such hello (with or without a cookie) with a fresh cookie request; the KEM is
/// never negotiated either way. DTLS 1.2-only hellos get handshake_failure.
fn dtls_server(rotate: bool) -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 4096];
        let mut flights: BTreeMap<SocketAddr, pqdoctor::dtls::Flight> = BTreeMap::new();
        let mut n_cookie = 0u8;
        loop {
            let (n, from) = match s.recv_from(&mut buf) {
                Ok(got) => got,
                // On Windows an ICMP port unreachable from an earlier send (to a client that already
                // closed its socket) comes back as an error on the next receive: not the end of this server.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                Err(_) => return,
            };
            let f = flights.entry(from).or_default();
            f.add(&buf[..n]);
            let Some((1, ch)) = f.messages().into_iter().next() else { continue };
            let mseq = f.first_seq().unwrap_or(0);
            flights.remove(&from);
            let sid = ch[34] as usize;
            let clen = ch[35 + sid] as usize;
            let (_, shares) = groups_and_shares(&ch, true);
            if shares.is_empty() {
                let _ = s.send_to(&[21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40], from);
                continue;
            }
            let pq = shares.contains(&X25519_MLKEM768);
            if clen == 0 || (pq && rotate) {
                n_cookie = n_cookie.wrapping_add(1);
                let _ = s.send_to(&dtls_rec(mseq, 0, 3, &[0xfe, 0xfd, 4, n_cookie, 2, 3, 4]), from);
                continue;
            }
            let g = if pq { X25519_MLKEM768 } else { X25519 };
            let sh = server_hello_msg(g, 0xfefc, 0xfefd);
            let _ = s.send_to(&dtls_rec(mseq, 1, 2, &sh[4..]), from);
        }
    });
    addr
}

/// PQD-1564 (control): a cookie request before the hybrid ServerHello is answered and the
/// verdict is post-quantum.
#[test]
fn a_cookie_before_the_hybrid_server_hello_is_answered() {
    let r = pqdoctor::dtls::check_addr(&Some("localhost".into()), dtls_server(false));
    assert_eq!(r.verdict, Verdict::Pq, "{r:?}");
    assert!(r.probes[1].cookie, "{r:?}");
}

/// PQD-1556/1573: when the post-quantum hello gets only cookie requests (a server rotating its
/// cookie secret, or one stuck in stateless mode), no ServerHello ever answers it: the KEM is
/// untested. pqdoctor used to read the second cookie request as "not a TLS reply" and say
/// "DTLS 1.3, but not post-quantum"; it is now an unknown (broken) result.
#[test]
fn only_cookie_exchanges_leave_the_kem_unknown() {
    let r = pqdoctor::dtls::check_addr(&Some("localhost".into()), dtls_server(true));
    assert!(r.probes[0].reply.is_hello(), "the classical probe got DTLS 1.3: {r:?}");
    assert_ne!(r.verdict, Verdict::NotPq, "{}: {:?}", r.headline, r.probes.iter().map(|p| &p.summary).collect::<Vec<_>>());
}

/// PQD-1552/1554/1555/1565: fragments at large offsets, duplicates, reverse order and overlaps
/// whose bytes disagree are reassembled without panicking; a duplicate isn't added twice to the
/// message, and nothing beyond the declared length is kept.
#[test]
fn hostile_fragment_patterns_never_panic_or_grow_the_message() {
    let body: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
    let frag = |off: usize, len: usize, fill: Option<u8>| {
        let mut hs = vec![2u8];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(0u16.to_be_bytes());
        hs.extend(&(off as u32).to_be_bytes()[1..]);
        hs.extend(&(len as u32).to_be_bytes()[1..]);
        match fill {
            Some(b) => hs.extend(vec![b; len]),
            None => hs.extend(&body[off..off + len]),
        }
        let mut r = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1];
        r.extend((hs.len() as u16).to_be_bytes());
        r.extend(hs);
        r
    };
    let mut f = pqdoctor::dtls::Flight::default();
    for (off, len, fill) in [(2000, 1000, None), (1000, 1000, None), (1000, 1000, None), (500, 1000, Some(0xee)), (0, 1000, None), (2999, 1, None)] {
        f.add(&frag(off, len, fill));
    }
    let m = f.messages();
    assert_eq!(m.len(), 1);
    assert_eq!(m[0].1.len(), body.len(), "exactly the declared length");
    // A fragment claiming a 16 MB message, and one past the end of its datagram: dropped.
    let mut g = pqdoctor::dtls::Flight::default();
    let mut huge = frag(0, 10, None);
    huge[14] = 0xff;
    g.add(&huge);
    g.add(&frag(0, 1000, None)[..500]);
    assert!(g.messages().iter().all(|(_, b)| b.len() <= body.len()));
}
