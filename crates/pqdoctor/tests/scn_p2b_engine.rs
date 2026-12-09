//! Scenario tests, P2/P3 engine batch B (lab/scenarios/results/p2-engine-b.csv): reference
//! servers (classical-only, hybrid-only), transport faults, STARTTLS sequencing, certificate
//! encoding, SSH name lists and the CLI's input handling. Record-only pass: a test that shows a bug
//! is `#[ignore = "PQD-xxxx: ..."]` for the fix pass.

use pqdoctor::{Cause, Options, ProbeId, Starttls, StarttlsMode, Verdict, X25519, X25519_MLKEM768};
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

// ── Fake TLS servers (same wire helpers as scn_engine_b.rs) ─────────────────────

#[derive(Debug, Clone)]
struct Ch {
    session_id: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
}

impl Ch {
    fn ext(&self, t: u16) -> Option<&[u8]> {
        self.exts.iter().find(|(x, _)| *x == t).map(|(_, b)| b.as_slice())
    }
    fn groups(&self) -> Vec<u16> {
        let b = self.ext(0x000a).unwrap_or(&[]);
        b.get(2..).unwrap_or(&[]).chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect()
    }
    fn shares(&self) -> Vec<u16> {
        let Some(b) = self.ext(0x0033) else { return vec![] };
        let mut out = vec![];
        let mut p = 2;
        while p + 4 <= b.len() {
            out.push(u16::from_be_bytes([b[p], b[p + 1]]));
            p += 4 + u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        }
        out
    }
}

fn parse_ch(rec: &[u8]) -> Ch {
    let b = &rec[5 + 4..];
    let mut p = 2 + 32;
    let session_id = b[p + 1..p + 1 + b[p] as usize].to_vec();
    p += 1 + b[p] as usize;
    p += 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 1 + b[p] as usize;
    let end = p + 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    let mut exts = vec![];
    while p + 4 <= end {
        let t = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        exts.push((t, b[p + 4..p + 4 + l].to_vec()));
        p += 4 + l;
    }
    Ch { session_id, exts }
}

/// A TLS 1.3 ServerHello record picking `group` (a valid share of its size), or a retry for it,
/// echoing the client's legacy_session_id `sid` as a real server does (PQD-0114).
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

const ALERT: [u8; 7] = [21, 3, 3, 0, 2, 2, 40];

/// A server with X25519MLKEM768 (when `pq`), X25519 and P-256: best group with a share, else a
/// retry for its best listed group, else handshake_failure.
fn answer(ch: &Ch, pq: bool) -> Vec<u8> {
    let shares = ch.shares();
    let mine: &[u16] = if pq { &[X25519_MLKEM768, X25519, 0x0017] } else { &[X25519, 0x0017] };
    if let Some(g) = mine.iter().find(|g| shares.contains(g)).filter(|g| !pq || **g == X25519_MLKEM768 || !ch.groups().contains(&X25519_MLKEM768)) {
        return server_hello(false, *g, &ch.session_id);
    }
    match mine.iter().find(|g| ch.groups().contains(g)) {
        Some(g) => server_hello(true, *g, &ch.session_id),
        None => ALERT.to_vec(),
    }
}

/// Hybrid only: X25519MLKEM768 or nothing (handshake_failure to every classical hello).
fn answer_hybrid_only(ch: &Ch) -> Vec<u8> {
    if ch.shares().contains(&X25519_MLKEM768) {
        server_hello(false, X25519_MLKEM768, &ch.session_id)
    } else if ch.groups().contains(&X25519_MLKEM768) {
        server_hello(true, X25519_MLKEM768, &ch.session_id)
    } else {
        ALERT.to_vec()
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

/// A loopback server: `reply(connection index, hello)` → bytes to send (None: close silently).
fn server(reply: impl Fn(usize, &Ch) -> Option<Vec<u8>> + Send + Sync + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let reply = Arc::new(reply);
    std::thread::spawn(move || {
        for (i, s) in l.incoming().enumerate() {
            let Ok(mut s) = s else { continue };
            let reply = reply.clone();
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
                let Some(rec) = read_record(&mut s) else { return };
                if let Some(out) = reply(i, &parse_ch(&rec)) {
                    let _ = s.write_all(&out);
                }
            });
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

// ── 39/40/41/42/48/50/51/55/79/80: reference servers ───────────────────────────

/// PQD-0961/0972/0996/1022/1048/1171/1196/1246/1271/1371/1846/1971/1996: a classical-only TLS 1.3
/// server (X25519, P-256; retries correctly) is never post-quantum, run after run (fresh randoms
/// and key shares each time), with a successful classical control in the same check, and every
/// probe stays a TLS answer (no silence that could be read as breakage).
#[test]
fn a_classical_only_reference_server_is_never_pq() {
    let addr = server(|_, ch| Some(answer(ch, false)));
    for run in 0..6 {
        let r = check(addr);
        assert_eq!((r.verdict, r.cause_code), (Verdict::NotPq, Cause::NoMlkem), "run {run}: {r:?}");
        assert!(r.group.is_none(), "{r:?}");
        assert!(r.probes.iter().all(|p| !p.reply.silent()), "{:?}", r.probes);
        assert!(r.probes[0].reply.is_hello(), "the classical control succeeded");
    }
}

/// PQD-0962/0973/0997/1023/1197/1247/1372/1972: a hybrid-only server (X25519MLKEM768 or a
/// handshake_failure) is post-quantum and preferred on every run, and the report says classical
/// clients are locked out instead of claiming "takes X25519".
#[test]
fn a_hybrid_only_reference_server_is_pq_on_every_run_and_says_who_is_locked_out() {
    let addr = server(|_, ch| Some(answer_hybrid_only(ch)));
    for run in 0..4 {
        let r = check(addr);
        assert_eq!((r.verdict, r.cause_code, r.group.as_deref()), (Verdict::Pq, Cause::PqPreferred, Some("X25519MLKEM768")), "run {run}: {r:?}");
        assert!(r.warnings.iter().any(|w| w.contains("refuses hellos without ML-KEM")), "{:?}", r.warnings);
        assert!(!r.warnings.iter().any(|w| w.contains("takes X25519")), "{:?}", r.warnings);
    }
}

/// PQD-0949: a classical-only server that takes 1.5 s over every reply: the check still finishes
/// (one deadline per probe, no stacking) and is never post-quantum.
#[test]
fn a_slow_classical_server_is_bounded_and_never_pq() {
    let addr = server(|_, ch| {
        std::thread::sleep(Duration::from_millis(1500));
        Some(answer(ch, false))
    });
    let t = Instant::now();
    let r = check(addr);
    assert_eq!(r.verdict, Verdict::NotPq, "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(25), "{:?}", t.elapsed());
}

/// PQD-0950/1272: any single lost connection (any probe, any position) is retried and the verdict
/// of a PQ server stays post-quantum.
#[test]
fn any_single_lost_connection_leaves_a_pq_server_pq() {
    for lost in 0..8usize {
        let addr = server(move |i, ch| (i != lost).then(|| answer(ch, true)));
        let r = check(addr);
        assert_eq!(r.verdict, Verdict::Pq, "connection {lost} lost: {:?}", r.probes.iter().map(|p| &p.summary).collect::<Vec<_>>());
    }
}

/// The ServerHello split into 3 records (one handshake message across record boundaries).
fn fragmented(rec: &[u8]) -> Vec<u8> {
    let hs = &rec[5..];
    let cut = [0, 3, 40, hs.len()];
    let mut out = vec![];
    for w in cut.windows(2) {
        out.extend([22, 3, 3]);
        out.extend(((w[1] - w[0]) as u16).to_be_bytes());
        out.extend(&hs[w[0]..w[1]]);
    }
    out
}

/// PQD-1261/1268/1272: the server reads the hello a byte at a time, sends its ServerHello split
/// over three TLS records in small writes, then half-closes (FIN): still read as the group.
#[test]
fn split_reads_small_writes_record_fragments_and_a_half_close() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(8)));
                let mut got = vec![];
                let mut b = [0u8; 1];
                while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
                    match s.read(&mut b) {
                        Ok(1) => got.push(b[0]),
                        _ => return,
                    }
                }
                let out = fragmented(&answer(&parse_ch(&got), true));
                for piece in out.chunks(97) {
                    let _ = s.write_all(piece);
                    let _ = s.flush();
                    std::thread::sleep(Duration::from_millis(2));
                }
                let _ = s.shutdown(Shutdown::Write);
                std::thread::sleep(Duration::from_millis(300));
            });
        }
    });
    let r = check(addr);
    assert_eq!((r.verdict, r.group.as_deref()), (Verdict::Pq, Some("X25519MLKEM768")), "{r:?}");
}

/// PQD-1251/1252/1270/1273: connection-level failures never become a TLS diagnosis. A refused
/// connect is connect-failed; a reset after accept (firewall or service) is no-reply; an HTTP
/// CONNECT proxy that refuses the tunnel, or answers 200 and closes before any TLS, is
/// connect-failed / no-reply, never "not post-quantum".
#[test]
fn refused_reset_and_failed_tunnels_are_never_not_pq() {
    // Refused: a port nothing listens on.
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let r = check(closed);
    assert_eq!((r.verdict, r.cause_code), (Verdict::Unreachable, Cause::ConnectFailed), "{r:?}");
    // Reset after accept (SO_LINGER 0).
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let rst = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
            drop(s);
        }
    });
    let r = check(rst);
    assert_eq!((r.verdict, r.cause_code), (Verdict::Unreachable, Cause::NoReply), "{r:?}");
    // A CONNECT proxy: 502, or 200 then close.
    for (status, want) in [("502 Bad Gateway", Cause::ConnectFailed), ("200 Connection established", Cause::NoReply)] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { continue };
                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                let mut req = vec![];
                let mut b = [0u8; 1];
                while !req.ends_with(b"\r\n\r\n") && s.read(&mut b).unwrap_or(0) == 1 {
                    req.push(b[0]);
                }
                let _ = s.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes());
            }
        });
        let opts = Options { proxy: Some(pqdoctor::Proxy::parse(&format!("http://127.0.0.1:{}", p.port())).unwrap()), ..quiet() };
        let r = pqdoctor::check_with("a.test", 443, &opts).unwrap();
        assert_eq!((r.verdict, r.cause_code), (Verdict::Unreachable, want), "{status}: {r:?}");
    }
}

/// PQD-1024: the server's policy changes during the check (post-quantum for the first two
/// connections, classical after): the same PQ hello answered both ways is `mixed`, never a plain
/// verdict either way.
#[test]
fn a_policy_change_between_attempts_is_mixed() {
    let addr = server(|i, ch| Some(answer(ch, i < 2)));
    let r = check(addr);
    assert_eq!(r.verdict, Verdict::Mixed, "{:?}", r.probes.iter().map(|p| &p.summary).collect::<Vec<_>>());
}

/// PQD-1072: a classical TLS 1.3 server that doesn't send HelloRetryRequest and alerts when none
/// of the client's key shares is one of its groups (X25519 listed, but only an ML-KEM share
/// sent). Browsers send an X25519 share too and connect; the server is not post-quantum, but it
/// isn't "broken" by the codepoint either.
/// Fixed (PQD-1072): one more hello with X25519MLKEM768 and X25519 shares sees it through: not
/// post-quantum (no-mlkem), with a warning that it should have sent a HelloRetryRequest.
#[test]
fn a_server_without_hello_retry_is_not_pq_group_rejected() {
    let addr = server(|_, ch| Some(if ch.shares().contains(&X25519) { server_hello(false, X25519, &ch.session_id) } else { ALERT.to_vec() }));
    let r = check(addr);
    let summaries: Vec<&String> = r.probes.iter().map(|p| &p.summary).collect();
    assert_eq!((r.verdict, r.cause_code), (Verdict::NotPq, Cause::NoMlkem), "{summaries:?}");
    assert!(r.warnings.iter().any(|w| w.contains("HelloRetryRequest")), "{:?}", r.warnings);
    let both: Vec<_> = r.probes.iter().filter(|p| p.id == ProbeId::PqAndClassicalShares).collect();
    assert_eq!(both.len(), 1, "{summaries:?}");
    assert_eq!(both[0].reply.group(), Some(X25519));
}

/// PQD-1072, the other half: something that chokes on an X25519MLKEM768 key share refuses the
/// both-shares hello too, so it stays broken / pq-group-rejected. A server that retries properly
/// never gets the extra hello (one connection per probe, as before).
#[test]
fn a_refused_pq_share_with_x25519_next_to_it_stays_pq_group_rejected() {
    let addr = server(|_, ch| Some(if ch.shares().contains(&X25519_MLKEM768) { ALERT.to_vec() } else { answer(ch, false) }));
    let r = check(addr);
    assert_eq!((r.verdict, r.cause_code), (Verdict::Broken, Cause::PqGroupRejected), "{:?}", r.probes.iter().map(|p| &p.summary).collect::<Vec<_>>());
    assert!(r.probes.iter().any(|p| p.id == ProbeId::PqAndClassicalShares && matches!(p.reply, pqdoctor::Reply::Alert { .. })));
    let classical = check(server(|_, ch| Some(answer(ch, false))));
    assert_eq!(classical.cause_code, Cause::NoMlkem);
    assert!(!classical.probes.iter().any(|p| p.id == ProbeId::PqAndClassicalShares), "a server that retries gets no extra hello");
}

// ── 56-59: STARTTLS sequencing ─────────────────────────────────────────────────

fn line(c: &mut TcpStream) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while c.read(&mut b).unwrap_or(0) == 1 {
        out.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
    }
    String::from_utf8_lossy(&out).trim_end().to_string()
}

/// An SMTP server: `greeting` (after `delay`), the EHLO reply, `220` to STARTTLS (with `eol` line
/// endings), then a post-quantum TLS answer.
fn smtp(greeting: &'static [u8], delay: Duration, ehlo: &'static str, eol: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let _ = s.set_read_timeout(Some(Duration::from_secs(12)));
                std::thread::sleep(delay);
                let _ = s.write_all(greeting);
                if !line(&mut s).starts_with("EHLO") {
                    return;
                }
                let _ = s.write_all(ehlo.replace('\n', eol).as_bytes());
                if line(&mut s) != "STARTTLS" {
                    return;
                }
                let _ = s.write_all(format!("220 2.0.0 go ahead{eol}").as_bytes());
                if let Some(rec) = read_record(&mut s) {
                    let _ = s.write_all(&answer(&parse_ch(&rec), true));
                }
            });
        }
    });
    addr
}

const EHLO_OK: &str = "250-mx.test\n250-PIPELINING\n250 STARTTLS\n";

fn upgrade(addr: SocketAddr, p: Starttls) -> Result<String, String> {
    let mut s = TcpStream::connect(addr).unwrap();
    pqdoctor::starttls_upgrade_for(&mut s, p, "mx.test")
}

/// PQD-1377/1378/1382/1386/1387: a greeting held back 1.2 s (greet pause), a banner with a cut
/// UTF-8 sequence, LF-only line endings: pqdoctor waits for each reply before its next command,
/// reads the go-ahead byte by byte (no TLS byte swallowed) and the check is post-quantum.
#[test]
fn smtp_readiness_odd_banners_and_line_endings() {
    let addr = smtp(b"220 mx.test ESMTP \xe2\x82\r\n", Duration::from_millis(1200), EHLO_OK, "\r\n");
    let g = upgrade(addr, Starttls::Smtp).unwrap();
    assert!(g.starts_with("220 mx.test ESMTP"), "{g:?}");
    let lf = smtp(b"220 mx.test ESMTP\n", Duration::ZERO, EHLO_OK, "\n");
    let opts = Options { starttls: StarttlsMode::On(Starttls::Smtp), ..quiet() };
    let r = pqdoctor::check_addr("localhost", lf.port(), lf, &opts).unwrap();
    assert_eq!((r.verdict, r.starttls), (Verdict::Pq, Some(Starttls::Smtp)), "{r:?}");
}

/// PQD-1392: "STARTTLS" in the greeting and in a capability's text isn't the STARTTLS capability;
/// only an EHLO line that is exactly STARTTLS counts.
#[test]
fn starttls_in_banner_text_is_not_the_capability() {
    let addr = smtp(b"220 mx.test ESMTP (STARTTLS temporarily disabled)\r\n", Duration::ZERO, "250-mx.test\n250-X-NOTE STARTTLS disabled by policy\n250 8BITMIME\n", "\r\n");
    let e = upgrade(addr, Starttls::Smtp).unwrap_err();
    assert!(e.contains("doesn't offer STARTTLS"), "{e}");
}

/// PQD-1445: an LDAP Notice of Disconnection (messageID 0, unavailable) in place of the StartTLS
/// response is an upgrade error naming the result, never a TLS alert or a key-exchange result.
/// PQD-1452: PostgreSQL's 'N' ends the check with an SSLRequest error before any ClientHello.
#[test]
fn ldap_notice_of_disconnection_and_postgres_n_are_upgrade_errors() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut req = [0u8; 31];
            let _ = s.read_exact(&mut req);
            let name = b"1.3.6.1.4.1.1466.20036";
            let mut resp = vec![0x0a, 1, 52, 0x04, 0, 0x04, 0, 0x8a, name.len() as u8];
            resp.extend(name);
            let mut op = vec![0x78, resp.len() as u8];
            op.extend(resp);
            let mut body = vec![0x02, 0x01, 0x00];
            body.extend(op);
            let mut msg = vec![0x30, body.len() as u8];
            msg.extend(body);
            let _ = s.write_all(&msg);
        }
    });
    let e = upgrade(addr, Starttls::Ldap).unwrap_err();
    assert!(e.contains("unavailable"), "{e}");

    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let pg = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut req = [0u8; 8];
            let _ = s.read_exact(&mut req);
            let _ = s.write_all(b"N");
        }
    });
    let opts = Options { starttls: StarttlsMode::On(Starttls::Postgres), ..quiet() };
    let e = pqdoctor::check_addr("localhost", pg.port(), pg, &opts).unwrap_err();
    assert!(e.contains("STARTTLS") && e.contains("answered N"), "{e}");
}

/// PQD-1460: a MySQL greeting with a 300-byte server version still yields its capability flags.
#[test]
fn a_long_mysql_version_string_keeps_the_ssl_capability() {
    let mut p = vec![10];
    p.extend(vec![b'8'; 300]);
    p.push(0);
    p.extend([1, 0, 0, 0]);
    p.extend([0x41; 8]);
    p.push(0);
    p.extend(((pqdoctor::starttls::CLIENT_SSL | 0x0200) as u16).to_le_bytes());
    p.extend([45, 2, 0, 0, 0]);
    let (v, caps) = pqdoctor::starttls::mysql_greeting(&p).unwrap();
    assert_eq!(v.len(), 300);
    assert_ne!(caps & pqdoctor::starttls::CLIENT_SSL, 0);
}

// ── 60: SSH name lists ─────────────────────────────────────────────────────────

/// PQD-1483/1490: an unknown name with a PQ-looking prefix next to a real hybrid neither hides it
/// nor counts; names are matched exactly, so only the listed standard method is PQ.
#[test]
fn ssh_unknown_suffixes_dont_hide_or_fake_a_hybrid() {
    let pkt = pqdoctor::ssh::kexinit_packet(&["mlkem768x25519-sha256@vendor.example", "mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"], &["ssh-ed25519", "ssh-mldsa65@vendor.example"]);
    let (payload, _) = pqdoctor::ssh::parse_packet(&pkt).unwrap().unwrap();
    let k = pqdoctor::ssh::parse_kexinit(payload).unwrap();
    let ident = pqdoctor::ssh::Ident { line: "SSH-2.0-OpenSSH_9.9".into(), proto: "2.0".into(), software: "OpenSSH_9.9".into(), comments: None };
    let r = pqdoctor::ssh::diagnose("h", 22, None, ident, k, 0, 0);
    assert_eq!(r.pq_kex, vec!["mlkem768x25519-sha256".to_string()], "{r:?}");
    assert!(r.headline.starts_with("Post-quantum: offers"), "{}", r.headline);
}

// ── 45/46: certificate encoding and trust ──────────────────────────────────────

fn ec_ca(name: &str) -> (rcgen::Certificate, rcgen::KeyPair) {
    let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    p.distinguished_name.push(rcgen::DnType::CommonName, name);
    (p.self_signed(&k).unwrap(), k)
}

/// root → intermediate → leaf for a.test (DER each).
fn ec_chain3() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (root, rk) = ec_ca("scn root");
    let ik = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ip = rcgen::CertificateParams::new(vec![]).unwrap();
    ip.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ip.distinguished_name.push(rcgen::DnType::CommonName, "scn intermediate");
    let inter = ip.signed_by(&ik, &root, &rk).unwrap();
    let lk = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut lp = rcgen::CertificateParams::new(vec!["a.test".into()]).unwrap();
    lp.distinguished_name.push(rcgen::DnType::CommonName, "a.test");
    let leaf = lp.signed_by(&lk, &inter, &ik).unwrap();
    (root.der().to_vec(), inter.der().to_vec(), leaf.der().to_vec())
}

fn trust(chain: &[Vec<u8>], root: &[u8]) -> pqdoctor::trust::TrustReport {
    let rd = pki_types::CertificateDer::from(root.to_vec());
    let anchor = webpki::anchor_from_trusted_cert(&rd).unwrap();
    pqdoctor::trust::check_against(chain, "a.test", std::time::SystemTime::now(), &[anchor], "scn private root".into())
}

/// PQD-1116/1117/1135/1139/1146: a byte-identical intermediate sent twice still chains; trailing
/// bytes after a leaf's DER are refused; a private root used for one check doesn't leak into the
/// next (the default check uses Mozilla's roots and says so); a trusted classical chain is
/// trusted but nothing in it is post-quantum.
#[test]
fn duplicates_trailing_bytes_trust_profiles_and_classical_chains() {
    let (root, inter, leaf) = ec_chain3();
    let t = trust(&[leaf.clone(), inter.clone(), inter.clone(), root.clone()], &root);
    assert_eq!(t.verdict, "trusted", "{t:?}");
    assert_eq!(t.roots, "scn private root");
    for c in [&leaf, &inter, &root] {
        assert!(!pqdoctor::auth::parse_cert(c).unwrap().post_quantum);
    }
    let mut trailing = leaf.clone();
    trailing.extend([0u8, 0]);
    assert_ne!(trust(&[trailing, inter.clone()], &root).verdict, "trusted");
    let d = pqdoctor::trust::check(&[leaf, inter], "a.test", std::time::SystemTime::now());
    assert_eq!(d.verdict, "untrusted-root", "{d:?}");
    assert!(d.roots.starts_with("Mozilla's root store"), "{}", d.roots);
}

// ── 73: CLI input ──────────────────────────────────────────────────────────────

fn pqdoctor_cli(args: &[&str]) -> (i32, String, String) {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_pqdoctor")).args(args).env("NO_COLOR", "1").env("PQDOCTOR_CONFIG", "scn-p2b-no-such-config.toml").output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// PQD-1804/1806/1815/1816/1820: out-of-range or malformed ports never wrap; unknown enum values
/// and unknown (or differently cased) flags are refused before anything is contacted.
#[test]
fn bad_ports_enums_and_flags_are_refused() {
    for port in ["70000", "-1", "0", "443x", "65536"] {
        let (code, _, err) = pqdoctor_cli(&["127.0.0.1", "--port", port]);
        assert_ne!(code, 0, "--port {port}");
        assert!(err.contains("--port must be 1"), "--port {port}: {err}");
    }
    for args in [&["127.0.0.1", "--format", "bogus"][..], &["127.0.0.1", "--family", "5"], &["127.0.0.1", "--starttls", "bogus"], &["127.0.0.1", "--PORT", "1"], &["127.0.0.1", "--timeout", "-1"]] {
        let (code, out, err) = pqdoctor_cli(args);
        assert_ne!(code, 0, "{args:?}: {out} {err}");
    }
}

/// PQD-1807/1808: "host:" with an empty port and an IPv6 literal with a zone are refused, not
/// silently probed on port 443.
#[test]
fn empty_ports_and_zoned_ipv6_targets() {
    for t in ["127.0.0.1:", "[fe80::1%eth0]:443", "[::1]:"] {
        let (code, out, err) = pqdoctor_cli(&[t, "--format", "json"]);
        assert_ne!(code, 0, "{t}: {out} {err}");
        assert!(!out.contains("\"port\": 443") && !out.contains("\"port\":443"), "{t} was probed on 443: {out}");
    }
}

/// PQD-1817: a --skip-ranges line that doesn't parse (a /33 prefix, a short address) is dropped
/// without a word, so its network is scanned although the file meant to keep it out.
#[test]
fn a_malformed_skip_range_line_is_not_silently_ignored() {
    let dir = std::env::temp_dir().join(format!("scn-p2b-ranges-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ranges = dir.join("ranges.txt");
    std::fs::write(&ranges, "cdn 10.0.0.0/33\ncdn 10.1.0/16\ncdn 192.0.2.0/24\n").unwrap();
    let targets = dir.join("targets.txt");
    std::fs::write(&targets, "10.1.2.3\n").unwrap();
    let (code, out, err) = pqdoctor_cli(&["scan", targets.to_str().unwrap(), "--skip-ranges", ranges.to_str().unwrap(), "--resolve-only"]);
    // ("0 invalid lines" in the progress line is about the targets file.)
    let warned = code != 0 || err.lines().any(|l| l.contains("ranges.txt") && ["invalid", "line", "bad", "skipped"].iter().any(|w| l.contains(w)));
    assert!(warned, "no error or warning for 2 bad lines: exit {code}, stdout {out}, stderr {err}");
}

// ── 76: remediation idempotency ────────────────────────────────────────────────

/// PQD-1882/1884/1891: applying a fix twice changes nothing the second time (no duplicated
/// directives), every pinned group list in the file is covered, and directives other than the group and
/// protocol lists (ALPN, certificates) are left as they were.
#[test]
fn a_fix_applied_twice_changes_nothing_the_second_time() {
    use pqdoctor::fix::{plan_on, Stack};
    let cases: [(Stack, &str); 7] = [
        (Stack::Nginx, "http {\n    server {\n        listen 443 ssl;\n        ssl_certificate a.pem;\n    }\n    server {\n        listen 8443 ssl;\n        ssl_certificate b.pem;\n        ssl_ecdh_curve prime256v1;\n    }\n}\n"),
        (Stack::Apache, "<VirtualHost *:443>\n  SSLEngine on\n  SSLProtocol -all +TLSv1.2\n</VirtualHost>\n<VirtualHost *:8443>\n  SSLEngine on\n</VirtualHost>\n"),
        (Stack::Haproxy, "global\n    log stdout\nfrontend f\n    bind :443 ssl crt /c.pem curves X25519:P-256 alpn h2,http/1.1\n"),
        (Stack::Postfix, "smtpd_tls_security_level = may\n"),
        (Stack::Dovecot, "ssl = required\nssl_curve_list = X25519:prime256v1\n"),
        (Stack::Sshd, "Port 22\nKexAlgorithms curve25519-sha256\n"),
        (Stack::Pqdoctor, "[[listener]]\nname = \"web\"\nlisten = \"0.0.0.0:443\"\n[listener.tls]\ngroups = [\"X25519\"]\n"),
    ];
    for (stack, conf) in cases {
        let Some(once) = plan_on(stack, conf, None).new_text else { panic!("{stack:?}: no change offered for {conf:?}") };
        assert!(plan_on(stack, &once, None).new_text.is_none(), "{stack:?}: a second run changes it again:\n{once}");
        let pq = ["X25519MLKEM768", "mlkem768x25519-sha256"];
        let n = pq.iter().map(|g| once.matches(g).count()).sum::<usize>();
        assert!(n >= 1, "{stack:?}: {once}");
        if stack == Stack::Haproxy {
            assert!(once.contains("alpn h2,http/1.1"), "ALPN kept: {once}");
        }
        if stack == Stack::Nginx {
            // The server with a pinned list gets ML-KEM first; the other has no list (the
            // library default, X25519MLKEM768 first on OpenSSL 3.5) and is left alone.
            assert!(once.contains("ssl_ecdh_curve X25519MLKEM768:prime256v1;") && once.matches("ssl_ecdh_curve").count() == 1, "{once}");
            assert!(once.contains("ssl_certificate a.pem;") && once.contains("ssl_certificate b.pem;"));
        }
    }
}

/// PQD-1106/1107: ML-DSA AlgorithmIdentifiers have absent parameters (RFC 9881). A leaf with them
/// absent reads as ML-DSA-65 (1106). The same leaf with an illegal NULL parameter in its
/// SubjectPublicKeyInfo algorithm is silently read as an ML-DSA-65 key too; OpenSSL and other
/// strict parsers refuse it, so it must not count as a post-quantum key without saying so.
#[test]
fn an_mldsa_key_identifier_with_a_null_parameter_is_reported() {
    let leaf = include_bytes!("fixtures/mldsa/mldsa65-leaf.der").as_slice();
    let good = pqdoctor::auth::parse_cert(leaf).unwrap();
    assert_eq!((good.key.as_str(), good.post_quantum), ("ml-dsa-65", true));
    // The key's AlgorithmIdentifier: SEQUENCE { id-ml-dsa-65 }, the second of three occurrences.
    let alg = [0x30u8, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    let at: Vec<usize> = leaf.windows(alg.len()).enumerate().filter(|(_, w)| *w == alg).map(|(i, _)| i).collect();
    assert_eq!(at.len(), 3, "TBS signature, SPKI, outer signature");
    let p = at[1];
    assert_eq!((leaf[p - 4], leaf[p - 3], leaf[0], leaf[1], leaf[4], leaf[5]), (0x30, 0x82, 0x30, 0x82, 0x30, 0x82), "long-form lengths");
    let mut m = leaf[..p].to_vec();
    m.extend([0x30, 0x0d]);
    m.extend(&alg[2..]);
    m.extend([0x05, 0x00]);
    m.extend(&leaf[p + alg.len()..]);
    for at in [2usize, 6, p - 2] {
        let n = u16::from_be_bytes([m[at], m[at + 1]]) + 2;
        m[at..at + 2].copy_from_slice(&n.to_be_bytes());
    }
    let bad = pqdoctor::auth::parse_cert(&m).expect("still parses");
    assert!(!(bad.key == "ml-dsa-65" && bad.post_quantum), "an ML-DSA key with a NULL parameter was read as a valid ml-dsa-65 key: {bad:?}");
}
