//! Scenario tests, P2/P3 engine batch A (lab/scenarios/results/p2-engine-a.csv): names, SNI and
//! scan targets (categories 11, 17, 27). Record-only pass: failing tests are ignored with the ID.

use pqdoctor::scan::{parse_targets, prefilter_for, Target};
use pqdoctor::{valid_host, Family, Options};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A server that records the SNI of each ClientHello and closes.
fn sni_recorder() -> (SocketAddr, Arc<Mutex<Vec<Option<String>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(vec![]));
    let s2 = seen.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let mut got = vec![];
            let mut buf = [0u8; 8192];
            while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
                match s.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
            s2.lock().unwrap().push(sni_of(&got));
            let _ = s.write_all(&[21, 3, 3, 0, 2, 2, 40]);
        }
    });
    (addr, seen)
}

fn sni_of(rec: &[u8]) -> Option<String> {
    let b = rec.get(9..)?;
    let mut p = 2 + 32;
    p += 1 + *b.get(p)? as usize;
    p += 2 + u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 1 + *b.get(p)? as usize;
    p += 2;
    while p + 4 <= b.len() {
        let t = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        if t == 0 {
            return Some(String::from_utf8_lossy(b.get(p + 9..p + 4 + l)?).into_owned());
        }
        p += 4 + l;
    }
    None
}

fn quiet() -> Options {
    Options { http_header: false, auth: false, all_addresses: false, reprobe: 0, ..Options::default() }
}

/// PQD-0266/0412: a name with an embedded NUL, a zone id, a space or a slash is refused before
/// anything is sent; it never reaches SNI truncated or contaminated.
#[test]
fn names_with_nul_zone_ids_or_junk_are_refused() {
    for bad in ["a\0b.test", "a.test\0", "fe80::1%eth0", "[fe80::1%25eth0]", "a b.test", "a.test/x"] {
        assert!(!valid_host(bad), "{bad:?}");
        assert!(pqdoctor::check_with(bad, 443, &quiet()).unwrap_err().contains("isn't a hostname"), "{bad:?}");
    }
    // A Unicode name is never sent raw either: since pqdoctor's own IDNA (2026-11-24) it goes out as
    // its ASCII form (Cyrillic "а.test" is xn--80a.test), and valid_host itself stays ASCII only.
    assert!(!valid_host("\u{430}.test"));
    assert_eq!(pqdoctor::host_input("\u{430}.test").unwrap().ascii, "xn--80a.test");
}

/// PQD-0275: valid_host allows ':' (for IPv6), so the library takes "a.test:8443" as a host name
/// and sends it as SNI. The CLI splits host:port first; Flarebox and other library callers don't.
#[test]
fn a_name_with_a_port_is_never_sent_as_sni() {
    assert!(!valid_host("a.test:8443"));
    let (addr, seen) = sni_recorder();
    let r = pqdoctor::check_addr("a.test:8443", addr.port(), addr, &quiet());
    let seen = seen.lock().unwrap();
    assert!(r.is_err() && seen.is_empty(), "sent SNI {:?}", seen.first());
}

/// PQD-0414/0665: scan targets are deduplicated by (name, port) after case, a trailing dot and a
/// URL wrapper are removed; two names on the same address stay two targets (each its own SNI).
#[test]
fn scan_targets_dedupe_by_name_and_port_not_address() {
    let (t, bad) = parse_targets("a.test\nA.TEST.\nhttps://a.test/path\na.test:443\nb.test\na.test:8443\n", 443);
    assert_eq!(bad, 0);
    let got: Vec<(String, u16)> = t.iter().map(|x| (x.host.clone(), x.port)).collect();
    assert_eq!(got, vec![("a.test".into(), 443), ("b.test".into(), 443), ("a.test".into(), 8443)]);
}

/// PQD-0413: a bracketed IPv6 literal with a port works for one host (`pqdoctor [2001:db8::1]:8443`,
/// via ssh::parse_target) but a scan list rejects it as an invalid line, as it does any IPv6
/// literal (parse_targets requires a dot).
#[test]
fn a_bracketed_ipv6_target_with_a_port_parses_in_scans() {
    assert_eq!(pqdoctor::ssh::parse_target("[2001:db8::1]:8443", 443), Some(("2001:db8::1".into(), 8443)));
    let (t, bad) = parse_targets("[2001:db8::1]:8443\n2001:db8::2\n", 443);
    assert_eq!(bad, 0, "{t:?}");
    assert_eq!(t.iter().map(|x| x.port).collect::<Vec<_>>(), vec![8443, 443]);
}

/// PQD-0420/0417: a name that doesn't resolve is a 'dns' error record, never a TLS verdict.
#[test]
fn an_unresolvable_name_is_a_dns_error_not_a_verdict() {
    let t = Target { host: "nx.test".into(), port: 443 };
    let rec = *prefilter_for(&t, None, false, Family::Both, None, |_, _| vec![]).unwrap_err();
    assert_eq!((rec.verdict.as_str(), rec.cause.as_str()), ("error", "dns"));
    assert!(!rec.is_answered() && !rec.is_pq());
}
