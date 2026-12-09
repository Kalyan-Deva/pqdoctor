//! `--middlebox`: the same post-quantum ClientHello delivered in ways real clients and networks
//! deliver it — split after the record header, after 1, 200 and 512 bytes, as two TLS records —
//! and classical hellos padded to about 1200, 1400 and 1600 bytes. A middlebox (load balancer,
//! firewall, TLS-inspecting proxy) that can't reassemble or doesn't take big hellos fails some of
//! them while the server itself would answer all of them.

use crate::{client_hello, hello_for, probe_bytes, summarize, Endpoint, Hello, Reply, Starttls, SECP256R1, X25519, X25519_MLKEM768};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Variant {
    /// split-header | split-1 | split-200 | split-512 | two-records | size-1200 | size-1400 | size-1600
    pub id: String,
    pub label: String,
    /// The hello's size on the wire (all records).
    pub bytes: usize,
    pub ok: bool,
    pub reply: Reply,
    pub summary: String,
    pub ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MiddleboxReport {
    pub variants: Vec<Variant>,
    /// The ids that failed.
    pub failed: Vec<String>,
    pub headline: String,
}

/// The handshake message of `rec` (a single-record hello) split into two records at `at`.
pub fn two_records(rec: &[u8], at: usize) -> Vec<u8> {
    let hs = &rec[5..];
    let at = at.clamp(1, hs.len() - 1);
    let mut out = Vec::new();
    for part in [&hs[..at], &hs[at..]] {
        out.extend(&rec[..3]);
        out.extend((part.len() as u16).to_be_bytes());
        out.extend(part);
    }
    out
}

/// (id, label, chunks to send) for every variant.
pub fn plan(sni: &Option<String>, no_alpn: bool) -> Vec<(String, String, Vec<Vec<u8>>)> {
    let pq = Hello { no_alpn, ..hello_for(sni, &[X25519_MLKEM768, X25519, SECP256R1], &[X25519_MLKEM768]) };
    let rec = client_hello(&pq);
    let split = |n: usize| vec![rec[..n].to_vec(), rec[n..].to_vec()];
    let mut v = vec![
        ("split-header".to_string(), "PQ hello, split after the 5-byte record header".to_string(), split(5)),
        ("split-1".into(), "PQ hello, split after 1 byte".into(), split(1)),
        ("split-200".into(), "PQ hello, split after 200 bytes".into(), split(200)),
        ("split-512".into(), "PQ hello, split after 512 bytes".into(), split(512)),
        ("two-records".into(), "PQ hello in two TLS records".into(), vec![two_records(&rec, (rec.len() - 5) / 2)]),
    ];
    for size in [1200usize, 1400, 1600] {
        // pad_to counts the handshake message (record payload): the record is 5 bytes more.
        let h = Hello { no_alpn, pad_to: Some(size - 5), ..hello_for(sni, &[X25519, SECP256R1], &[X25519]) };
        v.push((format!("size-{size}"), format!("Classical hello padded to {size} bytes"), vec![client_hello(&h)]));
    }
    v
}

pub fn run(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>) -> MiddleboxReport {
    let mut variants = Vec::new();
    for (i, (id, label, chunks)) in plan(sni, crate::no_http_alpn(ep, starttls)).into_iter().enumerate() {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
        let t = Instant::now();
        let mut r = probe_bytes(ep, starttls, &chunks).0;
        if r.silent() && !matches!(r, Reply::ConnectFailed { .. }) {
            std::thread::sleep(Duration::from_millis(700));
            let again = probe_bytes(ep, starttls, &chunks).0;
            if !again.silent() {
                r = again;
            }
        }
        let bytes = chunks.iter().map(|c| c.len()).sum();
        variants.push(Variant { id, label, bytes, ok: r.is_hello(), summary: summarize(&r), reply: r, ms: t.elapsed().as_millis() as u64 });
    }
    summarize_report(variants)
}

pub fn summarize_report(variants: Vec<Variant>) -> MiddleboxReport {
    let failed: Vec<String> = variants.iter().filter(|v| !v.ok).map(|v| v.id.clone()).collect();
    let headline = if failed.is_empty() {
        format!("All {} delivery variants answered", variants.len())
    } else if failed.len() == variants.len() {
        "No variant got an answer (the server or the path is down, or rate-limiting)".into()
    } else {
        format!("{} of {} variants failed: {}", failed.len(), variants.len(), failed.join(", "))
    };
    MiddleboxReport { variants, failed, headline }
}

// ── The size limit: the hello size at which a path stops answering ────────────────────────────

/// The smallest hello the search tries, and the largest a TLS record allows (16 KiB of handshake
/// plus the 5-byte header).
pub const SIZE_MIN: usize = 512;
pub const SIZE_MAX: usize = 16_384 + 5;
/// The search stops when the gap between answered and not is this many bytes or less.
pub const SIZE_PRECISION: usize = 16;
/// One full-size Ethernet segment's TCP payload (1500-byte MTU, no options).
pub const ONE_SEGMENT: usize = 1460;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SizeLimit {
    /// The largest hello (bytes on the wire) that got an answer.
    pub largest_ok: Option<usize>,
    /// The smallest that didn't.
    pub smallest_failed: Option<usize>,
    /// Every size tried, in order: (bytes, answered).
    pub tried: Vec<(usize, bool)>,
    /// Both ends answered the same way when tried again.
    pub confirmed: bool,
    /// The browser-like post-quantum hello's size on the wire (the normal profile).
    pub pq_hello: usize,
    pub note: String,
}

/// A classical TLS 1.3 hello padded to about `size` bytes on the wire (one record, one write). A
/// size below the hello's own length gives the unpadded hello.
pub fn padded(sni: &Option<String>, no_alpn: bool, size: usize) -> Vec<u8> {
    let h = Hello { no_alpn, pad_to: Some(size.saturating_sub(5)), ..hello_for(sni, &[X25519, SECP256R1], &[X25519]) };
    client_hello(&h)
}

/// (largest answered, smallest not, every size tried, both ends confirmed).
pub type Found = (Option<usize>, Option<usize>, Vec<(usize, bool)>, bool);

/// The search, given a way to try one size (`answered`, by the size wanted; it returns the bytes
/// actually sent and whether they were answered). `known`: a size known to be answered and one
/// known not to be, from the fixed variants, to start from.
pub fn search(mut answered: impl FnMut(usize) -> (usize, bool), known: Option<(usize, usize)>) -> Found {
    let mut tried = vec![];
    let mut go = |size: usize, tried: &mut Vec<(usize, bool)>| {
        let (bytes, ok) = answered(size);
        tried.push((bytes, ok));
        (bytes, ok)
    };
    let (mut lo, mut hi) = match known {
        Some((ok, fail)) => (ok, Some(fail)),
        None => {
            let (b, ok) = go(SIZE_MIN, &mut tried);
            if !ok {
                return (None, Some(b), tried, false);
            }
            (b, None)
        }
    };
    // Upward by doubling until something isn't answered, or the largest record.
    let mut next = (lo * 2).max(2048);
    while hi.is_none() {
        let (b, ok) = go(next.min(SIZE_MAX), &mut tried);
        if ok {
            lo = b;
            if next >= SIZE_MAX {
                return (Some(lo), None, tried, true);
            }
            next *= 2;
        } else {
            hi = Some(b);
        }
    }
    let mut hi = hi.unwrap_or(SIZE_MAX);
    while hi > lo + SIZE_PRECISION {
        let (b, ok) = go(lo + (hi - lo) / 2, &mut tried);
        if b <= lo || b >= hi {
            break; // the hello can't be made that size (below its unpadded length)
        }
        if ok {
            lo = b;
        } else {
            hi = b;
        }
    }
    // Once more at each end: a path that's flaky or rate-limiting shows up here.
    let confirmed = go(lo, &mut tried).1 && !go(hi, &mut tried).1;
    (Some(lo), Some(hi), tried, confirmed)
}

/// The note: what the limit is, whether it sits at a TCP segment, and where the post-quantum hello
/// falls.
pub fn size_note(largest_ok: Option<usize>, smallest_failed: Option<usize>, confirmed: bool, pq_hello: usize) -> String {
    match (largest_ok, smallest_failed) {
        (None, _) => format!("even a {SIZE_MIN}-byte hello got no answer, so no size limit can be read (the server or the path is down)"),
        (Some(ok), None) => format!("every size up to {ok} bytes was answered: no size limit on this path (the browser-like post-quantum hello is {pq_hello} bytes)"),
        (Some(ok), Some(fail)) => {
            let mut n = format!("hellos up to {ok} bytes are answered; from {fail} bytes they aren't");
            if !confirmed {
                n += ". A second try at the two ends disagreed, so this limit is uncertain (a flaky or rate-limiting path)";
            }
            if fail > 1200 && ok <= ONE_SEGMENT + 40 {
                n += &format!(". That is about where a hello stops fitting in one TCP segment ({ONE_SEGMENT} bytes at a 1500-byte MTU, less with TCP options or a tunnel): something on the path likely can't reassemble a hello sent in two segments");
            } else {
                n += ". That isn't at a TCP segment boundary, so it's more likely a buffer limit in a middlebox";
            }
            n += &if pq_hello > ok {
                format!(". The browser-like post-quantum hello is {pq_hello} bytes, over the limit: clients sending hellos like it fail on this path")
            } else {
                format!(". The browser-like post-quantum hello is {pq_hello} bytes, under the limit")
            };
            n + " (a padded classical hello stands in for it: same size, no post-quantum group)"
        }
    }
}

/// From `--middlebox`'s fixed sizes: an answered size and a larger one that wasn't, if any.
pub fn size_boundary(m: &MiddleboxReport) -> Option<(usize, usize)> {
    let sizes: Vec<&Variant> = m.variants.iter().filter(|v| v.id.starts_with("size-")).collect();
    let ok = sizes.iter().filter(|v| v.ok).map(|v| v.bytes).max()?;
    let fail = sizes.iter().filter(|v| !v.ok && v.bytes > ok).map(|v| v.bytes).min()?;
    Some((ok, fail))
}

/// `--size-limit` (and `--middlebox` when its fixed sizes show a boundary): the search over the
/// network, one connection per size, a failure retried once.
pub fn size_limit(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>, known: Option<(usize, usize)>) -> SizeLimit {
    let no_alpn = crate::no_http_alpn(ep, starttls);
    let mut first = true;
    let (largest_ok, smallest_failed, tried, confirmed) = search(
        |size| {
            if !first {
                std::thread::sleep(Duration::from_millis(150));
            }
            first = false;
            let rec = padded(sni, no_alpn, size);
            let chunks = vec![rec];
            let mut r = probe_bytes(ep, starttls, &chunks).0;
            if r.silent() && !matches!(r, Reply::ConnectFailed { .. }) {
                std::thread::sleep(Duration::from_millis(700));
                r = probe_bytes(ep, starttls, &chunks).0;
            }
            (chunks[0].len(), r.is_hello())
        },
        known,
    );
    let pq_hello = client_hello(&crate::normal_profile_hello(sni)).len();
    let note = size_note(largest_ok, smallest_failed, confirmed, pq_hello);
    SizeLimit { largest_ok, smallest_failed, tried, confirmed, pq_hello, note }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_size_search_finds_the_limit() {
        // A path that drops anything over 1460 bytes (one segment): the search lands within
        // SIZE_PRECISION of it, and every size tried is consistent with the limit.
        let limit = 1460;
        let sni = Some("example.org".to_string());
        let (ok, fail, tried, confirmed) = search(|s| { let b = padded(&sni, false, s).len(); (b, b <= limit) }, None);
        let (ok, fail) = (ok.unwrap(), fail.unwrap());
        assert!(ok <= limit && fail > limit && fail - ok <= SIZE_PRECISION, "{ok} {fail} {tried:?}");
        assert!(confirmed);
        assert!(tried.iter().all(|(b, a)| *a == (*b <= limit)));
        assert!(tried.len() <= 14, "{} connections", tried.len());
        let n = size_note(Some(ok), Some(fail), confirmed, 1800);
        assert!(n.contains("one TCP segment") && n.contains("over the limit"), "{n}");
        // Starting from --middlebox's fixed sizes.
        let (ok2, fail2, tried2, _) = search(|s| { let b = padded(&sni, false, s).len(); (b, b <= limit) }, Some((1400, 1600)));
        assert_eq!((ok2.is_some(), fail2.is_some()), (true, true));
        assert!(tried2.len() < tried.len());
        // No limit: doubling reaches the largest record and stops.
        let (ok, fail, tried, _) = search(|s| (padded(&sni, false, s).len(), true), None);
        assert_eq!((ok, fail), (Some(SIZE_MAX), None), "{tried:?}");
        assert_eq!(padded(&sni, false, SIZE_MAX).len(), SIZE_MAX);
        // Nothing answered.
        let (ok, _, _, _) = search(|s| (padded(&sni, false, s).len(), false), None);
        assert_eq!(ok, None);
        assert!(size_note(None, Some(512), false, 1800).contains("no size limit can be read"));
        // A limit far from a segment reads as a buffer limit.
        assert!(size_note(Some(4090), Some(4100), true, 1800).contains("buffer limit"));
        // A flaky end is said.
        assert!(size_note(Some(1450), Some(1466), false, 1800).contains("uncertain"));
    }

    #[test]
    fn the_fixed_sizes_give_a_boundary() {
        let v = |id: &str, bytes: usize, ok: bool| Variant { id: id.into(), label: String::new(), bytes, ok, reply: Reply::Timeout, summary: String::new(), ms: 0 };
        let m = |vs: Vec<Variant>| summarize_report(vs);
        assert_eq!(size_boundary(&m(vec![v("split-1", 1500, true), v("size-1200", 1200, true), v("size-1400", 1400, false), v("size-1600", 1600, false)])), Some((1200, 1400)));
        assert_eq!(size_boundary(&m(vec![v("size-1200", 1200, true), v("size-1400", 1400, true), v("size-1600", 1600, true)])), None);
        assert_eq!(size_boundary(&m(vec![v("size-1200", 1200, false), v("size-1400", 1400, false)])), None);
    }

    #[test]
    fn variants_are_well_formed() {
        let p = plan(&Some("example.org".into()), false);
        assert_eq!(p.iter().map(|v| v.0.as_str()).collect::<Vec<_>>(), ["split-header", "split-1", "split-200", "split-512", "two-records", "size-1200", "size-1400", "size-1600"]);
        let whole: Vec<u8> = p[0].2.concat();
        assert_eq!(p[0].2[0].len(), 5);
        assert_eq!(p[1].2.concat().len(), whole.len());
        // Two records carry the same handshake bytes.
        let two = &p[4].2[0];
        let l1 = u16::from_be_bytes([two[3], two[4]]) as usize;
        let mut hs = two[5..5 + l1].to_vec();
        hs.extend(&two[10 + l1..]);
        assert_eq!(hs.len(), whole.len() - 5);
        assert_eq!(hs[0], 1);
        for (i, size) in [(5, 1200), (6, 1400), (7, 1600)] {
            assert_eq!(p[i].2[0].len(), size, "{}", p[i].0);
        }
    }

    /// A server that only answers hellos arriving in one TCP read and one record (an old
    /// middlebox): split / fragmented variants fail, the sizes pass. Whether a split hello is
    /// still split when the server reads depends on scheduling (under load both parts can be
    /// waiting by then), so the server records what each first read held, and the report must
    /// match it.
    #[test]
    fn a_fragile_path_fails_the_split_variants() {
        use std::io::{Read, Write};
        use std::sync::{Arc, Mutex};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let seen: Arc<Mutex<Vec<bool>>> = Arc::default();
        let book = seen.clone();
        std::thread::spawn(move || {
            // One connection at a time, in the order the variants run.
            for s in l.incoming().flatten() {
                let mut s = s;
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let d = &buf[..n];
                let whole = n >= 5 && n == 5 + u16::from_be_bytes([d[3], d[4]]) as usize && d[5] == 1;
                book.lock().unwrap().push(whole);
                if whole {
                    let _ = s.write_all(&crate::tests::server_hello_rec(false, X25519));
                }
                // else: drop it, like a middlebox that gives up
            }
        });
        let r = run(&Endpoint::direct(addr), None, &Some("localhost".into()));
        // A variant passes exactly when the server got its hello whole in one read (failed
        // variants are retried, so there can be more connections than variants).
        let seen = seen.lock().unwrap().clone();
        assert!(seen.len() >= r.variants.len(), "{r:?}");
        assert_eq!(r.variants.iter().filter(|v| v.ok).count(), seen.iter().filter(|w| **w).count(), "whole reads {seen:?}: {r:?}");
        // Two records never form one record, whatever the timing; the sizes are one write each.
        assert!(r.failed.contains(&"two-records".to_string()), "{r:?}");
        assert!(!r.failed.iter().any(|f| f.starts_with("size-")), "{r:?}");
    }
}
