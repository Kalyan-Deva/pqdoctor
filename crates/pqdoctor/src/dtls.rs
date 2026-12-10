//! DTLS 1.3 (RFC 9147) and DTLS 1.2 (RFC 6347) ClientHello probes over UDP.
//!
//! Handshake messages carry DTLS's 12-byte header (message_seq, fragment offset and length) in
//! DTLSPlaintext records (epoch 0); a hello too big for one datagram is sent as two fragments.
//! A DTLS 1.2 server's HelloVerifyRequest cookie and a DTLS 1.3 server's HelloRetryRequest cookie
//! (and group) are answered once, with the same client random. The reply read is the ServerHello
//! (version, and the group for DTLS 1.3) and, for DTLS 1.2, the ServerKeyExchange's named curve.
//! Nothing past that: no key exchange, no Finished.
//!
//! Checked as a real client would (scenarios PQD-0529 to 0537): the ServerHello must fit the hello
//! sent (`crate::conform`), a DTLS 1.2 ServerHello can't carry a key share, a resent cookie
//! request (message_seq at or below the one already answered) is ignored, a second cookie request
//! after the cookie'd hello is `Reply::Invalid` with `ONLY_COOKIES` (no ServerHello, so the
//! key exchange is untested: PQD-1556/1573), and the flight is
//! retransmitted after 1 s and 2 s more of silence (RFC 9147 §5.8). At most 256 KiB of a
//! server's handshake fragments are kept.
//!
//! DTLS 1.3 is still rare in deployments; most DTLS servers (VPNs, WebRTC, CoAP) speak 1.2, where
//! post-quantum key exchange doesn't exist.

use crate::{group_name, noise, Hello, Reply, Verdict, SECP256R1, SECP384R1, X25519, X25519_MLKEM768};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub const DTLS12: u16 = 0xfefd;
pub const DTLS13: u16 = 0xfefc;
pub const DTLS10: u16 = 0xfeff;
/// Biggest handshake fragment per datagram: a safe size for typical paths.
const MAX_FRAGMENT: usize = 1100;
/// The most handshake data kept from one server flight.
const MAX_FLIGHT: usize = 256 * 1024;
/// Retransmissions of a flight that got no answer (after 1 s, then 2 s more).
const RESENDS: u32 = 2;

pub fn version_name(v: u16) -> &'static str {
    match v {
        DTLS13 => "DTLS 1.3",
        DTLS12 => "DTLS 1.2",
        DTLS10 => "DTLS 1.0",
        _ => "DTLS ?",
    }
}

/// DTLS-OK suites (TLS 1.3 + ECDHE AEAD/CBC for 1.2).
const SUITES: [u16; 10] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013];

/// The hello for one probe. DTLS 1.3 hellos list DTLS 1.3 and 1.2 in supported_versions.
pub fn dtls_hello(sni: &Option<String>, dtls13: bool, groups: &[u16], shares: &[u16], random: [u8; 32], cookie: Vec<u8>, tls13_cookie: Option<Vec<u8>>) -> Hello {
    let mut extra = vec![];
    if let Some(c) = tls13_cookie {
        let mut b = (c.len() as u16).to_be_bytes().to_vec();
        b.extend(c);
        extra.push((0x002c, b));
    }
    Hello {
        sni: sni.clone(),
        versions: if dtls13 { vec![DTLS13, DTLS12] } else { vec![] },
        groups: groups.to_vec(),
        shares: if dtls13 { shares.to_vec() } else { vec![] },
        suites: Some(if dtls13 { SUITES.to_vec() } else { SUITES[3..].to_vec() }),
        legacy_version: Some(DTLS12),
        empty_session_id: true,
        dtls_cookie: Some(cookie),
        no_alpn: true,
        random: Some(random),
        extra_extensions: extra,
        ..Default::default()
    }
}

/// The hello as datagrams: one DTLSPlaintext record per handshake fragment.
pub fn records(h: &Hello, message_seq: u16, first_record_seq: u64) -> Vec<Vec<u8>> {
    let body = crate::client_hello_body(h, 12);
    let mut out = Vec::new();
    let mut off = 0;
    let mut seq = first_record_seq;
    while off < body.len() || out.is_empty() {
        let n = (body.len() - off).min(MAX_FRAGMENT);
        let mut hs = vec![1u8];
        hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend(message_seq.to_be_bytes());
        hs.extend(&(off as u32).to_be_bytes()[1..]);
        hs.extend(&(n as u32).to_be_bytes()[1..]);
        hs.extend(&body[off..off + n]);
        let mut rec = vec![22u8];
        rec.extend(DTLS10.to_be_bytes()); // first flight: DTLS 1.0 record version, like OpenSSL
        rec.extend([0, 0]); // epoch 0
        rec.extend(&seq.to_be_bytes()[2..]);
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(hs);
        out.push(rec);
        off += n;
        seq += 1;
    }
    out
}

/// One handshake message being reassembled: (type, total length, fragments by offset).
type Partial = (u8, usize, BTreeMap<usize, Vec<u8>>);

/// What the server's datagrams carried so far: handshake fragments by message seq, an alert.
#[derive(Debug, Default)]
pub struct Flight {
    /// message_seq → the message being reassembled
    msgs: BTreeMap<u16, Partial>,
    pub alert: Option<u8>,
    pub encrypted: bool,
    /// Messages with a lower message_seq are from an earlier flight (a resent cookie request).
    pub min_seq: u16,
    /// Fragment bytes kept (bounded by MAX_FLIGHT).
    kept: usize,
}

impl Flight {
    pub fn add(&mut self, d: &[u8]) {
        let mut p = 0;
        while p < d.len() {
            // DTLS 1.3 ciphertext uses the unified header (first bits 001): encrypted, past ServerHello.
            if d[p] & 0xe0 == 0x20 {
                self.encrypted = true;
                return;
            }
            if p + 13 > d.len() {
                return;
            }
            let typ = d[p];
            let epoch = u16::from_be_bytes([d[p + 3], d[p + 4]]);
            let len = u16::from_be_bytes([d[p + 11], d[p + 12]]) as usize;
            let Some(frag) = d.get(p + 13..p + 13 + len) else { return };
            p += 13 + len;
            if epoch != 0 {
                self.encrypted = true;
                continue;
            }
            match typ {
                21 if frag.len() >= 2 => self.alert = Some(frag[1]),
                22 => {
                    let mut q = 0;
                    while q + 12 <= frag.len() {
                        let mt = frag[q];
                        let total = u32::from_be_bytes([0, frag[q + 1], frag[q + 2], frag[q + 3]]) as usize;
                        let mseq = u16::from_be_bytes([frag[q + 4], frag[q + 5]]);
                        let foff = u32::from_be_bytes([0, frag[q + 6], frag[q + 7], frag[q + 8]]) as usize;
                        let flen = u32::from_be_bytes([0, frag[q + 9], frag[q + 10], frag[q + 11]]) as usize;
                        let Some(data) = frag.get(q + 12..q + 12 + flen) else { break };
                        if total <= MAX_FLIGHT && mseq >= self.min_seq && self.kept + data.len() <= MAX_FLIGHT {
                            self.kept += data.len();
                            self.msgs.entry(mseq).or_insert((mt, total, BTreeMap::new())).2.insert(foff, data.to_vec());
                        }
                        q += 12 + flen;
                    }
                }
                _ => {}
            }
        }
    }

    /// Nothing heard yet.
    pub fn is_empty(&self) -> bool {
        self.msgs.is_empty() && self.alert.is_none() && !self.encrypted
    }

    /// The lowest message_seq seen.
    pub fn first_seq(&self) -> Option<u16> {
        self.msgs.keys().next().copied()
    }

    /// Complete messages in order: (type, body).
    pub fn messages(&self) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        for (t, total, frags) in self.msgs.values() {
            let mut body = Vec::new();
            for (off, d) in frags {
                if *off > body.len() {
                    break;
                }
                if off + d.len() > body.len() {
                    body.extend_from_slice(&d[body.len() - off..]);
                }
            }
            if body.len() < *total {
                break;
            }
            body.truncate(*total);
            out.push((*t, body));
        }
        out
    }
}

/// An extension's body from a ServerHello body.
pub fn sh_extension(b: &[u8], want: u16) -> Option<Vec<u8>> {
    let mut p = 2 + 32;
    p += 1 + *b.get(p)? as usize;
    p += 3;
    let end = p + 2 + u16::from_be_bytes([*b.get(p)?, *b.get(p + 1)?]) as usize;
    p += 2;
    while p + 4 <= end.min(b.len()) {
        let t = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        if t == want {
            return b.get(p + 4..p + 4 + l).map(|x| x.to_vec());
        }
        p += 4 + l;
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DtlsProbe {
    pub label: String,
    pub reply: Reply,
    pub summary: String,
    /// "DTLS 1.3", "DTLS 1.2"
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// The server asked for a cookie first (HelloVerifyRequest or HRR cookie).
    pub cookie: bool,
    pub ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct DtlsReport {
    pub verdict: Verdict,
    pub headline: String,
    /// The highest version negotiated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    pub probes: Vec<DtlsProbe>,
    pub note: String,
}

const RARE: &str = "DTLS 1.3 deployments are still rare; most DTLS servers (VPNs, WebRTC, CoAP) speak DTLS 1.2, which has no post-quantum key exchange.";

impl DtlsReport {
    pub fn skipped(why: &str) -> DtlsReport {
        DtlsReport { verdict: Verdict::Unreachable, headline: "DTLS not checked".into(), version: None, group: None, probes: vec![], note: why.into() }
    }
}

/// The reply so far, if decided: (reply, version, group, cookie request).
enum Step {
    Done(Reply, Option<u16>, Option<u16>),
    /// HelloVerifyRequest (DTLS 1.2) cookie, or HRR (cookie, group); `seq`: its message_seq.
    Retry { cookie: Vec<u8>, hrr: bool, group: Option<u16>, seq: u16 },
    More,
}

fn decide(f: &Flight, sent: &Hello, dtls12_wants_kx: bool) -> Step {
    let seq = f.first_seq().unwrap_or(0);
    if let Some(a) = f.alert {
        return Step::Done(Reply::Alert { level: 2, description: a }, None, None);
    }
    let msgs = f.messages();
    let Some((t, body)) = msgs.first() else { return Step::More };
    match t {
        3 => {
            // HelloVerifyRequest: server_version, cookie<0..255>
            let cookie = body.get(3..3 + *body.get(2).unwrap_or(&0) as usize).map(|c| c.to_vec()).unwrap_or_default();
            Step::Retry { cookie, hrr: false, group: None, seq }
        }
        2 => {
            let mut m = vec![2u8];
            m.extend(&(body.len() as u32).to_be_bytes()[1..]);
            m.extend(body);
            let Some(reply) = crate::parse_server_hello(&m) else { return Step::Done(Reply::Invalid { reason: "a malformed ServerHello (its lengths don't add up)".into() }, None, None) };
            // DTLS 1.2 has no key_share: a 1.2 ServerHello naming a group is malformed, never a
            // DTLS 1.3 hybrid (parse_server_hello's TLS 1.2 check doesn't see DTLS's numbering,
            // where 1.2 is 0xfefd, above TLS 1.3's 0x0304).
            if let Reply::Hello { version, group: Some(g), hrr: false, .. } = &reply {
                if *version != DTLS13 {
                    return Step::Done(Reply::Invalid { reason: format!("a {} ServerHello with a key_share extension ({})", version_name(*version), group_name(*g)) }, None, None);
                }
            }
            let reply = crate::conform(sent, reply);
            let Reply::Hello { hrr, version, group, .. } = &reply else { return Step::Done(reply, None, None) };
            if *hrr {
                let cookie = sh_extension(body, 0x002c).and_then(|c| c.get(2..).map(|x| x.to_vec())).unwrap_or_default();
                return Step::Retry { cookie, hrr: true, group: *group, seq };
            }
            if *version == DTLS13 {
                return Step::Done(reply.clone(), Some(DTLS13), *group);
            }
            // DTLS 1.2: the curve is in the ServerKeyExchange (ECParameters: named_curve = 3).
            if let Some((_, ske)) = msgs.iter().find(|m| m.0 == 12) {
                let g = (ske.first() == Some(&3) && ske.len() >= 3).then(|| u16::from_be_bytes([ske[1], ske[2]]));
                return Step::Done(reply.clone(), Some(*version), g);
            }
            if !dtls12_wants_kx || msgs.iter().any(|m| m.0 == 14) || f.encrypted {
                return Step::Done(reply.clone(), Some(*version), None);
            }
            Step::More
        }
        _ => Step::Done(Reply::NotTls, None, None),
    }
}

/// The `Reply::Invalid` reason for a probe whose cookie'd hello got another cookie request: no
/// ServerHello ever came (a server rotating its cookie secret, or stuck in stateless mode).
pub const ONLY_COOKIES: &str = "only cookie requests: the cookie'd hello got another cookie request, never a ServerHello";

/// One probe over `sock`. `groups`/`shares` apply to DTLS 1.3 hellos.
pub fn probe(sock: &UdpSocket, sni: &Option<String>, dtls13: bool, groups: &[u16], shares: &[u16], timeout: Duration) -> (Reply, Option<u16>, Option<u16>, bool) {
    let mut random = [0u8; 32];
    random.copy_from_slice(&noise(32));
    let mut hello = dtls_hello(sni, dtls13, groups, shares, random, vec![], None);
    let (mut mseq, mut rseq) = (0u16, 0u64);
    let mut cookie_used = false;
    let mut min_seq = 0u16;
    let send_flight = |hello: &Hello, mseq: u16, rseq: &mut u64| -> Result<(), String> {
        // Each (re)transmission gets new record sequence numbers (RFC 9147 §5.8): a server's
        // replay window would drop a repeat of the same ones.
        let recs = records(hello, mseq, *rseq);
        *rseq += recs.len() as u64;
        for r in &recs {
            sock.send(r).map_err(|e| e.to_string())?;
        }
        Ok(())
    };
    loop {
        if let Err(e) = send_flight(&hello, mseq, &mut rseq) {
            return (Reply::ConnectFailed { message: e }, None, None, cookie_used);
        }
        let deadline = Instant::now() + timeout;
        let mut flight = Flight { min_seq, ..Flight::default() };
        let mut buf = vec![0u8; 65536];
        let mut last: Option<(Reply, Option<u16>, Option<u16>)> = None;
        let (mut resends, mut resend_at) = (0u32, Instant::now() + Duration::from_secs(1));
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                // DTLS 1.2 without a ServerKeyExchange in time: report what we have.
                return match last {
                    Some((r, v, g)) => (r, v, g, cookie_used),
                    None => (Reply::Timeout, None, None, cookie_used),
                };
            }
            let mut wait = left.min(Duration::from_millis(if last.is_some() { 400 } else { 5000 }));
            let waiting_to_resend = resends < RESENDS && flight.is_empty();
            if waiting_to_resend {
                wait = wait.min(resend_at.saturating_duration_since(Instant::now()).max(Duration::from_millis(1)));
            }
            let _ = sock.set_read_timeout(Some(wait));
            match sock.recv(&mut buf) {
                Ok(n) => flight.add(&buf[..n]),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                    if let Some((r, v, g)) = last {
                        return (r, v, g, cookie_used);
                    }
                    // Nothing heard: the flight (or the answer) may have been lost.
                    if waiting_to_resend && Instant::now() >= resend_at {
                        resends += 1;
                        resend_at = Instant::now() + Duration::from_secs(1 << resends);
                        if let Err(e) = send_flight(&hello, mseq, &mut rseq) {
                            return (Reply::ConnectFailed { message: e }, None, None, cookie_used);
                        }
                    }
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset || e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    return (Reply::ConnectFailed { message: "nothing listening on that UDP port (ICMP port unreachable)".into() }, None, None, cookie_used)
                }
                Err(e) => return (Reply::ConnectFailed { message: e.to_string() }, None, None, cookie_used),
            }
            match decide(&flight, &hello, true) {
                Step::Done(r, v, g) => return (r, v, g, cookie_used),
                Step::Retry { cookie, hrr, group, seq } if !cookie_used => {
                    cookie_used = true;
                    mseq += 1;
                    // The server's next message comes after this one: a resent copy of it (a lost
                    // or duplicated datagram) is ignored, not taken for a second request.
                    min_seq = seq.saturating_add(1);
                    let (groups2, shares2): (Vec<u16>, Vec<u16>) = match (hrr, group) {
                        (true, Some(g)) if !shares.contains(&g) => (groups.to_vec(), vec![g]),
                        _ => (groups.to_vec(), shares.to_vec()),
                    };
                    hello = if hrr { dtls_hello(sni, dtls13, &groups2, &shares2, random, vec![], Some(cookie)) } else { dtls_hello(sni, dtls13, groups, shares, random, cookie, None) };
                    break;
                }
                // A second cookie request: not "not TLS", and not an answer about the groups.
                Step::Retry { .. } => return (Reply::Invalid { reason: ONLY_COOKIES.into() }, None, None, cookie_used),
                Step::More => {
                    // A DTLS 1.2 ServerHello without its ServerKeyExchange yet: keep it in case.
                    if let Some(m) = flight.messages().first().filter(|m| m.0 == 2) {
                        let mut b = vec![2u8];
                        b.extend(&(m.1.len() as u32).to_be_bytes()[1..]);
                        b.extend(&m.1);
                        if let Some(Reply::Hello { version, .. }) = crate::parse_server_hello(&b) {
                            last = Some((crate::parse_server_hello(&b).unwrap(), Some(version), None));
                        }
                    }
                }
            }
        }
    }
}

fn summary(r: &Reply, v: Option<u16>, g: Option<u16>) -> String {
    match (r, v) {
        (Reply::Hello { .. }, Some(v)) => match g {
            Some(g) => format!("{}: picked {}", version_name(v), group_name(g)),
            None => format!("{} ServerHello", version_name(v)),
        },
        (Reply::Invalid { reason }, _) if reason == ONLY_COOKIES => "only cookie requests, no ServerHello".into(),
        _ => crate::summarize(r),
    }
}

/// Three probes on UDP `addr`: DTLS 1.3 classical, DTLS 1.3 with an X25519MLKEM768 share, DTLS 1.2.
pub fn check_addr(sni: &Option<String>, addr: SocketAddr) -> DtlsReport {
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let open = || UdpSocket::bind(bind).and_then(|s| s.connect(addr).map(|_| s));
    if let Err(e) = open() {
        return DtlsReport::skipped(&format!("couldn't open a UDP socket: {e}"));
    }
    let plan: [(&str, bool, &[u16], &[u16]); 3] = [
        ("DTLS 1.3 / 1.2, classical groups", true, &[X25519, SECP256R1, SECP384R1], &[X25519]),
        // The NIST-curve hybrids are listed (no share) so a server with only those asks for one.
        ("DTLS 1.3, only an X25519MLKEM768 key share", true, &[X25519_MLKEM768, crate::SECP256R1_MLKEM768, crate::SECP384R1_MLKEM1024, X25519, SECP256R1], &[X25519_MLKEM768]),
        ("DTLS 1.2 only", false, &[X25519, SECP256R1, SECP384R1], &[]),
    ];
    let mut probes = Vec::new();
    for (i, (label, d13, groups, shares)) in plan.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
        let t = Instant::now();
        // A fresh socket (source port) per probe: late datagrams from the last one can't leak in.
        let Ok(sock) = open() else { break };
        let (r, v, g, cookie) = probe(&sock, sni, *d13, groups, shares, Duration::from_secs(4));
        probes.push(DtlsProbe { label: label.to_string(), summary: summary(&r, v, g), version: v.map(|v| version_name(v).to_string()), group: g.map(group_name), cookie, reply: r.clone(), ms: t.elapsed().as_millis() as u64 });
        if i == 0 && r.silent() && !matches!(r, Reply::Timeout) {
            break; // ICMP unreachable: nothing listening
        }
    }
    diagnose(probes)
}

pub fn diagnose(probes: Vec<DtlsProbe>) -> DtlsReport {
    // Only a DTLS 1.3 ServerHello (not a retry request) negotiates a group; DTLS 1.2 has no hybrids.
    let pq = probes.get(1).filter(|p| p.version.as_deref() == Some("DTLS 1.3") && !matches!(p.reply, Reply::Hello { hrr: true, .. })).and_then(|p| p.reply.group()).filter(|g| crate::is_pq(*g));
    let best = probes.iter().filter_map(|p| p.version.clone()).max();
    let classical13 = probes.first().is_some_and(|p| p.version.as_deref() == Some("DTLS 1.3"));
    let (verdict, headline) = if let Some(g) = pq {
        (Verdict::Pq, format!("Post-quantum over DTLS 1.3: negotiates {}", group_name(g)))
    } else if probes.iter().all(|p| p.reply.silent()) {
        (Verdict::Unreachable, "No DTLS answer on this UDP port".into())
    } else if classical13 && probes.get(1).is_some_and(|p| p.reply.silent()) {
        // The PQ hello is two datagrams (over 1,200 bytes); a path that drops big or fragmented
        // datagrams loses it. That isn't "not post-quantum".
        (Verdict::Broken, "DTLS 1.3 works, but the post-quantum hello gets no answer (a path dropping large datagrams?)".into())
    } else if classical13 && probes.get(1).is_some_and(|p| matches!(&p.reply, Reply::Invalid { reason } if reason == ONLY_COOKIES)) {
        // PQD-1556/1573: no ServerHello to the PQ hello, so the KEM was never tested. Unknown,
        // as for silence above, never "not post-quantum".
        (Verdict::Broken, "DTLS 1.3 works, but the post-quantum hello only ever gets cookie requests (no ServerHello): post-quantum support is unknown".into())
    } else if best.as_deref() == Some("DTLS 1.3") {
        (Verdict::NotPq, "DTLS 1.3, but not post-quantum".into())
    } else if best.is_some() {
        (Verdict::NoTls13, format!("{} only: no post-quantum key exchange", best.clone().unwrap_or_default()))
    } else {
        (Verdict::NoTls13, format!("No DTLS handshake ({})", probes.first().map(|p| p.summary.clone()).unwrap_or_default()))
    };
    let group = pq.map(group_name).or_else(|| probes.iter().find_map(|p| p.group.clone()));
    DtlsReport { verdict, headline, version: best, group, probes, note: RARE.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A DTLS 1.2 server with a HelloVerifyRequest cookie, then ServerHello + ServerKeyExchange
    /// (x25519), split across datagrams like a real flight.
    fn fake_dtls12() -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let mut f = Flight::default();
            loop {
                let (n, from) = match s.recv_from(&mut buf) {
                    Ok(got) => got,
                    // On Windows an ICMP port unreachable from an earlier send (to a client that already
                    // closed its socket) comes back as an error on the next receive: not the end of this server.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                f.add(&buf[..n]);
                // Wait for every fragment of the hello (a PQ hello is two datagrams).
                let Some((1, ch)) = f.messages().into_iter().next() else { continue };
                f = Flight::default();
                // ClientHello body: version, random, session id, cookie
                let sid = ch[34] as usize;
                let clen = ch[35 + sid] as usize;
                let offers13 = ch.windows(4).any(|w| w == [0x00, 0x2b, 0x00, 0x05]);
                let rec = |mseq: u16, rseq: u8, typ: u8, body: &[u8]| {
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
                };
                if clen == 0 {
                    let _ = s.send_to(&rec(0, 0, 3, &[0xfe, 0xfd, 4, 1, 2, 3, 4]), from);
                    continue;
                }
                assert_eq!(&ch[36 + sid..36 + sid + clen], &[1, 2, 3, 4], "the cookie comes back");
                let _ = offers13;
                let mut sh = vec![0xfe, 0xfd];
                sh.extend([5u8; 32]);
                sh.push(0);
                sh.extend([0xc0, 0x2f, 0]);
                sh.extend([0, 0]);
                let _ = s.send_to(&rec(1, 1, 2, &sh), from);
                std::thread::sleep(Duration::from_millis(30));
                let _ = s.send_to(&rec(3, 3, 12, &[3, 0x00, 0x1d, 32]), from);
            }
        });
        addr
    }

    #[test]
    fn dtls12_cookie_then_server_hello_and_curve() {
        let addr = fake_dtls12();
        let r = check_addr(&Some("localhost".into()), addr);
        assert_eq!(r.version.as_deref(), Some("DTLS 1.2"), "{r:?}");
        assert!(r.probes.iter().all(|p| p.cookie), "{r:?}");
        assert_eq!(r.probes[2].group.as_deref(), Some("X25519"));
        assert_eq!(r.verdict, Verdict::NoTls13);
        assert!(r.note.contains("rare"));
    }

    #[test]
    fn hellos_fragment_and_reassemble() {
        let h = dtls_hello(&Some("x.test".into()), true, &[X25519_MLKEM768], &[X25519_MLKEM768], [1; 32], vec![], None);
        let recs = records(&h, 0, 0);
        assert_eq!(recs.len(), 2, "a 1.2 KB+ PQ hello is two fragments");
        assert!(recs.iter().all(|r| r.len() <= MAX_FRAGMENT + 25));
        let mut f = Flight::default();
        for r in &recs {
            f.add(r);
        }
        let m = f.messages();
        assert_eq!(m[0].0, 1);
        // The same hello, up to the ML-KEM key's random seed.
        let again = crate::client_hello_body(&h, 12);
        assert_eq!(m[0].1.len(), again.len());
        assert_eq!(m[0].1[..300], again[..300]);
        // A fixed random and no session id: the cookie resend is the same hello plus the cookie.
        let h2 = dtls_hello(&None, false, &[X25519], &[], [1; 32], vec![9, 9], None);
        let b = crate::client_hello_body(&h2, 12);
        assert_eq!(&b[..2], &DTLS12.to_be_bytes());
        assert_eq!(&b[2..34], &[1; 32]);
        assert_eq!((b[34], b[35], b[36], b[37]), (0, 2, 9, 9));
    }

    #[test]
    fn nothing_listening_is_unreachable() {
        let free = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let r = check_addr(&None, free);
        assert_eq!(r.verdict, Verdict::Unreachable, "{r:?}");
    }

    // ── Scenario checks (lab/scenarios, P1 protocol batch) ─────────────────────

    /// One ClientHello as the fake server sees it.
    struct Ch {
        port: u16,
        /// How many complete hellos came from this source port before this one.
        nth: usize,
        offers13: bool,
        cookie: Vec<u8>,
        tls13_cookie: Option<Vec<u8>>,
        groups: Vec<u16>,
        shares: Vec<u16>,
        message_seq: u16,
    }

    fn parse_ch(b: &[u8], message_seq: u16, port: u16, nth: usize) -> Ch {
        let mut p = 2 + 32;
        p += 1 + b[p] as usize;
        let cl = b[p] as usize;
        let cookie = b[p + 1..p + 1 + cl].to_vec();
        p += 1 + cl;
        p += 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
        p += 1 + b[p] as usize;
        let end = p + 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
        p += 2;
        let mut ch = Ch { port, nth, offers13: false, cookie, tls13_cookie: None, groups: vec![], shares: vec![], message_seq };
        while p + 4 <= end {
            let t = u16::from_be_bytes([b[p], b[p + 1]]);
            let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
            let e = &b[p + 4..p + 4 + l];
            match t {
                0x002b => ch.offers13 = e[1..].chunks(2).any(|c| c == DTLS13.to_be_bytes()),
                0x000a => ch.groups = e[2..].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect(),
                0x0033 => {
                    let mut q = 2;
                    while q + 4 <= e.len() {
                        ch.shares.push(u16::from_be_bytes([e[q], e[q + 1]]));
                        q += 4 + u16::from_be_bytes([e[q + 2], e[q + 3]]) as usize;
                    }
                }
                0x002c => ch.tls13_cookie = Some(e[2..].to_vec()),
                _ => {}
            }
            p += 4 + l;
        }
        ch
    }

    /// A handshake fragment in an epoch-0 DTLS 1.2 record.
    fn frag_rec(rseq: u8, typ: u8, mseq: u16, total: usize, off: usize, data: &[u8]) -> Vec<u8> {
        let mut hs = vec![typ];
        hs.extend(&(total as u32).to_be_bytes()[1..]);
        hs.extend(mseq.to_be_bytes());
        hs.extend(&(off as u32).to_be_bytes()[1..]);
        hs.extend(&(data.len() as u32).to_be_bytes()[1..]);
        hs.extend(data);
        let mut r = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, rseq];
        r.extend((hs.len() as u16).to_be_bytes());
        r.extend(hs);
        r
    }

    fn rec(rseq: u8, typ: u8, mseq: u16, body: &[u8]) -> Vec<u8> {
        frag_rec(rseq, typ, mseq, body.len(), 0, body)
    }

    /// A ServerHello body: `version` in supported_versions (DTLS 1.3) or as legacy_version, a key
    /// share for `group` (full size, or just the group in an HRR), and an HRR cookie.
    fn sh_body(hrr: bool, version: u16, group: Option<u16>, cookie: Option<&[u8]>) -> Vec<u8> {
        let mut b = if version == DTLS13 { DTLS12.to_be_bytes().to_vec() } else { version.to_be_bytes().to_vec() };
        b.extend(if hrr { crate::HRR_RANDOM.to_vec() } else { vec![7u8; 32] });
        b.push(0);
        b.extend(if version == DTLS13 { [0x13, 0x01] } else { [0xc0, 0x2f] });
        b.push(0);
        let mut ext = Vec::new();
        if version == DTLS13 {
            ext.extend([0x00, 0x2b, 0x00, 0x02]);
            ext.extend(DTLS13.to_be_bytes());
        }
        if let Some(g) = group {
            let mut ks = g.to_be_bytes().to_vec();
            if !hrr {
                let n = crate::server_share_len(g).unwrap();
                ks.extend((n as u16).to_be_bytes());
                let mut key = vec![4u8; n];
                if g == crate::SECP256R1_MLKEM768 {
                    // A real P-256 point (the generator) first, as the share check wants.
                    use p256::elliptic_curve::sec1::ToEncodedPoint;
                    key[..65].copy_from_slice(p256::ProjectivePoint::GENERATOR.to_encoded_point(false).as_bytes());
                }
                ks.extend(key);
            }
            ext.extend([0x00, 0x33]);
            ext.extend((ks.len() as u16).to_be_bytes());
            ext.extend(ks);
        }
        if let Some(c) = cookie {
            ext.extend([0x00, 0x2c]);
            ext.extend(((c.len() + 2) as u16).to_be_bytes());
            ext.extend((c.len() as u16).to_be_bytes());
            ext.extend(c);
        }
        b.extend((ext.len() as u16).to_be_bytes());
        b.extend(ext);
        b
    }

    /// A fake DTLS server: reassembles each ClientHello (per source port) and sends what `answer`
    /// returns. Datagrams `drop` says yes to are ignored, as if lost on the way.
    fn fake(drop: impl Fn(&[u8]) -> bool + Send + 'static, mut answer: impl FnMut(&Ch) -> Vec<Vec<u8>> + Send + 'static) -> SocketAddr {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = s.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 4096];
            let mut flights: BTreeMap<u16, (Flight, usize)> = BTreeMap::new();
            loop {
                let (n, from) = match s.recv_from(&mut buf) {
                    Ok(got) => got,
                    // On Windows an ICMP port unreachable from an earlier send (to a client that already
                    // closed its socket) comes back as an error on the next receive: not the end of this server.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                if drop(&buf[..n]) {
                    continue;
                }
                let (f, count) = flights.entry(from.port()).or_default();
                f.add(&buf[..n]);
                let Some(mseq) = f.first_seq() else { continue };
                let Some((1, body)) = f.messages().into_iter().next() else { continue };
                *f = Flight::default();
                let ch = parse_ch(&body, mseq, from.port(), *count);
                *count += 1;
                for d in answer(&ch) {
                    let _ = s.send_to(&d, from);
                }
            }
        });
        addr
    }

    /// A DTLS 1.3 server preferring `want` then X25519 (asks for it with an HRR when unshared);
    /// a DTLS 1.2-only hello gets a 1.2 ServerHello + ServerKeyExchange for X25519.
    fn answer13(ch: &Ch, want: u16, mseq: u16) -> Vec<Vec<u8>> {
        if !ch.offers13 {
            return vec![rec(0, 2, mseq, &sh_body(false, DTLS12, None, None)), rec(1, 12, mseq + 1, &[3, 0x00, 0x1d, 32])];
        }
        let Some(g) = [want, X25519].into_iter().find(|g| ch.groups.contains(g)) else { return vec![rec(0, 2, mseq, &sh_body(false, DTLS13, None, None))] };
        vec![rec(0, 2, mseq, &sh_body(!ch.shares.contains(&g), DTLS13, Some(g), None))]
    }

    /// PQD-0526: a DTLS 1.3 server that wants a cookie first: the HRR cookie comes back in the
    /// second hello (extension 44), and the ServerHello after it gives the PQ verdict.
    #[test]
    fn scn_hrr_cookie_is_echoed() {
        let addr = fake(|_| false, |ch| {
            if ch.offers13 && ch.tls13_cookie.is_none() {
                return vec![rec(0, 2, 0, &sh_body(true, DTLS13, None, Some(b"c00kie")))];
            }
            if ch.offers13 {
                assert_eq!(ch.tls13_cookie.as_deref(), Some(&b"c00kie"[..]));
                assert_eq!(ch.message_seq, 1);
            }
            answer13(ch, X25519_MLKEM768, 1)
        });
        let r = check_addr(&Some("localhost".into()), addr);
        assert_eq!((r.verdict, r.group.as_deref()), (Verdict::Pq, Some("X25519MLKEM768")), "{r:?}");
        assert!(r.probes[..2].iter().all(|p| p.cookie), "{r:?}");
    }

    /// PQD-0527: a gateway that sends a DTLS 1.2 HelloVerifyRequest before anything else, then
    /// answers the cookie'd hello with DTLS 1.3: the cookie goes in the hello's cookie field and
    /// the hello stays a DTLS 1.3 one.
    #[test]
    fn scn_hello_verify_request_before_dtls13() {
        let addr = fake(|_| false, |ch| {
            if ch.cookie.is_empty() {
                return vec![rec(0, 3, 0, &[0xfe, 0xff, 3, 9, 9, 9])];
            }
            assert_eq!(ch.cookie, vec![9, 9, 9]);
            answer13(ch, X25519_MLKEM768, 1)
        });
        let r = check_addr(&None, addr);
        assert_eq!((r.verdict, r.version.as_deref()), (Verdict::Pq, Some("DTLS 1.3")), "{r:?}");
        assert!(r.probes.iter().all(|p| p.cookie));
    }

    /// PQD-0528: the ServerHello in three fragments, sent last-first in separate datagrams, one
    /// of them twice: reassembled by offset.
    #[test]
    fn scn_out_of_order_fragments_reassemble() {
        let addr = fake(|_| false, |ch| {
            let all = answer13(ch, X25519_MLKEM768, 0);
            // Take the one message back apart: header 13 + 12 bytes, then the body.
            let m = &all[0][25..];
            let typ = all[0][13];
            let (a, b) = (m.len() / 3, 2 * m.len() / 3);
            let mut out = vec![frag_rec(2, typ, 0, m.len(), b, &m[b..]), frag_rec(0, typ, 0, m.len(), 0, &m[..a]), frag_rec(0, typ, 0, m.len(), 0, &m[..a]), frag_rec(1, typ, 0, m.len(), a, &m[a..b])];
            out.extend(all.into_iter().skip(1));
            out
        });
        let r = check_addr(&None, addr);
        assert_eq!((r.verdict, r.group.as_deref()), (Verdict::Pq, Some("X25519MLKEM768")), "{r:?}");
    }

    /// PQD-0529: a first flight that is lost (the server never sees the first transmission of
    /// each hello) is retransmitted after 1 s, and answered within the probe's 4 s.
    #[test]
    fn scn_a_lost_flight_is_retransmitted() {
        let addr = fake(|_| false, |ch| if ch.nth == 0 { vec![] } else { answer13(ch, X25519_MLKEM768, 0) });
        let r = check_addr(&None, addr);
        assert_eq!((r.verdict, r.group.as_deref()), (Verdict::Pq, Some("X25519MLKEM768")), "{r:?}");
        assert!(r.probes.iter().all(|p| p.ms >= 900 && p.ms < 4000), "{:?}", r.probes.iter().map(|p| p.ms).collect::<Vec<_>>());
    }

    /// PQD-0530: a DTLS 1.3 server whose only hybrid is SecP256r1MLKEM768: the PQ probe lists it,
    /// the server asks for it, and the second hello's share is accepted. Verdict PQ, naming it.
    #[test]
    fn scn_a_nist_hybrid_only_server_is_found() {
        let addr = fake(|_| false, |ch| {
            let mseq = ch.message_seq;
            answer13(ch, crate::SECP256R1_MLKEM768, mseq)
        });
        let r = check_addr(&None, addr);
        assert_eq!((r.verdict, r.group.as_deref()), (Verdict::Pq, Some("SecP256r1MLKEM768")), "{r:?}");
        assert!(r.headline.contains("SecP256r1MLKEM768") && r.probes[1].cookie, "{r:?}");
    }

    /// PQD-0532: a path that drops datagrams over 1,000 bytes: the classical DTLS 1.3 hello gets
    /// through, the two-fragment PQ hello never does. That is "broken", not "not post-quantum".
    #[test]
    fn scn_a_path_dropping_big_datagrams_is_not_not_pq() {
        let addr = fake(|d| d.len() > 1000, |ch| answer13(ch, X25519_MLKEM768, 0));
        let r = check_addr(&None, addr);
        assert!(r.probes[1].reply.silent(), "{r:?}");
        assert_eq!(r.verdict, Verdict::Broken, "{r:?}");
        assert!(r.headline.contains("no answer"), "{}", r.headline);
    }

    /// PQD-0536: a DTLS 1.2 ServerHello that carries a key_share for X25519MLKEM768 (DTLS 1.2
    /// numbers its version 0xfefd, above TLS 1.3's 0x0304, so the TCP parser's TLS 1.2 rule missed
    /// it) was reported "Post-quantum over DTLS 1.3". Now it's invalid, and never PQ.
    #[test]
    fn scn_a_dtls12_server_hello_never_negotiates_a_hybrid() {
        let addr = fake(|_| false, |_| vec![rec(0, 2, 0, &sh_body(false, DTLS12, Some(X25519_MLKEM768), None)), rec(1, 12, 1, &[3, 0x00, 0x1d, 32])]);
        let r = check_addr(&None, addr);
        assert!(matches!(&r.probes[1].reply, Reply::Invalid { reason } if reason.contains("DTLS 1.2")), "{:?}", r.probes[1]);
        assert_ne!(r.verdict, Verdict::Pq, "{r:?}");
        // The rule itself: only a DTLS 1.3 probe result can be PQ.
        let p = |v: &str, reply: Reply| DtlsProbe { label: String::new(), reply, summary: String::new(), version: Some(v.into()), group: None, cookie: false, ms: 0 };
        let pq = Reply::Hello { hrr: false, version: DTLS12, cipher: 0xc02f, group: Some(X25519_MLKEM768), extensions: vec![] };
        let r = diagnose(vec![p("DTLS 1.2", pq.clone()), p("DTLS 1.2", pq), p("DTLS 1.2", Reply::Timeout)]);
        assert_eq!(r.verdict, Verdict::NoTls13, "{r:?}");
    }

    /// PQD-0537: a server that resends its cookie request (HelloVerifyRequest, or an HRR) after
    /// the cookie'd hello, before its ServerHello: the duplicate is ignored (message_seq), not
    /// taken for a second request, and never for a selected group.
    #[test]
    fn scn_a_duplicate_cookie_request_is_ignored() {
        let addr = fake(|_| false, |ch| {
            if ch.offers13 {
                let hrr = rec(0, 2, 0, &sh_body(true, DTLS13, None, Some(b"k")));
                if ch.tls13_cookie.is_none() {
                    return vec![hrr];
                }
                let mut out = vec![hrr];
                out.extend(answer13(ch, X25519_MLKEM768, 1));
                return out;
            }
            let hvr = rec(0, 3, 0, &[0xfe, 0xff, 1, 5]);
            if ch.cookie.is_empty() {
                return vec![hvr];
            }
            let mut out = vec![hvr];
            out.extend(answer13(ch, X25519_MLKEM768, 1));
            out
        });
        let r = check_addr(&None, addr);
        assert_eq!((r.verdict, r.group.as_deref()), (Verdict::Pq, Some("X25519MLKEM768")), "{r:?}");
        assert_eq!(r.probes[2].version.as_deref(), Some("DTLS 1.2"), "{r:?}");
        assert!(r.probes.iter().all(|p| p.reply.is_hello()), "{r:?}");
    }

    /// PQD-0538, PQD-0549: each probe comes from its own source port (a late answer to one can't be
    /// read as the next one's); and a server that answers every hello with another cookie request
    /// gets one cookie answer, then the probe ends (no endless loop), well inside its 4 s.
    #[test]
    fn scn_fresh_ports_and_endless_cookies() {
        let ports = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let seen = ports.clone();
        let mut n = 0u8;
        let addr = fake(|_| false, move |ch| {
            seen.lock().unwrap().insert(ch.port);
            n = n.wrapping_add(1);
            vec![rec(0, 3, ch.message_seq, &[0xfe, 0xff, 1, n])]
        });
        let r = check_addr(&None, addr);
        assert_eq!(ports.lock().unwrap().len(), 3, "one source port per probe");
        for p in &r.probes {
            assert!(p.cookie && matches!(&p.reply, Reply::Invalid { reason } if reason == ONLY_COOKIES) && p.ms < 2000, "{p:?}");
        }
        assert_ne!(r.verdict, Verdict::Pq);
    }

    /// The flight buffer is bounded: 4 MB of distinct fragments keep at most MAX_FLIGHT.
    #[test]
    fn scn_flight_buffer_is_capped() {
        let mut f = Flight::default();
        for i in 0..4000u32 {
            f.add(&frag_rec(0, 2, (i % 60000) as u16, 200_000, (i as usize % 190) * 1000, &[0u8; 1000]));
        }
        assert!(f.kept <= MAX_FLIGHT, "{}", f.kept);
    }
}
