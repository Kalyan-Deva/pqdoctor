//! `--locate`: where on the path a middlebox interferes with a ClientHello (experimental).
//!
//! The hello that fails (a `--middlebox` variant that failed, else the hello size `--size-limit`
//! found too big, else the browser-like post-quantum hello) is sent with a limited IP TTL (hop limit
//! on IPv6). With TTL k it can only travel k hops: the router at hop k discards it and sends ICMP
//! "time exceeded", which Linux reports on the socket (IP_RECVERR) as EHOSTUNREACH. So:
//! - first a plain classical hello at TTL 1, 2, … finds how many hops away the server is (the first
//!   TTL it answers at), and which hops send ICMP at all;
//! - then the failing hello at TTL 1, 2, …: while it expires in transit, nothing before that hop
//!   interfered. The first TTL at which it gets a reset, an alert or a close instead puts the device
//!   that sent it after the router at hop k−1 and no further than hop k. A hello that goes silent
//!   where the plain hello still expired was dropped in the same span.
//!
//! What it can't do: a device in bridge mode isn't a hop (it is reported inside the span around
//! it), a router that sends no ICMP widens the span, and interference at the server's own hop can't
//! be told from the server. Router addresses are recorded only when a raw ICMP socket can be opened
//! (root or CAP_NET_RAW, IPv4); without it, hops are numbers. Linux only (IP_RECVERR); not through a
//! proxy. The verdict is never changed.

use serde::{Deserialize, Serialize};

/// The furthest the search goes.
pub const MAX_TTL: u8 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// ICMP time exceeded: it was discarded in transit at this hop.
    Expired,
    /// A ServerHello: it reached a TLS server.
    Answered,
    /// A TLS alert.
    Alert,
    /// A TCP reset.
    Reset,
    /// The connection was closed (FIN) with no TLS answer.
    Closed,
    /// Nothing at all before the timeout (twice).
    Silent,
    /// Bytes that aren't TLS.
    Other,
    /// The TCP connection itself failed (it runs at the full TTL).
    Failed,
}

impl Outcome {
    /// Something answered for the hello instead of it expiring or being answered by the server.
    fn interferes(self) -> bool {
        matches!(self, Outcome::Alert | Outcome::Reset | Outcome::Closed | Outcome::Other)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Try {
    pub ttl: u8,
    pub outcome: Outcome,
    /// The router that sent time exceeded (with a raw ICMP socket only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub router: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Finding {
    /// Located: something between `after_hop` and `upto_hop` reset, refused or closed it.
    Interferes,
    /// Located: dropped between `after_hop` and `upto_hop`.
    Drops,
    /// It fails only at the server's own hop: the server, or something right in front of it.
    AtServer,
    /// The failing hello was answered at the server's distance: nothing on the path stopped it.
    None,
    /// Not enough to say (no answer even to the plain hello, or silent hops all along).
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Locate {
    /// Which hello was traced, and its size on the wire.
    pub hello: String,
    pub hello_bytes: usize,
    /// Hops to the server: the TTL at which the plain hello was first answered.
    pub distance: Option<u8>,
    pub finding: Finding,
    /// The span: after the router at `after_hop` (0: this machine), no further than `upto_hop`.
    pub after_hop: Option<u8>,
    pub upto_hop: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after_router: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upto_router: Option<String>,
    /// What came back for the failing hello where it stopped expiring.
    pub outcome: Option<Outcome>,
    pub plain: Vec<Try>,
    pub traced: Vec<Try>,
    /// A raw ICMP socket was open, so routers have addresses.
    pub routers: bool,
    pub note: String,
    pub ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn at(v: &[Try], ttl: u8) -> Option<&Try> {
    v.iter().find(|t| t.ttl == ttl)
}

fn router(v: &[Try], ttl: u8) -> Option<String> {
    at(v, ttl).and_then(|t| t.router.clone())
}

/// What the two scans say. `plain`: the classical hello at TTL 1 up to the server's distance (or
/// MAX_TTL); `traced`: the failing hello from TTL 1 until it stopped expiring.
pub fn read(plain: &[Try], traced: &[Try]) -> (Option<u8>, Finding, Option<u8>, Option<u8>, Option<Outcome>, String) {
    let distance = plain.iter().find(|t| t.outcome == Outcome::Answered).map(|t| t.ttl);
    let Some(d) = distance else {
        return (None, Finding::Unknown, None, None, None, format!("the plain hello wasn't answered at any TTL up to {MAX_TTL}, so the server's distance isn't known and nothing can be located"));
    };
    let Some(stop) = traced.iter().find(|t| t.outcome != Outcome::Expired) else {
        return (Some(d), Finding::Unknown, None, None, None, "the traced hello expired at every TTL tried: nothing to locate".into());
    };
    let k = stop.ttl;
    let span = |a: u8, b: u8| if a == 0 { format!("between this machine and hop {b}") } else if a + 1 == b { format!("after the router at hop {a}, no further than hop {b} (a filter on either router, or a device between them)") } else { format!("somewhere from hop {} to hop {b}", a + 1) };
    match stop.outcome {
        Outcome::Answered => (Some(d), Finding::None, None, None, Some(Outcome::Answered), format!("the traced hello reached the server ({d} hops away) and was answered: nothing on the path stopped it this time")),
        o if o.interferes() && k < d => (Some(d), Finding::Interferes, Some(k - 1), Some(k), Some(o), format!("at TTL {k} the traced hello got {} instead of expiring, {} hops short of the server: the device that answered for the server is {}", what(o), d - k, span(k - 1, k))),
        Outcome::Silent if k < d => {
            // Dropped, if the plain hello still expired at this TTL (the hop does send ICMP). A
            // silent hop widens the span to the next hop that answers for the plain hello.
            let upto = (k..d).find(|&j| at(plain, j).is_some_and(|t| t.outcome == Outcome::Expired));
            match upto {
                Some(j) => (Some(d), Finding::Drops, Some(k - 1), Some(j), Some(Outcome::Silent), format!("from TTL {k} the traced hello went silent where the plain hello still expired in transit: it is dropped {}", span(k - 1, j))),
                None => (Some(d), Finding::Unknown, Some(k - 1), Some(d), Some(Outcome::Silent), format!("from TTL {k} the traced hello went silent, but the hops after it send no ICMP even for the plain hello: it is dropped somewhere after hop {} (the server, {d} hops away, included)", k - 1)),
            }
        }
        o => (Some(d), Finding::AtServer, Some(d - 1), Some(d), Some(o), format!("the traced hello expired in transit up to hop {} and failed ({}) only at the server's own distance ({d}): the server itself, or something right in front of it that isn't a router", d - 1, what(o))),
    }
}

fn what(o: Outcome) -> &'static str {
    match o {
        Outcome::Alert => "a TLS alert",
        Outcome::Reset => "a TCP reset",
        Outcome::Closed => "the connection closed",
        Outcome::Other => "bytes that aren't TLS",
        Outcome::Silent => "no answer",
        Outcome::Failed => "no connection",
        Outcome::Expired => "time exceeded",
        Outcome::Answered => "a ServerHello",
    }
}

/// The report from the two scans (and the routers' addresses, when known).
pub fn report(hello: String, hello_bytes: usize, plain: Vec<Try>, traced: Vec<Try>, routers: bool, ms: u64) -> Locate {
    let (distance, finding, after_hop, upto_hop, outcome, note) = read(&plain, &traced);
    let find_router = |h: Option<u8>| h.filter(|&h| h > 0).and_then(|h| router(&plain, h).or_else(|| router(&traced, h)));
    Locate { hello, hello_bytes, distance, finding, after_router: find_router(after_hop), upto_router: find_router(upto_hop), after_hop, upto_hop, outcome, plain, traced, routers, note, ms, error: None }
}

/// The hello to trace: a `--middlebox` variant that failed, else the size `--size-limit` found too
/// big, else the browser-like post-quantum hello. (label, chunks).
pub fn trigger(m: Option<&crate::middlebox::MiddleboxReport>, s: Option<&crate::middlebox::SizeLimit>, sni: &Option<String>, no_alpn: bool) -> (String, Vec<Vec<u8>>) {
    if let Some(v) = m.and_then(|m| m.variants.iter().find(|v| !v.ok && v.id != "two-records")) {
        if let Some((_, label, chunks)) = crate::middlebox::plan(sni, no_alpn).into_iter().find(|p| p.0 == v.id) {
            return (format!("{} (failed in --middlebox)", label), chunks);
        }
    }
    if let Some(fail) = s.and_then(|s| s.smallest_failed.filter(|_| s.largest_ok.is_some())) {
        return (format!("Classical hello padded to {fail} bytes (the size --size-limit found unanswered)"), vec![crate::middlebox::padded(sni, no_alpn, fail)]);
    }
    let h = crate::Hello { no_alpn, ..crate::normal_profile_hello(sni) };
    ("The browser-like post-quantum hello".into(), vec![crate::client_hello(&h)])
}

#[cfg(all(feature = "locate", target_os = "linux"))]
pub use imp::run;

#[cfg(not(all(feature = "locate", target_os = "linux")))]
pub fn run(_ep: &crate::Endpoint, _starttls: Option<crate::Starttls>, sni: &Option<String>, trig: (String, Vec<Vec<u8>>)) -> Locate {
    let _ = sni;
    let bytes = trig.1.iter().map(Vec::len).sum();
    Locate { error: Some("--locate needs Linux (it reads ICMP time exceeded through IP_RECVERR)".into()), note: "not run: --locate needs Linux".into(), ..report(trig.0, bytes, vec![], vec![], false, 0) }
}

#[cfg(all(feature = "locate", target_os = "linux"))]
mod imp {
    use super::{report, Locate, Outcome, Try, MAX_TTL};
    use crate::{connect_to, parse_reply, Endpoint, Hello, Reply, Starttls, SECP256R1, X25519};
    use std::io::{Read, Write};
    use std::net::SocketAddr;
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    /// How long a hello waits for any answer. ICMP comes back in one round trip; this is the
    /// "silent" case.
    const WAIT: Duration = Duration::from_millis(2000);

    fn setopt(fd: i32, level: i32, name: i32, val: i32) -> bool {
        // SAFETY: a plain int option on a socket this process owns.
        unsafe { libc::setsockopt(fd, level, name, &val as *const i32 as *const libc::c_void, std::mem::size_of::<i32>() as libc::socklen_t) == 0 }
    }

    fn getopt(fd: i32, level: i32, name: i32) -> Option<i32> {
        let mut val: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
        // SAFETY: a plain int option read from a socket this process owns, into a local int.
        let r = unsafe { libc::getsockopt(fd, level, name, &mut val as *mut i32 as *mut libc::c_void, &mut len) };
        (r == 0).then_some(val)
    }

    /// How long a segment of a split hello is given to come back expired before the next is sent.
    const SEGMENT_WAIT: Duration = Duration::from_millis(600);

    /// Puts the TTL back to 64 when dropped.
    struct Restore(i32, bool);

    impl Drop for Restore {
        fn drop(&mut self) {
            if self.1 {
                setopt(self.0, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, 64);
            } else {
                setopt(self.0, libc::IPPROTO_IP, libc::IP_TTL, 64);
            }
        }
    }

    /// A raw ICMPv4 socket, when allowed (root or CAP_NET_RAW): it names the router at each hop.
    struct Icmp(socket2::Socket);

    impl Icmp {
        fn open(server: &SocketAddr) -> Option<Icmp> {
            if !server.is_ipv4() {
                return None;
            }
            let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::RAW, Some(socket2::Protocol::ICMPV4)).ok()?;
            s.set_nonblocking(true).ok()?;
            Some(Icmp(s))
        }

        /// The source of a time exceeded about our segment (local port `port`, to `server`) among
        /// the ICMP messages waiting.
        fn router(&self, port: u16, server: &SocketAddr) -> Option<String> {
            let mut buf = [0u8; 1500];
            let mut found = None;
            while let Ok(n) = (&self.0).read(&mut buf) {
                if let Some(ip) = super::time_exceeded_from(&buf[..n], port, server) {
                    found = Some(ip.to_string());
                }
            }
            found
        }
    }

    /// One hello with TTL `ttl` on a fresh connection (the connection itself at the full TTL).
    fn once(ep: &Endpoint, starttls: Option<Starttls>, chunks: &[Vec<u8>], ttl: u8, icmp: Option<&Icmp>) -> Try {
        let (mut s, _) = match connect_to(ep, starttls) {
            Ok(x) => x,
            Err(_) => return Try { ttl, outcome: Outcome::Failed, router: None },
        };
        let fd = s.as_raw_fd();
        let local_port = s.local_addr().map(|a| a.port()).unwrap_or(0);
        let v6 = ep.addr.is_ipv6();
        let ok = if v6 { setopt(fd, libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, ttl as i32) && setopt(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVERR, 1) } else { setopt(fd, libc::IPPROTO_IP, libc::IP_TTL, ttl as i32) && setopt(fd, libc::IPPROTO_IP, libc::IP_RECVERR, 1) };
        // Close with a reset: a segment that never arrives would otherwise be retried for minutes.
        let linger = libc::linger { l_onoff: 1, l_linger: 0 };
        // SAFETY: SO_LINGER with a linger struct, on a socket this process owns.
        unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_LINGER, &linger as *const libc::linger as *const libc::c_void, std::mem::size_of::<libc::linger>() as libc::socklen_t) };
        if !ok {
            return Try { ttl, outcome: Outcome::Failed, router: None };
        }
        // Dropped before `s`: the TTL goes back to 64 first, so the closing reset reaches the server
        // (with the low TTL it expired too, and the server kept the connection open until its own
        // timeout: a one-at-a-time server stopped answering, found by the lab).
        let _full = Restore(fd, v6);
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
        let classify = |e: &std::io::Error| match e.raw_os_error() {
            Some(libc::EHOSTUNREACH) | Some(libc::ENETUNREACH) => Some(Outcome::Expired),
            _ if e.kind() == std::io::ErrorKind::ConnectionReset || e.kind() == std::io::ErrorKind::BrokenPipe => Some(Outcome::Reset),
            _ => None,
        };
        // One segment per write, each but the last waited on for its own ICMP: a hello bigger than
        // a segment can lose its first segment to a filter while the small tail goes on and expires
        // further along, which read as "the hello got that far" (found by the lab's drop case). A
        // TTL counts as reached only when every segment expired there.
        let mss = getopt(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG).filter(|m| *m >= 200).unwrap_or(1200) as usize;
        let mut pieces: Vec<(bool, &[u8])> = Vec::new(); // (pause before, bytes)
        for (i, c) in chunks.iter().enumerate() {
            for (j, p) in c.chunks(mss).enumerate() {
                pieces.push((i > 0 && j == 0, p));
            }
        }
        let mut lost = false;
        let last = pieces.len().saturating_sub(1);
        for (k, (pause, p)) in pieces.iter().enumerate() {
            if *pause {
                std::thread::sleep(Duration::from_millis(40));
            }
            if let Err(e) = s.write_all(p) {
                let outcome = classify(&e).unwrap_or(Outcome::Reset);
                let router = (outcome == Outcome::Expired).then(|| icmp.and_then(|i| i.router(local_port, &ep.addr))).flatten();
                return Try { ttl, outcome, router };
            }
            if k == last {
                break;
            }
            // Wait briefly for this segment's own fate; anything but expiry or quiet ends the try.
            let until = Instant::now() + SEGMENT_WAIT;
            let mut expired = false;
            let mut buf = [0u8; 4096];
            while Instant::now() < until {
                match s.read(&mut buf) {
                    Ok(0) => return Try { ttl, outcome: Outcome::Closed, router: None },
                    Ok(n) => {
                        let outcome = from_reply(crate::parse_reply_as(&buf[..n], true));
                        return Try { ttl, outcome, router: None };
                    }
                    Err(e) => match classify(&e) {
                        Some(Outcome::Expired) => {
                            expired = true;
                            break;
                        }
                        Some(o) => return Try { ttl, outcome: o, router: None },
                        None if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                        None => return Try { ttl, outcome: Outcome::Reset, router: None },
                    },
                }
            }
            if !expired {
                lost = true;
            }
        }
        let deadline = Instant::now() + WAIT;
        let mut data = Vec::new();
        let mut buf = [0u8; 8192];
        let outcome = loop {
            if Instant::now() > deadline {
                break Outcome::Silent;
            }
            match s.read(&mut buf) {
                Ok(0) => break if data.is_empty() { Outcome::Closed } else { from_reply(crate::parse_reply_as(&data, true)) },
                Ok(n) => {
                    data.extend_from_slice(&buf[..n]);
                    if let Some(r) = parse_reply(&data) {
                        break from_reply(Some(r));
                    }
                }
                Err(e) => match classify(&e) {
                    Some(o) => break o,
                    None if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                    None => break Outcome::Reset,
                },
            }
        };
        // An earlier segment that stayed quiet while a later one expired: the whole hello never got
        // this far. (A quiet segment at the server's own distance is normal: it just waits.)
        let outcome = if outcome == Outcome::Expired && lost { Outcome::Silent } else { outcome };
        let router = (outcome == Outcome::Expired).then(|| icmp.and_then(|i| i.router(local_port, &ep.addr))).flatten();
        Try { ttl, outcome, router }
    }

    fn from_reply(r: Option<Reply>) -> Outcome {
        match r {
            Some(Reply::Hello { .. }) => Outcome::Answered,
            Some(Reply::Alert { .. }) => Outcome::Alert,
            Some(Reply::Reset) => Outcome::Reset,
            Some(Reply::Closed) | None => Outcome::Closed,
            Some(_) => Outcome::Other,
        }
    }

    /// `once`, and once more after a second when nothing came back: routers rate-limit ICMP (Linux
    /// by default: a burst, then one a second per destination), so one silence isn't a silent hop.
    fn try_ttl(ep: &Endpoint, starttls: Option<Starttls>, chunks: &[Vec<u8>], ttl: u8, icmp: Option<&Icmp>) -> Try {
        let t = once(ep, starttls, chunks, ttl, icmp);
        if t.outcome != Outcome::Silent {
            return t;
        }
        std::thread::sleep(Duration::from_millis(1100));
        once(ep, starttls, chunks, ttl, icmp)
    }

    pub fn run(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>, trig: (String, Vec<Vec<u8>>)) -> Locate {
        let t0 = Instant::now();
        let (label, chunks) = trig;
        let bytes = chunks.iter().map(Vec::len).sum();
        if ep.proxy.is_some() {
            return Locate { error: Some("through a proxy the TTL only covers the hop to the proxy".into()), note: "not run: --locate doesn't go through a proxy".into(), ..report(label, bytes, vec![], vec![], false, 0) };
        }
        let icmp = Icmp::open(&ep.addr);
        let no_alpn = crate::no_http_alpn(ep, starttls);
        let plain_hello = crate::client_hello(&Hello { no_alpn, ..crate::hello_for(sni, &[X25519, SECP256R1], &[X25519]) });
        let gap = || std::thread::sleep(Duration::from_millis(60));
        // The server's distance, and which hops send ICMP, with the plain hello.
        // Eight silent hops in a row end it: the rest of the path sends no ICMP and the server
        // didn't answer either (each silent hop costs ~5 s).
        let mut plain: Vec<Try> = Vec::new();
        for ttl in 1..=MAX_TTL {
            let t = try_ttl(ep, starttls, std::slice::from_ref(&plain_hello), ttl, icmp.as_ref());
            let quiet = t.outcome == Outcome::Silent && plain.iter().rev().take(7).filter(|p| p.outcome == Outcome::Silent).count() == 7;
            let done = quiet || matches!(t.outcome, Outcome::Answered | Outcome::Failed) || t.outcome.interferes();
            plain.push(t);
            if done {
                break;
            }
            gap();
        }
        let distance = plain.iter().find(|t| t.outcome == Outcome::Answered).map(|t| t.ttl);
        // The traced hello, up to the server's distance, until it stops expiring.
        let mut traced = Vec::new();
        if let Some(d) = distance {
            for ttl in 1..=d {
                gap();
                let t = try_ttl(ep, starttls, &chunks, ttl, icmp.as_ref());
                let done = t.outcome != Outcome::Expired;
                traced.push(t);
                if done {
                    break;
                }
            }
        }
        report(label, bytes, plain, traced, icmp.is_some(), t0.elapsed().as_millis() as u64)
    }
}

/// From a raw ICMPv4 packet (IP header included): the sender, when it is a time exceeded about a
/// TCP segment from local port `port` to `server`.
pub fn time_exceeded_from(p: &[u8], port: u16, server: &std::net::SocketAddr) -> Option<std::net::IpAddr> {
    let ihl = (*p.first()? as usize & 0x0f) * 4;
    let icmp = p.get(ihl..)?;
    if *icmp.first()? != 11 {
        return None;
    }
    let inner = icmp.get(8..)?;
    let ihl2 = (*inner.first()? as usize & 0x0f) * 4;
    if *inner.get(9)? != 6 {
        return None; // not TCP
    }
    let dst = std::net::Ipv4Addr::new(*inner.get(16)?, *inner.get(17)?, *inner.get(18)?, *inner.get(19)?);
    let l4 = inner.get(ihl2..ihl2 + 4)?;
    let (sport, dport) = (u16::from_be_bytes([l4[0], l4[1]]), u16::from_be_bytes([l4[2], l4[3]]));
    (std::net::IpAddr::V4(dst) == server.ip() && sport == port && dport == server.port()).then(|| std::net::IpAddr::V4(std::net::Ipv4Addr::new(p[12], p[13], p[14], p[15])))
}

pub fn text(l: &Locate) -> String {
    let mut o = format!("  traced: {} ({} B)\n", l.hello, l.hello_bytes);
    let hop = |h: Option<u8>, r: &Option<String>| match (h, r) {
        (Some(0), _) => "this machine".to_string(),
        (Some(h), Some(r)) => format!("hop {h} ({r})"),
        (Some(h), None) => format!("hop {h}"),
        (None, _) => "?".into(),
    };
    if matches!(l.finding, Finding::Interferes | Finding::Drops | Finding::AtServer) {
        o += &format!("  span: after {} — up to {}\n", hop(l.after_hop, &l.after_router), hop(l.upto_hop, &l.upto_router));
    }
    let row = |v: &[Try]| v.iter().map(|t| format!("{}:{}", t.ttl, serde_json::to_value(t.outcome).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default())).collect::<Vec<_>>().join(" ");
    o += &format!("  plain hello by TTL:  {}\n  traced hello by TTL: {}\n", row(&l.plain), row(&l.traced));
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tries(v: &[(u8, Outcome)]) -> Vec<Try> {
        v.iter().map(|&(ttl, outcome)| Try { ttl, outcome, router: Some(format!("10.0.{ttl}.1")) }).collect()
    }
    use Outcome::*;

    #[test]
    fn where_the_hello_stops_expiring() {
        // Four hops; the router at hop 2 resets big hellos it forwards.
        let plain = tries(&[(1, Expired), (2, Expired), (3, Expired), (4, Answered)]);
        let l = report("x".into(), 1800, plain.clone(), tries(&[(1, Expired), (2, Expired), (3, Reset)]), true, 0);
        assert_eq!((l.distance, l.finding, l.after_hop, l.upto_hop), (Some(4), Finding::Interferes, Some(2), Some(3)));
        assert_eq!((l.after_router.as_deref(), l.upto_router.as_deref()), (Some("10.0.2.1"), Some("10.0.3.1")));
        assert!(l.note.contains("after the router at hop 2"), "{}", l.note);
        // The same box dropping instead: silent where the plain hello still expired.
        let l = report("x".into(), 1800, plain.clone(), tries(&[(1, Expired), (2, Expired), (3, Silent)]), true, 0);
        assert_eq!((l.finding, l.after_hop, l.upto_hop), (Finding::Drops, Some(2), Some(3)));
        // Hop 3 sends no ICMP even for the plain hello: the drop is somewhere up to the server.
        let quiet = tries(&[(1, Expired), (2, Expired), (3, Silent), (4, Answered)]);
        let l = report("x".into(), 1800, quiet, tries(&[(1, Expired), (2, Expired), (3, Silent)]), true, 0);
        assert_eq!((l.finding, l.after_hop, l.upto_hop), (Finding::Unknown, Some(2), Some(4)));
        // A silent hop 3, but hop 4 answers for the plain hello (five hops): the span widens to 4.
        let wide = tries(&[(1, Expired), (2, Expired), (3, Silent), (4, Expired), (5, Answered)]);
        let l = report("x".into(), 1800, wide, tries(&[(1, Expired), (2, Expired), (3, Silent)]), true, 0);
        assert_eq!((l.finding, l.after_hop, l.upto_hop), (Finding::Drops, Some(2), Some(4)));
        assert!(l.note.contains("from hop 3 to hop 4"), "{}", l.note);
        // Answered at the server's distance: nothing on the path.
        let l = report("x".into(), 1800, plain.clone(), tries(&[(1, Expired), (2, Expired), (3, Expired), (4, Answered)]), true, 0);
        assert_eq!(l.finding, Finding::None);
        // Fails only at the server's hop.
        let l = report("x".into(), 1800, plain.clone(), tries(&[(1, Expired), (2, Expired), (3, Expired), (4, Alert)]), true, 0);
        assert_eq!((l.finding, l.after_hop, l.upto_hop), (Finding::AtServer, Some(3), Some(4)));
        // A reset on the first hop: between this machine and hop 1.
        let l = report("x".into(), 1800, plain, tries(&[(1, Reset)]), false, 0);
        assert_eq!((l.after_hop, l.upto_hop, l.after_router), (Some(0), Some(1), None));
        assert!(l.note.contains("between this machine and hop 1"), "{}", l.note);
        // No answer to the plain hello at all.
        let l = report("x".into(), 1800, tries(&[(1, Expired), (2, Silent)]), vec![], false, 0);
        assert_eq!((l.distance, l.finding), (None, Finding::Unknown));
        assert_eq!(serde_json::to_value(Finding::AtServer).unwrap(), "at-server");
    }

    #[test]
    fn a_time_exceeded_is_matched_to_its_segment() {
        let server: std::net::SocketAddr = "10.9.4.2:443".parse().unwrap();
        // Outer IPv4 (from 10.9.2.1), ICMP 11/0, the inner IPv4 header (TCP, to 10.9.4.2), ports.
        let mut p = vec![0x45, 0, 0, 56, 0, 0, 0, 0, 64, 1, 0, 0, 10, 9, 2, 1, 10, 9, 1, 2];
        p.extend([11, 0, 0, 0, 0, 0, 0, 0]);
        p.extend([0x45, 0, 0, 60, 0, 0, 0, 0, 1, 6, 0, 0, 10, 9, 1, 2, 10, 9, 4, 2]);
        p.extend(40000u16.to_be_bytes());
        p.extend(443u16.to_be_bytes());
        p.extend([0, 0, 0, 0]);
        assert_eq!(time_exceeded_from(&p, 40000, &server), Some("10.9.2.1".parse().unwrap()));
        assert_eq!(time_exceeded_from(&p, 40001, &server), None, "another connection's");
        let mut echo = p.clone();
        echo[20] = 0;
        assert_eq!(time_exceeded_from(&echo, 40000, &server), None, "not a time exceeded");
    }

    #[test]
    fn the_traced_hello_is_the_one_that_failed() {
        let sni = Some("example.org".to_string());
        let (label, chunks) = trigger(None, None, &sni, false);
        assert!(label.contains("post-quantum") && chunks.len() == 1);
        let s = crate::middlebox::SizeLimit { largest_ok: Some(1400), smallest_failed: Some(1416), tried: vec![], confirmed: true, pq_hello: 1800, note: String::new() };
        let (label, chunks) = trigger(None, Some(&s), &sni, false);
        assert!(label.contains("1416") && chunks[0].len() == 1416, "{label}");
        let mut m = crate::middlebox::summarize_report(vec![]);
        m.variants.push(crate::middlebox::Variant { id: "split-200".into(), label: String::new(), bytes: 0, ok: false, reply: crate::Reply::Timeout, summary: String::new(), ms: 0 });
        let (label, chunks) = trigger(Some(&m), Some(&s), &sni, false);
        assert!(label.contains("split after 200") && chunks.len() == 2, "{label}");
    }
}
