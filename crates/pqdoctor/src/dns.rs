//! A minimal DNS client for one question: a domain's MX records (RFC 1035 wire format).
//!
//! One query over UDP (3 s, 2 tries), again over TCP when the answer comes back truncated. Names
//! in answers may be compressed (pointers). Answers are sorted by preference, then name. No MX
//! records means the domain itself takes mail ("implicit MX", RFC 5321 §5.1).
//!
//! The resolver: `--resolver` if given; else the first `nameserver` in /etc/resolv.conf (Unix), or
//! the first DNS server `ipconfig /all` lists (Windows, read once a run); else 1.1.1.1, and the
//! output says so. Not in WebAssembly (the Worker uses DNS over HTTPS).

use serde::Serialize;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub const TIMEOUT: Duration = Duration::from_secs(3);
pub const TRIES: usize = 2;
pub const TYPE_MX: u16 = 15;
pub const FALLBACK_RESOLVER: IpAddr = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
/// Response codes.
pub const NOERROR: u8 = 0;
pub const NXDOMAIN: u8 = 3;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Mx {
    pub preference: u16,
    pub host: String,
}

/// What a response said, before any policy (implicit MX, NXDOMAIN as an error).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub id: u16,
    pub truncated: bool,
    pub rcode: u8,
    /// MX records in the answer section, sorted by preference then name.
    pub mx: Vec<Mx>,
}

/// The query: header (RD set), one question, class IN.
pub fn encode_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err(format!("{name:?} isn't a domain name"));
    }
    let mut q = Vec::with_capacity(18 + name.len());
    q.extend(id.to_be_bytes());
    q.extend([0x01, 0x00]); // recursion desired
    q.extend([0, 1, 0, 0, 0, 0, 0, 0]); // 1 question
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("{name:?} isn't a domain name"));
        }
        q.push(label.len() as u8);
        q.extend(label.to_ascii_lowercase().as_bytes());
    }
    q.push(0);
    q.extend(qtype.to_be_bytes());
    q.extend([0, 1]);
    Ok(q)
}

/// A (possibly compressed) name at `pos` → (name, position after it in the original stream).
pub fn read_name(msg: &[u8], mut pos: usize) -> Result<(String, usize), String> {
    let mut name = String::new();
    let mut after = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos).ok_or("name runs past the message")? as usize;
        match len & 0xc0 {
            0xc0 => {
                let lo = *msg.get(pos + 1).ok_or("pointer runs past the message")? as usize;
                after.get_or_insert(pos + 2);
                jumps += 1;
                if jumps > 64 {
                    return Err("name compression loops".into());
                }
                pos = ((len & 0x3f) << 8) | lo;
            }
            0 if len == 0 => return Ok((name, after.unwrap_or(pos + 1))),
            0 => {
                let label = msg.get(pos + 1..pos + 1 + len).ok_or("label runs past the message")?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label).to_ascii_lowercase());
                if name.len() > 255 {
                    return Err("name too long".into());
                }
                pos += 1 + len;
            }
            _ => return Err("bad label type".into()),
        }
    }
}

fn u16_at(msg: &[u8], p: usize) -> Result<u16, String> {
    msg.get(p..p + 2).map(|b| u16::from_be_bytes([b[0], b[1]])).ok_or_else(|| "message too short".into())
}

/// Sorted by preference, then name; a name listed twice keeps its lowest preference.
pub fn sort_mx(mx: &mut Vec<Mx>) {
    mx.sort_by(|a, b| a.preference.cmp(&b.preference).then_with(|| a.host.cmp(&b.host)));
    let mut seen = std::collections::HashSet::new();
    mx.retain(|m| seen.insert(m.host.clone()));
}

/// A response to an MX query.
pub fn decode_mx(msg: &[u8]) -> Result<Response, String> {
    if msg.len() < 12 {
        return Err("DNS response too short".into());
    }
    let id = u16_at(msg, 0)?;
    let flags = u16_at(msg, 2)?;
    if flags & 0x8000 == 0 {
        return Err("not a DNS response".into());
    }
    let (qd, an) = (u16_at(msg, 4)?, u16_at(msg, 6)?);
    let truncated = flags & 0x0200 != 0;
    let rcode = (flags & 0x000f) as u8;
    let mut p = 12;
    for _ in 0..qd {
        p = read_name(msg, p)?.1 + 4;
    }
    let mut mx = Vec::new();
    for _ in 0..an {
        // A truncated UDP answer may stop mid-record: keep what was whole.
        let Ok((_, q)) = read_name(msg, p) else { break };
        let (Ok(typ), Ok(rdlen)) = (u16_at(msg, q), u16_at(msg, q + 8)) else { break };
        let rdata = q + 10;
        if rdata + rdlen as usize > msg.len() {
            break;
        }
        if typ == TYPE_MX && rdlen >= 3 {
            let preference = u16_at(msg, rdata)?;
            let (host, _) = read_name(msg, rdata + 2)?;
            mx.push(Mx { preference, host });
        }
        p = rdata + rdlen as usize;
    }
    sort_mx(&mut mx);
    Ok(Response { id, truncated, rcode, mx })
}

fn query_id() -> u16 {
    let n = crate::noise(2);
    u16::from_be_bytes([n[0], n[1]])
}

fn udp_once(q: &[u8], id: u16, server: SocketAddr) -> Result<Response, String> {
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let s = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    s.connect(server).map_err(|e| e.to_string())?;
    s.send(q).map_err(|e| e.to_string())?;
    let deadline = Instant::now() + TIMEOUT;
    let mut buf = [0u8; 4096];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out".into());
        }
        let _ = s.set_read_timeout(Some(left));
        let n = s.recv(&mut buf).map_err(|e| if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) { "timed out".to_string() } else { e.to_string() })?;
        // Someone else's packet (or garbage): keep waiting for ours.
        if let Ok(r) = decode_mx(&buf[..n]) {
            if r.id == id {
                return Ok(r);
            }
        }
    }
}

fn tcp_once(q: &[u8], id: u16, server: SocketAddr) -> Result<Response, String> {
    let mut s = TcpStream::connect_timeout(&server, TIMEOUT).map_err(|e| e.to_string())?;
    let _ = s.set_read_timeout(Some(TIMEOUT));
    let _ = s.set_write_timeout(Some(TIMEOUT));
    let mut msg = (q.len() as u16).to_be_bytes().to_vec();
    msg.extend(q);
    s.write_all(&msg).map_err(|e| e.to_string())?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).map_err(|e| e.to_string())?;
    let mut body = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut body).map_err(|e| e.to_string())?;
    let r = decode_mx(&body)?;
    if r.id != id {
        return Err("the TCP answer was for another query".into());
    }
    Ok(r)
}

/// One MX question to `server`: UDP (2 tries), then TCP if the answer was truncated.
pub fn query_mx(domain: &str, server: SocketAddr) -> Result<Response, String> {
    let id = query_id();
    let q = encode_query(id, domain, TYPE_MX)?;
    let mut last = String::new();
    for _ in 0..TRIES {
        match udp_once(&q, id, server) {
            Ok(r) if r.truncated => return tcp_once(&q, id, server).map_err(|e| format!("DNS over TCP to {server}: {e}")),
            Ok(r) => return Ok(r),
            Err(e) => last = e,
        }
    }
    Err(format!("no DNS answer from {server} ({last})"))
}

/// A domain's mail servers, as `pqdoctor mail` reports them.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MxLookup {
    /// The resolver asked, and where it came from (e.g. "192.168.1.1 (ipconfig /all)").
    pub resolver: String,
    /// No MX records: the domain itself is the mail server (RFC 5321 §5.1).
    pub implicit: bool,
    pub mx: Vec<Mx>,
}

/// `query_mx` with the policy: NXDOMAIN and errors are errors, no MX is the implicit MX, a null MX
/// (RFC 7505) says the domain takes no mail.
pub fn lookup_mx(domain: &str, server: SocketAddr, source: &str) -> Result<MxLookup, String> {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let r = query_mx(&domain, server)?;
    match r.rcode {
        NOERROR => {}
        NXDOMAIN => return Err(format!("{domain} doesn't exist (NXDOMAIN from {server})")),
        c => return Err(format!("the resolver {server} answered with error code {c} for {domain}")),
    }
    if r.mx.len() == 1 && r.mx[0].host.is_empty() {
        return Err(format!("{domain} has a null MX (RFC 7505): it accepts no mail"));
    }
    let mx: Vec<Mx> = r.mx.into_iter().filter(|m| !m.host.is_empty()).collect();
    let resolver = format!("{server} ({source})");
    if mx.is_empty() {
        return Ok(MxLookup { resolver, implicit: true, mx: vec![Mx { preference: 0, host: domain }] });
    }
    Ok(MxLookup { resolver, implicit: false, mx })
}

fn ip_of(s: &str) -> Option<IpAddr> {
    // fe80::1%eth0 / %12: a link-local scope can't be used without its interface; skip those.
    if s.contains('%') {
        return None;
    }
    s.trim().parse().ok()
}

/// The first usable `nameserver` line.
pub fn parse_resolv_conf(text: &str) -> Option<IpAddr> {
    text.lines().filter_map(|l| {
        let l = l.split(['#', ';']).next()?.trim();
        let mut w = l.split_whitespace();
        (w.next()? == "nameserver").then(|| w.next().and_then(ip_of)).flatten()
    }).next()
}

/// The first DNS server `ipconfig /all` lists (IPv4 preferred). The key is matched loosely
/// ("DNS Servers", "DNS-Server", …) and continuation lines (more servers) are read too.
pub fn parse_ipconfig(text: &str) -> Option<IpAddr> {
    let mut found = Vec::new();
    let mut in_dns = false;
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(" : ") {
            let key = key.trim_end_matches([' ', '.']);
            in_dns = key.to_ascii_uppercase().contains("DNS") && !key.to_ascii_uppercase().contains("SUFFIX");
            if in_dns {
                found.extend(ip_of(value));
            }
        } else if in_dns && line.starts_with(' ') && !line.trim().is_empty() {
            match ip_of(line.trim()) {
                Some(ip) => found.push(ip),
                None => in_dns = false,
            }
        } else {
            in_dns = false;
        }
    }
    // fec0:0:0:ffff::1..3 are Windows' placeholder site-local resolvers: never real.
    found.retain(|ip| !matches!(ip, IpAddr::V6(v6) if v6.segments()[0] == 0xfec0));
    found.iter().find(|ip| ip.is_ipv4()).or(found.first()).copied()
}

/// This machine's resolver and where it came from; 1.1.1.1 when none could be read.
pub fn system_resolver() -> (IpAddr, String) {
    static CACHE: std::sync::OnceLock<(IpAddr, String)> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            #[cfg(windows)]
            if let Ok(out) = std::process::Command::new("ipconfig").arg("/all").output() {
                if let Some(ip) = parse_ipconfig(&String::from_utf8_lossy(&out.stdout)) {
                    return (ip, "ipconfig /all".into());
                }
            }
            #[cfg(unix)]
            if let Some(ip) = std::fs::read_to_string("/etc/resolv.conf").ok().as_deref().and_then(parse_resolv_conf) {
                return (ip, "/etc/resolv.conf".into());
            }
            (FALLBACK_RESOLVER, "no system resolver found, so Cloudflare's 1.1.1.1".into())
        })
        .clone()
}

/// `--resolver`: an IP, or IP:port / [v6]:port (port 53 when left out).
pub fn parse_resolver(s: &str) -> Option<SocketAddr> {
    let s = s.trim();
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Some(a);
    }
    s.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>().ok().map(|ip| SocketAddr::new(ip, 53))
}

/// The resolver to ask: the given one, else the system's (port 53).
pub fn resolver_for(given: Option<SocketAddr>) -> (SocketAddr, String) {
    match given {
        Some(a) => (a, "--resolver".into()),
        None => {
            let (ip, src) = system_resolver();
            (SocketAddr::new(ip, 53), src)
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::TcpListener;

    /// A response: the question echoed, then MX answers, the first name written out and each later
    /// answer's owner and exchange compressed with pointers into it.
    pub(crate) fn response(id: u16, rcode: u8, truncated: bool, domain: &str, mx: &[(u16, &str)]) -> Vec<u8> {
        let q = encode_query(id, domain, TYPE_MX).unwrap();
        let mut m = q[..2].to_vec();
        let flags: u16 = 0x8180 | if truncated { 0x0200 } else { 0 } | rcode as u16;
        m.extend(flags.to_be_bytes());
        m.extend([0, 1]);
        m.extend((mx.len() as u16).to_be_bytes());
        m.extend([0, 0, 0, 0]);
        m.extend(&q[12..]); // the question; its name starts at 12
        for (pref, host) in mx {
            m.extend([0xc0, 12]); // owner: pointer to the question's name
            m.extend(TYPE_MX.to_be_bytes());
            m.extend([0, 1, 0, 0, 0x0e, 0x10]);
            // exchange: its first label, then a pointer to the domain when it ends with it
            let mut rd = pref.to_be_bytes().to_vec();
            match host.strip_suffix(&format!(".{domain}")) {
                Some(sub) => {
                    for l in sub.split('.') {
                        rd.push(l.len() as u8);
                        rd.extend(l.as_bytes());
                    }
                    rd.extend([0xc0, 12]);
                }
                None if host.is_empty() => rd.push(0),
                None => {
                    for l in host.split('.') {
                        rd.push(l.len() as u8);
                        rd.extend(l.as_bytes());
                    }
                    rd.push(0);
                }
            }
            m.extend((rd.len() as u16).to_be_bytes());
            m.extend(rd);
        }
        m
    }

    #[test]
    fn encodes_a_query() {
        let q = encode_query(0xabcd, "Example.COM.", TYPE_MX).unwrap();
        assert_eq!(&q[..12], &[0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&q[12..], b"\x07example\x03com\x00\x00\x0f\x00\x01");
        assert!(encode_query(1, "a..b", TYPE_MX).is_err());
        assert!(encode_query(1, &format!("{}.com", "x".repeat(64)), TYPE_MX).is_err());
        assert!(encode_query(1, "", TYPE_MX).is_err());
    }

    #[test]
    fn decodes_compressed_answers_sorted() {
        let m = response(7, 0, false, "example.com", &[(20, "mx2.example.com"), (10, "mx1.example.com"), (10, "alt.mail.example.net"), (30, "mx1.example.com")]);
        let r = decode_mx(&m).unwrap();
        assert_eq!((r.id, r.truncated, r.rcode), (7, false, 0));
        let got: Vec<(u16, &str)> = r.mx.iter().map(|x| (x.preference, x.host.as_str())).collect();
        assert_eq!(got, vec![(10, "alt.mail.example.net"), (10, "mx1.example.com"), (20, "mx2.example.com")], "by preference, then name; duplicates keep the lowest");
        // A pointer to a pointer works; a pointer loop is an error, not a hang.
        let mut chain = vec![0u8; 12];
        chain.extend(b"\x03com\x00"); // 12
        chain.extend(b"\x04mail\xc0\x0c"); // 17
        chain.extend(b"\x02mx\xc0\x11"); // 24
        assert_eq!(read_name(&chain, 24).unwrap(), ("mx.mail.com".to_string(), 29));
        let looped = [0u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 12];
        assert!(read_name(&looped, 12).is_err());
        assert!(read_name(&[3, b'a'], 0).is_err(), "runs past the end");
        assert!(decode_mx(&m[..5]).is_err());
        let mut query = encode_query(1, "a.b", TYPE_MX).unwrap();
        query[2] = 1;
        assert!(decode_mx(&query).is_err(), "QR not set: a query, not a response");
    }

    #[test]
    fn truncation_nxdomain_and_no_answers() {
        let t = decode_mx(&response(1, 0, true, "big.example", &[])).unwrap();
        assert!(t.truncated && t.mx.is_empty());
        // A truncated answer cut mid-record keeps the whole records only.
        let full = response(2, 0, true, "big.example", &[(10, "a.big.example"), (20, "b.big.example")]);
        let cut = decode_mx(&full[..full.len() - 3]).unwrap();
        assert_eq!(cut.mx, vec![Mx { preference: 10, host: "a.big.example".into() }]);
        assert_eq!(decode_mx(&response(3, NXDOMAIN, false, "nope.example", &[])).unwrap().rcode, NXDOMAIN);
    }

    /// A fake resolver on 127.0.0.1, UDP and TCP on the same port. `udp_truncates`: UDP answers say
    /// TC and carry nothing; TCP has the full answer. Each domain's answer comes from `answers`.
    /// A zone: name → (rcode, MX records).
    pub(crate) type Zone = fn(&str) -> (u8, Vec<(u16, &'static str)>);

    pub(crate) fn fake_resolver(udp_truncates: bool, answers: Zone) -> SocketAddr {
        // A free UDP port is often taken for TCP (Windows reserves whole ranges for Hyper-V, and
        // parallel tests hold ports): try many.
        for _ in 0..500 {
            let Ok(udp) = UdpSocket::bind("127.0.0.1:0") else { continue };
            let addr = udp.local_addr().unwrap();
            let Ok(tcp) = TcpListener::bind(addr) else { continue };
            let reply = move |q: &[u8], truncate: bool| -> Vec<u8> {
                let id = u16::from_be_bytes([q[0], q[1]]);
                let (name, _) = read_name(q, 12).unwrap();
                let (rcode, mx) = answers(&name);
                if truncate {
                    response(id, rcode, true, &name, &[])
                } else {
                    response(id, rcode, false, &name, &mx)
                }
            };
            std::thread::spawn(move || {
                let mut buf = [0u8; 512];
                while let Ok((n, from)) = udp.recv_from(&mut buf) {
                    let _ = udp.send_to(&reply(&buf[..n], udp_truncates), from);
                }
            });
            std::thread::spawn(move || {
                for s in tcp.incoming().flatten() {
                    let mut s = s;
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).is_err() {
                        continue;
                    }
                    let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                    if s.read_exact(&mut q).is_err() {
                        continue;
                    }
                    let r = reply(&q, false);
                    let mut out = (r.len() as u16).to_be_bytes().to_vec();
                    out.extend(r);
                    let _ = s.write_all(&out);
                }
            });
            return addr;
        }
        panic!("couldn't bind UDP and TCP on one loopback port");
    }

    fn zone(name: &str) -> (u8, Vec<(u16, &'static str)>) {
        match name {
            "example.test" => (0, vec![(20, "mx2.example.test"), (10, "mx1.example.test")]),
            "bare.test" => (0, vec![]),
            "nullmx.test" => (0, vec![(0, "")]),
            _ => (NXDOMAIN, vec![]),
        }
    }

    #[test]
    fn mx_query_against_a_fake_resolver_udp_and_tcp() {
        for truncates in [false, true] {
            let server = fake_resolver(truncates, zone);
            let l = lookup_mx("Example.test.", server, "--resolver").unwrap();
            assert!(!l.implicit);
            assert_eq!(l.mx.iter().map(|m| m.host.as_str()).collect::<Vec<_>>(), vec!["mx1.example.test", "mx2.example.test"], "truncated={truncates}");
            assert_eq!(l.resolver, format!("{server} (--resolver)"));
            // No MX: the domain itself.
            let l = lookup_mx("bare.test", server, "x").unwrap();
            assert!(l.implicit);
            assert_eq!(l.mx, vec![Mx { preference: 0, host: "bare.test".into() }]);
            assert!(lookup_mx("gone.test", server, "x").unwrap_err().contains("NXDOMAIN"));
            assert!(lookup_mx("nullmx.test", server, "x").unwrap_err().contains("null MX"));
        }
        // Nobody listening: two tries, then a clear error (not a hang).
        let dead = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = dead.local_addr().unwrap();
        drop(dead);
        let t = Instant::now();
        assert!(query_mx("example.test", addr).is_err());
        assert!(t.elapsed() < Duration::from_secs(8));
    }

    #[test]
    fn reads_resolv_conf() {
        let text = "# generated\nsearch lan\n; old\nnameserver fe80::1%eth0\nnameserver 10.0.0.53  # local\nnameserver 8.8.8.8\n";
        assert_eq!(parse_resolv_conf(text), Some("10.0.0.53".parse().unwrap()));
        assert_eq!(parse_resolv_conf("nameserver ::1\n"), Some("::1".parse().unwrap()));
        assert_eq!(parse_resolv_conf("search x\n"), None);
    }

    #[test]
    fn reads_ipconfig_all() {
        let text = "Windows IP Configuration\r\n\r\n   Host Name . . . . . . . . . . . . : pc\r\n\r\nEthernet adapter Ethernet:\r\n\r\n   Media State . . . . . . . . . . . : Media disconnected\r\n   Connection-specific DNS Suffix  . : home\r\n\r\nWireless LAN adapter Wi-Fi:\r\n\r\n   Connection-specific DNS Suffix  . : lan\r\n   IPv4 Address. . . . . . . . . . . : 192.168.1.20(Preferred)\r\n   DNS Servers . . . . . . . . . . . : fe80::1%12\r\n                                       2001:db8::53\r\n                                       192.168.1.1\r\n   NetBIOS over Tcpip. . . . . . . . : Enabled\r\n";
        assert_eq!(parse_ipconfig(text), Some("192.168.1.1".parse().unwrap()), "IPv4 first, continuation lines read, link-local skipped");
        let v6 = "   DNS Servers . . . . . . . . . . . : fec0:0:0:ffff::1%1\r\n                                       2001:db8::53\r\n";
        assert_eq!(parse_ipconfig(v6), Some("2001:db8::53".parse().unwrap()), "Windows' fec0 placeholders aren't resolvers");
        let de = "   DNS-Server  . . . . . . . . . . . : 10.1.1.1\r\n";
        assert_eq!(parse_ipconfig(de), Some("10.1.1.1".parse().unwrap()));
        assert_eq!(parse_ipconfig("   Connection-specific DNS Suffix  . : 1.2.3.4\r\n"), None, "a suffix is never a server");
        assert_eq!(parse_ipconfig(""), None);
    }

    #[test]
    fn resolver_flag_forms() {
        assert_eq!(parse_resolver("9.9.9.9"), Some("9.9.9.9:53".parse().unwrap()));
        assert_eq!(parse_resolver("127.0.0.1:5353"), Some("127.0.0.1:5353".parse().unwrap()));
        assert_eq!(parse_resolver("2606:4700:4700::1111"), Some("[2606:4700:4700::1111]:53".parse().unwrap()));
        assert_eq!(parse_resolver("[::1]:5300"), Some("[::1]:5300".parse().unwrap()));
        assert_eq!(parse_resolver("dns.google"), None);
        assert_eq!(resolver_for(Some("9.9.9.9:53".parse().unwrap())).1, "--resolver");
    }
}
