//! TCP connections, directly or through a proxy: HTTP CONNECT (RFC 9110 §9.3.6), SOCKS5
//! (RFC 1928, with RFC 1929 username/password) and socks5h (the proxy resolves the name).
//!
//! Every TCP connection the checks make goes through `connect`: the key-exchange probes, the
//! certificate probe, STARTTLS, SSH and the HTTP `Server` header. QUIC and DTLS are UDP and can't
//! use these proxies; they say so instead of going direct.

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyKind {
    /// `http://host:port`: CONNECT. The proxy resolves the name (as curl does).
    Http,
    /// `socks5://`: names are resolved here, the proxy gets an address.
    Socks5,
    /// `socks5h://`: the proxy resolves names; nothing is looked up locally.
    Socks5h,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    /// user, password (from `scheme://user:pass@host:port`).
    pub auth: Option<(String, String)>,
}

impl std::fmt::Debug for Proxy {
    // Never print the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.display())
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Some(v) = s.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Proxy {
    /// `http://[user:pass@]host[:port]`, `socks5://…`, `socks5h://…`. Default ports: 8080 for
    /// HTTP, 1080 for SOCKS.
    pub fn parse(s: &str) -> Result<Proxy, String> {
        let s = s.trim();
        let (scheme, rest) = s.split_once("://").ok_or("a proxy is http://host:port, socks5://host:port or socks5h://host:port")?;
        let kind = match scheme.to_ascii_lowercase().as_str() {
            "http" => ProxyKind::Http,
            "socks5" => ProxyKind::Socks5,
            "socks5h" => ProxyKind::Socks5h,
            "https" => return Err("https:// proxies (TLS to the proxy) aren't supported; use http://, socks5:// or socks5h://".into()),
            other => return Err(format!("unknown proxy scheme {other:?} (http, socks5, socks5h)")),
        };
        let rest = rest.trim_end_matches('/');
        let (auth, hostport) = match rest.rsplit_once('@') {
            Some((a, h)) => {
                let (u, p) = a.split_once(':').unwrap_or((a, ""));
                (Some((percent_decode(u), percent_decode(p))), h)
            }
            None => (None, rest),
        };
        let default_port = if kind == ProxyKind::Http { 8080 } else { 1080 };
        let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
            let (h, after) = r.split_once(']').ok_or("bad IPv6 proxy address")?;
            (h.to_string(), match after.strip_prefix(':') { Some(p) => p.parse().map_err(|_| "bad proxy port")?, None => default_port })
        } else {
            match hostport.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().map_err(|_| "bad proxy port")?),
                None => (hostport.to_string(), default_port),
            }
        };
        if host.is_empty() || port == 0 || !crate::valid_host(&host) {
            return Err(format!("{s:?} isn't a proxy address"));
        }
        if auth.as_ref().is_some_and(|(u, p)| u.len() > 255 || p.len() > 255 || u.contains(['\r', '\n']) || p.contains(['\r', '\n'])) {
            return Err("proxy user name and password must be at most 255 bytes, with no line breaks".into());
        }
        Ok(Proxy { kind, host, port, auth })
    }

    /// The proxy looks names up itself (http, socks5h).
    pub fn remote_dns(&self) -> bool {
        matches!(self.kind, ProxyKind::Http | ProxyKind::Socks5h)
    }

    /// `socks5h://proxy:1080`, without the credentials.
    pub fn display(&self) -> String {
        let scheme = match self.kind {
            ProxyKind::Http => "http",
            ProxyKind::Socks5 => "socks5",
            ProxyKind::Socks5h => "socks5h",
        };
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        format!("{scheme}://{}{host}:{}", if self.auth.is_some() { "***@" } else { "" }, self.port)
    }
}

/// Where a connection goes: the address, the name it was resolved from (sent to a proxy that
/// resolves), and the proxy, if any.
#[derive(Debug, Clone)]
pub struct Endpoint {
    pub addr: SocketAddr,
    pub host: String,
    pub proxy: Option<Proxy>,
}

impl Endpoint {
    pub fn direct(addr: SocketAddr) -> Endpoint {
        Endpoint { addr, host: addr.ip().to_string(), proxy: None }
    }
    pub fn new(host: &str, addr: SocketAddr, proxy: Option<Proxy>) -> Endpoint {
        Endpoint { addr, host: host.trim_start_matches('[').trim_end_matches(']').to_string(), proxy }
    }
    /// This endpoint on another port (the HTTP header on 80, a STARTTLS port).
    pub fn with_port(&self, port: u16) -> Endpoint {
        Endpoint { addr: SocketAddr::new(self.addr.ip(), port), host: self.host.clone(), proxy: self.proxy.clone() }
    }
    /// What the proxy is asked to connect to: the name when it resolves names, else the address.
    fn target(&self) -> Target {
        match &self.proxy {
            Some(p) if p.remote_dns() && self.host.parse::<IpAddr>().is_err() => Target::Name(self.host.clone(), self.addr.port()),
            _ => Target::Addr(self.addr),
        }
    }
}

enum Target {
    Addr(SocketAddr),
    Name(String, u16),
}

impl Target {
    fn http(&self) -> String {
        match self {
            Target::Addr(SocketAddr::V6(a)) => format!("[{}]:{}", a.ip(), a.port()),
            Target::Addr(a) => a.to_string(),
            Target::Name(h, p) => format!("{h}:{p}"),
        }
    }
}

/// Connects to `ep` (through its proxy, if it has one) within `timeout`.
pub fn connect(ep: &Endpoint, timeout: Duration) -> Result<TcpStream, String> {
    let Some(proxy) = &ep.proxy else {
        return TcpStream::connect_timeout(&ep.addr, timeout).map_err(|e| e.to_string());
    };
    let deadline = Instant::now() + timeout * 2;
    let paddr = (proxy.host.as_str(), proxy.port).to_socket_addrs().map_err(|e| format!("proxy {}: can't resolve: {e}", proxy.display()))?.next().ok_or_else(|| format!("proxy {} has no address", proxy.display()))?;
    let mut s = TcpStream::connect_timeout(&paddr, timeout).map_err(|e| format!("proxy {}: {e}", proxy.display()))?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    let r = match proxy.kind {
        ProxyKind::Http => http_connect(&mut s, proxy, &ep.target(), deadline),
        ProxyKind::Socks5 | ProxyKind::Socks5h => socks5_connect(&mut s, proxy, &ep.target()),
    };
    r.map_err(|e| format!("proxy {}: {e}", proxy.display()))?;
    let _ = s.set_read_timeout(None);
    let _ = s.set_write_timeout(None);
    Ok(s)
}

pub fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn http_connect(s: &mut TcpStream, p: &Proxy, t: &Target, deadline: Instant) -> Result<(), String> {
    let target = t.http();
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {}\r\n", crate::DEFAULT_USER_AGENT);
    if let Some((u, pw)) = &p.auth {
        req += &format!("Proxy-Authorization: Basic {}\r\n", base64(format!("{u}:{pw}").as_bytes()));
    }
    req += "\r\n";
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    // Byte by byte up to the blank line: the tunnel's first bytes must stay in the socket.
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if Instant::now() > deadline {
            return Err("timed out waiting for CONNECT".into());
        }
        match s.read(&mut b) {
            Ok(0) => return Err("closed the connection during CONNECT".into()),
            Ok(_) => head.push(b[0]),
            Err(e) => return Err(e.to_string()),
        }
        if head.len() > 16 * 1024 {
            return Err("CONNECT reply headers too long".into());
        }
    }
    let text = String::from_utf8_lossy(&head);
    let status = text.lines().next().unwrap_or("");
    let code = status.split_whitespace().nth(1).unwrap_or("");
    if code.starts_with('2') {
        Ok(())
    } else {
        Err(format!("CONNECT {target} refused: {status}"))
    }
}

fn read_exact(s: &mut TcpStream, n: usize) -> Result<Vec<u8>, String> {
    let mut v = vec![0u8; n];
    s.read_exact(&mut v).map_err(|e| e.to_string())?;
    Ok(v)
}

fn socks5_reply(code: u8) -> &'static str {
    match code {
        1 => "general failure",
        2 => "connection not allowed by ruleset",
        3 => "network unreachable",
        4 => "host unreachable",
        5 => "connection refused",
        6 => "TTL expired",
        7 => "command not supported",
        8 => "address type not supported",
        _ => "error",
    }
}

fn socks5_connect(s: &mut TcpStream, p: &Proxy, t: &Target) -> Result<(), String> {
    let methods: &[u8] = if p.auth.is_some() { &[0x00, 0x02] } else { &[0x00] };
    let mut hello = vec![5, methods.len() as u8];
    hello.extend(methods);
    s.write_all(&hello).map_err(|e| e.to_string())?;
    let m = read_exact(s, 2)?;
    if m[0] != 5 {
        return Err("not a SOCKS5 proxy".into());
    }
    match (m[1], &p.auth) {
        (0x00, _) => {}
        (0x02, Some((u, pw))) => {
            let mut a = vec![1, u.len() as u8];
            a.extend(u.as_bytes());
            a.push(pw.len() as u8);
            a.extend(pw.as_bytes());
            s.write_all(&a).map_err(|e| e.to_string())?;
            let r = read_exact(s, 2)?;
            if r[1] != 0 {
                return Err("SOCKS5 user name / password rejected".into());
            }
        }
        (0xff, _) | (0x02, None) => return Err("the SOCKS5 proxy wants authentication (socks5://user:pass@host:port)".into()),
        (x, _) => return Err(format!("the SOCKS5 proxy chose an unsupported method {x}")),
    }
    let mut req = vec![5, 1, 0];
    let port = match t {
        Target::Addr(SocketAddr::V4(a)) => {
            req.push(1);
            req.extend(a.ip().octets());
            a.port()
        }
        Target::Addr(SocketAddr::V6(a)) => {
            req.push(4);
            req.extend(a.ip().octets());
            a.port()
        }
        Target::Name(h, port) => {
            if h.len() > 255 {
                return Err("name too long for SOCKS5".into());
            }
            req.push(3);
            req.push(h.len() as u8);
            req.extend(h.as_bytes());
            *port
        }
    };
    req.extend(port.to_be_bytes());
    s.write_all(&req).map_err(|e| e.to_string())?;
    let r = read_exact(s, 4)?;
    if r[1] != 0 {
        return Err(format!("SOCKS5 CONNECT failed: {}", socks5_reply(r[1])));
    }
    let skip = match r[3] {
        1 => 4,
        4 => 16,
        3 => read_exact(s, 1)?[0] as usize,
        _ => return Err("bad SOCKS5 reply".into()),
    };
    read_exact(s, skip + 2)?;
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_proxy_urls() {
        let p = Proxy::parse("socks5h://alice:s%40cret@proxy.example:1081").unwrap();
        assert_eq!((p.kind, p.host.as_str(), p.port), (ProxyKind::Socks5h, "proxy.example", 1081));
        assert_eq!(p.auth, Some(("alice".into(), "s@cret".into())));
        assert_eq!(p.display(), "socks5h://***@proxy.example:1081", "no password in output");
        assert!(!format!("{p:?}").contains("cret"));
        assert_eq!(Proxy::parse("http://127.0.0.1").unwrap().port, 8080);
        assert_eq!(Proxy::parse("socks5://[::1]:9050").unwrap().host, "::1");
        assert!(Proxy::parse("https://p:1").is_err());
        assert!(Proxy::parse("ftp://p:1").is_err());
        assert!(Proxy::parse("p:1").is_err());
        assert!(Proxy::parse("http://p:0").is_err());
        assert!(Proxy::parse("http://bad host:1").is_err());
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64(b"ab"), "YWI=");
    }

    /// A tiny SOCKS5 (no auth / user+pass) and HTTP CONNECT proxy that records the target asked for
    /// and then pipes to an echo server.
    pub(crate) fn fake_proxy(kind: ProxyKind, need_auth: bool) -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    let mut c = c;
                    let target = match kind {
                        ProxyKind::Http => {
                            let mut head = Vec::new();
                            let mut b = [0u8; 1];
                            while !head.ends_with(b"\r\n\r\n") {
                                if c.read(&mut b).unwrap_or(0) == 0 {
                                    return;
                                }
                                head.push(b[0]);
                            }
                            let t = String::from_utf8_lossy(&head);
                            let auth_ok = !need_auth || t.contains("Proxy-Authorization: Basic dXNlcjpwYXNz");
                            if !auth_ok {
                                let _ = c.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
                                return;
                            }
                            let _ = c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                            t.split_whitespace().nth(1).unwrap_or("").to_string()
                        }
                        _ => {
                            let mut h = [0u8; 2];
                            c.read_exact(&mut h).unwrap();
                            let mut m = vec![0u8; h[1] as usize];
                            c.read_exact(&mut m).unwrap();
                            if need_auth {
                                let _ = c.write_all(&[5, 2]);
                                let mut v = [0u8; 2];
                                c.read_exact(&mut v).unwrap();
                                let mut u = vec![0u8; v[1] as usize];
                                c.read_exact(&mut u).unwrap();
                                let mut pl = [0u8; 1];
                                c.read_exact(&mut pl).unwrap();
                                let mut pw = vec![0u8; pl[0] as usize];
                                c.read_exact(&mut pw).unwrap();
                                let ok = u == b"user" && pw == b"pass";
                                let _ = c.write_all(&[1, if ok { 0 } else { 1 }]);
                                if !ok {
                                    return;
                                }
                            } else {
                                let _ = c.write_all(&[5, 0]);
                            }
                            let mut r = [0u8; 4];
                            c.read_exact(&mut r).unwrap();
                            let t = match r[3] {
                                1 => {
                                    let mut a = [0u8; 6];
                                    c.read_exact(&mut a).unwrap();
                                    format!("{}.{}.{}.{}:{}", a[0], a[1], a[2], a[3], u16::from_be_bytes([a[4], a[5]]))
                                }
                                3 => {
                                    let mut l = [0u8; 1];
                                    c.read_exact(&mut l).unwrap();
                                    let mut n = vec![0u8; l[0] as usize + 2];
                                    c.read_exact(&mut n).unwrap();
                                    let p = u16::from_be_bytes([n[n.len() - 2], n[n.len() - 1]]);
                                    format!("{}:{p}", String::from_utf8_lossy(&n[..n.len() - 2]))
                                }
                                _ => return,
                            };
                            let _ = c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                            t
                        }
                    };
                    let _ = tx.send(target.clone());
                    // Connect to the real target (resolving "localhost" names) and pipe both ways.
                    let real = target.replace("localhost", "127.0.0.1");
                    let Ok(up) = TcpStream::connect(&real) else { return };
                    let (mut a, mut b) = (c.try_clone().unwrap(), up.try_clone().unwrap());
                    let (mut c2, mut up2) = (c, up);
                    std::thread::spawn(move || {
                        let _ = std::io::copy(&mut a, &mut up2);
                    });
                    let _ = std::io::copy(&mut b, &mut c2);
                });
            }
        });
        (addr, rx)
    }

    fn echo() -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut b = [0u8; 64];
                    if let Ok(n) = s.read(&mut b) {
                        let _ = s.write_all(&b[..n]);
                    }
                });
            }
        });
        a
    }

    #[test]
    fn connects_through_each_proxy_kind() {
        let target = echo();
        for (kind, scheme, auth) in [(ProxyKind::Http, "http", false), (ProxyKind::Http, "http", true), (ProxyKind::Socks5, "socks5", false), (ProxyKind::Socks5h, "socks5h", true)] {
            let (pa, rx) = fake_proxy(kind, auth);
            let creds = if auth { "user:pass@" } else { "" };
            let proxy = Proxy::parse(&format!("{scheme}://{creds}{pa}")).unwrap();
            let ep = Endpoint::new("localhost", target, Some(proxy));
            let mut s = connect(&ep, Duration::from_secs(5)).unwrap_or_else(|e| panic!("{scheme}: {e}"));
            s.write_all(b"ping").unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).unwrap();
            assert_eq!(&b, b"ping", "{scheme}");
            let asked = rx.recv_timeout(Duration::from_secs(5)).unwrap();
            // http and socks5h hand the proxy the name; socks5 resolves here.
            let want = if kind == ProxyKind::Socks5 { format!("127.0.0.1:{}", target.port()) } else { format!("localhost:{}", target.port()) };
            assert_eq!(asked, want, "{scheme}");
        }
        // Wrong credentials are a clear error.
        let (pa, _rx) = fake_proxy(ProxyKind::Socks5, true);
        let e = connect(&Endpoint::new("localhost", target, Some(Proxy::parse(&format!("socks5://user:nope@{pa}")).unwrap())), Duration::from_secs(5)).unwrap_err();
        assert!(e.contains("rejected"), "{e}");
        let (pa, _rx) = fake_proxy(ProxyKind::Http, true);
        let e = connect(&Endpoint::new("localhost", target, Some(Proxy::parse(&format!("http://{pa}")).unwrap())), Duration::from_secs(5)).unwrap_err();
        assert!(e.contains("407"), "{e}");
    }
}
