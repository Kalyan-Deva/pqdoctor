//! Is this SSH server post-quantum? One connection: we send our identification string, read the
//! server's identification and its first binary packet (SSH_MSG_KEXINIT, RFC 4253 §7.1), and hang
//! up. We never send a KEXINIT, never run a key exchange and never try to log in, so the server
//! logs at most "Connection closed by … [preauth]".
//!
//! Post-quantum key exchange methods:
//! - `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` (RFC 10042;
//!   OpenSSH 9.9 added the first, 10.0 made it the default). Only the ML-KEM-1024 one is CNSA 2.0.
//! - `sntrup761x25519-sha512` and `…@openssh.com` (RFC 9941; OpenSSH's default from 9.0 to 9.9).
//!
//! Pre-standard Kyber drafts (e.g. OQS's `…kyber…` names) and the withdrawn
//! `sntrup4591761x25519-sha512@tinyssh.org` count as "draft only". `ext-info-s` and
//! `kex-strict-s-v00@openssh.com` are markers, not key exchange methods.

use crate::Fix;
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Sent first: the server waits for it before its KEXINIT.
pub const CLIENT_IDENT: &str = concat!("SSH-2.0-pqdoctor_", env!("CARGO_PKG_VERSION"));
/// RFC 4253 §4.2: lines before the identification are allowed; we read at most this much of them.
const MAX_PRE_IDENT: usize = 8 * 1024;
/// Identification string, CR LF included.
const MAX_IDENT: usize = 255;
/// RFC 4253 §6.1 requires 35,000; OpenSSH accepts up to 256 KiB.
const MAX_PACKET: usize = 256 * 1024;
pub const SSH_MSG_KEXINIT: u8 = 20;
const SSH_MSG_IGNORE: u8 = 2;
const SSH_MSG_DEBUG: u8 = 4;

pub const PQ_KEX: [&str; 5] = ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];
/// The one CNSA 2.0 accepts (ML-KEM-1024).
pub const CNSA_KEX: &str = "mlkem1024nistp384-sha384";
const MARKERS: [&str; 4] = ["ext-info-s", "ext-info-c", "kex-strict-s-v00@openssh.com", "kex-strict-c-v00@openssh.com"];

pub fn is_pq_kex(name: &str) -> bool {
    PQ_KEX.contains(&name)
}

pub fn is_draft_kex(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("kyber") || n.starts_with("sntrup4591761")
}

/// A post-quantum host key (signature) algorithm. None is standardised for SSH yet: names like
/// `ssh-mldsa65`, `ssh-mldsa-44@openquantumsafe.org`, `ssh-slh-dsa-…`, `sphincs…` or `falcon…`
/// come from drafts (draft-sfluhrer-ssh-mldsa and others) and OQS-OpenSSH.
pub fn is_pq_host_key(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["mldsa", "ml-dsa", "slhdsa", "slh-dsa", "sphincs", "falcon", "dilithium"].iter().any(|k| n.contains(k))
}

fn is_marker(name: &str) -> bool {
    MARKERS.contains(&name) || name.starts_with("kex-strict-")
}

// ── Wire format (sans-IO) ─────────────────────────────────────────────────────

/// The server's identification line: `SSH-protoversion-softwareversion [comments]`.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Ident {
    pub line: String,
    pub proto: String,
    pub software: String,
    pub comments: Option<String>,
}

/// Looks for the identification line in what the server sent so far. `Ok(None)`: read more.
/// Returns the identification and how many bytes it (and the lines before it) took.
pub fn parse_ident(buf: &[u8]) -> Result<Option<(Ident, usize)>, String> {
    let mut start = 0;
    while let Some(nl) = buf[start..].iter().position(|&b| b == b'\n') {
        let end = start + nl + 1;
        let raw = &buf[start..end];
        if raw.starts_with(b"SSH-") {
            if raw.len() > MAX_IDENT {
                return Err("The server's SSH identification is longer than 255 bytes".into());
            }
            let line = String::from_utf8_lossy(raw).trim_end_matches(['\r', '\n']).to_string();
            let rest = &line[4..];
            let (proto, after) = rest.split_once('-').ok_or("The server's SSH identification has no software version")?;
            let (software, comments) = match after.split_once(' ') {
                Some((s, c)) => (s.to_string(), Some(c.to_string())),
                None => (after.to_string(), None),
            };
            if proto != "2.0" && proto != "1.99" {
                return Err(format!("The server only speaks SSH protocol {proto} (SSH 2 is needed)"));
            }
            let proto = proto.to_string();
            return Ok(Some((Ident { line, proto, software, comments }, end)));
        }
        start = end;
        if start > MAX_PRE_IDENT {
            break;
        }
    }
    if start > MAX_PRE_IDENT || (buf.len() > MAX_PRE_IDENT && !buf[start..].starts_with(b"SSH-")) {
        return Err("No SSH identification in the server's first 8 KB: not an SSH server".into());
    }
    if buf[start..].starts_with(b"SSH-") && buf.len() - start > MAX_IDENT {
        return Err("The server's SSH identification is longer than 255 bytes".into());
    }
    Ok(None)
}

/// One unencrypted binary packet (before NEWKEYS there's no MAC): `Ok(None)` means read more.
/// Returns the payload and the bytes it took.
pub fn parse_packet(buf: &[u8]) -> Result<Option<(&[u8], usize)>, String> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let pad = buf[4] as usize;
    if !(5..=MAX_PACKET).contains(&len) || pad < 4 || pad + 1 > len {
        return Err(format!("The server's first packet isn't an SSH binary packet (length {len}, padding {pad})"));
    }
    if buf.len() < 4 + len {
        return Ok(None);
    }
    Ok(Some((&buf[5..4 + len - pad], 4 + len)))
}

/// SSH_MSG_KEXINIT: what the server supports, in its order of preference.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
    pub ciphers_c2s: Vec<String>,
    pub ciphers_s2c: Vec<String>,
    pub macs_c2s: Vec<String>,
    pub macs_s2c: Vec<String>,
    pub compression_c2s: Vec<String>,
    pub compression_s2c: Vec<String>,
    pub first_kex_follows: bool,
}

pub fn parse_kexinit(p: &[u8]) -> Result<KexInit, String> {
    if p.first() != Some(&SSH_MSG_KEXINIT) {
        return Err(format!("Expected the server's KEXINIT (20), got message {}", p.first().copied().unwrap_or(0)));
    }
    let mut at = 1 + 16; // type, cookie
    if p.len() < at {
        return Err("The server's KEXINIT is cut short".into());
    }
    let mut lists = Vec::with_capacity(10);
    for _ in 0..10 {
        let len = p.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize).ok_or("The server's KEXINIT is cut short")?;
        at += 4;
        let s = p.get(at..at + len).ok_or("The server's KEXINIT is cut short")?;
        at += len;
        let s = std::str::from_utf8(s).map_err(|_| "The server's KEXINIT has a name list that isn't ASCII")?;
        lists.push(if s.is_empty() { vec![] } else { s.split(',').map(str::to_string).collect::<Vec<_>>() });
    }
    let first_kex_follows = p.get(at).copied().unwrap_or(0) != 0;
    let mut l = lists.into_iter();
    let mut next = || l.next().unwrap_or_default();
    Ok(KexInit {
        kex: next(),
        host_key: next(),
        ciphers_c2s: next(),
        ciphers_s2c: next(),
        macs_c2s: next(),
        macs_s2c: next(),
        compression_c2s: next(),
        compression_s2c: next(),
        first_kex_follows,
    })
}

/// A KEXINIT packet as a server would send it (tests and the in-process fake server).
pub fn kexinit_packet(kex: &[&str], host_key: &[&str]) -> Vec<u8> {
    let mut p = vec![SSH_MSG_KEXINIT];
    p.extend_from_slice(&[0x5a; 16]);
    let lists: [&[&str]; 10] = [kex, host_key, &["aes128-ctr"], &["aes128-ctr"], &["hmac-sha2-256"], &["hmac-sha2-256"], &["none"], &["none"], &[], &[]];
    for l in lists {
        let s = l.join(",");
        p.extend_from_slice(&(s.len() as u32).to_be_bytes());
        p.extend_from_slice(s.as_bytes());
    }
    p.push(0);
    p.extend_from_slice(&0u32.to_be_bytes());
    packet(&p)
}

/// Wraps a payload in an unencrypted binary packet (block size 8, at least 4 bytes of padding).
pub fn packet(payload: &[u8]) -> Vec<u8> {
    let mut pad = 8 - (4 + 1 + payload.len()) % 8;
    if pad < 4 {
        pad += 8;
    }
    let len = 1 + payload.len() + pad;
    let mut out = (len as u32).to_be_bytes().to_vec();
    out.push(pad as u8);
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

/// A reader whose per-read timeout can be cut to what's left of an overall deadline.
pub trait DeadlineRead: Read {
    fn set_left(&mut self, left: Duration);
}

impl DeadlineRead for TcpStream {
    fn set_left(&mut self, left: Duration) {
        let _ = self.set_read_timeout(Some(left));
    }
}

impl DeadlineRead for &[u8] {
    fn set_left(&mut self, _: Duration) {}
}

/// Reads the server's identification and KEXINIT from `s` (after our identification was sent).
/// IGNORE and DEBUG packets before the KEXINIT are skipped. Everything must arrive by `deadline`:
/// a server trickling a byte at a time can't hold the check past it.
pub fn read_server_hello(s: &mut impl DeadlineRead, deadline: Instant) -> Result<(Ident, KexInit), String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut fill = |buf: &mut Vec<u8>| -> Result<(), String> {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("The server stopped answering (timed out)".into());
        }
        s.set_left(left);
        match s.read(&mut chunk) {
            Ok(0) => Err("The server closed the connection".into()),
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                Ok(())
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => Err("The server stopped answering (timed out)".into()),
            Err(e) => Err(format!("Reading from the server failed: {e}")),
        }
    };
    let (ident, used) = loop {
        if let Some(x) = parse_ident(&buf)? {
            break x;
        }
        fill(&mut buf)?;
    };
    buf.drain(..used);
    for _ in 0..8 {
        let (payload, used) = loop {
            if let Some((p, used)) = parse_packet(&buf)? {
                break (p.to_vec(), used);
            }
            fill(&mut buf)?;
        };
        buf.drain(..used);
        match payload.first() {
            Some(&SSH_MSG_IGNORE) | Some(&SSH_MSG_DEBUG) => continue,
            _ => return Ok((ident, parse_kexinit(&payload)?)),
        }
    }
    Err("The server sent no KEXINIT".into())
}

// ── The check ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SshVerdict {
    /// Offers a standard post-quantum key exchange (ML-KEM or sntrup761 hybrid).
    Pq,
    /// Only pre-standard drafts (Kyber, sntrup4591761).
    DraftOnly,
    NotPq,
    Unreachable,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SshReport {
    pub host: String,
    pub port: u16,
    pub ip: Option<String>,
    pub verdict: SshVerdict,
    pub headline: String,
    pub cause: String,
    /// "ssh-mlkem", "ssh-sntrup-only", "ssh-draft-only", "ssh-kex-config", "ssh-old-openssh",
    /// "ssh-no-pq" or "connect-failed".
    pub cause_code: String,
    /// The first post-quantum method the server offers (the history's "key exchange").
    pub group: Option<String>,
    pub ident: Option<Ident>,
    /// "OpenSSH 9.6p1", when the software version says so.
    pub software: Option<String>,
    /// OpenSSH's (major, minor), when it's OpenSSH.
    pub openssh: Option<(u32, u32)>,
    /// Key exchange methods, in the server's order, markers left out.
    pub kex: Vec<String>,
    pub pq_kex: Vec<String>,
    pub draft_kex: Vec<String>,
    /// Offers ML-KEM-1024 (the CNSA 2.0 method).
    pub cnsa: bool,
    /// Strict key exchange (the Terrapin fix) is offered.
    pub strict_kex: bool,
    pub host_key: Vec<String>,
    /// Post-quantum host key algorithms offered (draft names only; not yet standard).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pq_host_key: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
    pub warnings: Vec<String>,
    pub fixes: Vec<Fix>,
    /// An OpenSSH command to confirm by hand.
    pub verify: String,
    pub checked_at: u64,
    pub elapsed_ms: u64,
}

/// `host`, `host:port`, `[v6]:port`, a bare IPv6 address, or `ssh://[user@]host[:port][/]`, as
/// (host, port). The user name is dropped: it's never used.
pub fn parse_target(s: &str, default_port: u16) -> Option<(String, u16)> {
    let t = s.trim();
    let t = t.strip_prefix("ssh://").unwrap_or(t).trim_end_matches('/');
    let t = t.rsplit_once('@').map_or(t, |(_, h)| h);
    let (host, port) = if let Some(rest) = t.strip_prefix('[') {
        let (h, after) = rest.split_once(']')?;
        match after.strip_prefix(':') {
            Some(p) => (h, p.parse().ok()?),
            None if after.is_empty() => (h, default_port),
            None => return None,
        }
    } else if t.matches(':').count() > 1 {
        (t, default_port)
    } else {
        match t.rsplit_once(':') {
            Some((h, p)) => (h, p.parse().ok()?),
            None => (t, default_port),
        }
    };
    let host = crate::host_input(host).ok()?.ascii;
    let ok = port > 0 && crate::valid_host(&host) && !host.contains(['[', ']']) && (host.contains('.') || host.parse::<std::net::IpAddr>().is_ok() || host == "localhost");
    ok.then_some((host, port))
}

/// `OpenSSH_9.6p1` → (9, 6).
pub fn openssh_version(software: &str) -> Option<(u32, u32)> {
    let v = software.strip_prefix("OpenSSH_")?;
    let mut it = v.split(|c: char| !c.is_ascii_digit());
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// OpenSSH by hand. With no known host keys and strict checking, it stops right after the key
/// exchange (host key verification fails), so it never offers a key or tries to log in.
pub fn verify_command(host: &str, port: u16) -> String {
    let port = if port == 22 { String::new() } else { format!(" -p {port}") };
    format!("ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null{port} {host} 2>&1 | grep -E 'kex: algorithm|KEX algorithms'")
}

/// The verdict, cause, warnings and fixes from what the server offered.
pub fn diagnose(host: &str, port: u16, ip: Option<String>, ident: Ident, k: KexInit, checked_at: u64, elapsed_ms: u64) -> SshReport {
    let kex: Vec<String> = k.kex.iter().filter(|n| !is_marker(n)).cloned().collect();
    let strict_kex = k.kex.iter().any(|n| n.starts_with("kex-strict-s"));
    let pq_kex: Vec<String> = kex.iter().filter(|n| is_pq_kex(n)).cloned().collect();
    let draft_kex: Vec<String> = kex.iter().filter(|n| is_draft_kex(n)).cloned().collect();
    let cnsa = kex.iter().any(|n| n == CNSA_KEX);
    let openssh = openssh_version(&ident.software);
    let software = Some(match openssh {
        Some(_) => ident.software.replacen('_', " ", 1),
        None => ident.software.clone(),
    });
    let has_mlkem = pq_kex.iter().any(|n| n.starts_with("mlkem"));
    let pq_host_key: Vec<String> = k.host_key.iter().filter(|n| is_pq_host_key(n)).cloned().collect();
    let mut warnings = Vec::new();
    if !pq_host_key.is_empty() {
        warnings.push(format!("Offers post-quantum host keys from drafts ({}): not yet standard, so most clients ignore them; keep a classical host key too.", pq_host_key.join(", ")));
    }
    let mut fixes = Vec::new();

    let (verdict, headline, cause, cause_code) = if !pq_kex.is_empty() {
        if !has_mlkem {
            warnings.push("Only sntrup761 (Streamlined NTRU Prime), not ML-KEM, the NIST standard. OpenSSH 9.9+ offers mlkem768x25519-sha256 as well.".into());
        }
        if !cnsa {
            warnings.push("Not CNSA 2.0: that needs ML-KEM-1024 (mlkem1024nistp384-sha384). X25519 and P-256 hybrids are fine for everyone else.".into());
        }
        let code = if has_mlkem { "ssh-mlkem" } else { "ssh-sntrup-only" };
        (SshVerdict::Pq, format!("Post-quantum: offers {}", pq_kex.join(", ")), "The server offers a hybrid post-quantum key exchange. A client that also has one (OpenSSH 9.0+) uses it.".to_string(), code)
    } else if !draft_kex.is_empty() {
        (SshVerdict::DraftOnly, "Only pre-standard drafts".into(), format!("The server offers {} but no standard post-quantum method. Those drafts aren't interoperable with current clients.", draft_kex.join(", ")), "ssh-draft-only")
    } else {
        let (why, code) = match openssh {
            Some((maj, min)) if (maj, min) >= (9, 0) => ("This OpenSSH supports a post-quantum key exchange, but the server's KexAlgorithms setting leaves it out.".to_string(), "ssh-kex-config"),
            Some(_) => ("This OpenSSH is older than 9.0, which made a post-quantum key exchange the default.".to_string(), "ssh-old-openssh"),
            None => (format!("{} offers no post-quantum key exchange.", ident.software), "ssh-no-pq"),
        };
        (SshVerdict::NotPq, "Not post-quantum".into(), why, code)
    };

    if verdict != SshVerdict::Pq || !has_mlkem {
        let classical: Vec<&str> = kex.iter().filter(|n| !is_pq_kex(n) && !is_draft_kex(n)).map(String::as_str).collect();
        match openssh {
            Some(v) if v >= (9, 0) => {
                let pq: &[&str] = if v >= (9, 9) { &["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"] } else { &["sntrup761x25519-sha512@openssh.com"] };
                let list = pq.iter().copied().chain(classical.iter().copied()).collect::<Vec<_>>().join(",");
                let what = if v >= (9, 9) { "ML-KEM" } else { "sntrup761 (this version has no ML-KEM; 9.9 added it)" };
                fixes.push(Fix {
                    title: "Put the post-quantum methods first in KexAlgorithms".into(),
                    detail: format!("This OpenSSH has {what}. Add it in front of the methods the server offers now, check the config, then reload sshd. Open sessions stay up."),
                    snippet: Some(format!("# /etc/ssh/sshd_config (or a file in sshd_config.d/)\nKexAlgorithms {list}\n\n# then\nsudo sshd -t && sudo systemctl reload ssh   # 'sshd' on some systems")),
                });
                if v < (9, 9) {
                    fixes.push(upgrade_fix());
                }
            }
            Some(_) => fixes.push(upgrade_fix()),
            None => fixes.push(Fix {
                title: format!("Upgrade {} or put OpenSSH 10 in front", ident.software),
                detail: "Check its release notes for mlkem768x25519-sha256 or sntrup761x25519-sha512, then enable it. If it has neither, OpenSSH 10.0 offers ML-KEM by default.".into(),
                snippet: None,
            }),
        }
    }

    SshReport {
        host: host.into(),
        port,
        ip,
        verdict,
        headline,
        cause,
        cause_code: cause_code.into(),
        group: pq_kex.first().cloned(),
        software,
        openssh,
        ident: Some(ident),
        pq_kex,
        draft_kex,
        cnsa,
        strict_kex,
        host_key: k.host_key,
        pq_host_key,
        ciphers: k.ciphers_s2c,
        macs: k.macs_s2c,
        kex,
        warnings,
        fixes,
        verify: verify_command(host, port),
        checked_at,
        elapsed_ms,
    }
}

fn upgrade_fix() -> Fix {
    Fix {
        title: "Upgrade OpenSSH to 10.0 or later".into(),
        detail: "OpenSSH 10.0 offers mlkem768x25519-sha256 first by default, with no config change. Most distributions ship it in their current release; on an older one, a backport or the vendor's OpenSSH package.".into(),
        snippet: None,
    }
}

fn unreachable(host: &str, port: u16, ip: Option<String>, why: String, started: Instant) -> SshReport {
    SshReport {
        host: host.into(),
        port,
        ip,
        verdict: SshVerdict::Unreachable,
        headline: "Unreachable".into(),
        cause: why,
        cause_code: "connect-failed".into(),
        group: None,
        ident: None,
        software: None,
        openssh: None,
        kex: vec![],
        pq_kex: vec![],
        draft_kex: vec![],
        cnsa: false,
        strict_kex: false,
        host_key: vec![],
        pq_host_key: vec![],
        ciphers: vec![],
        macs: vec![],
        warnings: vec![],
        fixes: vec![],
        verify: verify_command(host, port),
        checked_at: crate::now_ms(),
        elapsed_ms: started.elapsed().as_millis() as u64,
    }
}

/// Checks `host:port` (the first address it resolves to).
pub fn check(host: &str, port: u16) -> Result<SshReport, String> {
    check_via(host, port, None)
}

/// `check` through a proxy (with a resolving proxy, the name isn't looked up here).
pub fn check_via(host: &str, port: u16, proxy: Option<&crate::Proxy>) -> Result<SshReport, String> {
    let ascii = crate::idn::to_ascii(host)?.ascii;
    let host = ascii.as_str();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if !crate::valid_host(bare) {
        return Err(format!("{host:?} isn't a hostname or address"));
    }
    let started = Instant::now();
    if proxy.is_some_and(|p| p.remote_dns()) && bare.parse::<std::net::IpAddr>().is_err() {
        let ep = crate::Endpoint::new(bare, SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port), proxy.cloned());
        let mut r = check_endpoint(bare, port, &ep);
        r.ip = None;
        return Ok(r);
    }
    let addrs = match crate::resolve_all(bare, port) {
        Ok(a) if !a.is_empty() => a,
        Ok(_) | Err(_) => return Ok(unreachable(bare, port, None, format!("{bare} doesn't resolve"), started)),
    };
    Ok(check_endpoint(bare, port, &crate::Endpoint::new(bare, addrs[0], proxy.cloned())))
}

pub fn check_addr(host: &str, port: u16, addr: SocketAddr) -> SshReport {
    check_endpoint(host, port, &crate::Endpoint::direct(addr))
}

pub fn check_endpoint(host: &str, port: u16, ep: &crate::Endpoint) -> SshReport {
    let started = Instant::now();
    let addr = ep.addr;
    let ip = Some(addr.ip().to_string());
    let mut s: TcpStream = match crate::net::connect(ep, crate::CONNECT_TIMEOUT) {
        Ok(s) => s,
        Err(e) => return unreachable(host, port, ip, format!("Couldn't connect to {}: {e}", if ep.proxy.is_some() { format!("{host}:{port}") } else { addr.to_string() }), started),
    };
    let _ = s.set_read_timeout(Some(crate::READ_TIMEOUT));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_nodelay(true);
    if let Err(e) = s.write_all(format!("{CLIENT_IDENT}\r\n").as_bytes()) {
        return unreachable(host, port, ip, format!("Couldn't send to {addr}: {e}"), started);
    }
    let r = read_server_hello(&mut s, Instant::now() + crate::READ_TIMEOUT * 2);
    // Hang up without a word: no KEXINIT, no login.
    let _ = s.shutdown(std::net::Shutdown::Both);
    match r {
        Ok((ident, k)) => diagnose(host, port, ip, ident, k, crate::now_ms(), started.elapsed().as_millis() as u64),
        Err(e) => unreachable(host, port, ip, e, started),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead;
    use std::net::TcpListener;

    const OPENSSH_10: [&str; 9] = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ext-info-s", "kex-strict-s-v00@openssh.com"];

    #[test]
    fn identification_after_other_lines() {
        let buf = b"Welcome!\r\nNo SSH here yet\nSSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n\x00\x00";
        let (id, used) = parse_ident(buf).unwrap().unwrap();
        assert_eq!((id.proto.as_str(), id.software.as_str(), id.comments.as_deref()), ("2.0", "OpenSSH_9.6p1", Some("Ubuntu-3ubuntu13.5")));
        assert_eq!(&buf[used..], b"\x00\x00");
        assert_eq!(parse_ident(b"SSH-2.0-dropbear_2022.83\n").unwrap().unwrap().0.software, "dropbear_2022.83");
        assert_eq!(parse_ident(b"SSH-1.99-Cisco-1.25\r\n").unwrap().unwrap().0.software, "Cisco-1.25");
        // Not yet complete.
        assert!(parse_ident(b"SSH-2.0-Open").unwrap().is_none());
        assert!(parse_ident(b"banner\r\n").unwrap().is_none());
        // Refused.
        assert!(parse_ident(b"SSH-1.5-old\r\n").unwrap_err().contains("protocol 1.5"));
        assert!(parse_ident(format!("SSH-2.0-{}\r\n", "x".repeat(300)).as_bytes()).unwrap_err().contains("255"));
        assert!(parse_ident(&b"HTTP/1.1 400 Bad Request\r\n".repeat(400)).unwrap_err().contains("not an SSH server"));
    }

    #[test]
    fn packets_and_kexinit() {
        let pkt = kexinit_packet(&OPENSSH_10, &["ssh-ed25519", "rsa-sha2-512"]);
        assert_eq!(pkt.len() % 8, 0, "block-aligned");
        // Every prefix asks for more; the whole packet parses.
        for n in 0..pkt.len() {
            assert!(parse_packet(&pkt[..n]).unwrap().is_none(), "{n}");
        }
        let (payload, used) = parse_packet(&pkt).unwrap().unwrap();
        assert_eq!(used, pkt.len());
        let k = parse_kexinit(payload).unwrap();
        assert_eq!(k.kex, OPENSSH_10);
        assert_eq!(k.host_key, ["ssh-ed25519", "rsa-sha2-512"]);
        assert_eq!((k.ciphers_s2c[0].as_str(), k.macs_c2s[0].as_str(), k.compression_s2c[0].as_str()), ("aes128-ctr", "hmac-sha2-256", "none"));
        assert!(!k.first_kex_follows);
        // Bad lengths and cut-short lists are errors, not panics.
        assert!(parse_packet(&[0, 0, 0, 2, 4, 0, 0]).is_err());
        assert!(parse_packet(&[0xff, 0xff, 0xff, 0xff, 4]).is_err());
        assert!(parse_kexinit(&payload[..40]).unwrap_err().contains("cut short"));
        assert!(parse_kexinit(&[21]).unwrap_err().contains("got message 21"));
    }

    #[test]
    fn ignore_and_debug_before_kexinit_are_skipped() {
        let mut wire = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
        wire.extend(packet(&[SSH_MSG_IGNORE, 0, 0, 0, 0]));
        wire.extend(kexinit_packet(&["curve25519-sha256"], &["ssh-ed25519"]));
        let soon = Instant::now() + Duration::from_secs(5);
        let (id, k) = read_server_hello(&mut wire.as_slice(), soon).unwrap();
        assert_eq!((id.software.as_str(), k.kex.as_slice()), ("OpenSSH_10.0", &["curve25519-sha256".to_string()][..]));
        assert!(read_server_hello(&mut &b"SSH-2.0-x\r\n"[..], soon).unwrap_err().contains("closed"));
    }

    #[test]
    fn a_tarpit_is_cut_off_at_the_deadline() {
        // A banner line trickled a byte every 200 ms: each read succeeds, so only an overall
        // deadline ends it.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            for _ in 0..40 {
                if c.write_all(b"x").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let mut s = TcpStream::connect(addr).unwrap();
        let t = Instant::now();
        let e = read_server_hello(&mut s, t + Duration::from_millis(1200)).unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        drop(s);
        let _ = srv.join();
    }

    fn ident(sw: &str) -> Ident {
        parse_ident(format!("SSH-2.0-{sw}\r\n").as_bytes()).unwrap().unwrap().0
    }
    fn kex(names: &[&str]) -> KexInit {
        KexInit { kex: names.iter().map(|s| s.to_string()).collect(), host_key: vec!["ssh-ed25519".into()], ..Default::default() }
    }

    #[test]
    fn verdicts_and_fixes() {
        // OpenSSH 10: PQ (ML-KEM), not CNSA; markers left out; strict kex seen.
        let r = diagnose("h", 22, None, ident("OpenSSH_10.0"), kex(&OPENSSH_10), 0, 0);
        assert_eq!(r.verdict, SshVerdict::Pq);
        assert_eq!(r.pq_kex, ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"]);
        assert!(r.strict_kex && !r.cnsa && !r.kex.iter().any(|k| k.starts_with("ext-info") || k.starts_with("kex-strict")));
        assert!(r.fixes.is_empty() && r.warnings.iter().any(|w| w.contains("CNSA")));
        assert_eq!((r.software.as_deref(), r.openssh), (Some("OpenSSH 10.0"), Some((10, 0))));
        // CNSA.
        assert!(diagnose("h", 22, None, ident("OpenSSH_10.0"), kex(&["mlkem1024nistp384-sha384", "curve25519-sha256"]), 0, 0).cnsa);
        // OpenSSH 9.6 with sntrup only: PQ, a warning about ML-KEM, and the fix to get it.
        let r = diagnose("h", 22, None, ident("OpenSSH_9.6p1"), kex(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"]), 0, 0);
        assert_eq!(r.verdict, SshVerdict::Pq);
        assert!(r.warnings.iter().any(|w| w.contains("not ML-KEM")) && r.fixes.iter().any(|f| f.title.contains("Upgrade OpenSSH to 10.0")));
        // OpenSSH 9.9 with PQ removed from KexAlgorithms: a KexAlgorithms line with ML-KEM first,
        // keeping what the server offers now.
        let r = diagnose("h", 22, None, ident("OpenSSH_9.9p2"), kex(&["curve25519-sha256", "ecdh-sha2-nistp256", "ext-info-s"]), 0, 0);
        assert_eq!(r.verdict, SshVerdict::NotPq);
        assert!(r.cause.contains("KexAlgorithms"));
        let s = r.fixes[0].snippet.as_deref().unwrap();
        assert!(s.contains("KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,ecdh-sha2-nistp256\n"), "{s}");
        assert_eq!(r.fixes.len(), 1);
        // OpenSSH 9.3 without PQ: sntrup only in the line (no ML-KEM before 9.9), plus the upgrade.
        let r = diagnose("h", 22, None, ident("OpenSSH_9.3"), kex(&["curve25519-sha256"]), 0, 0);
        assert!(r.fixes[0].snippet.as_deref().unwrap().contains("KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n") && r.fixes[1].title.contains("10.0"));
        // OpenSSH 8.4: upgrade.
        let r = diagnose("h", 22, None, ident("OpenSSH_8.4p1"), kex(&["curve25519-sha256"]), 0, 0);
        assert!(r.cause.contains("older than 9.0") && r.fixes.len() == 1 && r.fixes[0].title.contains("10.0"));
        // Not OpenSSH.
        let r = diagnose("h", 22, None, ident("dropbear_2022.83"), kex(&["curve25519-sha256"]), 0, 0);
        assert!(r.fixes[0].title.contains("dropbear_2022.83") && r.openssh.is_none());
        // Drafts only.
        let r = diagnose("h", 22, None, ident("OQS-OpenSSH_8.9"), kex(&["x25519-kyber-512r3-sha256-d00@amazon.com", "sntrup4591761x25519-sha512@tinyssh.org", "curve25519-sha256"]), 0, 0);
        assert_eq!((r.verdict, r.draft_kex.len()), (SshVerdict::DraftOnly, 2));
        // Post-quantum host keys are flagged as drafts.
        let mut k = kex(&OPENSSH_10);
        k.host_key = vec!["ssh-mldsa65".into(), "ssh-ed25519".into(), "ssh-sphincsplus-sha2-128f@openquantumsafe.org".into(), "falcon512@openquantumsafe.org".into()];
        let r = diagnose("h", 22, None, ident("OpenSSH_10.0"), k, 0, 0);
        assert_eq!(r.pq_host_key, ["ssh-mldsa65", "ssh-sphincsplus-sha2-128f@openquantumsafe.org", "falcon512@openquantumsafe.org"]);
        assert!(r.warnings.iter().any(|w| w.contains("drafts")));
        assert!(!is_pq_host_key("rsa-sha2-512") && !is_pq_host_key("ssh-ed25519"));
    }

    #[test]
    fn targets() {
        let p = |s| parse_target(s, 22);
        assert_eq!(p("GitHub.com"), Some(("github.com".into(), 22)));
        assert_eq!(p("git.example.org:2222"), Some(("git.example.org".into(), 2222)));
        assert_eq!(p("ssh://git@example.org:7999/"), Some(("example.org".into(), 7999)));
        assert_eq!(p("[::1]:2222"), Some(("::1".into(), 2222)));
        assert_eq!(p("2001:db8::1"), Some(("2001:db8::1".into(), 22)));
        assert_eq!(p("localhost:2222"), Some(("localhost".into(), 2222)));
        for bad in ["", "x;rm", "a.dev:0", "a.dev:99999", "[::1", "[::1]x", "nodot", "-a.dev"] {
            assert_eq!(p(bad), None, "{bad}");
        }
    }

    #[test]
    fn versions_and_verify() {
        assert_eq!(openssh_version("OpenSSH_9.6p1"), Some((9, 6)));
        assert_eq!(openssh_version("OpenSSH_10.0"), Some((10, 0)));
        assert_eq!(openssh_version("OpenSSH_for_Windows_9.5"), None);
        assert_eq!(openssh_version("dropbear"), None);
        let v = verify_command("github.com", 22);
        assert!(v.contains("StrictHostKeyChecking=yes -o UserKnownHostsFile=/dev/null") && v.contains("/dev/null github.com 2>&1") && !v.contains(" -p "), "{v}");
        assert!(verify_command("::1", 2222).contains("-p 2222 ::1 2>&1"));
    }

    /// An in-process server: banner lines, its identification, IGNORE, then KEXINIT. It checks the
    /// client's identification and that the client sends nothing after it.
    #[test]
    fn against_a_fake_server() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(b"Authorized use only\r\nSSH-2.0-OpenSSH_9.9p1 Debian-3\r\n").unwrap();
            let mut r = std::io::BufReader::new(c.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            c.write_all(&packet(&[SSH_MSG_IGNORE, 0, 0, 0, 1, b'x'])).unwrap();
            c.write_all(&kexinit_packet(&["curve25519-sha256", "ecdh-sha2-nistp256", "kex-strict-s-v00@openssh.com"], &["ssh-ed25519"])).unwrap();
            let mut rest = Vec::new();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let _ = r.read_to_end(&mut rest);
            (line, rest)
        });
        let r = check_addr("lab.test", addr.port(), addr);
        let (line, rest) = srv.join().unwrap();
        assert_eq!(line, format!("{CLIENT_IDENT}\r\n"));
        assert!(rest.is_empty(), "the client sent {} more bytes", rest.len());
        assert_eq!(r.verdict, SshVerdict::NotPq, "{r:?}");
        assert!(r.strict_kex && r.fixes[0].snippet.as_deref().unwrap().contains("mlkem768x25519-sha256"));
        // Nothing listening → unreachable, not an error.
        let free = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        assert_eq!(check_addr("lab.test", free.port(), free).verdict, SshVerdict::Unreachable);
        // A TLS server on the port: not SSH.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        let t = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let _ = c.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x32]);
        });
        let r = check_addr("lab.test", a.port(), a);
        t.join().unwrap();
        assert_eq!(r.verdict, SshVerdict::Unreachable);
    }

    /// Real servers, opt-in: `cargo test -p pqdoctor ssh::tests::real -- --ignored`.
    #[test]
    #[ignore]
    fn real_github_and_gitlab() {
        for host in ["github.com", "gitlab.com"] {
            let r = check(host, 22).unwrap();
            println!("{host}: {:?} {} kex={:?} sw={:?}", r.verdict, r.headline, r.kex, r.software);
            assert_ne!(r.verdict, SshVerdict::Unreachable, "{host}: {}", r.cause);
        }
    }
}
