//! `pqdoctor devices`: the TLS, SSH and DTLS services on the devices of a network that is yours
//! (routers, cameras, printers, BMCs, PLCs, MQTT brokers), each checked with the existing checks.
//!
//! Three steps: the input (CIDR blocks, single hosts, files) is expanded into addresses, refused
//! when it leaves the private and local ranges (unless `--allow-public`) or is larger than
//! `--max-hosts`; a short port list is swept with TCP connects (and one DTLS hello per UDP port);
//! every open port then gets the check that fits it: `ssh` for an SSH banner (and port 22), `dtls`
//! for UDP, the TLS check otherwise (key exchange and the fingerprint only, plus one connection to
//! read the certificate). What a device is comes from that evidence only: the certificate's
//! subject, the SSH banner, the HTTP Server header (only fetched for a name, never an address) and
//! the TLS library hint. Nothing is guessed from the address or the open ports.

use crate::scan::{self, ChainEntry, Record, Target};
use crate::ssh::SshVerdict;
use crate::{Options, Report, StarttlsMode, Verdict};
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
use std::io::{IsTerminal, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::Duration;

/// TCP ports where devices serve TLS or SSH: HTTPS (443) and the alternates device web UIs and
/// management agents use (8443, 4443, 9443, 10443), MQTT over TLS (8883), WinRM over HTTPS
/// (5986), IMAPS (993), POP3S (995), SMTPS (465), LDAPS (636), and SSH (22).
pub const DEFAULT_TCP_PORTS: [u16; 12] = [443, 8443, 4443, 9443, 10443, 8883, 5986, 993, 995, 465, 636, 22];

/// UDP ports checked for DTLS: 5684, CoAP over DTLS ("coaps", RFC 7252 §12.8), the IoT one.
pub const DEFAULT_UDP_PORTS: [u16; 1] = [5684];

pub const DEFAULT_MAX_HOSTS: usize = 1024;
/// `--max-hosts` can't go above a /16.
pub const MAX_HOSTS_CEILING: usize = 65536;
/// At most this many ports in `--ports` or `--udp-ports`: a device sweep, not a port scanner.
pub const MAX_PORTS: usize = 128;
pub const DEFAULT_CONCURRENCY: usize = 64;
/// Connections in flight during the sweep, at most.
pub const MAX_CONCURRENCY: usize = 256;
pub const DEFAULT_TIMEOUT_MS: u64 = 1000;

pub const HELP: &str = "pqdoctor devices — the TLS, SSH and DTLS services on the devices of your network

Usage:
  pqdoctor devices <CIDR|host|file>... [options]

  Each argument is a CIDR block (192.168.1.0/24, fd00:1::/120), one address or name, or a file
  with one of those per line ('#' comments). Every address gets a TCP connect on each port; an
  open port is checked with pqdoctor's own checks: SSH where the port answers with an SSH banner
  (and on 22), TLS otherwise (the key exchange probes and the library fingerprint, and one more
  connection to read the certificate); each UDP port gets one DTLS hello and, when it answers,
  the dtls check. Then, per device: every service, post-quantum or not and why, the certificate
  (self-signed, expired), a hint at what the device is (only from the certificate subject, the
  SSH banner, the HTTP Server header and the TLS library fingerprint, with the evidence), the
  findings, and a summary of the whole sweep.

  A device sweep is for a network that is yours. Only private and local ranges are accepted:
  10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (CGNAT), 169.254.0.0/16 and
  127.0.0.0/8; fc00::/7, fe80::/10 and ::1. Anything else needs --allow-public.

Options:
  --ports LIST       TCP ports, e.g. 443,8443,8000-8010 (default: 443, 8443, 4443, 9443,
                     10443, 8883 MQTT over TLS, 5986 WinRM over HTTPS, 993, 995, 465, 636, 22)
  --udp-ports LIST   UDP ports for DTLS (default: 5684, CoAP over DTLS); 'none' for no UDP
  --max-hosts N      refuse a sweep of more addresses than this (default 1024, at most 65536)
  --allow-public     allow addresses outside the private and local ranges (yours only)
  --concurrency N    connections in flight during the sweep (default 64, at most 256); the
                     checks then run on up to 32 devices at a time, one port at a time each
  --timeout MS       connect timeout for the sweep, and the wait for a DTLS answer
                     (default 1000)
  --json             one JSON document: devices, findings and the summary
  --jsonl FILE       write (replace) FILE with one scan record per service: compare two runs
                     with `pqdoctor diff old.jsonl new.jsonl` (what a firmware update changed)
  -h, --help         this help

Notes:
  MQTT on 8883 (and every other implicit-TLS port) is checked at its TLS layer only: no MQTT is
  spoken. Over an address no server name (SNI) is sent, so a device answers with its default
  certificate and settings. IPv6 link-local addresses need a zone (fe80::1%eth0), which isn't
  supported: use the device's ULA or global address.

Exit status: 0 nothing found that isn't post-quantum, 1 a service isn't post-quantum (or is
mixed), 2 an error, 64 bad arguments (a public range without --allow-public, too many hosts).
";

/// The options of `pqdoctor devices` (name, value, one-line help), for the man page and the shell
/// completions; a test keeps it the same as the parser and HELP.
pub const FLAGS: [(&str, Option<&str>, &str); 8] = [
    ("ports", Some("LIST"), "TCP ports to sweep, e.g. 443,8443,8000-8010"),
    ("udp-ports", Some("LIST"), "UDP ports for DTLS (default 5684, CoAP over DTLS); 'none' for no UDP"),
    ("max-hosts", Some("N"), "refuse a sweep of more addresses than this (default 1024, at most 65536)"),
    ("allow-public", None, "allow addresses outside the private and local ranges (yours only)"),
    ("concurrency", Some("N"), "connections in flight during the sweep (default 64, at most 256)"),
    ("timeout", Some("MS"), "connect timeout for the sweep and the wait for a DTLS answer (default 1000)"),
    ("json", None, "one JSON document: devices, findings and the summary"),
    ("jsonl", Some("FILE"), "write (replace) FILE with one scan record per service, for pqdoctor diff"),
];

// ── Networks ───────────────────────────────────────────────────────────────────

/// A network (CIDR block); a single address is a /32 or /128.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    pub base: IpAddr,
    pub prefix: u8,
}

fn bits(ip: IpAddr) -> (u128, u8) {
    match ip {
        IpAddr::V4(v) => (u32::from(v) as u128, 32),
        IpAddr::V6(v) => (u128::from(v), 128),
    }
}

fn from_bits(x: u128, v4: bool) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(x as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(x))
    }
}

fn host_mask(width: u8, prefix: u8) -> u128 {
    let span = u32::from(width - prefix);
    if span == 0 {
        0
    } else if span >= 128 {
        u128::MAX
    } else {
        (1u128 << span) - 1
    }
}

impl Net {
    /// `10.0.0.0/24`, `fd00::/120`, `192.168.1.7` or `[fd00::7]`. Host bits are cleared
    /// (`10.0.0.5/24` is `10.0.0.0/24`).
    pub fn parse(s: &str) -> Option<Net> {
        let s = s.trim();
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
            None => (s, None),
        };
        let addr = addr.strip_prefix('[').and_then(|a| a.strip_suffix(']')).unwrap_or(addr);
        let ip: IpAddr = addr.parse().ok()?;
        let (x, width) = bits(ip);
        let prefix = prefix.unwrap_or(width);
        if prefix > width {
            return None;
        }
        Some(Net { base: from_bits(x & !host_mask(width, prefix), ip.is_ipv4()), prefix })
    }

    fn width(&self) -> u8 {
        if self.base.is_ipv4() {
            32
        } else {
            128
        }
    }

    /// IPv4 blocks of /30 and wider leave out the network and broadcast addresses.
    fn skips_ends(&self) -> bool {
        self.base.is_ipv4() && self.prefix <= 30
    }

    /// How many addresses `hosts` gives (saturating for an IPv6 /0).
    pub fn size(&self) -> u128 {
        let all = host_mask(self.width(), self.prefix).saturating_add(1);
        if self.skips_ends() {
            all - 2
        } else {
            all
        }
    }

    /// Whether every address of `self` is in `other`.
    pub fn within(&self, other: &Net) -> bool {
        if self.base.is_ipv4() != other.base.is_ipv4() || self.prefix < other.prefix {
            return false;
        }
        let (x, w) = bits(self.base);
        let (y, _) = bits(other.base);
        x & !host_mask(w, other.prefix) == y
    }

    /// Every address (call only after checking `size`).
    pub fn hosts(&self) -> Vec<IpAddr> {
        let (x, _) = bits(self.base);
        let last = x | host_mask(self.width(), self.prefix);
        let (first, last) = if self.skips_ends() { (x + 1, last - 1) } else { (x, last) };
        (first..=last).map(|i| from_bits(i, self.base.is_ipv4())).collect()
    }
}

impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.base, self.prefix)
    }
}

/// The ranges a sweep may cover without `--allow-public`: RFC 1918, CGNAT (RFC 6598),
/// link-local, loopback, IPv6 unique local (RFC 4193), IPv6 link-local and ::1.
pub const LOCAL_RANGES: [&str; 9] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128"];

/// The whole network lies in one private or local range.
pub fn is_local(net: &Net) -> bool {
    LOCAL_RANGES.iter().filter_map(|r| Net::parse(r)).any(|r| net.within(&r))
}

fn public_refusal(what: &str) -> String {
    format!(
        "{what} isn't in a private or local range (10/8, 172.16/12, 192.168/16, 100.64/10, 169.254/16, 127/8, fc00::/7, fe80::/10, ::1). A device sweep is for a network that is yours: add --allow-public if this one is."
    )
}

/// One command-line argument, or one line of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    Net(Net),
    Name(String),
}

fn parse_one(s: &str) -> Option<Input> {
    if let Some(n) = Net::parse(s) {
        return Some(Input::Net(n));
    }
    // A name: what one host accepts (no port, no path).
    let n = crate::host_input(s).ok()?.ascii;
    (crate::valid_host(&n) && !n.contains(':')).then_some(Input::Name(n))
}

/// The arguments as networks and names: each a CIDR block, an address, a name, or a file of those
/// (one per line, `#` comments). `read` returns a file's text, or None when there is no such file.
pub fn parse_inputs(args: &[String], read: impl Fn(&str) -> Option<String>) -> Result<Vec<Input>, String> {
    let mut out = Vec::new();
    for a in args {
        if let Some(n) = Net::parse(a) {
            out.push(Input::Net(n));
            continue;
        }
        if let Some(text) = read(a) {
            for (i, line) in text.lines().enumerate() {
                let line = line.split('#').next().unwrap_or("").trim();
                if line.is_empty() {
                    continue;
                }
                out.push(parse_one(line).ok_or(format!("{a}, line {}: {line:?} isn't a network, address or name", i + 1))?);
            }
            continue;
        }
        if a.contains('/') {
            return Err(format!("{a:?} isn't a network (CIDR such as 192.168.1.0/24) or a file"));
        }
        out.push(parse_one(a).ok_or(format!("{a:?} isn't a network, address, name or file"))?);
    }
    if out.is_empty() {
        return Err("no addresses: give a CIDR block, an address, a name or a file".into());
    }
    Ok(out)
}

/// One address to sweep, with the name it came from (for SNI and the report), if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    pub ip: IpAddr,
    pub name: Option<String>,
}

impl Host {
    /// What the checks are given as the host: the name, else the address.
    pub fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| self.ip.to_string())
    }
}

/// The addresses to sweep, in input order without repeats. Refused when any network or resolved
/// address is outside `LOCAL_RANGES` (unless `allow_public`), or when there are more than
/// `max_hosts` (counted before anything is expanded, so a /64 is refused, not enumerated).
pub fn expand(inputs: &[Input], max_hosts: usize, allow_public: bool, resolve: impl Fn(&str) -> Result<Vec<IpAddr>, String>) -> Result<Vec<Host>, String> {
    let mut nets: Vec<(Net, Option<String>)> = Vec::new();
    for i in inputs {
        match i {
            Input::Net(n) => {
                if !allow_public && !is_local(n) {
                    return Err(public_refusal(&if n.prefix == n.width() { n.base.to_string() } else { n.to_string() }));
                }
                nets.push((*n, None));
            }
            Input::Name(name) => {
                let ips = resolve(name)?;
                if ips.is_empty() {
                    return Err(format!("{name} has no addresses"));
                }
                for ip in ips {
                    let n = Net::parse(&ip.to_string()).unwrap();
                    if !allow_public && !is_local(&n) {
                        return Err(public_refusal(&format!("{name} ({ip})")));
                    }
                    nets.push((n, Some(name.clone())));
                }
            }
        }
    }
    let total: u128 = nets.iter().fold(0u128, |t, (n, _)| t.saturating_add(n.size()));
    if total > max_hosts as u128 {
        let shown = if total == u128::MAX { "2^128".to_string() } else { total.to_string() };
        return Err(format!("{shown} addresses is more than --max-hosts {max_hosts}: narrow the range, or raise --max-hosts (at most {MAX_HOSTS_CEILING})"));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for (n, name) in nets {
        for ip in n.hosts() {
            if seen.insert(ip) {
                out.push(Host { ip, name: name.clone() });
            }
        }
    }
    Ok(out)
}

/// `443,8443,8000-8010`, or `none` (no ports). Repeats are dropped; at most `MAX_PORTS`.
pub fn parse_ports(s: &str) -> Result<Vec<u16>, String> {
    if s.trim().eq_ignore_ascii_case("none") {
        return Ok(vec![]);
    }
    let port = |p: &str| p.trim().parse::<u16>().ok().filter(|p| *p > 0).ok_or(format!("{p:?} isn't a port (1-65535)"));
    let mut out: Vec<u16> = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (port(a)?, port(b)?),
            None => (port(part)?, port(part)?),
        };
        if a > b {
            return Err(format!("{part}: the range goes backwards"));
        }
        if (b - a) as usize >= MAX_PORTS {
            return Err(format!("{part}: more than {MAX_PORTS} ports"));
        }
        for p in a..=b {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    if out.is_empty() {
        return Err("no ports (say 'none' for none)".into());
    }
    if out.len() > MAX_PORTS {
        return Err(format!("{} ports: at most {MAX_PORTS}", out.len()));
    }
    Ok(out)
}

// ── What each port answered ───────────────────────────────────────────────────

/// The certificate a TLS port served, read from its DER.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct CertFacts {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_cn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_o: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_cn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_o: Option<String>,
    pub key: String,
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// The issuer Name is byte for byte the subject Name.
    pub self_signed: bool,
    /// `not_after` is in the past.
    pub expired: bool,
}

/// The string value of the attribute `oid` (DER bytes) in a Name.
fn name_attr(b: &[u8], start: usize, end: usize, oid: &[u8]) -> Option<String> {
    use crate::auth::children;
    for (_, s, e) in children(b, start, end) {
        for (_, s2, e2) in children(b, s, e) {
            if let [(0x06, os, oe), (_, vs, ve)] = children(b, s2, e2).as_slice() {
                if b[*os..*oe] == *oid {
                    return Some(String::from_utf8_lossy(&b[*vs..*ve]).trim().to_string()).filter(|v| !v.is_empty());
                }
            }
        }
    }
    None
}

const OID_CN: [u8; 3] = [0x55, 0x04, 0x03];
const OID_O: [u8; 3] = [0x55, 0x04, 0x0a];

/// What a leaf certificate says, `now` being an RFC 3339 time (`cbom::rfc3339`).
pub fn cert_facts(der: &[u8], now: &str) -> Option<CertFacts> {
    use crate::auth::{children, tlv};
    let info = crate::auth::parse_cert(der)?;
    let (_, cs, ce) = tlv(der, 0)?;
    let tbs = *children(der, cs, ce).first()?;
    let mut f = children(der, tbs.1, tbs.2);
    if f.first().is_some_and(|x| x.0 == 0xa0) {
        f.remove(0);
    }
    let (issuer, subject) = (*f.get(2)?, *f.get(4)?);
    let expired = info.not_after.as_deref().is_some_and(|t| t < now);
    Some(CertFacts {
        subject_cn: name_attr(der, subject.1, subject.2, &OID_CN),
        subject_o: name_attr(der, subject.1, subject.2, &OID_O),
        issuer_cn: name_attr(der, issuer.1, issuer.2, &OID_CN),
        issuer_o: name_attr(der, issuer.1, issuer.2, &OID_O),
        key: info.key,
        signature: info.signature,
        not_after: info.not_after,
        self_signed: der[issuer.1..issuer.2] == der[subject.1..subject.2],
        expired,
    })
}

/// One open port and what its check found.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct PortResult {
    pub port: u16,
    /// tcp | udp
    pub transport: String,
    /// tls | ssh | dtls
    pub service: String,
    /// yes | no | mixed | unknown
    pub post_quantum: String,
    /// The check's verdict code (`scan::verdict_code`, or the SSH check's).
    pub verdict: String,
    /// The check's cause code.
    pub cause: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// "TLS 1.3", "TLS 1.2", "DTLS 1.2", "SSH-2.0": the version the server answered with.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The TLS library, from the fingerprint (a port that isn't post-quantum only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    /// The fingerprint's first piece of evidence for `library`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_evidence: Option<String>,
    /// The SSH identification line, as sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_banner: Option<String>,
    /// The HTTP Server header (fetched only when the device was given by name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_header: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<CertFacts>,
    pub headline: String,
}

impl PortResult {
    fn tag(&self) -> String {
        format!("{}/{}", self.port, self.transport)
    }
}

fn pq_of(v: Verdict) -> &'static str {
    match v {
        Verdict::Pq | Verdict::PqWithWarning => "yes",
        Verdict::Mixed => "mixed",
        Verdict::NotPq | Verdict::NoTls13 => "no",
        Verdict::Broken | Verdict::Unreachable => "unknown",
    }
}

fn tls_version_name(v: u16) -> String {
    match v {
        0x0304 => "TLS 1.3".into(),
        0x0303 => "TLS 1.2".into(),
        0x0302 => "TLS 1.1".into(),
        0x0301 => "TLS 1.0".into(),
        v => format!("0x{v:04x}"),
    }
}

/// A TLS check's report as a port result (`cert` read separately).
pub fn tls_result(r: &Report, cert: Option<CertFacts>) -> PortResult {
    let m = r.remedy.as_ref();
    PortResult {
        port: r.port,
        transport: "tcp".into(),
        service: "tls".into(),
        post_quantum: pq_of(r.verdict).into(),
        verdict: scan::verdict_code(r.verdict).into(),
        cause: r.cause_code.code().into(),
        group: r.group.clone(),
        version: r.fingerprint.tls_version.map(tls_version_name),
        library: m.and_then(|m| m.library.as_ref()).map(|l| l.display()),
        library_evidence: m.filter(|m| m.library.is_some()).and_then(|m| m.evidence.first().cloned()),
        ssh_banner: None,
        server_header: r.fingerprint.server_header.clone(),
        cert,
        headline: r.headline.clone(),
    }
}

pub fn ssh_result(r: &crate::ssh::SshReport) -> PortResult {
    PortResult {
        port: r.port,
        transport: "tcp".into(),
        service: "ssh".into(),
        post_quantum: match r.verdict {
            SshVerdict::Pq => "yes",
            SshVerdict::DraftOnly | SshVerdict::NotPq => "no",
            SshVerdict::Unreachable => "unknown",
        }
        .into(),
        verdict: Record::from_ssh(r).verdict,
        cause: r.cause_code.clone(),
        group: r.group.clone(),
        version: r.ident.as_ref().map(|i| format!("SSH-{}", i.proto)),
        ssh_banner: r.ident.as_ref().map(|i| i.line.clone()),
        // Not post-quantum: what it offers instead, from its KEXINIT.
        headline: if r.verdict == SshVerdict::Pq || r.kex.is_empty() {
            r.headline.clone()
        } else {
            let kex: Vec<&str> = r.kex.iter().take(4).map(String::as_str).collect();
            format!("{} (key exchange offered: {}{})", r.headline, kex.join(", "), if r.kex.len() > 4 { ", …" } else { "" })
        },
        ..Default::default()
    }
}

/// A cause code for a DTLS report (the dtls check has none of its own): for `diff`.
fn dtls_cause(r: &crate::dtls::DtlsReport) -> &'static str {
    match (r.verdict, r.version.as_deref()) {
        (Verdict::Pq, _) => "dtls-pq",
        (Verdict::NoTls13, Some("DTLS 1.2")) => "dtls12-only",
        (Verdict::NoTls13, _) => "dtls-no-handshake",
        (Verdict::NotPq, _) => "dtls13-classical",
        (Verdict::Unreachable, _) => "dtls-no-reply",
        _ => "dtls-unknown",
    }
}

pub fn dtls_result(port: u16, r: &crate::dtls::DtlsReport) -> PortResult {
    PortResult {
        port,
        transport: "udp".into(),
        service: "dtls".into(),
        post_quantum: pq_of(r.verdict).into(),
        verdict: scan::verdict_code(r.verdict).into(),
        cause: dtls_cause(r).into(),
        group: r.group.clone(),
        version: r.version.clone(),
        headline: r.headline.clone(),
        ..Default::default()
    }
}

pub fn dtls_record(host: &Host, port: u16, r: &crate::dtls::DtlsReport, ms: u64) -> Record {
    Record {
        host: host.label(),
        port,
        ip: Some(host.ip.to_string()),
        verdict: scan::verdict_code(r.verdict).into(),
        cause: dtls_cause(r).into(),
        group: r.group.clone(),
        headline: r.headline.clone(),
        checked_at: crate::now_ms(),
        ms,
        protocol: Some("dtls".into()),
        pqdoctor_version: scan::this_version(),
        ..Default::default()
    }
}

// ── Hints and findings ─────────────────────────────────────────────────────────

/// What the device may be, with the evidence it was read from.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Hint {
    pub value: String,
    /// certificate | ssh-banner | server-header | tls-library
    pub source: String,
    pub port: String,
    pub evidence: String,
}

/// A certificate CN that names nothing: an address, localhost, or the address/name checked.
fn uninformative_cn(cn: &str, host: &Host) -> bool {
    let c = cn.trim().trim_start_matches('[').trim_end_matches(']');
    c.parse::<IpAddr>().is_ok() || c.eq_ignore_ascii_case("localhost") || host.name.as_deref().is_some_and(|n| n.eq_ignore_ascii_case(c))
}

/// Every hint the evidence gives, strongest first: the certificate subject, the SSH banner, the
/// HTTP Server header, the TLS library. Nothing else is used.
pub fn hints(host: &Host, ports: &[PortResult]) -> Vec<Hint> {
    let mut out: Vec<Hint> = Vec::new();
    let mut push = |h: Hint| {
        if !out.iter().any(|x| x.value == h.value) {
            out.push(h);
        }
    };
    for p in ports {
        let Some(c) = &p.cert else { continue };
        let cn = c.subject_cn.as_deref().filter(|cn| !uninformative_cn(cn, host));
        let parts: Vec<&str> = [c.subject_o.as_deref(), cn].into_iter().flatten().collect();
        if parts.is_empty() {
            continue;
        }
        let mut ev = vec![];
        if let Some(o) = &c.subject_o {
            ev.push(format!("O={o}"));
        }
        if let Some(cn) = &c.subject_cn {
            ev.push(format!("CN={cn}"));
        }
        push(Hint { value: parts.join(" · "), source: "certificate".into(), port: p.tag(), evidence: format!("certificate subject on {}: {}{}", p.tag(), ev.join(", "), if c.self_signed { " (self-signed)" } else { "" }) });
    }
    for p in ports {
        let Some(line) = &p.ssh_banner else { continue };
        let software = line.splitn(3, '-').nth(2).unwrap_or(line).trim();
        let value = if software.to_ascii_lowercase().starts_with("dropbear") {
            format!("{} (Dropbear SSH, made for embedded systems)", software.split_whitespace().next().unwrap_or(software))
        } else {
            software.to_string()
        };
        push(Hint { value, source: "ssh-banner".into(), port: p.tag(), evidence: format!("SSH banner on {}: {line}", p.tag()) });
    }
    for p in ports {
        let Some(s) = p.server_header.as_deref().map(str::trim).filter(|s| !s.is_empty()) else { continue };
        push(Hint { value: s.to_string(), source: "server-header".into(), port: p.tag(), evidence: format!("HTTP Server header for {}: {s}", p.tag()) });
    }
    for p in ports {
        let Some(l) = &p.library else { continue };
        let ev = p.library_evidence.clone().unwrap_or_else(|| "the TLS fingerprint".into());
        push(Hint { value: format!("TLS library: {l}"), source: "tls-library".into(), port: p.tag(), evidence: format!("TLS fingerprint on {}: {ev}", p.tag()) });
    }
    out
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// no-pq | pq-some-ports | no-tls13 | dtls12-only | ssh-kex-classical | cert-expired |
    /// cert-self-signed | not-determined
    pub code: String,
    pub text: String,
}

fn tags(ports: &[&PortResult]) -> String {
    ports.iter().map(|p| p.tag()).collect::<Vec<_>>().join(", ")
}

/// The device's findings, from its port results alone.
pub fn findings(ports: &[PortResult]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut f = |code: &str, text: String| out.push(Finding { code: code.into(), text });
    let yes: Vec<&PortResult> = ports.iter().filter(|p| p.post_quantum == "yes").collect();
    let not: Vec<&PortResult> = ports.iter().filter(|p| matches!(p.post_quantum.as_str(), "no" | "mixed")).collect();
    if yes.is_empty() && !not.is_empty() {
        f("no-pq", format!("No post-quantum key exchange on any port ({} checked: {})", not.len(), tags(&not)));
    } else if !yes.is_empty() && !not.is_empty() {
        f("pq-some-ports", format!("Post-quantum on some ports only: {}; not on {}", tags(&yes), tags(&not)));
    }
    for p in ports {
        match (p.service.as_str(), p.verdict.as_str()) {
            ("tls", "noTls13") => f("no-tls13", format!("{} answers {} at most: post-quantum key exchange needs TLS 1.3", p.tag(), p.version.as_deref().unwrap_or("below TLS 1.3"))),
            ("dtls", _) if p.cause == "dtls12-only" => f("dtls12-only", format!("DTLS 1.2 only on {}: no post-quantum option exists in DTLS 1.2 (it needs DTLS 1.3)", p.tag())),
            ("ssh", _) if p.post_quantum == "no" => f("ssh-kex-classical", format!("SSH key exchange classical on {}: {}", p.tag(), p.headline)),
            _ => {}
        }
        if let Some(c) = &p.cert {
            if c.expired {
                f("cert-expired", format!("Certificate expired on {} (valid until {})", p.tag(), c.not_after.as_deref().unwrap_or("?")));
            }
            if c.self_signed {
                let who = c.subject_cn.as_deref().or(c.subject_o.as_deref()).map(|s| format!(" ({s})")).unwrap_or_default();
                f("cert-self-signed", format!("Self-signed certificate on {}{who}: clients can't tell it from an impostor's unless it is pinned", p.tag()));
            }
        }
        if p.post_quantum == "unknown" {
            f("not-determined", format!("{} {}: not determined ({})", p.tag(), p.service, p.headline));
        }
    }
    out
}

// ── The sweep ──────────────────────────────────────────────────────────────────

/// `items` through `f` on at most `workers` threads; results in input order. A panic in `f` (a
/// parser bug on some device's bytes) is caught by the callers, as in a scan.
fn pool<T: Send, R: Send>(items: Vec<T>, workers: usize, f: impl Fn(T) -> R + Sync) -> Vec<R> {
    let n = items.len();
    let queue = Mutex::new(items.into_iter().enumerate());
    let out: Mutex<Vec<Option<R>>> = Mutex::new((0..n).map(|_| None).collect());
    let f = &f;
    std::thread::scope(|s| {
        for _ in 0..workers.clamp(1, n.max(1)) {
            s.spawn(|| loop {
                let Some((i, t)) = queue.lock().unwrap().next() else { break };
                let r = f(t);
                out.lock().unwrap()[i] = Some(r);
            });
        }
    });
    out.into_inner().unwrap().into_iter().map(|r| r.expect("every item ran")).collect()
}

/// What a TCP connect found: closed (None), or open with the first line the server sent on its
/// own (an SSH identification), if any.
fn tcp_probe(addr: SocketAddr, timeout: Duration) -> Option<Option<String>> {
    let mut s = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = s.set_read_timeout(Some(timeout.min(Duration::from_millis(500))));
    let mut buf = [0u8; 256];
    let banner = match s.read(&mut buf) {
        Ok(n) if n > 0 => Some(String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or("").trim().to_string()),
        _ => None,
    };
    let _ = s.shutdown(std::net::Shutdown::Both);
    Some(banner)
}

/// One DTLS hello (DTLS 1.3 / 1.2, classical groups): does anything answer on this UDP port?
fn udp_answers(addr: SocketAddr, timeout: Duration) -> bool {
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let Ok(sock) = UdpSocket::bind(bind).and_then(|s| s.connect(addr).map(|_| s)) else { return false };
    let (r, ..) = crate::dtls::probe(&sock, &None, true, &[crate::X25519, crate::SECP256R1, crate::SECP384R1], &[crate::X25519], timeout);
    !r.silent()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    Tls,
    Ssh,
    Dtls,
}

/// The check options for one TLS port: the scan set (key exchange probes) with the library
/// fingerprint on and no re-probes; the certificate is read by `read_cert` in one connection.
pub fn tls_options() -> Options {
    Options { http_header: true, auth: false, trust: false, groups: false, fingerprint: true, confirm: false, normal_profile: false, reprobe: 0, all_addresses: false, starttls: StarttlsMode::Auto, ..Options::default() }
}

/// The leaf certificate in one more connection: the certificate probe for TLS 1.3, one TLS 1.2
/// hello otherwise (the chain is in plaintext there).
fn read_cert(host: &Host, port: u16, r: &Report, opts: &Options) -> Option<CertFacts> {
    let ep = crate::Endpoint::new(&host.label(), SocketAddr::new(host.ip, port), None);
    let starttls = opts.starttls.resolve(port);
    let sni = host.name.clone();
    std::thread::sleep(Duration::from_millis(120));
    let ders = match r.fingerprint.tls_version? {
        0x0304 => crate::auth::cert_probe_at(&ep, starttls, &sni, &crate::auth::cert_control_offer()).1,
        _ => crate::audit::tls12_chain(&ep, starttls, &sni),
    };
    cert_facts(ders.first()?, &crate::cbom::rfc3339(crate::now_ms()))
}

fn caught<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|p| {
        let why = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
        format!("pqdoctor hit an internal error checking this port (please report it): {why}")
    })
}

/// Checks one open port: (its result, its scan record).
fn check_port(host: &Host, port: u16, svc: Service, opts: &Options) -> (PortResult, Record) {
    let label = host.label();
    let addr = SocketAddr::new(host.ip, port);
    let started = std::time::Instant::now();
    let failed = |svc: &str, transport: &str, e: String| {
        let mut rec = Record::error(&Target { host: label.clone(), port }, e.clone());
        rec.ip = Some(host.ip.to_string());
        rec.protocol = (svc != "tls").then(|| svc.to_string());
        (PortResult { port, transport: transport.into(), service: svc.into(), post_quantum: "unknown".into(), verdict: "error".into(), cause: "error".into(), headline: e, ..Default::default() }, rec)
    };
    match svc {
        Service::Ssh => match caught(|| crate::ssh::check_addr(&label, port, addr)) {
            Ok(r) => {
                let mut rec = Record::from_ssh(&r);
                rec.host = label.clone();
                (ssh_result(&r), rec)
            }
            Err(e) => failed("ssh", "tcp", e),
        },
        Service::Dtls => match caught(|| crate::dtls::check_addr(&host.name, addr)) {
            Ok(r) => (dtls_result(port, &r), dtls_record(host, port, &r, started.elapsed().as_millis() as u64)),
            Err(e) => failed("dtls", "udp", e),
        },
        Service::Tls => match caught(|| crate::check_addr(&label, port, addr, opts).map(|r| {
            let cert = read_cert(host, port, &r, opts);
            (r, cert)
        })) {
            Ok(Ok((r, cert))) => {
                let mut rec = Record::from_report(&r);
                if let Some(c) = &cert {
                    rec.leaf_key = Some(c.key.clone());
                    rec.chain = Some(vec![ChainEntry { subject: c.subject_cn.clone(), issuer: c.issuer_cn.clone(), key: c.key.clone(), signature: c.signature.clone(), not_after: c.not_after.clone() }]);
                }
                (tls_result(&r, cert), rec)
            }
            Ok(Err(e)) | Err(e) => failed("tls", "tcp", e),
        },
    }
}

/// One device: an address with at least one open service.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Device {
    pub address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub ports: Vec<PortResult>,
    /// The strongest hint (the first of `hints`), or none.
    pub hint: Option<Hint>,
    pub hints: Vec<Hint>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    /// Addresses swept.
    pub addresses: usize,
    /// Addresses with at least one open service.
    pub devices: usize,
    pub services: usize,
    pub tls: usize,
    pub ssh: usize,
    pub dtls: usize,
    /// Services by post-quantum answer.
    pub pq_yes: usize,
    pub pq_no: usize,
    pub pq_mixed: usize,
    pub pq_unknown: usize,
    /// Devices post-quantum on every service that answered.
    pub devices_all_pq: usize,
    pub devices_no_pq: usize,
    pub devices_some_pq: usize,
    /// Findings by code, most first.
    pub findings: Vec<(String, usize)>,
}

pub fn summarize(addresses: usize, devices: &[Device]) -> Summary {
    let ports: Vec<&PortResult> = devices.iter().flat_map(|d| &d.ports).collect();
    let n = |f: &dyn Fn(&PortResult) -> bool| ports.iter().filter(|p| f(p)).count();
    let has = |d: &Device, code: &str| d.findings.iter().any(|f| f.code == code);
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    for f in devices.iter().flat_map(|d| &d.findings) {
        *by.entry(f.code.clone()).or_default() += 1;
    }
    let mut findings: Vec<(String, usize)> = by.into_iter().collect();
    findings.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    Summary {
        addresses,
        devices: devices.len(),
        services: ports.len(),
        tls: n(&|p| p.service == "tls"),
        ssh: n(&|p| p.service == "ssh"),
        dtls: n(&|p| p.service == "dtls"),
        pq_yes: n(&|p| p.post_quantum == "yes"),
        pq_no: n(&|p| p.post_quantum == "no"),
        pq_mixed: n(&|p| p.post_quantum == "mixed"),
        pq_unknown: n(&|p| p.post_quantum == "unknown"),
        devices_all_pq: devices.iter().filter(|d| d.ports.iter().any(|p| p.post_quantum == "yes") && d.ports.iter().all(|p| matches!(p.post_quantum.as_str(), "yes" | "unknown"))).count(),
        devices_no_pq: devices.iter().filter(|d| has(d, "no-pq")).count(),
        devices_some_pq: devices.iter().filter(|d| has(d, "pq-some-ports")).count(),
        findings,
    }
}

pub struct Sweep {
    pub hosts: Vec<Host>,
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
    pub concurrency: usize,
    pub timeout: Duration,
}

/// Sweeps every host's ports, then checks every open port: the devices (sorted by address) and
/// one scan record per service.
pub fn run(sw: &Sweep, progress: bool) -> (Vec<Device>, Vec<Record>) {
    let mut jobs: Vec<(usize, u16, bool)> = Vec::new();
    for (i, _) in sw.hosts.iter().enumerate() {
        jobs.extend(sw.tcp.iter().map(|p| (i, *p, false)));
        jobs.extend(sw.udp.iter().map(|p| (i, *p, true)));
    }
    let total = jobs.len();
    let done = Mutex::new(0usize);
    let found = pool(jobs, sw.concurrency, |(i, port, udp)| {
        let addr = SocketAddr::new(sw.hosts[i].ip, port);
        let svc = if udp {
            udp_answers(addr, sw.timeout).then_some(Service::Dtls)
        } else {
            tcp_probe(addr, sw.timeout).map(|banner| if port == 22 || banner.as_deref().is_some_and(|b| b.starts_with("SSH-")) { Service::Ssh } else { Service::Tls })
        };
        if progress {
            let mut d = done.lock().unwrap();
            *d += 1;
            if d.is_multiple_of(64) || *d == total {
                eprint!("\r  swept {d}/{total} ports");
            }
        }
        (i, port, svc)
    });
    if progress && total > 0 {
        eprintln!();
    }
    let mut per_host: BTreeMap<usize, Vec<(u16, Service)>> = BTreeMap::new();
    for (i, port, svc) in found {
        if let Some(s) = svc {
            per_host.entry(i).or_default().push((port, s));
        }
    }
    if progress {
        eprintln!("pqdoctor devices: {} open services on {} addresses; checking them", per_host.values().map(Vec::len).sum::<usize>(), per_host.len());
    }
    let opts = tls_options();
    let checked = pool(per_host.into_iter().collect::<Vec<_>>(), sw.concurrency.min(scan::MAX_CONCURRENCY), |(i, open)| {
        let host = &sw.hosts[i];
        let (ports, records): (Vec<PortResult>, Vec<Record>) = open.into_iter().map(|(port, svc)| check_port(host, port, svc, &opts)).unzip();
        let hints = hints(host, &ports);
        let device = Device { address: host.ip.to_string(), name: host.name.clone(), findings: findings(&ports), hint: hints.first().cloned(), hints, ports };
        (device, records)
    });
    let mut devices = Vec::new();
    let mut records = Vec::new();
    for (d, r) in checked {
        devices.push(d);
        records.extend(r);
    }
    devices.sort_by_key(|d| d.address.parse::<IpAddr>().ok());
    (devices, records)
}

// ── Output ─────────────────────────────────────────────────────────────────────

pub fn render(devices: &[Device], s: &Summary) -> String {
    let mut o = String::new();
    for d in devices {
        o += &format!("\n{}{}\n", d.address, d.name.as_deref().map(|n| format!(" ({n})")).unwrap_or_default());
        for p in &d.ports {
            let cert = p.cert.as_ref().map(|c| {
                let mut v = vec![];
                if c.self_signed {
                    v.push("self-signed");
                }
                if c.expired {
                    v.push("expired");
                }
                format!("  cert {}", if v.is_empty() { "ok".to_string() } else { v.join(", ") })
            });
            o += &format!(
                "  {:<10} {:<4}  post-quantum {:<7}  {:<16}  {:<9}  {}{}{}\n",
                p.tag(),
                p.service,
                p.post_quantum,
                p.group.as_deref().unwrap_or("-"),
                p.version.as_deref().unwrap_or("-"),
                p.cause,
                p.library.as_deref().map(|l| format!("  library {l}")).unwrap_or_default(),
                cert.unwrap_or_default()
            );
        }
        match &d.hint {
            Some(h) => o += &format!("  hint: {} (from {})\n", h.value, h.evidence),
            None => o += "  hint: none (nothing in the certificate, banner, Server header or fingerprint names it)\n",
        }
        for h in d.hints.iter().skip(1) {
            o += &format!("        also {} (from {})\n", h.value, h.evidence);
        }
        for f in &d.findings {
            o += &format!("  · {}\n", f.text);
        }
    }
    o += &format!(
        "\npqdoctor devices: {} addresses swept, {} with open services; {} services ({} TLS, {} SSH, {} DTLS): post-quantum {} yes, {} no, {} mixed, {} not determined\n",
        s.addresses, s.devices, s.services, s.tls, s.ssh, s.dtls, s.pq_yes, s.pq_no, s.pq_mixed, s.pq_unknown
    );
    o += &format!("  devices: {} post-quantum on every service, {} on some ports only, {} on none\n", s.devices_all_pq, s.devices_some_pq, s.devices_no_pq);
    for (code, k) in &s.findings {
        o += &format!("  {code:<20} {k}\n");
    }
    o
}

// ── The command ────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct Args {
    pub inputs: Vec<String>,
    pub tcp: Vec<u16>,
    pub udp: Vec<u16>,
    pub max_hosts: usize,
    pub allow_public: bool,
    pub concurrency: usize,
    pub timeout_ms: u64,
    pub json: bool,
    pub jsonl: Option<String>,
    pub help: bool,
}

pub fn parse_args(argv: &[String]) -> Result<Args, String> {
    let mut a = Args { inputs: vec![], tcp: DEFAULT_TCP_PORTS.to_vec(), udp: DEFAULT_UDP_PORTS.to_vec(), max_hosts: DEFAULT_MAX_HOSTS, allow_public: false, concurrency: DEFAULT_CONCURRENCY, timeout_ms: DEFAULT_TIMEOUT_MS, json: false, jsonl: None, help: false };
    let mut it = argv.iter();
    while let Some(arg) = it.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        let mut value = |name: &str| -> Result<String, String> { inline.clone().or_else(|| it.next().cloned()).ok_or(format!("{name} needs a value")) };
        match flag {
            "-h" | "--help" => a.help = true,
            "--ports" => a.tcp = parse_ports(&value(flag)?).map_err(|e| format!("--ports: {e}"))?,
            "--udp-ports" => a.udp = parse_ports(&value(flag)?).map_err(|e| format!("--udp-ports: {e}"))?,
            "--max-hosts" => a.max_hosts = value(flag)?.parse().ok().filter(|n| (1..=MAX_HOSTS_CEILING).contains(n)).ok_or(format!("--max-hosts must be 1 to {MAX_HOSTS_CEILING}"))?,
            "--allow-public" => a.allow_public = true,
            "--concurrency" => a.concurrency = value(flag)?.parse().ok().filter(|n| (1..=MAX_CONCURRENCY).contains(n)).ok_or(format!("--concurrency must be 1 to {MAX_CONCURRENCY}"))?,
            "--timeout" => a.timeout_ms = value(flag)?.trim_end_matches("ms").parse().ok().filter(|n| (50..=10_000).contains(n)).ok_or("--timeout must be 50 to 10000 (milliseconds)")?,
            "--json" => a.json = true,
            "--jsonl" => a.jsonl = Some(value(flag)?),
            f if f.starts_with('-') && f.len() > 1 => return Err(format!("unknown option {f} (pqdoctor devices --help)")),
            _ => a.inputs.push(arg.clone()),
        }
    }
    if a.tcp.is_empty() && a.udp.is_empty() {
        return Err("--ports none and --udp-ports none leave nothing to check".into());
    }
    Ok(a)
}

fn resolve_name(name: &str) -> Result<Vec<IpAddr>, String> {
    crate::resolve_retry(name, 0).map(|v| v.into_iter().map(|a| a.ip()).collect())
}

pub fn main(argv: &[String]) -> ExitCode {
    let a = match parse_args(argv) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("pqdoctor devices: {e}");
            return ExitCode::from(64);
        }
    };
    if a.help || a.inputs.is_empty() {
        print!("{HELP}");
        return if a.help { ExitCode::SUCCESS } else { ExitCode::from(64) };
    }
    let inputs = match parse_inputs(&a.inputs, |p| std::fs::metadata(p).ok().filter(|m| m.is_file()).and_then(|_| std::fs::read_to_string(p).ok())) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("pqdoctor devices: {e}");
            return ExitCode::from(64);
        }
    };
    let hosts = match expand(&inputs, a.max_hosts, a.allow_public, resolve_name) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("pqdoctor devices: {e}");
            return ExitCode::from(64);
        }
    };
    let progress = std::io::stderr().is_terminal() || !a.json;
    if progress {
        eprintln!(
            "pqdoctor devices: {} addresses · TCP {} · UDP {} · {} connections at a time · {} ms timeout",
            hosts.len(),
            if a.tcp.is_empty() { "none".into() } else { a.tcp.iter().map(u16::to_string).collect::<Vec<_>>().join(",") },
            if a.udp.is_empty() { "none".into() } else { a.udp.iter().map(u16::to_string).collect::<Vec<_>>().join(",") },
            a.concurrency,
            a.timeout_ms
        );
    }
    let sw = Sweep { hosts, tcp: a.tcp.clone(), udp: a.udp.clone(), concurrency: a.concurrency, timeout: Duration::from_millis(a.timeout_ms) };
    let (devices, records) = run(&sw, progress);
    let summary = summarize(sw.hosts.len(), &devices);
    if let Some(path) = &a.jsonl {
        if let Err(e) = crate::history::write_jsonl_atomic(std::path::Path::new(path), &records) {
            eprintln!("pqdoctor devices: {e}");
            return ExitCode::from(2);
        }
    }
    if a.json {
        let doc = serde_json::json!({
            "pqdoctorVersion": env!("CARGO_PKG_VERSION"),
            "inputs": a.inputs,
            "tcpPorts": a.tcp,
            "udpPorts": a.udp,
            "devices": devices,
            "summary": summary,
        });
        println!("{}", serde_json::to_string_pretty(&doc).unwrap());
    } else {
        print!("{}", render(&devices, &summary));
    }
    if summary.pq_no + summary.pq_mixed > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn net(s: &str) -> Input {
        Input::Net(Net::parse(s).unwrap())
    }
    fn no_dns(_: &str) -> Result<Vec<IpAddr>, String> {
        Err("no DNS in tests".into())
    }

    #[test]
    fn cidr_expansion_v4_and_v6() {
        let n = Net::parse("192.168.7.9/24").unwrap();
        assert_eq!(n.to_string(), "192.168.7.0/24", "host bits cleared");
        assert_eq!(n.size(), 254);
        let h = n.hosts();
        assert_eq!((h.len(), h[0], h[253]), (254, ip("192.168.7.1"), ip("192.168.7.254")), "network and broadcast left out");
        assert_eq!(Net::parse("10.0.0.0/31").unwrap().hosts(), vec![ip("10.0.0.0"), ip("10.0.0.1")]);
        assert_eq!(Net::parse("10.0.0.5").unwrap().hosts(), vec![ip("10.0.0.5")]);
        assert_eq!(Net::parse("10.0.0.0/30").unwrap().size(), 2);
        let v6 = Net::parse("fd00:1::ff/120").unwrap();
        assert_eq!((v6.size(), v6.hosts()[0], v6.hosts()[255]), (256, ip("fd00:1::"), ip("fd00:1::ff")));
        assert_eq!(Net::parse("[fd00::7]").unwrap().hosts(), vec![ip("fd00::7")]);
        assert_eq!(Net::parse("::/0").unwrap().size(), u128::MAX, "saturates");
        for bad in ["10.0.0.0/33", "fd00::/129", "10.0.0/24", "10.0.0.0/x", "host.lan"] {
            assert!(Net::parse(bad).is_none(), "{bad}");
        }
        // Repeats across inputs are swept once, the first wins.
        let h = expand(&[net("10.1.0.0/30"), net("10.1.0.1"), net("10.1.0.3")], 1024, false, no_dns).unwrap();
        assert_eq!(h.iter().map(|h| h.ip).collect::<Vec<_>>(), vec![ip("10.1.0.1"), ip("10.1.0.2"), ip("10.1.0.3")]);
    }

    #[test]
    fn caps_are_counted_before_expanding() {
        let e = expand(&[net("10.0.0.0/16")], DEFAULT_MAX_HOSTS, false, no_dns).unwrap_err();
        assert!(e.contains("65534 addresses is more than --max-hosts 1024"), "{e}");
        assert_eq!(expand(&[net("10.0.0.0/16")], MAX_HOSTS_CEILING, false, no_dns).unwrap().len(), 65534);
        // Two /23s: 510 + 510 is over 1000.
        assert!(expand(&[net("10.0.0.0/23"), net("10.0.2.0/23")], 1000, false, no_dns).is_err());
        // A /64 is refused without being enumerated.
        let e = expand(&[net("fd00::/64")], MAX_HOSTS_CEILING, false, no_dns).unwrap_err();
        assert!(e.contains("18446744073709551616 addresses"), "{e}");
        assert!(expand(&[net("::/0")], MAX_HOSTS_CEILING, true, no_dns).unwrap_err().contains("2^128 addresses"));
    }

    #[test]
    fn public_ranges_are_refused_without_allow_public() {
        for ok in ["10.0.0.0/8", "172.16.5.0/24", "172.31.255.255", "192.168.1.0/24", "100.64.0.0/24", "169.254.1.0/28", "127.0.0.1", "fd12:3456::/120", "fe80::/120", "::1"] {
            assert!(is_local(&Net::parse(ok).unwrap()), "{ok}");
        }
        for public in ["8.8.8.0/24", "172.32.0.0/24", "172.15.255.0/24", "100.128.0.1", "192.169.0.0/24", "0.0.0.0/0", "10.0.0.0/7", "2001:db8::/120", "2606:4700::1", "::/0", "fc00::/6"] {
            let n = Net::parse(public).unwrap();
            assert!(!is_local(&n), "{public}");
            let e = expand(&[Input::Net(n)], MAX_HOSTS_CEILING, false, no_dns).unwrap_err();
            assert!(e.contains("--allow-public") && e.contains("yours"), "{public}: {e}");
        }
        // The refusal comes before the size: 0.0.0.0/0 is "public", not "too many".
        assert!(expand(&[net("0.0.0.0/0")], 1024, false, no_dns).unwrap_err().contains("isn't in a private or local range"));
        assert_eq!(expand(&[net("198.51.100.0/30")], 1024, true, no_dns).unwrap().len(), 2, "allowed when asked");
        // A name is judged by every address it resolves to.
        let dns = |n: &str| -> Result<Vec<IpAddr>, String> {
            Ok(match n {
                "cam.lan" => vec![ip("192.168.1.20")],
                "split.lan" => vec![ip("192.168.1.21"), ip("203.0.113.9")],
                _ => vec![],
            })
        };
        let h = expand(&[Input::Name("cam.lan".into())], 1024, false, dns).unwrap();
        assert_eq!(h, vec![Host { ip: ip("192.168.1.20"), name: Some("cam.lan".into()) }]);
        assert!(expand(&[Input::Name("split.lan".into())], 1024, false, dns).unwrap_err().contains("split.lan (203.0.113.9)"));
        assert!(expand(&[Input::Name("none.lan".into())], 1024, false, dns).unwrap_err().contains("no addresses"));
    }

    #[test]
    fn inputs_from_arguments_and_files() {
        let files = |p: &str| (p == "lan.txt").then(|| "# my lan\n192.168.1.0/30\n\ncam.lan   # the camera\nfd00::5\n".to_string());
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let got = parse_inputs(&args(&["10.0.0.1", "lan.txt", "printer.lan"]), files).unwrap();
        assert_eq!(got, vec![net("10.0.0.1"), net("192.168.1.0/30"), Input::Name("cam.lan".into()), net("fd00::5"), Input::Name("printer.lan".into())]);
        assert!(parse_inputs(&args(&["nope/x"]), files).unwrap_err().contains("isn't a network"));
        assert!(parse_inputs(&args(&["10.0.0.0/40"]), files).is_err());
        assert!(parse_inputs(&args(&["a.lan:443"]), files).is_err(), "no ports in a target: --ports says which");
        let bad = |p: &str| (p == "bad.txt").then(|| "10.0.0.1\nnot a host!\n".to_string());
        assert!(parse_inputs(&args(&["bad.txt"]), bad).unwrap_err().contains("bad.txt, line 2"));
    }

    #[test]
    fn port_lists() {
        assert_eq!(parse_ports("443, 8443,443").unwrap(), vec![443, 8443]);
        assert_eq!(parse_ports("8000-8002,22").unwrap(), vec![8000, 8001, 8002, 22]);
        assert_eq!(parse_ports("none").unwrap(), Vec::<u16>::new());
        for bad in ["0", "70000", "5-3", "http", "", "1-1000"] {
            assert!(parse_ports(bad).is_err(), "{bad}");
        }
        assert_eq!(parse_ports("1-128").unwrap().len(), MAX_PORTS);
        let a = parse_args(&["10.0.0.0/24", "--ports=443,22", "--udp-ports", "none", "--timeout", "300"].map(String::from)).unwrap();
        assert_eq!((a.tcp, a.udp, a.timeout_ms, a.max_hosts), (vec![443, 22], vec![], 300, DEFAULT_MAX_HOSTS));
        assert!(parse_args(&["x", "--ports", "none", "--udp-ports", "none"].map(String::from)).is_err());
        assert!(parse_args(&["x", "--max-hosts", "70000"].map(String::from)).is_err());
        assert!(parse_args(&["x", "--concurrency", "0"].map(String::from)).is_err());
        assert!(parse_args(&["x", "--rate", "2"].map(String::from)).unwrap_err().contains("unknown option --rate"));
        let d = parse_args(&["x".to_string()]).unwrap();
        assert_eq!((d.tcp.len(), d.udp, d.concurrency, d.timeout_ms), (12, vec![5684], 64, 1000));
        assert!(d.tcp.contains(&8883) && d.tcp.contains(&22) && d.tcp.contains(&5986));
    }

    #[test]
    fn flags_table_matches_the_parser_and_help() {
        for (name, val, _) in FLAGS {
            let flag = format!("--{name}");
            assert!(HELP.contains(&format!("  {flag} ")), "{flag} missing from HELP");
            let argv: Vec<String> = match (name, val) {
                ("jsonl", _) => vec!["x".into(), flag.clone(), "/dev/null".into()],
                ("ports", _) | ("udp-ports", _) => vec!["x".into(), flag.clone(), "443".into()],
                (_, Some(_)) => vec!["x".into(), flag.clone(), "100".into()],
                (_, None) => vec!["x".into(), flag.clone()],
            };
            assert!(parse_args(&argv).is_ok(), "{flag}: {:?}", parse_args(&argv).err());
        }
        // Every option HELP lists is in the table (besides -h/--help).
        for line in HELP.lines().filter(|l| l.starts_with("  --")) {
            let name = line.trim_start().trim_start_matches("--").split([' ', ',']).next().unwrap();
            assert!(FLAGS.iter().any(|f| f.0 == name), "--{name} in HELP but not in FLAGS");
        }
    }

    fn port(port: u16, service: &str, pq: &str, verdict: &str, cause: &str) -> PortResult {
        PortResult { port, transport: if service == "dtls" { "udp" } else { "tcp" }.into(), service: service.into(), post_quantum: pq.into(), verdict: verdict.into(), cause: cause.into(), headline: format!("{service} on {port}"), ..Default::default() }
    }
    fn codes(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.code.as_str()).collect()
    }

    #[test]
    fn device_findings_from_port_results() {
        // Post-quantum on 443 only; a classical TLS 1.2 port with an expired self-signed
        // certificate; classical SSH; DTLS 1.2 only.
        let mut tls12 = port(8443, "tls", "no", "noTls13", "no-tls13");
        tls12.version = Some("TLS 1.2".into());
        tls12.cert = Some(CertFacts { subject_cn: Some("Acme X200".into()), self_signed: true, expired: true, not_after: Some("2024-01-01T00:00:00Z".into()), ..Default::default() });
        let ports = vec![port(443, "tls", "yes", "pq", "pq-preferred"), tls12, port(22, "ssh", "no", "notPq", "ssh-no-pq"), port(5684, "dtls", "no", "noTls13", "dtls12-only")];
        let f = findings(&ports);
        assert_eq!(codes(&f), ["pq-some-ports", "no-tls13", "cert-expired", "cert-self-signed", "ssh-kex-classical", "dtls12-only"]);
        assert_eq!(f[0].text, "Post-quantum on some ports only: 443/tcp; not on 8443/tcp, 22/tcp, 5684/udp");
        assert!(f[1].text.contains("TLS 1.2 at most"), "{}", f[1].text);
        assert!(f[2].text.contains("valid until 2024-01-01"));
        assert!(f[3].text.contains("(Acme X200)"));
        assert!(f[5].text.contains("no post-quantum option exists in DTLS 1.2"));

        // Nothing post-quantum anywhere.
        let f = findings(&[port(8883, "tls", "no", "notPq", "no-pq-offered"), port(22, "ssh", "no", "notPq", "ssh-no-pq")]);
        assert_eq!(codes(&f), ["no-pq", "ssh-kex-classical"]);
        assert!(f[0].text.starts_with("No post-quantum key exchange on any port (2 checked"));
        // All post-quantum: no finding. A port that couldn't be read says so and counts for
        // neither side.
        assert!(findings(&[port(443, "tls", "yes", "pq", "pq")]).is_empty());
        let f = findings(&[port(443, "tls", "yes", "pq", "pq"), port(9443, "tls", "unknown", "broken", "no-reliable-reply")]);
        assert_eq!(codes(&f), ["not-determined"]);
        // Mixed counts as not (yet) post-quantum.
        assert_eq!(codes(&findings(&[port(443, "tls", "mixed", "mixed", "pq"), port(4443, "tls", "yes", "pq", "pq")])), ["pq-some-ports"]);

        let devices = vec![
            Device { address: "10.0.0.2".into(), name: None, findings: findings(&ports), hint: None, hints: vec![], ports: ports.clone() },
            Device { address: "10.0.0.3".into(), name: None, findings: vec![], hint: None, hints: vec![], ports: vec![port(443, "tls", "yes", "pq", "pq")] },
        ];
        let s = summarize(254, &devices);
        assert_eq!((s.addresses, s.devices, s.services, s.tls, s.ssh, s.dtls), (254, 2, 5, 3, 1, 1));
        assert_eq!((s.pq_yes, s.pq_no, s.pq_mixed, s.pq_unknown), (2, 3, 0, 0));
        assert_eq!((s.devices_all_pq, s.devices_some_pq, s.devices_no_pq), (1, 1, 0));
        assert!(render(&devices, &s).contains("5 services (3 TLS, 1 SSH, 1 DTLS): post-quantum 2 yes, 3 no"));
    }

    #[test]
    fn hints_come_from_evidence_only() {
        let at = Host { ip: ip("192.168.1.20"), name: None };
        let mut vendor = port(8443, "tls", "no", "notPq", "x");
        vendor.cert = Some(CertFacts { subject_o: Some("Acme Networks".into()), subject_cn: Some("AcmeCam X200".into()), self_signed: true, ..Default::default() });
        let mut by_ip = port(443, "tls", "yes", "pq", "pq");
        by_ip.cert = Some(CertFacts { subject_cn: Some("192.168.1.20".into()), ..Default::default() });
        let mut ssh = port(22, "ssh", "no", "notPq", "ssh-no-pq");
        ssh.ssh_banner = Some("SSH-2.0-dropbear_2022.83".into());
        let mut lib = port(8883, "tls", "no", "notPq", "x");
        lib.library = Some("OpenSSL 1.1.1".into());
        lib.library_evidence = Some("Offers no ML-KEM group at all".into());
        let h = hints(&at, &[by_ip.clone(), vendor, ssh, lib]);
        assert_eq!(h.iter().map(|h| h.source.as_str()).collect::<Vec<_>>(), ["certificate", "ssh-banner", "tls-library"]);
        assert_eq!(h[0].value, "Acme Networks · AcmeCam X200");
        assert_eq!(h[0].evidence, "certificate subject on 8443/tcp: O=Acme Networks, CN=AcmeCam X200 (self-signed)");
        assert_eq!(h[1].value, "dropbear_2022.83 (Dropbear SSH, made for embedded systems)");
        assert_eq!(h[1].evidence, "SSH banner on 22/tcp: SSH-2.0-dropbear_2022.83");
        assert!(h[2].value == "TLS library: OpenSSL 1.1.1" && h[2].evidence.contains("Offers no ML-KEM"));
        // A CN that is the address, localhost or the name names nothing: no hint.
        assert!(hints(&at, &[by_ip]).is_empty());
        let mut lh = port(443, "tls", "yes", "pq", "pq");
        lh.cert = Some(CertFacts { subject_cn: Some("cam.lan".into()), ..Default::default() });
        assert!(hints(&Host { ip: ip("192.168.1.20"), name: Some("cam.lan".into()) }, &[lh.clone()]).is_empty());
        assert_eq!(hints(&at, &[lh])[0].value, "cam.lan");
        let mut ossh = port(22, "ssh", "yes", "pq", "ssh-mlkem");
        ossh.ssh_banner = Some("SSH-2.0-OpenSSH_10.0p2 Debian-7".into());
        assert_eq!(hints(&at, &[ossh])[0].value, "OpenSSH_10.0p2 Debian-7");
    }

    #[test]
    fn certificate_subject_issuer_and_dates() {
        let now = crate::cbom::rfc3339(crate::now_ms());
        let k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = rcgen::CertificateParams::new(vec![]).unwrap();
        p.distinguished_name.push(rcgen::DnType::OrganizationName, "Acme Networks");
        p.distinguished_name.push(rcgen::DnType::CommonName, "AcmeCam X200");
        p.not_before = rcgen::date_time_ymd(2019, 1, 1);
        p.not_after = rcgen::date_time_ymd(2021, 1, 1);
        let ss = p.self_signed(&k).unwrap();
        let c = cert_facts(ss.der(), &now).unwrap();
        assert_eq!((c.subject_o.as_deref(), c.subject_cn.as_deref(), c.issuer_o.as_deref()), (Some("Acme Networks"), Some("AcmeCam X200"), Some("Acme Networks")));
        assert!(c.self_signed && c.expired, "{c:?}");
        assert_eq!((c.key.as_str(), c.not_after.as_deref()), ("ec-p256", Some("2021-01-01T00:00:00Z")));
        // Signed by a CA: not self-signed; valid now.
        let ck = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut cp = rcgen::CertificateParams::new(vec![]).unwrap();
        cp.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        cp.distinguished_name.push(rcgen::DnType::CommonName, "Lab CA");
        let ca = cp.self_signed(&ck).unwrap();
        let lk = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut lp = rcgen::CertificateParams::new(vec!["nas.lan".into()]).unwrap();
        lp.distinguished_name.push(rcgen::DnType::CommonName, "nas.lan");
        let leaf = lp.signed_by(&lk, &ca, &ck).unwrap();
        let c = cert_facts(leaf.der(), &now).unwrap();
        assert_eq!((c.subject_cn.as_deref(), c.issuer_cn.as_deref(), c.subject_o.as_deref()), (Some("nas.lan"), Some("Lab CA"), None));
        assert!(!c.self_signed && !c.expired, "{c:?}");
        assert!(cert_facts(b"not a certificate", &now).is_none());
    }

    #[test]
    fn records_diff_by_protocol_host_and_port() {
        let h = Host { ip: ip("10.0.0.9"), name: None };
        let d12 = crate::dtls::DtlsReport { verdict: Verdict::NoTls13, headline: "DTLS 1.2 only: no post-quantum key exchange".into(), version: Some("DTLS 1.2".into()), group: None, probes: vec![], note: String::new() };
        let r = dtls_record(&h, 5684, &d12, 5);
        assert_eq!((r.key().as_str(), r.verdict.as_str(), r.cause.as_str()), ("dtls://10.0.0.9:5684", "noTls13", "dtls12-only"));
        let d13 = crate::dtls::DtlsReport { verdict: Verdict::Pq, version: Some("DTLS 1.3".into()), group: Some("X25519MLKEM768".into()), ..d12.clone() };
        let d = crate::history::diff(&[r], &[dtls_record(&h, 5684, &d13, 5)]);
        assert_eq!(d.fixed.len(), 1, "a firmware update that brings DTLS 1.3 with ML-KEM is a fix");
        assert_eq!(dtls_result(5684, &d12).post_quantum, "no");
    }

    #[test]
    fn pool_keeps_order_and_bounds() {
        let out = pool((0..100).collect::<Vec<u32>>(), 7, |x| x * 2);
        assert_eq!(out, (0..100).map(|x| x * 2).collect::<Vec<_>>());
        assert!(pool(Vec::<u32>::new(), 4, |x| x).is_empty());
    }

    /// The sweep end to end on loopback: one listener that sends nothing (TLS) and one that sends
    /// an SSH banner; a closed port is not a service.
    #[test]
    fn sweep_finds_open_ports_and_ssh_banners() {
        use std::io::Write;
        let tls = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ssh = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let (tp, sp) = (tls.local_addr().unwrap().port(), ssh.local_addr().unwrap().port());
        std::thread::spawn(move || {
            for s in ssh.incoming().flatten() {
                let mut s = s;
                let _ = s.write_all(b"SSH-2.0-dropbear_2022.83\r\n");
            }
        });
        std::thread::spawn(move || for _s in tls.incoming() {});
        let t = Duration::from_millis(300);
        assert_eq!(tcp_probe(SocketAddr::new(ip("127.0.0.1"), tp), t), Some(None));
        assert_eq!(tcp_probe(SocketAddr::new(ip("127.0.0.1"), sp), t), Some(Some("SSH-2.0-dropbear_2022.83".into())));
        assert_eq!(tcp_probe(SocketAddr::new(ip("127.0.0.1"), closed), t), None);
    }
}
