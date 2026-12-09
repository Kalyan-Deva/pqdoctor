//! Many hosts, politely: a target-list parser, a global start-rate pacer, a bounded worker pool,
//! and a compact one-line record per host.

use crate::{Cause, Options, Report, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Hard ceilings, whatever the flags say.
pub const MAX_CONCURRENCY: usize = 32;
pub const MAX_RATE: f64 = 20.0;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// Targets from a list: one per line, `#` comments, `host`, `host:port`, `https://host/…`, or
/// Tranco's `rank,domain` CSV. Duplicates are dropped (first wins). Returns the targets and how
/// many non-blank lines were skipped as invalid.
pub fn parse_targets(text: &str, default_port: u16) -> (Vec<Target>, usize) {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut bad = 0;
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let field = line.rsplit(',').next().unwrap_or(line).trim();
        let field = field.split_whitespace().next().unwrap_or("");
        let field = field.strip_prefix("https://").or_else(|| field.strip_prefix("http://")).unwrap_or(field);
        let field = field.split('/').next().unwrap_or("");
        // PQD-0413: `[v6]:port` and a bare IPv6 literal, read as for one host (ssh::parse_target).
        let (host, port) = if field.starts_with('[') || field.matches(':').count() > 1 {
            match crate::ssh::parse_target(field, default_port) {
                Some((h, p)) if h.parse::<IpAddr>().is_ok() => (h, p),
                _ => {
                    bad += 1;
                    continue;
                }
            }
        } else {
            match field.rsplit_once(':') {
                Some((h, p)) => match p.parse::<u16>() {
                    Ok(p) if p > 0 => (h.to_string(), p),
                    _ => {
                        bad += 1;
                        continue;
                    }
                },
                None => (field.to_string(), default_port),
            }
        };
        // An internationalized name is scanned by its ASCII form (pqdoctor's own IDNA, idn.rs).
        let Ok(host) = crate::host_input(&host).map(|n| n.ascii) else {
            bad += 1;
            continue;
        };
        if !(host.contains('.') || host.parse::<IpAddr>().is_ok()) {
            bad += 1;
            continue;
        }
        let t = Target { host, port };
        if seen.insert(t.clone()) {
            out.push(t);
        }
    }
    (out, bad)
}

/// Hosts (or parent domains) that asked not to be scanned. `example.com` also covers `www.example.com`.
pub fn excluded(host: &str, exclude: &HashSet<String>) -> bool {
    let mut h = host;
    loop {
        if exclude.contains(h) {
            return true;
        }
        match h.split_once('.') {
            Some((_, rest)) if rest.contains('.') => h = rest,
            _ => return false,
        }
    }
}

/// IP ranges that belong to CDNs (or anything else not to probe), each with a provider label.
#[derive(Debug, Default, Clone)]
pub struct Ranges {
    /// (provider, network as u128, prefix length in the u128 space)
    nets: Vec<(String, u128, u32)>,
}

fn to_u128(ip: IpAddr) -> u128 {
    match ip {
        // IPv4 lives in the IPv4-mapped space so one comparison works for both.
        IpAddr::V4(v4) => u128::from(v4.to_ipv6_mapped()),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn mask(len: u32) -> u128 {
    if len == 0 {
        0
    } else {
        u128::MAX << (128 - len)
    }
}

impl Ranges {
    /// Lines of `[provider<TAB or space>]cidr` (or a bare address); `#` comments; bad lines are ignored.
    pub fn parse(text: &str) -> Ranges {
        Ranges::parse_lines(text).0
    }
    /// `parse`, also returning the (1-based) numbers of the lines that didn't parse (PQD-1817: a
    /// dropped line is a network the file meant to keep out).
    pub fn parse_lines(text: &str) -> (Ranges, Vec<usize>) {
        let mut nets = Vec::new();
        let mut bad = Vec::new();
        for (i, line) in text.lines().enumerate() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut parts = line.split_whitespace();
            let (provider, cidr) = match (parts.next(), parts.next()) {
                (Some(p), Some(c)) => (p, c),
                (Some(c), None) => ("cdn", c),
                _ => continue,
            };
            let (addr, len) = match cidr.split_once('/') {
                Some((a, l)) => match l.parse::<u32>() {
                    Ok(l) => (a, Some(l)),
                    Err(_) => {
                        bad.push(i + 1);
                        continue;
                    }
                },
                None => (cidr, None),
            };
            let Ok(ip) = addr.parse::<IpAddr>() else {
                bad.push(i + 1);
                continue;
            };
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let len = len.unwrap_or(max);
            if len > max {
                bad.push(i + 1);
                continue;
            }
            let len = if ip.is_ipv4() { len + 96 } else { len };
            nets.push((provider.to_ascii_lowercase(), to_u128(ip) & mask(len), len));
        }
        (Ranges { nets }, bad)
    }
    pub fn len(&self) -> usize {
        self.nets.len()
    }
    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }
    pub fn provider_of(&self, ip: IpAddr) -> Option<&str> {
        let x = to_u128(ip);
        self.nets.iter().find(|(_, net, len)| x & mask(*len) == *net).map(|(p, ..)| p.as_str())
    }
}

/// The system resolver, preferring IPv4 like `check` does.
pub fn resolve(host: &str, port: u16) -> Option<SocketAddr> {
    resolve_addrs(host, port).into_iter().next()
}

/// Every address of `host`, IPv4 first, no repeats (empty when it doesn't resolve), with
/// `resolve_retry`'s retries: one miss under load must not become "no DNS".
pub fn resolve_addrs(host: &str, port: u16) -> Vec<SocketAddr> {
    crate::resolve_retry(host, port).unwrap_or_default()
}

/// `--all-addresses` in a scan: every address is probed, so every address of the lookup the probes
/// use is checked against `ranges` first. The prefilter's lookup can differ from this one
/// (round-robin, a changed record, rebinding), so its check alone isn't enough (PQD-0418).
pub fn check_all_addresses(t: &Target, ranges: Option<&Ranges>, opts: &crate::Options, resolve: impl Fn(&str, u16) -> Result<Vec<SocketAddr>, String>) -> Result<crate::Report, String> {
    let addrs = resolve(&t.host, t.port)?;
    if let Some((a, p)) = ranges.and_then(|r| addrs.iter().find_map(|a| r.provider_of(a.ip()).map(|p| (a, p)))) {
        return Err(format!("Skipped: {} is on {p}'s network (in the lookup made for probing)", a.ip()));
    }
    crate::check_addrs(&t.host, t.port, addrs, opts)
}

/// Resolves a target and decides whether to probe it: `Ok((what to probe, where))`, or a record
/// saying why not (any of its addresses in a CDN network in `ranges`, or no DNS answer). With
/// `www_fallback`, a domain with no address of its own is tried as `www.<domain>`.
pub fn prefilter(t: &Target, ranges: Option<&Ranges>, www_fallback: bool, resolve: impl Fn(&str, u16) -> Vec<SocketAddr>) -> Result<(Target, SocketAddr), Box<Record>> {
    prefilter_for(t, ranges, www_fallback, crate::Family::Both, None, resolve)
}

/// `prefilter`, keeping to `family`'s addresses (a name with none is recorded as "no-ipv6" /
/// "no-ipv4", not probed) and, with `ipv6_route == Some(false)`, recording an IPv6-only name as
/// not checked ("no-ipv6-route") instead of contacting it.
pub fn prefilter_for(t: &Target, ranges: Option<&Ranges>, www_fallback: bool, family: crate::Family, ipv6_route: Option<bool>, resolve: impl Fn(&str, u16) -> Vec<SocketAddr>) -> Result<(Target, SocketAddr), Box<Record>> {
    let mut probe = t.clone();
    let mut addrs = resolve(&t.host, t.port);
    if addrs.is_empty() && www_fallback && !t.host.starts_with("www.") && t.host.parse::<IpAddr>().is_err() {
        probe.host = format!("www.{}", t.host);
        addrs = resolve(&probe.host, t.port);
    }
    if addrs.is_empty() {
        let mut r = Record::error(t, format!("Couldn't resolve {}", t.host));
        r.cause = "dns".into();
        return Err(Box::new(r));
    }
    // Any address, not just the first: a name with one CDN address and one of its own is still
    // fronted by the CDN for the clients that land there.
    let on_cdn: Vec<(&SocketAddr, &str)> = ranges.map(|r| addrs.iter().filter_map(|a| r.provider_of(a.ip()).map(|p| (a, p))).collect()).unwrap_or_default();
    if let Some(&(addr, provider)) = on_cdn.first() {
        let of = if addrs.len() > 1 { format!(" ({} of {} addresses)", on_cdn.len(), addrs.len()) } else { String::new() };
        let mut r = Record::error(&probe, format!("Skipped: {} is on {provider}'s network{of}", addr.ip()));
        r.verdict = "skipped".into();
        r.cause = format!("cdn-{provider}");
        r.ip = Some(addr.ip().to_string());
        r.listed = (probe.host != t.host).then(|| t.host.clone());
        return Err(Box::new(r));
    }
    let listed = (probe.host != t.host).then(|| t.host.clone());
    let addrs = match crate::filter_family(&probe.host, addrs, family) {
        Ok(a) => a,
        Err(e) => {
            let mut r = Record::error(&probe, e);
            r.cause = crate::no_family_cause(&r.headline).unwrap_or("dns").into();
            r.listed = listed;
            return Err(Box::new(r));
        }
    };
    let (ok, skipped) = crate::split_unroutable(addrs, ipv6_route);
    let Some(&probe_addr) = ok.first() else {
        let mut r = Record::error(&probe, format!("Not checked: {} has only IPv6 addresses and this machine has no IPv6 route", probe.host));
        r.cause = NO_IPV6_ROUTE.into();
        r.ip = skipped.first().map(|a| a.ip().to_string());
        r.addresses = skipped.iter().take(crate::MAX_ADDRESSES).map(|a| AddressRecord::not_checked(*a)).collect();
        r.listed = listed;
        return Err(Box::new(r));
    };
    Ok((probe, probe_addr))
}

/// At most one host start per `interval`, across all workers.
pub struct Pacer {
    interval: Duration,
    next: Mutex<Instant>,
}

impl Pacer {
    pub fn new(per_second: f64) -> Pacer {
        let rate = per_second.clamp(0.01, MAX_RATE);
        Pacer { interval: Duration::from_secs_f64(1.0 / rate), next: Mutex::new(Instant::now()) }
    }
    /// Blocks until this caller's slot.
    pub fn wait(&self) {
        let slot = {
            let mut next = self.next.lock().unwrap();
            let now = Instant::now();
            let slot = (*next).max(now);
            *next = slot + self.interval;
            slot
        };
        let now = Instant::now();
        if slot > now {
            std::thread::sleep(slot - now);
        }
    }
}

/// One line of scan output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub host: String,
    /// The list entry, when a different name was probed (e.g. `www.` fallback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed: Option<String>,
    pub port: u16,
    pub ip: Option<String>,
    /// pq | pqWithWarning | mixed | notPq | noTls13 | broken | unreachable | error | skipped
    pub verdict: String,
    /// A `Cause::code()`, or "error".
    pub cause: String,
    pub group: Option<String>,
    pub prefers_pq: bool,
    pub stack: Option<String>,
    pub server: Option<String>,
    /// A CDN or edge platform named by the HTTP headers (`Fingerprint::edge`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<String>,
    /// With `--all-addresses`, every address checked: one (hostname, IP) pair each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<AddressRecord>,
    pub headline: String,
    pub checked_at: u64,
    pub ms: u64,
    /// "ssh" or "quic" for those checks; absent for TLS over TCP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    // ── `--fingerprint` (absent in older files, which still parse) ──
    /// no-mlkem-config | no-mlkem-library | no-mlkem-provider | no-mlkem-unknown
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subcause: Option<String>,
    /// The TLS library, as far as the fingerprint could tell ("OpenSSL 3.0–3.4").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// low | medium | high
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    /// The handshake's shape (TLS version, cipher, ServerHello extensions, accepted classical
    /// groups): with the IP, it tells one TLS terminator from another (`pqdoctor plan`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_sig: Option<String>,
    // ── `--auth`: certificates and ML-DSA (absent in older files and without --auth) ──
    /// serves | no-cert | ignores-offer | rejects-codepoints | unknown
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_bytes: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain_certs: Option<usize>,
    /// The leaf's key, e.g. "ec-p256", "rsa-2048".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leaf_key: Option<String>,
    /// The server's first flight with the whole chain on ML-DSA-44 (chainsize.rs), and whether it fits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa_flight: Option<usize>,
    /// fits | quic-extra-rtt | tcp-extra-rtt
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa_fit: Option<String>,
    /// Whether the scanning machine had an IPv6 route (tested before the scan when IPv6 was in
    /// scope). `false`: every IPv6 address was "not checked", so the run measured IPv4 only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipv6_route: Option<bool>,
    /// The pqdoctor release that wrote the record (PQD-1831/1368); absent in files written before
    /// 0.5.x, which still parse.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqdoctor_version: Option<String>,
    /// An internationalized host (an xn-- label): its Unicode form (pqdoctor's own IDNA, idn.rs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unicode_host: Option<String>,
    /// A label mixes Latin, Greek and Cyrillic letters: possibly a look-alike of another name.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mixed_scripts: bool,
    // ── 0.6.2 (absent in older files, which still parse) ──
    /// The report's `evidence` block (evidence.rs), as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<serde_json::Value>,
    /// The report's `confirmation` (`--confirm`), as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<serde_json::Value>,
    // ── cohort re-scan (absent in older files, which still parse) ──
    /// `--auth`: every certificate the server sent, in the order sent (the leaf first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<Vec<ChainEntry>>,
    /// `--trust`: the chain checked against the trust store, and the root it ends at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustRecord>,
    /// `--normal-profile`: what the browser-like hello got.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_profile: Option<NormalProfileRecord>,
    /// `--group-order`: whose group order a post-quantum server follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_order: Option<crate::GroupOrder>,
    /// `--size-limit`: the largest hello answered and the smallest not (bytes); `--adaptive` starts
    /// the next search there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_ok: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_failed: Option<usize>,
    /// `--middlebox`: the variants that failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub middlebox_failed: Vec<String>,
    /// More than one address checked: same, family-split, within-family, one-answered or
    /// none-answered (`consistency`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency: Option<String>,
}

/// One served certificate (`Record::chain`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct ChainEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// The certificate's own public key: "ec-p256", "rsa-2048", "ml-dsa-44", …
    pub key: String,
    /// What its issuer signed it with: "ecdsa-sha256", "rsa-sha256", …
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
}

/// `Record::trust`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct TrustRecord {
    pub verdict: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<String>,
    /// The root's key, from the trust store (the root is usually not served).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_key: Option<String>,
}

/// `Record::normal_profile`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct NormalProfileRecord {
    /// The hello's id (`NORMAL_PROFILE_ID`).
    pub profile: String,
    /// The group the server picked, or asked for when `hrr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hrr: bool,
    /// "1.3", "1.2", … when the server answered with a ServerHello.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<String>,
    pub summary: String,
}

/// `Record::trust` from the report's trust check (none in builds without the "trust" feature).
#[cfg(feature = "trust")]
fn trust_record(r: &Report) -> Option<TrustRecord> {
    r.trust.as_ref().map(|t| TrustRecord { verdict: t.verdict.clone(), anchor: t.anchor.clone(), anchor_key: t.anchor_key.clone() })
}

#[cfg(not(feature = "trust"))]
fn trust_record(_: &Report) -> Option<TrustRecord> {
    None
}

impl NormalProfileRecord {
    pub fn of(n: &crate::NormalProfile) -> NormalProfileRecord {
        let (group, hrr, tls) = match &n.result.reply {
            crate::Reply::Hello { hrr, version, group, .. } => (group.map(crate::group_name), *hrr, Some(match *version {
                0x0304 => "1.3".to_string(),
                0x0303 => "1.2".to_string(),
                v => format!("0x{v:04x}"),
            })),
            _ => (None, false, None),
        };
        NormalProfileRecord { profile: n.profile.clone(), group, hrr, tls, summary: n.result.summary.clone() }
    }
}

/// The Unicode form of an internationalized host, and the look-alike flag (none for ASCII names).
pub fn idn_of(host: &str) -> (Option<String>, bool) {
    match crate::idn::to_ascii(host) {
        Ok(n) => (n.unicode, n.mixed_scripts),
        Err(_) => (None, false),
    }
}

/// What `Record::pqdoctor_version` is set to.
pub fn this_version() -> Option<String> {
    Some(env!("CARGO_PKG_VERSION").to_string())
}

/// One address of a host in a scan record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct AddressRecord {
    pub ip: String,
    pub verdict: String,
    pub cause: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// TLS version the address answered with ("1.3", "1.2", "old").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<String>,
    /// "4" or "6" (absent in older files: derive it from `ip`, as `family()` does).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub family: String,
    /// IPv6 on a machine with no IPv6 route: listed, never contacted (verdict "unreachable",
    /// cause "no-ipv6-route"). Not a measurement of the address.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_checked: bool,
}

impl AddressRecord {
    /// "4" or "6": the field, or (older files) from the address itself.
    pub fn family(&self) -> &str {
        if self.family.is_empty() {
            crate::family_label(&self.ip)
        } else {
            &self.family
        }
    }
    /// IPv6 left alone for want of a route.
    pub fn not_checked(addr: SocketAddr) -> AddressRecord {
        AddressRecord { ip: addr.ip().to_string(), verdict: "unreachable".into(), cause: NO_IPV6_ROUTE.into(), family: crate::family_label(&addr.ip().to_string()).into(), not_checked: true, ..Default::default() }
    }
}

/// The cause for an IPv6 address (or IPv6-only host) not checked because this machine has no
/// IPv6 route.
pub const NO_IPV6_ROUTE: &str = "no-ipv6-route";

pub fn verdict_code(v: Verdict) -> &'static str {
    match v {
        Verdict::Pq => "pq",
        Verdict::PqWithWarning => "pqWithWarning",
        Verdict::NotPq => "notPq",
        Verdict::NoTls13 => "noTls13",
        Verdict::Broken => "broken",
        Verdict::Unreachable => "unreachable",
        Verdict::Mixed => "mixed",
    }
}

/// "1.3/1301/43,51/x25519,p256": TLS version, cipher, ServerHello extensions and (with
/// `--fingerprint`) the accepted classical groups. None when there was no ServerHello.
pub fn tls_sig(r: &Report) -> Option<String> {
    let v = r.fingerprint.tls_version?;
    let ver = crate::tls_version_label(v);
    let exts = r.fingerprint.extensions.iter().map(|e| e.to_string()).collect::<Vec<_>>().join(",");
    let groups = r.remedy.as_ref().and_then(|m| m.profile.as_ref()).map(|p| p.signature()).unwrap_or_default();
    Some(format!("{ver}/{:04x}/{exts}/{groups}", r.fingerprint.cipher.unwrap_or(0)))
}

impl Record {
    pub fn from_report(r: &Report) -> Record {
        Record {
            host: r.host.clone(),
            listed: None,
            port: r.port,
            ip: r.ip.clone(),
            verdict: verdict_code(r.verdict).into(),
            cause: r.cause_code.code().into(),
            group: r.group.clone(),
            prefers_pq: r.prefers_pq,
            stack: r.fingerprint.stack.clone(),
            server: r.fingerprint.server_header.clone(),
            edge: r.fingerprint.edge.clone(),
            addresses: r
                .addresses
                .iter()
                .map(|a| AddressRecord {
                    ip: a.ip.clone(),
                    verdict: if a.unreachable { "unreachable".into() } else { verdict_code(a.verdict).into() },
                    cause: if a.not_checked { NO_IPV6_ROUTE.into() } else { a.cause_code.code().into() },
                    group: a.group.clone(),
                    tls: a.tls_version.clone(),
                    family: if a.family.is_empty() { crate::family_label(&a.ip).into() } else { a.family.clone() },
                    not_checked: a.not_checked,
                })
                .collect(),
            headline: r.headline.clone(),
            checked_at: r.checked_at,
            ms: r.elapsed_ms,
            protocol: None,
            subcause: r.remedy.as_ref().map(|m| m.subcause.clone()),
            library: r.remedy.as_ref().and_then(|m| m.library.as_ref()).map(|l| l.display()),
            provider: r.remedy.as_ref().and_then(|m| m.provider.as_ref()).map(|p| p.name.clone()),
            confidence: r.remedy.as_ref().map(|m| serde_json::to_value(m.confidence).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()),
            tls_sig: tls_sig(r),
            mldsa: r.auth.as_ref().map(|a| serde_json::to_value(a.mldsa).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()),
            chain_bytes: r.auth.as_ref().filter(|a| a.chain_bytes > 0).map(|a| a.chain_bytes),
            chain_certs: r.auth.as_ref().filter(|a| !a.chain.is_empty()).map(|a| a.chain.len()),
            leaf_key: r.auth.as_ref().and_then(|a| a.chain.first()).map(|c| c.key.clone()),
            mldsa_flight: r.auth.as_ref().and_then(|a| a.size.as_ref()).map(|s| s.scenarios[1].flight_bytes),
            mldsa_fit: r.auth.as_ref().and_then(|a| a.size.as_ref()).map(|s| serde_json::to_value(s.scenarios[1].fit).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()),
            ipv6_route: None,
            pqdoctor_version: this_version(),
            unicode_host: idn_of(&r.host).0,
            mixed_scripts: idn_of(&r.host).1,
            evidence: serde_json::to_value(&r.evidence).ok(),
            confirmation: r.confirmation.as_ref().and_then(|c| serde_json::to_value(c).ok()),
            chain: r.auth.as_ref().filter(|a| !a.chain.is_empty()).map(|a| {
                a.chain.iter().map(|c| ChainEntry { subject: c.subject.clone(), issuer: c.issuer.clone(), key: c.key.clone(), signature: c.signature.clone(), not_after: c.not_after.clone() }).collect()
            }),
            trust: trust_record(r),
            normal_profile: r.normal_profile.as_ref().map(NormalProfileRecord::of),
            group_order: r.group_order.as_ref().map(|g| g.order),
            size_ok: r.size_limit.as_ref().and_then(|s| s.largest_ok),
            size_failed: r.size_limit.as_ref().and_then(|s| s.smallest_failed),
            middlebox_failed: r.middlebox.as_ref().map(|m| m.failed.clone()).unwrap_or_default(),
            consistency: r.consistency.as_ref().map(|c| c.finding.clone()),
        }
    }
    pub fn from_ssh(r: &crate::ssh::SshReport) -> Record {
        use crate::ssh::SshVerdict;
        Record {
            host: r.host.clone(),
            listed: None,
            port: r.port,
            ip: r.ip.clone(),
            verdict: match r.verdict {
                SshVerdict::Pq => "pq",
                SshVerdict::DraftOnly => "draftOnly",
                SshVerdict::NotPq => "notPq",
                SshVerdict::Unreachable => "unreachable",
            }
            .into(),
            cause: r.cause_code.clone(),
            group: r.group.clone(),
            prefers_pq: false,
            stack: r.openssh.map(|_| "openssh".to_string()),
            server: r.software.clone(),
            headline: r.headline.clone(),
            checked_at: r.checked_at,
            ms: r.elapsed_ms,
            protocol: Some("ssh".into()),
            pqdoctor_version: this_version(),
            ..Default::default()
        }
    }
    pub fn from_quic(r: &crate::quic::QuicReport) -> Record {
        Record {
            host: r.host.clone(),
            listed: None,
            port: r.port,
            ip: r.ip.clone(),
            verdict: verdict_code(r.verdict).into(),
            cause: r.cause_code.clone(),
            group: r.group.clone(),
            prefers_pq: r.prefers_pq,
            stack: None,
            server: None,
            headline: r.headline.clone(),
            checked_at: crate::now_ms(),
            ms: r.elapsed_ms,
            protocol: Some("quic".into()),
            pqdoctor_version: this_version(),
            ..Default::default()
        }
    }
    /// What `diff` and `--history` key a record by: protocol, host, port.
    pub fn key(&self) -> String {
        format!("{}{}:{}", self.protocol.as_deref().map(|p| format!("{p}://")).unwrap_or_default(), self.host, self.port)
    }
    pub fn error(t: &Target, message: String) -> Record {
        Record {
            host: t.host.clone(),
            listed: None,
            port: t.port,
            ip: None,
            verdict: "error".into(),
            cause: "error".into(),
            group: None,
            prefers_pq: false,
            stack: None,
            server: None,
            headline: message,
            checked_at: crate::now_ms(),
            ms: 0,
            protocol: None,
            pqdoctor_version: this_version(),
            ..Default::default()
        }
    }
    pub fn is_pq(&self) -> bool {
        matches!(self.verdict.as_str(), "pq" | "pqWithWarning")
    }
    /// Reachable and gave a TLS-level answer we can classify.
    pub fn is_answered(&self) -> bool {
        answered_verdict(&self.verdict)
    }
    /// Answered with TLS 1.3 (which X25519MLKEM768 needs): every verdict but `noTls13` that gets
    /// as far as a key exchange; a `broken` host counts when its ServerHello said 1.3.
    pub fn supports_tls13(&self) -> bool {
        match self.verdict.as_str() {
            "pq" | "pqWithWarning" | "mixed" | "notPq" => true,
            "broken" => self.tls_sig.as_deref().is_some_and(|s| s.starts_with("1.3")),
            _ => false,
        }
    }
    /// Every (hostname, address) pair of this record, with its family: the `addresses` list, or
    /// the one address checked.
    pub fn pairs(&self) -> Vec<AddressRecord> {
        if !self.addresses.is_empty() {
            return self.addresses.clone();
        }
        match &self.ip {
            Some(ip) => vec![AddressRecord { ip: ip.clone(), verdict: self.verdict.clone(), cause: self.cause.clone(), group: self.group.clone(), family: crate::family_label(ip).into(), not_checked: self.cause == NO_IPV6_ROUTE, ..Default::default() }],
            None => vec![],
        }
    }
    pub fn cause(&self) -> Option<Cause> {
        Cause::from_code(&self.cause)
    }
    pub fn tsv(&self) -> String {
        let o = |s: &Option<String>| s.clone().unwrap_or_else(|| "-".into());
        format!("{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}", self.host, self.port, self.verdict, self.cause, o(&self.group), o(&self.stack), self.headline.replace('\t', " "), self.protocol.as_deref().unwrap_or("tls"))
    }
}

pub const TSV_HEADER: &str = "host\tport\tverdict\tcause\tgroup\tstack\theadline\tprotocol";

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub concurrency: usize,
    /// New hosts started per second, across all workers.
    pub rate: f64,
    pub check: Options,
    /// Don't probe hosts that resolve into these ranges (they're recorded as skipped).
    pub skip: Option<Ranges>,
    pub www_fallback: bool,
    /// Only resolve and filter (verdict "resolved"); contact nothing.
    pub resolve_only: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions { concurrency: 4, rate: 2.0, check: Options::default(), skip: None, www_fallback: false, resolve_only: false }
    }
}

/// Checks every target with at most `concurrency` hosts in flight and at most `rate` new hosts a
/// second; each host's own probes stay sequential. Targets are resolved first; hosts on a skipped
/// network are recorded without being contacted (and without using a pacing slot). `on_record` is
/// called (from worker threads, one at a time) as each host finishes, in completion order.
pub fn scan<F>(targets: Vec<Target>, opts: &ScanOptions, check: impl Fn(&Target, SocketAddr, &Options) -> Result<Report, String> + Sync, on_record: F)
where
    F: FnMut(Record) + Send,
{
    let mut f = on_record;
    scan_full(targets, opts, check, move |r, _| f(r));
}

/// `scan`, also handing `on_record` the full report when the check produced one (for CBOMs and
/// rich output formats).
pub fn scan_full<F>(targets: Vec<Target>, opts: &ScanOptions, check: impl Fn(&Target, SocketAddr, &Options) -> Result<Report, String> + Sync, on_record: F)
where
    F: FnMut(Record, Option<Report>) + Send,
{
    let workers = opts.concurrency.clamp(1, MAX_CONCURRENCY).min(targets.len().max(1));
    let queue = Mutex::new(targets.into_iter());
    let pacer = Pacer::new(opts.rate);
    let sink = Arc::new(Mutex::new(on_record));
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let Some(t) = queue.lock().unwrap().next() else { break };
                let (rec, report) = match prefilter_for(&t, opts.skip.as_ref(), opts.www_fallback, opts.check.family, opts.check.ipv6_route, resolve_addrs) {
                    Err(rec) => (*rec, None),
                    Ok((probe, addr)) if opts.resolve_only => {
                        let mut rec = Record::error(&probe, "Resolved; not probed".into());
                        rec.verdict = "resolved".into();
                        rec.cause = "resolved".into();
                        rec.ip = Some(addr.ip().to_string());
                        rec.listed = (probe.host != t.host).then(|| t.host.clone());
                        (rec, None)
                    }
                    Ok((probe, addr)) => {
                        pacer.wait();
                        // A panic checking one host (a parser bug on some server's bytes) becomes
                        // that host's error record; it must not end the worker, lose the other
                        // hosts' results or abort the whole scan at the end (PQD-0941).
                        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(&probe, addr, &opts.check))).unwrap_or_else(|p| {
                            let why = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
                            Err(format!("pqdoctor hit an internal error checking this host (please report it): {why}"))
                        });
                        let (mut rec, rep) = match checked {
                            Ok(r) => (Record::from_report(&r), Some(r)),
                            Err(e) => {
                                let dns = e.starts_with("Couldn't resolve") || e.ends_with("has no addresses");
                                let cause = crate::no_family_cause(&e).or(e.starts_with("Not checked:").then_some(NO_IPV6_ROUTE));
                                let mut r = Record::error(&probe, e);
                                if dns {
                                    r.cause = "dns".into();
                                }
                                if let Some(c) = cause {
                                    r.cause = c.into();
                                }
                                (r, None)
                            }
                        };
                        rec.listed = (probe.host != t.host).then(|| t.host.clone());
                        (rec, rep)
                    }
                };
                (sink.lock().unwrap())(rec, report);
            });
        }
    });
}

/// A verdict that's a real answer (not unreachable, an error, skipped or resolve-only).
fn answered_verdict(v: &str) -> bool {
    !matches!(v, "unreachable" | "error" | "skipped" | "resolved")
}

/// Hosts already in an earlier output file (JSONL or TSV), for `--resume`.
pub fn done_hosts(text: &str) -> HashSet<(String, u16)> {
    done_hosts_with(text, false)
}

/// `done_hosts`; with `answered_only` (`--retry-errors`), only hosts that answered count as done,
/// so errors, unreachable and DNS failures from an earlier run (an outage, say) are tried again.
pub fn done_hosts_with(text: &str, answered_only: bool) -> HashSet<(String, u16)> {
    let mut out = HashSet::new();
    for line in text.lines() {
        if let Ok(r) = serde_json::from_str::<Record>(line) {
            if answered_only && !r.is_answered() {
                continue;
            }
            // A www. fallback record names its target in `listed`.
            if let Some(l) = r.listed {
                out.insert((l, r.port));
            }
            out.insert((r.host, r.port));
        } else {
            // A TSV row counts only when it's whole (host to headline, 7 columns or 8 with the
            // protocol): a line cut short by a crash mid-write ("a.dev\t44") would otherwise mark
            // a host done that has no result, or the wrong port (PQD-0651).
            if line.split('\t').count() < 7 {
                continue;
            }
            let mut cols = line.split('\t');
            if let (Some(h), Some(Ok(p))) = (cols.next(), cols.next().map(|p| p.parse::<u16>())) {
                if answered_only && !cols.next().is_some_and(answered_verdict) {
                    continue;
                }
                out.insert((h.to_string(), p));
            }
        }
    }
    out
}

#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Summary {
    pub total: usize,
    pub answered: usize,
    pub pq: usize,
    /// Answered hosts that support TLS 1.3 (`Record::supports_tls13`): X25519MLKEM768 needs it,
    /// so `pq / tls13` is the share to compare with counts of TLS 1.3-capable origins only.
    pub tls13: usize,
    pub by_verdict: Vec<(String, usize)>,
    pub by_cause: Vec<(String, usize)>,
    /// (hostname, IPv4 address) pairs with a TLS answer, and how many of them are post-quantum.
    pub v4: FamilyCount,
    /// The same over IPv6 pairs.
    pub v6: FamilyCount,
    /// Names post-quantum on every answering address of one family and classical on every
    /// answering address of the other.
    pub family_disagree: usize,
    /// IPv6 pairs never contacted: this machine had no IPv6 route.
    pub v6_not_checked: usize,
    /// From the records: `Some(false)` when the scan ran without an IPv6 route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipv6_route: Option<bool>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FamilyCount {
    pub pairs: usize,
    pub pq: usize,
}

/// `k` as a percentage of `of` (0 when `of` is 0).
pub fn share(k: usize, of: usize) -> f64 {
    if of == 0 {
        0.0
    } else {
        100.0 * k as f64 / of as f64
    }
}

fn pq_code(v: &str) -> bool {
    matches!(v, "pq" | "pqWithWarning")
}

/// (IPv4, IPv6, IPv6 not checked) over every pair, and the names whose families disagree.
fn family_counts(records: &[Record]) -> (FamilyCount, FamilyCount, usize, usize) {
    let (mut v4, mut v6, mut skipped, mut disagree) = (FamilyCount::default(), FamilyCount::default(), 0, 0);
    for r in records.iter().filter(|r| r.protocol.is_none()) {
        // Per family (IPv4, IPv6): (answering pairs, post-quantum, classical).
        let mut fam = [(0usize, 0usize, 0usize); 2];
        for a in r.pairs() {
            let six = a.family() == "6";
            if a.not_checked {
                skipped += usize::from(six);
                continue;
            }
            if !answered_verdict(&a.verdict) {
                continue;
            }
            let pq = pq_code(&a.verdict);
            let c = if six { &mut v6 } else { &mut v4 };
            c.pairs += 1;
            c.pq += usize::from(pq);
            let f = &mut fam[usize::from(six)];
            f.0 += 1;
            f.1 += usize::from(pq);
            f.2 += usize::from(matches!(a.verdict.as_str(), "notPq" | "noTls13"));
        }
        // Some(true): every answering pair of the family PQ; Some(false): every one classical.
        let state = |(n, pq, cl): (usize, usize, usize)| if n > 0 && pq == n { Some(true) } else if n > 0 && cl == n { Some(false) } else { None };
        if let (Some(a), Some(b)) = (state(fam[0]), state(fam[1])) {
            disagree += usize::from(a != b);
        }
    }
    (v4, v6, skipped, disagree)
}

pub fn summarize(records: &[Record]) -> Summary {
    let count = |key: &dyn Fn(&Record) -> String| {
        let mut m: std::collections::BTreeMap<String, usize> = Default::default();
        for r in records {
            *m.entry(key(r)).or_default() += 1;
        }
        let mut v: Vec<_> = m.into_iter().collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        v
    };
    let (v4, v6, v6_not_checked, family_disagree) = family_counts(records);
    Summary {
        total: records.len(),
        answered: records.iter().filter(|r| r.is_answered()).count(),
        pq: records.iter().filter(|r| r.is_pq()).count(),
        tls13: records.iter().filter(|r| r.is_answered() && r.supports_tls13()).count(),
        by_verdict: count(&|r| r.verdict.clone()),
        by_cause: count(&|r| r.cause.clone()),
        v4,
        v6,
        family_disagree,
        v6_not_checked,
        ipv6_route: if records.iter().any(|r| r.ipv6_route == Some(false)) { Some(false) } else { records.iter().find_map(|r| r.ipv6_route) },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// PQD-0418: with --all-addresses the probes use their own lookup; an address in a skipped
    /// network in that lookup (it differs from the prefilter's) is never probed.
    #[test]
    fn all_addresses_checks_the_lookup_it_probes() {
        let ranges = Ranges::parse("cdn 192.0.2.0/24");
        let t = Target { host: "rebind.test".into(), port: 443 };
        let opts = crate::Options { http_header: false, auth: false, ..Default::default() };
        let e = check_all_addresses(&t, Some(&ranges), &opts, |_, p| Ok(vec![SocketAddr::from(([198, 51, 100, 7], p)), SocketAddr::from(([192, 0, 2, 9], p))])).unwrap_err();
        assert!(e.starts_with("Skipped: 192.0.2.9 is on cdn's network"), "{e}");
        let e = check_all_addresses(&t, Some(&ranges), &opts, |_, _| Err("no such name".into())).unwrap_err();
        assert_eq!(e, "no such name");
        assert!(check_all_addresses(&t, Some(&ranges), &opts, |_, _| Ok(vec![])).unwrap_err().contains("Couldn't resolve"));
    }

    #[test]
    fn resume_knows_www_fallbacks_and_tsv_names_the_protocol() {
        let mut r = Record { host: "www.a.test".into(), port: 443, listed: Some("a.test".into()), ..Default::default() };
        let done = done_hosts(&serde_json::to_string(&r).unwrap());
        assert!(done.contains(&("a.test".to_string(), 443)), "the listed target is done");
        assert!(r.tsv().ends_with("\ttls"));
        r.protocol = Some("quic".into());
        assert!(r.tsv().ends_with("\tquic"));
        assert_eq!(TSV_HEADER.split('\t').count(), r.tsv().split('\t').count());
    }

    #[test]
    fn ranges_match_v4_v6_and_label_providers() {
        let r = Ranges::parse("# CDN ranges
cloudflare	104.16.0.0/13
cloudflare	2606:4700::/32
fastly 151.101.0.0/16
198.51.100.7
nonsense
akamai	10.0.0.0/33
");
        assert_eq!(r.len(), 4, "the /33 and 'nonsense' are dropped");
        assert_eq!(Ranges::parse_lines("cdn 10.0.0.0/33

# c
cdn 10.1.0/16
cdn 192.0.2.0/24
x 10.0.0.0/x
").1, vec![1, 4, 6], "and named");
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(r.provider_of(ip("104.16.132.229")), Some("cloudflare"));
        assert_eq!(r.provider_of(ip("104.24.0.1")), None, "just past the /13");
        assert_eq!(r.provider_of(ip("2606:4700:10::6816:84e5")), Some("cloudflare"));
        assert_eq!(r.provider_of(ip("151.101.65.140")), Some("fastly"));
        assert_eq!(r.provider_of(ip("198.51.100.7")), Some("cdn"), "bare address, no label");
        assert_eq!(r.provider_of(ip("198.51.100.8")), None);
        assert_eq!(r.provider_of(ip("140.82.113.4")), None);
    }

    #[test]
    fn prefilter_skips_cdn_hosts_and_falls_back_to_www() {
        let ranges = Ranges::parse("cloudflare	104.16.0.0/13
");
        let resolve = |h: &str, p: u16| -> Vec<SocketAddr> {
            let at = |ips: &[&str]| ips.iter().map(|i| SocketAddr::new(i.parse().unwrap(), p)).collect();
            match h {
                "behind-cf.dev" => at(&["104.16.1.1"]),
                "origin.dev" => at(&["192.0.2.10"]),
                "www.apexless.dev" => at(&["192.0.2.11"]),
                // Its own address first, a CDN address second: still fronted by the CDN.
                "half-cf.dev" => at(&["192.0.2.12", "104.16.1.2"]),
                _ => vec![],
            }
        };
        let t = |h: &str| Target { host: h.into(), port: 443 };
        let f = |h: &str, www: bool| prefilter(&t(h), Some(&ranges), www, resolve);

        let Err(skip) = f("behind-cf.dev", false) else { panic!() };
        assert_eq!((skip.verdict.as_str(), skip.cause.as_str(), skip.ip.as_deref()), ("skipped", "cdn-cloudflare", Some("104.16.1.1")));
        assert!(!skip.is_answered());

        let Err(half) = f("half-cf.dev", false) else { panic!("a CDN address anywhere skips the host") };
        assert_eq!((half.cause.as_str(), half.ip.as_deref()), ("cdn-cloudflare", Some("104.16.1.2")));
        assert!(half.headline.contains("(1 of 2 addresses)"), "{}", half.headline);

        let Ok((probe, addr)) = f("origin.dev", false) else { panic!() };
        assert_eq!((probe.host.as_str(), addr.ip().to_string().as_str()), ("origin.dev", "192.0.2.10"));

        let Ok((probe, _)) = f("apexless.dev", true) else { panic!() };
        assert_eq!(probe.host, "www.apexless.dev", "apex has no address, www does");
        let Err(no) = f("apexless.dev", false) else { panic!() };
        assert_eq!((no.verdict.as_str(), no.cause.as_str()), ("error", "dns"));

        // Without a ranges file nothing is skipped.
        assert!(prefilter(&t("behind-cf.dev"), None, false, resolve).is_ok());
    }

    #[test]
    fn parses_plain_tranco_urls_and_ports() {
        let text = "# top sites\n1,google.com\n2,Example.ORG.\nhttps://shop.example.dev/path\napi.example.net:8443\n\nnot a host\nlocalhost\nexample.org\nbad:port:x\nx.dev:0\n";
        let (t, bad) = parse_targets(text, 443);
        let got: Vec<(String, u16)> = t.into_iter().map(|t| (t.host, t.port)).collect();
        assert_eq!(
            got,
            vec![("google.com".into(), 443), ("example.org".into(), 443), ("shop.example.dev".into(), 443), ("api.example.net".into(), 8443)]
        );
        // "not a host" → "not" (no dot), localhost (no dot), bad:port:x, x.dev:0
        assert_eq!(bad, 4);
    }

    #[test]
    fn exclusions_cover_subdomains_not_siblings() {
        let ex: HashSet<String> = ["example.com".to_string()].into();
        assert!(excluded("example.com", &ex));
        assert!(excluded("www.example.com", &ex));
        assert!(excluded("a.b.example.com", &ex));
        assert!(!excluded("notexample.com", &ex));
        assert!(!excluded("example.org", &ex));
    }

    #[test]
    fn a_panic_on_one_host_is_that_hosts_error_and_the_scan_goes_on() {
        // PQD-0941: one worker, so a panic that ended it would leave the rest unchecked.
        let targets: Vec<Target> = (1..=4).map(|i| Target { host: format!("127.0.0.{i}"), port: 443 }).collect();
        let opts = ScanOptions { concurrency: 1, rate: 20.0, ..Default::default() };
        let mut got = Vec::new();
        scan_full(
            targets,
            &opts,
            |t: &Target, addr, _: &Options| {
                if t.host == "127.0.0.2" {
                    panic!("malformed alert");
                }
                let mut r = crate::build_report(&t.host, t.port, Some(addr.ip().to_string()), vec![], None, 0, 0);
                r.verdict = Verdict::Pq;
                Ok(r)
            },
            |r: Record, _| got.push((r.host, r.verdict, r.headline)),
        );
        got.sort();
        assert_eq!(got.len(), 4, "{got:?}");
        assert_eq!(got.iter().filter(|g| g.1 == "pq").count(), 3);
        assert!(got[1].1 == "error" && got[1].2.contains("internal error") && got[1].2.contains("malformed alert"), "{got:?}");
    }

    #[test]
    fn pacer_spaces_starts_across_threads() {
        let pacer = Pacer::new(20.0); // 50 ms apart
        let t0 = Instant::now();
        let stamps = Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    for _ in 0..2 {
                        pacer.wait();
                        stamps.lock().unwrap().push(t0.elapsed());
                    }
                });
            }
        });
        let mut v = stamps.into_inner().unwrap();
        v.sort();
        assert_eq!(v.len(), 8);
        // The pacer's promise: the k-th start isn't before slot k. (Comparing neighbours instead
        // fails on a loaded machine: a thread scheduled late records a late stamp, and the next
        // start then looks "too close" though the pacer kept its slots.)
        for (k, t) in v.iter().enumerate() {
            assert!(*t + Duration::from_millis(5) >= Duration::from_millis(50) * k as u32, "start {k} at {t:?}, before its slot");
        }
        // The rate is capped no matter what's asked for.
        assert!(Pacer::new(10_000.0).interval >= Duration::from_millis(50));
    }

    #[test]
    fn records_keep_every_address_and_the_edge() {
        use crate::{AddressResult, Cause};
        let mut r = crate::build_report("multi.dev", 443, Some("192.0.2.1".into()), vec![], None, 0, 0);
        let a = |ip: &str, verdict, cause, group: Option<&str>, unreachable| AddressResult { ip: ip.into(), verdict, cause_code: cause, group: group.map(str::to_string), headline: String::new(), unreachable, tls_version: None, family: crate::family_label(ip).into(), not_checked: false };
        r.addresses = vec![
            a("192.0.2.1", Verdict::Pq, Cause::PqPreferred, Some("X25519MLKEM768"), false),
            a("192.0.2.2", Verdict::NotPq, Cause::NoMlkem, None, false),
            a("2001:db8::1", Verdict::Unreachable, Cause::ConnectFailed, None, true),
        ];
        r.fingerprint.edge = Some("vercel".into());
        let rec = Record::from_report(&r);
        let got: Vec<(&str, &str, &str)> = rec.addresses.iter().map(|a| (a.ip.as_str(), a.verdict.as_str(), a.cause.as_str())).collect();
        assert_eq!(got, vec![("192.0.2.1", "pq", "pq-preferred"), ("192.0.2.2", "notPq", "no-mlkem"), ("2001:db8::1", "unreachable", "connect-failed")]);
        assert_eq!(rec.edge.as_deref(), Some("vercel"));
        let line = serde_json::to_string(&rec).unwrap();
        assert!(line.contains(r#""addresses":[{"ip":"192.0.2.1","verdict":"pq","cause":"pq-preferred","group":"X25519MLKEM768","family":"4"}"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), rec, "round-trips");
        // One address (no --all-addresses): neither field is written, so old files and new agree.
        let one = Record::from_report(&crate::build_report("one.dev", 443, None, vec![], None, 0, 0));
        let line = serde_json::to_string(&one).unwrap();
        assert!(!line.contains("addresses") && !line.contains("edge"), "{line}");
    }

    #[test]
    fn scan_bounds_concurrency_and_reports_every_target() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let in_flight = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        // IP literals resolve without DNS.
        let targets: Vec<Target> = (0..12).map(|i| Target { host: format!("192.0.2.{i}"), port: 443 }).collect();
        let mut got = Vec::new();
        let opts = ScanOptions { concurrency: 3, rate: MAX_RATE, ..Default::default() };
        scan(
            targets,
            &opts,
            |t, _, _| {
                let n = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(n, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(60));
                in_flight.fetch_sub(1, Ordering::SeqCst);
                Err(format!("no network for {}", t.host))
            },
            |r| got.push(r),
        );
        assert_eq!(got.len(), 12);
        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert!(got.iter().all(|r| r.verdict == "error" && !r.is_answered()));

        // Skipped networks are never handed to the checker.
        let targets: Vec<Target> = (0..5).map(|i| Target { host: format!("192.0.2.{i}"), port: 443 }).collect();
        let opts = ScanOptions { rate: MAX_RATE, skip: Some(Ranges::parse("test 192.0.2.0/30")), ..Default::default() };
        let checked = AtomicUsize::new(0);
        let mut got = Vec::new();
        scan(
            targets,
            &opts,
            |t, _, _| {
                checked.fetch_add(1, Ordering::SeqCst);
                Err(format!("no network for {}", t.host))
            },
            |r| got.push(r),
        );
        assert_eq!(got.len(), 5);
        assert_eq!(checked.load(Ordering::SeqCst), 1, "only 192.0.2.4 is outside the /30");
        assert_eq!(got.iter().filter(|r| r.cause == "cdn-test").count(), 4);

        // Resolve-only never probes.
        let targets: Vec<Target> = (0..5).map(|i| Target { host: format!("192.0.2.{i}"), port: 443 }).collect();
        let opts = ScanOptions { resolve_only: true, ..opts };
        let mut got = Vec::new();
        scan(targets, &opts, |_, _, _| panic!("resolve-only must not probe"), |r| got.push(r));
        assert_eq!(got.iter().filter(|r| r.verdict == "resolved").count(), 1);
        assert_eq!(got.iter().filter(|r| r.verdict == "skipped").count(), 4);
    }

    #[test]
    fn records_name_the_pqdoctor_version_and_old_ones_still_parse() {
        // PQD-1831/1368: every record says which release wrote it; files from before parse with none.
        let v = env!("CARGO_PKG_VERSION");
        let report = crate::build_report("a.dev", 443, None, vec![], None, 0, 0);
        assert_eq!(report.pqdoctor_version, v);
        assert_eq!(serde_json::to_value(&report).unwrap()["pqdoctorVersion"], v);
        let rec = Record::from_report(&report);
        assert_eq!(rec.pqdoctor_version.as_deref(), Some(v));
        assert_eq!(serde_json::to_value(&rec).unwrap()["pqdoctorVersion"], v);
        assert_eq!(Record::error(&Target { host: "a.dev".into(), port: 443 }, "x".into()).pqdoctor_version.as_deref(), Some(v));
        let old: Record = serde_json::from_str(r#"{"host":"a.dev","port":443,"ip":null,"verdict":"pq","cause":"pq","group":"X25519MLKEM768","prefersPq":true,"stack":null,"server":null,"headline":"x","checkedAt":0,"ms":1}"#).unwrap();
        assert_eq!(old.pqdoctor_version, None);
        assert!(serde_json::to_value(&old).unwrap().get("pqdoctorVersion").is_none(), "not invented for an old record");
        // TSV and CSV keep their columns (their headers are a schema scripts and resume read).
        assert_eq!(TSV_HEADER.split('\t').count(), rec.tsv().split('\t').count());
        assert!(!rec.tsv().contains(v) && !crate::output::csv_row(&rec).contains(v));
    }

    #[cfg(feature = "trust")]
    #[test]
    fn records_carry_the_served_chain_trust_and_normal_profile() {
        let mut report = crate::build_report("a.dev", 443, None, vec![], None, 0, 0);
        let none = Record::from_report(&report);
        let j = serde_json::to_value(&none).unwrap();
        for k in ["chain", "trust", "normalProfile"] {
            assert!(j.get(k).is_none(), "{k}: absent when not checked");
        }
        let cert = |s: &str, i: &str, key: &str, sig: &str| crate::auth::CertInfo { subject: Some(s.into()), issuer: Some(i.into()), key: key.into(), signature: sig.into(), bytes: 900, post_quantum: false, not_before: None, not_after: Some("2027-01-01T00:00:00Z".into()) };
        let auth = crate::auth::AuthReport { chain_bytes: 1800, scheme: None, mldsa: crate::auth::MlDsa::Unknown, mldsa_only_scheme: None, headline: String::new(), detail: String::new(), fixes: vec![], probes: vec![], size: None, chain: vec![cert("a.dev", "Lab CA E1", "ec-p256", "ecdsa-sha384"), cert("Lab CA E1", "Lab Root X2", "ec-p384", "ecdsa-sha384")] };
        report.auth = Some(auth);
        report.trust = Some(crate::trust::TrustReport { verdict: "trusted".into(), headline: String::new(), detail: String::new(), problems: vec![], anchor: Some("Lab Root X2".into()), anchor_key: Some("ec-p384".into()), roots: "lab".into() });
        let rec = Record::from_report(&report);
        let chain = rec.chain.as_ref().unwrap();
        assert_eq!(chain.iter().map(|c| (c.key.as_str(), c.issuer.as_deref())).collect::<Vec<_>>(), [("ec-p256", Some("Lab CA E1")), ("ec-p384", Some("Lab Root X2"))]);
        assert_eq!(rec.leaf_key.as_deref(), Some("ec-p256"), "leafKey unchanged");
        assert_eq!(rec.trust.as_ref().unwrap().anchor_key.as_deref(), Some("ec-p384"));
        // Round trip, and the JSON names.
        let line = serde_json::to_string(&rec).unwrap();
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), rec);
        let j: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(j["chain"][1]["notAfter"], "2027-01-01T00:00:00Z");
        assert_eq!(j["trust"]["anchorKey"], "ec-p384");
        // TSV and CSV keep their columns.
        assert_eq!(TSV_HEADER.split('\t').count(), rec.tsv().split('\t').count());
    }

    #[test]
    fn resume_reads_jsonl_and_tsv() {
        let r = Record::error(&Target { host: "a.dev".into(), port: 443 }, "x".into());
        let text = format!("{}\n{}\nb.dev\t8443\tpq\tpq\t-\t-\tok\n", serde_json::to_string(&r).unwrap(), TSV_HEADER);
        let done = done_hosts(&text);
        assert!(done.contains(&("a.dev".into(), 443)));
        assert!(done.contains(&("b.dev".into(), 8443)));
        assert_eq!(done.len(), 2, "the header line isn't a host");
        // --retry-errors: only answered records are done; the error and an unreachable TSV row retry.
        let text = format!("{text}c.dev\t443\tunreachable\tno-reply\t-\t-\tx\n");
        let done = done_hosts_with(&text, true);
        assert_eq!(done, HashSet::from([("b.dev".to_string(), 8443)]));
        assert_eq!(done_hosts(&text).len(), 3, "the default still skips them all");
        // PQD-0651: lines cut short by a crash mid-write mark nothing done (and no wrong port).
        let cut = format!("{text}d.dev\t44\ne.dev\t443\tpq\n{}", &serde_json::to_string(&r).unwrap().replace("a.dev", "f.dev")[..30]);
        assert_eq!(done_hosts(&cut), done_hosts(&text));
    }

    #[test]
    fn summary_counts_and_orders() {
        let mk = |v: &str, c: &str| Record { verdict: v.into(), cause: c.into(), ..Record::error(&Target { host: "x.dev".into(), port: 443 }, String::new()) };
        let s = summarize(&[mk("pq", "pq-preferred"), mk("notPq", "no-mlkem"), mk("notPq", "no-mlkem"), mk("unreachable", "no-reply")]);
        assert_eq!((s.total, s.answered, s.pq), (4, 3, 1));
        assert_eq!(s.by_cause[0], ("no-mlkem".into(), 2));
    }

    #[test]
    fn tls13_share_counts_only_tls13_capable_hosts() {
        let mk = |v: &str, sig: Option<&str>| Record { verdict: v.into(), tls_sig: sig.map(str::to_string), ..Record::error(&Target { host: "x.dev".into(), port: 443 }, String::new()) };
        let recs = [mk("pq", Some("1.3/1301//")), mk("notPq", Some("1.3/1301//")), mk("noTls13", Some("1.2/c02f//")), mk("noTls13", None), mk("mixed", None), mk("broken", Some("1.3/1301//")), mk("broken", None), mk("unreachable", None)];
        let s = summarize(&recs);
        assert_eq!((s.answered, s.pq, s.tls13), (7, 1, 4), "pq, notPq, mixed and the 1.3 broken one");
        assert_eq!((share(s.pq, s.answered), share(s.pq, s.tls13)), (100.0 / 7.0, 25.0));
        assert_eq!(share(1, 0), 0.0);
    }

    #[test]
    fn per_family_pairs_and_disagreement() {
        let addr = |ip: &str, v: &str| AddressRecord { ip: ip.into(), verdict: v.into(), cause: "x".into(), ..Default::default() };
        let host = |h: &str, a: Vec<AddressRecord>| Record { host: h.into(), verdict: "pq".into(), addresses: a, ..Default::default() };
        let recs = vec![
            // PQ on IPv4, classical on IPv6: disagrees.
            host("split.dev", vec![addr("192.0.2.1", "pq"), addr("2001:db8::1", "notPq")]),
            // Classical on IPv4, PQ on IPv6 (the family field set, as new files have it): disagrees.
            host("flip.dev", vec![addr("192.0.2.2", "noTls13"), AddressRecord { family: "6".into(), ..addr("2001:db8::2", "pqWithWarning") }]),
            // PQ on both families: agrees.
            host("same.dev", vec![addr("192.0.2.3", "pq"), addr("192.0.2.4", "pq"), addr("2001:db8::3", "pq")]),
            // Mixed within IPv4 (one PQ, one not): not a family disagreement.
            host("pool.dev", vec![addr("192.0.2.5", "pq"), addr("192.0.2.6", "notPq"), addr("2001:db8::4", "notPq")]),
            // IPv6 unreachable (no TLS answer) and one not checked: no pair, no disagreement.
            host("away.dev", vec![addr("192.0.2.7", "pq"), addr("2001:db8::5", "unreachable"), AddressRecord::not_checked("[2001:db8::6]:443".parse().unwrap())]),
            // No addresses list: the record's own address is the one pair.
            Record { host: "one.dev".into(), ip: Some("192.0.2.8".into()), verdict: "notPq".into(), ..Default::default() },
            // An IPv6-only host not checked (prefilter's record).
            Record { host: "v6only.dev".into(), ip: Some("2001:db8::9".into()), verdict: "error".into(), cause: NO_IPV6_ROUTE.into(), ..Default::default() },
            // QUIC records aren't TLS-over-TCP pairs.
            Record { host: "split.dev".into(), ip: Some("192.0.2.1".into()), verdict: "pq".into(), protocol: Some("quic".into()), ..Default::default() },
        ];
        let s = summarize(&recs);
        assert_eq!(s.v4, FamilyCount { pairs: 8, pq: 5 }, "{s:?}");
        assert_eq!(s.v6, FamilyCount { pairs: 4, pq: 2 }, "{s:?}");
        assert_eq!(s.family_disagree, 2);
        assert_eq!(s.v6_not_checked, 2, "away.dev's second IPv6 address and v6only.dev");
        assert_eq!(s.ipv6_route, None);
        let marked: Vec<Record> = recs.iter().cloned().map(|r| Record { ipv6_route: Some(false), ..r }).collect();
        assert_eq!(summarize(&marked).ipv6_route, Some(false));
        // Old files: no family field, derived from the address.
        assert_eq!(addr("2001:db8::1", "pq").family(), "6");
        assert_eq!(addr("192.0.2.1", "pq").family(), "4");
    }

    #[test]
    fn prefilter_keeps_to_the_family_and_skips_unroutable_ipv6() {
        use crate::Family;
        let resolve = |h: &str, p: u16| -> Vec<SocketAddr> {
            let at = |ips: &[&str]| ips.iter().map(|i| SocketAddr::new(i.parse().unwrap(), p)).collect();
            match h {
                "dual.dev" => at(&["192.0.2.1", "2001:db8::1"]),
                "v4.dev" => at(&["192.0.2.2"]),
                "v6.dev" => at(&["2001:db8::2", "2001:db8::3"]),
                _ => vec![],
            }
        };
        let t = |h: &str| Target { host: h.into(), port: 443 };
        let f = |h: &str, fam, route| prefilter_for(&t(h), None, false, fam, route, resolve);
        assert_eq!(f("dual.dev", Family::Both, None).unwrap().1.ip().to_string(), "192.0.2.1");
        assert_eq!(f("dual.dev", Family::V6, None).unwrap().1.ip().to_string(), "2001:db8::1");
        assert_eq!(f("v6.dev", Family::V4, None).unwrap_err().cause, "no-ipv4");
        let Err(no6) = f("v4.dev", Family::V6, None) else { panic!() };
        assert_eq!((no6.verdict.as_str(), no6.cause.as_str()), ("error", "no-ipv6"));
        assert!(no6.headline.contains("has no IPv6 address") && !no6.is_answered(), "{}", no6.headline);
        // No IPv6 route: a dual-stack name is probed on IPv4; an IPv6-only one is not checked.
        assert_eq!(f("dual.dev", Family::Both, Some(false)).unwrap().1.ip().to_string(), "192.0.2.1");
        let Err(nc) = f("v6.dev", Family::Both, Some(false)) else { panic!() };
        assert_eq!((nc.cause.as_str(), nc.ip.as_deref(), nc.addresses.len()), (NO_IPV6_ROUTE, Some("2001:db8::2"), 2));
        assert!(nc.addresses.iter().all(|a| a.not_checked && a.family == "6" && a.verdict == "unreachable"));
        let line = serde_json::to_string(&nc).unwrap();
        assert!(line.contains(r#""family":"6","notChecked":true"#), "{line}");
        assert_eq!(serde_json::from_str::<Record>(&line).unwrap(), *nc, "round-trips");
        // With a route, IPv6 is probed.
        assert_eq!(f("v6.dev", Family::Both, Some(true)).unwrap().1.ip().to_string(), "2001:db8::2");
    }
}
