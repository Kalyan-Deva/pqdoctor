//! `--audit`: which TLS versions a server speaks (SSL 3.0 to TLS 1.3), which TLS 1.2 cipher suites
//! it accepts (one suite per hello, paced), whether it picks the suite itself, and weak features —
//! each mapped to the known issue it exposes the server to, **by configuration only**. Nothing here
//! sends an exploit, a malformed record or a renegotiation: every probe is an ordinary ClientHello
//! and only the server's plaintext first flight (ServerHello … ServerHelloDone) is read.
//!
//! Suite codepoints and names are IANA's (tls-parameters-4.csv, fetched 2026-10-15).

use crate::{probe_bytes_until, summarize, Endpoint, Hello, Reply, Starttls, TLS12, TLS13};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Gap between audit probes: ~60 connections must not look like a flood.
const GAP: Duration = Duration::from_millis(150);

/// (code, IANA name), strongest first. The audit offers each one alone.
pub const SUITES: [(u16, &str); 51] = [
    (0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0096, "TLS_RSA_WITH_SEED_CBC_SHA"),
    (0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"),
    (0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xc011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0xc007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0x003b, "TLS_RSA_WITH_NULL_SHA256"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
    (0x0001, "TLS_RSA_WITH_NULL_MD5"),
    (0xc010, "TLS_ECDHE_RSA_WITH_NULL_SHA"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"),
    (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"),
    (0xc018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"),
    (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
];

pub fn suite_name(code: u16) -> String {
    match code {
        0x1301 => "TLS_AES_128_GCM_SHA256".into(),
        0x1302 => "TLS_AES_256_GCM_SHA384".into(),
        0x1303 => "TLS_CHACHA20_POLY1305_SHA256".into(),
        c => SUITES.iter().find(|s| s.0 == c).map(|s| s.1.to_string()).unwrap_or_else(|| format!("0x{c:04x}")),
    }
}

/// Suites an SSL 3.0 / TLS 1.0 / TLS 1.1 server could pick (no AEAD, no SHA-256 MACs).
const LEGACY_SUITES: [u16; 14] = [0xc013, 0xc014, 0xc009, 0xc00a, 0x0033, 0x0039, 0x002f, 0x0035, 0xc012, 0x000a, 0x0016, 0xc011, 0x0005, 0x0004];

pub const SSL3: u16 = 0x0300;
pub const TLS10: u16 = 0x0301;
pub const TLS11: u16 = 0x0302;

pub fn version_name(v: u16) -> &'static str {
    match v {
        SSL3 => "SSL 3.0",
        TLS10 => "TLS 1.0",
        TLS11 => "TLS 1.1",
        TLS12 => "TLS 1.2",
        TLS13 => "TLS 1.3",
        _ => "?",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct VersionResult {
    pub version: String,
    pub supported: bool,
    /// The suite it picked, when it answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SuiteResult {
    pub code: u16,
    pub name: String,
    pub accepted: bool,
    /// ECDHE suites: the curve in its ServerKeyExchange; DHE suites: "ffdhe-<bits>".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_exchange: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// Stable code: sslv3, tls10, tls11, rc4, 3des, cbc-tls10, rsa-kex, null, export, anon,
    /// weak-dh, no-ems, no-secure-renegotiation, client-order.
    pub id: String,
    /// high | medium | low
    pub severity: String,
    pub title: String,
    pub detail: String,
    /// The known issue this configuration is exposed to (by configuration, not tested).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub known_issue: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AuditReport {
    pub versions: Vec<VersionResult>,
    /// The version the suites were enumerated under (TLS 1.2, or the newest older one it speaks).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suites_under: Option<String>,
    /// Accepted suites, strongest first (all tested suites are in `tested`).
    pub suites: Vec<SuiteResult>,
    pub tested: usize,
    /// It picks its own preference over the client's order (None: fewer than two suites).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_preference: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_master_secret: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure_renegotiation: Option<bool>,
    pub findings: Vec<Finding>,
    pub note: String,
}

fn legacy_hello(sni: &Option<String>, version: u16, suites: &[u16]) -> Hello {
    Hello {
        sni: sni.clone(),
        groups: vec![crate::X25519, crate::SECP256R1, crate::SECP384R1],
        suites: Some(suites.to_vec()),
        legacy_version: Some(version),
        record_version: Some(if version == SSL3 { SSL3 } else { TLS10 }),
        ..Default::default()
    }
}

/// Handshake messages in the plaintext records seen so far: (type, body), plus an alert.
pub fn tls12_messages(data: &[u8]) -> (Vec<(u8, Vec<u8>)>, Option<u8>) {
    let mut hs = Vec::new();
    let mut alert = None;
    let mut i = 0;
    while i + 5 <= data.len() {
        let len = u16::from_be_bytes([data[i + 3], data[i + 4]]) as usize;
        if i + 5 + len > data.len() {
            break;
        }
        match data[i] {
            22 => hs.extend_from_slice(&data[i + 5..i + 5 + len]),
            21 if len >= 2 && alert.is_none() => alert = Some(data[i + 6]),
            _ => {}
        }
        i += 5 + len;
    }
    let mut out = Vec::new();
    let mut p = 0;
    while p + 4 <= hs.len() {
        let l = u32::from_be_bytes([0, hs[p + 1], hs[p + 2], hs[p + 3]]) as usize;
        if p + 4 + l > hs.len() {
            break;
        }
        out.push((hs[p], hs[p + 4..p + 4 + l].to_vec()));
        p += 4 + l;
    }
    (out, alert)
}

/// Done once the flight has its ServerKeyExchange or ServerHelloDone (or is an alert / TLS 1.3).
pub(crate) fn flight_done(data: &[u8]) -> Option<Reply> {
    let first = crate::parse_reply(data)?;
    match &first {
        Reply::Hello { version, .. } if *version >= TLS13 => Some(first),
        Reply::Hello { .. } => {
            let (msgs, _) = tls12_messages(data);
            msgs.iter().any(|m| m.0 == 12 || m.0 == 14).then_some(first)
        }
        _ => Some(first),
    }
}

/// The ServerKeyExchange's group: "x25519" etc. for ECDHE (named_curve), "ffdhe-<bits>" for DHE.
pub fn key_exchange_of(data: &[u8], suite: u16) -> Option<String> {
    let (msgs, _) = tls12_messages(data);
    let ske = msgs.iter().find(|m| m.0 == 12)?.1.clone();
    let name = SUITES.iter().find(|s| s.0 == suite).map(|s| s.1).unwrap_or("");
    if name.contains("ECDHE") || name.contains("ECDH_anon") {
        (ske.first() == Some(&3) && ske.len() >= 3).then(|| crate::group_name(u16::from_be_bytes([ske[1], ske[2]])))
    } else if name.contains("DHE") || name.contains("DH_anon") {
        let plen = u16::from_be_bytes([*ske.first()?, *ske.get(1)?]) as usize;
        let p = ske.get(2..2 + plen)?;
        let lead = p.iter().take_while(|b| **b == 0).count();
        let bits = (p.len() - lead) * 8 - p.get(lead).map(|b| b.leading_zeros() as usize).unwrap_or(0);
        Some(format!("ffdhe-{bits}"))
    } else {
        None
    }
}

/// The certificate chain (DER, leaf first) from a TLS 1.2 handshake, where Certificate is
/// plaintext: one hello offering TLS 1.2 only, read up to ServerKeyExchange / ServerHelloDone.
pub fn tls12_chain(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>) -> Vec<Vec<u8>> {
    let h = Hello { sni: sni.clone(), groups: vec![crate::X25519, crate::SECP256R1, crate::SECP384R1], no_alpn: crate::no_http_alpn(ep, starttls), ..Default::default() };
    let (_, data) = one(ep, starttls, &h);
    let (msgs, _) = tls12_messages(&data);
    let Some((_, m)) = msgs.into_iter().find(|m| m.0 == 11) else { return vec![] };
    // certificate_list<0..2^24-1> of ASN.1Cert<1..2^24-1> (RFC 5246 §7.4.2): no per-entry extensions.
    let mut out = vec![];
    let mut p = 3;
    while p + 3 <= m.len() {
        let l = u32::from_be_bytes([0, m[p], m[p + 1], m[p + 2]]) as usize;
        p += 3;
        let Some(c) = m.get(p..p + l) else { break };
        out.push(c.to_vec());
        p += l;
    }
    out
}

fn one(ep: &Endpoint, starttls: Option<Starttls>, h: &Hello) -> (Reply, Vec<u8>) {
    let rec = crate::hello_bytes_for(ep, starttls, h);
    let (mut r, mut d) = probe_bytes_until(ep, starttls, std::slice::from_ref(&rec), flight_done);
    if r.silent() && !matches!(r, Reply::ConnectFailed { .. }) {
        std::thread::sleep(Duration::from_millis(700));
        (r, d) = probe_bytes_until(ep, starttls, &[rec], flight_done);
    }
    (r, d)
}

/// The whole audit, one connection at a time.
pub fn run(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>) -> AuditReport {
    let mut versions = Vec::new();
    // Versions: SSL 3.0 – TLS 1.2 with only that legacy_version; TLS 1.3 via supported_versions.
    for v in [SSL3, TLS10, TLS11, TLS12, TLS13] {
        std::thread::sleep(GAP);
        let h = if v == TLS13 {
            crate::hello_for(sni, &[crate::X25519, crate::SECP256R1], &[crate::X25519]).with_versions(&[TLS13])
        } else if v == TLS12 {
            legacy_hello(sni, TLS12, &SUITES.iter().map(|s| s.0).filter(|c| !matches!(c, 0x0001..=0x0003 | 0x0008 | 0x0014 | 0x0034 | 0xc018 | 0x0018)).collect::<Vec<_>>())
        } else {
            legacy_hello(sni, v, &LEGACY_SUITES)
        };
        let (r, _) = one(ep, starttls, &h);
        let supported = matches!(&r, Reply::Hello { version, hrr: false, .. } if *version == v);
        let cipher = match &r {
            Reply::Hello { cipher, .. } if supported => Some(suite_name(*cipher)),
            _ => None,
        };
        versions.push(VersionResult { version: version_name(v).into(), supported, cipher, summary: summarize(&r) });
    }
    let best_legacy = [TLS12, TLS11, TLS10, SSL3].into_iter().find(|v| versions.iter().any(|x| x.supported && x.version == version_name(*v)));

    let mut suites = Vec::new();
    let mut ems = None;
    let mut reneg = None;
    if let Some(v) = best_legacy {
        for (code, name) in SUITES {
            std::thread::sleep(GAP);
            let (r, data) = one(ep, starttls, &legacy_hello(sni, v, &[code]));
            let accepted = matches!(&r, Reply::Hello { cipher, version, .. } if *cipher == code && *version == v);
            if accepted && ems.is_none() {
                if let Reply::Hello { extensions, .. } = &r {
                    ems = Some(extensions.contains(&0x0017));
                    reneg = Some(extensions.contains(&0xff01));
                }
            }
            suites.push(SuiteResult { code, name: name.into(), accepted, key_exchange: if accepted { key_exchange_of(&data, code) } else { None } });
        }
    }
    let accepted: Vec<&SuiteResult> = suites.iter().filter(|s| s.accepted).collect();
    // Server preference: offer the weakest accepted suite first, then the strongest.
    let server_preference = match (best_legacy, accepted.first(), accepted.last()) {
        (Some(v), Some(a), Some(b)) if a.code != b.code => {
            std::thread::sleep(GAP);
            match one(ep, starttls, &legacy_hello(sni, v, &[b.code, a.code])).0 {
                Reply::Hello { cipher, .. } if cipher == a.code => Some(true),
                Reply::Hello { cipher, .. } if cipher == b.code => Some(false),
                _ => None,
            }
        }
        _ => None,
    };
    let tested = suites.len();
    let mut report = AuditReport {
        versions,
        suites_under: best_legacy.map(|v| version_name(v).into()),
        suites: suites.into_iter().filter(|s| s.accepted).collect(),
        tested,
        server_preference,
        extended_master_secret: ems,
        secure_renegotiation: reneg,
        findings: vec![],
        note: "Findings come from the configuration the handshakes show (versions, suites, extensions). No exploit, padding-oracle or renegotiation probe is sent, so each known issue is a risk to check, not a confirmed vulnerability.".into(),
    };
    report.findings = findings(&report);
    report
}

fn f(id: &str, severity: &str, title: &str, detail: String, known: Option<&str>) -> Finding {
    Finding { id: id.into(), severity: severity.into(), title: title.into(), detail, known_issue: known.map(String::from) }
}

/// Weak features → findings (no I/O).
pub fn findings(r: &AuditReport) -> Vec<Finding> {
    let mut out = Vec::new();
    let on = |v: &str| r.versions.iter().any(|x| x.supported && x.version == v);
    let has = |pred: &dyn Fn(&str) -> bool| -> Vec<String> { r.suites.iter().filter(|s| s.accepted && pred(&s.name)).map(|s| s.name.clone()).collect() };
    if on("SSL 3.0") {
        out.push(f("sslv3", "high", "SSL 3.0 is enabled", "SSL 3.0 has no fix for its CBC padding; turn it off.".into(), Some("POODLE (CVE-2014-3566)")));
    }
    if on("TLS 1.0") {
        out.push(f("tls10", "medium", "TLS 1.0 is enabled", "Deprecated by RFC 8996; browsers dropped it in 2020.".into(), None));
        let cbc = r.versions.iter().find(|x| x.version == "TLS 1.0").and_then(|x| x.cipher.clone()).filter(|c| c.contains("CBC"));
        if let Some(c) = cbc {
            out.push(f("cbc-tls10", "medium", "CBC cipher suites under TLS 1.0", format!("It picked {c} for a TLS 1.0 client. TLS 1.0 CBC uses predictable IVs."), Some("BEAST (CVE-2011-3389)")));
        }
    }
    if on("TLS 1.1") {
        out.push(f("tls11", "medium", "TLS 1.1 is enabled", "Deprecated by RFC 8996.".into(), None));
    }
    let rc4 = has(&|n| n.contains("RC4"));
    if !rc4.is_empty() {
        out.push(f("rc4", "high", "RC4 cipher suites accepted", format!("Prohibited by RFC 7465: {}.", rc4.join(", ")), Some("RC4 keystream biases (CVE-2013-2566, CVE-2015-2808)")));
    }
    let des = has(&|n| n.contains("3DES") || n.contains("_DES_") || n.contains("DES40") || n.contains("IDEA"));
    if !des.is_empty() {
        out.push(f("3des", "medium", "64-bit block ciphers accepted", format!("{}.", des.join(", ")), Some("SWEET32 (CVE-2016-2183)")));
    }
    let null = has(&|n| n.contains("NULL"));
    if !null.is_empty() {
        out.push(f("null", "high", "NULL (unencrypted) cipher suites accepted", format!("{}.", null.join(", ")), None));
    }
    let export = has(&|n| n.contains("EXPORT"));
    if !export.is_empty() {
        let known = if export.iter().any(|n| n.contains("DHE")) && export.iter().any(|n| n.contains("TLS_RSA_EXPORT")) {
            "FREAK (CVE-2015-0204) and Logjam (CVE-2015-4000)"
        } else if export.iter().any(|n| n.contains("DHE")) {
            "Logjam (CVE-2015-4000)"
        } else {
            "FREAK (CVE-2015-0204)"
        };
        out.push(f("export", "high", "EXPORT cipher suites accepted", format!("{}.", export.join(", ")), Some(known)));
    }
    let anon = has(&|n| n.contains("anon"));
    if !anon.is_empty() {
        out.push(f("anon", "high", "Anonymous (unauthenticated) key exchange accepted", format!("Anyone in the path can impersonate the server: {}.", anon.join(", ")), None));
    }
    let weak_dh: Vec<String> = r
        .suites
        .iter()
        .filter_map(|s| s.key_exchange.as_deref().and_then(|k| k.strip_prefix("ffdhe-")).and_then(|b| b.parse::<u32>().ok()).filter(|b| *b < 2048).map(|b| format!("{} ({b}-bit group)", s.name)))
        .collect();
    if !weak_dh.is_empty() {
        out.push(f("weak-dh", "high", "Diffie-Hellman group under 2048 bits", format!("{}.", weak_dh.join(", ")), Some("Logjam (CVE-2015-4000)")));
    }
    let rsa = has(&|n| n.starts_with("TLS_RSA_WITH") && !n.contains("NULL"));
    if !rsa.is_empty() {
        out.push(f("rsa-kex", "low", "RSA key exchange (no forward secrecy)", format!("{} suite{} without ECDHE/DHE; a stolen key decrypts recorded traffic. Whether the implementation has a padding oracle isn't tested.", rsa.len(), if rsa.len() == 1 { "" } else { "s" }), Some("ROBOT-class risk (CVE-2017-13099 and others), not tested")));
    }
    if r.extended_master_secret == Some(false) {
        out.push(f("no-ems", "low", "No extended master secret (RFC 7627)", "The ServerHello didn't echo extended_master_secret.".into(), Some("Triple handshake (CVE-2014-1295)")));
    }
    if r.secure_renegotiation == Some(false) {
        out.push(f("no-secure-renegotiation", "medium", "No secure renegotiation (RFC 5746)", "The ServerHello didn't echo renegotiation_info.".into(), Some("Insecure renegotiation (CVE-2009-3555)")));
    }
    if r.server_preference == Some(false) {
        out.push(f("client-order", "low", "Follows the client's cipher order", "Offered a weak suite first, it took it. Setting the server's own order (e.g. ssl_prefer_server_ciphers on) keeps old clients on the strongest suite they share.".into(), None));
    }
    out
}

impl Hello {
    /// This hello with only these supported_versions.
    pub fn with_versions(mut self, v: &[u16]) -> Hello {
        self.versions = v.to_vec();
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(typ: u8, body: &[u8]) -> Vec<u8> {
        let mut m = vec![typ];
        m.extend(&(body.len() as u32).to_be_bytes()[1..]);
        m.extend(body);
        let mut r = vec![22, 3, 3];
        r.extend((m.len() as u16).to_be_bytes());
        r.extend(m);
        r
    }

    #[test]
    fn reads_the_key_exchange_from_the_flight() {
        let mut d = rec(2, &[3, 3]);
        d.extend(rec(12, &[3, 0x00, 0x17, 65]));
        assert_eq!(key_exchange_of(&d, 0xc02f).as_deref(), Some("P-256"));
        let mut p = vec![0x00, 0x80];
        p.extend([0xffu8; 128]);
        let d = rec(12, &p);
        assert_eq!(key_exchange_of(&d, 0x0033).as_deref(), Some("ffdhe-1024"));
        assert!(key_exchange_of(&d, 0x002f).is_none(), "RSA key exchange has no ServerKeyExchange");
        let names: Vec<&str> = SUITES.iter().map(|s| s.1).collect();
        assert_eq!(names.len(), names.iter().collect::<std::collections::HashSet<_>>().len(), "no duplicates");
    }

    #[test]
    fn findings_map_configuration_to_known_issues() {
        let v = |name: &str, on: bool, cipher: Option<&str>| VersionResult { version: name.into(), supported: on, cipher: cipher.map(String::from), summary: String::new() };
        let s = |code: u16, kx: Option<&str>| SuiteResult { code, name: suite_name(code), accepted: true, key_exchange: kx.map(String::from) };
        let r = AuditReport {
            versions: vec![v("SSL 3.0", true, Some("TLS_RSA_WITH_RC4_128_SHA")), v("TLS 1.0", true, Some("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA")), v("TLS 1.1", false, None), v("TLS 1.2", true, None), v("TLS 1.3", false, None)],
            suites_under: Some("TLS 1.2".into()),
            suites: vec![s(0xc02f, Some("X25519")), s(0x0033, Some("ffdhe-1024")), s(0x000a, None), s(0x0005, None), s(0x0003, None), s(0x0014, None)],
            tested: 51,
            server_preference: Some(false),
            extended_master_secret: Some(false),
            secure_renegotiation: Some(true),
            findings: vec![],
            note: String::new(),
        };
        let ids: Vec<String> = findings(&r).into_iter().map(|f| format!("{}:{}", f.id, f.known_issue.unwrap_or_default())).collect();
        let has = |p: &str| ids.iter().any(|i| i.starts_with(p));
        assert!(has("sslv3:POODLE") && has("cbc-tls10:BEAST") && has("rc4:RC4") && has("3des:SWEET32"), "{ids:?}");
        assert!(has("export:FREAK (CVE-2015-0204) and Logjam") && has("weak-dh:Logjam") && has("rsa-kex:ROBOT") && has("no-ems:") && has("client-order:"), "{ids:?}");
        assert!(!has("no-secure-renegotiation") && !has("tls11"));
    }

    /// A fake TLS 1.2-only server that accepts RC4 and AES-CBC, prefers its own order and has no
    /// extended master secret: the audit finds exactly that.
    #[test]
    fn audits_a_fake_old_server() {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = s;
                    let mut got = Vec::new();
                    let mut buf = [0u8; 4096];
                    while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let b = &got[9..];
                    let ver = u16::from_be_bytes([b[0], b[1]]);
                    let mut p = 2 + 32;
                    p += 1 + b[p] as usize;
                    let n = u16::from_be_bytes([b[p], b[p + 1]]) as usize;
                    let offered: Vec<u16> = b[p + 2..p + 2 + n].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
                    let tls13_only = got.windows(5).any(|w| w == [0x00, 0x2b, 0x00, 0x03, 0x02]);
                    let ours = [0xc02f, 0x002f, 0x0005];
                    let pick = ours.iter().find(|c| offered.contains(c));
                    let reply = match (ver, pick, tls13_only) {
                        (TLS12, Some(c), false) => {
                            let mut sh = vec![3, 3];
                            sh.extend([7u8; 32]);
                            sh.push(0);
                            sh.extend(c.to_be_bytes());
                            sh.push(0);
                            sh.extend([0, 5, 0xff, 0x01, 0, 1, 0]); // renegotiation_info only
                            let mut out = rec(2, &sh);
                            out.extend(rec(14, &[]));
                            out
                        }
                        _ => vec![21, 3, 3, 0, 2, 2, 70],
                    };
                    let _ = s.write_all(&reply);
                });
            }
        });
        let r = run(&Endpoint::direct(addr), None, &None);
        let on: Vec<&str> = r.versions.iter().filter(|v| v.supported).map(|v| v.version.as_str()).collect();
        assert_eq!(on, vec!["TLS 1.2"]);
        assert_eq!(r.suites.iter().map(|s| s.code).collect::<Vec<_>>(), vec![0xc02f, 0x002f, 0x0005]);
        assert_eq!((r.server_preference, r.extended_master_secret, r.secure_renegotiation), (Some(true), Some(false), Some(true)));
        let ids: Vec<&str> = r.findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, vec!["rc4", "rsa-kex", "no-ems"]);
    }
}
