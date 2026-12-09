//! `pqdoctor ech HOST`: Encrypted Client Hello, found and tried.
//!
//! ECH hides the real server name inside an HPKE-encrypted inner ClientHello. Two questions:
//!
//! 1. **Detection.** The DNS HTTPS record (type 65, RFC 9460) carries the `ech` SvcParam (key 5):
//!    an ECHConfigList. Each config names its HPKE KEM. A Diffie-Hellman KEM (DHKEM X25519, P-256)
//!    falls to a quantum attacker, so anyone recording the handshake today can decrypt the inner
//!    ClientHello, and the name it hides, later. A post-quantum KEM (ML-KEM, X-Wing, the ML-KEM
//!    hybrids) doesn't. KEM codepoints are IANA's HPKE registry (last updated 2026-11-10).
//! 2. **Verification.** A TLS 1.3 handshake that offers ECH with that config (rustls, aws-lc-rs
//!    HPKE): did the server accept it, and what did the outer handshake negotiate? rustls offers
//!    only DHKEM configs, so a post-quantum-only ECHConfig is detected but can't be tried here, and
//!    the report says so rather than guessing.

use serde::Serialize;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The HPKE KEM's name and whether it is post-quantum (IANA HPKE KEM identifiers).
pub fn kem(id: u16) -> (&'static str, bool) {
    match id {
        0x0010 => ("DHKEM(P-256, HKDF-SHA256)", false),
        0x0011 => ("DHKEM(P-384, HKDF-SHA384)", false),
        0x0012 => ("DHKEM(P-521, HKDF-SHA512)", false),
        0x0013 => ("DHKEM(CP-256, HKDF-SHA256)", false),
        0x0014 => ("DHKEM(CP-384, HKDF-SHA384)", false),
        0x0015 => ("DHKEM(CP-521, HKDF-SHA512)", false),
        0x0016 => ("DHKEM(secp256k1, HKDF-SHA256)", false),
        0x0020 => ("DHKEM(X25519, HKDF-SHA256)", false),
        0x0021 => ("DHKEM(X448, HKDF-SHA512)", false),
        0x0022 => ("DHKEM(X25519+Elligator, HKDF-SHA256)", false),
        0x0030 => ("X25519Kyber768Draft00", true),
        0x0040 => ("ML-KEM-512", true),
        0x0041 => ("ML-KEM-768", true),
        0x0042 => ("ML-KEM-1024", true),
        0x0050 => ("MLKEM768-P256", true),
        0x0051 => ("MLKEM1024-P384", true),
        0x647a => ("X-Wing", true),
        _ => ("unknown KEM", false),
    }
}

fn kdf(id: u16) -> String {
    match id {
        1 => "HKDF-SHA256".into(),
        2 => "HKDF-SHA384".into(),
        3 => "HKDF-SHA512".into(),
        x => format!("KDF {x:#06x}"),
    }
}

fn aead(id: u16) -> String {
    match id {
        1 => "AES-128-GCM".into(),
        2 => "AES-256-GCM".into(),
        3 => "ChaCha20Poly1305".into(),
        x => format!("AEAD {x:#06x}"),
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Config {
    pub version: u16,
    pub config_id: Option<u8>,
    pub kem_id: Option<u16>,
    pub kem: String,
    pub kem_pq: bool,
    pub suites: Vec<String>,
    pub public_name: Option<String>,
    pub max_name_length: Option<u8>,
}

fn r16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

/// The configs in an ECHConfigList. Versions other than 0xfe0d (draft-ietf-tls-esni-18 onward)
/// are listed by version only.
pub fn parse_list(b: &[u8]) -> Result<Vec<Config>, String> {
    let total = r16(b, 0).ok_or("ECHConfigList: too short")? as usize;
    let end = 2 + total;
    if end > b.len() {
        return Err("ECHConfigList: shorter than its length".into());
    }
    let mut out = vec![];
    let mut p = 2;
    while p + 4 <= end {
        let (version, len) = (r16(b, p).unwrap_or(0), r16(b, p + 2).unwrap_or(0) as usize);
        let c = b.get(p + 4..p + 4 + len).ok_or("ECHConfig: shorter than its length")?;
        p += 4 + len;
        if version != 0xfe0d {
            out.push(Config { version, config_id: None, kem_id: None, kem: "unknown (other ECH version)".into(), kem_pq: false, suites: vec![], public_name: None, max_name_length: None });
            continue;
        }
        let bad = || "ECHConfig: malformed contents".to_string();
        let config_id = *c.first().ok_or_else(bad)?;
        let kem_id = r16(c, 1).ok_or_else(bad)?;
        let pk = r16(c, 3).ok_or_else(bad)? as usize;
        let mut q = 5 + pk;
        let cs = r16(c, q).ok_or_else(bad)? as usize;
        let suites = c.get(q + 2..q + 2 + cs).ok_or_else(bad)?.chunks_exact(4).map(|s| format!("{} + {}", kdf(u16::from_be_bytes([s[0], s[1]])), aead(u16::from_be_bytes([s[2], s[3]])))).collect();
        q += 2 + cs;
        let max_name_length = *c.get(q).ok_or_else(bad)?;
        let nl = *c.get(q + 1).ok_or_else(bad)? as usize;
        let public_name = String::from_utf8_lossy(c.get(q + 2..q + 2 + nl).ok_or_else(bad)?).to_string();
        let (name, pq) = kem(kem_id);
        out.push(Config { version, config_id: Some(config_id), kem_id: Some(kem_id), kem: name.into(), kem_pq: pq, suites, public_name: Some(public_name), max_name_length: Some(max_name_length) });
    }
    Ok(out)
}

/// One DNS query for HTTPS records over UDP, over TCP when truncated: the raw answer.
fn query(name: &str, resolver: SocketAddr) -> Result<Vec<u8>, String> {
    let mut id = [0u8; 2];
    getrandom::getrandom(&mut id).map_err(|e| e.to_string())?;
    let q = crate::dns::encode_query(u16::from_be_bytes(id), name, 65)?;
    let s = UdpSocket::bind(if resolver.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(crate::dns::TIMEOUT)).ok();
    let mut buf = vec![0u8; 4096];
    let mut got = None;
    for _ in 0..crate::dns::TRIES {
        s.send_to(&q, resolver).map_err(|e| e.to_string())?;
        if let Ok((n, _)) = s.recv_from(&mut buf) {
            if n >= 12 && buf[..2] == id {
                got = Some(n);
                break;
            }
        }
    }
    let n = got.ok_or_else(|| format!("no DNS answer from {resolver}"))?;
    if buf[2] & 0x02 == 0 {
        return Ok(buf[..n].to_vec());
    }
    // Truncated: again over TCP (a 2-byte length before each message).
    let mut t = TcpStream::connect_timeout(&resolver, crate::dns::TIMEOUT).map_err(|e| format!("DNS over TCP to {resolver}: {e}"))?;
    t.set_read_timeout(Some(crate::dns::TIMEOUT)).ok();
    t.write_all(&[(q.len() >> 8) as u8, q.len() as u8]).and_then(|_| t.write_all(&q)).map_err(|e| e.to_string())?;
    let mut len = [0u8; 2];
    t.read_exact(&mut len).map_err(|e| e.to_string())?;
    let mut m = vec![0u8; u16::from_be_bytes(len) as usize];
    t.read_exact(&mut m).map_err(|e| e.to_string())?;
    Ok(m)
}

/// The `ech` SvcParam of every HTTPS record in a DNS answer (in record order).
pub fn ech_params(m: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let (qd, an) = (r16(m, 4).ok_or("short DNS answer")?, r16(m, 6).ok_or("short DNS answer")?);
    let mut p = 12;
    for _ in 0..qd {
        let (_, np) = crate::dns::read_name(m, p)?;
        p = np + 4;
    }
    let mut out = vec![];
    for _ in 0..an {
        let (_, np) = crate::dns::read_name(m, p)?;
        p = np;
        let (typ, len) = (r16(m, p).ok_or("short")?, r16(m, p + 8).ok_or("short")? as usize);
        let rd = p + 10;
        p = rd + len;
        if typ != 65 {
            continue;
        }
        let (_, mut q) = crate::dns::read_name(m, rd + 2)?;
        while q + 4 <= p {
            let (k, l) = (r16(m, q).ok_or("short")?, r16(m, q + 2).ok_or("short")? as usize);
            if k == 5 {
                out.push(m.get(q + 4..q + 4 + l).ok_or("short SvcParam")?.to_vec());
            }
            q += 4 + l;
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Tried {
    /// "accepted", "rejected", "not-offered" (no config rustls can use), "failed".
    pub status: String,
    pub group: Option<String>,
    pub ms: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub host: String,
    pub port: u16,
    pub resolver: String,
    pub configs: Vec<Config>,
    pub tried: Option<Tried>,
    /// Plain words: what it means.
    pub verdict: String,
    pub notes: Vec<String>,
    pub dns_error: Option<String>,
}

/// A handshake offering ECH with `list`: was it accepted?
fn attempt(host: &str, port: u16, list: &[u8], timeout: Duration) -> Tried {
    use rustls::client::{EchConfig, EchMode, EchStatus};
    let mut t = Tried::default();
    let cfg = match EchConfig::new(pki_types::EchConfigListBytes::from(list.to_vec()), rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES) {
        Ok(c) => c,
        Err(e) => {
            t.status = "not-offered".into();
            t.error = Some(format!("no config here that rustls can offer ({e}): only DHKEM HPKE suites are supported"));
            return t;
        }
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = match rustls::ClientConfig::builder_with_provider(provider).with_ech(EchMode::from(cfg)) {
        Ok(b) => b.with_root_certificates(roots).with_no_client_auth(),
        Err(e) => {
            t.status = "failed".into();
            t.error = Some(e.to_string());
            return t;
        }
    };
    let run = || -> Result<(rustls::ClientConnection, u64), String> {
        let name = pki_types::ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let addr = (host, port).to_socket_addrs().map_err(|e| e.to_string())?.next().ok_or("no address")?;
        let start = Instant::now();
        let mut sock = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
        sock.set_read_timeout(Some(timeout)).ok();
        sock.set_write_timeout(Some(timeout)).ok();
        let mut c = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
        while c.is_handshaking() {
            c.complete_io(&mut sock).map_err(|e| e.to_string())?;
        }
        Ok((c, start.elapsed().as_millis() as u64))
    };
    match run() {
        Ok((c, ms)) => {
            t.status = match c.ech_status() {
                EchStatus::Accepted => "accepted",
                EchStatus::Rejected => "rejected",
                _ => "not-offered",
            }
            .into();
            t.group = c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
            t.ms = Some(ms);
        }
        Err(e) => {
            // rustls reports a rejection that came with retry configs as an error.
            t.status = if e.to_lowercase().contains("ech") || e.contains("EncryptedClientHello") { "rejected" } else { "failed" }.into();
            t.error = Some(e);
        }
    }
    t
}

pub fn check(host: &str, port: u16, resolver: Option<SocketAddr>, timeout: Duration) -> Report {
    let (res, from) = crate::dns::resolver_for(resolver);
    let mut r = Report { host: host.into(), port, resolver: format!("{res} ({from})"), ..Default::default() };
    // ECH configs for a non-443 port live under the _PORT._https name (RFC 9460 §9.1).
    let qname = if port == 443 { host.to_string() } else { format!("_{port}._https.{host}") };
    let lists = match query(&qname, res).and_then(|m| ech_params(&m)) {
        Ok(l) => l,
        Err(e) => {
            r.dns_error = Some(e.clone());
            r.verdict = format!("couldn't read {qname}'s HTTPS record: {e}. Without it, ECH can't be detected (unknown, not \"no ECH\").");
            return r;
        }
    };
    if lists.is_empty() {
        r.verdict = format!("no ECH: {qname} has no HTTPS record with an ech parameter, so clients send the server name in the clear");
        return r;
    }
    for l in &lists {
        match parse_list(l) {
            Ok(c) => r.configs.extend(c),
            Err(e) => r.notes.push(e),
        }
    }
    let tried = attempt(host, port, &lists[0], timeout);
    let pq_kem = r.configs.iter().any(|c| c.kem_pq);
    let classical_kem = r.configs.iter().any(|c| !c.kem_pq && c.kem_id.is_some());
    let kems: Vec<String> = r.configs.iter().map(|c| c.kem.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let names: Vec<String> = r.configs.iter().filter_map(|c| c.public_name.clone()).collect::<std::collections::BTreeSet<_>>().into_iter().collect();
    let outer = if names.is_empty() { String::new() } else { format!("; the name on the wire is {}", names.join(", ")) };
    r.verdict = match (tried.status.as_str(), pq_kem, classical_kem) {
        ("accepted", false, _) => format!("ECH works ({}{outer}), but its HPKE key exchange is classical: the hidden name can be decrypted later by anyone who records the handshake now and gets a quantum computer", kems.join(", ")),
        ("accepted", true, _) => format!("ECH works{outer}, and a post-quantum HPKE KEM is offered ({})", kems.join(", ")),
        ("not-offered", true, false) => format!("ECH is published with a post-quantum HPKE KEM only ({}){outer}; not tried here (rustls offers DHKEM configs only)", kems.join(", ")),
        ("rejected", _, _) => format!("ECH is published ({}) but the server rejected it: the configs in DNS are stale or not the server's", kems.join(", ")),
        (_, _, _) => format!("ECH is published ({}){outer}; the handshake that tried it: {}", kems.join(", "), tried.error.clone().unwrap_or_else(|| tried.status.clone())),
    };
    if classical_kem {
        r.notes.push("the ECH key exchange is separate from the TLS one: a post-quantum TLS group (X25519MLKEM768) protects the session, not the inner ClientHello's HPKE encryption".into());
    }
    if let Some(g) = &tried.group {
        r.notes.push(format!("the outer handshake negotiated {g}"));
    }
    r.tried = Some(tried);
    r
}

pub fn text(r: &Report) -> String {
    let mut o = format!("ECH for {}:{} (DNS via {})\n\n  {}\n", r.host, r.port, r.resolver, r.verdict);
    for c in &r.configs {
        o += &format!("\n  config {} (version {:#06x}): KEM {}{} · suites {} · public name {}", c.config_id.map(|x| x.to_string()).unwrap_or("?".into()), c.version, c.kem, if c.kem_pq { " (post-quantum)" } else if c.kem_id.is_some() { " (classical)" } else { "" }, if c.suites.is_empty() { "-".into() } else { c.suites.join(", ") }, c.public_name.as_deref().unwrap_or("?"));
    }
    if let Some(t) = &r.tried {
        o += &format!("\n\n  tried: {}{}{}", t.status, t.ms.map(|m| format!(" in {m} ms")).unwrap_or_default(), t.error.as_deref().map(|e| format!(" ({e})")).unwrap_or_default());
    }
    for n in &r.notes {
        o += &format!("\n  · {n}");
    }
    o + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_ech_config_list_and_names_its_kem() {
        // One 0xfe0d config: id 7, DHKEM(X25519), a 32-byte key, HKDF-SHA256 + AES-128-GCM, max 0,
        // public name "public.example", no extensions.
        let mut c = vec![7, 0x00, 0x20, 0x00, 0x20];
        c.extend([0xAA; 32]);
        c.extend([0x00, 0x04, 0x00, 0x01, 0x00, 0x01, 0x00, 14]);
        c.extend(b"public.example");
        c.extend([0x00, 0x00]);
        let mut cfg = vec![0xfe, 0x0d];
        cfg.extend((c.len() as u16).to_be_bytes());
        cfg.extend(&c);
        let mut list = (cfg.len() as u16).to_be_bytes().to_vec();
        list.extend(&cfg);
        let got = parse_list(&list).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].kem.as_str(), got[0].kem_pq, got[0].public_name.as_deref()), ("DHKEM(X25519, HKDF-SHA256)", false, Some("public.example")));
        assert_eq!(got[0].suites, vec!["HKDF-SHA256 + AES-128-GCM"]);
        assert!(kem(0x647a).1 && kem(0x0041).1 && !kem(0x0020).1);
        assert!(parse_list(&list[..10]).is_err());
    }
}
