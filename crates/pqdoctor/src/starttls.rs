//! The non-mail plaintext upgrades. Each reads exactly the bytes of the server's go-ahead (never
//! more), so the next byte on the socket is the server's TLS reply.
//!
//! - FTP, RFC 4217 §4: `AUTH TLS` → `234`.
//! - XMPP, RFC 6120 §5.4: stream header, `<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>` →
//!   `<proceed/>`.
//! - LDAP, RFC 4511 §4.14 / RFC 4513 §3: ExtendedRequest with requestName 1.3.6.1.4.1.1466.20037
//!   → ExtendedResponse with resultCode success (BER).
//! - PostgreSQL (protocol docs, "SSL Session Encryption"): SSLRequest (length 8, code 80877103)
//!   → a single byte `S`.
//! - MySQL (client/server protocol, "Protocol::SSLRequest"): read the initial handshake, check
//!   CLIENT_SSL (0x0800), send a 32-byte SSLRequest with CLIENT_SSL set.
//! - RDP, [MS-RDPBCGR] 2.2.1.1 / 2.2.1.2: TPKT + X.224 Connection Request carrying RDP_NEG_REQ
//!   with PROTOCOL_SSL | PROTOCOL_HYBRID → Connection Confirm with RDP_NEG_RSP; TLS follows
//!   either way (CredSSP runs inside TLS and is never reached here).

use crate::Starttls;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Instant;

fn read_exact(s: &mut TcpStream, n: usize, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut out = vec![0u8; n];
    let mut got = 0;
    while got < n {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out waiting for the server".into());
        }
        let _ = s.set_read_timeout(Some(left));
        match s.read(&mut out[got..]) {
            Ok(0) => return Err("the server closed the connection".into()),
            Ok(k) => got += k,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(out)
}

fn send(s: &mut TcpStream, b: &[u8]) -> Result<(), String> {
    s.write_all(b).map_err(|e| e.to_string())
}

pub(crate) fn upgrade(s: &mut TcpStream, proto: Starttls, host: &str, deadline: Instant) -> Result<String, String> {
    match proto {
        Starttls::Ftp => ftp(s, deadline),
        Starttls::Xmpp => xmpp(s, host, deadline),
        Starttls::Ldap => ldap(s, deadline),
        Starttls::Postgres => postgres(s, deadline),
        Starttls::Mysql => mysql(s, deadline),
        Starttls::Rdp => rdp(s, deadline),
        Starttls::Smtp | Starttls::Imap | Starttls::Pop3 => unreachable!("mail upgrades live in lib.rs"),
    }
}

/// An FTP reply (RFC 959 §4.2): `ddd text`, or `ddd-` then any lines (which needn't start with
/// the code) up to one starting with `ddd `. Returns (code, lines).
pub(crate) fn ftp_reply(s: &mut TcpStream, deadline: Instant) -> Result<(String, Vec<String>), String> {
    let first = crate::read_line(s, deadline)?;
    let code: String = first.chars().take(3).collect();
    let multi = first.as_bytes().get(3) == Some(&b'-');
    let mut lines = vec![first];
    if multi {
        loop {
            if lines.len() > 200 {
                return Err("the server's FTP reply is too long".into());
            }
            let l = crate::read_line(s, deadline)?;
            let end = l.starts_with(&format!("{code} ")) || l == code;
            lines.push(l);
            if end {
                break;
            }
        }
    }
    Ok((code, lines))
}

fn ftp(s: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    let (code, greeting) = ftp_reply(s, deadline)?;
    if code != "220" {
        return Err(format!("FTP greeting was {:?}", greeting.join(" ")));
    }
    send(s, b"AUTH TLS\r\n")?;
    let (code, go) = ftp_reply(s, deadline)?;
    if code != "234" {
        return Err(format!("the server doesn't offer AUTH TLS: {:?}", go.join(" ")));
    }
    // Multi-line greetings often name the software on the last line ("220 (vsFTPd 3.0.5)").
    Ok(greeting.join(" "))
}

/// The XMPP domain for the stream header: the host name (an address has none, so `localhost`).
fn xmpp_domain(host: &str) -> &str {
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        "localhost"
    } else {
        host
    }
}

/// A tag's local name (any namespace prefix dropped) and whether it is a closing tag:
/// `</stream:features>` → ("features", true), `<tls:proceed xmlns:tls='…'/>` → ("proceed", false).
/// XMPP servers may bind the namespaces to other prefixes (RFC 6120 §4.8.5); the URI is what counts.
pub fn tag_name(t: &str) -> (&str, bool) {
    let t = t.trim_start_matches('<');
    let (close, t) = match t.strip_prefix('/') {
        Some(r) => (true, r),
        None => (false, t),
    };
    let name = t.split(|c: char| c.is_whitespace() || c == '>' || c == '/').next().unwrap_or("");
    (name.rsplit(':').next().unwrap_or(name), close)
}

/// Reads XML up to and including the first tag (start, end or empty) whose text satisfies `stop`,
/// byte by byte. Returns everything read and the tag that stopped it.
fn xml_until_tag(s: &mut TcpStream, deadline: Instant, stop: impl Fn(&str) -> bool) -> Result<(String, String), String> {
    let mut all = Vec::new();
    let mut tag = Vec::new();
    let mut in_tag = false;
    loop {
        let b = read_exact(s, 1, deadline)?[0];
        all.push(b);
        if all.len() > 64 * 1024 {
            return Err("the server's XMPP stream features are over 64 KB".into());
        }
        if b == b'<' {
            in_tag = true;
            tag.clear();
        }
        if in_tag {
            tag.push(b);
        }
        if b == b'>' && in_tag {
            in_tag = false;
            let t = String::from_utf8_lossy(&tag).into_owned();
            if stop(&t) {
                return Ok((String::from_utf8_lossy(&all).into_owned(), t));
            }
        }
    }
}

fn xmpp(s: &mut TcpStream, host: &str, deadline: Instant) -> Result<String, String> {
    let domain = xmpp_domain(host);
    send(
        s,
        format!("<?xml version='1.0'?><stream:stream to='{domain}' version='1.0' xml:lang='en' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>").as_bytes(),
    )?;
    // Up to the end of the features (or a stream error, or the stream's end), whatever prefix the
    // server binds the stream namespace to.
    let (got, last) = xml_until_tag(s, deadline, |t| {
        let (name, close) = tag_name(t);
        (close && matches!(name, "features" | "error" | "stream")) || (!close && name == "error" && t.ends_with("/>"))
    })?;
    if matches!(tag_name(&last), ("error", _) | ("stream", true)) {
        let at = got.find(":error").or_else(|| got.find("<error")).unwrap_or(0);
        return Err(format!("XMPP stream error: {}", got[at..].chars().take(160).collect::<String>()));
    }
    if !got.contains("urn:ietf:params:xml:ns:xmpp-tls") {
        return Err("the server doesn't offer STARTTLS (no xmpp-tls in its stream features)".into());
    }
    send(s, b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")?;
    let (reply, last) = xml_until_tag(s, deadline, |t| matches!(tag_name(t), ("proceed" | "failure", false) | ("stream", true)))?;
    if tag_name(&last) != ("proceed", false) {
        return Err(format!("STARTTLS was refused: {}", reply.chars().take(160).collect::<String>()));
    }
    // The stream header's `from` names the domain; there's no software name in XMPP.
    let from = got.split("from=").nth(1).and_then(|r| r.get(1..)).and_then(|r| r.split(['\'', '"']).next()).unwrap_or(domain);
    Ok(format!("XMPP stream from {from}"))
}

/// The LDAP StartTLS ExtendedRequest, messageID 1.
pub fn ldap_starttls_request() -> Vec<u8> {
    let oid = b"1.3.6.1.4.1.1466.20037";
    let mut req = vec![0x80, oid.len() as u8];
    req.extend(oid);
    let mut op = vec![0x77, req.len() as u8];
    op.extend(req);
    let mut body = vec![0x02, 0x01, 0x01];
    body.extend(op);
    let mut msg = vec![0x30, body.len() as u8];
    msg.extend(body);
    msg
}

/// Reads one BER TLV (definite length) and returns (tag, content).
fn ber_read(s: &mut TcpStream, deadline: Instant) -> Result<(u8, Vec<u8>), String> {
    let h = read_exact(s, 2, deadline)?;
    let len = if h[1] < 0x80 {
        h[1] as usize
    } else {
        let n = (h[1] & 0x7f) as usize;
        if n == 0 || n > 4 {
            return Err("the server's LDAP reply has an unsupported length".into());
        }
        read_exact(s, n, deadline)?.iter().fold(0usize, |a, b| (a << 8) | *b as usize)
    };
    if len > 64 * 1024 {
        return Err("the server's LDAP reply is too big".into());
    }
    Ok((h[0], read_exact(s, len, deadline)?))
}

/// TLVs inside a BER content.
fn ber_children(b: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 2 <= b.len() {
        let tag = b[p];
        let (len, hdr) = if b[p + 1] < 0x80 {
            (b[p + 1] as usize, 2)
        } else {
            let n = (b[p + 1] & 0x7f) as usize;
            // Same limit as `ber_read`: more than 4 length bytes would overflow the fold.
            if n == 0 || n > 4 || p + 2 + n > b.len() {
                break;
            }
            (b[p + 2..p + 2 + n].iter().fold(0usize, |a, x| (a << 8) | *x as usize), 2 + n)
        };
        let end = match (p + hdr).checked_add(len) {
            Some(e) if e <= b.len() => e,
            _ => break,
        };
        out.push((tag, &b[p + hdr..end]));
        p = end;
    }
    out
}

pub fn ldap_result_name(code: u32) -> &'static str {
    match code {
        0 => "success",
        1 => "operationsError",
        2 => "protocolError",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        12 => "unavailableCriticalExtension",
        13 => "confidentialityRequired",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        80 => "other",
        _ => "error",
    }
}

fn ldap(s: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    send(s, &ldap_starttls_request())?;
    let (tag, msg) = ber_read(s, deadline)?;
    if tag != 0x30 {
        return Err("the server's reply isn't an LDAP message".into());
    }
    let kids = ber_children(&msg);
    let Some((0x78, resp)) = kids.get(1).copied() else {
        return Err("the server didn't answer with an ExtendedResponse".into());
    };
    let code = ber_children(resp).first().filter(|(t, _)| *t == 0x0a).map(|(_, v)| v.iter().fold(0u32, |a, b| (a << 8) | *b as u32)).ok_or("the server's ExtendedResponse has no resultCode")?;
    if code != 0 {
        return Err(format!("StartTLS was refused: {} ({code})", ldap_result_name(code)));
    }
    Ok("LDAP StartTLS accepted".into())
}

/// PostgreSQL's SSLRequest: Int32 length 8, Int32 80877103.
pub const PG_SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

fn postgres(s: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    send(s, &PG_SSL_REQUEST)?;
    match read_exact(s, 1, deadline)?[0] {
        b'S' => Ok("PostgreSQL SSLRequest accepted".into()),
        b'N' => Err("the server doesn't do SSL (it answered N to SSLRequest)".into()),
        b'E' => Err("the server answered SSLRequest with an error (a very old PostgreSQL, or not PostgreSQL)".into()),
        x => Err(format!("unexpected reply 0x{x:02x} to SSLRequest: not PostgreSQL?")),
    }
}

pub const CLIENT_SSL: u32 = 0x0800;
const CLIENT_LONG_PASSWORD: u32 = 0x0001;
const CLIENT_PROTOCOL_41: u32 = 0x0200;
const CLIENT_SECURE_CONNECTION: u32 = 0x8000;

/// The SSLRequest packet, sequence 1 (the reply to a greeting with sequence 0).
pub fn mysql_ssl_request() -> Vec<u8> {
    mysql_ssl_request_seq(1)
}

/// The SSLRequest packet with sequence `seq`: one more than the greeting's. It carries no user
/// name, password or database: only capability flags, the max packet size and a charset.
pub fn mysql_ssl_request_seq(seq: u8) -> Vec<u8> {
    let caps = CLIENT_LONG_PASSWORD | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_SSL;
    let mut p = Vec::with_capacity(36);
    p.extend([32, 0, 0, seq]); // length 32, sequence
    p.extend(caps.to_le_bytes());
    p.extend((16u32 * 1024 * 1024).to_le_bytes()); // max packet
    p.push(45); // utf8mb4_general_ci
    p.extend([0u8; 23]);
    p
}

/// (server version, capability flags) from MySQL's initial handshake (protocol 10) payload.
pub fn mysql_greeting(p: &[u8]) -> Result<(String, u32), String> {
    match p.first() {
        Some(10) => {}
        Some(0xff) => {
            let msg = String::from_utf8_lossy(p.get(3..).unwrap_or(&[])).chars().take(160).collect::<String>();
            return Err(format!("the server refused the connection: {msg}"));
        }
        _ => return Err("not a MySQL handshake (protocol 10)".into()),
    }
    let end = p[1..].iter().position(|&b| b == 0).ok_or("bad MySQL handshake")? + 1;
    let version = String::from_utf8_lossy(&p[1..end]).into_owned();
    // version\0, thread id (4), auth data part 1 (8), filler (1), capabilities low (2), charset (1),
    // status (2), capabilities high (2)
    let at = end + 1 + 4 + 8 + 1;
    let low = p.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32).ok_or("short MySQL handshake")?;
    let high = p.get(at + 5..at + 7).map(|b| u16::from_le_bytes([b[0], b[1]]) as u32).unwrap_or(0);
    Ok((version, low | high << 16))
}

fn mysql(s: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    let h = read_exact(s, 4, deadline)?;
    let len = u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize;
    if len > 64 * 1024 {
        return Err("the server's MySQL handshake is too big".into());
    }
    let payload = read_exact(s, len, deadline)?;
    let (version, caps) = mysql_greeting(&payload)?;
    if caps & CLIENT_SSL == 0 {
        return Err(format!("MySQL {version} doesn't offer TLS (no CLIENT_SSL)"));
    }
    // The client's packet follows the greeting's sequence number (normally 0, so 1).
    send(s, &mysql_ssl_request_seq(h[3].wrapping_add(1)))?;
    Ok(format!("MySQL {version}"))
}

pub const PROTOCOL_SSL: u32 = 0x0000_0001;
pub const PROTOCOL_HYBRID: u32 = 0x0000_0002;

/// TPKT + X.224 Connection Request + RDP_NEG_REQ (no cookie).
pub fn rdp_connection_request() -> Vec<u8> {
    let mut x224 = vec![0xe0, 0, 0, 0, 0, 0]; // CR, dst-ref, src-ref, class 0
    x224.extend([0x01, 0x00, 0x08, 0x00]); // RDP_NEG_REQ, flags, length 8 (LE)
    x224.extend((PROTOCOL_SSL | PROTOCOL_HYBRID).to_le_bytes());
    let mut tpdu = vec![x224.len() as u8];
    tpdu.extend(x224);
    let mut out = vec![3, 0];
    out.extend(((tpdu.len() + 4) as u16).to_be_bytes());
    out.extend(tpdu);
    out
}

pub fn rdp_failure(code: u32) -> &'static str {
    match code {
        1 => "SSL_REQUIRED_BY_SERVER",
        2 => "SSL_NOT_ALLOWED_BY_SERVER (standard RDP security only: no TLS)",
        3 => "SSL_CERT_NOT_ON_SERVER",
        4 => "INCONSISTENT_FLAGS",
        5 => "HYBRID_REQUIRED_BY_SERVER",
        6 => "SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER",
        _ => "negotiation failure",
    }
}

/// The selected protocol from a Connection Confirm's TPDU (after the TPKT header).
pub fn rdp_confirm(tpdu: &[u8]) -> Result<u32, String> {
    if tpdu.len() < 7 || tpdu[1] & 0xf0 != 0xd0 {
        return Err("not an X.224 Connection Confirm: not RDP?".into());
    }
    let neg = &tpdu[7..];
    match neg.first() {
        None => Err("the server sent no RDP_NEG_RSP: legacy RDP security only, no TLS".into()),
        Some(2) if neg.len() >= 8 => Ok(u32::from_le_bytes([neg[4], neg[5], neg[6], neg[7]])),
        Some(3) if neg.len() >= 8 => Err(format!("RDP negotiation failed: {}", rdp_failure(u32::from_le_bytes([neg[4], neg[5], neg[6], neg[7]])))),
        _ => Err("unreadable RDP negotiation reply".into()),
    }
}

fn rdp(s: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    send(s, &rdp_connection_request())?;
    let h = read_exact(s, 4, deadline)?;
    if h[0] != 3 {
        return Err("not a TPKT reply: not RDP?".into());
    }
    let len = u16::from_be_bytes([h[2], h[3]]) as usize;
    if !(11..=1024).contains(&len) {
        return Err("bad TPKT length".into());
    }
    let tpdu = read_exact(s, len - 4, deadline)?;
    match rdp_confirm(&tpdu)? {
        0 => Err("the server chose standard RDP security (no TLS)".into()),
        p => Ok(format!("RDP negotiated {}", if p & PROTOCOL_HYBRID != 0 { "CredSSP (TLS first)" } else { "TLS" })),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn wire_formats() {
        // 30 1d 02 01 01 77 18 80 16 "1.3.6.1.4.1.1466.20037"
        let r = ldap_starttls_request();
        assert_eq!(&r[..9], &[0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16]);
        assert_eq!(&r[9..], b"1.3.6.1.4.1.1466.20037");
        assert_eq!(r.len(), 31);
        assert_eq!(u32::from_be_bytes([PG_SSL_REQUEST[4], PG_SSL_REQUEST[5], PG_SSL_REQUEST[6], PG_SSL_REQUEST[7]]), 80877103);
        let m = mysql_ssl_request();
        assert_eq!((m.len(), m[3]), (36, 1));
        assert_ne!(u32::from_le_bytes([m[4], m[5], m[6], m[7]]) & CLIENT_SSL, 0);
        let rdp = rdp_connection_request();
        assert_eq!(rdp, vec![3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 3, 0, 0, 0]);
        assert_eq!(rdp_confirm(&[14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0]), Ok(1));
        assert!(rdp_confirm(&[14, 0xd0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 5, 0, 0, 0]).unwrap_err().contains("HYBRID_REQUIRED"));
        assert_eq!(xmpp_domain("10.0.0.1"), "localhost");
        assert_eq!(xmpp_domain("jabber.example.org"), "jabber.example.org");
    }

    #[test]
    fn ber_children_rejects_huge_long_form_length() {
        // The body of `30 12 02 90 ff*16`: a 16-byte length must not overflow.
        let mut b = vec![0x02, 0x90];
        b.extend([0xff; 16]);
        assert!(ber_children(&b).is_empty());
        // Four 0xff length bytes are accepted by the fold but overrun the buffer.
        assert!(ber_children(&[0x02, 0x84, 0xff, 0xff, 0xff, 0xff, 0x00]).is_empty());
        assert_eq!(ber_children(&[0x02, 0x81, 0x01, 0x07]), vec![(0x02, &[0x07][..])]);
    }

    #[test]
    fn mysql_greeting_parses_caps() {
        let mut p = vec![10];
        p.extend(b"8.0.36\0");
        p.extend([1, 0, 0, 0]);
        p.extend([0x41; 8]);
        p.push(0);
        p.extend(((CLIENT_SSL | CLIENT_PROTOCOL_41) as u16).to_le_bytes());
        p.push(45);
        p.extend([2, 0]);
        p.extend([0x08, 0x00]);
        let (v, caps) = mysql_greeting(&p).unwrap();
        assert_eq!(v, "8.0.36");
        assert_ne!(caps & CLIENT_SSL, 0);
        assert_eq!(caps >> 16, 8);
        assert!(mysql_greeting(&[0xff, 0x10, 0x04, b'H', b'i']).unwrap_err().contains("refused"));
    }
}
