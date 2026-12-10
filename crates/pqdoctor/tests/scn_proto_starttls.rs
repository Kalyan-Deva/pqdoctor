//! P1 scenario checks (lab/scenarios, PQD-0576–0620, 1376–1475) for the plaintext upgrades before
//! the ClientHello: SMTP, IMAP, POP3 (lib.rs) and FTP, XMPP, LDAP, PostgreSQL, MySQL, RDP
//! (starttls.rs). Fake servers on loopback record every byte the client sends.

use pqdoctor::{starttls_upgrade_for, Options, Starttls, StarttlsMode, Verdict};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Log = Arc<Mutex<Vec<u8>>>;

/// One connection at a time: `script` gets the accepted stream and a log to put what the client
/// sent into. Keeps accepting (check_with makes several connections).
fn server(script: impl Fn(&mut TcpStream, &Log) + Send + Sync + 'static) -> (SocketAddr, Log) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let log: Log = Arc::default();
    let lg = log.clone();
    let script = Arc::new(script);
    std::thread::spawn(move || {
        for c in l.incoming() {
            let Ok(mut c) = c else { return };
            let (lg, script) = (lg.clone(), script.clone());
            std::thread::spawn(move || {
                c.set_read_timeout(Some(Duration::from_secs(12))).unwrap();
                script(&mut c, &lg);
            });
        }
    });
    (addr, log)
}

/// Reads one CRLF line from the client into the log.
fn line(c: &mut TcpStream, log: &Log) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while c.read(&mut b).unwrap_or(0) == 1 {
        out.push(b[0]);
        if b[0] == b'\n' {
            break;
        }
    }
    log.lock().unwrap().extend(&out);
    String::from_utf8_lossy(&out).trim_end().to_string()
}

fn exact(c: &mut TcpStream, n: usize, log: &Log) -> Vec<u8> {
    let mut v = vec![0u8; n];
    c.read_exact(&mut v).unwrap();
    log.lock().unwrap().extend(&v);
    v
}

/// Everything the client sent after the upgrade, until it hangs up (or 2 s).
fn rest(c: &mut TcpStream) -> Vec<u8> {
    c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut v = Vec::new();
    let _ = c.read_to_end(&mut v);
    v
}

fn upgrade(addr: SocketAddr, p: Starttls, host: &str) -> Result<String, String> {
    let mut s = TcpStream::connect(addr).unwrap();
    starttls_upgrade_for(&mut s, p, host)
}

fn slow(c: &mut TcpStream, b: &[u8]) {
    for piece in b.chunks(3) {
        c.write_all(piece).unwrap();
        c.flush().unwrap();
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn log_text(l: &Log) -> String {
    String::from_utf8_lossy(&l.lock().unwrap()).into_owned()
}

// ── SMTP ─────────────────────────────────────────────────────────────────────

/// PQD-0576, PQD-0577, PQD-0580, PQD-0599, PQD-0649, PQD-1394: a multi-line 220 greeting split
/// across packets, a multi-line EHLO reply with STARTTLS (lower case) in the middle: the upgrade
/// works, and the client sent exactly EHLO and STARTTLS (no HELO, MAIL, RCPT, DATA or AUTH).
#[test]
fn scn_smtp_multiline_split_replies_and_only_two_commands() {
    let (addr, log) = server(|c, log| {
        slow(c, b"220-mx.lab.test ESMTP Postfix\r\n220 no UCE\r\n");
        let ehlo = line(c, log);
        assert!(ehlo.starts_with("EHLO "), "{ehlo}");
        slow(c, b"250-mx.lab.test\r\n250-PIPELINING\r\n250-starttls\r\n250-SMTPUTF8\r\n250 8BITMIME\r\n");
        line(c, log);
        slow(c, b"220 2.0.0 Ready to start TLS\r\n");
        let after = rest(c);
        log.lock().unwrap().extend(after);
    });
    let greeting = upgrade(addr, Starttls::Smtp, "mx.lab.test").unwrap();
    assert!(greeting.contains("Postfix"), "{greeting}");
    std::thread::sleep(Duration::from_millis(2300));
    assert_eq!(log_text(&log), "EHLO pqdoctor.invalid\r\nSTARTTLS\r\n");
}

/// PQD-0586, PQD-1379: STARTTLS answered 454 is a refusal (never "TLS active"); no STARTTLS in
/// EHLO is "doesn't offer STARTTLS", an error, not a diagnosis.
#[test]
fn scn_smtp_454_and_no_starttls_are_errors() {
    let (addr, _) = server(|c, log| {
        c.write_all(b"220 mx ESMTP\r\n").unwrap();
        line(c, log);
        c.write_all(b"250-mx\r\n250 STARTTLS\r\n").unwrap();
        line(c, log);
        c.write_all(b"454 4.7.0 TLS not available due to temporary reason\r\n").unwrap();
    });
    let e = upgrade(addr, Starttls::Smtp, "").unwrap_err();
    assert!(e.contains("refused") && e.contains("454"), "{e}");
    let (addr, _) = server(|c, log| {
        c.write_all(b"220 mx ESMTP\r\n").unwrap();
        line(c, log);
        c.write_all(b"250-mx\r\n250 SIZE 1000\r\n").unwrap();
    });
    let e = upgrade(addr, Starttls::Smtp, "").unwrap_err();
    assert!(e.contains("doesn't offer STARTTLS"), "{e}");
    // PQD-1379: a middlebox stripping STARTTLS from EHLO looks the same; the error says so.
    assert!(e.contains("(or something on the network path removed it)"), "{e}");
}

/// PQD-0587: a server that says 220 to STARTTLS but then keeps talking plaintext is never called
/// post-quantum: the verdict comes from the bytes after the upgrade, which aren't TLS.
#[test]
fn scn_smtp_plaintext_after_go_ahead_is_not_pq() {
    let (addr, _) = server(|c, log| {
        c.write_all(b"220 mx ESMTP\r\n").unwrap();
        line(c, log);
        c.write_all(b"250-mx\r\n250 STARTTLS\r\n").unwrap();
        line(c, log);
        c.write_all(b"220 go ahead\r\n").unwrap();
        let mut b = [0u8; 4096];
        let _ = c.read(&mut b);
        let _ = c.write_all(b"500 5.5.2 Error: bad syntax\r\n");
    });
    let o = Options { starttls: StarttlsMode::On(Starttls::Smtp), http_header: false, auth: false, groups: false, fingerprint: false, ..Options::default() };
    let r = pqdoctor::check_with("127.0.0.1", addr.port(), &o).unwrap();
    assert!(!matches!(r.verdict, Verdict::Pq | Verdict::PqWithWarning), "{:?} {}", r.verdict, r.headline);
}

/// PQD-0600: a tarpit that trickles its banner a byte at a time never holds the upgrade past its
/// deadline (10 s).
#[test]
fn scn_smtp_tarpit_hits_the_deadline() {
    let (addr, _) = server(|c, _| {
        for _ in 0..200 {
            if c.write_all(b"2").is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    });
    let t = Instant::now();
    let e = upgrade(addr, Starttls::Smtp, "").unwrap_err();
    // lib.rs read_line passes the OS's timeout text through (Windows: os error 10060).
    assert!(e.contains("timed out") || e.contains("10060") || e.contains("os error 11"), "{e}");
    assert!(t.elapsed() >= Duration::from_secs(9) && t.elapsed() < Duration::from_secs(12), "{:?}", t.elapsed());
}

/// PQD-0584: 465 is TLS from the first byte (no STARTTLS), 587 and 25 are SMTP STARTTLS.
#[test]
fn scn_smtp_ports() {
    assert_eq!(Starttls::for_port(465), None);
    assert_eq!(Starttls::for_port(587), Some(Starttls::Smtp));
    assert_eq!(Starttls::for_port(25), Some(Starttls::Smtp));
    assert_eq!(StarttlsMode::Auto.resolve(465), None);
}

// ── IMAP, POP3 ───────────────────────────────────────────────────────────────

/// PQD-0601, PQD-0602, PQD-0603: untagged lines before a tagged OK split across packets are read
/// to the tag; a PREAUTH greeting (where STARTTLS isn't allowed, RFC 9051 §6.2.1) is named.
#[test]
fn scn_imap_split_tagged_ok_and_preauth() {
    let (addr, log) = server(|c, log| {
        c.write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS LOGINDISABLED] Dovecot ready.\r\n").unwrap();
        line(c, log);
        slow(c, b"* BYE not really\r\n* CAPABILITY IMAP4rev1\r\npq1 OK Begin TLS negotiation now.\r\n");
    });
    assert!(upgrade(addr, Starttls::Imap, "").unwrap().contains("Dovecot"));
    assert_eq!(log_text(&log), "pq1 STARTTLS\r\n");
    let (addr, _) = server(|c, _| c.write_all(b"* PREAUTH IMAP4rev1 server logged in as Smith\r\n").unwrap());
    assert!(upgrade(addr, Starttls::Imap, "").unwrap_err().contains("PREAUTH"));
}

/// PQD-0604, PQD-0605: POP3 with an unusual banner (APOP timestamp, UTF-8) upgrades with STLS
/// alone (no CAPA, USER or PASS).
#[test]
fn scn_pop3_odd_banner_and_only_stls() {
    let (addr, log) = server(|c, log| {
        c.write_all("+OK POP3 server ready <1896.697170952@dbc.mtview.ca.us> \u{2603}\r\n".as_bytes()).unwrap();
        line(c, log);
        c.write_all(b"+OK Begin TLS negotiation\r\n").unwrap();
    });
    assert!(upgrade(addr, Starttls::Pop3, "").unwrap().starts_with("+OK POP3"));
    assert_eq!(log_text(&log), "STLS\r\n");
}

// ── FTP, XMPP, LDAP ──────────────────────────────────────────────────────────

/// PQD-0606, PQD-0607: multi-line 220 and 234 replies parse; the client sends AUTH TLS only,
/// never USER or PASS.
#[test]
fn scn_ftp_multiline_replies_and_no_user() {
    let (addr, log) = server(|c, log| {
        slow(c, b"220-Welcome\r\n  to the lab\r\n220 (vsFTPd 3.0.5)\r\n");
        line(c, log);
        slow(c, b"234-Using authentication type TLS\r\n234 Proceed\r\n");
    });
    assert!(upgrade(addr, Starttls::Ftp, "").unwrap().contains("vsFTPd"));
    assert_eq!(log_text(&log), "AUTH TLS\r\n");
}

/// The rest of an XMPP server: features (with these prefixes) then `proceed`, a byte at a time.
fn xmpp_server(features: &'static str, proceed: &'static str) -> (SocketAddr, Log) {
    server(move |c, log| {
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(b"'>") && !got.ends_with(b"\">") && got.len() < 4096 {
            if c.read(&mut b).unwrap_or(0) != 1 {
                return;
            }
            got.push(b[0]);
        }
        slow(c, features.as_bytes());
        let mut starttls = Vec::new();
        while !starttls.ends_with(b"/>") && starttls.len() < 200 {
            if c.read(&mut b).unwrap_or(0) != 1 {
                return;
            }
            starttls.push(b[0]);
        }
        log.lock().unwrap().extend(&starttls);
        for x in proceed.as_bytes() {
            let _ = c.write_all(&[*x]);
        }
    })
}

/// PQD-0609, PQD-0610: other namespace prefixes (`s:` for the stream, `tls:` for xmpp-tls) are
/// the same namespaces: STARTTLS is found and `<tls:proceed/>`, sent a byte per packet, is the
/// go-ahead. Before, the prefixed `</s:features>` was never seen and the upgrade timed out.
#[test]
fn scn_xmpp_other_prefixes_and_split_proceed() {
    let (addr, log) = xmpp_server(
        "<?xml version='1.0'?><s:stream xmlns:s='http://etherx.jabber.org/streams' xmlns='jabber:client' from='lab.test' id='x' version='1.0'><s:features><tls:starttls xmlns:tls='urn:ietf:params:xml:ns:xmpp-tls'><tls:required/></tls:starttls></s:features>",
        "<tls:proceed xmlns:tls='urn:ietf:params:xml:ns:xmpp-tls'/>",
    );
    let t = Instant::now();
    assert_eq!(upgrade(addr, Starttls::Xmpp, "lab.test").unwrap(), "XMPP stream from lab.test");
    // Under the 10 s upgrade deadline (2 × READ_TIMEOUT): the go-ahead was seen, not waited out. The server's
    // byte-at-a-time sends take a few seconds on a slow CI machine, so not tighter than that.
    assert!(t.elapsed() < Duration::from_secs(9), "{:?}", t.elapsed());
    assert!(log_text(&log).contains("urn:ietf:params:xml:ns:xmpp-tls"));
    // The usual prefixes still work; a <failure/> (any prefix) is a refusal.
    let (addr, _) = xmpp_server(
        "<stream:stream xmlns:stream='http://etherx.jabber.org/streams' from='lab.test' version='1.0'><stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>",
        "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>",
    );
    assert!(upgrade(addr, Starttls::Xmpp, "lab.test").is_ok());
    let (addr, _) = xmpp_server(
        "<s:stream xmlns:s='http://etherx.jabber.org/streams' version='1.0'><s:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></s:features>",
        "<t:failure xmlns:t='urn:ietf:params:xml:ns:xmpp-tls'/></s:stream>",
    );
    assert!(upgrade(addr, Starttls::Xmpp, "lab.test").unwrap_err().contains("refused"));
    // A prefixed stream error is an error, not a timeout.
    let (addr, _) = xmpp_server("<s:stream xmlns:s='http://etherx.jabber.org/streams' version='1.0'><s:error><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></s:error>", "");
    let t = Instant::now();
    assert!(upgrade(addr, Starttls::Xmpp, "lab.test").unwrap_err().contains("stream error"));
    // Under the 10 s upgrade deadline (2 × READ_TIMEOUT): the go-ahead was seen, not waited out. The server's
    // byte-at-a-time sends take a few seconds on a slow CI machine, so not tighter than that.
    assert!(t.elapsed() < Duration::from_secs(9), "{:?}", t.elapsed());
    assert_eq!(pqdoctor::starttls::tag_name("</s:features>"), ("features", true));
    assert_eq!(pqdoctor::starttls::tag_name("<tls:proceed xmlns:tls='x'/>"), ("proceed", false));
}

fn ldap_response(code: u8, long_form: bool) -> Vec<u8> {
    // ExtendedResponse [APPLICATION 24]: resultCode, matchedDN, diagnosticMessage, responseName [10].
    let mut er = vec![0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x05];
    er.extend(b"hello");
    er.extend([0x8a, 0x16]);
    er.extend(b"1.3.6.1.4.1.1466.20037");
    let tlv = |tag: u8, body: &[u8]| {
        let mut v = vec![tag];
        if long_form {
            v.push(0x84);
            v.extend((body.len() as u32).to_be_bytes());
        } else {
            v.push(body.len() as u8);
        }
        v.extend(body);
        v
    };
    let mut msg = vec![0x02, 0x01, 0x01];
    msg.extend(tlv(0x78, &er));
    tlv(0x30, &msg)
}

/// PQD-0611, PQD-0612: an ExtendedResponse with matchedDN, diagnosticMessage and responseName,
/// in long-form (4-byte) BER lengths, parses; a non-zero resultCode is a refusal.
#[test]
fn scn_ldap_optional_fields_and_long_lengths() {
    for long in [false, true] {
        let (addr, log) = server(move |c, log| {
            exact(c, 31, log);
            c.write_all(&ldap_response(0, long)).unwrap();
        });
        assert_eq!(upgrade(addr, Starttls::Ldap, "").unwrap(), "LDAP StartTLS accepted");
        assert_eq!(log.lock().unwrap().clone(), pqdoctor::starttls::ldap_starttls_request());
    }
    let (addr, _) = server(|c, log| {
        exact(c, 31, log);
        c.write_all(&ldap_response(1, true)).unwrap();
    });
    assert!(upgrade(addr, Starttls::Ldap, "").unwrap_err().contains("operationsError"));
}

// ── PostgreSQL, MySQL, RDP ───────────────────────────────────────────────────

/// PQD-0613, PQD-0619: SSLRequest → S, and the client then sends only TLS (no StartupMessage);
/// a server that says S and then answers plaintext is never post-quantum.
#[test]
fn scn_postgres_ssl_request_only_then_tls() {
    let (addr, log) = server(|c, log| {
        let mut req = [0u8; 8];
        c.read_exact(&mut req).unwrap();
        c.write_all(b"S").unwrap();
        let mut b = [0u8; 1];
        let next = match c.read(&mut b) {
            Ok(1) => b[0],
            _ => 0,
        };
        // Per connection: 'T' an SSLRequest then a TLS record; 'C' an SSLRequest then a hang-up
        // (the first upgrade, which only reads the greeting); 'X' anything else.
        log.lock().unwrap().push(match (req == pqdoctor::starttls::PG_SSL_REQUEST, next) {
            (true, 22) => b'T',
            (true, 0) => b'C',
            _ => b'X',
        });
        let _ = c.write_all(b"EFATAL: unsupported frontend protocol\0");
    });
    let o = Options { starttls: StarttlsMode::On(Starttls::Postgres), http_header: false, auth: false, groups: false, fingerprint: false, ..Options::default() };
    let r = pqdoctor::check_with("127.0.0.1", addr.port(), &o).unwrap();
    assert!(!matches!(r.verdict, Verdict::Pq | Verdict::PqWithWarning), "{:?}", r.verdict);
    let l = log.lock().unwrap().clone();
    assert!(l.contains(&b'T') && !l.contains(&b'X'), "after S the next bytes must be a TLS record, never a StartupMessage: {l:?}");
}

fn mysql_greeting(seq: u8, caps: u32) -> Vec<u8> {
    let mut p = vec![10];
    p.extend(b"8.4.3\0");
    p.extend([1, 0, 0, 0]);
    p.extend([0x41; 8]);
    p.push(0);
    p.extend(((caps & 0xffff) as u16).to_le_bytes());
    p.push(45);
    p.extend([2, 0]);
    p.extend(((caps >> 16) as u16).to_le_bytes());
    p.push(21);
    p.extend([0; 10]);
    p.extend([0x42; 13]);
    p.extend(b"caching_sha2_password\0");
    let mut out = (p.len() as u32).to_le_bytes()[..3].to_vec();
    out.push(seq);
    out.extend(p);
    out
}

/// PQD-0615, PQD-0616, PQD-1462: CLIENT_SSL is read from the full capability bitmap (here with
/// high flags set too); the SSLRequest follows the greeting's sequence number (1 after 0, 6 after
/// 5) and carries no user name, password or database.
#[test]
fn scn_mysql_caps_sequence_and_no_credentials() {
    for seq in [0u8, 5] {
        let (addr, log) = server(move |c, log| {
            c.write_all(&mysql_greeting(seq, 0x0800 | 0x0200 | 0x8000 | 0x000f_0000)).unwrap();
            exact(c, 36, log);
        });
        assert_eq!(upgrade(addr, Starttls::Mysql, "").unwrap(), "MySQL 8.4.3");
        // upgrade() returns once the SSLRequest is written; the fake server may not have read it
        // yet (on Linux the test thread got here first and read an empty log).
        let t = std::time::Instant::now();
        while log.lock().unwrap().len() < 36 && t.elapsed() < std::time::Duration::from_secs(3) {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let req = log.lock().unwrap().clone();
        assert_eq!((req[0], req[3]), (32, seq + 1), "{req:?}");
        assert_eq!(u32::from_le_bytes([req[4], req[5], req[6], req[7]]) & 0x0800, 0x0800);
        assert!(req[13..].iter().all(|b| *b == 0), "nothing after the charset: no user name");
    }
    let (addr, _) = server(|c, _| c.write_all(&mysql_greeting(0, 0x0200 | 0x8000 | 0x0800_0000)).unwrap());
    assert!(upgrade(addr, Starttls::Mysql, "").unwrap_err().contains("no CLIENT_SSL"));
}

/// PQD-0620: CLIENT_SSL offered, SSLRequest sent, then the server hangs up instead of TLS: no
/// post-quantum verdict.
#[test]
fn scn_mysql_tls_never_starts() {
    let (addr, _) = server(|c, log| {
        c.write_all(&mysql_greeting(0, 0x0800 | 0x0200 | 0x8000)).unwrap();
        exact(c, 36, log);
    });
    let o = Options { starttls: StarttlsMode::On(Starttls::Mysql), http_header: false, auth: false, groups: false, fingerprint: false, ..Options::default() };
    let r = pqdoctor::check_with("127.0.0.1", addr.port(), &o).unwrap();
    assert!(!matches!(r.verdict, Verdict::Pq | Verdict::PqWithWarning), "{:?}", r.verdict);
}

/// PQD-0617, PQD-0618: a Connection Confirm whose RDP_NEG_RSP has flags set (extended client
/// data, DynVC GFX...) selecting HYBRID: TLS follows and the client sends only the 19-byte
/// Connection Request first (never CredSSP); standard RDP security is an error.
#[test]
fn scn_rdp_confirm_with_flags_selects_hybrid() {
    let (addr, log) = server(|c, log| {
        exact(c, 19, log);
        // TPKT, X.224 CC (LI 14, 0xd0, refs, class), RDP_NEG_RSP type 2, flags 0x1f, length 8, HYBRID.
        c.write_all(&[3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0x1f, 8, 0, 2, 0, 0, 0]).unwrap();
    });
    assert!(upgrade(addr, Starttls::Rdp, "").unwrap().contains("CredSSP (TLS first)"));
    assert_eq!(log.lock().unwrap().clone(), pqdoctor::starttls::rdp_connection_request());
    let (addr, _) = server(|c, log| {
        exact(c, 19, log);
        c.write_all(&[3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 0, 0, 0, 0]).unwrap();
    });
    assert!(upgrade(addr, Starttls::Rdp, "").unwrap_err().contains("standard RDP security"));
}
