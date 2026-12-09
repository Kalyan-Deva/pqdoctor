//! Scenario tests, P2/P3 engine batch A (lab/scenarios/results/p2-engine-a.csv): SSH and SMTP
//! oddities (categories 23, 24). Record-only pass.

use pqdoctor::ssh::{self, SshVerdict};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// A KEXINIT payload with these ten name lists and first_kex_packet_follows.
fn kexinit(lists: [&str; 10], first_follows: bool) -> Vec<u8> {
    let mut p = vec![ssh::SSH_MSG_KEXINIT];
    p.extend([0x11; 16]);
    for l in lists {
        p.extend((l.len() as u32).to_be_bytes());
        p.extend(l.as_bytes());
    }
    p.push(first_follows as u8);
    p.extend([0; 4]);
    ssh::packet(&p)
}

/// One connection: reads the client's first line, writes `wire`, then closes.
fn serve(wire: Vec<u8>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut b = [0u8; 512];
        let _ = c.read(&mut b);
        let _ = c.write_all(&wire);
        std::thread::sleep(Duration::from_millis(200));
    });
    addr
}

/// PQD-0565/0566/0567/0568/0570: an empty entry in the kex name-list, first_kex_packet_follows
/// set, SSH_MSG_IGNORE and SSH_MSG_DEBUG before the KEXINIT, and the strict-KEX pseudo-method:
/// none of them changes what is read; the PQ method is found and nothing else is counted.
#[test]
fn kexinit_oddities_are_read_exactly() {
    let mut wire = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
    wire.extend(ssh::packet(&[2, 0, 0, 0, 3, b'a', b'b', b'c'])); // IGNORE
    wire.extend(ssh::packet(&[4, 1, 0, 0, 0, 4, b'h', b'e', b'l', b'o', 0, 0, 0, 0])); // DEBUG
    wire.extend(kexinit(["curve25519-sha256,,mlkem768x25519-sha256,kex-strict-s-v00@openssh.com", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""], true));
    let (id, k) = ssh::read_server_hello(&mut wire.as_slice(), Instant::now() + Duration::from_secs(5)).unwrap();
    assert!(k.first_kex_follows);
    let r = ssh::diagnose("a.test", 22, None, id, k, 0, 0);
    assert_eq!(r.verdict, SshVerdict::Pq, "{r:?}");
    assert_eq!(r.pq_kex, vec!["mlkem768x25519-sha256".to_string()]);
    assert!(r.strict_kex);
    let r = ssh::check_addr("a.test", 0, serve(wire));
    assert_eq!(r.verdict, SshVerdict::Pq, "{}", r.headline);
}

/// PQD-0571: a server that drops the connection before its KEXINIT (MaxStartups) is unreachable
/// with the reason, never 'no post-quantum key exchange'.
#[test]
fn a_drop_before_kexinit_is_unreachable_not_classical() {
    for wire in [b"".to_vec(), b"SSH-2.0-OpenSSH_9.6\r\n".to_vec(), b"Exceeded MaxStartups\r\n".to_vec()] {
        let r = ssh::check_addr("a.test", 0, serve(wire.clone()));
        assert_eq!(r.verdict, SshVerdict::Unreachable, "{:?}: {}", String::from_utf8_lossy(&wire), r.headline);
        assert!(r.pq_kex.is_empty() && r.kex.is_empty());
    }
}

/// An SMTP server on loopback that answers the client's lines from `script` (greeting first).
fn smtp(greeting: &'static [u8], ehlo: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let _ = c.write_all(greeting);
        let mut b = [0u8; 512];
        let _ = c.read(&mut b); // EHLO
        let _ = c.write_all(ehlo);
        let _ = c.read(&mut b); // STARTTLS
        let _ = c.write_all(b"220 2.0.0 go ahead\r\n");
        std::thread::sleep(Duration::from_millis(300));
    });
    addr
}

fn upgrade(addr: SocketAddr) -> Result<String, String> {
    let mut s = TcpStream::connect(addr).unwrap();
    pqdoctor::starttls_upgrade(&mut s, pqdoctor::Starttls::Smtp)
}

/// PQD-0589/0590/0591/0595: a 220 greeting with UTF-8 and invalid bytes and 220- continuation
/// lines is accepted; a 530 or a 421 instead of the go-ahead path is an error naming that reply,
/// never a TLS verdict.
#[test]
fn smtp_greetings_and_refusals_are_named() {
    let g = upgrade(smtp(b"220-mx.test ESMTP Gr\xc3\xbc\xc3\x9fe \xff\xfe\r\n220 ready\r\n", b"250-mx.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n"));
    assert!(g.is_ok(), "{g:?}");
    let e = upgrade(smtp(b"220 mx.test ESMTP\r\n", b"530 5.7.0 Must issue a STARTTLS command first\r\n")).unwrap_err();
    assert!(e.contains("530"), "{e}");
    let e = upgrade(smtp(b"421 4.7.0 Try again later, closing connection\r\n", b"")).unwrap_err();
    assert!(e.contains("421") && e.contains("greeting"), "{e}");
    let e = upgrade(smtp(b"450 4.7.1 greylisted, try again\r\n", b"")).unwrap_err();
    assert!(e.contains("450"), "{e}");
}
