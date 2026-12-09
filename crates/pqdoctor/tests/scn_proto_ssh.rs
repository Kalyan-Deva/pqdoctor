//! P1 scenario checks (lab/scenarios, PQD-05xx / 14xx) for `pqdoctor ssh`: identification and
//! KEXINIT parsing, classification, and that nothing but the identification is ever sent.

use pqdoctor::ssh::{self, SshVerdict};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// A KEXINIT payload with these ten name lists (kex, host key, ciphers ×2, MACs ×2,
/// compression ×2, languages ×2), wrapped in a binary packet.
fn kexinit(lists: [&str; 10]) -> Vec<u8> {
    let mut p = vec![ssh::SSH_MSG_KEXINIT];
    p.extend([0x11; 16]);
    for l in lists {
        p.extend((l.len() as u32).to_be_bytes());
        p.extend(l.as_bytes());
    }
    p.push(0);
    p.extend([0; 4]);
    ssh::packet(&p)
}

/// A server on loopback that writes `wire` in `chunk`-byte pieces, `gap` apart, after reading
/// the client's identification line; returns what the client sent in all.
fn serve(wire: Vec<u8>, chunk: usize, gap: Duration) -> (std::net::SocketAddr, std::thread::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for piece in wire.chunks(chunk) {
            if c.write_all(piece).is_err() {
                break;
            }
            if !gap.is_zero() {
                std::thread::sleep(gap);
            }
        }
        let mut got = Vec::new();
        let _ = c.read_to_end(&mut got);
        got
    });
    (addr, h)
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(5)
}

/// PQD-0551, PQD-0558: up to 8 KiB of other lines (a proxy or legal banner) before the
/// identification are skipped; past that, it's "not an SSH server", not a hang.
#[test]
fn scn_long_banner_is_bounded() {
    let mut wire = "Authorized use only. ".repeat(20).into_bytes();
    wire.extend(b"\r\n");
    let wire: Vec<u8> = wire.repeat(15); // ~6.4 KB of banner lines
    let mut ok = wire.clone();
    ok.extend(b"SSH-2.0-OpenSSH_10.0\r\n");
    ok.extend(kexinit(["mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]));
    let (id, k) = ssh::read_server_hello(&mut ok.as_slice(), soon()).unwrap();
    assert_eq!((id.software.as_str(), k.kex[0].as_str()), ("OpenSSH_10.0", "mlkem768x25519-sha256"));
    let mut too_long = wire.repeat(2);
    too_long.extend(b"SSH-2.0-OpenSSH_10.0\r\n");
    assert!(ssh::read_server_hello(&mut too_long.as_slice(), soon()).unwrap_err().contains("8 KB"));
}

/// PQD-0552, PQD-0553: sntrup761 alone, under either name, is post-quantum (sntrup-only), with
/// the ML-KEM warning.
#[test]
fn scn_sntrup_only_is_pq() {
    let id = ssh::parse_ident(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap().unwrap().0;
    for name in ["sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"] {
        let k = ssh::KexInit { kex: vec![name.into(), "curve25519-sha256".into()], ..Default::default() };
        let r = ssh::diagnose("h", 22, None, id.clone(), k, 0, 0);
        assert_eq!((r.verdict, r.cause_code.as_str(), r.group.as_deref()), (SshVerdict::Pq, "ssh-sntrup-only", Some(name)));
        assert!(r.warnings.iter().any(|w| w.contains("not ML-KEM")));
    }
}

/// PQD-0554, PQD-0557: a 100 KB KEXINIT, trickled in 700-byte pieces, with the only PQ method
/// at the very end of its kex list: read whole, the tail kept, verdict PQ.
#[test]
fn scn_big_trickled_kexinit_keeps_its_tail() {
    let filler: Vec<String> = (0..6000).map(|i| format!("vendor-kex-{i}@example.com")).collect();
    let kex = format!("{},mlkem768x25519-sha256", filler.join(","));
    assert!(kex.len() > 100_000);
    let mut wire = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
    wire.extend(kexinit([&kex, "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]));
    let (addr, srv) = serve(wire, 700, Duration::from_millis(1));
    let r = ssh::check_addr("lab.test", addr.port(), addr);
    assert_eq!((r.verdict, r.pq_kex.as_slice()), (SshVerdict::Pq, &["mlkem768x25519-sha256".to_string()][..]), "{}", r.cause);
    assert_eq!(r.kex.len(), 6001);
    let sent = srv.join().unwrap();
    assert_eq!(sent, format!("{}\r\n", ssh::CLIENT_IDENT).into_bytes(), "only our identification is sent (PQD-0575)");
}

/// PQD-0555, PQD-0556, PQD-0564: unusual comments (with PQ method names in them), and an LF-only
/// line ending, parse safely; a PQ name anywhere but the kex name list (identification comments,
/// the languages lists, a longer name containing it) never makes the verdict PQ.
#[test]
fn scn_pq_names_outside_the_kex_list_never_count() {
    let (id, _) = ssh::parse_ident(b"SSH-2.0-OpenSSH_8.4 mlkem768x25519-sha256 sntrup761x25519-sha512 \t\xe2\x98\x83 x\n").unwrap().unwrap();
    assert_eq!((id.software.as_str(), id.proto.as_str()), ("OpenSSH_8.4", "2.0"));
    assert!(id.comments.as_deref().unwrap().contains("mlkem768x25519-sha256"));
    let mut wire = b"SSH-2.0-OpenSSH_8.4 mlkem768x25519-sha256\n".to_vec();
    wire.extend(kexinit(["curve25519-sha256,x-mlkem768x25519-sha256@evil.example,mlkem768x25519-sha256-fake", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "mlkem768x25519-sha256", "sntrup761x25519-sha512"]));
    let (id, k) = ssh::read_server_hello(&mut wire.as_slice(), soon()).unwrap();
    let r = ssh::diagnose("h", 22, None, id, k, 0, 0);
    assert_eq!((r.verdict, r.pq_kex.len()), (SshVerdict::NotPq, 0), "{r:?}");
}

/// PQD-0563: a PQ host key with classical key exchange is NotPq, with a separate host-key note.
#[test]
fn scn_pq_host_key_is_a_separate_axis() {
    let id = ssh::parse_ident(b"SSH-2.0-OpenSSH_10.0\r\n").unwrap().unwrap().0;
    let k = ssh::KexInit { kex: vec!["curve25519-sha256".into()], host_key: vec!["ssh-mldsa65".into(), "ssh-ed25519".into()], ..Default::default() };
    let r = ssh::diagnose("h", 22, None, id, k, 0, 0);
    assert_eq!(r.verdict, SshVerdict::NotPq);
    assert_eq!(r.pq_host_key, ["ssh-mldsa65"]);
    assert!(r.warnings.iter().any(|w| w.contains("host keys")));
}

/// PQD-0574: an identification streamed without a newline is cut at 255 bytes; non-SSH bytes
/// without a newline at 8 KiB; a slow trickle at the overall deadline.
#[test]
fn scn_unterminated_identification_is_capped() {
    let long = [b"SSH-2.0-".to_vec(), vec![b'x'; 1000]].concat();
    assert!(ssh::read_server_hello(&mut long.as_slice(), soon()).unwrap_err().contains("255"));
    let junk = vec![b'A'; 20_000];
    assert!(ssh::read_server_hello(&mut junk.as_slice(), soon()).unwrap_err().contains("not an SSH server"));
    let (addr, srv) = serve(b"SSH-2.0-OpenSSH_10".to_vec(), 1, Duration::from_millis(150));
    let mut s = TcpStream::connect(addr).unwrap();
    let t = Instant::now();
    let e = ssh::read_server_hello(&mut s, t + Duration::from_millis(1200)).unwrap_err();
    assert!(e.contains("timed out") || e.contains("closed"), "{e}");
    assert!(t.elapsed() < Duration::from_secs(3));
    drop(s);
    let _ = srv.join();
}

/// PQD-0575: a server that asks for credentials right after its identification (a login prompt
/// in an IGNORE-free banner) gets nothing back: the client only ever sends its identification.
#[test]
fn scn_never_answers_a_credential_prompt() {
    let mut wire = b"SSH-2.0-OpenSSH_10.0\r\n".to_vec();
    wire.extend(ssh::packet(&[4, 1, 0, 0, 0, 9, b'P', b'a', b's', b's', b'w', b'o', b'r', b'd', b':', 0, 0, 0, 0])); // DEBUG "Password:"
    wire.extend(kexinit(["curve25519-sha256", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""]));
    let (addr, srv) = serve(wire, 4096, Duration::ZERO);
    let r = ssh::check_addr("lab.test", addr.port(), addr);
    assert_eq!(r.verdict, SshVerdict::NotPq, "{}", r.cause);
    assert_eq!(srv.join().unwrap(), format!("{}\r\n", ssh::CLIENT_IDENT).into_bytes());
}
