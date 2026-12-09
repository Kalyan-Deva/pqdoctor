//! Golden ClientHellos (0.6.2, accuracy plan item 3): every hello the key-exchange check sends,
//! byte for byte, against the files in tests/fixtures/hellos/. The bytes that are random on every
//! connection (the client random, the legacy session id, the 32-byte seed at the end of each
//! ML-KEM key) are zeroed first; `repeated_probes_differ_only_in_randomness` (scn_engine_b.rs)
//! checks that nothing else varies. Any other change to what goes on the wire fails here.
//!
//! A deliberate change: run with PQDOCTOR_BLESS=1 to rewrite the files, and say why in the commit.

use pqdoctor::*;
use std::path::PathBuf;

/// (group, where the ML-KEM encapsulation key ends inside the key-exchange value).
const MLKEM_KEY_END: [(u16, usize); 7] = [
    (X25519_MLKEM768, 1184),
    (X25519_KYBER768_DRAFT, 32 + 1184),
    (SECP256R1_MLKEM768, 65 + 1184),
    (SECP384R1_MLKEM1024, 97 + 1568),
    (MLKEM512, 800),
    (MLKEM768, 1184),
    (MLKEM1024, 1568),
];

/// The record with every per-connection random byte set to zero.
fn masked(rec: &[u8]) -> Vec<u8> {
    let mut r = rec.to_vec();
    assert_eq!((r[0], r[5]), (22, 1), "one handshake record, a ClientHello");
    let body = 9;
    r[body + 2..body + 34].fill(0); // client random
    let sl = r[body + 34] as usize;
    r[body + 35..body + 35 + sl].fill(0); // legacy session id
    let mut p = body + 35 + sl;
    p += 2 + u16::from_be_bytes([r[p], r[p + 1]]) as usize; // cipher suites
    p += 1 + r[p] as usize; // compression
    let end = p + 2 + u16::from_be_bytes([r[p], r[p + 1]]) as usize;
    p += 2;
    while p < end {
        let t = u16::from_be_bytes([r[p], r[p + 1]]);
        let l = u16::from_be_bytes([r[p + 2], r[p + 3]]) as usize;
        if t == 0x0033 {
            let mut q = p + 6;
            while q < p + 4 + l {
                let g = u16::from_be_bytes([r[q], r[q + 1]]);
                let kl = u16::from_be_bytes([r[q + 2], r[q + 3]]) as usize;
                if let Some((_, ek_end)) = MLKEM_KEY_END.iter().find(|(x, _)| *x == g) {
                    let k = q + 4;
                    r[k + ek_end - 32..k + ek_end].fill(0);
                }
                q += 4 + kl;
            }
        }
        p += 4 + l;
    }
    assert_eq!(p, end, "extensions fill the hello");
    r
}

fn hex(b: &[u8]) -> String {
    b.chunks(32).map(|c| c.iter().map(|x| format!("{x:02x}")).collect::<String>()).collect::<Vec<_>>().join("\n")
}

/// Every hello of the key-exchange check, named, with how it's sent.
fn hellos() -> Vec<(String, Vec<u8>, String)> {
    let mut out = vec![];
    for (tag, sni) in [("sni", Some("a.test".to_string())), ("nosni", None)] {
        for (id, h, send) in probe_hellos(&sni) {
            out.push((format!("{tag}-{id:?}"), client_hello(&h), format!("{send:?}")));
        }
        out.push((format!("{tag}-PqAndClassicalShares"), client_hello(&both_shares_hello(&sni)), "Whole".into()));
        out.push((format!("{tag}-NormalProfile"), client_hello(&normal_profile_hello(&sni)), "Whole".into()));
        out.push((format!("{tag}-ClassicalFirst"), client_hello(&classical_first_hello(&sni)), "Whole".into()));
    }
    out
}

#[test]
fn every_hello_matches_its_golden_bytes() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hellos");
    let bless = std::env::var("PQDOCTOR_BLESS").is_ok_and(|v| v == "1");
    if bless {
        std::fs::create_dir_all(&dir).unwrap();
    }
    let mut failures = vec![];
    for (name, rec, send) in hellos() {
        let m = masked(&rec);
        assert_eq!(m, masked(&client_hello_again(&name)), "{name}: masking leaves nothing random");
        let text = format!("# {name}: {} bytes, sent {send}\n{}\n", rec.len(), hex(&m));
        let path = dir.join(format!("{name}.hex"));
        if bless {
            std::fs::write(&path, &text).unwrap();
            continue;
        }
        match std::fs::read_to_string(&path) {
            Ok(want) if want.replace("\r\n", "\n") == text => {}
            Ok(want) => {
                let w: String = want.lines().skip(1).collect();
                let g: String = text.lines().skip(1).collect();
                let at = w.chars().zip(g.chars()).position(|(a, b)| a != b).unwrap_or(w.len().min(g.len())) / 2;
                failures.push(format!("{name}: differs from byte {at} ({})", want.lines().next().unwrap_or("")));
            }
            Err(_) => failures.push(format!("{name}: no fixture at {}", path.display())),
        }
    }
    assert!(failures.is_empty(), "ClientHellos changed (PQDOCTOR_BLESS=1 to accept, if deliberate):\n{}", failures.join("\n"));
}

/// The same hello generated a second time, for the check that masking removed every random byte.
fn client_hello_again(name: &str) -> Vec<u8> {
    hellos().into_iter().find(|(n, ..)| n == name).unwrap().1
}
