//! A mutation fuzzer for every parser that reads bytes from the network (or text from a file), with
//! no fuzzing crate: seeds that are valid inputs, mutated (bit flips, random bytes, cuts, inserts,
//! splices, length fields set to 0 / max), and each parser called on the result. A parser may refuse
//! anything; it must never panic, loop forever or allocate without bound. A panic saves the input
//! to `target/fuzz-<target>-<n>.bin` and fails with its hex.
//!
//!   cargo test -p pqdoctor --test fuzz -- --ignored                     20,000 inputs per target
//!   PQDOCTOR_FUZZ_SECONDS=600 cargo test -p pqdoctor --test fuzz -- --ignored --test-threads 8
//!
//! `fuzz_smoke` (not ignored) runs 300 inputs per target in every `cargo test`.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::time::{Duration, Instant};

/// xorshift64*: small, fast, seeded (PQDOCTOR_FUZZ_SEED), so a failure can be replayed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn byte(&mut self) -> u8 {
        self.next() as u8
    }
}

fn mutate(seeds: &[Vec<u8>], r: &mut Rng) -> Vec<u8> {
    let mut d = seeds[r.below(seeds.len())].clone();
    for _ in 0..1 + r.below(6) {
        let n = d.len();
        match r.below(9) {
            0 if n > 0 => {
                let i = r.below(n);
                d[i] ^= 1 << r.below(8);
            }
            1 if n > 0 => {
                let i = r.below(n);
                d[i] = r.byte();
            }
            2 => {
                let i = r.below(n + 1);
                let k = 1 + r.below(16);
                let bytes: Vec<u8> = (0..k).map(|_| r.byte()).collect();
                d.splice(i..i, bytes);
            }
            3 if n > 0 => {
                let i = r.below(n);
                let j = (i + 1 + r.below(64)).min(n);
                d.drain(i..j);
            }
            4 => d.truncate(r.below(n + 1)),
            5 if n > 1 => {
                // A length-like field (two bytes) set to an extreme.
                let i = r.below(n - 1);
                let v: u16 = [0, 1, 0x7fff, 0xffff, (n as u16).wrapping_add(1)][r.below(5)];
                d[i..i + 2].copy_from_slice(&v.to_be_bytes());
            }
            6 if n > 0 => {
                // Duplicate a slice (repeated extensions, records).
                let i = r.below(n);
                let j = (i + 1 + r.below(128)).min(n);
                let s = d[i..j].to_vec();
                let at = r.below(d.len() + 1);
                d.splice(at..at, s);
            }
            7 => {
                // Splice in part of another seed.
                let o = &seeds[r.below(seeds.len())];
                if !o.is_empty() {
                    let i = r.below(o.len());
                    let j = (i + 1 + r.below(256)).min(o.len());
                    let at = r.below(d.len() + 1);
                    d.splice(at..at, o[i..j].iter().copied());
                }
            }
            _ => {}
        }
    }
    d.truncate(1 << 16);
    d
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Runs `target` on mutated seeds: `iters` inputs, or for PQDOCTOR_FUZZ_SECONDS when set.
fn fuzz(name: &str, seeds: Vec<Vec<u8>>, iters: usize, target: impl Fn(&[u8])) {
    let seed = std::env::var("PQDOCTOR_FUZZ_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0x9E37_79B9_7F4A_7C15u64) ^ name.len() as u64;
    let mut r = Rng(seed | 1);
    let deadline = std::env::var("PQDOCTOR_FUZZ_SECONDS").ok().and_then(|s| s.parse().ok()).map(|s| Instant::now() + Duration::from_secs(s));
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let mut n = 0usize;
    // Every seed as is, then mutations.
    let mut inputs = seeds.clone().into_iter();
    loop {
        if deadline.map_or(n >= iters, |d| Instant::now() >= d) {
            break;
        }
        let d = inputs.next().unwrap_or_else(|| mutate(&seeds, &mut r));
        let started = Instant::now();
        if catch_unwind(AssertUnwindSafe(|| target(&d))).is_err() {
            std::panic::set_hook(prev);
            let path = format!("{}/../../target/fuzz-{name}-{n}.bin", env!("CARGO_MANIFEST_DIR"));
            let _ = std::fs::write(&path, &d);
            panic!("{name}: input {n} panicked (saved to {path}): {}", hex(&d));
        }
        assert!(started.elapsed() < Duration::from_secs(5), "{name}: input {n} took {:?}: {}", started.elapsed(), hex(&d));
        n += 1;
    }
    std::panic::set_hook(prev);
    eprintln!("{name}: {n} inputs, no panic");
}

// ── Seeds ──

const HRR_RANDOM: &str = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";

fn server_hello(random: &[u8], key_share: &[u8]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend(random);
    body.push(32);
    body.extend([7u8; 32]);
    body.extend([0x13, 0x01, 0]);
    let mut ext = vec![0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, 0x00, 0x33];
    ext.extend((key_share.len() as u16).to_be_bytes());
    ext.extend(key_share);
    body.extend((ext.len() as u16).to_be_bytes());
    body.extend(ext);
    let mut msg = vec![2, 0, (body.len() >> 8) as u8, body.len() as u8];
    msg.extend(body);
    msg
}

fn record(typ: u8, payload: &[u8]) -> Vec<u8> {
    let mut r = vec![typ, 3, 3];
    r.extend((payload.len() as u16).to_be_bytes());
    r.extend(payload);
    r
}

fn hello_seeds() -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut hybrid = vec![0x11, 0xec, 0x04, 0x60];
    hybrid.extend(vec![0x42; 1120]);
    let mut x25519 = vec![0x00, 0x1d, 0x00, 0x20];
    x25519.extend([0x24; 32]);
    let msgs = vec![server_hello(&[0x11; 32], &hybrid), server_hello(&[0x22; 32], &x25519), server_hello(&unhex(HRR_RANDOM), &[0x11, 0xec])];
    let mut recs: Vec<Vec<u8>> = msgs.iter().map(|m| record(22, m)).collect();
    recs.push(record(21, &[2, 40]));
    recs.push([record(21, &[1, 112]), record(22, &msgs[1])].concat()); // a warning alert first
    recs.push([record(22, &msgs[0][..600]), record(22, &msgs[0][600..])].concat()); // split across records
    recs.push(b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec());
    (recs, msgs)
}

const CERT: &str = "3082017e30820123a003020102021479eaff9f25545b7bdce80e1002b7afbf6266e020300a06082a8648ce3d04030230143112301006035504030c0966757a7a2e74657374301e170d3236313132343138343030315a170d3236313132353138343030315a30143112301006035504030c0966757a7a2e746573743059301306072a8648ce3d020106082a8648ce3d030107034200040f36170fb576bb695900804ed984d216a259e734101bd45c39fd9300fbb8b0b5dd162a736a12f7f046693d678a8675ac61421209779ac8d632c1d7af0f19679fa3533051301d0603551d0e04160414339b0bd059c6ee80f4b6aa249ef53f603b498588301f0603551d23041830168014339b0bd059c6ee80f4b6aa249ef53f603b498588300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020349003046022100c1627afee03ac869b3b96d2f36498bf6d39b37abe2b65b48a5b788f37e6fb502022100d8c86491af0a3a30571d01775ec4749512b147c225362dbe0c7337e17ad7f51b";

fn kexinit() -> Vec<u8> {
    let mut p = vec![20u8];
    p.extend([0x55; 16]);
    for list in ["mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "aes128-gcm@openssh.com", "aes128-gcm@openssh.com", "", "", "none", "none", "", ""] {
        p.extend((list.len() as u32).to_be_bytes());
        p.extend(list.as_bytes());
    }
    p.extend([0, 0, 0, 0, 0]);
    p
}

fn ssh_packet(payload: &[u8]) -> Vec<u8> {
    let pad = 8 - (payload.len() + 5) % 8 + 4;
    let mut out = ((payload.len() + pad + 1) as u32).to_be_bytes().to_vec();
    out.push(pad as u8);
    out.extend(payload);
    out.extend(vec![0; pad]);
    out
}

fn dns_seeds() -> Vec<Vec<u8>> {
    let q = |name: &[u8]| {
        let mut m = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        m.extend(name);
        m.extend([0, 15, 0, 1, 0xc0, 12, 0, 15, 0, 1, 0, 0, 1, 0, 0, 4, 0, 10, 0xc0, 12]);
        m
    };
    vec![
        q(b"\x07example\x03com\x00"),
        // A compression pointer to itself, and a pointer loop.
        [vec![0u8; 12], vec![0xc0, 12]].concat(),
        [vec![0u8; 12], vec![0xc0, 14, 0xc0, 12]].concat(),
    ]
}

fn texts() -> Vec<Vec<u8>> {
    [
        "example.com\nhttps://a.example:8443/x\n[2001:db8::1]:443\n1,google.com\n# comment\n",
        "{\"host\":\"a.example\",\"port\":443,\"verdict\":\"pq\",\"cause\":\"pq\",\"checkedAt\":1}\n",
        "münchen.de\nxn--mnchen-3ya.de\nbücher.de:443\n",
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect()
}

// ── Targets ──

fn all(iters: usize) {
    let (recs, msgs) = hello_seeds();
    fuzz("parse_reply", recs.clone(), iters, |d| {
        let _ = pqdoctor::parse_reply(d);
        let _ = pqdoctor::parse_reply_as(d, true);
    });
    fuzz("parse_server_hello", msgs, iters, |d| {
        let _ = pqdoctor::parse_server_hello(d);
    });
    fuzz("parse_cert", vec![unhex(CERT)], iters, |d| {
        let _ = pqdoctor::auth::parse_cert(d);
    });
    let secret = [9u8; 32];
    let [both, _] = pqdoctor::auth::cert_offers();
    let hello = pqdoctor::auth::cert_hello(secret, &Some("fuzz.test".into()), &both, false);
    fuzz("cert_read", recs.clone(), iters, |d| {
        let _ = pqdoctor::auth::cert_read(secret, &hello, d);
    });
    let (_, server) = pqdoctor::quic::initial_keys(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let quic_seeds = vec![[vec![0xc3, 0, 0, 0, 1, 8], vec![1, 2, 3, 4, 5, 6, 7, 8], vec![8], vec![9; 8], vec![0, 0x44, 0xa0], vec![0x55; 1200]].concat(), vec![0xf0, 0, 0, 0, 1, 0, 0, 0x41, 0]];
    fuzz("quic_datagram", quic_seeds, iters, |d| {
        let _ = pqdoctor::quic::parse_datagram_for(&server, Some(&[1, 2, 3, 4, 5, 6, 7, 8]), d);
        let _ = pqdoctor::quic::read_varint(d);
    });
    let dtls_seed = {
        let m = &recs[0][5..];
        let mut r = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut hs = vec![m[0], m[1], m[2], m[3], 0, 0, 0, 0, 0, m[1], m[2], m[3]];
        hs.extend(&m[4..]);
        r.extend((hs.len() as u16).to_be_bytes());
        r.extend(hs);
        r
    };
    fuzz("dtls_flight", vec![dtls_seed, vec![21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2, 40]], iters, |d| {
        let mut f = pqdoctor::dtls::Flight::default();
        f.add(d);
        f.add(d);
        for (_, body) in f.messages() {
            let _ = pqdoctor::dtls::sh_extension(&body, 0x33);
        }
    });
    let banner = b"SSH-2.0-OpenSSH_9.9 Ubuntu\r\n".to_vec();
    fuzz("ssh", vec![banner.clone(), [banner, ssh_packet(&kexinit())].concat(), ssh_packet(&kexinit()), kexinit()], iters, |d| {
        let _ = pqdoctor::ssh::parse_ident(d);
        if let Ok(Some((p, _))) = pqdoctor::ssh::parse_packet(d) {
            let _ = pqdoctor::ssh::parse_kexinit(p);
        }
        let _ = pqdoctor::ssh::parse_kexinit(d);
    });
    fuzz("dns_read_name", dns_seeds(), iters, |d| {
        for pos in [12usize, 0, d.len() / 2] {
            let _ = pqdoctor::dns::read_name(d, pos);
        }
    });
    fuzz("idn", texts(), iters, |d| {
        let s = String::from_utf8_lossy(d);
        for line in s.lines() {
            let _ = pqdoctor::idn::to_ascii(line);
            let _ = pqdoctor::idn::decode(line.trim_start_matches("xn--"));
            if let Ok(n) = pqdoctor::host_input(line) {
                // What comes out is a valid name, and converting it again changes nothing.
                assert!(pqdoctor::valid_host(&n.ascii), "{line:?} -> {:?}", n.ascii);
                assert_eq!(pqdoctor::host_input(&n.ascii).unwrap().ascii, n.ascii, "{line:?}");
            }
        }
    });
    // STARTTLS replies read from the server: MySQL's greeting and RDP's Connection Confirm.
    let mut greeting = vec![10];
    greeting.extend(b"8.0.36\0");
    greeting.extend([1, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0xff, 0xff, 45, 2, 0, 0xff, 0xff]);
    fuzz("mysql_greeting", vec![greeting, vec![0xff, 0x10, 0x04, b'H', b'i']], iters, |d| {
        let _ = pqdoctor::starttls::mysql_greeting(d);
    });
    fuzz("rdp_confirm", vec![vec![14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 1, 0, 0, 0], vec![14, 0xd0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 5, 0, 0, 0]], iters, |d| {
        let _ = pqdoctor::starttls::rdp_confirm(d);
    });
    fuzz("text_inputs", texts(), iters, |d| {
        let s = String::from_utf8_lossy(d);
        let _ = pqdoctor::scan::parse_targets(&s, 443);
        let _ = pqdoctor::history::parse(&s);
    });
}

#[test]
fn fuzz_smoke() {
    all(300);
}

#[test]
#[ignore]
fn fuzz_long() {
    all(20_000);
}
