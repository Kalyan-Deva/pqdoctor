//! Post-quantum TLS diagnosis: hand-crafted ClientHellos, read the server's first (plaintext) reply,
//! and work out *why* a server isn't post-quantum — with the fix.
//!
//! No TLS library and no crypto: the key shares only need to be valid encodings (generator points,
//! X25519 u=9, an all-zero-coefficient ML-KEM key, which passes FIPS 203's modulus check). The
//! handshake is never completed.

pub mod apply;
pub mod audit;
pub mod auth;
pub mod authproof;
pub mod cbom;
#[cfg(not(target_arch = "wasm32"))]
pub mod cli;
pub mod chainsize;
pub mod config;
pub mod devices;
// MX lookups over UDP/TCP: not in WebAssembly (the Worker has DNS over HTTPS).
#[cfg(not(target_arch = "wasm32"))]
pub mod dns;
pub mod dtls;
#[cfg(feature = "handshake")]
pub mod confirm;
pub mod consistency;
pub mod evidence;
pub mod distro;
pub mod fingerprint;
pub mod fix;
pub mod grade;
pub mod groups;
pub mod history;
pub mod idn;
mod idn_tables;
pub mod mail;
pub mod middlebox;
pub mod locate;
pub mod adaptive;
pub mod hrr;
#[cfg(feature = "handshake")]
pub mod ech;
pub mod resume;
pub mod net;
pub mod output;
pub mod planner;
pub mod qsl;
pub mod quic;
pub mod remedy;
pub mod scan;
pub mod ssh;
pub mod starttls;
#[cfg(feature = "trust")]
pub mod trust;

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

// TLS supported groups, from IANA's registry (tls-parameters-8.csv, fetched 2026-10-15):
// 0x11EB/0x11EC/0x11ED are RFC 10024; 0x0200–0x0202 are draft-ietf-tls-mlkem (pure ML-KEM).
pub const X25519: u16 = 0x001d;
pub const SECP256R1: u16 = 0x0017;
pub const SECP384R1: u16 = 0x0018;
pub const X25519_MLKEM768: u16 = 0x11ec;
pub const SECP256R1_MLKEM768: u16 = 0x11eb;
pub const SECP384R1_MLKEM1024: u16 = 0x11ed;
pub const MLKEM512: u16 = 0x0200;
pub const SECP521R1: u16 = 0x0019;
pub const X448: u16 = 0x001e;
/// The finite-field groups (RFC 7919), ffdhe2048 to ffdhe8192: listed without a key share in the
/// classical probe, so a TLS 1.3 server that has only these asks for one instead of refusing
/// (hold-out benchmark 2026-11-24: GnuTLS with FFDHE-2048 only came out "no TLS 1.3").
pub const FFDHE: [u16; 5] = [0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
pub const MLKEM768: u16 = 0x0201;
pub const MLKEM1024: u16 = 0x0202;
pub const X25519_KYBER768_DRAFT: u16 = 0x6399;

pub const TLS12: u16 = 0x0303;
pub const TLS13: u16 = 0x0304;

/// SHA-256("HelloRetryRequest"): a ServerHello with this random is a retry request.
pub const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
    0xc8, 0xa8, 0x33, 0x9c,
];

pub fn group_name(g: u16) -> String {
    match g {
        X25519 => "X25519".into(),
        SECP256R1 => "P-256".into(),
        SECP384R1 => "P-384".into(),
        0x0019 => "P-521".into(),
        0x001e => "X448".into(),
        0x0100 => "ffdhe2048".into(),
        0x0101 => "ffdhe3072".into(),
        0x0102 => "ffdhe4096".into(),
        0x0103 => "ffdhe6144".into(),
        0x0104 => "ffdhe8192".into(),
        X25519_MLKEM768 => "X25519MLKEM768".into(),
        SECP256R1_MLKEM768 => "SecP256r1MLKEM768".into(),
        SECP384R1_MLKEM1024 => "SecP384r1MLKEM1024".into(),
        MLKEM512 => "MLKEM512".into(),
        MLKEM768 => "MLKEM768".into(),
        MLKEM1024 => "MLKEM1024".into(),
        X25519_KYBER768_DRAFT => "X25519Kyber768Draft00".into(),
        // Registered for drafts (IANA TLS Supported Groups, checked 2026-12-08, registry updated
        // 2026-11-05). Named only: none counts as post-quantum here (`is_pq` is the standard list).
        0x11e9 => "SecP256r1MLKEM512".into(),  // draft-rosomakho-tls-ecdhe-mlkem512
        0x11ea => "MLKEM512X25519".into(),     // draft-rosomakho-tls-ecdhe-mlkem512
        0x11ee => "curveSM2MLKEM768".into(),   // draft-yang-tls-hybrid-sm2-mlkem
        0x11ef => "MLKEM1024X448".into(),      // draft-preussmattsson-tls-mlkem1024-x448
        0x639a => "SecP256r1Kyber768Draft00".into(), // obsolete, like 0x6399
        // HQC (draft-preussmattsson-tls-hqckem-03) has no codepoints yet: it shows as a number.
        other => format!("0x{other:04x}"),
    }
}

/// A standard post-quantum group: an RFC 10024 hybrid or pure ML-KEM.
pub fn is_pq(g: u16) -> bool {
    matches!(g, X25519_MLKEM768 | SECP256R1_MLKEM768 | SECP384R1_MLKEM1024 | MLKEM512 | MLKEM768 | MLKEM1024)
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// A key-exchange secret: from the OS random source, unlike `noise`. In WebAssembly the host passes
/// its own secrets in (pqdoctor web uses crypto.getRandomValues), so this is only `noise` there.
pub(crate) fn secret_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    #[cfg(not(target_arch = "wasm32"))]
    if getrandom::getrandom(&mut k).is_ok() {
        return k;
    }
    k.copy_from_slice(&noise(32));
    k
}

/// Cheap non-crypto randomness for ClientHello randoms — quality doesn't matter here. No clock,
/// so it also works in WebAssembly.
pub(crate) fn noise(n: usize) -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static CALLS: AtomicU64 = AtomicU64::new(0);
    let call = CALLS.fetch_add(1, Ordering::Relaxed);
    let mut out = Vec::with_capacity(n + 8);
    let state = std::collections::hash_map::RandomState::new();
    let mut i = 0u64;
    while out.len() < n {
        let mut h = state.build_hasher();
        h.write_u64(i);
        h.write_u64(call);
        out.extend_from_slice(&h.finish().to_le_bytes());
        i += 1;
    }
    out.truncate(n);
    out
}

fn x25519_share() -> Vec<u8> {
    let mut k = vec![0u8; 32];
    k[0] = 9; // the base point
    k
}

/// An ML-KEM encapsulation key for k = 2, 3, 4 (ML-KEM-512/768/1024): k×256 zero coefficients
/// (12 bits each, all valid, < q) then a 32-byte seed — 800, 1184 or 1568 bytes (FIPS 203).
fn mlkem_ek(k: usize) -> Vec<u8> {
    let mut e = vec![0u8; 384 * k];
    e.extend(noise(32));
    e
}

fn mlkem768_ek() -> Vec<u8> {
    mlkem_ek(3)
}

pub fn key_share(group: u16) -> Vec<u8> {
    match group {
        X25519 => x25519_share(),
        SECP256R1 => [vec![4], hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"), hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")].concat(),
        SECP384R1 => [
            vec![4],
            hex("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7"),
            hex("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f"),
        ]
        .concat(),
        // ML-KEM first for X25519MLKEM768 …
        X25519_MLKEM768 => [mlkem768_ek(), x25519_share()].concat(),
        // … but the ECDH share first in the NIST-curve hybrids (RFC 10024 §3: 1249 and 1665 bytes) …
        SECP256R1_MLKEM768 => [key_share(SECP256R1), mlkem768_ek()].concat(),
        SECP384R1_MLKEM1024 => [key_share(SECP384R1), mlkem_ek(4)].concat(),
        // … and X25519 first in the old Kyber draft.
        X25519_KYBER768_DRAFT => [x25519_share(), mlkem768_ek()].concat(),
        // Pure ML-KEM (draft-ietf-tls-mlkem): the encapsulation key alone.
        MLKEM512 => mlkem_ek(2),
        MLKEM768 => mlkem_ek(3),
        MLKEM1024 => mlkem_ek(4),
        _ => vec![],
    }
}

#[derive(Debug, Clone, Default)]
pub struct Hello {
    pub sni: Option<String>,
    pub versions: Vec<u16>,
    pub groups: Vec<u16>,
    pub shares: Vec<u16>,
    /// Pad the handshake message up to this many bytes with the padding extension.
    pub pad_to: Option<usize>,
    /// signature_algorithms to offer instead of the default list.
    pub sigalgs: Option<Vec<u16>>,
    /// Cipher suites to offer instead of the default list.
    pub suites: Option<Vec<u16>>,
    /// A real X25519 public key for the X25519 share (the certificate probe); default is u=9.
    pub x25519_public: Option<[u8; 32]>,
    /// A real P-256 public key (SEC1 uncompressed, 65 bytes) for the P-256 share (the certificate
    /// probe); default is the generator.
    pub p256_public: Option<Vec<u8>>,
    /// Leave out ALPN (h2, http/1.1). Mail servers behind STARTTLS may refuse HTTP ALPN with
    /// no_application_protocol (seen for real at smtp.fastmail.com), so mail hellos omit it.
    pub no_alpn: bool,
    /// ALPN protocols instead of h2 + http/1.1 (QUIC sends h3). `no_alpn` still wins.
    pub alpn: Option<Vec<String>>,
    /// ClientHello.legacy_version instead of TLS 1.2 (the version audit; DTLS's 0xfefd).
    pub legacy_version: Option<u16>,
    /// The record layer's version instead of 0x0301.
    pub record_version: Option<u16>,
    /// An empty legacy_session_id: QUIC (RFC 9001 §8.4) and DTLS 1.3 have no compatibility mode.
    pub empty_session_id: bool,
    /// DTLS only: the cookie field after the session id (empty on a first DTLS hello).
    pub dtls_cookie: Option<Vec<u8>>,
    /// More extensions after the usual ones (QUIC transport parameters, a TLS 1.3 cookie).
    pub extra_extensions: Vec<(u16, Vec<u8>)>,
    /// A fixed client random (DTLS resends the same hello with the server's cookie).
    pub random: Option<[u8; 32]>,
    /// A fixed legacy session id (a second hello after a HelloRetryRequest repeats the first's).
    pub session_id: Option<[u8; 32]>,
}

/// The default signature_algorithms offer: every classical TLS 1.3 scheme a certificate can need
/// (ECDSA P-256/384/521, RSA-PSS with rsaEncryption and with RSA-PSS keys, RSA PKCS#1 for TLS 1.2,
/// Ed25519, Ed448). A narrower list made a server whose only certificate is P-521, Ed448 or an
/// RSA-PSS key refuse every probe, and look like "no TLS 1.3" (audit 2026-11-22, #2).
pub const DEFAULT_SIGALGS: [u16; 14] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0603, 0x0808, 0x0809, 0x080a, 0x080b];
/// The key-exchange probes' signature_algorithms: the defaults plus ML-DSA-44/65/87 (0x0904-0x0906),
/// as OpenSSL 3.5 clients send. A server whose only certificate is ML-DSA aborts before its
/// ServerHello unless the client lists ML-DSA, and then its key exchange can't be seen at all.
pub const PROBE_SIGALGS: [u16; 17] = {
    let mut a = [0u16; 17];
    let mut i = 0;
    while i < DEFAULT_SIGALGS.len() {
        a[i] = DEFAULT_SIGALGS[i];
        i += 1;
    }
    a[14] = 0x0904;
    a[15] = 0x0905;
    a[16] = 0x0906;
    a
};
const DEFAULT_SUITES: [u16; 15] = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035];

fn u16be(v: usize) -> [u8; 2] {
    (v as u16).to_be_bytes()
}

fn ext(out: &mut Vec<u8>, typ: u16, body: &[u8]) {
    out.extend(typ.to_be_bytes());
    out.extend(u16be(body.len()));
    out.extend(body);
}

/// A complete TLS record holding one ClientHello.
pub fn client_hello(h: &Hello) -> Vec<u8> {
    let hs = client_hello_message(h);
    let mut rec = vec![22u8];
    rec.extend(h.record_version.unwrap_or(0x0301).to_be_bytes());
    rec.extend(u16be(hs.len()));
    rec.extend(hs);
    rec
}

/// The ClientHello handshake message (type, 24-bit length, body), without a record header:
/// what QUIC carries in CRYPTO frames.
pub fn client_hello_message(h: &Hello) -> Vec<u8> {
    let body = client_hello_body(h, 4);
    let mut hs = vec![1u8];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    hs
}

/// The ClientHello body. `header` is the handshake header size the padding target counts (4 in
/// TLS, 12 in DTLS).
pub fn client_hello_body(h: &Hello, header: usize) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(sni) = &h.sni {
        let name = sni.as_bytes();
        let mut b = Vec::new();
        b.extend(u16be(name.len() + 3));
        b.push(0);
        b.extend(u16be(name.len()));
        b.extend(name);
        ext(&mut exts, 0x0000, &b);
    }
    ext(&mut exts, 0x0017, &[]); // extended_master_secret
    ext(&mut exts, 0xff01, &[0]); // renegotiation_info
    let mut groups = Vec::new();
    groups.extend(u16be(h.groups.len() * 2));
    for g in &h.groups {
        groups.extend(g.to_be_bytes());
    }
    ext(&mut exts, 0x000a, &groups);
    ext(&mut exts, 0x000b, &[1, 0]); // ec_point_formats: uncompressed
    let sigs: &[u16] = h.sigalgs.as_deref().unwrap_or(&DEFAULT_SIGALGS);
    let mut s = Vec::new();
    s.extend(u16be(sigs.len() * 2));
    for a in sigs {
        s.extend(a.to_be_bytes());
    }
    ext(&mut exts, 0x000d, &s);
    if !h.no_alpn {
        let custom: Vec<&[u8]> = h.alpn.iter().flatten().map(|s| s.as_bytes()).collect();
        let alpn: &[&[u8]] = if h.alpn.is_some() { &custom } else { &[b"h2", b"http/1.1"] };
        let mut a = Vec::new();
        let list_len: usize = alpn.iter().map(|p| p.len() + 1).sum();
        a.extend(u16be(list_len));
        for p in alpn {
            a.push(p.len() as u8);
            a.extend(*p);
        }
        ext(&mut exts, 0x0010, &a);
    }
    if !h.versions.is_empty() {
        let mut v = vec![(h.versions.len() * 2) as u8];
        for x in &h.versions {
            v.extend(x.to_be_bytes());
        }
        ext(&mut exts, 0x002b, &v);
        ext(&mut exts, 0x002d, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke
        let mut ks = Vec::new();
        for g in &h.shares {
            let k = match (*g, h.x25519_public, &h.p256_public) {
                (X25519, Some(pk), _) => pk.to_vec(),
                (SECP256R1, _, Some(pk)) => pk.clone(),
                _ => key_share(*g),
            };
            ks.extend(g.to_be_bytes());
            ks.extend(u16be(k.len()));
            ks.extend(k);
        }
        let mut body = Vec::new();
        body.extend(u16be(ks.len()));
        body.extend(ks);
        ext(&mut exts, 0x0033, &body);
    }
    for (t, b) in &h.extra_extensions {
        ext(&mut exts, *t, b);
    }

    let suites: &[u16] = h.suites.as_deref().unwrap_or(&DEFAULT_SUITES);
    let mut body = Vec::new();
    body.extend(h.legacy_version.unwrap_or(TLS12).to_be_bytes()); // legacy_version
    match &h.random {
        Some(r) => body.extend(r),
        None => body.extend(noise(32)),
    }
    if h.empty_session_id {
        body.push(0);
    } else {
        body.push(32);
        match &h.session_id {
            Some(id) => body.extend(id),
            None => body.extend(noise(32)), // legacy session id (middlebox compatibility)
        }
    }
    if let Some(cookie) = &h.dtls_cookie {
        body.push(cookie.len() as u8);
        body.extend(cookie);
    }
    body.extend(u16be(suites.len() * 2));
    for c in suites {
        body.extend(c.to_be_bytes());
    }
    body.extend([1, 0]); // compression: null

    // Pad last so the total handshake length hits the target.
    if let Some(target) = h.pad_to {
        let current = header + body.len() + 2 + exts.len();
        if target > current + 4 {
            ext(&mut exts, 0x0015, &vec![0u8; target - current - 4]);
        }
    }
    body.extend(u16be(exts.len()));
    body.extend(exts);
    body
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum Reply {
    Hello {
        hrr: bool,
        version: u16,
        cipher: u16,
        /// Group picked (ServerHello) or asked for (retry).
        group: Option<u16>,
        extensions: Vec<u16>,
    },
    Alert {
        level: u8,
        description: u8,
    },
    Closed,
    Reset,
    Timeout,
    NotTls,
    ConnectFailed {
        message: String,
    },
    /// A ServerHello no TLS client would accept: a key share of the wrong length for its group, a
    /// group it wasn't offered, a retry for a share it already had. Real clients abort with
    /// illegal_parameter, so it is a failure, never the group it names (scenario PQD-1153).
    Invalid {
        reason: String,
    },
}

/// The length of a server's key share for `group` (an ECDH point, an ML-KEM ciphertext, or both),
/// when pqdoctor knows the group.
pub fn server_share_len(group: u16) -> Option<usize> {
    Some(match group {
        X25519 => 32,
        X448 => 56,
        SECP256R1 => 65,
        SECP384R1 => 97,
        SECP521R1 => 133,
        // ML-KEM-768 ciphertext (1088) + X25519 (32); the draft the other way round, same size.
        X25519_MLKEM768 | X25519_KYBER768_DRAFT => 1120,
        SECP256R1_MLKEM768 => 65 + 1088,
        SECP384R1_MLKEM1024 => 97 + 1568,
        MLKEM512 => 768,
        MLKEM768 => 1088,
        MLKEM1024 => 1568,
        _ => return None,
    })
}

/// `r`, or `Reply::Invalid` when it is a ServerHello or HelloRetryRequest that `hello` makes
/// impossible (RFC 8446 §4.1.3–4.1.4, §4.2.8): picking a group it sent no key share for, or asking
/// to retry with a group it didn't list or already sent a share for.
pub fn conform(hello: &Hello, r: Reply) -> Reply {
    // A pre_shared_key the hello didn't offer (no probe offers one: each is a fresh full handshake),
    // or early_data in a ServerHello (it only belongs in EncryptedExtensions): a resumption no
    // client asked for, possibly with no key exchange at all (psk_ke). RFC 8446 §4.2: a client
    // aborts with unsupported_extension, so it's never the group it names (PQD-0381).
    if let Reply::Hello { version, extensions, .. } = &r {
        let offered_psk = hello.extra_extensions.iter().any(|(t, _)| *t == 0x0029);
        if *version >= TLS13 && ((extensions.contains(&0x0029) && !offered_psk) || extensions.contains(&0x002a)) {
            return Reply::Invalid { reason: "answered with a pre-shared key or early data it wasn't offered (a resumption no client asked for)".into() };
        }
    }
    // A TLS 1.3 suite the hello offered, never a TLS 1.2 one (RFC 8446 §4.1.3: a client aborts
    // with illegal_parameter), in a ServerHello and a retry request alike (PQD-0043). DTLS 1.3 is
    // 0xfefc; DTLS 1.2 (0xfefd) and older keep their TLS 1.2 suites.
    if let Reply::Hello { version, cipher, .. } = &r {
        let offered = hello.suites.as_deref().unwrap_or(&DEFAULT_SUITES);
        if (*version == TLS13 || *version == 0xfefc) && (!(0x1301..=0x1305).contains(cipher) || !offered.contains(cipher)) {
            return Reply::Invalid { reason: format!("picked cipher suite {cipher:#06x}, which isn't a TLS 1.3 suite it was offered") };
        }
    }
    let Reply::Hello { hrr, version, group: Some(g), .. } = &r else { return r };
    if *version < TLS13 {
        return r;
    }
    let name = group_name(*g);
    let why = if *hrr && hello.shares.contains(g) {
        format!("asked to retry with {name}, which it was already sent a key share for")
    } else if *hrr && !hello.groups.contains(g) {
        format!("asked to retry with {name}, which wasn't offered")
    } else if !*hrr && !hello.shares.contains(g) {
        format!("picked {name}, which it wasn't sent a key share for")
    } else {
        return r;
    };
    Reply::Invalid { reason: why }
}

impl Reply {
    pub fn group(&self) -> Option<u16> {
        match self {
            Reply::Hello { group, .. } => *group,
            _ => None,
        }
    }
    pub fn is_hello(&self) -> bool {
        matches!(self, Reply::Hello { .. })
    }
    /// A server that refused or broke off, rather than answering.
    pub fn failed(&self) -> bool {
        !self.is_hello()
    }
    /// No TLS-level answer at all — could be the network, a firewall or rate limiting,
    /// so on its own it says nothing about TLS support.
    pub fn silent(&self) -> bool {
        matches!(self, Reply::Timeout | Reply::Reset | Reply::Closed | Reply::ConnectFailed { .. })
    }
}

pub fn alert_name(d: u8) -> &'static str {
    match d {
        0 => "close_notify",
        10 => "unexpected_message",
        20 => "bad_record_mac",
        40 => "handshake_failure",
        47 => "illegal_parameter",
        50 => "decode_error",
        70 => "protocol_version",
        71 => "insufficient_security",
        80 => "internal_error",
        86 => "inappropriate_fallback",
        109 => "missing_extension",
        110 => "unsupported_extension",
        112 => "unrecognized_name",
        120 => "no_application_protocol",
        _ => "alert",
    }
}

/// Parses the first handshake message (a ServerHello) out of the server's records.
pub fn parse_reply(data: &[u8]) -> Option<Reply> {
    parse_reply_as(data, false)
}

/// A warning-level alert that doesn't end a handshake: some servers (Apache with no matching
/// `ServerName`) send `unrecognized_name` as a warning before their ServerHello and carry on.
/// OpenSSL and Go skip it; ending the read there called a working server a refusal (audit
/// 2026-11-22, #7). close_notify and user_canceled still end it.
pub fn skippable_alert(level: u8, description: u8) -> bool {
    level == 1 && description != 0 && description != 90
}

/// `parse_reply`; `last`: nothing more is coming (closed, timed out), so a skipped warning alert is
/// the answer after all.
pub fn parse_reply_as(data: &[u8], last: bool) -> Option<Reply> {
    let mut warned: Option<Reply> = None;
    let mut hs = Vec::new();
    let mut i = 0;
    while i + 5 <= data.len() {
        let typ = data[i];
        let len = u16::from_be_bytes([data[i + 3], data[i + 4]]) as usize;
        if i + 5 + len > data.len() {
            break;
        }
        let frag = &data[i + 5..i + 5 + len];
        match typ {
            // An alert ends it even after part of a handshake message; a cut-short alert record
            // is still TLS, never "not TLS".
            21 if frag.len() >= 2 && hs.is_empty() && skippable_alert(frag[0], frag[1]) => warned = Some(Reply::Alert { level: frag[0], description: frag[1] }),
            21 if frag.len() >= 2 => return Some(Reply::Alert { level: frag[0], description: frag[1] }),
            21 => {}
            22 => hs.extend_from_slice(frag),
            20 | 23 => {}
            _ => return Some(Reply::NotTls),
        }
        i += 5 + len;
        if hs.len() >= 4 {
            let mlen = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
            if hs.len() >= 4 + mlen {
                // Complete, but its own lengths don't add up: invalid, not a reason to keep waiting
                // (that ended as a timeout, a "silent" probe).
                return Some(parse_server_hello(&hs[..4 + mlen]).unwrap_or(Reply::Invalid { reason: "a malformed ServerHello (its lengths don't add up)".into() }));
            }
        }
    }
    if i == 0 && data.len() >= 5 && !matches!(data[0], 20..=23) {
        return Some(Reply::NotTls);
    }
    if last {
        return warned;
    }
    None
}

/// A ServerHello handshake message (type, 24-bit length, body) → `Reply::Hello`.
pub fn parse_server_hello(m: &[u8]) -> Option<Reply> {
    if m.first() != Some(&2) {
        return Some(Reply::NotTls);
    }
    // Shorter than its own header: incomplete, never a panic (found by tests/fuzz.rs: "02 00").
    let b = m.get(4..)?;
    let mut p = 0;
    let take = |p: &mut usize, n: usize| -> Option<&[u8]> {
        let s = b.get(*p..*p + n)?;
        *p += n;
        Some(s)
    };
    let legacy = u16::from_be_bytes(take(&mut p, 2)?.try_into().ok()?);
    let random = take(&mut p, 32)?;
    let hrr = random == HRR_RANDOM;
    let sid_len = *take(&mut p, 1)?.first()? as usize;
    take(&mut p, sid_len)?;
    let cipher = u16::from_be_bytes(take(&mut p, 2)?.try_into().ok()?);
    let compression = *take(&mut p, 1)?.first()?;
    let mut version = legacy;
    let mut group = None;
    let mut share: Option<Vec<u8>> = None;
    let mut extensions = Vec::new();
    if let Some(len) = take(&mut p, 2) {
        let end = p + u16::from_be_bytes(len.try_into().ok()?) as usize;
        // Extensions that claim more than the message holds: malformed (a client aborts).
        if end > b.len() {
            return None;
        }
        while p + 4 <= end {
            let t = u16::from_be_bytes(take(&mut p, 2)?.try_into().ok()?);
            let l = u16::from_be_bytes(take(&mut p, 2)?.try_into().ok()?) as usize;
            let body = take(&mut p, l)?;
            // RFC 8446 §4.2: no extension type twice; clients abort, and the last copy deciding the
            // version or the group made a ServerHello no client accepts count (PQD-0190/0191).
            if extensions.contains(&t) {
                return Some(Reply::Invalid { reason: format!("repeats extension {t:#06x}") });
            }
            extensions.push(t);
            match t {
                0x002b if body.len() >= 2 => version = u16::from_be_bytes([body[0], body[1]]),
                0x0033 if body.len() >= 2 => {
                    let g = u16::from_be_bytes([body[0], body[1]]);
                    group = Some(g);
                    share = Some(body[2..].to_vec());
                }
                _ => {}
            }
        }
    }
    // A retry request must carry supported_versions (RFC 8446 §4.1.4), or it reads as a TLS 1.2
    // ServerHello; and one with neither a key_share nor a cookie changes nothing, which a client
    // aborts on (PQD-0125).
    if hrr && !extensions.contains(&0x002b) {
        return Some(Reply::Invalid { reason: "a retry request without supported_versions".into() });
    }
    if hrr && !extensions.contains(&0x0033) && !extensions.contains(&0x002c) {
        return Some(Reply::Invalid { reason: "a retry request that asks for no change (no key_share, no cookie)".into() });
    }
    // TLS 1.3 has only the null compression method (RFC 8446 §4.1.3, PQD-0043).
    if (version == TLS13 || version == 0xfefc) && compression != 0 {
        return Some(Reply::Invalid { reason: format!("a TLS 1.3 ServerHello with compression method {compression}") });
    }
    // The key share a real client would check: a ServerHello's is group || length || key, of the
    // group's exact size (a 32-byte "X25519MLKEM768" share is no ML-KEM ciphertext at all), and
    // TLS 1.2 has no key_share extension (scenario PQD-1153).
    if let (false, Some(g), Some(sh)) = (hrr, group, &share) {
        let name = group_name(g);
        if version < TLS13 {
            return Some(Reply::Invalid { reason: format!("a TLS 1.2 ServerHello with a key_share extension ({name})") });
        }
        let len = if sh.len() >= 2 { Some(u16::from_be_bytes([sh[0], sh[1]]) as usize) } else { None };
        match (len, server_share_len(g)) {
            (Some(l), _) if sh.len() != 2 + l => return Some(Reply::Invalid { reason: format!("its {name} key share doesn't match its length") }),
            (None, _) => return Some(Reply::Invalid { reason: format!("picked {name} with no key share") }),
            (Some(l), Some(want)) if l != want => return Some(Reply::Invalid { reason: format!("its {name} key share is {l} bytes, not {want}") }),
            _ => {}
        }
        if let Some(why) = bad_classical_share(g, &sh[2..]) {
            return Some(Reply::Invalid { reason: format!("its {name} key share {why}") });
        }
    }
    Some(Reply::Hello { hrr, version, cipher, group, extensions })
}

/// The classical half of a server's key share, checked the way a client would before using it
/// (PQD-1040): an X25519 value of small order (all zero, say) gives an all-zero shared secret, which
/// RFC 8446 §7.4.2 makes a client abort on; a P-curve point must be uncompressed (§4.2.8.2) and,
/// for P-256, on the curve. The ML-KEM ciphertext has no such check: any bytes decapsulate (FIPS
/// 203 implicit rejection), so only its length is judged. `None` when it's fine or not judged.
fn bad_classical_share(group: u16, key: &[u8]) -> Option<&'static str> {
    let x25519 = match group {
        X25519 => key.get(..32),
        X25519_MLKEM768 => key.get(1088..1120),
        X25519_KYBER768_DRAFT => key.get(..32),
        _ => None,
    };
    if let Some(u) = x25519 {
        let u: [u8; 32] = u.try_into().ok()?;
        // Any fixed secret works: a small-order point gives the all-zero result for every scalar.
        let s = x25519_dalek::StaticSecret::from([0x5a; 32]);
        if !s.diffie_hellman(&x25519_dalek::PublicKey::from(u)).was_contributory() {
            return Some("is a small-order X25519 value (an all-zero shared secret)");
        }
    }
    let point = match group {
        SECP256R1 | SECP256R1_MLKEM768 => key.get(..65),
        SECP384R1 | SECP384R1_MLKEM1024 => key.get(..97),
        SECP521R1 => key.get(..133),
        _ => None,
    };
    if let Some(p) = point {
        if p.first() != Some(&4) {
            return Some("isn't an uncompressed curve point");
        }
        if p.len() == 65 && p256::PublicKey::from_sec1_bytes(p).is_err() {
            return Some("isn't a point on P-256");
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Send {
    Whole,
    /// Two TCP segments: the first `n` bytes, a pause, then the rest.
    Split(usize),
}

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
pub const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Gap between probes. Bursts of parallel connections trip rate limiters, which then
/// time out or reset *every* probe and produce a confidently wrong diagnosis.
const PROBE_GAP: Duration = Duration::from_millis(120);
const RETRY_GAP: Duration = Duration::from_millis(700);

/// The wait before retry number `attempt` (0, 1, …) of a probe that got no reply: RETRY_GAP, twice
/// that from the second retry on (kept short: a dead host waits out every retry), plus up to a
/// quarter more at random, so retries from many checks (a scan)
/// don't arrive in step and a limiter that refills on a fixed tick isn't hit at the same phase.
fn backoff(attempt: u32) -> Duration {
    let base = RETRY_GAP * 2u32.pow(attempt.min(1));
    let jitter = u64::from_le_bytes(noise(8).try_into().unwrap()) % (base.as_millis() as u64 / 4 + 1);
    base + Duration::from_millis(jitter)
}

/// The order the key-exchange probes are sent in, as indexes into `probe_hellos`. The classical
/// baseline is always first (the rate-limit control and the confirmations compare against it);
/// the rest are shuffled, so a limiter or a warming cache never always lands on the same probe;
/// the split post-quantum hello and its same-size classical control go back to back, so the
/// control sees the network as the probe it controls did. `seed`: from `noise` in a check.
/// Used with `Options::shuffle` only.
pub fn probe_order(seed: u64) -> Vec<usize> {
    let plan = probe_hellos(&None);
    let at = |id: ProbeId| plan.iter().position(|p| p.0 == id).unwrap();
    let (split, control) = (at(ProbeId::PqSplit), at(ProbeId::BigClassicalSplit));
    let mut units: Vec<Vec<usize>> = (1..plan.len()).filter(|i| *i != split && *i != control).map(|i| vec![i]).collect();
    let mut s = seed | 1;
    let mut next = || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    units.push(if next() % 2 == 0 { vec![split, control] } else { vec![control, split] });
    for i in (1..units.len()).rev() {
        units.swap(i, (next() % (i as u64 + 1)) as usize);
    }
    std::iter::once(at(ProbeId::Tls13Classical)).chain(units.into_iter().flatten()).collect()
}

/// Protocols that start in plaintext and switch to TLS: mail (RFC 3207, 2595), and FTP (RFC 4217),
/// XMPP (RFC 6120), LDAP (RFC 4511 StartTLS), PostgreSQL (SSLRequest), MySQL (CLIENT_SSL) and RDP
/// (X.224 negotiation with PROTOCOL_SSL) — see `starttls.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Starttls {
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Xmpp,
    Ldap,
    Postgres,
    Mysql,
    Rdp,
}

impl Starttls {
    /// The mail protocol a port means by convention (465 / 993 / 995 are TLS from the first byte).
    /// `StarttlsMode::Auto` uses this; the other protocols' ports are in `for_port_all`.
    pub fn for_port(port: u16) -> Option<Starttls> {
        match port {
            25 | 587 => Some(Starttls::Smtp),
            143 => Some(Starttls::Imap),
            110 => Some(Starttls::Pop3),
            _ => None,
        }
    }
    /// `for_port`, plus 21 FTP, 5222 XMPP, 389 LDAP, 5432 PostgreSQL, 3306 MySQL, 3389 RDP.
    pub fn for_port_all(port: u16) -> Option<Starttls> {
        Starttls::for_port(port).or(match port {
            21 => Some(Starttls::Ftp),
            5222 => Some(Starttls::Xmpp),
            389 => Some(Starttls::Ldap),
            5432 => Some(Starttls::Postgres),
            3306 => Some(Starttls::Mysql),
            3389 => Some(Starttls::Rdp),
            _ => None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Starttls::Smtp => "smtp",
            Starttls::Imap => "imap",
            Starttls::Pop3 => "pop3",
            Starttls::Ftp => "ftp",
            Starttls::Xmpp => "xmpp",
            Starttls::Ldap => "ldap",
            Starttls::Postgres => "postgres",
            Starttls::Mysql => "mysql",
            Starttls::Rdp => "rdp",
        }
    }
    pub fn parse(s: &str) -> Option<Starttls> {
        match s.to_ascii_lowercase().as_str() {
            "smtp" => Some(Starttls::Smtp),
            "imap" => Some(Starttls::Imap),
            "pop3" | "pop" => Some(Starttls::Pop3),
            "ftp" | "ftps" => Some(Starttls::Ftp),
            "xmpp" | "jabber" => Some(Starttls::Xmpp),
            "ldap" => Some(Starttls::Ldap),
            "postgres" | "postgresql" | "pg" => Some(Starttls::Postgres),
            "mysql" | "mariadb" => Some(Starttls::Mysql),
            "rdp" => Some(Starttls::Rdp),
            _ => None,
        }
    }
    pub const ALL: [Starttls; 9] = [Starttls::Smtp, Starttls::Imap, Starttls::Pop3, Starttls::Ftp, Starttls::Xmpp, Starttls::Ldap, Starttls::Postgres, Starttls::Mysql, Starttls::Rdp];
    /// Mail: the greeting names the software and fixes are mail settings.
    pub fn is_mail(self) -> bool {
        matches!(self, Starttls::Smtp | Starttls::Imap | Starttls::Pop3)
    }
}

/// Whether to upgrade with STARTTLS before the ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StarttlsMode {
    /// By port: 25 / 587 SMTP, 143 IMAP, 110 POP3; otherwise TLS straight away.
    #[default]
    Auto,
    /// By port, every protocol pqdoctor knows (`Starttls::for_port_all`): the CLI's default.
    AutoAll,
    Off,
    On(Starttls),
}

impl StarttlsMode {
    pub fn resolve(self, port: u16) -> Option<Starttls> {
        match self {
            StarttlsMode::Auto => Starttls::for_port(port),
            StarttlsMode::AutoAll => Starttls::for_port_all(port),
            StarttlsMode::Off => None,
            StarttlsMode::On(p) => Some(p),
        }
    }
}

/// One CRLF-terminated line, byte by byte (the server sends nothing after the go-ahead, but a
/// bigger read must never swallow TLS bytes).
pub(crate) fn read_line(s: &mut TcpStream, deadline: Instant) -> Result<String, String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("timed out waiting for the server".into());
        }
        let _ = s.set_read_timeout(Some(left));
        match s.read(&mut b) {
            Ok(0) => return Err("the server closed the connection".into()),
            Ok(_) => {
                if b[0] == b'\n' {
                    return Ok(String::from_utf8_lossy(&line).trim_end_matches('\r').to_owned());
                }
                if line.len() > 4096 {
                    return Err("the server sent an overlong line".into());
                }
                line.push(b[0]);
            }
            // Windows reports a read timeout as "os error 10060" (WSAETIMEDOUT): say what it is.
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Err("timed out waiting for the server".into()),
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// An SMTP reply (all its `250-` continuation lines): (code, lines). FTP replies have the same shape.
pub(crate) fn smtp_reply(s: &mut TcpStream, deadline: Instant) -> Result<(String, Vec<String>), String> {
    let mut lines = Vec::new();
    let mut total = 0usize;
    loop {
        let l = read_line(s, deadline)?;
        // PQD-0932: a reply that never ends (endless `220-` lines) is cut off at 64 KB or 512
        // lines (real EHLO replies are a few hundred bytes), not buffered until the deadline.
        total += l.len() + 2;
        if total > 64 * 1024 || lines.len() >= 512 {
            return Err("the server sent an overlong reply".into());
        }
        let done = l.len() < 4 || l.as_bytes()[3] != b'-';
        lines.push(l);
        if done {
            let code = lines.last().unwrap().chars().take(3).collect();
            return Ok((code, lines));
        }
    }
}

const MAIL_HELLO_NAME: &str = "pqdoctor.invalid";

/// Plaintext upgrade on a fresh connection. Returns the server's greeting (its first line),
/// which names the software often enough to tailor the fixes.
pub fn starttls_upgrade(s: &mut TcpStream, proto: Starttls) -> Result<String, String> {
    starttls_upgrade_for(s, proto, "")
}

/// `starttls_upgrade`, naming the server (XMPP's stream header carries the domain). Returns the
/// greeting, or a one-line description where the protocol has none (PostgreSQL, RDP).
pub fn starttls_upgrade_for(s: &mut TcpStream, proto: Starttls, host: &str) -> Result<String, String> {
    let deadline = Instant::now() + READ_TIMEOUT * 2;
    match proto {
        Starttls::Ftp | Starttls::Xmpp | Starttls::Ldap | Starttls::Postgres | Starttls::Mysql | Starttls::Rdp => starttls::upgrade(s, proto, host, deadline),
        Starttls::Smtp => {
            let (code, greeting) = smtp_reply(s, deadline)?;
            if code != "220" {
                return Err(format!("SMTP greeting was {:?}", greeting.join(" ")));
            }
            s.write_all(format!("EHLO {MAIL_HELLO_NAME}\r\n").as_bytes()).map_err(|e| e.to_string())?;
            let (code, ehlo) = smtp_reply(s, deadline)?;
            if code != "250" {
                return Err(format!("EHLO was refused: {:?}", ehlo.join(" ")));
            }
            if !ehlo.iter().any(|l| l.get(4..).is_some_and(|x| x.trim().eq_ignore_ascii_case("STARTTLS"))) {
                // PQD-1379: a middlebox can strip STARTTLS from the EHLO reply (a downgrade);
                // from here that looks the same as a server without it.
                return Err("the server doesn't offer STARTTLS on this port (or something on the network path removed it)".into());
            }
            s.write_all(b"STARTTLS\r\n").map_err(|e| e.to_string())?;
            let (code, go) = smtp_reply(s, deadline)?;
            if code != "220" {
                return Err(format!("STARTTLS was refused: {:?}", go.join(" ")));
            }
            Ok(greeting[0].clone())
        }
        Starttls::Imap => {
            let greeting = read_line(s, deadline)?;
            if !greeting.starts_with("* OK") {
                return Err(format!("IMAP greeting was {greeting:?}"));
            }
            s.write_all(b"pq1 STARTTLS\r\n").map_err(|e| e.to_string())?;
            // Untagged lines before the tagged answer: capped like SMTP replies (PQD-0600).
            for _ in 0..512 {
                let l = read_line(s, deadline)?;
                if let Some(rest) = l.strip_prefix("pq1 ") {
                    if rest.starts_with("OK") {
                        return Ok(greeting);
                    }
                    return Err(format!("STARTTLS was refused: {rest:?}"));
                }
            }
            Err("the server sent an overlong reply".into())
        }
        Starttls::Pop3 => {
            let greeting = read_line(s, deadline)?;
            if !greeting.starts_with("+OK") {
                return Err(format!("POP3 greeting was {greeting:?}"));
            }
            s.write_all(b"STLS\r\n").map_err(|e| e.to_string())?;
            let l = read_line(s, deadline)?;
            if l.starts_with("+OK") {
                Ok(greeting)
            } else {
                Err(format!("STLS was refused: {l:?}"))
            }
        }
    }
}

pub use net::{Endpoint, Proxy};

/// A connection ready for a ClientHello: connected, and upgraded if `starttls`.
pub fn connect_via(addr: SocketAddr, starttls: Option<Starttls>) -> Result<(TcpStream, Option<String>), String> {
    connect_to(&Endpoint::direct(addr), starttls)
}

/// `connect_via` to an endpoint (through its proxy, if any).
pub fn connect_to(ep: &Endpoint, starttls: Option<Starttls>) -> Result<(TcpStream, Option<String>), String> {
    let mut s = net::connect(ep, CONNECT_TIMEOUT)?;
    let greeting = match starttls {
        Some(p) => Some(starttls_upgrade_for(&mut s, p, &ep.host).map_err(|e| format!("{} STARTTLS: {e}", p.name().to_uppercase()))?),
        None => None,
    };
    Ok((s, greeting))
}

/// One probe: connect, send the hello, read until a ServerHello/alert, a close, or the deadline.
pub fn probe(addr: SocketAddr, hello: &Hello, send: Send) -> Reply {
    probe_via(addr, None, hello, send)
}

/// `probe`, after a STARTTLS upgrade when `starttls` is set.
pub fn probe_via(addr: SocketAddr, starttls: Option<Starttls>, hello: &Hello, send: Send) -> Reply {
    probe_at(&Endpoint::direct(addr), starttls, hello, send)
}

/// `probe_via` to an endpoint (through its proxy, if any).
pub fn probe_at(ep: &Endpoint, starttls: Option<Starttls>, hello: &Hello, send: Send) -> Reply {
    let bytes = hello_bytes_for(ep, starttls, hello);
    let chunks = match send {
        Send::Whole => vec![bytes.clone()],
        Send::Split(n) => {
            let n = n.min(bytes.len() - 1);
            vec![bytes[..n].to_vec(), bytes[n..].to_vec()]
        }
    };
    let (reply, data) = probe_bytes(ep, starttls, &chunks);
    conform(hello, conform_wire(hello, &bytes, reply, &data))
}

/// The ServerHello's random and legacy_session_id_echo, from the records the server sent.
fn server_hello_random_and_sid(data: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    let mut hs = Vec::new();
    let mut i = 0;
    while i + 5 <= data.len() {
        let len = u16::from_be_bytes([data[i + 3], data[i + 4]]) as usize;
        let Some(frag) = data.get(i + 5..i + 5 + len) else { break };
        if data[i] == 22 {
            hs.extend_from_slice(frag);
        }
        i += 5 + len;
    }
    if hs.first() != Some(&2) {
        return None;
    }
    let random: [u8; 32] = hs.get(6..38)?.try_into().ok()?;
    let sid_len = *hs.get(38)? as usize;
    Some((random, hs.get(39..39 + sid_len)?.to_vec()))
}

/// `r`, or `Reply::Invalid` when the ServerHello's bytes (`data`) break what the ClientHello record
/// `sent` (built from `hello`) said: a TLS 1.3 ServerHello or retry request whose
/// legacy_session_id_echo isn't the hello's session id (RFC 8446 §4.1.3; a reply from another
/// connection, PQD-0114), or a TLS 1.2 (or older) ServerHello carrying the TLS 1.3 downgrade
/// sentinel when the hello offered TLS 1.3 (PQD-0174).
pub fn conform_wire(hello: &Hello, sent: &[u8], r: Reply, data: &[u8]) -> Reply {
    let Reply::Hello { version, .. } = &r else { return r };
    let Some((random, echo)) = server_hello_random_and_sid(data) else { return r };
    // The record header (5), handshake header (4), legacy_version (2) and random (32) come first.
    let Some(sid) = sent.get(43).and_then(|n| sent.get(44..44 + *n as usize)) else { return r };
    if *version == TLS13 && echo != sid {
        return Reply::Invalid { reason: "its legacy_session_id_echo isn't the session id the hello sent (a reply from another connection, or a broken middlebox)".into() };
    }
    if *version < TLS13 && hello.versions.contains(&TLS13) && random[24..31] == *b"DOWNGRD" && random[31] <= 1 {
        return Reply::Invalid { reason: "downgrade sentinel: the server speaks TLS 1.3, but something on the path removed TLS 1.3 from the hello".into() };
    }
    r
}

/// Sends `chunks` (40 ms apart, one TCP segment each where the stack allows) after connecting, then
/// reads the reply. Also returns every byte the server sent, for callers that read past the
/// ServerHello (the TLS 1.2 audit reads the ServerKeyExchange).
pub fn probe_bytes(ep: &Endpoint, starttls: Option<Starttls>, chunks: &[Vec<u8>]) -> (Reply, Vec<u8>) {
    probe_bytes_until(ep, starttls, chunks, parse_reply)
}

/// `probe_bytes` with a custom "done yet?" test on the bytes received so far.
pub fn probe_bytes_until(ep: &Endpoint, starttls: Option<Starttls>, chunks: &[Vec<u8>], done: impl Fn(&[u8]) -> Option<Reply>) -> (Reply, Vec<u8>) {
    let mut s = match connect_to(ep, starttls) {
        Ok((s, _)) => s,
        Err(message) => return (Reply::ConnectFailed { message }, vec![]),
    };
    let _ = s.set_nodelay(true);
    for (i, c) in chunks.iter().enumerate() {
        if i > 0 {
            let _ = s.flush();
            std::thread::sleep(Duration::from_millis(40));
        }
        if s.write_all(c).is_err() {
            return (Reply::Reset, vec![]);
        }
    }
    let deadline = Instant::now() + READ_TIMEOUT;
    let mut data = Vec::new();
    let r = read_reply(&mut s, deadline, &mut data, done);
    (r, data)
}

pub(crate) fn read_reply(s: &mut TcpStream, deadline: Instant, data: &mut Vec<u8>, done: impl Fn(&[u8]) -> Option<Reply>) -> Reply {
    let mut buf = [0u8; 8192];
    // Once a ServerHello has been seen, a timeout or close returns it rather than a failure.
    let fallback = |data: &[u8], none: Reply| parse_reply_as(data, true).unwrap_or(none);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return fallback(data, Reply::Timeout);
        }
        let _ = s.set_read_timeout(Some(left));
        match s.read(&mut buf) {
            Ok(0) => return fallback(data, Reply::Closed),
            Ok(n) => {
                data.extend_from_slice(&buf[..n]);
                if let Some(r) = done(data) {
                    return r;
                }
                if data.len() > 64 * 1024 {
                    return fallback(data, Reply::NotTls);
                }
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return fallback(data, Reply::Timeout),
            Err(_) => return fallback(data, Reply::Reset),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProbeId {
    Tls13Classical,
    PqOnly,
    PqPreference,
    KyberDraft,
    PqSplit,
    BigClassicalSplit,
    NistOnly,
    /// Only after the preference probe was asked to retry with another PQ group (not
    /// X25519MLKEM768): that group alone, with a key share, to see the request through (PQD-0106).
    PqOtherConfirm,
    /// Only after the PQ-only hello was refused with an alert while classical hellos (the same-size
    /// one too) work: X25519MLKEM768 and X25519 key shares together, as browsers send. An X25519
    /// answer is a server without ML-KEM that doesn't send HelloRetryRequest (PQD-1072).
    PqAndClassicalShares,
    /// `--normal-profile` only, and never in `probes`: a browser-like hello (`normal_profile_hello`),
    /// recorded in `Report::normal_profile`. It tells "offered" from "negotiated by a normal client".
    NormalProfile,
    /// `--group-order` only, and never in `probes`: the normal-profile hello with X25519 listed
    /// (and shared) first (`classical_first_hello`), recorded in `Report::group_order`.
    ClassicalFirst,
}

impl ProbeId {
    pub fn label(self) -> &'static str {
        match self {
            ProbeId::Tls13Classical => "TLS 1.3 with classical groups",
            ProbeId::PqOnly => "Offer only an X25519MLKEM768 key share",
            ProbeId::PqPreference => "X25519 share, ML-KEM listed first",
            ProbeId::KyberDraft => "Old draft group X25519Kyber768Draft00",
            ProbeId::PqSplit => "PQ ClientHello split across two TCP segments",
            ProbeId::BigClassicalSplit => "Classical ClientHello, same size, split",
            ProbeId::NistOnly => "P-256 / P-384 only",
            ProbeId::PqOtherConfirm => "The PQ group it asked for, with a key share",
            ProbeId::PqAndClassicalShares => "X25519MLKEM768 and X25519 key shares, as browsers send",
            ProbeId::NormalProfile => "Browser-like hello: X25519MLKEM768 and X25519 shares, ALPN h2",
            ProbeId::ClassicalFirst => "The browser-like hello with X25519 listed first",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeResult {
    pub id: ProbeId,
    pub label: String,
    pub reply: Reply,
    pub summary: String,
    pub ms: u64,
    /// Earlier attempts at this probe that got no reply (dropped, reset, timed out), oldest first;
    /// `reply` is the attempt that was kept. Recorded, not overwritten (0.6.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unanswered: Vec<Reply>,
}

pub fn summarize(r: &Reply) -> String {
    match r {
        Reply::Hello { hrr, version, group, .. } => {
            let v = if *version == TLS13 { "TLS 1.3" } else if *version == TLS12 { "TLS 1.2" } else { "TLS ≤1.1" };
            match (hrr, group) {
                (true, Some(g)) => format!("{v}: asked to retry with {}", group_name(*g)),
                (false, Some(g)) => format!("{v}: picked {}", group_name(*g)),
                _ => format!("{v} ServerHello"),
            }
        }
        Reply::Alert { description, .. } => format!("alert: {}", alert_name(*description)),
        Reply::Closed => "connection closed with no reply".into(),
        Reply::Reset => "connection reset".into(),
        Reply::Timeout => "no reply (timed out)".into(),
        Reply::NotTls => "not a TLS reply".into(),
        Reply::ConnectFailed { message } => format!("couldn't connect: {message}"),
        Reply::Invalid { reason } => format!("invalid ServerHello: {reason}"),
    }
}

fn hello(sni: &Option<String>, groups: &[u16], shares: &[u16]) -> Hello {
    // ML-DSA in signature_algorithms (PROBE_SIGALGS): a server whose only certificate is ML-DSA
    // otherwise refuses every hello, the probes', the group survey's and the profile's alike.
    Hello { sni: sni.clone(), versions: vec![TLS13, TLS12], groups: groups.to_vec(), shares: shares.to_vec(), sigalgs: Some(PROBE_SIGALGS.to_vec()), ..Default::default() }
}

/// A TLS 1.3 + 1.2 hello offering these groups and key shares (the probes' building block).
pub fn hello_for(sni: &Option<String>, groups: &[u16], shares: &[u16]) -> Hello {
    hello(sni, groups, shares)
}

/// The groups `pqOnly` (and `pqSplit`) offer; `bigClassicalSplit` offers the classical two.
pub const PQ_HELLO_GROUPS: [u16; 3] = [X25519_MLKEM768, X25519, SECP256R1];

/// The `pqAndClassicalShares` hello: `pqOnly`'s groups with an X25519 share next to the
/// X25519MLKEM768 one (sent only when `pqOnly` was refused, see `confirm_without_retry`).
pub fn both_shares_hello(sni: &Option<String>) -> Hello {
    hello(sni, &PQ_HELLO_GROUPS, &[X25519_MLKEM768, X25519])
}

/// The id of the hello `normal_profile_hello` sends; it changes whenever that hello does.
pub const NORMAL_PROFILE_ID: &str = "browser-like-2026-12";

/// The normal-profile hello (`NORMAL_PROFILE_ID`): what a current browser offers for key exchange.
/// X25519MLKEM768 first, then X25519, P-256 and P-384, with key shares for X25519MLKEM768 and
/// X25519, TLS 1.3 and 1.2, ALPN h2 + http/1.1. Not a copy of any one browser's hello: its other
/// extensions are pqdoctor's own.
pub fn normal_profile_hello(sni: &Option<String>) -> Hello {
    hello(sni, &[X25519_MLKEM768, X25519, SECP256R1, SECP384R1], &[X25519_MLKEM768, X25519])
}

/// What the normal-profile hello got (`Options::normal_profile`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NormalProfile {
    /// `NORMAL_PROFILE_ID` when it was sent.
    pub profile: String,
    pub result: ProbeResult,
}

/// The `--group-order` hello: `normal_profile_hello` with X25519 listed first, both key shares
/// still sent. Against the normal profile's answer it tells whose order the server follows.
pub fn classical_first_hello(sni: &Option<String>) -> Hello {
    hello(sni, &[X25519, X25519_MLKEM768, SECP256R1, SECP384R1], &[X25519, X25519_MLKEM768])
}

/// Whose order a post-quantum server follows when the client sends both key shares.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum GroupOrder {
    /// X25519MLKEM768 whichever the client lists first: its own order, post-quantum first.
    ServerOrderPq,
    /// The client's first choice: X25519MLKEM768 when listed first, X25519 when listed first.
    ClientOrder,
    /// X25519 whichever the client lists first: its own order, classical first.
    ServerOrderClassical,
    /// The opposite of the client's order both times (a pool, or a server that changed between them).
    Inconsistent,
    /// A hello got no usable answer (none, a retry request, another group).
    Unknown,
}

/// What `--group-order` found (`Report::group_order`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GroupOrderReport {
    pub order: GroupOrder,
    pub note: String,
    /// The classical-first hello's answer; the other half is `Report::normal_profile`.
    pub result: ProbeResult,
}

/// Reads the two answers: the normal profile (X25519MLKEM768 first) and the classical-first hello.
/// OpenSSL 3.5/3.6 servers follow the client's order unless server preference is set
/// (`SSL_OP_CIPHER_SERVER_PREFERENCE`, `s_server -serverpref`); then their own group order decides
/// (measured on Kali, OpenSSL 3.6.5, 2026-12-08).
pub fn read_group_order(normal: &Reply, classical_first: &Reply) -> GroupOrder {
    let picked = |r: &Reply| match r {
        Reply::Hello { hrr: false, group: Some(g), .. } => Some(*g),
        _ => None,
    };
    match (picked(normal), picked(classical_first)) {
        (Some(X25519_MLKEM768), Some(X25519_MLKEM768)) => GroupOrder::ServerOrderPq,
        (Some(X25519_MLKEM768), Some(X25519)) => GroupOrder::ClientOrder,
        (Some(X25519), Some(X25519)) => GroupOrder::ServerOrderClassical,
        (Some(X25519), Some(X25519_MLKEM768)) => GroupOrder::Inconsistent,
        _ => GroupOrder::Unknown,
    }
}

pub fn group_order_note(o: GroupOrder) -> &'static str {
    match o {
        GroupOrder::ServerOrderPq => "Picks X25519MLKEM768 whichever group the client lists first: its own order puts post-quantum first, so every client that offers it gets it.",
        GroupOrder::ClientOrder => "Follows the client's order: X25519MLKEM768 for a client that lists it first (as current browsers do), X25519 for one that lists X25519 first. Reordering the server's groups alone changes nothing; to give post-quantum to every client that offers it, turn on server preference (OpenSSL: SSL_OP_CIPHER_SERVER_PREFERENCE) with X25519MLKEM768 first.",
        GroupOrder::ServerOrderClassical => "Picks X25519 even when the client lists X25519MLKEM768 first with a key share: its own order puts X25519 ahead, so browsers get classical key exchange. Move X25519MLKEM768 to the front of the server's groups.",
        GroupOrder::Inconsistent => "Picked X25519 when X25519MLKEM768 was listed first and X25519MLKEM768 when X25519 was: neither the client's order nor a fixed one. Addresses behind one name that differ can do this; check again.",
        GroupOrder::Unknown => "One of the two hellos got no usable answer, so whose order the server follows isn't known.",
    }
}

fn normal_profile_at(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>) -> NormalProfile {
    NormalProfile { profile: NORMAL_PROFILE_ID.into(), result: extra_probe(ep, starttls, ProbeId::NormalProfile, &normal_profile_hello(sni)) }
}

/// One hello outside the plan (once more if it went unanswered), as a `ProbeResult`.
fn extra_probe(ep: &Endpoint, starttls: Option<Starttls>, id: ProbeId, h: &Hello) -> ProbeResult {
    let t = Instant::now();
    let mut reply = probe_at(ep, starttls, h, Send::Whole);
    let mut unanswered = vec![];
    if reply.silent() && !matches!(reply, Reply::ConnectFailed { .. }) {
        std::thread::sleep(RETRY_GAP);
        unanswered.push(std::mem::replace(&mut reply, probe_at(ep, starttls, h, Send::Whole)));
    }
    ProbeResult { id, label: id.label().into(), summary: summarize(&reply), reply, ms: t.elapsed().as_millis() as u64, unanswered }
}

pub fn probe_hellos(sni: &Option<String>) -> Vec<(ProbeId, Hello, Send)> {
    // Every hello lists ML-DSA signatures (see `hello`). PqOnly and PqSplit offer what browsers do,
    // so the group they get is the one browsers get. The preference probe also lists the NIST-curve
    // hybrids and pure ML-KEM without a key share: a server that has only SecP256r1MLKEM768,
    // SecP384r1MLKEM1024 or pure ML-KEM-768/1024 (CNSA 2.0) asks for it there (HelloRetryRequest),
    // and is reported as pq-other-group. The classical probes list P-521 and X448 too, so a server
    // pinned to one of those asks for it instead of refusing (audit 2026-11-22, #4/#5); the classical
    // probe lists the FFDHE groups last too, for a TLS 1.3 server with only those (2026-11-24).
    let h = |groups: &[u16], shares: &[u16]| hello(sni, groups, shares);
    let classical: Vec<u16> = [X25519, SECP256R1, SECP384R1, SECP521R1, X448].into_iter().chain(FFDHE).collect();
    let pref_groups = [X25519_MLKEM768, SECP256R1_MLKEM768, SECP384R1_MLKEM1024, MLKEM768, MLKEM1024, X25519, SECP256R1];
    let pq = h(&PQ_HELLO_GROUPS, &[X25519_MLKEM768]);
    let pq_size = client_hello(&pq).len() - 5;
    vec![
        (ProbeId::Tls13Classical, h(&classical, &[X25519]), Send::Whole),
        (ProbeId::PqOnly, pq.clone(), Send::Whole),
        (ProbeId::PqPreference, h(&pref_groups, &[X25519]), Send::Whole),
        (ProbeId::KyberDraft, h(&[X25519_KYBER768_DRAFT, X25519, SECP256R1], &[X25519_KYBER768_DRAFT]), Send::Whole),
        (ProbeId::PqSplit, pq, Send::Split(200)),
        (ProbeId::BigClassicalSplit, Hello { pad_to: Some(pq_size), ..h(&[X25519, SECP256R1], &[X25519]) }, Send::Split(200)),
        (ProbeId::NistOnly, h(&[SECP256R1, SECP384R1, SECP521R1], &[SECP256R1]), Send::Whole),
    ]
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Verdict {
    /// Negotiates a hybrid PQ group.
    Pq,
    /// PQ, but something needs attention (e.g. split ClientHellos break).
    PqWithWarning,
    NotPq,
    NoTls13,
    /// The server or something in front of it breaks on the PQ ClientHello.
    Broken,
    Unreachable,
    /// Post-quantum on some connections and not on others, to the same address (`reprobe`): a
    /// server pool partly upgraded, typically a provider rolling ML-KEM out. Not a regression.
    Mixed,
}

/// Why a host got its verdict, as a stable code (the `headline`/`cause` text can change).
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
pub enum Cause {
    /// PQ, and picks it even when the client's key share is classical.
    PqPreferred,
    /// PQ when offered first.
    Pq,
    /// PQ, but a PQ hello split across TCP segments goes unanswered.
    PqSplitDropped,
    /// TLS 1.3 without ML-KEM: old TLS library or groups limited in config.
    NoMlkem,
    /// As NoMlkem, and it prefers NIST P-curves — a hand-set curve list.
    PinnedNist,
    /// Only the pre-standard X25519Kyber768Draft00.
    KyberDraftOnly,
    Tls12Only,
    /// Classical hellos work; any hello at PQ size, split, dies — a middlebox can't reassemble.
    LargeHelloDropped,
    /// Same-size classical hellos work; the X25519MLKEM768 codepoint itself breaks it.
    PqGroupRejected,
    /// TLS alerts to every hello.
    NoTls,
    /// Timeouts/resets only — down, firewalled or rate-limiting.
    NoReply,
    ConnectFailed,
    /// Not X25519MLKEM768, but another post-quantum group (SecP256r1MLKEM768, SecP384r1MLKEM1024
    /// or pure ML-KEM) when a client offers only that one. Found by the group survey.
    PqOtherGroup,
    /// TLS answers, but every hello was refused with an alert.
    HandshakeRefused,
}

impl Cause {
    pub fn code(self) -> &'static str {
        match self {
            Cause::PqPreferred => "pq-preferred",
            Cause::Pq => "pq",
            Cause::PqSplitDropped => "pq-split-dropped",
            Cause::NoMlkem => "no-mlkem",
            Cause::PinnedNist => "pinned-nist",
            Cause::KyberDraftOnly => "kyber-draft-only",
            Cause::Tls12Only => "tls12-only",
            Cause::LargeHelloDropped => "large-hello-dropped",
            Cause::PqGroupRejected => "pq-group-rejected",
            Cause::NoTls => "no-tls",
            Cause::NoReply => "no-reply",
            Cause::ConnectFailed => "connect-failed",
            Cause::PqOtherGroup => "pq-other-group",
            Cause::HandshakeRefused => "handshake-refused",
        }
    }
    pub fn from_code(s: &str) -> Option<Cause> {
        Cause::ALL.into_iter().find(|c| c.code() == s)
    }
    pub const ALL: [Cause; 14] = [
        Cause::PqPreferred,
        Cause::Pq,
        Cause::PqSplitDropped,
        Cause::NoMlkem,
        Cause::PinnedNist,
        Cause::KyberDraftOnly,
        Cause::Tls12Only,
        Cause::LargeHelloDropped,
        Cause::PqGroupRejected,
        Cause::NoTls,
        Cause::NoReply,
        Cause::ConnectFailed,
        Cause::PqOtherGroup,
        Cause::HandshakeRefused,
    ];
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Fix {
    pub title: String,
    pub detail: String,
    pub snippet: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Fingerprint {
    pub server_header: Option<String>,
    /// A CDN or edge platform named by the HTTP response headers (`cf-ray`, `x-amz-cf-id`, …),
    /// even when the address isn't on its published network (`edge_of`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edge: Option<String>,
    /// nginx, apache, caddy, haproxy, iis, cloudflare, … as best we can tell.
    pub stack: Option<String>,
    pub tls_version: Option<u16>,
    pub cipher: Option<u16>,
    pub extensions: Vec<u16>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    pub host: String,
    pub port: u16,
    pub ip: Option<String>,
    pub verdict: Verdict,
    pub headline: String,
    pub cause: String,
    /// The cause as a stable code, for scans and reports.
    pub cause_code: Cause,
    pub group: Option<String>,
    pub prefers_pq: bool,
    pub warnings: Vec<String>,
    pub fixes: Vec<Fix>,
    pub fingerprint: Fingerprint,
    pub probes: Vec<ProbeResult>,
    pub verify: String,
    pub checked_at: u64,
    pub elapsed_ms: u64,
    /// The pqdoctor release that made the report (`CARGO_PKG_VERSION`): the probes, causes and
    /// fixes change between releases, so pooled or archived results need it (PQD-1831/1368).
    pub pqdoctor_version: String,
    /// Post-quantum authentication readiness (certificate chain, ML-DSA), when checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<auth::AuthReport>,
    /// The plaintext protocol upgraded with STARTTLS before every probe, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starttls: Option<Starttls>,
    /// Every address the name resolved to (when there was more than one), checked one by one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub addresses: Vec<AddressResult>,
    /// How the addresses compare: the same, split by IPv4 / IPv6, or different within a family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency: Option<consistency::Consistency>,
    /// The same address checked again after a non-PQ answer (`Options::reprobe`), each re-check's
    /// answer. One that negotiated ML-KEM makes the verdict `mixed`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reprobes: Vec<AddressResult>,
    // ── 0.2.0, all opt-in (Options) and left out of the JSON when not run ──
    /// Every post-quantum group the server accepts, one probe per group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub groups: Option<groups::GroupSurvey>,
    /// The certificate chain checked against Mozilla's roots (feature "trust").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustReport>,
    /// SLH-DSA signature schemes, composite signatures and Merkle Tree Certificates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signatures: Option<auth::SignatureReport>,
    /// TLS versions, TLS 1.2 cipher suites and weak features (by configuration only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<audit::AuditReport>,
    /// Which split, fragmented or resized ClientHellos fail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub middlebox: Option<middlebox::MiddleboxReport>,
    /// The hello size at which the path stops answering (`--size-limit`, or `--middlebox` when its
    /// fixed sizes show a boundary).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_limit: Option<middlebox::SizeLimit>,
    /// Where on the path the failing hello stops (`--locate`, experimental).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locate: Option<locate::Locate>,
    /// `--adaptive`: what the last check of this host made this one add.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adaptive: Option<adaptive::Adaptive>,
    /// What a HelloRetryRequest costs a client here (`--hrr-cost`, on a post-quantum server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hrr_cost: Option<hrr::HrrCost>,
    /// TCP against QUIC, when the QUIC check ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transports: Option<Transports>,
    /// Whether a resumed session keeps post-quantum key exchange (`--resumption`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumption: Option<resume::Resumption>,
    /// ML-DSA authentication proved by a full handshake (`--prove-auth`): CertificateVerify and the
    /// chain checked apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_proof: Option<authproof::AuthProof>,
    /// The same check over QUIC (UDP), when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic: Option<quic::QuicReport>,
    /// DTLS 1.3 / 1.2 over UDP on the same port, when asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtls: Option<dtls::DtlsReport>,
    /// The proxy every TCP connection went through (no credentials).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Why it isn't PQ, one level down: config, library, provider or unknown (`--fingerprint`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remedy: Option<fingerprint::Remedy>,
    /// The one recommended next step for that class (`remedy::route`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<remedy::Route>,
    /// An internationalized name: its Unicode form (`host` is the ASCII form that was checked).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idn: Option<Idn>,
    /// One complete handshake with another TLS stack (confirm.rs, `Options::confirm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<evidence::Confirmation>,
    /// What the verdict rests on, dimension by dimension (evidence.rs). Changes nothing else.
    pub evidence: evidence::Evidence,
    /// With `Options::shuffle`: the seed and the order the probes were actually sent in (the
    /// report lists them in the plan's order). Absent when the order is the fixed one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe_order: Option<ProbeOrder>,
    /// With `Options::normal_profile`: the browser-like hello's answer. Kept apart from `probes`,
    /// so the verdict and every other field are the same with or without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub normal_profile: Option<NormalProfile>,
    /// With `Options::group_order`, on a server that picked X25519MLKEM768 in a probe: whose order
    /// it follows. Kept apart from `probes`; the verdict is the same with or without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_order: Option<GroupOrderReport>,
}

/// The order a shuffled check sent its key-exchange probes in. `seed` is `probe_order`'s input,
/// in hex (a JSON number would lose bits in JavaScript); `sent` stops early when nothing listened.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProbeOrder {
    pub seed: String,
    pub sent: Vec<ProbeId>,
}

/// The Unicode form of an internationalized host, and whether a label mixes Latin, Greek and
/// Cyrillic letters (a look-alike of another name, possibly).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Idn {
    pub unicode: String,
    pub mixed_scripts: bool,
}

/// The recommended next step for a fingerprinted report. `cloudflare_zone`: the caller knows the
/// name is (Some(true)) or isn't in a Cloudflare zone the user manages — Flarebox does.
pub fn route_for(report: &Report, cloudflare_zone: Option<bool>) -> Option<remedy::Route> {
    let m = report.remedy.as_ref()?;
    let ctx = remedy::Context { host: report.host.clone(), port: report.port, cloudflare_zone, starttls: report.starttls.is_some(), server_header: report.fingerprint.server_header.clone(), outbound_7844: None };
    Some(remedy::route(m, report.cause_code.code(), &ctx))
}

#[cfg(feature = "trust")]
pub use trust::TrustReport;

/// Without the "trust" feature there is no chain validation; the field is never filled.
#[cfg(not(feature = "trust"))]
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TrustReport {}

/// One address of a multi-address host.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AddressResult {
    pub ip: String,
    pub verdict: Verdict,
    pub cause_code: Cause,
    pub group: Option<String>,
    pub headline: String,
    /// Couldn't be reached from here at all (e.g. no IPv6 route) — not a disagreement.
    pub unreachable: bool,
    /// The TLS version this address answered with ("1.3", "1.2", "old"), when it answered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_version: Option<String>,
    /// "4" or "6": the address family, so per-family counts don't have to parse the IP.
    pub family: String,
    /// Never contacted: an IPv6 address on a machine with no IPv6 route (`Options::ipv6_route`).
    /// Also `unreachable`, so it's never counted as an answer — but it's no measurement either.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub not_checked: bool,
}

/// "4" or "6" for an address ("" when it isn't one).
pub fn family_label(ip: &str) -> &'static str {
    match ip.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_)) => "4",
        Ok(std::net::IpAddr::V6(_)) => "6",
        Err(_) => "",
    }
}

/// Which address family a check or scan uses (`--family 4|6|both`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Family {
    /// Every address of a name, IPv4 first (what pqdoctor always did).
    #[default]
    Both,
    V4,
    V6,
}

impl Family {
    pub fn parse(s: &str) -> Option<Family> {
        match s.to_ascii_lowercase().as_str() {
            "4" | "ipv4" | "v4" => Some(Family::V4),
            "6" | "ipv6" | "v6" => Some(Family::V6),
            "both" | "any" | "all" => Some(Family::Both),
            _ => None,
        }
    }
    pub fn admits(self, ip: std::net::IpAddr) -> bool {
        match self {
            Family::Both => true,
            Family::V4 => ip.is_ipv4(),
            Family::V6 => ip.is_ipv6(),
        }
    }
    /// Whether any IPv6 address can be checked (so the IPv6 preflight matters).
    pub fn includes_v6(self) -> bool {
        self != Family::V4
    }
}

/// Only `family`'s addresses of `host`. None left is its own error ("has no IPv6 address"): the
/// name publishes no address of that family, which says nothing about the server.
pub fn filter_family(host: &str, addrs: Vec<SocketAddr>, family: Family) -> Result<Vec<SocketAddr>, String> {
    let kept: Vec<SocketAddr> = addrs.into_iter().filter(|a| family.admits(a.ip())).collect();
    if kept.is_empty() {
        return Err(match family {
            Family::V6 => format!("{host} has no IPv6 address (no AAAA record): nothing to check over IPv6. That's the name's DNS, not a server failure."),
            _ => format!("{host} has no IPv4 address (no A record): nothing to check over IPv4. That's the name's DNS, not a server failure."),
        });
    }
    Ok(kept)
}

/// The scan cause for a `filter_family` error: "no-ipv6" / "no-ipv4".
pub fn no_family_cause(err: &str) -> Option<&'static str> {
    if err.contains("has no IPv6 address (no AAAA record)") {
        Some("no-ipv6")
    } else if err.contains("has no IPv4 address (no A record)") {
        Some("no-ipv4")
    } else {
        None
    }
}

/// An IPv6 address only reachable with an IPv6 route off this machine (not loopback, link-local
/// or unique-local, which work on a host with no IPv6 uplink).
pub fn needs_ipv6_route(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(_) => false,
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments()[0];
            !(v6.is_loopback() || v6.is_unspecified() || (s & 0xffc0) == 0xfe80 || (s & 0xfe00) == 0xfc00 || v6.to_ipv4_mapped().is_some())
        }
    }
}

/// Whether this machine has an IPv6 route to the Internet: a UDP `connect` to a public IPv6
/// address (1.1.1.1's, port 53). Connecting a UDP socket only picks a route; nothing is sent.
pub fn has_ipv6_route() -> bool {
    let Ok(s) = std::net::UdpSocket::bind("[::]:0") else { return false };
    s.connect("[2606:4700:4700::1111]:53").is_ok()
}

/// What to do before a check or scan, given the family asked for and whether this machine has an
/// IPv6 route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Preflight {
    /// Go ahead; IPv6 (if asked for) can be measured.
    Go,
    /// `--family both` without an IPv6 route: go ahead, IPv6 addresses are "not checked".
    Ipv6NotChecked(String),
    /// `--family 6` without an IPv6 route: nothing could be measured; refuse (a config error).
    Refuse(String),
}

pub fn preflight(family: Family, has_route: bool) -> Preflight {
    match (family, has_route) {
        (Family::V4, _) | (_, true) => Preflight::Go,
        (Family::V6, false) => Preflight::Refuse("--family 6, but this machine has no IPv6 route (a UDP connect to 2606:4700:4700::1111 failed), so nothing could be measured. Run it from a network with IPv6, or use --family 4|both.".into()),
        (Family::Both, false) => Preflight::Ipv6NotChecked("this machine has no IPv6 route: IPv6 addresses will be \"not checked\" (listed, never contacted), so these results are IPv4 measurements only.".into()),
    }
}

/// "1.3", "1.2" or "old" for a negotiated TLS version.
pub fn tls_version_label(v: u16) -> &'static str {
    match v {
        TLS13 => "1.3",
        TLS12 => "1.2",
        _ => "old",
    }
}

impl AddressResult {
    pub fn of(r: &Report) -> AddressResult {
        AddressResult {
            ip: r.ip.clone().unwrap_or_default(),
            verdict: r.verdict,
            cause_code: r.cause_code,
            group: r.group.clone(),
            headline: r.headline.clone(),
            unreachable: r.cause_code == Cause::ConnectFailed,
            tls_version: r.fingerprint.tls_version.map(|v| tls_version_label(v).to_string()),
            family: family_label(r.ip.as_deref().unwrap_or_default()).into(),
            not_checked: false,
        }
    }
    /// An address whose check couldn't run (`e` says why): listed as unreachable.
    pub fn failed(addr: SocketAddr, e: String) -> AddressResult {
        AddressResult { ip: addr.ip().to_string(), verdict: Verdict::Unreachable, cause_code: Cause::ConnectFailed, group: None, headline: e, unreachable: true, tls_version: None, family: family_label(&addr.ip().to_string()).into(), not_checked: false }
    }
    /// An IPv6 address left alone because this machine has no IPv6 route: listed, never contacted.
    pub fn not_checked(addr: SocketAddr) -> AddressResult {
        AddressResult { not_checked: true, ..AddressResult::failed(addr, "Not checked: this machine has no IPv6 route".into()) }
    }
    /// Same answer for clients: both post-quantum or both not, for the same reason.
    pub fn agrees(&self, other: &AddressResult) -> bool {
        self.cause_code == other.cause_code || (is_pq_verdict(self.verdict) && is_pq_verdict(other.verdict))
    }
}

fn is_pq_verdict(v: Verdict) -> bool {
    matches!(v, Verdict::Pq | Verdict::PqWithWarning)
}

/// `openssl s_client` to confirm by hand, for this host, port, address and STARTTLS.
pub fn verify_command(host: &str, port: u16, starttls: Option<Starttls>) -> String {
    let target = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
    if starttls == Some(Starttls::Rdp) {
        return format!("# openssl s_client can't do RDP's X.224 negotiation; re-check with: pqdoctor {target}:{port} --starttls rdp");
    }
    let starttls = starttls.map(|p| format!(" -starttls {}", p.name())).unwrap_or_default();
    let sni = if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') { String::new() } else { format!(" -servername {host}") };
    format!("openssl s_client -connect {target}:{port}{starttls}{sni} -groups X25519MLKEM768 </dev/null 2>&1 | grep -i 'group'")
}

/// Best guess at the server software from an HTTP `Server` header.
pub fn stack_of(server: &str) -> Option<String> {
    let s = server.to_ascii_lowercase();
    let known = [
        ("cloudflare", "cloudflare"),
        ("openresty", "nginx"),
        ("nginx", "nginx"),
        ("apache", "apache"),
        ("caddy", "caddy"),
        ("haproxy", "haproxy"),
        ("microsoft-iis", "iis"),
        ("envoy", "envoy"),
        ("litespeed", "litespeed"),
        ("gws", "google"),
        ("akamaighost", "akamai"),
        ("amazons3", "aws"),
        ("awselb", "aws"),
        ("cloudfront", "aws"),
        ("vercel", "vercel"),
        ("netlify", "netlify"),
        ("github.com", "github"),
        ("kestrel", "dotnet"),
        ("jetty", "java"),
        ("tomcat", "java"),
        ("express", "node"),
        // Mail greetings (SMTP 220 / IMAP * OK / POP3 +OK lines).
        ("postfix", "postfix"),
        ("exim", "exim"),
        ("dovecot", "dovecot"),
        ("microsoft esmtp", "exchange"),
        ("exchange", "exchange"),
        // Other STARTTLS greetings.
        ("vsftpd", "vsftpd"),
        ("proftpd", "proftpd"),
        ("mysql", "mysql"),
        ("mariadb", "mysql"),
        ("postgresql", "postgres"),
        ("rdp negotiated", "windows"),
    ];
    known.iter().find(|(needle, _)| s.contains(needle)).map(|(_, name)| name.to_string())
}

/// The fixes for a non-PQ server, specific to its stack where we know it.
pub fn fixes_for(stack: Option<&str>, pinned_nist: bool) -> Vec<Fix> {
    let mut f = Vec::new();
    let pin_note = if pinned_nist { " It also prefers NIST P-curves over X25519, which usually means a hand-written curve list — that list has to include the PQ group." } else { "" };
    match stack {
        Some("nginx") => f.push(Fix {
            title: "nginx: link against OpenSSL 3.5+ and list the PQ group".into(),
            detail: format!(
                "nginx gets PQ from its TLS library. OpenSSL 3.5 or newer is needed (Ubuntu 25.10 / 26.04 LTS, Debian 13, RHEL-family 9.7+ / 10.1+, or an nginx build linked against 3.5; Ubuntu 22.04 and 24.04 both ship 3.0). Check with `nginx -V`.{pin_note}"
            ),
            snippet: Some("ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;".into()),
        }),
        Some("apache") => f.push(Fix {
            title: "Apache: mod_ssl on OpenSSL 3.5+, then set the groups".into(),
            detail: format!("Needs mod_ssl built against OpenSSL 3.5 or newer (`httpd -V`, `openssl version`).{pin_note}"),
            snippet: Some("SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1".into()),
        }),
        Some("haproxy") => f.push(Fix {
            title: "HAProxy: a TLS library with ML-KEM, then the curves list".into(),
            detail: format!("Use HAProxy built with OpenSSL 3.5+ or AWS-LC (`haproxy -vv`).{pin_note}"),
            snippet: Some("global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-256".into()),
        }),
        Some("caddy") => f.push(Fix {
            title: "Caddy: upgrade to a release built with Go 1.24+".into(),
            detail: "Go 1.24 offers X25519MLKEM768 by default. Upgrade Caddy and remove any custom `curves` option, or add x25519mlkem768 to it.".into(),
            snippet: Some("tls {\n    curves x25519mlkem768 x25519 secp256r1\n}".into()),
        }),
        Some("iis") => f.push(Fix {
            title: "IIS / Windows Schannel".into(),
            detail: "PQ key exchange in Schannel depends on the Windows Server version. If yours can't offer ML-KEM yet, put Cloudflare Tunnel (or a PQ-capable reverse proxy) in front.".into(),
            snippet: None,
        }),
        Some("node") => f.push(Fix {
            title: "Node.js: a build on OpenSSL 3.5+, then ecdhCurve".into(),
            detail: "Check `node -p process.versions.openssl` — it must be 3.5 or newer.".into(),
            snippet: Some("https.createServer({ ...opts, ecdhCurve: 'X25519MLKEM768:X25519:P-256' }, app)".into()),
        }),
        // Mail servers: setting names from each project's docs; check them against your version
        // and confirm with `openssl s_client -starttls …` (the fix lab can't run these here).
        Some("postfix") => f.push(Fix {
            title: "Postfix: OpenSSL 3.5+, then put the PQ group first".into(),
            detail: format!("Postfix gets PQ from OpenSSL (`postconf -a`, `openssl version`). Its group list is tls_eecdh_auto_curves; check the name and default in your release's postconf(5).{pin_note}"),
            snippet: Some("# main.cf\ntls_eecdh_auto_curves = X25519MLKEM768 X25519 prime256v1".into()),
        }),
        Some("dovecot") => f.push(Fix {
            title: "Dovecot: OpenSSL 3.5+, then ssl_curve_list".into(),
            detail: format!("Dovecot passes ssl_curve_list to OpenSSL as its group list; it needs OpenSSL 3.5 or newer underneath.{pin_note}"),
            snippet: Some("# dovecot.conf (2.3)\nssl_curve_list = X25519MLKEM768:X25519:prime256v1".into()),
        }),
        Some("exim") => f.push(Fix {
            title: "Exim: OpenSSL 3.5+, then tls_eccurve".into(),
            detail: format!("Exim built against OpenSSL 3.5 or newer can take a group list in tls_eccurve (check your version's spec for list support).{pin_note}"),
            snippet: Some("tls_eccurve = X25519MLKEM768:X25519:prime256v1".into()),
        }),
        Some("exchange") => f.push(Fix {
            title: "Exchange / Windows Schannel".into(),
            detail: "PQ key exchange depends on the Windows Server version's Schannel. Until it offers ML-KEM, a PQ-capable mail relay in front (Postfix on OpenSSL 3.5) is the way.".into(),
            snippet: None,
        }),
        Some("java") => f.push(Fix {
            title: "Java: upgrade the JDK, or terminate TLS in front".into(),
            detail: "Hybrid ML-KEM in JSSE depends on the JDK release. Until yours has it, terminate TLS in a PQ-capable proxy (nginx/HAProxy on OpenSSL 3.5) or use Cloudflare Tunnel.".into(),
            snippet: None,
        }),
        _ => f.push(Fix {
            title: "Upgrade the TLS library under the server".into(),
            detail: format!(
                "Hybrid PQ (X25519MLKEM768) ships in OpenSSL 3.5+, current BoringSSL and AWS-LC, Go 1.24+ and rustls with aws-lc-rs. If curves are set by hand, add X25519MLKEM768 to the front of the list.{pin_note}"
            ),
            snippet: Some("# Go\ncfg.CurvePreferences = nil // Go 1.24+ default includes X25519MLKEM768\n# OpenSSL-based\nGroups = X25519MLKEM768:X25519:prime256v1".into()),
        }),
    }
    f.push(Fix {
        title: "Can't upgrade? Cloudflare Tunnel".into(),
        detail: "Run cloudflared next to the server. The tunnel from the server to Cloudflare already uses post-quantum key agreement, so the hop that leaves your network is protected even if the server isn't.".into(),
        snippet: Some("cloudflared tunnel run <tunnel-name>".into()),
    });
    f
}

/// Turns the probe results into a verdict, a cause, and fixes.
pub fn diagnose(host: &str, port: u16, probes: &[ProbeResult], fp: &Fingerprint) -> (Verdict, String, String, Vec<String>, Vec<Fix>, bool, Cause) {
    let get = |id: ProbeId| probes.iter().find(|p| p.id == id).map(|p| &p.reply);
    let base = get(ProbeId::Tls13Classical);
    let pq = get(ProbeId::PqOnly);
    let mut warnings = Vec::new();

    if let Some(Reply::ConnectFailed { message }) = base {
        return (Verdict::Unreachable, format!("Couldn't reach {host}:{port}"), message.clone(), warnings, vec![], false, Cause::ConnectFailed);
    }
    // Neither a classical nor a P-curve hello got any TLS answer: don't guess at TLS support.
    let nist = get(ProbeId::NistOnly);
    if base.is_some_and(|r| r.silent()) && nist.is_none_or(|r| r.silent()) {
        let how = base.map(summarize).unwrap_or_default();
        return (
            Verdict::Unreachable,
            format!("No reliable reply from {host}:{port}"),
            format!("Even plain classical hellos got no TLS answer ({how}). The server may be down, behind a firewall, or rate-limiting repeated connections — re-check in a minute."),
            warnings,
            vec![],
            false,
            Cause::NoReply,
        );
    }

    let pq_group = pq.and_then(|r| r.group()).filter(|g| is_pq(*g));
    let prefers_pq = matches!(get(ProbeId::PqPreference), Some(Reply::Hello { hrr: true, group: Some(g), .. }) if is_pq(*g));
    let split_broken = get(ProbeId::PqSplit).is_some_and(|r| r.failed());
    let big_broken = get(ProbeId::BigClassicalSplit).is_some_and(|r| r.failed());
    let base_ok = base.is_some_and(|r| r.is_hello());
    let base_version = match base {
        Some(Reply::Hello { version, .. }) => Some(*version),
        _ => None,
    };
    // A server that asks X25519 offerers to switch to P-256 (or only answers P-curve hellos).
    let pinned_nist = matches!(base, Some(Reply::Hello { hrr: true, group: Some(g), .. }) if *g == SECP256R1 || *g == SECP384R1 || *g == SECP521R1)
        || (!base_ok && get(ProbeId::NistOnly).is_some_and(|r| r.is_hello()));

    // PQD-1024 in any probe order (0.6.2): the PQ-only hello (an X25519MLKEM768 key share, nothing
    // else) was answered with a classical group, while another connection took X25519MLKEM768 for
    // the very same hello (the split probe) or asked for it (the preference probe; a server that
    // ranks it above X25519 takes it when it gets its share). One server can't give both answers:
    // the servers behind this address disagree. The PQ-first case is below (`split_classical`).
    if pq_group.is_none() {
        let pq_only_classical = match pq {
            Some(Reply::Hello { group: Some(c), .. }) if !is_pq(*c) => Some(*c),
            _ => None,
        };
        let split_pq = match get(ProbeId::PqSplit) {
            Some(Reply::Hello { hrr: false, group: Some(g), .. }) if is_pq(*g) => Some((*g, "the split probe, the same hello, negotiated it")),
            _ => None,
        };
        let asked_pq = match get(ProbeId::PqPreference) {
            Some(Reply::Hello { hrr: true, group: Some(g), .. }) if *g == X25519_MLKEM768 => Some((*g, "the preference probe was asked to retry with it")),
            _ => None,
        };
        if let (Some(c), Some((g, how))) = (pq_only_classical, split_pq.or(asked_pq)) {
            warnings.insert(0, format!("The post-quantum hello got {} on one connection, while on another {how}: the servers behind this address don't all negotiate {}, typical of a pool part-way through an upgrade. Clients get either.", summarize(pq.unwrap()), group_name(g)));
            return (Verdict::Mixed, "Mixed: post-quantum on some connections, not on others".into(), format!("Negotiates {} on some connections and {} on others.", group_name(g), group_name(c)), warnings, vec![], prefers_pq, if prefers_pq { Cause::PqPreferred } else { Cause::Pq });
        }
    }
    if let Some(g) = pq_group {
        if split_broken {
            warnings.push("A post-quantum ClientHello split across two TCP segments gets no answer. Real clients' PQ hellos are often split, so something in the path (a load balancer or firewall) will fail some of them.".into());
        }
        if !prefers_pq && base_ok {
            warnings.push("It accepts PQ when the client offers it first, but takes X25519 from clients that only send an X25519 share. Browsers send both, so this rarely matters.".into());
        }
        // PQD-0710: post-quantum only. The classical and P-curve hellos differ from the PQ one only
        // in their groups, so an alert to both is a refusal of every client without ML-KEM.
        if let (Some(b @ Reply::Alert { .. }), Some(Reply::Alert { .. })) = (base, nist) {
            warnings.push(format!("It refuses hellos without ML-KEM (the classical and P-curve probes got {}): clients that can't do X25519MLKEM768 (older browsers, curl or Java on a TLS library without ML-KEM) can't connect at all. Fine for an endpoint that is post-quantum-only by design; otherwise keep X25519 as a fallback.", summarize(b)));
        }
        // PQD-0428: the split probe sends the very same hello. A retry request there for a classical
        // group (its only share is X25519MLKEM768) is another server behind the address answering
        // the same offer without ML-KEM: a pool partly upgraded, which a PQ first answer otherwise
        // hides (re-checks only follow a non-PQ one).
        let split = get(ProbeId::PqSplit);
        let split_classical = match split {
            Some(Reply::Hello { group: Some(c), .. }) if !is_pq(*c) => Some(*c),
            _ => None,
        };
        if let (Some(c), Some(r)) = (split_classical, split) {
            warnings.insert(0, format!("The same post-quantum hello was answered without ML-KEM on another connection (the split probe: {}): the servers behind this address don't all negotiate it, typical of a pool part-way through an upgrade. Clients get either.", summarize(r)));
            return (Verdict::Mixed, "Mixed: post-quantum on some connections, not on others".into(), format!("Negotiates {} on some connections and {} on others.", group_name(g), group_name(c)), warnings, vec![], prefers_pq, if prefers_pq { Cause::PqPreferred } else { Cause::Pq });
        }
        let verdict = if split_broken { Verdict::PqWithWarning } else { Verdict::Pq };
        let headline = format!("Post-quantum: negotiates {}", group_name(g));
        let cause = if prefers_pq { "Supports and prefers hybrid ML-KEM key exchange.".into() } else { "Supports hybrid ML-KEM key exchange.".into() };
        return (verdict, headline, cause, warnings, vec![], prefers_pq, if split_broken { Cause::PqSplitDropped } else if prefers_pq { Cause::PqPreferred } else { Cause::Pq });
    }

    // Post-quantum only with a NIST-curve hybrid (asked for on the preference probe), not with
    // X25519MLKEM768: browsers, Go and rustls don't offer those, so it isn't post-quantum for them.
    if let Some(Reply::Hello { group: Some(g), .. }) = get(ProbeId::PqPreference) {
        // A retry request is only a request: when the confirmation hello (that group, with a key
        // share) got a real answer that isn't that group, the request doesn't count (PQD-0106).
        // No answer at all to the confirmation hello leaves it a request too (PQD-0116).
        let refuted = get(ProbeId::PqOtherConfirm).filter(|r| !matches!(r, Reply::Hello { hrr: false, group: Some(c), .. } if c == g));
        if let (true, Some(r)) = (is_pq(*g) && *g != X25519_MLKEM768, refuted) {
            if r.silent() {
                warnings.push(format!("It asked to retry with {}, but a hello carrying a {} key share got no answer ({}): pqdoctor couldn't confirm it, so the request isn't counted as support.", group_name(*g), group_name(*g), summarize(r)));
            } else {
                warnings.push(format!("It asked to retry with {}, but a hello carrying a {} key share got {}: the request isn't support.", group_name(*g), group_name(*g), summarize(r)));
            }
        }
        if is_pq(*g) && *g != X25519_MLKEM768 && refuted.is_none() {
            let name = group_name(*g);
            warnings.push("Add X25519MLKEM768 to the server's group list (first) so that today's clients negotiate post-quantum too.".into());
            return (
                Verdict::PqWithWarning,
                format!("Post-quantum only with {name}"),
                format!("Offered {name}, the server negotiates it, but it doesn't take X25519MLKEM768 — the group browsers, Go, OpenSSL and rustls send. Most clients therefore get a classical key exchange, or none."),
                warnings,
                vec![],
                true,
                Cause::PqOtherGroup,
            );
        }
    }

    // Every hello refused with a TLS alert: it is TLS, it just took none of them. Any hello that
    // was answered (the Kyber draft, say) falls through to the rules below.
    let any_hello = probes.iter().any(|p| p.reply.is_hello());
    let refused = |r: &&Reply| matches!(r, Reply::Alert { .. } | Reply::Invalid { .. });
    if !base_ok && !any_hello && base.is_some_and(|r| !r.silent()) && get(ProbeId::NistOnly).is_some_and(|r| r.failed()) && [base, nist, pq].into_iter().flatten().any(|r| refused(&r)) {
        let reason = [base, nist, pq].into_iter().flatten().find(|r| refused(r)).map(summarize).unwrap_or_default();
        // PQD-0174: the server answered TLS 1.2 with the TLS 1.3 downgrade sentinel; turning TLS 1.3
        // on wouldn't help, the hello lost it on the way.
        if [base, nist, pq].into_iter().flatten().any(|r| matches!(r, Reply::Invalid { reason } if reason.starts_with("downgrade sentinel"))) {
            warnings.push("The server answered with TLS 1.2 and the TLS 1.3 downgrade sentinel: it speaks TLS 1.3, but something on the path (a TLS-inspecting proxy or firewall) downgraded the hello by removing TLS 1.3 from it. Clients abort such a handshake; fix or bypass the middlebox, not the server.".into());
        }
        return (
            Verdict::NoTls13,
            format!("TLS on {host}:{port}, but every hello was refused"),
            format!("The server answers in TLS but refused each hello pqdoctor sent ({reason}): it may need a group, signature or name pqdoctor didn't offer."),
            warnings,
            vec![],
            false,
            Cause::HandshakeRefused,
        );
    }
    if !base_ok && !any_hello && get(ProbeId::NistOnly).is_some_and(|r| r.failed()) {
        let reason = base.map(summarize).unwrap_or_default();
        return (Verdict::NoTls13, "No TLS handshake at all".into(), format!("Didn't complete a hello with classical groups either ({reason}). Is TLS on this port?"), warnings, vec![], false, Cause::NoTls);
    }

    if let Some(v) = base_version.filter(|v| *v < TLS13) {
        // The version it answered with, never "TLS 1.2" for a TLS 1.0 or 1.1 server (PQD-0162/0164).
        let name = match v {
            0x0300 => "SSL 3.0",
            0x0301 => "TLS 1.0",
            0x0302 => "TLS 1.1",
            TLS12 => "TLS 1.2",
            _ => "a TLS version older than 1.2",
        };
        let mut fixes = vec![Fix {
            title: "Turn on TLS 1.3".into(),
            detail: format!("Hybrid post-quantum key exchange only exists in TLS 1.3. This server answered with {name}."),
            snippet: Some("# nginx\nssl_protocols TLSv1.2 TLSv1.3;\n# Apache\nSSLProtocol -all +TLSv1.2 +TLSv1.3".into()),
        }];
        fixes.extend(fixes_for(fp.stack.as_deref(), pinned_nist));
        return (Verdict::NoTls13, format!("Not post-quantum: {name} only"), "The server doesn't speak TLS 1.3, so it can't do hybrid ML-KEM.".into(), warnings, fixes, false, Cause::Tls12Only);
    }

    // PQD-1072: the PQ-only hello was refused with an alert, but the same offer with an X25519
    // share next to the ML-KEM one (what browsers send) got X25519. That's a server without ML-KEM
    // that doesn't send HelloRetryRequest, not one broken by the codepoint. Still refused: broken.
    let no_retry = match (pq, get(ProbeId::PqAndClassicalShares)) {
        (Some(a @ Reply::Alert { .. }), Some(Reply::Hello { hrr: false, version: TLS13, group: Some(c), .. })) if !is_pq(*c) => Some((summarize(a), *c)),
        _ => None,
    };
    if let Some((how, c)) = &no_retry {
        warnings.push(format!("The hello with only an X25519MLKEM768 key share was refused ({how}) although X25519 was listed too: RFC 8446 (section 4.1.1) says the server must then ask for X25519 with a HelloRetryRequest, and it didn't. With X25519MLKEM768 and X25519 shares, as browsers send, it picked {}. Clients that send only a post-quantum key share can't connect.", group_name(*c)));
    }

    // TLS 1.3 works with classical hellos but the PQ hello dies: ossification. Only if the PQ hello
    // also offered the group the server took on the classical one: a server that only takes P-384,
    // P-521 or X448 refuses the PQ hello (X25519MLKEM768, X25519, P-256) and its same-size control
    // for their groups, not their size (benchmark 2026-11-22: P-521-only came out "broken").
    let base_group_in_pq_hello = base.and_then(|r| r.group()).is_none_or(|g| PQ_HELLO_GROUPS.contains(&g));
    if base_ok && base_group_in_pq_hello && pq.is_some_and(|r| r.failed()) && no_retry.is_none() {
        let how = pq.map(summarize).unwrap_or_default();
        let (headline, cause, fix) = if big_broken {
            (
                "Broken: large ClientHellos are dropped".to_string(),
                format!("A classical hello works, but a classical ClientHello padded to post-quantum size fails the same way ({how}), so it's the size, not ML-KEM. Either something in the path can't reassemble a ClientHello that spans TCP segments, or full-size packets are lost on the way (an MTU / path-MTU black hole: ICMP \"fragmentation needed\" blocked, or an MSS that's too large for a tunnel)."),
                Fix {
                    title: "Find what loses large hellos: a middlebox or the MTU".into(),
                    detail: "Check every load balancer, WAF and firewall that inspects TLS in front of this server: update its firmware or turn off TLS inspection for this traffic. If none does, check the path MTU: allow ICMP type 3 code 4 (IPv6: Packet Too Big), and clamp the TCP MSS on tunnels and VPNs (e.g. iptables --clamp-mss-to-pmtu). Real browsers send hellos this size today.".into(),
                    snippet: None,
                },
            )
        } else {
            (
                "Broken: the post-quantum group itself is rejected".to_string(),
                format!("Same-size classical hellos are fine, but offering X25519MLKEM768 breaks the handshake ({how}). Something doesn't tolerate an unknown key-share group — it should just ignore it."),
                Fix {
                    title: "Find what chokes on the X25519MLKEM768 codepoint (0x11EC)".into(),
                    detail: "Usually an old TLS-inspecting appliance or a TLS library with a key-share parsing bug. Update it; a correct server picks a group it knows instead of failing.".into(),
                    snippet: None,
                },
            )
        };
        let mut fixes = vec![fix];
        fixes.extend(fixes_for(fp.stack.as_deref(), pinned_nist));
        return (Verdict::Broken, headline, cause, warnings, fixes, false, if big_broken { Cause::LargeHelloDropped } else { Cause::PqGroupRejected });
    }

    let draft = get(ProbeId::KyberDraft).and_then(|r| r.group()) == Some(X25519_KYBER768_DRAFT);
    if draft {
        let mut fixes = vec![Fix {
            title: "Move from the Kyber draft to final ML-KEM".into(),
            detail: "The server only knows X25519Kyber768Draft00 (0x6399), which browsers have dropped. Upgrade the TLS library to one with X25519MLKEM768 (0x11EC).".into(),
            snippet: None,
        }];
        fixes.extend(fixes_for(fp.stack.as_deref(), false));
        return (Verdict::NotPq, "Not post-quantum: only the old Kyber draft".into(), "Supports the pre-standard Kyber draft group but not final ML-KEM.".into(), warnings, fixes, false, Cause::KyberDraftOnly);
    }

    let picked = pq.and_then(|r| r.group()).map(group_name).unwrap_or_else(|| "a classical group".into());
    let stack_note = match fp.stack.as_deref() {
        Some("cloudflare") => " It's answering as Cloudflare's edge, which supports PQ — so this is likely a non-standard setup worth a second look.".to_string(),
        Some(s) => format!(" Looks like {s}."),
        None => String::new(),
    };
    // PQD-0115: the PQ hello answered with TLS 1.2 while the classical one got TLS 1.3.
    let pq_tls12 = base_version == Some(TLS13) && matches!(pq, Some(Reply::Hello { version, .. }) if *version < TLS13);
    let cause = if let Some((_, c)) = &no_retry {
        format!("TLS 1.3 works, but the server doesn't have ML-KEM: offered X25519MLKEM768 and X25519 key shares, as browsers send, it picks {}. Its TLS library doesn't have ML-KEM, or the groups are limited in config.{stack_note}", group_name(*c))
    } else if pq_tls12 {
        format!("TLS 1.3 works with classical hellos, but the hello offering X25519MLKEM768 was answered with TLS 1.2: the server falls back to TLS 1.2 when it can't use that key share. Its TLS library doesn't have ML-KEM, or the groups are limited in config.{stack_note}")
    } else if let Some(Reply::Hello { hrr: true, group: Some(g), .. }) = base.filter(|_| pq.is_none_or(|r| r.failed())).filter(|r| r.group().is_some_and(|g| FFDHE.contains(&g))) {
        format!("TLS 1.3 works, but only with finite-field Diffie-Hellman ({}): the server has no elliptic-curve group, let alone ML-KEM, and refuses hellos that don't offer FFDHE. Its group list is limited to FFDHE in config; add X25519MLKEM768 and X25519.{stack_note}", group_name(*g))
    } else if pinned_nist {
        format!("TLS 1.3 works, but the server only negotiates {picked} and prefers NIST P-curves — almost always a hand-set curve list that leaves out X25519MLKEM768, or a TLS library too old to have it.{stack_note}")
    } else {
        format!("TLS 1.3 works, but when offered X25519MLKEM768 the server asks for {picked} instead. Its TLS library doesn't have ML-KEM, or the groups are limited in config.{stack_note}")
    };
    (Verdict::NotPq, "Not post-quantum".into(), cause, warnings, fixes_for(fp.stack.as_deref(), pinned_nist), false, if pinned_nist { Cause::PinnedNist } else { Cause::NoMlkem })
}

/// `Server:` header from a plain HTTP request on port 80 (best effort, 3 s).
pub fn http_server_header(host: &str, user_agent: &str) -> Option<String> {
    http_server_header_via(host, user_agent, None)
}

/// `http_server_header` through a proxy (with a resolving proxy, nothing is looked up here).
pub fn http_server_header_via(host: &str, user_agent: &str, proxy: Option<&Proxy>) -> Option<String> {
    http_headers_via(host, user_agent, proxy).and_then(|h| header(&h, "server").map(str::to_owned))
}

/// The response headers of `HEAD /` over plain HTTP on port 80 (best effort, 3 s), names lowercased.
pub fn http_headers_via(host: &str, user_agent: &str, proxy: Option<&Proxy>) -> Option<Vec<(String, String)>> {
    let addr = match proxy {
        Some(p) if p.remote_dns() => SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 80),
        _ => (host, 80).to_socket_addrs().ok()?.next()?,
    };
    let mut s = net::connect(&Endpoint::new(host, addr, proxy.cloned()), Duration::from_secs(3)).ok()?;
    let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
    write!(s, "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {user_agent}\r\nConnection: close\r\n\r\n").ok()?;
    parse_http_head(&read_http_head(&mut s, Instant::now() + HTTP_HEAD_DEADLINE))
}

/// The whole of `http_headers_via`'s read: a server trickling bytes can't stretch it further.
const HTTP_HEAD_DEADLINE: Duration = Duration::from_secs(6);

/// Reads up to 8 KiB, until the end of the headers, a close, or `deadline`.
fn read_http_head(s: &mut TcpStream, deadline: Instant) -> Vec<u8> {
    let mut buf = vec![0u8; 8192];
    let mut n = 0;
    while n < buf.len() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let _ = s.set_read_timeout(Some(left.min(Duration::from_secs(3))));
        match s.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => {
                n += k;
                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
        }
    }
    buf.truncate(n);
    buf
}

/// Header lines of an HTTP response head (names lowercased); anything after the blank line is body.
fn parse_http_head(raw: &[u8]) -> Option<Vec<(String, String)>> {
    let text = String::from_utf8_lossy(raw);
    if !text.starts_with("HTTP/") {
        return None;
    }
    let head = match text.find("\r\n\r\n") {
        Some(i) => &text[..i],
        None => text.split("\n\n").next().unwrap_or(""),
    };
    Some(head.lines().skip(1).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned())).collect())
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

/// The CDN or edge platform that answered, if its response headers say so. Filtering by published
/// IP ranges or ASNs misses edges on a customer's own addresses (BYOIP) or a reseller's network;
/// these headers are added by the edge itself, so they catch most of those.
pub fn edge_of(headers: &[(String, String)]) -> Option<&'static str> {
    let has = |n: &str| header(headers, n).is_some();
    let val = |n: &str| header(headers, n).map(str::to_ascii_lowercase).unwrap_or_default();
    let server = val("server");
    let via = val("via");
    let served_by = val("x-served-by");
    let x_cdn = val("x-cdn");
    let edge = if has("cf-ray") || server == "cloudflare" {
        "cloudflare"
    } else if has("x-amz-cf-id") || has("x-amz-cf-pop") || via.contains("cloudfront") {
        "cloudfront"
    } else if has("x-fastly-request-id") || served_by.starts_with("cache-") || x_cdn.contains("fastly") {
        "fastly"
    } else if server.starts_with("akamaighost") || server.starts_with("akamainetstorage") || has("akamai-grn") || headers.iter().any(|(k, _)| k.starts_with("x-akamai-")) {
        "akamai"
    } else if has("x-azure-ref") {
        "azure-front-door"
    } else if has("x-iinfo") || x_cdn.contains("imperva") || x_cdn.contains("incapsula") {
        "imperva"
    } else if has("x-sucuri-id") || server.starts_with("sucuri") {
        "sucuri"
    } else if server.starts_with("bunnycdn") || has("cdn-pullzone") {
        "bunny"
    } else if server.starts_with("ddos-guard") {
        "ddos-guard"
    } else if server.starts_with("qrator") {
        "qrator"
    } else if server.starts_with("arvancloud") {
        "arvancloud"
    } else if has("x-vercel-id") || server == "vercel" {
        "vercel"
    } else if has("x-nf-request-id") || server == "netlify" {
        "netlify"
    } else {
        return None;
    };
    Some(edge)
}

/// Hostnames only (or IP literals) — what users type and what's safe to put in SNI.
pub fn valid_host(host: &str) -> bool {
    // ':' and brackets only in an IPv6 literal: "a.test:8443" is a name with a port, never SNI
    // (PQD-0275).
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host.contains([':', '[', ']']) && bare.parse::<std::net::Ipv6Addr>().is_err() {
        return false;
    }
    let is_v6 = host.contains(':');
    !host.is_empty()
        && host.len() <= 253
        && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':' || c == '[' || c == ']')
        && !host.starts_with('-')
        && !host.starts_with('.')
        // Every label 1 to 63 bytes: "a..b" isn't a name (it went to DNS before).
        && (is_v6 || host.split('.').all(|l| !l.is_empty() && l.len() <= 63))
}

/// What a user typed, as the name to look up and put in SNI: `valid_host` after converting an
/// internationalized name to its ASCII form (`idn::to_ascii`: "münchen.de" -> "xn--mnchen-3ya.de").
pub fn host_input(host: &str) -> Result<idn::Name, String> {
    let name = idn::to_ascii(host)?;
    if !valid_host(&name.ascii) {
        return Err(format!("{:?} isn't a hostname.", host.trim()));
    }
    Ok(name)
}

/// Who the check says it is in the one plaintext request it makes (the `Server` header fetch).
pub const DEFAULT_USER_AGENT: &str = concat!("pqdoctor/", env!("CARGO_PKG_VERSION"), " (post-quantum TLS check; handshake-only; +https://pqdoctor.com/scanner/)");

#[derive(Debug, Clone)]
pub struct Options {
    /// Fetch `Server:` over plain HTTP on port 80 to tailor the fixes to the stack.
    pub http_header: bool,
    pub user_agent: String,
    /// Also read the certificate chain and test ML-DSA (two more connections, up to five with the
    /// classical control and its re-asks; a real X25519 or P-256 exchange).
    pub auth: bool,
    /// Upgrade with STARTTLS first (mail servers). Auto = by port.
    pub starttls: StarttlsMode,
    /// Check every address the name resolves to (up to `MAX_ADDRESSES`), not just the first.
    pub all_addresses: bool,
    // ── 0.2.0: every new probe is off by default, so the library (Flarebox, pqdoctor-web) does
    // exactly what 0.1.0 did unless a caller turns one on.
    /// Every TCP connection through this proxy (HTTP CONNECT, SOCKS5, socks5h).
    pub proxy: Option<Proxy>,
    /// Survey every post-quantum group (5 more connections).
    pub groups: bool,
    /// Validate the certificate chain from the certificate probe (no extra connection; needs
    /// `auth` and the "trust" feature).
    pub trust: bool,
    /// One more certificate probe offering only SLH-DSA (IANA-registered schemes).
    pub slhdsa: bool,
    /// TLS versions, TLS 1.2 cipher suites, weak features (about 60 connections, paced).
    pub audit: bool,
    /// Split, fragmented and resized ClientHellos (9 connections).
    pub middlebox: bool,
    /// Search for the hello size at which the path stops answering (about 10–16 connections).
    pub size_limit: bool,
    /// Trace the failing hello hop by hop with a limited TTL (Linux; up to ~60 connections).
    pub locate: bool,
    /// `--adaptive`: start the size search from an earlier limit (largest answered, smallest not);
    /// a limit that no longer holds gets the full search.
    pub size_seed: Option<(usize, usize)>,
    /// Time a HelloRetryRequest against a hello with the share up front (6 connections; only on a
    /// post-quantum server).
    pub hrr_cost: bool,
    /// Two complete handshakes: a full one for a session ticket, then a resumed one; is the
    /// resumed session still post-quantum? (Needs the proxy feature's TLS stack.)
    pub resumption: bool,
    /// `--ticket-lineage N`: N resumptions in a chain, each from the newest ticket (implies
    /// `resumption`; 0: off).
    pub ticket_lineage: usize,
    /// A full handshake offering only ML-DSA: CertificateVerify and the chain verified (proxy
    /// feature's TLS stack).
    pub prove_auth: bool,
    /// Trust anchors as DER (`--anchor FILE`), for the chain check and `prove_auth`; empty:
    /// Mozilla's roots.
    pub anchors: Vec<Vec<u8>>,
    pub anchor_label: Option<String>,
    /// The QUIC check on the same port (UDP; not through a proxy).
    pub quic: bool,
    /// DTLS 1.3 / 1.2 on the same port (UDP; not through a proxy).
    pub dtls: bool,
    /// For a non-PQ server, work out why one level down — config, library, provider — from the
    /// Server header and a classical-group profile (6 more connections, only when it isn't PQ).
    pub fingerprint: bool,
    /// After a non-PQ answer, check the same address up to this many more times (key exchange
    /// only, 1 s apart, stopping at the first post-quantum one). Any post-quantum answer makes the
    /// verdict `mixed`: a pool mid-rollout, not a server that regressed. 0 = off (the default).
    pub reprobe: u8,
    /// Only this family's addresses of a name (`--family`; default both).
    pub family: Family,
    /// Whether this machine has an IPv6 route (`has_ipv6_route`), when the caller tested it.
    /// `Some(false)`: IPv6 addresses that need one are listed as not checked, never contacted.
    pub ipv6_route: Option<bool>,
    /// One complete TLS 1.3 handshake with rustls + aws-lc-rs to confirm the probes (confirm.rs;
    /// feature "proxy"). One more connection, made only to a server that answered TLS 1.3.
    pub confirm: bool,
    /// Send the probes after the classical baseline in a random order (`probe_order`). Off by
    /// default: the rate-limit recovery is tuned for the fixed order, and a limiter that closes for
    /// a stretch of connections can then swallow the PQ-only probe ("no reliable reply").
    pub shuffle: bool,
    /// Send one more hello, the normal profile (`normal_profile_hello`), to a server that
    /// answered TLS, and record it in `Report::normal_profile`. One more connection.
    pub normal_profile: bool,
    /// On a server that picked X25519MLKEM768 in a probe: the normal profile (sent even without
    /// `normal_profile`) and the same hello with X25519 first, read as `Report::group_order`.
    /// Up to two more connections.
    pub group_order: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            http_header: true,
            user_agent: DEFAULT_USER_AGENT.into(),
            auth: true,
            starttls: StarttlsMode::Auto,
            all_addresses: true,
            proxy: None,
            groups: false,
            trust: false,
            slhdsa: false,
            audit: false,
            middlebox: false,
            size_limit: false,
            locate: false,
            size_seed: None,
            hrr_cost: false,
            resumption: false,
            ticket_lineage: 0,
            prove_auth: false,
            anchors: vec![],
            anchor_label: None,
            quic: false,
            dtls: false,
            fingerprint: false,
            reprobe: 0,
            family: Family::Both,
            ipv6_route: None,
            confirm: false,
            shuffle: false,
            normal_profile: false,
            group_order: false,
        }
    }
}

impl Options {
    /// Only the key exchange (the per-address extras are left to the first address).
    fn light(&self) -> Options {
        Options { http_header: false, auth: false, trust: false, slhdsa: false, groups: false, audit: false, middlebox: false, size_limit: false, locate: false, hrr_cost: false, resumption: false, ticket_lineage: 0, prove_auth: false, quic: false, dtls: false, fingerprint: false, reprobe: 0, confirm: false, ..self.clone() }
    }
}

/// A name with more addresses than this has the rest left out (and says so).
pub const MAX_ADDRESSES: usize = 6;

pub fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

pub fn check(host: &str, port: u16) -> Result<Report, String> {
    check_with(host, port, &Options::default())
}

pub fn check_with(host: &str, port: u16, opts: &Options) -> Result<Report, String> {
    let name = host_input(host)?;
    let mut r = check_ascii(&name.ascii, port, opts)?;
    r.idn = name.unicode.map(|unicode| Idn { unicode, mixed_scripts: name.mixed_scripts });
    Ok(r)
}

fn check_ascii(host: &str, port: u16, opts: &Options) -> Result<Report, String> {
    let host = host.to_string();
    // A proxy that resolves names (http, socks5h): nothing is looked up here, and the proxy picks
    // the address.
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if opts.proxy.as_ref().is_some_and(|p| p.remote_dns()) && bare.parse::<std::net::IpAddr>().is_err() {
        let mut r = check_addr(&host, port, SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), port), opts)?;
        r.ip = None;
        return Ok(r);
    }
    let addrs = resolve_retry(&host, port)?;
    check_addrs(&host, port, addrs, opts)
}

/// `check_with` on addresses already looked up: a scan that checked them against `--skip-ranges`
/// probes exactly those, not a second lookup's answer (PQD-0418).
pub fn check_addrs(host: &str, port: u16, addrs: Vec<SocketAddr>, opts: &Options) -> Result<Report, String> {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if !valid_host(&host) {
        return Err(format!("{host:?} isn't a hostname"));
    }
    if addrs.is_empty() {
        return Err(format!("Couldn't resolve {host}"));
    }
    let addrs = filter_family(&host, addrs, opts.family)?;
    let total = addrs.len();
    let (addrs, skipped) = split_unroutable(addrs, opts.ipv6_route);
    if addrs.is_empty() {
        return Err(format!("Not checked: {host} has only IPv6 addresses ({}) and this machine has no IPv6 route", skipped.iter().map(|a| a.ip().to_string()).collect::<Vec<_>>().join(", ")));
    }
    if !opts.all_addresses || (addrs.len() == 1 && skipped.is_empty()) {
        return check_addr(&host, port, addrs[0], opts);
    }
    let not_checked = skipped.iter().map(|a| AddressResult::not_checked(*a));
    // IPv4 first: it's what most origins and middleboxes are reached on, so it gives the headline —
    // unless it can't be reached, then the first address that can.
    let (found, unreachable, first_ok) = first_answering(&addrs, |a| check_addr(&host, port, a, opts));
    let Some((at, mut report)) = found else {
        // Nothing answered: report the first address that gave a report, list them all.
        let mut r = check_addr(&host, port, first_ok.unwrap_or(addrs[0]), &opts.light())?;
        merge_addresses(&mut r, unreachable.into_iter().chain(not_checked).collect(), total);
        return Ok(r);
    };
    // The rest without the extras (no HTTP header, no certificate probe): just the key exchange.
    let light = opts.light();
    let mut results = vec![AddressResult::of(&report)];
    results.extend(unreachable);
    for a in addrs.iter().skip(at + 1).take(MAX_ADDRESSES.saturating_sub(at + 1)) {
        std::thread::sleep(PROBE_GAP);
        match check_addr(&host, port, *a, &light) {
            Ok(r) => results.push(AddressResult::of(&r)),
            Err(e) => results.push(AddressResult::failed(*a, e)),
        }
    }
    results.extend(not_checked.take(MAX_ADDRESSES.saturating_sub(results.len())));
    merge_addresses(&mut report, results, total);
    Ok(report)
}

/// (addresses to contact, IPv6 addresses left alone): with `ipv6_route == Some(false)`, every
/// IPv6 address that needs a route off this machine is set aside, to be listed as not checked.
pub fn split_unroutable(addrs: Vec<SocketAddr>, ipv6_route: Option<bool>) -> (Vec<SocketAddr>, Vec<SocketAddr>) {
    if ipv6_route != Some(false) {
        return (addrs, vec![]);
    }
    addrs.into_iter().partition(|a| !needs_ipv6_route(a.ip()))
}

/// Checks addresses in order until one answers (anything but "couldn't connect"). An address whose
/// check errors is listed as unreachable and the next is tried: one bad address mustn't end the
/// whole check. Returns (index and report of the one that answered, the ones before it, the first
/// address that gave a report at all).
fn first_answering(addrs: &[SocketAddr], mut check: impl FnMut(SocketAddr) -> Result<Report, String>) -> (Option<(usize, Report)>, Vec<AddressResult>, Option<SocketAddr>) {
    let mut unreachable = Vec::new();
    let mut first_ok = None;
    for (i, a) in addrs.iter().take(MAX_ADDRESSES).enumerate() {
        match check(*a) {
            Ok(r) if r.cause_code != Cause::ConnectFailed => return (Some((i, r)), unreachable, first_ok.or(Some(*a))),
            Ok(r) => {
                first_ok = first_ok.or(Some(*a));
                unreachable.push(AddressResult::of(&r));
            }
            Err(e) => unreachable.push(AddressResult::failed(*a, e)),
        }
    }
    (None, unreachable, first_ok)
}

/// Whether a failed lookup is worth another try: a timeout or a resolver's "try again"
/// (EAI_AGAIN, WSATRY_AGAIN), not an authoritative "no such name".
pub fn dns_transient(err: &str) -> bool {
    let e = err.to_lowercase();
    ["temporar", "try again", "timed out", "timeout", "11002"].iter().any(|k| e.contains(k))
}

/// `resolve_all`, retried: under a scan's load a home router's resolver fails names that resolve a
/// moment later. A transient failure is tried twice more (0.5 s, then 1.5 s later); any other
/// failure once more after 0.5 s, so a dead name costs half a second, not two.
pub fn resolve_retry(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let mut last = resolve_all(host, port);
    for wait in [500u64, 1500] {
        match &last {
            Ok(_) => break,
            Err(e) if wait > 500 && !dns_transient(e) => break,
            Err(_) => {}
        }
        std::thread::sleep(std::time::Duration::from_millis(wait));
        last = resolve_all(host, port);
    }
    last
}

/// Every address of `host` (an IP literal, bracketed or not, is itself), IPv4 first, no repeats.
pub fn resolve_all(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let mut addrs: Vec<SocketAddr> = match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => (bare, port).to_socket_addrs().map_err(|e| format!("Couldn't resolve {host}: {e}"))?.collect(),
    };
    let mut seen = std::collections::HashSet::new();
    addrs.retain(|a| seen.insert(a.ip()));
    addrs.sort_by_key(|a| a.is_ipv6());
    if addrs.is_empty() {
        return Err(format!("{host} has no addresses"));
    }
    Ok(addrs)
}

/// Folds the per-address results into the report: a warning when they disagree, and a
/// post-quantum verdict only if every reachable address is.
pub fn merge_addresses(report: &mut Report, results: Vec<AddressResult>, total: usize) {
    let primary = results[0].clone();
    let reachable: Vec<&AddressResult> = results.iter().filter(|r| !r.unreachable).collect();
    let disagree: Vec<&AddressResult> = reachable.iter().copied().filter(|r| !r.agrees(&primary)).collect();
    if !disagree.is_empty() {
        let list = disagree.iter().map(|r| format!("{} ({})", r.ip, r.cause_code.code())).collect::<Vec<_>>().join(", ");
        report.warnings.push(format!(
            "Not every address answers the same way: {} gives {}, but {list} differ. Clients may use any of them (browsers often prefer IPv6), so fix every server behind the name.",
            primary.ip,
            primary.cause_code.code()
        ));
        if is_pq_verdict(report.verdict) && disagree.iter().any(|r| !is_pq_verdict(r.verdict)) {
            report.verdict = Verdict::PqWithWarning;
            report.headline = format!("Post-quantum on {}, but not on every address", primary.ip);
        }
    }
    let unreachable: Vec<&str> = results.iter().filter(|r| r.unreachable && !r.not_checked).map(|r| r.ip.as_str()).collect();
    if !unreachable.is_empty() {
        report.warnings.push(format!("Couldn't reach {} from here (no route, e.g. no IPv6 on this network) — not checked.", unreachable.join(", ")));
    }
    let skipped: Vec<&str> = results.iter().filter(|r| r.not_checked).map(|r| r.ip.as_str()).collect();
    if !skipped.is_empty() {
        report.warnings.push(format!("Not checked: {} — this machine has no IPv6 route, so the result above covers the other addresses only.", skipped.join(", ")));
    }
    if total > MAX_ADDRESSES {
        report.warnings.push(format!("{} has {total} addresses; the first {MAX_ADDRESSES} were checked.", report.host));
    }
    report.consistency = consistency::assess(&results);
    report.addresses = results;
}

/// A post-quantum TCP answer next to a QUIC endpoint that answers but isn't post-quantum: browsers
/// use HTTP/3 once it's advertised, so most of their traffic is classical, and the green TCP verdict
/// alone hid it (scenario PQD-0982). Like a non-PQ sibling address: PqWithWarning, with a warning.
/// No QUIC on the port (no reply, not checked) changes nothing.
/// TCP against QUIC, side by side (`--quic`): the group each negotiated, whether each prefers
/// post-quantum, and the time to the server's answer.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Transports {
    pub tcp_group: Option<String>,
    pub quic_group: Option<String>,
    pub tcp_pq: bool,
    pub quic_pq: bool,
    pub tcp_prefers_pq: bool,
    pub quic_prefers_pq: bool,
    /// same | tcp-only | quic-only | neither | quic-no-answer
    pub agreement: String,
    /// The first probe's ClientHello → reply time on each (ms).
    pub tcp_ms: Option<u64>,
    pub quic_ms: Option<u64>,
    pub note: String,
}

/// The comparison, when the QUIC check ran (None when it was skipped).
pub fn compare_transports(r: &Report) -> Option<Transports> {
    let q = r.quic.as_ref().filter(|q| q.cause_code != "quic-skipped")?;
    let tcp_pq = is_pq_verdict(r.verdict);
    let quic_answered = !matches!(q.cause_code.as_str(), "quic-no-reply" | "quic-version");
    let quic_pq = is_pq_verdict(q.verdict);
    let agreement = match (quic_answered, tcp_pq, quic_pq) {
        (false, ..) => "quic-no-answer",
        (true, true, true) => "same",
        (true, true, false) => "tcp-only",
        (true, false, true) => "quic-only",
        (true, false, false) => "neither",
    };
    let note = match agreement {
        "same" => "post-quantum on both TCP and QUIC".to_string(),
        "tcp-only" => "post-quantum over TCP only: browsers that switch to HTTP/3 get the QUIC endpoint's key exchange".to_string(),
        "quic-only" => "post-quantum over QUIC only: a client on TCP (a first visit before HTTP/3 is known, UDP blocked, most non-browser clients) gets classical".to_string(),
        "neither" => "classical on both TCP and QUIC".to_string(),
        _ => format!("QUIC didn't answer on UDP {} ({}), so only TCP was compared", q.port, q.headline),
    };
    Some(Transports {
        tcp_group: r.group.clone(),
        quic_group: q.group.clone(),
        tcp_pq,
        quic_pq,
        tcp_prefers_pq: r.prefers_pq,
        quic_prefers_pq: q.prefers_pq,
        agreement: agreement.into(),
        tcp_ms: r.probes.first().map(|p| p.ms),
        quic_ms: q.probes.first().map(|p| p.ms),
        note,
    })
}

pub fn merge_quic(report: &mut Report) {
    report.transports = compare_transports(report);
    if report.transports.as_ref().is_some_and(|t| t.agreement == "quic-only") {
        report.warnings.push("HTTP/3 (QUIC) is post-quantum but TCP isn't: clients on TCP (a first visit before HTTP/3 is known, UDP blocked, most non-browser clients) get classical. Give the TCP endpoint X25519MLKEM768 too.".into());
    }
    let Some(q) = &report.quic else { return };
    if is_pq_verdict(report.verdict) && matches!(q.verdict, Verdict::NotPq | Verdict::Broken) {
        report.warnings.push(format!(
            "HTTP/3 (QUIC) on UDP {} isn't post-quantum: {}. Browsers switch to HTTP/3 when the site advertises it, so their traffic uses that key exchange, not this one. Give the QUIC endpoint X25519MLKEM768 too, or stop advertising h3.",
            q.port, q.headline
        ));
        report.verdict = Verdict::PqWithWarning;
        report.headline = format!("{}, but not over HTTP/3 (QUIC)", report.headline);
    }
}

/// PQD-0264: a post-quantum answer from a CDN or edge platform is the edge's TLS. Right for
/// browsers, but the edge's own connection to the origin is another hop this check can't see.
pub fn note_edge(report: &mut Report) {
    if let (true, Some(e)) = (is_pq_verdict(report.verdict), report.fingerprint.edge.as_deref()) {
        report.warnings.push(format!("Answered by {e}'s edge (from the HTTP headers): browsers get this key exchange, but the edge's connection to your origin is a separate hop this check doesn't see. `pqdoctor exposure` and a check of the origin's own address cover it."));
    }
}

/// The most re-checks `Options::reprobe` makes, and the pause before each.
pub const MAX_REPROBES: u8 = 5;
const REPROBE_GAP: Duration = Duration::from_millis(1000);

/// `check_with` on an address already resolved (so a scan probes the address it filtered on),
/// re-checked after a non-PQ answer when `opts.reprobe` asks for it.
pub fn check_addr(host: &str, port: u16, addr: SocketAddr, opts: &Options) -> Result<Report, String> {
    let mut report = check_addr_once(host, port, addr, opts)?;
    if opts.reprobe == 0 || report.verdict != Verdict::NotPq {
        return Ok(report);
    }
    let light = opts.light();
    for _ in 0..opts.reprobe.min(MAX_REPROBES) {
        std::thread::sleep(REPROBE_GAP);
        let Ok(again) = check_addr_once(host, port, addr, &light) else { continue };
        let pq = is_pq_verdict(again.verdict);
        report.reprobes.push(AddressResult::of(&again));
        if pq {
            break;
        }
    }
    mark_mixed(&mut report);
    report.evidence = evidence::assess(&report, report.evidence.reliability.rate_limited);
    Ok(report)
}

/// A non-PQ report whose re-checks include a post-quantum answer becomes `mixed`.
pub fn mark_mixed(report: &mut Report) {
    let Some(pq) = report.reprobes.iter().find(|r| is_pq_verdict(r.verdict)) else { return };
    let total = report.reprobes.len() + 1;
    let pq_count = report.reprobes.iter().filter(|r| is_pq_verdict(r.verdict)).count();
    let group = pq.group.clone().unwrap_or_else(|| "a post-quantum group".into());
    report.verdict = Verdict::Mixed;
    report.headline = "Mixed: post-quantum on some connections, not on others".into();
    report.warnings.insert(
        0,
        format!(
            "Checked {total} times from here: {pq_count} of {total} negotiated {group}, the rest didn't. The servers behind this address don't all agree, which is typical of a provider rolling ML-KEM out to some of its servers at a time. It's not a regression; it's post-quantum once every server is."
        ),
    );
}

/// Implicit-TLS ports of services that aren't HTTP: SMTPS, LDAPS, DNS over TLS, FTPS (data and
/// control), telnets, IMAPS, IRCS, POP3S, LDAPS (global catalog), SIPS, XMPP (legacy SSL), AMQPS,
/// IRC over TLS, MQTT over TLS.
pub const IMPLICIT_TLS_PORTS: [u16; 15] = [465, 636, 853, 989, 990, 992, 993, 994, 995, 3269, 5061, 5223, 5671, 6697, 8883];

/// Hellos to this endpoint offer no HTTP ALPN: after STARTTLS, and on the implicit-TLS ports of
/// services that aren't HTTP. Some of those servers refuse a hello asking only for h2 / http/1.1
/// with no_application_protocol: imap.fastmail.com:993 did, for every probe, and came out "no TLS"
/// while plain OpenSSL got X25519MLKEM768 (found by a course lab, 2026-11-26).
pub fn no_http_alpn(ep: &Endpoint, starttls: Option<Starttls>) -> bool {
    starttls.is_some() || IMPLICIT_TLS_PORTS.contains(&ep.addr.port())
}

/// The ClientHello bytes for a probe to `ep`: `hello`, without HTTP ALPN where `no_http_alpn`.
pub fn hello_bytes_for(ep: &Endpoint, starttls: Option<Starttls>, hello: &Hello) -> Vec<u8> {
    if no_http_alpn(ep, starttls) {
        client_hello(&Hello { no_alpn: true, ..hello.clone() })
    } else {
        client_hello(hello)
    }
}

fn check_addr_once(host: &str, port: u16, addr: SocketAddr, opts: &Options) -> Result<Report, String> {
    let host = host.trim().trim_end_matches('.').to_lowercase();
    if !valid_host(&host) {
        return Err(format!("{host:?} isn't a hostname"));
    }
    let addr = SocketAddr::new(addr.ip(), port);
    let ep = Endpoint::new(&host, addr, opts.proxy.clone());
    let started = Instant::now();
    let is_ip = host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[');
    let sni = (!is_ip).then(|| host.clone());
    let starttls = opts.starttls.resolve(port);

    // A plaintext protocol: upgrade once up front, so "doesn't offer STARTTLS" is a clear answer
    // rather than seven failed probes, and its greeting names the software (Postfix, Dovecot, …).
    let mut greeting = None;
    if let Some(p) = starttls {
        match connect_to(&ep, Some(p)) {
            Ok((s, g)) => {
                drop(s);
                greeting = g;
            }
            Err(e) if e.contains("STARTTLS") => return Err(format!("{host}:{port} — {e}")),
            Err(_) => {} // not reachable: the probes report it the usual way
        }
        std::thread::sleep(PROBE_GAP);
    }

    // One at a time, and a failed probe is retried once: a single dropped packet or a
    // rate limiter must not turn into "breaks on post-quantum".
    let mut probes: Vec<ProbeResult> = Vec::new();
    let plan = probe_hellos(&sni);
    let seed = opts.shuffle.then(|| u64::from_le_bytes(noise(8).try_into().unwrap()));
    let order = seed.map(probe_order).unwrap_or_else(|| (0..plan.len()).collect());
    let mut sent = vec![];
    for (i, (id, hello, send)) in order.iter().map(|k| plan[*k].clone()).enumerate() {
        if i > 0 {
            std::thread::sleep(PROBE_GAP);
        }
        sent.push(id);
        let t = Instant::now();
        let mut reply = probe_at(&ep, starttls, &hello, send);
        let mut unanswered = vec![];
        if reply.silent() && !matches!(reply, Reply::ConnectFailed { .. }) || (id == ProbeId::Tls13Classical && reply.silent()) {
            std::thread::sleep(backoff(0));
            let again = probe_at(&ep, starttls, &hello, send);
            if again.silent() {
                unanswered.push(again);
            } else {
                unanswered.push(std::mem::replace(&mut reply, again));
            }
        }
        probes.push(ProbeResult { id, label: id.label().into(), summary: summarize(&reply), reply, ms: t.elapsed().as_millis() as u64, unanswered });
        // Nothing listening: the remaining probes would only wait out their timeouts.
        if id == ProbeId::Tls13Classical && matches!(probes[0].reply, Reply::ConnectFailed { .. }) {
            break;
        }
    }
    // Back in the plan's order: reports, the JSON and the app list the probes the same way every time.
    probes.sort_by_key(|p| plan.iter().position(|x| x.0 == p.id));
    let reachable = !matches!(probes.first().map(|p| &p.reply), Some(Reply::ConnectFailed { .. }));
    confirm_silent_failures(&ep, starttls, &plan, &mut probes);
    let rate_limited = rate_limit_control(&ep, starttls, &plan, &mut probes);
    confirm_requested_group(&ep, starttls, &sni, &mut probes);
    confirm_without_retry(&ep, starttls, &sni, &mut probes);
    let answered_tls = probes.iter().any(|p| p.reply.is_hello());
    // --group-order is asked only of a server that picked X25519MLKEM768 somewhere: on any other,
    // both hellos get X25519 and that says nothing about order.
    let pq_seen = probes.iter().any(|p| matches!(p.reply, Reply::Hello { hrr: false, group: Some(X25519_MLKEM768), .. }));
    let order_wanted = opts.group_order && pq_seen;
    let normal_profile = ((opts.normal_profile || order_wanted) && answered_tls).then(|| {
        std::thread::sleep(PROBE_GAP);
        normal_profile_at(&ep, starttls, &sni)
    });
    let group_order = normal_profile.as_ref().filter(|_| order_wanted).map(|np| {
        std::thread::sleep(PROBE_GAP);
        let result = extra_probe(&ep, starttls, ProbeId::ClassicalFirst, &classical_first_hello(&sni));
        let order = read_group_order(&np.result.reply, &result.reply);
        GroupOrderReport { order, note: group_order_note(order).into(), result }
    });
    // --hrr-cost, like --group-order, only where a probe got X25519MLKEM768.
    let hrr_cost = (opts.hrr_cost && pq_seen).then(|| {
        std::thread::sleep(PROBE_GAP);
        hrr::measure(&ep, starttls, &sni)
    });

    // STARTTLS: the greeting stands in for the HTTP Server header (port 80 says nothing about mail).
    let headers = if starttls.is_some() {
        greeting.map(|g| vec![("server".to_string(), g.chars().take(160).collect())])
    } else if is_ip || !opts.http_header {
        None
    } else {
        http_headers_via(&host, &opts.user_agent, opts.proxy.as_ref())
    };
    let (server_header, edge) = match headers {
        Some(h) => (header(&h, "server").map(str::to_owned), edge_of(&h).map(str::to_owned)),
        None => (None, None),
    };
    let tls13 = matches!(probes.first().map(|p| &p.reply), Some(Reply::Hello { version: TLS13, .. }));
    let mut chain_der = Vec::new();
    let auth = (opts.auth && tls13).then(|| {
        std::thread::sleep(PROBE_GAP);
        let (a, ders) = auth::check_auth_at(&ep, starttls, &sni);
        chain_der = ders;
        a
    });
    let pq_only = probes.iter().find(|p| p.id == ProbeId::PqOnly).map(|p| p.reply.clone());
    let mut report = if rate_limited { build_report_rate_limited(&host, port, Some(addr.ip().to_string()), probes, server_header, now_ms()) } else { build_report(&host, port, Some(addr.ip().to_string()), probes, server_header, now_ms(), 0) };
    report.probe_order = seed.map(|s| ProbeOrder { seed: format!("{s:016x}"), sent });
    report.normal_profile = normal_profile;
    report.group_order = group_order;
    report.hrr_cost = hrr_cost;
    report.fingerprint.edge = edge;
    note_edge(&mut report);
    report.auth = auth;
    if let Some(a) = report.auth.as_mut() {
        auth::reconcile(a, report.cause_code);
    }
    report.starttls = starttls;
    if is_ip && reachable {
        // PQD-0252: no SNI goes with an IP address, so this is the server's default site.
        report.warnings.push(format!("Checked by IP address, so no server name (SNI) was sent: this is what {host} serves by default. A server that picks its site or TLS settings by name can answer differently for a name; check the name to compare."));
    }
    report.verify = verify_command(&host, port, starttls);
    report.proxy = opts.proxy.as_ref().map(|p| p.display());
    #[cfg(feature = "handshake")]
    if (opts.resumption || opts.ticket_lineage > 0) && report.probes.iter().any(|p| matches!(p.reply, Reply::Hello { version: TLS13, .. })) {
        std::thread::sleep(PROBE_GAP);
        report.resumption = Some(resume::check(&ep, starttls, &sni, opts.ticket_lineage.max(1)));
    }
    #[cfg(feature = "handshake")]
    if opts.prove_auth && report.probes.iter().any(|p| matches!(p.reply, Reply::Hello { version: TLS13, .. })) {
        std::thread::sleep(PROBE_GAP);
        let label = if opts.anchors.is_empty() { "Mozilla's roots".to_string() } else { format!("your anchors ({})", opts.anchor_label.as_deref().unwrap_or("--anchor")) };
        report.auth_proof = Some(authproof::prove(&ep, starttls, &sni, &opts.anchors, &label));
    }
    #[cfg(feature = "handshake")]
    if opts.confirm && report.probes.iter().any(|p| matches!(p.reply, Reply::Hello { version: TLS13, .. })) {
        std::thread::sleep(PROBE_GAP);
        report.confirmation = Some(confirm::confirm(&ep, starttls, &sni));
        report.evidence = evidence::assess(&report, rate_limited);
        let c = report.confirmation.as_ref().unwrap();
        let group = c.group.clone().unwrap_or_else(|| "no group".into());
        match report.evidence.contradiction {
            Some(evidence::Contradiction::PqInConfirmationOnly) => report.warnings.insert(0, format!(
                "Post-quantum capability confirmed: a complete handshake with another TLS library ({}) negotiated {group}, while pqdoctor's probes got a classical group. The two clients' hellos differ (key shares, suites, extensions; see confirmation.differs), or the address leads to servers configured differently. Why isn't known yet: both observations are kept and the verdict is the probes'. Check again.",
                c.stack
            )),
            Some(evidence::Contradiction::PqInProbesOnly) => report.warnings.insert(0, format!(
                "A complete handshake with another TLS library ({}) negotiated {group}, not the post-quantum group pqdoctor's probes got and the server preferred. Typical of a pool where only some servers are upgraded, or of a server that picks by the client's whole hello. Both observations are kept; why they differ isn't known yet.",
                c.stack
            )),
            None => {}
        }
    }
    if starttls.is_some() || IMPLICIT_TLS_PORTS.contains(&port) {
        // A tunnel carries HTTP to Cloudflare; it doesn't stand in for a mail server's TLS, with
        // STARTTLS or on its implicit-TLS port (PQD-0495).
        report.fixes.retain(|f| !f.title.contains("Cloudflare Tunnel"));
    }

    // The opt-in extras, one at a time like the probes.
    if opts.groups && reachable {
        std::thread::sleep(PROBE_GAP);
        let survey = groups::survey(&ep, starttls, &sni, pq_only.as_ref());
        groups::apply(&mut report, &survey);
        report.groups = Some(survey);
    }
    #[cfg(feature = "trust")]
    if opts.trust && reachable {
        // TLS 1.3 servers: the chain the certificate probe decrypted. TLS 1.2-only ones send it in
        // plaintext, so one TLS 1.2 hello reads it.
        if chain_der.is_empty() && !tls13 && report.fingerprint.tls_version.is_some() {
            std::thread::sleep(PROBE_GAP);
            chain_der = audit::tls12_chain(&ep, starttls, &sni);
        }
        if !chain_der.is_empty() {
            let now = std::time::SystemTime::now();
            report.trust = Some(if opts.anchors.is_empty() { trust::check(&chain_der, &host, now) } else { trust::check_with(&chain_der, &host, now, &opts.anchors, opts.anchor_label.as_deref().unwrap_or("--anchor")) });
        }
    }
    if opts.slhdsa && tls13 {
        std::thread::sleep(PROBE_GAP);
        let control_ok = report.auth.as_ref().map(|a| !a.chain.is_empty());
        report.signatures = Some(auth::check_signatures(&ep, starttls, &sni, control_ok));
    }
    if opts.audit && reachable {
        std::thread::sleep(PROBE_GAP);
        report.audit = Some(audit::run(&ep, starttls, &sni));
    }
    if opts.middlebox && reachable {
        std::thread::sleep(PROBE_GAP);
        report.middlebox = Some(middlebox::run(&ep, starttls, &sni));
    }
    // The size limit: searched when asked, or when --middlebox's fixed sizes show a boundary.
    let boundary = report.middlebox.as_ref().and_then(middlebox::size_boundary);
    if reachable && (opts.size_limit || boundary.is_some()) {
        std::thread::sleep(PROBE_GAP);
        let mut s = middlebox::size_limit(&ep, starttls, &sni, boundary.or(opts.size_seed));
        // An earlier limit that didn't hold (both ends not confirmed): the full search.
        if boundary.is_none() && opts.size_seed.is_some() && !s.confirmed {
            std::thread::sleep(PROBE_GAP);
            s = middlebox::size_limit(&ep, starttls, &sni, None);
        }
        report.size_limit = Some(s);
    }
    if reachable && opts.locate {
        std::thread::sleep(PROBE_GAP);
        let trig = locate::trigger(report.middlebox.as_ref(), report.size_limit.as_ref(), &sni, no_http_alpn(&ep, starttls));
        report.locate = Some(locate::run(&ep, starttls, &sni, trig));
    }
    if opts.quic {
        report.quic = Some(if opts.proxy.is_some() { quic::QuicReport::skipped(&host, port, "QUIC is UDP: it can't go through an HTTP or SOCKS5 CONNECT proxy, so it wasn't checked") } else { quic::check_addr(&host, port, addr) });
        merge_quic(&mut report);
    }
    if opts.fingerprint && reachable {
        fingerprint_report(&mut report, &ep, starttls, &sni);
    }
    if opts.dtls {
        report.dtls = Some(if opts.proxy.is_some() { dtls::DtlsReport::skipped("DTLS is UDP: it can't go through an HTTP or SOCKS5 CONNECT proxy, so it wasn't checked") } else { dtls::check_addr(&sni, addr) });
    }
    let _ = &chain_der;
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    Ok(report)
}

/// The classical-group profile: each of `fingerprint::PROFILE_GROUPS` offered alone, TLS 1.3 only,
/// with no key share (a supported group comes back as a HelloRetryRequest naming it).
pub fn group_profile(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>) -> fingerprint::GroupProfile {
    let mut replies = Vec::new();
    for (i, g) in fingerprint::PROFILE_GROUPS.into_iter().enumerate() {
        if i > 0 {
            std::thread::sleep(PROBE_GAP);
        }
        let h = Hello { versions: vec![TLS13], ..hello(sni, &[g], &[]) };
        let mut r = probe_at(ep, starttls, &h, Send::Whole);
        if r.silent() && !matches!(r, Reply::ConnectFailed { .. }) {
            std::thread::sleep(RETRY_GAP);
            let again = probe_at(ep, starttls, &h, Send::Whole);
            if !again.silent() {
                r = again;
            }
        }
        replies.push((g, r));
    }
    fingerprint::GroupProfile::from_replies(&replies)
}

/// Causes the fingerprint explains (everything that isn't PQ, reachable and TLS).
fn fingerprintable(c: Cause) -> bool {
    matches!(c, Cause::NoMlkem | Cause::PinnedNist | Cause::KyberDraftOnly | Cause::Tls12Only | Cause::LargeHelloDropped | Cause::PqGroupRejected)
}

/// Fills `report.remedy` for a non-PQ server and puts the fix that matches the class first.
pub fn fingerprint_report(report: &mut Report, ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>) {
    if !fingerprintable(report.cause_code) {
        return;
    }
    let profile = matches!(report.cause_code, Cause::NoMlkem | Cause::PinnedNist).then(|| {
        std::thread::sleep(PROBE_GAP);
        group_profile(ep, starttls, sni)
    });
    let remedy = fingerprint::infer(report.cause_code.code(), report.fingerprint.server_header.as_deref(), report.fingerprint.stack.as_deref(), profile.as_ref());
    apply_remedy(report, remedy);
}

/// Sets the remedy and reorders the fixes to match it: a provider's own fix first; for a library
/// that can't do ML-KEM, the tunnel (or sidecar) before the upgrade.
pub fn apply_remedy(report: &mut Report, remedy: fingerprint::Remedy) {
    use fingerprint::Class;
    match remedy.class {
        Class::Provider => {
            if let Some(p) = &remedy.provider {
                report.fixes.retain(|f| !f.title.starts_with("Upgrade the TLS library"));
                report.fixes.insert(0, Fix { title: format!("{}: {}", p.name, if p.supports_pq == Some(true) { "turn on its post-quantum setting" } else { "ask the provider" }), detail: p.fix.clone(), snippet: p.snippet.clone() });
            }
        }
        Class::Library => {
            if let Some(i) = report.fixes.iter().position(|f| f.title.contains("Cloudflare Tunnel")) {
                let t = report.fixes.remove(i);
                report.fixes.insert(0, Fix { title: "The library can't do ML-KEM: put Cloudflare Tunnel (or a PQ proxy) in front now".into(), ..t });
            }
        }
        Class::Config => {
            if let Some(f) = report.fixes.first_mut() {
                f.detail = format!("{} The TLS library already has ML-KEM, so this is only a config change.", f.detail);
            }
        }
        Class::Unknown => {}
    }
    report.remedy = Some(remedy);
    report.route = route_for(report, None);
}

/// Probe results (+ the `Server` header, if fetched) → the full report. No I/O and no clock, so it
/// also runs in WebAssembly, where the probes come from a Worker's sockets.
/// A silent failure (reset, timeout) of a probe that decides a "broken" verdict or a warning gets two
/// more tries before it counts, when the first probe was answered. A server that drops a quarter
/// of connections at random failed the PQ probe and its retry together often enough to be called
/// "broken" (benchmark 2026-11-22, `flaky`). An alert is the server's answer and isn't retried.
fn confirm_silent_failures(ep: &Endpoint, starttls: Option<Starttls>, plan: &[(ProbeId, Hello, Send)], probes: &mut [ProbeResult]) {
    if !probes.first().is_some_and(|p| p.reply.is_hello()) {
        return;
    }
    for p in probes.iter_mut().filter(|p| matches!(p.id, ProbeId::PqOnly | ProbeId::PqSplit | ProbeId::BigClassicalSplit) && p.reply.silent() && !matches!(p.reply, Reply::ConnectFailed { .. })) {
        let Some((_, h, send)) = plan.iter().find(|(id, ..)| *id == p.id) else { continue };
        for attempt in 1..3 {
            std::thread::sleep(backoff(attempt));
            let again = probe_at(ep, starttls, h, *send);
            if again.silent() {
                p.unanswered.push(again);
            } else {
                p.summary = summarize(&again);
                p.unanswered.push(std::mem::replace(&mut p.reply, again));
                break;
            }
        }
    }
}

/// PQD-0106: when PqOnly didn't get a PQ group but the preference probe was asked to retry with
/// another PQ group, one more hello offers that group alone, with a key share. Without it a
/// request alone made `pq-other-group` (counted as post-quantum).
fn confirm_requested_group(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>, probes: &mut Vec<ProbeResult>) {
    let get = |id: ProbeId| probes.iter().find(|p| p.id == id).map(|p| p.reply.clone());
    if get(ProbeId::PqOnly).and_then(|r| r.group()).is_some_and(is_pq) {
        return;
    }
    let Some(Reply::Hello { hrr: true, group: Some(g), .. }) = get(ProbeId::PqPreference) else { return };
    if !is_pq(g) || g == X25519_MLKEM768 {
        return;
    }
    std::thread::sleep(PROBE_GAP);
    let t = Instant::now();
    let mut reply = probe_at(ep, starttls, &hello(sni, &[g], &[g]), Send::Whole);
    let mut unanswered = vec![];
    if reply.silent() && !matches!(reply, Reply::ConnectFailed { .. }) {
        std::thread::sleep(RETRY_GAP);
        unanswered.push(std::mem::replace(&mut reply, probe_at(ep, starttls, &hello(sni, &[g], &[g]), Send::Whole)));
    }
    let id = ProbeId::PqOtherConfirm;
    probes.push(ProbeResult { id, label: id.label().into(), summary: summarize(&reply), reply, ms: t.elapsed().as_millis() as u64, unanswered });
}

/// Whether `confirm_without_retry` sends its hello: the PQ-only hello was refused with an alert,
/// while the classical hello got TLS 1.3 with a group the PQ hello lists too and the same-size
/// classical control was answered (so it isn't the size).
pub fn needs_both_shares(probes: &[ProbeResult]) -> bool {
    let get = |id: ProbeId| probes.iter().find(|p| p.id == id).map(|p| &p.reply);
    matches!(get(ProbeId::PqOnly), Some(Reply::Alert { .. }))
        && matches!(get(ProbeId::Tls13Classical), Some(Reply::Hello { hrr: false, version: TLS13, group: Some(g), .. }) if PQ_HELLO_GROUPS.contains(g) && !is_pq(*g))
        && get(ProbeId::BigClassicalSplit).is_some_and(|r| r.is_hello())
        && get(ProbeId::PqAndClassicalShares).is_none()
}

/// PQD-1072: a TLS 1.3 server without ML-KEM must answer a hello whose only share it can't use
/// with a HelloRetryRequest for a group it lists; one that alerts instead looked "broken" by the
/// X25519MLKEM768 codepoint. One more hello, with X25519 and X25519MLKEM768 shares, tells the two
/// apart. Only sent in that case (`needs_both_shares`), so other checks make no extra connection.
fn confirm_without_retry(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>, probes: &mut Vec<ProbeResult>) {
    if !needs_both_shares(probes) {
        return;
    }
    let h = both_shares_hello(sni);
    std::thread::sleep(PROBE_GAP);
    let t = Instant::now();
    let mut reply = probe_at(ep, starttls, &h, Send::Whole);
    let mut unanswered = vec![];
    if reply.silent() && !matches!(reply, Reply::ConnectFailed { .. }) {
        std::thread::sleep(RETRY_GAP);
        unanswered.push(std::mem::replace(&mut reply, probe_at(ep, starttls, &h, Send::Whole)));
    }
    let id = ProbeId::PqAndClassicalShares;
    probes.push(ProbeResult { id, label: id.label().into(), summary: summarize(&reply), reply, ms: t.elapsed().as_millis() as u64, unanswered });
}

/// Audit 2026-11-22, #9: a later probe got no answer although the first one did. Repeat the first
/// probe: if it's unanswered now too, the server (or a WAF) is rate-limiting, not refusing that
/// probe's hello. Then the silent probes get one more, slower try. Returns whether it was rate
/// limiting (silent probes that stay silent are then left out of the diagnosis).
fn rate_limit_control(ep: &Endpoint, starttls: Option<Starttls>, plan: &[(ProbeId, Hello, Send)], probes: &mut [ProbeResult]) -> bool {
    let first_ok = probes.first().is_some_and(|p| p.reply.is_hello());
    if !first_ok || !probes.iter().skip(1).any(|p| p.reply.silent()) {
        return false;
    }
    std::thread::sleep(RETRY_GAP);
    let (_, h0, s0) = &plan[0];
    if !probe_at(ep, starttls, h0, *s0).silent() {
        return false; // the server still answers: the silent probe's hello is what it didn't take
    }
    std::thread::sleep(RATE_LIMIT_PAUSE);
    for p in probes.iter_mut().skip(1).filter(|p| p.reply.silent()) {
        if let Some((_, h, send)) = plan.iter().find(|(id, ..)| *id == p.id) {
            let again = probe_at(ep, starttls, h, *send);
            if again.silent() {
                p.unanswered.push(again);
            } else {
                p.summary = summarize(&again);
                p.unanswered.push(std::mem::replace(&mut p.reply, again));
            }
            std::thread::sleep(RETRY_GAP);
        }
    }
    true
}

const RATE_LIMIT_PAUSE: Duration = Duration::from_secs(3);

/// `build_report` when `rate_limit_control` found rate limiting: probes that stayed silent say
/// nothing about the hello they sent, so the diagnosis leaves them out (they stay in the list). If
/// the post-quantum probe itself is one of them, there's no verdict to give.
pub fn build_report_rate_limited(host: &str, port: u16, ip: Option<String>, probes: Vec<ProbeResult>, server_header: Option<String>, checked_at: u64) -> Report {
    let silent: Vec<ProbeId> = probes.iter().skip(1).filter(|p| p.reply.silent()).map(|p| p.id).collect();
    let kept: Vec<ProbeResult> = probes.iter().filter(|p| !silent.contains(&p.id)).cloned().collect();
    let mut r = build_report(host, port, ip, kept, server_header, checked_at, 0);
    r.probes = probes;
    if silent.is_empty() {
        r.evidence = evidence::assess(&r, true);
        return r;
    }
    if silent.contains(&ProbeId::PqOnly) {
        r.verdict = Verdict::Unreachable;
        r.cause_code = Cause::NoReply;
        r.headline = format!("No reliable reply from {host}:{port}");
        r.cause = "The first hello was answered, then the server stopped answering any hello, even one that had just worked: it (or a firewall in front) is rate-limiting repeated connections. Re-check in a minute.".into();
        r.fixes.clear();
        r.group = None;
    } else {
        let names: Vec<&str> = silent.iter().map(|id| id.label()).collect();
        r.warnings.push(format!("Rate limiting: after a few connections the server stopped answering, even a hello that had just worked, so these probes say nothing and were left out: {}.", names.join(", ")));
    }
    r.evidence = evidence::assess(&r, true);
    r
}

/// Each probe's reply checked against the hello that probe sends (`conform`): the native probes
/// already are, but replies parsed elsewhere (pqdoctor-web, saved JSON) come through here too.
fn conform_probes(mut probes: Vec<ProbeResult>) -> Vec<ProbeResult> {
    let mut plan = probe_hellos(&None);
    plan.push((ProbeId::PqAndClassicalShares, both_shares_hello(&None), Send::Whole));
    for p in probes.iter_mut() {
        if let Some((_, h, _)) = plan.iter().find(|(id, _, _)| *id == p.id) {
            let r = conform(h, p.reply.clone());
            if r != p.reply {
                p.summary = summarize(&r);
                p.reply = r;
            }
        }
    }
    probes
}

pub fn build_report(host: &str, port: u16, ip: Option<String>, probes: Vec<ProbeResult>, server_header: Option<String>, checked_at: u64, elapsed_ms: u64) -> Report {
    let probes = conform_probes(probes);
    let base = probes.iter().find(|p| p.id == ProbeId::Tls13Classical).map(|p| &p.reply);
    let mut fp = Fingerprint { stack: server_header.as_deref().and_then(stack_of), server_header, ..Default::default() };
    // A post-quantum-only server refuses the classical hello: its ServerHello is the PQ one's
    // (PQD-0686), or every output keyed on the fingerprint drops it.
    let pq_only = probes.iter().find(|p| p.id == ProbeId::PqOnly).map(|p| &p.reply);
    let shown = if base.is_some_and(|r| r.is_hello()) { base } else { pq_only.filter(|r| matches!(r, Reply::Hello { hrr: false, .. })) };
    if let Some(Reply::Hello { version, cipher, extensions, .. }) = shown {
        fp.tls_version = Some(*version);
        fp.cipher = Some(*cipher);
        fp.extensions = extensions.clone();
    }
    let (verdict, headline, cause, warnings, fixes, prefers_pq, cause_code) = diagnose(host, port, &probes, &fp);
    let pq_of = |id: ProbeId| probes.iter().find(|p| p.id == id).and_then(|p| p.reply.group()).filter(|g| is_pq(*g));
    // pq-other-group: the group it took (the confirmation hello) or asked for, as the survey path
    // sets it; `group` was null for a post-quantum verdict (PQD-0679, json.md: set when PQ).
    let other = (cause_code == Cause::PqOtherGroup).then(|| pq_of(ProbeId::PqOtherConfirm).or_else(|| pq_of(ProbeId::PqPreference))).flatten();
    let group = pq_of(ProbeId::PqOnly).or(other).map(group_name);
    let mut r = Report {
        verify: format!("openssl s_client -connect {host}:{port} -servername {host} -groups X25519MLKEM768 </dev/null 2>&1 | grep -i 'group'"),
        host: host.to_string(),
        port,
        ip,
        verdict,
        headline,
        cause,
        cause_code,
        group,
        prefers_pq,
        warnings,
        fixes,
        fingerprint: fp,
        probes,
        checked_at,
        elapsed_ms,
        pqdoctor_version: env!("CARGO_PKG_VERSION").into(),
        auth: None,
        starttls: None,
        addresses: Vec::new(),
        consistency: None,
        reprobes: Vec::new(),
        groups: None,
        trust: None,
        signatures: None,
        audit: None,
        middlebox: None,
        size_limit: None,
        locate: None,
        adaptive: None,
        hrr_cost: None,
        transports: None,
        resumption: None,
        auth_proof: None,
        quic: None,
        dtls: None,
        proxy: None,
        remedy: None,
        route: None,
        idn: None,
        confirmation: None,
        evidence: evidence::Evidence::default(),
        probe_order: None,
        normal_profile: None,
        group_order: None,
    };
    r.evidence = evidence::assess(&r, false);
    r
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::net::TcpListener;

    /// `sh` (one ServerHello record with an empty session id) echoing the session id of the
    /// ClientHello record `ch`, as a real server does (RFC 8446 §4.1.3, PQD-0114).
    pub(crate) fn echo_sid(ch: &[u8], sh: Vec<u8>) -> Vec<u8> {
        let Some(&n) = ch.get(43) else { return sh };
        if sh.first() != Some(&22) || sh.get(5) != Some(&2) {
            return sh;
        }
        let sid = &ch[44..44 + n as usize];
        let mut hs = sh[5..].to_vec();
        hs.splice(38..39, std::iter::once(n).chain(sid.iter().copied()));
        let len = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        let mut rec = sh[..3].to_vec();
        rec.extend(u16be(hs.len()));
        rec.extend(hs);
        rec
    }

    /// A ServerHello record (TLS 1.3) picking `group`, or a retry asking for it.
    pub(crate) fn server_hello_rec(hrr: bool, group: u16) -> Vec<u8> {
        server_hello(hrr, TLS13, group, !hrr)
    }

    /// Groups, (group, key share length) pairs, SNI and the PQ share's length.
    type ParsedHello = (Vec<u16>, Vec<(u16, usize)>, Option<String>, usize);

    /// Parses our own ClientHello back: groups, shares and total length.
    fn read_hello(rec: &[u8]) -> ParsedHello {
        assert_eq!(rec[0], 22);
        let hs = &rec[5..];
        assert_eq!(hs[0], 1);
        let len = u32::from_be_bytes([0, hs[1], hs[2], hs[3]]) as usize;
        assert_eq!(len + 4, hs.len());
        let b = &hs[4..];
        let mut p = 2 + 32;
        p += 1 + b[p] as usize;
        p += 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
        p += 1 + b[p] as usize;
        let end = p + 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
        p += 2;
        let (mut groups, mut shares, mut sni) = (vec![], vec![], None);
        while p < end {
            let t = u16::from_be_bytes([b[p], b[p + 1]]);
            let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
            let body = &b[p + 4..p + 4 + l];
            match t {
                0x0000 => sni = Some(String::from_utf8(body[5..].to_vec()).unwrap()),
                0x000a => groups = body[2..].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect(),
                0x0033 => {
                    let mut q = 2;
                    while q < body.len() {
                        let g = u16::from_be_bytes([body[q], body[q + 1]]);
                        let kl = u16::from_be_bytes([body[q + 2], body[q + 3]]) as usize;
                        shares.push((g, kl));
                        q += 4 + kl;
                    }
                }
                _ => {}
            }
            p += 4 + l;
        }
        (groups, shares, sni, hs.len())
    }

    #[test]
    fn builds_well_formed_hellos_with_correct_share_sizes() {
        let sni = Some("example.com".to_string());
        let hellos = probe_hellos(&sni);
        let (groups, shares, got_sni, pq_len) = read_hello(&client_hello(&hellos[1].1));
        assert_eq!(groups, vec![X25519_MLKEM768, X25519, SECP256R1], "PqOnly offers what browsers do");
        let (pref_groups, _, _, _) = read_hello(&client_hello(&hellos[2].1));
        assert_eq!(pref_groups, vec![X25519_MLKEM768, SECP256R1_MLKEM768, SECP384R1_MLKEM1024, MLKEM768, MLKEM1024, X25519, SECP256R1], "only the preference probe lists the NIST hybrids and pure ML-KEM");
        let (classical, ..) = read_hello(&client_hello(&hellos[0].1));
        assert_eq!(classical, vec![X25519, SECP256R1, SECP384R1, SECP521R1, X448, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104], "a P-521-, X448- or FFDHE-pinned server can ask for its group");
        assert!([0x0603, 0x0808, 0x0809, 0x080a, 0x080b].iter().all(|x| PROBE_SIGALGS.contains(x)), "P-521, Ed448 and RSA-PSS-key certificates");
        assert!(hellos.iter().all(|(_, h, _)| h.sigalgs.as_deref().is_some_and(|s| s.ends_with(&[0x0904, 0x0905, 0x0906]))), "every probe offers ML-DSA");
        assert!(hello_for(&sni, &[X25519], &[X25519]).sigalgs.as_deref().is_some_and(|s| s.contains(&0x0905)), "so do the survey, profile, middlebox and audit hellos");
        assert_eq!(&PROBE_SIGALGS[..14], &DEFAULT_SIGALGS[..]);
        assert_eq!(shares, vec![(X25519_MLKEM768, 1216)], "1184-byte ML-KEM key + 32-byte X25519");
        assert_eq!(got_sni.as_deref(), Some("example.com"));
        let (_, kyber, _, _) = read_hello(&client_hello(&hellos[3].1));
        assert_eq!(kyber, vec![(X25519_KYBER768_DRAFT, 1216)]);
        let (_, nist, _, _) = read_hello(&client_hello(&hellos[6].1));
        assert_eq!(nist, vec![(SECP256R1, 65)]);
        // The padded classical hello is exactly as big as the PQ one.
        let (_, big_shares, _, big_len) = read_hello(&client_hello(&hellos[5].1));
        assert_eq!(big_shares, vec![(X25519, 32)]);
        assert_eq!(big_len, pq_len);
        assert!(pq_len > 1300, "big enough to span two TCP segments on many paths");
    }

    #[test]
    fn mlkem_key_is_a_valid_encoding() {
        let k = key_share(X25519_MLKEM768);
        // Every 12-bit coefficient must be < 3329; zeros trivially are.
        assert!(k[..1152].iter().all(|b| *b == 0));
        assert_eq!(&k[1184..], &x25519_share()[..]);
        let p256 = key_share(SECP256R1);
        assert_eq!((p256.len(), p256[0]), (65, 4));
        assert_eq!(key_share(SECP384R1).len(), 97);
    }

    /// `n` bytes of a server key share for `group`: filler, with a valid classical part where
    /// the client checks one (a contributory X25519 value, an uncompressed P-curve point).
    pub(crate) fn fake_share(group: u16, n: usize) -> Vec<u8> {
        let mut k = vec![1u8; n];
        let mut put = |at: usize, v: Vec<u8>| {
            if at + v.len() <= k.len() {
                k[at..at + v.len()].copy_from_slice(&v);
            }
        };
        match group {
            X25519 | X25519_KYBER768_DRAFT => put(0, x25519_share()),
            X25519_MLKEM768 => put(1088, x25519_share()),
            SECP256R1 | SECP256R1_MLKEM768 => put(0, key_share(SECP256R1)),
            SECP384R1 | SECP384R1_MLKEM1024 => put(0, key_share(SECP384R1)),
            _ => {}
        }
        k
    }

    fn server_hello(hrr: bool, version: u16, group: u16, with_key: bool) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(TLS12.to_be_bytes());
        b.extend(if hrr { HRR_RANDOM.to_vec() } else { vec![7u8; 32] });
        b.push(0);
        b.extend(0x1301u16.to_be_bytes());
        b.push(0);
        let mut exts = Vec::new();
        if version == TLS13 {
            ext(&mut exts, 0x002b, &TLS13.to_be_bytes());
            let mut ks = group.to_be_bytes().to_vec();
            if with_key {
                let n = server_share_len(group).unwrap_or(32);
                ks.extend(u16be(n));
                ks.extend(fake_share(group, n));
            }
            ext(&mut exts, 0x0033, &ks);
        }
        b.extend(u16be(exts.len()));
        b.extend(exts);
        let mut hs = vec![2u8];
        hs.extend(&(b.len() as u32).to_be_bytes()[1..]);
        hs.extend(b);
        let mut rec = vec![22, 3, 3];
        rec.extend(u16be(hs.len()));
        rec.extend(hs);
        rec
    }

    #[test]
    fn parses_server_hellos_retries_and_alerts() {
        assert_eq!(parse_reply(&server_hello(false, TLS13, X25519_MLKEM768, true)).unwrap().group(), Some(X25519_MLKEM768));
        match parse_reply(&server_hello(true, TLS13, X25519, false)).unwrap() {
            Reply::Hello { hrr, group, version, .. } => assert!(hrr && group == Some(X25519) && version == TLS13),
            r => panic!("{r:?}"),
        }
        match parse_reply(&server_hello(false, TLS12, 0, false)).unwrap() {
            Reply::Hello { version, group, .. } => assert!(version == TLS12 && group.is_none()),
            r => panic!("{r:?}"),
        }
        assert_eq!(parse_reply(&[21, 3, 3, 0, 2, 2, 40]), Some(Reply::Alert { level: 2, description: 40 }));
        assert_eq!(parse_reply(b"HTTP/1.1 400 Bad Request\r\n"), Some(Reply::NotTls));
        // A ServerHello split across two records still parses; a partial one waits for more.
        let full = server_hello(false, TLS13, X25519, true);
        assert!(parse_reply(&full[..20]).is_none());
        let body = &full[5..];
        let mut two = vec![22, 3, 3];
        two.extend(u16be(10));
        two.extend(&body[..10]);
        two.extend([22, 3, 3]);
        two.extend(u16be(body.len() - 10));
        two.extend(&body[10..]);
        assert_eq!(parse_reply(&two).unwrap().group(), Some(X25519));
        // An alert after part of a ServerHello is the alert; a 1-byte alert record isn't "not TLS".
        let mut cut = vec![22, 3, 3];
        cut.extend(u16be(10));
        cut.extend(&body[..10]);
        cut.extend([21, 3, 3, 0, 2, 2, 40]);
        assert_eq!(parse_reply(&cut), Some(Reply::Alert { level: 2, description: 40 }));
        assert_eq!(parse_reply(&[21, 3, 3, 0, 1, 2]), None);
    }

    #[test]
    fn a_retry_request_alone_isnt_pq_other_group_when_the_share_is_refused() {
        // PQD-0106: asked to retry with SecP256r1MLKEM768, then refused a hello carrying its share.
        let base = vec![pr(ProbeId::Tls13Classical, sh(false, X25519)), pr(ProbeId::PqOnly, sh(true, X25519)), pr(ProbeId::PqPreference, sh(true, SECP256R1_MLKEM768)), pr(ProbeId::NistOnly, sh(false, SECP256R1))];
        let with = |c: Option<Reply>| {
            let mut v = base.clone();
            if let Some(c) = c {
                v.push(pr(ProbeId::PqOtherConfirm, c));
            }
            build_report("a", 443, None, v, None, 0, 0)
        };
        // The web checker (no confirmation probe) and a confirmed request: pq-other-group.
        assert_eq!(with(None).cause_code, Cause::PqOtherGroup);
        assert_eq!(with(Some(sh(false, SECP256R1_MLKEM768))).cause_code, Cause::PqOtherGroup);
        // PQD-0116: an unanswered confirmation leaves it a request too: not credited, and said so.
        let silent = with(Some(Reply::Timeout));
        assert_eq!((silent.verdict, silent.cause_code), (Verdict::NotPq, Cause::NoMlkem), "{silent:?}");
        assert!(silent.warnings.iter().any(|w| w.contains("couldn't confirm")), "{:?}", silent.warnings);
        // Refused: it's not post-quantum, and the warning says why.
        for refusal in [Reply::Alert { level: 2, description: 40 }, Reply::Invalid { reason: "x".into() }] {
            let r = with(Some(refusal));
            assert_eq!((r.verdict, r.cause_code), (Verdict::NotPq, Cause::NoMlkem), "{r:?}");
            assert!(r.warnings.iter().any(|w| w.contains("asked to retry with SecP256r1MLKEM768") && w.contains("isn't support")), "{:?}", r.warnings);
        }
    }

    #[test]
    fn hellos_vary_only_what_they_test() {
        // PQD-0005/0006: a fresh random and session id on every hello; PQD-0237: no extension twice.
        let plan = probe_hellos(&Some("example.com".into()));
        let a = client_hello(&plan[1].1);
        let b = client_hello(&plan[1].1);
        assert_eq!(a.len(), b.len());
        assert_ne!(a[11..43], b[11..43], "client random");
        assert_eq!((a[43], b[43]), (32, 32));
        assert_ne!(a[44..76], b[44..76], "legacy session id");
        for (id, h, _) in &plan {
            let rec = client_hello(h);
            let b = &rec[9..];
            let mut p = 2 + 32;
            p += 1 + b[p] as usize;
            p += 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
            p += 1 + b[p] as usize;
            let end = p + 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
            p += 2;
            let mut seen = vec![];
            while p < end {
                let t = u16::from_be_bytes([b[p], b[p + 1]]);
                assert!(!seen.contains(&t), "{id:?}: extension {t:#06x} twice");
                seen.push(t);
                p += 4 + u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
            }
            assert_eq!(p, end, "{id:?}");
            // supported_groups before key_share, as every mainstream client sends them.
            assert!(seen.iter().position(|t| *t == 0x000a) < seen.iter().position(|t| *t == 0x0033), "{id:?}");
        }
    }

    #[test]
    fn only_the_registered_pq_codepoints_count() {
        // PQD-0088, 0130-0133: an explicit list, no ranges, no byte-swapped or private codepoints.
        for g in [X25519_MLKEM768, SECP256R1_MLKEM768, SECP384R1_MLKEM1024, MLKEM512, MLKEM768, MLKEM1024] {
            assert!(is_pq(g), "{g:#06x}");
        }
        for g in [0x11ee, 0x11ea, 0x1100, 0x11ff, 0xec11, 0xeb11, 0xfe00, 0xfe30, 0x6399, 0x0203, X25519, SECP256R1, 0x2a2a] {
            assert!(!is_pq(g), "{g:#06x}");
        }
        assert_eq!(group_name(0xfe00), "0xfe00", "an unknown group is shown as its number, not a name");
        // Draft groups registered with IANA get their names, and still don't count.
        for (g, name) in [(0x11e9, "SecP256r1MLKEM512"), (0x11ea, "MLKEM512X25519"), (0x11ee, "curveSM2MLKEM768"), (0x11ef, "MLKEM1024X448"), (0x639a, "SecP256r1Kyber768Draft00")] {
            assert_eq!(group_name(g), name);
            assert!(!is_pq(g), "{g:#06x}");
        }
    }

    #[test]
    fn server_hello_parser_boundaries() {
        // PQD-0176..0185, 0196..0198: the reader is length-aware and never scans raw bytes.
        let full = server_hello(false, TLS13, X25519, true);
        // A ChangeCipherSpec before the ServerHello is legal (middlebox compatibility).
        let mut ccs = vec![20, 3, 3, 0, 1, 1];
        ccs.extend(&full);
        assert_eq!(parse_reply(&ccs).unwrap().group(), Some(X25519));
        // 0x11EC in the random, or in an unrelated extension, isn't the selected group.
        let mut b = Vec::new();
        b.extend(TLS12.to_be_bytes());
        b.extend([0x11, 0xec].repeat(16));
        b.push(0);
        b.extend(0x1301u16.to_be_bytes());
        b.push(0);
        let mut exts = Vec::new();
        ext(&mut exts, 0x002b, &TLS13.to_be_bytes());
        ext(&mut exts, 0xfe0d, &[0x00, 0x33, 0x11, 0xec, 0x04, 0x60]);
        let mut ks = X25519.to_be_bytes().to_vec();
        ks.extend(u16be(32));
        ks.extend([0x11u8; 32]);
        ext(&mut exts, 0x0033, &ks);
        b.extend(u16be(exts.len()));
        b.extend(exts);
        let mut hs = vec![2u8];
        hs.extend(&(b.len() as u32).to_be_bytes()[1..]);
        hs.extend(b);
        let mut rec = vec![22, 3, 3];
        rec.extend(u16be(hs.len()));
        rec.extend(hs);
        assert_eq!(parse_reply(&rec).unwrap().group(), Some(X25519));
        // Cut short anywhere: wait for more, never a hybrid group from partial bytes.
        let pq = server_hello(false, TLS13, X25519_MLKEM768, true);
        for n in 0..pq.len() {
            let r = parse_reply(&pq[..n]);
            assert!(r.is_none() || matches!(r, Some(Reply::NotTls)), "{n}: {r:?}");
        }
        // A complete handshake message whose inner lengths don't add up is invalid, not silence.
        let mut bad = server_hello(false, TLS13, X25519, true);
        let ext_len_at = 5 + 4 + 2 + 32 + 1 + 2 + 1;
        bad[ext_len_at] = 0x7f;
        assert!(matches!(parse_reply(&bad), Some(Reply::Invalid { .. })), "{:?}", parse_reply(&bad));
        // A 16 MB declared handshake length with a tiny payload: waits (the reader caps at 64 KB).
        let huge = [22, 3, 3, 0, 8, 2, 0xff, 0xff, 0xff, 3, 3, 0, 0];
        assert_eq!(parse_reply(&huge), None);
        // A record that declares 65,535 bytes and carries a few: no overflow, just waiting.
        assert_eq!(parse_reply(&[22, 3, 3, 0xff, 0xff, 2, 0, 0]), None);
    }

    #[test]
    fn http_head_stops_at_the_blank_line() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 0\r\n\r\nserver: fake\r\nx: y\r\n";
        let h = parse_http_head(raw).unwrap();
        assert_eq!(header(&h, "server"), Some("nginx"));
        assert_eq!(h.len(), 2, "{h:?}");
        // Bare-LF servers still split.
        assert_eq!(parse_http_head(b"HTTP/1.0 200 OK\nServer: a\n\nserver: b\n").unwrap(), vec![("server".to_string(), "a".to_string())]);
        assert!(parse_http_head(b"SSH-2.0-x\r\n").is_none());
    }

    #[test]
    fn http_head_read_has_an_overall_deadline() {
        // A byte every 200 ms never trips a per-read timeout; the deadline ends it.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            for _ in 0..40 {
                if c.write_all(b"H").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let mut s = TcpStream::connect(addr).unwrap();
        let t = Instant::now();
        let got = read_http_head(&mut s, t + Duration::from_millis(1000));
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        assert!(!got.is_empty() && got.len() < 20);
        drop(s);
        let _ = srv.join();
    }

    #[test]
    fn an_address_that_errors_doesnt_end_the_all_addresses_check() {
        let a: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let b: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let (found, before, first_ok) = first_answering(&[a, b], |x| {
            if x == a {
                return Err("STARTTLS was refused".into());
            }
            let mut r = build_report("example.test", 443, Some(x.ip().to_string()), vec![], None, 0, 0);
            r.cause_code = Cause::NoMlkem;
            Ok(r)
        });
        let (at, r) = found.expect("the second address answers");
        assert_eq!((at, r.ip.as_deref()), (1, Some("192.0.2.2")));
        assert_eq!(before.len(), 1);
        assert!(before[0].unreachable && before[0].ip == "192.0.2.1" && before[0].headline.contains("refused"));
        assert_eq!(first_ok, Some(b));
    }

    fn pr(id: ProbeId, reply: Reply) -> ProbeResult {
        ProbeResult { id, label: String::new(), summary: summarize(&reply), reply, ms: 0, unanswered: vec![] }
    }
    fn sh(hrr: bool, g: u16) -> Reply {
        Reply::Hello { hrr, version: TLS13, cipher: 0x1301, group: Some(g), extensions: vec![] }
    }

    /// A TLS 1.3 ServerHello record picking `group` with a `len`-byte key share (`version` in
    /// supported_versions; TLS 1.2 has none).
    fn sh_bytes(version: u16, group: u16, len: usize) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(TLS12.to_be_bytes());
        b.extend([7u8; 32]);
        b.push(0);
        b.extend(0x1301u16.to_be_bytes());
        b.push(0);
        let mut exts = Vec::new();
        if version == TLS13 {
            ext(&mut exts, 0x002b, &TLS13.to_be_bytes());
        }
        let mut ks = group.to_be_bytes().to_vec();
        ks.extend(u16be(len));
        ks.extend(fake_share(group, len));
        ext(&mut exts, 0x0033, &ks);
        b.extend(u16be(exts.len()));
        b.extend(exts);
        let mut hs = vec![2u8];
        hs.extend(&(b.len() as u32).to_be_bytes()[1..]);
        hs.extend(b);
        let mut rec = vec![22, 3, 3];
        rec.extend(u16be(hs.len()));
        rec.extend(hs);
        rec
    }

    /// A TLS 1.3 ServerHello record with exactly these extensions.
    fn sh_with(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(TLS12.to_be_bytes());
        b.extend([7u8; 32]);
        b.push(0);
        b.extend(0x1301u16.to_be_bytes());
        b.push(0);
        let mut e = Vec::new();
        for (t, body) in exts {
            ext(&mut e, *t, body);
        }
        b.extend(u16be(e.len()));
        b.extend(e);
        let mut hs = vec![2u8];
        hs.extend(&(b.len() as u32).to_be_bytes()[1..]);
        hs.extend(b);
        let mut rec = vec![22, 3, 3];
        rec.extend(u16be(hs.len()));
        rec.extend(hs);
        rec
    }

    fn ks_ext(group: u16, key: Vec<u8>) -> (u16, Vec<u8>) {
        let mut ks = group.to_be_bytes().to_vec();
        ks.extend(u16be(key.len()));
        ks.extend(key);
        (0x0033, ks)
    }

    #[test]
    fn starttls_missing_stripped_endless_or_silent_is_said_plainly() {
        // PQD-1379: no STARTTLS in the EHLO reply may be a path that stripped it; mail.rs still
        // matches the start of the sentence.
        let addr = fake_mail(Starttls::Smtp, false);
        let e = connect_via(addr, Some(Starttls::Smtp)).unwrap_err();
        assert!(e.contains("the server doesn't offer STARTTLS on this port (or something on the network path removed it)"), "{e}");
        assert!(e.contains("doesn't offer STARTTLS"));
        // PQD-0600: IMAP untagged lines forever are capped; a silent server is "timed out",
        // never the OS's raw code (Windows: os error 10060).
        let imap = |endless: bool| {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            std::thread::spawn(move || {
                if let Ok((mut s, _)) = l.accept() {
                    let _ = s.write_all(b"* OK ready\r\n");
                    if endless {
                        while s.write_all(&b"* CAPABILITY IMAP4rev1\r\n".repeat(32)).is_ok() {}
                    } else {
                        std::thread::sleep(Duration::from_secs(12));
                    }
                }
            });
            let mut s = TcpStream::connect(addr).unwrap();
            starttls_upgrade(&mut s, Starttls::Imap).unwrap_err()
        };
        assert_eq!(imap(true), "the server sent an overlong reply");
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((_s, _)) = l.accept() {
                std::thread::sleep(Duration::from_secs(3));
            }
        });
        let mut s = TcpStream::connect(addr).unwrap();
        assert_eq!(read_line(&mut s, Instant::now() + Duration::from_millis(500)), Err("timed out waiting for the server".to_string()));
    }

    #[test]
    fn an_endless_multiline_reply_is_cut_off() {
        // PQD-0932: `220-` lines forever. Bounded (64 KB / 512 lines), well before the deadline.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let chunk = b"220-endless greeting line\r\n".repeat(64);
                while s.write_all(&chunk).is_ok() {}
            }
        });
        let mut s = TcpStream::connect(addr).unwrap();
        let t = Instant::now();
        let r = smtp_reply(&mut s, Instant::now() + Duration::from_secs(10));
        assert_eq!(r, Err("the server sent an overlong reply".to_string()));
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        // A normal multi-line EHLO reply still reads.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let _ = s.write_all(b"250-mx.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n");
                std::thread::sleep(Duration::from_millis(200));
            }
        });
        let mut s = TcpStream::connect(addr).unwrap();
        let (code, lines) = smtp_reply(&mut s, Instant::now() + Duration::from_secs(5)).unwrap();
        assert_eq!((code.as_str(), lines.len()), ("250", 4));
    }

    #[test]
    fn a_post_quantum_only_server_says_who_it_locks_out() {
        // PQD-0710: X25519MLKEM768 only. Still post-quantum (the benchmark's ossl-pq-only), but the
        // report says that clients without ML-KEM can't connect, and doesn't claim it takes X25519.
        let alert = Reply::Alert { level: 2, description: 40 };
        let probes = vec![pr(ProbeId::Tls13Classical, alert.clone()), pr(ProbeId::PqOnly, sh(false, X25519_MLKEM768)), pr(ProbeId::PqPreference, sh(true, X25519_MLKEM768)), pr(ProbeId::PqSplit, sh(false, X25519_MLKEM768)), pr(ProbeId::BigClassicalSplit, alert.clone()), pr(ProbeId::NistOnly, alert)];
        let r = build_report("a", 443, None, probes, None, 0, 0);
        assert_eq!((r.verdict, r.cause_code), (Verdict::Pq, Cause::PqPreferred));
        assert!(r.warnings.iter().any(|w| w.starts_with("It refuses hellos without ML-KEM (the classical and P-curve probes got alert: handshake_failure)")), "{:?}", r.warnings);
        assert!(!r.warnings.iter().any(|w| w.contains("takes X25519")), "{:?}", r.warnings);
    }

    #[test]
    fn the_same_pq_hello_answered_classically_elsewhere_is_mixed() {
        // PQD-0428: PqOnly and PqSplit send the same hello; a classical ServerHello on the split one
        // is another server in the pool. A PQ first answer is never re-checked, so this is the
        // only place a pool part-way through an upgrade shows.
        let base = vec![pr(ProbeId::Tls13Classical, sh(false, X25519)), pr(ProbeId::PqOnly, sh(false, X25519_MLKEM768)), pr(ProbeId::PqPreference, sh(true, X25519_MLKEM768))];
        let with = |split: Reply| [base.clone(), vec![pr(ProbeId::PqSplit, split)]].concat();
        let r = build_report("a", 443, None, with(sh(true, X25519)), None, 0, 0);
        assert_eq!((r.verdict, r.cause_code), (Verdict::Mixed, Cause::PqPreferred), "{r:?}");
        assert!(r.warnings[0].contains("without ML-KEM on another connection (the split probe: TLS 1.3: asked to retry with X25519)"), "{:?}", r.warnings);
        // A classical ServerHello to a hello with only an ML-KEM share is impossible: invalid, so
        // it counts as a failed split probe, not as a pool member.
        assert_eq!(build_report("a", 443, None, with(sh(false, X25519)), None, 0, 0).cause_code, Cause::PqSplitDropped);
        assert_eq!(r.group.as_deref(), Some("X25519MLKEM768"));
        // Agreeing, or the split hello refused (that's pq-split-dropped), or retried: unchanged.
        assert_eq!(build_report("a", 443, None, with(sh(false, X25519_MLKEM768)), None, 0, 0).verdict, Verdict::Pq);
        assert_eq!(build_report("a", 443, None, with(Reply::Timeout), None, 0, 0).cause_code, Cause::PqSplitDropped);
    }

    #[test]
    fn a_resumption_or_a_bad_classical_share_is_never_the_group_it_names() {
        let sv = (0x002b, TLS13.to_be_bytes().to_vec());
        let pq_hello = &probe_hellos(&None)[1].1;
        let good = fake_share(X25519_MLKEM768, 1120);
        assert_eq!(conform(pq_hello, parse_reply(&sh_with(&[sv.clone(), ks_ext(X25519_MLKEM768, good.clone())])).unwrap()).group(), Some(X25519_MLKEM768));
        // PQD-0381/0376: no probe offers a PSK; a ServerHello selecting one (with or without a
        // fresh key share: psk_dhe_ke or psk_ke), or carrying early_data, is a resumption no client
        // asked for and never counts as the hybrid group.
        for extra in [vec![(0x0029, vec![0, 0])], vec![(0x002a, vec![])]] {
            let mut e = vec![sv.clone(), ks_ext(X25519_MLKEM768, good.clone())];
            e.extend(extra.clone());
            let r = conform(pq_hello, parse_reply(&sh_with(&e)).unwrap());
            assert!(matches!(&r, Reply::Invalid { reason } if reason.contains("pre-shared key")), "{extra:?}: {r:?}");
        }
        let psk_ke = conform(pq_hello, parse_reply(&sh_with(&[sv.clone(), (0x0029, vec![0, 0])])).unwrap());
        assert!(matches!(psk_ke, Reply::Invalid { .. }), "{psk_ke:?}");
        // A hello that does offer a PSK (none of pqdoctor's) may get one selected.
        let with_psk = Hello { extra_extensions: vec![(0x0029, vec![])], ..pq_hello.clone() };
        let mut e = vec![sv.clone(), ks_ext(X25519_MLKEM768, good.clone())];
        e.push((0x0029, vec![0, 0]));
        assert_eq!(conform(&with_psk, parse_reply(&sh_with(&e)).unwrap()).group(), Some(X25519_MLKEM768));
        // PQD-1040: the classical half a client checks. Small-order X25519 values (zero, one) in
        // X25519MLKEM768 or X25519; a compressed, garbage or off-curve P-256 point.
        let mut zero_x = good.clone();
        zero_x[1088..].fill(0);
        let mut one_x = good.clone();
        one_x[1088..].fill(0);
        one_x[1088] = 1;
        for (g, key) in [(X25519_MLKEM768, zero_x), (X25519_MLKEM768, one_x), (X25519, vec![0u8; 32]), (X25519_MLKEM768, vec![0u8; 1120])] {
            let r = parse_reply(&sh_with(&[sv.clone(), ks_ext(g, key)])).unwrap();
            assert!(matches!(&r, Reply::Invalid { reason } if reason.contains("small-order")), "{g:#06x}: {r:?}");
        }
        let mut compressed = key_share(SECP256R1);
        compressed[0] = 2;
        let mut off_curve = key_share(SECP256R1);
        off_curve[64] ^= 1;
        for (g, key) in [(SECP256R1, compressed), (SECP256R1, off_curve.clone()), (SECP256R1, vec![0u8; 65]), (SECP256R1_MLKEM768, [off_curve, vec![1u8; 1088]].concat()), (SECP384R1, vec![1u8; 97])] {
            let r = parse_reply(&sh_with(&[sv.clone(), ks_ext(g, key)])).unwrap();
            assert!(matches!(&r, Reply::Invalid { reason } if reason.contains("point")), "{g:#06x}: {r:?}");
        }
        // Valid points pass; an all-zero ML-KEM ciphertext is still a ciphertext (implicit rejection).
        for g in [SECP256R1, SECP384R1, SECP256R1_MLKEM768, X25519] {
            let n = server_share_len(g).unwrap();
            assert_eq!(parse_reply(&sh_with(&[sv.clone(), ks_ext(g, fake_share(g, n))])).unwrap().group(), Some(g));
        }
        let mut zero_ct = vec![0u8; 1120];
        zero_ct[1088] = 9;
        assert_eq!(parse_reply(&sh_with(&[sv.clone(), ks_ext(X25519_MLKEM768, zero_ct)])).unwrap().group(), Some(X25519_MLKEM768));
    }

    #[test]
    fn a_malformed_mlkem_share_is_invalid_not_post_quantum() {
        // PQD-1153: 0x11EC with a 32-byte share carries no ML-KEM ciphertext; a real client aborts.
        assert_eq!(parse_reply(&sh_bytes(TLS13, X25519_MLKEM768, 1120)).unwrap().group(), Some(X25519_MLKEM768));
        for (g, bad) in [(X25519_MLKEM768, 32), (X25519_MLKEM768, 1088), (SECP256R1_MLKEM768, 1249), (MLKEM768, 1184), (SECP384R1_MLKEM1024, 0), (X25519, 1120)] {
            let r = parse_reply(&sh_bytes(TLS13, g, bad)).unwrap();
            assert!(matches!(&r, Reply::Invalid { reason } if reason.contains("key share")), "{g:#06x}/{bad}: {r:?}");
            assert!(r.failed() && !r.silent() && r.group().is_none());
        }
        // TLS 1.2 has no key_share: a "TLS 1.2" hello naming 0x11EC isn't post-quantum either.
        assert!(matches!(parse_reply(&sh_bytes(TLS12, X25519_MLKEM768, 1120)), Some(Reply::Invalid { .. })));
        // An unknown group's share length isn't judged.
        assert_eq!(parse_reply(&sh_bytes(TLS13, 0x7777, 5)).unwrap().group(), Some(0x7777));
        assert!(summarize(&parse_reply(&sh_bytes(TLS13, X25519_MLKEM768, 32)).unwrap()).starts_with("invalid ServerHello: its X25519MLKEM768 key share is 32 bytes, not 1120"));
    }

    #[test]
    fn a_classical_http3_endpoint_next_to_pq_tcp_is_not_plain_green() {
        // PQD-0982: h2 hybrid, h3 classical.
        let pq = vec![pr(ProbeId::Tls13Classical, sh(false, X25519)), pr(ProbeId::PqOnly, sh(false, X25519_MLKEM768)), pr(ProbeId::PqPreference, sh(true, X25519_MLKEM768)), pr(ProbeId::PqSplit, sh(false, X25519_MLKEM768))];
        let quic = |v: Verdict, code: &str| {
            let mut q = quic::QuicReport::skipped("a", 443, "");
            (q.verdict, q.cause_code, q.headline) = (v, code.into(), "Not post-quantum over QUIC: asks for X25519".into());
            q
        };
        let mut r = build_report("a", 443, None, pq.clone(), None, 0, 0);
        assert_eq!(r.verdict, Verdict::Pq);
        r.quic = Some(quic(Verdict::NotPq, "quic-no-mlkem"));
        merge_quic(&mut r);
        assert_eq!(r.verdict, Verdict::PqWithWarning);
        assert!(r.headline.ends_with("but not over HTTP/3 (QUIC)") && r.warnings.iter().any(|w| w.contains("HTTP/3 (QUIC) on UDP 443 isn't post-quantum")), "{r:?}");
        // No QUIC there, QUIC post-quantum, or not checked: unchanged.
        for q in [quic(Verdict::Unreachable, "quic-no-reply"), quic(Verdict::Pq, "quic-pq"), quic::QuicReport::skipped("a", 443, "proxy")] {
            let mut r = build_report("a", 443, None, pq.clone(), None, 0, 0);
            r.quic = Some(q);
            merge_quic(&mut r);
            assert_eq!(r.verdict, Verdict::Pq);
        }
    }

    #[test]
    fn no_fix_turns_certificate_verification_off() {
        // PQD-0980: every fix, sidecar plan and config rewrite pqdoctor writes keeps verification.
        let bad = ["verify off", "verify none", "proxy_ssl_verify off", "sslproxyverify none", "insecure", "rejectunauthorized", "verify = false", "ssl_verify_client off", "-k "];
        let check = |what: &str, text: &str| {
            let low = text.to_ascii_lowercase();
            assert!(!bad.iter().any(|b| low.contains(b)), "{what}: {text}");
        };
        for stack in [None, Some("nginx"), Some("apache"), Some("haproxy"), Some("caddy"), Some("iis"), Some("node"), Some("java"), Some("envoy"), Some("cloudflare"), Some("postfix"), Some("dovecot"), Some("exim"), Some("exchange"), Some("go")] {
            for pinned in [false, true] {
                for f in fixes_for(stack, pinned) {
                    check(&f.title, &format!("{} {} {}", f.title, f.detail, f.snippet.unwrap_or_default()));
                }
            }
        }
        for plan in [remedy::proxy_plan("a.example", 443, "127.0.0.1:8443", None), remedy::caddy_plan("a.example", "127.0.0.1:8443", None), remedy::cloudflared_plan("a.example", "https://127.0.0.1:443", true)] {
            for (_, body) in &plan.files {
                check(&plan.kind, body);
            }
            for st in plan.steps.iter().chain(&plan.undo).chain(&plan.notes) {
                check(&plan.kind, st);
            }
        }
        // A config that verifies its upstream keeps doing so after the rewrite.
        let nginx = "http {
    server {
        listen 443 ssl;
        ssl_ecdh_curve X25519:prime256v1;
        location / {
            proxy_pass https://up;
            proxy_ssl_verify on;
        }
    }
}
";
        let out = fix::plan(fix::Stack::Nginx, nginx).new_text.expect("a change");
        assert!(out.contains("proxy_ssl_verify on;") && out.contains("X25519MLKEM768"));
        check("nginx rewrite", &out);
    }

    #[test]
    fn a_reply_the_hello_makes_impossible_is_invalid() {
        let plan = probe_hellos(&None);
        let (pq, pref) = (&plan[1].1, &plan[2].1);
        // Picked a PQ group it was never sent a share for (PqOnly sends only 0x11EC's).
        assert!(matches!(conform(pq, sh(false, SECP256R1_MLKEM768)), Reply::Invalid { .. }));
        // A retry for the very group it was sent a share for, or one that wasn't offered.
        assert!(matches!(conform(pq, sh(true, X25519_MLKEM768)), Reply::Invalid { .. }));
        assert!(matches!(conform(pq, sh(true, MLKEM1024)), Reply::Invalid { .. }));
        // The legitimate answers are untouched.
        assert_eq!(conform(pq, sh(false, X25519_MLKEM768)), sh(false, X25519_MLKEM768));
        assert_eq!(conform(pq, sh(true, X25519)), sh(true, X25519));
        assert_eq!(conform(pref, sh(true, X25519_MLKEM768)), sh(true, X25519_MLKEM768));
        assert_eq!(conform(pref, sh(true, SECP384R1_MLKEM1024)), sh(true, SECP384R1_MLKEM1024));
        assert_eq!(conform(pq, Reply::Timeout), Reply::Timeout);
    }

    #[test]
    fn an_invalid_pq_answer_is_broken_not_pq() {
        // The verdict a browser would live: classical works, the PQ hello's answer is unusable.
        let base = vec![pr(ProbeId::Tls13Classical, sh(false, X25519)), pr(ProbeId::PqPreference, sh(false, X25519)), pr(ProbeId::BigClassicalSplit, sh(false, X25519)), pr(ProbeId::NistOnly, sh(false, SECP256R1))];
        let with = |pq: Reply| {
            let mut v = base.clone();
            v.push(pr(ProbeId::PqOnly, pq.clone()));
            v.push(pr(ProbeId::PqSplit, pq));
            build_report("a", 443, None, v, None, 0, 0)
        };
        for pq in [parse_reply(&sh_bytes(TLS13, X25519_MLKEM768, 32)).unwrap(), sh(true, X25519_MLKEM768), sh(false, SECP256R1_MLKEM768), parse_reply(&sh_bytes(TLS12, X25519_MLKEM768, 1120)).unwrap()] {
            let r = with(pq.clone());
            assert_eq!((r.verdict, r.cause_code, r.group.clone()), (Verdict::Broken, Cause::PqGroupRejected, None), "{pq:?}");
            assert!(r.cause.contains("invalid ServerHello"), "{}", r.cause);
        }
        // Saved JSON (pqdoctor-web, an old report) goes through the same check in build_report.
        let r = with(sh(true, X25519_MLKEM768));
        assert!(r.probes.iter().find(|p| p.id == ProbeId::PqOnly).unwrap().summary.contains("already sent a key share"));
        assert_eq!(with(sh(false, X25519_MLKEM768)).verdict, Verdict::Pq);
        // Every hello answered with something invalid: TLS, but refused, not "no TLS".
        let all: Vec<ProbeResult> = probe_hellos(&None).iter().map(|(id, _, _)| pr(*id, Reply::Invalid { reason: "x".into() })).collect();
        assert_eq!(build_report("a", 443, None, all, None, 0, 0).cause_code, Cause::HandshakeRefused);
    }

    #[test]
    fn a_fake_server_with_a_short_mlkem_share_is_caught_on_the_wire() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(1) {
                let mut s = stream.unwrap();
                let mut buf = vec![0u8; 4096];
                let mut got = Vec::new();
                while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let _ = s.write_all(&sh_bytes(TLS13, X25519_MLKEM768, 32));
            }
        });
        let r = probe(addr, &probe_hellos(&None)[1].1, Send::Whole);
        assert!(matches!(r, Reply::Invalid { .. }), "{r:?}");
    }

    #[test]
    fn edges_from_headers() {
        let h = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<Vec<_>>();
        // Shopify's storefronts answer from their own addresses but through Cloudflare.
        assert_eq!(edge_of(&h(&[("server", "cloudflare"), ("cf-ray", "8f-IAD")])), Some("cloudflare"));
        assert_eq!(edge_of(&h(&[("cf-ray", "8f-IAD"), ("server", "nginx")])), Some("cloudflare"));
        assert_eq!(edge_of(&h(&[("via", "1.1 abc.cloudfront.net (CloudFront)")])), Some("cloudfront"));
        assert_eq!(edge_of(&h(&[("x-served-by", "cache-bos4630-BOS")])), Some("fastly"));
        assert_eq!(edge_of(&h(&[("server", "AkamaiGHost")])), Some("akamai"));
        assert_eq!(edge_of(&h(&[("x-azure-ref", "0abc")])), Some("azure-front-door"));
        assert_eq!(edge_of(&h(&[("x-iinfo", "1-2-3")])), Some("imperva"));
        assert_eq!(edge_of(&h(&[("server", "Vercel"), ("x-vercel-id", "iad1::abc")])), Some("vercel"));
        // A self-run server, and one whose name merely contains a CDN's.
        assert_eq!(edge_of(&h(&[("server", "nginx/1.24.0")])), None);
        assert_eq!(edge_of(&h(&[("server", "cloudflare-lookalike")])), None);
        assert_eq!(edge_of(&[]), None);
    }

    /// Audit 2026-11-22, #7: a warning-level unrecognized_name before the ServerHello is skipped,
    /// as OpenSSL and Go do; on its own (nothing else came) it's still the answer.
    #[test]
    fn a_warning_alert_before_the_server_hello_is_skipped() {
        let warn = [21u8, 3, 3, 0, 2, 1, 112];
        let mut data = warn.to_vec();
        data.extend(server_hello(false, TLS13, X25519_MLKEM768, true));
        assert_eq!(parse_reply(&data).unwrap().group(), Some(X25519_MLKEM768));
        assert_eq!(parse_reply(&warn), None, "more may come");
        assert!(matches!(parse_reply_as(&warn, true), Some(Reply::Alert { level: 1, description: 112 })), "nothing more came");
        assert!(matches!(parse_reply(&[21, 3, 3, 0, 2, 2, 112]), Some(Reply::Alert { level: 2, description: 112 })), "a fatal one ends it");
        assert!(matches!(parse_reply(&[21, 3, 3, 0, 2, 1, 0]), Some(Reply::Alert { description: 0, .. })), "close_notify ends it");
    }

    /// Audit 2026-11-22, #4/#5: a server that takes only pure ML-KEM-1024 (CNSA 2.0) asks for it on
    /// the preference probe and is post-quantum (with a warning), not "every hello refused"; a
    /// P-521-pinned one is pinned-nist.
    #[test]
    fn credits_pure_mlkem_and_pins_p521() {
        use ProbeId::*;
        let fp = Fingerprint::default();
        let refused = || Reply::Alert { level: 2, description: 40 };
        let probes = vec![pr(Tls13Classical, refused()), pr(PqOnly, refused()), pr(PqPreference, sh(true, MLKEM1024)), pr(KyberDraft, refused()), pr(PqSplit, refused()), pr(BigClassicalSplit, refused()), pr(NistOnly, refused())];
        let (v, h, _, _, _, _, c) = diagnose("a", 443, &probes, &fp);
        assert_eq!((v, c), (Verdict::PqWithWarning, Cause::PqOtherGroup), "{h}");
        assert!(h.contains("MLKEM1024"), "{h}");
        let probes = vec![pr(Tls13Classical, sh(true, SECP521R1)), pr(PqOnly, sh(true, SECP521R1)), pr(PqPreference, sh(true, SECP521R1)), pr(NistOnly, sh(true, SECP521R1))];
        assert_eq!(diagnose("a", 443, &probes, &fp).6, Cause::PinnedNist);
        // What a P-521- or P-384-only server really answers: the classical probe asks for its group,
        // the PQ hello and its same-size control (no P-521/P-384 in them) are refused. Not "broken".
        for g in [SECP521R1, SECP384R1] {
            let probes = vec![pr(Tls13Classical, sh(true, g)), pr(PqOnly, refused()), pr(PqPreference, refused()), pr(KyberDraft, refused()), pr(PqSplit, refused()), pr(BigClassicalSplit, refused()), pr(NistOnly, sh(true, g))];
            let (v, h, _, _, _, _, c) = diagnose("a", 443, &probes, &fp);
            assert_eq!((v, c), (Verdict::NotPq, Cause::PinnedNist), "{}: {h}", group_name(g));
        }
        // An FFDHE-only TLS 1.3 server (GnuTLS, hold-out benchmark): the classical probe asks for
        // ffdhe2048 (HelloRetryRequest), every hello without FFDHE is refused. TLS 1.3, not PQ.
        for g in FFDHE {
            let probes = vec![pr(Tls13Classical, sh(true, g)), pr(PqOnly, refused()), pr(PqPreference, refused()), pr(KyberDraft, refused()), pr(PqSplit, refused()), pr(BigClassicalSplit, refused()), pr(NistOnly, refused())];
            let (v, _, cause, _, _, _, c) = diagnose("a", 443, &probes, &fp);
            assert_eq!((v, c), (Verdict::NotPq, Cause::NoMlkem), "{}: {cause}", group_name(g));
            assert!(cause.contains("finite-field") && cause.contains(&group_name(g)), "{cause}");
        }
        // A server with X25519 and FFDHE answers the X25519 share: unchanged.
        let probes = vec![pr(Tls13Classical, sh(false, X25519)), pr(PqOnly, sh(false, X25519)), pr(PqPreference, sh(false, X25519)), pr(NistOnly, sh(false, SECP256R1))];
        let (_, _, cause, _, _, _, c) = diagnose("a", 443, &probes, &fp);
        assert!(c == Cause::NoMlkem && !cause.contains("finite-field"), "{cause}");
    }

    /// PQD-1024 in any order (0.6.2): the PQ-only hello answered classically while the same hello
    /// (split) took X25519MLKEM768, or the preference probe asked for it, is mixed. Without the
    /// other connection's PQ answer it stays not PQ.
    #[test]
    fn a_classical_pq_only_answer_against_a_pq_one_elsewhere_is_mixed() {
        use ProbeId::*;
        let fp = Fingerprint::default();
        let base = || pr(Tls13Classical, sh(false, X25519));
        let pq_only_x = || pr(PqOnly, sh(true, X25519));
        let probes = vec![base(), pq_only_x(), pr(PqPreference, sh(false, X25519)), pr(PqSplit, sh(false, X25519_MLKEM768))];
        assert_eq!(diagnose("a", 443, &probes, &fp).0, Verdict::Mixed);
        let probes = vec![base(), pq_only_x(), pr(PqPreference, sh(true, X25519_MLKEM768)), pr(PqSplit, sh(true, X25519))];
        let (v, _, _, w, _, prefers, c) = diagnose("a", 443, &probes, &fp);
        assert_eq!((v, c, prefers), (Verdict::Mixed, Cause::PqPreferred, true), "{w:?}");
        let probes = vec![base(), pq_only_x(), pr(PqPreference, sh(false, X25519)), pr(PqSplit, sh(true, X25519))];
        assert_eq!(diagnose("a", 443, &probes, &fp).0, Verdict::NotPq);
    }

    /// Audit 2026-11-22, #9: probes lost to rate limiting don't become a verdict.
    #[test]
    fn rate_limited_probes_are_left_out() {
        use ProbeId::*;
        let ok = vec![pr(Tls13Classical, sh(false, X25519)), pr(PqOnly, sh(false, X25519_MLKEM768)), pr(PqPreference, sh(true, X25519_MLKEM768)), pr(KyberDraft, sh(false, X25519)), pr(PqSplit, Reply::Reset), pr(BigClassicalSplit, Reply::Reset), pr(NistOnly, Reply::Reset)];
        // Without the control, the lost split probe reads as "split hellos are dropped".
        assert_eq!(build_report("a", 443, None, ok.clone(), None, 0, 0).cause_code, Cause::PqSplitDropped);
        let r = build_report_rate_limited("a", 443, None, ok, None, 0);
        assert_eq!((r.verdict, r.cause_code), (Verdict::Pq, Cause::PqPreferred));
        assert!(r.warnings.iter().any(|w| w.contains("Rate limiting")) && r.probes.len() == 7, "{:?}", r.warnings);
        // The post-quantum probe itself lost: no verdict, not "broken".
        let lost = vec![pr(Tls13Classical, sh(false, X25519)), pr(PqOnly, Reply::Reset), pr(BigClassicalSplit, Reply::Reset)];
        assert_eq!(build_report("a", 443, None, lost.clone(), None, 0, 0).verdict, Verdict::Broken);
        assert_eq!(build_report_rate_limited("a", 443, None, lost, None, 0).cause_code, Cause::NoReply);
    }

    #[test]
    fn diagnoses_the_main_cases() {
        let fp = Fingerprint { stack: Some("nginx".into()), ..Default::default() };
        use ProbeId::*;
        let base = |extra: Vec<ProbeResult>| {
            let mut v = vec![pr(Tls13Classical, sh(false, X25519)), pr(NistOnly, sh(false, SECP256R1)), pr(BigClassicalSplit, sh(false, X25519))];
            v.extend(extra);
            v
        };

        // PQ, and prefers it.
        let (v, h, ..) = diagnose("a", 443, &base(vec![pr(PqOnly, sh(false, X25519_MLKEM768)), pr(PqPreference, sh(true, X25519_MLKEM768)), pr(PqSplit, sh(false, X25519_MLKEM768))]), &fp);
        assert_eq!(v, Verdict::Pq);
        assert!(h.contains("X25519MLKEM768"));

        // PQ but split hellos die.
        let (v, _, _, w, ..) = diagnose("a", 443, &base(vec![pr(PqOnly, sh(false, X25519_MLKEM768)), pr(PqPreference, sh(false, X25519)), pr(PqSplit, Reply::Timeout)]), &fp);
        assert_eq!(v, Verdict::PqWithWarning);
        assert_eq!(w.len(), 2);

        // Classic "old OpenSSL": retries to X25519, nginx fix offered first, Tunnel last.
        let (v, _, cause, _, fixes, _, _) = diagnose("a", 443, &base(vec![pr(PqOnly, sh(true, X25519)), pr(KyberDraft, sh(true, X25519))]), &fp);
        assert_eq!(v, Verdict::NotPq);
        assert!(cause.contains("X25519"));
        assert!(fixes[0].snippet.as_deref().unwrap().contains("ssl_ecdh_curve X25519MLKEM768"));
        assert!(fixes.last().unwrap().title.contains("Tunnel"));

        // Only the Kyber draft.
        let (v, h, ..) = diagnose("a", 443, &base(vec![pr(PqOnly, sh(true, X25519)), pr(KyberDraft, sh(false, X25519_KYBER768_DRAFT))]), &fp);
        assert_eq!(v, Verdict::NotPq);
        assert!(h.contains("Kyber"));

        // Ossification: classical fine, PQ hello reset, same-size classical fine → the group is the problem.
        let (v, h, ..) = diagnose("a", 443, &base(vec![pr(PqOnly, Reply::Reset), pr(PqSplit, Reply::Reset)]), &fp);
        assert_eq!(v, Verdict::Broken);
        assert!(h.contains("group"));
        // … and when the big classical hello dies too, it's size/fragmentation.
        let mut p = base(vec![pr(PqOnly, Reply::Timeout)]);
        p[2] = pr(BigClassicalSplit, Reply::Timeout);
        let (v, h, ..) = diagnose("a", 443, &p, &fp);
        assert_eq!(v, Verdict::Broken);
        assert!(h.contains("large"));

        // TLS 1.2 only.
        let tls12 = Reply::Hello { hrr: false, version: TLS12, cipher: 0xc02f, group: None, extensions: vec![] };
        let (v, ..) = diagnose("a", 443, &[pr(Tls13Classical, tls12.clone()), pr(PqOnly, tls12.clone()), pr(NistOnly, tls12)], &fp);
        assert_eq!(v, Verdict::NoTls13);

        // Pinned P-curves.
        let (v, _, cause, _, fixes, _, _) = diagnose("a", 443, &[pr(Tls13Classical, sh(true, SECP256R1)), pr(PqOnly, sh(true, SECP256R1)), pr(NistOnly, sh(false, SECP256R1))], &fp);
        assert_eq!(v, Verdict::NotPq);
        assert!(cause.contains("P-curves"));
        assert!(fixes[0].detail.contains("hand-written curve list"));

        // Unreachable.
        let (v, .., code) = diagnose("a", 443, &[pr(Tls13Classical, Reply::ConnectFailed { message: "refused".into() })], &fp);
        assert_eq!(code, Cause::ConnectFailed);
        assert_eq!(v, Verdict::Unreachable);

        // Rate-limited / silent: timeouts everywhere must not become "no TLS 1.3" or "broken".
        let (v, h, ..) = diagnose("a", 443, &[pr(Tls13Classical, Reply::Timeout), pr(PqOnly, Reply::Timeout), pr(NistOnly, Reply::Reset), pr(BigClassicalSplit, Reply::Reset)], &fp);
        assert_eq!(v, Verdict::Unreachable);
        assert!(h.contains("No reliable reply"));
        // …but a real TLS alert to classical hellos is a TLS answer, not silence.
        let alert = Reply::Alert { level: 2, description: 70 };
        let (v, h, .., c) = diagnose("a", 443, &[pr(Tls13Classical, alert.clone()), pr(PqOnly, alert.clone()), pr(NistOnly, alert)], &fp);
        assert_eq!(v, Verdict::NoTls13);
        assert_eq!(c, Cause::HandshakeRefused, "an alert is TLS refusing the hello, not a port without TLS");
        assert!(h.contains("refused"), "{h}");
    }

    /// A fake TLS server on loopback: answers PQ hellos with X25519MLKEM768, everything else with a retry.
    #[test]
    fn end_to_end_against_a_fake_server() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(3) {
                let mut s = stream.unwrap();
                let mut buf = vec![0u8; 4096];
                let mut got = Vec::new();
                // Read the whole record, even when the client splits it.
                while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
                    let n = s.read(&mut buf).unwrap();
                    if n == 0 {
                        break;
                    }
                    got.extend_from_slice(&buf[..n]);
                }
                let (_, shares, _, _) = read_hello(&got);
                let reply = if shares.iter().any(|(g, _)| *g == X25519_MLKEM768) { server_hello(false, TLS13, X25519_MLKEM768, true) } else { server_hello(true, TLS13, X25519_MLKEM768, false) };
                s.write_all(&echo_sid(&got, reply)).unwrap();
            }
        });
        let sni = Some("localhost".to_string());
        let hellos = probe_hellos(&sni);
        assert_eq!(probe(addr, &hellos[1].1, Send::Whole).group(), Some(X25519_MLKEM768));
        assert_eq!(probe(addr, &hellos[1].1, Send::Split(200)).group(), Some(X25519_MLKEM768), "split hellos are reassembled");
        assert!(matches!(probe(addr, &hellos[2].1, Send::Whole), Reply::Hello { hrr: true, group: Some(X25519_MLKEM768), .. }), "prefers PQ → retry");
    }

    /// Reads one ClientHello record and answers like a PQ server (or a classical one).
    fn answer_hello(s: &mut TcpStream, pq_server: bool) {
        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&buf[..n]),
            }
        }
        if got[0] != 22 {
            return;
        }
        let (_, shares, _, _) = read_hello(&got);
        let offers_pq = shares.iter().any(|(g, _)| *g == X25519_MLKEM768);
        let reply = match (pq_server, offers_pq) {
            (true, true) => server_hello(false, TLS13, X25519_MLKEM768, true),
            (true, false) => server_hello(true, TLS13, X25519_MLKEM768, false),
            (false, _) if shares.iter().any(|(g, _)| *g == X25519) => server_hello(false, TLS13, X25519, true),
            (false, _) => server_hello(true, TLS13, X25519, false),
        };
        let _ = s.write_all(&echo_sid(&got, reply));
    }

    fn read_n(s: &mut TcpStream, n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        let _ = s.read_exact(&mut b);
        b
    }

    fn read_until(s: &mut TcpStream, end: &[u8]) -> Vec<u8> {
        let mut got = Vec::new();
        let mut b = [0u8; 1];
        while !got.ends_with(end) {
            match s.read(&mut b) {
                Ok(1) => got.push(b[0]),
                _ => break,
            }
        }
        got
    }

    /// A fake plaintext server: greeting, the protocol's STARTTLS exchange, then TLS (PQ).
    pub(crate) fn fake_mail(proto: Starttls, offers_starttls: bool) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let deadline = Instant::now() + Duration::from_secs(5);
                    let ok = match proto {
                        Starttls::Smtp => {
                            let _ = s.write_all(b"220-mx.test ESMTP Postfix (Debian)\r\n220 mx.test ESMTP\r\n");
                            let ehlo = read_line(&mut s, deadline).unwrap_or_default();
                            assert!(ehlo.starts_with("EHLO "), "{ehlo}");
                            let caps = if offers_starttls { "250-mx.test\r\n250-PIPELINING\r\n250-STARTTLS\r\n250 8BITMIME\r\n" } else { "250-mx.test\r\n250 8BITMIME\r\n" };
                            let _ = s.write_all(caps.as_bytes());
                            if read_line(&mut s, deadline).unwrap_or_default() == "STARTTLS" {
                                let _ = s.write_all(b"220 2.0.0 Ready to start TLS\r\n");
                                true
                            } else {
                                false
                            }
                        }
                        Starttls::Imap => {
                            let _ = s.write_all(b"* OK [CAPABILITY IMAP4rev1 STARTTLS] Dovecot ready.\r\n");
                            let cmd = read_line(&mut s, deadline).unwrap_or_default();
                            let tag = cmd.split(' ').next().unwrap_or("").to_owned();
                            let _ = s.write_all(format!("{tag} OK Begin TLS negotiation now.\r\n").as_bytes());
                            cmd.ends_with("STARTTLS")
                        }
                        Starttls::Pop3 => {
                            let _ = s.write_all(b"+OK Dovecot ready.\r\n");
                            let ok = read_line(&mut s, deadline).unwrap_or_default() == "STLS";
                            let _ = s.write_all(b"+OK Begin TLS negotiation\r\n");
                            ok
                        }
                        Starttls::Ftp => {
                            let _ = s.write_all(b"220-Welcome to the test FTP server\r\n     See the terms of use (an RFC 959 continuation line, no code).\r\n220 (vsFTPd 3.0.5)\r\n");
                            let cmd = read_line(&mut s, deadline).unwrap_or_default();
                            let ok = cmd == "AUTH TLS" && offers_starttls;
                            let _ = s.write_all(if ok { b"234 Proceed with negotiation.\r\n".as_slice() } else { b"502 Command not implemented.\r\n".as_slice() });
                            ok
                        }
                        Starttls::Xmpp => {
                            let hdr = String::from_utf8_lossy(&read_until(&mut s, b"streams'>")).into_owned();
                            assert!(hdr.contains("to='localhost'"), "{hdr}");
                            let tls = if offers_starttls { "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls>" } else { "" };
                            let _ = s.write_all(format!("<?xml version='1.0'?><stream:stream from='localhost' id='t1' version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'><stream:features>{tls}<mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></stream:features>").as_bytes());
                            if !offers_starttls {
                                false
                            } else {
                                let ask = read_until(&mut s, b"/>");
                                assert!(String::from_utf8_lossy(&ask).contains("xmpp-tls"));
                                let _ = s.write_all(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>");
                                true
                            }
                        }
                        Starttls::Ldap => {
                            let req = read_n(&mut s, 31);
                            assert_eq!(req, starttls::ldap_starttls_request());
                            let code = if offers_starttls { 0 } else { 2 };
                            let _ = s.write_all(&[0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, code, 0x04, 0x00, 0x04, 0x00]);
                            offers_starttls
                        }
                        Starttls::Postgres => {
                            assert_eq!(read_n(&mut s, 8), starttls::PG_SSL_REQUEST);
                            let _ = s.write_all(if offers_starttls { b"S" } else { b"N" });
                            offers_starttls
                        }
                        Starttls::Mysql => {
                            let mut p = vec![10];
                            p.extend(b"8.0.36\0");
                            p.extend([1, 0, 0, 0]);
                            p.extend([0x41; 8]);
                            p.push(0);
                            let caps: u32 = if offers_starttls { starttls::CLIENT_SSL | 0x0200 | 0x8000 } else { 0x0200 | 0x8000 };
                            p.extend((caps as u16).to_le_bytes());
                            p.push(45);
                            p.extend([2, 0]);
                            p.extend(((caps >> 16) as u16).to_le_bytes());
                            p.push(21);
                            p.extend([0u8; 10]);
                            p.extend([0x42; 13]);
                            p.extend(b"caching_sha2_password\0");
                            let mut pkt = (p.len() as u32).to_le_bytes()[..3].to_vec();
                            pkt.push(0);
                            pkt.extend(p);
                            let _ = s.write_all(&pkt);
                            if offers_starttls {
                                let req = read_n(&mut s, 36);
                                assert_eq!(req[3], 1, "sequence 1");
                            }
                            offers_starttls
                        }
                        Starttls::Rdp => {
                            assert_eq!(read_n(&mut s, 19), starttls::rdp_connection_request());
                            let neg: [u8; 8] = if offers_starttls { [2, 0, 8, 0, 1, 0, 0, 0] } else { [3, 0, 8, 0, 2, 0, 0, 0] };
                            let mut cc = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0x12, 0x34, 0];
                            cc.extend(neg);
                            let _ = s.write_all(&cc);
                            offers_starttls
                        }
                    };
                    if ok {
                        answer_hello(&mut s, true);
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn starttls_every_protocol_then_the_usual_probes() {
        let opts = |p| Options { http_header: false, auth: false, starttls: StarttlsMode::On(p), all_addresses: false, ..Options::default() };
        for p in Starttls::ALL {
            let addr = fake_mail(p, true);
            let r = check_with("localhost", addr.port(), &opts(p)).unwrap_or_else(|e| panic!("{p:?}: {e}"));
            assert_eq!(r.verdict, Verdict::Pq, "{p:?}: {}", r.headline);
            assert_eq!(r.starttls, Some(p));
            assert_eq!(r.group.as_deref(), Some("X25519MLKEM768"));
            if p == Starttls::Rdp {
                assert!(!r.verify.starts_with("openssl"), "openssl has no RDP: {}", r.verify);
            } else {
                assert!(r.verify.contains(&format!("-starttls {}", p.name())), "{}", r.verify);
            }
            // The greeting names the software, and the fixes have no HTTP tunnel advice.
            match p {
                Starttls::Smtp => assert_eq!(r.fingerprint.stack.as_deref(), Some("postfix")),
                Starttls::Imap | Starttls::Pop3 => assert_eq!(r.fingerprint.stack.as_deref(), Some("dovecot")),
                Starttls::Ftp => assert_eq!(r.fingerprint.stack.as_deref(), Some("vsftpd")),
                Starttls::Mysql => assert_eq!(r.fingerprint.stack.as_deref(), Some("mysql")),
                Starttls::Postgres => assert_eq!(r.fingerprint.stack.as_deref(), Some("postgres")),
                _ => {}
            }
            assert!(!r.fixes.iter().any(|f| f.title.contains("Tunnel")));
            // A server that doesn't offer it is a clear answer.
            if p != Starttls::Imap && p != Starttls::Pop3 {
                let addr = fake_mail(p, false);
                let e = check_with("localhost", addr.port(), &opts(p)).unwrap_err();
                assert!(e.contains("STARTTLS"), "{p:?}: {e}");
            }
        }
        assert_eq!(Starttls::for_port(587), Some(Starttls::Smtp));
        assert_eq!(Starttls::for_port(993), None, "993 is TLS from the first byte");
        assert_eq!(Starttls::for_port(5432), None, "the library's Auto stays mail-only");
        assert_eq!(StarttlsMode::AutoAll.resolve(3389), Some(Starttls::Rdp));
        assert_eq!(StarttlsMode::Off.resolve(25), None);
    }

    /// The whole check through each proxy kind: every probe goes through it, the report says so.
    #[test]
    fn checks_through_http_and_socks_proxies() {
        let server = fake_tls_on("127.0.0.1:0", true).unwrap();
        for (kind, scheme) in [(net::ProxyKind::Http, "http"), (net::ProxyKind::Socks5, "socks5"), (net::ProxyKind::Socks5h, "socks5h")] {
            let (pa, rx) = net::tests::fake_proxy(kind, false);
            let opts = Options { http_header: false, auth: false, all_addresses: false, proxy: Some(Proxy::parse(&format!("{scheme}://{pa}")).unwrap()), ..Options::default() };
            let r = check_with("localhost", server.port(), &opts).unwrap();
            assert_eq!(r.verdict, Verdict::Pq, "{scheme}: {}", r.headline);
            assert_eq!(r.proxy.as_deref(), Some(format!("{scheme}://{pa}").as_str()));
            // Seven probes, all through the proxy (plus the retry-free first try).
            let asked: Vec<String> = rx.try_iter().collect();
            assert_eq!(asked.len(), 7, "{scheme}: {asked:?}");
            if kind == net::ProxyKind::Socks5 {
                assert!(asked.iter().all(|a| a.starts_with("127.0.0.1:")), "socks5 resolves locally");
                assert_eq!(r.ip.as_deref(), Some("127.0.0.1"));
            } else {
                assert!(asked.iter().all(|a| a.starts_with("localhost:")), "{scheme} lets the proxy resolve");
                assert_eq!(r.ip, None, "the address is the proxy's business");
            }
        }
    }

    /// The group survey against a server that only does SecP256r1MLKEM768: post-quantum, with the
    /// new cause code, not "not post-quantum".
    #[test]
    fn group_survey_end_to_end() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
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
                    let (_, shares, _, _) = read_hello(&got);
                    let reply = if shares.iter().any(|(g, _)| *g == SECP256R1_MLKEM768) {
                        server_hello(false, TLS13, SECP256R1_MLKEM768, true)
                    } else if shares.iter().any(|(g, _)| *g == X25519) {
                        server_hello(false, TLS13, X25519, true)
                    } else if shares.iter().all(|(g, _)| is_pq(*g)) && shares.len() == 1 && !matches!(shares[0].0, X25519_MLKEM768) {
                        vec![21, 3, 3, 0, 2, 2, 40] // only an unsupported PQ group: handshake_failure
                    } else {
                        server_hello(true, TLS13, X25519, false)
                    };
                    let _ = s.write_all(&echo_sid(&got, reply));
                });
            }
        });
        let opts = Options { http_header: false, auth: false, all_addresses: false, groups: true, ..Options::default() };
        let r = check_with("127.0.0.1", addr.port(), &opts).unwrap();
        let g = r.groups.as_ref().unwrap();
        assert_eq!(g.accepted, vec!["SecP256r1MLKEM768"]);
        assert_eq!((r.verdict, r.cause_code), (Verdict::PqWithWarning, Cause::PqOtherGroup), "{}", r.headline);
        assert!(r.headline.contains("SecP256r1MLKEM768"));
        assert!(!g.cnsa);
        // Without the survey (the library default) the same server is "not post-quantum", as in 0.1.0.
        let plain = check_with("127.0.0.1", addr.port(), &Options { groups: false, ..opts }).unwrap();
        assert!(plain.groups.is_none() && plain.verdict == Verdict::NotPq);
        let json = serde_json::to_value(&plain).unwrap();
        for k in ["groups", "trust", "audit", "middlebox", "quic", "dtls", "signatures", "proxy"] {
            assert!(json.get(k).is_none(), "{k} must not appear in 0.1.0-shaped JSON");
        }
    }

    #[test]
    fn mail_hellos_carry_no_http_alpn() {
        // smtp.fastmail.com answers HTTP ALPN with no_application_protocol (2026-10-14).
        let h = probe_hellos(&Some("mx.test".into()))[0].1.clone();
        let has = |b: &[u8]| b.windows(8).any(|w| w == b"http/1.1");
        assert!(has(&client_hello(&h)), "web hellos keep ALPN");
        assert!(!has(&client_hello(&Hello { no_alpn: true, ..h.clone() })));
        // Implicit-TLS mail and other non-HTTP ports too, not only STARTTLS: imap.fastmail.com:993
        // refused every probe offering HTTP ALPN and came out "no TLS" (2026-11-26).
        let at = |port: u16| Endpoint::direct(SocketAddr::from(([127, 0, 0, 1], port)));
        for port in [993, 995, 465, 636, 853] {
            assert!(no_http_alpn(&at(port), None), "{port}");
            assert!(!has(&hello_bytes_for(&at(port), None, &h)), "{port}: no HTTP ALPN");
        }
        for port in [443, 8443, 80] {
            assert!(!no_http_alpn(&at(port), None), "{port}");
            assert!(has(&hello_bytes_for(&at(port), None, &h)), "{port}: keeps ALPN");
        }
        assert!(no_http_alpn(&at(587), Some(Starttls::Smtp)), "STARTTLS on any port");
        assert!(!has(&hello_bytes_for(&at(587), Some(Starttls::Smtp), &h)));
    }

    #[test]
    fn mail_fixes_name_the_mail_server_settings() {
        assert!(fixes_for(Some("postfix"), false)[0].snippet.as_deref().unwrap().contains("tls_eecdh_auto_curves"));
        assert!(fixes_for(Some("dovecot"), false)[0].snippet.as_deref().unwrap().contains("ssl_curve_list"));
        assert_eq!(stack_of("mx.example.com ESMTP Postfix").as_deref(), Some("postfix"));
        assert_eq!(stack_of("* OK [CAPABILITY IMAP4rev1] Dovecot ready.").as_deref(), Some("dovecot"));
        assert_eq!(stack_of("mail.example.com Microsoft ESMTP MAIL Service ready").as_deref(), Some("exchange"));
    }

    /// A fake TLS server on one address (IPv4 or IPv6 loopback).
    fn fake_tls_on(bind: &str, pq: bool) -> Option<SocketAddr> {
        let l = TcpListener::bind(bind).ok()?;
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    answer_hello(&mut s, pq);
                });
            }
        });
        Some(addr)
    }

    /// A pool behind one address, partly upgraded: classical for the first `classical` connections,
    /// post-quantum after (what a provider mid-rollout looks like from one client).
    fn fake_pool(classical: usize) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let i = n.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                std::thread::spawn(move || {
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    answer_hello(&mut s, i >= classical);
                });
            }
        });
        addr
    }

    /// A server that asks for SecP256r1MLKEM768 when it's listed without a share, and then either
    /// takes it (`keeps_word`) or refuses a hello that carries its share.
    fn fake_asks_for_p256_hybrid(keeps_word: bool) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut s = s;
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut buf = vec![0u8; 4096];
                    let mut got = Vec::new();
                    while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
                        match s.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                        }
                    }
                    let (groups, shares, _, _) = read_hello(&got);
                    let shared = |g: u16| shares.iter().any(|(x, _)| *x == g);
                    let reply = if shared(SECP256R1_MLKEM768) {
                        if keeps_word { server_hello(false, TLS13, SECP256R1_MLKEM768, true) } else { vec![21, 3, 3, 0, 2, 2, 40] }
                    } else if groups.contains(&SECP256R1_MLKEM768) {
                        server_hello(true, TLS13, SECP256R1_MLKEM768, false)
                    } else if shared(X25519) {
                        server_hello(false, TLS13, X25519, true)
                    } else if shared(SECP256R1) {
                        server_hello(false, TLS13, SECP256R1, true)
                    } else {
                        server_hello(true, TLS13, X25519, false)
                    };
                    let _ = s.write_all(&echo_sid(&got, reply));
                });
            }
        });
        addr
    }

    #[test]
    fn a_retry_request_is_seen_through_on_the_wire() {
        // PQD-0106 end to end: the confirmation probe runs and decides.
        let quick = Options { http_header: false, auth: false, all_addresses: false, ..Options::default() };
        let r = check_with("127.0.0.1", fake_asks_for_p256_hybrid(true).port(), &quick).unwrap();
        assert_eq!((r.verdict, r.cause_code), (Verdict::PqWithWarning, Cause::PqOtherGroup), "{:?}", r.probes);
        assert!(r.probes.iter().any(|p| p.id == ProbeId::PqOtherConfirm && p.reply.group() == Some(SECP256R1_MLKEM768)));
        let r = check_with("127.0.0.1", fake_asks_for_p256_hybrid(false).port(), &quick).unwrap();
        assert_eq!((r.verdict, r.cause_code), (Verdict::NotPq, Cause::NoMlkem), "{:?}", r.probes);
        assert!(r.warnings.iter().any(|w| w.contains("isn't support")), "{:?}", r.warnings);
    }

    #[test]
    fn a_pq_answer_from_an_edge_says_the_origin_hop_is_separate() {
        let pq = vec![pr(ProbeId::Tls13Classical, sh(false, X25519)), pr(ProbeId::PqOnly, sh(false, X25519_MLKEM768)), pr(ProbeId::PqPreference, sh(true, X25519_MLKEM768))];
        let mut r = build_report("a", 443, None, pq.clone(), None, 0, 0);
        r.fingerprint.edge = Some("cloudfront".into());
        note_edge(&mut r);
        assert!(r.warnings.iter().any(|w| w.contains("cloudfront's edge") && w.contains("origin")), "{:?}", r.warnings);
        let mut plain = build_report("a", 443, None, pq, None, 0, 0);
        note_edge(&mut plain);
        assert!(!plain.warnings.iter().any(|w| w.contains("edge")));
    }

    #[test]
    fn an_ip_check_says_no_sni_was_sent() {
        // PQD-0252: by IP there is no SNI; by name there is, and no such warning.
        let quick = Options { http_header: false, auth: false, all_addresses: false, ..Options::default() };
        let r = check_with("127.0.0.1", fake_pool(0).port(), &quick).unwrap();
        assert!(r.warnings.iter().any(|w| w.contains("no server name (SNI) was sent")), "{:?}", r.warnings);
        let r = check_with("localhost", fake_pool(0).port(), &Options { family: Family::V4, ..quick }).unwrap();
        assert!(!r.warnings.iter().any(|w| w.contains("SNI")), "{:?}", r.warnings);
    }

    #[test]
    fn a_pool_mid_rollout_is_mixed_not_a_regression() {
        let quick = |reprobe| Options { http_header: false, auth: false, all_addresses: false, reprobe, ..Options::default() };
        // Off (the library default): the first answer stands.
        let r = check_with("127.0.0.1", fake_pool(7).port(), &quick(0)).unwrap();
        assert_eq!((r.verdict, r.reprobes.len()), (Verdict::NotPq, 0));
        // On: the re-check reaches an upgraded server, so it's mixed, with the evidence.
        let r = check_with("127.0.0.1", fake_pool(7).port(), &quick(2)).unwrap();
        assert_eq!(r.verdict, Verdict::Mixed, "{:?}", r.reprobes);
        assert_eq!(r.reprobes.len(), 1, "stops at the first post-quantum answer");
        assert_eq!(r.reprobes[0].group.as_deref(), Some("X25519MLKEM768"));
        assert!(r.warnings[0].contains("1 of 2 negotiated X25519MLKEM768"), "{}", r.warnings[0]);
        assert!(!is_pq_verdict(r.verdict));
        let rec = scan::Record::from_report(&r);
        assert_eq!(rec.verdict, "mixed");
        // A server that's classical every time stays notPq, with every re-check kept.
        let r = check_with("127.0.0.1", fake_pool(usize::MAX).port(), &quick(2)).unwrap();
        assert_eq!((r.verdict, r.reprobes.len()), (Verdict::NotPq, 2));
        // A post-quantum answer is never re-checked.
        let r = check_with("127.0.0.1", fake_pool(0).port(), &quick(2)).unwrap();
        assert_eq!((r.verdict, r.reprobes.len()), (Verdict::Pq, 0));
    }

    #[test]
    fn ipv6_literals_and_every_address() {
        let quick = Options { http_header: false, auth: false, ..Options::default() };
        // IPv6 loopback, bracketed or not.
        if let Some(a) = fake_tls_on("[::1]:0", true) {
            for host in ["::1", "[::1]"] {
                let r = check_with(host, a.port(), &quick).unwrap();
                assert_eq!((r.verdict, r.ip.as_deref()), (Verdict::Pq, Some("::1")), "{host}");
                assert!(r.verify.contains("-connect [::1]:"), "{}", r.verify);
            }
        }
        assert_eq!(resolve_all("[::1]", 443).unwrap(), vec!["[::1]:443".parse::<SocketAddr>().unwrap()]);
        // The merge, on its own: a PQ IPv4 address and a classical IPv6 one disagree.
        let mut r = build_report("example.test", 443, Some("192.0.2.1".into()), vec![], None, 0, 0);
        r.verdict = Verdict::Pq;
        r.cause_code = Cause::PqPreferred;
        let pq = AddressResult::of(&r);
        let classical = AddressResult { ip: "2001:db8::1".into(), verdict: Verdict::NotPq, cause_code: Cause::NoMlkem, group: None, headline: "Not post-quantum".into(), unreachable: false, tls_version: None, family: "6".into(), not_checked: false };
        let away = AddressResult { ip: "2001:db8::2".into(), verdict: Verdict::Unreachable, cause_code: Cause::ConnectFailed, group: None, headline: "x".into(), unreachable: true, tls_version: None, family: "6".into(), not_checked: false };
        merge_addresses(&mut r, vec![pq.clone(), classical, away], 9);
        assert_eq!(r.verdict, Verdict::PqWithWarning);
        assert!(r.warnings.iter().any(|w| w.contains("2001:db8::1 (no-mlkem)")), "{:?}", r.warnings);
        assert!(r.warnings.iter().any(|w| w.contains("Couldn't reach 2001:db8::2")));
        assert!(r.warnings.iter().any(|w| w.contains("first 6")));
        // Unreachable addresses alone are not a disagreement.
        let mut r2 = build_report("example.test", 443, Some("192.0.2.1".into()), vec![], None, 0, 0);
        r2.verdict = Verdict::Pq;
        r2.cause_code = Cause::PqPreferred;
        let away = AddressResult { ip: "2001:db8::2".into(), verdict: Verdict::Unreachable, cause_code: Cause::ConnectFailed, group: None, headline: "x".into(), unreachable: true, tls_version: None, family: "6".into(), not_checked: false };
        merge_addresses(&mut r2, vec![pq, away], 2);
        assert_eq!(r2.verdict, Verdict::Pq);
        // For real: "localhost" when it has both families — PQ on ::1, classical on 127.0.0.1.
        let both = resolve_all("localhost", 1).map(|a| a.iter().any(|x| x.is_ipv4()) && a.iter().any(|x| x.is_ipv6())).unwrap_or(false);
        if both {
            for _ in 0..20 {
                let Some(v4) = fake_tls_on("127.0.0.1:0", false) else { continue };
                if fake_tls_on(&format!("[::1]:{}", v4.port()), true).is_none() {
                    continue;
                }
                let r = check_with("localhost", v4.port(), &quick).unwrap();
                assert_eq!(r.addresses.len(), 2, "{:?}", r.addresses);
                assert_eq!(r.ip.as_deref(), Some("127.0.0.1"), "IPv4 gives the headline");
                assert_eq!(r.verdict, Verdict::NotPq);
                assert!(r.warnings.iter().any(|w| w.contains("Not every address")), "{:?}", r.warnings);
                assert!(r.addresses.iter().any(|a| a.ip == "::1" && a.group.as_deref() == Some("X25519MLKEM768")));
                return;
            }
            panic!("couldn't bind the same port on both loopbacks");
        }
    }

    #[test]
    fn family_filtering_and_the_ipv6_preflight() {
        let sa = |s: &str| s.parse::<SocketAddr>().unwrap();
        let addrs = vec![sa("192.0.2.1:443"), sa("192.0.2.2:443"), sa("[2001:db8::1]:443")];
        assert_eq!(filter_family("a.test", addrs.clone(), Family::Both).unwrap(), addrs);
        assert_eq!(filter_family("a.test", addrs.clone(), Family::V4).unwrap(), addrs[..2].to_vec());
        assert_eq!(filter_family("a.test", addrs.clone(), Family::V6).unwrap(), vec![addrs[2]]);
        // No AAAA: its own clear error, not a server failure; the scan names the cause.
        let e = filter_family("v4only.test", addrs[..2].to_vec(), Family::V6).unwrap_err();
        assert!(e.contains("v4only.test has no IPv6 address") && e.contains("not a server failure"), "{e}");
        assert_eq!(no_family_cause(&e), Some("no-ipv6"));
        let e = filter_family("v6only.test", vec![addrs[2]], Family::V4).unwrap_err();
        assert_eq!(no_family_cause(&e), Some("no-ipv4"));
        assert_eq!(no_family_cause("Couldn't resolve x"), None);
        assert_eq!([Family::parse("4"), Family::parse("6"), Family::parse("both"), Family::parse("5")], [Some(Family::V4), Some(Family::V6), Some(Family::Both), None]);
        assert_eq!(Family::default(), Family::Both);
        assert!(!Family::V4.includes_v6() && Family::V6.includes_v6() && Family::Both.includes_v6());

        // The preflight, as a pure decision.
        for fam in [Family::V4, Family::V6, Family::Both] {
            assert_eq!(preflight(fam, true), Preflight::Go);
        }
        assert_eq!(preflight(Family::V4, false), Preflight::Go);
        assert!(matches!(preflight(Family::V6, false), Preflight::Refuse(m) if m.contains("no IPv6 route")));
        assert!(matches!(preflight(Family::Both, false), Preflight::Ipv6NotChecked(m) if m.contains("not checked")));

        // Which IPv6 addresses need a route off this machine.
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        assert!(needs_ipv6_route(ip("2606:4700::1")));
        for local in ["::1", "fe80::1", "fd00::1", "::ffff:192.0.2.1", "192.0.2.1"] {
            assert!(!needs_ipv6_route(ip(local)), "{local}");
        }
        let v = vec![sa("192.0.2.1:443"), sa("[2001:db8::1]:443"), sa("[::1]:443")];
        assert_eq!(split_unroutable(v.clone(), None), (v.clone(), vec![]));
        assert_eq!(split_unroutable(v.clone(), Some(true)), (v.clone(), vec![]));
        assert_eq!(split_unroutable(v.clone(), Some(false)), (vec![v[0], v[2]], vec![v[1]]));
        assert_eq!(family_label("2001:db8::1"), "6");
        assert_eq!(family_label("192.0.2.1"), "4");

        // Not-checked addresses are listed with their own warning, never as a disagreement.
        let mut r = build_report("example.test", 443, Some("192.0.2.1".into()), vec![], None, 0, 0);
        r.verdict = Verdict::Pq;
        r.cause_code = Cause::PqPreferred;
        let pq = AddressResult::of(&r);
        assert_eq!(pq.family, "4");
        let skipped = AddressResult::not_checked(sa("[2001:db8::1]:443"));
        assert!(skipped.unreachable && skipped.not_checked && skipped.family == "6");
        merge_addresses(&mut r, vec![pq, skipped], 2);
        assert_eq!(r.verdict, Verdict::Pq);
        assert!(r.warnings.iter().any(|w| w.starts_with("Not checked: 2001:db8::1")), "{:?}", r.warnings);
        assert!(!r.warnings.iter().any(|w| w.contains("Couldn't reach")), "{:?}", r.warnings);
        let j = serde_json::to_value(&r.addresses).unwrap();
        assert_eq!((j[0]["family"].as_str(), j[0].get("notChecked")), (Some("4"), None));
        assert_eq!((j[1]["family"].as_str(), j[1]["notChecked"].as_bool()), (Some("6"), Some(true)));

        // An IPv6-only name with no route: not contacted at all.
        let o = Options { http_header: false, auth: false, ipv6_route: Some(false), ..Options::default() };
        let e = check_with("2001:db8::1", 443, &o).unwrap_err();
        assert!(e.starts_with("Not checked:") && e.contains("no IPv6 route"), "{e}");
        let e = check_with("192.0.2.1", 443, &Options { family: Family::V6, ..o }).unwrap_err();
        assert_eq!(no_family_cause(&e), Some("no-ipv6"), "{e}");
    }

    #[test]
    fn closed_port_is_unreachable_not_a_hang() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let r = check("127.0.0.1", port).unwrap();
        assert_eq!(r.verdict, Verdict::Unreachable);
        assert!(r.elapsed_ms < 15_000);
    }


    #[test]
    fn only_transient_dns_failures_are_retried_twice() {
        assert!(dns_transient("Couldn't resolve a.test: failed to lookup address information: Temporary failure in name resolution"));
        assert!(dns_transient("Couldn't resolve a.test: This is usually a temporary error during hostname resolution (os error 11002)"));
        assert!(!dns_transient("Couldn't resolve a.test: failed to lookup address information: Name or service not known"));
        assert!(!dns_transient("Couldn't resolve a.test: No such host is known. (os error 11001)"));
        assert_eq!(resolve_retry("127.0.0.1", 443).unwrap(), vec![SocketAddr::from(([127, 0, 0, 1], 443))]);
    }

    #[test]
    fn cause_codes_follow_the_diagnosis() {
        use ProbeId::*;
        let fp = Fingerprint::default();
        let ok = |extra: Vec<ProbeResult>| {
            let mut v = vec![pr(Tls13Classical, sh(false, X25519)), pr(NistOnly, sh(false, SECP256R1)), pr(BigClassicalSplit, sh(false, X25519))];
            v.extend(extra);
            v
        };
        let code = |p: &[ProbeResult]| diagnose("a", 443, p, &fp).6;
        assert_eq!(code(&ok(vec![pr(PqOnly, sh(false, X25519_MLKEM768)), pr(PqPreference, sh(true, X25519_MLKEM768)), pr(PqSplit, sh(false, X25519_MLKEM768))])), Cause::PqPreferred);
        assert_eq!(code(&ok(vec![pr(PqOnly, sh(false, X25519_MLKEM768)), pr(PqPreference, sh(false, X25519)), pr(PqSplit, sh(false, X25519_MLKEM768))])), Cause::Pq);
        assert_eq!(code(&ok(vec![pr(PqOnly, sh(false, X25519_MLKEM768)), pr(PqSplit, Reply::Timeout)])), Cause::PqSplitDropped);
        assert_eq!(code(&ok(vec![pr(PqOnly, sh(true, X25519)), pr(KyberDraft, sh(true, X25519))])), Cause::NoMlkem);
        assert_eq!(code(&ok(vec![pr(PqOnly, sh(true, X25519)), pr(KyberDraft, sh(false, X25519_KYBER768_DRAFT))])), Cause::KyberDraftOnly);
        assert_eq!(code(&ok(vec![pr(PqOnly, Reply::Reset)])), Cause::PqGroupRejected);
        let mut big = ok(vec![pr(PqOnly, Reply::Timeout)]);
        big[2] = pr(BigClassicalSplit, Reply::Timeout);
        assert_eq!(code(&big), Cause::LargeHelloDropped);
        assert_eq!(code(&[pr(Tls13Classical, sh(true, SECP256R1)), pr(PqOnly, sh(true, SECP256R1)), pr(NistOnly, sh(false, SECP256R1))]), Cause::PinnedNist);
        let tls12 = Reply::Hello { hrr: false, version: TLS12, cipher: 0xc02f, group: None, extensions: vec![] };
        assert_eq!(code(&[pr(Tls13Classical, tls12.clone()), pr(PqOnly, tls12.clone()), pr(NistOnly, tls12)]), Cause::Tls12Only);
        let alert = Reply::Alert { level: 2, description: 40 };
        // A NIST-hybrid-only server: refuses the browser-like hellos, asks for SecP256r1MLKEM768 on the preference probe.
        let pref = diagnose("a", 443, &[pr(Tls13Classical, alert.clone()), pr(PqOnly, alert.clone()), pr(PqPreference, sh(true, SECP256R1_MLKEM768)), pr(NistOnly, alert.clone())], &fp);
        assert_eq!((pref.0, pref.6), (Verdict::PqWithWarning, Cause::PqOtherGroup), "{}", pref.1);
        // A hello answered on any probe isn't "every hello refused": the Kyber-draft rule decides.
        assert_eq!(code(&[pr(Tls13Classical, alert.clone()), pr(KyberDraft, sh(false, X25519_KYBER768_DRAFT)), pr(NistOnly, alert.clone())]), Cause::KyberDraftOnly);
        // A classical hello that was reset isn't a refusal either.
        assert_ne!(code(&[pr(Tls13Classical, Reply::Reset), pr(NistOnly, alert.clone())]), Cause::HandshakeRefused);
        assert_eq!(code(&[pr(Tls13Classical, alert.clone()), pr(NistOnly, alert)]), Cause::HandshakeRefused);
        // No TLS at all (garbage, or an HTTP reply): NoTls.
        assert_eq!(code(&[pr(Tls13Classical, Reply::NotTls), pr(NistOnly, Reply::NotTls)]), Cause::NoTls);
        assert_eq!(code(&[pr(Tls13Classical, Reply::Timeout), pr(NistOnly, Reply::Timeout)]), Cause::NoReply);
        for c in Cause::ALL {
            assert_eq!(Cause::from_code(c.code()), Some(c));
            assert_eq!(serde_json::to_value(c).unwrap(), c.code(), "JSON and scan output use the same code");
        }
    }

    #[test]
    fn a_refused_pq_only_hello_is_seen_through_with_both_shares() {
        // PQD-1072: the PQ-only hello refused with an alert, classical hellos (the same-size one
        // too) fine. The both-shares hello decides: X25519 → no-mlkem with the HelloRetryRequest
        // warning; refused again (or not sent, as in pqdoctor-web) → pq-group-rejected as before.
        use ProbeId::*;
        let alert = Reply::Alert { level: 2, description: 40 };
        let base = vec![pr(Tls13Classical, sh(false, X25519)), pr(PqOnly, alert.clone()), pr(PqPreference, sh(false, X25519)), pr(KyberDraft, alert.clone()), pr(PqSplit, alert.clone()), pr(BigClassicalSplit, sh(false, X25519)), pr(NistOnly, sh(false, SECP256R1))];
        assert!(needs_both_shares(&base));
        let with = |both: Option<Reply>| {
            let mut v = base.clone();
            v.extend(both.map(|r| pr(PqAndClassicalShares, r)));
            build_report("a", 443, None, v, None, 0, 0)
        };
        let r = with(Some(sh(false, X25519)));
        assert_eq!((r.verdict, r.cause_code, r.group.clone()), (Verdict::NotPq, Cause::NoMlkem, None), "{}", r.cause);
        assert!(r.warnings.iter().any(|w| w.contains("HelloRetryRequest") && w.contains("RFC 8446")), "{:?}", r.warnings);
        assert!(r.cause.contains("picks X25519") && !r.fixes.is_empty(), "{}", r.cause);
        assert!(!needs_both_shares(&r.probes), "sent once");
        for still in [None, Some(alert.clone()), Some(Reply::Reset), Some(sh(true, X25519))] {
            let r = with(still.clone());
            assert_eq!((r.verdict, r.cause_code), (Verdict::Broken, Cause::PqGroupRejected), "{still:?}");
            assert!(!r.warnings.iter().any(|w| w.contains("HelloRetryRequest")), "{still:?}: {:?}", r.warnings);
        }
        // A picked group it wasn't sent a share for is invalid (conform), so never no-mlkem.
        assert_eq!(with(Some(sh(false, SECP256R1))).cause_code, Cause::PqGroupRejected);
        // Not sent: a reset (not an alert), a classical hello that failed, or a same-size control
        // that failed too (large-hello-dropped, the size).
        let mut reset = base.clone();
        reset[1] = pr(PqOnly, Reply::Reset);
        assert!(!needs_both_shares(&reset));
        let mut big = base.clone();
        big[5] = pr(BigClassicalSplit, alert.clone());
        assert!(!needs_both_shares(&big));
        let mut p384 = base.clone();
        p384[0] = pr(Tls13Classical, sh(false, SECP384R1));
        assert!(!needs_both_shares(&p384), "P-384 isn't in the PQ hello: a group question, not this one");
        // The hello itself: both shares, the PQ hello's groups.
        let h = both_shares_hello(&None);
        assert_eq!((h.groups.as_slice(), h.shares.as_slice()), (&PQ_HELLO_GROUPS[..], &[X25519_MLKEM768, X25519][..]));
        assert_eq!(serde_json::to_value(PqAndClassicalShares).unwrap(), "pqAndClassicalShares");
    }

    #[test]
    fn stack_detection() {
        assert_eq!(stack_of("nginx/1.18.0 (Ubuntu)").as_deref(), Some("nginx"));
        assert_eq!(stack_of("Apache/2.4.41 (Ubuntu)").as_deref(), Some("apache"));
        assert_eq!(stack_of("cloudflare").as_deref(), Some("cloudflare"));
        assert_eq!(stack_of("Microsoft-IIS/10.0").as_deref(), Some("iis"));
        assert_eq!(stack_of("mystery"), None);
    }


    /// Machine-readable verdicts for a host list, to compare against another TLS stack.
    /// Opt-in: FLAREBOX_PQ_FILE=<file with one host per line>.
    #[test]
    #[ignore]
    fn real_compare() {
        let list = std::fs::read_to_string(std::env::var("FLAREBOX_PQ_FILE").expect("set FLAREBOX_PQ_FILE")).unwrap();
        let hosts: Vec<String> = list.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect();
        let results: Vec<String> = std::thread::scope(|s| {
            let hs: Vec<_> = hosts
                .chunks(10)
                .map(|chunk| {
                    s.spawn(move || {
                        chunk
                            .iter()
                            .map(|h| match check(h, 443) {
                                Ok(r) => format!("{h}\t{:?}\t{}\t{}", r.verdict, r.group.unwrap_or_default(), r.headline),
                                Err(e) => format!("{h}\tError\t\t{e}"),
                            })
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            hs.into_iter().flat_map(|h| h.join().unwrap()).collect()
        });
        for r in results {
            println!("RESULT\t{r}");
        }
    }

    /// Real hosts. Opt-in: FLAREBOX_PQ_HOSTS="cloudflare.com,example.org".
    #[test]
    #[ignore]
    fn real_hosts() {
        for host in std::env::var("FLAREBOX_PQ_HOSTS").expect("set FLAREBOX_PQ_HOSTS").split(',') {
            let r = check(host, 443).unwrap();
            println!("\n== {host} ({:?}) {:?} — {}\n   {}", r.ip, r.verdict, r.headline, r.cause);
            println!("   server: {:?} stack: {:?}  {} ms", r.fingerprint.server_header, r.fingerprint.stack, r.elapsed_ms);
            for p in &r.probes {
                println!("   · {:<45} {} ({} ms)", p.label, p.summary, p.ms);
            }
            for w in &r.warnings {
                println!("   ! {w}");
            }
        }
    }
}

#[cfg(test)]
mod group_order_tests {
    use super::*;

    fn sh(hrr: bool, g: u16) -> Reply {
        Reply::Hello { hrr, version: TLS13, cipher: 0x1301, group: Some(g), extensions: vec![] }
    }

    #[test]
    fn whose_order_the_server_follows() {
        let (pq, x) = (sh(false, X25519_MLKEM768), sh(false, X25519));
        assert_eq!(read_group_order(&pq, &pq), GroupOrder::ServerOrderPq);
        assert_eq!(read_group_order(&pq, &x), GroupOrder::ClientOrder);
        assert_eq!(read_group_order(&x, &x), GroupOrder::ServerOrderClassical);
        assert_eq!(read_group_order(&x, &pq), GroupOrder::Inconsistent);
        // A retry request, another group, or no answer: not known.
        assert_eq!(read_group_order(&pq, &sh(true, SECP256R1)), GroupOrder::Unknown);
        assert_eq!(read_group_order(&sh(false, SECP256R1), &x), GroupOrder::Unknown);
        assert_eq!(read_group_order(&pq, &Reply::Timeout), GroupOrder::Unknown);
        assert_eq!(serde_json::to_value(GroupOrder::ServerOrderClassical).unwrap(), "server-order-classical");
        assert!(group_order_note(GroupOrder::ClientOrder).contains("SSL_OP_CIPHER_SERVER_PREFERENCE"));
    }

    #[test]
    fn the_classical_first_hello_mirrors_the_normal_profile() {
        let (n, c) = (normal_profile_hello(&None), classical_first_hello(&None));
        assert_eq!((n.groups[0], n.groups[1]), (X25519_MLKEM768, X25519));
        assert_eq!((c.groups[0], c.groups[1]), (X25519, X25519_MLKEM768));
        assert_eq!(n.groups[2..], c.groups[2..]);
        assert_eq!(c.shares, vec![X25519, X25519_MLKEM768]);
        // Everything but the order is the same: the same size on the wire.
        assert_eq!(client_hello(&n).len(), client_hello(&c).len());
    }
}
