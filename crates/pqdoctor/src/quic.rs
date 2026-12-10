//! The key-exchange check over QUIC v1 (RFC 9000), on UDP.
//!
//! The client Initial carries the TLS ClientHello in CRYPTO frames, with quic_transport_parameters
//! (extension 57, RFC 9001 §8.2) and ALPN h3, split across two Initial datagrams when it doesn't fit
//! in one (a post-quantum hello doesn't). Initial packets are protected with keys derived from the
//! client's Destination Connection ID (RFC 9001 §5.2: HKDF-SHA256 with the v1 salt, AES-128-GCM,
//! AES header protection), so the server's Initial can be decrypted without any key exchange and
//! its ServerHello (or HelloRetryRequest) read. Version Negotiation and Retry are handled. Like the
//! TCP probes, it never completes a handshake: it reads the server's ServerHello and stops.
//!
//! What is checked (RFC 9000 §6.2, §17.2.5.2): a Version Negotiation or Retry must be addressed
//! to our connection ID, a Version Negotiation that lists QUIC v1 is ignored, and so is a Retry
//! with no token or whose integrity tag (RFC 9001 §5.8) doesn't verify against the Destination
//! Connection ID we sent (PQD-1502). Packet numbers continue across a Retry (RFC 9000 §17.2.5.3,
//! PQD-1514). The ServerHello is checked against the hello (`crate::conform`), as over TCP.

use crate::{client_hello_message, group_name, noise, parse_server_hello, Hello, Reply, Verdict, SECP256R1, TLS13, X25519, X25519_MLKEM768};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::aes::cipher::BlockEncrypt;
use aes_gcm::aes::Aes128;
use aes_gcm::Aes128Gcm;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

pub const QUIC_V1: u32 = 0x0000_0001;
/// RFC 9001 §5.2.
pub const INITIAL_SALT_V1: [u8; 20] = [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];
/// RFC 9001 §5.8: the QUIC v1 Retry integrity key and nonce.
pub const RETRY_KEY_V1: [u8; 16] = [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e];
pub const RETRY_NONCE_V1: [u8; 12] = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];
/// RFC 9000 §14.1: a client's Initial datagrams are at least 1200 bytes; we send exactly that.
pub const MIN_DATAGRAM: usize = 1200;
/// IANA TLS ExtensionType 57.
pub const QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
/// The most CRYPTO data kept from the server's Initials: a ServerHello is a few hundred bytes, and
/// the TCP probes give up on "not TLS" at the same size.
pub const MAX_CRYPTO: usize = 64 * 1024;

// ── Variable-length integers (RFC 9000 §16) ────────────────────────────────────

pub fn varint(v: u64) -> Vec<u8> {
    match v {
        0..=63 => vec![v as u8],
        64..=16383 => (0x4000 | v as u16).to_be_bytes().to_vec(),
        16384..=1_073_741_823 => (0x8000_0000 | v as u32).to_be_bytes().to_vec(),
        _ => (0xc000_0000_0000_0000 | v).to_be_bytes().to_vec(),
    }
}

/// (value, bytes used)
pub fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let len = 1 << (first >> 6);
    let bytes = b.get(..len)?;
    let mut v = (first & 0x3f) as u64;
    for x in &bytes[1..] {
        v = (v << 8) | *x as u64;
    }
    Some((v, len))
}

// ── Initial keys (RFC 9001 §5) ─────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub struct Keys {
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

fn keys_from(secret: &[u8]) -> Keys {
    Keys {
        key: crate::auth::expand_label(secret, "quic key", b"", 16).try_into().unwrap(),
        iv: crate::auth::expand_label(secret, "quic iv", b"", 12).try_into().unwrap(),
        hp: crate::auth::expand_label(secret, "quic hp", b"", 16).try_into().unwrap(),
    }
}

/// (client, server) Initial keys for this Destination Connection ID.
pub fn initial_keys(dcid: &[u8]) -> (Keys, Keys) {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT_V1), dcid);
    let client = crate::auth::expand_label(&prk, "client in", b"", 32);
    let server = crate::auth::expand_label(&prk, "server in", b"", 32);
    (keys_from(&client), keys_from(&server))
}

fn hp_mask(hp: &[u8; 16], sample: &[u8]) -> [u8; 16] {
    let c = Aes128::new(hp.into());
    let mut block = aes_gcm::aes::Block::clone_from_slice(&sample[..16]);
    c.encrypt_block(&mut block);
    block.into()
}

fn nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut n = *iv;
    for (i, b) in pn.to_be_bytes().iter().enumerate() {
        n[4 + i] ^= b;
    }
    n
}

/// Protects a long-header packet: `header` ends with the (unprotected) packet number, which is
/// `pn_len` bytes long; `payload` is the plaintext frames.
pub fn seal(keys: &Keys, header: &[u8], pn_len: usize, pn: u64, payload: &[u8]) -> Vec<u8> {
    let cipher = Aes128Gcm::new((&keys.key).into());
    let ct = cipher.encrypt((&nonce(&keys.iv, pn)).into(), Payload { msg: payload, aad: header }).expect("AES-GCM seal");
    let mut out = header.to_vec();
    out.extend(&ct);
    let pn_offset = header.len() - pn_len;
    // The sample starts 4 bytes after the start of the packet number (RFC 9001 §5.4.2).
    let sample_at = pn_offset + 4;
    let mask = hp_mask(&keys.hp, &out[sample_at..sample_at + 16]);
    out[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        out[pn_offset + i] ^= mask[1 + i];
    }
    out
}

/// The client Initial packet (unpadded datagram content is padded inside the frames to `min`).
pub fn client_initial(keys: &Keys, dcid: &[u8], scid: &[u8], token: &[u8], pn: u32, frames: &[u8], min: usize) -> Vec<u8> {
    let pn_len = 4;
    let mut head = vec![0xc0 | (pn_len as u8 - 1)];
    head.extend(QUIC_V1.to_be_bytes());
    head.push(dcid.len() as u8);
    head.extend(dcid);
    head.push(scid.len() as u8);
    head.extend(scid);
    head.extend(varint(token.len() as u64));
    head.extend(token);
    // Length (2-byte varint) covers the packet number, the payload and the 16-byte tag.
    let fixed = head.len() + 2 + pn_len + 16;
    let payload_len = frames.len().max(min.saturating_sub(fixed)).max(4);
    let mut payload = frames.to_vec();
    payload.resize(payload_len, 0); // PADDING frames
    head.extend((0x4000u16 | (pn_len + payload_len + 16) as u16).to_be_bytes());
    head.extend(pn.to_be_bytes());
    seal(keys, &head, pn_len, pn as u64, &payload)
}

/// A CRYPTO frame.
pub fn crypto_frame(offset: u64, data: &[u8]) -> Vec<u8> {
    let mut f = vec![0x06];
    f.extend(varint(offset));
    f.extend(varint(data.len() as u64));
    f.extend(data);
    f
}

/// The client's transport parameters (RFC 9000 §18.2): flow-control limits a browser would send,
/// and initial_source_connection_id, which servers require.
pub fn transport_parameters(scid: &[u8]) -> Vec<u8> {
    let mut tp = Vec::new();
    let mut param = |id: u64, v: &[u8]| {
        tp.extend(varint(id));
        tp.extend(varint(v.len() as u64));
        tp.extend(v);
    };
    param(0x01, &varint(30_000)); // max_idle_timeout (ms)
    param(0x03, &varint(1472)); // max_udp_payload_size
    param(0x04, &varint(1 << 20)); // initial_max_data
    param(0x05, &varint(1 << 18)); // initial_max_stream_data_bidi_local
    param(0x06, &varint(1 << 18)); // initial_max_stream_data_bidi_remote
    param(0x07, &varint(1 << 18)); // initial_max_stream_data_uni
    param(0x08, &varint(100)); // initial_max_streams_bidi
    param(0x09, &varint(100)); // initial_max_streams_uni
    param(0x0f, scid); // initial_source_connection_id
    tp
}

/// The QUIC ClientHello: TLS 1.3 only, no session id, TLS 1.3 suites, ALPN h3, transport parameters.
pub fn quic_hello(sni: &Option<String>, groups: &[u16], shares: &[u16], scid: &[u8]) -> Hello {
    Hello {
        sni: sni.clone(),
        versions: vec![TLS13],
        groups: groups.to_vec(),
        shares: shares.to_vec(),
        suites: Some(vec![0x1301, 0x1302, 0x1303]),
        sigalgs: Some(crate::PROBE_SIGALGS.to_vec()),
        alpn: Some(vec!["h3".into()]),
        empty_session_id: true,
        extra_extensions: vec![(QUIC_TRANSPORT_PARAMETERS, transport_parameters(scid))],
        ..Default::default()
    }
}

/// The ClientHello's CRYPTO data as one or two Initial datagrams of `MIN_DATAGRAM` bytes,
/// numbered from `first_pn` (0 on a connection's first attempt; after a Retry, the next unused
/// number: RFC 9000 §17.2.5.3 forbids resetting it).
pub fn client_datagrams(keys: &Keys, dcid: &[u8], scid: &[u8], token: &[u8], ch: &[u8], first_pn: u32) -> Vec<Vec<u8>> {
    // What one Initial can hold: 1200 − header − length − pn − tag − CRYPTO frame header.
    let head = 1 + 4 + 1 + dcid.len() + 1 + scid.len() + varint(token.len() as u64).len() + token.len() + 2 + 4;
    let room = MIN_DATAGRAM - head - 16 - 1 - 4 - 2;
    let mut out = Vec::new();
    let mut off = 0;
    let mut pn = first_pn;
    while off < ch.len() {
        let n = (ch.len() - off).min(room);
        out.push(client_initial(keys, dcid, scid, token, pn, &crypto_frame(off as u64, &ch[off..off + n]), MIN_DATAGRAM));
        off += n;
        pn += 1;
    }
    out
}

// ── The server's packets ───────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq)]
pub enum Packet {
    /// A decrypted Initial: its frames, and the server's connection ID.
    Initial { frames: Vec<u8>, scid: Vec<u8> },
    /// `dcid`: who it's addressed to (must be our source connection ID).
    Retry { dcid: Vec<u8>, scid: Vec<u8>, token: Vec<u8> },
    VersionNegotiation { dcid: Vec<u8>, versions: Vec<u32> },
    /// Handshake / 0-RTT / anything we can't (or needn't) decrypt.
    Other,
    /// An Initial that wouldn't decrypt.
    Undecryptable,
}

/// The Retry's integrity tag (RFC 9001 §5.8): AES-128-GCM with the v1 key and nonce, no
/// plaintext, over the pseudo-packet (ODCID length, ODCID, the Retry without its tag).
pub fn retry_tag(odcid: &[u8], retry_without_tag: &[u8]) -> [u8; 16] {
    let mut aad = Vec::with_capacity(1 + odcid.len() + retry_without_tag.len());
    aad.push(odcid.len() as u8);
    aad.extend(odcid);
    aad.extend(retry_without_tag);
    let cipher = Aes128Gcm::new((&RETRY_KEY_V1).into());
    let t = cipher.encrypt((&RETRY_NONCE_V1).into(), Payload { msg: &[], aad: &aad }).expect("AES-GCM tag");
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&t);
    tag
}

/// Whether a whole Retry packet (tag last) carries a valid integrity tag for `odcid`.
pub fn retry_tag_ok(odcid: &[u8], retry: &[u8]) -> bool {
    retry.len() >= 16 && {
        let (body, tag) = retry.split_at(retry.len() - 16);
        // Not secret, but no reason to compare it any other way.
        retry_tag(odcid, body).iter().zip(tag).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
    }
}

/// Splits a datagram into its (coalesced) packets and opens the Initials with `server` keys.
/// Retry integrity tags aren't checked here (no ODCID); see `parse_datagram_for`.
pub fn parse_datagram(server: &Keys, d: &[u8]) -> Vec<Packet> {
    parse_datagram_for(server, None, d)
}

/// `parse_datagram`, and with `odcid` (the Destination Connection ID the client sent) a Retry
/// whose integrity tag doesn't verify is dropped (`Packet::Other`): RFC 9000 §17.2.5.2.
pub fn parse_datagram_for(server: &Keys, odcid: Option<&[u8]>, d: &[u8]) -> Vec<Packet> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < d.len() {
        let b = &d[p..];
        if b[0] & 0x80 == 0 {
            out.push(Packet::Other); // short header: can't be ours yet
            break;
        }
        let Some(version) = b.get(1..5).map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]])) else { break };
        let Some(&dl) = b.get(5) else { break };
        let dcid_end = 6 + dl as usize;
        let Some(&sl) = b.get(dcid_end) else { break };
        let dcid = b[6..dcid_end].to_vec();
        let scid = match b.get(dcid_end + 1..dcid_end + 1 + sl as usize) {
            Some(s) => s.to_vec(),
            None => break,
        };
        let mut q = dcid_end + 1 + sl as usize;
        if version == 0 {
            let versions = b[q..].chunks(4).filter(|c| c.len() == 4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]])).collect();
            out.push(Packet::VersionNegotiation { dcid, versions });
            break;
        }
        let typ = (b[0] >> 4) & 3;
        if typ == 3 {
            if b.len() < q + 16 {
                break;
            }
            if odcid.is_some_and(|o| !retry_tag_ok(o, b)) {
                out.push(Packet::Other);
            } else {
                out.push(Packet::Retry { dcid, scid, token: b[q..b.len() - 16].to_vec() });
            }
            break;
        }
        if typ == 0 {
            let Some((tl, n)) = read_varint(&b[q..]) else { break };
            q += n + tl as usize;
        }
        let Some((len, n)) = b.get(q..).and_then(read_varint) else { break };
        q += n;
        let end = q + len as usize;
        if end > b.len() {
            break;
        }
        if typ == 0 {
            out.push(open_initial(server, &b[..end], q).unwrap_or(Packet::Undecryptable));
            if let Some(Packet::Initial { scid: s, .. }) = out.last_mut() {
                *s = scid.clone();
            }
        } else {
            out.push(Packet::Other);
        }
        p += end;
    }
    out
}

/// Removes header protection and decrypts one Initial whose packet number starts at `pn_offset`.
pub fn open_initial(keys: &Keys, pkt: &[u8], pn_offset: usize) -> Option<Packet> {
    let sample = pkt.get(pn_offset + 4..pn_offset + 20)?;
    let mask = hp_mask(&keys.hp, sample);
    let mut head = pkt[..pn_offset + 4].to_vec();
    head[0] ^= mask[0] & 0x0f;
    let pn_len = (head[0] & 3) as usize + 1;
    let mut pn = 0u64;
    for i in 0..pn_len {
        head[pn_offset + i] ^= mask[1 + i];
        pn = (pn << 8) | head[pn_offset + i] as u64;
    }
    head.truncate(pn_offset + pn_len);
    let cipher = Aes128Gcm::new((&keys.key).into());
    let frames = cipher.decrypt((&nonce(&keys.iv, pn)).into(), Payload { msg: &pkt[pn_offset + pn_len..], aad: &head }).ok()?;
    Some(Packet::Initial { frames, scid: vec![] })
}

/// What the frames of the server's Initials carried so far.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Frames {
    /// CRYPTO data by offset.
    pub crypto: BTreeMap<u64, Vec<u8>>,
    /// CONNECTION_CLOSE: (error code, reason).
    pub close: Option<(u64, String)>,
    /// CRYPTO data that would have gone past `MAX_CRYPTO` (dropped, not kept).
    pub overflow: bool,
    /// Bytes kept in `crypto`.
    kept: usize,
}

impl Frames {
    pub fn add(&mut self, f: &[u8]) {
        let mut p = 0;
        while p < f.len() {
            let Some((typ, n)) = read_varint(&f[p..]) else { return };
            p += n;
            let mut next = || -> Option<u64> {
                let (v, n) = read_varint(f.get(p..)?)?;
                p += n;
                Some(v)
            };
            match typ {
                0x00 | 0x01 => {} // PADDING, PING
                0x02 | 0x03 => {
                    // ACK: largest, delay, range count, first range, ranges, [ECN counts]
                    let (Some(_), Some(_), Some(count), Some(_)) = (next(), next(), next(), next()) else { return };
                    for _ in 0..count.min(256) * 2 {
                        if next().is_none() {
                            return;
                        }
                    }
                    if typ == 0x03 {
                        for _ in 0..3 {
                            next();
                        }
                    }
                }
                0x06 => {
                    let (Some(off), Some(len)) = (next(), next()) else { return };
                    let Some(d) = f.get(p..p + len as usize) else { return };
                    p += len as usize;
                    // Bounded: data past MAX_CRYPTO, or more than MAX_CRYPTO kept in all (a server
                    // resending overlapping pieces), is dropped and the reply becomes "invalid".
                    if off.saturating_add(len) > MAX_CRYPTO as u64 || self.kept + d.len() > MAX_CRYPTO {
                        self.overflow = true;
                        continue;
                    }
                    // A resend at the same offset keeps the longer piece.
                    if self.crypto.get(&off).is_some_and(|old| old.len() >= d.len()) {
                        continue;
                    }
                    if let Some(old) = self.crypto.insert(off, d.to_vec()) {
                        self.kept -= old.len();
                    }
                    self.kept += d.len();
                }
                0x1c | 0x1d => {
                    let Some(code) = next() else { return };
                    if typ == 0x1c {
                        next(); // frame type
                    }
                    let Some(rl) = next() else { return };
                    let reason = f.get(p..p + rl as usize).map(|r| String::from_utf8_lossy(r).into_owned()).unwrap_or_default();
                    self.close = Some((code, reason));
                    return;
                }
                _ => return, // nothing else belongs in an Initial
            }
        }
    }

    /// The contiguous CRYPTO stream from offset 0.
    pub fn stream(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (off, d) in &self.crypto {
            let off = *off as usize;
            if off > out.len() {
                break;
            }
            if off + d.len() > out.len() {
                out.extend_from_slice(&d[out.len() - off..]);
            }
        }
        out
    }

    /// The ServerHello / HelloRetryRequest, or the TLS alert inside a CONNECTION_CLOSE.
    pub fn reply(&self) -> Option<Reply> {
        let s = self.stream();
        if s.len() >= 4 {
            let len = u32::from_be_bytes([0, s[1], s[2], s[3]]) as usize;
            if s.len() >= 4 + len {
                return Some(parse_server_hello(&s[..4 + len]).unwrap_or(Reply::Invalid { reason: "a malformed ServerHello (its lengths don't add up)".into() }));
            }
            if 4 + len > MAX_CRYPTO {
                return Some(Reply::Invalid { reason: format!("a {}-byte first handshake message: over {} KiB, not a ServerHello", 4 + len, MAX_CRYPTO / 1024) });
            }
        }
        if self.overflow && self.close.is_none() {
            return Some(Reply::Invalid { reason: format!("over {} KiB of CRYPTO data without a ServerHello", MAX_CRYPTO / 1024) });
        }
        match &self.close {
            // RFC 9001 §4.8: CRYPTO_ERROR 0x0100 + the TLS alert.
            Some((code, _)) if (0x0100..=0x01ff).contains(code) => Some(Reply::Alert { level: 2, description: (*code - 0x100) as u8 }),
            Some((code, reason)) => Some(Reply::ConnectFailed { message: format!("QUIC CONNECTION_CLOSE 0x{code:x}{}", if reason.is_empty() { String::new() } else { format!(": {reason}") }) }),
            None => None,
        }
    }
}

// ── The check ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuicProbe {
    pub label: String,
    pub reply: Reply,
    pub summary: String,
    pub ms: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct QuicReport {
    pub host: String,
    pub port: u16,
    pub ip: Option<String>,
    pub verdict: Verdict,
    pub headline: String,
    /// quic-pq-preferred | quic-pq | quic-no-mlkem | quic-hello-rejected | quic-no-reply | quic-version | quic-skipped
    pub cause_code: String,
    pub group: Option<String>,
    pub prefers_pq: bool,
    /// The server answered with a Retry first (address validation).
    pub retry: bool,
    /// Versions offered in a Version Negotiation packet, if the server sent one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub version_negotiation: Vec<String>,
    pub probes: Vec<QuicProbe>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub elapsed_ms: u64,
}

impl QuicReport {
    pub fn skipped(host: &str, port: u16, why: &str) -> QuicReport {
        QuicReport {
            host: host.into(),
            port,
            ip: None,
            verdict: Verdict::Unreachable,
            headline: "QUIC not checked".into(),
            cause_code: "quic-skipped".into(),
            group: None,
            prefers_pq: false,
            retry: false,
            version_negotiation: vec![],
            probes: vec![],
            note: Some(why.into()),
            elapsed_ms: 0,
        }
    }
}

fn version_name(v: u32) -> String {
    match v {
        0x0000_0001 => "QUIC v1".into(),
        0x6b33_43cf => "QUIC v2".into(),
        v if v & 0xff00_0000 == 0xff00_0000 => format!("draft-{}", v & 0xff),
        v => format!("0x{v:08x}"),
    }
}

/// One exchange: send the hello's Initials, read until a ServerHello, a close or the deadline.
/// Follows one Retry. Returns the reply, whether a Retry came, and any Version Negotiation list.
pub fn exchange(sock: &UdpSocket, sni: &Option<String>, groups: &[u16], shares: &[u16], timeout: Duration) -> (Reply, bool, Vec<u32>) {
    let mut dcid = noise(8);
    let scid = noise(8);
    let sent = quic_hello(sni, groups, shares, &scid);
    let hello = client_hello_message(&sent);
    let mut token = Vec::new();
    let mut retried = false;
    let mut next_pn = 0u32;
    'attempt: loop {
        let (client, server) = initial_keys(&dcid);
        let datagrams = client_datagrams(&client, &dcid, &scid, &token, &hello, next_pn);
        next_pn += datagrams.len() as u32;
        for d in datagrams {
            if let Err(e) = sock.send(&d) {
                return (Reply::ConnectFailed { message: e.to_string() }, retried, vec![]);
            }
        }
        let deadline = Instant::now() + timeout;
        let mut frames = Frames::default();
        let mut buf = vec![0u8; 65536];
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return (Reply::Timeout, retried, vec![]);
            }
            let _ = sock.set_read_timeout(Some(left));
            let n = match sock.recv(&mut buf) {
                Ok(n) => n,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return (Reply::Timeout, retried, vec![]),
                // ICMP port unreachable surfaces as a reset on the connected socket.
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset || e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    return (Reply::ConnectFailed { message: "nothing listening on that UDP port (ICMP port unreachable)".into() }, retried, vec![])
                }
                Err(e) => return (Reply::ConnectFailed { message: e.to_string() }, retried, vec![]),
            };
            // The Retry's tag is checked against the DCID this attempt sent (RFC 9001 §5.8).
            for pkt in parse_datagram_for(&server, Some(&dcid), &buf[..n]) {
                match pkt {
                    // RFC 9000 §6.2: one addressed to someone else, or that lists the version we
                    // sent (a spoofed or stale one), is ignored, never "no QUIC v1".
                    Packet::VersionNegotiation { dcid: to, versions } if to == scid && !versions.contains(&QUIC_V1) => return (Reply::NotTls, retried, versions),
                    Packet::VersionNegotiation { .. } => {}
                    // RFC 9000 §17.2.5.2: a Retry with no token, or not for us, is dropped (and
                    // one with a bad integrity tag never gets here).
                    Packet::Retry { dcid: to, scid: new, token: t } if !retried && to == scid && !t.is_empty() => {
                        retried = true;
                        dcid = new;
                        token = t;
                        continue 'attempt;
                    }
                    Packet::Initial { frames: f, .. } => frames.add(&f),
                    _ => {}
                }
            }
            if let Some(r) = frames.reply() {
                // A ServerHello the hello makes impossible (a group with no key share, a retry for
                // a share it already had) is invalid, never the group it names.
                return (crate::conform(&sent, r), retried, vec![]);
            }
        }
    }
}

fn summarize(r: &Reply) -> String {
    match r {
        Reply::NotTls => "Version Negotiation: QUIC v1 not supported".into(),
        other => crate::summarize(other),
    }
}

/// The QUIC check against one address: classical, PQ-only and PQ-preference hellos.
pub fn check_addr(host: &str, port: u16, addr: SocketAddr) -> QuicReport {
    let started = Instant::now();
    let is_ip = host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>().is_ok();
    let sni = (!is_ip).then(|| host.to_string());
    let mut report = QuicReport { ip: Some(addr.ip().to_string()), ..QuicReport::skipped(host, port, "") };
    report.note = None;
    let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
    let fresh = || UdpSocket::bind(bind).and_then(|s| s.connect(addr).map(|_| s));
    // Every attempt gets its own socket; one that can't be opened is reported, never shared.
    match fresh() {
        Ok(_) => {}
        Err(e) => {
            report.headline = "Couldn't open a UDP socket".into();
            report.note = Some(e.to_string());
            report.cause_code = "quic-no-reply".into();
            return report;
        }
    };
    let plan: [(&str, &[u16], &[u16]); 3] = [
        ("QUIC, classical groups", &[X25519, SECP256R1], &[X25519]),
        ("QUIC, only an X25519MLKEM768 key share", &[X25519_MLKEM768, X25519, SECP256R1], &[X25519_MLKEM768]),
        ("QUIC, X25519 share, ML-KEM listed first", &[X25519_MLKEM768, crate::SECP256R1_MLKEM768, crate::SECP384R1_MLKEM1024, X25519, SECP256R1], &[X25519]),
    ];
    for (i, (label, groups, shares)) in plan.iter().enumerate() {
        if i > 0 {
            std::thread::sleep(Duration::from_millis(150));
        }
        let t = Instant::now();
        // A fresh UDP socket (a new source port) for every attempt: the previous connection is
        // never closed, and load balancers that track connections by address and port drop new
        // Initials from a port that already has one — which looked like "rejects the PQ hello".
        let attempt = || match fresh() {
            Ok(s) => exchange(&s, &sni, groups, shares, Duration::from_secs(3)),
            Err(e) => (Reply::ConnectFailed { message: format!("couldn't open a UDP socket: {e}") }, false, vec![]),
        };
        let (mut r, mut retry, mut vn) = attempt();
        // A lost datagram must not read as "breaks on post-quantum": the PQ hello spans two
        // Initial datagrams, so it's retried twice more (backing off); a middlebox that really drops
        // it drops it every time. The others are retried once.
        let tries = if i == 1 { 2 } else { 1 };
        for n in 0..tries {
            if !matches!(r, Reply::Timeout) {
                break;
            }
            std::thread::sleep(Duration::from_millis(700 * (n as u64 + 1)));
            (r, retry, vn) = attempt();
        }
        report.retry |= retry;
        if !vn.is_empty() {
            report.version_negotiation = vn.iter().map(|v| version_name(*v)).collect();
        }
        report.probes.push(QuicProbe { label: label.to_string(), summary: summarize(&r), reply: r.clone(), ms: t.elapsed().as_millis() as u64 });
        // No QUIC at all: the other two would only time out too.
        if i == 0 && (r.silent() || matches!(r, Reply::NotTls)) {
            break;
        }
    }
    diagnose(&mut report);
    report.elapsed_ms = started.elapsed().as_millis() as u64;
    report
}

/// Verdict from the probes (no I/O).
pub fn diagnose(r: &mut QuicReport) {
    let get = |i: usize| r.probes.get(i).map(|p| p.reply.clone());
    let pq = get(1).and_then(|x| x.group()).filter(|g| crate::is_pq(*g));
    r.prefers_pq = matches!(get(2), Some(Reply::Hello { hrr: true, group: Some(g), .. }) if crate::is_pq(g));
    let (verdict, headline, code) = if !r.version_negotiation.is_empty() {
        (Verdict::Unreachable, format!("No QUIC v1 (the server offers {})", r.version_negotiation.join(", ")), "quic-version")
    } else if let Some(g) = pq {
        (Verdict::Pq, format!("Post-quantum over QUIC: negotiates {}", group_name(g)), if r.prefers_pq { "quic-pq-preferred" } else { "quic-pq" })
    } else if let Some(g) = get(2).and_then(|x| x.group()).filter(|g| crate::is_pq(*g) && *g != X25519_MLKEM768) {
        // Asked for a NIST-curve hybrid on the preference probe, but not X25519MLKEM768.
        (Verdict::PqWithWarning, format!("Post-quantum over QUIC only with {}", group_name(g)), "quic-pq-other-group")
    } else if get(0).is_some_and(|x| x.silent()) {
        (Verdict::Unreachable, "No QUIC answer on this UDP port".into(), "quic-no-reply")
    } else if get(0).is_some_and(|x| x.is_hello()) && get(1).is_some_and(|x| x.failed()) {
        (Verdict::Broken, "QUIC works, but the post-quantum hello fails".into(), "quic-hello-rejected")
    } else if get(0).is_some_and(|x| x.is_hello()) {
        let picked = get(1).and_then(|x| x.group()).map(group_name).unwrap_or_else(|| "a classical group".into());
        (Verdict::NotPq, format!("Not post-quantum over QUIC: asks for {picked}"), "quic-no-mlkem")
    } else {
        (Verdict::Unreachable, format!("QUIC handshake refused ({})", get(0).map(|x| summarize(&x)).unwrap_or_default()), "quic-no-reply")
    };
    r.verdict = verdict;
    r.headline = headline;
    r.cause_code = code.into();
    r.group = pq.or_else(|| (code == "quic-pq-other-group").then(|| get(2).and_then(|x| x.group())).flatten()).map(group_name);
}

/// `pqdoctor quic host[:port]`: the first address (IPv4 first).
pub fn check(host: &str, port: u16) -> Result<QuicReport, String> {
    let host = crate::host_input(host)?.ascii;
    let bare = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let addr = match bare.parse::<std::net::IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => {
            let mut a: Vec<SocketAddr> = (bare.as_str(), port).to_socket_addrs().map_err(|e| format!("Couldn't resolve {host}: {e}"))?.collect();
            a.sort_by_key(|x| x.is_ipv6());
            *a.first().ok_or(format!("{host} has no addresses"))?
        }
    };
    Ok(check_addr(&bare, port, addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    /// RFC 9001 Appendix A: keys from DCID 0x8394c8f03e515708.
    #[test]
    fn rfc9001_a1_keys() {
        let (c, s) = initial_keys(&h("8394c8f03e515708"));
        assert_eq!(c.key.to_vec(), h("1f369613dd76d5467730efcbe3b1a22d"));
        assert_eq!(c.iv.to_vec(), h("fa044b2f42a3fd3b46fb255c"));
        assert_eq!(c.hp.to_vec(), h("9f50449e04a0e810283a1e9933adedd2"));
        assert_eq!(s.key.to_vec(), h("cf3a5331653c364c88f0f379b6067e37"));
        assert_eq!(s.iv.to_vec(), h("0ac1493ca1905853b0bba03e"));
        assert_eq!(s.hp.to_vec(), h("c206b8d9b9f0f37644430b490eeaa314"));
    }

    const A2_CRYPTO: &str = "060040f1010000ed0303ebf8fa56f129 39b9584a3896472ec40bb863cfd3e868
   04fe3a47f06a2b69484c000004130113 02010000c000000010000e00000b6578
   616d706c652e636f6dff01000100000a 00080006001d00170018001000070005
   04616c706e0005000501000000000033 00260024001d00209370b2c9caa47fba
   baf4559fedba753de171fa71f50f1ce1 5d43e994ec74d748002b000302030400
   0d0010000e0403050306030203080408 050806002d00020101001c0002400100
   3900320408ffffffffffffffff050480 00ffff07048000ffff08011001048000
   75300901100f088394c8f03e51570806 048000ffff";

    /// RFC 9001 A.2: the client Initial, byte for byte (first and last 16 bytes of 1200).
    #[test]
    fn rfc9001_a2_client_initial() {
        let (c, _) = initial_keys(&h("8394c8f03e515708"));
        let mut payload = h(A2_CRYPTO);
        payload.resize(1162, 0);
        let header = h("c300000001088394c8f03e5157080000449e00000002");
        let pkt = seal(&c, &header, 4, 2, &payload);
        assert_eq!(pkt.len(), 1200);
        assert_eq!(pkt[..32].to_vec(), h("c000000001088394c8f03e5157080000 449e7b9aec34d1b1c98dd7689fb8ec11"));
        assert_eq!(pkt[1184..].to_vec(), h("e221af44860018ab0856972e194cd934"));
        // Our own builder, given the same pieces, produces the same packet.
        let built = client_initial(&c, &h("8394c8f03e515708"), &[], &[], 2, &h(A2_CRYPTO), 1200);
        assert_eq!(built, pkt);
    }

    /// RFC 9001 A.3: the server Initial decrypts to the ACK + CRYPTO(ServerHello) payload.
    #[test]
    fn rfc9001_a3_server_initial() {
        let (_, s) = initial_keys(&h("8394c8f03e515708"));
        let pkt = h("cf000000010008f067a5502a4262b500 4075c0d95a482cd0991cd25b0aac406a
   5816b6394100f37a1c69797554780bb3 8cc5a99f5ede4cf73c3ec2493a1839b3
   dbcba3f6ea46c5b7684df3548e7ddeb9 c3bf9c73cc3f3bded74b562bfb19fb84
   022f8ef4cdd93795d77d06edbb7aaf2f 58891850abbdca3d20398c276456cbc4
   2158407dd074ee");
        let packets = parse_datagram(&s, &pkt);
        let Packet::Initial { frames, scid } = &packets[0] else { panic!("{packets:?}") };
        assert_eq!(scid, &h("f067a5502a4262b5"));
        assert_eq!(frames, &h("02000000000600405a020000560303ee fce7f7b37ba1d1632e96677825ddf739
   88cfc79825df566dc5430b9a045a1200 130100002e00330024001d00209d3c94
   0d89690b84d08a60993c144eca684d10 81287c834d5311bcf32bb9da1a002b00
   020304"));
        let mut f = Frames::default();
        f.add(frames);
        match f.reply().unwrap() {
            Reply::Hello { hrr, version, cipher, group, .. } => assert_eq!((hrr, version, cipher, group), (false, TLS13, 0x1301, Some(X25519))),
            r => panic!("{r:?}"),
        }
    }

    #[test]
    fn varints_retry_vn_and_close() {
        for v in [0u64, 37, 63, 64, 15293, 16383, 16384, 494878333, 1 << 40] {
            let e = varint(v);
            assert_eq!(read_varint(&e), Some((v, e.len())));
        }
        assert_eq!(read_varint(&h("9d7f3e7d")), Some((494878333, 4)), "RFC 9000 A.1");
        // RFC 9001 A.4 Retry.
        let (_, s) = initial_keys(&h("8394c8f03e515708"));
        let retry = h("ff000000010008f067a5502a4262b574 6f6b656e04a265ba2eff4d829058fb3f 0f2496ba");
        assert_eq!(parse_datagram(&s, &retry), vec![Packet::Retry { dcid: vec![], scid: h("f067a5502a4262b5"), token: b"token".to_vec() }]);
        // Its integrity tag verifies against the ODCID it answers, and against no other.
        assert!(retry_tag_ok(&h("8394c8f03e515708"), &retry));
        assert_eq!(parse_datagram_for(&s, Some(&h("8394c8f03e515708")), &retry), parse_datagram(&s, &retry));
        assert!(!retry_tag_ok(&h("8394c8f03e515709"), &retry));
        assert_eq!(parse_datagram_for(&s, Some(&h("8394c8f03e515709")), &retry), vec![Packet::Other]);
        let mut bad = retry.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(!retry_tag_ok(&h("8394c8f03e515708"), &bad));
        let vn = h("80 00000000 08 0000000000000000 08 0000000000000000 00000001 ff00001d");
        assert_eq!(parse_datagram(&s, &vn), vec![Packet::VersionNegotiation { dcid: vec![0; 8], versions: vec![1, 0xff00001d] }]);
        let mut f = Frames::default();
        f.add(&[0x1c, 0x41, 0x28, 0x06, 0x00]); // CONNECTION_CLOSE CRYPTO_ERROR handshake_failure
        assert_eq!(f.reply(), Some(Reply::Alert { level: 2, description: 40 }));
    }

    #[test]
    fn a_pq_hello_needs_two_initials() {
        let scid = noise(8);
        let dcid = noise(8);
        let (c, s) = initial_keys(&dcid);
        let ch = client_hello_message(&quic_hello(&Some("example.org".into()), &[X25519_MLKEM768, X25519], &[X25519_MLKEM768], &scid));
        assert!(ch.len() > 1300);
        let dgs = client_datagrams(&c, &dcid, &scid, &[], &ch, 0);
        assert_eq!(dgs.len(), 2);
        assert!(dgs.iter().all(|d| d.len() == MIN_DATAGRAM));
        // The server side (same keys, client direction) reassembles the hello.
        let _ = s;
        let mut f = Frames::default();
        for d in &dgs {
            // pn offset: 1 + 4 + 1 + 8 + 1 + 8 + 1 (token len) + 2 (length)
            let Some(Packet::Initial { frames, .. }) = open_initial(&c, d, 26) else { panic!() };
            f.add(&frames);
        }
        assert_eq!(f.stream(), ch);
        let ext = crate::client_hello(&quic_hello(&None, &[X25519], &[X25519], &scid));
        assert!(ext.windows(2).any(|w| w == [0x00, 0x39]), "quic_transport_parameters present");
        assert!(ext.windows(3).any(|w| w == [0x02, b'h', b'3']), "ALPN h3");
    }

    /// A fake QUIC server on loopback: decrypts our Initials, reassembles the ClientHello, and
    /// answers with a ServerHello picking X25519MLKEM768 when offered (else an HRR asking for it).
    #[test]
    fn every_attempt_comes_from_a_new_source_port() {
        // A server that never answers: the classical probe is tried twice, each from its own port.
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        let ports = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
        let seen = ports.clone();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 2048];
            while let Ok((_, from)) = sock.recv_from(&mut buf) {
                seen.lock().unwrap().insert(from.port());
            }
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert_eq!(r.cause_code, "quic-no-reply");
        assert_eq!(r.probes.len(), 1, "no QUIC at all: the other probes are skipped");
        assert!(ports.lock().unwrap().len() >= 2, "the retry reused the first attempt's port");
    }

    #[test]
    fn a_nist_hybrid_only_quic_server_is_pq_other_group() {
        let alert = Reply::Alert { level: 2, description: 40 };
        let hrr = Reply::Hello { hrr: true, version: TLS13, cipher: 0x1301, group: Some(crate::SECP256R1_MLKEM768), extensions: vec![] };
        let mut r = QuicReport::skipped("a", 443, "");
        for reply in [alert.clone(), alert, hrr] {
            r.probes.push(QuicProbe { label: String::new(), summary: String::new(), reply, ms: 0 });
        }
        diagnose(&mut r);
        assert_eq!((r.verdict, r.cause_code.as_str(), r.group.as_deref()), (Verdict::PqWithWarning, "quic-pq-other-group", Some("SecP256r1MLKEM768")));
    }

    #[test]
    fn end_to_end_against_a_fake_quic_server() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 2048];
            let mut hellos: BTreeMap<Vec<u8>, Frames> = BTreeMap::new();
            loop {
                let (n, from) = match sock.recv_from(&mut buf) {
                    Ok(got) => got,
                    // On Windows an ICMP port unreachable from an earlier send (to a client that already
                    // closed its socket) comes back as an error on the next receive: not the end of this server.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                let d = &buf[..n];
                let dcid = d[6..6 + d[5] as usize].to_vec();
                let scid = d[7 + d[5] as usize..7 + d[5] as usize + 8].to_vec();
                let (c, s) = initial_keys(&dcid);
                let pn_off = 6 + dcid.len() + 1 + 8 + 1 + 2;
                let Some(Packet::Initial { frames, .. }) = open_initial(&c, d, pn_off) else { continue };
                let f = hellos.entry(dcid.clone()).or_default();
                f.add(&frames);
                let ch = f.stream();
                if ch.len() < 4 || ch.len() < 4 + u32::from_be_bytes([0, ch[1], ch[2], ch[3]]) as usize {
                    continue;
                }
                let offers_pq = ch.windows(4).any(|w| w == [0x11, 0xec, 0x04, 0xc0]); // key_share entry 0x11ec, length 1216
                let rec = if offers_pq { crate::tests::server_hello_rec(false, X25519_MLKEM768) } else { crate::tests::server_hello_rec(true, X25519_MLKEM768) };
                let sh = &rec[5..];
                let mut head = vec![0xc1];
                head.extend(QUIC_V1.to_be_bytes());
                head.push(scid.len() as u8);
                head.extend(&scid);
                head.push(8);
                head.extend([9u8; 8]);
                head.push(0);
                let payload = crypto_frame(0, sh);
                head.extend((0x4000u16 | (2 + payload.len() + 16) as u16).to_be_bytes());
                head.extend([0, 0]);
                let pkt = seal(&s, &head, 2, 0, &payload);
                let _ = sock.send_to(&pkt, from);
            }
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert_eq!(r.verdict, Verdict::Pq, "{r:?}");
        assert!(r.prefers_pq && r.cause_code == "quic-pq-preferred");
        assert_eq!(r.group.as_deref(), Some("X25519MLKEM768"));
        // Nothing listening: unreachable, quickly.
        let free = UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let t = Instant::now();
        let r = check_addr("localhost", free.port(), free);
        assert_eq!(r.verdict, Verdict::Unreachable);
        assert!(t.elapsed() < Duration::from_secs(10));
    }

    // ── Scenario checks (lab/scenarios, P1 protocol batch) ─────────────────────

    /// What the fake server saw in one client datagram.
    struct Seen {
        dcid: Vec<u8>,
        scid: Vec<u8>,
        token: Vec<u8>,
        /// CRYPTO offsets in this datagram.
        offsets: Vec<u64>,
        /// The whole ClientHello, once every piece of it arrived (for this DCID).
        ch: Option<Vec<u8>>,
    }

    /// A server Initial from `server_scid` to the client, protected with `dcid`'s server keys.
    fn server_initial(dcid: &[u8], client_scid: &[u8], server_scid: &[u8], pn: u16, frames: &[u8]) -> Vec<u8> {
        let (_, s) = initial_keys(dcid);
        let mut head = vec![0xc1];
        head.extend(QUIC_V1.to_be_bytes());
        head.push(client_scid.len() as u8);
        head.extend(client_scid);
        head.push(server_scid.len() as u8);
        head.extend(server_scid);
        head.push(0);
        head.extend((0x4000u16 | (2 + frames.len() + 16) as u16).to_be_bytes());
        head.extend(pn.to_be_bytes());
        seal(&s, &head, 2, pn as u64, frames)
    }

    fn sh_frames(hrr: bool, group: u16) -> Vec<u8> {
        crypto_frame(0, &crate::tests::server_hello_rec(hrr, group)[5..])
    }

    /// (supported_groups, key share groups) of a ClientHello message.
    fn groups_and_shares(ch: &[u8]) -> (Vec<u16>, Vec<u16>) {
        let b = &ch[4..];
        let mut p = 2 + 32;
        p += 1 + b[p] as usize;
        p += 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
        p += 1 + b[p] as usize;
        let end = p + 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
        p += 2;
        let (mut groups, mut shares) = (vec![], vec![]);
        while p + 4 <= end {
            let t = u16::from_be_bytes([b[p], b[p + 1]]);
            let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
            let e = &b[p + 4..p + 4 + l];
            match t {
                0x000a => groups = e[2..].chunks(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect(),
                0x0033 => {
                    let mut q = 2;
                    while q + 4 <= e.len() {
                        shares.push(u16::from_be_bytes([e[q], e[q + 1]]));
                        q += 4 + u16::from_be_bytes([e[q + 2], e[q + 3]]) as usize;
                    }
                }
                _ => {}
            }
            p += 4 + l;
        }
        (groups, shares)
    }

    fn has_pq_share(ch: &[u8]) -> bool {
        groups_and_shares(ch).1.contains(&X25519_MLKEM768)
    }

    /// A server that prefers `want`, then X25519 (strict server preference, like OpenSSL's
    /// default): the first of them the hello lists, as a ServerHello when it came with a share,
    /// else as an HRR asking for it.
    fn answer_for(v: &Seen, want: u16) -> Vec<Vec<u8>> {
        let Some(ch) = &v.ch else { return vec![] };
        let (groups, shares) = groups_and_shares(ch);
        let Some(g) = [want, X25519].into_iter().find(|g| groups.contains(g)) else { return vec![] };
        let frames = sh_frames(!shares.contains(&g), g);
        vec![server_initial(&v.dcid, &v.scid, &[9; 8], 0, &frames)]
    }

    /// A post-quantum server preferring X25519MLKEM768.
    fn pq_answer(v: &Seen) -> Vec<Vec<u8>> {
        answer_for(v, X25519_MLKEM768)
    }

    /// A fake QUIC server: opens each client Initial, reassembles the hello per DCID, and sends
    /// whatever `answer` returns for every datagram.
    fn fake(mut answer: impl FnMut(&Seen) -> Vec<Vec<u8>> + Send + 'static) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = sock.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 2048];
            let mut hellos: BTreeMap<Vec<u8>, Frames> = BTreeMap::new();
            loop {
                let (n, from) = match sock.recv_from(&mut buf) {
                    Ok(got) => got,
                    // On Windows an ICMP port unreachable from an earlier send (to a client that already
                    // closed its socket) comes back as an error on the next receive: not the end of this server.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => return,
                };
                let d = &buf[..n];
                let dl = d[5] as usize;
                let dcid = d[6..6 + dl].to_vec();
                let sl = d[6 + dl] as usize;
                let scid = d[7 + dl..7 + dl + sl].to_vec();
                let mut q = 7 + dl + sl;
                let (tl, k) = read_varint(&d[q..]).unwrap();
                let token = d[q + k..q + k + tl as usize].to_vec();
                q += k + tl as usize + 2;
                let (c, _) = initial_keys(&dcid);
                let Some(Packet::Initial { frames, .. }) = open_initial(&c, d, q) else { continue };
                let offsets = read_varint(&frames[1..]).map(|(o, _)| vec![o]).unwrap_or_default();
                let f = hellos.entry(dcid.clone()).or_default();
                f.add(&frames);
                let st = f.stream();
                let ch = (st.len() >= 4 && st.len() >= 4 + u32::from_be_bytes([0, st[1], st[2], st[3]]) as usize).then_some(st);
                for out in answer(&Seen { dcid, scid, token, offsets, ch }) {
                    let _ = sock.send_to(&out, from);
                }
            }
        });
        addr
    }

    fn retry_packet(odcid: &[u8], to: &[u8], new_scid: &[u8], token: &[u8]) -> Vec<u8> {
        let mut p = vec![0xf0];
        p.extend(QUIC_V1.to_be_bytes());
        p.push(to.len() as u8);
        p.extend(to);
        p.push(new_scid.len() as u8);
        p.extend(new_scid);
        p.extend(token);
        let tag = retry_tag(odcid, &p);
        p.extend(tag);
        p
    }

    fn vn_packet(to: &[u8], from: &[u8], versions: &[u32]) -> Vec<u8> {
        let mut p = vec![0x80, 0, 0, 0, 0];
        p.push(to.len() as u8);
        p.extend(to);
        p.push(from.len() as u8);
        p.extend(from);
        for v in versions {
            p.extend(v.to_be_bytes());
        }
        p
    }

    /// PQD-0501, PQD-0525: a server that wants address validation answers every tokenless Initial
    /// with a Retry; the Retry is followed (new DCID, token) and the PQ verdict still comes. The
    /// token is only echoed, never taken as who the server is.
    #[test]
    fn scn_retry_is_followed_to_the_server_hello() {
        let addr = fake(|v| {
            if v.token.is_empty() {
                // One Retry per attempt: answer the hello's first datagram only.
                // A new connection ID per connection, derived from the client's.
                if v.offsets.first() == Some(&0) {
                    let new: Vec<u8> = v.scid.iter().map(|b| b ^ 0x77).collect();
                    return vec![retry_packet(&v.dcid, &v.scid, &new, b"address-token")];
                }
                return vec![];
            }
            assert_eq!(v.token, b"address-token");
            assert_eq!(v.dcid, v.scid.iter().map(|b| b ^ 0x77).collect::<Vec<_>>(), "after a Retry the DCID is the Retry's source connection ID");
            pq_answer(v)
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert!(r.retry, "{r:?}");
        assert_eq!((r.verdict, r.cause_code.as_str()), (Verdict::Pq, "quic-pq-preferred"), "{r:?}");
    }

    /// PQD-0513: a Retry whose token holds ServerHello bytes for X25519MLKEM768 is a Retry, never a
    /// ServerHello; and a Retry with no token, or addressed to another connection, is dropped.
    #[test]
    fn scn_a_retry_is_never_read_as_a_server_hello() {
        let (_, s) = initial_keys(&[1; 8]);
        let token = crate::tests::server_hello_rec(false, X25519_MLKEM768);
        let p = parse_datagram(&s, &retry_packet(&[1; 8], &[2; 8], &[3; 8], &token));
        assert!(matches!(&p[..], [Packet::Retry { token: t, .. }] if *t == token), "{p:?}");
        // Only Initials feed the CRYPTO stream: nothing to read a group from.
        let mut f = Frames::default();
        for pkt in p {
            if let Packet::Initial { frames, .. } = pkt {
                f.add(&frames);
            }
        }
        assert_eq!(f.reply(), None);
        // A bad Retry (no token; or for someone else) first, then the real answer: both are
        // ignored, so no Retry is recorded.
        let addr = fake(|v| {
            let mut out = vec![retry_packet(&v.dcid, &v.scid, &[7; 8], b""), retry_packet(&v.dcid, &[0xee; 8], &[7; 8], b"tok")];
            out.extend(pq_answer(v));
            out
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert!(!r.retry, "a tokenless or misaddressed Retry was followed: {r:?}");
        assert_eq!(r.verdict, Verdict::Pq, "{r:?}");
    }

    /// PQD-0512, PQD-0514: a Version Negotiation is unauthenticated. One that lists QUIC v1 (the
    /// version we sent) or isn't addressed to us is ignored; a real one ends the check as "no QUIC
    /// v1", never a key-exchange verdict, whatever values it lists.
    #[test]
    fn scn_version_negotiation_is_checked_before_it_counts() {
        // Spoofed: lists v1 (and a value like X25519MLKEM768's codepoint); or for someone else.
        // Then the real ServerHello.
        let addr = fake(|v| {
            let mut out = vec![vn_packet(&v.scid, &v.dcid, &[QUIC_V1, 0x0000_11ec]), vn_packet(&[0xee; 8], &v.dcid, &[0x6b33_43cf])];
            out.extend(pq_answer(v));
            out
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert_eq!((r.verdict, r.version_negotiation.len()), (Verdict::Pq, 0), "{r:?}");
        // A real one (v2 only, plus a PQ-looking number): quic-version, no group.
        let addr = fake(|v| vec![vn_packet(&v.scid, &v.dcid, &[0x6b33_43cf, 0x0000_11ec])]);
        let r = check_addr("localhost", addr.port(), addr);
        assert_eq!((r.verdict, r.cause_code.as_str(), r.group.as_deref()), (Verdict::Unreachable, "quic-version", None), "{r:?}");
        assert_eq!(r.version_negotiation, ["QUIC v2", "0x000011ec"]);
        assert_eq!(r.probes.len(), 1, "no QUIC v1: the other probes are skipped");
    }

    /// PQD-0506, PQD-0524: the ServerHello in three CRYPTO pieces, in separate Initials and
    /// datagrams, out of order and with a duplicate, is put back together; and a server that
    /// floods CRYPTO data can't make the client keep more than MAX_CRYPTO.
    #[test]
    fn scn_crypto_pieces_reassemble_and_the_buffer_is_capped() {
        let addr = fake(|v| {
            let Some(ch) = &v.ch else { return vec![] };
            let (groups, shares) = groups_and_shares(ch);
            let g = if groups.contains(&X25519_MLKEM768) { X25519_MLKEM768 } else { X25519 };
            let hrr = !shares.contains(&g);
            let sh = crate::tests::server_hello_rec(hrr, g)[5..].to_vec();
            let (a, b) = (sh.len() / 3, 2 * sh.len() / 3);
            let piece = |pn: u16, off: usize, end: usize| server_initial(&v.dcid, &v.scid, &[9; 8], pn, &crypto_frame(off as u64, &sh[off..end]));
            // Last piece first, then the first two coalesced in one datagram, then the first again.
            let mut two = piece(1, 0, a);
            two.extend(piece(2, a, b));
            vec![piece(0, b, sh.len()), two, piece(3, 0, a)]
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert_eq!((r.verdict, r.cause_code.as_str()), (Verdict::Pq, "quic-pq-preferred"), "{r:?}");

        // The cap: 2,000 distinct 1,000-byte pieces (2 MB) keep at most 64 KiB.
        let mut f = Frames::default();
        for i in 0..2000u64 {
            f.add(&crypto_frame(10_000 + i * 1000, &[0x41; 1000]));
        }
        let kept: usize = f.crypto.values().map(Vec::len).sum();
        assert!(kept <= MAX_CRYPTO && f.overflow, "kept {kept}");
        assert!(matches!(f.reply(), Some(Reply::Invalid { .. })), "{:?}", f.reply());
        // A first message that claims to be bigger than the cap is invalid at once, not waited for.
        let mut f = Frames::default();
        f.add(&crypto_frame(0, &[2, 0x10, 0, 0, 3, 3]));
        assert!(matches!(f.reply(), Some(Reply::Invalid { .. })), "{:?}", f.reply());
        // A shorter resend at the same offset doesn't replace the longer piece.
        let mut f = Frames::default();
        f.add(&crypto_frame(0, &[1, 2, 3, 4]));
        f.add(&crypto_frame(0, &[1]));
        assert_eq!(f.stream(), vec![1, 2, 3, 4]);
    }

    /// PQD-0511: only a decrypted, parsed ServerHello counts. A Handshake packet and an Initial
    /// that doesn't decrypt, both carrying X25519MLKEM768-looking bytes, add nothing; a ServerHello
    /// that picks a group it was sent no share for is invalid (crate::conform), not post-quantum.
    #[test]
    fn scn_group_bytes_outside_a_parsed_server_hello_never_count() {
        let addr = fake(|v| {
            if v.ch.is_none() {
                return vec![];
            }
            let junk = [0x11u8, 0xec, 0x04, 0xc0].repeat(40);
            // A Handshake packet (type 2) carrying them.
            let mut hs = vec![0xe1];
            hs.extend(QUIC_V1.to_be_bytes());
            hs.push(8);
            hs.extend(&v.scid);
            hs.push(8);
            hs.extend([9; 8]);
            hs.extend((0x4000u16 | junk.len() as u16).to_be_bytes());
            hs.extend(&junk);
            // An Initial sealed with the wrong keys.
            let wrong = server_initial(&[0xab; 8], &v.scid, &[9; 8], 0, &sh_frames(false, X25519_MLKEM768));
            // The real answer: a classical server (X25519; an HRR for it to the PQ-only hello).
            let mut out = vec![hs, wrong];
            out.extend(answer_for(v, X25519));
            out
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert_eq!((r.verdict, r.cause_code.as_str()), (Verdict::NotPq, "quic-no-mlkem"), "{r:?}");

        // A ServerHello (not a retry) for SecP256r1MLKEM768 on the preference probe, which sent
        // only an X25519 share: impossible, so invalid, not "pq-other-group".
        let addr = fake(|v| {
            let Some(ch) = &v.ch else { return vec![] };
            let lists_nist = groups_and_shares(ch).0.contains(&crate::SECP256R1_MLKEM768);
            if lists_nist && !has_pq_share(ch) {
                return vec![server_initial(&v.dcid, &v.scid, &[9; 8], 0, &sh_frames(false, crate::SECP256R1_MLKEM768))];
            }
            answer_for(v, X25519)
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert!(matches!(r.probes[2].reply, Reply::Invalid { .. }), "{:?}", r.probes[2]);
        assert_eq!(r.verdict, Verdict::NotPq, "{r:?}");
    }

    /// PQD-0503, PQD-0505, PQD-0508, PQD-0509: every Initial datagram is exactly 1,200 bytes
    /// (with or without a Retry token); every hello offers all three TLS 1.3 suites and ALPN h3,
    /// so neither the cipher nor ALPN differs between the probes. A server that refuses h3 on all
    /// three (no_application_protocol) is "refused", never "not post-quantum".
    #[test]
    fn scn_datagram_size_suites_and_alpn_are_the_same_for_every_probe() {
        let (scid, dcid) = (noise(8), noise(8));
        let (c, _) = initial_keys(&dcid);
        let plans: [(&[u16], &[u16]); 3] = [(&[X25519, SECP256R1], &[X25519]), (&[X25519_MLKEM768, X25519, SECP256R1], &[X25519_MLKEM768]), (&[X25519_MLKEM768, crate::SECP256R1_MLKEM768, crate::SECP384R1_MLKEM1024, X25519, SECP256R1], &[X25519])];
        for (groups, shares) in plans {
            let h = quic_hello(&Some("a.test".into()), groups, shares, &scid);
            assert_eq!(h.suites.as_deref(), Some(&[0x1301, 0x1302, 0x1303][..]));
            assert_eq!(h.alpn.as_deref(), Some(&["h3".to_string()][..]));
            let ch = client_hello_message(&h);
            for token in [&b""[..], &[0x5a; 80][..]] {
                let dgs = client_datagrams(&c, &dcid, &scid, token, &ch, 0);
                assert!(dgs.iter().all(|d| d.len() == MIN_DATAGRAM), "{:?}", dgs.iter().map(Vec::len).collect::<Vec<_>>());
            }
        }
        let alert120 = Reply::Alert { level: 2, description: 120 };
        let mut r = QuicReport::skipped("a", 443, "");
        for _ in 0..3 {
            r.probes.push(QuicProbe { label: String::new(), summary: String::new(), reply: alert120.clone(), ms: 0 });
        }
        diagnose(&mut r);
        assert_eq!((r.verdict, r.cause_code.as_str()), (Verdict::Unreachable, "quic-no-reply"), "{r:?}");
        assert!(r.headline.contains("no_application_protocol"), "{}", r.headline);
    }

    /// PQD-0502: the PQ hello is two datagrams; losing the second one once fails that attempt,
    /// and the retry (both datagrams again, from a new port) gets the answer.
    #[test]
    fn scn_a_lost_second_datagram_is_retried() {
        let mut dropped = false;
        let addr = fake(move |v| {
            if !dropped && v.offsets.first().is_some_and(|o| *o > 0) {
                dropped = true; // as if lost: the hello never completes for this DCID
                return vec![];
            }
            pq_answer(v)
        });
        let r = check_addr("localhost", addr.port(), addr);
        assert_eq!((r.verdict, r.cause_code.as_str()), (Verdict::Pq, "quic-pq-preferred"), "{r:?}");
        assert!(r.probes[1].ms >= 3000, "the first PQ attempt timed out and was retried: {:?}", r.probes[1]);
    }
}
