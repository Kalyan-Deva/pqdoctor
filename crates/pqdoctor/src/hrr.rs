//! `--hrr-cost`: what a HelloRetryRequest costs a client on a post-quantum server.
//!
//! Two kinds of connection, a few rounds of each, timed from the ClientHello to the ServerHello:
//! - direct: the browser-like hello (X25519MLKEM768 and X25519 shares, ML-KEM first);
//! - retry: the same hello with only an X25519 share. A server that wants ML-KEM answers with a
//!   HelloRetryRequest, and the client sends a second hello with the ML-KEM share on the same
//!   connection (same random and session id, the server's cookie echoed, RFC 8446 §4.1.2).
//!
//! The difference of the medians is the extra round trip a client pays when it lists
//! post-quantum but doesn't send a share for it (many libraries' defaults). No handshake is
//! completed: each read stops at the ServerHello, as in every other probe.

use crate::{client_hello, connect_to, noise, normal_profile_hello, parse_reply, Endpoint, Hello, Reply, Starttls, X25519, X25519_MLKEM768};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::time::{Duration, Instant};

pub const ROUNDS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// It asked for the ML-KEM share and then picked it.
    HrrToPq,
    /// It took the X25519 share without asking: a client like this gets classical.
    NoHrrClassical,
    /// It asked for something other than ML-KEM, or didn't pick it after asking.
    HrrOther,
    /// No usable answer.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HrrCost {
    pub outcome: Outcome,
    /// ClientHello → ServerHello, the browser-like hello, ms per round.
    pub direct_ms: Vec<u64>,
    /// First ClientHello → final ServerHello with a retry in between, ms per round.
    pub retry_ms: Vec<u64>,
    /// Of `retry_ms`: the HelloRetryRequest → ServerHello part (the extra round trip).
    pub second_ms: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_direct_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub median_retry_ms: Option<u64>,
    /// median_retry − median_direct.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_ms: Option<i64>,
    /// The HelloRetryRequest carried a cookie (echoed in the second hello).
    pub cookie: bool,
    pub note: String,
}

/// Where one retry round ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Round {
    /// (total ms, HRR → ServerHello ms, the final group, cookie seen)
    Retried(u64, u64, Option<u16>, bool),
    /// The first answer was a ServerHello, no retry (its group).
    NoRetry(Option<u16>),
    Failed(String),
}

/// The cookie extension's body from a HelloRetryRequest (records as received), to echo as is.
pub fn hrr_cookie(data: &[u8]) -> Option<Vec<u8>> {
    let mut i = 0;
    while i + 5 <= data.len() {
        let (typ, len) = (data[i], u16::from_be_bytes([data[i + 3], data[i + 4]]) as usize);
        let body = data.get(i + 5..i + 5 + len)?;
        i += 5 + len;
        if typ != 22 || body.first() != Some(&2) {
            continue;
        }
        // ServerHello: type 1, length 3, version 2, random 32, session id, suite 2, compression 1.
        let mut p = 4 + 2 + 32;
        let sid = *body.get(p)? as usize;
        p += 1 + sid + 2 + 1;
        let ext_len = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
        p += 2;
        let end = (p + ext_len).min(body.len());
        while p + 4 <= end {
            let (t, l) = (u16::from_be_bytes([body[p], body[p + 1]]), u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize);
            if t == 0x002c {
                return body.get(p + 4..p + 4 + l).map(<[u8]>::to_vec);
            }
            p += 4 + l;
        }
        return None;
    }
    None
}

/// The second hello after a retry: the first one with only the asked-for share and the cookie.
pub fn second_hello(first: &Hello, group: u16, cookie: Option<Vec<u8>>) -> Hello {
    let mut h = Hello { shares: vec![group], ..first.clone() };
    if let Some(c) = cookie {
        h.extra_extensions.push((0x002c, c));
    }
    h
}

fn read_until_reply(s: &mut std::net::TcpStream) -> (Reply, Vec<u8>) {
    let mut data = vec![];
    let r = crate::read_reply(s, Instant::now() + crate::READ_TIMEOUT, &mut data, parse_reply);
    (r, data)
}

/// One timed hello on a new connection; with a retry when the server asks.
pub fn one(ep: &Endpoint, starttls: Option<Starttls>, first: &Hello) -> Round {
    let mut s = match connect_to(ep, starttls) {
        Ok((s, _)) => s,
        Err(e) => return Round::Failed(e),
    };
    let _ = s.set_nodelay(true);
    let t0 = Instant::now();
    if s.write_all(&client_hello(first)).and_then(|_| s.flush()).is_err() {
        return Round::Failed("reset".into());
    }
    let (r, data) = read_until_reply(&mut s);
    match r {
        Reply::Hello { hrr: true, group: Some(g), .. } => {
            let t1 = Instant::now();
            let cookie = hrr_cookie(&data);
            let had_cookie = cookie.is_some();
            if s.write_all(&client_hello(&second_hello(first, g, cookie))).and_then(|_| s.flush()).is_err() {
                return Round::Failed("reset after the HelloRetryRequest".into());
            }
            match read_until_reply(&mut s).0 {
                Reply::Hello { hrr: false, group, .. } => Round::Retried(t0.elapsed().as_millis() as u64, t1.elapsed().as_millis() as u64, group, had_cookie),
                other => Round::Failed(format!("after the HelloRetryRequest: {}", crate::summarize(&other))),
            }
        }
        Reply::Hello { hrr: false, group, .. } => Round::NoRetry(group),
        other => Round::Failed(crate::summarize(&other)),
    }
}

fn median(v: &[u64]) -> Option<u64> {
    let mut v = v.to_vec();
    v.sort_unstable();
    v.get(v.len() / 2).copied()
}

/// From the rounds: the outcome, medians and the note.
pub fn summarize_rounds(direct: Vec<u64>, rounds: &[Round]) -> HrrCost {
    let retry_ms: Vec<u64> = rounds.iter().filter_map(|r| if let Round::Retried(t, _, Some(X25519_MLKEM768), _) = r { Some(*t) } else { None }).collect();
    let second_ms: Vec<u64> = rounds.iter().filter_map(|r| if let Round::Retried(_, s, Some(X25519_MLKEM768), _) = r { Some(*s) } else { None }).collect();
    let cookie = rounds.iter().any(|r| matches!(r, Round::Retried(_, _, _, true)));
    let outcome = if !retry_ms.is_empty() {
        Outcome::HrrToPq
    } else if rounds.iter().any(|r| matches!(r, Round::NoRetry(Some(X25519)))) {
        Outcome::NoHrrClassical
    } else if rounds.iter().any(|r| matches!(r, Round::Retried(..) | Round::NoRetry(_))) {
        Outcome::HrrOther
    } else {
        Outcome::Failed
    };
    let (md, mr) = (median(&direct), median(&retry_ms));
    let extra_ms = md.zip(mr).map(|(d, r)| r as i64 - d as i64);
    let note = match outcome {
        Outcome::HrrToPq => format!(
            "a client that lists X25519MLKEM768 but sends only an X25519 share gets post-quantum here after a HelloRetryRequest: {} ms to the ServerHello against {} ms with the share sent up front ({} ms more{}). Sending the ML-KEM share in the first hello avoids it",
            mr.unwrap_or(0),
            md.map_or("?".into(), |d| d.to_string()),
            extra_ms.map_or("?".into(), |e| e.to_string()),
            if cookie { "; the retry carried a cookie" } else { "" }
        ),
        Outcome::NoHrrClassical => "the server took the X25519 share without asking for ML-KEM: a client that lists X25519MLKEM768 but sends only an X25519 share gets classical here (see --group-order)".into(),
        Outcome::HrrOther => "the retry didn't end on X25519MLKEM768 (another group was asked for or picked)".into(),
        Outcome::Failed => {
            let why = rounds.iter().find_map(|r| if let Round::Failed(w) = r { Some(w.as_str()) } else { None }).unwrap_or("no answer");
            format!("no usable answer to the retry hellos ({why})")
        }
    };
    HrrCost { outcome, direct_ms: direct, retry_ms, second_ms, median_direct_ms: md, median_retry_ms: mr, extra_ms, cookie, note }
}

/// The first hello of a retry round: the browser-like hello with only the X25519 share.
pub fn retry_first_hello(sni: &Option<String>) -> Hello {
    let random: [u8; 32] = noise(32).try_into().unwrap_or([7; 32]);
    let session_id: [u8; 32] = noise(32).try_into().unwrap_or([9; 32]);
    Hello { shares: vec![X25519], random: Some(random), session_id: Some(session_id), ..normal_profile_hello(sni) }
}

pub fn measure(ep: &Endpoint, starttls: Option<Starttls>, sni: &Option<String>) -> HrrCost {
    let gap = Duration::from_millis(150);
    let mut direct = vec![];
    let mut rounds = vec![];
    for i in 0..ROUNDS {
        if i > 0 {
            std::thread::sleep(gap);
        }
        // Direct: the share sent up front.
        if let Some(t) = time_plain(ep, starttls, &normal_profile_hello(sni)) {
            direct.push(t);
        }
        std::thread::sleep(gap);
        rounds.push(one(ep, starttls, &retry_first_hello(sni)));
    }
    summarize_rounds(direct, &rounds)
}

/// ClientHello → ServerHello for one hello, ms (None: no ServerHello).
fn time_plain(ep: &Endpoint, starttls: Option<Starttls>, h: &Hello) -> Option<u64> {
    let (mut s, _) = connect_to(ep, starttls).ok()?;
    let _ = s.set_nodelay(true);
    let t0 = Instant::now();
    s.write_all(&client_hello(h)).ok()?;
    let (r, _) = read_until_reply(&mut s);
    matches!(r, Reply::Hello { hrr: false, .. }).then(|| t0.elapsed().as_millis() as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_retry_hello_keeps_what_rfc_8446_asks() {
        let sni = Some("example.org".to_string());
        let first = retry_first_hello(&sni);
        assert_eq!(first.shares, vec![X25519]);
        assert_eq!(first.groups.first(), Some(&X25519_MLKEM768), "ML-KEM is still listed first");
        let second = second_hello(&first, X25519_MLKEM768, Some(vec![0, 3, 1, 2, 3]));
        assert_eq!(second.shares, vec![X25519_MLKEM768]);
        assert_eq!((second.random, second.session_id), (first.random, first.session_id));
        assert_eq!(second.groups, first.groups);
        assert_eq!(second.extra_extensions.last(), Some(&(0x002c, vec![0, 3, 1, 2, 3])));
        // Same random and session id on the wire.
        let (a, b) = (client_hello(&first), client_hello(&second));
        assert_eq!(a[11..11 + 32], b[11..11 + 32], "random");
        assert_eq!(a[43..44 + 32], b[43..44 + 32], "session id");
    }

    #[test]
    fn the_cookie_is_read_from_the_retry_request() {
        // A HelloRetryRequest with a key_share (X25519MLKEM768) and a cookie extension.
        let mut exts = vec![0x00, 0x33, 0x00, 0x02, 0x11, 0xec, 0x00, 0x2c, 0x00, 0x05, 0x00, 0x03, 0xaa, 0xbb, 0xcc];
        let mut body = vec![0x03, 0x03];
        body.extend(crate::HRR_RANDOM);
        body.extend([0]); // empty session id
        body.extend([0x13, 0x01, 0]);
        body.extend((exts.len() as u16).to_be_bytes());
        body.append(&mut exts);
        let mut hs = vec![2, 0, (body.len() >> 8) as u8, body.len() as u8];
        hs.extend(body);
        let mut rec = vec![22, 3, 3, (hs.len() >> 8) as u8, hs.len() as u8];
        rec.extend(hs);
        // A ChangeCipherSpec first is skipped.
        let mut data = vec![20, 3, 3, 0, 1, 1];
        data.extend(&rec);
        assert_eq!(hrr_cookie(&data), Some(vec![0x00, 0x03, 0xaa, 0xbb, 0xcc]));
        assert_eq!(hrr_cookie(&[]), None);
    }

    #[test]
    fn the_rounds_read_as_cost_or_not() {
        let r = summarize_rounds(vec![20, 22, 21], &[Round::Retried(45, 22, Some(X25519_MLKEM768), false), Round::Retried(43, 21, Some(X25519_MLKEM768), true), Round::Retried(47, 23, Some(X25519_MLKEM768), false)]);
        assert_eq!((r.outcome, r.median_direct_ms, r.median_retry_ms, r.extra_ms, r.cookie), (Outcome::HrrToPq, Some(21), Some(45), Some(24), true));
        assert!(r.note.contains("24 ms more"));
        let c = summarize_rounds(vec![20], &[Round::NoRetry(Some(X25519))]);
        assert_eq!(c.outcome, Outcome::NoHrrClassical);
        assert_eq!(summarize_rounds(vec![], &[Round::Failed("timeout".into())]).outcome, Outcome::Failed);
        assert_eq!(summarize_rounds(vec![], &[Round::Retried(40, 20, Some(X25519), false)]).outcome, Outcome::HrrOther);
    }
}
