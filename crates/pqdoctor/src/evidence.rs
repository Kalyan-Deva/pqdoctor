//! What a report's verdict rests on, as separate dimensions rather than one score (0.6.2, accuracy
//! plan item 2). Nothing here changes the verdict or the cause: it says how much was seen, how
//! often it agreed, how much went unanswered, and which other causes the probes ruled out.
//!
//! - capability: did a server pick a post-quantum group with a full key share (a ServerHello, not
//!   a request to retry)? A success that needed a retry still counts: a dropped connection says
//!   nothing about the group.
//! - consistency: of the answered hellos that carried a post-quantum key share (and the re-checks
//!   of the same address), how many ended on a post-quantum group.
//! - reliability: every connection the check made, and how many went unanswered and how.
//! - cause: confirmed when every probe the diagnosis used was answered; likely when some stayed
//!   silent or a rate limit was found; inconclusive when there's no verdict about the server.
//! - ruled_out: other causes an answered probe excluded, and which probe.
//! - confirmation: whether the independent full handshake (confirm.rs) agrees with the verdict.
//!   A disagreement is named by direction (`contradiction`) and makes `cause` inconclusive; it never
//!   changes the verdict. A post-quantum group the full handshake finished on is direct evidence of
//!   capability, whatever the probes got (`capability: confirmed`, `pqEstablished: true`).

use crate::{is_pq, ProbeId, ProbeResult, Reply, Report, Verdict, TLS13, X25519};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Seen {
    /// A ServerHello picked a post-quantum group.
    Confirmed,
    /// The post-quantum hello was answered, and not with a post-quantum group.
    NotSeen,
    /// The post-quantum hello was never answered.
    #[default]
    Inconclusive,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Certainty {
    Confirmed,
    Likely,
    #[default]
    Inconclusive,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Consistency {
    /// Answered hellos with a post-quantum key share, plus re-checks of the same address.
    pub answered: u32,
    /// How many of them ended on a post-quantum group.
    pub picked_pq: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reliability {
    /// Every key-exchange connection this check made, retries included.
    pub attempts: u32,
    /// Attempts that got no reply at all.
    pub unanswered: u32,
    pub resets: u32,
    pub timeouts: u32,
    /// Closed by the server without a byte.
    pub closed: u32,
    /// Retries that turned no reply into an answer.
    pub recovered_by_retry: u32,
    /// The server stopped answering a hello that had just worked (rate limiting).
    pub rate_limited: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuledOut {
    /// A cause code (`Cause::code`).
    pub cause: &'static str,
    /// The probe whose answer rules it out (`ProbeId`, as in `probes[].id`).
    pub by: ProbeId,
    pub why: &'static str,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub capability: Seen,
    pub consistency: Consistency,
    pub reliability: Reliability,
    pub cause: Certainty,
    pub ruled_out: Vec<RuledOut>,
    /// The independent handshake agrees with the verdict (true), disagrees (false), or there's no
    /// usable one (absent: not run, didn't finish, or no verdict to compare with).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_agrees: Option<bool>,
    /// What a disagreement is, by direction. Both observations stay in the report; the verdict is
    /// still the probes', and `cause` is inconclusive (why they differ isn't known).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contradiction: Option<Contradiction>,
    /// Post-quantum key exchange was only selected (a probe's ServerHello: false) or also
    /// established (the confirmation handshake finished on it: true). Absent when it wasn't seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_established: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Contradiction {
    /// The probes got a classical group, the full handshake completed on a post-quantum one:
    /// post-quantum capability is shown directly; the probes' profile doesn't get it.
    PqInConfirmationOnly,
    /// The probes got (and preferred) a post-quantum group, the full handshake a classical one.
    PqInProbesOnly,
}

/// Why the confirmation handshake didn't finish.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Failure {
    /// Couldn't connect, or the connection was closed or reset.
    Network,
    /// No reply in time.
    Timeout,
    /// The server refused what was offered (an alert such as handshake_failure, or no common
    /// group, suite or version).
    Negotiation,
    /// The server's handshake signature didn't verify, or uses a scheme this TLS library can't check.
    Authentication,
    Other,
}

/// One complete TLS 1.3 handshake with another TLS stack (confirm.rs).
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Confirmation {
    /// The TLS library that made it, with its exact version.
    pub stack: String,
    /// The address it connected to: the same one the probes used (never resolved again).
    pub addr: String,
    /// The server name sent (none for an IP address), as the probes.
    pub sni: Option<String>,
    /// Where its ClientHello differs from the probes'.
    pub differs: Vec<&'static str>,
    /// The groups offered, in order (key shares for the first two).
    pub offered: Vec<String>,
    /// The handshake finished (Finished messages checked both ways).
    pub completed: bool,
    pub group: Option<String>,
    pub pq: bool,
    /// The server asked for another key share first (HelloRetryRequest).
    pub retry: bool,
    pub suite: Option<String>,
    /// The scheme of the server's handshake signature.
    pub signature: Option<String>,
    pub alpn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<Failure>,
    pub ms: u64,
}

/// Whether a finished confirmation handshake agrees with the report. A classical group is what a
/// PQ server that doesn't prefer PQ picks when it gets both shares, so that agrees with `pq` too.
pub fn agrees(r: &Report) -> Option<bool> {
    let c = r.confirmation.as_ref().filter(|c| c.completed)?;
    match r.verdict {
        Verdict::Pq | Verdict::PqWithWarning => Some(c.pq || !r.prefers_pq),
        Verdict::NotPq => Some(!c.pq),
        _ => None,
    }
}

/// Probes whose hello carries an X25519MLKEM768 (or other ML-KEM) key share.
const PQ_SHARE: [ProbeId; 4] = [ProbeId::PqOnly, ProbeId::PqSplit, ProbeId::PqOtherConfirm, ProbeId::PqAndClassicalShares];

fn picked(r: &Reply) -> Option<u16> {
    match r {
        Reply::Hello { hrr: false, version: TLS13, group: Some(g), .. } => Some(*g),
        _ => None,
    }
}

fn answered(r: &Reply) -> bool {
    matches!(r, Reply::Hello { .. } | Reply::Alert { .. })
}

pub fn assess(r: &Report, rate_limited: bool) -> Evidence {
    let probes = &r.probes;
    let get = |id: ProbeId| probes.iter().find(|p| p.id == id);

    let capability = if probes.iter().filter_map(|p| picked(&p.reply)).any(is_pq) {
        Seen::Confirmed
    } else if get(ProbeId::PqOnly).is_some_and(|p| answered(&p.reply)) {
        Seen::NotSeen
    } else {
        Seen::Inconclusive
    };

    let mut consistency = Consistency::default();
    for p in probes.iter().filter(|p| PQ_SHARE.contains(&p.id) && answered(&p.reply)) {
        consistency.answered += 1;
        consistency.picked_pq += u32::from(picked(&p.reply).is_some_and(is_pq));
    }
    for a in r.reprobes.iter().filter(|a| !a.unreachable) {
        consistency.answered += 1;
        consistency.picked_pq += u32::from(matches!(a.verdict, Verdict::Pq | Verdict::PqWithWarning));
    }

    let mut rel = Reliability { rate_limited, ..Default::default() };
    for p in probes {
        rel.attempts += 1 + p.unanswered.len() as u32;
        let finals = p.reply.silent().then_some(&p.reply);
        for s in p.unanswered.iter().chain(finals) {
            rel.unanswered += 1;
            match s {
                Reply::Reset => rel.resets += 1,
                Reply::Timeout => rel.timeouts += 1,
                Reply::Closed => rel.closed += 1,
                _ => {}
            }
        }
        rel.recovered_by_retry += u32::from(!p.unanswered.is_empty() && !p.reply.silent());
    }

    let still_silent = probes.iter().any(|p| p.reply.silent());
    let confirmation_agrees = agrees(r);
    let finished = r.confirmation.as_ref().filter(|c| c.completed);
    let contradiction = match (confirmation_agrees, finished) {
        (Some(false), Some(c)) if c.pq => Some(Contradiction::PqInConfirmationOnly),
        (Some(false), Some(_)) => Some(Contradiction::PqInProbesOnly),
        _ => None,
    };
    let selected = probes.iter().filter_map(|p| picked(&p.reply)).any(is_pq);
    let pq_established = match finished {
        Some(c) if c.pq => Some(true),
        _ if selected => Some(false),
        _ => None,
    };
    let cause = if matches!(r.verdict, Verdict::Unreachable | Verdict::Mixed) || capability == Seen::Inconclusive || contradiction.is_some() {
        Certainty::Inconclusive
    } else if still_silent || rate_limited {
        Certainty::Likely
    } else {
        Certainty::Confirmed
    };

    // The confirmation is a probe too: a finished handshake on a post-quantum group shows it.
    let capability = if r.confirmation.as_ref().is_some_and(|c| c.completed && c.pq) { Seen::Confirmed } else { capability };
    Evidence { capability, consistency, reliability: rel, cause, ruled_out: ruled_out(probes, r.cause_code.code()), confirmation_agrees, contradiction, pq_established }
}

/// Causes an answered probe excludes. The report's own cause is never listed.
fn ruled_out(probes: &[ProbeResult], own: &'static str) -> Vec<RuledOut> {
    let mut out: Vec<RuledOut> = vec![];
    let mut add = |cause: &'static str, by: ProbeId, why: &'static str| {
        if cause != own && !out.iter().any(|o| o.cause == cause) {
            out.push(RuledOut { cause, by, why });
        }
    };
    for p in probes {
        if answered(&p.reply) {
            add("no-reply", p.id, "the server answered a hello");
            add("connect-failed", p.id, "the server answered a hello");
        }
        if let Reply::Hello { version, group, .. } = &p.reply {
            add("handshake-refused", p.id, "a hello got a ServerHello, not an alert");
            add("no-tls", p.id, "a hello got a ServerHello");
            if *version == TLS13 {
                add("tls12-only", p.id, "a hello got a TLS 1.3 ServerHello");
            }
            // A server that takes or asks for X25519 or a post-quantum group isn't pinned to NIST curves.
            if group.is_some_and(|g| g == X25519 || is_pq(g)) {
                add("pinned-nist", p.id, "the server took or asked for a group that isn't a NIST curve");
            }
        }
    }
    let hello = |id: ProbeId| probes.iter().find(|p| p.id == id).is_some_and(|p| p.reply.is_hello());
    // An alert is an answer too: the hello reached the TLS stack whole, so nothing dropped it.
    let reached = |id: ProbeId| probes.iter().find(|p| p.id == id).is_some_and(|p| answered(&p.reply));
    if reached(ProbeId::BigClassicalSplit) {
        add("large-hello-dropped", ProbeId::BigClassicalSplit, "a classical hello of the post-quantum hello's size, split the same way, reached the server's TLS and was answered");
    }
    if reached(ProbeId::PqSplit) {
        add("pq-split-dropped", ProbeId::PqSplit, "the post-quantum hello split across TCP segments reached the server's TLS and was answered");
    }
    if hello(ProbeId::PqOnly) {
        add("pq-group-rejected", ProbeId::PqOnly, "the hello offering only X25519MLKEM768 was answered");
    }
    if let Some(p) = probes.iter().find(|p| picked(&p.reply).is_some_and(is_pq)) {
        add("no-mlkem", p.id, "the server picked a post-quantum group");
        if picked(&p.reply) != Some(crate::X25519_KYBER768_DRAFT) {
            add("kyber-draft-only", p.id, "the server picked a standard post-quantum group");
        }
    }
    out
}
