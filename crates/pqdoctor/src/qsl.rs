//! QSL v0.1 (draft): a scoped classification of what pqdoctor measured, per path and property.
//! Plan: `docs/plans/2026-12-06-qsl-v0.1-implementation-plan.md`; spec page `docs/qsl-v0.1.md`.
//!
//! It is not a NIST security category, not a FIPS 140 level, and not a badge, label or
//! certification. It reads observations only (never a library version, never `fix --apply`), and
//! changes nothing else in a report: verdicts, causes and exit codes are the same with or without it.
//!
//! States, lowest first: C (classical), O (post-quantum offered: shown by a hello that asks for it,
//! not what a normal client gets), N (negotiated by the normal-profile hello, on the wire),
//! V (N, confirmed by a second TLS implementation, on every address, with nothing left unchecked).
//! U (unknown) is no state on the ladder: it has no rank, and it never counts as a pass.
//!
//! Decisions (2026-12-07): the second implementation is the confirmation handshake (rustls +
//! aws-lc-rs, named with its version in the evidence); "weakest link" applies within a cell (its
//! addresses and repeats), and kx and auth stay separate; stored data is classified as of the day
//! it was observed, with that date shown.

use serde::Serialize;

pub const QSL_VERSION: &str = "0.1-draft";
pub const SCHEMA: u32 = 1;
/// A cell is evidence for this long after it was observed; then it's U.
pub const VALID_SECS: u64 = 30 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum State {
    U,
    C,
    O,
    N,
    V,
}

impl State {
    /// The rung on the ladder; U has none.
    pub fn rank(self) -> Option<u8> {
        match self {
            State::U => None,
            State::C => Some(1),
            State::O => Some(2),
            State::N => Some(3),
            State::V => Some(4),
        }
    }
}

/// Where a piece of evidence comes from. Each kind caps the state it can support (`cap`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    /// pqdoctor's own probes, read off the wire.
    Wire,
    /// A complete handshake by another TLS implementation.
    SecondImpl,
    /// A provider's own published statement, dated (`PROVIDER_FACTS`).
    Provider,
    /// A provider's per-request logs of the hop itself (Cloudflare's `OriginTLSKeyExchangeGroup`).
    /// Draft decision (2026-12-08): capped at N like the wire. It measures the real hop, but by the
    /// provider's own account and with no second implementation, so never V.
    ProviderLog,
    /// A configuration file or an operator's statement (none used yet).
    Config,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EvidenceRef {
    pub kind: Kind,
    pub source: String,
    pub detail: String,
}

/// The highest state the evidence present can support: a second implementation → V, the wire, a
/// provider's logs or a provider's statement → N, configuration or an operator → O. The one place
/// caps are applied.
pub fn cap(evidence: &[EvidenceRef]) -> State {
    evidence
        .iter()
        .map(|e| match e.kind {
            Kind::SecondImpl => State::V,
            Kind::Wire | Kind::Provider | Kind::ProviderLog => State::N,
            Kind::Config => State::O,
        })
        .max()
        .unwrap_or(State::U)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Mixed {
    /// Observations (addresses and repeats) that got post-quantum …
    pub pq: usize,
    /// … of this many.
    pub of: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Cell {
    pub state: State,
    pub rank: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mixed: Option<Mixed>,
    /// What the state rests on.
    pub evidence: Vec<EvidenceRef>,
    /// Why it isn't higher (or why it's U).
    pub limits: Vec<String>,
    pub observed_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Path {
    /// visitor_to_server | visitor_to_edge | edge_to_origin | direct_to_origin
    pub name: String,
    /// `--controlled`: the operator says this path is theirs, so enforcement is measured.
    pub controlled: bool,
    /// +E: a classical-only TLS 1.3 hello is refused while a post-quantum one is accepted. Only on
    /// controlled paths ("n/a" elsewhere).
    pub enforced: Enforced,
    pub kx: Cell,
    pub auth: Cell,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Enforced {
    Yes,
    No,
    Unknown,
    #[serde(rename = "n/a")]
    NotApplicable,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Qsl {
    pub qsl_version: &'static str,
    pub schema: u32,
    /// The normal-profile hello's id (`crate::NORMAL_PROFILE_ID`).
    pub profile_id: &'static str,
    /// The moment the cells were judged as of (their observation, for stored data).
    pub as_of: String,
    pub paths: Vec<Path>,
    /// P-256 keys on the CA side of the chain. No distrust date is given: none is sourced.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

// ── What one check observed, from a live report or a stored scan record ─────────────────────

/// One address's (or one repeat's) answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Pq,
    Classical,
    /// Post-quantum on some connections and not others (the address's own verdict `mixed`).
    Mixed,
    /// Listed but never contacted: an IPv6 address with no IPv6 route here.
    NotChecked,
    /// Didn't answer.
    Unreachable,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Obs {
    /// Unix seconds.
    pub observed_at: u64,
    /// The report's verdict, as JSON spells it ("pq", "notPq", …).
    pub verdict: String,
    pub edge: Option<String>,
    /// evidence.capability: Some(true) a ServerHello picked a post-quantum group, Some(false) the
    /// post-quantum hello was answered without one, None never answered (or not recorded).
    pub pq_seen: Option<bool>,
    /// The probes and the confirmation handshake disagree (evidence.contradiction).
    pub contradiction: bool,
    /// Every address, then every repeat (reprobes).
    pub answers: Vec<(String, Answer)>,
    /// The normal-profile hello: None not sent; Some(None) unanswered; Some(Some(pq)).
    pub normal_profile: Option<Option<bool>>,
    pub normal_group: Option<String>,
    /// The confirmation handshake, when it completed: (stack, post-quantum, agrees).
    pub confirmation: Option<(String, bool, Option<bool>)>,
    /// `--auth`: the served chain's keys, leaf first (empty: not checked).
    pub chain_keys: Vec<String>,
    pub chain_issuers: Vec<Option<String>>,
    /// serves | no-cert | ignores-offer | rejects-codepoints | unknown
    pub mldsa: Option<String>,
    /// `--trust`: the root's key, from the trust store.
    pub anchor_key: Option<String>,
    pub anchor: Option<String>,
    pub trust_checked: bool,
    /// The classical TLS 1.3 probe was refused (for +E): None when it isn't known.
    pub classical_refused: Option<bool>,
    /// `--prove-auth`: (outcome code, scheme, what the chain was checked against).
    pub auth_proof: Option<(String, Option<String>, String)>,
}

fn is_pq_name(g: &str) -> bool {
    g.contains("MLKEM") || g.contains("ML-KEM")
}

fn answer_of(verdict: &str, unreachable: bool, not_checked: bool) -> Answer {
    if not_checked {
        return Answer::NotChecked;
    }
    if unreachable {
        return Answer::Unreachable;
    }
    match verdict {
        "pq" | "pqWithWarning" => Answer::Pq,
        "mixed" => Answer::Mixed,
        "notPq" | "noTls13" | "broken" => Answer::Classical,
        _ => Answer::Unreachable,
    }
}

fn camel<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

impl Obs {
    /// From a one-host report.
    pub fn from_report(r: &crate::Report) -> Obs {
        let verdict = crate::scan::verdict_code(r.verdict).to_string();
        let mut answers: Vec<(String, Answer)> = if r.addresses.is_empty() {
            vec![(r.ip.clone().unwrap_or_default(), answer_of(&verdict, r.verdict == crate::Verdict::Unreachable, false))]
        } else {
            r.addresses.iter().map(|a| (a.ip.clone(), answer_of(crate::scan::verdict_code(a.verdict), a.unreachable, a.not_checked))).collect()
        };
        answers.extend(r.reprobes.iter().map(|a| (a.ip.clone(), answer_of(crate::scan::verdict_code(a.verdict), a.unreachable, a.not_checked))));
        let normal_profile = r.normal_profile.as_ref().map(|n| match &n.result.reply {
            crate::Reply::Hello { hrr, group, .. } => Some(!hrr && group.is_some_and(crate::is_pq)),
            _ => None,
        });
        let normal_group = r.normal_profile.as_ref().and_then(|n| n.result.reply.group()).map(crate::group_name);
        let confirmation = r.confirmation.as_ref().filter(|c| c.completed).map(|c| (c.stack.clone(), c.pq, r.evidence.confirmation_agrees));
        let (chain_keys, chain_issuers) = r.auth.as_ref().map(|a| (a.chain.iter().map(|c| c.key.clone()).collect(), a.chain.iter().map(|c| c.issuer.clone()).collect())).unwrap_or_default();
        #[cfg(feature = "trust")]
        let (anchor, anchor_key, trust_checked) = r.trust.as_ref().map(|t| (t.anchor.clone(), t.anchor_key.clone(), true)).unwrap_or((None, None, false));
        #[cfg(not(feature = "trust"))]
        let (anchor, anchor_key, trust_checked) = (None, None, false);
        let classical_refused = r.probes.iter().find(|p| p.id == crate::ProbeId::Tls13Classical).map(|p| !p.reply.is_hello());
        Obs {
            observed_at: r.checked_at / 1000,
            verdict,
            edge: r.fingerprint.edge.clone(),
            pq_seen: match r.evidence.capability {
                crate::evidence::Seen::Confirmed => Some(true),
                crate::evidence::Seen::NotSeen => Some(false),
                crate::evidence::Seen::Inconclusive => None,
            },
            contradiction: r.evidence.contradiction.is_some(),
            answers,
            normal_profile,
            normal_group,
            confirmation,
            chain_keys,
            chain_issuers,
            mldsa: r.auth.as_ref().map(|a| camel(&a.mldsa)),
            anchor_key,
            anchor,
            trust_checked,
            classical_refused,
            auth_proof: r.auth_proof.as_ref().map(|p| (camel(&p.outcome), p.scheme.clone(), p.anchors.clone())),
        }
    }

    /// From a stored scan record (any version: fields a record doesn't have are simply unknown,
    /// which is how November's records, with no normal profile, confirmation or chain, classify).
    pub fn from_record(r: &crate::scan::Record) -> Obs {
        let ev = r.evidence.as_ref();
        let pq_seen = match ev.and_then(|e| e["capability"].as_str()) {
            Some("confirmed") => Some(true),
            Some("not-seen") => Some(false),
            Some(_) => None,
            // Older records: no evidence block; the verdict says whether a PQ group was picked.
            None => match r.verdict.as_str() {
                "pq" | "pqWithWarning" | "mixed" => Some(true),
                "notPq" | "noTls13" => Some(false),
                _ => None,
            },
        };
        let answers = if r.addresses.is_empty() {
            vec![(r.ip.clone().unwrap_or_default(), answer_of(&r.verdict, r.verdict == "unreachable", false))]
        } else {
            r.addresses.iter().map(|a| (a.ip.clone(), answer_of(&a.verdict, a.verdict == "unreachable", a.not_checked))).collect()
        };
        let normal_profile = r.normal_profile.as_ref().map(|n| match (&n.tls, &n.group) {
            (Some(_), Some(g)) => Some(!n.hrr && is_pq_name(g)),
            (Some(_), None) => Some(false),
            _ => None,
        });
        let confirmation = r.confirmation.as_ref().filter(|c| c["completed"].as_bool() == Some(true)).map(|c| {
            (c["stack"].as_str().unwrap_or("?").to_string(), c["pq"].as_bool() == Some(true), ev.and_then(|e| e["confirmationAgrees"].as_bool()))
        });
        let chain = r.chain.clone().unwrap_or_default();
        let mut chain_keys: Vec<String> = chain.iter().map(|c| c.key.clone()).collect();
        // Older --auth records have only the leaf's key.
        if chain_keys.is_empty() {
            chain_keys.extend(r.leaf_key.clone());
        }
        Obs {
            observed_at: r.checked_at / 1000,
            verdict: r.verdict.clone(),
            edge: r.edge.clone(),
            pq_seen,
            contradiction: ev.is_some_and(|e| !e["contradiction"].is_null()),
            answers,
            normal_group: r.normal_profile.as_ref().and_then(|n| n.group.clone()),
            normal_profile,
            confirmation,
            chain_issuers: if chain.is_empty() { chain_keys.iter().map(|_| None).collect() } else { chain.iter().map(|c| c.issuer.clone()).collect() },
            chain_keys,
            mldsa: r.mldsa.clone(),
            anchor_key: r.trust.as_ref().and_then(|t| t.anchor_key.clone()),
            anchor: r.trust.as_ref().and_then(|t| t.anchor.clone()),
            trust_checked: r.trust.is_some(),
            classical_refused: None,
            auth_proof: None,
        }
    }

    /// The whole chain was recorded (not just the leaf's key).
    fn chain_known(&self) -> bool {
        self.chain_keys.len() > 1 || self.chain_issuers.iter().any(Option::is_some)
    }
}

// ── The rules ──────────────────────────────────────────────────────────────────────────────

fn cell(state: State, mixed: Option<Mixed>, evidence: Vec<EvidenceRef>, limits: Vec<String>, observed: u64) -> Cell {
    // The evidence caps the state, whatever the rules above reached.
    let state = if state == State::U { State::U } else { state.min(cap(&evidence)).max(State::C) };
    Cell { state, rank: state.rank(), mixed, evidence, limits, observed_at: crate::cbom::rfc3339(observed * 1000), expires_at: crate::cbom::rfc3339((observed + VALID_SECS) * 1000) }
}

fn unknown(why: &str, observed: u64) -> Cell {
    cell(State::U, None, vec![], vec![why.to_string()], observed)
}

/// Key exchange, visitor → server.
pub fn kx(o: &Obs) -> Cell {
    let t = o.observed_at;
    if matches!(o.verdict.as_str(), "unreachable" | "error" | "skipped" | "") {
        return unknown("the server wasn't reached", t);
    }
    if o.contradiction {
        return unknown("pqdoctor's probes and the confirmation handshake disagree", t);
    }
    let measured: Vec<Answer> = o.answers.iter().map(|a| a.1).filter(|a| matches!(a, Answer::Pq | Answer::Classical | Answer::Mixed)).collect();
    if measured.is_empty() {
        return unknown("no address answered", t);
    }
    let wire = |detail: String| EvidenceRef { kind: Kind::Wire, source: "pqdoctor probes".into(), detail };
    let pq = measured.iter().filter(|a| **a == Answer::Pq).count();
    // Weakest link within the cell: any address or repeat that isn't post-quantum.
    if pq < measured.len() {
        let mixed = (pq > 0 || measured.contains(&Answer::Mixed)).then_some(Mixed { pq, of: measured.len() });
        let detail = match mixed {
            Some(m) => format!("post-quantum on {} of {} addresses and repeats", m.pq, m.of),
            None => "no probe got a post-quantum group".into(),
        };
        if mixed.is_none() && o.pq_seen.is_none() {
            return unknown("the post-quantum hello was never answered", t);
        }
        return cell(State::C, mixed, vec![wire(detail)], vec![], t);
    }
    // Every address got post-quantum from the probes: offered at least.
    let mut evidence = vec![wire("a post-quantum hello got a post-quantum group on every address".into())];
    let mut limits = vec![];
    let mut state = State::O;
    match o.normal_profile {
        None => limits.push("the normal-profile hello wasn't sent, so offered can't be told from negotiated (--normal-profile)".into()),
        Some(None) => limits.push("the normal-profile hello got no answer".into()),
        Some(Some(false)) => limits.push(format!("a normal client gets {}: post-quantum is offered, not negotiated", o.normal_group.as_deref().unwrap_or("a classical group"))),
        Some(Some(true)) => {
            state = State::N;
            evidence.push(EvidenceRef { kind: Kind::Wire, source: format!("normal-profile hello ({})", crate::NORMAL_PROFILE_ID), detail: o.normal_group.clone().unwrap_or_default() });
        }
    }
    if state == State::N {
        // V: a second implementation agrees, on every address, with nothing left unchecked.
        let mut v = true;
        match &o.confirmation {
            Some((stack, true, Some(true))) => evidence.push(EvidenceRef { kind: Kind::SecondImpl, source: stack.clone(), detail: "a complete TLS 1.3 handshake on a post-quantum group".into() }),
            Some((_, false, _)) => {
                v = false;
                limits.push("the confirmation handshake completed on a classical group".into());
            }
            Some(_) => {
                v = false;
                limits.push("the confirmation handshake's agreement isn't known".into());
            }
            None => {
                v = false;
                limits.push("no completed confirmation handshake (a second TLS implementation)".into());
            }
        }
        if o.answers.iter().any(|a| a.1 == Answer::NotChecked) {
            v = false;
            limits.push("IPv6 addresses weren't checked from here (no IPv6 route)".into());
        }
        if o.answers.iter().any(|a| a.1 == Answer::Unreachable) {
            v = false;
            limits.push("an address didn't answer".into());
        }
        if v {
            state = State::V;
        }
    }
    cell(state, None, evidence, limits, t)
}

/// Certificate signatures, visitor → server.
pub fn auth(o: &Obs) -> Cell {
    let t = o.observed_at;
    // Proved beats read: a handshake that verified the ML-DSA CertificateVerify (N) and the chain to
    // an anchor (V). Draft decision 2026-12-08. It offered only ML-DSA, so it is the server's
    // capability, not what visitors negotiate today.
    if let Some((code, scheme, anchors)) = &o.auth_proof {
        let s = scheme.clone().unwrap_or_else(|| "ML-DSA".into());
        let proof = |detail: String| EvidenceRef { kind: Kind::SecondImpl, source: "--prove-auth (rustls + aws-lc-rs, ML-DSA only)".into(), detail };
        let cap_note = "proved by a handshake that offered only ML-DSA: normal clients don't offer ML-DSA yet, so this is what the server can do, not what visitors get".to_string();
        match code.as_str() {
            "proved" => return cell(State::V, None, vec![proof(format!("{s} CertificateVerify verified over the transcript; the chain verified to {anchors}"))], vec![cap_note], t),
            "signature-only" => return cell(State::N, None, vec![proof(format!("{s} CertificateVerify verified; the chain didn't verify to {anchors}"))], vec![cap_note, "the chain isn't verified to a trusted anchor (give your root with --anchor), so this isn't V".into()], t),
            "signature-invalid" => return cell(State::C, None, vec![proof(format!("the {s} CertificateVerify didn't verify"))], vec!["the server sent an ML-DSA certificate but didn't prove it holds the key: never counted as protected".into()], t),
            _ => {}
        }
    }
    let Some(leaf) = o.chain_keys.first() else {
        return unknown("certificates weren't checked (--auth)", t);
    };
    let wire = |detail: String| EvidenceRef { kind: Kind::Wire, source: "pqdoctor certificate probes".into(), detail };
    let gap = "no normal client offers ML-DSA yet, so negotiated (N) and verified (V) can't be measured".to_string();
    if leaf.starts_with("ml-dsa") || o.mldsa.as_deref() == Some("serves") {
        return cell(State::O, None, vec![wire("an ML-DSA chain is served to a client that asks for ML-DSA".into())], vec![gap], t);
    }
    cell(State::C, None, vec![wire(format!("the leaf's key is {leaf}"))], vec![], t)
}

/// P-256 keys on the CA side: served intermediates, and the root from the trust store.
pub fn p256_warnings(o: &Obs) -> Vec<String> {
    let mut w = vec![];
    if o.chain_known() {
        for (i, k) in o.chain_keys.iter().enumerate().skip(1) {
            if k == "ec-p256" {
                let who = o.chain_issuers.get(i - 1).cloned().flatten().unwrap_or_else(|| "an intermediate".into());
                w.push(format!("a CA certificate in the served chain has a P-256 key ({who})"));
            }
        }
    }
    if o.anchor_key.as_deref() == Some("ec-p256") {
        w.push(format!("the root the chain ends at has a P-256 key ({}; not served, from the trust store)", o.anchor.as_deref().unwrap_or("?")));
    }
    w
}

/// The cells of one path, from one observation.
pub fn path(name: &str, o: &Obs, controlled: bool) -> Path {
    let k = kx(o);
    let enforced = if !controlled {
        Enforced::NotApplicable
    } else {
        match o.classical_refused {
            Some(true) if k.state >= State::O => Enforced::Yes,
            Some(_) => Enforced::No,
            None => Enforced::Unknown,
        }
    };
    Path { name: name.into(), controlled, enforced, kx: k, auth: auth(o) }
}

/// Every cell older than `VALID_SECS` at `as_of` becomes U.
pub fn expire(q: &mut Qsl, as_of: u64, observed: u64) {
    if as_of > observed + VALID_SECS {
        let why = format!("expired: observed {}, more than 30 days before {}", crate::cbom::rfc3339(observed * 1000), crate::cbom::rfc3339(as_of * 1000));
        for p in &mut q.paths {
            for c in [&mut p.kx, &mut p.auth] {
                *c = Cell { state: State::U, rank: None, mixed: None, evidence: c.evidence.clone(), limits: vec![why.clone()], observed_at: c.observed_at.clone(), expires_at: c.expires_at.clone() };
            }
        }
    }
}

/// The QSL block for one check, judged as of `as_of` (Unix seconds; for stored data, its own
/// observation time). `origin`: a direct check of the origin (`--origin`), when there is one.
pub fn classify(o: &Obs, origin: Option<&Obs>, controlled: bool, as_of: u64) -> Qsl {
    classify_with(o, origin, None, controlled, as_of)
}

/// `classify`, plus a provider's logs of the edge → origin hop (`--cloudflare-logs`).
pub fn classify_with(o: &Obs, origin: Option<&Obs>, logs: Option<&HopLog>, controlled: bool, as_of: u64) -> Qsl {
    let mut paths = vec![];
    match &o.edge {
        Some(edge) => {
            paths.push(path("visitor_to_edge", o, controlled));
            // The hop behind the edge: nothing in a check from outside sees it. A direct origin
            // check is its own path, never this one; it only places the hop together with a
            // provider's statement (`edge_to_origin`).
            let t = o.observed_at;
            let origin_kx = origin.map(kx);
            let enforced = if controlled { Enforced::Unknown } else { Enforced::NotApplicable };
            let kx_cell = edge_to_origin(edge, t, origin_kx.as_ref(), logs, as_of);
            let auth_cell = unknown("no provider evidence for the certificates on the edge → origin hop", t);
            paths.push(Path { name: "edge_to_origin".into(), controlled, enforced, kx: kx_cell, auth: auth_cell });
        }
        None => paths.push(path("visitor_to_server", o, controlled)),
    }
    if let Some(og) = origin {
        paths.push(path("direct_to_origin", og, controlled));
    }
    let mut q = Qsl { qsl_version: QSL_VERSION, schema: SCHEMA, profile_id: crate::NORMAL_PROFILE_ID, as_of: crate::cbom::rfc3339(as_of * 1000), paths, warnings: p256_warnings(o) };
    expire(&mut q, as_of, o.observed_at);
    q
}

// ── The edge → origin hop: provider statements and provider logs ────────────────────────────

/// What a provider says about post-quantum key exchange to origins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// Not offered to origins yet.
    NoPqToOrigin,
    /// Used when the origin supports it (the provider picks it then).
    PqWhenOriginSupports,
}

/// One provider statement, with where it was read and when. Edited by hand; re-checked before
/// `checked` is `FACT_VALID_SECS` old, or it stops counting.
#[derive(Debug, Clone, Copy)]
pub struct ProviderFact {
    /// As `fingerprint.edge` names it.
    pub edge: &'static str,
    pub claim: Claim,
    /// The provider's words, short.
    pub statement: &'static str,
    pub source: &'static str,
    /// The day it was read (YYYY-MM-DD), and the same as Unix seconds.
    pub checked: &'static str,
    pub checked_at: u64,
}

/// A provider statement counts for this long after it was read; then the hop is U again.
pub const FACT_VALID_SECS: u64 = 90 * 86_400;

/// Read on 2026-12-08 from the providers' own pages.
pub const PROVIDER_FACTS: &[ProviderFact] = &[
    ProviderFact {
        edge: "cloudfront",
        claim: Claim::NoPqToOrigin,
        statement: "AWS: \"For connections to origin servers, support is coming soon\" (hybrid post-quantum key exchange is on between viewers and CloudFront)",
        source: "https://aws.amazon.com/security/post-quantum-cryptography/aws-pq-readiness-confidentiality/",
        checked: "2026-12-08",
        checked_at: 1_796_688_000,
    },
    ProviderFact {
        edge: "cloudflare",
        claim: Claim::PqWhenOriginSupports,
        statement: "Cloudflare: \"Cloudflare selects X25519MLKEM768 when the origin supports it and compliance requirements allow it\" (Automatic key exchange, on by default)",
        source: "https://developers.cloudflare.com/ssl/origin-configuration/automatic-key-exchange/",
        checked: "2026-12-08",
        checked_at: 1_796_688_000,
    },
];

pub fn provider_fact(edge: &str) -> Option<&'static ProviderFact> {
    PROVIDER_FACTS.iter().find(|f| f.edge == edge)
}

/// The key-exchange cell of the edge → origin hop. Strongest evidence first: the provider's logs of
/// the hop, then the provider's statement (placed by a direct origin check where it depends on the
/// origin), else U.
pub fn edge_to_origin(edge: &str, observed: u64, origin_kx: Option<&Cell>, logs: Option<&HopLog>, as_of: u64) -> Cell {
    if let Some(l) = logs.filter(|_| edge == "cloudflare") {
        return l.cell();
    }
    let Some(f) = provider_fact(edge) else {
        return unknown("no provider evidence for the edge → origin hop", observed);
    };
    if as_of > f.checked_at + FACT_VALID_SECS {
        return unknown(&format!("the provider's statement was read {}, more than 90 days ago; re-check it", f.checked), observed);
    }
    let said = EvidenceRef { kind: Kind::Provider, source: f.source.into(), detail: format!("{} (read {})", f.statement, f.checked) };
    let not_measured = "from the provider's statement, not measured on this hop (the provider's logs or a canary origin would measure it)".to_string();
    match f.claim {
        Claim::NoPqToOrigin => cell(State::C, None, vec![said], vec![not_measured], observed),
        Claim::PqWhenOriginSupports => {
            let Some(og) = origin_kx.filter(|c| c.state != State::U) else {
                return Cell { evidence: vec![said], ..unknown("the provider uses post-quantum only to an origin that supports it: check the origin directly (--origin) to place this hop, or read the provider's logs (--cloudflare-logs)", observed) };
            };
            let origin_ev = EvidenceRef { kind: Kind::Wire, source: "pqdoctor probes of the origin (--origin)".into(), detail: format!("the origin's key exchange is {:?} when checked directly", og.state) };
            let same_listener = "assumes the provider reaches the origin at the address checked, with the same TLS settings".to_string();
            if og.state >= State::O {
                let zone = "the zone can turn Automatic key exchange off, or set compliance requirements that rule it out; that isn't visible from here".to_string();
                cell(State::N, None, vec![said, origin_ev], vec![not_measured, same_listener, zone], observed)
            } else {
                cell(State::C, None, vec![said, origin_ev], vec![not_measured, same_listener], observed)
            }
        }
    }
}

/// Origin connections from a provider's request logs, for one host.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct HopLog {
    pub source: String,
    /// Group name → requests, for requests with a known group.
    pub groups: std::collections::BTreeMap<String, u64>,
    /// Requests whose group is unknown (`UNK`: a cache hit, or not determined).
    pub unknown: u64,
    /// First and last request time seen (Unix seconds), when the logs have them.
    pub first: Option<u64>,
    pub last: Option<u64>,
    /// The logs didn't name the host, so every row was counted.
    pub unfiltered: bool,
}

impl HopLog {
    /// Reads Cloudflare HTTP request logs (Logpush or Logpull NDJSON, one request per line) for
    /// `host`: `OriginTLSKeyExchangeGroup`, `ClientRequestHost`, `EdgeStartTimestamp` (RFC 3339 or
    /// Unix seconds / ms / ns). `NONE` (RSA key exchange or no TLS) counts as classical.
    pub fn cloudflare(text: &str, host: &str, source: &str) -> Result<HopLog, String> {
        let mut h = HopLog { source: source.into(), ..HopLog::default() };
        let mut saw_field = false;
        let mut saw_host_field = false;
        for (i, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let v: serde_json::Value = serde_json::from_str(line).map_err(|e| format!("{source}: line {}: not JSON ({e})", i + 1))?;
            if let Some(rh) = v.get("ClientRequestHost").and_then(|x| x.as_str()) {
                saw_host_field = true;
                if !rh.eq_ignore_ascii_case(host) {
                    continue;
                }
            }
            let Some(g) = v.get("OriginTLSKeyExchangeGroup").and_then(|x| x.as_str()) else { continue };
            saw_field = true;
            if let Some(t) = v.get("EdgeStartTimestamp").and_then(timestamp) {
                h.first = Some(h.first.map_or(t, |f| f.min(t)));
                h.last = Some(h.last.map_or(t, |l| l.max(t)));
            }
            match g {
                "UNK" | "" => h.unknown += 1,
                g => *h.groups.entry(g.to_string()).or_default() += 1,
            }
        }
        if !saw_field {
            let whose = if saw_host_field { format!(" for {host}") } else { String::new() };
            return Err(format!("{source}: no request with an OriginTLSKeyExchangeGroup field{whose}; add the field to the Logpush job"));
        }
        h.unfiltered = !saw_host_field;
        Ok(h)
    }

    pub fn known(&self) -> u64 {
        self.groups.values().sum()
    }

    pub fn pq(&self) -> u64 {
        self.groups.iter().filter(|(g, _)| is_pq_name(g)).map(|(_, n)| n).sum()
    }

    /// Weakest link, as for the visitor's hop: every known origin connection on a post-quantum
    /// group → N; any other → C, with the split.
    pub fn cell(&self) -> Cell {
        let t = self.last.unwrap_or(0);
        let (known, pq) = (self.known(), self.pq());
        if known == 0 {
            return unknown(&format!("the logs have no origin connection with a known group ({} UNK: cache hits, or not determined)", self.unknown), t);
        }
        let list: Vec<String> = self.groups.iter().map(|(g, n)| format!("{g} {n}")).collect();
        let span = match (self.first, self.last) {
            (Some(a), Some(b)) => format!(", {} to {}", &crate::cbom::rfc3339(a * 1000)[..10], &crate::cbom::rfc3339(b * 1000)[..10]),
            _ => String::new(),
        };
        let ev = EvidenceRef { kind: Kind::ProviderLog, source: format!("Cloudflare logs, OriginTLSKeyExchangeGroup ({})", self.source), detail: format!("{} origin connections: {}{span}", known, list.join(", ")) };
        let mut limits = vec![];
        if self.unknown > 0 {
            limits.push(format!("{} requests had no origin connection or an unknown group (UNK) and weren't counted", self.unknown));
        }
        if self.unfiltered {
            limits.push("the logs don't name the host (ClientRequestHost), so every row was counted".into());
        }
        if self.last.is_none() {
            limits.push("the logs have no EdgeStartTimestamp, so this can't be dated or expire".into());
        }
        if pq == known {
            limits.push("the provider's own account of the hop: V needs a second view of it (a canary origin's record)".into());
            cell(State::N, None, vec![ev], limits, t)
        } else {
            cell(State::C, Some(Mixed { pq: pq as usize, of: known as usize }), vec![ev], limits, t)
        }
    }
}

/// A log timestamp as Unix seconds: RFC 3339, or a number in seconds, milliseconds or nanoseconds.
fn timestamp(v: &serde_json::Value) -> Option<u64> {
    let n = match v {
        serde_json::Value::Number(n) => n.as_f64()?,
        serde_json::Value::String(s) => match s.parse::<f64>() {
            Ok(x) => x,
            Err(_) => return rfc3339_secs(s),
        },
        _ => return None,
    };
    let secs = if n > 1e17 { n / 1e9 } else if n > 1e11 { n / 1e3 } else { n };
    (secs.is_finite() && secs >= 0.0).then_some(secs as u64)
}

/// "YYYY-MM-DDTHH:MM:SS[.frac](Z|+00:00)" as Unix seconds (UTC only, as Logpush writes it).
fn rfc3339_secs(s: &str) -> Option<u64> {
    let s = s.strip_suffix('Z').or_else(|| s.strip_suffix("+00:00"))?;
    let (date, time) = s.split_once(['T', ' '])?;
    let d: Vec<i64> = date.split('-').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let t: Vec<i64> = time.split('.').next()?.split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    if d.len() != 3 || t.len() != 3 || !(1..=12).contains(&d[1]) || !(1..=31).contains(&d[2]) || t[0] > 23 || t[1] > 59 || t[2] > 60 {
        return None;
    }
    // Days since 1970-01-01 (Howard Hinnant's days_from_civil).
    let (y, m) = if d[1] <= 2 { (d[0] - 1, d[1]) } else { (d[0], d[1]) };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d[2] - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    u64::try_from(days * 86_400 + t[0] * 3600 + t[1] * 60 + t[2]).ok()
}

pub fn text(q: &Qsl) -> String {
    let name = |s: State| match s {
        State::U => "U (unknown)",
        State::C => "C (classical)",
        State::O => "O (offered)",
        State::N => "N (negotiated)",
        State::V => "V (verified)",
    };
    let mut o = format!("\nQSL v{} — what was measured, per path; not a NIST category, FIPS level or certification\n", QSL_VERSION);
    for p in &q.paths {
        let mixed = p.kx.mixed.map(|m| format!(", mixed {}/{}", m.pq, m.of)).unwrap_or_default();
        o += &format!("  {:<18} key exchange {}{mixed} · certificates {}", p.name, name(p.kx.state), name(p.auth.state));
        if p.controlled {
            o += &format!(" · enforced: {}", serde_json::to_value(p.enforced).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default());
        }
        o += "\n";
        let mut shown: Vec<&String> = vec![];
        for l in p.kx.limits.iter().chain(&p.auth.limits) {
            if !shown.contains(&l) {
                shown.push(l);
                o += &format!("    · {l}\n");
            }
        }
    }
    for w in &q.warnings {
        o += &format!("  Warning: {w}\n");
    }
    if let Some(p) = q.paths.first() {
        o += &format!("  Observed {}; this evidence expires {}.\n", &p.kx.observed_at[..10.min(p.kx.observed_at.len())], &p.kx.expires_at[..10.min(p.kx.expires_at.len())]);
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: u64 = 86_400;
    const T: u64 = 1_796_601_600; // 2026-12-07

    fn pq_host() -> Obs {
        Obs {
            observed_at: T,
            verdict: "pq".into(),
            pq_seen: Some(true),
            answers: vec![("192.0.2.1".into(), Answer::Pq), ("192.0.2.2".into(), Answer::Pq)],
            normal_profile: Some(Some(true)),
            normal_group: Some("X25519MLKEM768".into()),
            confirmation: Some(("rustls 0.23 + aws-lc-rs".into(), true, Some(true))),
            chain_keys: vec!["ec-p256".into(), "ec-p384".into()],
            chain_issuers: vec![Some("Example CA".into()), Some("Example Root".into())],
            ..Obs::default()
        }
    }

    #[test]
    fn proved_authentication_outranks_a_read_chain() {
        let p = |c: &str| Obs { auth_proof: Some((c.into(), Some("ML-DSA-65".into()), "your anchors (ca.pem)".into())), chain_keys: vec!["ml-dsa-65".into()], ..pq_host() };
        assert_eq!(auth(&p("proved")).state, State::V);
        assert_eq!(auth(&p("signature-only")).state, State::N);
        assert_eq!(auth(&p("signature-invalid")).state, State::C);
        // No ML-DSA on offer: what was read decides.
        assert_eq!(auth(&p("no-mldsa")).state, State::O);
    }

    #[test]
    fn evidence_caps_the_state() {
        let e = |kind| EvidenceRef { kind, source: String::new(), detail: String::new() };
        assert_eq!(cap(&[]), State::U);
        assert_eq!(cap(&[e(Kind::Config)]), State::O);
        assert_eq!(cap(&[e(Kind::Wire)]), State::N);
        assert_eq!(cap(&[e(Kind::Config), e(Kind::SecondImpl)]), State::V);
        assert_eq!(State::U.rank(), None);
        assert!(State::V.rank() > State::C.rank());
    }

    #[test]
    fn key_exchange_climbs_only_as_far_as_its_evidence() {
        let k = kx(&pq_host());
        assert_eq!(k.state, State::V, "{:?}", k.limits);
        assert!(k.evidence.iter().any(|e| e.kind == Kind::SecondImpl));

        // Without the second implementation: negotiated, not verified.
        let k = kx(&Obs { confirmation: None, ..pq_host() });
        assert_eq!(k.state, State::N);
        assert!(k.limits.iter().any(|l| l.contains("confirmation")));
        let k = kx(&Obs { confirmation: Some(("rustls".into(), true, None)), ..pq_host() });
        assert_eq!(k.state, State::N);

        // An unchecked IPv6 address keeps it from V.
        let mut o = pq_host();
        o.answers.push(("2001:db8::1".into(), Answer::NotChecked));
        assert_eq!(kx(&o).state, State::N);

        // A normal client gets classical: offered.
        let k = kx(&Obs { normal_profile: Some(Some(false)), normal_group: Some("X25519".into()), ..pq_host() });
        assert_eq!(k.state, State::O);
        assert!(k.limits[0].contains("X25519"));
        // No normal-profile hello: offered, and it says why.
        let k = kx(&Obs { normal_profile: None, ..pq_host() });
        assert_eq!(k.state, State::O);
        assert!(k.limits[0].contains("--normal-profile"));
    }

    #[test]
    fn the_weakest_address_decides_and_the_split_is_kept() {
        let mut o = pq_host();
        o.answers[1].1 = Answer::Classical;
        let k = kx(&o);
        assert_eq!(k.state, State::C);
        assert_eq!(k.mixed, Some(Mixed { pq: 1, of: 2 }));
        // A repeat that came back classical counts the same.
        let mut o = pq_host();
        o.answers.push(("192.0.2.1".into(), Answer::Classical));
        assert_eq!(kx(&o).mixed, Some(Mixed { pq: 2, of: 3 }));
        // Classical everywhere: C with no split.
        let o = Obs { verdict: "notPq".into(), pq_seen: Some(false), answers: vec![("192.0.2.1".into(), Answer::Classical)], ..Obs::default() };
        let k = kx(&o);
        assert_eq!((k.state, k.mixed), (State::C, None));
    }

    #[test]
    fn unknown_is_never_a_pass() {
        assert_eq!(kx(&Obs { verdict: "unreachable".into(), ..pq_host() }).state, State::U);
        assert_eq!(kx(&Obs { contradiction: true, ..pq_host() }).state, State::U);
        let silent = Obs { verdict: "notPq".into(), pq_seen: None, answers: vec![("192.0.2.1".into(), Answer::Classical)], ..Obs::default() };
        assert_eq!(kx(&silent).state, State::U);
        assert_eq!(kx(&silent).rank, None);
    }

    #[test]
    fn certificates_stop_at_offered() {
        assert_eq!(auth(&Obs { chain_keys: vec![], ..pq_host() }).state, State::U);
        assert_eq!(auth(&pq_host()).state, State::C);
        let a = auth(&Obs { mldsa: Some("serves".into()), ..pq_host() });
        assert_eq!(a.state, State::O);
        assert!(a.limits[0].contains("ML-DSA"));
        assert_eq!(auth(&Obs { chain_keys: vec!["ml-dsa-65".into()], ..pq_host() }).state, State::O);
    }

    #[test]
    fn cells_expire_after_thirty_days() {
        let o = pq_host();
        let fresh = classify(&o, None, false, T + 29 * DAY);
        assert_eq!(fresh.paths[0].kx.state, State::V);
        let old = classify(&o, None, false, T + 31 * DAY);
        assert!(old.paths.iter().all(|p| p.kx.state == State::U && p.auth.state == State::U));
        assert!(old.paths[0].kx.limits[0].starts_with("expired"));
        assert_eq!(fresh.paths[0].kx.observed_at, crate::cbom::rfc3339(T * 1000));
    }

    #[test]
    fn an_edge_splits_the_path_and_the_hidden_hop_is_unknown() {
        let q = classify(&Obs { edge: Some("cloudflare".into()), ..pq_host() }, None, false, T);
        let names: Vec<&str> = q.paths.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["visitor_to_edge", "edge_to_origin"]);
        assert_eq!(q.paths[1].kx.state, State::U);
        let origin = Obs { verdict: "notPq".into(), pq_seen: Some(false), answers: vec![("198.51.100.7".into(), Answer::Classical)], ..Obs::default() };
        // An edge with no provider statement: the direct origin check doesn't place its hop.
        let q = classify(&Obs { edge: Some("akamai".into()), ..pq_host() }, Some(&origin), false, T);
        assert_eq!(q.paths[2].name, "direct_to_origin");
        assert_eq!(q.paths[2].kx.state, State::C);
        assert_eq!(q.paths[1].kx.state, State::U, "a direct origin check says nothing about the edge's hop");
        assert!(q.paths.iter().all(|p| p.enforced == Enforced::NotApplicable));
        let json = serde_json::to_value(&q).unwrap();
        assert_eq!(json["qslVersion"], "0.1-draft");
        assert_eq!(json["paths"][1]["kx"]["state"], "U");
    }

    #[test]
    fn a_provider_statement_places_the_hidden_hop() {
        // CloudFront says no post-quantum to origins: C, from the statement, not measured.
        let q = classify(&Obs { edge: Some("cloudfront".into()), ..pq_host() }, None, false, T);
        let hop = &q.paths[1];
        assert_eq!((hop.name.as_str(), hop.kx.state), ("edge_to_origin", State::C));
        assert_eq!(hop.kx.evidence[0].kind, Kind::Provider);
        assert!(hop.kx.limits[0].contains("not measured"));
        assert_eq!(hop.auth.state, State::U);
        // A statement older than 90 days stops counting.
        let late = classify(&Obs { edge: Some("cloudfront".into()), observed_at: T + 100 * DAY, ..pq_host() }, None, false, T + 100 * DAY);
        assert_eq!(late.paths[1].kx.state, State::U);
        // Cloudflare depends on the origin: U alone, N when the origin is post-quantum, C when not.
        let cf = Obs { edge: Some("cloudflare".into()), ..pq_host() };
        assert_eq!(classify(&cf, None, false, T).paths[1].kx.state, State::U);
        assert_eq!(classify(&cf, None, false, T).paths[1].kx.evidence[0].kind, Kind::Provider);
        let pq_origin = pq_host();
        assert_eq!(classify(&cf, Some(&pq_origin), false, T).paths[1].kx.state, State::N);
        let classical = Obs { verdict: "notPq".into(), pq_seen: Some(false), answers: vec![("198.51.100.7".into(), Answer::Classical)], ..Obs::default() };
        assert_eq!(classify(&cf, Some(&classical), false, T).paths[1].kx.state, State::C);
        // An edge with no statement stays U.
        assert_eq!(classify(&Obs { edge: Some("akamai".into()), ..pq_host() }, Some(&pq_origin), false, T).paths[1].kx.state, State::U);
        for f in PROVIDER_FACTS {
            assert!(f.source.starts_with("https://") && f.checked.len() == 10);
            assert_eq!(crate::cbom::rfc3339(f.checked_at * 1000)[..10], *f.checked, "checked_at matches checked");
        }
    }

    #[test]
    fn cloudflare_logs_measure_the_hidden_hop() {
        let line = |host: &str, g: &str, t: &str| format!(r#"{{"ClientRequestHost":"{host}","OriginTLSKeyExchangeGroup":"{g}","EdgeStartTimestamp":{t}}}"#);
        let all_pq = [line("a.example", "X25519MLKEM768", "\"2026-12-07T10:00:00Z\""), line("a.example", "UNK", "1796637600"), line("b.example", "X25519", "1796637600000000000")].join("\n");
        let h = HopLog::cloudflare(&all_pq, "A.example", "logs.json").unwrap();
        assert_eq!((h.known(), h.pq(), h.unknown, h.unfiltered), (1, 1, 1, false));
        assert_eq!(h.first, Some(1_796_637_600));
        let cf = Obs { edge: Some("cloudflare".into()), ..pq_host() };
        let q = classify_with(&cf, None, Some(&h), false, T);
        assert_eq!(q.paths[1].kx.state, State::N);
        assert_eq!(q.paths[1].kx.evidence[0].kind, Kind::ProviderLog);
        // Weakest link: one classical origin connection makes it C, with the split.
        let mixed = [line("a.example", "X25519MLKEM768", "1796637600"), line("a.example", "NONE", "1796637601"), line("a.example", "X25519", "1796637602")].join("\n");
        let c = HopLog::cloudflare(&mixed, "a.example", "l").unwrap().cell();
        assert_eq!((c.state, c.mixed), (State::C, Some(Mixed { pq: 1, of: 3 })));
        // Only cache hits: U. No field at all: an error that says which field.
        assert_eq!(HopLog::cloudflare(&line("a.example", "UNK", "1"), "a.example", "l").unwrap().cell().state, State::U);
        assert!(HopLog::cloudflare(r#"{"ClientRequestHost":"a.example"}"#, "a.example", "l").unwrap_err().contains("OriginTLSKeyExchangeGroup"));
        // The logs count only for a Cloudflare edge.
        let other = classify_with(&Obs { edge: Some("cloudfront".into()), ..pq_host() }, None, Some(&h), false, T);
        assert_eq!(other.paths[1].kx.evidence[0].kind, Kind::Provider);
        // Millisecond timestamps.
        assert_eq!(timestamp(&serde_json::json!(1_796_637_600_000u64)), Some(1_796_637_600));
        assert_eq!(rfc3339_secs("2026-12-08T00:00:00Z"), Some(1_796_688_000));
        assert_eq!(rfc3339_secs("2024-02-29T12:00:00.5+00:00"), Some(1_709_208_000));
        assert_eq!(rfc3339_secs("2026-12-08T00:00:00+05:00"), None, "only UTC is read");
    }

    #[test]
    fn enforcement_only_on_a_controlled_path() {
        let q = classify(&Obs { classical_refused: Some(true), ..pq_host() }, None, true, T);
        assert_eq!(q.paths[0].enforced, Enforced::Yes);
        let q = classify(&Obs { classical_refused: Some(false), ..pq_host() }, None, true, T);
        assert_eq!(q.paths[0].enforced, Enforced::No);
        let q = classify(&Obs { classical_refused: None, ..pq_host() }, None, true, T);
        assert_eq!(q.paths[0].enforced, Enforced::Unknown);
    }

    #[test]
    fn p256_on_the_ca_side_is_warned_about() {
        let q = classify(&pq_host(), None, false, T);
        assert!(q.warnings.is_empty(), "the leaf's own P-256 key isn't a CA key: {:?}", q.warnings);
        let mut o = pq_host();
        o.chain_keys = vec!["ec-p256".into(), "ec-p256".into()];
        o.anchor_key = Some("ec-p256".into());
        o.anchor = Some("Example Root".into());
        let w = p256_warnings(&o);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].contains("Example CA") && w[1].contains("trust store"));
        assert!(!w.iter().any(|w| w.contains("20")), "no distrust date: none is sourced");
        let t = text(&classify(&o, None, false, T));
        assert!(t.contains("not a NIST category") && t.contains("Warning:"));
    }

    #[test]
    fn a_november_record_classifies_with_what_it_has() {
        let r = crate::scan::Record { host: "example.com".into(), port: 443, ip: Some("192.0.2.1".into()), verdict: "pq".into(), checked_at: T * 1000, ..Default::default() };
        let o = Obs::from_record(&r);
        let k = kx(&o);
        assert_eq!(k.state, State::O);
        assert!(k.limits[0].contains("normal-profile"));
        assert_eq!(auth(&o).state, State::U);
        let r = crate::scan::Record { verdict: "unreachable".into(), ..r };
        assert_eq!(kx(&Obs::from_record(&r)).state, State::U);
    }

    /// Classify a JSONL of scan records (each as of its own date) and count the states:
    /// `PQD_QSL_JSONL=runs/…/results.jsonl cargo test -- --ignored qsl_counts --nocapture`
    #[test]
    #[ignore]
    fn qsl_counts() {
        use std::collections::BTreeMap;
        let path = std::env::var("PQD_QSL_JSONL").expect("PQD_QSL_JSONL");
        let text = std::fs::read_to_string(&path).unwrap();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut limits: BTreeMap<String, usize> = BTreeMap::new();
        let (mut n, mut bad) = (0, 0);
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let Ok(r) = serde_json::from_str::<crate::scan::Record>(line) else {
                bad += 1;
                continue;
            };
            if r.protocol.is_some() {
                continue;
            }
            n += 1;
            let o = Obs::from_record(&r);
            let q = classify(&o, None, false, o.observed_at);
            let p = &q.paths[0];
            *counts.entry(format!("kx {:?}", p.kx.state)).or_default() += 1;
            *counts.entry(format!("auth {:?}", p.auth.state)).or_default() += 1;
            if p.kx.mixed.is_some() {
                *counts.entry("kx mixed".into()).or_default() += 1;
            }
            if !q.warnings.is_empty() {
                *counts.entry("p256 CA warning".into()).or_default() += 1;
            }
            for l in &p.kx.limits {
                *limits.entry(l.chars().take(70).collect()).or_default() += 1;
            }
        }
        println!("{path}: {n} TLS records ({bad} unreadable)");
        for (k, v) in counts {
            println!("  {k:<18} {v:>7}  {:.2}%", 100.0 * v as f64 / n.max(1) as f64);
        }
        println!("  kx limits:");
        for (k, v) in limits {
            println!("    {v:>7}  {k}");
        }
    }
}
