//! Consistency across a name's addresses, and between IPv4 and IPv6 (build order, stage 3 #13).
//!
//! A name with several addresses is several servers to its clients: which one a client gets is the
//! resolver's and the client's choice (a dual-stack browser races IPv6 against IPv4, RFC 8305, and
//! takes IPv6 when it connects quickly). `merge_addresses` already warns when the addresses
//! disagree; this says how: the same everywhere, split by family (every IPv4 address one way,
//! every IPv6 address another, typically a separate IPv6 front end or load balancer), or
//! different within a family (one server in a pool configured apart), and on what: post-quantum or
//! not, the reason, the group, the TLS version.

use crate::{AddressResult, Verdict};
use serde::{Deserialize, Serialize};

/// One address family's addresses.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Family {
    /// "4" or "6".
    pub family: String,
    pub addresses: usize,
    /// Answered (reached and gave a result).
    pub answered: usize,
    /// Of those answered, how many were post-quantum.
    pub pq: usize,
    /// Never contacted (an IPv6 address on a machine with no IPv6 route).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub not_checked: usize,
    /// The groups the answered addresses negotiated, each once.
    pub groups: Vec<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Consistency {
    /// same | family-split | within-family | one-answered | none-answered
    pub finding: String,
    pub families: Vec<Family>,
    /// What the answered addresses differ on: "post-quantum", "cause", "group", "tls-version".
    pub differs_on: Vec<String>,
    /// The addresses that differ from the first answered one.
    pub odd: Vec<String>,
    pub note: String,
}

fn pq(v: Verdict) -> bool {
    matches!(v, Verdict::Pq | Verdict::PqWithWarning)
}

fn fam_name(f: &str) -> &'static str {
    if f == "6" { "IPv6" } else { "IPv4" }
}

/// None for a name with one address (nothing to compare).
pub fn assess(results: &[AddressResult]) -> Option<Consistency> {
    if results.len() < 2 {
        return None;
    }
    let mut families: Vec<Family> = Vec::new();
    for f in ["4", "6"] {
        let of: Vec<&AddressResult> = results.iter().filter(|r| r.family == f).collect();
        if of.is_empty() {
            continue;
        }
        let answered: Vec<&&AddressResult> = of.iter().filter(|r| !r.unreachable).collect();
        let mut groups: Vec<String> = Vec::new();
        for r in &answered {
            if let Some(g) = &r.group {
                if !groups.contains(g) {
                    groups.push(g.clone());
                }
            }
        }
        families.push(Family {
            family: f.into(),
            addresses: of.len(),
            answered: answered.len(),
            pq: answered.iter().filter(|r| pq(r.verdict)).count(),
            not_checked: of.iter().filter(|r| r.not_checked).count(),
            groups,
        });
    }
    let answered: Vec<&AddressResult> = results.iter().filter(|r| !r.unreachable).collect();
    let summary = families
        .iter()
        .map(|f| format!("{} {} of {} answered, {} post-quantum", fam_name(&f.family), f.answered, f.addresses, f.pq))
        .collect::<Vec<_>>()
        .join("; ");
    if answered.len() < 2 {
        let finding = if answered.is_empty() { "none-answered" } else { "one-answered" };
        let note = format!("{summary}: with fewer than two answers there is nothing to compare; the addresses not reached may answer differently.");
        return Some(Consistency { finding: finding.into(), families, differs_on: vec![], odd: vec![], note });
    }
    let first = answered[0];
    let mut differs_on = Vec::new();
    let differ = |k: &dyn Fn(&AddressResult) -> String| answered.iter().any(|r| k(r) != k(first));
    if differ(&|r| pq(r.verdict).to_string()) {
        differs_on.push("post-quantum".to_string());
    }
    if differ(&|r| r.cause_code.code().to_string()) {
        differs_on.push("cause".into());
    }
    if differ(&|r| r.group.clone().unwrap_or_default()) {
        differs_on.push("group".into());
    }
    if differ(&|r| r.tls_version.clone().unwrap_or_default()) {
        differs_on.push("tls-version".into());
    }
    let key = |r: &AddressResult| (pq(r.verdict), r.cause_code.code(), r.group.clone(), r.tls_version.clone());
    let odd: Vec<String> = answered.iter().filter(|r| key(r) != key(first)).map(|r| r.ip.clone()).collect();
    if differs_on.is_empty() {
        let note = format!("{summary}: every address that answered gave the same result.");
        return Some(Consistency { finding: "same".into(), families, differs_on, odd, note });
    }
    // Every answered address of a family alike, and both families answered: the split is by family.
    let alike = |f: &str| {
        let of: Vec<&&AddressResult> = answered.iter().filter(|r| r.family == f).collect();
        of.first().is_some_and(|a| of.iter().all(|r| key(r) == key(a)))
    };
    let both = families.iter().filter(|f| f.answered > 0).count() == 2;
    let describe = |f: &str| {
        let r = answered.iter().find(|r| r.family == f).expect("a family with an answer");
        format!("{} {}", if pq(r.verdict) { "post-quantum" } else { "not post-quantum" }, r.group.as_deref().map(|g| format!("({g})")).unwrap_or_default())
    };
    let (finding, note) = if both && alike("4") && alike("6") {
        let (v4, v6) = (describe("4"), describe("6"));
        let worse = if answered.iter().any(|r| r.family == "6" && !pq(r.verdict)) && answered.iter().any(|r| r.family == "4" && pq(r.verdict)) {
            " Dual-stack clients that reach IPv6 quickly (most browsers) get the classical one."
        } else if answered.iter().any(|r| r.family == "4" && !pq(r.verdict)) && answered.iter().any(|r| r.family == "6" && pq(r.verdict)) {
            " Clients on IPv4-only networks get the classical one."
        } else {
            ""
        };
        (
            "family-split",
            format!(
                "Split by address family: every IPv4 address is {}, every IPv6 address {}. IPv6 is usually a separate front end (its own load balancer, listener or CDN setting): fix it there.{worse}",
                v4.trim(),
                v6.trim()
            ),
        )
    } else {
        (
            "within-family",
            format!(
                "{summary}. {} differ{} from {}: one server behind the name is configured apart (a pool member or node not updated), so a client's result depends on which it reaches.",
                odd.join(", "),
                if odd.len() == 1 { "s" } else { "" },
                first.ip
            ),
        )
    };
    Some(Consistency { finding: finding.into(), families, differs_on, odd, note })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Cause;

    fn a(ip: &str, v: Verdict, cause: Cause, group: &str) -> AddressResult {
        AddressResult {
            ip: ip.into(),
            verdict: v,
            cause_code: cause,
            group: (!group.is_empty()).then(|| group.to_string()),
            headline: String::new(),
            unreachable: v == Verdict::Unreachable,
            tls_version: (v != Verdict::Unreachable).then(|| "1.3".to_string()),
            family: crate::family_label(ip).into(),
            not_checked: false,
        }
    }

    #[test]
    fn same_split_and_within() {
        let p4 = a("10.0.0.1", Verdict::Pq, Cause::Pq, "X25519MLKEM768");
        let p4b = a("10.0.0.2", Verdict::Pq, Cause::Pq, "X25519MLKEM768");
        let c6 = a("fd00::1", Verdict::NotPq, Cause::NoMlkem, "X25519");
        let c4 = a("10.0.0.3", Verdict::NotPq, Cause::NoMlkem, "X25519");
        assert!(assess(std::slice::from_ref(&p4)).is_none());
        let s = assess(&[p4.clone(), p4b.clone()]).unwrap();
        assert_eq!((s.finding.as_str(), s.differs_on.len()), ("same", 0));
        let f = assess(&[p4.clone(), p4b.clone(), c6.clone()]).unwrap();
        assert_eq!(f.finding, "family-split", "{f:?}");
        assert_eq!(f.odd, vec!["fd00::1".to_string()]);
        assert!(f.differs_on.contains(&"post-quantum".to_string()) && f.differs_on.contains(&"group".to_string()));
        assert!(f.note.contains("most browsers"), "{}", f.note);
        assert_eq!((f.families[0].pq, f.families[1].pq), (2, 0));
        let w = assess(&[p4.clone(), c4, p4b, c6.clone()]).unwrap();
        assert_eq!(w.finding, "within-family", "{w:?}");
        // Unreached addresses are no answer: one answer is nothing to compare.
        let away = a("fd00::2", Verdict::Unreachable, Cause::ConnectFailed, "");
        assert_eq!(assess(&[p4, away]).unwrap().finding, "one-answered");
    }
}
