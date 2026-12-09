//! `--history FILE` (one JSON record per check, appended) and `pqdoctor diff old new`: what got
//! fixed, what regressed, what changed in between.

use crate::scan::Record;
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::Write;

/// Appends records to a JSONL file (created if missing).
pub fn append(path: &str, records: &[Record]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("can't open {path}: {e}"))?;
    for r in records {
        writeln!(f, "{}", serde_json::to_string(r).unwrap()).map_err(|e| format!("can't write {path}: {e}"))?;
    }
    Ok(())
}

/// Records from JSONL text, and how many non-blank lines weren't records.
pub fn parse(text: &str) -> (Vec<Record>, usize) {
    let mut out = Vec::new();
    let mut bad = 0;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        match serde_json::from_str::<Record>(line) {
            Ok(r) => out.push(r),
            Err(_) => bad += 1,
        }
    }
    (out, bad)
}

/// The newest record per key (protocol, host, port).
pub fn latest(records: &[Record]) -> BTreeMap<String, Record> {
    let mut m: BTreeMap<String, Record> = BTreeMap::new();
    for r in records {
        let keep = m.get(&r.key()).is_none_or(|old| r.checked_at >= old.checked_at);
        if keep {
            m.insert(r.key(), r.clone());
        }
    }
    m
}

/// What the agent keeps as `latest.jsonl`: this cycle's records, except that a target this cycle
/// didn't answer keeps its last *answered* record from `prev`. Then PQ → unreachable → not PQ is
/// still a regression the cycle it comes back, instead of unreachable → not PQ. Targets no longer
/// in this cycle are dropped.
pub fn carry_forward(prev: &[Record], now: &[Record]) -> Vec<Record> {
    let answered: Vec<Record> = prev.iter().filter(|r| r.is_answered()).cloned().collect();
    let last = latest(&answered);
    now.iter().map(|r| if r.is_answered() { r.clone() } else { last.get(&r.key()).cloned().unwrap_or_else(|| r.clone()) }).collect()
}

/// Writes records as JSONL via a temporary file and a rename, so a crash mid-write never leaves
/// a truncated file behind.
pub fn write_jsonl_atomic(path: &std::path::Path, records: &[Record]) -> Result<(), String> {
    let text: String = records.iter().map(|r| serde_json::to_string(r).unwrap() + "\n").collect();
    let tmp = path.with_extension("jsonl.tmp");
    std::fs::write(&tmp, &text).map_err(|e| format!("can't write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("can't replace {}: {e}", path.display())
    })
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub target: String,
    /// fixed | regressed | changed | added | removed
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<Brief>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<Brief>,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Brief {
    pub verdict: String,
    pub cause: String,
    pub group: Option<String>,
    pub checked_at: u64,
    /// The certificate check's ML-DSA answer (`Record::mldsa`), when the record has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa: Option<String>,
}

impl Brief {
    fn of(r: &Record) -> Brief {
        Brief { verdict: r.verdict.clone(), cause: r.cause.clone(), group: r.group.clone(), checked_at: r.checked_at, mldsa: r.mldsa.clone() }
    }
}

/// The server served an ML-DSA certificate before and now, measured, doesn't (a backend switch
/// back to RSA / ECDSA). Not measured this time (no `--auth`, or `unknown`) isn't a regression:
/// the key exchange alone used to hide this (scenario PQD-0990).
fn auth_regressed(o: &Record, n: &Record) -> bool {
    o.mldsa.as_deref() == Some("serves") && n.is_answered() && matches!(n.mldsa.as_deref(), Some("no-cert" | "ignores-offer" | "rejects-codepoints"))
}

#[derive(Debug, Clone, Serialize, PartialEq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Diff {
    pub fixed: Vec<Change>,
    pub regressed: Vec<Change>,
    /// Was post-quantum, now `mixed`: some of its servers are, some aren't (a rollout, not a regression).
    pub mixed: Vec<Change>,
    pub changed: Vec<Change>,
    pub added: Vec<Change>,
    pub removed: Vec<Change>,
    pub unchanged: usize,
}

/// Compares the newest record per target in each list.
pub fn diff(old: &[Record], new: &[Record]) -> Diff {
    let (a, b) = (latest(old), latest(new));
    let mut d = Diff::default();
    for (k, o) in &a {
        match b.get(k) {
            None => d.removed.push(Change { target: k.clone(), kind: "removed".into(), before: Some(Brief::of(o)), after: None }),
            Some(n) => {
                let c = |kind: &str| Change { target: k.clone(), kind: kind.into(), before: Some(Brief::of(o)), after: Some(Brief::of(n)) };
                if auth_regressed(o, n) && !(o.is_pq() && !n.is_pq() && n.verdict != "mixed") {
                    d.regressed.push(c("auth-regressed"));
                } else if !o.is_pq() && n.is_pq() {
                    d.fixed.push(c("fixed"));
                } else if o.is_pq() && n.verdict == "mixed" {
                    d.mixed.push(c("mixed"));
                } else if o.is_pq() && !n.is_pq() && n.is_answered() {
                    d.regressed.push(c("regressed"));
                } else if o.verdict != n.verdict || o.cause != n.cause || o.group != n.group || (o.mldsa != n.mldsa && n.mldsa.is_some()) {
                    d.changed.push(c("changed"));
                } else {
                    d.unchanged += 1;
                }
            }
        }
    }
    for (k, n) in &b {
        if !a.contains_key(k) {
            d.added.push(Change { target: k.clone(), kind: "added".into(), before: None, after: Some(Brief::of(n)) });
        }
    }
    d
}

pub fn render(d: &Diff) -> String {
    let mut o = String::new();
    let line = |c: &Change| {
        // The ML-DSA answer is shown when it is what changed.
        let auth = c.before.as_ref().zip(c.after.as_ref()).is_some_and(|(b, a)| b.mldsa != a.mldsa && a.mldsa.is_some());
        let brief = |x: &Brief| match (&x.mldsa, auth) {
            (Some(m), true) => format!("{} ({}, ML-DSA: {m})", x.verdict, x.cause),
            _ => format!("{} ({})", x.verdict, x.cause),
        };
        let b = c.before.as_ref().map(brief).unwrap_or_else(|| "—".into());
        let a = c.after.as_ref().map(brief).unwrap_or_else(|| "—".into());
        format!("  {:<44} {b} → {a}\n", c.target)
    };
    for (title, list) in [("Fixed", &d.fixed), ("Regressed", &d.regressed), ("Mixed (some servers post-quantum, some not)", &d.mixed), ("Changed", &d.changed), ("Added", &d.added), ("Removed", &d.removed)] {
        if !list.is_empty() {
            o += &format!("{title} ({})\n", list.len());
            for c in list {
                o += &line(c);
            }
        }
    }
    o += &format!("{} fixed, {} regressed, {} mixed, {} changed, {} added, {} removed, {} unchanged\n", d.fixed.len(), d.regressed.len(), d.mixed.len(), d.changed.len(), d.added.len(), d.removed.len(), d.unchanged);
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::Target;

    fn rec(host: &str, verdict: &str, cause: &str, at: u64) -> Record {
        let mut r = Record::error(&Target { host: host.into(), port: 443 }, String::new());
        r.verdict = verdict.into();
        r.cause = cause.into();
        r.checked_at = at;
        r
    }

    #[test]
    fn mixed_is_not_a_regression() {
        let old = vec![rec("g.dev", "pq", "pq-preferred", 1), rec("h.dev", "mixed", "no-mlkem", 1)];
        let new = vec![rec("g.dev", "mixed", "no-mlkem", 2), rec("h.dev", "pq", "pq-preferred", 2)];
        let d = diff(&old, &new);
        assert!(d.regressed.is_empty());
        assert_eq!(d.mixed.len(), 1);
        assert_eq!(d.fixed.len(), 1, "mixed → pq is fixed");
        assert!(render(&d).contains("0 regressed, 1 mixed"));
    }

    #[test]
    fn fixed_regressed_changed_added_removed() {
        let old = vec![rec("a.dev", "notPq", "no-mlkem", 1), rec("b.dev", "pq", "pq-preferred", 1), rec("c.dev", "notPq", "no-mlkem", 1), rec("d.dev", "pq", "pq", 1), rec("gone.dev", "pq", "pq", 1), rec("e.dev", "pq", "pq", 1)];
        let new = vec![rec("a.dev", "pq", "pq-preferred", 2), rec("b.dev", "notPq", "pinned-nist", 2), rec("c.dev", "notPq", "pinned-nist", 2), rec("d.dev", "pq", "pq", 2), rec("new.dev", "pq", "pq", 2), rec("e.dev", "unreachable", "no-reply", 2)];
        let d = diff(&old, &new);
        let t = |v: &Vec<Change>| v.iter().map(|c| c.target.clone()).collect::<Vec<_>>();
        assert_eq!(t(&d.fixed), ["a.dev:443"]);
        assert_eq!(t(&d.regressed), ["b.dev:443"]);
        assert_eq!(t(&d.changed), ["c.dev:443", "e.dev:443"], "unreachable isn't a regression, but it's a change");
        assert_eq!((t(&d.added), t(&d.removed), d.unchanged), (vec!["new.dev:443".to_string()], vec!["gone.dev:443".to_string()], 1));
        assert!(render(&d).contains("1 fixed, 1 regressed, 0 mixed, 2 changed, 1 added, 1 removed, 1 unchanged"));
    }

    #[test]
    fn an_outage_in_between_still_shows_the_regression() {
        // Cycle 1 PQ, cycle 2 unreachable, cycle 3 not PQ: latest.jsonl keeps the PQ answer.
        let c1 = vec![rec("a.dev", "pq", "pq", 1), rec("b.dev", "pq", "pq", 1)];
        let c2 = vec![rec("a.dev", "unreachable", "no-reply", 2), rec("b.dev", "pq", "pq", 2)];
        let latest2 = carry_forward(&c1, &c2);
        assert_eq!((latest2[0].verdict.as_str(), latest2[0].checked_at), ("pq", 1), "carried forward");
        assert_eq!(latest2[1].checked_at, 2);
        let c3 = vec![rec("a.dev", "notPq", "no-mlkem", 3), rec("b.dev", "pq", "pq", 3)];
        let d = diff(&latest2, &c3);
        assert_eq!(d.regressed.iter().map(|c| c.target.as_str()).collect::<Vec<_>>(), ["a.dev:443"]);
        // Never answered: the unanswered record itself is kept; gone targets are dropped.
        let only = carry_forward(&c1, &[rec("new.dev", "error", "dns", 4)]);
        assert_eq!((only.len(), only[0].host.as_str()), (1, "new.dev"));
        // Written whole via a rename, no temporary file left behind.
        let dir = std::env::temp_dir().join(format!("pqdoctor-latest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("latest.jsonl");
        write_jsonl_atomic(&p, &latest2).unwrap();
        write_jsonl_atomic(&p, &c3).unwrap();
        let (back, bad) = parse(&std::fs::read_to_string(&p).unwrap());
        assert_eq!((back.len(), bad, back[0].verdict.as_str()), (2, 0, "notPq"));
        assert!(!p.with_extension("jsonl.tmp").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mldsa_to_rsa_is_a_regression_even_with_the_key_exchange_still_pq() {
        // PQD-0990: a TLS backend switch keeps X25519MLKEM768 but serves RSA instead of ML-DSA.
        let with = |host: &str, at: u64, m: Option<&str>| {
            let mut r = rec(host, "pq", "pq-preferred", at);
            r.mldsa = m.map(str::to_string);
            r
        };
        let old = vec![with("a.dev", 1, Some("serves")), with("b.dev", 1, Some("serves")), with("c.dev", 1, Some("serves")), with("d.dev", 1, Some("no-cert"))];
        let new = vec![with("a.dev", 2, Some("no-cert")), with("b.dev", 2, None), with("c.dev", 2, Some("unknown")), with("d.dev", 2, Some("serves"))];
        let d = diff(&old, &new);
        let t = |v: &Vec<Change>| v.iter().map(|c| c.target.clone()).collect::<Vec<_>>();
        assert_eq!(t(&d.regressed), ["a.dev:443"]);
        assert_eq!(d.regressed[0].kind, "auth-regressed");
        assert_eq!(t(&d.changed), ["c.dev:443", "d.dev:443"], "unknown isn't a regression; no-cert → serves is a change");
        assert_eq!(d.unchanged, 1, "not measured this time (no --auth) says nothing");
        assert!(render(&d).contains("pq (pq-preferred, ML-DSA: serves) → pq (pq-preferred, ML-DSA: no-cert)"), "{}", render(&d));
        // The key exchange regressing as well is still reported once, as a regression.
        let both = diff(&[with("e.dev", 1, Some("serves"))], &[{ let mut r = with("e.dev", 2, Some("no-cert")); r.verdict = "notPq".into(); r.cause = "no-mlkem".into(); r }]);
        assert_eq!((both.regressed.len(), both.regressed[0].kind.as_str()), (1, "regressed"));
    }

    #[test]
    fn latest_wins_and_round_trips_jsonl() {
        let dir = std::env::temp_dir().join(format!("pqdoctor-hist-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("h.jsonl");
        let _ = std::fs::remove_file(&p);
        let ps = p.to_str().unwrap();
        append(ps, &[rec("a.dev", "notPq", "no-mlkem", 1)]).unwrap();
        append(ps, &[rec("a.dev", "pq", "pq", 5), rec("a.dev", "notPq", "no-mlkem", 3)]).unwrap();
        let (all, bad) = parse(&(std::fs::read_to_string(&p).unwrap() + "not json\n"));
        assert_eq!((all.len(), bad), (3, 1));
        assert_eq!(latest(&all)["a.dev:443"].verdict, "pq");
        let mut ssh = rec("a.dev", "pq", "ssh-mlkem", 1);
        ssh.protocol = Some("ssh".into());
        ssh.port = 22;
        assert_eq!(ssh.key(), "ssh://a.dev:22");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
