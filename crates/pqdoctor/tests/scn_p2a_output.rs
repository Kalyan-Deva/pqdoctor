//! Scenario tests, P2/P3 engine batch A (lab/scenarios/results/p2-engine-a.csv): outputs, exports,
//! diff and fixes (categories 20, 28). Record-only pass: failing tests are ignored with the ID.

use pqdoctor::output::{junit, sarif, Item};
use pqdoctor::scan::Record;
use pqdoctor::{build_report, ProbeId, ProbeResult, Reply, Verdict, TLS13, X25519, X25519_MLKEM768};
use std::net::TcpListener;

fn probe(id: ProbeId, reply: Reply) -> ProbeResult {
    ProbeResult { id, label: id.label().into(), summary: pqdoctor::summarize(&reply), reply, ms: 5, unanswered: vec![] }
}
fn hello(hrr: bool, g: u16) -> Reply {
    Reply::Hello { hrr, version: TLS13, cipher: 0x1301, group: Some(g), extensions: vec![0x002b, 0x0033] }
}
fn alert() -> Reply {
    Reply::Alert { level: 2, description: 40 }
}

/// A post-quantum-only server: every hello without ML-KEM is refused, the hybrid is taken.
fn pq_only_report() -> pqdoctor::Report {
    let probes = vec![
        probe(ProbeId::Tls13Classical, alert()),
        probe(ProbeId::PqOnly, hello(false, X25519_MLKEM768)),
        probe(ProbeId::PqPreference, hello(true, X25519_MLKEM768)),
        probe(ProbeId::KyberDraft, alert()),
        probe(ProbeId::PqSplit, hello(false, X25519_MLKEM768)),
        probe(ProbeId::BigClassicalSplit, alert()),
        probe(ProbeId::NistOnly, alert()),
    ];
    build_report("pqonly.test", 443, Some("192.0.2.7".into()), probes, None, 1_700_000_000_000, 40)
}

fn classical_report() -> pqdoctor::Report {
    let probes = vec![
        probe(ProbeId::Tls13Classical, hello(false, X25519)),
        probe(ProbeId::PqOnly, hello(true, X25519)),
        probe(ProbeId::PqPreference, hello(false, X25519)),
        probe(ProbeId::KyberDraft, hello(true, X25519)),
        probe(ProbeId::PqSplit, hello(true, X25519)),
        probe(ProbeId::BigClassicalSplit, hello(false, X25519)),
        probe(ProbeId::NistOnly, hello(false, 0x0017)),
    ];
    build_report("classic.test", 443, Some("192.0.2.8".into()), probes, None, 1_700_000_000_000, 40)
}

/// PQD-0686: a verified post-quantum-only server (classical hellos refused) exits 0 and passes
/// JUnit/SARIF; but every output keyed on the classical probe's ServerHello loses it. The
/// fingerprint's TLS version comes from the classical probe only, so the CBOM lists the host as
/// "no TLS handshake completed" and leaves its X25519MLKEM768 out.
#[test]
fn a_pq_only_server_keeps_its_place_in_every_output() {
    let r = pq_only_report();
    assert_eq!((r.verdict, r.group.as_deref()), (Verdict::Pq, Some("X25519MLKEM768")));
    let rec = Record::from_report(&r);
    assert!(rec.is_pq() && rec.supports_tls13());
    let items = vec![Item::of_report(&r)];
    assert!(junit(&items).contains("failures=\"0\" errors=\"0\""));
    // PQD-1843: it passes JUnit, but SARIF keeps its warning (classical clients refused) as a note.
    let res = &sarif(&items, "x")["runs"][0]["results"][0];
    assert_eq!((res["kind"].as_str(), res["level"].as_str()), (Some("fail"), Some("note")), "{res}");
    assert!(res["message"]["text"].as_str().unwrap().contains("refuses hellos without ML-KEM"), "{res}");
    let bom = pqdoctor::cbom::build(&[r], &[], "scn", "urn:uuid:00000000-0000-4000-8000-000000000000", "2026-11-24T00:00:00Z").to_string();
    assert!(!bom.contains("no TLS handshake completed"), "{bom}");
    assert!(bom.contains("X25519MLKEM768"), "{bom}");
}

/// PQD-0697/0682/0684: a classical endpoint reads the same in every format: notPq / no-mlkem in
/// the record, the CSV and TSV lines, a JUnit <failure> (not an <error>) typed no-mlkem, a SARIF
/// result with ruleId no-mlkem at level error, and a CBOM protocol with verdict notPq.
#[test]
fn a_classical_endpoint_reads_the_same_in_every_format() {
    let r = classical_report();
    assert_eq!((r.verdict, r.cause_code.code()), (Verdict::NotPq, "no-mlkem"));
    let rec = Record::from_report(&r);
    assert_eq!((rec.verdict.as_str(), rec.cause.as_str()), ("notPq", "no-mlkem"));
    let csv = pqdoctor::output::csv_row(&rec);
    assert!(csv.contains("notPq") && csv.contains("no-mlkem"), "{csv}");
    assert!(rec.tsv().contains("notPq") && rec.tsv().contains("no-mlkem"));
    let items = vec![Item::of_report(&r)];
    let j = junit(&items);
    assert!(j.contains("failures=\"1\" errors=\"0\"") && j.contains("<failure type=\"no-mlkem\""), "{j}");
    let s = sarif(&items, "x");
    let res = &s["runs"][0]["results"][0];
    assert_eq!((res["ruleId"].as_str(), res["level"].as_str(), res["properties"]["verdict"].as_str()), (Some("no-mlkem"), Some("error"), Some("notPq")));
    let bom = pqdoctor::cbom::build(&[r], &[], "scn", "urn:uuid:00000000-0000-4000-8000-000000000000", "2026-11-24T00:00:00Z").to_string();
    assert!(bom.contains("\"notPq\"") && bom.contains("no-mlkem"), "{bom}");
}

/// PQD-0698: the group, address and check time of a PQ answer: in the JSON report, the record
/// (JSONL/CSV), SARIF's properties (group, ip) and the CBOM (group component, address, checkedAt).
/// SARIF has no check time and JUnit only pass/fail (checked, recorded as a limit).
#[test]
fn a_pq_answer_keeps_group_address_and_time_where_the_format_has_room() {
    let probes = vec![
        probe(ProbeId::Tls13Classical, hello(false, X25519)),
        probe(ProbeId::PqOnly, hello(false, X25519_MLKEM768)),
        probe(ProbeId::PqPreference, hello(true, X25519_MLKEM768)),
        probe(ProbeId::KyberDraft, hello(true, X25519)),
        probe(ProbeId::PqSplit, hello(false, X25519_MLKEM768)),
        probe(ProbeId::BigClassicalSplit, hello(false, X25519)),
        probe(ProbeId::NistOnly, hello(false, 0x0017)),
    ];
    let r = build_report("pq.test", 443, Some("192.0.2.9".into()), probes, None, 1_700_000_000_123, 40);
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!((json["group"].as_str(), json["ip"].as_str(), json["checkedAt"].as_u64()), (Some("X25519MLKEM768"), Some("192.0.2.9"), Some(1_700_000_000_123)));
    let rec = Record::from_report(&r);
    assert_eq!((rec.group.as_deref(), rec.ip.as_deref(), rec.checked_at), (Some("X25519MLKEM768"), Some("192.0.2.9"), 1_700_000_000_123));
    let csv = pqdoctor::output::csv_row(&rec);
    assert!(csv.contains("X25519MLKEM768") && csv.contains("192.0.2.9"), "{csv}");
    let s = sarif(&[Item::of_report(&r)], "x");
    let p = &s["runs"][0]["results"][0]["properties"];
    assert_eq!((p["group"].as_str(), p["ip"].as_str()), (Some("X25519MLKEM768"), Some("192.0.2.9")));
    let bom = pqdoctor::cbom::build(&[r], &[], "scn", "urn:uuid:00000000-0000-4000-8000-000000000000", "2026-11-24T00:00:00Z").to_string();
    assert!(bom.contains("X25519MLKEM768") && bom.contains("192.0.2.9") && bom.contains("2023-11-14T22:13:20"), "{bom}");
}

/// PQD-0683/0444: unreachable is a JUnit <error> (never a pass), mixed a <failure>.
#[test]
fn junit_never_passes_unreachable_or_mixed() {
    let rec = |v: &str, c: &str| {
        let mut r = Record::error(&pqdoctor::scan::Target { host: format!("{v}.test"), port: 443 }, "x".into());
        r.verdict = v.into();
        r.cause = c.into();
        Item::of_record(&r)
    };
    let j = junit(&[rec("unreachable", "no-reply"), rec("mixed", "pq"), rec("error", "dns")]);
    assert!(j.contains("tests=\"3\" failures=\"1\" errors=\"2\""), "{j}");
}

/// PQD-0695/0687/0717: diff reports a group change with the same verdict as changed, ignores the
/// order addresses were listed in, and doesn't call a host that became unreachable 'regressed'.
#[test]
fn diff_keeps_group_changes_ignores_order_and_outages() {
    let mk = |host: &str, verdict: &str, cause: &str, group: Option<&str>, t: u64| {
        let mut r = Record::error(&pqdoctor::scan::Target { host: host.into(), port: 443 }, "x".into());
        r.verdict = verdict.into();
        r.cause = cause.into();
        r.group = group.map(str::to_string);
        r.checked_at = t;
        r
    };
    let old = vec![mk("g.test", "pqWithWarning", "pq-other-group", Some("SecP256r1MLKEM768"), 1), mk("o.test", "pq", "pq", Some("X25519MLKEM768"), 1), mk("u.test", "pq", "pq", Some("X25519MLKEM768"), 1)];
    let new = vec![mk("u.test", "unreachable", "no-reply", None, 2), mk("o.test", "pq", "pq", Some("X25519MLKEM768"), 2), mk("g.test", "pqWithWarning", "pq-other-group", Some("SecP384r1MLKEM1024"), 2)];
    let d = pqdoctor::history::diff(&old, &new);
    let names = |v: &Vec<pqdoctor::history::Change>| v.iter().map(|c| c.target.clone()).collect::<Vec<_>>();
    assert!(names(&d.changed).iter().any(|t| t.starts_with("g.test")), "{:?}", names(&d.changed));
    assert!(d.regressed.is_empty(), "{:?}", names(&d.regressed));
    assert_eq!(d.unchanged, 1);
}

/// PQD-0699: proxy credentials never appear in the report, its JSON, or an error, even when the
/// proxy can't be reached.
#[test]
fn proxy_credentials_never_reach_the_output() {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let proxy = pqdoctor::Proxy::parse(&format!("http://alice:s3cr3t-pw@127.0.0.1:{}", closed.port())).unwrap();
    assert!(!format!("{proxy:?}").contains("s3cr3t") && !proxy.display().contains("s3cr3t"));
    let opts = pqdoctor::Options { http_header: false, auth: false, all_addresses: false, proxy: Some(proxy), ..Default::default() };
    let target: std::net::SocketAddr = "127.0.0.1:443".parse().unwrap();
    let out = match pqdoctor::check_addr("a.test", 443, target, &opts) {
        Ok(r) => serde_json::to_string(&r).unwrap() + &format!("{r:?}"),
        Err(e) => e,
    };
    assert!(!out.contains("s3cr3t") && !out.contains("alice:"), "{out}");
}

/// PQD-0495: the Cloudflare Tunnel fallback is dropped for STARTTLS services ('a tunnel carries
/// HTTP to Cloudflare; it doesn't stand in for a mail server's TLS'), but kept for the same mail
/// services on their implicit-TLS ports (IMAPS 993 here; also 465, 995, 636), where the same
/// reasoning holds.
#[test]
fn no_tunnel_fallback_for_implicit_tls_mail() {
    let Ok(l) = TcpListener::bind("127.0.0.1:993") else {
        eprintln!("port 993 is taken here; not run");
        return;
    };
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b);
            // TLS 1.2 only: not post-quantum, with fixes.
            let mut sh = vec![3u8, 3];
            sh.extend([7u8; 32]);
            sh.push(0);
            sh.extend([0xc0, 0x2f, 0]);
            let mut m = vec![2u8, 0];
            m.extend((sh.len() as u16).to_be_bytes());
            m.extend(sh);
            let mut rec = vec![22u8, 3, 3];
            rec.extend((m.len() as u16).to_be_bytes());
            rec.extend(m);
            let _ = s.write_all(&rec);
        }
    });
    let addr: std::net::SocketAddr = "127.0.0.1:993".parse().unwrap();
    let opts = pqdoctor::Options { http_header: false, auth: false, all_addresses: false, ..Default::default() };
    let r = pqdoctor::check_addr("imap.test", 993, addr, &opts).unwrap();
    assert_eq!(r.verdict, Verdict::NoTls13);
    assert!(!r.fixes.iter().any(|f| f.title.contains("Cloudflare Tunnel")), "{:?}", r.fixes.iter().map(|f| &f.title).collect::<Vec<_>>());
}
