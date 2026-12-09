//! pqdoctor's CBOM against the official CycloneDX 1.6 schema (the upstream copy in tests/cyclonedx
//! at the workspace root).

use pqdoctor::audit::{AuditReport, SuiteResult};
use pqdoctor::auth::{assess, CertInfo, CertProbe};
use pqdoctor::{build_report, Cause, Verdict};
use serde_json::{json, Value};

const BOM_SCHEMA: &str = include_str!("../../../tests/cyclonedx/bom-1.6.schema.json");
const SPDX_SCHEMA: &str = include_str!("../../../tests/cyclonedx/spdx.schema.json");
const JSF_SCHEMA: &str = include_str!("../../../tests/cyclonedx/jsf-0.82.schema.json");

fn validate(doc: &Value) -> Vec<String> {
    let schema: Value = serde_json::from_str(BOM_SCHEMA).unwrap();
    let spdx: Value = serde_json::from_str(SPDX_SCHEMA).unwrap();
    let jsf: Value = serde_json::from_str(JSF_SCHEMA).unwrap();
    let v = jsonschema::options()
        .should_validate_formats(true)
        .with_resource("http://cyclonedx.org/schema/spdx.schema.json", jsonschema::Resource::from_contents(spdx).unwrap())
        .with_resource("http://cyclonedx.org/schema/jsf-0.82.schema.json", jsonschema::Resource::from_contents(jsf).unwrap())
        .build(&schema)
        .unwrap();
    v.iter_errors(doc).map(|e| format!("{} at {}", e, e.instance_path)).collect()
}

fn cert(key: &str, sig: &str) -> CertInfo {
    CertInfo { subject: Some("origin.example.com".into()), issuer: Some("R11".into()), key: key.into(), signature: sig.into(), bytes: 1200, post_quantum: key.starts_with("ml-dsa") || key.starts_with("slh-dsa"), not_before: Some("2026-01-09T00:00:00Z".into()), not_after: Some("2026-04-09T23:59:59Z".into()) }
}

fn report(host: &str, group: Option<&str>, cipher: u16, key: &str, sig: &str) -> pqdoctor::Report {
    let mut r = build_report(host, 443, Some("198.51.100.7".into()), vec![], Some("nginx".into()), 1_760_000_000_000, 10);
    r.verdict = if group.is_some() { Verdict::Pq } else { Verdict::NotPq };
    r.cause_code = if group.is_some() { Cause::PqPreferred } else { Cause::NoMlkem };
    r.group = group.map(String::from);
    r.fingerprint.tls_version = Some(0x0304);
    r.fingerprint.cipher = Some(cipher);
    let chain = CertProbe::Chain { chain: vec![cert(key, sig)], chain_bytes: 1300, scheme: Some(0x0403) };
    r.auth = Some(assess(&chain, &CertProbe::Alert { description: 40 }, None));
    r
}

#[test]
fn cbom_is_valid_cyclonedx_1_6() {
    let mut a = report("pq.example.com", Some("X25519MLKEM768"), 0x1301, "ec-p256", "ecdsa-sha256");
    a.groups = Some(pqdoctor::groups::summarize_survey(vec![
        pqdoctor::groups::result_of(0x11ec, &pqdoctor::Reply::Hello { hrr: false, version: 0x0304, cipher: 0x1301, group: Some(0x11ec), extensions: vec![] }),
        pqdoctor::groups::result_of(0x0202, &pqdoctor::Reply::Hello { hrr: false, version: 0x0304, cipher: 0x1301, group: Some(0x0202), extensions: vec![] }),
    ]));
    let mut b = report("old.example.com", None, 0x1302, "rsa-2048", "rsa-sha256");
    b.audit = Some(AuditReport {
        versions: vec![],
        suites_under: Some("TLS 1.2".into()),
        suites: vec![SuiteResult { code: 0xc02f, name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(), accepted: true, key_exchange: Some("X25519".into()) }, SuiteResult { code: 0x000a, name: "TLS_RSA_WITH_3DES_EDE_CBC_SHA".into(), accepted: true, key_exchange: None }],
        tested: 51,
        server_preference: Some(true),
        extended_master_secret: Some(true),
        secure_renegotiation: Some(true),
        findings: vec![],
        note: String::new(),
    });
    let c = report("slh.example.com", Some("SecP384r1MLKEM1024"), 0x1303, "slh-dsa-sha2-128s", "slh-dsa-sha2-128s");
    let down = build_report("down.example.com", 443, None, vec![], None, 1_760_000_000_000, 10);
    let ssh = pqdoctor::ssh::diagnose(
        "git.example.com",
        22,
        Some("198.51.100.9".into()),
        pqdoctor::ssh::parse_ident(b"SSH-2.0-OpenSSH_10.0\r\n").unwrap().unwrap().0,
        pqdoctor::ssh::KexInit { kex: vec!["mlkem768x25519-sha256".into(), "curve25519-sha256".into()], host_key: vec!["ssh-ed25519".into()], ..Default::default() },
        1_760_000_000_000,
        5,
    );
    let doc = pqdoctor::cbom::build(&[a, b, c, down], &[ssh], "test inventory", &pqdoctor::cbom::new_serial(), "2026-10-15T12:00:00Z");
    let errs = validate(&doc);
    assert!(errs.is_empty(), "{}\n{}", errs.join("\n"), serde_json::to_string_pretty(&doc).unwrap());

    let comps = doc["components"].as_array().unwrap();
    let by_ref = |r: &str| comps.iter().find(|c| c["bom-ref"] == r).unwrap_or_else(|| panic!("no {r}"));
    let deps = |r: &str| doc["dependencies"].as_array().unwrap().iter().find(|d| d["ref"] == r).map(|d| d["dependsOn"].clone()).unwrap_or(json!([]));
    assert_eq!(deps("alg:X25519MLKEM768"), json!(["alg:ML-KEM-768", "alg:X25519"]));
    assert_eq!(by_ref("alg:ML-KEM-1024")["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.4.3");
    let p = by_ref("proto:tls@pq.example.com:443@198.51.100.7");
    assert!(p["cryptoProperties"]["protocolProperties"]["cryptoRefArray"].as_array().unwrap().contains(&json!("alg:ML-KEM-1024")), "survey groups are linked");
    assert!(p["properties"].as_array().unwrap().contains(&json!({ "name": "pqdoctor:cnsa2", "value": "true" })));
    let old = by_ref("proto:tls@old.example.com:443@198.51.100.7");
    let suites = old["cryptoProperties"]["protocolProperties"]["cipherSuites"].as_array().unwrap();
    assert_eq!(suites.len(), 3, "negotiated + the audit's");
    assert_eq!(by_ref("alg:SLH-DSA-SHA2-128s")["cryptoProperties"]["oid"], "2.16.840.1.101.3.4.3.20");
    assert_eq!(by_ref("alg:SLH-DSA-SHA2-128s")["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 1);
    assert!(by_ref("proto:ssh@git.example.com:22")["properties"].as_array().unwrap().iter().any(|p| p["name"] == "pqdoctor:kexOffered"));
    let meta = doc["metadata"]["properties"].as_array().unwrap();
    assert!(meta.iter().any(|p| p["value"].as_str().unwrap_or("").starts_with("down.example.com:443")), "skipped hosts are noted");
    assert!(!comps.iter().any(|c| c["bom-ref"].as_str().unwrap().contains("down.example.com")));
    // A broken BOM fails, so the validator is really checking.
    let mut bad = doc.clone();
    bad["serialNumber"] = json!("not-a-urn");
    assert!(!validate(&bad).is_empty());
}
