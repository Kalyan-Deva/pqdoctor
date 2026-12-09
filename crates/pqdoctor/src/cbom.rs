//! `--cbom FILE`: a CycloneDX 1.6 CBOM (cryptography bill of materials) from pqdoctor's reports,
//! modelled on Flarebox's (src-tauri/src/cbom.rs) and validated against the same official schema
//! in the tests (tests/cbom.rs). For each host: the TLS protocol it negotiated, its key exchange
//! group (a hybrid's parts linked), its cipher suite's algorithms, the other post-quantum groups the
//! survey found, the TLS 1.2 suites an audit found, and its certificate with the signature
//! algorithm and public key — each a `cryptographic-asset` component, linked through
//! `dependencies`. SSH servers get an `ssh` protocol component. Nothing is guessed about hosts that
//! didn't answer: they're listed as skipped in the metadata.

use crate::ssh::SshReport;
use crate::{Report, Verdict};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

struct Algo {
    name: &'static str,
    primitive: &'static str,
    param: Option<&'static str>,
    curve: Option<&'static str>,
    mode: Option<&'static str>,
    padding: Option<&'static str>,
    oid: Option<&'static str>,
    functions: &'static [&'static str],
    classical: Option<u32>,
    /// NIST PQC security category (0 = broken by a quantum computer).
    nist: Option<u32>,
    parts: &'static [&'static str],
}

const fn a(name: &'static str, primitive: &'static str) -> Algo {
    Algo { name, primitive, param: None, curve: None, mode: None, padding: None, oid: None, functions: &[], classical: None, nist: None, parts: &[] }
}

const KEX: &[&str] = &["keygen", "encapsulate", "decapsulate"];
const AGREE: &[&str] = &["keygen", "keyderive"];
const AEAD: &[&str] = &["encrypt", "decrypt", "tag"];
const SIGN: &[&str] = &["sign", "verify"];

fn algo(name: &str) -> Option<Algo> {
    Some(match name {
        "X25519MLKEM768" => Algo { param: Some("768"), functions: KEX, nist: Some(3), parts: &["ML-KEM-768", "X25519"], ..a("X25519MLKEM768", "kem") },
        "SecP256r1MLKEM768" => Algo { param: Some("768"), functions: KEX, nist: Some(3), parts: &["ML-KEM-768", "ECDH-P-256"], ..a("SecP256r1MLKEM768", "kem") },
        "SecP384r1MLKEM1024" => Algo { param: Some("1024"), functions: KEX, nist: Some(5), parts: &["ML-KEM-1024", "ECDH-P-384"], ..a("SecP384r1MLKEM1024", "kem") },
        "sntrup761x25519" => Algo { functions: KEX, parts: &["X25519"], ..a("sntrup761x25519", "kem") },
        "X25519Kyber768Draft00" => Algo { param: Some("768"), functions: KEX, parts: &["Kyber768-Draft00", "X25519"], ..a("X25519Kyber768Draft00", "kem") },
        "Kyber768-Draft00" => Algo { param: Some("768"), functions: KEX, ..a("Kyber768-Draft00", "kem") },
        // NIST CSOR: id-alg-ml-kem-512/768/1024 = 2.16.840.1.101.3.4.4.1–3.
        "ML-KEM-512" | "MLKEM512" => Algo { param: Some("512"), oid: Some("2.16.840.1.101.3.4.4.1"), functions: KEX, nist: Some(1), ..a("ML-KEM-512", "kem") },
        "ML-KEM-768" | "MLKEM768" => Algo { param: Some("768"), oid: Some("2.16.840.1.101.3.4.4.2"), functions: KEX, nist: Some(3), ..a("ML-KEM-768", "kem") },
        "ML-KEM-1024" | "MLKEM1024" => Algo { param: Some("1024"), oid: Some("2.16.840.1.101.3.4.4.3"), functions: KEX, nist: Some(5), ..a("ML-KEM-1024", "kem") },
        "X25519" => Algo { curve: Some("curve25519"), oid: Some("1.3.101.110"), functions: AGREE, classical: Some(128), nist: Some(0), ..a("X25519", "key-agree") },
        "P-256" | "ECDH-P-256" => Algo { curve: Some("secp256r1"), functions: AGREE, classical: Some(128), nist: Some(0), ..a("ECDH-P-256", "key-agree") },
        "P-384" | "ECDH-P-384" => Algo { curve: Some("secp384r1"), functions: AGREE, classical: Some(192), nist: Some(0), ..a("ECDH-P-384", "key-agree") },
        "P-521" | "ECDH-P-521" => Algo { curve: Some("secp521r1"), functions: AGREE, classical: Some(256), nist: Some(0), ..a("ECDH-P-521", "key-agree") },
        "AES-128-GCM" => Algo { param: Some("128"), mode: Some("gcm"), oid: Some("2.16.840.1.101.3.4.1.6"), functions: AEAD, classical: Some(128), nist: Some(1), ..a("AES-128-GCM", "ae") },
        "AES-256-GCM" => Algo { param: Some("256"), mode: Some("gcm"), oid: Some("2.16.840.1.101.3.4.1.46"), functions: AEAD, classical: Some(256), nist: Some(5), ..a("AES-256-GCM", "ae") },
        "ChaCha20-Poly1305" => Algo { param: Some("256"), oid: Some("1.2.840.113549.1.9.16.3.18"), functions: AEAD, classical: Some(256), ..a("ChaCha20-Poly1305", "ae") },
        "SHA-256" => Algo { param: Some("256"), oid: Some("2.16.840.1.101.3.4.2.1"), functions: &["digest"], classical: Some(128), nist: Some(2), ..a("SHA-256", "hash") },
        "SHA-384" => Algo { param: Some("384"), oid: Some("2.16.840.1.101.3.4.2.2"), functions: &["digest"], classical: Some(192), nist: Some(4), ..a("SHA-384", "hash") },
        "ecdsa-sha256" => Algo { oid: Some("1.2.840.10045.4.3.2"), functions: SIGN, classical: Some(128), nist: Some(0), ..a("ecdsa-with-SHA256", "signature") },
        "ecdsa-sha384" => Algo { oid: Some("1.2.840.10045.4.3.3"), functions: SIGN, classical: Some(192), nist: Some(0), ..a("ecdsa-with-SHA384", "signature") },
        "ecdsa-sha512" => Algo { oid: Some("1.2.840.10045.4.3.4"), functions: SIGN, classical: Some(256), nist: Some(0), ..a("ecdsa-with-SHA512", "signature") },
        "rsa-sha256" => Algo { padding: Some("pkcs1v15"), oid: Some("1.2.840.113549.1.1.11"), functions: SIGN, nist: Some(0), ..a("sha256WithRSAEncryption", "signature") },
        "rsa-sha384" => Algo { padding: Some("pkcs1v15"), oid: Some("1.2.840.113549.1.1.12"), functions: SIGN, nist: Some(0), ..a("sha384WithRSAEncryption", "signature") },
        "rsa-sha512" => Algo { padding: Some("pkcs1v15"), oid: Some("1.2.840.113549.1.1.13"), functions: SIGN, nist: Some(0), ..a("sha512WithRSAEncryption", "signature") },
        "rsa-sha1" => Algo { padding: Some("pkcs1v15"), oid: Some("1.2.840.113549.1.1.5"), functions: SIGN, nist: Some(0), ..a("sha1WithRSAEncryption", "signature") },
        "rsa-pss" => Algo { oid: Some("1.2.840.113549.1.1.10"), functions: SIGN, nist: Some(0), ..a("RSASSA-PSS", "signature") },
        "ed25519" => Algo { curve: Some("edwards25519"), oid: Some("1.3.101.112"), functions: SIGN, classical: Some(128), nist: Some(0), ..a("Ed25519", "signature") },
        "ed448" => Algo { curve: Some("edwards448"), oid: Some("1.3.101.113"), functions: SIGN, classical: Some(224), nist: Some(0), ..a("Ed448", "signature") },
        "ml-dsa-44" => Algo { param: Some("44"), oid: Some("2.16.840.1.101.3.4.3.17"), functions: SIGN, nist: Some(2), ..a("ML-DSA-44", "signature") },
        "ml-dsa-65" => Algo { param: Some("65"), oid: Some("2.16.840.1.101.3.4.3.18"), functions: SIGN, nist: Some(3), ..a("ML-DSA-65", "signature") },
        "ml-dsa-87" => Algo { param: Some("87"), oid: Some("2.16.840.1.101.3.4.3.19"), functions: SIGN, nist: Some(5), ..a("ML-DSA-87", "signature") },
        // FIPS 205 categories: 128 → 1, 192 → 3, 256 → 5. OIDs from NIST CSOR (sigAlgs 20–31).
        "slh-dsa-sha2-128s" => Algo { param: Some("sha2-128s"), oid: Some("2.16.840.1.101.3.4.3.20"), functions: SIGN, nist: Some(1), ..a("SLH-DSA-SHA2-128s", "signature") },
        "slh-dsa-sha2-128f" => Algo { param: Some("sha2-128f"), oid: Some("2.16.840.1.101.3.4.3.21"), functions: SIGN, nist: Some(1), ..a("SLH-DSA-SHA2-128f", "signature") },
        "slh-dsa-sha2-192s" => Algo { param: Some("sha2-192s"), oid: Some("2.16.840.1.101.3.4.3.22"), functions: SIGN, nist: Some(3), ..a("SLH-DSA-SHA2-192s", "signature") },
        "slh-dsa-sha2-192f" => Algo { param: Some("sha2-192f"), oid: Some("2.16.840.1.101.3.4.3.23"), functions: SIGN, nist: Some(3), ..a("SLH-DSA-SHA2-192f", "signature") },
        "slh-dsa-sha2-256s" => Algo { param: Some("sha2-256s"), oid: Some("2.16.840.1.101.3.4.3.24"), functions: SIGN, nist: Some(5), ..a("SLH-DSA-SHA2-256s", "signature") },
        "slh-dsa-sha2-256f" => Algo { param: Some("sha2-256f"), oid: Some("2.16.840.1.101.3.4.3.25"), functions: SIGN, nist: Some(5), ..a("SLH-DSA-SHA2-256f", "signature") },
        "slh-dsa-shake-128s" => Algo { param: Some("shake-128s"), oid: Some("2.16.840.1.101.3.4.3.26"), functions: SIGN, nist: Some(1), ..a("SLH-DSA-SHAKE-128s", "signature") },
        "slh-dsa-shake-128f" => Algo { param: Some("shake-128f"), oid: Some("2.16.840.1.101.3.4.3.27"), functions: SIGN, nist: Some(1), ..a("SLH-DSA-SHAKE-128f", "signature") },
        "slh-dsa-shake-192s" => Algo { param: Some("shake-192s"), oid: Some("2.16.840.1.101.3.4.3.28"), functions: SIGN, nist: Some(3), ..a("SLH-DSA-SHAKE-192s", "signature") },
        "slh-dsa-shake-192f" => Algo { param: Some("shake-192f"), oid: Some("2.16.840.1.101.3.4.3.29"), functions: SIGN, nist: Some(3), ..a("SLH-DSA-SHAKE-192f", "signature") },
        "slh-dsa-shake-256s" => Algo { param: Some("shake-256s"), oid: Some("2.16.840.1.101.3.4.3.30"), functions: SIGN, nist: Some(5), ..a("SLH-DSA-SHAKE-256s", "signature") },
        "slh-dsa-shake-256f" => Algo { param: Some("shake-256f"), oid: Some("2.16.840.1.101.3.4.3.31"), functions: SIGN, nist: Some(5), ..a("SLH-DSA-SHAKE-256f", "signature") },
        "ec-p256" => Algo { curve: Some("secp256r1"), oid: Some("1.2.840.10045.2.1"), functions: SIGN, classical: Some(128), nist: Some(0), ..a("ECDSA-P-256", "signature") },
        "ec-p384" => Algo { curve: Some("secp384r1"), oid: Some("1.2.840.10045.2.1"), functions: SIGN, classical: Some(192), nist: Some(0), ..a("ECDSA-P-384", "signature") },
        "ec-p521" => Algo { curve: Some("secp521r1"), oid: Some("1.2.840.10045.2.1"), functions: SIGN, classical: Some(256), nist: Some(0), ..a("ECDSA-P-521", "signature") },
        _ => return None,
    })
}

fn rsa_key(bits: u32) -> (Algo, String, String) {
    // SP 800-57 Part 1 Rev. 5, Table 2.
    let classical = match bits {
        0..=1023 => 0,
        1024..=2047 => 80,
        2048..=3071 => 112,
        3072..=7679 => 128,
        7680..=15359 => 192,
        _ => 256,
    };
    (Algo { oid: Some("1.2.840.113549.1.1.1"), functions: SIGN, classical: Some(classical), nist: Some(0), ..a("RSA", "signature") }, format!("RSA-{bits}"), bits.to_string())
}

fn key_bits(key: &str) -> Option<u32> {
    Some(match key {
        "ec-p256" | "ed25519" => 256,
        "ec-p384" => 384,
        "ec-p521" => 521,
        "ed448" => 456,
        // FIPS 204 Table 2.
        "ml-dsa-44" => 1312 * 8,
        "ml-dsa-65" => 1952 * 8,
        "ml-dsa-87" => 2592 * 8,
        // FIPS 205 Table 2: public keys of 32, 48 and 64 bytes.
        k if k.starts_with("slh-dsa") && k.contains("128") => 256,
        k if k.starts_with("slh-dsa") && k.contains("192") => 384,
        k if k.starts_with("slh-dsa") && k.contains("256") => 512,
        k => k.strip_prefix("rsa-")?.parse().ok()?,
    })
}

fn suite(code: u16) -> Option<(&'static str, &'static [&'static str])> {
    Some(match code {
        0x1301 => ("TLS_AES_128_GCM_SHA256", &["AES-128-GCM", "SHA-256"]),
        0x1302 => ("TLS_AES_256_GCM_SHA384", &["AES-256-GCM", "SHA-384"]),
        0x1303 => ("TLS_CHACHA20_POLY1305_SHA256", &["ChaCha20-Poly1305", "SHA-256"]),
        0xc02b => ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", &["AES-128-GCM", "SHA-256"]),
        0xc02f => ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", &["AES-128-GCM", "SHA-256"]),
        0xc02c => ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", &["AES-256-GCM", "SHA-384"]),
        0xc030 => ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", &["AES-256-GCM", "SHA-384"]),
        0xcca9 => ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", &["ChaCha20-Poly1305", "SHA-256"]),
        0xcca8 => ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", &["ChaCha20-Poly1305", "SHA-256"]),
        _ => return None,
    })
}

fn prop(name: &str, value: impl ToString) -> Value {
    json!({ "name": format!("pqdoctor:{name}"), "value": value.to_string() })
}

fn algo_component(x: &Algo, name: &str, param: Option<&str>) -> Value {
    let mut ap = Map::new();
    ap.insert("primitive".into(), json!(x.primitive));
    if let Some(p) = param.or(x.param) {
        ap.insert("parameterSetIdentifier".into(), json!(p));
    }
    if let Some(c) = x.curve {
        ap.insert("curve".into(), json!(c));
    }
    if let Some(m) = x.mode {
        ap.insert("mode".into(), json!(m));
    }
    if let Some(p) = x.padding {
        ap.insert("padding".into(), json!(p));
    }
    ap.insert("executionEnvironment".into(), json!("unknown"));
    ap.insert("implementationPlatform".into(), json!("unknown"));
    if !x.functions.is_empty() {
        ap.insert("cryptoFunctions".into(), json!(x.functions));
    }
    if let Some(c) = x.classical {
        ap.insert("classicalSecurityLevel".into(), json!(c));
    }
    if let Some(n) = x.nist {
        ap.insert("nistQuantumSecurityLevel".into(), json!(n));
    }
    let mut cp = json!({ "assetType": "algorithm", "algorithmProperties": ap });
    if let Some(o) = x.oid {
        cp["oid"] = json!(o);
    }
    json!({ "type": "cryptographic-asset", "bom-ref": format!("alg:{name}"), "name": name, "cryptoProperties": cp })
}

#[derive(Default)]
struct Bom {
    components: BTreeMap<String, Value>,
    deps: BTreeMap<String, Vec<String>>,
}

impl Bom {
    fn algorithm(&mut self, x: Algo) -> String {
        let name = x.name.to_string();
        self.algorithm_as(x, &name, None)
    }
    fn algorithm_as(&mut self, x: Algo, name: &str, param: Option<&str>) -> String {
        let r = format!("alg:{name}");
        if !self.components.contains_key(&r) {
            self.components.insert(r.clone(), algo_component(&x, name, param));
            for p in x.parts {
                if let Some(part) = algo(p) {
                    let pr = self.algorithm(part);
                    self.depends(&r, &pr);
                }
            }
        }
        r
    }
    fn named(&mut self, name: &str) -> Option<String> {
        if let Some(bits) = name.strip_prefix("rsa-").and_then(|b| b.parse::<u32>().ok()) {
            let (x, n, p) = rsa_key(bits);
            return Some(self.algorithm_as(x, &n, Some(&p)));
        }
        Some(self.algorithm(algo(name)?))
    }
    fn depends(&mut self, from: &str, on: &str) {
        let d = self.deps.entry(from.into()).or_default();
        if !d.iter().any(|x| x == on) {
            d.push(on.into());
        }
    }
}

fn tls_version(v: u16) -> Option<&'static str> {
    Some(match v {
        0x0304 => "1.3",
        0x0303 => "1.2",
        0x0302 => "1.1",
        0x0301 => "1.0",
        _ => return None,
    })
}

fn identifiers(code: u16) -> Value {
    json!([format!("0x{:02X}", code >> 8), format!("0x{:02X}", code & 0xff)])
}

/// The CBOM for these reports. `serial` is a urn:uuid, `timestamp` RFC 3339.
pub fn build(reports: &[Report], ssh: &[SshReport], subject: &str, serial: &str, timestamp: &str) -> Value {
    let mut bom = Bom::default();
    let mut skipped: Vec<String> = vec![];
    let root = "pqdoctor:inventory".to_string();
    for r in reports {
        let host = format!("{}:{}", r.host, r.port);
        let Some(version) = r.fingerprint.tls_version.and_then(tls_version) else {
            skipped.push(format!("{host}: no TLS handshake completed"));
            continue;
        };
        let key = format!("{host}{}", r.ip.as_deref().map(|i| format!("@{i}")).unwrap_or_default());
        let proto_ref = format!("proto:tls@{key}");
        let mut refs: Vec<String> = vec![];
        if let Some(g) = r.group.as_deref() {
            if let Some(gr) = bom.named(g) {
                refs.push(gr);
            }
        }
        if let Some(s) = &r.groups {
            for g in &s.accepted {
                if let Some(gr) = bom.named(g) {
                    refs.push(gr);
                }
            }
        }
        let mut suites = vec![];
        if let Some(code) = r.fingerprint.cipher {
            match suite(code) {
                Some((name, algs)) => {
                    let ar: Vec<String> = algs.iter().filter_map(|n| bom.named(n)).collect();
                    refs.extend(ar.iter().cloned());
                    suites.push(json!({ "name": name, "algorithms": ar, "identifiers": identifiers(code) }));
                }
                None => suites.push(json!({ "name": format!("0x{code:04X}"), "identifiers": identifiers(code) })),
            }
        }
        if let Some(au) = &r.audit {
            for s in &au.suites {
                if Some(s.code) != r.fingerprint.cipher {
                    let mut v = json!({ "name": s.name, "identifiers": identifiers(s.code) });
                    if let Some((_, algs)) = suite(s.code) {
                        let ar: Vec<String> = algs.iter().filter_map(|n| bom.named(n)).collect();
                        v["algorithms"] = json!(ar);
                    }
                    suites.push(v);
                }
            }
        }
        if let Some(leaf) = r.auth.as_ref().and_then(|a| a.chain.first()) {
            let cert_ref = format!("cert:{key}");
            let key_ref = format!("key:{key}");
            let sig_ref = bom.named(&leaf.signature);
            let key_alg = bom.named(&leaf.key);
            let mut cprops = Map::new();
            if let Some(s) = &leaf.subject {
                cprops.insert("subjectName".into(), json!(format!("CN={s}")));
            }
            if let Some(s) = &leaf.issuer {
                cprops.insert("issuerName".into(), json!(format!("CN={s}")));
            }
            if let Some(t) = &leaf.not_before {
                cprops.insert("notValidBefore".into(), json!(t));
            }
            if let Some(t) = &leaf.not_after {
                cprops.insert("notValidAfter".into(), json!(t));
            }
            if let Some(sr) = &sig_ref {
                cprops.insert("signatureAlgorithmRef".into(), json!(sr));
            }
            cprops.insert("subjectPublicKeyRef".into(), json!(key_ref));
            cprops.insert("certificateFormat".into(), json!("X.509"));
            bom.components.insert(
                cert_ref.clone(),
                json!({ "type": "cryptographic-asset", "bom-ref": cert_ref, "name": leaf.subject.clone().unwrap_or_else(|| host.clone()), "cryptoProperties": { "assetType": "certificate", "certificateProperties": cprops } }),
            );
            let mut kprops = json!({ "type": "public-key", "format": "DER" });
            if let Some(kr) = &key_alg {
                kprops["algorithmRef"] = json!(kr);
            }
            if let Some(b) = key_bits(&leaf.key) {
                kprops["size"] = json!(b);
            }
            bom.components.insert(key_ref.clone(), json!({ "type": "cryptographic-asset", "bom-ref": key_ref, "name": format!("{} public key ({host})", leaf.key), "cryptoProperties": { "assetType": "related-crypto-material", "relatedCryptoMaterialProperties": kprops } }));
            if let Some(sr) = sig_ref {
                bom.depends(&cert_ref, &sr);
            }
            bom.depends(&cert_ref, &key_ref);
            if let Some(kr) = key_alg {
                bom.depends(&key_ref, &kr);
            }
            refs.push(cert_ref);
        }
        let mut seen = std::collections::HashSet::new();
        refs.retain(|x| seen.insert(x.clone()));
        let mut pp = json!({ "type": "tls", "version": version });
        if !suites.is_empty() {
            pp["cipherSuites"] = json!(suites);
        }
        if !refs.is_empty() {
            pp["cryptoRefArray"] = json!(refs);
        }
        let pq = matches!(r.verdict, Verdict::Pq | Verdict::PqWithWarning);
        let mut props = vec![prop("host", &host), prop("checkedAt", rfc3339(r.checked_at)), prop("verdict", crate::scan::verdict_code(r.verdict)), prop("postQuantumKeyExchange", pq), prop("cause", r.cause_code.code())];
        if let Some(ip) = &r.ip {
            props.push(prop("address", ip));
        }
        if let Some(m) = r.auth.as_ref().map(|a| serde_json::to_value(a.mldsa).unwrap()) {
            props.push(prop("mldsa", m.as_str().unwrap_or("")));
        }
        if let Some(t) = &r.trust {
            #[cfg(feature = "trust")]
            props.push(prop("trust", &t.verdict));
            let _ = t;
        }
        if let Some(s) = &r.groups {
            props.push(prop("cnsa2", s.cnsa));
        }
        bom.components.insert(proto_ref.clone(), json!({ "type": "cryptographic-asset", "bom-ref": proto_ref, "name": format!("TLS {version} on {host}"), "cryptoProperties": { "assetType": "protocol", "protocolProperties": pp }, "properties": props }));
        for x in &refs {
            bom.depends(&proto_ref, x);
        }
        bom.depends(&root, &proto_ref);
    }
    for s in ssh {
        let host = format!("{}:{}", s.host, s.port);
        if s.kex.is_empty() {
            skipped.push(format!("ssh {host}: the SSH server didn't answer"));
            continue;
        }
        let mut refs: Vec<String> = s.kex.iter().filter_map(|k| ssh_kex_algo(k)).filter_map(|a| bom.named(a)).collect();
        refs.dedup();
        let proto_ref = format!("proto:ssh@{host}");
        let mut props = vec![prop("host", &host), prop("checkedAt", rfc3339(s.checked_at)), prop("verdict", if s.verdict == crate::ssh::SshVerdict::Pq { "pq" } else { "notPq" }), prop("postQuantumKeyExchange", s.verdict == crate::ssh::SshVerdict::Pq), prop("kexOffered", s.kex.join(","))];
        if let Some(sw) = &s.software {
            props.push(prop("software", sw));
        }
        props.push(prop("hostKeyAlgorithms", s.host_key.join(",")));
        let mut pp = json!({ "type": "ssh", "version": "2.0" });
        if !refs.is_empty() {
            pp["cryptoRefArray"] = json!(refs);
        }
        bom.components.insert(proto_ref.clone(), json!({ "type": "cryptographic-asset", "bom-ref": proto_ref, "name": format!("SSH 2.0 on {host}"), "cryptoProperties": { "assetType": "protocol", "protocolProperties": pp }, "properties": props }));
        for x in &refs {
            bom.depends(&proto_ref, x);
        }
        bom.depends(&root, &proto_ref);
    }
    let total = reports.len() + ssh.len();
    let mut meta_props = vec![prop("hostsChecked", total), prop("hostsInBom", total - skipped.len())];
    for s in &skipped {
        meta_props.push(prop("skipped", s));
    }
    let components: Vec<Value> = bom.components.into_values().collect();
    let dependencies: Vec<Value> = std::iter::once(json!({ "ref": root, "dependsOn": bom.deps.remove(&root).unwrap_or_default() })).chain(bom.deps.into_iter().map(|(k, v)| json!({ "ref": k, "dependsOn": v }))).collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": { "components": [
                { "type": "application", "name": "pqdoctor", "version": env!("CARGO_PKG_VERSION"), "description": "Handshake-only TLS probes: key exchange group, cipher suite, certificate chain." }
            ] },
            "component": { "type": "application", "bom-ref": root, "name": subject },
            "properties": meta_props
        },
        "components": components,
        "dependencies": dependencies
    })
}

fn ssh_kex_algo(name: &str) -> Option<&'static str> {
    Some(match name {
        "mlkem768x25519-sha256" => "X25519MLKEM768",
        "mlkem768nistp256-sha256" => "SecP256r1MLKEM768",
        "mlkem1024nistp384-sha384" => "SecP384r1MLKEM1024",
        "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => "sntrup761x25519",
        "curve25519-sha256" | "curve25519-sha256@libssh.org" => "X25519",
        "ecdh-sha2-nistp256" => "ECDH-P-256",
        "ecdh-sha2-nistp384" => "ECDH-P-384",
        "ecdh-sha2-nistp521" => "ECDH-P-521",
        _ => return None,
    })
}

/// Days since 1970-01-01 → (year, month, day) (Howard Hinnant's civil_from_days).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// "2026-10-14T21:05:09Z"
pub fn rfc3339(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let (y, m, d) = civil(secs.div_euclid(86_400));
    let t = secs.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", t / 3600, t / 60 % 60, t % 60)
}

/// A random (version 4) urn:uuid.
pub fn new_serial() -> String {
    let mut b = crate::noise(16);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("urn:uuid:{}-{}-{}-{}-{}", &h[..8], &h[8..12], &h[12..16], &h[16..20], &h[20..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_serials() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_760_475_909_000), "2025-10-14T21:05:09Z");
        assert_eq!(rfc3339(951_782_400_000), "2000-02-29T00:00:00Z");
        let s = new_serial();
        assert_eq!(s.len(), 45);
        assert_eq!(&s[23..24], "4");
        assert_ne!(s, new_serial());
    }
}
