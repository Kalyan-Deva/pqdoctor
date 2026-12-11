//! The pqdoctor binary against fake TLS servers on loopback: verdicts, JSON, exit codes, scans.

mod ports;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;

const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2,
    0xc8, 0xa8, 0x33, 0x9c,
];

/// Key-share groups in a ClientHello record.
fn shares(rec: &[u8]) -> Vec<u16> {
    let b = &rec[9..];
    let mut p = 2 + 32;
    p += 1 + b[p] as usize;
    p += 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 1 + b[p] as usize;
    let end = p + 2 + u16::from_be_bytes([b[p], b[p + 1]]) as usize;
    p += 2;
    let mut out = vec![];
    while p < end {
        let t = u16::from_be_bytes([b[p], b[p + 1]]);
        let l = u16::from_be_bytes([b[p + 2], b[p + 3]]) as usize;
        if t == 0x0033 {
            let body = &b[p + 4..p + 4 + l];
            let mut q = 2;
            while q < body.len() {
                out.push(u16::from_be_bytes([body[q], body[q + 1]]));
                q += 4 + u16::from_be_bytes([body[q + 2], body[q + 3]]) as usize;
            }
        }
        p += 4 + l;
    }
    out
}

/// Echoes the client's legacy_session_id `sid`, as a real server does (PQD-0114).
fn server_hello(hrr: bool, group: u16, sid: &[u8]) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend(if hrr { HRR_RANDOM } else { [7u8; 32] });
    b.push(sid.len() as u8);
    b.extend(sid);
    b.extend([0x13, 0x01, 0]);
    let mut exts = vec![0x00, 0x2b, 0, 2, 3, 4, 0x00, 0x33];
    if hrr {
        exts.extend([0, 2]);
        exts.extend(group.to_be_bytes());
    } else {
        // A key share of the group's real size (ML-KEM ciphertext + X25519 for 0x11EC).
        let n = pqdoctor::server_share_len(group).unwrap_or(32);
        exts.extend(((n + 4) as u16).to_be_bytes());
        exts.extend(group.to_be_bytes());
        exts.extend((n as u16).to_be_bytes());
        // Filler, with a classical part a client accepts (the engine checks it, PQD-1040).
        let mut key = vec![1u8; n];
        let x25519 = [vec![9u8], vec![0u8; 31]].concat();
        match group {
            0x001d => key[..32].copy_from_slice(&x25519),
            0x11ec => key[1088..].copy_from_slice(&x25519),
            0x0017 => key.copy_from_slice(&pqdoctor::key_share(0x0017)),
            _ => {}
        }
        exts.extend(key);
    }
    b.extend((exts.len() as u16).to_be_bytes());
    b.extend(exts);
    let mut hs = vec![2u8, 0];
    hs.extend((b.len() as u16).to_be_bytes());
    hs.extend(b);
    let mut rec = vec![22, 3, 3];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

/// A loopback "TLS server". `pq`: picks X25519MLKEM768 when offered (and asks for it otherwise);
/// else it behaves like a TLS 1.3 server without ML-KEM.
fn fake_server(pq: bool) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while got.len() < 5 || got.len() < 5 + u16::from_be_bytes([got[3], got[4]]) as usize {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                    }
                }
                let sh = shares(&got);
                let sid = &got[44..44 + got[43] as usize];
                let reply = match (pq, sh.first().copied()) {
                    (true, Some(0x11ec)) => server_hello(false, 0x11ec, sid),
                    (true, _) => server_hello(true, 0x11ec, sid),
                    (false, Some(0x001d)) => server_hello(false, 0x001d, sid),
                    (false, Some(0x0017)) => server_hello(false, 0x0017, sid),
                    (false, _) => server_hello(true, 0x001d, sid),
                };
                let _ = s.write_all(&reply);
            });
        }
    });
    port
}

fn pqdoctor(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pqdoctor")).args(args).env("NO_COLOR", "1").output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

#[test]
fn one_pq_host_human_and_json() {
    let port = fake_server(true).to_string();
    let (code, out, _) = pqdoctor(&["127.0.0.1", "--port", &port]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("Post-quantum: negotiates X25519MLKEM768"), "{out}");
    assert!(out.contains("cause: pq-preferred"), "{out}");
    assert!(out.contains("Probes") && out.contains("Verify: openssl s_client"), "{out}");

    let (code, out, _) = pqdoctor(&[&format!("127.0.0.1:{port}"), "--json"]);
    assert_eq!(code, 0);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["verdict"], "pq");
    assert_eq!(v["causeCode"], "pq-preferred");
    assert_eq!(v["group"], "X25519MLKEM768");
    assert_eq!(v["probes"].as_array().unwrap().len(), 7);
    assert_eq!(v["pqdoctorVersion"], env!("CARGO_PKG_VERSION"), "PQD-1831: the report names its release");
}

#[test]
fn one_classical_host_gets_cause_and_fixes() {
    let port = fake_server(false).to_string();
    let (code, out, _) = pqdoctor(&["127.0.0.1", "--port", &port]);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("Not post-quantum") && out.contains("cause: no-mlkem"), "{out}");
    assert!(out.contains("Fixes") && out.contains("Cloudflare Tunnel"), "{out}");

    // Exactly what the library (and so the Flarebox app) says.
    let lib = pqdoctor::check("127.0.0.1", port.parse().unwrap()).unwrap();
    let (_, json, _) = pqdoctor(&["127.0.0.1", "--port", &port, "--json"]);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["verdict"], serde_json::to_value(lib.verdict).unwrap());
    assert_eq!(v["headline"], lib.headline);
    assert_eq!(v["fixes"], serde_json::to_value(&lib.fixes).unwrap());
}

#[test]
fn closed_port_exits_2_and_bad_args_exit_64() {
    let port = ports::tcp().to_string();
    let (code, out, _) = pqdoctor(&["127.0.0.1", "--port", &port]);
    assert_eq!(code, 2, "{out}");
    assert_eq!(pqdoctor(&["scan", "x.txt", "--rate", "999"]).0, 64);
    assert_eq!(pqdoctor(&["not a host"]).0, 64);
    let (code, help, _) = pqdoctor(&["--help"]);
    assert_eq!(code, 0);
    assert!(help.contains("handshake-only") || help.contains("no handshake is ever completed"));
}

#[test]
fn scan_writes_jsonl_resumes_and_honours_exclusions() {
    let pq = fake_server(true);
    let classic = fake_server(false);
    let dead = ports::tcp();
    let dir = std::env::temp_dir().join(format!("pqdoctor-scan-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let list = dir.join("hosts.txt");
    let out = dir.join("out.jsonl");
    let _ = std::fs::remove_file(&out);
    std::fs::write(&list, format!("# test\n127.0.0.1:{pq}\n127.0.0.1:{classic}\n127.0.0.1:{dead}\n127.0.0.1:{pq}\nnope\n")).unwrap();
    let (list_s, out_s) = (list.to_str().unwrap(), out.to_str().unwrap());

    let (code, stdout, stderr) = pqdoctor(&["scan", list_s, "--json", "-c", "2", "--rate", "20", "--out", out_s]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains("3 targets (1 invalid lines"), "{stderr}");
    let recs: Vec<serde_json::Value> = stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(recs.len(), 3);
    let by_port = |p: u16| recs.iter().find(|r| r["port"] == p).unwrap();
    assert_eq!((by_port(pq)["verdict"].as_str(), by_port(pq)["cause"].as_str()), (Some("pq"), Some("pq-preferred")));
    assert_eq!((by_port(classic)["verdict"].as_str(), by_port(classic)["cause"].as_str()), (Some("notPq"), Some("no-mlkem")));
    assert_eq!(by_port(dead)["verdict"], "unreachable");
    assert!(recs.iter().all(|r| r["pqdoctorVersion"] == env!("CARGO_PKG_VERSION")), "PQD-1368: every JSONL record names its release: {stdout}");
    assert!(stderr.contains("3 targets, 0 skipped, 2 answered TLS, 1 post-quantum (50.0% of answered)"), "{stderr}");

    // Resume: nothing left to do.
    let (_, stdout, stderr) = pqdoctor(&["scan", list_s, "--json", "--out", out_s, "--resume"]);
    assert!(stdout.trim().is_empty(), "{stdout}");
    assert!(stderr.contains("3 already done"), "{stderr}");
    assert_eq!(std::fs::read_to_string(&out).unwrap().lines().count(), 3);

    // Exclusions: 127.0.0.1 is excluded entirely; TSV output gets a header.
    let ex = dir.join("exclude.txt");
    std::fs::write(&ex, "127.0.0.1\n").unwrap();
    let (_, stdout, stderr) = pqdoctor(&["scan", list_s, "--exclude", ex.to_str().unwrap()]);
    assert_eq!(stdout.trim(), "host\tport\tverdict\tcause\tgroup\tstack\theadline\tprotocol");
    assert!(stderr.contains("3 excluded"), "{stderr}");

    // CDN ranges: 127.0.0.0/8 "is a CDN", so nothing gets probed and every host is recorded as skipped.
    let ranges = dir.join("cdn.tsv");
    std::fs::write(&ranges, "testcdn	127.0.0.0/8
").unwrap();
    let (code, stdout, stderr) = pqdoctor(&["scan", list_s, "--json", "--skip-ranges", ranges.to_str().unwrap()]);
    assert_eq!(code, 0, "{stderr}");
    let recs: Vec<serde_json::Value> = stdout.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(recs.len(), 3);
    assert!(recs.iter().all(|r| r["verdict"] == "skipped" && r["cause"] == "cdn-testcdn"), "{stdout}");
    assert!(stderr.contains("3 skipped, 0 answered TLS"), "{stderr}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn family_selection_and_the_tls13_denominator() {
    let pq = fake_server(true).to_string();
    let route = pqdoctor::has_ipv6_route();
    // An IPv4 address with --family 6: refused without an IPv6 route (a config error), else a
    // clear "no IPv6 address" (not a server failure).
    let (code, _, err) = pqdoctor(&["127.0.0.1", "--port", &pq, "--family", "6", "--no-config"]);
    if route {
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("has no IPv6 address") && err.contains("not a server failure"), "{err}");
    } else {
        assert_eq!(code, 64, "{err}");
        assert!(err.contains("no IPv6 route"), "{err}");
    }
    assert_eq!(pqdoctor(&["127.0.0.1", "--family", "7"]).0, 64);
    let (code, out, _) = pqdoctor(&["127.0.0.1", "--port", &pq, "--family", "4", "--json", "--no-config"]);
    assert_eq!(code, 0, "{out}");

    let dir = tmpdir("family");
    let list = dir.join("hosts.txt");
    std::fs::write(&list, format!("127.0.0.1:{pq}\n")).unwrap();
    let (code, stdout, stderr) = pqdoctor(&["scan", list.to_str().unwrap(), "--json", "--rate", "20", "--no-config"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(stderr.contains("1 post-quantum (100.0% of answered); 1 support TLS 1.3 (100.0% of answered), post-quantum 100.0% of those"), "{stderr}");
    assert!(stderr.contains("IPv4 1 of 1 post-quantum (100.0%); IPv6 none"), "{stderr}");
    let rec: serde_json::Value = serde_json::from_str(stdout.lines().next().unwrap()).unwrap();
    assert_eq!(rec["ipv6Route"].as_bool(), Some(route), "{stdout}");
    assert_eq!(stderr.contains("no IPv6 route"), !route, "{stderr}");
    // --family 4: no IPv6 preflight, no ipv6Route field.
    let (_, stdout, stderr) = pqdoctor(&["scan", list.to_str().unwrap(), "--json", "--rate", "20", "--family", "4", "--no-config"]);
    assert!(!stdout.contains("ipv6Route") && !stderr.contains("no IPv6 route"), "{stdout}{stderr}");
    let (code, _, stderr) = pqdoctor(&["scan", list.to_str().unwrap(), "--family", "6", "--no-config"]);
    if !route {
        assert_eq!(code, 64, "{stderr}");
    } else {
        assert!(stderr.contains("0 answered TLS"), "{stderr}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("pqdoctor-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Every --format for one host, the CBOM and history side files, then `diff`.
#[test]
fn formats_cbom_history_and_diff() {
    let pq = fake_server(true).to_string();
    let classic = fake_server(false).to_string();
    let dir = tmpdir("formats");
    let hist = dir.join("h.jsonl");
    let cbom = dir.join("cbom.json");
    let (h, c) = (hist.to_str().unwrap(), cbom.to_str().unwrap());

    let (code, out, err) = pqdoctor(&["127.0.0.1", "--port", &pq, "--no-config", "--format", "csv", "--history", h, "--cbom", c]);
    assert_eq!(code, 0, "{err}");
    assert!(out.starts_with("host,port,protocol,ip,verdict,cause") && out.contains("127.0.0.1,") && out.contains(",pq,pq-preferred,"), "{out}");
    let bom: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&cbom).unwrap()).unwrap();
    assert_eq!((bom["bomFormat"].as_str(), bom["specVersion"].as_str()), (Some("CycloneDX"), Some("1.6")));

    let (_, html, _) = pqdoctor(&["127.0.0.1", "--port", &pq, "--no-config", "--format", "html"]);
    assert!(html.starts_with("<!doctype html>") && !html.contains("<script") && html.contains("Post-quantum groups"), "{html}");
    let (_, sarif, _) = pqdoctor(&["127.0.0.1", "--port", &classic, "--no-config", "--format", "sarif"]);
    let s: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    assert_eq!(s["runs"][0]["results"][0]["ruleId"], "no-mlkem");
    assert_eq!(s["runs"][0]["results"][0]["level"], "error");
    let (code, junit, _) = pqdoctor(&["127.0.0.1", "--port", &classic, "--no-config", "--format", "junit", "--history", h]);
    assert_eq!(code, 1);
    assert!(junit.contains("failures=\"1\"") && junit.contains("<failure type=\"no-mlkem\""), "{junit}");

    // The history has both hosts; a "new" file where the classical one became PQ is a fix,
    // and the PQ one going classical is a regression (exit 1).
    let text = std::fs::read_to_string(&hist).unwrap();
    assert_eq!(text.lines().count(), 2);
    let newer = text.replace("\"notPq\"", "\"TMP\"").replace("\"pq\"", "\"notPq\"").replace("\"TMP\"", "\"pq\"").replace("\"checkedAt\":", "\"checkedAt\":9");
    let new_path = dir.join("new.jsonl");
    std::fs::write(&new_path, newer).unwrap();
    let (code, d, _) = pqdoctor(&["diff", h, new_path.to_str().unwrap(), "--no-config"]);
    assert_eq!(code, 1, "{d}");
    assert!(d.contains("1 fixed, 1 regressed"), "{d}");
    let (code, dj, _) = pqdoctor(&["diff", h, h, "--json", "--no-config"]);
    assert_eq!(code, 0);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&dj).unwrap()["unchanged"], 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scan_formats() {
    let pq = fake_server(true);
    let classic = fake_server(false);
    let dir = tmpdir("scanfmt");
    let list = dir.join("hosts.txt");
    std::fs::write(&list, format!("127.0.0.1:{pq}\n127.0.0.1:{classic}\n")).unwrap();
    let l = list.to_str().unwrap();
    let (code, csv, err) = pqdoctor(&["scan", l, "--no-config", "--format", "csv", "--rate", "20", "-q"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(csv.lines().count(), 3, "{csv}");
    let (_, junit, _) = pqdoctor(&["scan", l, "--no-config", "--format", "junit", "--rate", "20", "-q"]);
    assert!(junit.contains("tests=\"2\" failures=\"1\""), "{junit}");
    let (_, sarif, _) = pqdoctor(&["scan", l, "--no-config", "--format", "sarif", "--rate", "20", "-q"]);
    let s: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    assert_eq!(s["runs"][0]["results"].as_array().unwrap().len(), 2);
    assert_eq!(s["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], l);
    let (_, html, _) = pqdoctor(&["scan", l, "--no-config", "--format", "html", "--rate", "20", "-q", "--cbom", dir.join("c.json").to_str().unwrap()]);
    assert!(html.contains("50.0% of answered") && !html.contains("<script"));
    assert!(std::fs::read_to_string(dir.join("c.json")).unwrap().contains("\"CycloneDX\""));
    let _ = std::fs::remove_dir_all(&dir);
}

/// `fix` prints a diff and touches nothing; `--write` keeps a backup.
#[test]
fn fix_diff_then_write() {
    let dir = tmpdir("fix");
    let conf = dir.join("site.conf");
    let original = "server {\n    listen 443 ssl;\n    ssl_certificate /etc/ssl/c.pem;\n    ssl_ecdh_curve X25519:prime256v1;\n}\n";
    std::fs::write(&conf, original).unwrap();
    let c = conf.to_str().unwrap();
    let (code, out, err) = pqdoctor(&["fix", "--config", c, "--stack", "nginx", "--no-config"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("+    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;") && out.contains("Nothing was changed"), "{out}");
    assert_eq!(std::fs::read_to_string(&conf).unwrap(), original, "no --write, no change");
    let (code, out, _) = pqdoctor(&["fix", "--config", c, "--write", "--host", "example.org", "--no-config"]);
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("sudo nginx -t") && out.contains("pqdoctor example.org"), "{out}");
    assert_eq!(std::fs::read_to_string(dir.join("site.conf.bak")).unwrap(), original);
    assert!(std::fs::read_to_string(&conf).unwrap().contains("X25519MLKEM768"));
    // Again: nothing to do.
    let (_, out, _) = pqdoctor(&["fix", "--config", c, "--no-config"]);
    assert!(out.contains("Nothing to change"), "{out}");
    let (code, _, err) = pqdoctor(&["fix", "--config", dir.join("missing").to_str().unwrap(), "--no-config"]);
    assert_eq!(code, 2, "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_file_completions_and_man() {
    let port = fake_server(true).to_string();
    let dir = tmpdir("config");
    let cfg = dir.join("config");
    std::fs::write(&cfg, "# test\nformat = json\nno-http = true\nno-groups = true\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pqdoctor")).args(["127.0.0.1", "--port", &port]).env("PQDOCTOR_CONFIG", &cfg).env("NO_COLOR", "1").output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    assert_eq!(v["verdict"], "pq");
    assert!(v.get("groups").is_none(), "no-groups from the config file");
    // The command line wins over the file.
    let out = Command::new(env!("CARGO_BIN_EXE_pqdoctor")).args(["127.0.0.1", "--port", &port, "--format", "text"]).env("PQDOCTOR_CONFIG", &cfg).env("NO_COLOR", "1").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("Post-quantum: negotiates"));
    std::fs::write(&cfg, "bad key = 1\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pqdoctor")).args(["--version"]).env("PQDOCTOR_CONFIG", &cfg).output().unwrap();
    assert_eq!(out.status.code(), Some(64));
    for sh in ["bash", "zsh", "fish", "powershell"] {
        let (code, out, _) = pqdoctor(&["completions", sh, "--no-config"]);
        assert_eq!(code, 0);
        assert!(out.contains("--audit") || out.contains("-l audit"), "{sh}");
    }
    let (code, man, _) = pqdoctor(&["man", "--no-config"]);
    assert_eq!(code, 0);
    assert!(man.starts_with(".TH PQDOCTOR 1"));
    let _ = std::fs::remove_dir_all(&dir);
}

/// PQD-1653: release builds unwind. `cargo test` always unwinds, so the profile the release
/// binaries are built with (the workspace's `[profile.release]`, `cargo build -p pqdoctor
/// --release`) is checked here: with `panic = "abort"` a panic in one relay connection's task, or
/// in one host's check of a scan, would end the whole process (every tenant, every result).
#[test]
fn release_builds_unwind_so_one_panic_stays_in_its_task() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let toml = std::fs::read_to_string(&path).unwrap();
    let mut section = String::new();
    let mut panic = None;
    for line in toml.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line.to_string();
        } else if section.starts_with("[profile.release") && line.replace(' ', "").starts_with("panic=") {
            panic = Some((section.clone(), line.to_string()));
            assert!(line.contains("\"unwind\""), "{section} {line}: pqdoctor's release binaries must unwind");
        }
    }
    assert!(panic.is_some_and(|(s, _)| s == "[profile.release]"), "the workspace release profile sets panic = \"unwind\" explicitly");
}

/// The core build names each full-build command as such, with or without arguments, and exits 64
/// (a usage error) instead of reading it as a hostname.
#[test]
fn full_build_commands_say_where_they_are() {
    for cmd in pqdoctor::cli::FULL_BUILD_COMMANDS {
        for args in [vec![*cmd], vec![*cmd, "--help"], vec![*cmd, "run", "x.toml"]] {
            let (code, out, err) = pqdoctor(&args);
            assert_eq!(code, 64, "{args:?}: {err}");
            assert!(out.is_empty(), "{args:?}: {out}");
            assert_eq!(err, format!("\"{cmd}\" is part of the full pqdoctor build (npm install -g pqdoctor). This is the open-source core.\n"), "{args:?}");
        }
    }
    // A core command and a host still work as before.
    assert_eq!(pqdoctor(&["--version"]).0, 0);
    let (code, _, err) = pqdoctor(&["sidecar", "--help"]);
    assert_eq!(code, 0, "{err}");
}

/// `pqdoctor --help | head` closes the pipe before pqdoctor has finished writing: it stops quietly
/// with 141 (128 + SIGPIPE), not a "failed printing to stdout" panic. The read end is closed before
/// pqdoctor starts, so the first write always fails, whatever the pipe buffer size.
#[test]
fn a_closed_output_pipe_stops_quietly() {
    for args in [&["--help"][..], &["man"], &["completions", "bash"]] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = Command::new(env!("CARGO_BIN_EXE_pqdoctor"))
            .args(args)
            .env("NO_COLOR", "1")
            .stdout(writer)
            .stderr(std::process::Stdio::piped())
            .output()
            .unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(pqdoctor::cli::EXIT_OUTPUT_CLOSED), "{args:?}: {err}");
        assert!(!err.contains("panicked"), "{args:?}: {err}");
    }
}
