//! Apply a config fix safely: back up → write → test the config → reload → re-check from outside
//! → keep it, or put everything back.
//!
//! The rule is that a failed fix must leave the server exactly as it was. So every step that can
//! fail has its undo ready before it runs, and the undo is checked too: after a rollback the
//! server is re-tested, reloaded and re-probed, and if *that* fails the report says so loudly and
//! prints the manual restore commands.
//!
//! Commands and probes go through traits so every path (test fails, reload fails, re-check not PQ,
//! site down after reload, rollback fails) is unit-tested without a real server; the fix lab runs
//! the same code against real ones.

use serde::Serialize;
use std::path::Path;
use std::time::Duration;

/// Runs one shell command (the config test or the reload).
pub trait Runner {
    /// Ok(output) when the command exits 0, Err(output) otherwise.
    fn run(&mut self, cmd: &str) -> Result<String, String>;
}

/// The system shell: `sh -c` on Unix, `cmd /C` on Windows. A trailing `# comment` is dropped.
pub struct ShellRunner;

impl Runner for ShellRunner {
    fn run(&mut self, cmd: &str) -> Result<String, String> {
        let cmd = strip_comment(cmd);
        let out = shell(cmd).output();
        match out {
            Ok(o) => {
                let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)).trim().to_string();
                if o.status.success() {
                    Ok(text)
                } else {
                    Err(if text.is_empty() { format!("exit status {}", o.status) } else { text })
                }
            }
            Err(e) => Err(format!("couldn't run it: {e}")),
        }
    }
}

/// The command for the system shell. On Windows the line goes to `cmd /C` verbatim: the standard
/// library would escape inner quotes as `\"`, which cmd doesn't understand, and every quoted path
/// (`"C:\Program Files\…"`) would break.
fn shell(cmd: &str) -> std::process::Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new("cmd");
        c.arg("/C").raw_arg(cmd);
        c
    }
    #[cfg(not(windows))]
    {
        let mut c = std::process::Command::new("sh");
        c.args(["-c", cmd]);
        c
    }
}

/// `sudo systemctl reload ssh   # 'sshd' on some systems` → `sudo systemctl reload ssh`.
pub fn strip_comment(cmd: &str) -> &str {
    match cmd.find(" #") {
        Some(i) => cmd[..i].trim_end(),
        None => cmd.trim(),
    }
}

/// What a re-check from outside found.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Probe {
    /// Every reachable address negotiates a PQ group.
    pub pq: bool,
    /// Any TLS answer at all.
    pub reachable: bool,
    /// Addresses checked, and how many were PQ (several servers behind one name).
    pub addresses: usize,
    pub pq_addresses: usize,
    pub summary: String,
}

impl Probe {
    /// Some addresses PQ, some not: this server is fixed, others behind the name aren't.
    pub fn partial(&self) -> bool {
        self.pq_addresses > 0 && self.pq_addresses < self.addresses
    }
}

/// The re-check (a real `check_with` in the CLI; a script in tests).
pub trait Prober {
    fn probe(&mut self) -> Probe;
}

impl<F: FnMut() -> Probe> Prober for F {
    fn probe(&mut self) -> Probe {
        self()
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    /// Written, tested, reloaded, and the re-check sees post-quantum.
    Applied,
    /// This server is PQ now, but not every address behind the name is (fix the others too).
    Partial,
    /// The config test rejected the new file; the original is back and nothing was reloaded.
    TestFailed,
    /// Something after the write failed; the original is back, re-tested, reloaded and answering.
    RolledBack,
    /// The rollback itself failed: the server may be down or on the new config. Act now.
    RollbackFailed,
    /// Nothing to change, or the user said no.
    NotApplied,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct StepLog {
    /// backup, write, test, reload, recheck, restore, retest, rereload, verify
    pub step: String,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyReport {
    pub outcome: Outcome,
    pub path: String,
    pub backup: Option<String>,
    pub steps: Vec<StepLog>,
    /// Why it was rolled back (or failed), in one sentence.
    pub reason: Option<String>,
    /// For `RollbackFailed`: the commands to put things back by hand.
    pub manual: Vec<String>,
}

/// How hard to look before calling a re-check a failure: reloads are graceful and old workers
/// can serve for a moment, so a not-yet-PQ answer is retried.
#[derive(Debug, Clone, Copy)]
pub struct RecheckPolicy {
    pub attempts: usize,
    pub wait: Duration,
}

impl Default for RecheckPolicy {
    fn default() -> Self {
        RecheckPolicy { attempts: 4, wait: Duration::from_millis(1500) }
    }
}

fn log(steps: &mut Vec<StepLog>, on_step: &mut dyn FnMut(&StepLog), step: &str, ok: bool, detail: impl Into<String>) {
    let s = StepLog { step: step.into(), ok, detail: detail.into() };
    on_step(&s);
    steps.push(s);
}

/// Writes `text` to a new file that only the owner can read (0600 on Unix), then gives it `like`'s
/// permissions. Owner, group and SELinux labels can't be copied portably: the file belongs to
/// whoever runs pqdoctor (normally root, like the config it sits next to).
fn write_new_like(path: &Path, text: &str, like: Option<&std::fs::Permissions>) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(path)?.write_all(text.as_bytes())?;
    if let Some(p) = like {
        std::fs::set_permissions(path, p.clone())?;
    }
    Ok(())
}

/// The file to write: a symlinked config is written at its target, so the link survives.
fn real_path(path: &Path) -> std::path::PathBuf {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
        _ => path.to_path_buf(),
    }
}

fn write_atomic(path: &Path, text: &str) -> std::io::Result<()> {
    let real = real_path(path);
    let path = real.as_path();
    // Same directory, then rename: a crash mid-write never leaves a half-written config.
    let tmp = path.with_extension(format!("{}pqdoctor-tmp", path.extension().map(|e| format!("{}.", e.to_string_lossy())).unwrap_or_default()));
    let _ = std::fs::remove_file(&tmp);
    let perms = std::fs::metadata(path).ok().map(|m| m.permissions());
    if let Err(e) = write_new_like(&tmp, text, perms.as_ref()) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    match std::fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Windows can refuse to rename over an open file; fall back to a direct write.
            let r = std::fs::write(path, text);
            let _ = std::fs::remove_file(&tmp);
            r
        }
    }
}

/// Re-checks until PQ or out of attempts. Returns the last probe.
fn recheck(prober: &mut dyn Prober, policy: RecheckPolicy, steps: &mut Vec<StepLog>, on_step: &mut dyn FnMut(&StepLog), label: &str) -> Probe {
    let mut last = prober.probe();
    for i in 1..policy.attempts {
        if last.pq || last.partial() {
            break;
        }
        log(steps, on_step, label, false, format!("attempt {i}: {} — checking again in {:.1} s", last.summary, policy.wait.as_secs_f64()));
        std::thread::sleep(policy.wait);
        last = prober.probe();
    }
    last
}

/// Applies `new_text` to `path`. `test` and `reload` are the stack's commands (`nginx -t`,
/// `systemctl reload nginx`, …); either may be empty. Never call this without the user's
/// explicit go-ahead — the CLI asks for a typed "yes", Flarebox for a confirmation.
#[allow(clippy::too_many_arguments)]
pub fn apply(path: &Path, new_text: &str, test: &[String], reload: &[String], runner: &mut dyn Runner, prober: &mut dyn Prober, policy: RecheckPolicy, on_step: &mut dyn FnMut(&StepLog)) -> ApplyReport {
    let mut steps = Vec::new();
    let path_s = path.display().to_string();
    let report = |outcome: Outcome, backup: Option<String>, steps: Vec<StepLog>, reason: Option<String>, manual: Vec<String>| ApplyReport { outcome, path: path_s.clone(), backup, steps, reason, manual };

    let original = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) => {
            log(&mut steps, on_step, "backup", false, format!("can't read {}: {e}", path.display()));
            return report(Outcome::NotApplied, None, steps, Some(format!("can't read {}", path.display())), vec![]);
        }
    };
    if original == new_text {
        log(&mut steps, on_step, "write", true, "nothing to change");
        return report(Outcome::NotApplied, None, steps, Some("the file already has the fix".into()), vec![]);
    }

    // 1. Backup (never overwrite an older backup: keep the first original).
    let bak = crate::fix::backup_path(&path_s);
    let bak_path = Path::new(&bak);
    // The backup gets the original's permissions: a 0600 config with secrets stays 0600.
    let orig_perms = std::fs::metadata(path).ok().map(|m| m.permissions());
    let backup_result = if bak_path.exists() { std::fs::read_to_string(bak_path).map(|_| ()) } else { write_new_like(bak_path, &original, orig_perms.as_ref()) };
    if let Err(e) = backup_result {
        log(&mut steps, on_step, "backup", false, format!("can't write {bak}: {e}"));
        return report(Outcome::NotApplied, None, steps, Some(format!("couldn't back up to {bak}, so nothing was changed")), vec![]);
    }
    log(&mut steps, on_step, "backup", true, if bak_path.exists() && std::fs::read_to_string(bak_path).ok().as_deref() != Some(&original) { format!("{bak} already holds an earlier original; kept it, and this run restores from memory") } else { format!("original saved to {bak}") });

    // 2. Write.
    if let Err(e) = write_atomic(path, new_text) {
        log(&mut steps, on_step, "write", false, format!("{e}"));
        return report(Outcome::NotApplied, Some(bak), steps, Some(format!("couldn't write {}", path.display())), vec![]);
    }
    log(&mut steps, on_step, "write", true, format!("wrote {}", path.display()));

    // Undo: restore, re-test, reload, verify the site answers. Returns Ok or the failure.
    let undo = |steps: &mut Vec<StepLog>, on_step: &mut dyn FnMut(&StepLog), runner: &mut dyn Runner, prober: &mut dyn Prober, reload_needed: bool| -> Result<(), String> {
        if let Err(e) = write_atomic(path, &original) {
            log(steps, on_step, "restore", false, format!("{e}"));
            return Err(format!("couldn't restore {}: {e}", path.display()));
        }
        log(steps, on_step, "restore", true, format!("original back in {}", path.display()));
        if !reload_needed {
            return Ok(());
        }
        for c in test {
            match runner.run(c) {
                Ok(_) => log(steps, on_step, "retest", true, strip_comment(c).to_string()),
                Err(e) => {
                    log(steps, on_step, "retest", false, format!("{}: {e}", strip_comment(c)));
                    return Err(format!("the restored config fails its test ({}): {e}", strip_comment(c)));
                }
            }
        }
        for c in reload {
            match runner.run(c) {
                Ok(_) => log(steps, on_step, "rereload", true, strip_comment(c).to_string()),
                Err(e) => {
                    log(steps, on_step, "rereload", false, format!("{}: {e}", strip_comment(c)));
                    return Err(format!("reloading the restored config failed ({}): {e}", strip_comment(c)));
                }
            }
        }
        let p = prober.probe();
        log(steps, on_step, "verify", p.reachable, format!("after rollback: {}", p.summary));
        if !p.reachable {
            return Err(format!("after the rollback the site doesn't answer TLS ({})", p.summary));
        }
        Ok(())
    };
    let manual = |bak: &str| {
        let mut m = vec![format!("cp {bak} {}", path.display())];
        m.extend(test.iter().map(|c| strip_comment(c).to_string()));
        m.extend(reload.iter().map(|c| strip_comment(c).to_string()));
        m
    };

    // 3. Test the new config. A failure here never reloads anything.
    for c in test {
        match runner.run(c) {
            Ok(_) => log(&mut steps, on_step, "test", true, strip_comment(c).to_string()),
            Err(e) => {
                log(&mut steps, on_step, "test", false, format!("{}: {e}", strip_comment(c)));
                let reason = format!("the config test rejected the change ({}): {}", strip_comment(c), e.lines().next().unwrap_or(""));
                return match undo(&mut steps, on_step, runner, prober, false) {
                    Ok(()) => report(Outcome::TestFailed, Some(bak), steps, Some(reason), vec![]),
                    Err(u) => {
                        let m = manual(&bak);
                        report(Outcome::RollbackFailed, Some(bak), steps, Some(format!("{reason}; then {u}")), m)
                    }
                };
            }
        }
    }

    // 4. Reload.
    for c in reload {
        match runner.run(c) {
            Ok(_) => log(&mut steps, on_step, "reload", true, strip_comment(c).to_string()),
            Err(e) => {
                log(&mut steps, on_step, "reload", false, format!("{}: {e}", strip_comment(c)));
                let reason = format!("the reload failed ({}): {}", strip_comment(c), e.lines().next().unwrap_or(""));
                return match undo(&mut steps, on_step, runner, prober, true) {
                    Ok(()) => report(Outcome::RolledBack, Some(bak), steps, Some(reason), vec![]),
                    Err(u) => {
                        let m = manual(&bak);
                        report(Outcome::RollbackFailed, Some(bak), steps, Some(format!("{reason}; then {u}")), m)
                    }
                };
            }
        }
    }

    // 5. Re-check from outside.
    let p = recheck(prober, policy, &mut steps, on_step, "recheck");
    if p.pq || p.partial() {
        log(&mut steps, on_step, "recheck", true, p.summary.clone());
        if p.partial() {
            let reason = format!("{} of {} addresses behind the name are post-quantum now; the others are different servers — apply the fix there too", p.pq_addresses, p.addresses);
            return report(Outcome::Partial, Some(bak), steps, Some(reason), vec![]);
        }
        return report(Outcome::Applied, Some(bak), steps, None, vec![]);
    }
    log(&mut steps, on_step, "recheck", false, p.summary.clone());
    let reason = if !p.reachable { format!("after the reload the site stopped answering TLS ({})", p.summary) } else { format!("the config took, but the server still isn't post-quantum ({}) — usually a TLS library without ML-KEM; see the sidecar fix", p.summary) };
    match undo(&mut steps, on_step, runner, prober, true) {
        Ok(()) => report(Outcome::RolledBack, Some(bak), steps, Some(reason), vec![]),
        Err(u) => {
            let m = manual(&bak);
            report(Outcome::RollbackFailed, Some(bak), steps, Some(format!("{reason}; then {u}")), m)
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn quoted_paths_reach_the_shell_intact() {
        let dir = std::env::temp_dir().join("pqd apply quoting test");
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("my file.conf");
        std::fs::write(&f, "ssl_ecdh_curve X25519;
").unwrap();
        let cmd = if cfg!(windows) { format!("findstr /C:ssl_ecdh_curve \"{}\"", f.display()) } else { format!("grep ssl_ecdh_curve \"{}\"", f.display()) };
        assert!(ShellRunner.run(&cmd).is_ok(), "{cmd}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    use super::*;
    use std::collections::VecDeque;

    /// Scripted commands: each call pops the next result (Ok by default).
    struct Script {
        results: VecDeque<Result<String, String>>,
        ran: Vec<String>,
    }

    impl Runner for Script {
        fn run(&mut self, cmd: &str) -> Result<String, String> {
            self.ran.push(cmd.to_string());
            self.results.pop_front().unwrap_or(Ok(String::new()))
        }
    }

    fn probe(pq: bool, reachable: bool) -> Probe {
        Probe { pq, reachable, addresses: 1, pq_addresses: pq as usize, summary: if pq { "X25519MLKEM768".into() } else if reachable { "X25519".into() } else { "no reply".into() } }
    }

    struct Probes(VecDeque<Probe>, usize);
    impl Prober for Probes {
        fn probe(&mut self) -> Probe {
            self.1 += 1;
            self.0.pop_front().unwrap_or_else(|| probe(false, true))
        }
    }

    fn setup(name: &str) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("pqdoctor-apply-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("site.conf");
        let original = "server {\n    ssl_ecdh_curve X25519:prime256v1;\n}\n".to_string();
        std::fs::write(&p, &original).unwrap();
        (p, original)
    }

    const NEW: &str = "server {\n    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n}\n";
    const FAST: RecheckPolicy = RecheckPolicy { attempts: 3, wait: Duration::from_millis(1) };

    fn cmds() -> (Vec<String>, Vec<String>) {
        (vec!["nginx -t".into()], vec!["systemctl reload nginx   # or service nginx reload".into()])
    }

    #[test]
    fn applied_when_the_recheck_is_pq() {
        let (p, _) = setup("ok");
        let (t, r) = cmds();
        let mut run = Script { results: VecDeque::new(), ran: vec![] };
        let mut pr = Probes(VecDeque::from([probe(false, true), probe(true, true)]), 0);
        let mut seen = vec![];
        let rep = apply(&p, NEW, &t, &r, &mut run, &mut pr, FAST, &mut |s| seen.push(s.step.clone()));
        assert_eq!(rep.outcome, Outcome::Applied);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), NEW);
        // The first not-yet-PQ answer was retried, not treated as a failure.
        assert_eq!(pr.1, 2);
        assert_eq!(run.ran, vec!["nginx -t", "systemctl reload nginx   # or service nginx reload"]);
        assert_eq!(seen, vec!["backup", "write", "test", "reload", "recheck", "recheck"]);
        assert!(std::fs::read_to_string(rep.backup.unwrap()).unwrap().contains("X25519:prime256v1;"));
    }

    #[test]
    fn a_failed_config_test_restores_and_never_reloads() {
        let (p, original) = setup("testfail");
        let (t, r) = cmds();
        let mut run = Script { results: VecDeque::from([Err("nginx: [emerg] unknown group \"X25519MLKEM768\"".into())]), ran: vec![] };
        let mut pr = Probes(VecDeque::new(), 0);
        let rep = apply(&p, NEW, &t, &r, &mut run, &mut pr, FAST, &mut |_| {});
        assert_eq!(rep.outcome, Outcome::TestFailed);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), original, "byte-identical original");
        assert_eq!(run.ran, vec!["nginx -t"], "no reload after a failed test");
        assert_eq!(pr.1, 0, "no probe either");
        assert!(rep.reason.unwrap().contains("unknown group"));
    }

    #[test]
    fn not_pq_after_reload_rolls_back_and_verifies() {
        let (p, original) = setup("notpq");
        let (t, r) = cmds();
        let mut run = Script { results: VecDeque::new(), ran: vec![] };
        // Three not-PQ answers (all attempts), then the post-rollback check answers.
        let mut pr = Probes(VecDeque::from([probe(false, true), probe(false, true), probe(false, true), probe(false, true)]), 0);
        let rep = apply(&p, NEW, &t, &r, &mut run, &mut pr, FAST, &mut |_| {});
        assert_eq!(rep.outcome, Outcome::RolledBack);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), original);
        // test, reload, then re-test and reload of the restored file.
        assert_eq!(run.ran.len(), 4);
        assert!(rep.reason.unwrap().contains("still isn't post-quantum"));
        assert!(rep.steps.iter().any(|s| s.step == "verify" && s.ok));
    }

    #[test]
    fn site_down_after_reload_rolls_back() {
        let (p, original) = setup("down");
        let (t, r) = cmds();
        let mut run = Script { results: VecDeque::new(), ran: vec![] };
        let mut pr = Probes(VecDeque::from([probe(false, false), probe(false, false), probe(false, false), probe(false, true)]), 0);
        let rep = apply(&p, NEW, &t, &r, &mut run, &mut pr, FAST, &mut |_| {});
        assert_eq!(rep.outcome, Outcome::RolledBack);
        assert!(rep.reason.unwrap().contains("stopped answering"));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), original);
    }

    #[test]
    fn a_failed_rollback_says_so_with_manual_steps() {
        let (p, _) = setup("rbfail");
        let (t, r) = cmds();
        // test ok, reload ok, then the re-test of the restored file fails.
        let mut run = Script { results: VecDeque::from([Ok(String::new()), Ok(String::new()), Err("disk full".into())]), ran: vec![] };
        let mut pr = Probes(VecDeque::new(), 0);
        let rep = apply(&p, NEW, &t, &r, &mut run, &mut pr, FAST, &mut |_| {});
        assert_eq!(rep.outcome, Outcome::RollbackFailed);
        assert!(rep.manual[0].starts_with("cp ") && rep.manual.contains(&"nginx -t".to_string()));
        assert!(rep.manual.contains(&"systemctl reload nginx".to_string()), "comment stripped: {:?}", rep.manual);
    }

    #[test]
    fn a_failed_reload_rolls_back() {
        let (p, original) = setup("reloadfail");
        let (t, r) = cmds();
        let mut run = Script { results: VecDeque::from([Ok(String::new()), Err("Job for nginx.service failed".into())]), ran: vec![] };
        let mut pr = Probes(VecDeque::from([probe(false, true)]), 0);
        let rep = apply(&p, NEW, &t, &r, &mut run, &mut pr, FAST, &mut |_| {});
        assert_eq!(rep.outcome, Outcome::RolledBack);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), original);
    }

    #[test]
    fn partial_keeps_the_change() {
        let (p, _) = setup("partial");
        let (t, r) = cmds();
        let mut run = Script { results: VecDeque::new(), ran: vec![] };
        let mut pr = Probes(VecDeque::from([Probe { pq: false, reachable: true, addresses: 3, pq_addresses: 1, summary: "1 of 3".into() }]), 0);
        let rep = apply(&p, NEW, &t, &r, &mut run, &mut pr, FAST, &mut |_| {});
        assert_eq!(rep.outcome, Outcome::Partial);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), NEW);
        assert!(rep.reason.unwrap().contains("1 of 3"));
    }

    #[test]
    fn nothing_to_change_and_an_old_backup_is_kept() {
        let (p, original) = setup("noop");
        let mut run = Script { results: VecDeque::new(), ran: vec![] };
        let mut pr = Probes(VecDeque::new(), 0);
        assert_eq!(apply(&p, &original, &[], &[], &mut run, &mut pr, FAST, &mut |_| {}).outcome, Outcome::NotApplied);
        // An earlier backup holds the true original: never overwritten.
        let bak = crate::fix::backup_path(&p.display().to_string());
        std::fs::write(&bak, "the very first original\n").unwrap();
        let mut pr = Probes(VecDeque::from([probe(true, true)]), 0);
        apply(&p, NEW, &[], &[], &mut run, &mut pr, FAST, &mut |_| {});
        assert_eq!(std::fs::read_to_string(&bak).unwrap(), "the very first original\n");
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_and_modes_survive_apply_and_rollback() {
        use std::os::unix::fs::PermissionsExt;
        let (p, original) = setup("symlink");
        let dir = p.parent().unwrap().to_path_buf();
        let real = dir.join("real.conf");
        std::fs::rename(&p, &real).unwrap();
        std::os::unix::fs::symlink(&real, &p).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o640)).unwrap();
        let (t, r) = cmds();
        let mut run = Script { results: VecDeque::from([Err("bad".into())]), ran: vec![] };
        let mut pr = Probes(VecDeque::new(), 0);
        let rep = apply(&p, NEW, &t, &r, &mut run, &mut pr, FAST, &mut |_| {});
        assert_eq!(rep.outcome, Outcome::TestFailed);
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_symlink(), "the link is still a link");
        assert_eq!(std::fs::read_to_string(&real).unwrap(), original);
        assert_eq!(std::fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o640);
        let bak = rep.backup.unwrap();
        assert_eq!(std::fs::metadata(&bak).unwrap().permissions().mode() & 0o777, 0o640);
        // A successful apply keeps the mode too.
        write_atomic(&p, NEW).unwrap();
        assert!(std::fs::symlink_metadata(&p).unwrap().file_type().is_symlink());
        assert_eq!(std::fs::metadata(&real).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(std::fs::read_to_string(&real).unwrap(), NEW);
    }

    #[test]
    fn new_files_copy_the_originals_permissions() {
        // Portable half of the permissions check: the backup copies the original's permissions.
        let (p, _) = setup("perms");
        let bak = p.with_extension("bak-test");
        let mut ro = std::fs::metadata(&p).unwrap().permissions();
        ro.set_readonly(true);
        write_new_like(&bak, "x", Some(&ro)).unwrap();
        assert!(std::fs::metadata(&bak).unwrap().permissions().readonly());
        let mut rw = ro.clone();
        #[allow(clippy::permissions_set_readonly_false)]
        rw.set_readonly(false);
        std::fs::set_permissions(&bak, rw).unwrap();
    }

    #[test]
    fn comments_are_stripped() {
        assert_eq!(strip_comment("sudo systemctl reload ssh   # 'sshd' on some systems"), "sudo systemctl reload ssh");
        assert_eq!(strip_comment("nginx -t"), "nginx -t");
    }
}
