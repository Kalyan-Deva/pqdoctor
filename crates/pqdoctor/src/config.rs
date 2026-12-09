//! The config file: `key = value` lines for long options, read before the command line (which
//! wins). `~/.config/pqdoctor/config` (or `$XDG_CONFIG_HOME/pqdoctor/config`) on Linux and macOS,
//! `%APPDATA%\pqdoctor\config` on Windows; `PQDOCTOR_CONFIG` names another file, and
//! `--no-config` skips it.
//!
//! ```text
//! # ~/.config/pqdoctor/config
//! contact = security@example.org
//! proxy = socks5h://127.0.0.1:1080
//! no-http = true
//! rate = 1
//! ```

use std::path::PathBuf;

/// Where the config file is looked for (it may not exist).
pub fn default_path() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("PQDOCTOR_CONFIG") {
        return Some(PathBuf::from(p));
    }
    if cfg!(windows) {
        return std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("pqdoctor").join("config"));
    }
    if let Some(x) = std::env::var_os("XDG_CONFIG_HOME").filter(|x| !x.is_empty()) {
        return Some(PathBuf::from(x).join("pqdoctor").join("config"));
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("pqdoctor").join("config"))
}

/// The file's lines as command-line arguments (`--key value`, or `--key` for `true`).
/// `false` leaves a flag out. Errors name the line.
pub fn parse(text: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let (k, v) = line.split_once('=').map(|(k, v)| (k.trim(), v.trim())).unwrap_or((line, "true"));
        let k = k.trim_start_matches("--");
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!("line {}: {raw:?} isn't `key = value`", n + 1));
        }
        let v = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\''))).unwrap_or(v);
        match v.to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" => args.push(format!("--{k}")),
            "false" | "no" | "off" => {}
            _ => {
                args.push(format!("--{k}"));
                args.push(v.to_string());
            }
        }
    }
    Ok(args)
}

/// The config file's arguments, if it exists. `Ok(None)` when there's none.
pub fn load() -> Result<Option<(PathBuf, Vec<String>)>, String> {
    let Some(p) = default_path() else { return Ok(None) };
    match std::fs::read_to_string(&p) {
        Ok(t) => parse(&t).map(|a| Some((p.clone(), a))).map_err(|e| format!("{}: {e}", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_key_values_and_flags() {
        let a = parse("# comment\ncontact = sec@example.org\nno-http = true\nauth = false\nproxy = \"socks5h://127.0.0.1:1080\"\n--rate=1\n\ngroups\n").unwrap();
        assert_eq!(a, ["--contact", "sec@example.org", "--no-http", "--proxy", "socks5h://127.0.0.1:1080", "--rate", "1", "--groups"]);
        assert!(parse("bad key = 1").unwrap_err().contains("line 1"));
    }
}
