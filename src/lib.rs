//! Clean-room, zero-dependency utilities for multi-session Rust build caching.
//!
//! Six core mechanisms:
//! - [`profile_guard`]: `workspace-hack` unification audit & slim `[profile.agent-test]` generator
//! - [`hardlink_cas`]: read-only SHA-256 hard-link CAS & extensible [`hardlink_cas::CasBackend`] trait
//! - [`ttl_reaper`]: short-TTL session `target/` and unreferenced CAS object reaper
//! - [`singleflight`]: cross-thread/cross-process crate-level Singleflight deduplication
//! - [`token_pool`]: global dynamic `rustc` concurrency token pool

pub mod hardlink_cas;
pub mod profile_guard;
pub mod singleflight;
pub mod token_pool;
pub mod ttl_reaper;

use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Resolves the portable default cache directory without any hardcoded machine paths.
///
/// Order: `CARGO_WTCACHE_DIR` -> `XDG_CACHE_HOME/cargo-wtcache` ->
/// `LOCALAPPDATA/cargo-wtcache` -> `HOME/.cache/cargo-wtcache`.
pub fn resolve_default_cache_dir() -> Option<PathBuf> {
    if let Some(dir) = non_empty_env("CARGO_WTCACHE_DIR") {
        return Some(PathBuf::from(dir));
    }
    if let Some(xdg) = non_empty_env("XDG_CACHE_HOME") {
        return Some(PathBuf::from(xdg).join("cargo-wtcache"));
    }
    if let Some(local) = non_empty_env("LOCALAPPDATA") {
        return Some(PathBuf::from(local).join("cargo-wtcache"));
    }
    non_empty_env("HOME").map(|home| PathBuf::from(home).join(".cache").join("cargo-wtcache"))
}

fn non_empty_env(name: &str) -> Option<String> {
    env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// Returns current UNIX epoch time in seconds.
pub fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Escapes a string for safe embedding inside a JSON double-quoted value.
pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// A single finding reported by [`audit_clean_room`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakFinding {
    pub path: PathBuf,
    pub line: usize,
    pub rule: String,
    pub excerpt: String,
}

/// Aggregate result of scanning a directory tree for non-portable or secret literals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakAuditReport {
    pub root: PathBuf,
    pub scanned_files: usize,
    pub findings: Vec<LeakFinding>,
}

impl LeakAuditReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    pub fn to_json(&self) -> String {
        let mut items = Vec::with_capacity(self.findings.len());
        for f in &self.findings {
            items.push(format!(
                "{{\"path\":\"{}\",\"line\":{},\"rule\":\"{}\",\"excerpt\":\"{}\"}}",
                json_escape(&f.path.to_string_lossy()),
                f.line,
                json_escape(&f.rule),
                json_escape(&f.excerpt)
            ));
        }
        format!(
            "{{\"root\":\"{}\",\"scanned_files\":{},\"clean\":{},\"findings\":[{}]}}",
            json_escape(&self.root.to_string_lossy()),
            self.scanned_files,
            self.is_clean(),
            items.join(",")
        )
    }
}

/// Scans text files under `root` for private IPv4 ranges, hardcoded Windows user paths,
/// common token prefixes, and caller-supplied forbidden substrings.
pub fn audit_clean_room(root: &Path, extra_patterns: &[String]) -> io::Result<LeakAuditReport> {
    let normalized_extra: Vec<String> = extra_patterns
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let mut files = Vec::new();
    collect_files(root, &mut files)?;
    files.sort();

    let mut report = LeakAuditReport {
        root: root.to_path_buf(),
        scanned_files: 0,
        findings: Vec::new(),
    };

    for file in files {
        let bytes = match fs::read(&file) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if bytes.contains(&0) {
            continue;
        }
        let text = match String::from_utf8(bytes) {
            Ok(t) => t,
            Err(_) => continue,
        };
        report.scanned_files += 1;
        let rel = file.strip_prefix(root).unwrap_or(&file).to_path_buf();
        scan_text_for_leaks(&rel, &text, &normalized_extra, &mut report.findings);
    }

    Ok(report)
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) -> io::Result<()> {
    if !dir.is_dir() {
        if dir.is_file() {
            out.push(dir.to_path_buf());
        }
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if path.is_dir() {
            if matches!(name_str.as_ref(), ".git" | "target" | "node_modules") {
                continue;
            }
            collect_files(&path, out)?;
        } else if path.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn scan_text_for_leaks(
    rel: &Path,
    text: &str,
    extra_patterns: &[String],
    findings: &mut Vec<LeakFinding>,
) {
    let key_marker = ["BEGIN ", "PRIVATE KEY"].concat();
    let gh_classic = ["gh", "p_"].concat();
    let gh_fine = ["github_", "pat_"].concat();
    let aws_prefix = ["AK", "IA"].concat();

    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();

        if contains_private_ipv4(line) {
            push_finding(findings, rel, line_no, "private_ipv4", line);
        }
        if contains_hardcoded_windows_user_path(&lower) {
            push_finding(findings, rel, line_no, "windows_user_path", line);
        }
        if line.contains(&key_marker) {
            push_finding(findings, rel, line_no, "private_key_block", line);
        }
        if has_token_prefix(line, &gh_classic, 20)
            || has_token_prefix(line, &gh_fine, 20)
            || has_aws_access_key(line, &aws_prefix)
        {
            push_finding(findings, rel, line_no, "credential_token", line);
        }
        for pat in extra_patterns {
            if lower.contains(pat.as_str()) {
                push_finding(findings, rel, line_no, "forbidden_pattern", line);
            }
        }
    }
}

fn push_finding(findings: &mut Vec<LeakFinding>, path: &Path, line: usize, rule: &str, text: &str) {
    let trimmed = text.trim();
    let excerpt = if trimmed.chars().count() > 120 {
        let mut s: String = trimmed.chars().take(120).collect();
        s.push_str("...");
        s
    } else {
        trimmed.to_string()
    };
    findings.push(LeakFinding {
        path: path.to_path_buf(),
        line,
        rule: rule.to_string(),
        excerpt,
    });
}

fn contains_hardcoded_windows_user_path(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let needle = ":\\users\\";
    let needle_slash = ":/users/";
    for start in 0..bytes.len() {
        let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
        if prev_ok && bytes[start].is_ascii_alphabetic() {
            let rest = &lower[start + 1..];
            if (rest.starts_with(needle) || rest.starts_with(needle_slash))
                && rest.len() > needle.len()
            {
                return true;
            }
        }
    }
    false
}

fn contains_private_ipv4(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
            i += 1;
        }
        if let Some(octets) = parse_ipv4_octets(&line[start..i]) {
            let prev_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            let next_ok = i == bytes.len() || !bytes[i].is_ascii_alphanumeric();
            if prev_ok && next_ok && is_private_or_cgnat(octets) {
                return true;
            }
        }
    }
    false
}

fn parse_ipv4_octets(token: &str) -> Option<[u8; 4]> {
    let mut parts = token.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 {
            return None;
        }
        *slot = p.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

fn is_private_or_cgnat(o: [u8; 4]) -> bool {
    o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 100 && (64..=127).contains(&o[1]))
}

fn has_token_prefix(line: &str, prefix: &str, min_suffix: usize) -> bool {
    let mut search = line;
    while let Some(pos) = search.find(prefix) {
        let after = &search[pos + prefix.len()..];
        let count = after
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if count >= min_suffix {
            return true;
        }
        search = &search[pos + prefix.len()..];
    }
    false
}

fn has_aws_access_key(line: &str, prefix: &str) -> bool {
    let mut search = line;
    while let Some(pos) = search.find(prefix) {
        let after = &search[pos + prefix.len()..];
        let count = after
            .bytes()
            .take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            .count();
        if count >= 16 {
            return true;
        }
        search = &search[pos + prefix.len()..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escape_handles_controls_and_quotes() {
        let escaped = json_escape("a\"b\\c\nd\te");
        assert_eq!(escaped, "a\\\"b\\\\c\\nd\\te");
    }

    #[test]
    fn leak_scanner_flags_dynamic_private_literals_and_passes_clean_text() {
        let stamp = unix_now_secs();
        let dir = env::temp_dir().join(format!("cwc-leak-test-{}-{}", std::process::id(), stamp));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let bad_ip = [192u8, 168, 1, 42]
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".");
        let bad_win = ["C:", "Users", "alice", "src"].join("\\");
        fs::write(dir.join("clean.rs"), "pub fn ok() -> u32 { 42 }\n").unwrap();
        let clean_only = audit_clean_room(&dir, &[]).unwrap();
        assert!(clean_only.is_clean());

        fs::write(
            dir.join("dirty.txt"),
            format!("host = {bad_ip}\npath = {bad_win}\ncustom = SECRET_MARKER\n"),
        )
        .unwrap();
        let report = audit_clean_room(&dir, &["secret_marker".to_string()]).unwrap();
        let rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
        assert!(rules.contains(&"private_ipv4"));
        assert!(rules.contains(&"windows_user_path"));
        assert!(rules.contains(&"forbidden_pattern"));

        let _ = fs::remove_dir_all(&dir);
    }
}
