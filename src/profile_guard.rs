//! Workspace feature unification (`workspace-hack` / `hakari`) auditor and
//! slim `[profile.agent-test]` + linker configuration generator.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use crate::json_escape;

/// Status of `workspace-hack` / `cargo-hakari` adoption in a workspace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HakariStatus {
    Configured {
        crate_name: String,
        adopted_members: usize,
        total_members: usize,
        has_hakari_config: bool,
    },
    Missing,
}

/// Detected fast linker configuration in `.cargo/config.toml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkerHint {
    Configured(String),
    NotConfigured,
}

/// Debuginfo strategy for `[profile.agent-test]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugMode {
    None,
    LineTablesOnly,
}

impl DebugMode {
    pub fn as_toml_value(self) -> &'static str {
        match self {
            DebugMode::None => "0",
            DebugMode::LineTablesOnly => "\"line-tables-only\"",
        }
    }
}

/// Linker choice when generating starter `.cargo/config.toml` snippets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkerChoice {
    Lld,
    Default,
}

/// Options controlling generated profile and linker configuration snippets.
#[derive(Debug, Clone)]
pub struct ProfileOptions {
    pub profile_name: String,
    pub debug_mode: DebugMode,
    pub linker: LinkerChoice,
    pub workspace_hack_pkg: String,
    pub strip_debuginfo: bool,
}

impl Default for ProfileOptions {
    fn default() -> Self {
        Self {
            profile_name: "agent-test".to_string(),
            debug_mode: DebugMode::None,
            linker: LinkerChoice::Lld,
            workspace_hack_pkg: "workspace-hack".to_string(),
            strip_debuginfo: true,
        }
    }
}

/// Fragmented feature signature detected for one dependency across workspace members.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureSplit {
    pub dependency: String,
    pub variants: Vec<String>,
}

/// Full audit summary for multi-session Rust build cache friendliness.
#[derive(Debug, Clone)]
pub struct ProfileAuditReport {
    pub workspace_root: PathBuf,
    pub member_count: usize,
    pub hakari: HakariStatus,
    pub has_agent_test_profile: bool,
    pub agent_test_incremental_disabled: bool,
    pub agent_test_debug_slim: bool,
    pub linker: LinkerHint,
    pub feature_splits: Vec<FeatureSplit>,
    pub recommendations: Vec<String>,
    pub score: u8,
}

impl ProfileAuditReport {
    pub fn to_json(&self) -> String {
        let (hakari_state, hakari_detail) = match &self.hakari {
            HakariStatus::Missing => ("missing", String::new()),
            HakariStatus::Configured {
                crate_name,
                adopted_members,
                total_members,
                has_hakari_config,
            } => (
                "configured",
                format!(
                    ",\"hakari_crate\":\"{}\",\"hakari_adopted_members\":{},\"hakari_total_members\":{},\"has_hakari_config\":{}",
                    json_escape(crate_name),
                    adopted_members,
                    total_members,
                    has_hakari_config
                ),
            ),
        };
        let linker_val = match &self.linker {
            LinkerHint::Configured(name) => format!("\"{}\"", json_escape(name)),
            LinkerHint::NotConfigured => "null".to_string(),
        };
        let splits: Vec<String> = self
            .feature_splits
            .iter()
            .map(|s| {
                let vars: Vec<String> = s
                    .variants
                    .iter()
                    .map(|v| format!("\"{}\"", json_escape(v)))
                    .collect();
                format!(
                    "{{\"dependency\":\"{}\",\"variants\":[{}]}}",
                    json_escape(&s.dependency),
                    vars.join(",")
                )
            })
            .collect();
        let recs: Vec<String> = self
            .recommendations
            .iter()
            .map(|r| format!("\"{}\"", json_escape(r)))
            .collect();
        format!(
            "{{\"workspace_root\":\"{}\",\"member_count\":{},\"score\":{},\"hakari_status\":\"{}\"{},\"has_agent_test_profile\":{},\"agent_test_incremental_disabled\":{},\"agent_test_debug_slim\":{},\"linker\":{},\"feature_splits\":[{}],\"recommendations\":[{}]}}",
            json_escape(&self.workspace_root.to_string_lossy()),
            self.member_count,
            self.score,
            hakari_state,
            hakari_detail,
            self.has_agent_test_profile,
            self.agent_test_incremental_disabled,
            self.agent_test_debug_slim,
            linker_val,
            splits.join(","),
            recs.join(",")
        )
    }
}

/// Audits a Rust workspace root for `workspace-hack` unification, slim agent test profile,
/// linker hints, and cross-member dependency feature fragmentation.
pub fn audit_workspace(root: &Path) -> io::Result<ProfileAuditReport> {
    let manifest_path = root.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path)?;
    let member_patterns = parse_string_array_in_section(&manifest, "workspace", "members");
    let member_dirs = expand_member_dirs(root, &member_patterns);

    let (has_profile, inc_disabled, debug_slim) = parse_agent_test_profile(&manifest);
    let linker = detect_fast_linker(root);
    let has_hakari_cfg =
        root.join(".config").join("hakari.toml").is_file() || root.join("hakari.toml").is_file();

    let mut dep_feature_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut hakari_crate: Option<String> = None;
    let mut adopted_members = 0usize;

    let mut member_manifests = Vec::new();
    if member_dirs.is_empty() {
        member_manifests.push((root.to_path_buf(), manifest.clone()));
    } else {
        for dir in &member_dirs {
            let path = dir.join("Cargo.toml");
            if let Ok(text) = fs::read_to_string(&path) {
                if let Some(pkg) = parse_scalar_in_section(&text, "package", "name") {
                    if pkg.contains("workspace-hack") || pkg.contains("hakari") {
                        hakari_crate = Some(pkg);
                    }
                }
                member_manifests.push((dir.clone(), text));
            }
        }
    }

    let total_members = member_manifests.len();
    for (_dir, text) in &member_manifests {
        let deps = parse_dependency_features(text);
        let mut uses_hack = false;
        for (dep, features) in deps {
            if dep.contains("workspace-hack") || dep.contains("hakari") {
                uses_hack = true;
                if hakari_crate.is_none() {
                    hakari_crate = Some(dep.clone());
                }
            }
            let sig = if features.is_empty() {
                "<default>".to_string()
            } else {
                features.join("+")
            };
            dep_feature_sets.entry(dep).or_default().insert(sig);
        }
        if uses_hack {
            adopted_members += 1;
        }
    }

    let feature_splits: Vec<FeatureSplit> = dep_feature_sets
        .into_iter()
        .filter(|(_, vars)| vars.len() > 1)
        .map(|(dependency, vars)| FeatureSplit {
            dependency,
            variants: vars.into_iter().collect(),
        })
        .collect();

    let hakari = match hakari_crate {
        Some(crate_name) => HakariStatus::Configured {
            crate_name,
            adopted_members,
            total_members,
            has_hakari_config: has_hakari_cfg,
        },
        None => HakariStatus::Missing,
    };

    let mut recommendations = Vec::new();
    let mut score = 0u8;
    match &hakari {
        HakariStatus::Configured {
            adopted_members,
            total_members,
            ..
        } => {
            score = score.saturating_add(25);
            if *total_members > 0 && *adopted_members < total_members.saturating_sub(1) {
                recommendations.push(
                    "Run `cargo hakari manage-deps` so all workspace members share workspace-hack."
                        .to_string(),
                );
            } else {
                score = score.saturating_add(15);
            }
        }
        HakariStatus::Missing => {
            recommendations.push(
                "Add a unified `workspace-hack` crate (e.g. via `cargo hakari init && cargo hakari generate`)."
                    .to_string(),
            );
        }
    }
    if has_profile {
        score = score.saturating_add(15);
    } else {
        recommendations.push(
            "Add `[profile.agent-test]` with `inherits = \"test\"`, `incremental = false`, and `debug = 0`."
                .to_string(),
        );
    }
    if inc_disabled {
        score = score.saturating_add(15);
    } else if has_profile {
        recommendations.push(
            "Set `incremental = false` in `[profile.agent-test]` (and export CARGO_INCREMENTAL=0)."
                .to_string(),
        );
    }
    if debug_slim {
        score = score.saturating_add(15);
    } else if has_profile {
        recommendations.push(
            "Set `debug = 0` or `debug = \"line-tables-only\"` in `[profile.agent-test]` to shrink PDB/DWARF writes."
                .to_string(),
        );
    }
    if matches!(linker, LinkerHint::Configured(_)) {
        score = score.saturating_add(15);
    } else {
        recommendations.push(
            "Configure a fast linker (`lld-link` on Windows, `rust-lld` or `mold` on Linux) in `.cargo/config.toml`."
                .to_string(),
        );
    }
    if !feature_splits.is_empty() {
        recommendations.push(format!(
            "Unify {} dependency feature split(s) into workspace-hack to stop cache thrashing.",
            feature_splits.len()
        ));
    }

    Ok(ProfileAuditReport {
        workspace_root: root.to_path_buf(),
        member_count: total_members,
        hakari,
        has_agent_test_profile: has_profile,
        agent_test_incremental_disabled: inc_disabled,
        agent_test_debug_slim: debug_slim,
        linker,
        feature_splits,
        recommendations,
        score: score.min(100),
    })
}

/// Renders a slim `[profile.<name>]` TOML snippet tuned for concurrent AI sessions.
pub fn render_agent_profile_snippet(opts: &ProfileOptions) -> String {
    let strip_line = if opts.strip_debuginfo && opts.debug_mode == DebugMode::None {
        "strip = \"debuginfo\"\n"
    } else {
        ""
    };
    format!(
        "[profile.{}]\ninherits = \"test\"\nopt-level = 0\ndebug = {}\nincremental = false\ncodegen-units = 256\n{}",
        opts.profile_name,
        opts.debug_mode.as_toml_value(),
        strip_line
    )
}

/// Renders a portable `.cargo/config.toml` snippet enforcing incremental=0 and optional LLD.
pub fn render_cargo_config_snippet(opts: &ProfileOptions) -> String {
    let mut out = String::from("[env]\nCARGO_INCREMENTAL = \"0\"\n");
    if opts.linker == LinkerChoice::Lld {
        out.push_str(
            "\n[target.x86_64-pc-windows-msvc]\nrustflags = [\"-C\", \"link-arg=/DEBUG:NONE\", \"-C\", \"linker=lld-link\"]\n\n\
             [target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"link-arg=-fuse-ld=lld\"]\n",
        );
    }
    out
}

/// Renders a minimal `.config/hakari.toml` configuration snippet.
pub fn render_hakari_toml_snippet(workspace_hack_pkg: &str) -> String {
    format!(
        "# Generated by cargo-wtcache\nhakari-package = \"{}\"\nresolver = \"2\"\n\n[traversal-excludes]\n\n[final-excludes]\n",
        workspace_hack_pkg
    )
}

/// Writes starter config files under `dir` without overwriting existing project manifests.
pub fn write_starter_configs(dir: &Path, opts: &ProfileOptions) -> io::Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    let profile_path = dir.join("cargo-wtcache-profile.toml");
    fs::create_dir_all(dir)?;
    fs::write(&profile_path, render_agent_profile_snippet(opts))?;
    written.push(profile_path);

    let cargo_dir = dir.join(".cargo");
    fs::create_dir_all(&cargo_dir)?;
    let cfg_path = cargo_dir.join("config.wtcache.toml");
    fs::write(&cfg_path, render_cargo_config_snippet(opts))?;
    written.push(cfg_path);

    let hakari_dir = dir.join(".config");
    fs::create_dir_all(&hakari_dir)?;
    let hakari_path = hakari_dir.join("hakari.toml");
    if !hakari_path.exists() {
        fs::write(
            &hakari_path,
            render_hakari_toml_snippet(&opts.workspace_hack_pkg),
        )?;
        written.push(hakari_path);
    }
    Ok(written)
}

fn expand_member_dirs(root: &Path, patterns: &[String]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for pat in patterns {
        let cleaned = pat.trim().trim_end_matches('/');
        if let Some(prefix) = cleaned.strip_suffix("/*") {
            let base = root.join(prefix);
            if let Ok(entries) = fs::read_dir(base) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() && p.join("Cargo.toml").is_file() {
                        dirs.push(p);
                    }
                }
            }
        } else {
            let candidate = root.join(cleaned);
            if candidate.join("Cargo.toml").is_file() {
                dirs.push(candidate);
            }
        }
    }
    dirs.sort();
    dirs.dedup();
    dirs
}

fn parse_agent_test_profile(manifest: &str) -> (bool, bool, bool) {
    let mut in_section = false;
    let mut found = false;
    let mut inc_disabled = false;
    let mut debug_slim = false;
    for raw in manifest.lines() {
        let line = strip_comment(raw).trim();
        if let Some(sec) = parse_section_header(line) {
            in_section = sec == "profile.agent-test";
            if in_section {
                found = true;
            }
            continue;
        }
        if !in_section || line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key == "incremental" && val == "false" {
                inc_disabled = true;
            }
            if key == "debug"
                && matches!(
                    val,
                    "0" | "false" | "\"none\"" | "\"line-tables-only\"" | "1"
                )
            {
                debug_slim = true;
            }
        }
    }
    (found, inc_disabled, debug_slim)
}

fn detect_fast_linker(root: &Path) -> LinkerHint {
    for rel in [".cargo/config.toml", ".cargo/config"] {
        let path = root.join(rel);
        if let Ok(text) = fs::read_to_string(path) {
            let lower = text.to_ascii_lowercase();
            for candidate in ["lld-link", "rust-lld", "fuse-ld=lld", "mold", "wild"] {
                if lower.contains(candidate) {
                    return LinkerHint::Configured(candidate.to_string());
                }
            }
        }
    }
    LinkerHint::NotConfigured
}

fn parse_scalar_in_section(text: &str, section: &str, key: &str) -> Option<String> {
    let mut in_section = false;
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if let Some(sec) = parse_section_header(line) {
            in_section = sec == section;
            continue;
        }
        if in_section {
            if let Some((k, v)) = line.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    None
}

fn parse_string_array_in_section(text: &str, section: &str, key: &str) -> Vec<String> {
    let mut in_section = false;
    let mut collecting = false;
    let mut buf = String::new();
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if !collecting {
            if let Some(sec) = parse_section_header(line) {
                in_section = sec == section;
                continue;
            }
            if in_section {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == key {
                        buf.push_str(v);
                        if v.contains(']') {
                            break;
                        }
                        collecting = true;
                    }
                }
            }
        } else {
            buf.push(' ');
            buf.push_str(line);
            if line.contains(']') {
                break;
            }
        }
    }
    extract_quoted_strings(&buf)
}

fn parse_dependency_features(text: &str) -> Vec<(String, Vec<String>)> {
    let mut out = Vec::new();
    let mut in_deps = false;
    for raw in text.lines() {
        let line = strip_comment(raw).trim();
        if let Some(sec) = parse_section_header(line) {
            in_deps = matches!(
                sec,
                "dependencies" | "dev-dependencies" | "build-dependencies"
            );
            continue;
        }
        if !in_deps || line.is_empty() {
            continue;
        }
        let Some((dep, spec)) = line.split_once('=') else {
            continue;
        };
        let dep_name = dep.trim().trim_matches('"').to_string();
        let mut features = Vec::new();
        if let Some(fpos) = spec.find("features") {
            let after = &spec[fpos..];
            if let Some(lbr) = after.find('[') {
                if let Some(rbr) = after[lbr..].find(']') {
                    features = extract_quoted_strings(&after[lbr..=lbr + rbr]);
                    features.sort();
                    features.dedup();
                }
            }
        }
        out.push((dep_name, features));
    }
    out
}

fn parse_section_header(line: &str) -> Option<&str> {
    line.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
}

fn strip_comment(line: &str) -> &str {
    let mut in_quote = false;
    for (idx, ch) in line.char_indices() {
        if ch == '"' {
            in_quote = !in_quote;
        } else if ch == '#' && !in_quote {
            return &line[..idx];
        }
    }
    line
}

fn extract_quoted_strings(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for ch in src.chars() {
        if ch == '"' {
            if in_quote {
                out.push(std::mem::take(&mut cur));
            }
            in_quote = !in_quote;
        } else if in_quote {
            cur.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unix_now_secs;

    #[test]
    fn audit_detects_missing_and_configured_workspaces() {
        let dir = std::env::temp_dir().join(format!(
            "cwc-profile-audit-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("crates/a")).unwrap();
        fs::create_dir_all(dir.join("crates/b")).unwrap();
        fs::create_dir_all(dir.join(".cargo")).unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\"]\n",
        )
        .unwrap();
        fs::write(
            dir.join("crates/a/Cargo.toml"),
            "[package]\nname = \"a\"\n[dependencies]\nserde = { version = \"1\", features = [\"derive\"] }\n",
        )
        .unwrap();
        fs::write(
            dir.join("crates/b/Cargo.toml"),
            "[package]\nname = \"b\"\n[dependencies]\nserde = { version = \"1\", features = [\"rc\"] }\n",
        )
        .unwrap();

        let bad = audit_workspace(&dir).unwrap();
        assert_eq!(bad.hakari, HakariStatus::Missing);
        assert!(!bad.has_agent_test_profile);
        assert_eq!(bad.feature_splits.len(), 1);
        assert_eq!(bad.score, 0);

        fs::create_dir_all(dir.join("crates/workspace-hack")).unwrap();
        fs::write(
            dir.join("crates/workspace-hack/Cargo.toml"),
            "[package]\nname = \"workspace-hack\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[workspace]\nmembers = [\"crates/*\"]\n\n{}",
                render_agent_profile_snippet(&ProfileOptions::default())
            ),
        )
        .unwrap();
        fs::write(
            dir.join(".cargo/config.toml"),
            render_cargo_config_snippet(&ProfileOptions::default()),
        )
        .unwrap();

        let better = audit_workspace(&dir).unwrap();
        assert!(matches!(better.hakari, HakariStatus::Configured { .. }));
        assert!(better.has_agent_test_profile);
        assert!(better.agent_test_incremental_disabled);
        assert!(better.agent_test_debug_slim);
        assert!(matches!(better.linker, LinkerHint::Configured(_)));
        assert!(better.score >= 85);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_starter_configs_creates_expected_files() {
        let dir = std::env::temp_dir().join(format!(
            "cwc-profile-init-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = fs::remove_dir_all(&dir);
        let written = write_starter_configs(&dir, &ProfileOptions::default()).unwrap();
        assert_eq!(written.len(), 3);
        for path in &written {
            assert!(path.is_file());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
