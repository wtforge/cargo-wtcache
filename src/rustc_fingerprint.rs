//! Deterministic `rustc` invocation fingerprinting with Fail-Closed input hashing.
//!
//! Normalizes `--remap-path-prefix` rules across worktrees and computes streaming
//! SHA-256 digests of every `--extern <name>=<path>` artifact (including proc-macro
//! `.dll`/`.so`/`.dylib` and `.rlib`/`.rmeta`) plus every entry `.rs` source file.
//! Missing, unpathed, or unreadable inputs fail closed with an explicit error so
//! callers bypass the CAS instead of risking cache poisoning.

use std::fs;
use std::path::Path;

use crate::hardlink_cas::sha256_file;
use crate::singleflight::FlightKey;

#[derive(Debug, Clone, PartialEq, Eq)]
struct RemapRule {
    from: String,
    to: String,
}

/// Computes a cross-worktree normalized [`FlightKey`] from raw `rustc` arguments.
pub(crate) fn compute_rustc_flight_key(
    rustc_args: &[String],
    pkg_version: &str,
    rustc_version: &str,
    profile: &str,
) -> Result<FlightKey, String> {
    let remaps = parse_remap_prefixes(rustc_args);
    let mut crate_name: Option<&str> = None;
    let mut target_triple = "host";
    let mut edition = "";
    let mut crate_types = Vec::new();
    let mut features = Vec::new();
    let mut codegen_flags = Vec::new();
    let mut raw_externs = Vec::new();
    let mut raw_sources = Vec::new();
    let mut i = 0;

    while i < rustc_args.len() {
        let arg = rustc_args[i].as_str();
        match arg {
            "--crate-name" => {
                let v = rustc_args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --crate-name".to_string())?;
                crate_name = Some(v.as_str());
                i += 2;
                continue;
            }
            "--crate-type" => {
                if let Some(v) = rustc_args.get(i + 1) {
                    crate_types.push(v.clone());
                    i += 2;
                    continue;
                }
            }
            "--edition" => {
                if let Some(v) = rustc_args.get(i + 1) {
                    edition = v.as_str();
                    i += 2;
                    continue;
                }
            }
            "--target" => {
                if let Some(v) = rustc_args.get(i + 1) {
                    target_triple = v.as_str();
                    i += 2;
                    continue;
                }
            }
            "--extern" => {
                let v = rustc_args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --extern".to_string())?;
                raw_externs.push(v.as_str());
                i += 2;
                continue;
            }
            "--remap-path-prefix"
            | "--out-dir"
            | "-o"
            | "--error-format"
            | "--json"
            | "--color"
            | "-L"
            | "--emit"
            | "--cap-lints"
            | "-l"
            | "--sysroot"
            | "--extern-html-root-url" => {
                i += 2;
                continue;
            }
            "--cfg" => {
                if let Some(v) = rustc_args.get(i + 1) {
                    push_cfg_feature(&mut features, v);
                    i += 2;
                    continue;
                }
            }
            "-C" => {
                if let Some(v) = rustc_args.get(i + 1) {
                    if is_cache_relevant_codegen(v) {
                        codegen_flags.push(apply_remap_prefixes(v, &remaps));
                    }
                    i += 2;
                    continue;
                }
            }
            s if s.starts_with("--crate-name=") => {
                crate_name = Some(&s["--crate-name=".len()..]);
            }
            s if s.starts_with("--crate-type=") => {
                crate_types.push(s["--crate-type=".len()..].to_string());
            }
            s if s.starts_with("--edition=") => {
                edition = &s["--edition=".len()..];
            }
            s if s.starts_with("--target=") => {
                target_triple = &s["--target=".len()..];
            }
            s if s.starts_with("--extern=") => {
                raw_externs.push(&s["--extern=".len()..]);
            }
            s if s.starts_with("--cfg=") => {
                push_cfg_feature(&mut features, &s["--cfg=".len()..]);
            }
            s if s.starts_with("--remap-path-prefix=")
                || s.starts_with("--out-dir=")
                || s.starts_with("--emit=")
                || s.starts_with("--error-format=")
                || s.starts_with("--json=")
                || s.starts_with("--color=")
                || s.starts_with("--cap-lints=")
                || s.starts_with("--sysroot=")
                || s.starts_with("--extern-html-root-url=") => {}
            s if s.starts_with("-C") && s.len() > 2 => {
                let val = &s[2..];
                if is_cache_relevant_codegen(val) {
                    codegen_flags.push(apply_remap_prefixes(val, &remaps));
                }
            }
            s if s.ends_with(".rs") && !s.starts_with('-') => {
                raw_sources.push(s);
            }
            _ => {}
        }
        i += 1;
    }

    let name = crate_name.ok_or_else(|| "missing --crate-name".to_string())?;
    if name.trim().is_empty() {
        return Err("empty --crate-name".to_string());
    }
    if raw_sources.is_empty() {
        return Err("no entry .rs source file in rustc args".to_string());
    }

    let mut extern_digests = Vec::with_capacity(raw_externs.len());
    for spec in raw_externs {
        let Some((raw_name, raw_path)) = spec.split_once('=') else {
            return Err(format!("unhashable --extern without path: {spec}"));
        };
        let ext_name = raw_name.trim();
        let ext_path = raw_path.trim();
        if ext_name.is_empty() || ext_path.is_empty() {
            return Err(format!("malformed --extern entry: {spec}"));
        }
        let digest = hash_required_file(ext_path, &format!("--extern '{ext_name}'"))?;
        extern_digests.push(format!("{ext_name}={digest}"));
    }

    let mut source_digests = Vec::with_capacity(raw_sources.len());
    for src_raw in raw_sources {
        let digest = hash_required_file(src_raw, "source file")?;
        let logical = apply_remap_prefixes(src_raw, &remaps);
        source_digests.push(format!("{logical}={digest}"));
    }

    crate_types.sort();
    crate_types.dedup();
    codegen_flags.sort();
    extern_digests.sort();
    extern_digests.dedup();
    source_digests.sort();
    source_digests.dedup();
    let mut remap_targets: Vec<String> = remaps.iter().map(|r| r.to.clone()).collect();
    remap_targets.sort();
    remap_targets.dedup();

    let salt = format!(
        "edition={edition}\0types={}\0cg={}\0remaps={}\0externs={}\0src={}",
        crate_types.join(","),
        codegen_flags.join(","),
        remap_targets.join(","),
        extern_digests.join(","),
        source_digests.join(",")
    );
    Ok(FlightKey::from_components(
        name,
        pkg_version,
        rustc_version,
        target_triple,
        profile,
        &features,
        &salt,
    ))
}

fn push_cfg_feature(features: &mut Vec<String>, cfg_val: &str) {
    if let Some(feat) = cfg_val
        .strip_prefix("feature=\"")
        .and_then(|s| s.strip_suffix('"'))
    {
        features.push(feat.to_string());
    } else {
        features.push(format!("cfg:{cfg_val}"));
    }
}

fn hash_required_file(raw_path: &str, label: &str) -> Result<String, String> {
    let canonical = fs::canonicalize(Path::new(raw_path))
        .map_err(|e| format!("unreadable {label} path '{raw_path}': {e}"))?;
    if !canonical.is_file() {
        return Err(format!("{label} path is not a file: '{raw_path}'"));
    }
    sha256_file(&canonical).map_err(|e| format!("failed hashing {label} '{raw_path}': {e}"))
}

fn is_cache_relevant_codegen(flag: &str) -> bool {
    let key = flag.split('=').next().unwrap_or(flag);
    matches!(
        key,
        "opt-level"
            | "debuginfo"
            | "codegen-units"
            | "lto"
            | "panic"
            | "overflow-checks"
            | "debug-assertions"
            | "strip"
            | "target-cpu"
            | "target-feature"
            | "linker-flavor"
    )
}

fn normalize_slashes_for_match(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let lower = (bytes[0] as char).to_ascii_lowercase();
        s.replace_range(0..1, &lower.to_string());
    }
    s
}

/// Parses `--remap-path-prefix <FROM>=<TO>` and `--remap-path-prefix=<FROM>=<TO>` entries.
fn parse_remap_prefixes(args: &[String]) -> Vec<RemapRule> {
    let mut rules = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let pair = if args[i] == "--remap-path-prefix" {
            let p = args.get(i + 1).map(String::as_str);
            i += 2;
            p
        } else {
            let p = args[i].strip_prefix("--remap-path-prefix=");
            i += 1;
            p
        };
        if let Some(raw) = pair {
            if let Some((from, to)) = raw.split_once('=') {
                let norm_from = normalize_slashes_for_match(from.trim());
                let norm_to = normalize_slashes_for_match(to.trim());
                if !norm_from.is_empty() {
                    rules.push(RemapRule {
                        from: norm_from,
                        to: norm_to,
                    });
                }
            }
        }
    }
    // Longest prefix wins to keep nested remaps deterministic.
    rules.sort_by_key(|a| std::cmp::Reverse(a.from.len()));
    rules
}

fn apply_remap_prefixes(input: &str, rules: &[RemapRule]) -> String {
    let norm = normalize_slashes_for_match(input);
    for rule in rules {
        if let Some(rest) = norm.strip_prefix(&rule.from) {
            return format!("{}{}", rule.to, rest);
        }
    }
    norm
}
