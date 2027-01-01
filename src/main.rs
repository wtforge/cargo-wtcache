//! CLI entrypoint for `cargo-wtcache` (usable standalone or via `cargo wtcache`).

use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Duration;

use cargo_wtcache::hardlink_cas::{CasBackend, CasPutMeta, CasStore};
use cargo_wtcache::profile_guard::{
    audit_workspace, render_agent_profile_snippet, render_cargo_config_snippet,
    write_starter_configs, DebugMode, LinkerChoice, ProfileOptions,
};
use cargo_wtcache::singleflight::{
    FlightConfig, FlightKey, FlightOutcome, SingleflightCoordinator,
};
use cargo_wtcache::token_pool::wrap::{
    detect_wrap_bypass, is_non_cacheable_rustc_query, manifest_key_for, parse_wrap_output_spec,
    restore_wrap_outputs, snapshot_dir_files, store_wrap_outputs, WrapBypassReason, WrapMode,
    WrapTelemetry,
};
use cargo_wtcache::token_pool::{PoolBudgetConfig, TokenPool};
use cargo_wtcache::ttl_reaper::{reap_cas_and_sessions, ReapPolicy};
use cargo_wtcache::{audit_clean_room, json_escape, resolve_default_cache_dir};

fn main() -> ExitCode {
    let mut args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("wtcache") {
        args.remove(0);
    }
    match args.first().map(String::as_str) {
        Some("audit-profile") => cmd_audit_profile(&args[1..]),
        Some("init-profile") => cmd_init_profile(&args[1..]),
        Some("cas") => cmd_cas(&args[1..]),
        Some("reap") => cmd_reap(&args[1..]),
        Some("flight") => cmd_flight(&args[1..]),
        Some("pool") => cmd_pool(&args[1..]),
        Some("wrap") => cmd_wrap(&args[1..]),
        Some("leak-check") => cmd_leak_check(&args[1..]),
        Some("--version") | Some("-V") => {
            println!("cargo-wtcache {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help") | Some("-h") | None => {
            print_help();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("error: unknown subcommand '{other}'");
            print_help();
            ExitCode::from(2)
        }
    }
}

fn print_help() {
    println!(
        "cargo-wtcache {}\n\
         Multi-session Rust build cache coordinator (zero-dependency clean-room OSS)\n\n\
         USAGE:\n\
           cargo-wtcache audit-profile [--workspace <DIR>] [--json]\n\
           cargo-wtcache init-profile [--debug-mode none|line-tables-only] [--linker lld|default] [--write-to <DIR>]\n\
           cargo-wtcache cas put [--cas-dir <DIR>] --key <KEY> --file <PATH> [--crate <N>] [--profile <P>] [--target <T>] [--json]\n\
           cargo-wtcache cas get [--cas-dir <DIR>] --key <KEY> --out <PATH> [--json]\n\
           cargo-wtcache cas stat [--cas-dir <DIR>] [--json]\n\
           cargo-wtcache reap [--cas-dir <DIR>] [--sessions-dir <DIR>] [--cas-ttl-secs <N>] [--session-ttl-secs <N>] [--grace-secs <N>] [--dry-run|--apply] [--json]\n\
           cargo-wtcache flight run [--state-dir <DIR>] --key <KEY> [--timeout-ms <N>] -- <CMD> [ARGS...]\n\
           cargo-wtcache pool status [--state-dir <DIR>] [--cpus <N>] [--mem-mib <N>] [--max-tokens <N>] [--json]\n\
           cargo-wtcache wrap [--state-dir <DIR>] [--cas-dir <DIR>] [--mode off|shadow|enforce] [--print-key] [--telemetry] [--json] -- <RUSTC> [ARGS...]\n\
           cargo-wtcache leak-check [--root <DIR>] [--forbid <PATTERN>...] [--json]\n\
           cargo-wtcache --version | --help",
        env!("CARGO_PKG_VERSION")
    );
}

fn next_val<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, ExitCode> {
    let Some(v) = args.get(*i + 1) else {
        eprintln!("error: missing value for {flag}");
        return Err(ExitCode::from(2));
    };
    *i += 2;
    Ok(v.as_str())
}

fn next_u64(args: &[String], i: &mut usize, flag: &str) -> Result<u64, ExitCode> {
    next_val(args, i, flag)?
        .parse::<u64>()
        .map_err(|_| usage_err(&format!("invalid integer for {flag}")))
}

fn usage_err(msg: &str) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::from(2)
}

fn fail(msg: String) -> ExitCode {
    eprintln!("error: {msg}");
    ExitCode::FAILURE
}

fn default_dir(override_dir: Option<PathBuf>) -> Result<PathBuf, ExitCode> {
    override_dir
        .or_else(resolve_default_cache_dir)
        .ok_or_else(|| {
            usage_err("no cache directory specified and no portable default env var is set")
        })
}

fn cmd_audit_profile(args: &[String]) -> ExitCode {
    let (mut workspace, mut json, mut i) = (PathBuf::from("."), false, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" => match next_val(args, &mut i, "--workspace") {
                Ok(v) => workspace = PathBuf::from(v),
                Err(c) => return c,
            },
            "--json" => {
                json = true;
                i += 1;
            }
            f => return usage_err(&format!("unknown flag '{f}'")),
        }
    }
    let report = match audit_workspace(&workspace) {
        Ok(r) => r,
        Err(e) => return fail(format!("audit failed on '{}': {e}", workspace.display())),
    };
    if json {
        println!("{}", report.to_json());
    } else {
        println!(
            "workspace: {} (members={}, score={}/100)",
            report.workspace_root.display(),
            report.member_count,
            report.score
        );
        println!("agent-test profile: {}", report.has_agent_test_profile);
        println!(
            "incremental=false: {}",
            report.agent_test_incremental_disabled
        );
        println!("slim debuginfo: {}", report.agent_test_debug_slim);
        println!("feature splits: {}", report.feature_splits.len());
        for rec in &report.recommendations {
            println!("  - {rec}");
        }
    }
    ExitCode::SUCCESS
}

fn cmd_init_profile(args: &[String]) -> ExitCode {
    let (mut opts, mut write_to, mut i) = (ProfileOptions::default(), None, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--debug-mode" => match next_val(args, &mut i, "--debug-mode") {
                Ok("none" | "0") => opts.debug_mode = DebugMode::None,
                Ok("line-tables-only") => opts.debug_mode = DebugMode::LineTablesOnly,
                Ok(_) => return usage_err("--debug-mode expects 'none' or 'line-tables-only'"),
                Err(c) => return c,
            },
            "--linker" => match next_val(args, &mut i, "--linker") {
                Ok("lld") => opts.linker = LinkerChoice::Lld,
                Ok("default") => opts.linker = LinkerChoice::Default,
                Ok(_) => return usage_err("--linker expects 'lld' or 'default'"),
                Err(c) => return c,
            },
            "--write-to" => match next_val(args, &mut i, "--write-to") {
                Ok(v) => write_to = Some(PathBuf::from(v)),
                Err(c) => return c,
            },
            f => return usage_err(&format!("unknown flag '{f}'")),
        }
    }
    if let Some(dir) = write_to {
        match write_starter_configs(&dir, &opts) {
            Ok(files) => {
                for f in files {
                    println!("wrote {}", f.display());
                }
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("failed to write configs: {e}")),
        }
    } else {
        println!("# Cargo.toml\n{}", render_agent_profile_snippet(&opts));
        println!(
            "# .cargo/config.toml\n{}",
            render_cargo_config_snippet(&opts)
        );
        ExitCode::SUCCESS
    }
}

fn cmd_cas(args: &[String]) -> ExitCode {
    let sub = args.first().map(String::as_str);
    if !matches!(sub, Some("put" | "get" | "stat")) {
        return usage_err("expected 'cas put', 'cas get', or 'cas stat'");
    }
    let (mut cas_dir, mut key, mut file, mut out) = (None, None, None, None);
    let (mut meta, mut json, mut i) = (CasPutMeta::default(), false, 1);
    while i < args.len() {
        let res = match args[i].as_str() {
            "--cas-dir" => {
                next_val(args, &mut i, "--cas-dir").map(|v| cas_dir = Some(PathBuf::from(v)))
            }
            "--key" => next_val(args, &mut i, "--key").map(|v| key = Some(v.to_string())),
            "--file" => next_val(args, &mut i, "--file").map(|v| file = Some(PathBuf::from(v))),
            "--out" => next_val(args, &mut i, "--out").map(|v| out = Some(PathBuf::from(v))),
            "--crate" => next_val(args, &mut i, "--crate").map(|v| meta.crate_name = v.to_string()),
            "--profile" => {
                next_val(args, &mut i, "--profile").map(|v| meta.profile = v.to_string())
            }
            "--target" => {
                next_val(args, &mut i, "--target").map(|v| meta.target_triple = v.to_string())
            }
            "--json" => {
                json = true;
                i += 1;
                Ok(())
            }
            f => return usage_err(&format!("unknown flag '{f}'")),
        };
        if let Err(c) = res {
            return c;
        }
    }
    let dir = match default_dir(cas_dir) {
        Ok(d) => d,
        Err(c) => return c,
    };
    let store = match CasStore::open(&dir) {
        Ok(s) => s,
        Err(e) => return fail(format!("cas open failed: {e}")),
    };
    match sub {
        Some("put") => {
            let (Some(k), Some(f)) = (key, file) else {
                return usage_err("cas put requires --key and --file");
            };
            match store.put(&k, &f, &meta) {
                Ok(r) if json => println!(
                    "{{\"key\":\"{}\",\"sha256\":\"{}\",\"size_bytes\":{},\"deduplicated\":{}}}",
                    json_escape(&r.key),
                    r.sha256,
                    r.size_bytes,
                    r.deduplicated
                ),
                Ok(r) => println!(
                    "stored {} ({} bytes, dedup={})",
                    r.sha256, r.size_bytes, r.deduplicated
                ),
                Err(e) => return fail(format!("cas put failed: {e}")),
            }
            ExitCode::SUCCESS
        }
        Some("get") => {
            let (Some(k), Some(o)) = (key, out) else {
                return usage_err("cas get requires --key and --out");
            };
            match store.get(&k, &o) {
                Ok(Some(r)) => {
                    if json {
                        println!(
                            "{{\"hit\":true,\"key\":\"{}\",\"sha256\":\"{}\",\"mode\":\"{}\",\"bytes_saved\":{}}}",
                            json_escape(&r.key),
                            r.sha256,
                            r.mode.as_str(),
                            r.bytes_saved
                        );
                    } else {
                        println!(
                            "hit {} -> {} ({}, saved={}B)",
                            r.key,
                            r.out_path.display(),
                            r.mode.as_str(),
                            r.bytes_saved
                        );
                    }
                    ExitCode::SUCCESS
                }
                Ok(None) => {
                    if json {
                        println!("{{\"hit\":false,\"key\":\"{}\"}}", json_escape(&k));
                    } else {
                        println!("miss {k}");
                    }
                    ExitCode::FAILURE
                }
                Err(e) => fail(format!("cas get failed: {e}")),
            }
        }
        _ => match store.stats() {
            Ok(st) if json => {
                println!("{}", st.to_json());
                ExitCode::SUCCESS
            }
            Ok(st) => {
                println!(
                    "objects={} entries={} unique={}B logical={}B ratio={:.2}x",
                    st.object_count,
                    st.entry_count,
                    st.unique_bytes,
                    st.logical_bytes,
                    st.dedup_ratio()
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("cas stat failed: {e}")),
        },
    }
}

fn cmd_reap(args: &[String]) -> ExitCode {
    let (mut cas_dir, mut sessions_dir) = (None, None);
    let (mut policy, mut json, mut i) = (ReapPolicy::default(), false, 0);
    while i < args.len() {
        let res = match args[i].as_str() {
            "--cas-dir" => {
                next_val(args, &mut i, "--cas-dir").map(|v| cas_dir = Some(PathBuf::from(v)))
            }
            "--sessions-dir" => next_val(args, &mut i, "--sessions-dir")
                .map(|v| sessions_dir = Some(PathBuf::from(v))),
            "--cas-ttl-secs" => {
                next_u64(args, &mut i, "--cas-ttl-secs").map(|v| policy.cas_ttl_secs = v)
            }
            "--session-ttl-secs" => {
                next_u64(args, &mut i, "--session-ttl-secs").map(|v| policy.session_ttl_secs = v)
            }
            "--grace-secs" => next_u64(args, &mut i, "--grace-secs").map(|v| policy.grace_secs = v),
            "--dry-run" => {
                policy.dry_run = true;
                i += 1;
                Ok(())
            }
            "--apply" => {
                policy.dry_run = false;
                i += 1;
                Ok(())
            }
            "--json" => {
                json = true;
                i += 1;
                Ok(())
            }
            f => return usage_err(&format!("unknown flag '{f}'")),
        };
        if let Err(c) = res {
            return c;
        }
    }
    let dir = match default_dir(cas_dir) {
        Ok(d) => d,
        Err(c) => return c,
    };
    match reap_cas_and_sessions(&dir, sessions_dir.as_deref(), &policy) {
        Ok(rep) if json => {
            println!("{}", rep.to_json());
            ExitCode::SUCCESS
        }
        Ok(rep) => {
            println!(
                "reap(dry_run={}): sessions={} entries={} objects={} reclaimed={}B skipped_active={} unverified_locks={} stale_locks={}",
                rep.dry_run, rep.sessions_removed, rep.entries_removed, rep.objects_removed, rep.bytes_reclaimed, rep.skipped_active, rep.skipped_unverified_locks, rep.reclaimed_stale_locks
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("reap failed: {e}")),
    }
}

fn cmd_flight(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("run") {
        return usage_err("expected 'flight run'");
    }
    let (mut state_dir, mut key, mut timeout_ms, mut cmd_args, mut i) =
        (None, None, 120_000u64, Vec::new(), 1);
    while i < args.len() {
        if args[i] == "--" {
            cmd_args = args[i + 1..].to_vec();
            break;
        }
        let res = match args[i].as_str() {
            "--state-dir" => {
                next_val(args, &mut i, "--state-dir").map(|v| state_dir = Some(PathBuf::from(v)))
            }
            "--key" => next_val(args, &mut i, "--key").map(|v| key = Some(v.to_string())),
            "--timeout-ms" => next_u64(args, &mut i, "--timeout-ms").map(|v| timeout_ms = v),
            f => return usage_err(&format!("unknown flag '{f}'")),
        };
        if let Err(c) = res {
            return c;
        }
    }
    let dir = match default_dir(state_dir) {
        Ok(d) => d,
        Err(c) => return c,
    };
    let Some(key_raw) = key else {
        return usage_err("flight run requires --key");
    };
    if cmd_args.is_empty() {
        return usage_err("flight run requires '-- <CMD> [ARGS...]'");
    }
    let pool = match TokenPool::open(&dir, &PoolBudgetConfig::from_env()) {
        Ok(p) => p,
        Err(e) => return fail(format!("token pool error: {e}")),
    };
    let coord = match SingleflightCoordinator::open(
        &dir,
        FlightConfig {
            wait_timeout_ms: timeout_ms,
            ..FlightConfig::default()
        },
    ) {
        Ok(c) => c,
        Err(e) => return fail(format!("singleflight error: {e}")),
    };
    let fkey = FlightKey::from_raw_key(&key_raw);
    match coord.execute(&fkey, || {
        let _permit =
            pool.acquire_blocking(Duration::from_millis(timeout_ms), Duration::from_millis(25))?;
        let status = Command::new(&cmd_args[0]).args(&cmd_args[1..]).status()?;
        if !status.success() {
            return Err(std::io::Error::other(format!(
                "command exited with {status}"
            )));
        }
        Ok(format!("ok:{}", fkey.digest))
    }) {
        Ok(FlightOutcome::ExecutedByLeader { key, .. }) => {
            println!("singleflight: executed_by_leader key={key}");
            ExitCode::SUCCESS
        }
        Ok(FlightOutcome::Coalesced { key, waited_ms, .. }) => {
            println!("singleflight: coalesced key={key} waited_ms={waited_ms}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("flight run failed: {e}")),
    }
}

fn cmd_pool(args: &[String]) -> ExitCode {
    if args.first().map(String::as_str) != Some("status") {
        return usage_err("expected 'pool status'");
    }
    let (mut state_dir, mut cfg, mut json, mut i) = (None, PoolBudgetConfig::from_env(), false, 1);
    while i < args.len() {
        let res = match args[i].as_str() {
            "--state-dir" => {
                next_val(args, &mut i, "--state-dir").map(|v| state_dir = Some(PathBuf::from(v)))
            }
            "--cpus" => next_u64(args, &mut i, "--cpus").map(|v| cfg.available_cpus = v as usize),
            "--mem-mib" => {
                next_u64(args, &mut i, "--mem-mib").map(|v| cfg.total_memory_mib = Some(v))
            }
            "--max-tokens" => next_u64(args, &mut i, "--max-tokens")
                .map(|v| cfg.max_tokens = Some(v.max(1) as usize)),
            "--json" => {
                json = true;
                i += 1;
                Ok(())
            }
            f => return usage_err(&format!("unknown flag '{f}'")),
        };
        if let Err(c) = res {
            return c;
        }
    }
    let dir = match default_dir(state_dir) {
        Ok(d) => d,
        Err(c) => return c,
    };
    match TokenPool::open(&dir, &cfg).and_then(|p| p.snapshot()) {
        Ok(snap) if json => {
            println!("{}", snap.to_json());
            ExitCode::SUCCESS
        }
        Ok(snap) => {
            println!(
                "pool: budget={} active={} expired={} free={}",
                snap.budget, snap.active_slots, snap.expired_slots, snap.free_slots
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("pool status failed: {e}")),
    }
}

fn extract_wrap_flight_key(rustc_args: &[String]) -> Result<FlightKey, String> {
    let pkg_ver = env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let rustc_ver = env::var("RUSTC_VERSION").unwrap_or_else(|_| "rustc".to_string());
    let profile = env::var("PROFILE").unwrap_or_else(|_| "agent-test".to_string());
    FlightKey::from_rustc_args_checked(rustc_args, &pkg_ver, &rustc_ver, &profile)
}

fn spawn_rustc_code(cmd_args: &[String]) -> std::io::Result<i32> {
    let status = Command::new(&cmd_args[0]).args(&cmd_args[1..]).status()?;
    Ok(status.code().unwrap_or(1))
}

fn exit_from_code(code: i32) -> ExitCode {
    u8::try_from(code)
        .map(ExitCode::from)
        .unwrap_or(ExitCode::FAILURE)
}

fn run_wrap_compile_once(
    pool: &TokenPool,
    cmd_args: &[String],
    tel: &mut WrapTelemetry,
) -> std::io::Result<i32> {
    let wait_start = std::time::Instant::now();
    let _permit = pool.acquire_blocking(Duration::from_secs(120), Duration::from_millis(25))?;
    tel.pool_wait_ms = wait_start.elapsed().as_millis() as u64;
    spawn_rustc_code(cmd_args)
}

fn cmd_wrap(args: &[String]) -> ExitCode {
    let (mut state_dir, mut cas_dir, mut mode) = (None, None, None);
    let (mut print_key, mut json, mut telemetry) = (false, false, false);
    let (mut cmd_args, mut i) = (Vec::new(), 0);
    while i < args.len() {
        if args[i] == "--" {
            cmd_args = args[i + 1..].to_vec();
            break;
        }
        match args[i].as_str() {
            "--state-dir" => match next_val(args, &mut i, "--state-dir") {
                Ok(v) => state_dir = Some(PathBuf::from(v)),
                Err(c) => return c,
            },
            "--cas-dir" => match next_val(args, &mut i, "--cas-dir") {
                Ok(v) => cas_dir = Some(PathBuf::from(v)),
                Err(c) => return c,
            },
            "--mode" => match next_val(args, &mut i, "--mode") {
                Ok(v) => match WrapMode::parse(v) {
                    Some(m) => mode = Some(m),
                    None => return usage_err("--mode expects 'off', 'shadow', or 'enforce'"),
                },
                Err(c) => return c,
            },
            "--print-key" => {
                print_key = true;
                i += 1;
            }
            "--telemetry" => {
                telemetry = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            f => return usage_err(&format!("unknown flag '{f}'")),
        }
    }
    if cmd_args.is_empty() {
        return usage_err("wrap requires '-- <RUSTC> [ARGS...]'");
    }
    if !telemetry && env::var("CARGO_WTCACHE_TELEMETRY").ok().as_deref() == Some("1") {
        telemetry = true;
    }
    let state_dir = state_dir.or_else(|| {
        env::var("CARGO_WTCACHE_STATE_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
    });
    let cas_dir = cas_dir.or_else(|| {
        env::var("CARGO_WTCACHE_CAS_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
    });
    let eff_mode = mode
        .or_else(|| {
            env::var("CARGO_WTCACHE_MODE")
                .ok()
                .and_then(|v| WrapMode::parse(&v))
        })
        .unwrap_or(WrapMode::Enforce);

    let out_dir_env = env::var("OUT_DIR").ok();
    let env_bypass = detect_wrap_bypass(&cmd_args[1..], out_dir_env.as_deref());
    let fkey_res = if env_bypass.is_none() || print_key {
        extract_wrap_flight_key(&cmd_args[1..])
    } else {
        Err(env_bypass.map(|r| r.as_str()).unwrap_or("").to_string())
    };
    if print_key {
        return match fkey_res {
            Ok(ref k) if json => {
                println!("{{\"flight_key\":\"{}\"}}", k.digest);
                ExitCode::SUCCESS
            }
            Ok(ref k) => {
                println!("flight_key={}", k.digest);
                ExitCode::SUCCESS
            }
            Err(reason) => usage_err(&format!("wrap --print-key failed: {reason}")),
        };
    }

    if eff_mode == WrapMode::Off || is_non_cacheable_rustc_query(&cmd_args[1..]) {
        return match spawn_rustc_code(&cmd_args) {
            Ok(code) => exit_from_code(code),
            Err(e) => fail(format!("failed to spawn '{}': {e}", cmd_args[0])),
        };
    }

    let dir = match default_dir(state_dir) {
        Ok(d) => d,
        Err(c) => return c,
    };
    let pool = match TokenPool::open(&dir, &PoolBudgetConfig::from_env()) {
        Ok(p) => p,
        Err(e) => return fail(format!("wrap pool error: {e}")),
    };
    let out_spec = parse_wrap_output_spec(&cmd_args[1..]);
    let bypass_reason = env_bypass.or_else(|| {
        if fkey_res.is_err() || (cas_dir.is_some() && out_spec.is_none()) {
            Some(WrapBypassReason::UnhashableInput)
        } else {
            None
        }
    });
    let mut tel = WrapTelemetry {
        mode: eff_mode.as_str(),
        status: bypass_reason
            .map(WrapBypassReason::as_str)
            .unwrap_or("compiled"),
        key: if bypass_reason.is_none() {
            fkey_res
                .as_ref()
                .map(|k| k.digest.clone())
                .unwrap_or_default()
        } else {
            String::new()
        },
        ..WrapTelemetry::default()
    };

    if eff_mode == WrapMode::Shadow {
        if bypass_reason.is_none() {
            if let (Some(ref cdir), Ok(ref k), Some(ref spec)) = (&cas_dir, &fkey_res, &out_spec) {
                if let Ok(cas) = CasStore::open(cdir) {
                    tel.cross_volume_fallback = !cas.is_same_volume(&spec.out_dir).unwrap_or(false);
                    tel.cas_hit = cas.bloom_hint(&manifest_key_for(&k.digest));
                }
            }
            tel.status = if tel.cas_hit {
                "shadow_would_hit"
            } else {
                "shadow_miss"
            };
        }
        let res = spawn_rustc_code(&cmd_args);
        if telemetry {
            tel.emit_stderr();
        }
        return match res {
            Ok(code) => exit_from_code(code),
            Err(e) => fail(format!("failed to spawn '{}': {e}", cmd_args[0])),
        };
    }

    // Enforce mode: fail closed (bypass CAS/Singleflight, keep TokenPool permit) when unsafe or unhashable.
    if let Some(reason) = bypass_reason {
        tel.status = reason.as_str();
        tel.key.clear();
        let code = match run_wrap_compile_once(&pool, &cmd_args, &mut tel) {
            Ok(c) => c,
            Err(e) => return fail(format!("wrap bypass failed for '{}': {e}", cmd_args[0])),
        };
        if telemetry {
            tel.emit_stderr();
        }
        return exit_from_code(code);
    }

    // Enforce mode: coordinate via Singleflight + CAS when CAS, key, and output spec are available.
    if let (Some(cdir), Ok(k), Some(spec)) = (cas_dir, fkey_res, out_spec) {
        let cas = match CasStore::open(&cdir) {
            Ok(s) => s,
            Err(e) => return fail(format!("wrap cas open error: {e}")),
        };
        let coord = match SingleflightCoordinator::open(&dir, FlightConfig::default()) {
            Ok(c) => c,
            Err(e) => return fail(format!("wrap singleflight error: {e}")),
        };
        let mut leader_exit_code = 0i32;
        let outcome = coord.execute(&k, || {
            if restore_wrap_outputs(&cas, &k.digest, &spec, &mut tel)? {
                tel.cas_hit = true;
                tel.status = "cas_hit";
                return Ok(format!("cas:{}", k.digest));
            }
            let before = if spec.explicit_file.is_none() {
                snapshot_dir_files(&spec.out_dir)
            } else {
                BTreeMap::new()
            };
            let code = run_wrap_compile_once(&pool, &cmd_args, &mut tel)?;
            if code != 0 {
                leader_exit_code = code;
                return Err(std::io::Error::other(format!("rustc_exit:{code}")));
            }
            let _ = store_wrap_outputs(&cas, &k.digest, &spec, &before)?;
            tel.status = "compiled_and_stored";
            Ok(format!("cas:{}", k.digest))
        });
        let final_code = match outcome {
            Ok(FlightOutcome::ExecutedByLeader { .. }) => 0,
            Ok(FlightOutcome::Coalesced { .. }) => {
                tel.flight_coalesced = true;
                match restore_wrap_outputs(&cas, &k.digest, &spec, &mut tel) {
                    Ok(true) => {
                        tel.cas_hit = true;
                        tel.status = "coalesced_cas_hit";
                        0
                    }
                    Ok(false) => {
                        let _ = coord.clear_done(&k);
                        match run_wrap_compile_once(&pool, &cmd_args, &mut tel) {
                            Ok(c) => {
                                tel.status = "coalesced_miss_recompiled";
                                c
                            }
                            Err(e) => return fail(format!("wrap fallback compile failed: {e}")),
                        }
                    }
                    Err(e) => return fail(format!("wrap cas restore error: {e}")),
                }
            }
            Err(_) if leader_exit_code != 0 => {
                tel.status = "rustc_failed";
                leader_exit_code
            }
            Err(e) => return fail(format!("wrap coordination error: {e}")),
        };
        if telemetry {
            tel.emit_stderr();
        }
        return exit_from_code(final_code);
    }

    let code = match run_wrap_compile_once(&pool, &cmd_args, &mut tel) {
        Ok(c) => c,
        Err(e) => return fail(format!("wrap failed for '{}': {e}", cmd_args[0])),
    };
    if telemetry {
        tel.emit_stderr();
    }
    exit_from_code(code)
}

fn cmd_leak_check(args: &[String]) -> ExitCode {
    let (mut root, mut extra, mut json, mut i) = (PathBuf::from("."), Vec::new(), false, 0);
    while i < args.len() {
        match args[i].as_str() {
            "--root" => match next_val(args, &mut i, "--root") {
                Ok(v) => root = PathBuf::from(v),
                Err(c) => return c,
            },
            "--forbid" => match next_val(args, &mut i, "--forbid") {
                Ok(v) => extra.push(v.to_string()),
                Err(c) => return c,
            },
            "--json" => {
                json = true;
                i += 1;
            }
            f => return usage_err(&format!("unknown flag '{f}'")),
        }
    }
    match audit_clean_room(&root, &extra) {
        Ok(report) => {
            if json {
                println!("{}", report.to_json());
            } else if report.is_clean() {
                println!("leak-check: clean (scanned {} files)", report.scanned_files);
            } else {
                for f in &report.findings {
                    println!("{}:{} [{}] {}", f.path.display(), f.line, f.rule, f.excerpt);
                }
            }
            if report.is_clean() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(e) => fail(format!("leak-check failed on '{}': {e}", root.display())),
    }
}
