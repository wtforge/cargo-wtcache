//! Production wiring contract tests for `cargo-wtcache`:
//! 1. `TokenPool::from_env_with` + CLI `pool status` honoring memory & max-token env vars
//! 2. `CasStore::is_same_volume` detecting same-volume hard-link eligibility
//! 3. `ttl_reaper` PID + start-time verification (active spare, dead/reused reclaim, fail-closed, `.keep`)
//! 4. `FlightKey::from_rustc_args` canonical `--remap-path-prefix` equivalence across worktrees
//! 5. `cargo-wtcache wrap` Singleflight + CAS get/put across worktrees & concurrent pool budget = 1
//! 6. `cargo-wtcache reap` defaulting to dry-run and requiring explicit `--apply`

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use cargo_wtcache::hardlink_cas::{
    sha256_bytes, CasBackend, CasPutMeta, CasStore, MaterializeMode,
};
use cargo_wtcache::singleflight::FlightKey;
use cargo_wtcache::token_pool::{compute_dynamic_budget, PoolBudgetConfig};
use cargo_wtcache::ttl_reaper::{
    reap_cas_and_sessions_with_inspector, write_session_lock, ProcessInspector, ProcessState,
    ReapPolicy,
};

fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("cwc-pwc-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin_path() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_cargo-wtcache"))
}

struct FakeInspector {
    states: BTreeMap<u32, ProcessState>,
}

impl ProcessInspector for FakeInspector {
    fn inspect(&self, pid: u32) -> ProcessState {
        self.states
            .get(&pid)
            .cloned()
            .unwrap_or(ProcessState::Unknown)
    }
}

fn clear_readonly_tree(path: &Path) {
    if path.is_file() {
        if let Ok(m) = fs::metadata(path) {
            let mut perms = m.permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(perms.mode() | 0o200);
            }
            #[cfg(not(unix))]
            {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
            }
            let _ = fs::set_permissions(path, perms);
        }
    } else if let Ok(entries) = fs::read_dir(path) {
        for e in entries.flatten() {
            clear_readonly_tree(&e.path());
        }
    }
}

#[test]
fn token_pool_reads_memory_and_max_token_env_vars() {
    let env_map = BTreeMap::from([
        ("CARGO_WTCACHE_MEM_MIB", "4096"),
        ("CARGO_WTCACHE_PER_RUSTC_MEM_MIB", "1024"),
        ("CARGO_WTCACHE_MAX_TOKENS", "3"),
        ("CARGO_WTCACHE_MIN_TOKENS", "1"),
        ("CARGO_WTCACHE_POOL_LEASE_SECS", "90"),
    ]);
    let cfg = PoolBudgetConfig::from_env_with(|k| env_map.get(k).map(|s| (*s).to_string()));
    assert_eq!(cfg.total_memory_mib, Some(4096));
    assert_eq!(cfg.per_rustc_mem_mib, 1024);
    assert_eq!(cfg.max_tokens, Some(3));
    assert_eq!(cfg.lease_secs, 90);
    assert_eq!(compute_dynamic_budget(&cfg), 3);

    let bad_map = BTreeMap::from([
        ("CARGO_WTCACHE_MEM_MIB", "invalid"),
        ("CARGO_WTCACHE_MAX_TOKENS", "0"),
    ]);
    let fallback = PoolBudgetConfig::from_env_with(|k| bad_map.get(k).map(|s| (*s).to_string()));
    assert_eq!(fallback.total_memory_mib, None);
    assert_eq!(fallback.max_tokens, None);

    let base = temp_root("pool-env");
    let out = Command::new(bin_path())
        .args([
            "pool",
            "status",
            "--state-dir",
            base.to_str().unwrap(),
            "--cpus",
            "16",
            "--json",
        ])
        .env("CARGO_WTCACHE_MEM_MIB", "2048")
        .env("CARGO_WTCACHE_PER_RUSTC_MEM_MIB", "1024")
        .env("CARGO_WTCACHE_MAX_TOKENS", "5")
        .output()
        .unwrap();
    assert!(out.status.success(), "{:?}", out);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"budget\":2"),
        "unexpected stdout: {stdout}"
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn cas_store_detects_same_volume_for_hardlinks() {
    let base = temp_root("same-vol");
    let cas = CasStore::open(&base.join("cas")).unwrap();
    let out_dir = base.join("session/deps");
    assert!(cas.is_same_volume(&out_dir).unwrap());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn reaper_enforces_pid_start_time_reuse_guard_and_fail_closed_markers() {
    let base = temp_root("reaper-pid");
    let cas = base.join("cas");
    let sessions = base.join("sessions");
    fs::create_dir_all(&cas).unwrap();
    fs::create_dir_all(sessions.join("alive_match")).unwrap();
    fs::create_dir_all(sessions.join("pid_reused")).unwrap();
    fs::create_dir_all(sessions.join("dead_owner")).unwrap();
    fs::create_dir_all(sessions.join("missing_start")).unwrap();
    fs::create_dir_all(sessions.join("corrupt_lock")).unwrap();
    fs::create_dir_all(sessions.join("kept_dir")).unwrap();

    fs::write(
        sessions.join("alive_match/.wtcache.lock"),
        "pid=101\nstart_time=t1\n",
    )
    .unwrap();
    fs::write(
        sessions.join("pid_reused/.wtcache.lock"),
        "pid=102\nstart_time=old_t\n",
    )
    .unwrap();
    fs::write(
        sessions.join("dead_owner/.wtcache.lock"),
        "pid=103\nstart_time=t3\n",
    )
    .unwrap();
    fs::write(sessions.join("missing_start/.wtcache.lock"), "pid=104\n").unwrap();
    fs::write(sessions.join("corrupt_lock/.wtcache.lock"), "not-a-lock").unwrap();
    fs::write(sessions.join("kept_dir/.keep"), "hold").unwrap();

    let inspector = FakeInspector {
        states: BTreeMap::from([
            (
                101,
                ProcessState::Alive {
                    start_time: Some("t1".into()),
                },
            ),
            (
                102,
                ProcessState::Alive {
                    start_time: Some("new_t".into()),
                },
            ),
            (103, ProcessState::Dead),
            (104, ProcessState::Dead),
        ]),
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 10_000;
    let rep = reap_cas_and_sessions_with_inspector(
        &cas,
        Some(&sessions),
        &ReapPolicy {
            session_ttl_secs: 60,
            cas_ttl_secs: 60,
            grace_secs: 60,
            dry_run: false,
            now_unix: now,
        },
        &inspector,
    )
    .unwrap();
    assert_eq!(rep.sessions_removed, 2, "{rep:?}");
    assert_eq!(rep.reclaimed_stale_locks, 2, "{rep:?}");
    assert_eq!(rep.skipped_unverified_locks, 2, "{rep:?}");
    assert!(sessions.join("alive_match").is_dir());
    assert!(sessions.join("missing_start").is_dir());
    assert!(sessions.join("corrupt_lock").is_dir());
    assert!(sessions.join("kept_dir").is_dir());
    assert!(!sessions.join("pid_reused").exists());
    assert!(!sessions.join("dead_owner").exists());

    // Real system inspector must protect a session locked by the current live process.
    let self_sessions = base.join("self_sessions");
    fs::create_dir_all(self_sessions.join("live_self")).unwrap();
    write_session_lock(&self_sessions.join("live_self")).unwrap();
    let self_rep = cargo_wtcache::ttl_reaper::reap_cas_and_sessions(
        &cas,
        Some(&self_sessions),
        &ReapPolicy {
            session_ttl_secs: 0,
            cas_ttl_secs: 60,
            grace_secs: 60,
            dry_run: false,
            now_unix: now,
        },
    )
    .unwrap();
    assert_eq!(self_rep.sessions_removed, 0, "{self_rep:?}");
    assert!(self_sessions.join("live_self").is_dir());

    // CLI default reap is dry-run unless --apply is passed.
    fs::create_dir_all(sessions.join("cli_stale")).unwrap();
    fs::write(sessions.join("cli_stale/a.bin"), vec![1u8; 64]).unwrap();
    let dry_out = Command::new(bin_path())
        .args([
            "reap",
            "--cas-dir",
            cas.to_str().unwrap(),
            "--sessions-dir",
            sessions.to_str().unwrap(),
            "--session-ttl-secs",
            "0",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(dry_out.status.success(), "{:?}", dry_out);
    assert!(String::from_utf8_lossy(&dry_out.stdout).contains("\"dry_run\":true"));
    assert!(sessions.join("cli_stale").is_dir());

    let apply_out = Command::new(bin_path())
        .args([
            "reap",
            "--cas-dir",
            cas.to_str().unwrap(),
            "--sessions-dir",
            sessions.to_str().unwrap(),
            "--session-ttl-secs",
            "0",
            "--apply",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(apply_out.status.success(), "{:?}", apply_out);
    assert!(String::from_utf8_lossy(&apply_out.stdout).contains("\"dry_run\":false"));
    assert!(!sessions.join("cli_stale").exists());
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn flight_key_normalizes_remap_path_prefix_across_worktrees() {
    let base = temp_root("fk-remap");
    let src_a = base.join("session-a/src/lib.rs");
    let src_b = base.join("session-b/src/lib.rs");
    fs::create_dir_all(src_a.parent().unwrap()).unwrap();
    fs::create_dir_all(src_b.parent().unwrap()).unwrap();
    fs::write(&src_a, "pub fn demo() -> u32 { 42 }\n").unwrap();
    fs::write(&src_b, "pub fn demo() -> u32 { 42 }\n").unwrap();

    let remap_a = format!("{}=/src", base.join("session-a").display());
    let remap_b = format!(
        "--remap-path-prefix={}=/src",
        base.join("session-b").display()
    );
    let args_a: Vec<String> = [
        "--crate-name",
        "demo",
        "--crate-type",
        "lib",
        "--edition",
        "2021",
        "--cfg",
        "feature=\"serde\"",
        "--remap-path-prefix",
        &remap_a,
        "--out-dir",
        "/tmp/out-a",
        "-C",
        "opt-level=0",
        src_a.to_str().unwrap(),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let args_b: Vec<String> = [
        "--crate-name",
        "demo",
        "--crate-type",
        "lib",
        "--edition",
        "2021",
        "--cfg",
        "feature=\"serde\"",
        &remap_b,
        "--out-dir",
        "/tmp/out-b",
        "-C",
        "opt-level=0",
        src_b.to_str().unwrap(),
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    let ka = FlightKey::from_rustc_args(&args_a, "0.2.0", "1.90.0", "agent-test").unwrap();
    let kb = FlightKey::from_rustc_args(&args_b, "0.2.0", "1.90.0", "agent-test").unwrap();
    assert_eq!(ka, kb);

    let mut args_c = args_b.clone();
    args_c.push("-C".to_string());
    args_c.push("opt-level=2".to_string());
    let kc = FlightKey::from_rustc_args(&args_c, "0.2.0", "1.90.0", "agent-test").unwrap();
    assert_ne!(ka, kc);

    // Changing entry source bytes must produce a different key even under the same logical path.
    fs::write(&src_b, "pub fn demo() -> u32 { 43 }\n").unwrap();
    let kd = FlightKey::from_rustc_args(&args_b, "0.2.0", "1.90.0", "agent-test").unwrap();
    assert_ne!(ka, kd);

    let _ = fs::remove_dir_all(&base);
}

fn compile_mock_rustc(dir: &Path) -> PathBuf {
    let src = dir.join("mock_rustc.rs");
    let exe = dir.join(if cfg!(windows) {
        "mock_rustc.exe"
    } else {
        "mock_rustc"
    });
    let code = r#"
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut out_dir = None;
    let mut crate_name = "demo".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out-dir" => { out_dir = args.get(i + 1).cloned(); i += 2; continue; }
            "--crate-name" => { if let Some(v) = args.get(i + 1) { crate_name = v.clone(); } i += 2; continue; }
            _ => {}
        }
        i += 1;
    }
    if let Ok(counter) = env::var("MOCK_RUSTC_COUNT_FILE") {
        let mut f = OpenOptions::new().create(true).append(true).open(counter).unwrap();
        let _ = writeln!(f, "1");
    }
    thread::sleep(Duration::from_millis(120));
    if let Some(dir) = out_dir {
        let p = PathBuf::from(dir);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join(format!("lib{crate_name}.rlib")), b"mock-rlib-bytes-v1").unwrap();
    }
}
"#;
    fs::write(&src, code).unwrap();
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let status = Command::new(rustc)
        .args(["-O", src.to_str().unwrap(), "-o", exe.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success(), "failed to compile mock_rustc");
    exe
}

#[test]
fn wrap_coalesces_concurrent_worktrees_via_singleflight_and_hardlink_cas() {
    let base = temp_root("wrap-e2e");
    let state = base.join("state");
    let cas = base.join("cas");
    let count_file = base.join("count.txt");
    let mock_rustc = compile_mock_rustc(&base);

    let mut handles = Vec::new();
    for idx in 0..4 {
        let bin = bin_path().to_path_buf();
        let mock = mock_rustc.clone();
        let st = state.clone();
        let cs = cas.clone();
        let cf = count_file.clone();
        let wt = base.join(format!("wt-{idx}"));
        let out_dir = wt.join("deps");
        let src = wt.join("src/lib.rs");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(&src, "pub fn shared() {}\n").unwrap();
        handles.push(thread::spawn(move || {
            let remap = format!("{}={}", wt.display(), "/canonical");
            let out = Command::new(&bin)
                .args([
                    "wrap",
                    "--state-dir",
                    st.to_str().unwrap(),
                    "--cas-dir",
                    cs.to_str().unwrap(),
                    "--mode",
                    "enforce",
                    "--telemetry",
                    "--",
                    mock.to_str().unwrap(),
                    "--crate-name",
                    "shared_demo",
                    "--crate-type",
                    "lib",
                    "--remap-path-prefix",
                    &remap,
                    "--out-dir",
                    out_dir.to_str().unwrap(),
                    src.to_str().unwrap(),
                ])
                .env_remove("OUT_DIR")
                .env("MOCK_RUSTC_COUNT_FILE", &cf)
                .env("CARGO_WTCACHE_MAX_TOKENS", "1")
                .env("RUSTC_VERSION", "1.90.0")
                .env("PROFILE", "agent-test")
                .output()
                .unwrap();
            (out, out_dir.join("libshared_demo.rlib"))
        }));
    }

    let mut saw_coalesced = 0usize;
    let mut saw_hardlink = 0usize;
    for (out, artifact) in handles.into_iter().map(|h| h.join().unwrap()) {
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "wrap must not pollute rustc stdout");
        let stderr = String::from_utf8_lossy(&out.stderr);
        if stderr.contains("\"flight_coalesced\":true") {
            saw_coalesced += 1;
            assert!(
                stderr.contains("\"cas_hit\":true"),
                "expected cas_hit for coalesced follower, stderr={stderr}"
            );
            assert!(
                fs::metadata(&artifact).unwrap().permissions().readonly(),
                "expected readonly materialized artifact for coalesced follower, stderr={stderr}"
            );
            if stderr.contains("\"hardlinks\":1") {
                saw_hardlink += 1;
            }
        }
        assert_eq!(fs::read(&artifact).unwrap(), b"mock-rlib-bytes-v1");
    }
    let count = fs::read_to_string(&count_file).unwrap().lines().count();
    assert_eq!(
        count, 1,
        "expected singleflight to run mock_rustc exactly once"
    );
    assert_eq!(saw_coalesced, 3, "expected 3 coalesced followers");
    assert_eq!(
        saw_hardlink, 3,
        "expected all followers materialized via hardlink"
    );

    // Shadow mode compiles directly without polluting stdout and emits telemetry to stderr.
    let shadow_out = base.join("wt-shadow/deps");
    let shadow_src = base.join("wt-shadow/src/lib.rs");
    fs::create_dir_all(&shadow_out).unwrap();
    fs::create_dir_all(shadow_src.parent().unwrap()).unwrap();
    fs::write(&shadow_src, "pub fn shared() {}\n").unwrap();
    let shadow = Command::new(bin_path())
        .args([
            "wrap",
            "--state-dir",
            state.to_str().unwrap(),
            "--cas-dir",
            cas.to_str().unwrap(),
            "--mode",
            "shadow",
            "--telemetry",
            "--",
            mock_rustc.to_str().unwrap(),
            "--crate-name",
            "shared_demo",
            "--crate-type",
            "lib",
            "--remap-path-prefix",
            &format!("{}=/canonical", base.join("wt-shadow").display()),
            "--out-dir",
            shadow_out.to_str().unwrap(),
            shadow_src.to_str().unwrap(),
        ])
        .env_remove("OUT_DIR")
        .env("MOCK_RUSTC_COUNT_FILE", &count_file)
        .env("RUSTC_VERSION", "1.90.0")
        .env("PROFILE", "agent-test")
        .output()
        .unwrap();
    assert!(shadow.status.success());
    assert!(shadow.stdout.is_empty());
    let shadow_err = String::from_utf8_lossy(&shadow.stderr);
    assert!(
        shadow_err.contains("shadow_would_hit"),
        "stderr={shadow_err}"
    );
    assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);

    clear_readonly_tree(&base);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn sha256_matches_nist_vectors() {
    assert_eq!(
        sha256_bytes(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_bytes(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn cas_dedups_and_hardlinks_readonly_across_sessions() {
    let base = temp_root("cas-dedup");
    let store = CasStore::open(&base.join("cas")).unwrap();
    let src = base.join("sample.rlib");
    let payload = vec![7u8; 4096];
    fs::write(&src, &payload).unwrap();

    let meta = CasPutMeta {
        crate_name: "demo".to_string(),
        profile: "agent-test".to_string(),
        target_triple: "x86_64-unknown-linux-gnu".to_string(),
    };
    let p1 = store.put_file("k1", &src, &meta).unwrap();
    let p2 = store.put_file("k2", &src, &meta).unwrap();
    assert!(!p1.deduplicated);
    assert!(p2.deduplicated);
    assert_eq!(p1.sha256, p2.sha256);

    let out_a = base.join("session-a").join("sample.rlib");
    let out_b = base.join("session-b").join("sample.rlib");
    let m1 = store.materialize("k1", &out_a).unwrap().unwrap();
    let m2 = store.materialize("k2", &out_b).unwrap().unwrap();
    assert_eq!(m1.mode, MaterializeMode::HardLink);
    assert_eq!(m2.mode, MaterializeMode::HardLink);
    assert!(fs::metadata(&out_a).unwrap().permissions().readonly());
    assert_eq!(fs::read(&out_b).unwrap(), payload);
    assert_eq!(
        store.read_bytes("k1").unwrap().as_deref(),
        Some(payload.as_slice())
    );
    assert_eq!(store.read_bytes("missing").unwrap(), None);

    let st = store.stats().unwrap();
    assert_eq!(st.object_count, 1);
    assert_eq!(st.entry_count, 2);
    assert!(st.dedup_ratio() >= 1.99);

    let batch = store
        .has_batch(&["k1".to_string(), "missing".to_string()])
        .unwrap();
    assert_eq!(batch, vec![true, false]);
    assert!(store.bloom_hint("k1"));
    assert!(!store.bloom_hint("missing"));
    assert_eq!(
        store.etag_sync("k1", None).unwrap(),
        Some(p1.sha256.clone())
    );
    assert_eq!(store.etag_sync("k1", Some(&p1.sha256)).unwrap(), None);

    clear_readonly_tree(&base);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn cas_metadata_survives_concurrent_put_and_materialize_readers() {
    let base = temp_root("cas-meta-race");
    let store = CasStore::open(&base.join("cas")).unwrap();
    let src = base.join("artifact.rlib");
    let payload = b"atomic-cas-meta-payload-v1".to_vec();
    fs::write(&src, &payload).unwrap();
    let meta = CasPutMeta {
        crate_name: "race_demo".to_string(),
        profile: "agent-test".to_string(),
        target_triple: "host".to_string(),
    };
    store.put_file("shared-key", &src, &meta).unwrap();

    let mut handles = Vec::new();
    for tid in 0..6 {
        let s = store.clone();
        let src_c = src.clone();
        let meta_c = meta.clone();
        let out_dir = base.join(format!("reader-{tid}"));
        let expected = payload.clone();
        handles.push(thread::spawn(move || {
            for round in 0..24 {
                if tid % 2 == 0 {
                    s.put_file("shared-key", &src_c, &meta_c).unwrap();
                }
                assert!(s.get_metadata("shared-key").unwrap().is_some());
                assert_eq!(
                    s.read_bytes("shared-key").unwrap().as_deref(),
                    Some(expected.as_slice())
                );
                let out = out_dir.join(format!("r-{round}.rlib"));
                let mat = s.materialize("shared-key", &out).unwrap().expect("cas hit");
                assert_eq!(mat.mode, MaterializeMode::HardLink);
                assert!(fs::metadata(&out).unwrap().permissions().readonly());
                assert_eq!(fs::read(&out).unwrap(), expected);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    clear_readonly_tree(&base);
    let _ = fs::remove_dir_all(&base);
}
