//! End-to-end isolation hardening tests for `cargo-wtcache` v0.2.0:
//! - Scenario A: `--extern` / `proc-macro` artifact byte changes yield distinct `FlightKey`
//!   values and never poison across worktrees; unhashable inputs fail closed (`bypass_unhashable_input`).
//! - Scenario B: `build_script_*` and non-empty `OUT_DIR` invocations bypass CAS safely
//!   (`bypass_build_script` / `bypass_out_dir`) while staying serialized by `TokenPool`.
//! - Scenario C: identical sources and `--extern` bytes across distinct worktree paths still
//!   hit CAS and deduplicate disk via same-volume hard links (`1x` unique CAS storage).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use cargo_wtcache::hardlink_cas::CasStore;
use cargo_wtcache::singleflight::FlightKey;

fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("cwc-iso-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin_path() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_cargo-wtcache"))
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

fn compile_mock_rustc_isolation(dir: &Path) -> PathBuf {
    let src = dir.join("mock_rustc_isolation.rs");
    let exe = dir.join(if cfg!(windows) {
        "mock_rustc_isolation.exe"
    } else {
        "mock_rustc_isolation"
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
    let mut externs: Vec<(String, String)> = Vec::new();
    let mut sources: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--out-dir" => { out_dir = args.get(i + 1).cloned(); i += 2; continue; }
            "--crate-name" => { if let Some(v) = args.get(i + 1) { crate_name = v.clone(); } i += 2; continue; }
            "--extern" => {
                if let Some(spec) = args.get(i + 1) {
                    if let Some((n, p)) = spec.split_once('=') { externs.push((n.to_string(), p.to_string())); }
                }
                i += 2;
                continue;
            }
            s if s.starts_with("--crate-name=") => { crate_name = s["--crate-name=".len()..].to_string(); }
            s if s.starts_with("--out-dir=") => { out_dir = Some(s["--out-dir=".len()..].to_string()); }
            s if s.starts_with("--extern=") => {
                let spec = &s["--extern=".len()..];
                if let Some((n, p)) = spec.split_once('=') { externs.push((n.to_string(), p.to_string())); }
            }
            s if s.ends_with(".rs") && !s.starts_with('-') => { sources.push(s.to_string()); }
            _ => {}
        }
        i += 1;
    }
    if let Ok(counter) = env::var("MOCK_RUSTC_COUNT_FILE") {
        let mut f = OpenOptions::new().create(true).append(true).open(counter).unwrap();
        let _ = writeln!(f, "1");
    }
    if let Ok(ms_raw) = env::var("MOCK_RUSTC_SLEEP_MS") {
        if let Ok(ms) = ms_raw.parse::<u64>() {
            thread::sleep(Duration::from_millis(ms));
        }
    }
    externs.sort();
    sources.sort();
    let mut payload = format!("crate={crate_name}\nOUT_DIR={}\n", env::var("OUT_DIR").unwrap_or_default());
    for (n, p) in externs {
        let data = fs::read(&p).unwrap_or_default();
        payload.push_str(&format!("extern:{n}={}\n", String::from_utf8_lossy(&data)));
    }
    for s in sources {
        let data = fs::read(&s).unwrap_or_default();
        payload.push_str(&format!("src={}\n", String::from_utf8_lossy(&data)));
    }
    if let Some(dir) = out_dir {
        let p = PathBuf::from(dir);
        fs::create_dir_all(&p).unwrap();
        fs::write(p.join(format!("lib{crate_name}.rlib")), payload.as_bytes()).unwrap();
    }
}
"#;
    fs::write(&src, code).unwrap();
    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let status = Command::new(rustc)
        .args(["-O", src.to_str().unwrap(), "-o", exe.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(status.success(), "failed to compile mock_rustc_isolation");
    exe
}

struct WorktreeFixture {
    root: PathBuf,
    out_dir: PathBuf,
    src_file: PathBuf,
    macro_file: PathBuf,
    dep_file: PathBuf,
}

fn create_worktree_fixture(
    base: &Path,
    name: &str,
    src_content: &str,
    macro_bytes: &[u8],
    dep_bytes: &[u8],
) -> WorktreeFixture {
    let root = base.join(name);
    let out_dir = root.join("deps");
    let src_file = root.join("src/lib.rs");
    let macro_file = root.join("ext/libmy_macro.dll");
    let dep_file = root.join("ext/libdep.rlib");
    fs::create_dir_all(&out_dir).unwrap();
    fs::create_dir_all(src_file.parent().unwrap()).unwrap();
    fs::create_dir_all(macro_file.parent().unwrap()).unwrap();
    fs::write(&src_file, src_content).unwrap();
    fs::write(&macro_file, macro_bytes).unwrap();
    fs::write(&dep_file, dep_bytes).unwrap();
    WorktreeFixture {
        root,
        out_dir,
        src_file,
        macro_file,
        dep_file,
    }
}

fn build_rustc_args(wt: &WorktreeFixture, crate_name: &str) -> Vec<String> {
    vec![
        "--crate-name".into(),
        crate_name.into(),
        "--crate-type".into(),
        "lib".into(),
        "--edition".into(),
        "2021".into(),
        "--remap-path-prefix".into(),
        format!("{}=/canonical", wt.root.display()),
        "--extern".into(),
        format!("my_macro={}", wt.macro_file.display()),
        format!("--extern=dep_lib={}", wt.dep_file.display()),
        "--out-dir".into(),
        wt.out_dir.to_string_lossy().into_owned(),
        wt.src_file.to_string_lossy().into_owned(),
    ]
}

fn parse_pool_wait_ms(stderr: &str) -> Option<u64> {
    let marker = "\"pool_wait_ms\":";
    let start = stderr.find(marker)? + marker.len();
    let tail = &stderr[start..];
    let digits: String = tail.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u64>().ok()
}

#[test]
fn scenario_a_extern_and_proc_macro_change_prevents_cache_poisoning() {
    let base = temp_root("scenario-a");
    let state = base.join("state");
    let cas = base.join("cas");
    let count_file = base.join("count.txt");
    let mock = compile_mock_rustc_isolation(&base);

    let wt_a = create_worktree_fixture(&base, "wt-a", "my_macro!();\n", b"macro-v1", b"dep-same");
    let wt_b = create_worktree_fixture(&base, "wt-b", "my_macro!();\n", b"macro-v2", b"dep-same");

    let args_a = build_rustc_args(&wt_a, "consumer_crate");
    let args_b = build_rustc_args(&wt_b, "consumer_crate");
    let key_a = FlightKey::from_rustc_args(&args_a, "0.2.0", "1.90.0", "agent-test").unwrap();
    let key_b = FlightKey::from_rustc_args(&args_b, "0.2.0", "1.90.0", "agent-test").unwrap();
    assert_ne!(key_a, key_b, "extern proc-macro bytes must alter FlightKey");

    let pk_a = Command::new(bin_path())
        .args(["wrap", "--print-key", "--", mock.to_str().unwrap()])
        .args(&args_a)
        .env("CARGO_PKG_VERSION", "0.2.0")
        .env("RUSTC_VERSION", "1.90.0")
        .env("PROFILE", "agent-test")
        .output()
        .unwrap();
    assert!(pk_a.status.success());
    assert!(String::from_utf8_lossy(&pk_a.stdout).contains(&key_a.digest));

    for (wt, args, expected_status, expected_macro) in [
        (&wt_a, &args_a, "compiled_and_stored", "macro-v1"),
        (&wt_b, &args_b, "compiled_and_stored", "macro-v2"),
    ] {
        let out = Command::new(bin_path())
            .args([
                "wrap",
                "--state-dir",
                state.to_str().unwrap(),
                "--cas-dir",
                cas.to_str().unwrap(),
                "--mode",
                "enforce",
                "--telemetry",
                "--",
                mock.to_str().unwrap(),
            ])
            .args(args)
            .env_remove("OUT_DIR")
            .env("MOCK_RUSTC_COUNT_FILE", &count_file)
            .env("CARGO_PKG_VERSION", "0.2.0")
            .env("RUSTC_VERSION", "1.90.0")
            .env("PROFILE", "agent-test")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(&format!("\"status\":\"{expected_status}\"")),
            "stderr={stderr}"
        );
        assert!(stderr.contains("\"cas_hit\":false"), "stderr={stderr}");
        let rlib = fs::read_to_string(wt.out_dir.join("libconsumer_crate.rlib")).unwrap();
        assert!(
            rlib.contains(&format!("extern:my_macro={expected_macro}")),
            "rlib={rlib}"
        );
    }
    assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);

    // Fail-Closed bypass for unhashable inputs: missing --extern file, bare --extern, missing .rs.
    let missing_extern = vec![
        "--crate-name".into(),
        "unhash_ext".into(),
        "--extern".into(),
        format!("ghost={}", base.join("does-not-exist.dll").display()),
        "--out-dir".into(),
        wt_a.out_dir.to_string_lossy().into_owned(),
        wt_a.src_file.to_string_lossy().into_owned(),
    ];
    let bare_extern = vec![
        "--crate-name".into(),
        "unhash_bare".into(),
        "--extern".into(),
        "unpathed_crate".into(),
        "--out-dir".into(),
        wt_a.out_dir.to_string_lossy().into_owned(),
        wt_a.src_file.to_string_lossy().into_owned(),
    ];
    let missing_src = vec![
        "--crate-name".into(),
        "unhash_src".into(),
        "--out-dir".into(),
        wt_a.out_dir.to_string_lossy().into_owned(),
        base.join("missing.rs").to_string_lossy().into_owned(),
    ];

    let stats_before = CasStore::open(&cas).unwrap().stats().unwrap();
    for bad_args in [missing_extern, bare_extern, missing_src] {
        assert!(FlightKey::from_rustc_args(&bad_args, "0.2.0", "1.90.0", "agent-test").is_none());
        let out = Command::new(bin_path())
            .args([
                "wrap",
                "--state-dir",
                state.to_str().unwrap(),
                "--cas-dir",
                cas.to_str().unwrap(),
                "--mode",
                "enforce",
                "--telemetry",
                "--",
                mock.to_str().unwrap(),
            ])
            .args(&bad_args)
            .env_remove("OUT_DIR")
            .env("MOCK_RUSTC_COUNT_FILE", &count_file)
            .output()
            .unwrap();
        assert!(out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"status\":\"bypass_unhashable_input\""),
            "stderr={stderr}"
        );
    }
    let stats_after = CasStore::open(&cas).unwrap().stats().unwrap();
    assert_eq!(
        stats_after.entry_count, stats_before.entry_count,
        "unhashable bypass must never insert into CAS"
    );

    clear_readonly_tree(&base);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn scenario_b_build_script_and_out_dir_fail_closed_bypass_without_contamination() {
    let base = temp_root("scenario-b");
    let state = base.join("state");
    let cas = base.join("cas");
    let count_file = base.join("count.txt");
    let mock = compile_mock_rustc_isolation(&base);

    // B1: concurrent build_script_build runs must bypass CAS while staying serialized by TokenPool.
    let mut b1_handles = Vec::new();
    for idx in 0..2 {
        let wt = create_worktree_fixture(&base, &format!("bs-{idx}"), "fn main() {}\n", b"m", b"d");
        let bin = bin_path().to_path_buf();
        let mock_c = mock.clone();
        let st = state.clone();
        let cs = cas.clone();
        let cf = count_file.clone();
        b1_handles.push(thread::spawn(move || {
            Command::new(&bin)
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
                    mock_c.to_str().unwrap(),
                    "--crate-name",
                    "build_script_build",
                    "--out-dir",
                    wt.out_dir.to_str().unwrap(),
                    wt.src_file.to_str().unwrap(),
                ])
                .env_remove("OUT_DIR")
                .env("CARGO_WTCACHE_MAX_TOKENS", "1")
                .env("MOCK_RUSTC_COUNT_FILE", &cf)
                .env("MOCK_RUSTC_SLEEP_MS", "150")
                .output()
                .unwrap()
        }));
    }
    let mut max_wait_ms = 0u64;
    for h in b1_handles {
        let out = h.join().unwrap();
        assert!(out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"status\":\"bypass_build_script\""),
            "stderr={stderr}"
        );
        assert!(stderr.contains("\"cas_hit\":false"), "stderr={stderr}");
        assert!(
            stderr.contains("\"flight_coalesced\":false"),
            "stderr={stderr}"
        );
        max_wait_ms = max_wait_ms.max(parse_pool_wait_ms(&stderr).unwrap_or(0));
    }
    assert!(
        max_wait_ms > 0,
        "expected TokenPool (max=1) to serialize concurrent build_script_build runs"
    );
    assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 2);

    // Also verify --crate-name=build_script_codegen form triggers bypass_build_script.
    let wt_eq = create_worktree_fixture(&base, "bs-eq", "fn main() {}\n", b"m", b"d");
    let eq_out = Command::new(bin_path())
        .args([
            "wrap",
            "--state-dir",
            state.to_str().unwrap(),
            "--cas-dir",
            cas.to_str().unwrap(),
            "--mode",
            "enforce",
            "--telemetry",
            "--",
            mock.to_str().unwrap(),
            "--crate-name=build_script_codegen",
            "--out-dir",
            wt_eq.out_dir.to_str().unwrap(),
            wt_eq.src_file.to_str().unwrap(),
        ])
        .env_remove("OUT_DIR")
        .output()
        .unwrap();
    assert!(eq_out.status.success());
    assert!(String::from_utf8_lossy(&eq_out.stderr).contains("\"status\":\"bypass_build_script\""));

    // B2: concurrent identical crates with distinct non-empty OUT_DIR values must not contaminate.
    let out_count = base.join("out_count.txt");
    let mut b2_handles = Vec::new();
    for marker in ["wt-out-1", "wt-out-2"] {
        let wt =
            create_worktree_fixture(&base, marker, "include!(env!(\"OUT_DIR\"));\n", b"m", b"d");
        let gen_out_dir = wt.root.join("generated-out");
        fs::create_dir_all(&gen_out_dir).unwrap();
        let args = build_rustc_args(&wt, "gen_consumer");
        let bin = bin_path().to_path_buf();
        let mock_c = mock.clone();
        let st = state.clone();
        let cs = cas.clone();
        let cf = out_count.clone();
        let marker_s = marker.to_string();
        b2_handles.push(thread::spawn(move || {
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
                    mock_c.to_str().unwrap(),
                ])
                .args(&args)
                .env("OUT_DIR", &gen_out_dir)
                .env("MOCK_RUSTC_COUNT_FILE", &cf)
                .output()
                .unwrap();
            (out, wt.out_dir.join("libgen_consumer.rlib"), marker_s)
        }));
    }
    for h in b2_handles {
        let (out, rlib_path, marker) = h.join().unwrap();
        assert!(out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"status\":\"bypass_out_dir\""),
            "stderr={stderr}"
        );
        assert!(stderr.contains("\"cas_hit\":false"), "stderr={stderr}");
        let body = fs::read_to_string(rlib_path).unwrap();
        assert!(
            body.contains("OUT_DIR=") && body.contains(&marker),
            "expected isolated OUT_DIR marker '{marker}', got: {body}"
        );
    }
    assert_eq!(fs::read_to_string(&out_count).unwrap().lines().count(), 2);

    let stats = CasStore::open(&cas).unwrap().stats().unwrap();
    assert_eq!(
        stats.entry_count, 0,
        "build_script and OUT_DIR bypasses must never write to CAS"
    );

    clear_readonly_tree(&base);
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn scenario_c_identical_inputs_across_worktrees_hit_cas_with_hardlink_dedup() {
    let base = temp_root("scenario-c");
    let state = base.join("state");
    let cas = base.join("cas");
    let count_file = base.join("count.txt");
    let mock = compile_mock_rustc_isolation(&base);

    let wt_1 = create_worktree_fixture(
        &base,
        "wt-1",
        "pub fn ok() -> u8 { 7 }\n",
        b"same-macro-v1",
        b"same-dep-v1",
    );
    let wt_2 = create_worktree_fixture(
        &base,
        "wt-2",
        "pub fn ok() -> u8 { 7 }\n",
        b"same-macro-v1",
        b"same-dep-v1",
    );
    let args_1 = build_rustc_args(&wt_1, "shared_macro_user");
    let args_2 = build_rustc_args(&wt_2, "shared_macro_user");
    let key_1 = FlightKey::from_rustc_args(&args_1, "0.2.0", "1.90.0", "agent-test").unwrap();
    let key_2 = FlightKey::from_rustc_args(&args_2, "0.2.0", "1.90.0", "agent-test").unwrap();
    assert_eq!(
        key_1, key_2,
        "identical inputs under distinct worktree paths must share FlightKey"
    );

    let out_1 = Command::new(bin_path())
        .args([
            "wrap",
            "--state-dir",
            state.to_str().unwrap(),
            "--cas-dir",
            cas.to_str().unwrap(),
            "--mode",
            "enforce",
            "--telemetry",
            "--",
            mock.to_str().unwrap(),
        ])
        .args(&args_1)
        .env_remove("OUT_DIR")
        .env("MOCK_RUSTC_COUNT_FILE", &count_file)
        .env("CARGO_PKG_VERSION", "0.2.0")
        .env("RUSTC_VERSION", "1.90.0")
        .env("PROFILE", "agent-test")
        .output()
        .unwrap();
    assert!(out_1.status.success());
    let err_1 = String::from_utf8_lossy(&out_1.stderr);
    assert!(
        err_1.contains("\"status\":\"compiled_and_stored\""),
        "err_1={err_1}"
    );

    let out_2 = Command::new(bin_path())
        .args([
            "wrap",
            "--state-dir",
            state.to_str().unwrap(),
            "--cas-dir",
            cas.to_str().unwrap(),
            "--mode",
            "enforce",
            "--telemetry",
            "--",
            mock.to_str().unwrap(),
        ])
        .args(&args_2)
        .env_remove("OUT_DIR")
        .env("MOCK_RUSTC_COUNT_FILE", &count_file)
        .env("CARGO_PKG_VERSION", "0.2.0")
        .env("RUSTC_VERSION", "1.90.0")
        .env("PROFILE", "agent-test")
        .output()
        .unwrap();
    assert!(out_2.status.success());
    let err_2 = String::from_utf8_lossy(&out_2.stderr);
    assert!(
        err_2.contains("\"status\":\"coalesced_cas_hit\"")
            || err_2.contains("\"status\":\"cas_hit\""),
        "err_2={err_2}"
    );
    assert!(err_2.contains("\"cas_hit\":true"), "err_2={err_2}");
    assert!(err_2.contains("\"hardlinks\":1"), "err_2={err_2}");
    assert!(err_2.contains("\"copy_fallbacks\":0"), "err_2={err_2}");

    assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);
    let art_1 = wt_1.out_dir.join("libshared_macro_user.rlib");
    let art_2 = wt_2.out_dir.join("libshared_macro_user.rlib");
    assert!(fs::metadata(&art_2).unwrap().permissions().readonly());
    assert_eq!(fs::read(&art_1).unwrap(), fs::read(&art_2).unwrap());

    let stats = CasStore::open(&cas).unwrap().stats().unwrap();
    assert_eq!(stats.entry_count, 2, "expected manifest + 1 artifact entry");
    assert_eq!(stats.object_count, 2, "expected 1x unique CAS objects");

    clear_readonly_tree(&base);
    let _ = fs::remove_dir_all(&base);
}
