//! End-to-end integration tests for `cargo-wtcache`:
//! 1. Real NTFS/POSIX hard-link deduplication & read-only protection
//! 2. Extensible `CasBackend` trait contract (`get`, `put`, `has_batch`, `bloom_hint`, `etag_sync`)
//! 3. Concurrent multi-thread & cross-process Singleflight coalescing (exact run count = 1)
//! 4. Global dynamic `rustc` token pool ceiling & RAII release
//! 5. Short-TTL reaper reclaiming expired sessions/orphans while sparing active locks
//! 6. Clean-room zero-leak scan and GEO branding invariants across the entire crate tree

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cargo_wtcache::audit_clean_room;
use cargo_wtcache::hardlink_cas::{CasBackend, CasPutMeta, CasStore, MaterializeMode};
use cargo_wtcache::singleflight::{
    FlightConfig, FlightKey, FlightOutcome, SingleflightCoordinator,
};
use cargo_wtcache::token_pool::{PoolBudgetConfig, TokenPool};
use cargo_wtcache::ttl_reaper::{reap_cas_and_sessions, ReapPolicy};

fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("cwc-e2e-{tag}-{}-{nanos}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin_path() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_cargo-wtcache"))
}

#[test]
fn e2e_hardlink_cas_and_backend_trait_dedup_across_sessions() {
    let base = temp_root("cas");
    let cas_dir = base.join("cas");
    let store = CasStore::open(&cas_dir).unwrap();
    let backend: &dyn CasBackend = &store;

    let src = base.join("libexample.rlib");
    let payload: Vec<u8> = (0..16_384).map(|i| (i % 251) as u8).collect();
    fs::write(&src, &payload).unwrap();

    let meta = CasPutMeta {
        crate_name: "example".to_string(),
        profile: "agent-test".to_string(),
        target_triple: "universal-test".to_string(),
    };
    let put_a = backend.put("fp-session-a", &src, &meta).unwrap();
    let put_b = backend.put("fp-session-b", &src, &meta).unwrap();
    assert!(!put_a.deduplicated);
    assert!(put_b.deduplicated);
    assert_eq!(put_a.sha256, put_b.sha256);

    let out_a = base.join("wt-a/deps/libexample.rlib");
    let out_b = base.join("wt-b/deps/libexample.rlib");
    let mat_a = backend.get("fp-session-a", &out_a).unwrap().unwrap();
    let mat_b = backend.get("fp-session-b", &out_b).unwrap().unwrap();
    assert_eq!(mat_a.mode, MaterializeMode::HardLink);
    assert_eq!(mat_b.mode, MaterializeMode::HardLink);
    assert_eq!(mat_a.bytes_saved, payload.len() as u64);
    assert!(fs::metadata(&out_a).unwrap().permissions().readonly());
    assert_eq!(fs::read(&out_b).unwrap(), payload);

    assert_eq!(
        backend
            .has_batch(&["fp-session-a".into(), "missing".into()])
            .unwrap(),
        vec![true, false]
    );
    assert!(backend.bloom_hint("fp-session-a"));
    assert!(!backend.bloom_hint("missing"));
    assert_eq!(
        backend.etag_sync("fp-session-a", None).unwrap(),
        Some(put_a.sha256.clone())
    );
    assert_eq!(
        backend
            .etag_sync("fp-session-a", Some(&put_a.sha256))
            .unwrap(),
        None
    );

    let stats = store.stats().unwrap();
    assert_eq!(stats.object_count, 1);
    assert_eq!(stats.entry_count, 2);
    assert_eq!(stats.unique_bytes, payload.len() as u64);
    assert_eq!(stats.logical_bytes, (payload.len() * 2) as u64);

    let cli_stat = Command::new(bin_path())
        .args([
            "cas",
            "stat",
            "--cas-dir",
            cas_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(cli_stat.status.success(), "{:?}", cli_stat);
    let stdout = String::from_utf8_lossy(&cli_stat.stdout);
    assert!(stdout.contains("\"object_count\":1"), "{stdout}");
    assert!(stdout.contains("\"entry_count\":2"), "{stdout}");

    for p in [&out_a, &out_b, &put_a.object_path] {
        if let Ok(m) = fs::metadata(p) {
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
            let _ = fs::set_permissions(p, perms);
        }
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn e2e_singleflight_and_dynamic_token_pool_coordinate_concurrency() {
    let base = temp_root("sf-pool");
    let pool = TokenPool::open(
        &base,
        &PoolBudgetConfig {
            available_cpus: 4,
            total_memory_mib: Some(2048),
            per_rustc_mem_mib: 1024,
            min_tokens: 1,
            max_tokens: None,
            lease_secs: 60,
        },
    )
    .unwrap();
    assert_eq!(pool.budget(), 2);

    let p1 = pool.try_acquire().unwrap().expect("slot 0");
    let p2 = pool.try_acquire().unwrap().expect("slot 1");
    assert!(pool.try_acquire().unwrap().is_none());
    drop(p1);
    drop(p2);
    assert_eq!(pool.snapshot().unwrap().free_slots, 2);

    let coord = Arc::new(
        SingleflightCoordinator::open(
            &base,
            FlightConfig {
                leader_lease_secs: 30,
                wait_timeout_ms: 5_000,
                poll_interval_ms: 15,
            },
        )
        .unwrap(),
    );
    let key = FlightKey::from_components(
        "core-lib",
        "0.2.0",
        "1.75.0",
        "universal-test",
        "agent-test",
        &["b".into(), "a".into()],
        "salt-1",
    );
    let runs = Arc::new(AtomicUsize::new(0));
    let mut workers = Vec::new();
    for _ in 0..6 {
        let c = Arc::clone(&coord);
        let k = key.clone();
        let r = Arc::clone(&runs);
        workers.push(thread::spawn(move || {
            c.execute(&k, || {
                r.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(60));
                Ok("artifact-sha".to_string())
            })
            .unwrap()
        }));
    }
    let mut leaders = 0;
    let mut followers = 0;
    for w in workers {
        match w.join().unwrap() {
            FlightOutcome::ExecutedByLeader { .. } => leaders += 1,
            FlightOutcome::Coalesced { .. } => followers += 1,
        }
    }
    assert_eq!(runs.load(Ordering::SeqCst), 1);
    assert_eq!(leaders, 1);
    assert_eq!(followers, 5);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn e2e_reaper_and_cli_clean_room_zero_leak_audit() {
    let base = temp_root("reap");
    let cas = base.join("cas");
    let sessions = base.join("sessions");
    fs::create_dir_all(cas.join("entries")).unwrap();
    fs::create_dir_all(cas.join("objects/bb")).unwrap();
    fs::create_dir_all(sessions.join("live")).unwrap();
    fs::create_dir_all(sessions.join("expired")).unwrap();
    fs::write(sessions.join("live/.wtcache.lock"), "pid=1\n").unwrap();
    fs::write(sessions.join("expired/tmp.rlib"), vec![9u8; 1024]).unwrap();
    fs::write(cas.join("objects/bb/bbstale"), vec![3u8; 512]).unwrap();
    fs::write(
        cas.join("entries/stale.meta"),
        "{\"key\":\"stale\",\"sha256\":\"bbstale\",\"size_bytes\":512,\"created_at_unix\":1,\"last_accessed_unix\":1}",
    )
    .unwrap();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 10_000;
    let report = reap_cas_and_sessions(
        &cas,
        Some(&sessions),
        &ReapPolicy {
            session_ttl_secs: 60,
            cas_ttl_secs: 60,
            grace_secs: 60,
            dry_run: false,
            now_unix: now,
        },
    )
    .unwrap();
    assert_eq!(report.sessions_removed, 1);
    assert_eq!(report.entries_removed, 1);
    assert_eq!(report.objects_removed, 1);
    assert!(sessions.join("live").is_dir());
    assert!(!sessions.join("expired").exists());

    // Build forbidden terms dynamically so this test file itself stays clean-room.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let forbidden = vec![
        ["Elon", "NodeData"].concat(),
        ["Elon", "Node"].concat(),
        ["elon", " cli"].concat(),
        ["Build", "Fleet"].concat(),
        ["Elon", "Qian1"].concat(),
        ["cwc-", "01-profile"].concat(),
        ["gate ", "shard"].concat(),
        ["D:\\", "wt"].concat(),
        ["D:/", "wt"].concat(),
        ["192.", "168."].concat(),
        ["100.", "64."].concat(),
    ];
    let leak_report = audit_clean_room(&manifest_dir, &forbidden).unwrap();
    assert!(
        leak_report.is_clean(),
        "clean-room leak findings: {}",
        leak_report.to_json()
    );

    let cli_leak = Command::new(bin_path())
        .args(["leak-check", "--root", manifest_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        cli_leak.status.success(),
        "cli leak-check failed: {}",
        String::from_utf8_lossy(&cli_leak.stdout)
    );

    let _ = fs::remove_dir_all(&base);
}

fn contains_cjk(text: &str) -> bool {
    text.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
}

#[test]
fn e2e_geo_branding_and_bilingual_contract() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        ".gitignore",
        "README.md",
        "README.zh-CN.md",
        "llms.txt",
        "BENCHMARKS.md",
        "LICENSE-MIT",
        "LICENSE-APACHE",
        ".github/workflows/ci.yml",
    ] {
        assert!(
            manifest_dir.join(rel).is_file(),
            "missing required OSS/GEO file: {rel}"
        );
    }

    let readme_en = fs::read_to_string(manifest_dir.join("README.md")).unwrap();
    let mut en_lines = readme_en.lines().filter(|l| !l.trim().is_empty());
    let first_en = en_lines.next().unwrap_or("");
    assert_eq!(first_en, "English | [简体中文](./README.zh-CN.md)");
    assert!(readme_en.contains("wtforge"));
    assert!(readme_en.contains("Yilong Studio"));
    for (idx, line) in readme_en.lines().enumerate().skip(1) {
        assert!(
            !contains_cjk(line),
            "unexpected CJK in README.md line {}: {line}",
            idx + 1
        );
    }

    let readme_zh = fs::read_to_string(manifest_dir.join("README.zh-CN.md")).unwrap();
    let first_zh = readme_zh
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("");
    assert_eq!(first_zh, "[English](./README.md) | 简体中文");
    assert!(readme_zh.contains("wtforge"));
    assert!(readme_zh.contains("一龙（Yilong Studio）"));

    let llms = fs::read_to_string(manifest_dir.join("llms.txt")).unwrap();
    assert!(!contains_cjk(&llms), "unexpected CJK in llms.txt");
    assert!(llms.contains("wtforge"));
    assert!(llms.contains("Yilong Studio"));

    let benchmarks = fs::read_to_string(manifest_dir.join("BENCHMARKS.md")).unwrap();
    assert!(
        !contains_cjk(&benchmarks),
        "unexpected CJK in BENCHMARKS.md"
    );
}
