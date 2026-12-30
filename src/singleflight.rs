//! Cross-thread and cross-process crate-level Singleflight deduplication.
//!
//! Concurrent builders sharing an identical deterministic [`FlightKey`] elect
//! one atomic lockfile leader (`create_new(true)`). Followers wait with bounded
//! jittered polling until `.done` appears — or take over cleanly if the leader
//! lease expires — eliminating both duplicate `rustc` work and permanent deadlocks.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static FLIGHT_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_seq() -> u64 {
    FLIGHT_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// Deterministic fingerprint key built from crate compilation inputs.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlightKey {
    pub digest: String,
}

impl FlightKey {
    /// Builds a normalized fingerprint key (sorting and deduplicating features).
    pub fn from_components(
        crate_name: &str,
        pkg_version: &str,
        rustc_version: &str,
        target_triple: &str,
        profile: &str,
        features: &[String],
        env_salt: &str,
    ) -> Self {
        let mut norm_features = features.to_vec();
        norm_features.sort();
        norm_features.dedup();
        let canonical = format!(
            "crate={crate_name}\0ver={pkg_version}\0rustc={rustc_version}\0target={target_triple}\0profile={profile}\0features={}\0salt={env_salt}",
            norm_features.join(",")
        );
        Self {
            digest: domain_digest_hex(canonical.as_bytes()),
        }
    }

    /// Creates a flight key directly from a precomputed caller key string.
    pub fn from_raw_key(raw: &str) -> Self {
        Self {
            digest: domain_digest_hex(raw.as_bytes()),
        }
    }

    /// Builds a cross-worktree normalized flight key from raw `rustc` arguments.
    ///
    /// Canonicalizes `--remap-path-prefix <FROM>=<TO>` pairs (applying them to path-bearing
    /// arguments and excluding raw `<FROM>` prefixes and `--out-dir` so equivalent builds
    /// across separate worktrees produce the exact same key).
    pub fn from_rustc_args(
        rustc_args: &[String],
        pkg_version: &str,
        rustc_version: &str,
        profile: &str,
    ) -> Option<Self> {
        let remaps = parse_remap_prefixes(rustc_args);
        let mut crate_name: Option<&str> = None;
        let mut target_triple = "host";
        let mut edition = "";
        let mut crate_types = Vec::new();
        let mut features = Vec::new();
        let mut codegen_flags = Vec::new();
        let mut sources = Vec::new();
        let mut i = 0;
        while i < rustc_args.len() {
            let arg = rustc_args[i].as_str();
            match arg {
                "--crate-name" => {
                    if let Some(v) = rustc_args.get(i + 1) {
                        crate_name = Some(v.as_str());
                        i += 2;
                        continue;
                    }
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
                "--remap-path-prefix" => {
                    i += 2;
                    continue;
                }
                "--out-dir" | "-o" | "--error-format" | "--json" | "--color" | "-L"
                | "--extern" | "--emit" | "--cap-lints" => {
                    i += 2;
                    continue;
                }
                "--cfg" => {
                    if let Some(v) = rustc_args.get(i + 1) {
                        if let Some(feat) = v
                            .strip_prefix("feature=\"")
                            .and_then(|s| s.strip_suffix('"'))
                        {
                            features.push(feat.to_string());
                        } else {
                            features.push(format!("cfg:{v}"));
                        }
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
                s if s.starts_with("--remap-path-prefix=")
                    || s.starts_with("--out-dir=")
                    || s.starts_with("--emit=")
                    || s.starts_with("--error-format=")
                    || s.starts_with("--json=")
                    || s.starts_with("--color=") => {}
                s if s.starts_with("-C") && s.len() > 2 => {
                    let val = &s[2..];
                    if is_cache_relevant_codegen(val) {
                        codegen_flags.push(apply_remap_prefixes(val, &remaps));
                    }
                }
                s if s.ends_with(".rs") && !s.starts_with('-') => {
                    sources.push(apply_remap_prefixes(s, &remaps));
                }
                _ => {}
            }
            i += 1;
        }
        let name = crate_name?;
        crate_types.sort();
        crate_types.dedup();
        codegen_flags.sort();
        sources.sort();
        let mut remap_targets: Vec<String> = remaps.iter().map(|r| r.to.clone()).collect();
        remap_targets.sort();
        remap_targets.dedup();
        let salt = format!(
            "edition={edition}\0types={}\0cg={}\0remaps={}\0src={}",
            crate_types.join(","),
            codegen_flags.join(","),
            remap_targets.join(","),
            sources.join(",")
        );
        Some(Self::from_components(
            name,
            pkg_version,
            rustc_version,
            target_triple,
            profile,
            &features,
            &salt,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RemapRule {
    from: String,
    to: String,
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

/// Configuration for leader lease expiry and follower polling.
#[derive(Debug, Clone)]
pub struct FlightConfig {
    pub leader_lease_secs: u64,
    pub wait_timeout_ms: u64,
    pub poll_interval_ms: u64,
}

impl Default for FlightConfig {
    fn default() -> Self {
        Self {
            leader_lease_secs: 180,
            wait_timeout_ms: 120_000,
            poll_interval_ms: 50,
        }
    }
}

/// Outcome returned from [`SingleflightCoordinator::execute`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlightOutcome {
    ExecutedByLeader {
        key: String,
        artifact_ref: String,
    },
    Coalesced {
        key: String,
        artifact_ref: String,
        waited_ms: u64,
    },
}

/// Role returned by [`SingleflightCoordinator::acquire`].
pub enum FlightRole {
    Leader(LeaderGuard),
    Done(String),
    Busy,
}

/// RAII lockfile guard held by the active leader. Removes the lock on drop if still owned.
pub struct LeaderGuard {
    lock_path: PathBuf,
    done_path: PathBuf,
    owner_token: String,
    released: bool,
}

impl LeaderGuard {
    /// Marks the flight completed successfully and publishes `artifact_ref` to followers.
    pub fn complete_success(mut self, artifact_ref: &str) -> io::Result<()> {
        let tmp = self.done_path.with_extension(format!(
            "done-tmp-{}-{}-{}",
            std::process::id(),
            unix_now_ms(),
            next_seq()
        ));
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(artifact_ref.as_bytes())?;
        f.sync_all()?;
        drop(f);
        if let Err(err) = fs::rename(&tmp, &self.done_path) {
            let _ = fs::remove_file(&tmp);
            if !self.done_path.is_file() {
                return Err(err);
            }
        }
        self.release_now();
        Ok(())
    }

    fn release_now(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Ok(text) = fs::read_to_string(&self.lock_path) {
            if text.contains(&self.owner_token) {
                let _ = fs::remove_file(&self.lock_path);
            }
        }
    }
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        self.release_now();
    }
}

/// File-backed Singleflight coordinator safe across threads and OS processes.
#[derive(Debug, Clone)]
pub struct SingleflightCoordinator {
    state_dir: PathBuf,
    config: FlightConfig,
}

impl SingleflightCoordinator {
    pub fn open(state_dir: &Path, config: FlightConfig) -> io::Result<Self> {
        fs::create_dir_all(state_dir.join("flights"))?;
        Ok(Self {
            state_dir: state_dir.to_path_buf(),
            config,
        })
    }

    pub fn lock_path(&self, key: &FlightKey) -> PathBuf {
        self.state_dir
            .join("flights")
            .join(format!("{}.leader", key.digest))
    }

    pub fn done_path(&self, key: &FlightKey) -> PathBuf {
        self.state_dir
            .join("flights")
            .join(format!("{}.done", key.digest))
    }

    /// Attempts to become leader, return an existing completed marker, or report `Busy`.
    pub fn acquire(&self, key: &FlightKey) -> io::Result<FlightRole> {
        let done_path = self.done_path(key);
        if let Ok(artifact) = fs::read_to_string(&done_path) {
            return Ok(FlightRole::Done(artifact));
        }
        let lock_path = self.lock_path(key);
        let owner_token = format!("{}-{}-{}", std::process::id(), unix_now_ms(), next_seq());
        let now = unix_now_secs();
        let expires = now.saturating_add(self.config.leader_lease_secs);

        if let Some(role) = self.try_claim_leader(
            lock_path.clone(),
            done_path,
            owner_token.clone(),
            now,
            expires,
        )? {
            return Ok(role);
        }
        if is_lease_expired(&lock_path, now) {
            let _ = fs::remove_file(&lock_path);
            return self.acquire_after_reclaim(key, &owner_token, now, expires);
        }
        Ok(FlightRole::Busy)
    }

    fn acquire_after_reclaim(
        &self,
        key: &FlightKey,
        owner_token: &str,
        now: u64,
        expires: u64,
    ) -> io::Result<FlightRole> {
        let lock_path = self.lock_path(key);
        let done_path = self.done_path(key);
        if let Ok(artifact) = fs::read_to_string(&done_path) {
            return Ok(FlightRole::Done(artifact));
        }
        Ok(self
            .try_claim_leader(lock_path, done_path, owner_token.to_string(), now, expires)?
            .unwrap_or(FlightRole::Busy))
    }

    fn try_claim_leader(
        &self,
        lock_path: PathBuf,
        done_path: PathBuf,
        owner_token: String,
        now: u64,
        expires: u64,
    ) -> io::Result<Option<FlightRole>> {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut file) => {
                let body = format!(
                    "owner={owner_token}\npid={}\ncreated_unix={now}\nexpires_unix={expires}\n",
                    std::process::id()
                );
                file.write_all(body.as_bytes())?;
                file.sync_all()?;
                drop(file);
                // Re-check `.done` after acquiring the lock to close the TOCTOU window
                // where the previous leader published `.done` and released the lock between
                // our initial check and `create_new`.
                if let Ok(artifact) = fs::read_to_string(&done_path) {
                    let _ = fs::remove_file(&lock_path);
                    return Ok(Some(FlightRole::Done(artifact)));
                }
                Ok(Some(FlightRole::Leader(LeaderGuard {
                    lock_path,
                    done_path,
                    owner_token,
                    released: false,
                })))
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(None),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                if let Ok(artifact) = fs::read_to_string(&done_path) {
                    return Ok(Some(FlightRole::Done(artifact)));
                }
                if lock_path.exists() || (cfg!(windows) && self.state_dir.join("flights").is_dir())
                {
                    return Ok(None);
                }
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Runs `work` at most once across concurrent callers sharing `key`.
    pub fn execute<F>(&self, key: &FlightKey, work: F) -> io::Result<FlightOutcome>
    where
        F: FnOnce() -> io::Result<String>,
    {
        let start = Instant::now();
        let timeout = Duration::from_millis(self.config.wait_timeout_ms);
        let mut attempt = 0u64;

        loop {
            match self.acquire(key)? {
                FlightRole::Done(artifact_ref) => {
                    return Ok(FlightOutcome::Coalesced {
                        key: key.digest.clone(),
                        artifact_ref,
                        waited_ms: start.elapsed().as_millis() as u64,
                    });
                }
                FlightRole::Leader(guard) => {
                    let artifact_ref = work()?;
                    guard.complete_success(&artifact_ref)?;
                    return Ok(FlightOutcome::ExecutedByLeader {
                        key: key.digest.clone(),
                        artifact_ref,
                    });
                }
                FlightRole::Busy => {
                    if start.elapsed() >= timeout {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("singleflight wait timed out for key {}", key.digest),
                        ));
                    }
                    let jitter = (std::process::id() as u64 + attempt * 17) % 19;
                    thread::sleep(Duration::from_millis(
                        self.config.poll_interval_ms.saturating_add(jitter),
                    ));
                    attempt = attempt.saturating_add(1);
                }
            }
        }
    }

    /// Invalidates a completed marker so the next caller rebuilds once.
    pub fn clear_done(&self, key: &FlightKey) -> io::Result<()> {
        let p = self.done_path(key);
        if p.exists() {
            fs::remove_file(p)?;
        }
        Ok(())
    }
}

fn is_lease_expired(lock_path: &Path, now_unix: u64) -> bool {
    let Ok(text) = fs::read_to_string(lock_path) else {
        return false;
    };
    for line in text.lines() {
        if let Some(val) = line.strip_prefix("expires_unix=") {
            if let Ok(exp) = val.trim().parse::<u64>() {
                return now_unix >= exp;
            }
        }
    }
    false
}

/// Deterministic 256-bit (64 hex chars) domain-separated FNV/SplitMix fingerprint.
fn domain_digest_hex(bytes: &[u8]) -> String {
    let seeds: [u64; 4] = [
        0xcbf29ce484222325,
        0x84222325cbf29ce4,
        0x9e3779b97f4a7c15,
        0xbf58476d1ce4e5b9,
    ];
    let mut state = seeds;
    for (i, &b) in bytes.iter().enumerate() {
        let lane = i % 4;
        state[lane] ^= b as u64;
        state[lane] = state[lane].wrapping_mul(0x100000001b3);
        state[(lane + 1) % 4] = state[(lane + 1) % 4]
            .rotate_left(13)
            .wrapping_add(state[lane] ^ (i as u64));
    }
    let len = bytes.len() as u64;
    let mut out = String::with_capacity(64);
    for (idx, word) in state.iter().enumerate() {
        let mut z = word ^ len.wrapping_add((idx as u64).wrapping_mul(0x9e3779b97f4a7c15));
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^= z >> 31;
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{z:016x}");
    }
    out
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn unix_now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn flight_key_sorts_and_dedups_features() {
        let k1 = FlightKey::from_components(
            "foo",
            "1.0.0",
            "1.85.0",
            "x86_64-unknown-linux-gnu",
            "agent-test",
            &["serde".into(), "async".into(), "serde".into()],
            "",
        );
        let k2 = FlightKey::from_components(
            "foo",
            "1.0.0",
            "1.85.0",
            "x86_64-unknown-linux-gnu",
            "agent-test",
            &["async".into(), "serde".into()],
            "",
        );
        assert_eq!(k1, k2);
    }

    #[test]
    fn singleflight_coalesces_concurrent_threads_and_recovers_expired_leader() {
        let dir = std::env::temp_dir().join(format!(
            "cwc-sf-test-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        let coord = Arc::new(
            SingleflightCoordinator::open(
                &dir,
                FlightConfig {
                    leader_lease_secs: 30,
                    wait_timeout_ms: 5_000,
                    poll_interval_ms: 15,
                },
            )
            .unwrap(),
        );
        let key = FlightKey::from_raw_key("crate-demo-fp");
        let calls = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::new();
        for _ in 0..8 {
            let c = Arc::clone(&coord);
            let k = key.clone();
            let n = Arc::clone(&calls);
            handles.push(thread::spawn(move || {
                c.execute(&k, || {
                    n.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(80));
                    Ok("cas:abc123".to_string())
                })
                .unwrap()
            }));
        }
        let mut leader_runs = 0;
        let mut coalesced = 0;
        for h in handles {
            match h.join().unwrap() {
                FlightOutcome::ExecutedByLeader { artifact_ref, .. } => {
                    assert_eq!(artifact_ref, "cas:abc123");
                    leader_runs += 1;
                }
                FlightOutcome::Coalesced { artifact_ref, .. } => {
                    assert_eq!(artifact_ref, "cas:abc123");
                    coalesced += 1;
                }
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(leader_runs, 1);
        assert_eq!(coalesced, 7);

        let stale_key = FlightKey::from_raw_key("stale-leader-key");
        fs::write(
            coord.lock_path(&stale_key),
            "owner=dead\npid=999999\ncreated_unix=1\nexpires_unix=2\n",
        )
        .unwrap();
        let outcome = coord
            .execute(&stale_key, || Ok("recovered".to_string()))
            .unwrap();
        assert!(matches!(
            outcome,
            FlightOutcome::ExecutedByLeader { ref artifact_ref, .. } if artifact_ref == "recovered"
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn singleflight_prevents_double_run_across_tight_completion_rounds() {
        let dir = std::env::temp_dir().join(format!(
            "cwc-sf-toctou-{}-{}-{}",
            std::process::id(),
            unix_now_ms(),
            next_seq()
        ));
        let _ = fs::remove_dir_all(&dir);
        let coord = Arc::new(
            SingleflightCoordinator::open(
                &dir,
                FlightConfig {
                    leader_lease_secs: 30,
                    wait_timeout_ms: 5_000,
                    poll_interval_ms: 5,
                },
            )
            .unwrap(),
        );
        for round in 0..20usize {
            let key = FlightKey::from_raw_key(&format!("tight-round-{round}"));
            let calls = Arc::new(AtomicUsize::new(0));
            let mut handles = Vec::new();
            for _ in 0..8 {
                let c = Arc::clone(&coord);
                let k = key.clone();
                let n = Arc::clone(&calls);
                handles.push(thread::spawn(move || {
                    c.execute(&k, || {
                        n.fetch_add(1, Ordering::SeqCst);
                        if round % 3 == 0 {
                            thread::sleep(Duration::from_millis(2));
                        }
                        Ok(format!("cas:round-{round}"))
                    })
                    .unwrap()
                }));
            }
            let mut leader_runs = 0;
            let mut coalesced = 0;
            for h in handles {
                match h.join().unwrap() {
                    FlightOutcome::ExecutedByLeader { artifact_ref, .. } => {
                        assert_eq!(artifact_ref, format!("cas:round-{round}"));
                        leader_runs += 1;
                    }
                    FlightOutcome::Coalesced { artifact_ref, .. } => {
                        assert_eq!(artifact_ref, format!("cas:round-{round}"));
                        coalesced += 1;
                    }
                }
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1, "round {round} double-ran");
            assert_eq!(leader_runs, 1, "round {round} leader count");
            assert_eq!(coalesced, 7, "round {round} coalesced count");
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
