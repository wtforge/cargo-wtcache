//! Cross-thread and cross-process crate-level Singleflight deduplication.
//!
//! Concurrent builders sharing an identical deterministic [`FlightKey`] elect
//! one atomic lockfile leader (`create_new(true)`). Followers wait with bounded
//! jittered polling until `.done` appears — or take over cleanly if the leader
//! lease expires — eliminating both duplicate `rustc` work and permanent deadlocks.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
            "done-tmp-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(artifact_ref.as_bytes())?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &self.done_path)?;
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
        let owner_token = format!("{}-{}", std::process::id(), unix_now_ms());
        let now = unix_now_secs();
        let expires = now.saturating_add(self.config.leader_lease_secs);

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
                Ok(FlightRole::Leader(LeaderGuard {
                    lock_path,
                    done_path,
                    owner_token,
                    released: false,
                }))
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                if is_lease_expired(&lock_path, now) {
                    let _ = fs::remove_file(&lock_path);
                    return self.acquire_after_reclaim(key, &owner_token, now, expires);
                }
                Ok(FlightRole::Busy)
            }
            Err(err) => Err(err),
        }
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
                Ok(FlightRole::Leader(LeaderGuard {
                    lock_path,
                    done_path,
                    owner_token: owner_token.to_string(),
                    released: false,
                }))
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(FlightRole::Busy),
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
}
