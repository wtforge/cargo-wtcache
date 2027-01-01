//! Global dynamic `rustc` concurrency token pool shared across OS processes.
//!
//! Bounds total concurrent compiler invocations (`sum` across all AI sessions)
//! using file-backed RAII slot permits sized dynamically from CPU count and
//! memory budget, with lease expiry recovery to prevent orphaned slot leaks.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Inputs controlling dynamic token-pool sizing.
#[derive(Debug, Clone)]
pub struct PoolBudgetConfig {
    pub available_cpus: usize,
    pub total_memory_mib: Option<u64>,
    pub per_rustc_mem_mib: u64,
    pub min_tokens: usize,
    pub max_tokens: Option<usize>,
    pub lease_secs: u64,
}

impl Default for PoolBudgetConfig {
    fn default() -> Self {
        let cpus = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        Self {
            available_cpus: cpus,
            total_memory_mib: None,
            per_rustc_mem_mib: 1024,
            min_tokens: 1,
            max_tokens: None,
            lease_secs: 300,
        }
    }
}

impl PoolBudgetConfig {
    /// Builds a pool configuration overlaid with portable environment variables:
    /// - `CARGO_WTCACHE_MEM_MIB`
    /// - `CARGO_WTCACHE_PER_RUSTC_MEM_MIB`
    /// - `CARGO_WTCACHE_MAX_TOKENS`
    /// - `CARGO_WTCACHE_MIN_TOKENS`
    /// - `CARGO_WTCACHE_POOL_LEASE_SECS`
    pub fn from_env() -> Self {
        Self::from_env_with(|key| std::env::var(key).ok())
    }

    /// Testable variant of [`PoolBudgetConfig::from_env`] using a caller-supplied lookup.
    pub fn from_env_with<F>(get: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut cfg = Self::default();
        if let Some(v) = parse_positive_u64(get("CARGO_WTCACHE_MEM_MIB")) {
            cfg.total_memory_mib = Some(v);
        }
        if let Some(v) = parse_positive_u64(get("CARGO_WTCACHE_PER_RUSTC_MEM_MIB")) {
            cfg.per_rustc_mem_mib = v;
        }
        if let Some(v) = parse_positive_u64(get("CARGO_WTCACHE_MAX_TOKENS")) {
            cfg.max_tokens = Some(v.max(1) as usize);
        }
        if let Some(v) = parse_positive_u64(get("CARGO_WTCACHE_MIN_TOKENS")) {
            cfg.min_tokens = v.max(1) as usize;
        }
        if let Some(v) = parse_positive_u64(get("CARGO_WTCACHE_POOL_LEASE_SECS")) {
            cfg.lease_secs = v;
        }
        cfg
    }
}

fn parse_positive_u64(raw: Option<String>) -> Option<u64> {
    raw.and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
}

/// Computes the effective dynamic `rustc` token budget from CPU and memory limits.
pub fn compute_dynamic_budget(cfg: &PoolBudgetConfig) -> usize {
    let cpu_cap = cfg.available_cpus.max(1);
    let mem_cap = match cfg.total_memory_mib {
        Some(mem_mib) if cfg.per_rustc_mem_mib > 0 => {
            (mem_mib / cfg.per_rustc_mem_mib).max(1) as usize
        }
        _ => cpu_cap,
    };
    let mut budget = cpu_cap.min(mem_cap);
    if let Some(max_cap) = cfg.max_tokens {
        budget = budget.min(max_cap.max(1));
    }
    budget.max(cfg.min_tokens.max(1))
}

/// Read-only point-in-time snapshot of a global token pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSnapshot {
    pub budget: usize,
    pub active_slots: usize,
    pub expired_slots: usize,
    pub free_slots: usize,
}

impl PoolSnapshot {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"budget\":{},\"active_slots\":{},\"expired_slots\":{},\"free_slots\":{}}}",
            self.budget, self.active_slots, self.expired_slots, self.free_slots
        )
    }
}

/// RAII permit owning one global concurrency slot until dropped.
pub struct TokenPermit {
    slot_path: PathBuf,
    slot_index: usize,
    owner_token: String,
    lease_secs: u64,
    released: bool,
}

impl TokenPermit {
    pub fn slot_index(&self) -> usize {
        self.slot_index
    }

    /// Renews the slot lease timestamp for long compilation units.
    pub fn heartbeat(&self) -> io::Result<()> {
        let now = unix_now_secs();
        let body = format!(
            "owner={}\npid={}\nexpires_unix={}\n",
            self.owner_token,
            std::process::id(),
            now.saturating_add(self.lease_secs)
        );
        fs::write(&self.slot_path, body)
    }

    fn release_now(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Ok(text) = fs::read_to_string(&self.slot_path) {
            if text.contains(&self.owner_token) {
                let _ = fs::remove_file(&self.slot_path);
            }
        }
    }
}

impl Drop for TokenPermit {
    fn drop(&mut self) {
        self.release_now();
    }
}

/// File-backed global dynamic token pool.
#[derive(Debug, Clone)]
pub struct TokenPool {
    pool_dir: PathBuf,
    budget: usize,
    lease_secs: u64,
}

impl TokenPool {
    pub fn open(state_dir: &Path, cfg: &PoolBudgetConfig) -> io::Result<Self> {
        let pool_dir = state_dir.join("pool");
        fs::create_dir_all(&pool_dir)?;
        Ok(Self {
            pool_dir,
            budget: compute_dynamic_budget(cfg),
            lease_secs: cfg.lease_secs,
        })
    }

    pub fn budget(&self) -> usize {
        self.budget
    }

    pub fn slot_path(&self, index: usize) -> PathBuf {
        self.pool_dir.join(format!("slot-{index}.lock"))
    }

    /// Attempts to acquire one free slot (reclaiming expired leases safely).
    pub fn try_acquire(&self) -> io::Result<Option<TokenPermit>> {
        let now = unix_now_secs();
        for idx in 0..self.budget {
            let path = self.slot_path(idx);
            let owner = format!("{}-{}-{idx}", std::process::id(), unix_now_ms());
            if let Some(permit) = self.try_claim_slot(&path, idx, &owner, now)? {
                return Ok(Some(permit));
            }
            if is_slot_expired(&path, now) {
                let _ = fs::remove_file(&path);
                if let Some(permit) = self.try_claim_slot(&path, idx, &owner, now)? {
                    return Ok(Some(permit));
                }
            }
        }
        Ok(None)
    }

    /// Waits up to `timeout` for a concurrency permit.
    pub fn acquire_blocking(&self, timeout: Duration, poll: Duration) -> io::Result<TokenPermit> {
        let start = Instant::now();
        loop {
            if let Some(permit) = self.try_acquire()? {
                return Ok(permit);
            }
            if start.elapsed() >= timeout {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for global rustc token pool slot",
                ));
            }
            thread::sleep(poll);
        }
    }

    /// Reports active, expired, and free slots within the current dynamic budget.
    pub fn snapshot(&self) -> io::Result<PoolSnapshot> {
        let now = unix_now_secs();
        let mut active_slots = 0usize;
        let mut expired_slots = 0usize;
        for idx in 0..self.budget {
            let path = self.slot_path(idx);
            if !path.is_file() {
                continue;
            }
            if is_slot_expired(&path, now) {
                expired_slots += 1;
            } else {
                active_slots += 1;
            }
        }
        let free_slots = self
            .budget
            .saturating_sub(active_slots)
            .saturating_sub(expired_slots);
        Ok(PoolSnapshot {
            budget: self.budget,
            active_slots,
            expired_slots,
            free_slots,
        })
    }

    fn try_claim_slot(
        &self,
        path: &Path,
        idx: usize,
        owner: &str,
        now_unix: u64,
    ) -> io::Result<Option<TokenPermit>> {
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut f) => {
                let body = format!(
                    "owner={owner}\npid={}\nexpires_unix={}\n",
                    std::process::id(),
                    now_unix.saturating_add(self.lease_secs)
                );
                f.write_all(body.as_bytes())?;
                f.sync_all()?;
                Ok(Some(TokenPermit {
                    slot_path: path.to_path_buf(),
                    slot_index: idx,
                    owner_token: owner.to_string(),
                    lease_secs: self.lease_secs,
                    released: false,
                }))
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(None),
            Err(err) => Err(err),
        }
    }
}

fn is_slot_expired(path: &Path, now_unix: u64) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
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

/// Shared runtime helpers for `cargo-wtcache wrap` (mode parsing, manifest CAS I/O, telemetry).
pub mod wrap {
    use std::collections::BTreeMap;
    use std::env;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::hardlink_cas::{CasPutMeta, CasStore, MaterializeMode};
    use crate::json_escape;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WrapMode {
        Off,
        Shadow,
        Enforce,
    }

    impl WrapMode {
        pub fn parse(raw: &str) -> Option<Self> {
            match raw.trim().to_ascii_lowercase().as_str() {
                "off" => Some(Self::Off),
                "shadow" => Some(Self::Shadow),
                "enforce" => Some(Self::Enforce),
                _ => None,
            }
        }

        pub fn as_str(self) -> &'static str {
            match self {
                Self::Off => "off",
                Self::Shadow => "shadow",
                Self::Enforce => "enforce",
            }
        }
    }

    pub struct WrapOutputSpec {
        pub out_dir: PathBuf,
        pub explicit_file: Option<PathBuf>,
        pub crate_name: String,
        pub profile: String,
        pub target_triple: String,
    }

    #[derive(Default)]
    pub struct WrapTelemetry {
        pub mode: &'static str,
        pub status: &'static str,
        pub key: String,
        pub cas_hit: bool,
        pub flight_coalesced: bool,
        pub hardlinks: usize,
        pub copy_fallbacks: usize,
        pub cross_volume_fallback: bool,
        pub pool_wait_ms: u64,
    }

    impl WrapTelemetry {
        pub fn emit_stderr(&self) {
            eprintln!(
                "WTCACHE_TELEMETRY {{\"mode\":\"{}\",\"status\":\"{}\",\"key\":\"{}\",\"cas_hit\":{},\"flight_coalesced\":{},\"hardlinks\":{},\"copy_fallbacks\":{},\"cross_volume_fallback\":{},\"pool_wait_ms\":{}}}",
                self.mode,
                self.status,
                json_escape(&self.key),
                self.cas_hit,
                self.flight_coalesced,
                self.hardlinks,
                self.copy_fallbacks,
                self.cross_volume_fallback,
                self.pool_wait_ms
            );
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum WrapBypassReason {
        BuildScript,
        OutDir,
        UnhashableInput,
    }

    impl WrapBypassReason {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::BuildScript => "bypass_build_script",
                Self::OutDir => "bypass_out_dir",
                Self::UnhashableInput => "bypass_unhashable_input",
            }
        }
    }

    pub fn extract_crate_name(rustc_args: &[String]) -> Option<&str> {
        let mut crate_name = None;
        let mut i = 0;
        while i < rustc_args.len() {
            match rustc_args[i].as_str() {
                "--crate-name" if i + 1 < rustc_args.len() => {
                    crate_name = Some(rustc_args[i + 1].as_str());
                    i += 2;
                    continue;
                }
                s if s.starts_with("--crate-name=") => {
                    crate_name = Some(&s["--crate-name=".len()..]);
                }
                _ => {}
            }
            i += 1;
        }
        crate_name
    }

    pub fn detect_wrap_bypass(
        rustc_args: &[String],
        out_dir_env: Option<&str>,
    ) -> Option<WrapBypassReason> {
        if let Some(name) = extract_crate_name(rustc_args) {
            if name == "build_script_build" || name.starts_with("build_script_") {
                return Some(WrapBypassReason::BuildScript);
            }
        }
        if out_dir_env.is_some_and(|v| !v.trim().is_empty()) {
            return Some(WrapBypassReason::OutDir);
        }
        None
    }

    pub fn is_non_cacheable_rustc_query(rustc_args: &[String]) -> bool {
        rustc_args.iter().any(|a| {
            matches!(
                a.as_str(),
                "-vV" | "-V" | "--version" | "--help" | "--print" | "-"
            ) || a.starts_with("--print=")
        })
    }

    pub fn parse_wrap_output_spec(rustc_args: &[String]) -> Option<WrapOutputSpec> {
        let (mut crate_name, mut out_dir, mut explicit_file) = (None, None, None);
        let mut target_triple = "host".to_string();
        let mut i = 0;
        while i < rustc_args.len() {
            match rustc_args[i].as_str() {
                "--crate-name" if i + 1 < rustc_args.len() => {
                    crate_name = Some(rustc_args[i + 1].clone());
                    i += 2;
                    continue;
                }
                "--out-dir" if i + 1 < rustc_args.len() => {
                    out_dir = Some(PathBuf::from(&rustc_args[i + 1]));
                    i += 2;
                    continue;
                }
                "-o" if i + 1 < rustc_args.len() => {
                    explicit_file = Some(PathBuf::from(&rustc_args[i + 1]));
                    i += 2;
                    continue;
                }
                "--target" if i + 1 < rustc_args.len() => {
                    target_triple = rustc_args[i + 1].clone();
                    i += 2;
                    continue;
                }
                s if s.starts_with("--crate-name=") => {
                    crate_name = Some(s["--crate-name=".len()..].to_string());
                }
                s if s.starts_with("--out-dir=") => {
                    out_dir = Some(PathBuf::from(&s["--out-dir=".len()..]));
                }
                _ => {}
            }
            i += 1;
        }
        let name = crate_name?;
        let dir = out_dir.or_else(|| {
            explicit_file
                .as_ref()
                .and_then(|p| p.parent().map(Path::to_path_buf))
                .map(|p| {
                    if p.as_os_str().is_empty() {
                        PathBuf::from(".")
                    } else {
                        p
                    }
                })
        })?;
        let profile = env::var("PROFILE").unwrap_or_else(|_| "agent-test".to_string());
        Some(WrapOutputSpec {
            out_dir: dir,
            explicit_file,
            crate_name: name,
            profile,
            target_triple,
        })
    }

    pub fn snapshot_dir_files(dir: &Path) -> BTreeMap<String, (u64, u128)> {
        let mut out = BTreeMap::new();
        let Ok(entries) = fs::read_dir(dir) else {
            return out;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if let Ok(meta) = fs::metadata(&path) {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos())
                    .unwrap_or(0);
                out.insert(name.to_string(), (meta.len(), mtime));
            }
        }
        out
    }

    pub fn manifest_key_for(flight_digest: &str) -> String {
        format!("wrap:{flight_digest}:manifest")
    }

    fn file_key_for(flight_digest: &str, name: &str) -> String {
        format!("wrap:{flight_digest}:file:{name}")
    }

    fn parse_manifest(text: &str) -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.contains('/') && !l.contains('\\') && !l.contains(".."))
            .map(str::to_string)
            .collect()
    }

    fn now_nanos() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    }

    pub fn restore_wrap_outputs(
        cas: &CasStore,
        flight_digest: &str,
        spec: &WrapOutputSpec,
        tel: &mut WrapTelemetry,
    ) -> io::Result<bool> {
        let Some(manifest_bytes) = cas.read_bytes(&manifest_key_for(flight_digest))? else {
            return Ok(false);
        };
        let manifest_text = String::from_utf8_lossy(&manifest_bytes);
        let names = parse_manifest(&manifest_text);
        if names.is_empty() {
            return Ok(false);
        }
        let mut restored_any = false;
        for name in &names {
            let dest = if let Some(ref explicit) = spec.explicit_file {
                if names.len() == 1 {
                    explicit.clone()
                } else {
                    spec.out_dir.join(name)
                }
            } else {
                spec.out_dir.join(name)
            };
            let Some(mat) = cas.materialize(&file_key_for(flight_digest, name), &dest)? else {
                return Ok(false);
            };
            restored_any = true;
            match mat.mode {
                MaterializeMode::HardLink => tel.hardlinks += 1,
                MaterializeMode::CopyFallback => {
                    tel.copy_fallbacks += 1;
                    tel.cross_volume_fallback = true;
                }
            }
        }
        Ok(restored_any)
    }

    pub fn store_wrap_outputs(
        cas: &CasStore,
        flight_digest: &str,
        spec: &WrapOutputSpec,
        before: &BTreeMap<String, (u64, u128)>,
    ) -> io::Result<bool> {
        let meta = CasPutMeta {
            crate_name: spec.crate_name.clone(),
            profile: spec.profile.clone(),
            target_triple: spec.target_triple.clone(),
        };
        let mut stored_names = Vec::new();
        if let Some(ref explicit) = spec.explicit_file {
            if explicit.is_file() {
                let name = explicit
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("artifact")
                    .to_string();
                cas.put_file(&file_key_for(flight_digest, &name), explicit, &meta)?;
                stored_names.push(name);
            }
        } else {
            for (name, sig) in snapshot_dir_files(&spec.out_dir) {
                if before.get(&name) == Some(&sig) {
                    continue;
                }
                let path = spec.out_dir.join(&name);
                if path.is_file() {
                    cas.put_file(&file_key_for(flight_digest, &name), &path, &meta)?;
                    stored_names.push(name);
                }
            }
        }
        if stored_names.is_empty() {
            return Ok(false);
        }
        stored_names.sort();
        let tmp = cas.root().join("tmp").join(format!(
            "mf-put-{}-{}.tmp",
            std::process::id(),
            now_nanos()
        ));
        fs::write(&tmp, stored_names.join("\n"))?;
        let put_res = cas.put_file(&manifest_key_for(flight_digest), &tmp, &meta);
        let _ = fs::remove_file(&tmp);
        put_res?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_budget_respects_cpu_memory_and_caps() {
        assert_eq!(
            compute_dynamic_budget(&PoolBudgetConfig {
                available_cpus: 16,
                total_memory_mib: Some(6144),
                per_rustc_mem_mib: 1024,
                min_tokens: 1,
                max_tokens: None,
                lease_secs: 60,
            }),
            6
        );
        assert_eq!(
            compute_dynamic_budget(&PoolBudgetConfig {
                available_cpus: 16,
                total_memory_mib: Some(65536),
                per_rustc_mem_mib: 1024,
                min_tokens: 1,
                max_tokens: Some(4),
                lease_secs: 60,
            }),
            4
        );
        assert_eq!(
            compute_dynamic_budget(&PoolBudgetConfig {
                available_cpus: 1,
                total_memory_mib: Some(256),
                per_rustc_mem_mib: 1024,
                min_tokens: 1,
                max_tokens: None,
                lease_secs: 60,
            }),
            1
        );
    }

    #[test]
    fn token_pool_enforces_ceiling_and_reclaims_expired_slot() {
        let dir = std::env::temp_dir().join(format!(
            "cwc-pool-test-{}-{}",
            std::process::id(),
            unix_now_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        let pool = TokenPool::open(
            &dir,
            &PoolBudgetConfig {
                available_cpus: 2,
                total_memory_mib: None,
                per_rustc_mem_mib: 1024,
                min_tokens: 1,
                max_tokens: Some(2),
                lease_secs: 60,
            },
        )
        .unwrap();

        let p0 = pool.try_acquire().unwrap().expect("slot 0");
        let p1 = pool.try_acquire().unwrap().expect("slot 1");
        assert!(pool.try_acquire().unwrap().is_none());
        let snap = pool.snapshot().unwrap();
        assert_eq!(snap.active_slots, 2);
        assert_eq!(snap.free_slots, 0);

        drop(p0);
        assert_eq!(pool.snapshot().unwrap().free_slots, 1);
        let _p0_again = pool.try_acquire().unwrap().expect("reclaimed slot 0");
        drop(p1);
        fs::write(
            pool.slot_path(1),
            "owner=stale\npid=999999\nexpires_unix=1\n",
        )
        .unwrap();
        let p_expired = pool.try_acquire().unwrap().expect("expired slot reclaimed");
        assert_eq!(p_expired.slot_index(), 1);
        p_expired.heartbeat().unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detect_wrap_bypass_covers_build_script_and_out_dir() {
        use wrap::{detect_wrap_bypass, WrapBypassReason};
        let args = |xs: &[&str]| xs.iter().map(|s| (*s).to_string()).collect::<Vec<_>>();
        assert_eq!(
            detect_wrap_bypass(&args(&["--crate-name", "build_script_build"]), None),
            Some(WrapBypassReason::BuildScript)
        );
        assert_eq!(
            detect_wrap_bypass(&args(&["--crate-name", "build_script_custom"]), None),
            Some(WrapBypassReason::BuildScript)
        );
        assert_eq!(
            detect_wrap_bypass(&args(&["--crate-name=build_script_build"]), None),
            Some(WrapBypassReason::BuildScript)
        );
        assert_eq!(
            detect_wrap_bypass(&args(&["--crate-name", "normal"]), Some("/tmp/out")),
            Some(WrapBypassReason::OutDir)
        );
        assert_eq!(
            detect_wrap_bypass(&args(&["--crate-name", "normal"]), Some("   ")),
            None
        );
        assert_eq!(
            detect_wrap_bypass(&args(&["--crate-name", "normal"]), None),
            None
        );
    }
}
