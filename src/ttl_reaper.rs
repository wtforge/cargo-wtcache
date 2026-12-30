//! Short-TTL session `target/` and unreferenced CAS object reaper.
//!
//! Spares live PID-locked sessions and objects inside the grace window so
//! concurrent builds are never raced or deleted.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Configurable TTL thresholds for safe short-TTL cache reclamation.
#[derive(Debug, Clone)]
pub struct ReapPolicy {
    pub session_ttl_secs: u64,
    pub cas_ttl_secs: u64,
    pub grace_secs: u64,
    pub dry_run: bool,
    pub now_unix: u64,
}

impl Default for ReapPolicy {
    fn default() -> Self {
        Self {
            session_ttl_secs: 1800,
            cas_ttl_secs: 86_400,
            grace_secs: 300,
            dry_run: false,
            now_unix: unix_now_secs(),
        }
    }
}

/// Summary report returned after a reap pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReapReport {
    pub dry_run: bool,
    pub sessions_removed: usize,
    pub entries_removed: usize,
    pub objects_removed: usize,
    pub bytes_reclaimed: u64,
    pub skipped_active: usize,
}

impl ReapReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"dry_run\":{},\"sessions_removed\":{},\"entries_removed\":{},\"objects_removed\":{},\"bytes_reclaimed\":{},\"skipped_active\":{}}}",
            self.dry_run,
            self.sessions_removed,
            self.entries_removed,
            self.objects_removed,
            self.bytes_reclaimed,
            self.skipped_active
        )
    }
}

/// Reclaims expired session directories under `sessions_root` (if supplied),
/// expired CAS entry metadata, and unreferenced CAS objects older than `grace_secs`.
pub fn reap_cas_and_sessions(
    cas_root: &Path,
    sessions_root: Option<&Path>,
    policy: &ReapPolicy,
) -> io::Result<ReapReport> {
    let mut report = ReapReport {
        dry_run: policy.dry_run,
        ..ReapReport::default()
    };

    if let Some(root) = sessions_root {
        reap_sessions(root, policy, &mut report)?;
    }
    let live_objects = reap_entries(&cas_root.join("entries"), policy, &mut report)?;
    reap_orphan_objects(
        &cas_root.join("objects"),
        &live_objects,
        policy,
        &mut report,
    )?;
    Ok(report)
}

fn reap_sessions(root: &Path, policy: &ReapPolicy, report: &mut ReapReport) -> io::Result<()> {
    if !root.is_dir() {
        return Ok(());
    }
    for item in fs::read_dir(root)? {
        let path = item?.path();
        if !path.is_dir() {
            continue;
        }
        let lock_file = path.join(".wtcache.lock");
        if lock_file.is_file() {
            report.skipped_active += 1;
            continue;
        }
        let age = dir_age_secs(&path, policy.now_unix);
        if age < policy.session_ttl_secs {
            report.skipped_active += 1;
            continue;
        }
        let bytes = dir_size_bytes(&path);
        if !policy.dry_run {
            clear_readonly_recursive(&path);
            fs::remove_dir_all(&path)?;
        }
        report.sessions_removed += 1;
        report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(bytes);
    }
    Ok(())
}

fn reap_entries(
    entries_dir: &Path,
    policy: &ReapPolicy,
    report: &mut ReapReport,
) -> io::Result<BTreeSet<String>> {
    let mut live_objects = BTreeSet::new();
    if !entries_dir.is_dir() {
        return Ok(live_objects);
    }
    for item in fs::read_dir(entries_dir)? {
        let path = item?.path();
        if path.extension().and_then(|s| s.to_str()) != Some("meta") {
            continue;
        }
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let Some(sha) = extract_json_string(&text, "sha256") else {
            continue;
        };
        let last_access = extract_json_u64(&text, "last_accessed_unix")
            .or_else(|| extract_json_u64(&text, "created_at_unix"))
            .unwrap_or(policy.now_unix);
        let age = policy.now_unix.saturating_sub(last_access);
        if age >= policy.cas_ttl_secs {
            if !policy.dry_run {
                let _ = fs::remove_file(&path);
            }
            report.entries_removed += 1;
        } else {
            live_objects.insert(sha);
        }
    }
    Ok(live_objects)
}

fn reap_orphan_objects(
    objects_dir: &Path,
    live_objects: &BTreeSet<String>,
    policy: &ReapPolicy,
    report: &mut ReapReport,
) -> io::Result<()> {
    if !objects_dir.is_dir() {
        return Ok(());
    }
    for shard in fs::read_dir(objects_dir)? {
        let shard_path = shard?.path();
        if !shard_path.is_dir() {
            continue;
        }
        for obj in fs::read_dir(shard_path)? {
            let path = obj?.path();
            if !path.is_file() {
                continue;
            }
            let name = match path.file_name().and_then(|s| s.to_str()) {
                Some(n) => n,
                None => continue,
            };
            if live_objects.contains(name) {
                continue;
            }
            let age = file_age_secs(&path, policy.now_unix);
            if age < policy.grace_secs {
                continue;
            }
            let len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if !policy.dry_run {
                make_writable(&path);
                fs::remove_file(&path)?;
            }
            report.objects_removed += 1;
            report.bytes_reclaimed = report.bytes_reclaimed.saturating_add(len);
        }
    }
    Ok(())
}

fn dir_age_secs(path: &Path, now_unix: u64) -> u64 {
    let modified = fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(now_unix);
    now_unix.saturating_sub(modified)
}

fn file_age_secs(path: &Path, now_unix: u64) -> u64 {
    dir_age_secs(path, now_unix)
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                total = total.saturating_add(dir_size_bytes(&p));
            } else if let Ok(m) = fs::metadata(&p) {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

fn make_writable(path: &Path) {
    if let Ok(m) = fs::metadata(path) {
        let mut perms = m.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            perms.set_mode(perms.mode() | 0o200);
        }
        #[cfg(not(unix))]
        {
            // On Windows, set_readonly(false) clears only the read-only file attribute.
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
        }
        let _ = fs::set_permissions(path, perms);
    }
}

fn clear_readonly_recursive(path: &Path) {
    if let Ok(entries) = fs::read_dir(path) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                clear_readonly_recursive(&p);
            } else {
                make_writable(&p);
            }
        }
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn extract_json_string(text: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\":\"");
    let start = text.find(&needle)? + needle.len();
    let end = text[start..].find('"')?;
    Some(text[start..start + end].to_string())
}

fn extract_json_u64(text: &str, field: &str) -> Option<u64> {
    let needle = format!("\"{field}\":");
    let start = text.find(&needle)? + needle.len();
    let digits: String = text[start..]
        .chars()
        .skip_while(|c| c.is_ascii_whitespace())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reaper_removes_expired_and_spares_locked_and_grace_objects() {
        let base = std::env::temp_dir().join(format!(
            "cwc-reap-test-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = fs::remove_dir_all(&base);
        let cas = base.join("cas");
        let sessions = base.join("sessions");
        fs::create_dir_all(cas.join("entries")).unwrap();
        fs::create_dir_all(cas.join("objects/aa")).unwrap();
        fs::create_dir_all(sessions.join("active")).unwrap();
        fs::create_dir_all(sessions.join("stale")).unwrap();

        fs::write(sessions.join("active/.wtcache.lock"), "pid=1\n").unwrap();
        fs::write(sessions.join("stale/output.bin"), vec![1u8; 512]).unwrap();
        fs::write(cas.join("objects/aa/aaold"), vec![2u8; 256]).unwrap();
        fs::write(
            cas.join("entries/old.meta"),
            "{\"key\":\"old\",\"sha256\":\"aaold\",\"size_bytes\":256,\"created_at_unix\":1,\"last_accessed_unix\":1}",
        )
        .unwrap();

        let now = unix_now_secs() + 10_000;
        let dry = reap_cas_and_sessions(
            &cas,
            Some(&sessions),
            &ReapPolicy {
                session_ttl_secs: 60,
                cas_ttl_secs: 60,
                grace_secs: 60,
                dry_run: true,
                now_unix: now,
            },
        )
        .unwrap();
        assert_eq!(dry.sessions_removed, 1);
        assert_eq!(dry.entries_removed, 1);
        assert_eq!(dry.objects_removed, 1);
        assert!(sessions.join("stale").is_dir());

        let applied = reap_cas_and_sessions(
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
        assert_eq!(applied.sessions_removed, 1);
        assert_eq!(applied.entries_removed, 1);
        assert_eq!(applied.objects_removed, 1);
        assert!(sessions.join("active").is_dir());
        assert!(!sessions.join("stale").exists());
        assert!(!cas.join("objects/aa/aaold").exists());

        let _ = fs::remove_dir_all(&base);
    }
}
