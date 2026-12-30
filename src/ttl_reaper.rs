//! Short-TTL session `target/` and unreferenced CAS object reaper.
//!
//! Spares live PID-locked sessions (verifying OS process start-time markers to
//! defend against PID reuse and failing closed when identity is unreadable),
//! keep markers, and objects inside the grace window.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Observed liveness and start-time identity for a lock owner PID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessState {
    Alive { start_time: Option<String> },
    Dead,
    Unknown,
}

/// Pluggable OS process probe enabling deterministic unit testing of PID-reuse defense.
pub trait ProcessInspector {
    fn inspect(&self, pid: u32) -> ProcessState;
}

/// Default cross-platform process inspector using OS primitives (zero external dependencies).
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProcessInspector;

impl ProcessInspector for SystemProcessInspector {
    fn inspect(&self, pid: u32) -> ProcessState {
        inspect_system_process(pid)
    }
}

/// Returns the current process start-time identity string when readable from the OS.
pub fn current_process_start_time() -> Option<String> {
    match inspect_system_process(std::process::id()) {
        ProcessState::Alive { start_time } => start_time,
        _ => None,
    }
}

/// Writes a PID + start-time `.wtcache.lock` marker inside `session_dir` for safe reaping.
pub fn write_session_lock(session_dir: &Path) -> io::Result<()> {
    fs::create_dir_all(session_dir)?;
    let pid = std::process::id();
    let now = unix_now_secs();
    let mut body = format!("pid={pid}\ncreated_unix={now}\n");
    if let Some(start) = current_process_start_time() {
        body.push_str(&format!("start_time={start}\n"));
    }
    fs::write(session_dir.join(".wtcache.lock"), body)
}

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
            dry_run: true,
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
    pub skipped_unverified_locks: usize,
    pub reclaimed_stale_locks: usize,
}

impl ReapReport {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"dry_run\":{},\"sessions_removed\":{},\"entries_removed\":{},\"objects_removed\":{},\"bytes_reclaimed\":{},\"skipped_active\":{},\"skipped_unverified_locks\":{},\"reclaimed_stale_locks\":{}}}",
            self.dry_run,
            self.sessions_removed,
            self.entries_removed,
            self.objects_removed,
            self.bytes_reclaimed,
            self.skipped_active,
            self.skipped_unverified_locks,
            self.reclaimed_stale_locks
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
    reap_cas_and_sessions_with_inspector(cas_root, sessions_root, policy, &SystemProcessInspector)
}

/// Same as [`reap_cas_and_sessions`], using a caller-supplied [`ProcessInspector`].
pub fn reap_cas_and_sessions_with_inspector(
    cas_root: &Path,
    sessions_root: Option<&Path>,
    policy: &ReapPolicy,
    inspector: &dyn ProcessInspector,
) -> io::Result<ReapReport> {
    let mut report = ReapReport {
        dry_run: policy.dry_run,
        ..ReapReport::default()
    };

    if let Some(root) = sessions_root {
        reap_sessions(root, policy, inspector, &mut report)?;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockCheck {
    NoLock,
    Active,
    UnverifiedFailClosed,
    StaleOwnerDeadOrReused,
}

fn check_session_lock(lock_file: &Path, inspector: &dyn ProcessInspector) -> LockCheck {
    if !lock_file.exists() {
        return LockCheck::NoLock;
    }
    let Ok(text) = fs::read_to_string(lock_file) else {
        return LockCheck::UnverifiedFailClosed;
    };
    let Some(pid) = parse_lock_pid(&text) else {
        return LockCheck::UnverifiedFailClosed;
    };
    let Some(recorded_start) = parse_lock_start_time(&text) else {
        // Without a recorded start-time marker, PID reuse cannot be ruled out: fail closed.
        return LockCheck::UnverifiedFailClosed;
    };
    match inspector.inspect(pid) {
        ProcessState::Dead => LockCheck::StaleOwnerDeadOrReused,
        ProcessState::Alive {
            start_time: Some(live_start),
        } if live_start != recorded_start => LockCheck::StaleOwnerDeadOrReused,
        ProcessState::Alive {
            start_time: Some(_),
        } => LockCheck::Active,
        ProcessState::Alive { start_time: None } | ProcessState::Unknown => {
            LockCheck::UnverifiedFailClosed
        }
    }
}

fn parse_lock_pid(text: &str) -> Option<u32> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(val) = trimmed.strip_prefix("pid=") {
            return val.trim().parse::<u32>().ok().filter(|&p| p > 0);
        }
    }
    let first = text.trim();
    if first.chars().all(|c| c.is_ascii_digit()) && !first.is_empty() {
        return first.parse::<u32>().ok().filter(|&p| p > 0);
    }
    None
}

fn parse_lock_start_time(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(val) = line.trim().strip_prefix("start_time=") {
            let clean = val.trim();
            if !clean.is_empty() {
                return Some(clean.to_string());
            }
        }
    }
    None
}

fn has_keep_marker(dir: &Path) -> bool {
    [".keep", ".wtcache.keep", ".delivered-v1"]
        .iter()
        .any(|name| dir.join(name).exists())
}

fn reap_sessions(
    root: &Path,
    policy: &ReapPolicy,
    inspector: &dyn ProcessInspector,
    report: &mut ReapReport,
) -> io::Result<()> {
    if !root.is_dir() {
        return Ok(());
    }
    for item in fs::read_dir(root)? {
        let path = item?.path();
        if !path.is_dir() {
            continue;
        }
        if has_keep_marker(&path) {
            report.skipped_active += 1;
            continue;
        }
        let lock_state = check_session_lock(&path.join(".wtcache.lock"), inspector);
        match lock_state {
            LockCheck::Active => {
                report.skipped_active += 1;
                continue;
            }
            LockCheck::UnverifiedFailClosed => {
                report.skipped_active += 1;
                report.skipped_unverified_locks += 1;
                continue;
            }
            LockCheck::NoLock | LockCheck::StaleOwnerDeadOrReused => {}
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
        if lock_state == LockCheck::StaleOwnerDeadOrReused {
            report.reclaimed_stale_locks += 1;
        }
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

#[cfg(windows)]
fn inspect_system_process(pid: u32) -> ProcessState {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> *mut c_void;
        fn GetExitCodeProcess(process: *mut c_void, exit_code: *mut u32) -> i32;
        fn GetProcessTimes(
            process: *mut c_void,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_INVALID_PARAMETER: i32 = 87;

    // SAFETY: valid pointers for the duration of the FFI calls; handle is closed immediately.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return match io::Error::last_os_error().raw_os_error() {
                Some(ERROR_INVALID_PARAMETER) => ProcessState::Dead,
                Some(ERROR_ACCESS_DENIED) => ProcessState::Alive { start_time: None },
                _ => ProcessState::Unknown,
            };
        }
        let mut exit_code = 0u32;
        let got_exit = GetExitCodeProcess(handle, &mut exit_code);
        if got_exit != 0 && exit_code != STILL_ACTIVE {
            CloseHandle(handle);
            return ProcessState::Dead;
        }
        let mut creation = FileTime::default();
        let mut exit = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let got_times = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        CloseHandle(handle);
        if got_times != 0 {
            let ticks = (u64::from(creation.high) << 32) | u64::from(creation.low);
            ProcessState::Alive {
                start_time: Some(ticks.to_string()),
            }
        } else {
            ProcessState::Alive { start_time: None }
        }
    }
}

#[cfg(unix)]
fn inspect_system_process(pid: u32) -> ProcessState {
    let stat_path = format!("/proc/{pid}/stat");
    if let Ok(text) = fs::read_to_string(&stat_path) {
        if let Some(rparen) = text.rfind(')') {
            let fields: Vec<&str> = text[rparen + 1..].split_whitespace().collect();
            if let Some(state_ch) = fields.first().copied() {
                if state_ch == "Z" {
                    return ProcessState::Dead;
                }
            }
            // Field 22 in /proc/<pid>/stat (index 19 after comm + ')') is starttime in clock ticks.
            let start_time = fields.get(19).map(|s| (*s).to_string());
            return ProcessState::Alive { start_time };
        }
        return ProcessState::Alive { start_time: None };
    }
    if Path::new("/proc").is_dir() {
        return ProcessState::Dead;
    }
    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    // SAFETY: signal 0 performs existence/permission check without sending a signal.
    let rc = unsafe { kill(pid as i32, 0) };
    if rc == 0 {
        ProcessState::Alive { start_time: None }
    } else {
        match io::Error::last_os_error().raw_os_error() {
            Some(3) => ProcessState::Dead,                       // ESRCH
            Some(1) => ProcessState::Alive { start_time: None }, // EPERM
            _ => ProcessState::Unknown,
        }
    }
}

#[cfg(not(any(windows, unix)))]
fn inspect_system_process(_pid: u32) -> ProcessState {
    ProcessState::Unknown
}

pub(crate) fn extract_json_string(text: &str, field: &str) -> Option<String> {
    let needle = format!("\"{field}\":\"");
    let start = text.find(&needle)? + needle.len();
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if i + 1 < bytes.len() => {
                i += 1;
                match bytes[i] {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => out.push(other as char),
                }
            }
            b'"' => return Some(out),
            b => out.push(b as char),
        }
        i += 1;
    }
    None
}

pub(crate) fn extract_json_u64(text: &str, field: &str) -> Option<u64> {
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
