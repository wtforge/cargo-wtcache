//! Read-only SHA-256 content-addressed artifact store with NTFS/POSIX hard-link
//! materialization and an extensible [`CasBackend`] trait for future L2 backends.
//!
//! Pure `std`, zero external dependencies, zero hardcoded machine paths.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json_escape as escape_json;
use crate::ttl_reaper::{extract_json_string, extract_json_u64};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    bit_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            bit_len: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bit_len = self.bit_len.wrapping_add((data.len() as u64) * 8);
        while !data.is_empty() {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
    }

    fn finalize(mut self) -> String {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            for b in &mut self.buf[self.buf_len..] {
                *b = 0;
            }
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        for b in &mut self.buf[self.buf_len..56] {
            *b = 0;
        }
        self.buf[56..64].copy_from_slice(&self.bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut hex = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{word:08x}");
        }
        hex
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

/// Computes lowercase hex SHA-256 of an in-memory byte slice.
pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize()
}

/// Streams a file and computes its lowercase hex SHA-256 digest.
pub fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize())
}

/// Mechanism used when placing a CAS artifact into a session target directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaterializeMode {
    HardLink,
    CopyFallback,
}

impl MaterializeMode {
    pub fn as_str(self) -> &'static str {
        match self {
            MaterializeMode::HardLink => "hardlink",
            MaterializeMode::CopyFallback => "copy_fallback",
        }
    }
}

/// Caller-supplied descriptors saved alongside a CAS entry.
#[derive(Debug, Clone, Default)]
pub struct CasPutMeta {
    pub crate_name: String,
    pub profile: String,
    pub target_triple: String,
}

/// Stored metadata for one logical cache key pointing to an immutable SHA-256 object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasMetadata {
    pub key: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub created_at_unix: u64,
    pub last_accessed_unix: u64,
    pub crate_name: String,
    pub profile: String,
    pub target_triple: String,
}

impl CasMetadata {
    pub fn to_json(&self) -> String {
        format!(
            "{{\"key\":\"{}\",\"sha256\":\"{}\",\"size_bytes\":{},\"created_at_unix\":{},\"last_accessed_unix\":{},\"crate_name\":\"{}\",\"profile\":\"{}\",\"target_triple\":\"{}\"}}",
            escape_json(&self.key),
            escape_json(&self.sha256),
            self.size_bytes,
            self.created_at_unix,
            self.last_accessed_unix,
            escape_json(&self.crate_name),
            escape_json(&self.profile),
            escape_json(&self.target_triple)
        )
    }

    pub fn from_json(text: &str) -> Option<Self> {
        Some(Self {
            key: extract_json_string(text, "key")?,
            sha256: extract_json_string(text, "sha256")?,
            size_bytes: extract_json_u64(text, "size_bytes")?,
            created_at_unix: extract_json_u64(text, "created_at_unix")?,
            last_accessed_unix: extract_json_u64(text, "last_accessed_unix")?,
            crate_name: extract_json_string(text, "crate_name").unwrap_or_default(),
            profile: extract_json_string(text, "profile").unwrap_or_default(),
            target_triple: extract_json_string(text, "target_triple").unwrap_or_default(),
        })
    }
}

/// Result returned from inserting an artifact into a CAS backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasPutResult {
    pub key: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub object_path: PathBuf,
    pub deduplicated: bool,
}

/// Result returned from materializing a cached artifact into a session target path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasMaterializeResult {
    pub key: String,
    pub sha256: String,
    pub size_bytes: u64,
    pub mode: MaterializeMode,
    pub bytes_saved: u64,
    pub out_path: PathBuf,
}

/// Aggregate disk-deduplication statistics for a CAS root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CasStats {
    pub object_count: usize,
    pub entry_count: usize,
    pub unique_bytes: u64,
    pub logical_bytes: u64,
}

impl CasStats {
    pub fn dedup_ratio(&self) -> f64 {
        if self.unique_bytes == 0 {
            1.0
        } else {
            self.logical_bytes as f64 / self.unique_bytes as f64
        }
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"object_count\":{},\"entry_count\":{},\"unique_bytes\":{},\"logical_bytes\":{},\"dedup_ratio\":{:.3}}}",
            self.object_count,
            self.entry_count,
            self.unique_bytes,
            self.logical_bytes,
            self.dedup_ratio()
        )
    }
}

/// Extensible backend contract allowing Wave 2 L2 LAN/S3/HTTP shared caches to plug in
/// alongside the default L1 read-only hard-link [`CasStore`] without changing callers.
pub trait CasBackend {
    fn get(&self, key: &str, out_path: &Path) -> io::Result<Option<CasMaterializeResult>>;
    fn put(&self, key: &str, src_path: &Path, meta: &CasPutMeta) -> io::Result<CasPutResult>;
    fn has_batch(&self, keys: &[String]) -> io::Result<Vec<bool>>;

    /// Negative-lookup hint (defaults to `true` for exact L1 stores).
    fn bloom_hint(&self, key: &str) -> bool {
        let _ = key;
        true
    }

    /// Returns the current content ETag (SHA-256 hex) if present and distinct from `expected_etag`.
    fn etag_sync(&self, key: &str, expected_etag: Option<&str>) -> io::Result<Option<String>>;
}

/// Local read-only content-addressed store backed by NTFS/POSIX hard links.
#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
}

impl CasStore {
    pub fn open(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root.join("objects"))?;
        fs::create_dir_all(root.join("entries"))?;
        fs::create_dir_all(root.join("tmp"))?;
        Ok(Self {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn object_path(&self, sha256: &str) -> PathBuf {
        let prefix = if sha256.len() >= 2 {
            &sha256[..2]
        } else {
            "00"
        };
        self.root.join("objects").join(prefix).join(sha256)
    }

    pub fn entry_path(&self, key: &str) -> PathBuf {
        let key_hash = sha256_bytes(key.as_bytes());
        self.root.join("entries").join(format!("{key_hash}.meta"))
    }

    pub fn put_file(
        &self,
        key: &str,
        src_path: &Path,
        meta: &CasPutMeta,
    ) -> io::Result<CasPutResult> {
        let size_bytes = fs::metadata(src_path)?.len();
        let digest = sha256_file(src_path)?;
        let obj_path = self.object_path(&digest);
        let obj_parent = obj_path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid object path"))?;
        fs::create_dir_all(obj_parent)?;

        let deduplicated = if obj_path.is_file() {
            true
        } else {
            let tmp = self.next_tmp_path("obj");
            fs::copy(src_path, &tmp)?;
            set_readonly(&tmp, true);
            match fs::rename(&tmp, &obj_path) {
                Ok(()) => false,
                Err(_) if obj_path.is_file() => {
                    let _ = remove_file_even_readonly(&tmp);
                    true
                }
                Err(err) => {
                    let _ = remove_file_even_readonly(&tmp);
                    return Err(err);
                }
            }
        };

        let now = unix_now_secs();
        let record = CasMetadata {
            key: key.to_string(),
            sha256: digest.clone(),
            size_bytes,
            created_at_unix: now,
            last_accessed_unix: now,
            crate_name: meta.crate_name.clone(),
            profile: meta.profile.clone(),
            target_triple: meta.target_triple.clone(),
        };
        let entry_tmp = self.next_tmp_path("meta");
        write_atomic_file(
            &entry_tmp,
            &self.entry_path(key),
            record.to_json().as_bytes(),
        )?;

        Ok(CasPutResult {
            key: key.to_string(),
            sha256: digest,
            size_bytes,
            object_path: obj_path,
            deduplicated,
        })
    }

    pub fn get_metadata(&self, key: &str) -> io::Result<Option<CasMetadata>> {
        let path = self.entry_path(key);
        if !path.is_file() {
            return Ok(None);
        }
        let text = fs::read_to_string(path)?;
        Ok(CasMetadata::from_json(&text))
    }

    pub fn materialize(
        &self,
        key: &str,
        out_path: &Path,
    ) -> io::Result<Option<CasMaterializeResult>> {
        let Some(mut meta) = self.get_metadata(key)? else {
            return Ok(None);
        };
        let obj_path = self.object_path(&meta.sha256);
        if !obj_path.is_file() {
            return Ok(None);
        }
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if out_path.exists() {
            remove_file_even_readonly(out_path)?;
        }

        let mode = match fs::hard_link(&obj_path, out_path) {
            Ok(()) => MaterializeMode::HardLink,
            Err(_) => {
                let tmp = out_path.with_extension(format!(
                    "wtcache-tmp-{}-{}",
                    std::process::id(),
                    TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
                ));
                fs::copy(&obj_path, &tmp)?;
                set_readonly(&tmp, true);
                if let Err(err) = fs::rename(&tmp, out_path) {
                    let _ = remove_file_even_readonly(&tmp);
                    return Err(err);
                }
                MaterializeMode::CopyFallback
            }
        };

        meta.last_accessed_unix = unix_now_secs();
        let entry_tmp = self.next_tmp_path("meta");
        let _ = write_atomic_file(&entry_tmp, &self.entry_path(key), meta.to_json().as_bytes());
        let bytes_saved = if mode == MaterializeMode::HardLink {
            meta.size_bytes
        } else {
            0
        };
        Ok(Some(CasMaterializeResult {
            key: key.to_string(),
            sha256: meta.sha256,
            size_bytes: meta.size_bytes,
            mode,
            bytes_saved,
            out_path: out_path.to_path_buf(),
        }))
    }

    pub fn stats(&self) -> io::Result<CasStats> {
        let mut entry_count = 0usize;
        let mut logical_bytes = 0u64;
        let mut seen_objects = BTreeSet::new();
        let entries_dir = self.root.join("entries");
        if entries_dir.is_dir() {
            for item in fs::read_dir(entries_dir)? {
                let path = item?.path();
                if path.extension().and_then(|s| s.to_str()) != Some("meta") {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&path) {
                    if let Some(meta) = CasMetadata::from_json(&text) {
                        entry_count += 1;
                        logical_bytes = logical_bytes.saturating_add(meta.size_bytes);
                        seen_objects.insert(meta.sha256);
                    }
                }
            }
        }

        let mut object_count = 0usize;
        let mut unique_bytes = 0u64;
        let obj_dir = self.root.join("objects");
        if obj_dir.is_dir() {
            for shard in fs::read_dir(obj_dir)? {
                let shard_path = shard?.path();
                if !shard_path.is_dir() {
                    continue;
                }
                for obj in fs::read_dir(shard_path)? {
                    let p = obj?.path();
                    if p.is_file() {
                        object_count += 1;
                        if let Ok(m) = fs::metadata(&p) {
                            unique_bytes = unique_bytes.saturating_add(m.len());
                        }
                    }
                }
            }
        }
        let _ = seen_objects;
        Ok(CasStats {
            object_count,
            entry_count,
            unique_bytes,
            logical_bytes,
        })
    }

    /// Returns `true` when `other_path` resides on the same filesystem volume as this CAS root,
    /// enabling zero-copy hard-link materialization.
    pub fn is_same_volume(&self, other_path: &Path) -> io::Result<bool> {
        same_volume(&self.root, other_path)
    }

    fn next_tmp_path(&self, tag: &str) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        self.root
            .join("tmp")
            .join(format!("{tag}-{}-{seq}.tmp", std::process::id()))
    }
}

impl CasBackend for CasStore {
    fn get(&self, key: &str, out_path: &Path) -> io::Result<Option<CasMaterializeResult>> {
        self.materialize(key, out_path)
    }

    fn put(&self, key: &str, src_path: &Path, meta: &CasPutMeta) -> io::Result<CasPutResult> {
        self.put_file(key, src_path, meta)
    }

    fn has_batch(&self, keys: &[String]) -> io::Result<Vec<bool>> {
        let mut hits = Vec::with_capacity(keys.len());
        for key in keys {
            let hit = match self.get_metadata(key)? {
                Some(meta) => self.object_path(&meta.sha256).is_file(),
                None => false,
            };
            hits.push(hit);
        }
        Ok(hits)
    }

    fn bloom_hint(&self, key: &str) -> bool {
        self.entry_path(key).is_file()
    }

    fn etag_sync(&self, key: &str, expected_etag: Option<&str>) -> io::Result<Option<String>> {
        let Some(meta) = self.get_metadata(key)? else {
            return Ok(None);
        };
        if !self.object_path(&meta.sha256).is_file() {
            return Ok(None);
        }
        if expected_etag == Some(meta.sha256.as_str()) {
            return Ok(None);
        }
        Ok(Some(meta.sha256))
    }
}

fn write_atomic_file(tmp: &Path, dst: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    if dst.exists() {
        let _ = remove_file_even_readonly(dst);
    }
    fs::rename(tmp, dst).map_err(|err| {
        let _ = fs::remove_file(tmp);
        err
    })
}

fn set_readonly(path: &Path, readonly: bool) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = perms.mode();
            let next = if readonly {
                mode & !0o222
            } else {
                mode | 0o200
            };
            perms.set_mode(next);
        }
        #[cfg(not(unix))]
        {
            perms.set_readonly(readonly);
        }
        let _ = fs::set_permissions(path, perms);
    }
}

fn remove_file_even_readonly(path: &Path) -> io::Result<()> {
    set_readonly(path, false);
    fs::remove_file(path)
}

/// Returns `true` when `a` and `b` (or their nearest existing ancestors) reside on the same volume.
pub fn same_volume(a: &Path, b: &Path) -> io::Result<bool> {
    let va = volume_id(a)?;
    let vb = volume_id(b)?;
    Ok(va == vb)
}

fn nearest_existing_path(path: &Path) -> io::Result<PathBuf> {
    let mut cur = path.to_path_buf();
    loop {
        if cur.exists() {
            return Ok(cur);
        }
        if !cur.pop() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no existing ancestor for '{}'", path.display()),
            ));
        }
    }
}

#[cfg(unix)]
fn volume_id(path: &Path) -> io::Result<u64> {
    use std::os::unix::fs::MetadataExt;
    let target = nearest_existing_path(path)?;
    Ok(fs::metadata(target)?.dev())
}

#[cfg(windows)]
fn volume_id(path: &Path) -> io::Result<u64> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[repr(C)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    #[repr(C)]
    struct ByHandleFileInfo {
        file_attributes: u32,
        creation_time: FileTime,
        last_access_time: FileTime,
        last_write_time: FileTime,
        volume_serial_number: u32,
        file_size_high: u32,
        file_size_low: u32,
        number_of_links: u32,
        file_index_high: u32,
        file_index_low: u32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            file_name: *const u16,
            desired_access: u32,
            share_mode: u32,
            security_attributes: *mut c_void,
            creation_disposition: u32,
            flags_and_attributes: u32,
            template_file: *mut c_void,
        ) -> *mut c_void;
        fn GetFileInformationByHandle(file: *mut c_void, info: *mut ByHandleFileInfo) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x1 | 0x2 | 0x4;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const INVALID_HANDLE_VALUE: isize = -1;

    let target = nearest_existing_path(path)?;
    let wide: Vec<u16> = target
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated for the call duration; handle is closed before returning.
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ_WRITE_DELETE,
            std::ptr::null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        );
        if handle.is_null() || handle as isize == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut info = std::mem::zeroed::<ByHandleFileInfo>();
        let ok = GetFileInformationByHandle(handle, &mut info);
        let err = io::Error::last_os_error();
        CloseHandle(handle);
        if ok == 0 {
            return Err(err);
        }
        Ok(u64::from(info.volume_serial_number))
    }
}

#[cfg(not(any(unix, windows)))]
fn volume_id(_path: &Path) -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "volume identity probe unsupported on this platform",
    ))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let base = std::env::temp_dir().join(format!(
            "cwc-cas-test-{}-{}",
            std::process::id(),
            unix_now_secs()
        ));
        let _ = fs::remove_dir_all(&base);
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

        let _ = remove_file_even_readonly(&out_a);
        let _ = remove_file_even_readonly(&out_b);
        let _ = remove_file_even_readonly(&p1.object_path);
        let _ = fs::remove_dir_all(&base);
    }
}
