//! Embedded `redb` database (`images.db`) backing [`crate::Store`]'s image
//! index and guest store ID.
//!
//! Replaces `images.json` and `guest-store-id` temp-file + `rename()` rewrites
//! with copy-on-write page updates in a single `0o600` file (`<root>/images.db`).
//!
//! ## Multi-process concurrency and OFD-less mount fallback
//!
//! Unlike `state.db` (owned exclusively by `kiri daemon`), the image store is
//! opened by `kiri daemon` and standalone CLI commands (`kiri images`,
//! `kiri run`, `kiri scan`, `kiri builds`, `kiri bench`).
//!
//! Three lock tiers are supported automatically on the same `images.db` file:
//! 1. **Local filesystems with OFD byte-range locks** (macOS APFS, Linux
//!    ext4/xfs/btrfs/tmpfs, Windows NTFS): opens `images.db` in
//!    [`ConcurrencyMode::MultiWriter`] (with fd-verified inode tracking on Unix
//!    so cached handles reopen automatically after a peer replaces the file).
//! 2. **Mounts without OFD byte-range locks where `flock` works** (e.g. FUSE,
//!    `sshfs`, `rclone`, macFUSE): detects unsupported byte-range locking and
//!    switches to [`AccessMode::ShortLivedExclusive`], opening `images.db` in
//!    `ExclusiveWriter` mode per operation under `<root>/images.lock` and
//!    closing it immediately after the transaction.
//! 3. **Mounts without byte-range locks or `flock`** (e.g. NFS `nolock`, SMB
//!    `nobrl`, single-host only): falls back to a fixed, environment-independent
//!    per-user lock directory (`/tmp/kiri-locks-<euid>` on Unix,
//!    `%LOCALAPPDATA%\kiri\locks` on Windows) with ownership, `0o700` mode, and
//!    `O_NOFOLLOW` checks, paired with short-lived `ExclusiveWriter` opens.
//!    Writes fail closed if no cross-process lock can be acquired.
//!
//! ## Legacy compatibility and rollback safety
//!
//! Existing `images.json` and `guest-store-id` files are read strictly
//! read-only (never modified, renamed, or deleted), so rolling back to `v0.3.4`
//! keeps pre-upgrade images intact. Re-upgrading compares per-name legacy
//! record fingerprints to merge newly pulled or updated legacy images without
//! resurrecting unchanged images deleted in `images.db`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use redb::backends::{FileBackend, InMemoryBackend};
use redb::{
    BackendError, ConcurrencyMode, Database, DatabaseError, Durability, ReadOnlyDatabase,
    ReadableDatabase, ReadableTable, StorageBackend, StorageError, TableDefinition,
};
use sha2::{Digest, Sha256};

use crate::jsonfile;
use crate::store::{Image, log_error, missing, normalize_store_id, record_names, salvage};

const DB_FILE: &str = "images.db";
const LEGACY_IMAGES_FILE: &str = "images.json";
const LEGACY_GUEST_STORE_ID_FILE: &str = "guest-store-id";
const LOCK_FILE: &str = "images.lock";

const META: TableDefinition<&str, u64> = TableDefinition::new("meta");
const META_BYTES: TableDefinition<&str, &[u8]> = TableDefinition::new("meta_bytes");
const IMAGES: TableDefinition<&str, &[u8]> = TableDefinition::new("images");

const SCHEMA_VERSION: u64 = 1;
const KEY_SCHEMA_VERSION: &str = "schema_version";
const KEY_MIGRATED_IMAGES: &str = "migrated:images";
const KEY_MIGRATED_GUEST_STORE_ID: &str = "migrated:guest_store_id";
const KEY_LEGACY_SHA256: &str = "legacy_sha256:images";
const KEY_LEGACY_FINGERPRINTS: &str = "legacy_fingerprints:images";
const KEY_GUEST_STORE_ID: &str = "guest_store_id";

/// How long to retry opening `images.db` when another process holds a
/// short-lived exclusive lock during fallback or recovery.
const OPEN_RETRY_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_IN_MEMORY_REPAIR_BYTES: u64 = 128 * 1024 * 1024;
// redb 5.0.1 super-header layout (`header.rs`): 9-byte magic followed by the
// god byte where bit 1 (value 2) is `RECOVERY_REQUIRED`. Used only on a
// private in-memory copy during read-only `data_root` salvage.
const REDB_MAGIC: [u8; 9] = [b'r', b'e', b'd', b'b', 0x1A, 0x0A, 0xA9, 0x0D, 0x0A];
const REDB_GOD_BYTE_OFFSET: usize = REDB_MAGIC.len();
const REDB_RECOVERY_REQUIRED_BIT: u8 = 2;

static INIT_SEQ: AtomicU64 = AtomicU64::new(0);
static CORRUPT_SEQ: AtomicU64 = AtomicU64::new(0);

/// Tracks active `.init` paths created by this process so `cleanup_stale_inits`
/// can safely remove leftover files even when PIDs repeat inside containers.
fn active_inits() -> &'static Mutex<HashSet<PathBuf>> {
    static SET: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    SET.get_or_init(|| Mutex::new(HashSet::new()))
}

struct ActiveInitGuard(PathBuf);

impl ActiveInitGuard {
    fn register(path: PathBuf) -> Self {
        active_inits()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(path.clone());
        Self(path)
    }
}

impl Drop for ActiveInitGuard {
    fn drop(&mut self) {
        active_inits()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccessMode {
    MultiWriter,
    ShortLivedExclusive,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SimulatedLockSupport {
    Native,
    NoByteRangeLocks,
    NoFileLocks,
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl FileIdentity {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;
        Self { dev: meta.dev(), ino: meta.ino() }
    }

    fn of_no_follow(path: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing non-regular file {}", path.display()),
            ));
        }
        Ok(Self::from_metadata(&meta))
    }
}

/// Proof that both the in-process index mutex AND a real cross-process OS file
/// lock are held. Required for every mutating operation (writes, migration,
/// rollback merge, quarantine, recovery).
#[derive(Debug)]
pub(crate) struct CrossProcessLock {
    _file: File,
    _guard: MutexGuard<'static, ()>,
}

/// Lock obtained for read paths: either a full [`CrossProcessLock`] (allowing
/// lazy migration/recovery/quarantine) or a strictly read-only in-process guard
/// when the store directory is read-only or the NFS lock table is exhausted.
#[derive(Debug)]
pub(crate) enum ReadLock {
    Exclusive { _lock: CrossProcessLock },
    ReadOnly { _guard: MutexGuard<'static, ()> },
}

impl ReadLock {
    fn can_mutate(&self) -> bool {
        matches!(self, Self::Exclusive { .. })
    }
}

/// Acquires the in-process index mutex followed by a real cross-process file
/// lock on `<root>/images.lock` (falling back to a fixed per-user local
/// lockfile only when `<root>`'s filesystem does not support `flock`).
/// Fails closed if no cross-process lock can be acquired.
pub(crate) fn acquire_cross_process_lock(
    root: &Path,
    in_process: &'static Mutex<()>,
    #[cfg(test)] sim: SimulatedLockSupport,
) -> io::Result<CrossProcessLock> {
    let guard = in_process.lock().unwrap_or_else(|e| e.into_inner());
    let file = open_and_lock_file(
        root,
        #[cfg(test)]
        sim,
    )?;
    Ok(CrossProcessLock { _file: file, _guard: guard })
}

/// Like [`acquire_cross_process_lock`], but downgrades to [`ReadLock::ReadOnly`]
/// (strictly non-mutating) when `<root>` is read-only (`EACCES`/`EROFS`) or
/// `ENOLCK` prevents taking a lock. Unexpected errors propagate.
pub(crate) fn acquire_read_lock(
    root: &Path,
    in_process: &'static Mutex<()>,
    #[cfg(test)] sim: SimulatedLockSupport,
) -> io::Result<ReadLock> {
    let guard = in_process.lock().unwrap_or_else(|e| e.into_inner());
    match open_and_lock_file(
        root,
        #[cfg(test)]
        sim,
    ) {
        Ok(file) => Ok(ReadLock::Exclusive {
            _lock: CrossProcessLock {
                _file: file,
                _guard: guard,
            },
        }),
        Err(e) if is_deferrable_io_err(&e) || is_lock_table_exhausted(&e) => {
            Ok(ReadLock::ReadOnly { _guard: guard })
        }
        Err(e) => Err(e),
    }
}

fn open_and_lock_file(
    root: &Path,
    #[cfg(test)] sim: SimulatedLockSupport,
) -> io::Result<File> {
    #[cfg(test)]
    if sim == SimulatedLockSupport::NoFileLocks {
        return lock_local_fallback(root);
    }

    let lock_path = root.join(LOCK_FILE);
    match open_regular_lock_file(&lock_path) {
        Ok(f) => match f.lock() {
            Ok(()) => Ok(f),
            Err(e) if is_file_lock_unsupported(&e) => {
                drop(f);
                lock_local_fallback(root)
            }
            Err(e) => Err(e),
        },
        Err(e) if is_file_lock_unsupported(&e) => lock_local_fallback(root),
        Err(e) => Err(e),
    }
}

fn open_regular_lock_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).truncate(false).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-regular lock file {}", path.display()),
        ));
    }
    #[cfg(windows)]
    {
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink lock file {}", path.display()),
            ));
        }
    }
    Ok(file)
}

/// Opens and locks a deterministic, environment-independent per-user lockfile
/// on local storage keyed by the canonical store root path. Used on mounts
/// where even whole-file `flock()` is unsupported (e.g. NFS `nolock` or SMB
/// `nobrl`). Single-host, same-user only: processes running as different Unix
/// users or on different hosts cannot share this fallback lock. Fails closed
/// if a safe lock cannot be acquired.
fn lock_local_fallback(root: &Path) -> io::Result<File> {
    let lock_dir = resolve_validated_local_lock_dir()?;
    let canonical = fs::canonicalize(root)?;
    let mut h = Sha256::new();
    h.update(canonical.to_string_lossy().as_bytes());
    let digest = crate::store::hex_of(&h.finalize());
    let path = lock_dir.join(format!("images-{}.lock", &digest[..32]));
    let file = open_regular_lock_file(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let meta = file.metadata()?;
        if meta.uid() != crate::proc::euid() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing lock file {} not owned by current user", path.display()),
            ));
        }
    }
    file.lock()?;
    Ok(file)
}

fn resolve_validated_local_lock_dir() -> io::Result<PathBuf> {
    #[cfg(unix)]
    {
        let euid = crate::proc::euid();
        // Fixed, environment-independent per-UID path under /tmp so daemon and
        // CLI always coordinate on the exact same lock directory regardless of
        // HOME, TMPDIR, or XDG_RUNTIME_DIR differences.
        let primary = PathBuf::from(format!("/tmp/kiri-locks-{euid}"));
        match ensure_private_owned_dir(&primary, euid) {
            Ok(()) => Ok(primary),
            Err(e) if e.kind() == io::ErrorKind::ReadOnlyFilesystem => {
                // Only fall back when /tmp itself is read-only.
                if let Some(home) = std::env::var_os("HOME") {
                    let secondary = PathBuf::from(home).join(".kiri/locks");
                    ensure_private_owned_dir(&secondary, euid)?;
                    return Ok(secondary);
                }
                Err(e)
            }
            Err(e) => Err(e),
        }
    }
    #[cfg(windows)]
    {
        let local = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "LOCALAPPDATA is not set for fallback lock directory",
            )
        })?;
        let dir = PathBuf::from(local).join("kiri\\locks");
        if !dir.exists() {
            fs::create_dir_all(&dir)?;
        }
        let meta = fs::symlink_metadata(&dir)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing non-directory lock path {}", dir.display()),
            ));
        }
        Ok(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "no local fallback lock directory on this platform",
        ))
    }
}

#[cfg(unix)]
fn ensure_private_owned_dir(dir: &Path, euid: u32) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};

    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        let mut pb = fs::DirBuilder::new();
        pb.recursive(true).mode(0o700);
        pb.create(parent)?;
    }

    let mut builder = fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }

    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-directory lock path {}", dir.display()),
        ));
    }
    if meta.uid() != euid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("lock directory {} is not owned by uid {euid}", dir.display()),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        let recheck = fs::symlink_metadata(dir)?;
        if recheck.file_type().is_symlink()
            || !recheck.is_dir()
            || recheck.uid() != euid
            || (recheck.permissions().mode() & 0o077) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("lock directory {} could not be secured to 0700", dir.display()),
            ));
        }
    }
    Ok(())
}

/// `StorageBackend` wrapper used in tests to deterministically simulate
/// filesystems without OFD byte-range locks (FUSE/`sshfs`/`rclone`) or without
/// any OS file locks at all (NFS `nolock`/SMB `nobrl`).
#[cfg(test)]
#[derive(Debug)]
struct SimulatedLockBackend {
    inner: FileBackend,
    sim: SimulatedLockSupport,
}

#[cfg(test)]
impl SimulatedLockBackend {
    fn is_whole_storage(start: Bound<u64>, end: Bound<u64>) -> bool {
        matches!(start, Bound::Unbounded | Bound::Included(0)) && matches!(end, Bound::Unbounded)
    }

    fn check_lock(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        match self.sim {
            SimulatedLockSupport::Native => Ok(()),
            SimulatedLockSupport::NoByteRangeLocks => {
                if Self::is_whole_storage(start, end) {
                    Ok(())
                } else {
                    Err(BackendError::Unsupported)
                }
            }
            SimulatedLockSupport::NoFileLocks => Err(BackendError::Unsupported),
        }
    }
}

#[cfg(test)]
impl StorageBackend for SimulatedLockBackend {
    fn len(&self) -> Result<u64, BackendError> {
        self.inner.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.inner.read(offset, out)
    }
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.inner.set_len(len)
    }
    fn sync_data(&self) -> Result<(), BackendError> {
        self.inner.sync_data()
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.inner.write(offset, data)
    }
    fn close(&self) -> Result<(), BackendError> {
        self.inner.close()
    }
    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.check_lock(start, end)?;
        self.inner.try_lock_range(start, end)
    }
    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, BackendError> {
        self.check_lock(start, end)?;
        self.inner.try_lock_shared_range(start, end)
    }
    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.check_lock(start, end)?;
        self.inner.lock_range(start, end)
    }
    fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.check_lock(start, end)?;
        self.inner.lock_shared_range(start, end)
    }
    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        if self.check_lock(start, end).is_err() {
            return Ok(());
        }
        self.inner.unlock_range(start, end)
    }
    fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.check_lock(start, end)?;
        self.inner.query_lock_range(start, end)
    }
}

#[cfg(unix)]
struct CachedDb {
    db: Database,
    id: FileIdentity,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LegacyStatCache {
    #[cfg(unix)]
    id: FileIdentity,
    len: u64,
    modified: Option<SystemTime>,
    sha256: [u8; 32],
}

struct Inner {
    mode: AccessMode,
    #[cfg(unix)]
    cached: Option<CachedDb>,
    unsaved_damage: Option<String>,
    /// Remembers a corrupt-DB backup copy keyed by the corrupt file's SHA-256
    /// so retries do not flood duplicates while a second distinct corruption
    /// still creates its own backup.
    corrupt_copy_saved: Option<([u8; 32], PathBuf)>,
    /// Remembers an exported row-quarantine copy keyed by payload SHA-256 so
    /// repeated failed DB deletes do not flood duplicate `.corrupt-*` files.
    quarantine_copy_saved: Option<([u8; 32], PathBuf)>,
    /// Remembers a legacy `images.json.corrupt-*` copy keyed by legacy SHA-256
    /// so retries after a failed DB commit do not flood duplicate copies.
    legacy_copy_saved: Option<([u8; 32], PathBuf)>,
    /// Fast stat cache for legacy `images.json` to avoid re-hashing on every read.
    legacy_stat: Option<LegacyStatCache>,
    pending_legacy_meta: Option<PendingLegacyMeta>,
    cleaned_inits: bool,
    #[cfg(test)]
    sim: SimulatedLockSupport,
}

impl Inner {
    fn invalidate_cache(&mut self) {
        #[cfg(unix)]
        {
            self.cached = None;
        }
    }

    fn set_damage(&mut self, msg: Option<String>) {
        self.unsaved_damage = msg;
    }

    fn append_damage(&mut self, msg: String) {
        match &mut self.unsaved_damage {
            Some(existing) if !existing.contains(&msg) => {
                existing.push_str("; ");
                existing.push_str(&msg);
            }
            Some(_) => {}
            None => self.unsaved_damage = Some(msg),
        }
    }
}

type PendingLegacyMeta = (Option<[u8; 32]>, HashMap<String, String>);

type InitSeed<'a> = (
    &'a [Image],
    Option<&'a [u8; 32]>,
    Option<&'a HashMap<String, String>>,
    Option<&'a str>,
    bool,
);

/// Fast-path result returned when reading without the cross-process lock.
pub(crate) enum FastRead {
    Images(Vec<Image>),
    NeedsLockedPath,
}

#[derive(Debug)]
struct LegacySnapshot {
    sha256: [u8; 32],
    raw: Vec<u8>,
    images: Vec<Image>,
    corrupt_error: Option<serde_json::Error>,
    fingerprints: HashMap<String, String>,
}

/// Handle to `<root>/images.db` owned by [`crate::Store`].
///
/// Lazily opens `images.db` on first index access so `Store::open()` remains
/// fast and non-mutating.
pub(crate) struct ImageDb {
    root: PathBuf,
    db_path: PathBuf,
    legacy_path: PathBuf,
    inner: Mutex<Inner>,
}

impl std::fmt::Debug for ImageDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageDb").field("path", &self.db_path).finish()
    }
}

impl ImageDb {
    pub(crate) fn new(root: PathBuf) -> Self {
        let db_path = root.join(DB_FILE);
        let legacy_path = root.join(LEGACY_IMAGES_FILE);
        Self {
            root,
            db_path,
            legacy_path,
            inner: Mutex::new(Inner {
                mode: AccessMode::MultiWriter,
                #[cfg(unix)]
                cached: None,
                unsaved_damage: None,
                corrupt_copy_saved: None,
                quarantine_copy_saved: None,
                legacy_copy_saved: None,
                legacy_stat: None,
                pending_legacy_meta: None,
                cleaned_inits: false,
                #[cfg(test)]
                sim: SimulatedLockSupport::Native,
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_simulated_lock_support(&self, sim: SimulatedLockSupport) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.sim = sim;
        g.invalidate_cache();
        g.mode = AccessMode::MultiWriter;
    }

    #[cfg(test)]
    pub(crate) fn sim(&self) -> SimulatedLockSupport {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).sim
    }

    #[cfg(test)]
    pub(crate) fn access_mode(&self) -> AccessMode {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).mode
    }

    /// Removes stale `images.db.<pid>.<seq>.init` files left behind by crashed
    /// processes (including reused PIDs in containers that are not in
    /// `active_inits()`), while leaving live initializers untouched.
    /// Must only be called while holding [`CrossProcessLock`].
    pub(crate) fn cleanup_stale_inits(&self, _lock: &CrossProcessLock) -> Vec<String> {
        self.cleanup_stale_inits_inner()
    }

    fn cleanup_stale_inits_inner(&self) -> Vec<String> {
        let mut removed = Vec::new();
        let Ok(entries) = fs::read_dir(&self.root) else {
            return removed;
        };
        let prefix = format!("{DB_FILE}.");
        let my_pid = std::process::id();
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(rest) = name.strip_prefix(&prefix).and_then(|s| s.strip_suffix(".init")) else {
                continue;
            };
            let Some((pid_str, _seq)) = rest.split_once('.') else {
                continue;
            };
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            let p = e.path();
            let stale = if pid == my_pid {
                !active_inits()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains(&p)
            } else {
                !crate::proc::alive(pid)
            };
            if !stale {
                continue;
            }
            if fs::remove_file(&p).is_ok() {
                removed.push(format!("removed {}, left by an interrupted database init", p.display()));
            }
        }
        removed
    }

    /// Attempts a lock-free, strictly non-mutating read of the image index when
    /// `images.db` is clean and no legacy migration, rollback merge,
    /// unreadable-row quarantine, or corrupt recovery is required.
    ///
    /// Uses a verified `ReadOnlyDatabase` (`set_check_integrity_on_open(true)`)
    /// when no cached `MultiWriter` handle is open, so fresh reads never mutate
    /// or fsync `images.db` and keep working on a full disk.
    pub(crate) fn try_fast_read(&self) -> io::Result<FastRead> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if g.mode == AccessMode::ShortLivedExclusive {
            return Ok(FastRead::NeedsLockedPath);
        }
        let db_exists = path_exists(&self.db_path)?;
        if !db_exists {
            if !path_exists(&self.legacy_path)? && !path_exists(&self.root.join(LEGACY_GUEST_STORE_ID_FILE))? {
                return Ok(FastRead::Images(Vec::new()));
            }
            return Ok(FastRead::NeedsLockedPath);
        }

        // Prefer cached MultiWriter handle on Unix (0 open cost), otherwise
        // perform a zero-write integrity-checked read-only open.
        #[cfg(unix)]
        let cached_snapshot: Option<DbState> = {
            if let Some(c) = g.cached.as_ref() {
                if FileIdentity::of_no_follow(&self.db_path).is_ok_and(|cur| cur == c.id) {
                    match read_db_state(&c.db) {
                        Ok(s) => Some(s),
                        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                            g.invalidate_cache();
                            return Err(e);
                        }
                        Err(_) => {
                            g.invalidate_cache();
                            return Ok(FastRead::NeedsLockedPath);
                        }
                    }
                } else {
                    g.invalidate_cache();
                    None
                }
            } else {
                None
            }
        };
        #[cfg(not(unix))]
        let cached_snapshot: Option<DbState> = None;
        let snapshot = match cached_snapshot {
            Some(s) => s,
            None => match self.open_ro_with_mode(
                ConcurrencyMode::MultiWriter,
                #[cfg(test)]
                g.sim,
            ) {
                Ok(ro) => match read_db_state_ro(&ro) {
                    Ok(s) => s,
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => return Err(e),
                    Err(_) => return Ok(FastRead::NeedsLockedPath),
                },
                Err(e) if is_locking_unsupported(&e) => {
                    g.mode = AccessMode::ShortLivedExclusive;
                    return Ok(FastRead::NeedsLockedPath);
                }
                Err(e)
                    if is_corrupt_db_error(&e)
                        || is_deferrable_db_err(&e)
                        || is_lock_table_exhausted_db(&e)
                        || matches!(
                            e,
                            DatabaseError::RepairAborted | DatabaseError::DatabaseAlreadyOpen
                        ) =>
                {
                    return Ok(FastRead::NeedsLockedPath);
                }
                Err(e) => return Err(db_err_to_io(e)),
            },
        };

        if !snapshot.migrated || !snapshot.guest_id_migrated || !snapshot.unreadable.is_empty() {
            return Ok(FastRead::NeedsLockedPath);
        }
        if has_widened_mode(&self.db_path) {
            return Ok(FastRead::NeedsLockedPath);
        }
        if self.legacy_changed_cached(&mut g, snapshot.legacy_sha256.as_ref())? {
            return Ok(FastRead::NeedsLockedPath);
        }
        g.corrupt_copy_saved = None;
        g.quarantine_copy_saved = None;
        g.legacy_copy_saved = None;
        g.pending_legacy_meta = None;
        g.set_damage(None);
        Ok(FastRead::Images(snapshot.images))
    }

    /// Reads the image index while the caller holds [`CrossProcessLock`],
    /// handling legacy migration, rollback merge, unreadable row quarantine,
    /// corrupt recovery, read-only fallback, and `ShortLivedExclusive` mode.
    pub(crate) fn read_locked(&self, lock: &CrossProcessLock) -> io::Result<Vec<Image>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.cleaned_inits {
            g.cleaned_inits = true;
            let _ = self.cleanup_stale_inits_inner();
        }
        let _ = lock;
        self.load_or_reconcile_locked(&mut g, true)
    }

    /// Reads the image index under a [`ReadLock`]. Only mutates (migrate,
    /// merge, quarantine, recover) when `lock` holds a real cross-process lock;
    /// when `ReadLock::ReadOnly`, runs strictly non-mutating reads and in-memory
    /// salvage.
    pub(crate) fn read_with_read_lock(&self, lock: &ReadLock) -> io::Result<Vec<Image>> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if lock.can_mutate() && !g.cleaned_inits {
            g.cleaned_inits = true;
            let _ = self.cleanup_stale_inits_inner();
        }
        self.load_or_reconcile_locked(&mut g, lock.can_mutate())
    }

    /// Persists the complete image list into `images.db` (and optionally
    /// updates `guest_store_id` in the same atomic transaction).
    /// Callers hold [`CrossProcessLock`].
    pub(crate) fn write_images_locked(
        &self,
        _lock: &CrossProcessLock,
        images: &[Image],
        guest_store_id: Option<&str>,
    ) -> io::Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !g.cleaned_inits {
            g.cleaned_inits = true;
            let _ = self.cleanup_stale_inits_inner();
        }
        if !path_exists(&self.db_path)? {
            // Capture current legacy images.json hash + fingerprints so a first
            // write after a full-disk read fallback never resurrects deleted
            // legacy images on the next read.
            let legacy = read_legacy_snapshot(&self.legacy_path)?;
            let mut legacy_unsaved = false;
            let (legacy_sha, legacy_fps) = match &legacy {
                Some(leg) => {
                    let (copy_ok, unsaved) = self.keep_legacy_corrupt_copy_if_needed(&mut g, leg);
                    if let Some(m) = unsaved {
                        legacy_unsaved = true;
                        g.append_damage(m);
                    }
                    (copy_ok.then_some(&leg.sha256), Some(&leg.fingerprints))
                }
                None => (None, None),
            };
            let (legacy_guest, legacy_guest_bad) = if guest_store_id.is_some() {
                (None, false)
            } else {
                read_legacy_guest_store_id(&self.root)?
            };
            let gid = guest_store_id.or(legacy_guest.as_deref());
            let mark_gid_migrated = guest_store_id.is_some() || !legacy_guest_bad;
            if self.init_db_atomically(
                &mut g,
                Some((images, legacy_sha, legacy_fps, gid, mark_gid_migrated)),
                true,
            )? {
                g.pending_legacy_meta = None;
                if !legacy_unsaved {
                    g.legacy_copy_saved = None;
                }
                return Ok(());
            }
        }
        let rows: Vec<(String, Vec<u8>)> = images
            .iter()
            .map(|img| {
                let bytes = serde_json::to_vec(img).map_err(io::Error::other)?;
                Ok((img.name.clone(), bytes))
            })
            .collect::<io::Result<Vec<_>>>()?;

        let legacy_path = self.legacy_path.clone();

        for attempt in 0..2 {
            let pending_legacy = g.pending_legacy_meta.clone();
            let res = self.with_writable_db(&mut g, |db| {
                let mut tx = db.begin_write().map_err(tx_err_to_io)?;
                tx.set_durability(Durability::Immediate)
                    .map_err(set_dur_err_to_io)?;
                {
                    let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                    check_schema_version_mut(&meta)?;
                    let already_migrated = meta
                        .get(KEY_MIGRATED_IMAGES)
                        .map_err(storage_err_to_io)?
                        .is_some_and(|v| v.value() != 0);

                    let mut tbl = tx.open_table(IMAGES).map_err(tbl_err_to_io)?;
                    let mut unreadable_keys = HashSet::new();
                    let mut readable_existing = Vec::new();
                    for item in tbl.iter().map_err(storage_err_to_io)? {
                        let (k, v) = item.map_err(storage_err_to_io)?;
                        if serde_json::from_slice::<Image>(v.value()).is_ok() {
                            readable_existing.push(k.value().to_owned());
                        } else {
                            unreadable_keys.insert(k.value().to_owned());
                        }
                    }
                    let next_map: HashMap<&str, &[u8]> =
                        rows.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
                    // Fail closed if a write would overwrite an un-exported corrupt row.
                    for (k, _) in &rows {
                        if unreadable_keys.contains(k.as_str()) {
                            return Err(io::Error::other(format!(
                                "cannot replace unreadable image record {k:?} before backup copy succeeds"
                            )));
                        }
                    }
                    for k in &readable_existing {
                        if !next_map.contains_key(k.as_str()) {
                            tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
                        }
                    }
                    for (k, v) in &rows {
                        let unchanged = tbl
                            .get(k.as_str())
                            .map_err(storage_err_to_io)?
                            .is_some_and(|cur| cur.value() == v.as_slice());
                        if !unchanged {
                            tbl.insert(k.as_str(), v.as_slice())
                                .map_err(storage_err_to_io)?;
                        }
                    }
                    meta.insert(KEY_SCHEMA_VERSION, SCHEMA_VERSION)
                        .map_err(storage_err_to_io)?;
                    meta.insert(KEY_MIGRATED_IMAGES, 1u64)
                        .map_err(storage_err_to_io)?;
                    let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                    if let Some((ref sha_opt, ref fps)) = pending_legacy {
                        if let Some(sha) = sha_opt {
                            mb.insert(KEY_LEGACY_SHA256, sha.as_slice())
                                .map_err(storage_err_to_io)?;
                        }
                        let bytes = serde_json::to_vec(fps).map_err(io::Error::other)?;
                        mb.insert(KEY_LEGACY_FINGERPRINTS, bytes.as_slice())
                            .map_err(storage_err_to_io)?;
                    } else if !already_migrated
                        && let Some(leg) = read_legacy_snapshot(&legacy_path)?
                    {
                        if leg.corrupt_error.is_none() {
                            mb.insert(KEY_LEGACY_SHA256, leg.sha256.as_slice())
                                .map_err(storage_err_to_io)?;
                        }
                        let bytes =
                            serde_json::to_vec(&leg.fingerprints).map_err(io::Error::other)?;
                        mb.insert(KEY_LEGACY_FINGERPRINTS, bytes.as_slice())
                            .map_err(storage_err_to_io)?;
                    }
                    if let Some(sid) = guest_store_id {
                        meta.insert(KEY_MIGRATED_GUEST_STORE_ID, 1u64)
                            .map_err(storage_err_to_io)?;
                        mb.insert(KEY_GUEST_STORE_ID, sid.as_bytes())
                            .map_err(storage_err_to_io)?;
                    }
                }
                crate::fault::point("index-tmp");
                tx.commit().map_err(commit_err_to_io)?;
                crate::fault::point("index-renamed");
                Ok(())
            });
            match res {
                Ok(()) => {
                    g.pending_legacy_meta = None;
                    return Ok(());
                }
                Err(e) if attempt == 0 && is_corrupt_io_err(&e) => {
                    // System tree / allocator corruption uncovered on fresh RW open:
                    // recover images.db cleanly with a backup copy and retry once.
                    self.recover_corrupt_db_locked(&mut g, true, true)?;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// Reads the persisted 32-hex guest store ID from `images.db` (or read-only
    /// from legacy `<root>/guest-store-id` if `images.db` does not exist or has
    /// not yet migrated the guest store ID).
    ///
    /// Returns `(id, malformed, from_db)`. Strictly read-only when `lock` is
    /// [`ReadLock::ReadOnly`]. Never falls back to stale legacy
    /// `guest-store-id` when `images.db` is corrupt or already marked migrated.
    pub(crate) fn read_guest_store_id(
        &self,
        lock: &ReadLock,
    ) -> io::Result<(Option<String>, bool, bool)> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if path_exists(&self.db_path)? {
            match self.read_guest_store_id_from_db(&mut g, lock.can_mutate())? {
                GuestIdFromDb::Present(res) => return Ok((res.0, res.1, true)),
                GuestIdFromDb::MigratedAbsent => return Ok((None, false, true)),
                GuestIdFromDb::Corrupt => return Ok((None, true, false)),
                GuestIdFromDb::NotMigrated => {}
            }
        }
        let (id, bad) = read_legacy_guest_store_id(&self.root)?;
        Ok((id, bad, false))
    }

    /// Reads guest store ID while holding a writer [`CrossProcessLock`].
    pub(crate) fn read_guest_store_id_locked(
        &self,
        _lock: &CrossProcessLock,
    ) -> io::Result<(Option<String>, bool, bool)> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if path_exists(&self.db_path)? {
            match self.read_guest_store_id_from_db(&mut g, true)? {
                GuestIdFromDb::Present(res) => return Ok((res.0, res.1, true)),
                GuestIdFromDb::MigratedAbsent => return Ok((None, false, true)),
                GuestIdFromDb::Corrupt => return Ok((None, true, false)),
                GuestIdFromDb::NotMigrated => {}
            }
        }
        let (id, bad) = read_legacy_guest_store_id(&self.root)?;
        Ok((id, bad, false))
    }

    /// Persists `norm_id` into `images.db` under `META_BYTES["guest_store_id"]`.
    pub(crate) fn write_guest_store_id_locked(
        &self,
        _lock: &CrossProcessLock,
        norm_id: &str,
    ) -> io::Result<()> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !path_exists(&self.db_path)?
            && self.init_db_atomically(&mut g, Some((&[], None, None, Some(norm_id), true)), false)?
        {
            return Ok(());
        }
        for attempt in 0..2 {
            let res = self.with_writable_db(&mut g, |db| {
                let mut tx = db.begin_write().map_err(tx_err_to_io)?;
                tx.set_durability(Durability::Immediate)
                    .map_err(set_dur_err_to_io)?;
                {
                    let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                    check_schema_version_mut(&meta)?;
                    meta.insert(KEY_SCHEMA_VERSION, SCHEMA_VERSION)
                        .map_err(storage_err_to_io)?;
                    meta.insert(KEY_MIGRATED_GUEST_STORE_ID, 1u64)
                        .map_err(storage_err_to_io)?;
                    let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                    mb.insert(KEY_GUEST_STORE_ID, norm_id.as_bytes())
                        .map_err(storage_err_to_io)?;
                }
                tx.commit().map_err(commit_err_to_io)?;
                Ok(())
            });
            match res {
                Ok(()) => return Ok(()),
                Err(e) if attempt == 0 && is_corrupt_io_err(&e) => {
                    self.recover_corrupt_db_locked(&mut g, true, true)?;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// Returns all `images.db.corrupt-*` and `images.json.corrupt-*` backup
    /// copies in `<root>`, sorted oldest-first by `(secs, seq)`.
    pub(crate) fn corrupt_copies(&self) -> io::Result<Vec<PathBuf>> {
        let mut copies = jsonfile::kept_copies(&self.db_path)?;
        copies.extend(jsonfile::kept_copies(&self.legacy_path)?);
        sort_corrupt_copies(&mut copies);
        Ok(copies)
    }

    /// Returns any in-memory unsaved damage description (for example, when
    /// corrupt data was detected on a read-only mount where a `.corrupt-*`
    /// backup copy could not yet be written).
    pub(crate) fn unsaved_damage(&self) -> Option<String> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).unsaved_damage.clone()
    }

    /// Non-mutating read for `Store::has_prune_candidates`: returns
    /// `Ok(Some(images))` only when the index is intact, has no corrupt backup
    /// copies or unsaved damage, and has no unreadable rows. Never creates,
    /// migrates, repairs, or opens lockless storage without serialization.
    pub(crate) fn try_read_non_mutating(&self) -> io::Result<Option<Vec<Image>>> {
        if !self.corrupt_copies()?.is_empty() || self.unsaved_damage().is_some() {
            return Ok(None);
        }
        if !path_exists(&self.db_path)? {
            return match fs::read(&self.legacy_path) {
                Ok(bytes) => Ok(serde_json::from_slice::<Vec<Image>>(&bytes).ok()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Some(Vec::new())),
                Err(e) => Err(e),
            };
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        // Never open a lockless / ShortLivedExclusive store without a cross-process lock.
        if g.mode == AccessMode::ShortLivedExclusive {
            return Ok(None);
        }
        let state = match self.open_ro_with_mode(
            ConcurrencyMode::MultiWriter,
            #[cfg(test)]
            g.sim,
        ) {
            Ok(ro) => match read_db_state_ro(&ro) {
                Ok(s) => s,
                Err(_) => return Ok(None),
            },
            Err(e) if is_locking_unsupported(&e) => {
                g.mode = AccessMode::ShortLivedExclusive;
                return Ok(None);
            }
            Err(e)
                if is_corrupt_db_error(&e)
                    || matches!(e, DatabaseError::RepairAborted) =>
            {
                return Ok(None);
            }
            Err(DatabaseError::DatabaseAlreadyOpen) => {
                #[cfg(unix)]
                {
                    let valid_cached = g.cached.as_ref().is_some_and(|c| {
                        FileIdentity::of_no_follow(&self.db_path).is_ok_and(|cur| cur == c.id)
                    });
                    if !valid_cached {
                        g.invalidate_cache();
                        return Ok(None);
                    }
                    match read_db_state(&g.cached.as_ref().expect("checked").db) {
                        Ok(s) => s,
                        Err(_) => {
                            g.invalidate_cache();
                            return Ok(None);
                        }
                    }
                }
                #[cfg(not(unix))]
                {
                    return Ok(None);
                }
            }
            Err(e) => return Err(db_err_to_io(e)),
        };
        if !state.migrated || !state.unreadable.is_empty() {
            return Ok(None);
        }
        if self.legacy_changed_cached(&mut g, state.legacy_sha256.as_ref())? {
            return Ok(None);
        }
        Ok(Some(state.images))
    }

    /// Core locked read / migrate / rollback-merge / recovery flow.
    /// Mutates on disk ONLY when `can_mutate == true` (caller holds real
    /// [`CrossProcessLock`]).
    ///
    /// Clean reads verify integrity via a zero-write `ReadOnlyDatabase` open
    /// (or cached Unix `MultiWriter` handle) and only open RW when a mutation
    /// (quarantine, migration, rollback merge, or `RepairAborted` crash
    /// recovery) is actually required.
    fn load_or_reconcile_locked(&self, g: &mut Inner, can_mutate: bool) -> io::Result<Vec<Image>> {
        let db_exists = path_exists(&self.db_path)?;
        if !db_exists {
            return self.migrate_from_legacy_locked(g, can_mutate);
        }

        for attempt in 0..2 {
            // Fast zero-write integrity-checked read first when no cached RW
            // handle is already open, or when read-only.
            let initial_open = if !can_mutate {
                self.open_ro_only_for_read(g)?
            } else {
                self.open_for_reconcile_check(g)?
            };

            match initial_open {
                OpenReadResult::ReadOnly(ro) => {
                    let already_ro_fallback = matches!(ro, ReadOnlyDb::InMemory(_));
                    let state = match ro.read_state() {
                        Ok(s) => s,
                        Err(e) if is_corrupt_io_err(&e) => {
                            drop(ro);
                            g.invalidate_cache();
                            return self.recover_corrupt_db_locked(g, can_mutate, false);
                        }
                        Err(e) => return Err(e),
                    };
                    drop(ro);

                    let legacy_diff = state.unreadable.is_empty()
                        && self.legacy_changed_raw(&self.legacy_path, state.legacy_sha256.as_ref())?;
                    // A malformed legacy guest-store-id intentionally stays
                    // unmigrated until reconcile_guest_layers writes a valid ID,
                    // so never treat it as a mutation trigger on ordinary reads.
                    let needs_guest_id_migration = if !state.guest_id_migrated {
                        let (_gid, bad) = read_legacy_guest_store_id(&self.root)?;
                        !bad
                    } else {
                        false
                    };
                    let needs_mutation = !state.unreadable.is_empty()
                        || !state.migrated
                        || needs_guest_id_migration
                        || legacy_diff;

                    if !needs_mutation {
                        if can_mutate && !already_ro_fallback {
                            // Tighten any externally widened permissions (e.g. 0o644 -> 0o600)
                            // without touching database bytes.
                            tighten_if_widened_writable(&self.db_path);
                        }
                        g.quarantine_copy_saved = None;
                        g.corrupt_copy_saved = None;
                        g.legacy_copy_saved = None;
                        g.pending_legacy_meta = None;
                        g.set_damage(None);
                        return Ok(state.images);
                    }

                    if !can_mutate {
                        return self.serve_deferred_ro_state(g, state, legacy_diff, false);
                    }

                    if already_ro_fallback {
                        return self.serve_deferred_ro_state(g, state, legacy_diff, true);
                    }

                    // Mutation is needed and caller holds CrossProcessLock:
                    // open RW with full integrity verification (`system_root` +
                    // allocator state, which `ReadOnlyDatabase(MultiWriter)` skips).
                    let rw_state = {
                        match self.open_existing_rw_for_mutation(g, true)? {
                            OpenReadResult::ReadWrite(db_guard) => {
                                match read_db_state(db_guard.db()) {
                                    Ok(s) => Ok(Some(s)),
                                    Err(e) if is_corrupt_io_err(&e) => {
                                        drop(db_guard);
                                        g.invalidate_cache();
                                        return self.recover_corrupt_db_locked(
                                            g, can_mutate, false,
                                        );
                                    }
                                    Err(e) if is_previous_io_err(&e) && attempt == 0 => {
                                        drop(db_guard);
                                        g.invalidate_cache();
                                        Ok(None)
                                    }
                                    Err(e) => {
                                        drop(db_guard);
                                        g.invalidate_cache();
                                        Err(e)
                                    }
                                }
                            }
                            OpenReadResult::ReadOnly(_) => {
                                // Storage is read-only or disk full: serve in-memory state
                                // and retain pending legacy metadata so a follow-up write
                                // (e.g. docker rmi) never resurrects deleted rollback images.
                                return self.serve_deferred_ro_state(g, state, legacy_diff, true);
                            }
                            OpenReadResult::Corrupt => {
                                return self.recover_corrupt_db_locked(g, can_mutate, false);
                            }
                        }
                    }?;
                    match rw_state {
                        Some(s) => return self.apply_reconcile_mutations(g, s, can_mutate),
                        None => continue,
                    }
                }
                OpenReadResult::ReadWrite(db_guard) => {
                    let read_res = read_db_state(db_guard.db());
                    drop(db_guard);
                    if can_mutate {
                        tighten_if_widened_writable(&self.db_path);
                    }
                    match read_res {
                        Ok(s) => return self.apply_reconcile_mutations(g, s, can_mutate),
                        Err(e) if is_corrupt_io_err(&e) => {
                            g.invalidate_cache();
                            return self.recover_corrupt_db_locked(g, can_mutate, false);
                        }
                        Err(e) if is_previous_io_err(&e) && attempt == 0 => {
                            g.invalidate_cache();
                            continue;
                        }
                        Err(e) => {
                            g.invalidate_cache();
                            return Err(e);
                        }
                    }
                }
                OpenReadResult::Corrupt => {
                    return self.recover_corrupt_db_locked(g, can_mutate, false);
                }
            }
        }
        unreachable!()
    }

    /// Serves an in-memory merged image list when the database cannot be
    /// mutated (read-only lock, read-only mount, or full disk). When
    /// `record_pending` is true, also stores `g.pending_legacy_meta` so a
    /// follow-up write after space frees up never resurrects deleted rollback
    /// images.
    fn serve_deferred_ro_state(
        &self,
        g: &mut Inner,
        mut state: DbState,
        legacy_diff: bool,
        record_pending: bool,
    ) -> io::Result<Vec<Image>> {
        let mut pending_damage: Vec<String> = Vec::new();
        if !state.unreadable.is_empty() {
            pending_damage.push(format!(
                "{} unreadable image record(s) in read-only {}",
                state.unreadable.len(),
                self.db_path.display()
            ));
        } else if (!state.migrated || legacy_diff)
            && let Some(leg) = read_legacy_snapshot(&self.legacy_path)?
        {
            let copy_ok = if record_pending {
                let (ok, unsaved) = self.keep_legacy_corrupt_copy_if_needed(g, &leg);
                if let Some(m) = unsaved {
                    pending_damage.push(m);
                }
                ok
            } else {
                if let Some(ref err) = leg.corrupt_error {
                    pending_damage.push(format!(
                        "image index unreadable ({err}) on read-only storage"
                    ));
                }
                leg.corrupt_error.is_none()
            };
            let allow_del = state.migrated && self.allow_legacy_deletions(&leg);
            let prev_fps = if state.migrated {
                &state.legacy_fingerprints
            } else {
                &HashMap::new()
            };
            state.images = merge_legacy_images(state.images, &leg.images, prev_fps, allow_del);
            if record_pending {
                let mut all_fp = if state.migrated {
                    state.legacy_fingerprints
                } else {
                    HashMap::new()
                };
                if leg.corrupt_error.is_none() {
                    all_fp.retain(|k, _| leg.fingerprints.contains_key(k));
                }
                for (k, v) in &leg.fingerprints {
                    all_fp.insert(k.clone(), v.clone());
                }
                let sha_opt = copy_ok.then_some(leg.sha256);
                g.pending_legacy_meta = Some((sha_opt, all_fp));
                pending_damage.push(
                    "image index update deferred while storage is unavailable".to_owned(),
                );
            }
        }
        g.set_damage(join_damage(&pending_damage));
        Ok(state.images)
    }

    /// Returns true only when `images.json` parsed without error AND no
    /// `images.json.corrupt-*` repair copies exist on disk (so a v0.3.4
    /// salvage repair is never misinterpreted as user deletions).
    fn allow_legacy_deletions(&self, leg: &LegacySnapshot) -> bool {
        leg.corrupt_error.is_none()
            && jsonfile::kept_copies(&self.legacy_path).is_ok_and(|c| c.is_empty())
    }

    /// Runs quarantine / migration / rollback-merge against `state` loaded
    /// from an open writable DB.
    fn apply_reconcile_mutations(
        &self,
        g: &mut Inner,
        mut state: DbState,
        can_mutate: bool,
    ) -> io::Result<Vec<Image>> {
        let mut pending_damage: Vec<String> = Vec::new();

        // 1. Quarantine unreadable JSON rows inside images.db first.
        if !state.unreadable.is_empty() {
            let bad_rows = std::mem::take(&mut state.unreadable);
            // Export and cache backup copy BEFORE touching DB write tx so a
            // failed DB delete never discards the saved copy path or floods
            // duplicate `.corrupt-*` files.
            let export_res = self.ensure_quarantine_backup_saved(g, &bad_rows);
            if let Some(msg) = export_res {
                g.set_damage(Some(msg));
                // Do not run legacy merge while quarantine export failed.
                return Ok(state.images);
            }
            let del_res = self.with_writable_db(g, |db| {
                let mut tx = db.begin_write().map_err(tx_err_to_io)?;
                tx.set_durability(Durability::Immediate)
                    .map_err(set_dur_err_to_io)?;
                {
                    let meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                    check_schema_version_mut(&meta)?;
                    let mut tbl = tx.open_table(IMAGES).map_err(tbl_err_to_io)?;
                    for (k, _) in &bad_rows {
                        tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
                    }
                }
                tx.commit().map_err(commit_err_to_io)?;
                Ok(())
            });
            match del_res {
                Ok(()) => {
                    g.quarantine_copy_saved = None;
                    return self.load_or_reconcile_locked(g, can_mutate);
                }
                Err(e) if is_space_exhausted_io(&e) || is_deferrable_io_err(&e) => {
                    g.append_damage(format!(
                        "unreadable image record(s) kept in {} while disk is unavailable: {e}",
                        self.db_path.display()
                    ));
                    return Ok(state.images);
                }
                Err(e) if is_corrupt_io_err(&e) => {
                    return self.recover_corrupt_db_locked(g, can_mutate, false);
                }
                Err(e) => return Err(e),
            }
        }

        // 2a. If images.db existed without migrated:images, perform initial
        // images.json migration (and guest-store-id if present and valid).
        if !state.migrated {
            let legacy = read_legacy_snapshot(&self.legacy_path)?;
            let (legacy_guest, legacy_guest_bad) = if !state.guest_id_migrated {
                read_legacy_guest_store_id(&self.root)?
            } else {
                (None, false)
            };
            let (merged, sha_opt, fp_opt) = if let Some(ref leg) = legacy {
                let (copy_ok, unsaved) = self.keep_legacy_corrupt_copy_if_needed(g, leg);
                if let Some(m) = unsaved {
                    pending_damage.push(m);
                }
                let merged = merge_legacy_images(
                    state.images,
                    &leg.images,
                    &HashMap::new(),
                    false,
                );
                (
                    merged,
                    copy_ok.then_some(leg.sha256),
                    Some(leg.fingerprints.clone()),
                )
            } else {
                (state.images, None, None)
            };
            // Preserve malformed legacy guest-store-id so reconcile_guest_layers
            // still sees `store_id_changed = true` on the first upgrade boot.
            let mark_gid_migrated = state.guest_id_migrated || !legacy_guest_bad;
            let commit_res = self.with_writable_db(g, |db| {
                commit_images_and_meta(
                    db,
                    &merged,
                    sha_opt.as_ref(),
                    fp_opt.as_ref(),
                    legacy_guest.as_deref(),
                    mark_gid_migrated,
                )
            });
            match commit_res {
                Ok(()) => {
                    g.quarantine_copy_saved = None;
                    g.legacy_copy_saved = None;
                    g.pending_legacy_meta = None;
                    g.set_damage(join_damage(&pending_damage));
                    return Ok(merged);
                }
                Err(e) if is_space_exhausted_io(&e) || is_deferrable_io_err(&e) => {
                    if let Some(fps) = fp_opt {
                        g.pending_legacy_meta = Some((sha_opt, fps));
                    }
                    pending_damage.push(format!(
                        "image migration commit deferred while storage is unavailable: {e}"
                    ));
                    g.set_damage(join_damage(&pending_damage));
                    return Ok(merged);
                }
                Err(e) if is_corrupt_io_err(&e) => {
                    return self.recover_corrupt_db_locked(g, can_mutate, false);
                }
                Err(e) => return Err(e),
            }
        }

        // 2b. If only guest_store_id is unmigrated, migrate valid/absent
        // guest-store-id WITHOUT returning early so step 3 rollback merge
        // still runs. Skip entirely (no DB write) if legacy guest-store-id is
        // malformed so reconcile_guest_layers still sees `store_id_changed`.
        if !state.guest_id_migrated {
            let (legacy_guest, legacy_guest_bad) = read_legacy_guest_store_id(&self.root)?;
            if !legacy_guest_bad {
                let commit_res = self.with_writable_db(g, |db| {
                    let mut tx = db.begin_write().map_err(tx_err_to_io)?;
                    tx.set_durability(Durability::Immediate)
                        .map_err(set_dur_err_to_io)?;
                    {
                        let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                        check_schema_version_mut(&meta)?;
                        meta.insert(KEY_SCHEMA_VERSION, SCHEMA_VERSION)
                            .map_err(storage_err_to_io)?;
                        meta.insert(KEY_MIGRATED_GUEST_STORE_ID, 1u64)
                            .map_err(storage_err_to_io)?;
                        if let Some(ref sid) = legacy_guest {
                            let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                            mb.insert(KEY_GUEST_STORE_ID, sid.as_bytes())
                                .map_err(storage_err_to_io)?;
                        }
                    }
                    tx.commit().map_err(commit_err_to_io)?;
                    Ok(())
                });
                match commit_res {
                    Ok(()) => {}
                    Err(e) if is_space_exhausted_io(&e) || is_deferrable_io_err(&e) => {
                        pending_damage.push(format!(
                            "guest store ID migration deferred while storage is unavailable: {e}"
                        ));
                    }
                    Err(e) if is_corrupt_io_err(&e) => {
                        return self.recover_corrupt_db_locked(g, can_mutate, false);
                    }
                    Err(e) => return Err(e),
                }
            }
        }

        // 3. Check for rollback-to-v0.3.4 and re-upgrade changes in images.json.
        let legacy_diff =
            self.legacy_changed_raw(&self.legacy_path, state.legacy_sha256.as_ref())?;
        if legacy_diff
            && let Some(leg) = read_legacy_snapshot(&self.legacy_path)?
        {
            let (copy_ok, unsaved) = self.keep_legacy_corrupt_copy_if_needed(g, &leg);
            if let Some(m) = unsaved {
                pending_damage.push(m);
            }
            let allow_del = self.allow_legacy_deletions(&leg);
            let merged = merge_legacy_images(
                state.images,
                &leg.images,
                &state.legacy_fingerprints,
                allow_del,
            );
            let mut all_fp = state.legacy_fingerprints;
            if leg.corrupt_error.is_none() {
                // Drop fingerprints for tags absent from a cleanly parsed
                // images.json (both genuine deletions and v0.3.4 salvage
                // repairs) so (a) re-pulling a deleted tag is treated as new,
                // and (b) removing an images.json.corrupt-* copy later will
                // not retroactively delete salvaged-out records.
                all_fp.retain(|k, _| leg.fingerprints.contains_key(k));
            }
            for (k, v) in &leg.fingerprints {
                all_fp.insert(k.clone(), v.clone());
            }
            let sha_opt = copy_ok.then_some(leg.sha256);
            let commit_res = self.with_writable_db(g, |db| {
                commit_images_and_meta(db, &merged, sha_opt.as_ref(), Some(&all_fp), None, false)
            });
            g.legacy_stat = None;
            match commit_res {
                Ok(()) => {
                    g.quarantine_copy_saved = None;
                    g.legacy_copy_saved = None;
                    g.pending_legacy_meta = None;
                    g.set_damage(join_damage(&pending_damage));
                    return Ok(merged);
                }
                Err(e) if is_space_exhausted_io(&e) || is_deferrable_io_err(&e) => {
                    g.pending_legacy_meta = Some((sha_opt, all_fp));
                    pending_damage.push(format!(
                        "rollback image merge deferred while storage is unavailable: {e}"
                    ));
                    g.set_damage(join_damage(&pending_damage));
                    return Ok(merged);
                }
                Err(e) if is_corrupt_io_err(&e) => {
                    return self.recover_corrupt_db_locked(g, can_mutate, false);
                }
                Err(e) => return Err(e),
            }
        }

        g.quarantine_copy_saved = None;
        g.corrupt_copy_saved = None;
        g.legacy_copy_saved = None;
        g.pending_legacy_meta = None;
        g.set_damage(join_damage(&pending_damage));
        Ok(state.images)
    }

    fn migrate_from_legacy_locked(
        &self,
        g: &mut Inner,
        can_mutate: bool,
    ) -> io::Result<Vec<Image>> {
        let leg_opt = read_legacy_snapshot(&self.legacy_path)?;
        let (legacy_guest, legacy_guest_bad) = read_legacy_guest_store_id(&self.root)?;
        let Some(leg) = leg_opt else {
            if let Some(ref gid) = legacy_guest
                && can_mutate
            {
                let _ = self.init_db_atomically(
                    g,
                    Some((&[], None, None, Some(gid), true)),
                    false,
                );
            }
            g.set_damage(None);
            return Ok(Vec::new());
        };

        let deduped = dedup_first_wins(&leg.images);
        if !can_mutate {
            if let Some(ref err) = leg.corrupt_error {
                g.set_damage(Some(format!(
                    "image index unreadable ({err}) on read-only storage"
                )));
            } else {
                g.set_damage(None);
            }
            return Ok(deduped);
        }

        let (copy_ok, unsaved) = self.keep_legacy_corrupt_copy_if_needed(g, &leg);
        g.set_damage(unsaved);
        let sha = copy_ok.then_some(&leg.sha256);
        let fps = Some(&leg.fingerprints);
        let mark_gid_migrated = !legacy_guest_bad;

        match self.init_db_atomically(
            g,
            Some((&deduped, sha, fps, legacy_guest.as_deref(), mark_gid_migrated)),
            false,
        ) {
            Ok(true) => {
                g.legacy_copy_saved = None;
                Ok(deduped)
            }
            Ok(false) => {
                // Another process created images.db first; reload the winner
                // instead of returning our stale legacy snapshot.
                self.load_or_reconcile_locked(g, can_mutate)
            }
            Err(e) if is_deferrable_io_err(&e) || is_space_exhausted_io(&e) => {
                // Read-only or full disk: serve the parsed/salvaged legacy
                // images from memory so `docker images` / `docker rmi` still work.
                Ok(deduped)
            }
            Err(e) => Err(e),
        }
    }

    /// Keeps a `0o600` `images.json.corrupt-*` copy when `leg` failed JSON
    /// parsing, WITHOUT modifying or moving `images.json`. Deduplicates against
    /// `g.legacy_copy_saved` and existing copies on disk so retries never flood
    /// duplicate backup files.
    fn keep_legacy_corrupt_copy_if_needed(
        &self,
        g: &mut Inner,
        leg: &LegacySnapshot,
    ) -> (bool, Option<String>) {
        let Some(ref err) = leg.corrupt_error else {
            return (true, None);
        };
        if let Some((h, ref p)) = g.legacy_copy_saved
            && h == leg.sha256
            && p.is_file()
        {
            return (true, None);
        }
        if let Some(existing) = find_matching_corrupt_copy(&self.legacy_path, &leg.sha256) {
            g.legacy_copy_saved = Some((leg.sha256, existing));
            return (true, None);
        }
        let kept = jsonfile::keep_copy(&self.legacy_path, &leg.raw);
        let mut unsaved = None;
        let kept_msg = match &kept {
            Ok(aside) => {
                g.legacy_copy_saved = Some((leg.sha256, aside.clone()));
                format!("copied to {}", aside.display())
            }
            Err(e) => {
                unsaved = Some(format!(
                    "image index unreadable ({err}); backup copy could not be saved: {e}"
                ));
                format!("not copied aside: {e}")
            }
        };
        let lost = missing(&leg.raw, &leg.images);
        let lost_msg = if lost.is_empty() {
            String::new()
        } else {
            format!(
                "; dropped from the list: {} (their layers are kept while the copy is)",
                lost.join(", ")
            )
        };
        log_error(&format!(
            "image index unreadable ({err}): {kept_msg}, {} image(s) recovered{lost_msg}",
            leg.images.len()
        ));
        (kept.is_ok(), unsaved)
    }

    /// Ensures unreadable JSON rows have a durable `0o600` `images.db.corrupt-*`
    /// backup copy before attempting to delete them from `IMAGES`. Updates
    /// `g.quarantine_copy_saved` immediately and checks existing copies on disk
    /// so retries across the same or different processes never flood duplicates.
    fn ensure_quarantine_backup_saved(
        &self,
        g: &mut Inner,
        bad_rows: &[(String, Vec<u8>)],
    ) -> Option<String> {
        let buf = format_quarantined_rows(bad_rows);
        let buf_hash: [u8; 32] = Sha256::digest(&buf).into();

        if let Some((h, ref p)) = g.quarantine_copy_saved
            && h == buf_hash
            && p.is_file()
        {
            return None;
        }
        if let Some(existing) = find_matching_corrupt_copy(&self.db_path, &buf_hash) {
            g.quarantine_copy_saved = Some((buf_hash, existing));
            return None;
        }
        match jsonfile::keep_copy(&self.db_path, &buf) {
            Ok(c) => {
                log_error(&format!(
                    "quarantined {} unreadable image record(s) from {} to {}",
                    bad_rows.len(),
                    self.db_path.display(),
                    c.display()
                ));
                g.quarantine_copy_saved = Some((buf_hash, c));
                None
            }
            Err(e) => {
                log_error(&format!(
                    "unreadable image record(s) kept in {}: backup copy failed: {e}",
                    self.db_path.display()
                ));
                Some(format!(
                    "{} unreadable image record(s) could not be exported: {e}",
                    bad_rows.len()
                ))
            }
        }
    }

    /// Revalidates corruption under the cross-process lock, copies corrupt
    /// `images.db` aside (`0o600` `images.db.corrupt-*`), and swaps in a clean
    /// initialized `images.db` marked migrated so stale `images.json` and
    /// `guest-store-id` are never resurrected.
    fn recover_corrupt_db_locked(
        &self,
        g: &mut Inner,
        can_mutate: bool,
        propagate_space_err: bool,
    ) -> io::Result<Vec<Image>> {
        g.invalidate_cache();
        if !can_mutate {
            g.set_damage(Some(format!(
                "damaged {} cannot be recovered on read-only storage",
                self.db_path.display()
            )));
            return Ok(Vec::new());
        }

        // Revalidate under the cross-process lock (including a full integrity
        // check + table read) so we never replace a database another process
        // already repaired or that is merely locked/unclean.
        match self.revalidate_corrupt_under_lock(g)? {
            RevalidateResult::Healthy => {
                if propagate_space_err {
                    return Ok(Vec::new());
                }
                return self.load_or_reconcile_locked(g, can_mutate);
            }
            RevalidateResult::ConfirmedCorrupt => {}
        }

        // Salvage any checksum-valid `data_root` records BEFORE attempting to
        // copy aside or rebuild so even a full-disk backup failure still serves
        // readable images on read paths. If the database exceeds the in-memory
        // salvage cap, fail closed rather than replacing a huge readable index
        // with an empty database.
        let salvaged = match self.try_salvage_readable_state(g) {
            SalvageOutcome::Salvaged(state, gid) => Some((state, gid)),
            SalvageOutcome::SizeLimitExceeded => {
                let msg = format!(
                    "{} needs recovery but exceeds the {} MiB in-memory salvage limit; leaving database untouched",
                    self.db_path.display(),
                    MAX_IN_MEMORY_REPAIR_BYTES >> 20
                );
                g.set_damage(Some(msg.clone()));
                log_error(&msg);
                return Err(io::Error::other(msg));
            }
            SalvageOutcome::Unrecoverable => None,
        };

        // Key saved backup copy by content SHA-256 of the corrupt database so
        // retries reuse the same backup while a distinct second corruption
        // always gets its own fresh backup copy.
        let corrupt_hash = hash_file(&self.db_path).ok();
        let backup_path = match (corrupt_hash, g.corrupt_copy_saved.as_ref()) {
            (Some(h), Some((saved_h, existing))) if *saved_h == h && existing.is_file() => {
                existing.clone()
            }
            (Some(h), _) => match find_matching_corrupt_copy(&self.db_path, &h) {
                Some(existing) => {
                    g.corrupt_copy_saved = Some((h, existing.clone()));
                    existing
                }
                None => match copy_file_aside_private(&self.db_path) {
                    Ok(p) => {
                        g.corrupt_copy_saved = Some((h, p.clone()));
                        p
                    }
                    Err(e) => {
                        g.set_damage(Some(format!(
                            "damaged {} could not be copied aside: {e}",
                            self.db_path.display()
                        )));
                        log_error(&format!(
                            "image database {} unreadable and could not be copied aside: {e}",
                            self.db_path.display()
                        ));
                        if propagate_space_err {
                            return Err(e);
                        }
                        return Ok(salvaged.map_or_else(Vec::new, |(s, _)| s.images));
                    }
                },
            },
            (None, _) => match copy_file_aside_private(&self.db_path) {
                Ok(p) => p,
                Err(e) => {
                    g.set_damage(Some(format!(
                        "damaged {} could not be copied aside: {e}",
                        self.db_path.display()
                    )));
                    log_error(&format!(
                        "image database {} unreadable and could not be copied aside: {e}",
                        self.db_path.display()
                    ));
                    if propagate_space_err {
                        return Err(e);
                    }
                    return Ok(salvaged.map_or_else(Vec::new, |(s, _)| s.images));
                }
            },
        };

        if let Some((ref s, _)) = salvaged
            && !s.unreadable.is_empty()
        {
            let _ = self.ensure_quarantine_backup_saved(g, &s.unreadable);
        }

        // Snapshot current legacy images.json SHA-256 + fingerprints so stale
        // legacy JSON is never resurrected over an empty recovered images.db.
        let legacy = read_legacy_snapshot(&self.legacy_path)?;
        let current_legacy_sha = legacy.as_ref().map(|l| &l.sha256);
        let current_legacy_fps = legacy.as_ref().map(|l| &l.fingerprints);

        let seed: InitSeed<'_> = match &salvaged {
            Some((s, gid)) if s.migrated => (
                &s.images,
                s.legacy_sha256.as_ref(),
                Some(&s.legacy_fingerprints),
                gid.as_deref(),
                s.guest_id_migrated,
            ),
            Some((s, gid)) => (
                &s.images,
                current_legacy_sha,
                current_legacy_fps,
                gid.as_deref(),
                s.guest_id_migrated,
            ),
            None => (&[], current_legacy_sha, current_legacy_fps, None, true),
        };
        let salvaged_count = salvaged.as_ref().map_or(0, |(s, _)| s.images.len());

        let tmp_init = match self.create_populated_init_file(g, Some(seed)) {
            Ok(p) => p,
            Err(e)
                if !propagate_space_err
                    && (is_space_exhausted_io(&e) || is_deferrable_io_err(&e)) =>
            {
                g.set_damage(Some(format!(
                    "damaged {} copied to {} but replacement deferred while storage is unavailable: {e}",
                    self.db_path.display(),
                    backup_path.display()
                )));
                return Ok(salvaged.map_or_else(Vec::new, |(s, _)| s.images));
            }
            Err(e) => return Err(e),
        };
        let _active = ActiveInitGuard::register(tmp_init.clone());

        #[cfg(windows)]
        {
            if let Ok(meta) = fs::metadata(&self.db_path) {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(&self.db_path, perms);
                }
            }
        }

        if let Err(e) = fs::rename(&tmp_init, &self.db_path) {
            let _ = fs::remove_file(&tmp_init);
            g.set_damage(Some(format!(
                "damaged {} copied to {} but replacement failed: {e}",
                self.db_path.display(),
                backup_path.display()
            )));
            if !propagate_space_err
                && (is_space_exhausted_io(&e) || is_deferrable_io_err(&e))
            {
                return Ok(salvaged.map_or_else(Vec::new, |(s, _)| s.images));
            }
            return Err(e);
        }
        jsonfile::sync_dir(&self.root);
        g.corrupt_copy_saved = None;
        g.quarantine_copy_saved = None;
        g.legacy_copy_saved = None;
        g.pending_legacy_meta = None;
        g.legacy_stat = None;
        g.set_damage(None);
        if salvaged.is_some() {
            log_error(&format!(
                "image database {} had damaged internal pages; kept a copy at {} and rebuilt index preserving {salvaged_count} readable image(s)",
                self.db_path.display(),
                backup_path.display()
            ));
            if !propagate_space_err {
                // Re-enter reconcile once on the newly rebuilt healthy DB so
                // any pending rollback merge in images.json applies immediately.
                return self.load_or_reconcile_locked(g, can_mutate);
            }
            return Ok(salvaged.map_or_else(Vec::new, |(s, _)| s.images));
        }
        log_error(&format!(
            "image database {} was corrupted; kept a copy at {} and started a fresh index",
            self.db_path.display(),
            backup_path.display()
        ));
        Ok(Vec::new())
    }

    /// Attempts a checksum-verified read-only read of `data_root` from a
    /// database whose `system_root` / allocator pages were damaged.
    ///
    /// First tries a direct `open_ro_once`; if that fails (because the file was
    /// left unclean with `RECOVERY_REQUIRED` after SIGKILL/crash, or because
    /// the mount lacks byte-range locks and fell back to `ExclusiveWriter`),
    /// loads a bounded private copy into memory, clears `RECOVERY_REQUIRED` in
    /// that private copy only, and opens it read-only in `MultiWriter` mode
    /// with full `data_root` checksum verification.
    fn try_salvage_readable_state(&self, g: &mut Inner) -> SalvageOutcome {
        if let Ok(ro) = self.open_ro_once(g)
            && let Some((state, gid)) = read_salvaged_from_ro(&ro)
        {
            return SalvageOutcome::Salvaged(state, gid);
        }
        let mut bytes = match read_bounded_db_bytes(&self.db_path) {
            Ok(b) => b,
            Err(DatabaseError::RepairAborted) => return SalvageOutcome::SizeLimitExceeded,
            Err(_) => return SalvageOutcome::Unrecoverable,
        };
        if bytes.len() <= REDB_GOD_BYTE_OFFSET || !bytes.starts_with(&REDB_MAGIC) {
            return SalvageOutcome::Unrecoverable;
        }
        bytes[REDB_GOD_BYTE_OFFSET] &= !REDB_RECOVERY_REQUIRED_BIT;
        let mem = InMemoryBackend::new();
        if mem.set_len(bytes.len() as u64).is_err() || mem.write(0, &bytes).is_err() {
            return SalvageOutcome::Unrecoverable;
        }
        let Ok(ro) = Database::builder()
            .set_concurrency_mode(ConcurrencyMode::MultiWriter)
            .set_check_integrity_on_open(true)
            .open_read_only_with_backend(SalvageInMemoryBackend(mem))
        else {
            return SalvageOutcome::Unrecoverable;
        };
        match read_salvaged_from_ro(&ro) {
            Some((state, gid)) => SalvageOutcome::Salvaged(state, gid),
            None => SalvageOutcome::Unrecoverable,
        }
    }

    fn revalidate_corrupt_under_lock(&self, g: &mut Inner) -> io::Result<RevalidateResult> {
        let mode = match g.mode {
            AccessMode::MultiWriter => ConcurrencyMode::MultiWriter,
            AccessMode::ShortLivedExclusive => ConcurrencyMode::ExclusiveWriter,
        };
        // Full integrity check on revalidation under CrossProcessLock.
        match self.open_rw_once(
            mode,
            true,
            #[cfg(test)]
            g.sim,
        ) {
            Ok((db, _id)) => match read_db_state(&db) {
                Ok(_) => {
                    drop(db);
                    Ok(RevalidateResult::Healthy)
                }
                Err(e) if is_corrupt_io_err(&e) => Ok(RevalidateResult::ConfirmedCorrupt),
                Err(e) => Err(e),
            },
            Err(e) if is_locking_unsupported(&e) && mode == ConcurrencyMode::MultiWriter => {
                g.mode = AccessMode::ShortLivedExclusive;
                self.revalidate_corrupt_under_lock(g)
            }
            Err(e) if is_corrupt_db_error(&e) => Ok(RevalidateResult::ConfirmedCorrupt),
            Err(e) if is_deferrable_db_err(&e) => {
                // Corrupt 0o400 images.db inside a writable dir: verify corruption
                // via read-only open (plus full read) before replacing, and fail
                // closed on RepairAborted or non-corruption errors.
                match self.open_ro_once(g) {
                    Ok(ro) => match read_db_state_ro(&ro) {
                        Ok(_) => Ok(RevalidateResult::Healthy),
                        Err(e) if is_corrupt_io_err(&e) => Ok(RevalidateResult::ConfirmedCorrupt),
                        Err(e) => Err(e),
                    },
                    Err(ro_err) if is_corrupt_db_error(&ro_err) => {
                        Ok(RevalidateResult::ConfirmedCorrupt)
                    }
                    Err(ro_err) => Err(db_err_to_io(ro_err)),
                }
            }
            Err(e) => Err(db_err_to_io(e)),
        }
    }

    /// Opens `images.db` for reconcile checking: reuses cached Unix `MultiWriter`
    /// handle if valid, otherwise performs a zero-write integrity-checked RO
    /// open first (upgrading to RW only if `RepairAborted` requires crash
    /// recovery).
    fn open_for_reconcile_check<'a>(&self, g: &'a mut Inner) -> io::Result<OpenReadResult<'a>> {
        if g.mode == AccessMode::MultiWriter {
            #[cfg(unix)]
            {
                if let Some(c) = g.cached.as_ref() {
                    match FileIdentity::of_no_follow(&self.db_path) {
                        Ok(cur) if cur == c.id => {
                            return Ok(OpenReadResult::ReadWrite(DbBorrow::Cached(
                                &g.cached.as_ref().expect("checked").db,
                            )));
                        }
                        _ => {
                            g.cached = None;
                        }
                    }
                }
            }
        }
        match self.open_ro_once(g) {
            Ok(ro) => Ok(OpenReadResult::ReadOnly(ReadOnlyDb::File(ro))),
            Err(e) if is_corrupt_db_error(&e) => Ok(OpenReadResult::Corrupt),
            // Unclean shutdown (RepairAborted) or busy MultiWriter writer:
            // open RW with full integrity verification to replay/recover safely.
            Err(DatabaseError::RepairAborted) | Err(DatabaseError::DatabaseAlreadyOpen) => {
                self.open_existing_rw_for_mutation(g, true)
            }
            Err(e) => Err(db_err_to_io(e)),
        }
    }

    fn open_ro_only_for_read<'a>(&self, g: &'a mut Inner) -> io::Result<OpenReadResult<'a>> {
        self.open_ro_fallback(g)
    }

    fn open_existing_rw_for_mutation<'a>(
        &self,
        g: &'a mut Inner,
        check_integrity: bool,
    ) -> io::Result<OpenReadResult<'a>> {
        if g.mode == AccessMode::MultiWriter {
            #[cfg(unix)]
            {
                if !check_integrity
                    && let Some(c) = g.cached.as_ref()
                {
                    match FileIdentity::of_no_follow(&self.db_path) {
                        Ok(cur) if cur == c.id => {
                            return Ok(OpenReadResult::ReadWrite(DbBorrow::Cached(
                                &g.cached.as_ref().expect("checked").db,
                            )));
                        }
                        _ => {
                            g.cached = None;
                        }
                    }
                }
            }
            match self.open_rw_with_retry(
                ConcurrencyMode::MultiWriter,
                check_integrity,
                #[cfg(test)]
                g.sim,
            ) {
                Ok((db, _id)) => {
                    #[cfg(unix)]
                    {
                        g.cached = Some(CachedDb { db, id: _id });
                        return Ok(OpenReadResult::ReadWrite(DbBorrow::Cached(
                            &g.cached.as_ref().expect("set above").db,
                        )));
                    }
                    #[cfg(not(unix))]
                    {
                        return Ok(OpenReadResult::ReadWrite(DbBorrow::Owned(db)));
                    }
                }
                Err(e) if is_locking_unsupported(&e) => {
                    g.mode = AccessMode::ShortLivedExclusive;
                }
                Err(e) if is_corrupt_db_error(&e) => return Ok(OpenReadResult::Corrupt),
                Err(e)
                    if is_deferrable_db_err(&e)
                        || is_space_exhausted_db(&e)
                        || is_lock_table_exhausted_db(&e) =>
                {
                    return self.open_ro_fallback(g);
                }
                Err(e) => return Err(db_err_to_io(e)),
            }
        }

        match self.open_rw_with_retry(
            ConcurrencyMode::ExclusiveWriter,
            check_integrity,
            #[cfg(test)]
            g.sim,
        ) {
            Ok((db, _id)) => Ok(OpenReadResult::ReadWrite(DbBorrow::Owned(db))),
            Err(e) if is_corrupt_db_error(&e) => Ok(OpenReadResult::Corrupt),
            Err(e)
                if is_deferrable_db_err(&e)
                    || is_space_exhausted_db(&e)
                    || is_lock_table_exhausted_db(&e) =>
            {
                self.open_ro_fallback(g)
            }
            Err(e) => Err(db_err_to_io(e)),
        }
    }

    fn open_ro_fallback<'a>(&self, g: &'a mut Inner) -> io::Result<OpenReadResult<'a>> {
        match self.open_ro_once(g) {
            Ok(ro) => Ok(OpenReadResult::ReadOnly(ReadOnlyDb::File(ro))),
            Err(e) if is_corrupt_db_error(&e) => Ok(OpenReadResult::Corrupt),
            // RepairAborted means unclean shutdown (SIGKILL or full-disk
            // aborted commit) on read-only or full storage. Replay crash
            // recovery on an in-memory copy so `docker images` and blob prune
            // keep working without writing to disk or misclassifying as corrupt.
            Err(DatabaseError::RepairAborted) => match self.open_in_memory_repair() {
                Ok(mem_db) => Ok(OpenReadResult::ReadOnly(ReadOnlyDb::InMemory(mem_db))),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{} needs writable crash recovery before it can be read",
                        self.db_path.display()
                    ),
                )),
            },
            Err(e) => Err(db_err_to_io(e)),
        }
    }

    fn open_in_memory_repair(&self) -> Result<Database, DatabaseError> {
        let bytes = read_bounded_db_bytes(&self.db_path)?;
        let mem = InMemoryBackend::new();
        mem.set_len(bytes.len() as u64)
            .map_err(|e| DatabaseError::Storage(StorageError::Io(io::Error::other(e.to_string()))))?;
        mem.write(0, &bytes)
            .map_err(|e| DatabaseError::Storage(StorageError::Io(io::Error::other(e.to_string()))))?;
        Database::builder()
            .set_concurrency_mode(ConcurrencyMode::ExclusiveWriter)
            .set_check_integrity_on_open(true)
            .create_with_backend(mem)
    }

    fn open_ro_once(&self, g: &mut Inner) -> Result<ReadOnlyDatabase, DatabaseError> {
        let mode = match g.mode {
            AccessMode::MultiWriter => ConcurrencyMode::MultiWriter,
            AccessMode::ShortLivedExclusive => ConcurrencyMode::ExclusiveWriter,
        };
        let res = self.open_ro_with_mode(
            mode,
            #[cfg(test)]
            g.sim,
        );
        match res {
            Err(e) if is_locking_unsupported(&e) && mode == ConcurrencyMode::MultiWriter => {
                g.mode = AccessMode::ShortLivedExclusive;
                self.open_ro_with_mode(
                    ConcurrencyMode::ExclusiveWriter,
                    #[cfg(test)]
                    g.sim,
                )
            }
            other => other,
        }
    }

    fn open_ro_with_mode(
        &self,
        mode: ConcurrencyMode,
        #[cfg(test)] sim: SimulatedLockSupport,
    ) -> Result<ReadOnlyDatabase, DatabaseError> {
        let file = open_db_file(&self.db_path, false)?;
        let fb = FileBackend::new(file);
        #[cfg(test)]
        if sim != SimulatedLockSupport::Native {
            let backend = SimulatedLockBackend { inner: fb, sim };
            return Database::builder()
                .set_concurrency_mode(mode)
                .set_check_integrity_on_open(true)
                .open_read_only_with_backend(backend);
        }
        Database::builder()
            .set_concurrency_mode(mode)
            .set_check_integrity_on_open(true)
            .open_read_only_with_backend(fb)
    }

    fn open_rw_once(
        &self,
        mode: ConcurrencyMode,
        check_integrity: bool,
        #[cfg(test)] sim: SimulatedLockSupport,
    ) -> Result<(Database, OpenedId), DatabaseError> {
        // Retry up to 4 times if a peer atomically swaps images.db between our
        // open(O_NOFOLLOW) and pathname identity verification.
        for _ in 0..4 {
            let file = open_db_file(&self.db_path, true)?;
            let meta = file.metadata()?;
            if meta.len() == 0 {
                return Err(DatabaseError::Storage(StorageError::Corrupted(
                    "empty database file".into(),
                )));
            }
            #[cfg(unix)]
            let fd_id = FileIdentity::from_metadata(&meta);
            tighten_private_mode_fd(&file, &meta);

            let fb = FileBackend::new(file);
            #[cfg(test)]
            let db = if sim != SimulatedLockSupport::Native {
                let backend = SimulatedLockBackend { inner: fb, sim };
                Database::builder()
                    .set_concurrency_mode(mode)
                    .set_check_integrity_on_open(check_integrity)
                    .create_with_backend(backend)?
            } else {
                Database::builder()
                    .set_concurrency_mode(mode)
                    .set_check_integrity_on_open(check_integrity)
                    .create_with_backend(fb)?
            };
            #[cfg(not(test))]
            let db = Database::builder()
                .set_concurrency_mode(mode)
                .set_check_integrity_on_open(check_integrity)
                .create_with_backend(fb)?;

            #[cfg(unix)]
            {
                if FileIdentity::of_no_follow(&self.db_path).is_ok_and(|cur| cur == fd_id) {
                    return Ok((db, fd_id));
                }
                drop(db);
                continue;
            }
            #[cfg(not(unix))]
            {
                return Ok((db, ()));
            }
        }
        Err(DatabaseError::DatabaseAlreadyOpen)
    }

    fn open_rw_with_retry(
        &self,
        mode: ConcurrencyMode,
        check_integrity: bool,
        #[cfg(test)] sim: SimulatedLockSupport,
    ) -> Result<(Database, OpenedId), DatabaseError> {
        let start = Instant::now();
        loop {
            match self.open_rw_once(
                mode,
                check_integrity,
                #[cfg(test)]
                sim,
            ) {
                Err(DatabaseError::DatabaseAlreadyOpen) if start.elapsed() < OPEN_RETRY_TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => return other,
            }
        }
    }

    fn with_writable_db<T>(
        &self,
        g: &mut Inner,
        mut f: impl FnMut(&Database) -> io::Result<T>,
    ) -> io::Result<T> {
        for attempt in 0..2 {
            let db_guard = self.open_for_write(g)?;
            match f(db_guard.db()) {
                Ok(v) => return Ok(v),
                Err(e) => {
                    drop(db_guard);
                    g.invalidate_cache();
                    if attempt == 0 && is_previous_io_err(&e) {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        unreachable!()
    }

    fn open_for_write<'a>(&self, g: &'a mut Inner) -> io::Result<DbBorrow<'a>> {
        if g.mode == AccessMode::MultiWriter {
            #[cfg(unix)]
            {
                if let Some(c) = g.cached.as_ref() {
                    match FileIdentity::of_no_follow(&self.db_path) {
                        Ok(cur) if cur == c.id => {
                            return Ok(DbBorrow::Cached(&g.cached.as_ref().expect("checked").db));
                        }
                        _ => {
                            g.cached = None;
                        }
                    }
                }
            }
            // Always run full integrity verification on uncached RW opens so
            // damaged system_root / allocator pages return StorageError::Corrupted
            // instead of panicking. Unix caches the verified MultiWriter handle
            // in `g.cached`, while clean reads stay strictly zero-write via
            // `ReadOnlyDatabase`.
            match self.open_rw_with_retry(
                ConcurrencyMode::MultiWriter,
                true,
                #[cfg(test)]
                g.sim,
            ) {
                Ok((db, _id)) => {
                    #[cfg(unix)]
                    {
                        g.cached = Some(CachedDb { db, id: _id });
                        return Ok(DbBorrow::Cached(&g.cached.as_ref().expect("set above").db));
                    }
                    #[cfg(not(unix))]
                    {
                        return Ok(DbBorrow::Owned(db));
                    }
                }
                Err(e) if is_locking_unsupported(&e) => {
                    g.mode = AccessMode::ShortLivedExclusive;
                }
                Err(e) => return Err(db_err_to_io(e)),
            }
        }

        let (db, _) = self
            .open_rw_with_retry(
                ConcurrencyMode::ExclusiveWriter,
                true,
                #[cfg(test)]
                g.sim,
            )
            .map_err(db_err_to_io)?;
        Ok(DbBorrow::Owned(db))
    }

    fn read_guest_store_id_from_db(
        &self,
        g: &mut Inner,
        can_mutate: bool,
    ) -> io::Result<GuestIdFromDb> {
        for attempt in 0..2 {
            // Strictly zero-write RO open unless cached Unix handle is already
            // valid or RepairAborted requires writable crash recovery under a
            // real CrossProcessLock.
            let open_res = if can_mutate {
                self.open_for_reconcile_check(g)
            } else {
                self.open_ro_only_for_read(g)
            };
            let res = match open_res {
                Ok(OpenReadResult::ReadWrite(db_guard)) => {
                    let r = read_guest_id_meta(db_guard.db());
                    drop(db_guard);
                    r
                }
                Ok(OpenReadResult::ReadOnly(ro)) => ro.read_guest_id_meta(),
                Ok(OpenReadResult::Corrupt) => return Ok(GuestIdFromDb::Corrupt),
                Err(e) => return Err(e),
            };
            match res {
                Ok((_migrated, Some(bytes))) => {
                    let text = String::from_utf8_lossy(&bytes);
                    return Ok(match normalize_store_id(text.trim()) {
                        Ok(id) => GuestIdFromDb::Present((Some(id), false)),
                        Err(_) => GuestIdFromDb::Present((None, true)),
                    });
                }
                Ok((true, None)) => return Ok(GuestIdFromDb::MigratedAbsent),
                Ok((false, None)) => return Ok(GuestIdFromDb::NotMigrated),
                Err(e) => {
                    g.invalidate_cache();
                    if attempt == 0 && is_previous_io_err(&e) {
                        continue;
                    }
                    if is_corrupt_io_err(&e) {
                        return Ok(GuestIdFromDb::Corrupt);
                    }
                    return Err(e);
                }
            }
        }
        unreachable!()
    }

    fn legacy_changed_cached(
        &self,
        g: &mut Inner,
        stored_sha: Option<&[u8; 32]>,
    ) -> io::Result<bool> {
        let meta = match fs::metadata(&self.legacy_path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                g.legacy_stat = None;
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        #[cfg(unix)]
        let id = FileIdentity::from_metadata(&meta);
        let len = meta.len();
        let modified = meta.modified().ok();
        if let Some(ref cached) = g.legacy_stat
            && modified.is_some()
            && cached.len == len
            && cached.modified == modified
        {
            #[cfg(unix)]
            let same_id = cached.id == id;
            #[cfg(not(unix))]
            let same_id = true;
            if same_id {
                return Ok(stored_sha != Some(&cached.sha256));
            }
        }
        let raw = match fs::read(&self.legacy_path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                g.legacy_stat = None;
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        let sha: [u8; 32] = Sha256::digest(&raw).into();
        g.legacy_stat = Some(LegacyStatCache {
            #[cfg(unix)]
            id,
            len,
            modified,
            sha256: sha,
        });
        Ok(stored_sha != Some(&sha))
    }

    fn legacy_changed_raw(
        &self,
        path: &Path,
        stored_sha: Option<&[u8; 32]>,
    ) -> io::Result<bool> {
        let raw = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        };
        let sha: [u8; 32] = Sha256::digest(&raw).into();
        Ok(stored_sha != Some(&sha))
    }

    /// Atomically creates `images.db` via a private `0o600` `.init` side file
    /// and publishes it via `hard_link` (with safe `rename` fallback when
    /// `hard_link` is unsupported, e.g. exFAT/FAT32/SMB/FUSE). Returns
    /// `Ok(true)` if this call created `images.db`, or `Ok(false)` if another
    /// writer raced and won. Never leaves a 0-byte `images.db` on crash.
    fn init_db_atomically(
        &self,
        g: &mut Inner,
        seed: Option<InitSeed<'_>>,
        fire_fault_points: bool,
    ) -> io::Result<bool> {
        let tmp_init = self.create_populated_init_file(g, seed)?;
        let _active = ActiveInitGuard::register(tmp_init.clone());
        if fire_fault_points {
            crate::fault::point("index-tmp");
        }
        let publish = match fs::hard_link(&tmp_init, &self.db_path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_init);
                jsonfile::sync_dir(&self.root);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_init);
                Ok(false)
            }
            Err(e) if is_hardlink_unsupported(&e) => {
                if path_exists(&self.db_path)? {
                    let _ = fs::remove_file(&tmp_init);
                    Ok(false)
                } else {
                    let res = fs::rename(&tmp_init, &self.db_path);
                    if res.is_err() {
                        let _ = fs::remove_file(&tmp_init);
                    } else {
                        jsonfile::sync_dir(&self.root);
                    }
                    res.map(|()| true)
                }
            }
            Err(e) => {
                let _ = fs::remove_file(&tmp_init);
                Err(e)
            }
        };
        if fire_fault_points && matches!(publish, Ok(true)) {
            crate::fault::point("index-renamed");
        }
        g.invalidate_cache();
        publish
    }

    fn create_populated_init_file(
        &self,
        g: &Inner,
        seed: Option<InitSeed<'_>>,
    ) -> io::Result<PathBuf> {
        let mut init_path = None;
        let mut init_file = None;
        for _ in 0..32 {
            let seq = INIT_SEQ.fetch_add(1, Ordering::Relaxed);
            let candidate = self
                .root
                .join(format!("{DB_FILE}.{}.{seq}.init", std::process::id()));
            match create_private_rw(&candidate) {
                Ok(f) => {
                    init_path = Some(candidate);
                    init_file = Some(f);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        let (Some(path), Some(file)) = (init_path, init_file) else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "no free temporary name for images.db init",
            ));
        };
        let _active = ActiveInitGuard::register(path.clone());

        let result = (|| -> io::Result<()> {
            let fb = FileBackend::new(file);
            // Always initialize the private .init file with ExclusiveWriter so
            // initialization succeeds on Tier 2/3 mounts without OFD locks too.
            #[cfg(test)]
            let db = {
                let backend = SimulatedLockBackend { inner: fb, sim: g.sim };
                Database::builder()
                    .set_concurrency_mode(ConcurrencyMode::ExclusiveWriter)
                    .create_with_backend(backend)
                    .map_err(db_err_to_io)?
            };
            #[cfg(not(test))]
            let db = {
                let _ = g;
                Database::builder()
                    .set_concurrency_mode(ConcurrencyMode::ExclusiveWriter)
                    .create_with_backend(fb)
                    .map_err(db_err_to_io)?
            };

            let mut tx = db.begin_write().map_err(tx_err_to_io)?;
            tx.set_durability(Durability::Immediate).map_err(set_dur_err_to_io)?;
            {
                let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
                let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
                let mut imgs = tx.open_table(IMAGES).map_err(tbl_err_to_io)?;
                meta.insert(KEY_SCHEMA_VERSION, SCHEMA_VERSION)
                    .map_err(storage_err_to_io)?;
                if let Some((images, legacy_sha, legacy_fps, guest_store_id, mark_gid_migrated)) =
                    seed
                {
                    meta.insert(KEY_MIGRATED_IMAGES, 1u64)
                        .map_err(storage_err_to_io)?;
                    if mark_gid_migrated || guest_store_id.is_some() {
                        meta.insert(KEY_MIGRATED_GUEST_STORE_ID, 1u64)
                            .map_err(storage_err_to_io)?;
                    }
                    for img in images {
                        let bytes = serde_json::to_vec(img).map_err(io::Error::other)?;
                        imgs.insert(img.name.as_str(), bytes.as_slice())
                            .map_err(storage_err_to_io)?;
                    }
                    if let Some(sha) = legacy_sha {
                        mb.insert(KEY_LEGACY_SHA256, sha.as_slice())
                            .map_err(storage_err_to_io)?;
                    }
                    if let Some(fps) = legacy_fps {
                        let bytes = serde_json::to_vec(fps).map_err(io::Error::other)?;
                        mb.insert(KEY_LEGACY_FINGERPRINTS, bytes.as_slice())
                            .map_err(storage_err_to_io)?;
                    }
                    if let Some(sid) = guest_store_id {
                        mb.insert(KEY_GUEST_STORE_ID, sid.as_bytes())
                            .map_err(storage_err_to_io)?;
                    }
                }
            }
            tx.commit().map_err(commit_err_to_io)?;
            db.close().map_err(db_err_to_io)?;
            Ok(())
        })();

        if let Err(e) = result {
            let _ = fs::remove_file(&path);
            return Err(e);
        }
        Ok(path)
    }
}

#[cfg(unix)]
type OpenedId = FileIdentity;
#[cfg(not(unix))]
type OpenedId = ();

enum DbBorrow<'a> {
    #[cfg(unix)]
    Cached(&'a Database),
    Owned(Database),
    #[cfg(not(unix))]
    _Phantom(std::marker::PhantomData<&'a ()>),
}

impl DbBorrow<'_> {
    fn db(&self) -> &Database {
        match self {
            #[cfg(unix)]
            Self::Cached(d) => d,
            Self::Owned(d) => d,
            #[cfg(not(unix))]
            Self::_Phantom(_) => unreachable!(),
        }
    }
}

/// Private in-memory `StorageBackend` wrapper that answers byte-range lock
/// calls for a single-owner buffer so `ReadOnlyDatabase` in `MultiWriter` mode
/// can verify and salvage `data_root` even on OFD-less mounts or after an
/// unclean shutdown.
#[derive(Debug)]
struct SalvageInMemoryBackend(InMemoryBackend);

impl StorageBackend for SalvageInMemoryBackend {
    fn len(&self) -> Result<u64, BackendError> {
        self.0.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.0.read(offset, out)
    }
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.0.set_len(len)
    }
    fn sync_data(&self) -> Result<(), BackendError> {
        self.0.sync_data()
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.0.write(offset, data)
    }
    fn try_lock_range(&self, _: Bound<u64>, _: Bound<u64>) -> Result<bool, BackendError> {
        Ok(true)
    }
    fn try_lock_shared_range(&self, _: Bound<u64>, _: Bound<u64>) -> Result<bool, BackendError> {
        Ok(true)
    }
    fn lock_range(&self, _: Bound<u64>, _: Bound<u64>) -> Result<(), BackendError> {
        Ok(())
    }
    fn lock_shared_range(&self, _: Bound<u64>, _: Bound<u64>) -> Result<(), BackendError> {
        Ok(())
    }
    fn unlock_range(&self, _: Bound<u64>, _: Bound<u64>) -> Result<(), BackendError> {
        Ok(())
    }
    fn query_lock_range(&self, _: Bound<u64>, _: Bound<u64>) -> Result<bool, BackendError> {
        Ok(false)
    }
}

fn read_bounded_db_bytes(path: &Path) -> Result<Vec<u8>, DatabaseError> {
    let file = open_db_file(path, false)?;
    let meta_len = file.metadata()?.len();
    if meta_len == 0 {
        return Err(DatabaseError::Storage(StorageError::Corrupted(
            "empty database file".into(),
        )));
    }
    if meta_len > MAX_IN_MEMORY_REPAIR_BYTES {
        return Err(DatabaseError::RepairAborted);
    }
    let mut bytes = Vec::with_capacity(meta_len as usize);
    file.take(MAX_IN_MEMORY_REPAIR_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.is_empty() {
        return Err(DatabaseError::Storage(StorageError::Corrupted(
            "empty database file".into(),
        )));
    }
    if bytes.len() as u64 > MAX_IN_MEMORY_REPAIR_BYTES {
        return Err(DatabaseError::RepairAborted);
    }
    Ok(bytes)
}

fn read_salvaged_from_ro(ro: &ReadOnlyDatabase) -> Option<(DbState, Option<String>)> {
    let state = read_db_state_ro(ro).ok()?;
    let guest_id = read_guest_id_meta_ro(ro).ok().and_then(|(_, bytes)| {
        bytes.and_then(|b| normalize_store_id(String::from_utf8_lossy(&b).trim()).ok())
    });
    Some((state, guest_id))
}

enum SalvageOutcome {
    Salvaged(DbState, Option<String>),
    SizeLimitExceeded,
    Unrecoverable,
}

enum ReadOnlyDb {
    File(ReadOnlyDatabase),
    InMemory(Database),
}

impl ReadOnlyDb {
    fn read_state(&self) -> io::Result<DbState> {
        match self {
            Self::File(ro) => read_db_state_ro(ro),
            Self::InMemory(db) => read_db_state(db),
        }
    }

    fn read_guest_id_meta(&self) -> io::Result<(bool, Option<Vec<u8>>)> {
        match self {
            Self::File(ro) => read_guest_id_meta_ro(ro),
            Self::InMemory(db) => read_guest_id_meta(db),
        }
    }
}

enum OpenReadResult<'a> {
    ReadWrite(DbBorrow<'a>),
    ReadOnly(ReadOnlyDb),
    Corrupt,
}

enum RevalidateResult {
    Healthy,
    ConfirmedCorrupt,
}

enum GuestIdFromDb {
    Present((Option<String>, bool)),
    MigratedAbsent,
    NotMigrated,
    Corrupt,
}

struct DbState {
    migrated: bool,
    guest_id_migrated: bool,
    legacy_sha256: Option<[u8; 32]>,
    legacy_fingerprints: HashMap<String, String>,
    images: Vec<Image>,
    unreadable: Vec<(String, Vec<u8>)>,
}

fn read_db_state(db: &Database) -> io::Result<DbState> {
    let rx = db.begin_read().map_err(tx_err_to_io)?;
    read_db_state_from_rx(&rx)
}

fn read_db_state_ro(db: &ReadOnlyDatabase) -> io::Result<DbState> {
    let rx = db.begin_read().map_err(tx_err_to_io)?;
    read_db_state_from_rx(&rx)
}

fn read_db_state_from_rx(rx: &redb::ReadTransaction) -> io::Result<DbState> {
    let (migrated, guest_id_migrated) = match rx.open_table(META) {
        Ok(tbl) => {
            if let Some(ver) = tbl.get(KEY_SCHEMA_VERSION).map_err(storage_err_to_io)?
                && ver.value() > SCHEMA_VERSION
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "images.db schema version {} is newer than supported version {SCHEMA_VERSION}",
                        ver.value()
                    ),
                ));
            }
            let m_img = tbl
                .get(KEY_MIGRATED_IMAGES)
                .map_err(storage_err_to_io)?
                .is_some_and(|v| v.value() != 0);
            let m_gid = tbl
                .get(KEY_MIGRATED_GUEST_STORE_ID)
                .map_err(storage_err_to_io)?
                .is_some_and(|v| v.value() != 0);
            (m_img, m_gid)
        }
        Err(redb::TableError::TableDoesNotExist(_)) => (false, false),
        Err(e) => return Err(tbl_err_to_io(e)),
    };

    let (legacy_sha256, legacy_fingerprints) = match rx.open_table(META_BYTES) {
        Ok(tbl) => {
            let sha = tbl
                .get(KEY_LEGACY_SHA256)
                .map_err(storage_err_to_io)?
                .and_then(|v| <[u8; 32]>::try_from(v.value()).ok());
            let fps = tbl
                .get(KEY_LEGACY_FINGERPRINTS)
                .map_err(storage_err_to_io)?
                .and_then(|v| serde_json::from_slice::<HashMap<String, String>>(v.value()).ok())
                .unwrap_or_default();
            (sha, fps)
        }
        Err(redb::TableError::TableDoesNotExist(_)) => (None, HashMap::new()),
        Err(e) => return Err(tbl_err_to_io(e)),
    };

    let mut images = Vec::new();
    let mut unreadable = Vec::new();
    match rx.open_table(IMAGES) {
        Ok(tbl) => {
            for item in tbl.iter().map_err(storage_err_to_io)? {
                let (k, v) = item.map_err(storage_err_to_io)?;
                match serde_json::from_slice::<Image>(v.value()) {
                    Ok(img) => images.push(img),
                    Err(_) => unreadable.push((k.value().to_owned(), v.value().to_vec())),
                }
            }
        }
        Err(redb::TableError::TableDoesNotExist(_)) => {}
        Err(e) => return Err(tbl_err_to_io(e)),
    }

    Ok(DbState {
        migrated,
        guest_id_migrated,
        legacy_sha256,
        legacy_fingerprints,
        images,
        unreadable,
    })
}

fn read_guest_id_meta(db: &Database) -> io::Result<(bool, Option<Vec<u8>>)> {
    let rx = db.begin_read().map_err(tx_err_to_io)?;
    read_guest_id_meta_from_rx(&rx)
}

fn read_guest_id_meta_ro(db: &ReadOnlyDatabase) -> io::Result<(bool, Option<Vec<u8>>)> {
    let rx = db.begin_read().map_err(tx_err_to_io)?;
    read_guest_id_meta_from_rx(&rx)
}

fn read_guest_id_meta_from_rx(rx: &redb::ReadTransaction) -> io::Result<(bool, Option<Vec<u8>>)> {
    let migrated = match rx.open_table(META) {
        Ok(tbl) => {
            if let Some(ver) = tbl.get(KEY_SCHEMA_VERSION).map_err(storage_err_to_io)?
                && ver.value() > SCHEMA_VERSION
            {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "images.db schema version {} is newer than supported version {SCHEMA_VERSION}",
                        ver.value()
                    ),
                ));
            }
            tbl.get(KEY_MIGRATED_GUEST_STORE_ID)
                .map_err(storage_err_to_io)?
                .is_some_and(|v| v.value() != 0)
        }
        Err(redb::TableError::TableDoesNotExist(_)) => false,
        Err(e) => return Err(tbl_err_to_io(e)),
    };
    let val = match rx.open_table(META_BYTES) {
        Ok(tbl) => tbl
            .get(KEY_GUEST_STORE_ID)
            .map_err(storage_err_to_io)?
            .map(|v| v.value().to_vec()),
        Err(redb::TableError::TableDoesNotExist(_)) => None,
        Err(e) => return Err(tbl_err_to_io(e)),
    };
    Ok((migrated, val))
}

fn commit_images_and_meta(
    db: &Database,
    images: &[Image],
    legacy_sha: Option<&[u8; 32]>,
    legacy_fps: Option<&HashMap<String, String>>,
    guest_store_id: Option<&str>,
    mark_guest_id_migrated: bool,
) -> io::Result<()> {
    let rows: Vec<(String, Vec<u8>)> = images
        .iter()
        .map(|img| {
            let bytes = serde_json::to_vec(img).map_err(io::Error::other)?;
            Ok((img.name.clone(), bytes))
        })
        .collect::<io::Result<Vec<_>>>()?;

    let mut tx = db.begin_write().map_err(tx_err_to_io)?;
    tx.set_durability(Durability::Immediate).map_err(set_dur_err_to_io)?;
    {
        let mut tbl = tx.open_table(IMAGES).map_err(tbl_err_to_io)?;
        let mut unreadable_keys = HashSet::new();
        let mut readable_existing = Vec::new();
        for item in tbl.iter().map_err(storage_err_to_io)? {
            let (k, v) = item.map_err(storage_err_to_io)?;
            if serde_json::from_slice::<Image>(v.value()).is_ok() {
                readable_existing.push(k.value().to_owned());
            } else {
                unreadable_keys.insert(k.value().to_owned());
            }
        }
        let next_map: HashMap<&str, &[u8]> =
            rows.iter().map(|(k, v)| (k.as_str(), v.as_slice())).collect();
        for k in &readable_existing {
            if !next_map.contains_key(k.as_str()) {
                tbl.remove(k.as_str()).map_err(storage_err_to_io)?;
            }
        }
        for (k, v) in &rows {
            // Preserve un-exported corrupt rows; never silently overwrite them.
            if unreadable_keys.contains(k.as_str()) {
                continue;
            }
            tbl.insert(k.as_str(), v.as_slice()).map_err(storage_err_to_io)?;
        }

        let mut meta = tx.open_table(META).map_err(tbl_err_to_io)?;
        check_schema_version_mut(&meta)?;
        meta.insert(KEY_SCHEMA_VERSION, SCHEMA_VERSION)
            .map_err(storage_err_to_io)?;
        meta.insert(KEY_MIGRATED_IMAGES, 1u64)
            .map_err(storage_err_to_io)?;
        if mark_guest_id_migrated || guest_store_id.is_some() {
            meta.insert(KEY_MIGRATED_GUEST_STORE_ID, 1u64)
                .map_err(storage_err_to_io)?;
        }

        let mut mb = tx.open_table(META_BYTES).map_err(tbl_err_to_io)?;
        if let Some(sha) = legacy_sha {
            mb.insert(KEY_LEGACY_SHA256, sha.as_slice())
                .map_err(storage_err_to_io)?;
        }
        if let Some(fps) = legacy_fps {
            let bytes = serde_json::to_vec(fps).map_err(io::Error::other)?;
            mb.insert(KEY_LEGACY_FINGERPRINTS, bytes.as_slice())
                .map_err(storage_err_to_io)?;
        }
        if let Some(sid) = guest_store_id {
            mb.insert(KEY_GUEST_STORE_ID, sid.as_bytes())
                .map_err(storage_err_to_io)?;
        }
    }
    tx.commit().map_err(commit_err_to_io)?;
    Ok(())
}

/// Formats quarantined unreadable rows as a JSON array where every record
/// carries its table key (`name`) as its first field so `record_names()` always
/// identifies lost images even when the raw value was zeroed or truncated.
fn format_quarantined_rows(bad_rows: &[(String, Vec<u8>)]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(b'[');
    for (idx, (key, raw)) in bad_rows.iter().enumerate() {
        if idx > 0 {
            buf.push(b',');
        }
        let mut probe = Vec::with_capacity(raw.len() + 2);
        probe.push(b'[');
        probe.extend_from_slice(raw);
        probe.push(b']');
        // Embed raw bytes directly ONLY if they are complete valid JSON carrying
        // `key` as `name`; truncated or malformed rows are wrapped in a valid JSON
        // envelope so the exported quarantine array is always well-formed JSON.
        if serde_json::from_slice::<serde_json::Value>(raw).is_ok()
            && record_names(&probe).iter().any(|n| n == key)
        {
            buf.extend_from_slice(raw);
        } else {
            let escaped_key = serde_json::to_string(key).unwrap_or_else(|_| "\"\"".to_owned());
            let raw_hex = crate::store::hex_of(raw);
            let _ = write!(
                buf,
                "{{\"name\":{escaped_key},\"corrupt_raw_hex\":\"{raw_hex}\"}}"
            );
        }
    }
    buf.push(b']');
    buf
}

fn check_schema_version_mut(meta: &redb::Table<&str, u64>) -> io::Result<()> {
    if let Some(ver) = meta.get(KEY_SCHEMA_VERSION).map_err(storage_err_to_io)?
        && ver.value() > SCHEMA_VERSION
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "images.db schema version {} is newer than supported version {SCHEMA_VERSION}",
                ver.value()
            ),
        ));
    }
    Ok(())
}

/// Computes an immutable-identity fingerprint for an image record, excluding
/// mutable unpack metadata (`layers[].diff_id`, `layers[].unpacked_bytes`)
/// that v0.3.4 rewrites during normal container runs.
fn image_fingerprint(img: &Image) -> String {
    let mut h = Sha256::new();
    h.update(img.name.as_bytes());
    h.update([0]);
    h.update(img.digest.as_bytes());
    h.update([0]);
    if let Some(ref idx) = img.index_digest {
        h.update(idx.as_bytes());
    }
    h.update([0]);
    h.update(img.config_digest.as_bytes());
    h.update([0]);
    h.update(img.pulled_at.to_le_bytes());
    h.update((img.layers.len() as u64).to_le_bytes());
    for l in &img.layers {
        h.update(l.digest.as_bytes());
        h.update([0]);
        h.update(l.size.to_le_bytes());
        h.update(l.media_type.as_bytes());
        h.update([0]);
    }
    crate::store::hex_of(&h.finalize())
}

fn read_legacy_snapshot(path: &Path) -> io::Result<Option<LegacySnapshot>> {
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let sha256: [u8; 32] = Sha256::digest(&raw).into();
    let (images, corrupt_error) = match serde_json::from_slice::<Vec<Image>>(&raw) {
        Ok(imgs) => (imgs, None),
        Err(e) => (salvage(&raw), Some(e)),
    };
    // First-wins deduplication for per-name fingerprints.
    let mut fingerprints = HashMap::new();
    for img in &images {
        fingerprints
            .entry(img.name.clone())
            .or_insert_with(|| image_fingerprint(img));
    }
    Ok(Some(LegacySnapshot {
        sha256,
        raw,
        images,
        corrupt_error,
        fingerprints,
    }))
}

fn read_legacy_guest_store_id(root: &Path) -> io::Result<(Option<String>, bool)> {
    match fs::read(root.join(LEGACY_GUEST_STORE_ID_FILE)) {
        Ok(raw) => {
            let text = String::from_utf8_lossy(&raw);
            match normalize_store_id(text.trim()) {
                Ok(id) => Ok((Some(id), false)),
                Err(_) => Ok((None, true)),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((None, false)),
        Err(e) => Err(e),
    }
}

fn dedup_first_wins(images: &[Image]) -> Vec<Image> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(images.len());
    for img in images {
        if seen.insert(img.name.clone()) {
            out.push(img.clone());
        }
    }
    out
}

/// Merges legacy `images.json` records into `existing` using immutable-identity
/// per-name fingerprints:
/// - If a legacy record's identity fingerprint matches `prev_fingerprints[name]`,
///   that legacy entry has NOT changed since our last import -> keep `images.db`'s
///   state (including keeping it deleted if deleted in `images.db`).
/// - If a legacy record is new OR its identity fingerprint differs from
///   `prev_fingerprints[name]` (re-pulled after delete, or re-tagged to a new
///   digest during a rollback to v0.3.4) -> adopt the updated legacy record.
/// - When `legacy_parsed_cleanly` is true and a previously known legacy name is
///   now absent from `images.json`, AND `images.db`'s current record still
///   matches `prev_fingerprints[name]` (not updated in v0.3.5) -> carry forward
///   the deletion made during the v0.3.4 rollback.
fn merge_legacy_images(
    mut existing: Vec<Image>,
    legacy: &[Image],
    prev_fingerprints: &HashMap<String, String>,
    legacy_parsed_cleanly: bool,
) -> Vec<Image> {
    let mut seen_legacy = HashSet::new();
    let mut legacy_names = HashSet::new();
    for img in legacy {
        legacy_names.insert(img.name.clone());
    }
    if legacy_parsed_cleanly && !prev_fingerprints.is_empty() {
        existing.retain(|img| {
            if legacy_names.contains(&img.name) {
                return true;
            }
            // Deleted in v0.3.4: carry forward only if images.db still holds
            // the exact same record that was previously imported.
            match prev_fingerprints.get(&img.name) {
                Some(prev_fp) => image_fingerprint(img) != *prev_fp,
                None => true,
            }
        });
    }
    let mut index_by_name: HashMap<String, usize> = existing
        .iter()
        .enumerate()
        .map(|(i, img)| (img.name.clone(), i))
        .collect();
    for img in legacy {
        if !seen_legacy.insert(img.name.clone()) {
            continue;
        }
        let fp = image_fingerprint(img);
        if prev_fingerprints.get(&img.name).map(String::as_str) == Some(fp.as_str()) {
            // Identity is unchanged since last import, so do not resurrect if
            // deleted in `images.db`. However, if the image still exists in
            // `existing` with the same identity and v0.3.4 unpacked layers
            // during a rollback (recording `diff_id`/`unpacked_bytes` and
            // evicting host blobs), reconcile those missing unpack fields so
            // startup does not drop the image before guest reconciliation.
            if let Some(&pos) = index_by_name.get(&img.name)
                && image_fingerprint(&existing[pos]) == fp
            {
                for dst in &mut existing[pos].layers {
                    if let Some(src) = img.layers.iter().find(|l| l.digest == dst.digest) {
                        if dst.diff_id.is_none() && src.diff_id.is_some() {
                            dst.diff_id = src.diff_id.clone();
                        }
                        if dst.unpacked_bytes.unwrap_or(0) == 0 && src.unpacked_bytes.unwrap_or(0) > 0 {
                            dst.unpacked_bytes = src.unpacked_bytes;
                        }
                    }
                }
            }
            continue;
        }
        if let Some(&pos) = index_by_name.get(&img.name) {
            existing[pos] = img.clone();
        } else {
            index_by_name.insert(img.name.clone(), existing.len());
            existing.push(img.clone());
        }
    }
    existing
}

fn join_damage(msgs: &[String]) -> Option<String> {
    if msgs.is_empty() {
        None
    } else {
        Some(msgs.join("; "))
    }
}

fn path_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn open_db_file(path: &Path, writable: bool) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    if writable {
        opts.write(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing non-regular database file {}", path.display()),
        ));
    }
    #[cfg(windows)]
    {
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("refusing symlink database file {}", path.display()),
            ));
        }
    }
    Ok(file)
}

fn create_private_rw(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn has_widened_mode(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::symlink_metadata(path).is_ok_and(|meta| {
            !meta.file_type().is_symlink()
                && meta.is_file()
                && (meta.permissions().mode() & 0o077) != 0
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

fn tighten_if_widened_writable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if let Ok(meta) = fs::symlink_metadata(path)
            && !meta.file_type().is_symlink()
            && meta.is_file()
            && (meta.permissions().mode() & 0o077) != 0
            && let Ok(file) = open_db_file(path, true)
            && let Ok(fd_meta) = file.metadata()
        {
            tighten_private_mode_fd(&file, &fd_meta);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn hash_file(path: &Path) -> io::Result<[u8; 32]> {
    let mut f = open_db_file(path, false)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().into())
}

fn find_matching_corrupt_copy(base_path: &Path, want_sha: &[u8; 32]) -> Option<PathBuf> {
    let copies = jsonfile::kept_copies(base_path).ok()?;
    copies
        .into_iter()
        .rev()
        .find(|c| hash_file(c).is_ok_and(|h| &h == want_sha))
}

fn tighten_private_mode_fd(file: &File, meta: &fs::Metadata) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let cur = meta.permissions().mode() & 0o777;
        let want = cur & 0o600;
        if want != cur && (want & 0o400) != 0 {
            let _ = file.set_permissions(fs::Permissions::from_mode(want));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (file, meta);
    }
}

/// Streams a `0o600` backup copy of `path` to `<name>.corrupt-<secs>-<seq>` and
/// fsyncs both the copy and its parent directory.
fn copy_file_aside_private(path: &Path) -> io::Result<PathBuf> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or(DB_FILE);
    let mut dst_path = None;
    let mut dst_file = None;
    for _ in 0..64 {
        let seq = CORRUPT_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate = path.with_file_name(format!("{name}.corrupt-{secs}-{seq}"));
        match create_private_rw(&candidate) {
            Ok(f) => {
                dst_path = Some(candidate);
                dst_file = Some(f);
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    let (Some(aside), Some(mut out)) = (dst_path, dst_file) else {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no free corrupt backup filename",
        ));
    };
    let copy_res = (|| -> io::Result<()> {
        let mut src = open_db_file(path, false)?;
        io::copy(&mut src, &mut out)?;
        out.flush()?;
        out.sync_all()?;
        Ok(())
    })();
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&aside);
        return Err(e);
    }
    if let Some(dir) = path.parent() {
        jsonfile::sync_dir(dir);
    }
    Ok(aside)
}

/// Reads only the first 64 bytes of a `.corrupt-*` copy to determine whether
/// it is a JSON list/export (starts with `[`) vs a binary `redb` backup.
pub(crate) fn is_json_corrupt_copy(path: &Path) -> bool {
    let mut buf = [0u8; 64];
    match File::open(path).and_then(|mut f| f.read(&mut buf)) {
        Ok(n) => buf[..n].trim_ascii_start().starts_with(b"["),
        Err(_) => false,
    }
}

pub(crate) fn sort_corrupt_copies(copies: &mut [PathBuf]) {
    copies.sort_by_key(|p| {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let rest = name.rsplit_once(".corrupt-").map_or("", |(_, r)| r);
        let mut parts = rest.splitn(2, '-').map(|x| x.parse::<u64>().unwrap_or(u64::MAX));
        (
            parts.next().unwrap_or(u64::MAX),
            parts.next().unwrap_or(u64::MAX),
            name.to_owned(),
        )
    });
}

fn is_hardlink_unsupported(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::Unsupported | io::ErrorKind::PermissionDenied | io::ErrorKind::CrossesDevices
    ) {
        return true;
    }
    #[cfg(unix)]
    {
        if let Some(code) = err.raw_os_error() {
            return code == libc::EOPNOTSUPP
                || code == libc::ENOTSUP
                || code == libc::ENOSYS
                || code == libc::EPERM
                || code == libc::EXDEV
                || code == libc::EINVAL;
        }
    }
    false
}

fn is_file_lock_unsupported(err: &io::Error) -> bool {
    if matches!(err.kind(), io::ErrorKind::Unsupported | io::ErrorKind::InvalidInput) {
        return true;
    }
    #[cfg(unix)]
    {
        if let Some(code) = err.raw_os_error() {
            return code == libc::EOPNOTSUPP
                || code == libc::ENOTSUP
                || code == libc::ENOSYS
                || code == libc::EINVAL;
        }
    }
    #[cfg(windows)]
    {
        // ERROR_INVALID_FUNCTION (1) is returned by some Windows FUSE/network
        // filesystems on LockFileEx.
        if err.raw_os_error() == Some(1) {
            return true;
        }
    }
    false
}

fn is_space_exhausted_db(err: &DatabaseError) -> bool {
    match err {
        DatabaseError::Storage(StorageError::Io(e)) => is_space_exhausted_io(e),
        _ => false,
    }
}

fn is_lock_table_exhausted(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ENOLCK)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn is_lock_table_exhausted_db(err: &DatabaseError) -> bool {
    match err {
        DatabaseError::Storage(StorageError::Io(e)) => is_lock_table_exhausted(e),
        _ => false,
    }
}

fn is_locking_unsupported(err: &DatabaseError) -> bool {
    match err {
        DatabaseError::Storage(StorageError::Unsupported) => true,
        DatabaseError::Storage(StorageError::Io(e)) => is_file_lock_unsupported(e),
        _ => false,
    }
}

fn is_corrupt_db_error(err: &DatabaseError) -> bool {
    match err {
        DatabaseError::Storage(StorageError::Corrupted(_)) => true,
        DatabaseError::Storage(StorageError::Io(e)) => {
            matches!(
                e.kind(),
                io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
            )
        }
        // Never treat RepairAborted (unclean shutdown on RO storage),
        // DatabaseAlreadyOpen, UpgradeRequired, or permission errors as corruption.
        _ => false,
    }
}

fn is_corrupt_io_err(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::Unsupported {
        return false;
    }
    matches!(
        err.kind(),
        io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
    ) || err.to_string().to_ascii_lowercase().contains("corrupt")
}

fn is_deferrable_db_err(err: &DatabaseError) -> bool {
    match err {
        DatabaseError::Storage(StorageError::Io(e)) => is_deferrable_io_err(e),
        _ => false,
    }
}

fn is_deferrable_io_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::PermissionDenied | io::ErrorKind::ReadOnlyFilesystem
    )
}

fn is_previous_io_err(err: &io::Error) -> bool {
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("previous i/o")
        || msg.contains("previous io")
        || msg.contains("poisoned")
        || msg.contains("allocator state was discarded")
}

fn is_space_exhausted_io(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::FileTooLarge | io::ErrorKind::WriteZero
    ) || err.raw_os_error().is_some_and(|code| {
        #[cfg(unix)]
        {
            code == libc::ENOSPC || code == libc::EFBIG || code == libc::EDQUOT
        }
        #[cfg(not(unix))]
        {
            let _ = code;
            false
        }
    })
}

fn db_err_to_io(err: DatabaseError) -> io::Error {
    match err {
        DatabaseError::Storage(StorageError::Io(e)) => e,
        DatabaseError::Storage(StorageError::Unsupported) => {
            io::Error::new(io::ErrorKind::Unsupported, err.to_string())
        }
        DatabaseError::Storage(StorageError::Corrupted(m)) => {
            io::Error::new(io::ErrorKind::InvalidData, format!("corrupted images.db: {m}"))
        }
        other => io::Error::other(other.to_string()),
    }
}

fn tx_err_to_io(err: redb::TransactionError) -> io::Error {
    match err {
        redb::TransactionError::Storage(s) => storage_err_to_io(s),
        other => io::Error::other(other.to_string()),
    }
}

fn set_dur_err_to_io(err: redb::SetDurabilityError) -> io::Error {
    io::Error::other(err.to_string())
}

fn tbl_err_to_io(err: redb::TableError) -> io::Error {
    match err {
        redb::TableError::Storage(s) => storage_err_to_io(s),
        other => io::Error::other(other.to_string()),
    }
}

fn commit_err_to_io(err: redb::CommitError) -> io::Error {
    match err {
        redb::CommitError::Storage(s) => storage_err_to_io(s),
        other => io::Error::other(other.to_string()),
    }
}

fn storage_err_to_io(err: StorageError) -> io::Error {
    match err {
        StorageError::Io(e) => e,
        StorageError::Corrupted(m) => {
            io::Error::new(io::ErrorKind::InvalidData, format!("corrupted images.db: {m}"))
        }
        StorageError::Unsupported => {
            io::Error::new(io::ErrorKind::Unsupported, "storage operation unsupported")
        }
        StorageError::PreviousIo => io::Error::other("previous I/O error"),
        other => io::Error::other(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{Image, RunConfig, Store};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(label: &str) -> PathBuf {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "kiri-imagedb-{label}-{}-{n}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_image(name: &str, digest_byte: u8) -> Image {
        let hex64 = format!("{:02x}", digest_byte).repeat(32);
        let digest = format!("sha256:{hex64}");
        Image {
            mirror: None,
            name: name.to_owned(),
            digest: digest.clone(),
            index_digest: None,
            config_digest: digest,
            layers: Vec::new(),
            size: 1234,
            platform: "linux/arm64".into(),
            created: "2026-01-01T00:00:00Z".into(),
            pulled_at: 100,
            config: RunConfig::default(),
        }
    }

    fn sorted_names(store: &Store) -> Vec<String> {
        let mut n: Vec<String> = store.images().unwrap().into_iter().map(|i| i.name).collect();
        n.sort();
        n
    }

    #[test]
    fn no_ofd_byte_range_locks_falls_back_to_short_lived_exclusive_and_handles_concurrency() {
        let root = temp_root("no-ofd");
        let seed_store = Store::open(&root).unwrap();
        seed_store.set_simulated_lock_support(SimulatedLockSupport::NoByteRangeLocks);
        seed_store.put_image(make_image("seed:1", 1)).unwrap();
        assert_eq!(seed_store.images().unwrap().len(), 1);
        assert_eq!(
            seed_store.db_access_mode(),
            AccessMode::ShortLivedExclusive,
            "missing OFD byte-range locks must switch to ShortLivedExclusive"
        );

        let handles: Vec<_> = (0..12)
            .map(|t| {
                let root = root.clone();
                std::thread::spawn(move || {
                    let s = Store::open(&root).unwrap();
                    s.set_simulated_lock_support(SimulatedLockSupport::NoByteRangeLocks);
                    for i in 0..8u32 {
                        s.put_image(make_image(&format!("fuse{t}/img:{i}"), (t * 8 + i) as u8))
                            .unwrap();
                        if i % 4 == 0 {
                            let _ = s.images().unwrap();
                        }
                    }
                    assert_eq!(s.db_access_mode(), AccessMode::ShortLivedExclusive);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        let check = Store::open(&root).unwrap();
        check.set_simulated_lock_support(SimulatedLockSupport::NoByteRangeLocks);
        assert_eq!(check.images().unwrap().len(), 1 + 12 * 8);
        assert_eq!(check.index_damage().unwrap(), None);
        // Non-mutating prune probe must refuse unlocked reads on OFD-less mounts.
        assert!(!check.has_prune_candidates(&[]).unwrap());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn no_file_locks_falls_back_to_local_lockfile_and_handles_concurrency() {
        let root = temp_root("no-flock");
        let seed_store = Store::open(&root).unwrap();
        seed_store.set_simulated_lock_support(SimulatedLockSupport::NoFileLocks);
        seed_store.put_image(make_image("nfs:1", 2)).unwrap();
        assert_eq!(seed_store.images().unwrap().len(), 1);
        assert_eq!(seed_store.db_access_mode(), AccessMode::ShortLivedExclusive);

        let handles: Vec<_> = (0..12)
            .map(|t| {
                let root = root.clone();
                std::thread::spawn(move || {
                    let s = Store::open(&root).unwrap();
                    s.set_simulated_lock_support(SimulatedLockSupport::NoFileLocks);
                    for i in 0..8u32 {
                        s.put_image(make_image(&format!("nfs{t}/img:{i}"), (t * 8 + i) as u8))
                            .unwrap();
                        if i % 3 == 0 {
                            let _ = s.remove_image(&format!("nfs{t}/img:{}", i.saturating_sub(1)))
                                .unwrap();
                        }
                    }
                    assert_eq!(s.db_access_mode(), AccessMode::ShortLivedExclusive);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        let check = Store::open(&root).unwrap();
        check.set_simulated_lock_support(SimulatedLockSupport::NoFileLocks);
        assert_eq!(check.images().unwrap().len(), 1 + 12 * 5);
        assert_eq!(check.index_damage().unwrap(), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_process_concurrent_writes_succeed_in_native_and_ofd_fallback_modes() {
        if let Ok(mode) = std::env::var("KIRI_IMAGEDB_MP_MODE") {
            let root = PathBuf::from(std::env::var("KIRI_IMAGEDB_MP_ROOT").unwrap());
            let worker: u32 = std::env::var("KIRI_IMAGEDB_MP_WORKER").unwrap().parse().unwrap();
            let store = Store::open(&root).unwrap();
            let sim = match mode.as_str() {
                "native" => SimulatedLockSupport::Native,
                "no-ofd" => SimulatedLockSupport::NoByteRangeLocks,
                "no-flock" => SimulatedLockSupport::NoFileLocks,
                other => panic!("unknown mode {other}"),
            };
            store.set_simulated_lock_support(sim);
            for i in 0..10u32 {
                store
                    .put_image(make_image(
                        &format!("mp-{mode}-{worker}/img:{i}"),
                        (worker * 10 + i) as u8,
                    ))
                    .unwrap();
                let _ = store.images().unwrap();
            }
            return;
        }

        let exe = std::env::current_exe().unwrap();
        for mode in ["native", "no-ofd", "no-flock"] {
            let root = temp_root(&format!("mp-{mode}"));
            let _ = Store::open(&root).unwrap();
            let mut children = Vec::new();
            for worker in 0..4u32 {
                let mut cmd = std::process::Command::new(&exe);
                cmd.arg("--exact")
                    .arg("imagedb::tests::multi_process_concurrent_writes_succeed_in_native_and_ofd_fallback_modes")
                    .env("KIRI_IMAGEDB_MP_MODE", mode)
                    .env("KIRI_IMAGEDB_MP_ROOT", &root)
                    .env("KIRI_IMAGEDB_MP_WORKER", worker.to_string());
                // Even with different HOME / XDG_RUNTIME_DIR values per process,
                // Tier 3 local fallback locks must still coordinate cleanly.
                if mode == "no-flock" {
                    cmd.env("HOME", root.join(format!("fake-home-{worker}")))
                        .env("XDG_RUNTIME_DIR", root.join(format!("fake-xdg-{worker}")));
                }
                children.push(cmd.spawn().unwrap());
            }
            for mut c in children {
                let st = c.wait().unwrap();
                assert!(st.success(), "child failed in mode {mode}: {st}");
            }
            let verify = Store::open(&root).unwrap();
            assert_eq!(verify.images().unwrap().len(), 40, "mode {mode} lost writes");
            assert_eq!(verify.index_damage().unwrap(), None, "mode {mode} left damage");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn damaged_interior_pages_recover_cleanly_without_panicking() {
        let root = temp_root("interior-pages");
        let store = Store::open(&root).unwrap();
        for i in 0..40u32 {
            store
                .put_image(make_image(&format!("page-test/img{i:02}:1"), i as u8))
                .unwrap();
        }
        drop(store);

        let clean_bytes = fs::read(root.join("images.db")).unwrap();
        let page_size = 4096usize;
        let num_pages = clean_bytes.len() / page_size;
        assert!(num_pages >= 4, "expected multi-page database, got {num_pages} pages");

        for page in 0..num_pages {
            let start = page * page_size;
            let end = start + page_size;
            if clean_bytes[start..end].iter().all(|&b| b == 0) {
                continue;
            }
            for (kind, zero_whole_page) in [("garble", false), ("zero", true)] {
                let case_root = temp_root(&format!("interior-p{page}-{kind}"));
                let mut damaged = clean_bytes.clone();
                if zero_whole_page {
                    damaged[start..end].fill(0);
                } else {
                    damaged[start..start + 64].fill(0x5a);
                }
                fs::write(case_root.join("images.db"), &damaged).unwrap();

                let s = Store::open(&case_root).unwrap();
                // Must never panic or fail on any corrupted page (data_root OR
                // system_root / allocator state) on either read or follow-up write.
                let imgs = s.images().unwrap();
                if imgs.len() != 40 {
                    assert!(
                        !s.db.corrupt_copies().unwrap().is_empty(),
                        "page {page} ({kind}): lost images without creating a corrupt backup copy"
                    );
                }
                s.put_image(make_image("after-damage:1", 0xfe))
                    .unwrap_or_else(|e| {
                        panic!("page {page} ({kind}): put_image failed after read: {e}")
                    });
                let after = s.images().unwrap();
                assert!(
                    after.iter().any(|i| i.name == "after-damage:1"),
                    "page {page} ({kind}): follow-up write must persist after recovery"
                );
                let _ = fs::remove_dir_all(&case_root);
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn migrates_hundreds_of_legacy_images_and_guest_store_id_without_touching_legacy_files() {
        let root = temp_root("scale-migrate");
        let mut legacy = Vec::with_capacity(302);
        let mut dup_first = make_image("dup/app:1", 0xaa);
        dup_first.size = 111;
        let mut dup_second = make_image("dup/app:1", 0xbb);
        dup_second.size = 222;
        legacy.push(dup_first);
        legacy.push(dup_second);
        for i in 0..300u32 {
            legacy.push(make_image(&format!("repo/img{i:03}:v1"), (i % 250) as u8));
        }
        let raw_json = serde_json::to_vec_pretty(&legacy).unwrap();
        fs::write(root.join("images.json"), &raw_json).unwrap();
        let gid = "0123456789abcdef0123456789abcdef";
        fs::write(root.join("guest-store-id"), gid).unwrap();

        let store = Store::open(&root).unwrap();
        let loaded = store.images().unwrap();
        assert_eq!(loaded.len(), 301, "300 unique + 1 deduplicated duplicate");
        let dup = store.find("dup/app:1").unwrap().unwrap();
        assert_eq!(dup.size, 111, "duplicate legacy names must keep first-wins entry");
        assert_eq!(store.guest_store_id().unwrap().as_deref(), Some(gid));
        assert!(root.join("images.db").is_file());
        assert_eq!(fs::read(root.join("images.json")).unwrap(), raw_json);
        assert_eq!(fs::read_to_string(root.join("guest-store-id")).unwrap(), gid);

        let new_gid = "fedcba9876543210fedcba9876543210";
        let _ = store.reconcile_guest_layers_report(new_gid, &[]).unwrap();
        assert_eq!(store.guest_store_id().unwrap().as_deref(), Some(new_gid));
        assert_eq!(fs::read_to_string(root.join("guest-store-id")).unwrap(), gid);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_to_legacy_images_json_and_reupgrade_merges_without_resurrecting_deleted() {
        let root = temp_root("rollback-merge");
        let initial = vec![
            make_image("keep:1", 1),
            make_image("delete-me:1", 2),
            make_image("repull-deleted:1", 5),
            make_image("retag-me:1", 6),
        ];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&initial).unwrap(),
        )
        .unwrap();

        // First upgrade to images.db: delete two images and add a v0.3.5 image.
        let store = Store::open(&root).unwrap();
        assert_eq!(
            sorted_names(&store),
            ["delete-me:1", "keep:1", "repull-deleted:1", "retag-me:1"]
        );
        store.remove_image("delete-me:1").unwrap();
        store.remove_image("repull-deleted:1").unwrap();
        store.put_image(make_image("v35-only:1", 3)).unwrap();

        // Simulate rollback to v0.3.4:
        // - delete-me:1 is unchanged -> must NOT be resurrected
        // - repull-deleted:1 is re-pulled with a new digest (0x55) -> MUST be imported
        // - retag-me:1 is updated to a new digest (0x66) -> MUST take the new digest
        // - rollback-new:1 is brand new -> MUST be imported
        let after_rollback = vec![
            make_image("keep:1", 1),
            make_image("delete-me:1", 2),
            make_image("repull-deleted:1", 0x55),
            make_image("retag-me:1", 0x66),
            make_image("rollback-new:1", 4),
        ];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&after_rollback).unwrap(),
        )
        .unwrap();

        let store2 = Store::open(&root).unwrap();
        assert_eq!(
            sorted_names(&store2),
            [
                "keep:1",
                "repull-deleted:1",
                "retag-me:1",
                "rollback-new:1",
                "v35-only:1"
            ]
        );
        assert_eq!(
            store2.find("retag-me:1").unwrap().unwrap().digest,
            format!("sha256:{}", "66".repeat(32))
        );
        assert_eq!(
            store2.find("repull-deleted:1").unwrap().unwrap().digest,
            format!("sha256:{}", "55".repeat(32))
        );
        assert_eq!(store2.index_damage().unwrap(), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stale_init_file_from_crashed_first_boot_is_discarded_without_hiding_legacy_json() {
        let root = temp_root("stale-init");
        let legacy = vec![make_image("legacy:1", 1)];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&legacy).unwrap(),
        )
        .unwrap();
        let dead_init = root.join("images.db.999999.0.init");
        fs::write(&dead_init, b"").unwrap();
        // Same-PID leftover NOT in active_inits() (container PID reuse) must be cleaned.
        let reused_pid_init = root.join(format!("images.db.{}.9998.init", std::process::id()));
        fs::write(&reused_pid_init, b"").unwrap();
        // Active in-flight .init registered in active_inits() must NOT be deleted.
        let live_init = root.join(format!("images.db.{}.9999.init", std::process::id()));
        fs::write(&live_init, b"").unwrap();
        let _active_guard = ActiveInitGuard::register(live_init.clone());

        let store = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&store), ["legacy:1"]);
        assert!(!dead_init.exists(), "dead-pid .init must be cleaned up");
        assert!(!reused_pid_init.exists(), "inactive same-pid .init must be cleaned up");
        assert!(live_init.exists(), "active in-flight .init must not be deleted");
        assert_eq!(store.index_damage().unwrap(), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn newer_schema_version_refuses_open_without_treating_as_corruption() {
        let root = temp_root("future-schema");
        let store = Store::open(&root).unwrap();
        store.put_image(make_image("v1:1", 1)).unwrap();
        drop(store);

        {
            let db = Database::builder()
                .set_concurrency_mode(ConcurrencyMode::MultiWriter)
                .open(root.join("images.db"))
                .unwrap();
            let tx = db.begin_write().unwrap();
            {
                let mut meta = tx.open_table(META).unwrap();
                meta.insert(KEY_SCHEMA_VERSION, SCHEMA_VERSION + 1).unwrap();
            }
            tx.commit().unwrap();
        }

        let store2 = Store::open(&root).unwrap();
        let err = store2.images().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Unsupported);
        assert!(store2.db.corrupt_copies().unwrap().is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn guest_store_id_does_not_resurrect_stale_legacy_file_after_corrupt_db_recovery() {
        let root = temp_root("guest-id-corrupt");
        let old_gid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let new_gid = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        fs::write(root.join("guest-store-id"), old_gid).unwrap();

        let store = Store::open(&root).unwrap();
        assert_eq!(store.guest_store_id().unwrap().as_deref(), Some(old_gid));
        let _ = store.reconcile_guest_layers_report(new_gid, &[]).unwrap();
        assert_eq!(store.guest_store_id().unwrap().as_deref(), Some(new_gid));
        drop(store);

        // Corrupt images.db and recover.
        fs::write(root.join("images.db"), b"corrupt-db").unwrap();
        let store2 = Store::open(&root).unwrap();
        assert!(store2.images().unwrap().is_empty());
        assert_eq!(
            store2.guest_store_id().unwrap(),
            None,
            "stale legacy guest-store-id must not resurrect after images.db recovery"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn inode_replacement_by_peer_recovery_invalidates_cached_multiwriter_handle() {
        let root = temp_root("inode-swap");
        let store_a = Store::open(&root).unwrap();
        store_a.put_image(make_image("before:1", 1)).unwrap();
        assert_eq!(sorted_names(&store_a), ["before:1"]);

        fs::write(root.join("images.db"), b"corrupt-bytes").unwrap();

        let store_b = Store::open(&root).unwrap();
        store_b.put_image(make_image("after:1", 2)).unwrap();
        assert_eq!(sorted_names(&store_b), ["after:1"]);

        assert_eq!(sorted_names(&store_a), ["after:1"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn images_db_and_corrupt_copies_are_0600() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = temp_root("perms");
        let store = Store::open(&root).unwrap();
        store.put_image(make_image("secret:1", 7)).unwrap();
        let db_path = root.join("images.db");
        let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "images.db must be 0600, got {mode:o}");

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
        let store2 = Store::open(&root).unwrap();
        let _ = store2.images().unwrap();
        let tightened = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(tightened, 0o600, "widened images.db must tighten back to 0600");

        fs::write(&db_path, b"not-a-db").unwrap();
        let _ = store2.images().unwrap();
        let copies = store2.db.corrupt_copies().unwrap();
        assert_eq!(copies.len(), 1);
        let copy_mode = fs::metadata(&copies[0]).unwrap().permissions().mode() & 0o777;
        assert_eq!(copy_mode, 0o600, "corrupt copy must be 0600, got {copy_mode:o}");
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn readonly_existing_images_db_loads_and_upgrades_when_writable() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::proc::is_root() {
            return;
        }

        let root = temp_root("ro-existing");
        let store = Store::open(&root).unwrap();
        store.put_image(make_image("ro:1", 1)).unwrap();
        drop(store);

        let db_path = root.join("images.db");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();

        let ro_store = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&ro_store), ["ro:1"]);
        assert!(ro_store.put_image(make_image("fail:1", 2)).is_err());

        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
        ro_store.put_image(make_image("rw:2", 2)).unwrap();
        assert_eq!(sorted_names(&ro_store), ["ro:1", "rw:2"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn corrupt_0400_images_db_in_writable_dir_recovers_without_resurrecting_legacy_json() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::proc::is_root() {
            return;
        }

        let root = temp_root("corrupt-0400");
        fs::write(
            root.join("images.json"),
            serde_json::to_vec(&vec![make_image("stale:1", 9)]).unwrap(),
        )
        .unwrap();
        let db_path = root.join("images.db");
        fs::write(&db_path, vec![0xde; 8192]).unwrap();
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();

        let store = Store::open(&root).unwrap();
        assert!(
            store.images().unwrap().is_empty(),
            "corrupt 0400 images.db must recover cleanly and never resurrect stale images.json"
        );
        let dmg = store.index_damage().unwrap().unwrap();
        assert_eq!(dmg.copies.len(), 1);
        store.put_image(make_image("fresh:1", 1)).unwrap();
        assert_eq!(sorted_names(&store), ["fresh:1"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn existing_0000_images_db_refuses_read_instead_of_falling_back_to_legacy_json() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::proc::is_root() {
            return;
        }

        let root = temp_root("mode-0000");
        fs::write(
            root.join("images.json"),
            serde_json::to_vec(&vec![make_image("stale:1", 1)]).unwrap(),
        )
        .unwrap();
        let store = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&store), ["stale:1"]);
        store.put_image(make_image("real:2", 2)).unwrap();
        drop(store);

        let db_path = root.join("images.db");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o000)).unwrap();
        let store2 = Store::open(&root).unwrap();
        let err = store2.images().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(sorted_names(&store2), ["real:2", "stale:1"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn corrupt_images_db_in_readonly_dir_protects_blobs_and_never_resurrects_legacy_json() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::proc::is_root() {
            return;
        }

        let root = temp_root("corrupt-ro-dir");
        let store = Store::open(&root).unwrap();
        let orphan = store.put_blob(b"keep-me-while-damaged").unwrap();
        drop(store);

        fs::write(
            root.join("images.json"),
            serde_json::to_vec(&vec![make_image("stale:1", 1)]).unwrap(),
        )
        .unwrap();
        let db_path = root.join("images.db");
        fs::write(&db_path, vec![0xba; 4096]).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();

        let ro_store = Store::open(&root).unwrap();
        assert!(ro_store.images().unwrap().is_empty());
        assert!(
            ro_store.index_damage().is_err(),
            "unsaved corrupt backup must report damage error so layers/blobs stay protected"
        );
        assert!(!ro_store.has_prune_candidates(&[]).unwrap());

        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(ro_store.blob_path(&orphan).unwrap().is_file());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unreadable_row_inside_images_db_is_quarantined_and_reported_in_index_damage() {
        let root = temp_root("bad-row");
        let store = Store::open(&root).unwrap();
        store.put_image(make_image("good:1", 1)).unwrap();
        drop(store);

        // Inject both a truncated JSON row AND a completely zeroed row (no "name" field in payload).
        {
            let db = Database::builder()
                .set_concurrency_mode(ConcurrencyMode::MultiWriter)
                .open(root.join("images.db"))
                .unwrap();
            let tx = db.begin_write().unwrap();
            {
                let mut tbl = tx.open_table(IMAGES).unwrap();
                tbl.insert("broken:1", b"{\"name\":\"broken:1\",\"bad".as_slice())
                    .unwrap();
                tbl.insert("zeroed:1", [0u8; 32].as_slice()).unwrap();
            }
            tx.commit().unwrap();
        }

        let store2 = Store::open(&root).unwrap();
        let dmg = store2.index_damage().unwrap().unwrap();
        assert_eq!(sorted_names(&store2), ["good:1"]);
        assert_eq!(dmg.copies.len(), 1);
        let mut missing_sorted = dmg.missing.clone();
        missing_sorted.sort();
        assert_eq!(
            missing_sorted,
            vec!["broken:1".to_owned(), "zeroed:1".to_owned()],
            "quarantine export must preserve table keys even for zeroed rows"
        );
        let orphan = store2.put_blob(b"protected-blob").unwrap();
        assert_eq!(store2.prune_unreferenced_blobs(&[]).unwrap(), (0, 0));
        assert!(store2.blob_path(&orphan).unwrap().is_file());

        for c in dmg.copies {
            fs::remove_file(c).unwrap();
        }
        assert_eq!(store2.index_damage().unwrap(), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn failed_quarantine_preserves_unreadable_row_across_rollback_merge_and_protects_blobs() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::proc::is_root() {
            return;
        }

        let root = temp_root("failed-quarantine-merge");
        let store = Store::open(&root).unwrap();
        let shared = store.put_blob(b"shared-blob-protected").unwrap();
        let mut good = make_image("good:1", 1);
        good.config_digest = shared.clone();
        good.digest = shared.clone();
        store.put_image(good).unwrap();
        drop(store);

        // Inject an unreadable row + a changed legacy images.json while root dir
        // is 0o500 (so images.db is writable, images.lock is writable, but
        // creating images.db.corrupt-* in root fails with PermissionDenied).
        {
            let db = Database::builder()
                .set_concurrency_mode(ConcurrencyMode::MultiWriter)
                .open(root.join("images.db"))
                .unwrap();
            let tx = db.begin_write().unwrap();
            {
                let mut tbl = tx.open_table(IMAGES).unwrap();
                tbl.insert("lost-row:1", b"{broken".as_slice()).unwrap();
            }
            tx.commit().unwrap();
        }
        fs::write(
            root.join("images.json"),
            serde_json::to_vec(&vec![make_image("from-legacy:1", 2)]).unwrap(),
        )
        .unwrap();
        // Pre-create writable images.lock before locking down root dir.
        fs::write(root.join("images.lock"), b"").unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();

        let store2 = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&store2), ["good:1"]);
        assert!(
            store2.index_damage().is_err(),
            "failed quarantine must keep damage protection active"
        );
        // Second read must NOT clear damage protection or drop lost-row:1.
        assert_eq!(sorted_names(&store2), ["good:1"]);
        assert!(store2.index_damage().is_err());
        // Same-name put must fail closed rather than overwriting un-exported corrupt row.
        assert!(store2.put_image(make_image("lost-row:1", 9)).is_err());

        // Restore root write permission: quarantine now exports lost-row:1 and
        // rollback merge imports from-legacy:1.
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let dmg = store2.index_damage().unwrap().unwrap();
        assert_eq!(dmg.missing, vec!["lost-row:1".to_owned()]);
        assert_eq!(sorted_names(&store2), ["from-legacy:1", "good:1"]);
        // Removing good:1 while corrupt copy exists must NOT delete shared blob!
        store2.remove_image("good:1").unwrap();
        assert!(
            store2.blob_path(&shared).unwrap().is_file(),
            "remove_image must not delete blobs while index_damage is active"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn sigkill_then_readonly_open_never_wipes_recoverable_images_db() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::process::ExitStatusExt as _;
        if crate::proc::is_root() {
            return;
        }

        if let Ok(target) = std::env::var("KIRI_IMAGEDB_SIGKILL_RO_DIR") {
            let store = Store::open(PathBuf::from(target)).unwrap();
            store.put_image(make_image("keep-me:1", 1)).unwrap();
            let _ = store.images().unwrap();
            crate::proc::kill_self();
        }

        let root = temp_root("sigkill-ro");
        let exe = std::env::current_exe().unwrap();
        let st = std::process::Command::new(&exe)
            .arg("--exact")
            .arg("imagedb::tests::sigkill_then_readonly_open_never_wipes_recoverable_images_db")
            .env("KIRI_IMAGEDB_SIGKILL_RO_DIR", &root)
            .status()
            .unwrap();
        assert_eq!(st.signal(), Some(9));

        let db_path = root.join("images.db");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();
        let ro_store = Store::open(&root).unwrap();
        match ro_store.images() {
            Ok(imgs) => assert_eq!(imgs.len(), 1, "must never wipe keep-me:1"),
            Err(e) => assert_eq!(
                e.kind(),
                io::ErrorKind::PermissionDenied,
                "expected PermissionDenied for unrecovered RO images.db, got {e}"
            ),
        }
        assert!(
            ro_store.db.corrupt_copies().unwrap().is_empty(),
            "RepairAborted must never be misclassified as corruption"
        );

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
        let rw_store = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&rw_store), ["keep-me:1"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_v034_diff_id_churn_and_deletions_handled_correctly() {
        let root = temp_root("rollback-diff-id-and-del");
        let make_layered = |name: &str, d: u8, diff_id: Option<&str>| {
            let mut img = make_image(name, d);
            img.layers.push(crate::store::Layer {
                digest: format!("sha256:{}", format!("{:02x}", d).repeat(32)),
                size: 4096,
                media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                diff_id: diff_id.map(str::to_owned),
                unpacked_bytes: diff_id.map(|_| 8192),
                source: None,
            });
            img
        };

        let initial = vec![
            make_layered("app:deleted-in-v35", 1, None),
            make_layered("app:moved-in-v35", 2, None),
            make_layered("app:deleted-in-v34", 3, None),
            make_layered("app:updated-in-v35-deleted-in-v34", 4, None),
        ];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&initial).unwrap(),
        )
        .unwrap();

        // Upgrade to v0.3.5: delete one tag, re-tag two others.
        let store = Store::open(&root).unwrap();
        assert_eq!(store.images().unwrap().len(), 4);
        store.remove_image("app:deleted-in-v35").unwrap();
        store.put_image(make_layered("app:moved-in-v35", 0x99, None)).unwrap();
        store
            .put_image(make_layered("app:updated-in-v35-deleted-in-v34", 0x88, None))
            .unwrap();
        drop(store);

        // Simulate rollback to v0.3.4:
        // - v0.3.4 fills in `diff_id` / `unpacked_bytes` on shared layers for
        //   untouched records (`app:deleted-in-v35`, `app:moved-in-v35`).
        // - User runs `docker rmi app:deleted-in-v34` and
        //   `docker rmi app:updated-in-v35-deleted-in-v34` in v0.3.4.
        let after_rollback = vec![
            make_layered(
                "app:deleted-in-v35",
                1,
                Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            ),
            make_layered(
                "app:moved-in-v35",
                2,
                Some("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            ),
        ];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&after_rollback).unwrap(),
        )
        .unwrap();

        // Re-upgrade to v0.3.5:
        // - `app:deleted-in-v35` must stay deleted (diff_id churn ignored).
        // - `app:moved-in-v35` must keep its v0.3.5 digest (0x99).
        // - `app:deleted-in-v34` must be deleted (unchanged in v0.3.5, removed in v0.3.4).
        // - `app:updated-in-v35-deleted-in-v34` must be KEPT (updated in v0.3.5).
        let store2 = Store::open(&root).unwrap();
        assert_eq!(
            sorted_names(&store2),
            ["app:moved-in-v35", "app:updated-in-v35-deleted-in-v34"]
        );
        assert_eq!(
            store2.find("app:moved-in-v35").unwrap().unwrap().digest,
            format!("sha256:{}", "99".repeat(32))
        );
        assert_eq!(
            store2
                .find("app:updated-in-v35-deleted-in-v34")
                .unwrap()
                .unwrap()
                .digest,
            format!("sha256:{}", "88".repeat(32))
        );
        assert_eq!(store2.index_damage().unwrap(), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn first_write_after_legacy_exists_captures_fingerprints_so_deleted_image_stays_deleted() {
        let root = temp_root("first-write-captures-legacy");
        let legacy = vec![make_image("keep:1", 1), make_image("drop:1", 2)];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&legacy).unwrap(),
        )
        .unwrap();

        // Simulate `docker rmi drop:1` writing `[keep:1]` directly before
        // `images.db` exists (e.g. after a transient disk-full read fallback).
        static WRITE_LOCK: Mutex<()> = Mutex::new(());
        let store = Store::open(&root).unwrap();
        let lock =
            acquire_cross_process_lock(&root, &WRITE_LOCK, SimulatedLockSupport::Native).unwrap();
        store
            .db
            .write_images_locked(&lock, &[make_image("keep:1", 1)], None)
            .unwrap();
        drop(lock);

        let store2 = Store::open(&root).unwrap();
        assert_eq!(
            sorted_names(&store2),
            ["keep:1"],
            "deleted legacy image must not reappear on subsequent read"
        );
        assert_eq!(store2.index_damage().unwrap(), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn clean_reads_and_readonly_lock_never_mutate_images_db_bytes() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::proc::is_root() {
            return;
        }

        let root = temp_root("zero-write-reads");
        let store = Store::open(&root).unwrap();
        let cfg = store.put_blob(b"{}").unwrap();
        let mut zero = make_image("zero:1", 1);
        zero.config_digest = cfg.clone();
        zero.digest = cfg;
        store.put_image(zero).unwrap();
        let gid = "0123456789abcdef0123456789abcdef";
        let _ = store.reconcile_guest_layers_report(gid, &[]).unwrap();
        drop(store);

        let db_path = root.join("images.db");
        let before_bytes = fs::read(&db_path).unwrap();

        // Fresh Store opens + reads in both MultiWriter and ShortLivedExclusive
        // must perform zero writes to images.db.
        for sim in [
            SimulatedLockSupport::Native,
            SimulatedLockSupport::NoByteRangeLocks,
            SimulatedLockSupport::NoFileLocks,
        ] {
            let s = Store::open(&root).unwrap();
            s.set_simulated_lock_support(sim);
            assert_eq!(sorted_names(&s), ["zero:1"]);
            assert_eq!(s.guest_store_id().unwrap().as_deref(), Some(gid));
            assert_eq!(
                fs::read(&db_path).unwrap(),
                before_bytes,
                "clean read in mode {sim:?} must not mutate images.db bytes"
            );
        }

        // ReadLock::ReadOnly (0o400 images.lock) with widened 0o644 images.db
        // must NOT open images.db RW or tighten its permissions.
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
        let lock_path = root.join("images.lock");
        fs::write(&lock_path, b"").unwrap();
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o400)).unwrap();

        let ro_lock_store = Store::open(&root).unwrap();
        ro_lock_store.set_simulated_lock_support(SimulatedLockSupport::NoByteRangeLocks);
        assert_eq!(ro_lock_store.guest_store_id().unwrap().as_deref(), Some(gid));
        assert_eq!(sorted_names(&ro_lock_store), ["zero:1"]);
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o644,
            "ReadLock::ReadOnly must not mutate images.db permissions"
        );
        assert_eq!(
            fs::read(&db_path).unwrap(),
            before_bytes,
            "ReadLock::ReadOnly must not mutate images.db bytes"
        );

        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn corrupt_and_quarantine_backup_dedup_reuses_same_hash_and_backs_up_new_damage() {
        let root = temp_root("backup-dedup");
        let store = Store::open(&root).unwrap();
        store.put_image(make_image("ok:1", 1)).unwrap();
        drop(store);

        let db_path = root.join("images.db");
        let payload_a = vec![0xaa; 4096];
        let payload_b = vec![0xbb; 4096];

        // Corrupt with payload A and recover -> 1 backup copy.
        fs::write(&db_path, &payload_a).unwrap();
        let s = Store::open(&root).unwrap();
        assert!(s.images().unwrap().is_empty());
        assert_eq!(s.db.corrupt_copies().unwrap().len(), 1);

        // Overwrite with identical payload A again (e.g. retry or restored bad
        // copy) -> content hash matches existing backup copy on disk, so no
        // duplicate copy is created.
        fs::write(&db_path, &payload_a).unwrap();
        assert!(s.images().unwrap().is_empty());
        assert_eq!(
            s.db.corrupt_copies().unwrap().len(),
            1,
            "identical corrupt payload must reuse existing backup copy"
        );

        // Corrupt with a distinct payload B -> MUST create a 2nd backup copy!
        fs::write(&db_path, &payload_b).unwrap();
        assert!(s.images().unwrap().is_empty());
        assert_eq!(
            s.db.corrupt_copies().unwrap().len(),
            2,
            "distinct corrupt payload must create a new backup copy"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn malformed_legacy_guest_store_id_does_not_block_rollback_merge_or_rewrite_db() {
        let root = temp_root("malformed-guest-id-rollback");
        let setup = Store::open(&root).unwrap();
        let cfg = setup.put_blob(b"{}").unwrap();
        let shared_layer = setup.put_blob(b"shared-layer-bytes").unwrap();
        drop(setup);

        let make_with_layer = |name: &str, d: u8| {
            let mut img = make_image(name, d);
            img.config_digest = cfg.clone();
            img.digest = cfg.clone();
            img.layers.push(crate::store::Layer {
                digest: shared_layer.clone(),
                size: 18,
                media_type: "application/vnd.oci.image.layer.v1.tar".into(),
                diff_id: None,
                unpacked_bytes: None,
                source: None,
            });
            img
        };

        fs::write(root.join("guest-store-id"), "not-a-valid-hex-id\n").unwrap();
        let initial = vec![make_with_layer("a:1", 1)];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&initial).unwrap(),
        )
        .unwrap();

        // First upgrade migrates a:1 while leaving malformed guest-store-id unmigrated.
        let store = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&store), ["a:1"]);
        let db_path = root.join("images.db");
        let bytes_after_upgrade = fs::read(&db_path).unwrap();

        // Repeated clean reads must NOT rewrite images.db bytes.
        for _ in 0..3 {
            let s = Store::open(&root).unwrap();
            assert_eq!(sorted_names(&s), ["a:1"]);
            assert_eq!(
                fs::read(&db_path).unwrap(),
                bytes_after_upgrade,
                "malformed legacy guest-store-id must not cause reads to rewrite images.db"
            );
        }

        // Rollback to v0.3.4 builds a new image sharing the layer with a:1.
        let after_rollback = vec![make_with_layer("a:1", 1), make_with_layer("built-in-034:1", 2)];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&after_rollback).unwrap(),
        )
        .unwrap();

        // Re-upgrade must immediately merge built-in-034:1 even before
        // reconcile_guest_layers writes a valid guest store ID.
        let store2 = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&store2), ["a:1", "built-in-034:1"]);
        store2.remove_image("a:1").unwrap();
        assert!(
            store2.blob_path(&shared_layer).unwrap().is_file(),
            "shared layer for rollback image must stay protected"
        );
        assert_eq!(sorted_names(&store2), ["built-in-034:1"]);

        // reconcile_guest_layers_report still sees store_id_changed = true once,
        // then writes the valid guest store ID and marks it migrated.
        let new_gid = "0123456789abcdef0123456789abcdef";
        let report = store2.reconcile_guest_layers_report(new_gid, &[]).unwrap();
        assert!(report.store_id_changed);
        assert_eq!(store2.guest_store_id().unwrap().as_deref(), Some(new_gid));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn v034_repair_with_corrupt_copy_does_not_delete_images_from_images_db() {
        let root = temp_root("v034-repair-corrupt-copy");
        let initial = vec![
            make_image("a:1", 1),
            make_image("b:1", 2),
            make_image("c:1", 3),
        ];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&initial).unwrap(),
        )
        .unwrap();

        let store = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&store), ["a:1", "b:1", "c:1"]);
        drop(store);

        // Simulate v0.3.4 repairing a damaged images.json: it leaves an
        // images.json.corrupt-* backup and writes only the salvaged subset [a, b].
        fs::write(root.join("images.json.corrupt-1000-0"), b"[{\"name\":\"c:1\"").unwrap();
        let salvaged = vec![make_image("a:1", 1), make_image("b:1", 2)];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&salvaged).unwrap(),
        )
        .unwrap();

        let store2 = Store::open(&root).unwrap();
        assert_eq!(
            sorted_names(&store2),
            ["a:1", "b:1", "c:1"],
            "v0.3.4 salvage repair leaving images.json.corrupt-* must never delete c:1"
        );

        // Removing the corrupt copy later and doing another rollback + re-upgrade
        // must NOT retroactively delete c:1 (its stale fingerprint was dropped).
        fs::remove_file(root.join("images.json.corrupt-1000-0")).unwrap();
        let after_second_rollback = vec![
            make_image("a:1", 1),
            make_image("b:1", 2),
            make_image("y:1", 4),
        ];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&after_second_rollback).unwrap(),
        )
        .unwrap();
        let store3 = Store::open(&root).unwrap();
        assert_eq!(
            sorted_names(&store3),
            ["a:1", "b:1", "c:1", "y:1"],
            "removing images.json.corrupt-* after a salvage repair must not retroactively delete c:1"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn system_page_damage_salvages_readable_images_on_guest_id_write_and_rollback_merge() {
        let root = temp_root("salvage-system-pages");
        let mut initial = Vec::with_capacity(40);
        for i in 0..40u32 {
            initial.push(make_image(&format!("salvage/img{i:02}:1"), i as u8));
        }
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&initial).unwrap(),
        )
        .unwrap();
        let store = Store::open(&root).unwrap();
        assert_eq!(store.images().unwrap().len(), 40);
        drop(store);

        let clean_bytes = fs::read(root.join("images.db")).unwrap();
        let page_size = 4096usize;
        let num_pages = clean_bytes.len() / page_size;
        let mut salvaged_guest_cases = 0usize;
        let mut salvaged_rollback_cases = 0usize;

        for page in 0..num_pages {
            let start = page * page_size;
            let end = start + page_size;
            if clean_bytes[start..end].iter().all(|&b| b == 0) {
                continue;
            }
            for (kind, zero_whole) in [("garble", false), ("zero", true)] {
                let mut damaged = clean_bytes.clone();
                if zero_whole {
                    damaged[start..end].fill(0);
                } else {
                    damaged[start..start + 64].fill(0x5a);
                }

                // Check whether data_root is still readable via RO open.
                let probe_root = temp_root(&format!("salvage-probe-p{page}-{kind}"));
                fs::write(probe_root.join("images.db"), &damaged).unwrap();
                let probe_store = Store::open(&probe_root).unwrap();
                let ro_readable_40 = probe_store
                    .db
                    .open_ro_with_mode(ConcurrencyMode::MultiWriter, SimulatedLockSupport::Native)
                    .ok()
                    .and_then(|ro| read_db_state_ro(&ro).ok())
                    .is_some_and(|s| s.images.len() == 40);
                let _ = fs::remove_dir_all(&probe_root);
                if !ro_readable_40 {
                    continue;
                }

                // Case A: write_guest_store_id_locked must salvage all 40 images!
                let case_a = temp_root(&format!("salvage-gid-p{page}-{kind}"));
                fs::write(case_a.join("images.db"), &damaged).unwrap();
                let sa = Store::open(&case_a).unwrap();
                let gid = "0123456789abcdef0123456789abcdef";
                static GID_LOCK: Mutex<()> = Mutex::new(());
                let lock = acquire_cross_process_lock(
                    &case_a,
                    &GID_LOCK,
                    SimulatedLockSupport::Native,
                )
                .unwrap();
                sa.db.write_guest_store_id_locked(&lock, gid).unwrap();
                drop(lock);
                assert_eq!(
                    sa.images().unwrap().len(),
                    40,
                    "page {page} ({kind}): write_guest_store_id_locked must preserve all 40 readable images"
                );
                assert_eq!(sa.guest_store_id().unwrap().as_deref(), Some(gid));
                salvaged_guest_cases += 1;
                let _ = fs::remove_dir_all(&case_a);

                // Case B: rollback merge with a 41st image in images.json must
                // preserve all 40 salvaged images + merge the 41st!
                let case_b = temp_root(&format!("salvage-rb-p{page}-{kind}"));
                fs::write(case_b.join("images.db"), &damaged).unwrap();
                let mut with_extra = initial.clone();
                with_extra.push(make_image("rollback-extra:1", 0xee));
                fs::write(
                    case_b.join("images.json"),
                    serde_json::to_vec_pretty(&with_extra).unwrap(),
                )
                .unwrap();
                let sb = Store::open(&case_b).unwrap();
                let imgs = sb.images().unwrap();
                assert_eq!(
                    imgs.len(),
                    41,
                    "page {page} ({kind}): rollback merge must salvage all 40 images and merge the 41st"
                );
                assert!(imgs.iter().any(|i| i.name == "rollback-extra:1"));
                salvaged_rollback_cases += 1;
                let _ = fs::remove_dir_all(&case_b);
            }
        }
        assert!(
            salvaged_guest_cases > 0 && salvaged_rollback_cases > 0,
            "expected at least one system/allocator-only damaged page"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn unclean_and_ofdless_system_page_damage_salvages_readable_images() {
        use std::os::unix::process::ExitStatusExt as _;

        if let Ok(target) = std::env::var("KIRI_IMAGEDB_UNCLEAN_SALVAGE_DIR") {
            let store = Store::open(PathBuf::from(target)).unwrap();
            let imgs = store.images().unwrap();
            assert_eq!(imgs.len(), 40);
            // Put one image so `g.cached` holds an active MultiWriter handle
            // with `RECOVERY_REQUIRED` set in the header when SIGKILL fires.
            store.put_image(make_image("unclean-live:1", 0xf1)).unwrap();
            crate::proc::kill_self();
        }

        // 1. Create a real unclean (SIGKILL) 41-image database with a guest store ID.
        let root = temp_root("unclean-salvage");
        let mut initial = Vec::with_capacity(40);
        for i in 0..40u32 {
            initial.push(make_image(&format!("unclean/img{i:02}:1"), i as u8));
        }
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&initial).unwrap(),
        )
        .unwrap();
        let initial_gid = "11111111111111111111111111111111";
        fs::write(root.join("guest-store-id"), initial_gid).unwrap();

        let exe = std::env::current_exe().unwrap();
        let st = std::process::Command::new(&exe)
            .arg("--exact")
            .arg("imagedb::tests::unclean_and_ofdless_system_page_damage_salvages_readable_images")
            .env("KIRI_IMAGEDB_UNCLEAN_SALVAGE_DIR", &root)
            .status()
            .unwrap();
        assert_eq!(st.signal(), Some(9));

        let unclean_bytes = fs::read(root.join("images.db")).unwrap();
        // Pin redb's header layout: real SIGKILL must have left RECOVERY_REQUIRED set.
        assert!(
            unclean_bytes.starts_with(&REDB_MAGIC)
                && (unclean_bytes[REDB_GOD_BYTE_OFFSET] & REDB_RECOVERY_REQUIRED_BIT) != 0,
            "expected SIGKILL to leave redb RECOVERY_REQUIRED bit set at byte {REDB_GOD_BYTE_OFFSET}"
        );

        let page_size = 4096usize;
        let num_pages = unclean_bytes.len() / page_size;
        let mut unclean_salvaged_pages = 0usize;
        let mut ofdless_salvaged_pages = 0usize;

        for page in 1..num_pages {
            let start = page * page_size;
            let end = start + page_size;
            if unclean_bytes[start..end].iter().all(|&b| b == 0) {
                continue;
            }
            let mut damaged = unclean_bytes.clone();
            damaged[start..start + 64].fill(0x5a);

            // Check if this page is a system/allocator-only page where data_root
            // is still intact AND normal RW open reports corruption.
            let probe = temp_root(&format!("unclean-probe-p{page}"));
            fs::write(probe.join("images.db"), &damaged).unwrap();
            let ps = Store::open(&probe).unwrap();
            let rw_corrupt = {
                let g = ps.db.inner.lock().unwrap();
                ps.db
                    .open_rw_once(ConcurrencyMode::MultiWriter, true, g.sim)
                    .is_err_and(|e| is_corrupt_db_error(&e))
            };
            let salvageable_41 = {
                let mut g = ps.db.inner.lock().unwrap();
                matches!(
                    ps.db.try_salvage_readable_state(&mut g),
                    SalvageOutcome::Salvaged(s, _) if s.images.len() == 41
                )
            };
            let _ = fs::remove_dir_all(&probe);
            if !rw_corrupt || !salvageable_41 {
                continue;
            }

            // A. Unclean file + plain images() + put_image() must preserve all 41 images + guest ID!
            let case_u = temp_root(&format!("unclean-case-p{page}"));
            fs::write(case_u.join("images.db"), &damaged).unwrap();
            let su = Store::open(&case_u).unwrap();
            assert_eq!(
                su.images().unwrap().len(),
                41,
                "unclean page {page}: images() must salvage all 41 images"
            );
            assert_eq!(su.guest_store_id().unwrap().as_deref(), Some(initial_gid));
            su.put_image(make_image("after-unclean:1", 0xf2)).unwrap();
            assert_eq!(su.images().unwrap().len(), 42);
            unclean_salvaged_pages += 1;
            let _ = fs::remove_dir_all(&case_u);

            // B. OFD-less mount (ShortLivedExclusive) + rollback merge + guest ID write!
            let case_o = temp_root(&format!("ofdless-case-p{page}"));
            fs::write(case_o.join("images.db"), &damaged).unwrap();
            let mut with_rb = initial.clone();
            with_rb.push(make_image("ofdless-rb:1", 0xf3));
            fs::write(
                case_o.join("images.json"),
                serde_json::to_vec_pretty(&with_rb).unwrap(),
            )
            .unwrap();
            let so = Store::open(&case_o).unwrap();
            so.set_simulated_lock_support(SimulatedLockSupport::NoByteRangeLocks);
            let imgs = so.images().unwrap();
            assert_eq!(
                imgs.len(),
                42,
                "OFD-less page {page}: rollback merge must preserve all 41 salvaged + 1 rollback image"
            );
            assert!(imgs.iter().any(|i| i.name == "ofdless-rb:1"));
            assert_eq!(so.guest_store_id().unwrap().as_deref(), Some(initial_gid));
            ofdless_salvaged_pages += 1;
            let _ = fs::remove_dir_all(&case_o);
        }
        assert!(
            unclean_salvaged_pages > 0 && ofdless_salvaged_pages > 0,
            "expected at least one unclean/OFD-less system-page salvage case"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn full_disk_efbig_preserves_images_list_and_blob_prune_after_failed_write_and_rollback() {
        use std::os::unix::fs::PermissionsExt as _;
        use std::os::unix::process::ExitStatusExt as _;
        if crate::proc::is_root() {
            return;
        }

        if let Ok(mode) = std::env::var("KIRI_IMAGEDB_EFBIG_MODE") {
            let root = PathBuf::from(std::env::var("KIRI_IMAGEDB_EFBIG_ROOT").unwrap());
            let store = Store::open(&root).unwrap();
            match mode.as_str() {
                "rollback" => {
                    let before_len = fs::metadata(root.join("images.db")).unwrap().len();
                    // Pending rollback merge under strict RLIMIT_FSIZE (cap << db size)
                    // must fail RW open with EFBIG, replay in memory, and serve all 41 images!
                    let imgs = store.images().unwrap();
                    assert_eq!(imgs.len(), 41, "expected 41 images under EFBIG rollback");
                    assert!(imgs.iter().any(|i| i.name == "efbig-rb:1"));
                    assert!(
                        store.index_damage().is_err(),
                        "deferred EFBIG rollback must record unsaved damage"
                    );
                    assert_eq!(
                        fs::metadata(root.join("images.db")).unwrap().len(),
                        before_len,
                        "EFBIG rollback must not grow images.db"
                    );
                }
                "failed-rmi-then-prune" => {
                    // Under strict RLIMIT_FSIZE (cap << db size), remove_image MUST fail
                    // with EFBIG (leaving images.db dirty / RepairAborted).
                    let rmi_res = store.remove_image("efbig/img00:1");
                    assert!(
                        rmi_res.is_err(),
                        "expected remove_image to fail under strict EFBIG cap"
                    );
                    // Subsequent images() must still succeed via in-memory crash replay
                    // AND prune_unreferenced_blobs must still reclaim the 256 KiB orphan blob!
                    let imgs = store.images().unwrap();
                    assert_eq!(
                        imgs.len(),
                        40,
                        "expected all 40 images after failed rmi under EFBIG"
                    );
                    let (removed_cnt, reclaimed) = store.prune_unreferenced_blobs(&[]).unwrap();
                    assert!(
                        removed_cnt >= 1 && reclaimed >= 256 * 1024,
                        "prune must still free orphan blob under EFBIG, got ({removed_cnt}, {reclaimed})"
                    );
                }
                "sigkill-writer" => {
                    let _ = store.images().unwrap();
                    store.put_image(make_image("sigkill-live:1", 0xee)).unwrap();
                    crate::proc::kill_self();
                }
                other => panic!("unknown mode {other}"),
            }
            return;
        }

        let exe = std::env::current_exe().unwrap();
        // 16 blocks = 8 KiB (512-byte shells like Linux dash) or 16 KiB
        // (1024-byte shells like macOS bash), both strictly smaller than the
        // ~73 KiB 40-image database so any write/repair is guaranteed to hit EFBIG.
        let strict_blocks = 16u64;

        // Scenario 1: rollback merge pending under real EFBIG.
        {
            let root = temp_root("efbig-rollback");
            let mut initial = Vec::with_capacity(40);
            for i in 0..40u32 {
                initial.push(make_image(&format!("efbig/img{i:02}:1"), i as u8));
            }
            fs::write(
                root.join("images.json"),
                serde_json::to_vec_pretty(&initial).unwrap(),
            )
            .unwrap();
            let store = Store::open(&root).unwrap();
            assert_eq!(store.images().unwrap().len(), 40);
            drop(store);

            let mut with_rb = initial;
            with_rb.push(make_image("efbig-rb:1", 0xdd));
            fs::write(
                root.join("images.json"),
                serde_json::to_vec_pretty(&with_rb).unwrap(),
            )
            .unwrap();

            // Pipe child output (.output()) so redirected test logs never hit RLIMIT_FSIZE.
            let out = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    &format!("trap '' XFSZ && ulimit -f {strict_blocks} && exec \"$1\" --exact \"$2\""),
                    "sh",
                    exe.to_str().unwrap(),
                    "imagedb::tests::full_disk_efbig_preserves_images_list_and_blob_prune_after_failed_write_and_rollback",
                ])
                .env("KIRI_IMAGEDB_EFBIG_MODE", "rollback")
                .env("KIRI_IMAGEDB_EFBIG_ROOT", &root)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "EFBIG rollback child failed ({}):\nstdout: {}\nstderr: {}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let _ = fs::remove_dir_all(&root);
        }

        // Scenario 2: failed rmi under real EFBIG followed by images() + prune_unreferenced_blobs.
        {
            let root = temp_root("efbig-rmi-prune");
            let store = Store::open(&root).unwrap();
            for i in 0..40u32 {
                store
                    .put_image(make_image(&format!("efbig/img{i:02}:1"), i as u8))
                    .unwrap();
            }
            let orphan = store.put_blob(&vec![0x42u8; 256 * 1024]).unwrap();
            assert!(store.blob_path(&orphan).unwrap().is_file());
            drop(store);

            let out = std::process::Command::new("/bin/sh")
                .args([
                    "-c",
                    &format!("trap '' XFSZ && ulimit -f {strict_blocks} && exec \"$1\" --exact \"$2\""),
                    "sh",
                    exe.to_str().unwrap(),
                    "imagedb::tests::full_disk_efbig_preserves_images_list_and_blob_prune_after_failed_write_and_rollback",
                ])
                .env("KIRI_IMAGEDB_EFBIG_MODE", "failed-rmi-then-prune")
                .env("KIRI_IMAGEDB_EFBIG_ROOT", &root)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "EFBIG rmi+prune child failed ({}):\nstdout: {}\nstderr: {}",
                out.status,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let _ = fs::remove_dir_all(&root);
        }

        // Scenario 3: SIGKILL dirty DB + 0o400 + pending rollback merge serves
        // merged images in memory without mutating bytes, then persists once writable.
        {
            let root = temp_root("sigkill-ro-rollback");
            let initial = vec![make_image("base:1", 1), make_image("base:2", 2)];
            fs::write(
                root.join("images.json"),
                serde_json::to_vec_pretty(&initial).unwrap(),
            )
            .unwrap();
            let st = std::process::Command::new(&exe)
                .arg("--exact")
                .arg("imagedb::tests::full_disk_efbig_preserves_images_list_and_blob_prune_after_failed_write_and_rollback")
                .env("KIRI_IMAGEDB_EFBIG_MODE", "sigkill-writer")
                .env("KIRI_IMAGEDB_EFBIG_ROOT", &root)
                .status()
                .unwrap();
            assert_eq!(st.signal(), Some(9));

            let mut with_rb = initial;
            with_rb.push(make_image("rb-after-kill:1", 3));
            fs::write(
                root.join("images.json"),
                serde_json::to_vec_pretty(&with_rb).unwrap(),
            )
            .unwrap();
            let db_path = root.join("images.db");
            let before_bytes = fs::read(&db_path).unwrap();
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();

            let ro_store = Store::open(&root).unwrap();
            assert_eq!(
                sorted_names(&ro_store),
                ["base:1", "base:2", "rb-after-kill:1", "sigkill-live:1"]
            );
            assert_eq!(fs::read(&db_path).unwrap(), before_bytes);
            assert!(ro_store.db.corrupt_copies().unwrap().is_empty());

            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
            let rw_store = Store::open(&root).unwrap();
            assert_eq!(
                sorted_names(&rw_store),
                ["base:1", "base:2", "rb-after-kill:1", "sigkill-live:1"]
            );
            assert_eq!(rw_store.index_damage().unwrap(), None);
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[cfg(unix)]
    #[test]
    fn cached_handle_tightens_widened_mode_and_ro_fallback_preserves_pending_meta() {
        use std::os::unix::fs::PermissionsExt as _;
        if crate::proc::is_root() {
            return;
        }

        let root = temp_root("cached-tighten-and-pending");
        let initial = vec![make_image("keep:1", 1)];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&initial).unwrap(),
        )
        .unwrap();

        let store = Store::open(&root).unwrap();
        // Write once so `g.cached` holds an open Unix MultiWriter handle.
        store.put_image(make_image("keep:1", 1)).unwrap();

        let db_path = root.join("images.db");
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(sorted_names(&store), ["keep:1"]);
        assert_eq!(
            fs::metadata(&db_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "widened images.db must tighten back to 0600 even with a cached handle"
        );

        // Simulate rollback adding `x:1` while images.db is temporarily 0o400
        // (causing open_existing_rw_for_mutation to fall back to ReadOnly),
        // then chmod 0o600 and write [keep:1] (deleting x:1) on the same handle.
        let store2 = Store::open(&root).unwrap();
        let after_rollback = vec![make_image("keep:1", 1), make_image("x:1", 2)];
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&after_rollback).unwrap(),
        )
        .unwrap();
        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();

        static LOCK: Mutex<()> = Mutex::new(());
        let lock = acquire_cross_process_lock(&root, &LOCK, SimulatedLockSupport::Native).unwrap();
        let seen = store2.db.read_locked(&lock).unwrap();
        let mut seen_names: Vec<String> = seen.iter().map(|i| i.name.clone()).collect();
        seen_names.sort();
        assert_eq!(seen_names, ["keep:1", "x:1"]);

        fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
        store2
            .db
            .write_images_locked(&lock, &[make_image("keep:1", 1)], None)
            .unwrap();
        drop(lock);

        // Next read on both same and fresh handle must NOT resurrect x:1!
        assert_eq!(sorted_names(&store2), ["keep:1"]);
        let fresh = Store::open(&root).unwrap();
        assert_eq!(sorted_names(&fresh), ["keep:1"]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn evict_blob_skips_when_index_has_corrupt_backup_or_unsaved_damage() {
        let root = temp_root("evict-damage-guard");
        let store = Store::open(&root).unwrap();
        let digest = store.put_blob(b"shared-layer-bytes").unwrap();
        let mut reg_img = make_image("reg:1", 1);
        let mut layer = crate::store::Layer::new(
            digest.clone(),
            18,
            "application/vnd.oci.image.layer.v1.tar+gzip".into(),
        );
        layer.source = Some("docker.io/library/reg".into());
        reg_img.layers.push(layer);
        store.put_image(reg_img).unwrap();

        // Without damage, refetchable eviction works on an existing registry image.
        let blob_path = store.blob_path(&digest).unwrap();
        assert!(blob_path.exists());
        assert!(store.is_blob_refetchable(&digest));

        // Add a corrupt backup beside images.db (simulating quarantined/damaged DB):
        // all three helpers must refuse to treat the blob as evictable.
        let corrupt = root.join("images.db.corrupt-1234567890");
        fs::write(&corrupt, b"corrupt backup").unwrap();
        assert!(!store.is_blob_refetchable(&digest));
        assert_eq!(store.evict_refetchable_blob(&digest), 0);
        assert_eq!(store.evict_pulled_blob(&digest), 0);
        assert!(blob_path.exists(), "blob must survive eviction while corrupt backup exists");

        // Removing the corrupt backup restores normal eviction, unless a real
        // read-only unreadable row keeps `unsaved_damage` active without any
        // `.corrupt-*` backup file on disk.
        fs::remove_file(&corrupt).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let db_path = store.db.db_path.clone();
            {
                let raw = Database::builder()
                    .set_concurrency_mode(ConcurrencyMode::MultiWriter)
                    .open(&db_path)
                    .unwrap();
                let tx = raw.begin_write().unwrap();
                {
                    let mut tbl = tx.open_table(IMAGES).unwrap();
                    tbl.insert("broken:1", b"{truncated".as_slice()).unwrap();
                }
                tx.commit().unwrap();
            }
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o400)).unwrap();
            let ro_store = Store::open(&root).unwrap();
            if fs::OpenOptions::new().write(true).open(&db_path).is_err() {
                assert!(ro_store.db.corrupt_copies().unwrap().is_empty());
                assert!(!ro_store.is_blob_refetchable(&digest));
                assert!(ro_store.db.unsaved_damage().is_some(), "read-only unreadable row must set unsaved_damage");
                assert_eq!(ro_store.evict_refetchable_blob(&digest), 0);
                assert_eq!(ro_store.evict_pulled_blob(&digest), 0);
                assert!(blob_path.exists(), "blob must survive eviction while unsaved_damage is set");
            }
            drop(ro_store);
            fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600)).unwrap();
            // Trigger quarantine export and remove the exported backup so the final
            // eviction check starts from a clean index.
            let _ = store.images().unwrap();
            for c in store.db.corrupt_copies().unwrap() {
                let _ = fs::remove_file(c);
            }
        }
        assert!(store.is_blob_refetchable(&digest));
        assert!(store.evict_refetchable_blob(&digest) > 0);
        assert!(!blob_path.exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rollback_merge_reconciles_unpack_metadata_and_quarantine_json_stays_valid() {
        let root = temp_root("rollback-unpack-and-quarantine");
        let mut initial = make_image("app:1", 1);
        initial.layers.push(crate::store::Layer::new(
            format!("sha256:{:064x}", 101),
            128,
            "application/vnd.oci.image.layer.v1.tar+gzip".into(),
        ));
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&vec![initial.clone()]).unwrap(),
        )
        .unwrap();

        let store = Store::open(&root).unwrap();
        let loaded = store.images().unwrap();
        assert_eq!(loaded.len(), 1);
        assert!(loaded[0].layers[0].diff_id.is_none());

        // Simulate rollback to v0.3.4 unpacking the unchanged tag and recording
        // diff_id + unpacked_bytes in images.json.
        let mut unpacked = initial.clone();
        unpacked.layers[0].diff_id = Some(format!("sha256:{:064x}", 999));
        unpacked.layers[0].unpacked_bytes = Some(8192);
        fs::write(
            root.join("images.json"),
            serde_json::to_vec_pretty(&vec![unpacked]).unwrap(),
        )
        .unwrap();

        let reupgraded = Store::open(&root).unwrap();
        let after = reupgraded.images().unwrap();
        assert_eq!(after.len(), 1);
        assert_eq!(
            after[0].layers[0].diff_id.as_deref(),
            Some(format!("sha256:{:064x}", 999).as_str())
        );
        assert_eq!(after[0].layers[0].unpacked_bytes, Some(8192));

        // Truncated raw row that still starts with {"name":"broken:1"... must be
        // wrapped in a valid JSON envelope so the quarantine array parses cleanly.
        let bad_rows = vec![(
            "broken:1".to_owned(),
            b"{\"name\":\"broken:1\",\"digest\":\"sha256:trunc".to_vec(),
        )];
        let formatted = format_quarantined_rows(&bad_rows);
        let parsed: serde_json::Value =
            serde_json::from_slice(&formatted).expect("quarantined output must be valid JSON");
        assert_eq!(parsed[0]["name"], "broken:1");
        assert!(parsed[0]["corrupt_raw_hex"].is_string());
        let _ = fs::remove_dir_all(&root);
    }
}
